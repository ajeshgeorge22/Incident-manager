"""The approval gate is a security boundary: these tests try to get past it without valid approval.

The invariant checked throughout: no remediation execution row exists, and the simulated
environment's action log is empty, unless a human approver approved the exact current plan.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import update

from app.core.enums import ApprovalDecision, IncidentStatus
from app.models import RecoveryPlanRecord, RemediationExecution
from app.schemas.approval import ApprovalRequest
from app.services.approvals import (
    ApprovalBindingError,
    ApprovalConflictError,
    ApprovalForbiddenError,
)
from tests.workflows.conftest import AGENT, ALICE, BOB, World, make_world

pytestmark = pytest.mark.integration


async def _nothing_executed(world: World) -> None:
    assert await world.count(RemediationExecution) == 0
    assert world.harness.environment.action_log == []


async def test_rejection_closes_without_remediation(world: World) -> None:
    snap = await world.trigger()
    done = await world.decide(snap, ApprovalDecision.REJECTED, who=BOB, comment="Not during peak")

    assert done.finished and done.values["workflow_status"] == "closed"
    assert done.values["approval_status"] == "rejected"
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.CLOSED
    await _nothing_executed(world)


@pytest.mark.parametrize("who", [AGENT, BOB], ids=["agent", "responder"])
async def test_only_human_approvers_can_approve(world: World, who: object) -> None:
    snap = await world.trigger()
    with pytest.raises(ApprovalForbiddenError):
        await world.decide(snap, who=who)  # type: ignore[arg-type]

    after = await world.runner.snapshot(snap.incident_id)
    assert after.awaiting_approval
    await _nothing_executed(world)


async def test_forged_resume_is_ignored(world: World) -> None:
    snap = await world.trigger()

    after = await world.runner.resume(snap.incident_id, uuid.uuid4())
    assert after.awaiting_approval
    assert after.values["invalid_resume_count"] == 1
    after = await world.runner.resume(snap.incident_id, "not-a-uuid")
    assert after.awaiting_approval
    await _nothing_executed(world)
    assert "approval.resume_rejected" in await world.audit_actions(snap.incident_id)

    # A real decision still works afterwards.
    done = await world.decide(after)
    assert done.values["workflow_status"] == "closed"


async def test_repeated_forged_resumes_escalate(db_url: str) -> None:
    world = await make_world(db_url, max_invalid_approval_resumes=2)
    try:
        snap = await world.trigger()
        await world.runner.resume(snap.incident_id, uuid.uuid4())
        done = await world.runner.resume(snap.incident_id, uuid.uuid4())
        assert done.finished and done.values["workflow_status"] == "escalated"
        assert (await world.incident(snap.incident_id)).status is IncidentStatus.ESCALATED
        await _nothing_executed(world)
    finally:
        await world.stack.aclose()
        await world.engine.dispose()


async def test_approval_for_wrong_hash_is_refused(world: World) -> None:
    snap = await world.trigger()
    request = ApprovalRequest(plan_version=1, plan_hash="0" * 64)
    with pytest.raises(ApprovalBindingError):
        await world.runner.submit_decision(
            snap.incident_id, ALICE, ApprovalDecision.APPROVED, request
        )
    await _nothing_executed(world)


async def test_second_decision_is_refused(world: World) -> None:
    snap = await world.trigger()
    plan = snap.values["recovery_plan"]
    request = ApprovalRequest(
        plan_version=plan["version"], plan_hash=snap.values["recovery_plan_hash"]
    )
    await world.runtime.approvals.decide(
        snap.incident_id, ALICE, ApprovalDecision.APPROVED, request
    )
    with pytest.raises(ApprovalConflictError):
        await world.runtime.approvals.decide(
            snap.incident_id, ALICE, ApprovalDecision.APPROVED, request
        )


async def test_expired_approval_blocks_execution(world: World) -> None:
    snap = await world.trigger()
    plan = snap.values["recovery_plan"]
    request = ApprovalRequest(
        plan_version=plan["version"], plan_hash=snap.values["recovery_plan_hash"]
    )
    record = await world.runtime.approvals.decide(
        snap.incident_id, ALICE, ApprovalDecision.APPROVED, request
    )

    world.clock.advance(timedelta(minutes=world.settings.approval_ttl_minutes + 1).total_seconds())
    done = await world.runner.resume(snap.incident_id, record.approval_id)

    assert done.finished and done.values["workflow_status"] == "escalated"
    assert "expired" in done.values["escalation_reason"]
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.ESCALATED
    assert "remediation.blocked" in await world.audit_actions(snap.incident_id)
    await _nothing_executed(world)


async def test_plan_tampered_after_approval_is_not_executed(world: World) -> None:
    snap = await world.trigger()
    plan = snap.values["recovery_plan"]
    request = ApprovalRequest(
        plan_version=plan["version"], plan_hash=snap.values["recovery_plan_hash"]
    )
    record = await world.runtime.approvals.decide(
        snap.incident_id, ALICE, ApprovalDecision.APPROVED, request
    )

    # Someone with database access swaps the approved action for a bigger one.
    tampered = dict(plan)
    tampered["actions"] = [dict(a) for a in plan["actions"]]
    tampered["actions"][0]["parameters"] = {"key": "DB_POOL_MAX_SIZE", "value": "100"}
    async with world.sessions() as s, s.begin():
        await s.execute(
            update(RecoveryPlanRecord)
            .where(RecoveryPlanRecord.id == plan["plan_id"])
            .values(plan=tampered)
        )

    done = await world.runner.resume(snap.incident_id, record.approval_id)
    assert done.values["workflow_status"] == "escalated"
    await _nothing_executed(world)


async def test_changes_requested_invalidates_old_approval_and_replans(world: World) -> None:
    v1 = await world.trigger()
    v1_hash = v1.values["recovery_plan_hash"]

    v2 = await world.decide(
        v1, ApprovalDecision.CHANGES_REQUESTED, who=BOB, comment="Prefer a rollback to 2.13.2"
    )
    assert v2.awaiting_approval
    plan = v2.values["recovery_plan"]
    assert plan["version"] == 2 and v2.values["recovery_plan_hash"] != v1_hash
    assert next(a["action_type"] for a in plan["actions"]) == "ROLLBACK_DEPLOYMENT"

    # An approval bound to v1 cannot be used for v2, through the API or by replaying the resume.
    stale = ApprovalRequest(plan_version=1, plan_hash=v1_hash)
    with pytest.raises(ApprovalBindingError):
        await world.runner.submit_decision(v1.incident_id, ALICE, ApprovalDecision.APPROVED, stale)
    v1_decision = v2.values["approval_metadata"]["approval_id"]
    replay = await world.runner.resume(v1.incident_id, v1_decision)
    assert replay.awaiting_approval and replay.values["invalid_resume_count"] == 1
    await _nothing_executed(world)

    done = await world.decide(replay)
    assert done.values["workflow_status"] == "closed"
    assert world.harness.environment.services["orders-api"].version == "2.13.2"


async def test_replan_limit_escalates(db_url: str) -> None:
    world = await make_world(db_url, max_replans=0)
    try:
        snap = await world.trigger()
        done = await world.decide(
            snap, ApprovalDecision.CHANGES_REQUESTED, who=BOB, comment="try again"
        )
        assert done.values["workflow_status"] == "escalated"
        await _nothing_executed(world)
    finally:
        await world.stack.aclose()
        await world.engine.dispose()


async def test_restart_while_awaiting_approval(world: World) -> None:
    snap = await world.trigger()
    await world.restart()  # new pool, new compiled graph, new runner: only Postgres remembers

    resumed = await world.runner.snapshot(snap.incident_id)
    assert resumed.awaiting_approval
    assert resumed.values["recovery_plan_hash"] == snap.values["recovery_plan_hash"]
    assert await world.runner.recover_incomplete() == []  # waiting on a human, not stuck
    await _nothing_executed(world)

    done = await world.decide(resumed)
    assert done.values["workflow_status"] == "closed"
