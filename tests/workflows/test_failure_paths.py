"""Dedup, informational alerts, missing evidence, execution and verification failures."""

from __future__ import annotations

import pytest
from sqlalchemy import select

from app.core.enums import ExecutionStatus, IncidentStatus
from app.models import Incident, IncidentEvent, RecoveryPlanRecord, RemediationExecution
from tests.workflows.conftest import World, make_world

pytestmark = pytest.mark.integration


async def test_duplicate_alert_is_merged(world: World) -> None:
    first = await world.trigger()
    second = await world.trigger()

    assert second.finished and second.values["workflow_status"] == "deduplicated"
    assert second.values["incident_details"]["duplicate_of"] == str(first.incident_id)
    assert await world.count(Incident) == 1
    async with world.sessions() as s:
        types = list(
            await s.scalars(
                select(IncidentEvent.event_type).where(
                    IncidentEvent.incident_id == first.incident_id
                )
            )
        )
    assert "alert_deduplicated" in types
    assert (await world.runner.snapshot(first.incident_id)).awaiting_approval


async def test_resolved_alert_closes_without_investigation(world: World) -> None:
    snap = await world.trigger(status="resolved")
    assert snap.finished and snap.values["workflow_status"] == "closed"
    assert "log_analysis" not in snap.values
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.CLOSED
    assert await world.count(RecoveryPlanRecord) == 0


async def test_no_evidence_retries_then_escalates(world: World) -> None:
    payload = world.harness.alert_payload()
    payload["alerts"][0]["labels"]["service"] = "billing-api"  # no telemetry exists for it
    snap = await world.runner.start(payload)

    assert snap.finished and snap.values["workflow_status"] == "escalated"
    assert snap.values["retry_count"] == world.settings.max_investigation_retries
    assert await world.count(RecoveryPlanRecord) == 0
    actions = await world.audit_actions(snap.incident_id)
    assert actions.count("investigation.completed") == world.settings.max_investigation_retries + 1
    assert actions[-1] == "incident.escalated"
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.ESCALATED


async def test_failed_action_rolls_back_and_escalates(world: World) -> None:
    world.harness.environment.inject_fault("restart", "error")
    snap = await world.trigger()
    done = await world.decide(snap)

    assert done.values["workflow_status"] == "escalated"
    assert "rolled back" in done.values["escalation_reason"]
    # The config change succeeded, the restart failed, then the config change was undone.
    assert world.harness.environment.services["orders-api"].config["DB_POOL_MAX_SIZE"] == "5"
    rows = await world.executions()
    assert {(r.action_id, r.is_rollback, r.status) for r in rows} == {
        ("A1", False, ExecutionStatus.ROLLED_BACK),
        ("A2", False, ExecutionStatus.FAILED),
        ("A1", True, ExecutionStatus.SUCCEEDED),
    }
    assert (await world.incident(done.incident_id)).status is IncidentStatus.ESCALATED


async def test_transient_error_is_retried(world: World) -> None:
    world.harness.environment.inject_fault("restart", "transient")
    snap = await world.trigger()
    done = await world.decide(snap)

    assert done.values["workflow_status"] == "closed"
    attempts = {r.action_id: r.attempts for r in await world.executions()}
    assert attempts == {"A1": 1, "A2": 2}


async def test_failed_verification_reinvestigates_then_escalates(db_url: str) -> None:
    world = await make_world(db_url, broken_fix=True, max_investigation_retries=1)
    try:
        snap = await world.trigger()
        again = await world.decide(snap)

        # Verification failed, so the investigation reopened and produced a fresh plan to approve.
        assert again.awaiting_approval, again.values.get("error_messages")
        assert again.values["recovery_plan"]["version"] == 2
        assert again.values["retry_count"] == 1

        done = await world.decide(again)
        assert done.values["workflow_status"] == "escalated"
        assert "verification failed" in done.values["escalation_reason"]
        assert "postmortem" not in done.values
        approvals = {r.approval_id for r in await world.executions()}
        assert len(approvals) == 2  # each execution round needed its own approval
        assert await world.count(RemediationExecution) == 4
    finally:
        await world.stack.aclose()
        await world.engine.dispose()
