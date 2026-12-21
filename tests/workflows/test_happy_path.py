"""Database connection exhaustion: detection to postmortem, with a human approval in the middle."""

from __future__ import annotations

import uuid

import pytest

from app.core.enums import IncidentStatus, PlanStatus
from app.models import RecoveryPlanRecord, RemediationExecution
from tests.workflows.conftest import World

pytestmark = pytest.mark.integration


async def test_full_lifecycle(world: World) -> None:
    snap = await world.trigger()

    # Paused at the approval gate; nothing has touched the (simulated) infrastructure.
    assert snap.awaiting_approval, snap.values.get("error_messages")
    assert snap.next_nodes == ("human_approval",)
    assert world.harness.environment.action_log == []
    assert await world.count(RemediationExecution) == 0
    incident = await world.incident(snap.incident_id)
    assert incident.status is IncidentStatus.AWAITING_APPROVAL

    v = snap.values
    assert v["incident_severity"] == "SEV2"
    diagnosis = v["diagnosis"]["primary_hypothesis"]
    assert diagnosis["category"] == "DATABASE_CONNECTIVITY"
    assert diagnosis["status"] == "PROBABLE"  # never CONFIRMED before remediation
    assert "deploy:sim:dbx:d01" in diagnosis["supporting_evidence"]
    plan = v["recovery_plan"]
    assert [a["action_type"] for a in plan["actions"]] == ["APPLY_CONFIG_CHANGE", "RESTART_SERVICE"]
    assert snap.interrupts[0]["plan_hash"] == v["recovery_plan_hash"]

    done = await world.decide(snap)

    assert done.finished, done.values.get("error_messages")
    assert done.values["workflow_status"] == "closed"
    assert world.harness.environment.is_fixed("orders-api")
    assert [r["status"] for r in done.values["execution_results"]] == ["SUCCEEDED", "SUCCEEDED"]
    assert done.values["verification_results"]["recovered"] is True

    pm = done.values["postmortem"]
    assert pm["root_cause_status"] == "CONFIRMED"  # promoted only after verified recovery
    assert pm["incident_id"] == str(snap.incident_id)

    incident = await world.incident(snap.incident_id)
    assert incident.status is IncidentStatus.CLOSED
    assert incident.acknowledged_at is not None and incident.resolved_at is not None

    async with world.sessions() as s:
        plan_row = await s.get(RecoveryPlanRecord, plan["plan_id"])
        assert plan_row is not None and plan_row.status is PlanStatus.APPROVED
    executions = await world.executions()
    assert {e.approval_id for e in executions} == {
        uuid.UUID(done.values["approval_metadata"]["approval_id"])
    }

    actions = await world.audit_actions(snap.incident_id)
    assert actions.index("approval.approved") < actions.index("remediation.executed")
    assert actions[-1] == "incident.closed"
    assert await world.audit_chain_ok()
