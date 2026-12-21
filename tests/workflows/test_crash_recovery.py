"""The process dies in the middle of remediation; a new process picks the workflow up.

Expected: completed actions are not repeated (idempotency keys), the interrupted action's outcome
is unknown and treated as a failure (fail closed), and the completed change is rolled back.
"""

from __future__ import annotations

from datetime import datetime

import pytest

from app.core.enums import ExecutionStatus, IncidentStatus
from tests.workflows.conftest import World

pytestmark = pytest.mark.integration


class ProcessKilled(BaseException):
    """Not an Exception: application error handling must not swallow it."""


async def test_crash_mid_execution_recovers_fail_closed(world: World) -> None:
    env = world.harness.environment
    real_restart = env.restart

    async def dying_restart(service: str, at: datetime) -> dict[str, object]:
        raise ProcessKilled

    env.restart = dying_restart  # type: ignore[method-assign]
    snap = await world.trigger()
    with pytest.raises(ProcessKilled):
        await world.decide(snap)
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.EXECUTING
    assert [a["operation"] for a in env.action_log] == ["set_config"]

    env.restart = real_restart  # type: ignore[method-assign]
    await world.restart()
    assert await world.runner.recover_incomplete() == [snap.incident_id]

    done = await world.runner.snapshot(snap.incident_id)
    assert done.finished and done.values["workflow_status"] == "escalated"
    # A1 ran exactly once and was then undone; A2 was never retried blindly.
    assert [a["operation"] for a in env.action_log] == ["set_config", "set_config"]
    assert env.services["orders-api"].config["DB_POOL_MAX_SIZE"] == "5"
    rows = {(r.action_id, r.is_rollback): r for r in await world.executions()}
    assert rows[("A1", False)].status is ExecutionStatus.ROLLED_BACK
    assert rows[("A2", False)].status is ExecutionStatus.FAILED
    assert "outcome unknown" in (rows[("A2", False)].error or "")
    assert rows[("A1", True)].status is ExecutionStatus.SUCCEEDED
    assert (await world.incident(snap.incident_id)).status is IncidentStatus.ESCALATED
    assert await world.audit_chain_ok()
