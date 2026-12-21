"""Remediation tool registry: allowlisting, parameter bounds, grant checks, retries, timeouts."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from app.core.enums import ActionType, ExecutionStatus
from app.tools.remediation_tools import (
    ActionNotAllowedError,
    RemediationRegistry,
    ServicePolicy,
)
from simulator.environment import SimulatedEnvironment
from simulator.scenario_loader import load_scenario
from tests import factories as f

POLICY = ServicePolicy(
    name="orders-api",
    tier=1,
    min_replicas=2,
    max_replicas=6,
    allowed_config={"DB_POOL_MAX_SIZE": {"type": "int", "min": 5, "max": 100}},
)


class Checker:
    def __init__(self, allow: bool) -> None:
        self.allow = allow
        self.calls = 0

    async def check_grant(self, grant: Any, plan: Any, action: Any) -> None:
        self.calls += 1
        if not self.allow:
            raise PermissionError("no valid approval")


def registry(
    allow: bool = True, timeout: float = 5
) -> tuple[RemediationRegistry, SimulatedEnvironment]:
    env = SimulatedEnvironment(load_scenario("db_connection_exhaustion"))
    reg = RemediationRegistry(
        env, Checker(allow), timeout_seconds=timeout, max_attempts=2, clock=lambda: f.NOW
    )
    return reg, env


def test_planned_actions_validate() -> None:
    reg, _ = registry()
    assert reg.validate_plan(f.plan(), POLICY) == []


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"parameters": {"key": "DB_POOL_MAX_SIZE", "value": 500}}, "outside"),
        ({"parameters": {"key": "DB_POOL_MAX_SIZE", "value": "50"}}, "integer"),
        ({"parameters": {"key": "LOG_LEVEL", "value": 1}}, "not allowlisted"),
        ({"parameters": {"key": "rm -rf /", "value": 1}}, "invalid parameters"),
        ({"target_service": "payments-api"}, "is not 'orders-api'"),
        (
            {"action_type": ActionType.SCALE_SERVICE, "parameters": {"replicas": 50}},
            "outside [2, 6]",
        ),
        (
            {"action_type": ActionType.RESTART_SERVICE, "parameters": {"command": "bash"}},
            "invalid parameters",
        ),
    ],
)
def test_validation_rejects_unsafe_actions(overrides: dict[str, Any], fragment: str) -> None:
    reg, _ = registry()
    errors = reg.validate_action(f.action(**overrides), POLICY)
    assert errors and fragment in " ".join(errors)


async def test_execute_requires_a_valid_grant() -> None:
    reg, env = registry(allow=False)
    plan = f.plan()
    with pytest.raises(PermissionError):
        await reg.execute(plan.actions[0], plan, grant=None, policy=POLICY)
    assert env.action_log == []


async def test_execute_revalidates_before_running() -> None:
    reg, env = registry()
    bad = f.action(parameters={"key": "DB_POOL_MAX_SIZE", "value": 1000})
    with pytest.raises(ActionNotAllowedError):
        await reg.execute(bad, f.plan(), grant=object(), policy=POLICY)
    assert env.action_log == []


async def test_execute_and_undo() -> None:
    reg, env = registry()
    plan = f.plan()
    result = await reg.execute(plan.actions[0], plan, grant=object(), policy=POLICY)
    assert result.status is ExecutionStatus.SUCCEEDED
    assert env.services["orders-api"].config["DB_POOL_MAX_SIZE"] == "50"

    undone = await reg.undo(plan.actions[0], plan, object(), result.output)
    assert undone.status is ExecutionStatus.SUCCEEDED
    assert env.services["orders-api"].config["DB_POOL_MAX_SIZE"] == "5"


async def test_transient_errors_retry_and_hard_errors_do_not() -> None:
    reg, env = registry()
    plan = f.plan()
    restart = plan.actions[1]
    env.inject_fault("restart", "transient", times=1)
    assert (await reg.execute(restart, plan, object(), POLICY)).attempts == 2

    env.inject_fault("restart", "transient", times=5)
    exhausted = await reg.execute(restart, plan, object(), POLICY)
    assert exhausted.status is ExecutionStatus.FAILED and exhausted.attempts == 2

    env.inject_fault("restart", "error", times=1)
    failed = await reg.execute(restart, plan, object(), POLICY)
    assert failed.status is ExecutionStatus.FAILED and failed.attempts == 1


async def test_timeouts_are_not_retried() -> None:
    reg, env = registry(timeout=0.05)
    plan = f.plan()
    env.inject_fault("restart", "timeout", times=2)
    result = await asyncio.wait_for(reg.execute(plan.actions[1], plan, object(), POLICY), 5)
    assert result.status is ExecutionStatus.TIMED_OUT and result.attempts == 1
