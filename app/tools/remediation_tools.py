"""Allowlisted remediation tools.

This module is the only path by which SentinelAI changes anything. Guarantees:

* Only the seven registered :class:`ActionType` values exist. There is no shell, no arbitrary
  code and no free-form API call.
* Parameters are validated against a strict schema per tool and against per-service limits
  (replica bounds, allowlisted config keys with value ranges).
* :meth:`RemediationRegistry.execute` re-verifies the approval grant through the injected
  :class:`GrantChecker` before every action, independently of the caller.
* Timeouts and bounded retries apply; only explicitly transient errors are retried.

The backend is the simulated environment in this phase. Nothing touches real infrastructure.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.enums import ActionType, ExecutionStatus, RiskLevel
from app.observability.metrics import METRICS
from app.observability.tracing import mark_error, span
from app.schemas.recovery import RecoveryAction, RecoveryPlan


class RemediationError(RuntimeError):
    """A remediation action failed."""


class TransientRemediationError(RemediationError):
    """A retryable failure."""


class ActionNotAllowedError(RemediationError):
    """An action failed validation against the registry or service policy."""


# --- backend ----------------------------------------------------------------------------------


class RemediationBackend(Protocol):
    async def restart(self, service: str, at: datetime) -> dict[str, object]: ...
    async def set_config(self, service: str, key: str, value: str) -> dict[str, object]: ...
    async def scale(self, service: str, replicas: int) -> dict[str, object]: ...
    async def rollback(self, service: str, to_version: str) -> dict[str, object]: ...
    async def clear_cache(self, service: str) -> dict[str, object]: ...
    async def reconnect_database(self, service: str) -> dict[str, object]: ...
    async def set_feature_flag(
        self, service: str, flag: str, enabled: bool
    ) -> dict[str, object]: ...


class GrantChecker(Protocol):
    """Re-verifies an approval grant immediately before an action runs (fail-closed)."""

    async def check_grant(self, grant: Any, plan: RecoveryPlan, action: RecoveryAction) -> None: ...


# --- service policy ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ServicePolicy:
    """Remediation limits for one service, loaded from the service catalog."""

    name: str
    tier: int
    min_replicas: int
    max_replicas: int
    allowed_config: dict[str, dict[str, Any]] = field(default_factory=dict)
    dependencies: tuple[str, ...] = ()


# --- parameter schemas ------------------------------------------------------------------------


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class NoParams(_Params):
    pass


class RestartParams(_Params):
    strategy: Literal["rolling"] = "rolling"


class ScaleParams(_Params):
    replicas: int = Field(ge=1, le=100)


class RollbackParams(_Params):
    to_version: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")


class ConfigParams(_Params):
    key: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")
    value: int | str


class FeatureFlagParams(_Params):
    flag: str = Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")


# --- tool specifications ----------------------------------------------------------------------

Runner = Callable[[RemediationBackend, str, Any, datetime], Awaitable[dict[str, object]]]
Undo = Callable[[RemediationBackend, str, Any, dict[str, object]], Awaitable[dict[str, object]]]


async def _no_undo(
    backend: RemediationBackend, service: str, params: Any, output: dict[str, object]
) -> dict[str, object]:
    return {"rollback": "not required (non-destructive action)"}


@dataclass(frozen=True)
class ToolSpec:
    action_type: ActionType
    params_model: type[_Params]
    default_risk: RiskLevel
    permission: str
    description: str
    rollback_description: str
    run: Runner
    undo: Undo = _no_undo
    reversible: bool = True


async def _restart(
    b: RemediationBackend, s: str, p: RestartParams, now: datetime
) -> dict[str, object]:
    return await b.restart(s, now)


async def _scale(b: RemediationBackend, s: str, p: ScaleParams, now: datetime) -> dict[str, object]:
    return await b.scale(s, p.replicas)


async def _undo_scale(
    b: RemediationBackend, s: str, p: ScaleParams, out: dict[str, object]
) -> dict[str, object]:
    return await b.scale(s, int(str(out["previous_replicas"])))


async def _rollback(
    b: RemediationBackend, s: str, p: RollbackParams, now: datetime
) -> dict[str, object]:
    return await b.rollback(s, p.to_version)


async def _config(
    b: RemediationBackend, s: str, p: ConfigParams, now: datetime
) -> dict[str, object]:
    return await b.set_config(s, p.key, str(p.value))


async def _undo_config(
    b: RemediationBackend, s: str, p: ConfigParams, out: dict[str, object]
) -> dict[str, object]:
    previous = out.get("previous_value")
    if previous is None:
        return {"rollback": "no previous value recorded; left unchanged"}
    return await b.set_config(s, p.key, str(previous))


async def _clear_cache(
    b: RemediationBackend, s: str, p: NoParams, now: datetime
) -> dict[str, object]:
    return await b.clear_cache(s)


async def _reconnect(
    b: RemediationBackend, s: str, p: NoParams, now: datetime
) -> dict[str, object]:
    return await b.reconnect_database(s)


async def _disable_flag(
    b: RemediationBackend, s: str, p: FeatureFlagParams, now: datetime
) -> dict[str, object]:
    return await b.set_feature_flag(s, p.flag, enabled=False)


async def _undo_flag(
    b: RemediationBackend, s: str, p: FeatureFlagParams, out: dict[str, object]
) -> dict[str, object]:
    return await b.set_feature_flag(s, p.flag, enabled=bool(out.get("previous", True)))


TOOL_SPECS: dict[ActionType, ToolSpec] = {
    spec.action_type: spec
    for spec in [
        ToolSpec(
            ActionType.RESTART_SERVICE,
            RestartParams,
            RiskLevel.MEDIUM,
            "remediation:restart",
            "Rolling restart of all instances of the service",
            "None needed; a restart is non-destructive",
            _restart,
        ),
        ToolSpec(
            ActionType.SCALE_SERVICE,
            ScaleParams,
            RiskLevel.MEDIUM,
            "remediation:scale",
            "Change the replica count within the service's configured bounds",
            "Scale back to the previous replica count",
            _scale,
            _undo_scale,
        ),
        ToolSpec(
            ActionType.ROLLBACK_DEPLOYMENT,
            RollbackParams,
            RiskLevel.HIGH,
            "remediation:rollback",
            "Redeploy a previously released version",
            "Not automatically reversible; escalate to a human to roll forward",
            _rollback,
            reversible=False,
        ),
        ToolSpec(
            ActionType.CLEAR_CACHE,
            NoParams,
            RiskLevel.LOW,
            "remediation:cache",
            "Clear the service's application cache",
            "None needed; the cache refills on demand",
            _clear_cache,
        ),
        ToolSpec(
            ActionType.RECONNECT_DATABASE,
            NoParams,
            RiskLevel.LOW,
            "remediation:db-reconnect",
            "Drop and re-establish the service's database connections",
            "None needed; connections are re-created",
            _reconnect,
        ),
        ToolSpec(
            ActionType.DISABLE_FEATURE_FLAG,
            FeatureFlagParams,
            RiskLevel.LOW,
            "remediation:flags",
            "Disable a feature flag",
            "Re-enable the flag",
            _disable_flag,
            _undo_flag,
        ),
        ToolSpec(
            ActionType.APPLY_CONFIG_CHANGE,
            ConfigParams,
            RiskLevel.LOW,
            "remediation:config",
            "Set an allowlisted configuration key to a value within its bounds",
            "Restore the previous configuration value",
            _config,
            _undo_config,
        ),
    ]
}

#: Permissions held by the executor's (simulated) service credential. Least privilege: exactly the
#: registered remediation permissions, nothing broader.
EXECUTOR_PERMISSIONS: frozenset[str] = frozenset(s.permission for s in TOOL_SPECS.values())


@dataclass(frozen=True)
class ToolResult:
    status: ExecutionStatus
    attempts: int
    output: dict[str, object]
    error: str | None = None


class RemediationRegistry:
    def __init__(
        self,
        backend: RemediationBackend,
        grant_checker: GrantChecker,
        *,
        timeout_seconds: float,
        max_attempts: int,
        clock: Callable[[], datetime],
        permissions: frozenset[str] = EXECUTOR_PERMISSIONS,
    ) -> None:
        self._backend = backend
        self._checker = grant_checker
        self._timeout = timeout_seconds
        self._max_attempts = max_attempts
        self._clock = clock
        self._permissions = permissions

    @staticmethod
    def spec(action_type: ActionType) -> ToolSpec:
        try:
            return TOOL_SPECS[action_type]
        except KeyError:
            raise ActionNotAllowedError(f"action type {action_type!r} is not registered") from None

    # --- validation --------------------------------------------------------------------------

    def validate_action(self, action: RecoveryAction, policy: ServicePolicy) -> list[str]:
        errors: list[str] = []
        try:
            spec = self.spec(action.action_type)
        except ActionNotAllowedError as exc:
            return [str(exc)]
        if action.target_service != policy.name:
            errors.append(
                f"{action.action_id}: target {action.target_service!r} is not {policy.name!r}"
            )
        if spec.permission not in self._permissions:
            errors.append(f"{action.action_id}: executor lacks permission {spec.permission}")
        try:
            params = spec.params_model.model_validate(action.parameters)
        except ValidationError as exc:
            errors.append(
                f"{action.action_id}: invalid parameters: {exc.errors(include_url=False)}"
            )
            return errors
        if isinstance(params, ScaleParams) and not (
            policy.min_replicas <= params.replicas <= policy.max_replicas
        ):
            errors.append(
                f"{action.action_id}: replicas {params.replicas} outside "
                f"[{policy.min_replicas}, {policy.max_replicas}]"
            )
        if isinstance(params, ConfigParams):
            errors.extend(self._validate_config(action.action_id, params, policy))
        return errors

    @staticmethod
    def _validate_config(action_id: str, params: ConfigParams, policy: ServicePolicy) -> list[str]:
        rule = policy.allowed_config.get(params.key)
        if rule is None:
            return [f"{action_id}: config key {params.key} is not allowlisted for {policy.name}"]
        if rule.get("type") == "int":
            if not isinstance(params.value, int) or isinstance(params.value, bool):
                return [f"{action_id}: {params.key} must be an integer"]
            low, high = rule.get("min"), rule.get("max")
            if (low is not None and params.value < low) or (
                high is not None and params.value > high
            ):
                return [f"{action_id}: {params.key}={params.value} outside [{low}, {high}]"]
        return []

    def validate_plan(self, plan: RecoveryPlan, policy: ServicePolicy) -> list[str]:
        errors: list[str] = []
        for action in plan.actions:
            errors.extend(self.validate_action(action, policy))
        return errors

    # --- execution ---------------------------------------------------------------------------

    async def execute(
        self, action: RecoveryAction, plan: RecoveryPlan, grant: Any, policy: ServicePolicy
    ) -> ToolResult:
        """Run one approved action. Raises if the grant does not authorize it."""
        await self._checker.check_grant(grant, plan, action)
        errors = self.validate_action(action, policy)
        if errors:
            raise ActionNotAllowedError("; ".join(errors))
        spec = self.spec(action.action_type)
        params = spec.params_model.model_validate(action.parameters)
        with span(
            f"tool.{action.action_type.value.lower()}",
            "tool",
            **{
                "tool.action_id": action.action_id,
                "tool.action_type": action.action_type.value,
                "tool.target_service": action.target_service,
                "tool.risk": action.risk_level.value,
            },
        ) as current:
            result = await self._run(
                lambda: spec.run(self._backend, action.target_service, params, self._clock())
            )
            current.set_attribute("tool.status", result.status.value)
            current.set_attribute("tool.attempts", result.attempts)
            if result.status is not ExecutionStatus.SUCCEEDED:
                mark_error(current, result.error or result.status.value)
        METRICS.remediation_actions.labels(
            action=action.action_type.value, outcome=result.status.value
        ).inc()
        return result

    async def undo(
        self,
        action: RecoveryAction,
        plan: RecoveryPlan,
        grant: Any,
        output: dict[str, object],
    ) -> ToolResult:
        """Run the pre-approved rollback procedure of an executed action."""
        await self._checker.check_grant(grant, plan, action)
        spec = self.spec(action.action_type)
        if not spec.reversible:
            return ToolResult(
                ExecutionStatus.SKIPPED, 0, {}, "action is not automatically reversible"
            )
        params = spec.params_model.model_validate(action.parameters)
        return await self._run(
            lambda: spec.undo(self._backend, action.target_service, params, output)
        )

    async def _run(self, call: Callable[[], Awaitable[dict[str, object]]]) -> ToolResult:
        last_error = "not attempted"
        for attempt in range(1, self._max_attempts + 1):
            try:
                output = await asyncio.wait_for(call(), timeout=self._timeout)
                return ToolResult(ExecutionStatus.SUCCEEDED, attempt, output)
            except TimeoutError:
                # Not retried: the action may have been partly applied.
                return ToolResult(
                    ExecutionStatus.TIMED_OUT, attempt, {}, f"timed out after {self._timeout}s"
                )
            except TransientRemediationError as exc:
                last_error = str(exc)
            except RemediationError as exc:
                return ToolResult(ExecutionStatus.FAILED, attempt, {}, str(exc))
        return ToolResult(ExecutionStatus.FAILED, self._max_attempts, {}, last_error)
