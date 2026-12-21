"""In-process simulated environment that remediation tools act on.

It holds per-service state (config, version, replicas, restarts) and decides from the scenario's
``fix_conditions`` whether the fault has cleared. Simulated telemetry reads this to report
recovered or still-failing metrics after remediation, so verification measures a real effect
instead of assuming success.

Nothing here touches real infrastructure.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from app.schemas.evidence import FLAG_PREFIX
from app.tools.remediation_tools import RemediationError, TransientRemediationError
from simulator.scenario_loader import FixCondition, Scenario


class SimulatedActionError(RemediationError):
    """A remediation step failed in the simulated environment."""


class SimulatedTransientError(SimulatedActionError, TransientRemediationError):
    """A retryable failure (e.g. a temporarily unavailable control plane)."""


@dataclass
class ServiceState:
    name: str
    version: str
    previous_versions: list[str]
    config: dict[str, str]
    replicas: int
    feature_flags: dict[str, bool] = field(default_factory=dict)
    restart_count: int = 0
    last_config_change_seq: int = 0
    last_restart_seq: int = 0
    cache_cleared: bool = False


@dataclass
class _InjectedFault:
    mode: Literal["error", "transient", "timeout"]
    remaining: int


class SimulatedEnvironment:
    """Mutable simulated state for one scenario."""

    def __init__(self, scenario: Scenario, *, broken_fix: bool = False) -> None:
        self.scenario = scenario
        # broken_fix: no remediation clears the fault (tests verification failure).
        self.broken_fix = broken_fix
        self._seq = 0
        self._faults: dict[str, _InjectedFault] = {}
        self.action_log: list[dict[str, object]] = []

        deploys = sorted(scenario.deployments, key=lambda d: d.at)
        config: dict[str, str] = {}
        flags: dict[str, bool] = {}
        for d in deploys:
            for key, (_old, new) in d.config_changes.items():
                if key.startswith(FLAG_PREFIX):
                    flags[key.removeprefix(FLAG_PREFIX)] = new == "on"
                else:
                    config[key] = new
        latest = deploys[-1] if deploys else None
        previous = [d.previous_version for d in deploys if d.previous_version]
        self.services: dict[str, ServiceState] = {
            scenario.service: ServiceState(
                name=scenario.service,
                version=latest.version if latest else "unknown",
                previous_versions=previous,
                config=config,
                replicas=scenario.simulation.initial_replicas,
                feature_flags=flags,
            )
        }
        # Config keys a rollback restores to their pre-deployment values.
        self._rollback_config = {
            d.previous_version: {key: old for key, (old, _new) in d.config_changes.items()}
            for d in deploys
            if d.previous_version
        }

    # --- fault injection (tests) -----------------------------------------------------------

    def inject_fault(
        self, operation: str, mode: Literal["error", "transient", "timeout"], times: int = 1
    ) -> None:
        self._faults[operation] = _InjectedFault(mode=mode, remaining=times)

    async def _maybe_fail(self, operation: str) -> None:
        fault = self._faults.get(operation)
        if fault is None or fault.remaining <= 0:
            return
        fault.remaining -= 1
        if fault.mode == "timeout":
            await asyncio.sleep(3600)  # the caller's timeout cancels this
        if fault.mode == "transient":
            raise SimulatedTransientError(f"{operation}: control plane temporarily unavailable")
        raise SimulatedActionError(f"{operation}: injected failure")

    # --- state -----------------------------------------------------------------------------

    def service(self, name: str) -> ServiceState:
        try:
            return self.services[name]
        except KeyError:
            raise SimulatedActionError(f"unknown service {name!r}") from None

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _log(self, operation: str, service: str, **details: object) -> None:
        self.action_log.append({"operation": operation, "service": service, **details})

    def is_fixed(self, service: str) -> bool:
        if self.broken_fix or service not in self.services:
            return False
        state = self.services[service]
        return any(self._holds(c, state) for c in self.scenario.simulation.fix_conditions)

    @staticmethod
    def _holds(cond: FixCondition, state: ServiceState) -> bool:
        if cond.version is not None and state.version != cond.version:
            return False
        for key, minimum in cond.min_config.items():
            try:
                if float(state.config.get(key, "nan")) < minimum:
                    return False
            except ValueError:
                return False
        if cond.min_replicas is not None and state.replicas < cond.min_replicas:
            return False
        if cond.cache_cleared and not state.cache_cleared:
            return False
        if cond.flag_disabled is not None and state.feature_flags.get(cond.flag_disabled, True):
            return False
        if cond.requires_restart and state.last_restart_seq <= state.last_config_change_seq:
            return False
        return True

    # --- operations used by the simulated remediation backend ------------------------------

    async def restart(self, service: str, at: datetime) -> dict[str, object]:
        await self._maybe_fail("restart")
        state = self.service(service)
        state.restart_count += 1
        state.last_restart_seq = self._next_seq()
        self._log("restart", service, at=at.isoformat())
        return {"restart_count": state.restart_count, "replicas": state.replicas}

    async def set_config(self, service: str, key: str, value: str) -> dict[str, object]:
        await self._maybe_fail("set_config")
        state = self.service(service)
        previous = state.config.get(key)
        state.config[key] = value
        state.last_config_change_seq = self._next_seq()
        self._log("set_config", service, key=key, value=value, previous=previous)
        return {"key": key, "previous_value": previous, "new_value": value}

    async def scale(self, service: str, replicas: int) -> dict[str, object]:
        await self._maybe_fail("scale")
        state = self.service(service)
        previous = state.replicas
        state.replicas = replicas
        self._log("scale", service, replicas=replicas, previous=previous)
        return {"previous_replicas": previous, "replicas": replicas}

    async def rollback(self, service: str, to_version: str) -> dict[str, object]:
        await self._maybe_fail("rollback")
        state = self.service(service)
        if to_version not in state.previous_versions:
            raise SimulatedActionError(f"version {to_version!r} is not a known previous release")
        previous = state.version
        state.version = to_version
        state.config.update(self._rollback_config.get(to_version, {}))
        state.last_config_change_seq = self._next_seq()
        state.last_restart_seq = self._next_seq()  # a rollback redeploys the service
        self._log("rollback", service, to_version=to_version, previous=previous)
        return {"previous_version": previous, "version": to_version}

    async def clear_cache(self, service: str) -> dict[str, object]:
        await self._maybe_fail("clear_cache")
        self.service(service).cache_cleared = True
        self._log("clear_cache", service)
        return {"cleared": True}

    async def reconnect_database(self, service: str) -> dict[str, object]:
        await self._maybe_fail("reconnect_database")
        self.service(service)
        self._log("reconnect_database", service)
        return {"reconnected": True}

    async def set_feature_flag(self, service: str, flag: str, enabled: bool) -> dict[str, object]:
        await self._maybe_fail("set_feature_flag")
        state = self.service(service)
        previous = state.feature_flags.get(flag, True)
        state.feature_flags[flag] = enabled
        self._log("set_feature_flag", service, flag=flag, enabled=enabled)
        return {"flag": flag, "previous": previous, "enabled": enabled}
