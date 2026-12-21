"""The simulated world a long-running worker serves. SIMULATED: nothing real is queried or changed.

``SimulationHarness`` wires one scenario with a fixed start time. A worker, though, runs for hours
and scenarios are triggered on demand, so this class keeps the active harness per service and
routes each telemetry query or remediation action to the harness that owns the service.

``activate(name)`` starts a scenario "now": its fault began ``alert.fires_at`` seconds ago, so the
alert fires immediately and the evidence leading up to it already exists. Activating a scenario
again replaces its state (a fresh fault), which is what a repeated demo needs.

State is in memory: restarting the worker resets the simulated services. Phase 5 replaces this
with sample services that expose real Prometheus metrics and Loki logs.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.schemas.base import utcnow
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)
from app.tools.telemetry import MAX_LOGS
from simulator.harness import SimulationHarness
from simulator.scenario_loader import available_scenarios, load_scenario


class UnknownServiceError(LookupError):
    pass


class SimulatedWorld:
    def __init__(self, clock: Callable[[], datetime] = utcnow) -> None:
        self._clock = clock
        self._by_service: dict[str, SimulationHarness] = {}
        self._active: dict[str, SimulationHarness] = {}

    @staticmethod
    def scenarios() -> list[str]:
        return available_scenarios()

    @property
    def active(self) -> dict[str, SimulationHarness]:
        return dict(self._active)

    def activate(self, name: str) -> SimulationHarness:
        """Start scenario ``name`` now (validated against the scenario files)."""
        if name not in available_scenarios():
            raise ValueError(f"unknown scenario {name!r}")
        fires_at = load_scenario(name).alert.fires_at
        t0 = self._clock().replace(microsecond=0) - timedelta(seconds=fires_at)
        harness = SimulationHarness.create(name, t0=t0, clock=self._clock)
        self._active[name] = harness
        services = {harness.scenario.service} | {
            s.name for s in harness.scenario.simulation.service_catalog
        }
        for service in services:
            self._by_service[service] = harness
        return harness

    async def launch(
        self, name: str, session_factory: async_sessionmaker[AsyncSession]
    ) -> dict[str, Any]:
        """ScenarioLauncher: activate, register the scenario's services, return its alert."""
        harness = self.activate(name)
        await harness.seed_catalog(session_factory)
        return harness.alert_payload()

    # --- routing -------------------------------------------------------------------------------

    def _for(self, services: Sequence[str]) -> list[SimulationHarness]:
        seen: list[SimulationHarness] = []
        for service in services:
            h = self._by_service.get(service)
            if h is not None and h not in seen:
                seen.append(h)
        return seen

    def _backend(self, service: str) -> SimulationHarness:
        h = self._by_service.get(service)
        if h is None:
            raise UnknownServiceError(f"no simulated service {service!r} is active")
        return h

    # --- TelemetryProvider ---------------------------------------------------------------------
    # An unknown service yields no telemetry: the workflow then finds insufficient evidence and
    # escalates, which is the safe outcome for an alert the simulator knows nothing about.

    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]:
        rows = [
            e
            for h in self._for(services)
            for e in await h.telemetry.logs(services, start, end, limit)
        ]
        return sorted(rows, key=lambda e: e.timestamp)[:limit]

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]:
        return [
            m for h in self._for(services) for m in await h.telemetry.metrics(services, start, end)
        ]

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]:
        return [
            t for h in self._for(services) for t in await h.telemetry.traces(services, start, end)
        ]

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]:
        return [
            d
            for h in self._for([service])
            for d in await h.telemetry.deployments(service, start, end)
        ]

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]:
        found = [
            m
            for h in self._active.values()
            for m in await h.telemetry.historical_incidents(query, limit)
        ]
        return sorted(found, key=lambda m: m.similarity, reverse=True)[:limit]

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        harnesses = self._for([service])
        return await harnesses[0].telemetry.current_metric(service, name) if harnesses else None

    # --- RemediationBackend --------------------------------------------------------------------

    async def restart(self, service: str, at: datetime) -> dict[str, object]:
        return await self._backend(service).environment.restart(service, at)

    async def set_config(self, service: str, key: str, value: str) -> dict[str, object]:
        return await self._backend(service).environment.set_config(service, key, value)

    async def scale(self, service: str, replicas: int) -> dict[str, object]:
        return await self._backend(service).environment.scale(service, replicas)

    async def rollback(self, service: str, to_version: str) -> dict[str, object]:
        return await self._backend(service).environment.rollback(service, to_version)

    async def clear_cache(self, service: str) -> dict[str, object]:
        return await self._backend(service).environment.clear_cache(service)

    async def reconnect_database(self, service: str) -> dict[str, object]:
        return await self._backend(service).environment.reconnect_database(service)

    async def set_feature_flag(self, service: str, flag: str, enabled: bool) -> dict[str, object]:
        return await self._backend(service).environment.set_feature_flag(service, flag, enabled)
