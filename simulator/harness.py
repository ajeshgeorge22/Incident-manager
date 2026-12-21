"""Wires one scenario into the pieces the workflow needs. SIMULATED end to end.

* ``telemetry``: logs, metrics and traces served from the scenario fixture. Metrics flip to their
  healthy values once the simulated environment considers the fault fixed.
* ``environment``: the remediation backend. Actions change only in-memory state.
* ``alert_payload()``: the Alertmanager webhook Prometheus would send for this scenario.
* ``seed_catalog()``: registers the scenario's services and their remediation limits.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.repositories import ServiceRepository
from app.tools.telemetry import RedactingTelemetry, SimulatedTelemetryProvider
from simulator.environment import SimulatedEnvironment
from simulator.scenario_loader import Scenario, ScenarioTelemetry, load_scenario, materialize


class SimClock:
    """A controllable clock: starts at ``t0`` plus the alert delay and only moves when told to."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    async def sleep(self, seconds: float) -> None:
        self.advance(seconds)


@dataclass
class SimulationHarness:
    scenario: Scenario
    t0: datetime
    clock: Callable[[], datetime]
    environment: SimulatedEnvironment
    data: ScenarioTelemetry
    telemetry: RedactingTelemetry = field(init=False)

    def __post_init__(self) -> None:
        self.telemetry = RedactingTelemetry(
            SimulatedTelemetryProvider(self.data, self.environment, self.clock)
        )

    @classmethod
    def create(
        cls,
        name: str = "db_connection_exhaustion",
        *,
        t0: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        broken_fix: bool = False,
    ) -> SimulationHarness:
        scenario = load_scenario(name)
        start = t0 or datetime.now(UTC).replace(microsecond=0) - timedelta(
            seconds=scenario.alert.fires_at
        )
        return cls(
            scenario=scenario,
            t0=start,
            clock=clock or SimClock(start + timedelta(seconds=scenario.alert.fires_at + 30)),
            environment=SimulatedEnvironment(scenario, broken_fix=broken_fix),
            data=materialize(scenario, start),
        )

    def alert_payload(
        self, *, status: str = "firing", severity: str | None = None
    ) -> dict[str, Any]:
        s = self.scenario
        labels = {
            "alertname": s.alert.alertname,
            "service": s.service,
            "env": s.environment.value,
            **s.alert.labels,
        }
        if severity:
            labels["severity"] = severity
        annotations = dict(s.alert.annotations)
        if s.alert.observed_value is not None:
            annotations["value"] = str(s.alert.observed_value)
        starts = self.t0 + timedelta(seconds=s.alert.fires_at)
        return {
            "version": "4",
            "status": status,
            "receiver": "sentinelai",
            "groupKey": f'{{}}:{{alertname="{s.alert.alertname}"}}',
            "alerts": [
                {
                    "status": status,
                    "labels": labels,
                    "annotations": annotations,
                    "startsAt": starts.isoformat().replace("+00:00", "Z"),
                    "endsAt": "0001-01-01T00:00:00Z",
                    "generatorURL": "http://prometheus.local/graph",
                    "fingerprint": f"sim-{s.short_id}",
                }
            ],
        }

    async def seed_catalog(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        await seed_service_catalog(self.scenario, session_factory)


async def seed_service_catalog(
    scenario: Scenario, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    """Register a scenario's services and their remediation limits (idempotent upsert)."""
    async with session_factory() as session, session.begin():
        repo = ServiceRepository(session)
        for svc in scenario.simulation.service_catalog:
            await repo.upsert(
                name=svc.name,
                environment=scenario.environment,
                tier=svc.tier,
                owner_team=svc.owner_team,
                description=f"demo service ({scenario.id})",
                min_replicas=svc.min_replicas,
                max_replicas=svc.max_replicas,
                allowed_config=svc.allowed_config,
                dependencies=svc.dependencies,
            )
