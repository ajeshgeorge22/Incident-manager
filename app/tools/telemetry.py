"""Read-only telemetry tools: logs, metrics, traces, deployments and incident history.

Agents depend on the :class:`TelemetryProvider` protocol only. Implementations:

* :class:`SimulatedTelemetryProvider` (this phase) serves a materialized scenario and reflects
  remediation through the simulated environment.
* Loki, Prometheus and Tempo adapters follow in Phase 5.

:class:`RedactingTelemetry` wraps any provider so that secrets and personal data are masked
before evidence enters workflow state, prompts or the database.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Protocol

from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)
from app.security.redaction import redact_text

if TYPE_CHECKING:
    from simulator.environment import SimulatedEnvironment
    from simulator.scenario_loader import ScenarioTelemetry

MAX_LOGS = 500
_STOPWORDS = frozenset(
    {"the", "a", "an", "of", "to", "for", "and", "in", "on", "after", "from", "with", "was", "were"}
)


def _terms(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z][a-z0-9_]{2,}", text.lower()) if w not in _STOPWORDS}


class TelemetryProvider(Protocol):
    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]: ...

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]: ...

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]: ...

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]: ...

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]: ...

    async def current_metric(self, service: str, name: str) -> MetricSample | None: ...


class RedactingTelemetry:
    """Decorator that masks sensitive values in untrusted text fields."""

    def __init__(self, inner: TelemetryProvider) -> None:
        self._inner = inner

    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]:
        entries = await self._inner.logs(services, start, end, min(limit, MAX_LOGS))
        return [e.model_copy(update={"message": redact_text(e.message)}) for e in entries]

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]:
        return await self._inner.metrics(services, start, end)

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]:
        spans = await self._inner.traces(services, start, end)
        return [
            s.model_copy(
                update={"attributes": {k: redact_text(v) for k, v in s.attributes.items()}}
            )
            for s in spans
        ]

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]:
        deploys = await self._inner.deployments(service, start, end)
        return [
            d.model_copy(update={"change_summary": redact_text(d.change_summary)}) for d in deploys
        ]

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]:
        return await self._inner.historical_incidents(query, limit)

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        return await self._inner.current_metric(service, name)


class SimulatedTelemetryProvider:
    """Serves a materialized scenario. SIMULATED: no external systems are queried."""

    def __init__(
        self,
        telemetry: ScenarioTelemetry,
        environment: SimulatedEnvironment,
        clock: Callable[[], datetime],
    ) -> None:
        self._t = telemetry
        self._env = environment
        self._clock = clock

    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]:
        rows = [
            log for log in self._t.logs if log.service in services and start <= log.timestamp <= end
        ]
        return sorted(rows, key=lambda e: e.timestamp)[:limit]

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]:
        result = []
        for series in self._t.metrics:
            if series.labels.get("service") not in services:
                continue
            samples = [s for s in series.samples if start <= s.timestamp <= end]
            if samples:
                result.append(series.model_copy(update={"samples": samples}))
        return result

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]:
        return [s for s in self._t.traces if s.service in services and start <= s.start_time <= end]

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]:
        return [
            d for d in self._t.deployments if d.service == service and start <= d.deployed_at <= end
        ]

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]:
        # Keyword overlap stands in for semantic search; Phase 3 uses pgvector embeddings.
        terms = _terms(query)
        matches = [
            h
            for h in self._t.historical_incidents
            if len(terms & _terms(f"{h.title} {h.root_cause}")) >= 2
        ]
        return sorted(matches, key=lambda h: h.similarity, reverse=True)[:limit]

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        spec = next((m for m in self._t.scenario.metrics if m.name == name), None)
        if spec is None or (spec.service or self._t.scenario.service) != service:
            return None
        # Recovered: back to the pre-incident baseline (first knot). Else: the incident level.
        recovered = self._env.is_fixed(self._t.scenario.service)
        value = spec.knots[0][1] if recovered else spec.knots[-1][1]
        return MetricSample(timestamp=self._clock(), value=value)
