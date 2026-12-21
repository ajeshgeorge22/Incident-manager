"""Load scenario YAML files and turn them into validated telemetry.

A scenario defines logs, metrics, traces, deployments and historical incidents relative to
``t0`` (the moment the failure becomes user-visible), plus an ``expected`` ground-truth section
used only by tests and evaluation. :func:`materialize` builds the same evidence schemas the
agents consume, with deterministic evidence IDs (``log:sim:<short_id>:<key>``).
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from functools import cache
from itertools import pairwise
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.enums import ActionType, Environment, IncidentCategory, Priority, Severity
from app.schemas.alerts import AlertmanagerAlert, AlertmanagerWebhook
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)

SCENARIO_DIR = Path(__file__).parent / "scenarios"


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AlertSpec(_Spec):
    fires_at: int
    alertname: str
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    observed_value: float | None = None


class LogSpec(_Spec):
    key: str
    at: int
    service: str
    level: Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL"]
    message: str
    logger: str | None = None
    trace_id: str | None = None


class MetricWindow(_Spec):
    start: int
    end: int
    step_seconds: int = Field(gt=0)


class MetricSpec(_Spec):
    name: str
    unit: str = ""
    query: str
    service: str | None = None
    knots: list[tuple[int, float]] = Field(min_length=1)
    noise: float = Field(default=0.0, ge=0, le=0.5)

    @model_validator(mode="after")
    def _knots_sorted(self) -> MetricSpec:
        offsets = [k[0] for k in self.knots]
        if offsets != sorted(offsets):
            raise ValueError(f"metric {self.name}: knots must be sorted by offset")
        return self

    def value_at(self, offset: int) -> float:
        """Linear interpolation between knots; values outside the knots are held constant."""
        knots = self.knots
        if offset <= knots[0][0]:
            return knots[0][1]
        for (x0, y0), (x1, y1) in pairwise(knots):
            if x0 <= offset <= x1:
                return y0 if x1 == x0 else y0 + (y1 - y0) * (offset - x0) / (x1 - x0)
        return knots[-1][1]


class SpanSpec(_Spec):
    span_id: str
    parent: str | None = None
    operation: str
    service: str
    at: int
    duration_ms: float
    status: Literal["OK", "ERROR", "UNSET"] = "UNSET"
    attributes: dict[str, str] = Field(default_factory=dict)


class TraceSpec(_Spec):
    trace_id: str
    spans: list[SpanSpec] = Field(min_length=1)


class DeploymentSpec(_Spec):
    key: str
    at: int
    version: str
    previous_version: str | None = None
    deployed_by: str
    change_summary: str
    config_changes: dict[str, tuple[str, str]] = Field(default_factory=dict)


class HistoricalSpec(_Spec):
    key: str
    title: str
    category: IncidentCategory
    root_cause: str
    resolution: str
    similarity: float = Field(ge=0, le=1)


class VerificationSpec(_Spec):
    metric: str
    below: float


class ExpectedOutcome(_Spec):
    #: What the alert alone shows (the symptom), and the category of the true cause.
    detected_category: IncidentCategory
    category: IncidentCategory
    severity: Severity
    priority: Priority
    root_cause_keywords: list[str] = Field(min_length=1)
    relevant_evidence: list[str] = Field(min_length=1)
    irrelevant_evidence: list[str] = Field(default_factory=list)
    contradicting_evidence: dict[IncidentCategory, list[str]] = Field(default_factory=dict)
    effective_actions: list[list[ActionType]] = Field(min_length=1)
    ineffective_actions: list[ActionType] = Field(default_factory=list)
    verification: list[VerificationSpec] = Field(min_length=1)


class CatalogServiceSpec(_Spec):
    name: str
    tier: int = Field(ge=1, le=3)
    owner_team: str
    dependencies: list[str] = Field(default_factory=list)
    min_replicas: int = Field(default=1, ge=1)
    max_replicas: int = Field(default=4, ge=1)
    allowed_config: dict[str, dict[str, Any]] = Field(default_factory=dict)


class FixCondition(_Spec):
    """The fault clears when every field that is set here holds."""

    min_config: dict[str, float] = Field(default_factory=dict)
    requires_restart: bool = False
    version: str | None = None
    min_replicas: int | None = None
    cache_cleared: bool = False
    flag_disabled: str | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> FixCondition:
        if not self.model_dump(exclude_defaults=True):
            raise ValueError("a fix condition without fields would always hold")
        return self


class SimulationSpec(_Spec):
    service_catalog: list[CatalogServiceSpec] = Field(min_length=1)
    initial_replicas: int = Field(default=2, ge=1)
    fix_conditions: list[FixCondition] = Field(min_length=1)


class Scenario(_Spec):
    id: str
    short_id: str = Field(pattern=r"^[a-z0-9]{2,10}$")
    title: str
    service: str
    environment: Environment
    alert: AlertSpec
    logs: list[LogSpec]
    metric_window: MetricWindow
    metrics: list[MetricSpec]
    traces: list[TraceSpec] = Field(default_factory=list)
    deployments: list[DeploymentSpec] = Field(default_factory=list)
    historical_incidents: list[HistoricalSpec] = Field(default_factory=list)
    simulation: SimulationSpec
    expected: ExpectedOutcome

    # Evidence IDs are derived from keys, so they are stable across runs.
    def log_id(self, key: str) -> str:
        return f"log:sim:{self.short_id}:{key}"

    def metric_id(self, name: str) -> str:
        return f"metric:sim:{self.short_id}:{name}"

    def span_id(self, trace_id: str, span_id: str) -> str:
        return f"trace:sim:{self.short_id}:{trace_id}:{span_id}"

    def deploy_id(self, key: str) -> str:
        return f"deploy:sim:{self.short_id}:{key}"

    def historical_id(self, key: str) -> str:
        return f"incident:sim:{self.short_id}:{key}"


class ScenarioTelemetry(BaseModel):
    """A scenario materialized at a concrete ``t0``."""

    model_config = ConfigDict(frozen=True)

    scenario: Scenario
    t0: datetime
    alert: AlertmanagerWebhook
    logs: list[LogEntry]
    metrics: list[MetricSeries]
    traces: list[TraceSpan]
    deployments: list[DeploymentEvent]
    historical_incidents: list[HistoricalIncidentMatch]

    def evidence_ids(self) -> set[str]:
        ids: set[str] = {log.evidence_id for log in self.logs}
        ids.update(m.evidence_id for m in self.metrics)
        ids.update(s.evidence_id for s in self.traces)
        ids.update(d.evidence_id for d in self.deployments)
        ids.update(h.evidence_id for h in self.historical_incidents)
        return ids

    def metric(self, name: str) -> MetricSeries:
        return next(m for m in self.metrics if m.name == name)


def available_scenarios() -> list[str]:
    return sorted(p.stem for p in SCENARIO_DIR.glob("*.yaml"))


@cache
def load_scenario(name: str) -> Scenario:
    """Parse and validate ``simulator/scenarios/<name>.yaml``."""
    if name not in available_scenarios():  # also prevents path traversal through ``name``
        raise ValueError(f"unknown scenario {name!r}; available: {available_scenarios()}")
    with (SCENARIO_DIR / f"{name}.yaml").open(encoding="utf-8") as fh:
        return Scenario.model_validate(yaml.safe_load(fh))


def materialize(scenario: Scenario, t0: datetime) -> ScenarioTelemetry:
    """Build concrete telemetry for ``scenario`` with the failure starting at ``t0``."""
    if t0.tzinfo is None:
        raise ValueError("t0 must be timezone-aware")

    def ts(offset: float) -> datetime:
        return t0 + timedelta(seconds=offset)

    s = scenario
    logs = [
        LogEntry(
            evidence_id=s.log_id(spec.key),
            timestamp=ts(spec.at),
            service=spec.service,
            level=spec.level,
            message=spec.message,
            logger=spec.logger,
            trace_id=spec.trace_id,
        )
        for spec in s.logs
    ]

    window = s.metric_window
    metrics = []
    for spec in s.metrics:
        rng = random.Random(f"{s.id}:{spec.name}")  # noqa: S311 - deterministic noise, not crypto
        samples = []
        for offset in range(window.start, window.end + 1, window.step_seconds):
            value = spec.value_at(offset)
            if spec.noise:
                value *= 1 + rng.uniform(-spec.noise, spec.noise)
            samples.append(MetricSample(timestamp=ts(offset), value=round(value, 6)))
        metrics.append(
            MetricSeries(
                evidence_id=s.metric_id(spec.name),
                name=spec.name,
                query=spec.query,
                labels={"service": spec.service or s.service, "env": s.environment.value},
                unit=spec.unit,
                samples=samples,
            )
        )

    traces = [
        TraceSpan(
            evidence_id=s.span_id(trace.trace_id, span.span_id),
            trace_id=trace.trace_id,
            span_id=span.span_id,
            parent_span_id=span.parent,
            service=span.service,
            operation=span.operation,
            start_time=ts(span.at),
            duration_ms=span.duration_ms,
            status=span.status,
            attributes=span.attributes,
        )
        for trace in s.traces
        for span in trace.spans
    ]

    deployments = [
        DeploymentEvent(
            evidence_id=s.deploy_id(d.key),
            service=s.service,
            version=d.version,
            previous_version=d.previous_version,
            deployed_at=ts(d.at),
            deployed_by=d.deployed_by,
            change_summary=d.change_summary,
            config_changes=d.config_changes,
        )
        for d in s.deployments
    ]

    historical = [
        HistoricalIncidentMatch(
            evidence_id=s.historical_id(h.key),
            incident_ref=h.key.upper(),
            title=h.title,
            category=h.category,
            root_cause=h.root_cause,
            resolution=h.resolution,
            similarity=h.similarity,
        )
        for h in s.historical_incidents
    ]

    labels = {
        "alertname": s.alert.alertname,
        "service": s.service,
        "env": s.environment.value,
        **s.alert.labels,
    }
    alert = AlertmanagerWebhook(
        group_key=f'{{}}:{{alertname="{s.alert.alertname}"}}',
        status="firing",
        receiver="sentinel-ai",
        alerts=[
            AlertmanagerAlert(
                status="firing",
                labels=labels,
                annotations={
                    **s.alert.annotations,
                    **(
                        {"value": str(s.alert.observed_value)}
                        if s.alert.observed_value is not None
                        else {}
                    ),
                },
                starts_at=ts(s.alert.fires_at),
            )
        ],
    )

    return ScenarioTelemetry(
        scenario=s,
        t0=t0,
        alert=alert,
        logs=logs,
        metrics=metrics,
        traces=traces,
        deployments=deployments,
        historical_incidents=historical,
    )
