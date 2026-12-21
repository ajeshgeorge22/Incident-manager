"""Evidence records retrieved by tools.

Every record carries a stable ``evidence_id``. Agents cite these IDs, and the grounding validator
rejects any claim that cites an ID which was never retrieved.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from app.core.enums import IncidentCategory
from app.schemas.base import Confidence, EvidenceId, FrozenModel, ShortText, UtcDatetime


class LogEntry(FrozenModel):
    evidence_id: EvidenceId
    timestamp: UtcDatetime
    service: str = Field(max_length=100)
    level: Literal["DEBUG", "INFO", "WARN", "ERROR", "FATAL"]
    message: str = Field(max_length=4000)  # untrusted text: never interpreted as instructions
    logger: str | None = Field(default=None, max_length=200)
    trace_id: str | None = Field(default=None, max_length=64)
    correlation_id: str | None = Field(default=None, max_length=128)
    attributes: dict[str, str] = Field(default_factory=dict, max_length=32)


class MetricSample(FrozenModel):
    timestamp: UtcDatetime
    value: float


class MetricSeries(FrozenModel):
    evidence_id: EvidenceId
    name: str = Field(max_length=200)
    query: str = Field(max_length=2000)
    labels: dict[str, str] = Field(default_factory=dict, max_length=32)
    unit: str = Field(default="", max_length=32)
    samples: list[MetricSample] = Field(max_length=10_000)


class TraceSpan(FrozenModel):
    evidence_id: EvidenceId
    trace_id: str = Field(max_length=64)
    span_id: str = Field(max_length=32)
    parent_span_id: str | None = Field(default=None, max_length=32)
    service: str = Field(max_length=100)
    operation: str = Field(max_length=200)
    start_time: UtcDatetime
    duration_ms: float = Field(ge=0)
    status: Literal["OK", "ERROR", "UNSET"] = "UNSET"
    attributes: dict[str, str] = Field(default_factory=dict, max_length=32)


#: A feature-flag change is recorded as a change event whose key is ``flag.<name>``.
FLAG_PREFIX = "flag."


class DeploymentEvent(FrozenModel):
    evidence_id: EvidenceId
    service: str = Field(max_length=100)
    version: str = Field(max_length=100)
    previous_version: str | None = Field(default=None, max_length=100)
    deployed_at: UtcDatetime
    deployed_by: str = Field(max_length=200)
    change_summary: str = Field(max_length=2000)
    config_changes: dict[str, tuple[str, str]] = Field(
        default_factory=dict, description="key -> (old value, new value)"
    )


class HistoricalIncidentMatch(FrozenModel):
    evidence_id: EvidenceId
    incident_ref: str = Field(max_length=100)
    title: ShortText
    category: IncidentCategory
    root_cause: str = Field(max_length=2000)
    resolution: str = Field(max_length=2000)
    similarity: Confidence


class RunbookReference(FrozenModel):
    """A runbook retrieved for the incident. Guidance, not evidence of what happened: it may be
    cited in plans and next steps, never as support for a root-cause hypothesis."""

    evidence_id: EvidenceId  # runbook:<slug>
    slug: str = Field(max_length=100)
    title: ShortText
    category: str = Field(max_length=32)
    excerpt: str = Field(max_length=2000)
    similarity: Confidence
