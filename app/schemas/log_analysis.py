"""Output of the Log Analysis Agent."""

from __future__ import annotations

from uuid import UUID

from pydantic import Field, model_validator

from app.schemas.base import EvidenceId, SentinelModel, ShortText, UtcDatetime
from app.schemas.evidence import HistoricalIncidentMatch, LogEntry, TraceSpan


class ErrorPattern(SentinelModel):
    pattern: ShortText
    occurrences: int = Field(ge=1)
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=50)


class MetricAnomaly(SentinelModel):
    metric: ShortText
    baseline: float
    observed: float
    started_at: UtcDatetime
    description: ShortText
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=20)


class TimelineCorrelation(SentinelModel):
    timestamp: UtcDatetime
    description: ShortText
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=20)


class LogAnalysis(SentinelModel):
    """Evidence summary handed to the Diagnosis Agent.

    ``evidence_index`` lists every evidence ID that was actually retrieved. All IDs cited anywhere
    else in this object must appear in it. That keeps findings tied to real data.
    """

    incident_id: UUID
    evidence_index: list[EvidenceId] = Field(default_factory=list, max_length=2000)
    relevant_logs: list[LogEntry] = Field(default_factory=list, max_length=200)
    error_patterns: list[ErrorPattern] = Field(default_factory=list, max_length=50)
    timeline: list[TimelineCorrelation] = Field(default_factory=list, max_length=100)
    affected_components: list[str] = Field(default_factory=list, max_length=50)
    metric_anomalies: list[MetricAnomaly] = Field(default_factory=list, max_length=50)
    relevant_traces: list[TraceSpan] = Field(default_factory=list, max_length=100)
    historical_matches: list[HistoricalIncidentMatch] = Field(default_factory=list, max_length=10)
    deployment_evidence_ids: list[EvidenceId] = Field(default_factory=list, max_length=20)
    missing_information: list[str] = Field(default_factory=list, max_length=20)

    def cited_evidence_ids(self) -> set[str]:
        cited: set[str] = set(self.deployment_evidence_ids)
        cited.update(log.evidence_id for log in self.relevant_logs)
        cited.update(span.evidence_id for span in self.relevant_traces)
        cited.update(match.evidence_id for match in self.historical_matches)
        for group in (self.error_patterns, self.metric_anomalies, self.timeline):
            for item in group:
                cited.update(item.evidence_ids)
        return cited

    @model_validator(mode="after")
    def _citations_are_grounded(self) -> LogAnalysis:
        unknown = self.cited_evidence_ids() - set(self.evidence_index)
        if unknown:
            raise ValueError(f"cited evidence was never retrieved: {sorted(unknown)}")
        return self
