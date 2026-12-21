"""Incident record produced by the Incident Detection Agent."""

from __future__ import annotations

from uuid import UUID, uuid4

from pydantic import Field

from app.core.enums import (
    DetectionSource,
    Environment,
    IncidentCategory,
    IncidentStatus,
    Priority,
    Severity,
)
from app.schemas.base import EvidenceId, LongText, SentinelModel, ShortText, UtcDatetime, utcnow


class Incident(SentinelModel):
    """A validated incident record."""

    incident_id: UUID = Field(default_factory=uuid4)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    detected_at: UtcDatetime = Field(default_factory=utcnow)
    title: ShortText
    affected_service: str = Field(min_length=1, max_length=100)
    environment: Environment
    severity: Severity
    priority: Priority
    category: IncidentCategory
    description: LongText
    initial_evidence: list[EvidenceId] = Field(default_factory=list, max_length=50)
    business_impact: str = Field(
        max_length=2000,
        description="Impact as observed. Use 'Unknown' rather than estimating without evidence.",
    )
    detection_source: DetectionSource
    status: IncidentStatus = IncidentStatus.DETECTED
