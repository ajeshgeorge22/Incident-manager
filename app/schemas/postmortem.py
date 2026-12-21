"""Postmortem / RCA document produced by the Postmortem Agent.

Following blameless SRE practice, the report separates what was confirmed from what is still a
hypothesis, and records unknowns as unknowns instead of estimating them.
"""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import Field

from app.core.enums import HypothesisStatus, Severity
from app.schemas.base import EvidenceId, LongText, SentinelModel, ShortText, UtcDatetime

UNKNOWN = "Unknown - not established from available evidence"


class TimelineEntry(SentinelModel):
    timestamp: UtcDatetime
    event: ShortText
    source: str = Field(max_length=200, description="Evidence ID, agent name or user ID")


class ActionItem(SentinelModel):
    kind: Literal["corrective", "preventive", "detection", "process"]
    description: ShortText
    priority: Literal["P1", "P2", "P3"]
    owner: str | None = Field(default=None, max_length=200)


class Postmortem(SentinelModel):
    incident_id: UUID
    title: ShortText
    severity: Severity
    affected_services: list[str] = Field(min_length=1, max_length=20)
    executive_summary: LongText
    timeline: list[TimelineEntry] = Field(min_length=1, max_length=200)
    customer_impact: str = Field(default=UNKNOWN, max_length=4000)
    customer_impact_evidence: list[EvidenceId] = Field(default_factory=list, max_length=20)
    detection_method: ShortText
    technical_root_cause: LongText
    root_cause_status: HypothesisStatus
    root_cause_evidence: list[EvidenceId] = Field(default_factory=list, max_length=50)
    unresolved_hypotheses: list[str] = Field(default_factory=list, max_length=10)
    contributing_factors: list[str] = Field(default_factory=list, max_length=20)
    investigation_findings: list[str] = Field(default_factory=list, max_length=30)
    recovery_actions_performed: list[str] = Field(default_factory=list, max_length=30)
    recovery_verification: ShortText
    went_well: list[str] = Field(default_factory=list, max_length=20)
    went_poorly: list[str] = Field(default_factory=list, max_length=20)
    detection_response_improvements: list[str] = Field(default_factory=list, max_length=20)
    action_items: list[ActionItem] = Field(default_factory=list, max_length=30)
    lessons_learned: list[str] = Field(default_factory=list, max_length=20)
    time_to_detect_seconds: float | None = Field(default=None, ge=0)
    time_to_acknowledge_seconds: float | None = Field(default=None, ge=0)
    time_to_resolve_seconds: float | None = Field(default=None, ge=0)
