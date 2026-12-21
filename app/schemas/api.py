"""REST API request and response models (the public contract of ``/api/v1``)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.enums import (
    ActionType,
    ActorType,
    ApprovalDecision,
    DetectionSource,
    Environment,
    ExecutionStatus,
    IncidentCategory,
    IncidentStatus,
    PlanStatus,
    Priority,
    RiskLevel,
    Role,
    Severity,
)
from app.schemas.approval import ApprovalRequest


class ApiModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](ApiModel):
    items: list[T]
    total: int
    limit: int
    offset: int


# --- auth --------------------------------------------------------------------------------------


class TokenResponse(ApiModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - OAuth2 token type, not a secret
    expires_at: datetime
    username: str
    roles: list[Role]


class MeResponse(ApiModel):
    subject: str
    kind: ActorType
    actor_id: str
    roles: list[Role]


# --- incidents ---------------------------------------------------------------------------------


class IncidentTimings(ApiModel):
    """Seconds. ``None`` while the milestone has not happened (or its start is unknown)."""

    time_to_detect: float | None
    time_to_acknowledge: float | None
    time_to_resolve: float | None


class IncidentSummary(ApiModel):
    id: uuid.UUID
    title: str
    service: str
    environment: Environment
    severity: Severity
    priority: Priority
    category: IncidentCategory
    status: IncidentStatus
    detection_source: DetectionSource
    started_at: datetime | None
    detected_at: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    closed_at: datetime | None
    updated_at: datetime
    #: Where the newest recovery plan stands; ``None`` while no plan has been proposed.
    approval_status: PlanStatus | None


class IncidentDetail(IncidentSummary):
    description: str
    business_impact: str
    escalation_reason: str | None
    resolution_summary: str | None
    timings: IncidentTimings


class TimelineEntry(ApiModel):
    occurred_at: datetime
    event_type: str
    source: str
    summary: str
    payload: dict[str, Any]


class FindingView(ApiModel):
    finding_type: str
    agent: str
    attempt: int
    confidence: float | None
    evidence_ids: list[str]
    payload: dict[str, Any]
    created_at: datetime


class InvestigationView(ApiModel):
    """Latest log analysis, diagnosis and verification, plus every earlier attempt."""

    log_analysis: dict[str, Any] | None
    diagnosis: dict[str, Any] | None
    verification: dict[str, Any] | None
    history: list[FindingView]


class DecisionView(ApiModel):
    approval_id: uuid.UUID = Field(validation_alias="id")
    plan_version: int
    plan_hash: str
    decision: ApprovalDecision
    approver_id: str
    approver_role: Role
    comment: str | None
    decided_at: datetime
    expires_at: datetime
    consumed_at: datetime | None


class PlanView(ApiModel):
    plan_id: uuid.UUID
    version: int
    plan_hash: str
    status: PlanStatus
    summary: str
    overall_risk: RiskLevel
    created_by: str
    created_at: datetime
    plan: dict[str, Any]
    decision: DecisionView | None
    #: True only for the newest version while it waits for a decision.
    awaiting_decision: bool


class RecoveryPlanResponse(ApiModel):
    incident_status: IncidentStatus
    current: PlanView | None
    previous_versions: list[PlanView]


class ExecutionView(ApiModel):
    id: uuid.UUID
    action_id: str
    action_type: ActionType
    target_service: str
    status: ExecutionStatus
    attempts: int
    is_rollback: bool
    simulated: bool
    started_at: datetime | None
    finished_at: datetime | None
    output: dict[str, Any]
    error: str | None
    approval_id: uuid.UUID
    plan_hash: str


class ExecutionResponse(ApiModel):
    incident_status: IncidentStatus
    executions: list[ExecutionView]
    verification: dict[str, Any] | None


class PostmortemView(ApiModel):
    incident_id: uuid.UUID
    generated_by: str
    model_name: str | None
    created_at: datetime
    updated_at: datetime
    content: dict[str, Any]
    markdown: str


class AuditEntry(ApiModel):
    seq: int
    occurred_at: datetime
    actor_type: ActorType
    actor: str
    action: str
    details: dict[str, Any]
    hash: str


# --- writes ------------------------------------------------------------------------------------


class AcceptedAlert(ApiModel):
    #: The workflow's ID. It becomes the incident's ID, unless the alert is merged into an
    #: incident that is already open (then the open incident's timeline records the merge).
    incident_ref: uuid.UUID
    alert_name: str
    service: str


class EventsAccepted(ApiModel):
    accepted: list[AcceptedAlert]
    ignored_resolved: int


class DecisionWithComment(ApprovalRequest):
    """Rejections and change requests must say why."""

    comment: str = Field(min_length=1, max_length=2000)


class ManualClose(ApiModel):
    """A human closes an incident that automation handed over (escalated) or resolved."""

    comment: str = Field(min_length=1, max_length=2000)


class IncidentClosed(ApiModel):
    incident_id: uuid.UUID
    status: IncidentStatus
    closed_by: str
    closed_at: datetime


class DecisionResponse(ApiModel):
    decision: DecisionView
    #: "resume_queued": the workflow continues in the worker. "resume_deferred": the queue was
    #: unavailable; the decision is recorded and the worker's reconciler will apply it.
    workflow: Literal["resume_queued", "resume_deferred"]


class ScenarioTriggered(ApiModel):
    #: fixture mode: the ID the incident will have. live mode: None (the incident is created
    #: when the real alert arrives from Alertmanager).
    incident_ref: uuid.UUID | None
    scenario: str
    mode: Literal["fixture", "live"] = "fixture"
    note: str = ""


class SummaryMetrics(ApiModel):
    total_incidents: int
    open_incidents: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    mean_time_to_detect: float | None
    mean_time_to_acknowledge: float | None
    mean_time_to_resolve: float | None
    #: Share of incidents where remediation ran that then verified as recovered.
    recovery_success_rate: float | None
    approvals: dict[str, int]
