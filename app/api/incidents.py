"""Incident endpoints: alert ingestion, investigation views, and the human approval gate.

Reads come straight from PostgreSQL (the business records the workflow keeps in step with its
checkpoints). Writes either enqueue workflow work (alerts) or record a human decision and then
enqueue the resume; the API process never runs agents or remediation itself (in ``arq`` mode).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Body, Path, Query, status
from fastapi.responses import PlainTextResponse
from pydantic import ValidationError

from app.agents.incident_detection import IncidentDetectionAgent, InvalidAlertError
from app.api.deps import Approver, Ingester, Reader, Responder, Services
from app.api.errors import ConflictError, ForbiddenError, ResourceNotFoundError
from app.core.enums import ActorType, ApprovalDecision, IncidentStatus, PlanStatus, Severity
from app.models import Incident
from app.repositories import (
    ApprovalRepository,
    AuditRepository,
    IncidentRepository,
    PostmortemRepository,
)
from app.repositories.queries import IncidentFilter, IncidentQueries
from app.schemas.alerts import AlertEvent, AlertmanagerWebhook
from app.schemas.api import (
    AcceptedAlert,
    AuditEntry,
    DecisionResponse,
    DecisionView,
    DecisionWithComment,
    EventsAccepted,
    ExecutionResponse,
    ExecutionView,
    FindingView,
    IncidentClosed,
    IncidentDetail,
    IncidentSummary,
    IncidentTimings,
    InvestigationView,
    ManualClose,
    Page,
    PlanView,
    PostmortemView,
    RecoveryPlanResponse,
    SummaryMetrics,
    TimelineEntry,
)
from app.schemas.approval import ApprovalRequest
from app.schemas.audit import AuditEvent
from app.security.principal import Principal
from app.services.dispatch import DispatchError

router = APIRouter(prefix="/incidents", tags=["incidents"])

IncidentId = Annotated[uuid.UUID, Path(description="Incident ID")]


# --- helpers -----------------------------------------------------------------------------------


def _secs(later: datetime | None, earlier: datetime | None) -> float | None:
    return round((later - earlier).total_seconds(), 1) if later and earlier else None


def _summary(incident: Incident, service: str, approval: PlanStatus | None) -> IncidentSummary:
    return IncidentSummary(
        id=incident.id,
        title=incident.title,
        service=service,
        environment=incident.environment,
        severity=incident.severity,
        priority=incident.priority,
        category=incident.category,
        status=incident.status,
        detection_source=incident.detection_source,
        started_at=incident.started_at,
        detected_at=incident.detected_at,
        acknowledged_at=incident.acknowledged_at,
        resolved_at=incident.resolved_at,
        closed_at=incident.closed_at,
        updated_at=incident.updated_at,
        approval_status=approval,
    )


async def _require(services: Services, incident_id: uuid.UUID) -> tuple[Incident, str]:
    async with services.sessions() as session:
        found = await IncidentQueries(session).get(incident_id)
    if found is None:
        raise ResourceNotFoundError(f"incident {incident_id} not found")
    return found


def split_alerts(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Validate an inbound payload and split it into one payload per firing alert.

    Each firing alert in an Alertmanager group gets its own workflow; correlated alerts merge
    again at detection (same service, environment and category). Resolved alerts are counted and
    ignored: recovery is verified from telemetry, never taken from an alert's say-so.
    """
    try:
        if "alerts" in payload:
            AlertmanagerWebhook.model_validate(payload)
            raw_alerts = payload["alerts"]
            firing = [a for a in raw_alerts if a.get("status") == "firing"]
            parts = [{**payload, "status": "firing", "alerts": [a]} for a in firing]
            ignored = len(raw_alerts) - len(firing)
        else:
            event = AlertEvent.model_validate(payload)
            parts, ignored = ([payload], 0) if event.status == "firing" else ([], 1)
    except ValidationError as exc:
        raise InvalidAlertError(
            f"payload is neither an Alertmanager webhook nor a generic alert event "
            f"({exc.error_count()} validation errors)"
        ) from exc
    for part in parts:
        IncidentDetectionAgent.normalize(part)  # raises InvalidAlertError for unusable alerts
    return parts, ignored


# --- ingestion ---------------------------------------------------------------------------------


@router.post("/events", status_code=status.HTTP_202_ACCEPTED, response_model=EventsAccepted)
async def ingest_events(
    services: Services,
    principal: Ingester,
    payload: Annotated[dict[str, Any], Body(description="Alertmanager webhook or AlertEvent")],
) -> EventsAccepted:
    """Receive monitoring alerts and start incident processing (asynchronously)."""
    parts, ignored = split_alerts(payload)
    accepted: list[AcceptedAlert] = []
    for part in parts:
        alert = IncidentDetectionAgent.normalize(part)
        ref = uuid.uuid4()
        await services.dispatcher.start_alert(ref, part)
        accepted.append(
            AcceptedAlert(incident_ref=ref, alert_name=alert.alert_name, service=alert.service)
        )
    return EventsAccepted(accepted=accepted, ignored_resolved=ignored)


# --- reads -------------------------------------------------------------------------------------


@router.get("", response_model=Page[IncidentSummary])
async def list_incidents(
    services: Services,
    _: Reader,
    status_: Annotated[list[IncidentStatus] | None, Query(alias="status")] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    service: Annotated[str | None, Query(max_length=100)] = None,
    open_only: bool = False,
    limit: Annotated[int, Query(ge=1)] = 25,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> Page[IncidentSummary]:
    limit = min(limit, services.settings.page_size_max)
    flt = IncidentFilter(status_ or (), severity or (), service, open_only)
    async with services.sessions() as session:
        rows, total = await IncidentQueries(session).search(flt, limit=limit, offset=offset)
        approvals = await IncidentQueries(session).approval_statuses([i.id for i, _ in rows])
    items = [_summary(i, s, approvals.get(i.id)) for i, s in rows]
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/metrics/summary", response_model=SummaryMetrics)
async def summary_metrics(services: Services, _: Reader) -> SummaryMetrics:
    """Overview numbers for the dashboard: counts, MTTD / MTTA / MTTR, recovery success rate."""
    async with services.sessions() as session:
        return SummaryMetrics.model_validate(await IncidentQueries(session).summary())


@router.get("/{incident_id}", response_model=IncidentDetail)
async def get_incident(services: Services, _: Reader, incident_id: IncidentId) -> IncidentDetail:
    incident, service = await _require(services, incident_id)
    async with services.sessions() as session:
        approvals = await IncidentQueries(session).approval_statuses([incident_id])
    start = incident.started_at or incident.detected_at
    return IncidentDetail(
        **_summary(incident, service, approvals.get(incident_id)).model_dump(),
        description=incident.description,
        business_impact=incident.business_impact,
        escalation_reason=incident.escalation_reason,
        resolution_summary=incident.resolution_summary,
        timings=IncidentTimings(
            time_to_detect=_secs(incident.detected_at, incident.started_at),
            time_to_acknowledge=_secs(incident.acknowledged_at, incident.detected_at),
            time_to_resolve=_secs(incident.resolved_at, start),
        ),
    )


@router.get("/{incident_id}/timeline", response_model=list[TimelineEntry])
async def timeline(services: Services, _: Reader, incident_id: IncidentId) -> list[TimelineEntry]:
    await _require(services, incident_id)
    async with services.sessions() as session:
        events = await IncidentRepository(session).events(incident_id)
    return [TimelineEntry.model_validate(e) for e in events]


@router.get("/{incident_id}/investigation", response_model=InvestigationView)
async def investigation(
    services: Services, _: Reader, incident_id: IncidentId
) -> InvestigationView:
    """Evidence, error patterns, hypotheses and verification checks, newest attempt first."""
    await _require(services, incident_id)
    async with services.sessions() as session:
        findings = await IncidentQueries(session).findings(incident_id)
    latest: dict[str, dict[str, Any]] = {}
    for f in findings:  # ordered oldest -> newest, so the last one wins
        latest[f.finding_type] = f.payload
    return InvestigationView(
        log_analysis=latest.get("log_analysis"),
        diagnosis=latest.get("diagnosis"),
        verification=latest.get("verification"),
        history=[FindingView.model_validate(f) for f in findings],
    )


@router.get("/{incident_id}/recovery-plan", response_model=RecoveryPlanResponse)
async def recovery_plan(
    services: Services, _: Reader, incident_id: IncidentId
) -> RecoveryPlanResponse:
    """The proposed plan (with the hash to approve against) and every earlier version."""
    incident, _service = await _require(services, incident_id)
    async with services.sessions() as session:
        rows = await IncidentQueries(session).plans(incident_id)
    views = [
        PlanView(
            plan_id=plan.id,
            version=plan.version,
            plan_hash=plan.plan_hash,
            status=plan.status,
            summary=plan.summary,
            overall_risk=plan.overall_risk,
            created_by=plan.created_by,
            created_at=plan.created_at,
            plan=plan.plan,
            decision=DecisionView.model_validate(decision) if decision else None,
            awaiting_decision=(
                index == 0
                and plan.status is PlanStatus.AWAITING_APPROVAL
                and incident.status is IncidentStatus.AWAITING_APPROVAL
            ),
        )
        for index, (plan, decision) in enumerate(rows)
    ]
    return RecoveryPlanResponse(
        incident_status=incident.status,
        current=views[0] if views else None,
        previous_versions=views[1:],
    )


@router.get("/{incident_id}/execution", response_model=ExecutionResponse)
async def execution(services: Services, _: Reader, incident_id: IncidentId) -> ExecutionResponse:
    """Every remediation step that ran (including rollbacks) and the recovery verification."""
    incident, _service = await _require(services, incident_id)
    async with services.sessions() as session:
        queries = IncidentQueries(session)
        executions = await queries.executions(incident_id)
        findings = await queries.findings(incident_id)
    verification = next(
        (f.payload for f in reversed(findings) if f.finding_type == "verification"), None
    )
    return ExecutionResponse(
        incident_status=incident.status,
        executions=[ExecutionView.model_validate(e) for e in executions],
        verification=verification,
    )


@router.get(
    "/{incident_id}/postmortem",
    response_model=PostmortemView,
    responses={200: {"content": {"text/markdown": {}}}},
)
async def postmortem(
    services: Services,
    _: Reader,
    incident_id: IncidentId,
    format_: Annotated[str, Query(alias="format", pattern="^(json|markdown)$")] = "json",
) -> PostmortemView | PlainTextResponse:
    await _require(services, incident_id)
    async with services.sessions() as session:
        row = await PostmortemRepository(session).get(incident_id)
    if row is None:
        raise ResourceNotFoundError("no postmortem has been generated for this incident yet")
    if format_ == "markdown":
        return PlainTextResponse(
            row.markdown,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="postmortem-{incident_id}.md"'},
        )
    return PostmortemView.model_validate(row)


@router.get("/{incident_id}/audit", response_model=list[AuditEntry])
async def audit_trail(
    services: Services,
    _: Approver,
    incident_id: IncidentId,
) -> list[AuditEntry]:
    """The hash-chained audit trail for this incident (approvers and admins only)."""
    await _require(services, incident_id)
    async with services.sessions() as session:
        rows = await AuditRepository(session).for_incident(incident_id)
    return [AuditEntry.model_validate(r) for r in rows]


# --- the approval gate -------------------------------------------------------------------------


async def _decide(
    services: Services,
    principal: Principal,
    incident_id: uuid.UUID,
    decision: ApprovalDecision,
    body: ApprovalRequest,
) -> DecisionResponse:
    await _require(services, incident_id)
    # Records the decision only if: human principal, permitted role, incident awaiting approval,
    # and plan_version + plan_hash equal the current plan. Raises otherwise (403 / 409).
    record = await services.approvals.decide(incident_id, principal, decision, body)
    try:
        await services.dispatcher.resume(incident_id, record.approval_id)
        workflow: Literal["resume_queued", "resume_deferred"] = "resume_queued"
    except DispatchError:
        workflow = "resume_deferred"  # the worker's reconciler applies the recorded decision
    async with services.sessions() as session:
        row = await ApprovalRepository(session).get(record.approval_id)
    return DecisionResponse(decision=DecisionView.model_validate(row), workflow=workflow)


@router.post("/{incident_id}/approve", status_code=202, response_model=DecisionResponse)
async def approve(
    services: Services, principal: Approver, incident_id: IncidentId, body: ApprovalRequest
) -> DecisionResponse:
    """Approve the pending plan. ``plan_version`` and ``plan_hash`` must match the current plan."""
    return await _decide(services, principal, incident_id, ApprovalDecision.APPROVED, body)


@router.post("/{incident_id}/reject", status_code=202, response_model=DecisionResponse)
async def reject(
    services: Services, principal: Responder, incident_id: IncidentId, body: DecisionWithComment
) -> DecisionResponse:
    """Reject the pending plan; the incident is closed without remediation."""
    return await _decide(services, principal, incident_id, ApprovalDecision.REJECTED, body)


@router.post("/{incident_id}/close", response_model=IncidentClosed)
async def close_incident(
    services: Services, principal: Responder, incident_id: IncidentId, body: ManualClose
) -> IncidentClosed:
    """Close an escalated or resolved incident after human handling (comment required).

    Escalation hands an incident to people; this is how they finish it. It never runs or
    approves remediation, and it is refused for incidents the workflow is still handling.
    """
    if not principal.is_human:
        raise ForbiddenError("only a human user can close an incident")
    now = services.clock()
    async with services.sessions() as session, session.begin():
        repo = IncidentRepository(session)
        incident = await repo.get(incident_id)
        if incident is None:
            raise ResourceNotFoundError("incident not found")
        if incident.status not in (IncidentStatus.ESCALATED, IncidentStatus.RESOLVED):
            raise ConflictError(
                f"incident is {incident.status}; only escalated or resolved incidents can be "
                "closed manually"
            )
        await repo.transition(
            incident,
            IncidentStatus.CLOSED,
            now,
            actor=principal.actor_id,
            reason=f"closed manually: {body.comment}"[:300],
        )
        await AuditRepository(session).append(
            [
                AuditEvent(
                    occurred_at=now,
                    incident_id=incident_id,
                    actor_type=ActorType.USER,
                    actor=principal.actor_id,
                    action="incident.closed_manually",
                    details={"comment": body.comment},
                )
            ]
        )
    return IncidentClosed(
        incident_id=incident_id,
        status=IncidentStatus.CLOSED,
        closed_by=principal.actor_id,
        closed_at=now,
    )


@router.post("/{incident_id}/request-changes", status_code=202, response_model=DecisionResponse)
async def request_changes(
    services: Services, principal: Responder, incident_id: IncidentId, body: DecisionWithComment
) -> DecisionResponse:
    """Send the plan back with feedback; a new version (new hash) is proposed for approval."""
    return await _decide(services, principal, incident_id, ApprovalDecision.CHANGES_REQUESTED, body)
