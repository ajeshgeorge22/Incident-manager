"""LangGraph nodes: thin adapters between workflow state, agents and persistence.

Rules every node follows:

* Business logic lives in agents and services; a node maps state to inputs and outputs to state.
* Database writes are idempotent, because a node re-runs after a crash, and ``human_approval``
  re-runs from its start on resume. ``human_approval`` writes nothing before ``interrupt()``.
* Every node runs inside :func:`guarded`. Unexpected errors become a ``failure`` entry, which
  routes to ``handle_failure`` and then escalation. LangGraph's interrupt signal is re-raised.
"""

from __future__ import annotations

import asyncio
import functools
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, TypeVar

import structlog
from langgraph.errors import GraphBubbleUp
from langgraph.types import interrupt
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agents.diagnosis import DiagnosisAgent
from app.agents.incident_detection import IncidentDetectionAgent
from app.agents.log_analysis import EvidenceBundle, LogAnalysisAgent
from app.agents.postmortem import IncidentFacts, PostmortemAgent, TimelineEvent, render_markdown
from app.agents.reasoning import DiagnosisReasoner, LLMCallRecord, PlanSelector, PostmortemWriter
from app.agents.recovery_executor import RecoveryExecutionAgent
from app.agents.recovery_planner import PlanningError, RecoveryPlannerAgent
from app.agents.verification import VerificationAgent
from app.config import Settings
from app.core.enums import ActorType, ApprovalDecision, Environment, IncidentStatus
from app.core.state_machine import can_transition
from app.graph.state import IncidentState, JsonDict
from app.knowledge.base import KnowledgeBase, symptom_signature
from app.llm.base import LLMProvider
from app.observability.metrics import METRICS
from app.observability.tracing import ObservationType, mark_error, span
from app.policy.impact import estimate_impact_start, measured_impact
from app.repositories import (
    ApprovalRepository,
    AuditRepository,
    FindingRepository,
    IncidentRepository,
    PlanRepository,
    PostmortemRepository,
    ServiceRepository,
)
from app.schemas.audit import AuditEvent
from app.schemas.diagnosis import Diagnosis
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSeries,
    RunbookReference,
    TraceSpan,
)
from app.schemas.execution import ActionExecutionResult, VerificationResult
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis
from app.schemas.recovery import RecoveryPlan, compute_plan_hash
from app.services.approvals import ApprovalError, ApprovalVerifier, stored_plan
from app.tools.remediation_tools import RemediationRegistry
from app.tools.telemetry import TelemetryProvider

log = structlog.get_logger(__name__)

_DECISION_STATUS = {
    ApprovalDecision.APPROVED: "approved",
    ApprovalDecision.REJECTED: "rejected",
    ApprovalDecision.CHANGES_REQUESTED: "changes_requested",
}


@dataclass
class WorkflowDeps:
    settings: Settings
    session_factory: async_sessionmaker[AsyncSession]
    telemetry: TelemetryProvider
    registry: RemediationRegistry
    verifier: ApprovalVerifier
    clock: Callable[[], datetime]
    llm: LLMProvider | None = None
    knowledge: KnowledgeBase | None = None
    sleep: Callable[[float], Awaitable[None]] = field(default=asyncio.sleep)


def _json(model: Any) -> JsonDict:
    return model.model_dump(mode="json")  # type: ignore[no-any-return]


def _audit(
    incident_id: uuid.UUID | None, actor: str, action: str, at: datetime, **details: Any
) -> AuditEvent:
    kind = ActorType.AGENT if actor.startswith("agent:") else ActorType.SYSTEM
    return AuditEvent(
        occurred_at=at,
        incident_id=incident_id,
        actor_type=kind,
        actor=actor,
        action=action,
        details=details,
    )


def _llm_audit(incident_id: uuid.UUID, record: LLMCallRecord, at: datetime) -> AuditEvent:
    return _audit(
        incident_id,
        f"agent:{record.agent}",
        "llm.consulted",
        at,
        provider=record.provider,
        model=record.model,
        outcome=record.outcome,
        reason=record.reason,
        input_tokens=record.input_tokens,
        output_tokens=record.output_tokens,
        cost_usd=record.cost_usd,
    )


def _runbooks(state: IncidentState) -> list[RunbookReference]:
    return [RunbookReference.model_validate(r) for r in state.get("runbooks", [])]


F = TypeVar("F", bound=Callable[..., Awaitable[dict[str, Any]]])

_AGENT_NODES = frozenset(
    {
        "detect",
        "analyze_logs",
        "diagnose",
        "plan_recovery",
        "execute_recovery",
        "verify_recovery",
        "postmortem",
    }
)


def guarded(node: str) -> Callable[[F], F]:
    """Fail closed: convert unexpected exceptions into a routed failure, never a silent pass."""

    observation: ObservationType = "agent" if node in _AGENT_NODES else "span"

    def decorator(fn: F) -> F:
        @functools.wraps(fn)
        async def wrapper(self: WorkflowNodes, state: IncidentState) -> dict[str, Any]:
            started = time.perf_counter()
            with span(
                f"node.{node}",
                observation,
                **{"workflow.node": node, "incident.id": state.get("incident_id")},
            ) as current:
                try:
                    return await fn(self, state)
                except GraphBubbleUp:
                    # interrupt() and other control-flow signals must reach LangGraph
                    current.set_attribute("workflow.interrupted", True)
                    raise
                except Exception as exc:
                    mark_error(current, type(exc).__name__)
                    return _node_failure(self.d, node, state, exc)
                finally:
                    METRICS.node_duration.labels(node=node).observe(time.perf_counter() - started)

        return wrapper  # type: ignore[return-value]

    return decorator


def _node_failure(
    deps: WorkflowDeps, node: str, state: IncidentState, exc: Exception
) -> dict[str, Any]:
    """Turn an unexpected node error into a routed failure (handle_failure, then escalation)."""
    METRICS.node_failures.labels(node=node).inc()
    log.exception("workflow_node_failed", node=node, incident_id=state.get("incident_id"))
    message = f"{type(exc).__name__}: {exc}"[:1000]
    event = _audit(
        _incident_uuid(state),
        "system:workflow",
        "workflow.node_failed",
        deps.clock(),
        node=node,
        error=type(exc).__name__,
    )
    return {
        "failure": {"node": node, "error": type(exc).__name__, "message": message},
        "error_messages": [f"{node}: {message}"],
        "audit_events": [_json(event)],
    }


def _incident_uuid(state: IncidentState) -> uuid.UUID | None:
    value = state.get("incident_id")
    return uuid.UUID(value) if value else None


def _bundle(state: IncidentState) -> EvidenceBundle:
    return EvidenceBundle(
        logs=[LogEntry.model_validate(x) for x in state.get("retrieved_logs", [])],
        metrics=[MetricSeries.model_validate(x) for x in state.get("retrieved_metrics", [])],
        traces=[TraceSpan.model_validate(x) for x in state.get("retrieved_traces", [])],
        deployments=[DeploymentEvent.model_validate(x) for x in state.get("deployments", [])],
        historical=[
            HistoricalIncidentMatch.model_validate(x) for x in state.get("historical_incidents", [])
        ],
    )


class WorkflowNodes:
    def __init__(self, deps: WorkflowDeps) -> None:
        self.d = deps
        self.detector = IncidentDetectionAgent()
        self.analyst = LogAnalysisAgent(deps.telemetry)
        self.diagnostician = DiagnosisAgent()
        self.planner = RecoveryPlannerAgent(deps.registry)
        self.executor = RecoveryExecutionAgent(
            deps.registry, deps.verifier, deps.session_factory, deps.clock
        )
        self.verifier_agent = VerificationAgent(
            deps.telemetry,
            deps.clock,
            attempts=deps.settings.verification_attempts,
            interval_seconds=deps.settings.verification_interval_seconds,
            sleep=deps.sleep,
        )
        self.writer = PostmortemAgent()
        from app.llm.fake import FakeLLM

        llm = deps.llm or FakeLLM()
        self.reasoner = DiagnosisReasoner(llm)
        self.selector = PlanSelector(llm)
        self.narrator = PostmortemWriter(llm)

    @asynccontextmanager
    async def _tx(self) -> AsyncIterator[AsyncSession]:
        async with self.d.session_factory() as session, session.begin():
            yield session

    async def _record(
        self,
        session: AsyncSession,
        incident_id: uuid.UUID,
        events: list[AuditEvent],
        *,
        event_type: str | None = None,
        summary: str = "",
        payload: dict[str, Any] | None = None,
        source: str = "system:workflow",
    ) -> list[JsonDict]:
        if event_type:
            await IncidentRepository(session).add_event(
                incident_id, event_type, source, summary, payload or {}, self.d.clock()
            )
        await AuditRepository(session).append(events)
        return [_json(e) for e in events]

    async def _move(
        self,
        session: AsyncSession,
        incident_id: uuid.UUID,
        target: IncidentStatus,
        actor: str,
        reason: str | None = None,
    ) -> None:
        repo = IncidentRepository(session)
        incident = await repo.get_required(incident_id)
        await repo.transition(incident, target, self.d.clock(), actor=actor, reason=reason)

    async def _record_impact_start(
        self,
        session: AsyncSession,
        incident_id: uuid.UUID,
        analysis: LogAnalysis,
        actor: str,
        at: datetime,
    ) -> None:
        """Move ``started_at`` earlier when evidence shows impact began before the alert fired.

        Only ever earlier, never later, and always with the evidence that justifies it, so
        time-to-detect and time-to-resolve measure from when users were first affected.
        """
        estimate = estimate_impact_start(analysis)
        repo = IncidentRepository(session)
        incident = await repo.get_required(incident_id)
        if estimate is None or (incident.started_at and estimate.at >= incident.started_at):
            return
        previous = incident.started_at
        incident.started_at = estimate.at
        await repo.add_event(
            incident_id,
            "impact_start_estimated",
            actor,
            f"Impact began at {estimate.at.isoformat()} ({estimate.basis}), before the alert fired",
            {
                "impact_started_at": estimate.at.isoformat(),
                "alert_started_at": previous.isoformat() if previous else None,
                "basis": estimate.basis,
                "evidence_ids": list(estimate.evidence_ids),
            },
            at,
        )

    # --- 1. detection ------------------------------------------------------------------------

    @guarded("detect")
    async def detect(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        payload = state["event_payload"]
        now = self.d.clock()
        actor = f"agent:{self.detector.name}"
        alert = self.detector.normalize(payload)

        async with self._tx() as session:
            services = ServiceRepository(session)
            if await services.get(alert.service, alert.environment) is None:
                # Unknown service: register with the most restrictive remediation limits.
                await services.upsert(
                    name=alert.service,
                    environment=alert.environment,
                    tier=2,
                    owner_team="unassigned",
                    description="auto-registered from alert",
                    min_replicas=1,
                    max_replicas=1,
                    allowed_config={},
                    dependencies=[],
                )
            policy = await services.policy(alert.service, alert.environment)
            result = self.detector.run(
                payload, incident_id=incident_id, service_tier=policy.tier, detected_at=now
            )
            incident = result.incident
            repo = IncidentRepository(session)

            if await repo.get(incident_id) is None:
                duplicate = await repo.find_open_by_fingerprint(incident.fingerprint)
                if duplicate is None:
                    try:
                        async with session.begin_nested():
                            await self._create_incident(
                                session, incident, alert.started_at, result.alert.alert_name
                            )
                    except IntegrityError:
                        duplicate = await repo.find_open_by_fingerprint(incident.fingerprint)
                if duplicate is not None:
                    await repo.add_event(
                        duplicate.id,
                        "alert_deduplicated",
                        actor,
                        f"Duplicate alert {alert.alert_name} merged into this incident",
                        # workflow_ref: the ID the API returned for the merged alert.
                        {"alert": alert.model_dump(mode="json"), "workflow_ref": str(incident_id)},
                        now,
                    )
                    return {
                        "workflow_status": "deduplicated",
                        "incident_details": {"duplicate_of": str(duplicate.id)},
                    }

            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        actor,
                        "incident.detected",
                        now,
                        severity=incident.severity.value,
                        category=incident.category.value,
                        fingerprint=incident.fingerprint,
                    )
                ],
            )

        METRICS.incidents_detected.labels(
            severity=incident.severity.value, category=incident.category.value
        ).inc()
        return {
            "incident_details": _json(incident),
            "incident_severity": incident.severity.value,
            "incident_category": incident.category.value,
            "detected_category": incident.category.value,
            "affected_services": [incident.affected_service, *policy.dependencies],
            "alert_name": alert.alert_name,
            "alert_started_at": alert.started_at.isoformat(),
            "workflow_status": "informational" if result.informational else "detected",
            "retry_count": 0,
            "replan_count": 0,
            "invalid_resume_count": 0,
            "approval_status": "none",
            "audit_events": audit,
        }

    async def _create_incident(
        self, session: AsyncSession, incident: Incident, started_at: datetime, alert_name: str
    ) -> None:
        service = await ServiceRepository(session).get(
            incident.affected_service, incident.environment
        )
        assert service is not None
        repo = IncidentRepository(session)
        await repo.create(
            id=incident.incident_id,
            fingerprint=incident.fingerprint,
            title=incident.title,
            description=incident.description,
            service_id=service.id,
            environment=incident.environment,
            severity=incident.severity,
            priority=incident.priority,
            category=incident.category,
            status=IncidentStatus.DETECTED,
            detection_source=incident.detection_source,
            business_impact=incident.business_impact,
            started_at=started_at,
            detected_at=incident.detected_at,
            workflow_thread_id=str(incident.incident_id),
        )
        await repo.add_event(
            incident.incident_id,
            "incident_detected",
            f"agent:{self.detector.name}",
            f"{incident.severity.value} {incident.category.value} incident opened "
            f"from alert {alert_name}",
            {"severity": incident.severity.value, "category": incident.category.value},
            incident.detected_at,
        )

    # --- 2. log analysis ---------------------------------------------------------------------

    @guarded("analyze_logs")
    async def analyze_logs(self, state: IncidentState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident_details"])
        attempt = state.get("retry_count", 0) + 1
        lookback = timedelta(
            minutes=self.d.settings.investigation_lookback_minutes * 2 ** (attempt - 1)
        )
        alert_start = datetime.fromisoformat(state["alert_started_at"])
        start, end = alert_start - lookback, self.d.clock()
        services = state.get("affected_services") or [incident.affected_service]

        bundle = await self.analyst.collect(
            service=incident.affected_service,
            dependencies=services[1:],
            start=start,
            end=end,
            query=incident.title,
        )
        runbooks: list[RunbookReference] = []
        if self.d.knowledge is not None:
            query = symptom_signature(
                incident.title,
                state.get("detected_category", incident.category.value),
                (e.message for e in bundle.logs if e.level in ("WARN", "ERROR", "FATAL")),
            )
            past = await self.d.knowledge.similar_incidents(query, exclude=incident.incident_id)
            bundle.historical = list(
                {h.evidence_id: h for h in [*bundle.historical, *past]}.values()
            )
            runbooks = await self.d.knowledge.runbooks(query, service=incident.affected_service)
        analysis = self.analyst.analyze(incident.incident_id, bundle)
        own_metrics = {
            m.evidence_id
            for m in bundle.metrics
            if m.labels.get("service", incident.affected_service) == incident.affected_service
        }
        now = self.d.clock()
        actor = f"agent:{self.analyst.name}"
        async with self._tx() as session:
            await self._move(session, incident.incident_id, IncidentStatus.INVESTIGATING, actor)
            await self._record_impact_start(session, incident.incident_id, analysis, actor, now)
            impact = measured_impact(
                incident.affected_service,
                [a for a in analysis.metric_anomalies if own_metrics & set(a.evidence_ids)],
            )
            if impact is not None:
                row = await IncidentRepository(session).get_required(incident.incident_id)
                row.business_impact = impact
            await FindingRepository(session).upsert(
                incident_id=incident.incident_id,
                finding_type="log_analysis",
                agent=self.analyst.name,
                attempt=attempt,
                evidence_ids=sorted(analysis.cited_evidence_ids()),
                confidence=None,
                payload=_json(analysis),
            )
            audit = await self._record(
                session,
                incident.incident_id,
                [
                    _audit(
                        incident.incident_id,
                        actor,
                        "investigation.completed",
                        now,
                        attempt=attempt,
                        evidence_retrieved=len(analysis.evidence_index),
                        anomalies=len(analysis.metric_anomalies),
                        patterns=len(analysis.error_patterns),
                    )
                ],
                event_type="investigation_completed",
                summary=f"Attempt {attempt}: {len(analysis.evidence_index)} evidence items, "
                f"{len(analysis.metric_anomalies)} metric anomalies, "
                f"{len(analysis.error_patterns)} error patterns",
                source=actor,
            )
        return {
            "investigation_window": {
                "start": start.isoformat(),
                "end": end.isoformat(),
                "attempt": attempt,
            },
            "retrieved_logs": [_json(x) for x in bundle.logs],
            "retrieved_metrics": [_json(x) for x in bundle.metrics],
            "retrieved_traces": [_json(x) for x in bundle.traces],
            "deployments": [_json(x) for x in bundle.deployments],
            "historical_incidents": [_json(x) for x in bundle.historical],
            "runbooks": [_json(r) for r in runbooks],
            "log_analysis": _json(analysis),
            "workflow_status": "investigating",
            "audit_events": audit,
        }

    # --- 3. diagnosis ------------------------------------------------------------------------

    @guarded("diagnose")
    async def diagnose(self, state: IncidentState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident_details"])
        analysis = LogAnalysis.model_validate(state["log_analysis"])
        bundle = _bundle(state)
        rules = self.diagnostician.run(incident, analysis, bundle)
        diagnosis, llm_call = await self.reasoner.run(
            incident=incident,
            analysis=analysis,
            bundle=bundle,
            runbooks=_runbooks(state),
            rules=rules,
        )
        primary = diagnosis.primary_hypothesis
        attempt = state.get("retry_count", 0) + 1
        now = self.d.clock()
        actor = f"agent:{self.diagnostician.name}"

        update: dict[str, Any] = {}
        async with self._tx() as session:
            await self._move(session, incident.incident_id, IncidentStatus.DIAGNOSING, actor)
            await FindingRepository(session).upsert(
                incident_id=incident.incident_id,
                finding_type="diagnosis",
                agent=self.diagnostician.name,
                attempt=attempt,
                evidence_ids=sorted(diagnosis.cited_evidence_ids()),
                confidence=primary.confidence,
                payload=_json(diagnosis),
            )
            if diagnosis.evidence_sufficient and primary.category != incident.category:
                row = await IncidentRepository(session).get_required(incident.incident_id)
                row.category = primary.category
                incident = incident.model_copy(update={"category": primary.category})
                update = {
                    "incident_details": _json(incident),
                    "incident_category": primary.category.value,
                }
            audit = await self._record(
                session,
                incident.incident_id,
                [
                    _audit(
                        incident.incident_id,
                        actor,
                        "diagnosis.completed",
                        now,
                        attempt=attempt,
                        primary=primary.statement[:300],
                        status=primary.status.value,
                        confidence=primary.confidence,
                        sufficient=diagnosis.evidence_sufficient,
                        llm=llm_call.outcome,
                    ),
                    _llm_audit(incident.incident_id, llm_call, now),
                ],
                event_type="diagnosis_completed",
                summary=f"{primary.status.value} ({primary.confidence:.2f}): {primary.statement}",
                source=actor,
            )
        return {
            **update,
            "diagnosis": _json(diagnosis),
            "workflow_status": "diagnosed",
            "audit_events": audit,
            "llm_calls": [llm_call.to_json()],
        }

    @guarded("investigation_retry")
    async def investigation_retry(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        retry = state.get("retry_count", 0) + 1
        METRICS.investigation_retries.inc()
        reason = (
            "recovery verification failed; reopening investigation"
            if state.get("verification_results")
            else "insufficient evidence; widening investigation"
        )
        async with self._tx() as session:
            await self._move(
                session, incident_id, IncidentStatus.INVESTIGATING, "system:workflow", reason
            )
            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        "system:workflow",
                        "investigation.retry",
                        self.d.clock(),
                        retry=retry,
                        reason=reason,
                    )
                ],
            )
        return {
            "retry_count": retry,
            "verification_results": {},
            "workflow_status": "investigating",
            "audit_events": audit,
        }

    # --- 4. planning -------------------------------------------------------------------------

    @guarded("plan_recovery")
    async def plan_recovery(self, state: IncidentState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident_details"])
        diagnosis = Diagnosis.model_validate(state["diagnosis"])
        version = int(state.get("recovery_plan", {}).get("version", 0)) + 1
        feedback = state.get("operator_feedback")
        actor = f"agent:{self.planner.name}"

        # Phase 1 (short transaction): read limits, enter PLANNING, detect a crash re-run.
        async with self._tx() as session:
            policy = await ServiceRepository(session).policy(
                incident.affected_service, incident.environment
            )
            await self._move(session, incident.incident_id, IncidentStatus.PLANNING, actor)
            latest = await PlanRepository(session).latest(incident.incident_id)
            existing = (
                stored_plan(latest) if latest is not None and latest.version == version else None
            )

        # Phase 2 (no transaction held): build validated candidates and let the LLM choose.
        audit_events: list[AuditEvent] = []
        llm_calls: list[JsonDict] = []
        if existing is not None:
            plan = existing  # re-run after a crash: reuse the stored version, never re-plan it
        else:
            try:
                candidates = self.planner.candidates(
                    incident_id=incident.incident_id,
                    diagnosis=diagnosis,
                    deployments=_bundle(state).deployments,
                    policy=policy,
                    version=version,
                    operator_feedback=feedback,
                )
            except PlanningError as exc:
                async with self._tx() as session:
                    audit = await self._record(
                        session,
                        incident.incident_id,
                        [
                            _audit(
                                incident.incident_id,
                                actor,
                                "planning.failed",
                                self.d.clock(),
                                reason=str(exc)[:500],
                            )
                        ],
                        event_type="planning_failed",
                        summary=str(exc),
                        source=actor,
                    )
                return {
                    "workflow_status": "planning_failed",
                    "escalation_reason": f"Recovery planning failed: {exc}",
                    "audit_events": audit,
                }
            plan, llm_call = await self.selector.choose(
                candidates=candidates,
                diagnosis=diagnosis,
                runbooks=_runbooks(state),
                operator_feedback=feedback,
            )
            audit_events.append(_llm_audit(incident.incident_id, llm_call, self.d.clock()))
            llm_calls.append(llm_call.to_json())

        # Phase 3 (short transaction): store the immutable plan version and wait for a human.
        plan_hash = compute_plan_hash(plan)
        now = self.d.clock()
        async with self._tx() as session:
            if existing is None:
                await PlanRepository(session).create_version(plan, plan_hash, actor)
            await self._move(session, incident.incident_id, IncidentStatus.AWAITING_APPROVAL, actor)
            audit = await self._record(
                session,
                incident.incident_id,
                [
                    *audit_events,
                    _audit(
                        incident.incident_id,
                        actor,
                        "plan.proposed",
                        now,
                        plan_id=str(plan.plan_id),
                        version=plan.version,
                        plan_hash=plan_hash,
                        risk=plan.overall_risk.value,
                        actions=[a.action_type.value for a in plan.actions],
                    ),
                ],
                event_type="plan_proposed",
                summary=(
                    f"Plan v{plan.version} proposed ({plan.overall_risk.value} risk): "
                    f"{plan.summary}"
                ),
                source=actor,
            )
        return {
            "recovery_plan": _json(plan),
            "recovery_plan_hash": plan_hash,
            "approval_status": "pending",
            "workflow_status": "awaiting_approval",
            "audit_events": audit,
            "llm_calls": llm_calls,
        }

    # --- human approval gate ----------------------------------------------------------------

    @guarded("human_approval")
    async def human_approval(self, state: IncidentState) -> dict[str, Any]:
        # Nothing may be written before interrupt(): this node re-runs from the top on resume.
        plan = RecoveryPlan.model_validate(state["recovery_plan"])
        plan_hash = state["recovery_plan_hash"]
        incident_id = uuid.UUID(state["incident_id"])
        diagnosis = state.get("diagnosis", {}).get("primary_hypothesis", {})
        response = interrupt(
            {
                "type": "recovery_plan_approval",
                "incident_id": str(incident_id),
                "plan_id": str(plan.plan_id),
                "plan_version": plan.version,
                "plan_hash": plan_hash,
                "severity": state.get("incident_severity"),
                "summary": plan.summary,
                "overall_risk": plan.overall_risk.value,
                "diagnosis": diagnosis.get("statement"),
            }
        )

        # The resume payload is untrusted: it only names an approval record to look up.
        approval_id = None
        if isinstance(response, dict):
            try:
                approval_id = uuid.UUID(str(response.get("approval_id")))
            except ValueError:
                approval_id = None

        now = self.d.clock()
        async with self._tx() as session:
            row = await ApprovalRepository(session).get(approval_id) if approval_id else None
            valid = (
                row is not None
                and row.incident_id == incident_id
                and row.plan_id == plan.plan_id
                and row.plan_version == plan.version
                and row.plan_hash == plan_hash
            )
            if not valid or row is None:
                audit = await self._record(
                    session,
                    incident_id,
                    [
                        _audit(
                            incident_id,
                            "system:workflow",
                            "approval.resume_rejected",
                            now,
                            approval_id=str(approval_id) if approval_id else None,
                        )
                    ],
                    event_type="approval_resume_rejected",
                    summary="Resume ignored: it does not reference a decision on the current plan",
                )
                return {
                    "approval_status": "invalid",
                    "invalid_resume_count": state.get("invalid_resume_count", 0) + 1,
                    "audit_events": audit,
                }

            status = _DECISION_STATUS[row.decision]
            update: dict[str, Any] = {
                "approval_status": status,
                "approval_metadata": {
                    "approval_id": str(row.id),
                    "decision": row.decision.value,
                    "approver_id": row.approver_id,
                    "approver_role": row.approver_role.value,
                    "decided_at": row.decided_at.isoformat(),
                    "expires_at": row.expires_at.isoformat(),
                    "comment": row.comment,
                    "plan_version": row.plan_version,
                    "plan_hash": row.plan_hash,
                },
            }
            if row.decision is ApprovalDecision.APPROVED:
                await self._move(session, incident_id, IncidentStatus.APPROVED, row.approver_id)
            elif row.decision is ApprovalDecision.CHANGES_REQUESTED:
                update["replan_count"] = state.get("replan_count", 0) + 1
                update["operator_feedback"] = row.comment
            else:
                update["escalation_reason"] = None
            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        "system:workflow",
                        f"approval.received.{status}",
                        now,
                        approval_id=str(row.id),
                        approver=row.approver_id,
                    )
                ],
            )
        update["audit_events"] = audit
        return update

    # --- 5. execution ------------------------------------------------------------------------

    @guarded("execute_recovery")
    async def execute_recovery(self, state: IncidentState) -> dict[str, Any]:
        incident = Incident.model_validate(state["incident_details"])
        actor = f"agent:{self.executor.name}"
        async with self._tx() as session:
            policy = await ServiceRepository(session).policy(
                incident.affected_service, incident.environment
            )
            await self._move(session, incident.incident_id, IncidentStatus.EXECUTING, actor)

        try:
            outcome = await self.executor.execute(incident.incident_id, policy)
        except ApprovalError as exc:
            # Fail closed: nothing ran. Record why and hand the incident to a human.
            async with self._tx() as session:
                audit = await self._record(
                    session,
                    incident.incident_id,
                    [
                        _audit(
                            incident.incident_id,
                            actor,
                            "remediation.blocked",
                            self.d.clock(),
                            reason=str(exc)[:500],
                            error=type(exc).__name__,
                        )
                    ],
                    event_type="remediation_blocked",
                    summary=f"Remediation blocked, no action executed: {exc}",
                    source=actor,
                )
            return {
                "workflow_status": "approval_invalid",
                "execution_succeeded": False,
                "escalation_reason": f"Remediation blocked: {exc}",
                "audit_events": audit,
            }

        now = self.d.clock()
        async with self._tx() as session:
            if outcome.succeeded:
                await self._move(session, incident.incident_id, IncidentStatus.VERIFYING, actor)
            audit = await self._record(
                session,
                incident.incident_id,
                [
                    _audit(
                        incident.incident_id,
                        actor,
                        "remediation.executed",
                        now,
                        approval_id=str(outcome.grant.approval_id),
                        succeeded=outcome.succeeded,
                        results=[f"{r.action_id}:{r.status.value}" for r in outcome.results],
                    )
                ],
                event_type="remediation_executed",
                summary="All approved actions succeeded"
                if outcome.succeeded
                else f"Action {outcome.results[-1].action_id} {outcome.results[-1].status.value}",
                source=actor,
            )
        return {
            "execution_results": [_json(r) for r in outcome.results],
            "execution_succeeded": outcome.succeeded,
            "workflow_status": "executed" if outcome.succeeded else "execution_failed",
            "audit_events": audit,
        }

    @guarded("rollback")
    async def rollback(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        actor = f"agent:{self.executor.name}"
        async with self._tx() as session:
            await self._move(session, incident_id, IncidentStatus.ROLLING_BACK, actor)
        results = await self.executor.rollback(incident_id)
        failed = state.get("execution_results", [])[-1:] or [{}]
        reason = (
            f"Remediation action {failed[0].get('action_id')} {failed[0].get('status')}; "
            f"{sum(r.status.value == 'SUCCEEDED' for r in results)} completed action(s) rolled back"
        )
        async with self._tx() as session:
            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        actor,
                        "remediation.rolled_back",
                        self.d.clock(),
                        results=[f"{r.action_id}:{r.status.value}" for r in results],
                    )
                ],
                event_type="remediation_rolled_back",
                summary=reason,
                source=actor,
            )
        return {
            "execution_results": state.get("execution_results", []) + [_json(r) for r in results],
            "escalation_reason": reason,
            "workflow_status": "rolled_back",
            "audit_events": audit,
        }

    # --- verification ------------------------------------------------------------------------

    @guarded("verify_recovery")
    async def verify_recovery(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        analysis = LogAnalysis.model_validate(state["log_analysis"])
        metrics = _bundle(state).metrics
        diagnosis = Diagnosis.model_validate(state["diagnosis"]) if state.get("diagnosis") else None
        result = await self.verifier_agent.run(incident_id, analysis, metrics, diagnosis)
        actor = f"agent:{self.verifier_agent.name}"
        async with self._tx() as session:
            # Persisted so the API and dashboard read verification from the database, not from
            # workflow checkpoints.
            await FindingRepository(session).upsert(
                incident_id=incident_id,
                finding_type="verification",
                agent=self.verifier_agent.name,
                attempt=state.get("retry_count", 0) + 1,
                evidence_ids=[],
                confidence=None,
                payload=_json(result),
            )
            METRICS.verifications.labels(
                outcome="recovered" if result.recovered else "not_recovered"
            ).inc()
            if result.recovered:
                await self._move(
                    session, incident_id, IncidentStatus.RESOLVED, actor, "recovery verified"
                )
                incident = await IncidentRepository(session).get_required(incident_id)
                incident.resolution_summary = state.get("recovery_plan", {}).get("summary")
            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        actor,
                        "recovery.verified" if result.recovered else "recovery.not_verified",
                        self.d.clock(),
                        checks=[
                            f"{c.name}:{'pass' if c.passed else 'fail'}" for c in result.checks
                        ],
                    )
                ],
                event_type="recovery_verification",
                summary=f"Recovery {'verified' if result.recovered else 'NOT verified'}: "
                f"{sum(c.passed for c in result.checks)}/{len(result.checks)} checks passed",
                source=actor,
            )
        update: dict[str, Any] = {
            "verification_results": _json(result),
            "workflow_status": "resolved" if result.recovered else "verification_failed",
            "audit_events": audit,
        }
        if not result.recovered:
            update["escalation_reason"] = "Recovery verification failed after remediation"
        return update

    # --- 6. postmortem -----------------------------------------------------------------------

    @guarded("postmortem")
    async def postmortem(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        actor = f"agent:{self.writer.name}"
        async with self._tx() as session:
            repo = IncidentRepository(session)
            row = await repo.get_required(incident_id)
            events = await repo.events(incident_id)
            facts = IncidentFacts(
                incident_id=incident_id,
                title=row.title,
                service=state["incident_details"]["affected_service"],
                severity=row.severity,
                detection_source=row.detection_source.value,
                alert_name=state.get("alert_name", "unknown"),
                business_impact=row.business_impact,
                detected_at=row.detected_at,
                acknowledged_at=row.acknowledged_at,
                resolved_at=row.resolved_at,
            )
            plan = (
                RecoveryPlan.model_validate(state["recovery_plan"])
                if state.get("recovery_plan")
                else None
            )
            verification = (
                VerificationResult.model_validate(state["verification_results"])
                if state.get("verification_results")
                else None
            )
            skeleton = self.writer.run(
                facts=facts,
                events=[TimelineEvent(e.occurred_at, e.summary, e.source) for e in events],
                analysis=LogAnalysis.model_validate(state["log_analysis"]),
                diagnosis=Diagnosis.model_validate(state["diagnosis"]),
                plan=plan,
                approver=state.get("approval_metadata", {}).get("approver_id"),
                executions=[
                    ActionExecutionResult.model_validate(x)
                    for x in state.get("execution_results", [])
                ],
                verification=verification,
            )

        # The LLM writes the narrative outside any transaction; facts stay rule-built.
        pm, llm_call = await self.narrator.run(skeleton)

        async with self._tx() as session:
            await PostmortemRepository(session).upsert(
                incident_id=incident_id,
                content=_json(pm),
                markdown=render_markdown(pm),
                generated_by=actor,
                model_name=llm_call.model if llm_call.outcome == "accepted" else None,
            )
            audit = await self._record(
                session,
                incident_id,
                [
                    _llm_audit(incident_id, llm_call, self.d.clock()),
                    _audit(
                        incident_id,
                        actor,
                        "postmortem.generated",
                        self.d.clock(),
                        root_cause_status=pm.root_cause_status.value,
                        narrative=llm_call.outcome,
                    ),
                ],
                event_type="postmortem_generated",
                summary=f"Postmortem generated (root cause {pm.root_cause_status.value.lower()})",
                source=actor,
            )
        if self.d.knowledge is not None:
            details = state["incident_details"]
            signature = symptom_signature(
                details["title"],
                state.get("detected_category", details["category"]),
                (
                    e["message"]
                    for e in state.get("retrieved_logs", [])
                    if e["level"] in ("WARN", "ERROR", "FATAL")
                ),
            )
            await self.d.knowledge.index_postmortem(incident_id, pm, signature)
        return {"postmortem": _json(pm), "audit_events": audit, "llm_calls": [llm_call.to_json()]}

    # --- terminal / control nodes --------------------------------------------------------------

    async def handle_failure(self, state: IncidentState) -> dict[str, Any]:
        failure = state.get("failure") or {}
        node, message = failure.get("node", "unknown"), failure.get("message", "unknown error")
        reason = f"Workflow failure in {node}: {message}"
        return {"escalation_reason": reason[:2000], "workflow_status": "failed"}

    async def escalate(self, state: IncidentState) -> dict[str, Any]:
        """Hand the incident to a human. Never raises: the last line of fail-closed handling."""
        reason = state.get("escalation_reason") or "Automated handling could not proceed safely"
        incident_id = _incident_uuid(state)
        audit: list[JsonDict] = []
        try:
            async with self._tx() as session:
                row = await IncidentRepository(session).get(incident_id) if incident_id else None
                if row is not None:
                    if can_transition(row.status, IncidentStatus.ESCALATED):
                        await IncidentRepository(session).transition(
                            row,
                            IncidentStatus.ESCALATED,
                            self.d.clock(),
                            actor="system:workflow",
                            reason=reason[:300],
                        )
                    row.escalation_reason = reason
                    audit = await self._record(
                        session,
                        row.id,
                        [
                            _audit(
                                row.id,
                                "system:workflow",
                                "incident.escalated",
                                self.d.clock(),
                                reason=reason[:500],
                            )
                        ],
                    )
        except Exception:
            log.exception("escalation_persist_failed", incident_id=str(incident_id))
        METRICS.workflow_outcomes.labels(outcome="escalated").inc()
        return {"workflow_status": "escalated", "escalation_reason": reason, "audit_events": audit}

    @guarded("close_incident")
    async def close_incident(self, state: IncidentState) -> dict[str, Any]:
        incident_id = uuid.UUID(state["incident_id"])
        status = state.get("approval_status")
        reason = (
            "recovery plan rejected by operator"
            if status == "rejected"
            else "informational alert; no remediation required"
            if state.get("workflow_status") == "informational"
            else "resolved and postmortem completed"
        )
        async with self._tx() as session:
            await self._move(session, incident_id, IncidentStatus.CLOSED, "system:workflow", reason)
            audit = await self._record(
                session,
                incident_id,
                [
                    _audit(
                        incident_id,
                        "system:workflow",
                        "incident.closed",
                        self.d.clock(),
                        reason=reason,
                    )
                ],
            )
        outcome = (
            "rejected"
            if status == "rejected"
            else "informational"
            if state.get("workflow_status") == "informational"
            else "resolved"
        )
        METRICS.workflow_outcomes.labels(outcome=f"closed_{outcome}").inc()
        return {"workflow_status": "closed", "audit_events": audit}


__all__ = ["Environment", "WorkflowDeps", "WorkflowNodes"]
