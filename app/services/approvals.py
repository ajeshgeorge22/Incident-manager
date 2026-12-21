"""Human approval of recovery plans: recording decisions and verifying them before execution.

Recording a decision (:class:`ApprovalService`) requires all of the following:

* a human principal (never an agent, the system or a service account);
* the right role: approver or admin to approve; responder or above to reject or request changes;
* the incident is waiting for approval;
* the submitted ``plan_version`` and ``plan_hash`` equal the current plan, and the stored plan
  still hashes to that value;
* no earlier decision exists for this plan version.

Before execution, :class:`ApprovalVerifier` re-checks everything from the database, recomputes
the plan hash from the stored plan, and consumes the approval exactly once. It is also the
remediation registry's :class:`~app.tools.remediation_tools.GrantChecker`, which re-checks the
grant before every single action. Any doubt raises, and nothing executes.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.enums import ActorType, ApprovalDecision, IncidentStatus, PlanStatus
from app.models import ApprovalRecordRow, RecoveryPlanRecord
from app.observability.metrics import METRICS
from app.repositories import (
    ApprovalRepository,
    AuditRepository,
    ExecutionRepository,
    IncidentRepository,
    PlanRepository,
)
from app.schemas.approval import ApprovalRecord, ApprovalRequest
from app.schemas.audit import AuditEvent
from app.schemas.recovery import RecoveryAction, RecoveryPlan, compute_plan_hash
from app.security.principal import APPROVER_ROLES, RESPONDER_ROLES, Principal

_NON_HUMAN_PREFIXES = ("agent:", "system:", "service:")


class ApprovalError(Exception):
    """Base class; every subclass means 'do not proceed'."""


class ApprovalForbiddenError(ApprovalError):
    pass


class ApprovalConflictError(ApprovalError):
    pass


class ApprovalBindingError(ApprovalError):
    """The decision does not match the current plan (version or hash)."""


class ApprovalInvalidError(ApprovalError):
    """No valid, unexpired, unconsumed approval authorizes execution."""


@dataclass(frozen=True)
class ApprovalGrant:
    """Proof that a specific approval authorized a specific plan. Re-verified before each action."""

    approval_id: uuid.UUID
    incident_id: uuid.UUID
    plan_id: uuid.UUID
    plan_hash: str
    action_ids: frozenset[str]
    approver_id: str


def stored_plan(row: RecoveryPlanRecord) -> RecoveryPlan:
    """Parse a stored plan and check it still hashes to the recorded value (tamper check)."""
    plan = RecoveryPlan.model_validate(row.plan)
    if compute_plan_hash(plan) != row.plan_hash:
        raise ApprovalBindingError(f"stored plan {row.id} does not match its recorded hash")
    return plan


class ApprovalService:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        approval_ttl: timedelta,
        clock: Callable[[], datetime],
    ) -> None:
        self._sessions = session_factory
        self._ttl = approval_ttl
        self._clock = clock

    async def decide(
        self,
        incident_id: uuid.UUID,
        principal: Principal,
        decision: ApprovalDecision,
        request: ApprovalRequest,
    ) -> ApprovalRecord:
        if not principal.is_human:
            raise ApprovalForbiddenError("only a human user can decide on a recovery plan")
        allowed = APPROVER_ROLES if decision is ApprovalDecision.APPROVED else RESPONDER_ROLES
        role = principal.highest_role(allowed)
        if role is None:
            raise ApprovalForbiddenError(f"{principal.actor_id} may not {decision.value.lower()}")
        if decision is not ApprovalDecision.APPROVED and not (request.comment or "").strip():
            raise ApprovalConflictError(
                "a comment is required when rejecting or requesting changes"
            )

        now = self._clock()
        async with self._sessions() as session, session.begin():
            incidents = IncidentRepository(session)
            incident = await incidents.get_required(incident_id)
            if incident.status is not IncidentStatus.AWAITING_APPROVAL:
                raise ApprovalConflictError(f"incident is {incident.status}, not awaiting approval")

            plans = PlanRepository(session)
            row = await plans.latest(incident_id)
            if row is None or row.status is not PlanStatus.AWAITING_APPROVAL:
                raise ApprovalConflictError("no recovery plan is awaiting approval")
            if request.plan_version != row.version or request.plan_hash != row.plan_hash:
                raise ApprovalBindingError(
                    f"decision is for plan v{request.plan_version}, but the current plan is "
                    f"v{row.version}; review the current plan and resubmit"
                )
            stored_plan(row)  # refuse to approve a plan whose stored content was altered

            approvals = ApprovalRepository(session)
            if await approvals.for_plan(row.id):
                raise ApprovalConflictError(f"plan v{row.version} has already been decided")

            record = ApprovalRecord(
                incident_id=incident_id,
                plan_id=row.id,
                plan_version=row.version,
                plan_hash=row.plan_hash,
                decision=decision,
                approver_id=principal.actor_id,
                approver_role=role,
                comment=request.comment,
                decided_at=now,
                expires_at=now + self._ttl,
            )
            await approvals.create(record)
            row.status = PlanStatus(decision.value)
            incident.acknowledge(now)
            await incidents.add_event(
                incident_id,
                f"plan_{decision.value.lower()}",
                principal.actor_id,
                f"Plan v{row.version} {decision.value.lower().replace('_', ' ')} by "
                f"{principal.actor_id}",
                {
                    "plan_version": row.version,
                    "plan_hash": row.plan_hash,
                    "comment": request.comment,
                },
                now,
            )
            await AuditRepository(session).append(
                [
                    AuditEvent(
                        occurred_at=now,
                        incident_id=incident_id,
                        actor_type=ActorType.USER,
                        actor=principal.actor_id,
                        action=f"approval.{decision.value.lower()}",
                        details={
                            "approval_id": str(record.approval_id),
                            "plan_version": row.version,
                            "plan_hash": row.plan_hash,
                            "role": role.value,
                        },
                    )
                ]
            )
        METRICS.approval_decisions.labels(decision=decision.value).inc()
        return record


class ApprovalVerifier:
    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession], clock: Callable[[], datetime]
    ) -> None:
        self._sessions = session_factory
        self._clock = clock

    async def verify_and_consume(
        self, incident_id: uuid.UUID
    ) -> tuple[ApprovalGrant, RecoveryPlan]:
        """Validate the approval for the current plan and mark it used. Raises if anything is off.

        A workflow resumed after a crash in the middle of execution may find its own approval
        already consumed. That is accepted only if executions for that approval already exist.
        """
        now = self._clock()
        async with self._sessions() as session, session.begin():
            row = await PlanRepository(session).latest(incident_id)
            if row is None:
                raise ApprovalInvalidError("no recovery plan exists")
            plan = stored_plan(row)
            approval = await self._single_approval(session, row)
            self._check_record(approval, row)

            approvals = ApprovalRepository(session)
            if approval.consumed_at is None:
                if now >= approval.expires_at:
                    raise ApprovalInvalidError("approval expired before execution started")
                if not await approvals.consume(approval.id, now):
                    raise ApprovalInvalidError("approval was consumed concurrently")
            elif not await ExecutionRepository(session).for_approval(approval.id):
                raise ApprovalInvalidError("approval was already used")

            grant = ApprovalGrant(
                approval_id=approval.id,
                incident_id=incident_id,
                plan_id=row.id,
                plan_hash=row.plan_hash,
                action_ids=frozenset(a.action_id for a in plan.actions),
                approver_id=approval.approver_id,
            )
        return grant, plan

    async def check_grant(self, grant: object, plan: RecoveryPlan, action: RecoveryAction) -> None:
        """GrantChecker used by the remediation registry before every action."""
        if not isinstance(grant, ApprovalGrant):
            raise ApprovalInvalidError("missing or malformed approval grant")
        if compute_plan_hash(plan) != grant.plan_hash or plan.plan_id != grant.plan_id:
            raise ApprovalInvalidError("plan does not match the approved plan")
        if plan.incident_id != grant.incident_id:
            raise ApprovalInvalidError("plan belongs to a different incident")
        if action.action_id not in grant.action_ids or action not in plan.actions:
            raise ApprovalInvalidError(
                f"action {action.action_id} is not part of the approved plan"
            )
        async with self._sessions() as session:
            approval = await ApprovalRepository(session).get(grant.approval_id)
            row = await PlanRepository(session).get(grant.plan_id)
            if approval is None or row is None:
                raise ApprovalInvalidError("approval or plan record not found")
            self._check_record(approval, row)
            if approval.consumed_at is None:
                raise ApprovalInvalidError("approval has not been validated for execution")
            if row.plan_hash != grant.plan_hash:
                raise ApprovalInvalidError("stored plan hash changed after approval")

    @staticmethod
    async def _single_approval(session: AsyncSession, row: RecoveryPlanRecord) -> ApprovalRecordRow:
        decisions = await ApprovalRepository(session).for_plan(row.id)
        approved = [d for d in decisions if d.decision is ApprovalDecision.APPROVED]
        if len(approved) != 1 or len(decisions) != 1:
            raise ApprovalInvalidError(f"plan v{row.version} has no single approving decision")
        return approved[0]

    @staticmethod
    def _check_record(approval: ApprovalRecordRow, row: RecoveryPlanRecord) -> None:
        if approval.decision is not ApprovalDecision.APPROVED:
            raise ApprovalInvalidError("decision is not an approval")
        if approval.plan_id != row.id or approval.plan_version != row.version:
            raise ApprovalInvalidError("approval is bound to a different plan version")
        if approval.plan_hash != row.plan_hash:
            raise ApprovalInvalidError("approval hash does not match the plan")
        if approval.approver_role.value not in ("approver", "admin"):
            raise ApprovalInvalidError("approver role is not permitted to approve")
        if approval.approver_id.startswith(_NON_HUMAN_PREFIXES):
            raise ApprovalInvalidError("approvals must come from a human principal")
