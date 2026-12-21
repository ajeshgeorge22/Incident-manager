"""Human approval of a recovery plan.

The operator submits the hash of the plan they reviewed (``plan_hash``). The server accepts the
decision only if that hash equals the hash of the current plan version, so a plan cannot change
between "reviewed" and "approved".
"""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from app.core.enums import ApprovalDecision, Role
from app.schemas.base import FrozenModel, SentinelModel, UtcDatetime, utcnow

PlanHash = str
_HASH_FIELD = Field(pattern=r"^[0-9a-f]{64}$")


class ApprovalRequest(SentinelModel):
    """Body of the approve / reject / request-changes endpoints."""

    plan_version: int = Field(ge=1)
    plan_hash: PlanHash = _HASH_FIELD
    comment: str | None = Field(default=None, max_length=2000)


class ApprovalRecord(FrozenModel):
    """Persisted approval decision. Single-use: ``consumed_at`` is set when execution starts."""

    approval_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    plan_id: UUID
    plan_version: int = Field(ge=1)
    plan_hash: PlanHash = _HASH_FIELD
    decision: ApprovalDecision
    approver_id: str = Field(min_length=1, max_length=200)
    approver_role: Role
    comment: str | None = Field(default=None, max_length=2000)
    decided_at: UtcDatetime = Field(default_factory=utcnow)
    expires_at: UtcDatetime
    consumed_at: UtcDatetime | None = None

    @model_validator(mode="after")
    def _check_invariants(self) -> ApprovalRecord:
        if self.decision is not ApprovalDecision.APPROVED and not self.comment:
            raise ValueError("a comment is required when rejecting or requesting changes")
        if self.decision is ApprovalDecision.APPROVED and self.approver_role not in (
            Role.APPROVER,
            Role.ADMIN,
        ):
            raise ValueError(f"role {self.approver_role} cannot approve recovery plans")
        if self.expires_at <= self.decided_at:
            raise ValueError("expires_at must be after decided_at")
        if self.expires_at - self.decided_at > timedelta(hours=24):
            raise ValueError("approval lifetime cannot exceed 24 hours")
        return self
