"""Recovery plans, approval records and remediation executions.

Database-level guarantees behind the approval boundary:

* a plan version is unique per incident, and its hash is unique;
* at most one APPROVED decision exists per plan;
* rejections and change requests must have a comment;
* a remediation execution row cannot exist without an approval (``approval_id`` is NOT NULL);
* each (plan hash, action) executes once (unique idempotency key).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import (
    ActionType,
    ApprovalDecision,
    ExecutionStatus,
    PlanStatus,
    RiskLevel,
    Role,
)
from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, str_enum


class RecoveryPlanRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "recovery_plans"
    __table_args__ = (
        sa.UniqueConstraint("incident_id", "version"),
        sa.UniqueConstraint("plan_hash"),
        sa.CheckConstraint("version >= 1", name="version_positive"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    version: Mapped[int] = mapped_column(sa.Integer)
    plan_hash: Mapped[str] = mapped_column(sa.String(64))
    status: Mapped[PlanStatus] = mapped_column(
        str_enum(PlanStatus, "plan_status"), default=PlanStatus.PROPOSED
    )
    summary: Mapped[str] = mapped_column(sa.String(300))
    overall_risk: Mapped[RiskLevel] = mapped_column(str_enum(RiskLevel, "risk_level"))
    # Full RecoveryPlan as JSON. Treated as immutable: changes create a new version.
    plan: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_by: Mapped[str] = mapped_column(sa.String(100))
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        sa.ForeignKey("recovery_plans.id", ondelete="SET NULL")
    )


class ApprovalRecordRow(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "approval_records"
    __table_args__ = (
        sa.CheckConstraint(
            "decision = 'APPROVED' OR (comment IS NOT NULL AND length(comment) > 0)",
            name="comment_required",
        ),
        sa.CheckConstraint(
            "decision <> 'APPROVED' OR approver_role IN ('approver', 'admin')",
            name="approval_needs_approver_role",
        ),
        sa.CheckConstraint("expires_at > decided_at", name="expiry_after_decision"),
        sa.Index(
            "uq_approval_records_one_approval_per_plan",
            "plan_id",
            unique=True,
            postgresql_where=sa.text("decision = 'APPROVED'"),
        ),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    plan_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("recovery_plans.id", ondelete="RESTRICT"), index=True
    )
    plan_version: Mapped[int] = mapped_column(sa.Integer)
    plan_hash: Mapped[str] = mapped_column(sa.String(64))
    decision: Mapped[ApprovalDecision] = mapped_column(str_enum(ApprovalDecision, "decision"))
    approver_id: Mapped[str] = mapped_column(sa.String(200))
    approver_role: Mapped[Role] = mapped_column(str_enum(Role, "approver_role"))
    comment: Mapped[str | None] = mapped_column(sa.Text)
    decided_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))


class RemediationExecution(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "remediation_executions"
    __table_args__ = (
        sa.UniqueConstraint("idempotency_key"),
        sa.CheckConstraint("attempts >= 0", name="attempts_non_negative"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    plan_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("recovery_plans.id", ondelete="RESTRICT")
    )
    approval_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("approval_records.id", ondelete="RESTRICT"), nullable=False
    )
    plan_hash: Mapped[str] = mapped_column(sa.String(64))
    action_id: Mapped[str] = mapped_column(sa.String(8))
    action_type: Mapped[ActionType] = mapped_column(str_enum(ActionType, "action_type"))
    target_service: Mapped[str] = mapped_column(sa.String(100))
    idempotency_key: Mapped[str] = mapped_column(sa.String(200))
    status: Mapped[ExecutionStatus] = mapped_column(
        str_enum(ExecutionStatus, "execution_status"), default=ExecutionStatus.PENDING
    )
    attempts: Mapped[int] = mapped_column(sa.SmallInteger, default=0)
    started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    output: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    error: Mapped[str | None] = mapped_column(sa.Text)
    simulated: Mapped[bool] = mapped_column(sa.Boolean, default=True)
    is_rollback: Mapped[bool] = mapped_column(sa.Boolean, default=False)
