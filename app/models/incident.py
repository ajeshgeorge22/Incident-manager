"""Incidents, their event timeline and investigation findings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import (
    DetectionSource,
    Environment,
    IncidentCategory,
    IncidentStatus,
    Priority,
    Severity,
)
from app.core.state_machine import OPEN_STATUSES, assert_transition
from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, str_enum
from app.models.service import Service

_OPEN_STATUS_SQL = ", ".join(f"'{s.value}'" for s in sorted(OPEN_STATUSES))


class Incident(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incidents"
    __table_args__ = (
        sa.Index("ix_incidents_status_severity", "status", "severity"),
        sa.Index("ix_incidents_service_detected", "service_id", "detected_at"),
        # At most one open incident per fingerprint: the database backstop for deduplication.
        sa.Index(
            "uq_incidents_open_fingerprint",
            "fingerprint",
            unique=True,
            postgresql_where=sa.text(f"status IN ({_OPEN_STATUS_SQL})"),
        ),
    )

    fingerprint: Mapped[str] = mapped_column(sa.String(64))
    title: Mapped[str] = mapped_column(sa.String(300))
    description: Mapped[str] = mapped_column(sa.Text)
    service_id: Mapped[uuid.UUID] = mapped_column(sa.ForeignKey("services.id", ondelete="RESTRICT"))
    environment: Mapped[Environment] = mapped_column(str_enum(Environment, "environment"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    priority: Mapped[Priority] = mapped_column(str_enum(Priority, "priority"))
    category: Mapped[IncidentCategory] = mapped_column(str_enum(IncidentCategory, "category"))
    status: Mapped[IncidentStatus] = mapped_column(
        str_enum(IncidentStatus, "status"), default=IncidentStatus.DETECTED
    )
    detection_source: Mapped[DetectionSource] = mapped_column(
        str_enum(DetectionSource, "detection_source")
    )
    business_impact: Mapped[str] = mapped_column(sa.Text, default="")
    # Lifecycle timestamps used for MTTD / MTTA / MTTR.
    started_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    detected_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    acknowledged_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(sa.DateTime(timezone=True))
    escalation_reason: Mapped[str | None] = mapped_column(sa.Text)
    resolution_summary: Mapped[str | None] = mapped_column(sa.Text)
    # LangGraph thread ID; equal to str(id) but stored explicitly for operational lookups.
    workflow_thread_id: Mapped[str | None] = mapped_column(sa.String(100), unique=True)
    # Optimistic locking: concurrent status updates fail instead of overwriting each other.
    version_id: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)

    service: Mapped[Service] = relationship(lazy="raise")
    events: Mapped[list[IncidentEvent]] = relationship(
        back_populates="incident", lazy="raise", order_by="IncidentEvent.occurred_at"
    )

    __mapper_args__ = {"version_id_col": version_id}  # noqa: RUF012

    def transition_to(self, target: IncidentStatus, at: datetime | None = None) -> None:
        """Change status through the lifecycle state machine and stamp lifecycle times."""
        assert_transition(self.status, target)
        now = at or datetime.now(UTC)
        self.status = target
        if target is IncidentStatus.RESOLVED and self.resolved_at is None:
            self.resolved_at = now
        elif target is IncidentStatus.CLOSED and self.closed_at is None:
            self.closed_at = now

    def acknowledge(self, at: datetime | None = None) -> None:
        """Record the first human acknowledgement (used for MTTA). Idempotent."""
        if self.acknowledged_at is None:
            self.acknowledged_at = at or datetime.now(UTC)


class IncidentEvent(UUIDPrimaryKeyMixin, Base):
    """Timeline entry: received alerts, deduplicated alerts, status changes, agent milestones."""

    __tablename__ = "incident_events"
    __table_args__ = (sa.Index("ix_incident_events_incident_time", "incident_id", "occurred_at"),)

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE")
    )
    event_type: Mapped[str] = mapped_column(sa.String(64))
    source: Mapped[str] = mapped_column(sa.String(100))
    summary: Mapped[str] = mapped_column(sa.String(500))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )

    incident: Mapped[Incident] = relationship(back_populates="events", lazy="raise")


class InvestigationFinding(UUIDPrimaryKeyMixin, Base):
    """Persisted output of the log-analysis and diagnosis agents (one row per agent attempt)."""

    __tablename__ = "investigation_findings"
    __table_args__ = (
        sa.UniqueConstraint("incident_id", "finding_type", "attempt"),
        sa.CheckConstraint("confidence IS NULL OR confidence BETWEEN 0 AND 1", name="confidence"),
    )

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    finding_type: Mapped[str] = mapped_column(sa.String(32))  # log_analysis | diagnosis
    agent: Mapped[str] = mapped_column(sa.String(64))
    attempt: Mapped[int] = mapped_column(sa.SmallInteger, default=1)
    evidence_ids: Mapped[list[str]] = mapped_column(sa.ARRAY(sa.Text), default=list)
    confidence: Mapped[float | None] = mapped_column(sa.Float)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
