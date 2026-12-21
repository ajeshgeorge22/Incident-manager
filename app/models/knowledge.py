"""Postmortems, runbooks (with pgvector embeddings) and the append-only audit log."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

import sqlalchemy as sa
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.enums import ActorType
from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, str_enum

#: Embedding size of the default local model (fastembed BAAI/bge-small-en-v1.5).
EMBEDDING_DIM = 384


class IncidentPostmortem(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "incident_postmortems"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        sa.ForeignKey("incidents.id", ondelete="CASCADE"), unique=True
    )
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)  # structured Postmortem
    markdown: Mapped[str] = mapped_column(sa.Text)
    generated_by: Mapped[str] = mapped_column(sa.String(100))
    model_name: Mapped[str | None] = mapped_column(sa.String(100))
    # Embedding of the summary, so later incidents can retrieve this one as history.
    embedding: Mapped[list[float] | None] = mapped_column(Vector(EMBEDDING_DIM))


class Runbook(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "runbooks"
    __table_args__ = (
        sa.Index(
            "ix_runbooks_embedding_hnsw",
            "embedding",
            postgresql_using="hnsw",
            postgresql_ops={"embedding": "vector_cosine_ops"},
        ),
    )

    slug: Mapped[str] = mapped_column(sa.String(100), unique=True)
    title: Mapped[str] = mapped_column(sa.String(300))
    service: Mapped[str | None] = mapped_column(sa.String(100), index=True)  # None = generic
    category: Mapped[str] = mapped_column(sa.String(32))
    body: Mapped[str] = mapped_column(sa.Text)
    tags: Mapped[list[str]] = mapped_column(sa.ARRAY(sa.Text), default=list)
    version: Mapped[int] = mapped_column(sa.Integer, default=1)
    embedding: Mapped[list[float] | None] = mapped_column(Vector(EMBEDDING_DIM))


class AuditLog(Base):
    """Append-only audit trail.

    UPDATE and DELETE are blocked by a database trigger (see the baseline migration). Rows form a
    hash chain (``hash = sha256(prev_hash || canonical event)``) so tampering is detectable.
    There is deliberately no foreign key to incidents: audit history must outlive the records
    it describes.
    """

    __tablename__ = "audit_logs"
    __table_args__ = (sa.Index("ix_audit_logs_incident_time", "incident_id", "occurred_at"),)

    seq: Mapped[int] = mapped_column(sa.BigInteger, sa.Identity(always=True), primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(unique=True)
    occurred_at: Mapped[datetime] = mapped_column(sa.DateTime(timezone=True))
    incident_id: Mapped[uuid.UUID | None] = mapped_column()
    actor_type: Mapped[ActorType] = mapped_column(str_enum(ActorType, "actor_type"))
    actor: Mapped[str] = mapped_column(sa.String(200))
    action: Mapped[str] = mapped_column(sa.String(100))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    prev_hash: Mapped[str | None] = mapped_column(sa.String(64))
    hash: Mapped[str] = mapped_column(sa.String(64))
    recorded_at: Mapped[datetime] = mapped_column(
        sa.DateTime(timezone=True), server_default=sa.func.now()
    )
