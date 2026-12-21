"""Audit events accumulated in workflow state and persisted to the append-only audit log."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from pydantic import Field

from app.core.enums import ActorType
from app.schemas.base import FrozenModel, UtcDatetime, utcnow


class AuditEvent(FrozenModel):
    event_id: UUID = Field(default_factory=uuid4)
    occurred_at: UtcDatetime = Field(default_factory=utcnow)
    incident_id: UUID | None = None
    actor_type: ActorType
    actor: str = Field(min_length=1, max_length=200, description="e.g. agent:diagnosis, user:alice")
    action: str = Field(min_length=1, max_length=100, pattern=r"^[a-z][a-z0-9_.]*$")
    details: dict[str, Any] = Field(default_factory=dict)
