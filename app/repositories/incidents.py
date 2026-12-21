"""Incidents, their timeline events, and the service catalog."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import Environment, IncidentStatus
from app.core.state_machine import OPEN_STATUSES
from app.models import Incident, IncidentEvent, Service
from app.tools.remediation_tools import ServicePolicy


class NotFoundError(LookupError):
    pass


class IncidentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def get(self, incident_id: uuid.UUID) -> Incident | None:
        return await self.s.get(Incident, incident_id)

    async def get_required(self, incident_id: uuid.UUID) -> Incident:
        incident = await self.get(incident_id)
        if incident is None:
            raise NotFoundError(f"incident {incident_id} not found")
        return incident

    async def find_open_by_fingerprint(self, fingerprint: str) -> Incident | None:
        return await self.s.scalar(
            select(Incident).where(
                Incident.fingerprint == fingerprint, Incident.status.in_(OPEN_STATUSES)
            )
        )

    async def create(self, **fields: Any) -> Incident:
        incident = Incident(**fields)
        self.s.add(incident)
        await self.s.flush()
        return incident

    async def transition(
        self,
        incident: Incident,
        target: IncidentStatus,
        at: datetime,
        *,
        actor: str,
        reason: str | None = None,
    ) -> bool:
        """Move to ``target`` and record a timeline event. Returns False if already there."""
        if incident.status is target:
            return False
        previous = incident.status
        incident.transition_to(target, at)
        await self.add_event(
            incident.id,
            "status_changed",
            actor,
            f"{previous} -> {target}" + (f": {reason}" if reason else ""),
            {"from": previous.value, "to": target.value, "reason": reason},
            at,
        )
        return True

    async def add_event(
        self,
        incident_id: uuid.UUID,
        event_type: str,
        source: str,
        summary: str,
        payload: dict[str, Any],
        occurred_at: datetime,
    ) -> None:
        self.s.add(
            IncidentEvent(
                incident_id=incident_id,
                event_type=event_type,
                source=source,
                summary=summary[:500],
                payload=payload,
                occurred_at=occurred_at,
            )
        )
        await self.s.flush()

    async def events(self, incident_id: uuid.UUID) -> list[IncidentEvent]:
        rows = await self.s.scalars(
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.occurred_at, IncidentEvent.created_at)
        )
        return list(rows)


class ServiceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def get(self, name: str, environment: Environment) -> Service | None:
        return await self.s.scalar(
            select(Service).where(Service.name == name, Service.environment == environment)
        )

    async def policy(self, name: str, environment: Environment) -> ServicePolicy:
        service = await self.get(name, environment)
        if service is None:
            raise NotFoundError(f"service {name!r} ({environment}) is not in the catalog")
        return ServicePolicy(
            name=service.name,
            tier=service.tier,
            min_replicas=service.min_replicas,
            max_replicas=service.max_replicas,
            allowed_config=dict(service.allowed_config),
            dependencies=tuple(service.dependencies),
        )

    async def upsert(self, *, name: str, environment: Environment, **fields: Any) -> None:
        stmt = insert(Service).values(id=uuid.uuid4(), name=name, environment=environment, **fields)
        await self.s.execute(
            stmt.on_conflict_do_update(constraint="uq_services_name_environment", set_=dict(fields))
        )
