"""pgvector-backed retrieval of runbooks and past incident postmortems (cosine similarity)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Incident, IncidentPostmortem, Runbook


class KnowledgeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def upsert_runbook(self, *, slug: str, **fields: Any) -> None:
        stmt = insert(Runbook).values(id=uuid.uuid4(), slug=slug, **fields)
        await self.s.execute(stmt.on_conflict_do_update(index_elements=["slug"], set_=dict(fields)))

    async def search_runbooks(
        self, embedding: Sequence[float], *, service: str | None, limit: int
    ) -> list[tuple[Runbook, float]]:
        distance = Runbook.embedding.cosine_distance(list(embedding))
        rows = await self.s.execute(
            select(Runbook, distance.label("distance"))
            .where(Runbook.embedding.is_not(None))
            .where(or_(Runbook.service.is_(None), Runbook.service == service))
            .order_by(distance)
            .limit(limit)
        )
        return [(rb, 1.0 - float(d)) for rb, d in rows.all()]

    async def set_postmortem_embedding(
        self, incident_id: uuid.UUID, embedding: Sequence[float]
    ) -> None:
        await self.s.execute(
            update(IncidentPostmortem)
            .where(IncidentPostmortem.incident_id == incident_id)
            .values(embedding=list(embedding))
        )

    async def search_postmortems(
        self, embedding: Sequence[float], *, exclude: uuid.UUID | None, limit: int
    ) -> list[tuple[IncidentPostmortem, Incident, float]]:
        distance = IncidentPostmortem.embedding.cosine_distance(list(embedding))
        query = (
            select(IncidentPostmortem, Incident, distance.label("distance"))
            .join(Incident, Incident.id == IncidentPostmortem.incident_id)
            .where(IncidentPostmortem.embedding.is_not(None))
            .order_by(distance)
            .limit(limit)
        )
        if exclude is not None:
            query = query.where(IncidentPostmortem.incident_id != exclude)
        rows = await self.s.execute(query)
        return [(pm, inc, 1.0 - float(d)) for pm, inc, d in rows.all()]
