"""Append-only, hash-chained audit log.

Each row stores ``hash = sha256(prev_hash || canonical(event))``. Recomputing the chain
(:meth:`AuditRepository.verify_chain`) detects any modified, removed or reordered row, in
addition to the database trigger that blocks UPDATE, DELETE and TRUNCATE.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.hashing import canonical_json, sha256_hex
from app.models import AuditLog
from app.schemas.audit import AuditEvent

# Serializes appends so the chain has a single, well-defined order.
_AUDIT_LOCK_KEY = 0x5E7A11A0


def _event_hash(prev_hash: str | None, event: AuditEvent) -> str:
    return sha256_hex((prev_hash or "") + canonical_json(event))


def _row_to_event(row: AuditLog) -> AuditEvent:
    return AuditEvent(
        event_id=row.event_id,
        occurred_at=row.occurred_at,
        incident_id=row.incident_id,
        actor_type=row.actor_type,
        actor=row.actor,
        action=row.action,
        details=row.details,
    )


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def append(self, events: Iterable[AuditEvent]) -> int:
        """Append events not yet recorded (idempotent on ``event_id``). Returns the count added."""
        batch = list(events)
        if not batch:
            return 0
        await self.s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _AUDIT_LOCK_KEY})
        existing = set(
            await self.s.scalars(
                select(AuditLog.event_id).where(AuditLog.event_id.in_([e.event_id for e in batch]))
            )
        )
        prev_hash = await self.s.scalar(
            select(AuditLog.hash).order_by(AuditLog.seq.desc()).limit(1)
        )
        added = 0
        for event in batch:
            if event.event_id in existing:
                continue
            digest = _event_hash(prev_hash, event)
            self.s.add(
                AuditLog(
                    event_id=event.event_id,
                    occurred_at=event.occurred_at,
                    incident_id=event.incident_id,
                    actor_type=event.actor_type,
                    actor=event.actor,
                    action=event.action,
                    details=event.details,
                    prev_hash=prev_hash,
                    hash=digest,
                )
            )
            existing.add(event.event_id)
            prev_hash = digest
            added += 1
        await self.s.flush()
        return added

    async def for_incident(self, incident_id: uuid.UUID) -> list[AuditLog]:
        rows = await self.s.scalars(
            select(AuditLog).where(AuditLog.incident_id == incident_id).order_by(AuditLog.seq)
        )
        return list(rows)

    async def verify_chain(self) -> bool:
        """Recompute the whole chain. False if any row was altered or the order broken."""
        prev: str | None = None
        for row in await self.s.scalars(select(AuditLog).order_by(AuditLog.seq)):
            if row.prev_hash != prev or row.hash != _event_hash(prev, _row_to_event(row)):
                return False
            prev = row.hash
        return True
