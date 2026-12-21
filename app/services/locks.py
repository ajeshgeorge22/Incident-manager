"""Per-incident mutual exclusion with PostgreSQL advisory locks.

A start job, a resume job and the periodic reconciler may all target the same LangGraph thread,
possibly in different worker processes. Running one thread twice concurrently would fork its
checkpoint history, so every graph invocation holds the incident's advisory lock.

The lock lives on a dedicated AUTOCOMMIT connection (never inside a transaction) and is released
by PostgreSQL automatically if that connection dies, so a crashed worker cannot leave it held.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

# Two-key advisory locks (int4, int4) occupy a different key space from the single-bigint lock
# used by the audit log, so they can never collide with it.
_NAMESPACE = 0x5E7A


def _key(incident_id: uuid.UUID) -> int:
    return int.from_bytes(incident_id.bytes[:4], "big", signed=True)


class ThreadLocks:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    @asynccontextmanager
    async def hold(self, incident_id: uuid.UUID, *, wait: bool = True) -> AsyncIterator[bool]:
        """Hold the incident's lock. With ``wait=False`` yields False at once if it is taken."""
        params = {"ns": _NAMESPACE, "key": _key(incident_id)}
        async with self._engine.connect() as raw:
            conn = await raw.execution_options(isolation_level="AUTOCOMMIT")
            if wait:
                await conn.execute(text("SELECT pg_advisory_lock(:ns, :key)"), params)
                acquired = True
            else:
                acquired = bool(
                    await conn.scalar(text("SELECT pg_try_advisory_lock(:ns, :key)"), params)
                )
            try:
                yield acquired
            finally:
                if acquired:
                    await conn.execute(text("SELECT pg_advisory_unlock(:ns, :key)"), params)
