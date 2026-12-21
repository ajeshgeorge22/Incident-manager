"""Throwaway databases for evaluation runs.

One migrated and seeded template is copied for every case, so no case sees another's incidents,
approvals or checkpoints. Only databases created here (``sentinel_eval_*``) are ever dropped.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import create_async_engine

from app.config import Settings
from app.db.session import create_engine, create_session_factory
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder

ROOT = Path(__file__).resolve().parents[1]


def _migrate(url: str) -> None:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")


class Databases:
    def __init__(self, admin_url: str) -> None:
        self._admin: URL = make_url(admin_url)
        self._engine = create_async_engine(self._admin, isolation_level="AUTOCOMMIT")
        self._lock = asyncio.Lock()  # copying a template needs it to have no other users
        self._template = f"sentinel_eval_tmpl_{uuid.uuid4().hex[:10]}"

    def _url(self, name: str) -> str:
        return self._admin.set(database=name).render_as_string(hide_password=False)

    async def _execute(self, sql: str) -> None:
        async with self._engine.connect() as conn:
            await conn.execute(text(sql))

    async def open(self, settings: Settings) -> None:
        await self._execute(f'CREATE DATABASE "{self._template}"')
        url = self._url(self._template)
        await asyncio.to_thread(_migrate, url)
        engine = create_engine(settings.model_copy(update={"database_url": url}))
        try:
            await KnowledgeBase(create_session_factory(engine), HashingEmbedder()).seed_runbooks()
        finally:
            await engine.dispose()

    async def close(self) -> None:
        await self._execute(f'DROP DATABASE IF EXISTS "{self._template}" WITH (FORCE)')
        await self._engine.dispose()

    @asynccontextmanager
    async def copy(self) -> AsyncIterator[str]:
        name = f"sentinel_eval_{uuid.uuid4().hex[:12]}"
        async with self._lock:
            await self._execute(f'CREATE DATABASE "{name}" TEMPLATE "{self._template}"')
        try:
            yield self._url(name)
        finally:
            await self._execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
