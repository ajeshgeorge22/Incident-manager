"""LangGraph checkpoint persistence in PostgreSQL.

Checkpoints live in their own ``langgraph`` schema, separate from the business tables that Alembic
owns. The saver's SQL uses unqualified table names, so the schema is selected via ``search_path``
on every pooled connection.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import psycopg
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool
from sqlalchemy.engine import make_url

CHECKPOINT_SCHEMA = "langgraph"


def libpq_dsn(database_url: str) -> str:
    """Convert a SQLAlchemy URL (``postgresql+psycopg://``) into a plain libpq DSN."""
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


async def ensure_schema(dsn: str) -> None:
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as conn:
        await conn.execute(f'CREATE SCHEMA IF NOT EXISTS "{CHECKPOINT_SCHEMA}"')


@asynccontextmanager
async def postgres_checkpointer(
    database_url: str, *, max_size: int = 5
) -> AsyncIterator[AsyncPostgresSaver]:
    """Yield a ready-to-use saver backed by a connection pool; tables are created if missing."""
    dsn = libpq_dsn(database_url)
    await ensure_schema(dsn)
    pool = AsyncConnectionPool(
        dsn,
        min_size=1,
        max_size=max_size,
        open=False,
        kwargs={
            "autocommit": True,
            "prepare_threshold": 0,
            "row_factory": dict_row,
            "options": f"-c search_path={CHECKPOINT_SCHEMA}",
        },
    )
    await pool.open(wait=True)
    try:
        saver = AsyncPostgresSaver(pool)  # type: ignore[arg-type]
        await saver.setup()
        yield saver
    finally:
        await pool.close()
