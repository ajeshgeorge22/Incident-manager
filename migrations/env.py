"""Alembic environment.

Migrations run synchronously with psycopg 3 (the same driver as the app). That avoids
asyncio event-loop differences between platforms.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from app.config import get_settings
from app.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata
# Tables managed outside Alembic (the LangGraph checkpointer creates its own schema).
EXCLUDED_SCHEMAS = {"langgraph"}


def _database_url() -> str:
    # Tests can override the URL through ``config.attributes``.
    return str(config.attributes.get("database_url") or get_settings().database_url)


def include_object(obj, name, type_, reflected, compare_to):  # type: ignore[no-untyped-def]
    schema = getattr(obj, "schema", None)
    return schema not in EXCLUDED_SCHEMAS


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        include_object=include_object,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = config.attributes.get("connection")
    if connectable is None:
        engine = create_engine(_database_url(), poolclass=pool.NullPool)
        with engine.connect() as connection:
            _run(connection)
        engine.dispose()
    else:
        _run(connectable)


def _run(connection) -> None:  # type: ignore[no-untyped-def]
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        include_object=include_object,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
