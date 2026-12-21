"""Load runbooks into the knowledge base: ``python -m app.knowledge.seed``. Idempotent."""

from __future__ import annotations

import asyncio
import sys

from app.config import get_settings
from app.db.session import create_engine, create_session_factory
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder


async def main() -> int:
    engine = create_engine(get_settings())
    try:
        count = await KnowledgeBase(
            create_session_factory(engine), HashingEmbedder()
        ).seed_runbooks()
    finally:
        await engine.dispose()
    print(f"seeded {count} runbooks")
    return 0


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # psycopg async
    raise SystemExit(asyncio.run(main()))
