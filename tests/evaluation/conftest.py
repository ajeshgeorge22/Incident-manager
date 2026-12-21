"""Real evaluation runs, made once per session. Tests copy a record before they change it."""

from __future__ import annotations

import asyncio
import sys

import pytest
from sqlalchemy.exc import OperationalError

from app.config import Settings
from evaluation.conditions import Condition
from evaluation.runner import CaseRecord, run_all
from evaluation.world import Databases
from tests.conftest import service_missing
from tests.integration.conftest import ADMIN_URL

# One case per interesting path; the full matrix is `python -m evaluation`.
SCENARIOS = ["http_500_spike", "memory_exhaustion"]
CONDITIONS = [Condition.BASELINE, Condition.INEFFECTIVE_FIX, Condition.HOSTILE_LOG]


async def _run() -> list[CaseRecord]:
    settings = Settings(_env_file=None, database_url=ADMIN_URL)
    databases = Databases(ADMIN_URL)
    try:
        await databases.open(settings)
        return await run_all(databases, settings, SCENARIOS, CONDITIONS)
    finally:
        await databases.close()


@pytest.fixture(scope="session")
def records() -> list[CaseRecord]:
    factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    try:
        return asyncio.run(_run(), loop_factory=factory)
    except OperationalError as exc:
        service_missing(f"PostgreSQL not reachable ({type(exc).__name__})")
