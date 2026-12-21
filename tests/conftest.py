from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import NoReturn

import pytest

# Tests must never pick up a developer's real .env secrets or providers.
os.environ.setdefault("SENTINEL_ENV", "test")
os.environ.setdefault("SENTINEL_LLM_PROVIDER", "fake")

T0 = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)


def service_missing(reason: str) -> NoReturn:
    """Skip a test whose database or Redis is not running; in CI that is a failure instead."""
    if os.environ.get("SENTINEL_TEST_REQUIRE_SERVICES"):
        pytest.fail(reason)
    pytest.skip(reason)


if sys.platform == "win32":
    # psycopg's async driver cannot run on Windows' default Proactor event loop.
    def pytest_asyncio_loop_factories(
        config: pytest.Config, item: pytest.Item
    ) -> dict[str, Callable[[], asyncio.AbstractEventLoop]]:
        return {"selector": asyncio.SelectorEventLoop}


@pytest.fixture
def t0() -> datetime:
    return T0
