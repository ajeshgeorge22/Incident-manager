"""Fixed-window rate limiting.

``RedisRateLimiter`` shares counters across API replicas (``INCR`` + ``EXPIRE`` in one pipeline).
``MemoryRateLimiter`` is for tests and single-process development.

If Redis is unavailable, a limit marked ``fail_closed`` (login) rejects the request, and the
others let it through with a warning: losing alert ingestion because the limiter is down would be
worse than briefly running unlimited.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

log = structlog.get_logger(__name__)


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int  # seconds until the window resets


class RateLimiterUnavailableError(Exception):
    pass


class RateLimiter(Protocol):
    async def hit(
        self, key: str, limit: int, window_seconds: int, *, fail_closed: bool = False
    ) -> RateDecision: ...


def _decision(count: int, limit: int, window: int, now: float) -> RateDecision:
    retry = int(window - (now % window)) or 1
    return RateDecision(count <= limit, limit, max(0, limit - count), retry)


class MemoryRateLimiter:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._counts: dict[tuple[str, int], int] = {}

    async def hit(
        self, key: str, limit: int, window_seconds: int, *, fail_closed: bool = False
    ) -> RateDecision:
        now = self._clock()
        bucket = (key, int(now // window_seconds))
        if len(self._counts) > 10_000:  # bound memory: drop expired windows
            current = int(now // window_seconds)
            self._counts = {k: v for k, v in self._counts.items() if k[1] >= current}
        self._counts[bucket] = self._counts.get(bucket, 0) + 1
        return _decision(self._counts[bucket], limit, window_seconds, now)


class RedisRateLimiter:
    def __init__(self, redis: Redis, clock: Callable[[], float] = time.time) -> None:
        self._redis = redis
        self._clock = clock

    async def hit(
        self, key: str, limit: int, window_seconds: int, *, fail_closed: bool = False
    ) -> RateDecision:
        now = self._clock()
        bucket = f"sentinel:rl:{key}:{int(now // window_seconds)}"
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.incr(bucket)
                pipe.expire(bucket, window_seconds + 1)
                count, _ = await pipe.execute()
        except (RedisError, OSError) as exc:
            if fail_closed:
                raise RateLimiterUnavailableError("rate limiter unavailable") from exc
            log.warning("rate_limiter_unavailable", key=key.split(":", 1)[0], error=str(exc))
            return RateDecision(True, limit, limit, window_seconds)
        return _decision(int(count), limit, window_seconds, now)
