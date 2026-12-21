from __future__ import annotations

from typing import Any

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.security.rate_limit import (
    MemoryRateLimiter,
    RateLimiterUnavailableError,
    RedisRateLimiter,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000_040.0  # 20 s into a 60 s window (1_000_020 is a boundary)

    def __call__(self) -> float:
        return self.now


async def test_memory_limiter_allows_up_to_the_limit_then_blocks() -> None:
    clock = FakeClock()
    limiter = MemoryRateLimiter(clock)
    decisions = [await limiter.hit("api:user:alice", 3, 60) for _ in range(4)]
    assert [d.allowed for d in decisions] == [True, True, True, False]
    assert decisions[2].remaining == 0
    assert decisions[3].retry_after == 40  # until the window ends

    # Keys are independent, and a new window starts fresh.
    assert (await limiter.hit("api:user:bob", 3, 60)).allowed
    clock.now += 40
    assert (await limiter.hit("api:user:alice", 3, 60)).allowed


class BrokenPipeline:
    async def __aenter__(self) -> BrokenPipeline:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    def incr(self, key: str) -> None: ...

    def expire(self, key: str, seconds: int) -> None: ...

    async def execute(self) -> list[Any]:
        raise RedisConnectionError("redis is down")


class BrokenRedis:
    def pipeline(self, transaction: bool = True) -> BrokenPipeline:
        return BrokenPipeline()


async def test_redis_outage_fails_open_by_default_and_closed_for_login() -> None:
    limiter = RedisRateLimiter(BrokenRedis(), FakeClock())  # type: ignore[arg-type]
    assert (await limiter.hit("events:service:am", 10, 60)).allowed
    with pytest.raises(RateLimiterUnavailableError):
        await limiter.hit("login:1.2.3.4:alice", 10, 60, fail_closed=True)
