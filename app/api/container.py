"""Everything request handlers need, built once per process in the app lifespan."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db import create_engine, create_session_factory
from app.schemas.base import utcnow
from app.security.rate_limit import MemoryRateLimiter, RateLimiter, RedisRateLimiter
from app.services.approvals import ApprovalService
from app.services.dispatch import ArqDispatcher, InlineDispatcher, WorkflowDispatcher
from app.services.identity import IdentityService


@dataclass
class ApiServices:
    settings: Settings
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    identity: IdentityService
    approvals: ApprovalService
    dispatcher: WorkflowDispatcher
    limiter: RateLimiter
    clock: Callable[[], datetime]


ServicesFactory = Callable[[Settings], AbstractAsyncContextManager[ApiServices]]


@asynccontextmanager
async def default_services(settings: Settings) -> AsyncIterator[ApiServices]:
    """Production wiring: Postgres, Redis rate limits, and the arq queue (or inline execution)."""
    async with AsyncExitStack() as stack:
        engine = create_engine(settings)
        stack.push_async_callback(engine.dispose)
        sessions = create_session_factory(engine)
        clock = utcnow

        limiter: RateLimiter
        if settings.rate_limit_backend == "redis":
            redis = Redis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2)
            stack.push_async_callback(redis.aclose)
            limiter = RedisRateLimiter(redis)
        else:
            limiter = MemoryRateLimiter()

        dispatcher: WorkflowDispatcher
        if settings.workflow_dispatch == "arq":
            dispatcher = await ArqDispatcher.connect(settings.redis_url, settings.worker_queue_name)
        else:
            from app.host import WorkflowHost  # only inline mode runs workflows in the API

            host = await WorkflowHost.open(settings)
            stack.push_async_callback(host.close)
            dispatcher = InlineDispatcher(host.jobs)
        stack.push_async_callback(dispatcher.close)

        yield ApiServices(
            settings=settings,
            engine=engine,
            sessions=sessions,
            identity=IdentityService(sessions, settings, clock),
            approvals=ApprovalService(
                sessions, approval_ttl=timedelta(minutes=settings.approval_ttl_minutes), clock=clock
            ),
            dispatcher=dispatcher,
            limiter=limiter,
            clock=clock,
        )
