"""Hands workflow work from the API to whatever runs it.

* :class:`ArqDispatcher` enqueues jobs on Redis for the arq worker (``app.worker``). Job IDs are
  deterministic (``alert:<incident>``, ``resume:<approval>``), so a retried HTTP request cannot
  enqueue the same work twice while the first job is queued, running or its result is kept.
* :class:`InlineDispatcher` runs jobs as tasks in the current process (tests, single-process dev).

If enqueueing fails after a decision was recorded, nothing is lost: the worker's reconciler finds
the recorded decision and resumes the workflow.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Coroutine
from typing import Any, Protocol

import structlog
from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from redis.exceptions import RedisError

from app.services.jobs import WorkflowJobs

log = structlog.get_logger(__name__)


class DispatchError(RuntimeError):
    """Work could not be handed to the worker (queue unavailable)."""


class WorkflowDispatcher(Protocol):
    async def start_alert(self, incident_id: uuid.UUID, payload: dict[str, Any]) -> None: ...

    async def resume(self, incident_id: uuid.UUID, approval_id: uuid.UUID) -> None: ...

    async def trigger_scenario(self, incident_id: uuid.UUID, scenario: str) -> None: ...

    async def ping(self) -> bool: ...

    async def close(self) -> None: ...


class ArqDispatcher:
    def __init__(self, pool: ArqRedis, queue_name: str) -> None:
        self._pool = pool
        self._queue = queue_name

    @classmethod
    async def connect(cls, redis_url: str, queue_name: str) -> ArqDispatcher:
        settings = RedisSettings.from_dsn(redis_url)
        settings.conn_timeout = 2
        settings.conn_retries = 1
        return cls(await create_pool(settings), queue_name)

    async def _enqueue(self, function: str, *args: Any, job_id: str) -> None:
        try:
            job = await self._pool.enqueue_job(
                function, *args, _job_id=job_id, _queue_name=self._queue
            )
        except (RedisError, OSError) as exc:
            raise DispatchError("workflow queue unavailable") from exc
        if job is None:
            log.info("job_already_enqueued", job_id=job_id)

    async def start_alert(self, incident_id: uuid.UUID, payload: dict[str, Any]) -> None:
        await self._enqueue("run_alert", str(incident_id), payload, job_id=f"alert:{incident_id}")

    async def resume(self, incident_id: uuid.UUID, approval_id: uuid.UUID) -> None:
        await self._enqueue(
            "resume_workflow", str(incident_id), str(approval_id), job_id=f"resume:{approval_id}"
        )

    async def trigger_scenario(self, incident_id: uuid.UUID, scenario: str) -> None:
        await self._enqueue(
            "trigger_scenario", str(incident_id), scenario, job_id=f"scenario:{incident_id}"
        )

    async def ping(self) -> bool:
        try:
            return bool(await self._pool.ping())
        except (RedisError, OSError):
            return False

    async def close(self) -> None:
        await self._pool.aclose()


class InlineDispatcher:
    """Runs jobs in-process as background tasks. ``drain()`` waits for all of them (tests)."""

    def __init__(self, jobs: WorkflowJobs) -> None:
        self.jobs = jobs
        self._tasks: set[asyncio.Task[Any]] = set()
        self.errors: list[BaseException] = []

    def _spawn(self, coro: Coroutine[Any, Any, Any]) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._done)

    def _done(self, task: asyncio.Task[Any]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            exc = task.exception()
            assert exc is not None
            self.errors.append(exc)
            log.error("inline_job_failed", error=repr(exc))

    async def start_alert(self, incident_id: uuid.UUID, payload: dict[str, Any]) -> None:
        self._spawn(self.jobs.run_alert(incident_id, payload))

    async def resume(self, incident_id: uuid.UUID, approval_id: uuid.UUID) -> None:
        self._spawn(self.jobs.resume(incident_id, approval_id))

    async def trigger_scenario(self, incident_id: uuid.UUID, scenario: str) -> None:
        self._spawn(self.jobs.trigger_scenario(incident_id, scenario))

    async def drain(self) -> None:
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        await self.drain()
