"""The arq path end to end: enqueue on real Redis, process with a real arq ``Worker``."""

from __future__ import annotations

import os
import signal
import uuid
from collections.abc import AsyncIterator

import pytest
from arq.connections import RedisSettings
from arq.worker import Worker, func
from redis.asyncio import Redis

from app import worker as worker_module
from app.core.enums import ActorType, ApprovalDecision, Role
from app.host import WorkflowHost
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder
from app.llm.fake import FakeLLM
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from app.services.dispatch import ArqDispatcher
from simulator.harness import SimClock
from tests.api.conftest import api_settings
from tests.conftest import T0, service_missing

pytestmark = pytest.mark.integration

REDIS_URL = os.environ.get("SENTINEL_TEST_REDIS_URL", "redis://127.0.0.1:6379/15")


@pytest.fixture
async def redis_url() -> AsyncIterator[str]:
    client = Redis.from_url(REDIS_URL, socket_connect_timeout=2)
    try:
        await client.ping()
    except Exception as exc:
        service_missing(
            f"Redis not reachable ({type(exc).__name__}); run: docker compose up -d redis"
        )
    finally:
        await client.aclose()
    yield REDIS_URL


async def _run_burst(host: WorkflowHost, queue: str) -> Worker:
    """Process everything queued, then release the worker's Redis pool."""
    w = _worker(host, queue)
    await w.main()
    if hasattr(signal, "SIGUSR1"):
        await w.close()
    else:  # arq's close() signals itself with SIGUSR1, which Windows lacks; burst work is done
        await w.pool.delete(w.health_check_key)
        await w.pool.aclose()
    return w


def _worker(host: WorkflowHost, queue: str) -> Worker:
    return Worker(
        functions=[
            func(worker_module.run_alert, max_tries=1),
            func(worker_module.resume_workflow, max_tries=1),
            func(worker_module.trigger_scenario, max_tries=1),
        ],
        redis_settings=RedisSettings.from_dsn(REDIS_URL),
        queue_name=queue,
        burst=True,  # process what is queued, then return
        ctx={"host": host},
        handle_signals=False,
        poll_delay=0.05,
        keep_result=60,
    )


async def test_jobs_flow_through_redis_and_an_arq_worker(db_url: str, redis_url: str) -> None:
    queue = f"sentinel:test:{uuid.uuid4().hex[:8]}"
    settings = api_settings(db_url, workflow_dispatch="arq", worker_queue_name=queue)
    clock = SimClock(T0)
    host = await WorkflowHost.open(settings, clock=clock, sleep=clock.sleep, llm=FakeLLM())
    dispatcher = await ArqDispatcher.connect(redis_url, queue)
    try:
        await KnowledgeBase(host.sessions, HashingEmbedder()).seed_runbooks()
        assert await dispatcher.ping()

        ref = uuid.uuid4()
        await dispatcher.trigger_scenario(ref, "db_connection_exhaustion")
        await dispatcher.trigger_scenario(ref, "db_connection_exhaustion")  # duplicate: dropped

        w = await _run_burst(host, queue)
        assert w.jobs_complete == 1 and w.jobs_failed == 0

        snap = await host.runtime.runner.snapshot(ref)
        assert snap.awaiting_approval

        plan = snap.values["recovery_plan"]
        record = await host.runtime.approvals.decide(
            ref,
            Principal("alice", ActorType.USER, frozenset({Role.APPROVER})),
            ApprovalDecision.APPROVED,
            ApprovalRequest(
                plan_version=plan["version"], plan_hash=snap.values["recovery_plan_hash"]
            ),
        )
        await dispatcher.resume(ref, record.approval_id)
        await dispatcher.resume(ref, record.approval_id)  # a retried HTTP request: dropped

        w = await _run_burst(host, queue)
        assert w.jobs_complete == 1 and w.jobs_failed == 0

        done = await host.runtime.runner.snapshot(ref)
        assert done.finished and done.values["workflow_status"] == "closed"
    finally:
        await dispatcher.close()
        await host.close()
