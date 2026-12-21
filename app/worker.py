"""arq worker: runs the LangGraph incident workflow in the background.

    arq app.worker.WorkerSettings

Jobs (enqueued by :class:`~app.services.dispatch.ArqDispatcher`):

* ``run_alert(incident_id, payload)``: detection through to the approval gate (or closure).
* ``resume_workflow(incident_id, approval_id)``: continue after a recorded human decision.
* ``trigger_scenario(incident_id, name)``: start a simulated incident, then ``run_alert``.
* ``reconcile`` (cron, and once at startup): continue threads interrupted by a crash, and apply
  decisions whose resume job was lost.

Jobs are not retried automatically: every job is safe to re-run, and the reconciler, not a blind
retry, is what recovers interrupted work.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from arq import cron
from arq.connections import RedisSettings
from arq.worker import func

from app.config import get_settings
from app.core.logging import configure_logging
from app.host import WorkflowHost
from app.observability import configure_tracing, shutdown_tracing, start_metrics_server

log = structlog.get_logger(__name__)


def _host(ctx: dict[str, Any]) -> WorkflowHost:
    host = ctx["host"]
    assert isinstance(host, WorkflowHost)
    return host


async def startup(ctx: dict[str, Any]) -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    if settings.metrics_port is not None:
        start_metrics_server(settings.metrics_port)
    configure_tracing(settings, "sentinelai-worker")
    ctx["host"] = await WorkflowHost.open(settings)
    log.info(
        "worker_started", llm_provider=settings.llm_provider, telemetry=settings.telemetry_provider
    )


async def shutdown(ctx: dict[str, Any]) -> None:
    host = ctx.get("host")
    if isinstance(host, WorkflowHost):
        await host.close()
    shutdown_tracing()


async def run_alert(ctx: dict[str, Any], incident_id: str, payload: dict[str, Any]) -> str:
    return await _host(ctx).jobs.run_alert(uuid.UUID(incident_id), payload)


async def resume_workflow(ctx: dict[str, Any], incident_id: str, approval_id: str) -> str:
    return await _host(ctx).jobs.resume(uuid.UUID(incident_id), uuid.UUID(approval_id))


async def trigger_scenario(ctx: dict[str, Any], incident_id: str, name: str) -> str:
    return await _host(ctx).jobs.trigger_scenario(uuid.UUID(incident_id), name)


async def reconcile(ctx: dict[str, Any]) -> dict[str, list[str]]:
    report = await _host(ctx).jobs.reconcile()
    return {
        "continued": [str(i) for i in report.continued],
        "decisions_applied": [str(i) for i in report.decisions_applied],
        "busy": [str(i) for i in report.busy],
    }


_settings = get_settings()


class WorkerSettings:
    functions = [  # noqa: RUF012 - arq reads class attributes
        func(run_alert, max_tries=1),
        func(resume_workflow, max_tries=1),
        func(trigger_scenario, max_tries=1),
    ]
    cron_jobs = [  # noqa: RUF012
        cron(
            reconcile,
            minute=set(range(0, 60, _settings.reconcile_interval_minutes)),
            run_at_startup=True,
            unique=True,
            timeout=_settings.worker_job_timeout_seconds,
        )
    ]
    on_startup = startup
    on_shutdown = shutdown
    redis_settings = RedisSettings.from_dsn(_settings.redis_url)
    queue_name = _settings.worker_queue_name
    max_jobs = _settings.worker_max_jobs
    job_timeout = _settings.worker_job_timeout_seconds
    keep_result = 3600
    health_check_interval = 20  # read by `arq --check` (the container healthcheck)
