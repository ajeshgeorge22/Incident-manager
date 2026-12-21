"""Composition root for processes that run workflows (the arq worker, or the API in inline mode).

Builds the database engine, the LangGraph Postgres checkpointer, the telemetry and remediation
backends, the LLM provider and the runtime, and tears them down in reverse order.

* ``telemetry_provider=simulated``: scenario fixtures in memory (:class:`SimulatedWorld`).
* ``telemetry_provider=live``: Prometheus, Loki and Tempo for evidence; the demo services'
  control plane for remediation; faults injected into the running demo services.
* ``mcp_config_path``: evidence kinds configured there are read from MCP servers instead.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import datetime

import httpx
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.db import create_engine, create_session_factory
from app.graph.checkpoints import postgres_checkpointer
from app.llm import LLMProvider
from app.schemas.base import utcnow
from app.services.jobs import ScenarioLauncher, WorkflowJobs
from app.services.runtime import Runtime, build_runtime
from app.tools.demo_remediation import DemoServiceBackend
from app.tools.live_telemetry import LiveTelemetryProvider
from app.tools.mcp_config import load_mcp_config
from app.tools.mcp_telemetry import McpTelemetry
from app.tools.remediation_tools import RemediationBackend
from app.tools.telemetry import RedactingTelemetry, TelemetryProvider
from simulator.live import LiveScenarioLauncher
from simulator.world import SimulatedWorld


@dataclass
class WorkflowHost:
    settings: Settings
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    runtime: Runtime
    jobs: WorkflowJobs
    world: SimulatedWorld | None
    _stack: AsyncExitStack

    @classmethod
    async def open(
        cls,
        settings: Settings,
        *,
        clock: Callable[[], datetime] = utcnow,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        llm: LLMProvider | None = None,
    ) -> WorkflowHost:
        stack = AsyncExitStack()
        try:
            engine = create_engine(settings)
            stack.push_async_callback(engine.dispose)
            sessions = create_session_factory(engine)
            checkpointer = await stack.enter_async_context(
                postgres_checkpointer(settings.database_url)
            )
            world: SimulatedWorld | None = None
            telemetry: TelemetryProvider
            backend: RemediationBackend
            launcher: ScenarioLauncher
            if settings.telemetry_provider == "live":
                client = httpx.AsyncClient(timeout=settings.telemetry_http_timeout_seconds)
                stack.push_async_callback(client.aclose)
                telemetry = LiveTelemetryProvider(
                    client,
                    prometheus_url=settings.prometheus_url,
                    loki_url=settings.loki_url,
                    tempo_url=settings.tempo_url,
                )
                token = (
                    settings.demo_admin_token.get_secret_value()
                    if settings.demo_admin_token
                    else ""
                )
                backend = DemoServiceBackend(client, settings.demo_service_urls, token)
                live = LiveScenarioLauncher(client, settings.demo_service_urls, token)
                await live.seed_catalogs(sessions)
                launcher = live
            else:
                world = SimulatedWorld(clock)
                telemetry, backend, launcher = world, world, world
            if settings.mcp_config_path is not None:
                # Read at start-up: an invalid file stops the process instead of failing later.
                telemetry = McpTelemetry(telemetry, load_mcp_config(settings.mcp_config_path))
            if settings.mcp_config_path is not None or settings.telemetry_provider == "live":
                telemetry = RedactingTelemetry(telemetry)  # real systems: mask secrets and PII
            runtime = build_runtime(
                settings=settings,
                session_factory=sessions,
                telemetry=telemetry,
                backend=backend,
                checkpointer=checkpointer,
                clock=clock,
                sleep=sleep,
                llm=llm,
                engine=engine,
            )
        except BaseException:
            await stack.aclose()
            raise
        jobs = WorkflowJobs(runtime, sessions, launcher)
        return cls(settings, engine, sessions, runtime, jobs, world, stack)

    async def close(self) -> None:
        await self._stack.aclose()
