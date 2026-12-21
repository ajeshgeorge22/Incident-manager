"""End-to-end workflow fixtures: real Postgres, real LangGraph checkpointer, simulated world.

A migrated template database is built once per session, and every test gets its own copy
(``CREATE DATABASE ... TEMPLATE``): incidents, approvals and checkpoints never leak between tests.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import pytest
from alembic import command
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.enums import ActorType, ApprovalDecision, Role
from app.db.session import create_engine as create_async_engine
from app.db.session import create_session_factory
from app.graph.checkpoints import postgres_checkpointer
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder
from app.llm.fake import FakeLLM
from app.models import Incident, RemediationExecution
from app.repositories import AuditRepository
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from app.services.runtime import Runtime, build_runtime
from app.services.workflow_runner import WorkflowRunner, WorkflowSnapshot
from simulator.harness import SimClock, SimulationHarness
from tests.conftest import T0, service_missing
from tests.integration.conftest import ADMIN_URL, alembic_config

pytestmark = pytest.mark.integration

ALICE = Principal("alice", ActorType.USER, frozenset({Role.APPROVER}))
BOB = Principal("bob", ActorType.USER, frozenset({Role.RESPONDER}))
AGENT = Principal("recovery_planner", ActorType.AGENT, frozenset({Role.ADMIN}))


@pytest.fixture(scope="session")
def template_db() -> Iterator[str]:
    admin = create_engine(
        ADMIN_URL, isolation_level="AUTOCOMMIT", connect_args={"connect_timeout": 3}
    )
    try:
        with admin.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:
        admin.dispose()
        service_missing(
            f"PostgreSQL not reachable ({type(exc).__name__}); run: docker compose up -d postgres"
        )
    name = f"sentinel_wf_tmpl_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        command.upgrade(
            alembic_config(make_url(ADMIN_URL).set(database=name).render_as_string(False)), "head"
        )
        yield name
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def db_url(template_db: str) -> Iterator[str]:
    admin = create_engine(ADMIN_URL, isolation_level="AUTOCOMMIT")
    name = f"sentinel_wf_{uuid.uuid4().hex[:12]}"
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}" TEMPLATE "{template_db}"'))
    try:
        yield make_url(ADMIN_URL).set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


@dataclass
class World:
    """Everything a workflow test touches."""

    url: str
    settings: Settings
    engine: AsyncEngine
    sessions: async_sessionmaker[AsyncSession]
    harness: SimulationHarness
    clock: SimClock
    runtime: Runtime
    stack: AsyncExitStack
    llm: FakeLLM

    @property
    def runner(self) -> WorkflowRunner:
        return self.runtime.runner

    async def trigger(self, **alert: Any) -> WorkflowSnapshot:
        return await self.runner.start(self.harness.alert_payload(**alert))

    async def decide(
        self,
        snap: WorkflowSnapshot,
        decision: ApprovalDecision = ApprovalDecision.APPROVED,
        *,
        who: Principal = ALICE,
        comment: str | None = None,
    ) -> WorkflowSnapshot:
        plan = snap.values["recovery_plan"]
        request = ApprovalRequest(
            plan_version=plan["version"],
            plan_hash=snap.values["recovery_plan_hash"],
            comment=comment,
        )
        return await self.runner.submit_decision(snap.incident_id, who, decision, request)

    async def restart(self) -> None:
        """Simulate a process restart: new checkpointer pool, new graph, new runner."""
        self.runtime = await _make_runtime(
            self.stack, self.url, self.settings, self.sessions, self.harness, self.clock, self.llm
        )

    async def incident(self, incident_id: uuid.UUID) -> Incident:
        async with self.sessions() as s:
            row = await s.get(Incident, incident_id)
            assert row is not None
            return row

    async def executions(self) -> list[RemediationExecution]:
        async with self.sessions() as s:
            return list(
                await s.scalars(
                    select(RemediationExecution).order_by(RemediationExecution.started_at)
                )
            )

    async def count(self, model: Any) -> int:
        async with self.sessions() as s:
            return int(await s.scalar(select(func.count()).select_from(model)) or 0)

    async def audit_actions(self, incident_id: uuid.UUID) -> list[str]:
        async with self.sessions() as s:
            rows = await AuditRepository(s).for_incident(incident_id)
            return [r.action for r in rows]

    async def audit_chain_ok(self) -> bool:
        async with self.sessions() as s:
            return await AuditRepository(s).verify_chain()


async def _make_runtime(
    stack: AsyncExitStack,
    url: str,
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    harness: SimulationHarness,
    clock: SimClock,
    llm: FakeLLM,
) -> Runtime:
    checkpointer = await stack.enter_async_context(postgres_checkpointer(url, max_size=2))
    return build_runtime(
        settings=settings,
        session_factory=sessions,
        telemetry=harness.telemetry,
        backend=harness.environment,
        checkpointer=checkpointer,
        clock=clock,
        sleep=clock.sleep,
        llm=llm,
        knowledge=KnowledgeBase(sessions, HashingEmbedder()),
    )


async def make_world(
    db_url: str, *, broken_fix: bool = False, t0: datetime = T0, **overrides: Any
) -> World:
    settings = Settings(
        _env_file=None,
        database_url=db_url,
        verification_attempts=2,
        verification_interval_seconds=30,
        **overrides,
    )
    clock = SimClock(t0)
    harness = SimulationHarness.create(t0=t0, clock=clock, broken_fix=broken_fix)
    clock.advance(harness.scenario.alert.fires_at + 30)
    engine = create_async_engine(settings)
    sessions = create_session_factory(engine)
    await harness.seed_catalog(sessions)
    await KnowledgeBase(sessions, HashingEmbedder()).seed_runbooks()
    stack = AsyncExitStack()
    llm = FakeLLM()
    runtime = await _make_runtime(stack, db_url, settings, sessions, harness, clock, llm)
    return World(db_url, settings, engine, sessions, harness, clock, runtime, stack, llm)


@pytest.fixture
async def world(db_url: str) -> AsyncIterator[World]:
    w = await make_world(db_url)
    try:
        yield w
    finally:
        await w.stack.aclose()
        await w.engine.dispose()
