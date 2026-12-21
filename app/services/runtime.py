"""Assembles the workflow runtime from its parts. One place, used by the API, worker and tests."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from langgraph.checkpoint.base import BaseCheckpointSaver
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.config import Settings
from app.graph.nodes import WorkflowDeps, WorkflowNodes
from app.graph.routing import Limits
from app.graph.workflow import compile_workflow
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder
from app.llm import LLMProvider, create_llm
from app.schemas.base import utcnow
from app.services.approvals import ApprovalService, ApprovalVerifier
from app.services.locks import ThreadLocks
from app.services.workflow_runner import WorkflowRunner
from app.tools.remediation_tools import RemediationBackend, RemediationRegistry
from app.tools.telemetry import TelemetryProvider


@dataclass(frozen=True)
class Runtime:
    runner: WorkflowRunner
    approvals: ApprovalService
    verifier: ApprovalVerifier
    registry: RemediationRegistry
    llm: LLMProvider
    knowledge: KnowledgeBase


def build_runtime(
    *,
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    telemetry: TelemetryProvider,
    backend: RemediationBackend,
    checkpointer: BaseCheckpointSaver[str] | None,
    clock: Callable[[], datetime] = utcnow,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    llm: LLMProvider | None = None,
    knowledge: KnowledgeBase | None = None,
    engine: AsyncEngine | None = None,
) -> Runtime:
    engine = engine or session_factory.kw["bind"]
    if not isinstance(engine, AsyncEngine):
        raise TypeError("session_factory must be bound to an AsyncEngine (needed for locks)")
    verifier = ApprovalVerifier(session_factory, clock)
    registry = RemediationRegistry(
        backend,
        verifier,
        timeout_seconds=settings.remediation_action_timeout_seconds,
        max_attempts=settings.remediation_max_attempts,
        clock=clock,
    )
    nodes = WorkflowNodes(
        WorkflowDeps(
            settings=settings,
            session_factory=session_factory,
            telemetry=telemetry,
            registry=registry,
            verifier=verifier,
            clock=clock,
            sleep=sleep,
            llm=llm or create_llm(settings),
            knowledge=knowledge or KnowledgeBase(session_factory, HashingEmbedder()),
        )
    )
    limits = Limits(
        max_investigation_retries=settings.max_investigation_retries,
        max_replans=settings.max_replans,
        max_invalid_resumes=settings.max_invalid_approval_resumes,
    )
    approvals = ApprovalService(
        session_factory, approval_ttl=timedelta(minutes=settings.approval_ttl_minutes), clock=clock
    )
    graph = compile_workflow(nodes, limits, checkpointer)
    assert nodes.d.llm is not None and nodes.d.knowledge is not None
    return Runtime(
        runner=WorkflowRunner(graph, session_factory, approvals, ThreadLocks(engine)),
        approvals=approvals,
        verifier=verifier,
        registry=registry,
        llm=nodes.d.llm,
        knowledge=nodes.d.knowledge,
    )
