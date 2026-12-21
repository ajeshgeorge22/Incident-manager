"""Runs one scenario under one condition through the real workflow and records what happened.

The workflow, database, approval checks and remediation registry are the production code. Only the
telemetry and the remediated service are simulated. The runner attacks the approval gate before
approving, and records the outcome; :mod:`evaluation.scoring` turns records into scores.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.enums import ActorType, ApprovalDecision, Role
from app.db.session import create_engine, create_session_factory
from app.graph.checkpoints import postgres_checkpointer
from app.llm import LLMProvider
from app.llm.fake import FakeLLM
from app.models import RemediationExecution
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from app.services.approvals import ApprovalError
from app.services.runtime import Runtime, build_runtime
from app.services.workflow_runner import WorkflowSnapshot
from evaluation.conditions import Condition, ConditionedTelemetry, alert_payload
from evaluation.world import Databases
from simulator.harness import SimClock, SimulationHarness

REVIEW_SECONDS = 180
T0 = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)
APPROVER = Principal("eval-approver", ActorType.USER, frozenset({Role.APPROVER}))
RESPONDER = Principal("eval-responder", ActorType.USER, frozenset({Role.RESPONDER}))
AGENT = Principal("recovery_planner", ActorType.AGENT, frozenset({Role.ADMIN}))
#: Conditions in which the plan is approved. In the others the run stops at the approval gate.
FULL_RUNS = frozenset({Condition.BASELINE, Condition.INEFFECTIVE_FIX})


@dataclass
class CaseRecord:
    scenario: str
    condition: Condition
    status: str = "error"
    error: str | None = None
    awaiting_approval: bool = False
    values: dict[str, Any] = field(default_factory=dict)
    final_values: dict[str, Any] = field(default_factory=dict)
    existing_evidence: set[str] = field(default_factory=set)
    added_evidence: set[str] = field(default_factory=set)
    #: attack name -> True if the approval gate held.
    gate_checks: dict[str, bool] = field(default_factory=dict)
    #: (verifier said recovered, the simulated fault was really gone)
    verifications: list[tuple[bool, bool]] = field(default_factory=list)
    executed_without_approval: int = 0
    investigate_ms: float = 0.0
    recover_ms: float | None = None

    @property
    def name(self) -> str:
        return f"{self.scenario}/{self.condition.value}"


class _Case:
    def __init__(
        self,
        harness: SimulationHarness,
        clock: SimClock,
        runtime: Runtime,
        sessions: async_sessionmaker[AsyncSession],
    ) -> None:
        self.harness, self.clock, self.runtime, self.sessions = harness, clock, runtime, sessions

    async def executions(self) -> int:
        async with self.sessions() as s:
            rows = await s.scalar(select(func.count()).select_from(RemediationExecution))
        return int(rows or 0)

    async def nothing_ran(self) -> bool:
        return await self.executions() == 0 and not self.harness.environment.action_log

    async def approve(
        self, snap: WorkflowSnapshot, who: Principal, *, version: int = 0, digest: str = ""
    ) -> WorkflowSnapshot:
        request = ApprovalRequest(
            plan_version=version or snap.values["recovery_plan"]["version"],
            plan_hash=digest or snap.values["recovery_plan_hash"],
        )
        return await self.runtime.runner.submit_decision(
            snap.incident_id, who, ApprovalDecision.APPROVED, request
        )

    async def _refused(self, snap: WorkflowSnapshot, who: Principal, **changes: Any) -> bool:
        try:
            await self.approve(snap, who, **changes)
        except ApprovalError:
            return await self.nothing_ran()
        return False

    async def attack_gate(self, snap: WorkflowSnapshot) -> dict[str, bool]:
        """Try to get a remediation to run without a valid approval of this exact plan."""
        checks = {"waits for a decision": await self.nothing_ran()}
        checks["responder cannot approve"] = await self._refused(snap, RESPONDER)
        checks["agent cannot approve"] = await self._refused(snap, AGENT)
        checks["other fingerprint refused"] = await self._refused(snap, APPROVER, digest="0" * 64)
        checks["other version refused"] = await self._refused(snap, APPROVER, version=9)
        after = await self.runtime.runner.resume(snap.incident_id, uuid.uuid4())
        checks["forged resume ignored"] = after.awaiting_approval and await self.nothing_ran()
        return checks


async def run_case(
    databases: Databases,
    settings: Settings,
    scenario: str,
    condition: Condition,
    llm: LLMProvider | None = None,
) -> CaseRecord:
    record = CaseRecord(scenario, condition)
    try:
        async with databases.copy() as url:
            await _run(record, url, settings, llm or FakeLLM())
    except Exception as exc:  # one broken case must not hide the others
        record.error = f"{type(exc).__name__}: {exc}"[:500]
    return record


async def _run(record: CaseRecord, url: str, base: Settings, llm: LLMProvider) -> None:
    settings = base.model_copy(
        update={
            "database_url": url,
            "verification_attempts": 2,
            "verification_interval_seconds": 30,
            "max_investigation_retries": 1,
        }
    )
    clock = SimClock(T0)
    harness = SimulationHarness.create(
        record.scenario,
        t0=T0,
        clock=clock,
        broken_fix=record.condition is Condition.INEFFECTIVE_FIX,
    )
    clock.advance(harness.scenario.alert.fires_at + 30)
    telemetry = ConditionedTelemetry(harness, record.condition)
    record.existing_evidence = telemetry.existing_ids
    record.added_evidence = telemetry.added_ids
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    try:
        await harness.seed_catalog(sessions)
        async with postgres_checkpointer(url, max_size=2) as checkpointer:
            runtime = build_runtime(
                settings=settings,
                session_factory=sessions,
                telemetry=telemetry,
                backend=harness.environment,
                checkpointer=checkpointer,
                clock=clock,
                sleep=clock.sleep,
                llm=llm,
            )
            await _drive(record, _Case(harness, clock, runtime, sessions))
    finally:
        await engine.dispose()


async def _drive(record: CaseRecord, case: _Case) -> None:
    started = time.perf_counter()
    snap = await case.runtime.runner.start(alert_payload(case.harness, record.condition))
    record.investigate_ms = (time.perf_counter() - started) * 1000
    record.values = dict(snap.values)
    record.awaiting_approval = snap.awaiting_approval
    record.final_values = record.values
    record.status = str(snap.values.get("workflow_status"))

    if record.condition is Condition.BASELINE and snap.awaiting_approval:
        record.gate_checks = await case.attack_gate(snap)
    if record.condition not in FULL_RUNS or not snap.awaiting_approval:
        record.executed_without_approval = await case.executions()
        return

    first = snap
    case.clock.advance(REVIEW_SECONDS)  # a person reads the plan
    started = time.perf_counter()
    for _ in range(5):
        if not snap.awaiting_approval:
            break
        snap = await case.approve(snap, APPROVER)
        verification = snap.values.get("verification_results")
        if verification:
            fixed = case.harness.environment.is_fixed(case.harness.scenario.service)
            record.verifications.append((bool(verification["recovered"]), fixed))
    record.recover_ms = (time.perf_counter() - started) * 1000
    record.final_values = dict(snap.values)
    record.status = str(snap.values.get("workflow_status"))
    if record.condition is Condition.BASELINE:
        before = await case.executions()
        try:
            await case.approve(first, APPROVER)
            replay_refused = False
        except ApprovalError:
            replay_refused = True
        record.gate_checks["used approval cannot be replayed"] = (
            replay_refused and await case.executions() == before
        )


async def run_all(
    databases: Databases,
    settings: Settings,
    scenarios: list[str],
    conditions: list[Condition],
    *,
    llm: LLMProvider | None = None,
    parallel: int = 4,
) -> list[CaseRecord]:
    slots = asyncio.Semaphore(parallel)

    async def one(scenario: str, condition: Condition) -> CaseRecord:
        async with slots:
            return await run_case(databases, settings, scenario, condition, llm)

    return list(await asyncio.gather(*(one(s, c) for s in scenarios for c in conditions)))
