"""Runs the incident workflow: start from an alert, resume after a human decision, reconcile.

Each incident is one LangGraph thread (``thread_id == incident_id``), checkpointed in Postgres, so a
workflow paused at the approval gate survives an application restart. Every graph invocation holds
the incident's advisory lock (:class:`~app.services.locks.ThreadLocks`), so the same thread never
runs twice at once, even across worker processes.

The only way to move past the approval gate is a recorded human decision: :meth:`submit_decision`
(or the API) records it through :class:`ApprovalService`, which checks role, plan version and hash,
and the thread is resumed with nothing but the ID of that record. The graph re-reads and
re-validates the record.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import structlog
from langchain_core.runnables import RunnableConfig
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.enums import ApprovalDecision, IncidentStatus
from app.graph.state import IncidentState
from app.models.incident import Incident as IncidentRow
from app.repositories import ApprovalRepository, PlanRepository
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from app.services.approvals import ApprovalConflictError, ApprovalService
from app.services.locks import ThreadLocks

log = structlog.get_logger(__name__)

#: Statuses in which an automated workflow may still be running.
_ACTIVE = frozenset(
    {
        IncidentStatus.DETECTED,
        IncidentStatus.INVESTIGATING,
        IncidentStatus.DIAGNOSING,
        IncidentStatus.PLANNING,
        IncidentStatus.AWAITING_APPROVAL,
        IncidentStatus.APPROVED,
        IncidentStatus.EXECUTING,
        IncidentStatus.ROLLING_BACK,
        IncidentStatus.VERIFYING,
        IncidentStatus.RESOLVED,
    }
)


@dataclass(frozen=True)
class WorkflowSnapshot:
    incident_id: uuid.UUID
    values: dict[str, Any]
    next_nodes: tuple[str, ...]
    interrupts: list[dict[str, Any]] = field(default_factory=list)

    @property
    def awaiting_approval(self) -> bool:
        return any(i.get("type") == "recovery_plan_approval" for i in self.interrupts)

    @property
    def finished(self) -> bool:
        return not self.next_nodes

    @property
    def exists(self) -> bool:
        return bool(self.values)


@dataclass(frozen=True)
class ReconcileReport:
    continued: list[uuid.UUID] = field(default_factory=list)  # stopped mid-run, now resumed
    decisions_applied: list[uuid.UUID] = field(default_factory=list)  # decided but not resumed
    busy: list[uuid.UUID] = field(default_factory=list)  # running elsewhere, skipped


class WorkflowRunner:
    def __init__(
        self,
        graph: CompiledStateGraph[IncidentState],
        session_factory: async_sessionmaker[AsyncSession],
        approvals: ApprovalService,
        locks: ThreadLocks,
        id_factory: Callable[[], uuid.UUID] = uuid.uuid4,
    ) -> None:
        self._graph = graph
        self._sessions = session_factory
        self._approvals = approvals
        self._locks = locks
        self._new_id = id_factory

    @staticmethod
    def _config(incident_id: uuid.UUID) -> RunnableConfig:
        return {"configurable": {"thread_id": str(incident_id)}, "recursion_limit": 60}

    async def _invoke(self, incident_id: uuid.UUID, value: Any) -> None:
        await self._graph.ainvoke(value, self._config(incident_id), durability="sync")

    async def start(
        self, payload: dict[str, Any], incident_id: uuid.UUID | None = None
    ) -> WorkflowSnapshot:
        """Process a new alert. Runs until the approval gate or the end of the workflow.

        Idempotent per ``incident_id``: a retried job continues the existing thread instead of
        starting it again.
        """
        incident_id = incident_id or self._new_id()
        async with self._locks.hold(incident_id):
            snap = await self.snapshot(incident_id)
            if not snap.exists:
                log.info("workflow_start", incident_id=str(incident_id))
                await self._invoke(
                    incident_id, {"incident_id": str(incident_id), "event_payload": payload}
                )
            elif not snap.finished and not snap.awaiting_approval:
                log.warning("workflow_start_continues_existing", incident_id=str(incident_id))
                await self._invoke(incident_id, None)
        return await self.snapshot(incident_id)

    async def submit_decision(
        self,
        incident_id: uuid.UUID,
        principal: Principal,
        decision: ApprovalDecision,
        request: ApprovalRequest,
    ) -> WorkflowSnapshot:
        """Record a human decision on the pending plan, then resume the paused workflow."""
        before = await self.snapshot(incident_id)
        if not before.awaiting_approval:
            raise ApprovalConflictError("the workflow is not waiting for an approval decision")
        record = await self._approvals.decide(incident_id, principal, decision, request)
        return await self.resume(incident_id, record.approval_id)

    async def resume(
        self, incident_id: uuid.UUID, approval_id: uuid.UUID | str
    ) -> WorkflowSnapshot:
        """Resume a paused thread. The value is only a reference; the graph validates it."""
        async with self._locks.hold(incident_id):
            await self._invoke(incident_id, Command(resume={"approval_id": str(approval_id)}))
        return await self.snapshot(incident_id)

    async def resume_decision(
        self, incident_id: uuid.UUID, approval_id: uuid.UUID
    ) -> WorkflowSnapshot | None:
        """Resume with a recorded decision, if it is still for the plan the thread waits on.

        Used by the worker. A stale or duplicate job (the reconciler got there first, or the plan
        has since been replaced) is dropped rather than counted as an invalid resume.
        """
        async with self._locks.hold(incident_id):
            snap = await self.snapshot(incident_id)
            if not snap.awaiting_approval:
                log.info("resume_skipped_not_waiting", incident_id=str(incident_id))
                return None
            if await self._pending_decision(incident_id) != approval_id:
                log.warning("resume_skipped_stale_decision", incident_id=str(incident_id))
                return None
            await self._invoke(incident_id, Command(resume={"approval_id": str(approval_id)}))
        return await self.snapshot(incident_id)

    async def snapshot(self, incident_id: uuid.UUID) -> WorkflowSnapshot:
        state = await self._graph.aget_state(self._config(incident_id))
        interrupts = [i.value for i in state.interrupts if isinstance(i.value, dict)]
        return WorkflowSnapshot(
            incident_id=incident_id,
            values=dict(state.values),
            next_nodes=tuple(state.next),
            interrupts=interrupts,
        )

    async def _pending_decision(self, incident_id: uuid.UUID) -> uuid.UUID | None:
        """The decision recorded for the current plan version, if any."""
        async with self._sessions() as session:
            plan = await PlanRepository(session).latest(incident_id)
            if plan is None:
                return None
            decisions = await ApprovalRepository(session).for_plan(plan.id)
        return decisions[0].id if len(decisions) == 1 else None

    async def reconcile(self) -> ReconcileReport:
        """Bring every active incident's thread back in line with the database.

        * A thread that stopped mid-run (process crash) continues from its last checkpoint.
        * A thread waiting at the gate whose decision is already recorded (the resume job was
          lost) is resumed with that decision.
        * A thread waiting with no decision is left alone: it is waiting for a human.
        * A thread locked by another worker is skipped.
        """
        async with self._sessions() as session:
            ids = list(
                await session.scalars(select(IncidentRow.id).where(IncidentRow.status.in_(_ACTIVE)))
            )
        report = ReconcileReport()
        for incident_id in ids:
            async with self._locks.hold(incident_id, wait=False) as acquired:
                if not acquired:
                    report.busy.append(incident_id)
                    continue
                snap = await self.snapshot(incident_id)
                if snap.finished:
                    continue
                if snap.awaiting_approval:
                    decision = await self._pending_decision(incident_id)
                    if decision is None:
                        continue
                    log.warning("workflow_applying_lost_decision", incident_id=str(incident_id))
                    await self._invoke(incident_id, Command(resume={"approval_id": str(decision)}))
                    report.decisions_applied.append(incident_id)
                    continue
                log.warning(
                    "workflow_recovering", incident_id=str(incident_id), next=snap.next_nodes
                )
                await self._invoke(incident_id, None)
                report.continued.append(incident_id)
        return report

    async def recover_incomplete(self) -> list[uuid.UUID]:
        """After a restart, continue workflows that stopped mid-run (not those awaiting a human)."""
        report = await self.reconcile()
        return report.continued + report.decisions_applied
