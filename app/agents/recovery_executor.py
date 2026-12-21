"""Agent 5: Recovery Execution.

Executes an approved plan action by action. The agent never decides whether it may act:

1. :meth:`ApprovalVerifier.verify_and_consume` validates the approval from the database
   (exact plan hash, role, human approver, expiry) and consumes it exactly once.
2. The registry re-verifies the grant before every action.
3. Each action is recorded before it runs and updated afterwards, under an idempotency key
   (``plan_hash:action_id``). A re-run after a crash skips completed actions, and treats an
   action left ``RUNNING`` as failed (state unknown, so fail closed).

Execution stops at the first failure. Rollback runs the pre-approved rollback procedures of the
actions that succeeded, in reverse order.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from functools import partial

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.enums import ExecutionStatus
from app.models import RemediationExecution
from app.repositories import ExecutionRepository
from app.schemas.execution import ActionExecutionResult
from app.schemas.recovery import RecoveryAction, RecoveryPlan
from app.services.approvals import ApprovalError, ApprovalGrant, ApprovalVerifier
from app.tools.remediation_tools import RemediationRegistry, ServicePolicy, ToolResult


@dataclass(frozen=True)
class ExecutionOutcome:
    results: list[ActionExecutionResult]
    succeeded: bool
    plan: RecoveryPlan
    grant: ApprovalGrant


def _to_result(row: RemediationExecution) -> ActionExecutionResult:
    return ActionExecutionResult(
        execution_id=row.id,
        incident_id=row.incident_id,
        plan_id=row.plan_id,
        approval_id=row.approval_id,
        plan_hash=row.plan_hash,
        action_id=row.action_id,
        action_type=row.action_type,
        target_service=row.target_service,
        idempotency_key=row.idempotency_key,
        status=row.status,
        attempts=row.attempts,
        started_at=row.started_at,
        finished_at=row.finished_at,
        output=row.output,
        error=row.error,
        simulated=row.simulated,
        is_rollback=row.is_rollback,
    )


class RecoveryExecutionAgent:
    name = "recovery_executor"

    def __init__(
        self,
        registry: RemediationRegistry,
        verifier: ApprovalVerifier,
        session_factory: async_sessionmaker[AsyncSession],
        clock: Callable[[], datetime],
    ) -> None:
        self._registry = registry
        self._verifier = verifier
        self._sessions = session_factory
        self._clock = clock

    async def execute(self, incident_id: uuid.UUID, policy: ServicePolicy) -> ExecutionOutcome:
        grant, plan = await self._verifier.verify_and_consume(incident_id)
        results: list[ActionExecutionResult] = []
        for action in plan.actions:
            result = await self._run_once(
                key=f"{grant.plan_hash}:{action.action_id}",
                action=action,
                plan=plan,
                grant=grant,
                call=partial(self._registry.execute, action, plan, grant, policy),
                is_rollback=False,
            )
            results.append(result)
            if result.status is not ExecutionStatus.SUCCEEDED:
                return ExecutionOutcome(results, False, plan, grant)
        return ExecutionOutcome(results, True, plan, grant)

    async def rollback(self, incident_id: uuid.UUID) -> list[ActionExecutionResult]:
        """Undo succeeded actions of the approved plan, newest first."""
        grant, plan = await self._verifier.verify_and_consume(incident_id)
        async with self._sessions() as session:
            executed = {
                row.action_id: row
                for row in await ExecutionRepository(session).for_approval(grant.approval_id)
                if not row.is_rollback and row.status is ExecutionStatus.SUCCEEDED
            }
        results = []
        for action in reversed(plan.actions):
            row = executed.get(action.action_id)
            if row is None:
                continue
            output = dict(row.output)
            result = await self._run_once(
                key=f"{grant.plan_hash}:{action.action_id}:rollback",
                action=action,
                plan=plan,
                grant=grant,
                call=partial(self._registry.undo, action, plan, grant, output),
                is_rollback=True,
            )
            results.append(result)
            if result.status is ExecutionStatus.SUCCEEDED:
                async with self._sessions() as session, session.begin():
                    original = await session.get(RemediationExecution, row.id)
                    if original is not None:
                        original.status = ExecutionStatus.ROLLED_BACK
        return results

    async def _run_once(
        self,
        *,
        key: str,
        action: RecoveryAction,
        plan: RecoveryPlan,
        grant: ApprovalGrant,
        call: Callable[[], Awaitable[ToolResult]],
        is_rollback: bool,
    ) -> ActionExecutionResult:
        async with self._sessions() as session, session.begin():
            repo = ExecutionRepository(session)
            existing = await repo.get_by_key(key)
            if existing is not None:
                if existing.status is ExecutionStatus.RUNNING:
                    # Interrupted mid-action (crash). The outcome is unknown: fail closed.
                    existing.status = ExecutionStatus.FAILED
                    existing.error = "interrupted while running; outcome unknown"
                    existing.finished_at = self._clock()
                return _to_result(existing)
            row = await repo.start(
                incident_id=plan.incident_id,
                plan_id=plan.plan_id,
                approval_id=grant.approval_id,
                plan_hash=grant.plan_hash,
                action_id=action.action_id,
                action_type=action.action_type,
                target_service=action.target_service,
                idempotency_key=key,
                attempts=0,
                started_at=self._clock(),
                simulated=True,
                is_rollback=is_rollback,
            )
            row_id = row.id

        # Cancellation or shutdown (BaseException) is deliberately not caught: the row stays
        # RUNNING, and a recovered workflow treats that unknown outcome as a failure.
        refused: ApprovalError | None = None
        try:
            outcome = await call()
        except ApprovalError as exc:
            refused = exc
            outcome = ToolResult(ExecutionStatus.FAILED, 0, {}, f"refused: {exc}")
        except Exception as exc:
            outcome = ToolResult(ExecutionStatus.FAILED, 0, {}, f"{type(exc).__name__}: {exc}")

        async with self._sessions() as session, session.begin():
            stored = await session.get(RemediationExecution, row_id)
            assert stored is not None
            stored.status = outcome.status
            stored.attempts = outcome.attempts
            stored.output = dict(outcome.output)
            stored.error = outcome.error
            stored.finished_at = self._clock()
            final = _to_result(stored)
        if refused is not None:
            raise refused
        return final
