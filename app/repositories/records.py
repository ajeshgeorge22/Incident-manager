"""Findings, recovery plans, approvals, executions and postmortems."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import ExecutionStatus, PlanStatus
from app.models import (
    ApprovalRecordRow,
    IncidentPostmortem,
    InvestigationFinding,
    RecoveryPlanRecord,
    RemediationExecution,
)
from app.schemas.approval import ApprovalRecord
from app.schemas.recovery import RecoveryPlan


class PlanConflictError(RuntimeError):
    """A plan version already exists with different content."""


class FindingRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def upsert(
        self,
        *,
        incident_id: uuid.UUID,
        finding_type: str,
        agent: str,
        attempt: int,
        evidence_ids: list[str],
        confidence: float | None,
        payload: dict[str, Any],
    ) -> None:
        values = {
            "evidence_ids": evidence_ids,
            "confidence": confidence,
            "payload": payload,
            "agent": agent,
        }
        stmt = insert(InvestigationFinding).values(
            id=uuid.uuid4(),
            incident_id=incident_id,
            finding_type=finding_type,
            attempt=attempt,
            **values,
        )
        await self.s.execute(
            stmt.on_conflict_do_update(
                constraint="uq_investigation_findings_incident_id_finding_type_attempt",
                set_=values,
            )
        )


class PlanRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def latest(self, incident_id: uuid.UUID) -> RecoveryPlanRecord | None:
        return await self.s.scalar(
            select(RecoveryPlanRecord)
            .where(RecoveryPlanRecord.incident_id == incident_id)
            .order_by(RecoveryPlanRecord.version.desc())
            .limit(1)
        )

    async def get(self, plan_id: uuid.UUID) -> RecoveryPlanRecord | None:
        return await self.s.get(RecoveryPlanRecord, plan_id)

    async def create_version(
        self, plan: RecoveryPlan, plan_hash: str, created_by: str
    ) -> RecoveryPlanRecord:
        """Store a new immutable plan version and supersede older ones. Idempotent per version."""
        existing = await self.s.scalar(
            select(RecoveryPlanRecord).where(
                RecoveryPlanRecord.incident_id == plan.incident_id,
                RecoveryPlanRecord.version == plan.version,
            )
        )
        if existing is not None:
            if existing.plan_hash != plan_hash:
                raise PlanConflictError(
                    f"plan v{plan.version} for incident {plan.incident_id} already exists "
                    "with different content"
                )
            return existing
        row = RecoveryPlanRecord(
            id=plan.plan_id,
            incident_id=plan.incident_id,
            version=plan.version,
            plan_hash=plan_hash,
            status=PlanStatus.AWAITING_APPROVAL,
            summary=plan.summary,
            overall_risk=plan.overall_risk,
            plan=plan.model_dump(mode="json"),
            created_by=created_by,
        )
        self.s.add(row)
        await self.s.flush()
        await self.s.execute(
            update(RecoveryPlanRecord)
            .where(
                RecoveryPlanRecord.incident_id == plan.incident_id,
                RecoveryPlanRecord.version < plan.version,
                RecoveryPlanRecord.superseded_by_id.is_(None),
            )
            .values(status=PlanStatus.SUPERSEDED, superseded_by_id=row.id)
        )
        return row


class ApprovalRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def create(self, record: ApprovalRecord) -> ApprovalRecordRow:
        row = ApprovalRecordRow(
            id=record.approval_id,
            incident_id=record.incident_id,
            plan_id=record.plan_id,
            plan_version=record.plan_version,
            plan_hash=record.plan_hash,
            decision=record.decision,
            approver_id=record.approver_id,
            approver_role=record.approver_role,
            comment=record.comment,
            decided_at=record.decided_at,
            expires_at=record.expires_at,
        )
        self.s.add(row)
        await self.s.flush()
        return row

    async def get(self, approval_id: uuid.UUID) -> ApprovalRecordRow | None:
        return await self.s.get(ApprovalRecordRow, approval_id)

    async def for_plan(self, plan_id: uuid.UUID) -> list[ApprovalRecordRow]:
        rows = await self.s.scalars(
            select(ApprovalRecordRow).where(ApprovalRecordRow.plan_id == plan_id)
        )
        return list(rows)

    async def consume(self, approval_id: uuid.UUID, at: datetime) -> bool:
        """Atomically mark an approval as used. False if it was already consumed."""
        result = await self.s.execute(
            update(ApprovalRecordRow)
            .where(ApprovalRecordRow.id == approval_id, ApprovalRecordRow.consumed_at.is_(None))
            .values(consumed_at=at)
            .returning(ApprovalRecordRow.id)
        )
        return result.scalar_one_or_none() is not None


class ExecutionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def get_by_key(self, key: str) -> RemediationExecution | None:
        return await self.s.scalar(
            select(RemediationExecution).where(RemediationExecution.idempotency_key == key)
        )

    async def for_approval(self, approval_id: uuid.UUID) -> list[RemediationExecution]:
        rows = await self.s.scalars(
            select(RemediationExecution).where(RemediationExecution.approval_id == approval_id)
        )
        return list(rows)

    async def for_incident(self, incident_id: uuid.UUID) -> list[RemediationExecution]:
        rows = await self.s.scalars(
            select(RemediationExecution)
            .where(RemediationExecution.incident_id == incident_id)
            .order_by(RemediationExecution.created_at)
        )
        return list(rows)

    async def start(self, **fields: Any) -> RemediationExecution:
        row = RemediationExecution(status=ExecutionStatus.RUNNING, **fields)
        self.s.add(row)
        await self.s.flush()
        return row


class PostmortemRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    async def upsert(
        self,
        *,
        incident_id: uuid.UUID,
        content: dict[str, Any],
        markdown: str,
        generated_by: str,
        model_name: str | None,
    ) -> None:
        values = {
            "content": content,
            "markdown": markdown,
            "generated_by": generated_by,
            "model_name": model_name,
        }
        stmt = insert(IncidentPostmortem).values(id=uuid.uuid4(), incident_id=incident_id, **values)
        await self.s.execute(
            stmt.on_conflict_do_update(
                constraint="uq_incident_postmortems_incident_id", set_=values
            )
        )

    async def get(self, incident_id: uuid.UUID) -> IncidentPostmortem | None:
        return await self.s.scalar(
            select(IncidentPostmortem).where(IncidentPostmortem.incident_id == incident_id)
        )
