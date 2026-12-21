"""Read-side queries for the API and dashboard."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.enums import IncidentStatus, PlanStatus, Severity
from app.core.state_machine import OPEN_STATUSES
from app.models import (
    ApprovalRecordRow,
    Incident,
    InvestigationFinding,
    RecoveryPlanRecord,
    RemediationExecution,
    Service,
)


@dataclass(frozen=True)
class IncidentFilter:
    statuses: Sequence[IncidentStatus] = ()
    severities: Sequence[Severity] = ()
    service: str | None = None
    open_only: bool = False


def _seconds(later: object, earlier: object) -> object:
    return func.extract("epoch", later - earlier)  # type: ignore[operator]


class IncidentQueries:
    def __init__(self, session: AsyncSession) -> None:
        self.s = session

    def _filtered(self, query: Select[Incident, str], f: IncidentFilter) -> Select[Incident, str]:
        if f.statuses:
            query = query.where(Incident.status.in_(f.statuses))
        if f.open_only:
            query = query.where(Incident.status.in_(OPEN_STATUSES))
        if f.severities:
            query = query.where(Incident.severity.in_(f.severities))
        if f.service:
            query = query.where(Service.name == f.service)
        return query

    async def search(
        self, f: IncidentFilter, *, limit: int, offset: int
    ) -> tuple[list[tuple[Incident, str]], int]:
        base = select(Incident, Service.name).join(Service, Service.id == Incident.service_id)
        base = self._filtered(base, f)
        total = await self.s.scalar(select(func.count()).select_from(base.subquery()))
        rows = await self.s.execute(
            base.order_by(Incident.detected_at.desc(), Incident.id).limit(limit).offset(offset)
        )
        return [(i, name) for i, name in rows.all()], int(total or 0)

    async def get(self, incident_id: uuid.UUID) -> tuple[Incident, str] | None:
        row = (
            await self.s.execute(
                select(Incident, Service.name)
                .join(Service, Service.id == Incident.service_id)
                .where(Incident.id == incident_id)
            )
        ).first()
        return (row[0], row[1]) if row else None

    async def findings(self, incident_id: uuid.UUID) -> list[InvestigationFinding]:
        return list(
            await self.s.scalars(
                select(InvestigationFinding)
                .where(InvestigationFinding.incident_id == incident_id)
                .order_by(InvestigationFinding.created_at, InvestigationFinding.attempt)
            )
        )

    async def plans(
        self, incident_id: uuid.UUID
    ) -> list[tuple[RecoveryPlanRecord, ApprovalRecordRow | None]]:
        """All plan versions, newest first, each with its decision (at most one per version)."""
        rows = await self.s.execute(
            select(RecoveryPlanRecord, ApprovalRecordRow)
            .outerjoin(ApprovalRecordRow, ApprovalRecordRow.plan_id == RecoveryPlanRecord.id)
            .where(RecoveryPlanRecord.incident_id == incident_id)
            .order_by(RecoveryPlanRecord.version.desc())
        )
        return [(p, a) for p, a in rows.all()]

    async def approval_statuses(
        self, incident_ids: Sequence[uuid.UUID]
    ) -> dict[uuid.UUID, PlanStatus]:
        """The status of each incident's newest plan. Incidents without a plan are left out."""
        rows = await self.s.execute(
            select(RecoveryPlanRecord.incident_id, RecoveryPlanRecord.status)
            .where(RecoveryPlanRecord.incident_id.in_(incident_ids))
            .order_by(RecoveryPlanRecord.version)
        )
        # Oldest first, so the newest version of each incident is the one that stays.
        return {incident_id: status for incident_id, status in rows.all()}

    async def executions(self, incident_id: uuid.UUID) -> list[RemediationExecution]:
        return list(
            await self.s.scalars(
                select(RemediationExecution)
                .where(RemediationExecution.incident_id == incident_id)
                .order_by(RemediationExecution.started_at, RemediationExecution.created_at)
            )
        )

    async def summary(self) -> dict[str, object]:
        start = func.coalesce(Incident.started_at, Incident.detected_at)
        agg = (
            await self.s.execute(
                select(
                    func.count(),
                    func.count().filter(Incident.status.in_(OPEN_STATUSES)),
                    func.avg(_seconds(Incident.detected_at, Incident.started_at)),
                    func.avg(_seconds(Incident.acknowledged_at, Incident.detected_at)),
                    func.avg(_seconds(Incident.resolved_at, start)),
                )
            )
        ).one()
        by_severity = dict(
            (
                await self.s.execute(
                    select(Incident.severity, func.count()).group_by(Incident.severity)
                )
            ).all()
        )
        by_status = dict(
            (
                await self.s.execute(
                    select(Incident.status, func.count()).group_by(Incident.status)
                )
            ).all()
        )
        remediated = (
            select(RemediationExecution.incident_id)
            .where(RemediationExecution.is_rollback.is_(False))
            .distinct()
        )
        attempted, recovered = (
            await self.s.execute(
                select(
                    func.count(),
                    func.count().filter(Incident.resolved_at.is_not(None)),
                ).where(Incident.id.in_(remediated))
            )
        ).one()
        approvals = dict(
            (
                await self.s.execute(
                    select(ApprovalRecordRow.decision, func.count()).group_by(
                        ApprovalRecordRow.decision
                    )
                )
            ).all()
        )

        def num(v: object) -> float | None:
            return None if v is None else round(float(v), 1)  # type: ignore[arg-type]

        return {
            "total_incidents": int(agg[0]),
            "open_incidents": int(agg[1]),
            "mean_time_to_detect": num(agg[2]),
            "mean_time_to_acknowledge": num(agg[3]),
            "mean_time_to_resolve": num(agg[4]),
            "by_severity": {k.value: int(v) for k, v in by_severity.items()},
            "by_status": {k.value: int(v) for k, v in by_status.items()},
            "recovery_success_rate": round(recovered / attempted, 3) if attempted else None,
            "approvals": {k.value: int(v) for k, v in approvals.items()},
        }
