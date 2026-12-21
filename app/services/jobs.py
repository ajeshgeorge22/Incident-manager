"""Background workflow jobs. The same code runs in the arq worker and in inline (test/dev) mode."""

from __future__ import annotations

import uuid
from typing import Any, Protocol

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.observability.tracing import span
from app.services.runtime import Runtime
from app.services.workflow_runner import ReconcileReport

log = structlog.get_logger(__name__)


class ScenarioLauncher(Protocol):
    """Starts a simulated incident.

    Fixture mode returns the alert its monitoring would send. Live mode injects a fault into a
    demo service and returns None: the alert then arrives through Alertmanager.
    """

    def scenarios(self) -> list[str]: ...

    async def launch(
        self, name: str, session_factory: async_sessionmaker[AsyncSession]
    ) -> dict[str, Any] | None: ...


class SimulationDisabledError(RuntimeError):
    pass


class WorkflowJobs:
    def __init__(
        self,
        runtime: Runtime,
        session_factory: async_sessionmaker[AsyncSession],
        launcher: ScenarioLauncher | None,
    ) -> None:
        self.runtime = runtime
        self._sessions = session_factory
        self._launcher = launcher

    async def run_alert(self, incident_id: uuid.UUID, payload: dict[str, Any]) -> str:
        with span(
            "incident.workflow.start",
            "chain",
            **{
                "incident.ref": str(incident_id),
                "langfuse.trace.name": "incident-workflow",
                "langfuse.session.id": str(incident_id),
            },
        ) as current:
            snap = await self.runtime.runner.start(payload, incident_id)
            status = str(snap.values.get("workflow_status", "unknown"))
            current.set_attribute("workflow.status", status)
        log.info("job_run_alert_done", incident_id=str(incident_id), workflow_status=status)
        return status

    async def resume(self, incident_id: uuid.UUID, approval_id: uuid.UUID) -> str:
        with span(
            "incident.workflow.resume",
            "chain",
            **{
                "incident.id": str(incident_id),
                "approval.id": str(approval_id),
                "langfuse.trace.name": "incident-workflow-resume",
                "langfuse.session.id": str(incident_id),
            },
        ) as current:
            snap = await self.runtime.runner.resume_decision(incident_id, approval_id)
            status = (
                "skipped" if snap is None else str(snap.values.get("workflow_status", "unknown"))
            )
            current.set_attribute("workflow.status", status)
        log.info("job_resume_done", incident_id=str(incident_id), workflow_status=status)
        return status

    async def trigger_scenario(self, incident_id: uuid.UUID, name: str) -> str:
        if self._launcher is None:
            raise SimulationDisabledError("no scenario launcher is configured")
        payload = await self._launcher.launch(name, self._sessions)
        log.info("job_scenario_launched", incident_id=str(incident_id), scenario=name)
        if payload is None:
            return "fault_injected"  # live: the alert follows through Alertmanager
        return await self.run_alert(incident_id, payload)

    async def reconcile(self) -> ReconcileReport:
        report = await self.runtime.runner.reconcile()
        if report.continued or report.decisions_applied:
            log.warning(
                "reconciled",
                continued=[str(i) for i in report.continued],
                decisions_applied=[str(i) for i in report.decisions_applied],
            )
        return report
