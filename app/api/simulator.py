"""Simulator control (not mounted in production). SIMULATED incidents.

* ``telemetry_provider=simulated``: triggering a scenario replays its fixture and its alert.
* ``telemetry_provider=live``: triggering injects the fault into the running demo service; the
  incident appears when Prometheus' alert fires and Alertmanager delivers it (about 1-2 minutes).
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Path, status

from app.api.deps import Reader, Responder, Services
from app.api.errors import ResourceNotFoundError
from app.schemas.api import ScenarioTriggered
from simulator.scenario_loader import available_scenarios

router = APIRouter(prefix="/simulator", tags=["simulator"])


@router.get("/scenarios", response_model=list[str])
async def scenarios(_: Reader) -> list[str]:
    return available_scenarios()


@router.post(
    "/scenarios/{name}/trigger",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ScenarioTriggered,
)
async def trigger(
    services: Services,
    _: Responder,
    name: Annotated[str, Path(pattern=r"^[a-z0-9_]{1,64}$")],
) -> ScenarioTriggered:
    """Start a simulated production incident.

    Fixture mode: its telemetry begins and its alert fires now. Live mode: the fault is injected
    into the demo service, and the incident opens when monitoring detects it.
    """
    if name not in available_scenarios():
        raise ResourceNotFoundError(f"unknown scenario {name!r}")
    ref = uuid.uuid4()
    await services.dispatcher.trigger_scenario(ref, name)
    if services.settings.telemetry_provider == "live":
        return ScenarioTriggered(
            incident_ref=None,
            scenario=name,
            mode="live",
            note="Fault injection queued. The incident opens when the Prometheus alert fires "
            "and Alertmanager delivers it (typically 1-2 minutes); watch GET /incidents.",
        )
    return ScenarioTriggered(incident_ref=ref, scenario=name)
