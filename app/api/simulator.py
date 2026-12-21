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
from app.config import Settings
from app.schemas.api import ScenarioTriggered
from simulator.scenario_loader import available_scenarios, load_scenario

router = APIRouter(prefix="/simulator", tags=["simulator"])


def _startable(settings: Settings) -> list[str]:
    """Live mode can only start scenarios whose service runs as a demo service."""
    names = available_scenarios()
    if settings.telemetry_provider != "live":
        return names
    return [n for n in names if load_scenario(n).service in settings.demo_service_urls]


@router.get("/scenarios", response_model=list[str])
async def scenarios(services: Services, _: Reader) -> list[str]:
    return _startable(services.settings)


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
    if name not in _startable(services.settings):
        raise ResourceNotFoundError(f"scenario {name!r} has no live demo service")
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
