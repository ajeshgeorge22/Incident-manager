"""Every scenario can be started, approved and resolved through the REST API."""

from __future__ import annotations

import pytest

from simulator.scenario_loader import available_scenarios, load_scenario
from tests.api.conftest import Api

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("name", available_scenarios())
async def test_scenario_from_trigger_to_postmortem(api: Api, name: str) -> None:
    expected = load_scenario(name).expected
    incident_id = await api.trigger(scenario=name)
    headers = await api.auth("alice")
    base = f"/api/v1/incidents/{incident_id}"

    detail = (await api.client.get(base, headers=headers)).json()
    assert detail["status"] == "AWAITING_APPROVAL"
    assert detail["severity"] == expected.severity.value
    assert await api.executions() == 0

    refused = await api.decide(incident_id, "approve", "bob")
    assert refused.status_code == 403
    assert await api.executions() == 0

    approved = await api.decide(incident_id, "approve", "alice")
    assert approved.status_code < 300, approved.text
    await api.drain()

    detail = (await api.client.get(base, headers=headers)).json()
    assert detail["status"] in ("RESOLVED", "CLOSED")
    report = (await api.client.get(f"{base}/postmortem", headers=headers)).json()
    text = str(report).lower()
    assert all(k.lower() in text for k in expected.root_cause_keywords)


async def test_live_mode_offers_only_scenarios_with_a_demo_service(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = "/api/v1/simulator/scenarios"
    headers = await api.auth("bob")
    assert (await api.client.get(url, headers=headers)).json() == available_scenarios()

    live = api.services.settings.model_copy(
        update={
            "telemetry_provider": "live",
            "demo_service_urls": {"orders-api": "http://orders-api:9000"},
        }
    )
    monkeypatch.setattr(api.services, "settings", live)
    assert (await api.client.get(url, headers=headers)).json() == ["db_connection_exhaustion"]
    response = await api.client.post(f"{url}/high_cpu/trigger", headers=headers)
    assert response.status_code == 404
    assert "no live demo service" in response.text
