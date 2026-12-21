from __future__ import annotations

import copy
from typing import Any

import pytest

from app.agents.incident_detection import InvalidAlertError
from app.api.incidents import split_alerts
from simulator.harness import SimulationHarness
from tests.conftest import T0


def _webhook() -> dict[str, Any]:
    return SimulationHarness.create(t0=T0).alert_payload()


def test_one_payload_per_firing_alert_and_resolved_ones_are_ignored() -> None:
    hook = _webhook()
    firing = hook["alerts"][0]
    second = copy.deepcopy(firing) | {"fingerprint": "second"}
    resolved = copy.deepcopy(firing) | {"status": "resolved", "fingerprint": "third"}
    hook["alerts"] = [firing, second, resolved]

    parts, ignored = split_alerts(hook)

    assert ignored == 1
    assert [p["alerts"][0]["fingerprint"] for p in parts] == [firing["fingerprint"], "second"]
    assert all(p["status"] == "firing" and len(p["alerts"]) == 1 for p in parts)


def test_generic_event_passes_through_and_resolved_generic_event_is_ignored() -> None:
    event = {
        "source": "MANUAL",
        "alert_name": "CheckoutErrors",
        "service": "orders-api",
        "started_at": T0.isoformat(),
    }
    assert split_alerts(event) == ([event], 0)
    assert split_alerts(event | {"status": "resolved"}) == ([], 1)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"alerts": []},
        {"alerts": "nope", "status": "firing"},
        {"source": "MANUAL", "alert_name": "x", "service": "Bad Service!", "started_at": "now"},
        {"source": "MANUAL", "alert_name": "x", "service": "ok", "started_at": "2026-12-01T14:00"},
    ],
)
def test_invalid_payloads_are_rejected(payload: dict[str, Any]) -> None:
    with pytest.raises(InvalidAlertError):
        split_alerts(payload)
