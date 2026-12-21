"""The workflow graph shows the recorded path: where it started, where it is, and any loops."""

from __future__ import annotations

from typing import Any

import pytest

from dashboard.display import approval_label
from dashboard.workflow_graph import MAIN_PATH, STEP_NAMES, steps_taken, workflow_dot


def events(*path: str) -> list[dict[str, Any]]:
    """Timeline entries for DETECTED followed by ``path``, one step a minute."""
    route = ("DETECTED", *path)
    moves = zip(route, path, strict=False)
    return [{"event_type": "plan_proposed", "occurred_at": at(0), "payload": {}}] + [
        {
            "event_type": "status_changed",
            "occurred_at": at(i),
            "payload": {"from": a, "to": b, "reason": 'x"]; evil' if b == "ESCALATED" else None},
        }
        for i, (a, b) in enumerate(moves, 1)
    ]


def at(minute: int) -> str:
    return f"2026-12-01T14:{minute:02d}:00Z"


def dot(*path: str) -> str:
    return workflow_dot(steps_taken(at(0), events(*path)))


def line(source: str, start: str) -> str:
    [found] = [x for x in source.splitlines() if x.startswith(start)]
    return found


def test_steps_carry_their_times_and_the_last_one_is_still_running() -> None:
    steps = steps_taken(at(0), events("INVESTIGATING", "DIAGNOSING"))
    assert [(s.status, s.seconds) for s in steps] == [
        ("DETECTED", 60),
        ("INVESTIGATING", 60),
        ("DIAGNOSING", None),
    ]


def test_an_incident_waiting_for_approval() -> None:
    source = dot(*MAIN_PATH[1:5])
    assert "✓ Alert received" in line(source, "DETECTED [")
    assert "▶ Now: Waiting for approval" in line(source, "AWAITING_APPROVAL [")
    assert "not reached" in line(source, "APPROVED [")
    assert "dashed" in line(source, "AWAITING_APPROVAL -> APPROVED")
    assert "dashed" not in line(source, "PLANNING -> AWAITING_APPROVAL")
    assert "ESCALATED" not in source


def test_a_finished_incident_has_no_step_left() -> None:
    source = dot(*MAIN_PATH[1:])
    assert "✓ Finished: Closed" in source
    assert "not reached" not in source and "dashed" not in source


def test_changes_requested_shows_the_loop() -> None:
    source = dot(*MAIN_PATH[1:5], "PLANNING", "AWAITING_APPROVAL")
    assert "2 times" in line(source, "PLANNING [")
    assert "2 times" in line(source, "PLANNING -> AWAITING_APPROVAL")
    assert "dashed" not in line(source, "AWAITING_APPROVAL -> PLANNING")


def test_a_rejected_plan_goes_straight_to_closed() -> None:
    source = dot(*MAIN_PATH[1:5], "CLOSED")
    assert "dashed" not in line(source, "AWAITING_APPROVAL -> CLOSED")
    assert "not reached" in line(source, "EXECUTING [")


def test_an_escalation_is_drawn_and_its_reason_never_reaches_the_graph() -> None:
    source = dot("INVESTIGATING", "ESCALATED")
    assert "! Now: Handed to people" in source
    assert "INVESTIGATING -> ESCALATED" in source
    assert "evil" not in source


def test_every_status_of_the_api_has_a_step_name() -> None:
    from app.core.enums import IncidentStatus

    assert set(STEP_NAMES) == {s.value for s in IncidentStatus}


@pytest.mark.parametrize(
    ("approval", "status", "can_approve", "expected"),
    [
        (None, "DIAGNOSING", True, "No plan yet"),
        (None, "CLOSED", True, "No plan"),
        ("AWAITING_APPROVAL", "AWAITING_APPROVAL", True, "👉 Click here to approve"),
        ("AWAITING_APPROVAL", "AWAITING_APPROVAL", False, "✋ Waiting for approval"),
        ("AWAITING_APPROVAL", "ESCALATED", True, "⚪ Not decided"),
        ("APPROVED", "CLOSED", True, "✅ Approved"),
        ("REJECTED", "CLOSED", True, "❌ Rejected"),
        ("CHANGES_REQUESTED", "PLANNING", True, "🔁 Changes requested"),
    ],
)
def test_approval_label(
    approval: str | None, status: str, can_approve: bool, expected: str
) -> None:
    assert approval_label(approval, status, can_approve) == expected
