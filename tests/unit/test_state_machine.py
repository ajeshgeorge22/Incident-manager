from __future__ import annotations

from collections import deque
from itertools import pairwise

import pytest

from app.core.enums import IncidentStatus as S
from app.core.state_machine import (
    ALLOWED_TRANSITIONS,
    OPEN_STATUSES,
    TERMINAL_STATUSES,
    InvalidTransitionError,
    assert_transition,
    can_transition,
)

HAPPY_PATH = [
    S.DETECTED,
    S.INVESTIGATING,
    S.DIAGNOSING,
    S.PLANNING,
    S.AWAITING_APPROVAL,
    S.APPROVED,
    S.EXECUTING,
    S.VERIFYING,
    S.RESOLVED,
    S.CLOSED,
]


def test_every_status_has_a_rule() -> None:
    assert set(ALLOWED_TRANSITIONS) == set(S)


def test_happy_path_is_allowed() -> None:
    for current, target in pairwise(HAPPY_PATH):
        assert_transition(current, target)


def test_executing_only_reachable_from_approved() -> None:
    """Security invariant: no path into remediation that skips the approval state."""
    sources = {src for src, targets in ALLOWED_TRANSITIONS.items() if S.EXECUTING in targets}
    assert sources == {S.APPROVED}


def test_approved_only_reachable_from_awaiting_approval() -> None:
    sources = {src for src, targets in ALLOWED_TRANSITIONS.items() if S.APPROVED in targets}
    assert sources == {S.AWAITING_APPROVAL}


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (S.DETECTED, S.EXECUTING),
        (S.PLANNING, S.EXECUTING),
        (S.PLANNING, S.APPROVED),
        (S.AWAITING_APPROVAL, S.EXECUTING),
        (S.CLOSED, S.INVESTIGATING),
        (S.RESOLVED, S.EXECUTING),
    ],
)
def test_invalid_transitions_raise(current: S, target: S) -> None:
    assert not can_transition(current, target)
    with pytest.raises(InvalidTransitionError):
        assert_transition(current, target)


def test_terminal_states_have_no_exits() -> None:
    for status in TERMINAL_STATUSES:
        assert ALLOWED_TRANSITIONS[status] == frozenset()


def test_every_non_terminal_state_can_escalate_or_finish() -> None:
    """Fail-closed: every open status has a route to ESCALATED or onward to closure."""
    for status in OPEN_STATUSES - {S.ESCALATED}:
        targets = ALLOWED_TRANSITIONS[status]
        assert S.ESCALATED in targets or targets <= {S.ESCALATED, S.CLOSED, S.RESOLVED}


def test_closed_is_reachable_from_every_state() -> None:
    reverse: dict[S, set[S]] = {s: set() for s in S}
    for src, targets in ALLOWED_TRANSITIONS.items():
        for dst in targets:
            reverse[dst].add(src)
    seen = {S.CLOSED}
    queue = deque([S.CLOSED])
    while queue:
        for prev in reverse[queue.popleft()]:
            if prev not in seen:
                seen.add(prev)
                queue.append(prev)
    assert seen == set(S)
