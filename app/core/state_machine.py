"""Incident lifecycle state machine.

Every status change in the system goes through :func:`assert_transition`. The table is explicit
on purpose: in particular, ``EXECUTING`` can only be entered from ``APPROVED``, so no code path can
move an incident into remediation without first passing the approval state.
"""

from __future__ import annotations

from app.core.enums import IncidentStatus as S


class InvalidTransitionError(ValueError):
    """Raised when a status change is not allowed by the lifecycle."""

    def __init__(self, current: S, target: S) -> None:
        super().__init__(f"Invalid incident transition {current} -> {target}")
        self.current = current
        self.target = target


TERMINAL_STATUSES: frozenset[S] = frozenset({S.CLOSED})
#: Statuses in which an incident is considered open for alert deduplication.
OPEN_STATUSES: frozenset[S] = frozenset(set(S) - {S.RESOLVED, S.CLOSED})

ALLOWED_TRANSITIONS: dict[S, frozenset[S]] = {
    # Informational alerts close directly, without remediation.
    S.DETECTED: frozenset({S.INVESTIGATING, S.CLOSED, S.ESCALATED}),
    S.INVESTIGATING: frozenset({S.DIAGNOSING, S.ESCALATED}),
    # Insufficient evidence loops back to a targeted investigation (bounded by the workflow).
    S.DIAGNOSING: frozenset({S.INVESTIGATING, S.PLANNING, S.ESCALATED}),
    S.PLANNING: frozenset({S.AWAITING_APPROVAL, S.ESCALATED}),
    # Rejected -> CLOSED; changes requested -> PLANNING (new plan version, new hash).
    S.AWAITING_APPROVAL: frozenset({S.APPROVED, S.PLANNING, S.CLOSED, S.ESCALATED}),
    S.APPROVED: frozenset({S.EXECUTING, S.ESCALATED}),
    S.EXECUTING: frozenset({S.VERIFYING, S.ROLLING_BACK, S.ESCALATED}),
    S.ROLLING_BACK: frozenset({S.ESCALATED}),
    # Failed verification reopens the investigation or escalates.
    S.VERIFYING: frozenset({S.RESOLVED, S.INVESTIGATING, S.ESCALATED}),
    # A human can hand an escalated incident back, resolve it manually, or close it.
    S.ESCALATED: frozenset({S.INVESTIGATING, S.RESOLVED, S.CLOSED}),
    S.RESOLVED: frozenset({S.CLOSED}),
    S.CLOSED: frozenset(),
}


def can_transition(current: S, target: S) -> bool:
    return target in ALLOWED_TRANSITIONS[current]


def assert_transition(current: S, target: S) -> None:
    """Raise :class:`InvalidTransitionError` unless ``current -> target`` is allowed."""
    if not can_transition(current, target):
        raise InvalidTransitionError(current, target)
