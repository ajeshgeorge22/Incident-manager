"""Conditional edges. Pure functions of state and limits, so every branch is unit-testable.

Every router checks ``failure`` first: an unexpected error anywhere goes to ``handle_failure``
and then to escalation (fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from app.graph.state import IncidentState


@dataclass(frozen=True)
class Limits:
    max_investigation_retries: int
    max_replans: int
    max_invalid_resumes: int


FAILURE: Final = "handle_failure"


def after_detection(
    s: IncidentState,
) -> Literal["handle_failure", "close_incident", "analyze_logs", "__end__"]:
    if s.get("failure"):
        return FAILURE
    status = s.get("workflow_status")
    if status == "deduplicated":
        return "__end__"
    if status == "informational":
        return "close_incident"
    return "analyze_logs"


def after_analysis(s: IncidentState) -> Literal["handle_failure", "diagnose"]:
    return FAILURE if s.get("failure") else "diagnose"


def after_diagnosis(
    s: IncidentState, limits: Limits
) -> Literal["handle_failure", "plan_recovery", "investigation_retry", "escalate"]:
    if s.get("failure"):
        return FAILURE
    if s.get("diagnosis", {}).get("evidence_sufficient"):
        return "plan_recovery"
    if s.get("retry_count", 0) < limits.max_investigation_retries:
        return "investigation_retry"
    return "escalate"


def after_planning(s: IncidentState) -> Literal["handle_failure", "human_approval", "escalate"]:
    if s.get("failure"):
        return FAILURE
    if s.get("workflow_status") == "planning_failed":
        return "escalate"
    return "human_approval"


def after_approval(
    s: IncidentState, limits: Limits
) -> Literal[
    "handle_failure",
    "execute_recovery",
    "plan_recovery",
    "close_incident",
    "escalate",
    "human_approval",
]:
    if s.get("failure"):
        return FAILURE
    status = s.get("approval_status")
    if status == "approved":
        return "execute_recovery"
    if status == "rejected":
        return "close_incident"
    if status == "changes_requested":
        return "plan_recovery" if s.get("replan_count", 0) <= limits.max_replans else "escalate"
    # Invalid or forged resume: wait for a valid decision again, within a bound.
    if s.get("invalid_resume_count", 0) >= limits.max_invalid_resumes:
        return "escalate"
    return "human_approval"


def after_execution(
    s: IncidentState,
) -> Literal["handle_failure", "verify_recovery", "rollback", "escalate"]:
    if s.get("failure"):
        return FAILURE
    if s.get("workflow_status") == "approval_invalid":
        return "escalate"  # nothing executed, so there is nothing to roll back
    return "verify_recovery" if s.get("execution_succeeded") else "rollback"


def after_verification(
    s: IncidentState, limits: Limits
) -> Literal["handle_failure", "postmortem", "investigation_retry", "escalate"]:
    if s.get("failure"):
        return FAILURE
    if s.get("verification_results", {}).get("recovered"):
        return "postmortem"
    if s.get("retry_count", 0) < limits.max_investigation_retries:
        return "investigation_retry"
    return "escalate"


def after_postmortem(s: IncidentState) -> Literal["handle_failure", "close_incident"]:
    return FAILURE if s.get("failure") else "close_incident"
