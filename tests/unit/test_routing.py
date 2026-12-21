"""Conditional edges, and the structural guarantee that execution is reachable only via approval."""

from __future__ import annotations

import inspect
import typing
from typing import Any

import pytest

from app.graph import routing
from app.graph.routing import Limits
from app.graph.workflow import build_graph

LIMITS = Limits(max_investigation_retries=2, max_replans=2, max_invalid_resumes=3)
FAIL = {"failure": {"node": "x", "error": "E", "message": "m"}}


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({}, "analyze_logs"),
        ({"workflow_status": "deduplicated"}, "__end__"),
        ({"workflow_status": "informational"}, "close_incident"),
        ({**FAIL, "workflow_status": "informational"}, "handle_failure"),
    ],
)
def test_after_detection(state: dict[str, Any], expected: str) -> None:
    assert routing.after_detection(state) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"diagnosis": {"evidence_sufficient": True}}, "plan_recovery"),
        ({"diagnosis": {"evidence_sufficient": False}, "retry_count": 0}, "investigation_retry"),
        ({"diagnosis": {"evidence_sufficient": False}, "retry_count": 2}, "escalate"),
        ({**FAIL, "diagnosis": {"evidence_sufficient": True}}, "handle_failure"),
    ],
)
def test_after_diagnosis(state: dict[str, Any], expected: str) -> None:
    assert routing.after_diagnosis(state, LIMITS) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"approval_status": "approved"}, "execute_recovery"),
        ({"approval_status": "rejected"}, "close_incident"),
        ({"approval_status": "changes_requested", "replan_count": 1}, "plan_recovery"),
        ({"approval_status": "changes_requested", "replan_count": 3}, "escalate"),
        ({"approval_status": "invalid", "invalid_resume_count": 1}, "human_approval"),
        ({"approval_status": "invalid", "invalid_resume_count": 3}, "escalate"),
        ({"approval_status": "pending"}, "human_approval"),
        ({"approval_status": "APPROVED"}, "human_approval"),  # exact match only
        ({}, "human_approval"),
        ({**FAIL, "approval_status": "approved"}, "handle_failure"),
    ],
)
def test_after_approval(state: dict[str, Any], expected: str) -> None:
    assert routing.after_approval(state, LIMITS) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"execution_succeeded": True}, "verify_recovery"),
        ({"execution_succeeded": False}, "rollback"),
        ({}, "rollback"),
        ({"workflow_status": "approval_invalid", "execution_succeeded": False}, "escalate"),
    ],
)
def test_after_execution(state: dict[str, Any], expected: str) -> None:
    assert routing.after_execution(state) == expected  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"verification_results": {"recovered": True}}, "postmortem"),
        ({"verification_results": {"recovered": False}, "retry_count": 1}, "investigation_retry"),
        ({"verification_results": {"recovered": False}, "retry_count": 2}, "escalate"),
        ({}, "investigation_retry"),
    ],
)
def test_after_verification(state: dict[str, Any], expected: str) -> None:
    assert routing.after_verification(state, LIMITS) == expected  # type: ignore[arg-type]


def test_after_planning() -> None:
    assert routing.after_planning({"workflow_status": "planning_failed"}) == "escalate"
    assert routing.after_planning({"workflow_status": "awaiting_approval"}) == "human_approval"


def _targets(fn: Any) -> set[str]:
    return set(typing.get_args(typing.get_type_hints(fn)["return"]))


def test_only_the_approval_router_can_reach_execution() -> None:
    routers = [
        f
        for name, f in inspect.getmembers(routing, inspect.isfunction)
        if name.startswith("after_")
    ]
    assert len(routers) == 8
    reaching = [f.__name__ for f in routers if "execute_recovery" in _targets(f)]
    assert reaching == ["after_approval"]


class _Nodes:
    """Stand-in node callables: enough for LangGraph to build the graph topology."""

    def __getattr__(self, name: str) -> Any:
        async def node(state: Any) -> dict[str, Any]:
            return {}

        node.__name__ = name
        return node


def test_no_static_edge_into_execution() -> None:
    graph = build_graph(_Nodes(), LIMITS)  # type: ignore[arg-type]
    assert not [edge for edge in graph.edges if edge[1] == "execute_recovery"]
    assert set(graph.nodes) >= {
        "detect",
        "analyze_logs",
        "diagnose",
        "investigation_retry",
        "plan_recovery",
        "human_approval",
        "execute_recovery",
        "rollback",
        "verify_recovery",
        "postmortem",
        "handle_failure",
        "escalate",
        "close_incident",
    }
