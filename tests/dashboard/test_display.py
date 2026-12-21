"""Display logic: text safety and the proposed / approved / executed distinction."""

from __future__ import annotations

from typing import Any

import pytest

from dashboard.display import (
    APPROVED,
    PROPOSED,
    REJECTED,
    action_stage,
    duration,
    humanise,
    inert_markdown,
    plain,
)

HASH = "a" * 64


def plan(**overrides: Any) -> dict[str, Any]:
    return {"plan_hash": HASH, "awaiting_decision": False, "decision": None} | overrides


def run(status: str, *, plan_hash: str = HASH, is_rollback: bool = False) -> dict[str, Any]:
    return {
        "action_id": "A1",
        "plan_hash": plan_hash,
        "status": status,
        "is_rollback": is_rollback,
    }


@pytest.mark.parametrize(
    ("plan_", "runs", "expected"),
    [
        (plan(awaiting_decision=True), [], PROPOSED),
        (plan(decision={"decision": "APPROVED"}), [], APPROVED),
        (plan(decision={"decision": "REJECTED"}), [], REJECTED),
        (plan(decision={"decision": "CHANGES_REQUESTED"}), [], REJECTED),
        (plan(), [], REJECTED),  # superseded without a decision
        (plan(decision={"decision": "APPROVED"}), [run("SUCCEEDED")], "🟢 Executed successfully"),
        (plan(decision={"decision": "APPROVED"}), [run("FAILED")], "🔴 Executed and failed"),
        (
            plan(decision={"decision": "APPROVED"}),
            [run("SUCCEEDED"), run("SUCCEEDED", is_rollback=True)],
            "🟤 Executed, then undone",
        ),
    ],
)
def test_action_stage(plan_: dict[str, Any], runs: list[dict[str, Any]], expected: str) -> None:
    assert action_stage("A1", plan_, runs) == expected


def test_a_run_of_an_earlier_plan_never_marks_the_new_plan_as_executed() -> None:
    earlier = [run("SUCCEEDED", plan_hash="b" * 64)]
    assert action_stage("A1", plan(awaiting_decision=True), earlier) == PROPOSED


@pytest.mark.parametrize(
    "text", ["![a](http://x)", "[a](http://x)", "<img src=x>", "# big", ":red[a]", "$x$", "`a`"]
)
def test_plain_leaves_no_active_markdown(text: str) -> None:
    escaped = plain(text)
    for char in "![](<>#:$`":
        assert escaped.count(char) == escaped.count(f"\\{char}")


def test_reports_keep_their_layout_but_lose_links_images_and_html() -> None:
    shown = inert_markdown(
        "# Report\n- ![x](http://evil/p.png)\n- [y](https://evil)\n<script>\n[z]: http://evil\n"
    )
    assert shown.startswith("# Report\n- ")
    for active in ("](", "<", "://", "\n[z]"):
        assert active not in shown.replace("\\[", "")


@pytest.mark.parametrize(
    ("seconds", "text"), [(None, "\u2013"), (8.7, "9 s"), (91, "1.5 min"), (7200, "2.0 h")]
)
def test_duration(seconds: float | None, text: str) -> None:
    assert duration(seconds) == text


def test_acronyms_stay_upper_case() -> None:
    assert humanise("HTTP_5XX") == "HTTP 5xx"
    assert humanise("restart_api") == "Restart API"
    assert humanise("DATABASE_CONNECTIVITY") == "Database connectivity"
