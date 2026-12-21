"""The reasoning layer inside the real workflow: usage tracking, retrieval, outages, learning."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from app.llm import LLMError
from app.models import IncidentPostmortem
from tests.workflows.conftest import World

pytestmark = pytest.mark.integration


async def test_llm_calls_are_recorded_and_runbooks_retrieved(world: World) -> None:
    snap = await world.trigger()
    assert snap.values["runbooks"][0]["slug"] == "db-connection-pool-exhaustion"
    done = await world.decide(snap)

    calls = done.values["llm_calls"]
    assert [c["agent"] for c in calls] == ["diagnosis", "recovery_planner", "postmortem"]
    assert all(c["outcome"] == "accepted" and c["provider"] == "fake" for c in calls)
    actions = await world.audit_actions(snap.incident_id)
    assert actions.count("llm.consulted") == 3

    # Runbooks reach the model as reference material in the planner prompt.
    planner_prompt = next(r for r in world.llm.requests if r.agent == "recovery_planner").user
    assert "runbook:db-connection-pool-exhaustion" in planner_prompt

    async with world.sessions() as s:
        pm = await s.scalar(select(IncidentPostmortem))
        assert pm is not None and pm.embedding is not None  # indexed for future incidents


async def test_workflow_survives_an_llm_outage(world: World) -> None:
    for agent in ("diagnosis", "recovery_planner", "postmortem"):
        world.llm.script(agent, lambda r: LLMError("APIConnectionError: connection refused"))
    snap = await world.trigger()
    done = await world.decide(snap)

    assert done.values["workflow_status"] == "closed"
    assert [c["outcome"] for c in done.values["llm_calls"]] == ["fallback"] * 3
    assert done.values["postmortem"]["root_cause_status"] == "CONFIRMED"


async def test_llm_recommendation_still_needs_human_approval(world: World) -> None:
    def prefer_rollback(request: Any) -> dict[str, Any]:
        return {
            "selected_option": "P2",
            "rationale": "Roll back orders-api to 2.13.2 to undo every change in 2.14.0.",
            "risks": ["Reverts all changes in the release"],
        }

    world.llm.script("recovery_planner", prefer_rollback)
    snap = await world.trigger()
    plan = snap.values["recovery_plan"]
    assert [a["action_type"] for a in plan["actions"]] == ["ROLLBACK_DEPLOYMENT"]
    assert snap.awaiting_approval and world.harness.environment.action_log == []

    done = await world.decide(snap)
    assert done.values["workflow_status"] == "closed"
    assert world.harness.environment.services["orders-api"].version == "2.13.2"


async def test_resolved_incidents_inform_the_next_one(world: World) -> None:
    first = await world.trigger()
    await world.decide(first)  # closed, postmortem indexed

    second = await world.trigger()  # same fault again; the first incident is closed, so no dedup
    assert second.incident_id != first.incident_id
    past = f"incident:pm:{first.incident_id}"
    matches = second.values["log_analysis"]["historical_matches"]
    assert past in [m["evidence_id"] for m in matches]
    assert next(m for m in matches if m["evidence_id"] == past)["similarity"] >= 0.5
