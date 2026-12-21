"""The incident lifecycle driven entirely through the REST API."""

from __future__ import annotations

import copy
import uuid

from app.core.enums import ActorType, ApprovalDecision, IncidentStatus, Role
from app.repositories import IncidentRepository
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from tests.api.conftest import Api


async def test_full_lifecycle_through_the_api(api: Api) -> None:
    incident_id = await api.trigger(user="bob")
    viewer = await api.auth("victor")

    # Detected, investigated, diagnosed, planned, and now waiting: nothing has run.
    listing = (await api.client.get("/api/v1/incidents", headers=viewer)).json()
    assert listing["total"] == 1
    assert listing["items"][0]["id"] == str(incident_id)
    assert listing["items"][0]["status"] == "AWAITING_APPROVAL"
    assert listing["items"][0]["approval_status"] == "AWAITING_APPROVAL"

    detail = (await api.client.get(f"/api/v1/incidents/{incident_id}", headers=viewer)).json()
    assert detail["service"] == "orders-api"
    assert detail["severity"] in {"SEV1", "SEV2"}
    assert detail["timings"]["time_to_detect"] is not None
    assert detail["approval_status"] == "AWAITING_APPROVAL"
    assert "of requests failed with HTTP 5xx" in detail["business_impact"]

    investigation = (
        await api.client.get(f"/api/v1/incidents/{incident_id}/investigation", headers=viewer)
    ).json()
    primary = investigation["diagnosis"]["primary_hypothesis"]
    assert primary["status"] == "PROBABLE"  # never CONFIRMED before remediation
    assert primary["supporting_evidence"], "diagnosis must cite evidence"
    assert investigation["log_analysis"]["error_patterns"]
    assert investigation["verification"] is None

    plan = await api.plan(incident_id)
    assert plan["awaiting_decision"] is True and plan["decision"] is None
    assert len(plan["plan_hash"]) == 64

    execution = (
        await api.client.get(f"/api/v1/incidents/{incident_id}/execution", headers=viewer)
    ).json()
    assert execution["executions"] == [] and execution["verification"] is None
    assert await api.executions() == 0

    # The approver approves exactly the plan they reviewed.
    response = await api.decide(incident_id, "approve", "alice", plan=plan)
    assert response.status_code == 202, response.text
    body = response.json()
    assert body["workflow"] == "resume_queued"
    assert body["decision"]["approver_id"] == "user:alice"
    assert body["decision"]["plan_hash"] == plan["plan_hash"]
    await api.drain()

    execution = (
        await api.client.get(f"/api/v1/incidents/{incident_id}/execution", headers=viewer)
    ).json()
    assert execution["incident_status"] == "CLOSED"
    assert execution["executions"], "approved actions must have run"
    assert all(e["status"] == "SUCCEEDED" and e["simulated"] for e in execution["executions"])
    assert {e["plan_hash"] for e in execution["executions"]} == {plan["plan_hash"]}
    assert execution["verification"]["recovered"] is True

    plan_after = await api.plan(incident_id)
    assert plan_after["awaiting_decision"] is False
    assert plan_after["decision"]["decision"] == "APPROVED"
    assert plan_after["decision"]["consumed_at"] is not None

    postmortem = await api.client.get(f"/api/v1/incidents/{incident_id}/postmortem", headers=viewer)
    assert postmortem.status_code == 200
    assert postmortem.json()["content"]["root_cause_status"] == "CONFIRMED"
    markdown = await api.client.get(
        f"/api/v1/incidents/{incident_id}/postmortem?format=markdown", headers=viewer
    )
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert markdown.text.startswith("#")

    # Time-to-detect runs from evidence-based impact start (the first user-facing anomaly), not
    # from when the alert fired, and the incident record agrees with the postmortem.
    final = (await api.client.get(f"/api/v1/incidents/{incident_id}", headers=viewer)).json()
    ttd = final["timings"]["time_to_detect"]
    assert ttd == postmortem.json()["content"]["time_to_detect_seconds"]
    assert detail["timings"]["time_to_detect"] == ttd  # known from log analysis, pre-approval
    assert ttd >= 5 * 60  # the scenario's 5xx ratio rose minutes before the alert fired

    timeline = (
        await api.client.get(f"/api/v1/incidents/{incident_id}/timeline", headers=viewer)
    ).json()
    types = [e["event_type"] for e in timeline]
    assert "plan_approved" in types and "recovery_verification" in types
    impact = next(e for e in timeline if e["event_type"] == "impact_start_estimated")
    assert impact["payload"]["basis"] == "user_facing_metric"
    assert impact["payload"]["evidence_ids"], "the estimate must cite its evidence"

    summary = (await api.client.get("/api/v1/incidents/metrics/summary", headers=viewer)).json()
    assert summary["total_incidents"] == 1 and summary["open_incidents"] == 0
    assert summary["recovery_success_rate"] == 1.0
    assert summary["approvals"] == {"APPROVED": 1}
    assert summary["mean_time_to_detect"] is not None

    audit = await api.client.get(
        f"/api/v1/incidents/{incident_id}/audit", headers=await api.auth("alice")
    )
    actions = [a["action"] for a in audit.json()]
    assert actions.index("approval.approved") < actions.index("recovery.verified")


async def test_alertmanager_webhook_with_api_key_and_duplicate_merging(api: Api) -> None:
    assert api.host.world is not None
    harness = api.host.world.activate("db_connection_exhaustion")
    await harness.seed_catalog(api.services.sessions)
    hook = harness.alert_payload()
    first = hook["alerts"][0]
    hook["alerts"] = [
        first,
        copy.deepcopy(first) | {"fingerprint": "sim-dup"},  # same service/category: correlated
        copy.deepcopy(first) | {"status": "resolved", "fingerprint": "sim-old"},
    ]

    r = await api.client.post("/api/v1/incidents/events", json=hook, headers=api.ingest)
    assert r.status_code == 202, r.text
    accepted = r.json()
    assert accepted["ignored_resolved"] == 1 and len(accepted["accepted"]) == 2
    refs = [a["incident_ref"] for a in accepted["accepted"]]
    await api.drain()

    viewer = await api.auth("victor")
    incidents = (await api.client.get("/api/v1/incidents", headers=viewer)).json()
    assert incidents["total"] == 1  # the second alert merged into the first incident
    incident_id = incidents["items"][0]["id"]
    assert incident_id in refs
    timeline = (
        await api.client.get(f"/api/v1/incidents/{incident_id}/timeline", headers=viewer)
    ).json()
    merged = [e for e in timeline if e["event_type"] == "alert_deduplicated"]
    assert len(merged) == 1
    assert merged[0]["payload"]["workflow_ref"] in refs
    assert merged[0]["payload"]["workflow_ref"] != incident_id


async def test_request_changes_creates_a_new_version_and_the_old_hash_is_refused(api: Api) -> None:
    incident_id = await api.trigger()
    v1 = await api.plan(incident_id)

    r = await api.decide(incident_id, "request-changes", "bob", comment="avoid a restart")
    assert r.status_code == 202, r.text
    await api.drain()

    v2 = await api.plan(incident_id)
    assert v2["version"] == 2 and v2["plan_hash"] != v1["plan_hash"]
    assert v2["awaiting_decision"] is True

    stale = await api.decide(incident_id, "approve", "alice", plan=v1)
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "plan_mismatch"
    assert await api.executions() == 0

    ok = await api.decide(incident_id, "approve", "alice", plan=v2)
    assert ok.status_code == 202, ok.text
    await api.drain()
    assert await api.executions() > 0


async def test_reject_closes_the_incident_without_remediation(api: Api) -> None:
    incident_id = await api.trigger()
    r = await api.decide(incident_id, "reject", "bob", comment="false positive")
    assert r.status_code == 202, r.text
    await api.drain()

    detail = (
        await api.client.get(f"/api/v1/incidents/{incident_id}", headers=await api.auth("bob"))
    ).json()
    assert detail["status"] == "CLOSED"
    assert await api.executions() == 0

    again = await api.decide(incident_id, "approve", "alice")
    assert again.status_code == 409  # nothing is waiting any more


async def test_reject_and_request_changes_require_a_comment(api: Api) -> None:
    incident_id = await api.trigger()
    for action in ("reject", "request-changes"):
        r = await api.decide(incident_id, action, "bob")
        assert r.status_code == 422, r.text
    assert (await api.plan(incident_id))["awaiting_decision"] is True


async def test_a_lost_resume_job_is_applied_by_the_reconciler(api: Api) -> None:
    """Decision recorded, but the job that should resume the workflow never ran."""
    incident_id = await api.trigger()
    plan = await api.plan(incident_id)
    alice = Principal("alice", ActorType.USER, frozenset({Role.APPROVER}))
    record = await api.services.approvals.decide(
        incident_id,
        alice,
        ApprovalDecision.APPROVED,
        ApprovalRequest(plan_version=plan["version"], plan_hash=plan["plan_hash"]),
    )
    assert await api.executions() == 0

    report = await api.host.jobs.reconcile()
    assert report.decisions_applied == [incident_id]
    assert await api.executions() > 0
    snap = await api.host.runtime.runner.snapshot(incident_id)
    assert snap.values["workflow_status"] == "closed"
    # The real resume job arriving late is a harmless no-op.
    assert await api.host.jobs.resume(incident_id, record.approval_id) == "skipped"


async def test_a_stale_resume_job_is_dropped_not_counted(api: Api) -> None:
    incident_id = await api.trigger()
    r = await api.decide(incident_id, "request-changes", "bob", comment="use a smaller change")
    v1_decision = uuid.UUID(r.json()["decision"]["approval_id"])
    await api.drain()

    # A duplicate delivery of the v1 resume job, after v2 was proposed.
    assert await api.host.jobs.resume(incident_id, v1_decision) == "skipped"
    snap = await api.host.runtime.runner.snapshot(incident_id)
    assert snap.awaiting_approval
    assert snap.values.get("invalid_resume_count", 0) == 0
    assert (await api.plan(incident_id))["version"] == 2


async def test_unknown_resources_return_404(api: Api) -> None:
    viewer = await api.auth("victor")
    missing = uuid.uuid4()
    for path in ("", "/timeline", "/recovery-plan", "/execution", "/postmortem"):
        r = await api.client.get(f"/api/v1/incidents/{missing}{path}", headers=viewer)
        assert r.status_code == 404, path
        assert r.json()["error"]["code"] == "not_found"
    r = await api.client.post(
        "/api/v1/simulator/scenarios/no_such_scenario/trigger", headers=await api.auth("bob")
    )
    assert r.status_code == 404


async def test_manual_close_is_for_humans_and_only_after_automation_handed_over(
    api: Api,
) -> None:
    incident_id = await api.trigger()
    url = f"/api/v1/incidents/{incident_id}/close"
    body = {"comment": "handled by on-call"}

    # Still awaiting approval: the workflow owns it, so closing is refused.
    r = await api.client.post(url, json=body, headers=await api.auth("bob"))
    assert r.status_code == 409, r.text
    assert (
        await api.client.post(url, json=body, headers=await api.auth("victor"))
    ).status_code == 403
    assert (await api.client.post(url, json={}, headers=await api.auth("bob"))).status_code == 422
    assert (await api.client.post(url, json=body, headers=api.ingest)).status_code == 403

    # Setup: hand the incident to humans, as an escalation would.
    async with api.services.sessions() as session, session.begin():
        repo = IncidentRepository(session)
        incident = await repo.get(incident_id)
        assert incident is not None
        await repo.transition(
            incident, IncidentStatus.ESCALATED, api.clock(), actor="system:test", reason="test"
        )

    r = await api.client.post(url, json=body, headers=await api.auth("bob"))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "CLOSED" and r.json()["closed_by"] == "user:bob"
    assert (await api.client.post(url, json=body, headers=await api.auth("bob"))).status_code == 409
    assert await api.executions() == 0

    audit = await api.client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=await api.auth("victor")
    )
    assert "closed manually" in audit.text
