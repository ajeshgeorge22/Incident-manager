"""Authentication, authorization and abuse resistance of the REST API.

The central property: no credential except a human approver's, approving the exact current plan,
can cause a remediation action to run.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from datetime import timedelta

import jwt
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.repositories import AuditRepository
from app.services.identity import IdentityError
from tests.api.conftest import PASSWORD, Api

ANY_ID = "00000000-0000-0000-0000-000000000001"
PROTECTED = [
    ("GET", "/api/v1/auth/me"),
    ("GET", "/api/v1/incidents"),
    ("GET", "/api/v1/incidents/metrics/summary"),
    ("GET", f"/api/v1/incidents/{ANY_ID}"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/timeline"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/investigation"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/recovery-plan"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/execution"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/postmortem"),
    ("GET", f"/api/v1/incidents/{ANY_ID}/audit"),
    ("POST", "/api/v1/incidents/events"),
    ("POST", f"/api/v1/incidents/{ANY_ID}/approve"),
    ("POST", f"/api/v1/incidents/{ANY_ID}/reject"),
    ("POST", f"/api/v1/incidents/{ANY_ID}/request-changes"),
    ("GET", "/api/v1/simulator/scenarios"),
    ("POST", "/api/v1/simulator/scenarios/db_connection_exhaustion/trigger"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED)
async def test_every_protected_route_requires_credentials(api: Api, method: str, path: str) -> None:
    for headers in ({}, {"Authorization": "Bearer not-a-token"}, {"Authorization": "Basic eDp5"}):
        r = await api.client.request(method, path, headers=headers, json={})
        assert r.status_code == 401, (method, path, headers, r.text)
        assert r.headers["www-authenticate"] == "Bearer"
        assert r.json()["error"]["code"] == "unauthorized"


async def test_health_is_public(api: Api) -> None:
    r = await api.client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["components"]["queue"]["status"] == "ok"


async def test_login_errors_are_identical_for_unknown_user_and_wrong_password(api: Api) -> None:
    unknown = await api.login("mallory", "whatever-password-1")
    wrong = await api.login("alice", "wrong-password-123")
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json()["error"]["message"] == wrong.json()["error"]["message"]
    async with api.services.sessions() as s:
        failed = await s.scalar(
            text("SELECT count(*) FROM audit_logs WHERE action = 'auth.login_failed'")
        )
    assert failed == 2


async def test_login_is_rate_limited_per_account(api: Api) -> None:
    limit = api.services.settings.rate_limit_login_per_minute
    for _ in range(limit):
        assert (await api.login("alice", "wrong-password-123")).status_code == 401
    blocked = await api.login("alice", PASSWORD)  # even the right password is refused now
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1
    assert (await api.login("bob")).status_code == 200  # other accounts are unaffected


async def test_tokens_expire_with_the_injected_clock(api: Api) -> None:
    headers = await api.auth("victor")
    assert (await api.client.get("/api/v1/auth/me", headers=headers)).status_code == 200
    api.clock.advance(api.services.settings.jwt_ttl_minutes * 60)
    assert (await api.client.get("/api/v1/auth/me", headers=headers)).status_code == 401


async def test_forged_and_alg_none_tokens_are_rejected(api: Api) -> None:
    claims = {
        "sub": "root",
        "iss": "sevman",
        "aud": "sevman-api",
        "ver": 1,
        "jti": "x",
        "iat": int(api.clock.now.timestamp()),
        "nbf": int(api.clock.now.timestamp()),
        "exp": int((api.clock.now + timedelta(hours=1)).timestamp()),
    }
    forged = jwt.encode(claims, "guessed-secret-guessed-secret-000", algorithm="HS256")
    unsigned = jwt.encode(claims, key=None, algorithm="none")  # type: ignore[arg-type]
    for token in (forged, unsigned):
        r = await api.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401


async def test_deactivation_password_change_and_role_removal_take_effect_immediately(
    api: Api,
) -> None:
    bob = await api.auth("bob")
    victor = await api.auth("victor")
    alice = await api.auth("alice")

    await api.services.identity.update_user("bob", actor="system:test", active=False)
    assert (await api.client.get("/api/v1/auth/me", headers=bob)).status_code == 401
    assert (await api.login("bob")).status_code == 401

    await api.services.identity.update_user(
        "victor", actor="system:test", password="a-brand-new-password"
    )
    assert (await api.client.get("/api/v1/auth/me", headers=victor)).status_code == 401

    # Roles are read from the database on every request, not trusted from the token.
    await api.services.identity.update_user("alice", actor="system:test", roles=["viewer"])
    me = (await api.client.get("/api/v1/auth/me", headers=alice)).json()
    assert me["roles"] == ["viewer"]


async def test_revoked_and_expired_api_keys_are_rejected(api: Api) -> None:
    assert (await api.client.get("/api/v1/auth/me", headers=api.ingest)).status_code == 200
    await api.services.identity.revoke_api_key("alertmanager", actor="system:test")
    assert (await api.client.get("/api/v1/auth/me", headers=api.ingest)).status_code == 401

    key, _ = await api.services.identity.create_api_key(
        "short-lived", ["ingest"], actor="system:test", ttl_days=1
    )
    headers = {"Authorization": f"Bearer {key}"}
    assert (await api.client.get("/api/v1/auth/me", headers=headers)).status_code == 200
    api.clock.advance(timedelta(days=1).total_seconds())
    assert (await api.client.get("/api/v1/auth/me", headers=headers)).status_code == 401
    unknown = {"Authorization": "Bearer snt_" + "A" * 43}
    assert (await api.client.get("/api/v1/auth/me", headers=unknown)).status_code == 401


async def test_role_matrix_and_no_execution_without_a_human_approval(api: Api) -> None:
    incident_id = await api.trigger(user="bob")
    plan = await api.plan(incident_id)

    # Readers that may not write.
    for who in ("victor",):
        for action in ("approve", "reject", "request-changes"):
            r = await api.decide(incident_id, action, who, plan=plan, comment="x")
            assert r.status_code == 403, (who, action)
        r = await api.client.post(
            "/api/v1/simulator/scenarios/db_connection_exhaustion/trigger",
            headers=await api.auth(who),
        )
        assert r.status_code == 403
        r = await api.client.post("/api/v1/incidents/events", json={}, headers=await api.auth(who))
        assert r.status_code == 403

    # A responder may reject or request changes, but never approve.
    r = await api.decide(incident_id, "approve", "bob", plan=plan)
    assert r.status_code == 403

    # The ingest key may post alerts, but cannot read incidents or touch the plan.
    body = {"plan_version": plan["version"], "plan_hash": plan["plan_hash"]}
    for path in ("approve", "reject", "request-changes"):
        r = await api.client.post(
            f"/api/v1/incidents/{incident_id}/{path}",
            json=body | {"comment": "x"},
            headers=api.ingest,
        )
        assert r.status_code == 403, path
    assert (await api.client.get("/api/v1/incidents", headers=api.ingest)).status_code == 403

    # A viewer cannot read the audit trail; an approver can.
    audit = f"/api/v1/incidents/{incident_id}/audit"
    assert (await api.client.get(audit, headers=await api.auth("victor"))).status_code == 403
    assert (await api.client.get(audit, headers=await api.auth("alice"))).status_code == 200

    # A tampered hash or version is refused even for an approver.
    bad_hash = await api.decide(
        incident_id, "approve", "alice", plan=plan | {"plan_hash": "0" * 64}
    )
    bad_version = await api.decide(incident_id, "approve", "alice", plan=plan | {"version": 7})
    assert bad_hash.status_code == bad_version.status_code == 409

    await api.drain()
    assert await api.executions() == 0, "nothing may execute without a valid human approval"
    assert (await api.plan(incident_id))["awaiting_decision"] is True

    # The real approval works, exactly once.
    assert (await api.decide(incident_id, "approve", "root", plan=plan)).status_code == 202
    second = await api.decide(incident_id, "approve", "alice", plan=plan)
    assert second.status_code == 409
    await api.drain()
    assert await api.executions() > 0


async def test_machine_credentials_can_never_hold_approval_roles(api: Api) -> None:
    for roles in (["approver"], ["admin"], ["ingest", "approver"]):
        with pytest.raises(IdentityError):
            await api.services.identity.create_api_key("sneaky", roles, actor="system:test")
    with pytest.raises(IdentityError):
        await api.services.identity.create_user("svc", PASSWORD, ["ingest"], actor="system:test")

    # Enforced by the database too, not only by application code.
    async with api.services.sessions() as s:
        with pytest.raises(IntegrityError):
            async with s.begin():
                await s.execute(
                    text(
                        "INSERT INTO api_keys (id, name, prefix, key_hash, roles, created_by) "
                        "VALUES (gen_random_uuid(), 'raw', 'snt_x', repeat('a', 64), "
                        "ARRAY['approver'], 'sql')"
                    )
                )
    async with api.services.sessions() as s:
        with pytest.raises(IntegrityError):
            async with s.begin():
                await s.execute(
                    text(
                        "UPDATE users SET roles = ARRAY['approver', 'ingest'] "
                        "WHERE username = 'alice'"
                    )
                )


async def test_oversized_bodies_are_refused(api: Api) -> None:
    limit = api.services.settings.max_request_bytes
    big = b'{"x": "' + b"a" * limit + b'"}'
    r = await api.client.post(
        "/api/v1/incidents/events",
        content=big,
        headers=api.ingest | {"Content-Type": "application/json"},
    )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "request_too_large"

    async def chunks() -> AsyncIterator[bytes]:  # no Content-Length: chunked upload
        for _ in range(4):
            yield b"a" * (limit // 2)

    r = await api.client.post(
        "/api/v1/incidents/events",
        content=chunks(),
        headers=api.ingest | {"Content-Type": "application/json"},
    )
    assert r.status_code == 413


async def test_validation_errors_do_not_echo_submitted_values(api: Api) -> None:
    secret_looking = "sk-should-never-be-echoed-0123456789"
    r = await api.client.post(
        f"/api/v1/incidents/{uuid.uuid4()}/approve",
        json={"plan_version": 1, "plan_hash": secret_looking},
        headers=await api.auth("alice"),
    )
    assert r.status_code == 422
    assert secret_looking not in r.text
    assert r.json()["error"]["code"] == "validation_error"

    r = await api.client.post(
        "/api/v1/incidents/events", json={"alerts": [], "note": secret_looking}, headers=api.ingest
    )
    assert r.status_code == 422
    assert secret_looking not in r.text


async def test_request_ids_and_security_headers(api: Api) -> None:
    r = await api.client.get("/api/v1/health", headers={"X-Request-ID": "trace-12345678"})
    assert r.headers["x-request-id"] == "trace-12345678"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"

    injected = await api.client.get("/api/v1/health", headers={"X-Request-ID": "bad\r\nvalue"})
    assert injected.headers["x-request-id"] != "bad\r\nvalue"

    error = await api.client.get("/api/v1/incidents")
    assert error.json()["error"]["request_id"] == error.headers["x-request-id"]


async def test_audit_chain_stays_valid_after_api_activity(api: Api) -> None:
    incident_id = await api.trigger()
    await api.decide(incident_id, "approve", "alice")
    await api.drain()
    await api.login("alice", "wrong-password-123")

    async with api.services.sessions() as s:
        assert await AuditRepository(s).verify_chain()
        rows = (await s.execute(text("SELECT count(*) FROM audit_logs"))).scalar_one()
    assert rows > 10
