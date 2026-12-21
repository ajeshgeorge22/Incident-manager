"""Remediation backend for the demo services' control plane, against a mocked HTTP service."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from app.tools.demo_remediation import DemoServiceBackend
from app.tools.remediation_tools import RemediationError, TransientRemediationError

TOKEN = "t" * 32


def backend(
    handler: httpx.MockTransport | None = None, **responses: httpx.Response
) -> tuple[DemoServiceBackend, list[httpx.Request]]:
    calls: list[httpx.Request] = []

    def default(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return responses.get("response") or httpx.Response(200, json={"ok": True})

    client = httpx.AsyncClient(transport=handler or httpx.MockTransport(default))
    return DemoServiceBackend(client, {"orders-api": "http://orders-api:8080/"}, TOKEN), calls


@pytest.mark.parametrize(
    ("call", "path", "body"),
    [
        (lambda b: b.restart("orders-api", datetime.now(UTC)), "/admin/restart", None),
        (
            lambda b: b.set_config("orders-api", "DB_POOL_MAX_SIZE", "50"),
            "/admin/config",
            {"key": "DB_POOL_MAX_SIZE", "value": "50"},
        ),
        (lambda b: b.scale("orders-api", 4), "/admin/scale", {"replicas": 4}),
        (lambda b: b.rollback("orders-api", "2.13.2"), "/admin/rollback", {"version": "2.13.2"}),
        (lambda b: b.clear_cache("orders-api"), "/admin/cache/clear", None),
        (lambda b: b.reconnect_database("orders-api"), "/admin/db/reconnect", None),
        (
            lambda b: b.set_feature_flag("orders-api", "new_checkout", False),
            "/admin/flags",
            {"flag": "new_checkout", "enabled": False},
        ),
    ],
)
async def test_each_allowlisted_operation_maps_to_one_authenticated_call(call, path, body) -> None:  # type: ignore[no-untyped-def]
    b, calls = backend()
    assert await call(b) == {"ok": True}
    [request] = calls
    assert request.method == "POST"
    assert str(request.url) == f"http://orders-api:8080{path}"
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    if body is not None:
        import json

        assert json.loads(request.content) == body


async def test_unknown_service_is_refused_without_any_call() -> None:
    b, calls = backend()
    with pytest.raises(RemediationError, match="no control-plane endpoint"):
        await b.restart("payments-api", datetime.now(UTC))
    assert calls == []


async def test_client_errors_are_permanent_and_server_errors_are_transient() -> None:
    b, _ = backend(
        response=httpx.Response(
            400, json={"error": "version '9.9' is not a known previous release"}
        )
    )
    with pytest.raises(RemediationError, match="not a known previous release") as exc:
        await b.rollback("orders-api", "9.9")
    assert not isinstance(exc.value, TransientRemediationError)

    b, _ = backend(response=httpx.Response(503, json={"error": "busy"}))
    with pytest.raises(TransientRemediationError):
        await b.restart("orders-api", datetime.now(UTC))


async def test_unreachable_service_is_transient() -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    b, _ = backend(handler=httpx.MockTransport(fail))
    with pytest.raises(TransientRemediationError, match="unreachable"):
        await b.clear_cache("orders-api")
