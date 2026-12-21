"""An MCP server that stands in for an organisation's tools in tests.

It answers in the shapes real tools use: a Prometheus query API, a Loki query API, a trace search,
and ServiceNow tables (change requests, incidents). The story: release 2.14.0 of orders-api cut
``DB_POOL_MAX_SIZE`` from 50 to 5 at 14:19, and requests started failing at 14:20.

Run it as a separate process to test real transports::

    python tests/fixtures/mcp_org_server.py stdio
    python tests/fixtures/mcp_org_server.py http <port> <bearer token>
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

T = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)
ONSET = T + timedelta(minutes=20)
RELEASE = T + timedelta(minutes=19)

server = MCPServer("org-tools")
READ_ONLY = ToolAnnotations(read_only_hint=True)


def _at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@server.tool(annotations=READ_ONLY)
def query_prometheus(expr: str, start: str, end: str, step_seconds: int) -> dict[str, Any]:
    """Range query, answered like Prometheus' /api/v1/query_range."""
    begin, finish = _at(start), _at(end)
    values = []
    at = begin
    while at <= finish:
        if "5xx" in expr or "5.." in expr:
            value = 0.23 if at >= ONSET else 0.0
        elif "max_size" in expr:
            value = 5.0 if at >= RELEASE else 50.0
        else:
            value = 1.0
        values.append([at.timestamp(), str(value)])
        at += timedelta(seconds=step_seconds)
    return {
        "status": "success",
        "data": {"resultType": "matrix", "result": [{"metric": {"expr": expr}, "values": values}]},
    }


_LOGS = [
    (T + timedelta(minutes=1), "ERROR", "PoolTimeout: waiting for a database connection"),  # old
    (T + timedelta(minutes=19, seconds=30), "WARN", "Connection pool utilisation high: 5/5 in use"),
    (
        T + timedelta(minutes=21),
        "ERROR",
        "PoolTimeout: timed out waiting for a database connection",
    ),
    (
        T + timedelta(minutes=22),
        "ERROR",
        "PoolTimeout: timed out waiting for a database connection",
    ),
    (T + timedelta(minutes=22), "INFO", "GET /healthz 200"),
]


@server.tool(annotations=READ_ONLY)
def query_loki(logql: str, start: str, end: str, limit: int) -> dict[str, Any]:
    """Log query, answered like Loki's /loki/api/v1/query_range."""
    begin, finish = _at(start), _at(end)
    values = [
        [str(int(at.timestamp() * 1e9)), json.dumps({"level": level, "message": message})]
        for at, level, message in _LOGS
        if begin <= at <= finish
    ][:limit]
    stream = {"stream": {"service": "orders-api"}, "values": values}
    return {"status": "success", "data": {"resultType": "streams", "result": [stream]}}


@server.tool(annotations=READ_ONLY)
def search_traces(service: str, start_ms: int, end_ms: int) -> list[dict[str, Any]]:
    """Failed spans, one record each."""
    at = ONSET + timedelta(minutes=1)
    return [
        {
            "traceID": "4bf92f3577b34da6a3ce929d0e0e4736",
            "spanID": "00f067aa0ba902b7",
            "serviceName": service,
            "operationName": "db.pool.acquire",
            "startTimeUnixMs": int(at.timestamp() * 1000),
            "durationMs": 5000,
            "status": "STATUS_CODE_ERROR",
            "tags": {"error.type": "PoolTimeout"},
        }
    ]


@server.tool(annotations=READ_ONLY)
def list_change_requests(cmdb_ci: str, opened_after: str) -> dict[str, Any]:
    """Change requests, answered like ServiceNow's Table API (change_request)."""
    return {
        "result": [
            {
                "number": "CHG0031337",
                "short_description": "Release orders-api 2.14.0",
                "start_date": RELEASE.strftime("%Y-%m-%d %H:%M:%S"),
                "cmdb_ci": {"display_value": cmdb_ci},
                "u_version": "2.14.0",
                "u_previous_version": "2.13.2",
                "u_config_changes": {"DB_POOL_MAX_SIZE": ["50", "5"]},
                "requested_by": {"display_value": "release-bot"},
            }
        ]
    }


@server.tool(annotations=READ_ONLY)
def search_incidents(text: str) -> dict[str, Any]:
    """Resolved incidents, answered like ServiceNow's Table API (incident)."""
    return {
        "result": [
            {
                "number": "INC0042",
                "short_description": "orders-api database connection pool exhausted",
                "u_root_cause": "DB_POOL_MAX_SIZE lowered by a release",
                "close_notes": "Restored the pool size and restarted",
                "u_category": "DATABASE_CONNECTIVITY",
            }
        ]
    }


@server.tool(annotations=ToolAnnotations(destructive_hint=True))
def drop_table(name: str) -> str:
    """A tool that changes something. SevMan must never call it."""
    raise AssertionError("SevMan called a destructive tool")


@server.tool(annotations=READ_ONLY)
def broken(expr: str) -> str:
    raise RuntimeError("backend unavailable")


def _http(port: int, token: str) -> None:
    import uvicorn

    app = server.streamable_http_app()

    async def guarded(scope: Any, receive: Any, send: Any) -> None:
        headers = dict(scope.get("headers") or [])
        if scope["type"] == "http" and headers.get(b"authorization") != f"Bearer {token}".encode():
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b"unauthorized"})
            return
        await app(scope, receive, send)

    uvicorn.run(guarded, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    if sys.argv[1:2] == ["http"]:
        _http(int(sys.argv[2]), sys.argv[3])
    else:
        server.run("stdio")
