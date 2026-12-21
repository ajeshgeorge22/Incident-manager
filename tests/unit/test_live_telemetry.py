"""Live telemetry adapters (Prometheus, Loki, Tempo) against mocked HTTP backends."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from prometheus_client import REGISTRY

from app.tools.live_telemetry import LiveTelemetryProvider, _hex_id

T0 = datetime(2026, 12, 21, 10, 0, tzinfo=UTC)
END = T0 + timedelta(minutes=30)


def ns(at: datetime) -> str:
    return str(int(at.timestamp() * 1e9))


def provider(handler: Callable[[httpx.Request], httpx.Response]) -> LiveTelemetryProvider:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return LiveTelemetryProvider(
        client,
        prometheus_url="http://prom:9090",
        loki_url="http://loki:3100",
        tempo_url="http://tempo:3200",
    )


def prom_matrix(values: list[tuple[float, str]]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {"resultType": "matrix", "result": [{"metric": {}, "values": values}]},
    }


# --- Prometheus ---------------------------------------------------------------------------------


async def test_metrics_query_each_catalog_entry_and_skip_non_finite_samples() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        query = request.url.params["query"]
        seen.append(query)
        assert request.url.path == "/api/v1/query_range"
        assert int(request.url.params["step"]) >= 15
        if "db_pool_max_size" in query:
            ts = T0.timestamp()
            return httpx.Response(
                200, json=prom_matrix([(ts, "50"), (ts + 15, "NaN"), (ts + 30, "5")])
            )
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    series = await provider(handler).metrics(["orders-api"], T0, END)

    assert [s.name for s in series] == ["db_pool_max_size"]
    pool = series[0]
    assert pool.evidence_id == "metric:prom:orders-api:db_pool_max_size"
    assert [s.value for s in pool.samples] == [50.0, 5.0]  # NaN dropped, never guessed
    assert pool.labels == {"service": "orders-api"}
    assert all('service="orders-api"' in q for q in seen)


@pytest.mark.parametrize(
    ("first_minute", "count", "expected_first"),
    [
        (25, 20, 40.0),  # born inside the window: warm-up dropped
        (0, 20, 5.0),  # present from the start: untouched
        (25, 12, 5.0),  # too young to spare any samples: keep the evidence
    ],
)
async def test_warm_up_of_a_freshly_started_service_is_not_a_baseline(
    first_minute: int, count: int, expected_first: float
) -> None:
    begin = END - timedelta(minutes=30)
    first = (begin + timedelta(minutes=first_minute)).timestamp()
    values = [(first + 15 * i, "5" if i < 8 else "40") for i in range(count)]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["query"].startswith("sum(rate(http_requests_total"):
            return httpx.Response(200, json=prom_matrix(values))
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    series = await provider(handler).metrics(["orders-api"], begin, END)
    rps = next(s for s in series if s.name == "http_requests_per_second")
    assert rps.samples[0].value == expected_first


async def test_warm_up_after_a_restart_gap_is_dropped_too() -> None:
    begin = END - timedelta(minutes=30)
    before = [((begin + timedelta(seconds=15 * i)).timestamp(), "40") for i in range(20)]
    resumed = (begin + timedelta(minutes=20)).timestamp()
    after = [(resumed + 15 * i, "5" if i < 8 else "40") for i in range(20)]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.params["query"].startswith("sum(rate(http_requests_total"):
            return httpx.Response(200, json=prom_matrix(before + after))
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    series = await provider(handler).metrics(["orders-api"], begin, END)
    rps = next(s for s in series if s.name == "http_requests_per_second")
    assert {s.value for s in rps.samples} == {40.0}
    assert len(rps.samples) == 32


async def test_untrusted_service_names_never_reach_a_query() -> None:
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    p = provider(handler)
    hostile = 'orders-api"} or vector(1) or {x="'
    assert await p.metrics([hostile], T0, END) == []
    assert await p.logs([hostile], T0, END) == []
    assert await p.traces([hostile], T0, END) == []
    assert await p.deployments(hostile, T0, END) == []
    assert await p.current_metric(hostile, "http_5xx_ratio") is None
    assert calls == []


async def test_current_metric_reads_instant_value_and_treats_nan_as_no_data() -> None:
    values = iter(["0.004", "NaN"])

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/query"
        body = {"data": {"result": [{"metric": {}, "value": [END.timestamp(), next(values)]}]}}
        return httpx.Response(200, json=body)

    p = provider(handler)
    sample = await p.current_metric("orders-api", "http_5xx_ratio")
    assert sample is not None and sample.value == pytest.approx(0.004)
    assert await p.current_metric("orders-api", "http_5xx_ratio") is None
    assert await p.current_metric("orders-api", "not_in_catalog") is None


async def test_backend_errors_yield_no_evidence_and_are_counted() -> None:
    before = (
        REGISTRY.get_sample_value(
            "sentinel_telemetry_queries_total", {"source": "prometheus", "outcome": "error"}
        )
        or 0.0
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    assert await provider(handler).metrics(["orders-api"], T0, END) == []
    after = REGISTRY.get_sample_value(
        "sentinel_telemetry_queries_total", {"source": "prometheus", "outcome": "error"}
    )
    assert after is not None and after > before


# --- Loki ---------------------------------------------------------------------------------------


def loki_streams(rows: list[tuple[dict[str, str], datetime, str]]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "result": [{"stream": labels, "values": [[ns(at), line]]} for labels, at, line in rows]
        },
    }


async def test_logs_fetch_errors_from_both_window_ends_then_context() -> None:
    labels_err = {"service": "orders-api", "level": "ERROR", "stream": "app"}
    labels_info = {"service": "orders-api", "level": "INFO", "stream": "app"}
    first = json.dumps(
        {
            "level": "ERROR",
            "logger": "app.db",
            "message": "PoolTimeout: first",
            "trace_id": "ab" * 16,
        }
    )
    last = json.dumps({"level": "ERROR", "logger": "app.db", "message": "PoolTimeout: latest"})
    info = "plain text line, not JSON"
    queries: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        q, direction = request.url.params["query"], request.url.params["direction"]
        queries.append((q, direction))
        if "WARN|ERROR|FATAL" in q:
            row = (labels_err, T0, first) if direction == "forward" else (labels_err, END, last)
            return httpx.Response(200, json=loki_streams([row]))
        return httpx.Response(
            200, json=loki_streams([(labels_info, T0 + timedelta(minutes=5), info)])
        )

    entries = await provider(handler).logs(["orders-api", "orders-db"], T0, END)

    assert [e.message for e in entries] == ["PoolTimeout: first", info, "PoolTimeout: latest"]
    assert entries[0].level == "ERROR" and entries[0].logger == "app.db"
    assert entries[0].trace_id == "ab" * 16
    assert entries[1].level == "INFO" and entries[1].logger is None
    assert all(e.evidence_id.startswith("log:loki:orders-api:") for e in entries)
    assert ('{service=~"orders-api|orders-db", level=~"WARN|ERROR|FATAL"}', "backward") in queries


async def test_level_aliases_are_normalised() -> None:
    line = json.dumps({"level": "warning", "message": "slow"})

    def handler(request: httpx.Request) -> httpx.Response:
        if "WARN" in request.url.params["query"] and request.url.params["direction"] == "forward":
            return httpx.Response(200, json=loki_streams([({"service": "orders-api"}, T0, line)]))
        return httpx.Response(200, json=loki_streams([]))

    [entry] = await provider(handler).logs(["orders-api"], T0, END)
    assert entry.level == "WARN"


async def test_deployments_parse_structured_events_and_skip_malformed_ones() -> None:
    good = json.dumps(
        {
            "event": "deployment",
            "version": "2.14.0",
            "previous_version": "2.13.2",
            "deployed_by": "ci",
            "change_summary": "Refactor DB configuration",
            "config_changes": {"DB_POOL_MAX_SIZE": ["50", "5"]},
        }
    )
    bad = json.dumps({"event": "deployment"})  # no version
    other = json.dumps({"event": "something-else", "version": "1"})

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params["query"] == '{service="orders-api", stream="deploy"}'
        labels = {"service": "orders-api"}
        return httpx.Response(
            200, json=loki_streams([(labels, T0, good), (labels, T0, bad), (labels, T0, other)])
        )

    [deploy] = await provider(handler).deployments("orders-api", T0, END)
    assert deploy.version == "2.14.0" and deploy.previous_version == "2.13.2"
    assert deploy.config_changes == {"DB_POOL_MAX_SIZE": ("50", "5")}
    assert deploy.evidence_id.startswith("deploy:loki:orders-api:2.14.0@")


# --- Tempo --------------------------------------------------------------------------------------


def b64(hex_id: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_id)).decode()


async def test_traces_search_errors_then_fetch_and_normalise_ids() -> None:
    trace_hex = "0" + "4289637c1de511126e9887f405f2851"  # search returns it without leading zero
    root, child = "a" * 16, "b" * 16
    start = int(T0.timestamp() * 1e9)
    otlp = {
        "batches": [
            {
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "orders-api"}}]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": b64(trace_hex),
                                "spanId": b64(root),
                                "name": "GET /orders/{id}",
                                "startTimeUnixNano": str(start),
                                "endTimeUnixNano": str(start + 5_000_000_000),
                                "status": {"code": "STATUS_CODE_ERROR"},
                                "attributes": [
                                    {"key": "http.status_code", "value": {"stringValue": "500"}}
                                ],
                            },
                            {
                                "traceId": b64(trace_hex),
                                "spanId": b64(child),
                                "parentSpanId": b64(root),
                                "name": "db.pool.acquire",
                                "startTimeUnixNano": str(start),
                                "endTimeUnixNano": str(start + 4_900_000_000),
                                "status": {"code": 2},
                                "attributes": [
                                    {"key": "error.type", "value": {"stringValue": "PoolTimeout"}}
                                ],
                            },
                        ]
                    }
                ],
            },
            {  # another service's spans are not evidence for this incident
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "other"}}]
                },
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": b64(trace_hex),
                                "spanId": b64("c" * 16),
                                "name": "x",
                                "startTimeUnixNano": str(start),
                                "endTimeUnixNano": str(start),
                            }
                        ]
                    }
                ],
            },
        ]
    }
    searches: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/search":
            searches.append(request.url.params["q"])
            if "status = error" in request.url.params["q"]:
                return httpx.Response(200, json={"traces": [{"traceID": trace_hex.lstrip("0")}]})
            return httpx.Response(200, json={"traces": []})
        assert request.url.path == f"/api/traces/{trace_hex}"
        return httpx.Response(200, json=otlp)

    spans = await provider(handler).traces(["orders-api"], T0, END)

    assert len(searches) == 2
    assert [s.operation for s in spans] == ["GET /orders/{id}", "db.pool.acquire"]
    assert {s.trace_id for s in spans} == {trace_hex}
    assert spans[1].parent_span_id == root and spans[1].status == "ERROR"
    assert spans[1].attributes["error.type"] == "PoolTimeout"
    assert spans[0].duration_ms == pytest.approx(5000)
    assert spans[1].evidence_id == f"trace:tempo:{trace_hex}:{child}"


def test_hex_id_accepts_hex_and_base64_but_not_ambiguous_input() -> None:
    assert _hex_id("ABCDEF0123456789", 16) == "abcdef0123456789"
    assert _hex_id(b64("0123456789abcdef"), 16) == "0123456789abcdef"
    assert _hex_id("4289637c1de511126e9887f405f2851", 32) == "04289637c1de511126e9887f405f2851"
    assert _hex_id("not an id!", 16) is None
    assert _hex_id(b64("abcd"), 16) is None  # wrong length after decoding


async def test_history_comes_from_the_knowledge_base_not_telemetry() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no backend call expected")

    assert await provider(handler).historical_incidents("pool exhaustion") == []
