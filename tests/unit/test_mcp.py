"""Evidence from an organisation's MCP servers: configuration rules, each evidence kind, the
read-only guard, failures, the agents end to end, and the real stdio and HTTP transports."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.client import Client

from app.agents.diagnosis import DiagnosisAgent
from app.agents.log_analysis import LogAnalysisAgent
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)
from app.tools import mcp_check
from app.tools.mcp_config import McpConfigError, ServerConfig, load_mcp_config
from app.tools.mcp_telemetry import McpTelemetry, ToolSession, failure_reason, when
from tests import factories as f
from tests.fixtures import mcp_org_server as org
from tests.unit.test_current_episode import incident

FIXTURE = Path(org.__file__)
START, END = org.T, org.T + timedelta(minutes=25)

SOURCES = """
sources:
  metrics:
    - server: org
      tool: query_prometheus
      name: http_5xx_ratio
      unit: ratio
      arguments:
        expr: 'sum(rate(http_requests_total{service="{{service}}",code=~"5.."}[1m]))'
        start: "{{start}}"
        end: "{{end}}"
        step_seconds: "{{step_seconds}}"
      result: prometheus
    - server: org
      tool: query_prometheus
      name: db_pool_max_size
      arguments: {expr: 'db_pool_max_size{service="{{service}}"}', start: "{{start}}",
                  end: "{{end}}", step_seconds: "{{step_seconds}}"}
      result: prometheus
  logs:
    - server: org
      tool: query_loki
      arguments: {logql: '{service=~"{{services_regex}}"}', start: "{{start}}", end: "{{end}}",
                  limit: "{{limit}}"}
      result: loki
  traces:
    - server: org
      tool: search_traces
      arguments: {service: "{{service}}", start_ms: "{{start_ms}}", end_ms: "{{end_ms}}"}
      result:
        format: records
        fields: {trace_id: traceID, span_id: spanID, service: serviceName,
                 operation: operationName, start_time: startTimeUnixMs, duration_ms: durationMs,
                 status: status, attributes: tags}
  changes:
    - server: org
      tool: list_change_requests
      arguments: {cmdb_ci: "{{service}}", opened_after: "{{start}}"}
      result:
        format: records
        items: result
        fields: {deployed_at: start_date, version: u_version,
                 previous_version: u_previous_version, service: cmdb_ci.display_value,
                 change_summary: short_description, deployed_by: requested_by.display_value,
                 config_changes: u_config_changes}
  incidents:
    - server: org
      tool: search_incidents
      arguments: {text: "{{query}}"}
      result:
        format: records
        items: result
        fields: {incident_ref: number, title: short_description, root_cause: u_root_cause,
                 resolution: close_notes, category: u_category}
"""
ALLOWED = "[query_prometheus, query_loki, search_traces, list_change_requests, search_incidents]"


def config_file(tmp_path: Path, server: str, sources: str = SOURCES) -> Path:
    path = tmp_path / "mcp.yaml"
    path.write_text(f"servers:\n  org:\n{server}\n{sources}", encoding="utf-8")
    return path


IN_PROCESS = f"    url: http://in-process.test/mcp\n    tools: {ALLOWED}"


@asynccontextmanager
async def in_process(name: str, server: ServerConfig) -> AsyncIterator[ToolSession]:
    async with Client(org.server) as client:
        yield client


class Base:
    """The provider underneath: answers only what MCP does not configure."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def logs(self, *a: Any, **k: Any) -> list[LogEntry]:
        self.asked.append("logs")
        return []

    async def metrics(self, *a: Any) -> list[MetricSeries]:
        self.asked.append("metrics")
        return []

    async def traces(self, *a: Any) -> list[TraceSpan]:
        self.asked.append("traces")
        return []

    async def deployments(self, *a: Any) -> list[DeploymentEvent]:
        self.asked.append("deployments")
        return []

    async def historical_incidents(self, *a: Any) -> list[HistoricalIncidentMatch]:
        self.asked.append("incidents")
        return []

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        self.asked.append("current")
        return None


def provider(tmp_path: Path, sources: str = SOURCES) -> tuple[McpTelemetry, Base]:
    base = Base()
    config = load_mcp_config(config_file(tmp_path, IN_PROCESS, sources), environ={})
    clock = lambda: org.T + timedelta(minutes=25)  # noqa: E731
    return McpTelemetry(base, config, connector=in_process, clock=clock), base


# --- configuration -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("server", "error"),
    [
        (
            f"    url: https://mcp.example\n    headers: {{Authorization: Bearer abc}}\n"
            f"    tools: {ALLOWED}",
            "looks like a credential",
        ),
        ("    url: https://mcp.example\n    tools: [query_prometheus]", "not in the allowlist"),
        (
            f"    url: https://mcp.example\n    command: [x]\n    tools: {ALLOWED}",
            "exactly one of url",
        ),
        (
            f"    url: https://mcp.example\n    headers: {{Authorization: 'Bearer ${{NOPE}}'}}\n"
            f"    tools: {ALLOWED}",
            "NOPE is not set",
        ),
    ],
)
def test_a_bad_configuration_is_refused(tmp_path: Path, server: str, error: str) -> None:
    with pytest.raises(McpConfigError, match=error):
        load_mcp_config(config_file(tmp_path, server), environ={})


def test_unknown_placeholders_are_refused(tmp_path: Path) -> None:
    sources = SOURCES.replace("{{service}}", "{{servce}}", 1)
    with pytest.raises(McpConfigError, match="servce"):
        load_mcp_config(config_file(tmp_path, IN_PROCESS, sources), environ={})


def test_credentials_come_from_the_environment(tmp_path: Path) -> None:
    server = (
        "    url: https://mcp.example/mcp\n"
        "    headers: {Authorization: 'Bearer ${ORG_MCP_TOKEN}', X-Team: sre}\n"
        f"    tools: {ALLOWED}"
    )
    config = load_mcp_config(config_file(tmp_path, server), environ={"ORG_MCP_TOKEN": "t0k"})
    assert config.servers["org"].headers == {"Authorization": "Bearer t0k", "X-Team": "sre"}


def test_the_example_configuration_is_valid() -> None:
    env = {"GRAFANA_MCP_TOKEN": "x", "SERVICENOW_MCP_TOKEN": "y", "TEMPO_MCP_TOKEN": "z"}
    config = load_mcp_config(Path("deploy/mcp/example.yaml"), environ=env)
    assert set(config.sources) == {"metrics", "logs", "traces", "changes", "incidents"}


# --- each kind of evidence -----------------------------------------------------------------------


async def test_metrics_come_from_the_configured_tools(tmp_path: Path) -> None:
    mcp, base = provider(tmp_path)
    series = await mcp.metrics(["orders-api", "bad name;"], START, END)
    assert [s.evidence_id for s in series] == [
        "metric:mcp-org:orders-api:http_5xx_ratio",
        "metric:mcp-org:orders-api:db_pool_max_size",
    ]
    assert series[0].samples[-1].value == pytest.approx(0.23)
    assert 'service=\\"orders-api\\"' in series[0].query
    assert base.asked == []
    now = await mcp.current_metric("orders-api", "http_5xx_ratio")
    assert now is not None and now.value == pytest.approx(0.23)
    assert await mcp.current_metric("orders-api", "cpu") is None  # not configured: base provider
    assert base.asked == ["current"]


async def test_logs_traces_changes_and_past_incidents(tmp_path: Path) -> None:
    mcp, _ = provider(tmp_path)
    logs = await mcp.logs(["orders-api"], START, END)
    assert [e.level for e in logs] == ["ERROR", "WARN", "ERROR", "ERROR", "INFO"]
    assert all(e.evidence_id.startswith("log:mcp-org:orders-api:") for e in logs)

    [span] = await mcp.traces(["orders-api"], START, END)
    assert (span.status, span.duration_ms, span.attributes) == (
        "ERROR",
        5000,
        {"error.type": "PoolTimeout"},
    )

    [change] = await mcp.deployments("orders-api", START, END)
    assert change.evidence_id == "deploy:mcp-org:orders-api:2.14.0@" + str(
        int(org.RELEASE.timestamp() * 1e9)
    )
    assert (change.version, change.previous_version, change.deployed_by) == (
        "2.14.0",
        "2.13.2",
        "release-bot",
    )
    assert change.config_changes == {"DB_POOL_MAX_SIZE": ("50", "5")}

    [past] = await mcp.historical_incidents("orders-api database pool timeout")
    assert (past.evidence_id, past.category.value) == (
        "incident:mcp-org:INC0042",
        "DATABASE_CONNECTIVITY",
    )
    assert past.similarity >= 0.5


async def test_kinds_without_mcp_sources_come_from_the_base_provider(tmp_path: Path) -> None:
    only_metrics = SOURCES.split("  logs:")[0]
    mcp, base = provider(tmp_path, only_metrics)
    await mcp.logs(["orders-api"], START, END)
    await mcp.traces(["orders-api"], START, END)
    await mcp.deployments("orders-api", START, END)
    await mcp.historical_incidents("x")
    assert base.asked == ["logs", "traces", "deployments", "incidents"]


async def test_the_agents_diagnose_from_mcp_evidence(tmp_path: Path) -> None:
    """The ServiceNow change request becomes the release the diagnosis blames."""
    mcp, _ = provider(tmp_path)
    agent = LogAnalysisAgent(mcp)
    bundle = await agent.collect(
        service="orders-api", dependencies=[], start=START, end=END, query="pool timeout"
    )
    analysis = agent.analyze(f.INCIDENT_ID, bundle)
    primary = DiagnosisAgent().run(incident(), analysis, bundle).primary_hypothesis
    assert "Release 2.14.0 of orders-api changed DB_POOL_MAX_SIZE from 50 to 5" in primary.statement
    cited = set(primary.supporting_evidence)
    assert {e.split(":")[0] for e in cited} >= {"log", "metric", "trace", "deploy"}
    # The error from minute 1, long before the release, is not evidence of it.
    old = next(e.evidence_id for e in bundle.logs if e.timestamp == org.T + timedelta(minutes=1))
    assert old not in cited


# --- safety and failures -------------------------------------------------------------------------


async def test_a_tool_the_server_marks_as_changing_things_is_never_called(tmp_path: Path) -> None:
    sources = SOURCES.replace("tool: query_loki", "tool: drop_table")
    server = IN_PROCESS.replace("query_loki", "drop_table")
    config = load_mcp_config(config_file(tmp_path, server, sources), environ={})
    mcp = McpTelemetry(Base(), config, connector=in_process)
    assert await mcp.logs(["orders-api"], START, END) == []  # drop_table would raise if called


async def test_a_failing_tool_or_server_gives_no_evidence_and_no_crash(tmp_path: Path) -> None:
    sources = SOURCES.replace("tool: query_prometheus", "tool: broken", 1)
    server = IN_PROCESS.replace("query_prometheus", "query_prometheus, broken")
    config = load_mcp_config(config_file(tmp_path, server, sources), environ={})
    mcp = McpTelemetry(Base(), config, connector=in_process)
    names = [s.name for s in await mcp.metrics(["orders-api"], START, END)]
    assert names == ["db_pool_max_size"]  # the working source still counts

    @asynccontextmanager
    async def down(name: str, server: ServerConfig) -> AsyncIterator[ToolSession]:
        raise ConnectionRefusedError
        yield  # pragma: no cover

    mcp = McpTelemetry(Base(), config, connector=down)
    assert await mcp.metrics(["orders-api"], START, END) == []


def test_a_failure_names_its_real_cause_without_secrets() -> None:
    inner = PermissionError("401 Unauthorized, token=abcd1234efgh5678")
    reason = failure_reason(ExceptionGroup("task group", [ExceptionGroup("inner", [inner])]))
    assert reason.startswith("PermissionError: 401 Unauthorized")
    assert "abcd1234efgh5678" not in reason


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-12-01 14:19:00", "2026-12-01T14:19:00+00:00"),
        ("2026-12-01T14:19:00Z", "2026-12-01T14:19:00+00:00"),
        (int(org.RELEASE.timestamp()), "2026-12-01T14:19:00+00:00"),
        (str(int(org.RELEASE.timestamp() * 1000)), "2026-12-01T14:19:00+00:00"),
        (int(org.RELEASE.timestamp() * 1e9), "2026-12-01T14:19:00+00:00"),
        ("soon", None),
    ],
)
def test_timestamps_in_the_usual_formats(raw: Any, expected: str | None) -> None:
    got = when(raw)
    assert (got.isoformat() if got else None) == expected


# --- the real transports -------------------------------------------------------------------------


async def test_a_server_launched_over_stdio(tmp_path: Path) -> None:
    server = f"    command: ['{Path(sys.executable).as_posix()}', '{FIXTURE.as_posix()}', stdio]\n"
    server += f"    tools: {ALLOWED}"
    config = load_mcp_config(config_file(tmp_path, server), environ={})
    mcp = McpTelemetry(Base(), config)
    [change] = await mcp.deployments("orders-api", START, END)
    assert change.version == "2.14.0"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def http_server() -> Iterator[str]:
    port = _free_port()
    process = subprocess.Popen(  # noqa: S603 - our own test server
        [sys.executable, str(FIXTURE), "http", str(port), "s3cret"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            try:
                httpx.get(url, timeout=1)
                break
            except httpx.TransportError:
                time.sleep(0.2)
        yield url
    finally:
        process.terminate()
        process.wait(timeout=10)


@pytest.mark.parametrize(("token", "found"), [("s3cret", 1), ("wrong", 0)])
async def test_an_http_server_with_a_bearer_token(
    tmp_path: Path, http_server: str, token: str, found: int
) -> None:
    server = (
        f"    url: {http_server}\n    headers: {{Authorization: 'Bearer ${{ORG_TOKEN}}'}}\n"
        f"    timeout_seconds: 10\n    tools: {ALLOWED}"
    )
    config = load_mcp_config(config_file(tmp_path, server), environ={"ORG_TOKEN": token})
    mcp = McpTelemetry(Base(), config)
    assert len(await mcp.deployments("orders-api", START, END)) == found


async def test_the_check_lists_what_sevman_may_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    server = f"    command: ['{Path(sys.executable).as_posix()}', '{FIXTURE.as_posix()}', stdio]\n"
    server += "    tools: [query_prometheus, drop_table, ghost]"
    problems = await mcp_check._servers(config_file(tmp_path, server, sources=""))
    shown = {line.split()[0]: line for line in capsys.readouterr().out.splitlines()[2:]}
    assert "may call" in shown["query_prometheus"]
    assert "args: end, expr, start, step_seconds" in shown["query_prometheus"]
    assert "REFUSED" in shown["drop_table"]
    assert "NOT OFFERED" in shown["ghost"]
    assert shown["query_loki"].split()[1] == "-"
    assert problems == 1
