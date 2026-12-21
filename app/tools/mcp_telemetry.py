"""Evidence from an organisation's MCP servers (Prometheus, Loki, Tempo, ServiceNow, ...).

:class:`McpTelemetry` implements :class:`~app.tools.telemetry.TelemetryProvider`, so the agents are
unchanged. For every evidence kind that has MCP sources configured it calls those tools; kinds
without MCP sources come from the base provider (live or simulated). Past incidents from MCP are
added to the base provider's.

Evidence IDs name the server: ``metric:mcp-<server>:<service>:<name>``,
``log:mcp-<server>:<service>:<ns>-<hash>``, ``trace:mcp-<server>:<trace>:<span>``,
``deploy:mcp-<server>:<service>:<version>@<ns>``, ``incident:mcp-<server>:<ref>``.

Safety:

* Only tools on the server's allowlist are called, and a tool the server itself marks as
  changing something (MCP ``readOnlyHint: false`` or ``destructiveHint: true``) is refused even if
  listed. MCP serves evidence only; remediation never goes through it.
* Placeholders are filled with validated values: service names match a strict pattern, and the
  free-text incident query is reduced to letters, digits and a few separators.
* Answers are untrusted data: parsed as JSON, bounded, never followed as instructions, and
  redacted by :class:`~app.tools.telemetry.RedactingTelemetry` like any other evidence.
* A failing server yields no evidence and a counted, logged error. The investigation then reports
  the gap; it never guesses.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import httpx2
import structlog
from mcp import StdioServerParameters, types
from mcp.client import Client
from mcp.client.stdio import get_default_environment
from mcp.client.streamable_http import streamable_http_client
from pydantic import ValidationError

from app.core.enums import IncidentCategory
from app.observability.metrics import METRICS
from app.schemas.base import utcnow
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)
from app.security.redaction import redact_text
from app.tools.live_telemetry import (
    SERVICE_NAME,
    LiveTelemetryProvider,
    _hex_id,
    _without_warm_up,
)
from app.tools.mcp_config import McpConfig, RecordsResult, ServerConfig, Source, render_arguments
from app.tools.telemetry import MAX_LOGS, TelemetryProvider

log = structlog.get_logger(__name__)

_MAX_RECORDS = 1000
_MAX_POINTS = 240
_MIN_STEP_SECONDS = 15
_CURRENT_WINDOW = timedelta(minutes=3)
_LEVEL_ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "ERR": "ERROR", "TRACE": "DEBUG"}
_LEVELS = {"DEBUG", "INFO", "WARN", "ERROR", "FATAL"}
_ID_CHARS = re.compile(r"[^A-Za-z0-9_.\-]")
_QUERY_CHARS = re.compile(r"[^A-Za-z0-9 _.\-]")
_WORDS = re.compile(r"[a-z][a-z0-9_]{2,}")


class ToolSession(Protocol):
    async def list_tools(self) -> types.ListToolsResult: ...

    async def call_tool(
        self, name: str, arguments: dict[str, Any] | None = None
    ) -> types.CallToolResult: ...


Connector = Callable[[str, ServerConfig], AbstractAsyncContextManager[ToolSession]]


@asynccontextmanager
async def connect(name: str, server: ServerConfig) -> AsyncIterator[ToolSession]:
    """Open an MCP session over Streamable HTTP (``url``) or stdio (``command``)."""
    if server.url is not None:
        http = httpx2.AsyncClient(
            headers=server.headers, timeout=httpx2.Timeout(server.timeout_seconds)
        )
        async with (
            http,
            Client(
                streamable_http_client(server.url, http_client=http),
                read_timeout_seconds=server.timeout_seconds,
            ) as client,
        ):
            yield client
        return
    assert server.command is not None
    params = StdioServerParameters(
        command=server.command[0],
        args=server.command[1:],
        env={**get_default_environment(), **server.env},
    )
    async with Client(params, read_timeout_seconds=server.timeout_seconds) as client:
        yield client


def failure_reason(exc: BaseException) -> str:
    """The innermost cause of a transport failure (task groups wrap it), without secrets."""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return redact_text(f"{type(exc).__name__}: {exc}")[:300]


# --- reading answers -----------------------------------------------------------------------------


def _payload(result: types.CallToolResult) -> Any:
    """The JSON value of a tool answer, or ``None`` if it has none."""
    if result.structured_content is not None:
        return result.structured_content
    text = "".join(c.text for c in result.content if isinstance(c, types.TextContent))
    try:
        return json.loads(text)
    except ValueError:
        return None


def pick(record: Any, path: str) -> Any:
    """Follow a dotted path (``a.b.0.c``) into nested objects and lists; ``None`` if absent."""
    current = record
    for part in [p for p in path.split(".") if p]:
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return None
    return current


def _unwrapped(data: Any) -> Any:
    """MCP servers return a list as ``{"result": [...]}``. Used only where no path is configured,
    since tools such as ServiceNow's answer ``{"result": [...]}`` themselves."""
    if isinstance(data, dict) and set(data) == {"result"}:
        return data["result"]
    return data


def _records(data: Any, items: str) -> list[Any]:
    found = pick(data, items) if items else _unwrapped(data)
    if isinstance(found, dict):
        return [found]
    return list(found[:_MAX_RECORDS]) if isinstance(found, list) else []


def when(value: Any) -> datetime | None:
    """A timestamp from ISO 8601 text or a Unix number in seconds, ms, µs or ns."""
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    try:
        number = float(text)
    except ValueError:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    if not math.isfinite(number):
        return None
    for scale in (1e9, 1e6, 1e3):
        if abs(number) > scale * 1e8:  # later than 1973 in that unit
            return datetime.fromtimestamp(number / scale, UTC)
    return datetime.fromtimestamp(number, UTC)


def _text(value: Any, limit: int) -> str:
    return "" if value is None else str(value)[:limit]


def _finite(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _id_part(value: str) -> str:
    return _ID_CHARS.sub("_", value)[:80] or "x"


def _terms(text: str) -> set[str]:
    return set(_WORDS.findall(text.lower()))


# --- the provider --------------------------------------------------------------------------------


class McpTelemetry:
    def __init__(
        self,
        base: TelemetryProvider,
        config: McpConfig,
        *,
        connector: Connector = connect,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._base = base
        self._config = config
        self._connect = connector
        self._clock = clock
        self._refused: dict[str, set[str]] = {}  # per server, tools it marks as changing things

    def _sources(self, kind: str) -> list[Source]:
        return list(self._config.sources.get(kind, []))  # type: ignore[call-overload]

    async def _permitted(self, name: str, session: ToolSession) -> set[str]:
        """Tools the server itself marks as changing something are refused, once per process."""
        if name not in self._refused:
            listed = await session.list_tools()
            self._refused[name] = {
                t.name
                for t in listed.tools
                if t.annotations is not None
                and (t.annotations.read_only_hint is False or t.annotations.destructive_hint)
            }
            if self._refused[name]:
                log.warning(
                    "mcp_tools_refused_not_read_only",
                    server=name,
                    tools=sorted(self._refused[name]),
                )
        return set(self._config.servers[name].tools) - self._refused[name]

    async def _call(
        self, calls: list[tuple[Source, dict[str, Any], Any]]
    ) -> list[tuple[Source, Any, Any]]:
        """Run tool calls, one session per server. Returns (source, context, JSON answer)."""
        by_server: dict[str, list[tuple[Source, dict[str, Any], Any]]] = {}
        for call in calls:
            by_server.setdefault(call[0].server, []).append(call)
        answers: list[tuple[Source, Any, Any]] = []
        for name, server_calls in by_server.items():
            server = self._config.servers[name]
            budget = server.timeout_seconds * (len(server_calls) + 2)
            try:
                async with asyncio.timeout(budget), self._connect(name, server) as session:
                    allowed = await self._permitted(name, session)
                    for source, arguments, context in server_calls:
                        answers.append(
                            (
                                source,
                                context,
                                await self._one(name, session, allowed, source, arguments),
                            )
                        )
            except (
                Exception
            ) as exc:  # any transport or protocol failure: no evidence, never a guess
                METRICS.telemetry_queries.labels(source=f"mcp:{name}", outcome="error").inc()
                log.warning("mcp_server_failed", server=name, error=failure_reason(exc))
        return answers

    async def _one(
        self,
        name: str,
        session: ToolSession,
        allowed: set[str],
        source: Source,
        arguments: dict[str, Any],
    ) -> Any:
        if source.tool not in allowed:
            METRICS.telemetry_queries.labels(source=f"mcp:{name}", outcome="refused").inc()
            log.warning("mcp_tool_refused", server=name, tool=source.tool)
            return None
        result = await session.call_tool(source.tool, arguments)
        data = None if result.is_error else _payload(result)
        outcome = "error" if result.is_error else ("ok" if data is not None else "not_json")
        METRICS.telemetry_queries.labels(source=f"mcp:{name}", outcome=outcome).inc()
        if outcome != "ok":
            log.warning("mcp_tool_no_data", server=name, tool=source.tool, outcome=outcome)
        return data

    @staticmethod
    def _values(
        services: Sequence[str], start: datetime, end: datetime, *, limit: int = MAX_LOGS
    ) -> dict[str, Any]:
        span = max((end - start).total_seconds(), 1)
        return {
            "service": services[0] if services else "",
            "services_regex": "|".join(services),
            "start": start.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "end": end.astimezone(UTC).isoformat().replace("+00:00", "Z"),
            "start_unix": int(start.timestamp()),
            "end_unix": int(end.timestamp()),
            "start_ms": int(start.timestamp() * 1e3),
            "end_ms": int(end.timestamp() * 1e3),
            "start_ns": int(start.timestamp() * 1e9),
            "end_ns": int(end.timestamp() * 1e9),
            "step_seconds": max(_MIN_STEP_SECONDS, math.ceil(span / _MAX_POINTS)),
            "limit": limit,
            "query": "",
        }

    # --- metrics -------------------------------------------------------------------------

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]:
        sources = self._sources("metrics")
        if not sources:
            return await self._base.metrics(services, start, end)
        calls = []
        for service in _valid(services):
            values = self._values([service], start, end)
            calls += [
                (s, render_arguments(s.arguments, values), (service, values)) for s in sources
            ]
        result = []
        for source, (service, values), data in await self._call(calls):
            samples = _prometheus_samples(data)
            samples = _without_warm_up(samples, start, values["step_seconds"])
            if samples and source.name:
                result.append(
                    MetricSeries(
                        evidence_id=f"metric:mcp-{source.server}:{service}:{source.name}",
                        name=source.name,
                        query=_describe(source, values),
                        labels={"service": service},
                        unit=source.unit,
                        samples=samples[:10_000],
                    )
                )
        return result

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        sources = [s for s in self._sources("metrics") if s.name == name]
        if not sources:
            return await self._base.current_metric(service, name)
        if not SERVICE_NAME.fullmatch(service):
            return None
        now = self._clock()
        values = self._values([service], now - _CURRENT_WINDOW, now)
        answers = await self._call(
            [(sources[0], render_arguments(sources[0].arguments, values), None)]
        )
        samples = [s for _, _, data in answers for s in _prometheus_samples(data)]
        return max(samples, key=lambda s: s.timestamp) if samples else None

    # --- logs ----------------------------------------------------------------------------

    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]:
        sources = self._sources("logs")
        if not sources:
            return await self._base.logs(services, start, end, limit)
        valid = _valid(services)
        if not valid:
            return []
        values = self._values(valid, start, end, limit=limit)
        calls = [(s, render_arguments(s.arguments, values), None) for s in sources]
        entries: dict[str, LogEntry] = {}
        for source, _, data in await self._call(calls):
            for entry in _log_entries(source, data, valid):
                if start <= entry.timestamp <= end:
                    entries[entry.evidence_id] = entry
        return sorted(entries.values(), key=lambda e: e.timestamp)[:limit]

    # --- traces --------------------------------------------------------------------------

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]:
        sources = self._sources("traces")
        if not sources:
            return await self._base.traces(services, start, end)
        valid = _valid(services)
        if not valid:
            return []
        values = self._values(valid, start, end)
        calls = [(s, render_arguments(s.arguments, values), None) for s in sources]
        spans: dict[str, TraceSpan] = {}
        for source, _, data in await self._call(calls):
            assert isinstance(source.result, RecordsResult)
            for record in _records(data, source.result.items):
                span = _span(source, record, valid)
                if span is not None:
                    spans[span.evidence_id] = span
        return sorted(spans.values(), key=lambda s: s.start_time)

    # --- changes (deployments, change requests) ------------------------------------------

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]:
        sources = self._sources("changes")
        if not sources:
            return await self._base.deployments(service, start, end)
        if not SERVICE_NAME.fullmatch(service):
            return []
        values = self._values([service], start, end)
        calls = [(s, render_arguments(s.arguments, values), None) for s in sources]
        events: dict[str, DeploymentEvent] = {}
        for source, _, data in await self._call(calls):
            assert isinstance(source.result, RecordsResult)
            for record in _records(data, source.result.items):
                event = _change(source, record, service)
                if event is not None and start <= event.deployed_at <= end:
                    events[event.evidence_id] = event
        return sorted(events.values(), key=lambda d: d.deployed_at)

    # --- past incidents ------------------------------------------------------------------

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]:
        found = await self._base.historical_incidents(query, limit)
        sources = self._sources("incidents")
        if not sources:
            return found
        now = self._clock()
        values = self._values([], now, now) | {
            "query": " ".join(_QUERY_CHARS.sub(" ", query).split())[:200],
            "limit": limit,
        }
        calls = [(s, render_arguments(s.arguments, values), None) for s in sources]
        for source, _, data in await self._call(calls):
            assert isinstance(source.result, RecordsResult)
            for record in _records(data, source.result.items):
                match = _past_incident(source, record, query)
                if match is not None:
                    found.append(match)
        unique = {m.evidence_id: m for m in found}
        return sorted(unique.values(), key=lambda m: m.similarity, reverse=True)[: max(limit, 1)]


# --- answer formats ------------------------------------------------------------------------------


def _describe(source: Source, values: dict[str, Any]) -> str:
    return f"{source.tool} {json.dumps(render_arguments(source.arguments, values))}"[:2000]


def _valid(services: Sequence[str]) -> list[str]:
    return [s for s in dict.fromkeys(services) if SERVICE_NAME.fullmatch(s)]


def _prometheus_samples(data: Any) -> list[MetricSample]:
    """Samples of the first series in a Prometheus-style answer (API body or its result list)."""
    if isinstance(data, dict):
        data = pick(data, "data.result") if "data" in data else data.get("result", data)
    series = data[0] if isinstance(data, list) and data else data
    if not isinstance(series, dict):
        return []
    raw = series.get("values") or ([series["value"]] if "value" in series else [])
    samples = []
    for point in raw[:10_000]:
        if isinstance(point, list | tuple) and len(point) == 2:
            at, value = when(point[0]), _finite(point[1])
            if at is not None and value is not None:
                samples.append(MetricSample(timestamp=at, value=value))
    return sorted(samples, key=lambda s: s.timestamp)


def _log_entries(source: Source, data: Any, services: list[str]) -> list[LogEntry]:
    prefix = f"log:mcp-{source.server}:"
    entries: list[LogEntry] = []
    if source.result == "loki":
        streams = pick(data, "data.result") if isinstance(data, dict) and "data" in data else None
        streams = streams if streams is not None else _unwrapped(data)
        for stream in streams if isinstance(streams, list) else []:
            labels = stream.get("stream", {}) if isinstance(stream, dict) else {}
            for ts, line in (stream.get("values", []) if isinstance(stream, dict) else [])[
                :_MAX_RECORDS
            ]:
                entry = LiveTelemetryProvider._log_entry(labels, ts, str(line))
                if entry is not None and entry.service in services:
                    entries.append(
                        entry.model_copy(
                            update={
                                "evidence_id": entry.evidence_id.replace("log:loki:", prefix, 1)
                            }
                        )
                    )
        return entries
    assert isinstance(source.result, RecordsResult)
    fields = source.result.fields
    for record in _records(data, source.result.items):
        at = when(pick(record, fields["timestamp"]))
        message = _text(pick(record, fields["message"]), 4000)
        service = (
            _text(pick(record, fields["service"]), 100) if "service" in fields else services[0]
        )
        if at is None or service not in services:
            continue
        raw = _text(pick(record, fields.get("level", "")), 20).upper() if "level" in fields else ""
        level = _LEVEL_ALIASES.get(raw, raw)
        trace = _text(pick(record, fields["trace_id"]), 64) if "trace_id" in fields else ""
        digest = hashlib.sha256(f"{at.isoformat()}|{message}".encode()).hexdigest()[:8]
        try:
            entries.append(
                LogEntry(
                    evidence_id=f"{prefix}{service}:{int(at.timestamp() * 1e9)}-{digest}",
                    timestamp=at,
                    service=service,
                    level=level if level in _LEVELS else "INFO",
                    message=message,
                    trace_id=trace or None,
                )
            )
        except ValidationError:
            log.warning("mcp_log_record_skipped", server=source.server)
    return entries


def _span(source: Source, record: Any, services: list[str]) -> TraceSpan | None:
    assert isinstance(source.result, RecordsResult)
    f = source.result.fields
    trace_id = _hex_id(_text(pick(record, f["trace_id"]), 64), 32)
    span_id = _hex_id(_text(pick(record, f["span_id"]), 32), 16)
    start = when(pick(record, f["start_time"]))
    service = _text(pick(record, f["service"]), 100) if "service" in f else services[0]
    if not trace_id or not span_id or start is None or service not in services:
        return None
    duration = _finite(pick(record, f["duration_ms"])) if "duration_ms" in f else None
    if duration is None and "end_time" in f and (finish := when(pick(record, f["end_time"]))):
        duration = (finish - start).total_seconds() * 1000
    status = _text(pick(record, f["status"]), 40).upper() if "status" in f else ""
    parent = _text(pick(record, f["parent_span_id"]), 32) if "parent_span_id" in f else ""
    attributes = pick(record, f["attributes"]) if "attributes" in f else None
    try:
        return TraceSpan(
            evidence_id=f"trace:mcp-{source.server}:{trace_id}:{span_id}",
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=_hex_id(parent, 16) if parent else None,
            service=service,
            operation=_text(pick(record, f["operation"]), 200),
            start_time=start,
            duration_ms=max(duration or 0.0, 0.0),
            status="ERROR"
            if "ERROR" in status or status == "2"
            else "OK"
            if status in {"OK", "1", "STATUS_CODE_OK"}
            else "UNSET",
            attributes={str(k)[:100]: _text(v, 500) for k, v in list(attributes.items())[:32]}
            if isinstance(attributes, dict)
            else {},
        )
    except ValidationError:
        return None


def _change(source: Source, record: Any, service: str) -> DeploymentEvent | None:
    assert isinstance(source.result, RecordsResult)
    f = source.result.fields
    at = when(pick(record, f["deployed_at"]))
    version = _text(pick(record, f["version"]), 100)
    if "service" in f and _text(pick(record, f["service"]), 100) != service:
        return None
    if at is None or not version:
        return None
    raw_changes = pick(record, f["config_changes"]) if "config_changes" in f else None
    changes = {
        str(k)[:100]: (str(v[0])[:200], str(v[1])[:200])
        for k, v in (raw_changes.items() if isinstance(raw_changes, dict) else [])
        if isinstance(v, list | tuple) and len(v) == 2
    }
    previous = _text(pick(record, f["previous_version"]), 100) if "previous_version" in f else ""
    try:
        return DeploymentEvent(
            evidence_id=(
                f"deploy:mcp-{source.server}:{service}:{_id_part(version)}"
                f"@{int(at.timestamp() * 1e9)}"
            ),
            service=service,
            version=version,
            previous_version=previous or None,
            deployed_at=at,
            deployed_by=_text(pick(record, f["deployed_by"]), 200)
            if "deployed_by" in f
            else "unknown",
            change_summary=_text(pick(record, f["change_summary"]), 1000)
            if "change_summary" in f
            else "",
            config_changes=changes,
        )
    except ValidationError:
        return None


def _past_incident(source: Source, record: Any, query: str) -> HistoricalIncidentMatch | None:
    assert isinstance(source.result, RecordsResult)
    f = source.result.fields
    ref = _text(pick(record, f["incident_ref"]), 100)
    title = _text(pick(record, f["title"]), 300)
    if not ref or not title.strip():
        return None
    root_cause = _text(pick(record, f["root_cause"]), 2000) if "root_cause" in f else ""
    raw_category = _text(pick(record, f["category"]), 40).upper() if "category" in f else ""
    category = (
        IncidentCategory(raw_category)
        if raw_category in IncidentCategory.__members__
        else IncidentCategory.UNKNOWN
    )
    given = _finite(pick(record, f["similarity"])) if "similarity" in f else None
    if given is None:  # overlap of words between the search and the past incident
        mine, theirs = _terms(query), _terms(f"{title} {root_cause}")
        given = len(mine & theirs) / max(min(len(mine), len(theirs)), 1)
    try:
        return HistoricalIncidentMatch(
            evidence_id=f"incident:mcp-{source.server}:{_id_part(ref)}",
            incident_ref=ref,
            title=title,
            category=category,
            root_cause=root_cause,
            resolution=_text(pick(record, f["resolution"]), 2000) if "resolution" in f else "",
            similarity=round(min(max(given, 0.0), 1.0), 3),
        )
    except ValidationError:
        return None
