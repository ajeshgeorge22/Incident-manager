"""Live telemetry: Prometheus (metrics), Loki (logs and deployment events) and Tempo (traces).

Implements :class:`~app.tools.telemetry.TelemetryProvider`, so the agents are unchanged: they
receive the same evidence types, with evidence IDs that name the real source
(``metric:prom:<service>:<metric>``, ``log:loki:<service>:<ns>-<hash>``,
``trace:tempo:<trace>:<span>``, ``deploy:loki:<service>:<version>@<ns>``).

Safety:

* Service names come from alert labels, which are untrusted. They are validated against a strict
  pattern before being placed in any PromQL, LogQL or TraceQL query (no query injection).
* Every query is bounded (time window, result limits, HTTP timeout).
* A failing source yields no evidence and a counted, logged error, never a guess. The log analysis
  then reports the gap ("No metrics retrieved ...") and the workflow escalates on insufficient
  evidence; verification treats missing data as not recovered (fail closed).
* Log lines are untrusted text. They are parsed as data, truncated, and redacted by
  :class:`~app.tools.telemetry.RedactingTelemetry`, which wraps this provider.

Incident history is not read from here: the knowledge base (pgvector) supplies past incidents.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from string import Template
from typing import Any

import httpx
import structlog
from pydantic import ValidationError

from app.observability.metrics import METRICS
from app.schemas.evidence import (
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSample,
    MetricSeries,
    TraceSpan,
)
from app.tools.telemetry import MAX_LOGS

log = structlog.get_logger(__name__)

SERVICE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_LEVELS = {"DEBUG", "INFO", "WARN", "ERROR", "FATAL"}
_LEVEL_ALIASES = {"WARNING": "WARN", "CRITICAL": "FATAL", "ERR": "ERROR", "TRACE": "DEBUG"}
_PROBLEM_LOG_LIMIT = 300
#: Rates use 1-minute windows, so a new series needs about two minutes to reach its real level.
_WARM_UP = timedelta(minutes=2)
_MIN_SETTLED_SAMPLES = 10
_MAX_POINTS = 240
_MIN_STEP_SECONDS = 15
_HEX = re.compile(r"^[0-9a-f]+$")


@dataclass(frozen=True)
class MetricSpec:
    """A named metric SentinelAI reads. ``query`` is a template with ``$service``."""

    name: str
    unit: str
    query: str
    services: tuple[str, ...] | None = None  # None: any service that has the data

    def render(self, service: str) -> str:
        return Template(self.query).substitute(service=service)


# What SentinelAI asks Prometheus for, per service. Names match the scenario fixtures, so the
# agents' rules work identically on live and simulated evidence. Series with no data are skipped.
DEFAULT_METRICS: tuple[MetricSpec, ...] = (
    MetricSpec(
        "http_5xx_ratio",
        "ratio",
        '(sum(rate(http_requests_total{service="$service",code=~"5.."}[1m])) or vector(0))'
        ' / sum(rate(http_requests_total{service="$service"}[1m]))',
    ),
    MetricSpec(
        "http_requests_per_second",
        "rps",
        'sum(rate(http_requests_total{service="$service"}[1m]))',
    ),
    MetricSpec(
        "http_request_duration_seconds_p99",
        "seconds",
        "histogram_quantile(0.99, sum by (le) "
        '(rate(http_request_duration_seconds_bucket{service="$service"}[1m])))',
    ),
    MetricSpec(
        "db_pool_connections_in_use",
        "connections",
        'max(avg_over_time(db_pool_connections_in_use{service="$service"}[1m]))',
    ),
    MetricSpec("db_pool_max_size", "connections", 'max(db_pool_max_size{service="$service"})'),
    MetricSpec(
        "db_pool_wait_seconds_p99",
        "seconds",
        "histogram_quantile(0.99, sum by (le) "
        '(rate(db_pool_wait_seconds_bucket{service="$service"}[1m])))',
    ),
    MetricSpec(
        "cpu_utilisation",
        "ratio",
        'sum(rate(process_cpu_seconds_total{service="$service"}[5m]))',
    ),
    MetricSpec(
        "postgres_active_connections",
        "connections",
        'sum(pg_stat_activity_count{service="$service",state="active"})',
    ),
)


def _valid_services(services: Sequence[str]) -> list[str]:
    valid = [s for s in dict.fromkeys(services) if SERVICE_NAME.fullmatch(s)]
    if len(valid) != len(set(services)):
        log.warning(
            "telemetry_invalid_service_names_dropped", count=len(set(services)) - len(valid)
        )
    return valid


def _ns(at: datetime) -> int:
    return int(at.timestamp() * 1e9)


def _from_ns(value: str | int) -> datetime:
    return datetime.fromtimestamp(int(value) / 1e9, UTC)


def _finite(raw: Any) -> float | None:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def _hex_id(raw: str, length: int) -> str | None:
    """Normalise a trace/span ID to ``length`` lowercase hex characters.

    Tempo's search API returns hex (sometimes without leading zeros); its trace API returns OTLP
    JSON with base64 IDs. A hex form is recognised by its length, so a base64 value that happens
    to use only hex characters is not misread.
    """
    text = raw.strip()
    if _HEX.fullmatch(text.lower()) and length - 4 <= len(text) <= length:
        return text.lower().rjust(length, "0")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) != length // 2:
        return None
    return decoded.hex()


def _attr_value(value: dict[str, Any]) -> str:
    for key in ("stringValue", "intValue", "doubleValue", "boolValue"):
        if key in value:
            return str(value[key])
    return json.dumps(value)[:200]


class LiveTelemetryProvider:
    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        prometheus_url: str,
        loki_url: str,
        tempo_url: str,
        catalog: Sequence[MetricSpec] = DEFAULT_METRICS,
        max_error_traces: int = 15,
        max_ok_traces: int = 5,
    ) -> None:
        self._http = client
        self._prom = prometheus_url.rstrip("/")
        self._loki = loki_url.rstrip("/")
        self._tempo = tempo_url.rstrip("/")
        self._catalog = list(catalog)
        self._max_error_traces = max_error_traces
        self._max_ok_traces = max_ok_traces

    # --- plumbing ------------------------------------------------------------------------

    async def _get(self, source: str, url: str, params: dict[str, Any]) -> Any:
        try:
            response = await self._http.get(url, params=params)
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            METRICS.telemetry_queries.labels(source=source, outcome="error").inc()
            log.warning("telemetry_query_failed", source=source, error=f"{type(exc).__name__}")
            return None
        METRICS.telemetry_queries.labels(source=source, outcome="ok").inc()
        return body

    def _specs_for(self, service: str) -> list[MetricSpec]:
        return [m for m in self._catalog if m.services is None or service in m.services]

    # --- metrics (Prometheus) ------------------------------------------------------------

    async def metrics(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[MetricSeries]:
        span = max((end - start).total_seconds(), 1)
        step = max(_MIN_STEP_SECONDS, math.ceil(span / _MAX_POINTS))
        result: list[MetricSeries] = []
        for service in _valid_services(services):
            for spec in self._specs_for(service):
                query = spec.render(service)
                body = await self._get(
                    "prometheus",
                    f"{self._prom}/api/v1/query_range",
                    {
                        "query": query,
                        "start": start.timestamp(),
                        "end": end.timestamp(),
                        "step": step,
                    },
                )
                series = (body or {}).get("data", {}).get("result", [])
                if not series:
                    continue
                samples = [
                    MetricSample(timestamp=datetime.fromtimestamp(float(ts), UTC), value=v)
                    for ts, raw in series[0].get("values", [])
                    if (v := _finite(raw)) is not None
                ]
                samples = _without_warm_up(samples, start, step)
                if samples:
                    result.append(
                        MetricSeries(
                            evidence_id=f"metric:prom:{service}:{spec.name}",
                            name=spec.name,
                            query=query,
                            labels={"service": service},
                            unit=spec.unit,
                            samples=samples,
                        )
                    )
        return result

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        if not SERVICE_NAME.fullmatch(service):
            return None
        spec = next((m for m in self._specs_for(service) if m.name == name), None)
        if spec is None:
            return None
        body = await self._get(
            "prometheus", f"{self._prom}/api/v1/query", {"query": spec.render(service)}
        )
        series = (body or {}).get("data", {}).get("result", [])
        if not series:
            return None
        ts, raw = series[0].get("value", [None, None])
        value = _finite(raw)
        if value is None or ts is None:
            return None
        return MetricSample(timestamp=datetime.fromtimestamp(float(ts), UTC), value=value)

    # --- logs (Loki) ---------------------------------------------------------------------

    async def _loki_streams(
        self,
        query: str,
        start: datetime,
        end: datetime,
        limit: int,
        direction: str = "forward",
    ) -> list[tuple[dict[str, str], str, str]]:
        body = await self._get(
            "loki",
            f"{self._loki}/loki/api/v1/query_range",
            {
                "query": query,
                "start": _ns(start),
                "end": _ns(end),
                "limit": limit,
                "direction": direction,
            },
        )
        rows: list[tuple[dict[str, str], str, str]] = []
        for stream in (body or {}).get("data", {}).get("result", []):
            labels = stream.get("stream", {})
            rows.extend((labels, ts, line) for ts, line in stream.get("values", []))
        return rows

    async def logs(
        self, services: Sequence[str], start: datetime, end: datetime, limit: int = MAX_LOGS
    ) -> list[LogEntry]:
        valid = _valid_services(services)
        if not valid:
            return []
        selector = "|".join(valid)
        # Problems first, so a noisy INFO stream cannot crowd errors out of the limit. Both ends of
        # the window: the earliest lines date the onset, the latest show the current state (and
        # keep a recurrence visible when an earlier incident's errors fill the window).
        problems = f'{{service=~"{selector}", level=~"WARN|ERROR|FATAL"}}'
        half = max(min(_PROBLEM_LOG_LIMIT, limit) // 2, 1)
        rows = await self._loki_streams(problems, start, end, half, "forward")
        rows += await self._loki_streams(problems, start, end, half, "backward")
        rows = list(
            {
                (labels.get("service"), ts, line): (labels, ts, line) for labels, ts, line in rows
            }.values()
        )
        rows += await self._loki_streams(
            f'{{service=~"{selector}", level=~"DEBUG|INFO"}}',
            start,
            end,
            max(limit - len(rows), 0),
        )
        entries = [e for labels, ts, line in rows if (e := self._log_entry(labels, ts, line))]
        return sorted(entries, key=lambda e: e.timestamp)[:limit]

    @staticmethod
    def _log_entry(labels: dict[str, str], ts: str, line: str) -> LogEntry | None:
        service = labels.get("service", "")
        try:
            record = json.loads(line)
        except ValueError:
            record = None
        if not isinstance(record, dict):
            record = {"message": line}
        raw_level = str(record.get("level") or labels.get("level") or "INFO").upper()
        level = _LEVEL_ALIASES.get(raw_level, raw_level)
        trace_id = record.get("trace_id")
        digest = hashlib.sha256(line.encode()).hexdigest()[:8]
        try:
            return LogEntry(
                evidence_id=f"log:loki:{service}:{ts}-{digest}",
                timestamp=_from_ns(ts),
                service=service,
                level=level if level in _LEVELS else "INFO",
                message=str(record.get("message", ""))[:4000],
                logger=str(record["logger"])[:200] if record.get("logger") else None,
                trace_id=str(trace_id)[:64] if trace_id else None,
            )
        except (ValidationError, ValueError):
            log.warning("telemetry_log_line_skipped", service=service)
            return None

    # --- deployments (Loki "deploy" stream) ----------------------------------------------

    async def deployments(
        self, service: str, start: datetime, end: datetime
    ) -> list[DeploymentEvent]:
        if not SERVICE_NAME.fullmatch(service):
            return []
        rows = await self._loki_streams(f'{{service="{service}", stream="deploy"}}', start, end, 50)
        events: list[DeploymentEvent] = []
        for _labels, ts, line in rows:
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or record.get("event") != "deployment":
                    continue
                changes = {
                    str(k): (str(v[0]), str(v[1]))
                    for k, v in (record.get("config_changes") or {}).items()
                }
                events.append(
                    DeploymentEvent(
                        evidence_id=f"deploy:loki:{service}:{record['version']}@{ts}",
                        service=service,
                        version=str(record["version"]),
                        previous_version=record.get("previous_version"),
                        deployed_at=_from_ns(ts),
                        deployed_by=record.get("deployed_by"),
                        change_summary=str(record.get("change_summary", ""))[:1000],
                        config_changes=changes,
                    )
                )
            except (ValueError, KeyError, TypeError, IndexError, ValidationError):
                log.warning("telemetry_deploy_event_skipped", service=service)
        return events

    # --- traces (Tempo) ------------------------------------------------------------------

    async def traces(
        self, services: Sequence[str], start: datetime, end: datetime
    ) -> list[TraceSpan]:
        valid = _valid_services(services)
        if not valid:
            return []
        names = "|".join(valid)
        trace_ids: list[str] = []
        for traceql, limit in (
            (f'{{ resource.service.name =~ "{names}" && status = error }}', self._max_error_traces),
            (f'{{ resource.service.name =~ "{names}" && status != error }}', self._max_ok_traces),
        ):
            body = await self._get(
                "tempo",
                f"{self._tempo}/api/search",
                {
                    "q": traceql,
                    "start": int(start.timestamp()),
                    "end": int(end.timestamp()) + 1,
                    "limit": limit,
                },
            )
            for item in (body or {}).get("traces", []):
                tid = _hex_id(str(item.get("traceID", "")), 32)
                if tid and tid not in trace_ids:
                    trace_ids.append(tid)
        spans: list[TraceSpan] = []
        for tid in trace_ids:
            body = await self._get("tempo", f"{self._tempo}/api/traces/{tid}", {})
            spans.extend(self._spans(body or {}, set(valid)))
        return sorted(spans, key=lambda s: s.start_time)

    @staticmethod
    def _spans(body: dict[str, Any], services: set[str]) -> list[TraceSpan]:
        batches = body.get("batches") or body.get("resourceSpans")
        if batches is None:
            batches = (body.get("trace") or {}).get("resourceSpans", [])
        result: list[TraceSpan] = []
        for batch in batches:
            resource = {
                a["key"]: _attr_value(a.get("value", {}))
                for a in batch.get("resource", {}).get("attributes", [])
            }
            service = resource.get("service.name", "")
            if service not in services:
                continue
            scopes = batch.get("scopeSpans") or batch.get("instrumentationLibrarySpans") or []
            for scope in scopes:
                for raw in scope.get("spans", []):
                    trace_id = _hex_id(str(raw.get("traceId", "")), 32)
                    span_id = _hex_id(str(raw.get("spanId", "")), 16)
                    if not trace_id or not span_id:
                        continue
                    parent = raw.get("parentSpanId")
                    status = str((raw.get("status") or {}).get("code", ""))
                    try:
                        begin, finish = int(raw["startTimeUnixNano"]), int(raw["endTimeUnixNano"])
                        result.append(
                            TraceSpan(
                                evidence_id=f"trace:tempo:{trace_id}:{span_id}",
                                trace_id=trace_id,
                                span_id=span_id,
                                parent_span_id=_hex_id(str(parent), 16) if parent else None,
                                service=service,
                                operation=str(raw.get("name", ""))[:200],
                                start_time=_from_ns(begin),
                                duration_ms=max(finish - begin, 0) / 1e6,
                                status="ERROR"
                                if status in {"2", "STATUS_CODE_ERROR"}
                                else "OK"
                                if status in {"1", "STATUS_CODE_OK"}
                                else "UNSET",
                                attributes={
                                    a["key"]: _attr_value(a.get("value", {}))[:500]
                                    for a in raw.get("attributes", [])[:32]
                                },
                            )
                        )
                    except (KeyError, ValueError, ValidationError):
                        continue
        return result

    # --- history -------------------------------------------------------------------------

    async def historical_incidents(
        self, query: str, limit: int = 5
    ) -> list[HistoricalIncidentMatch]:
        return []  # supplied by the knowledge base (pgvector), not by the telemetry backends


def _without_warm_up(samples: list[MetricSample], start: datetime, step: int) -> list[MetricSample]:
    """Drop the first minutes after a service (re)appears inside the window.

    A service that has only just started ramps up from zero traffic. Those samples are not a
    normal level, so they must not become the baseline. Appearing means the series begins after
    the window does, or resumes after a gap. If too few samples would remain, all are kept.
    """
    gap = timedelta(seconds=max(4 * step, 60))
    settled: list[MetricSample] = []
    previous, born = start, start - _WARM_UP
    for sample in samples:
        if sample.timestamp - previous > gap:
            born = sample.timestamp
        previous = sample.timestamp
        if sample.timestamp - born >= _WARM_UP:
            settled.append(sample)
    return settled if len(settled) >= _MIN_SETTLED_SAMPLES else samples
