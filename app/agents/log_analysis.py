"""Agent 2: Log Analysis.

Retrieves logs, metrics, traces, deployments and incident history for the affected service and
its dependencies, then extracts grounded findings. Every finding cites the IDs of evidence
actually retrieved; :class:`~app.schemas.log_analysis.LogAnalysis` rejects anything else.

Log text is untrusted data: it is matched against patterns, never interpreted as instructions.
"""

from __future__ import annotations

import re
import statistics
import uuid
from collections import defaultdict
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from app.policy.impact import LOWER_IS_BETTER
from app.schemas.evidence import (
    FLAG_PREFIX,
    DeploymentEvent,
    HistoricalIncidentMatch,
    LogEntry,
    MetricSeries,
    TraceSpan,
)
from app.schemas.log_analysis import (
    ErrorPattern,
    LogAnalysis,
    MetricAnomaly,
    TimelineCorrelation,
)
from app.tools.telemetry import TelemetryProvider

_PROBLEM_LEVELS = {"WARN", "ERROR", "FATAL"}
_ANOMALY_RELATIVE_CHANGE = 0.5
_ANOMALY_ABSOLUTE_FLOOR = 1e-3
#: While following a slope, each window must be at least this share of the total change lower.
_SLOPE_STEP = 0.07
_EDGE_SAMPLES = 5
#: The "current" level is the median of the samples in this span before the series ends. A time
#: span (not a sample count) keeps it independent of the query step, which grows when a retry
#: widens the window and would otherwise average a young incident away.
_RECENT = timedelta(minutes=2)
_MIN_RECENT_SAMPLES = 2
#: Normal-looking samples tolerated inside one anomalous episode (scrape jitter, a lucky request).
_EPISODE_GAP_SAMPLES = 1


@dataclass
class EvidenceBundle:
    """Everything retrieved for one investigation attempt."""

    logs: list[LogEntry] = field(default_factory=list)
    metrics: list[MetricSeries] = field(default_factory=list)
    traces: list[TraceSpan] = field(default_factory=list)
    deployments: list[DeploymentEvent] = field(default_factory=list)
    historical: list[HistoricalIncidentMatch] = field(default_factory=list)

    def evidence_ids(self) -> list[str]:
        ids = [e.evidence_id for e in self.logs]
        ids += [m.evidence_id for m in self.metrics]
        ids += [s.evidence_id for s in self.traces]
        ids += [d.evidence_id for d in self.deployments]
        ids += [h.evidence_id for h in self.historical]
        return list(dict.fromkeys(ids))


def message_template(message: str) -> str:
    """Collapse variable parts (numbers, IDs) so similar log lines group together."""
    text = re.sub(r"(?<=[A-Za-z])/\d+", "/{id}", message)  # /orders/123, not "5/5"
    text = re.sub(r"\b\d+(\.\d+)?", "<n>", text)
    return text[:300]


def mentions_config_key(message: str, key: str) -> bool:
    """True if the message names the key's parts, e.g. DB_POOL_MAX_SIZE ~ 'pool ... max_size'."""
    key = key.removeprefix(FLAG_PREFIX)
    parts = [p for p in key.lower().split("_") if len(p) >= 3]
    text = message.lower()
    if not parts:
        return key.lower() in text
    return sum(p in text for p in parts) >= min(2, len(parts))


#: Metrics are sampled, so an episode's first log line can precede its first anomalous sample.
_EPISODE_LOG_MARGIN = timedelta(minutes=1)


def current_episode(bundle: EvidenceBundle, anomalies: list[MetricAnomaly]) -> EvidenceBundle:
    """Leave out warnings, errors and failed spans from before this incident began.

    The window can also hold the end of an earlier, recovered incident or a restart. Those
    problems are real but say nothing about this one, so they must not count as its evidence. The
    episode is dated by its earliest metric change; without one there is nothing to date it by and
    everything is kept.
    """
    if not anomalies:
        return bundle
    since = min(a.started_at for a in anomalies) - _EPISODE_LOG_MARGIN
    return replace(
        bundle,
        logs=[e for e in bundle.logs if e.level not in _PROBLEM_LEVELS or e.timestamp >= since],
        traces=[
            s
            for s in bundle.traces
            if s.status != "ERROR" or s.start_time + timedelta(milliseconds=s.duration_ms) >= since
        ],
    )


class LogAnalysisAgent:
    name = "log_analysis"

    def __init__(self, telemetry: TelemetryProvider) -> None:
        self._telemetry = telemetry

    async def collect(
        self, *, service: str, dependencies: list[str], start: datetime, end: datetime, query: str
    ) -> EvidenceBundle:
        services = [service, *dependencies]
        bundle = EvidenceBundle(
            logs=await self._telemetry.logs(services, start, end),
            metrics=await self._telemetry.metrics(services, start, end),
            traces=await self._telemetry.traces(services, start, end),
            deployments=await self._telemetry.deployments(service, start, end),
        )
        patterns = " ".join(
            message_template(e.message) for e in bundle.logs if e.level in _PROBLEM_LEVELS
        )
        bundle.historical = await self._telemetry.historical_incidents(f"{query} {patterns}")
        return bundle

    def analyze(self, incident_id: uuid.UUID, bundle: EvidenceBundle) -> LogAnalysis:
        anomalies = self._metric_anomalies(bundle.metrics)
        retrieved = bundle.evidence_ids()
        bundle = current_episode(bundle, anomalies)
        problem_logs = [e for e in bundle.logs if e.level in _PROBLEM_LEVELS]
        error_spans = [s for s in bundle.traces if s.status == "ERROR"]
        error_trace_ids = {e.trace_id for e in problem_logs if e.trace_id} | {
            s.trace_id for s in error_spans
        }
        changed_keys = [k for d in bundle.deployments for k in d.config_changes]

        relevant_logs = [
            e
            for e in bundle.logs
            if e.level in _PROBLEM_LEVELS
            or (e.trace_id and e.trace_id in error_trace_ids)
            or any(mentions_config_key(e.message, key) for key in changed_keys)
        ][:200]
        relevant_traces = [s for s in bundle.traces if s.trace_id in error_trace_ids][:100]

        missing: list[str] = []
        if not bundle.logs:
            missing.append("No logs retrieved for the investigation window")
        if not bundle.metrics:
            missing.append("No metrics retrieved for the investigation window")
        if not bundle.traces:
            missing.append("No distributed traces retrieved for the investigation window")
        if not bundle.deployments:
            missing.append("No deployment records in the investigation window")
        if bundle.logs and not problem_logs:
            missing.append("No warning or error logs in the investigation window")

        return LogAnalysis(
            incident_id=incident_id,
            evidence_index=retrieved,
            relevant_logs=relevant_logs,
            error_patterns=self._error_patterns(problem_logs),
            timeline=self._timeline(problem_logs, anomalies, bundle.deployments),
            affected_components=sorted(
                {e.service for e in problem_logs}
                | {f"{s.service}:{s.operation}" for s in error_spans}
            )[:50],
            metric_anomalies=anomalies,
            relevant_traces=relevant_traces,
            historical_matches=[h for h in bundle.historical if h.similarity >= 0.5],
            deployment_evidence_ids=[d.evidence_id for d in bundle.deployments],
            missing_information=missing,
        )

    @staticmethod
    def _error_patterns(problem_logs: list[LogEntry]) -> list[ErrorPattern]:
        groups: dict[str, list[LogEntry]] = defaultdict(list)
        for entry in problem_logs:
            groups[message_template(entry.message)].append(entry)
        patterns = [
            ErrorPattern(
                pattern=template,
                occurrences=len(entries),
                first_seen=min(e.timestamp for e in entries),
                last_seen=max(e.timestamp for e in entries),
                evidence_ids=[e.evidence_id for e in entries][:50],
            )
            for template, entries in groups.items()
        ]
        return sorted(patterns, key=lambda p: (-p.occurrences, p.first_seen))[:50]

    @staticmethod
    def _metric_anomalies(series_list: list[MetricSeries]) -> list[MetricAnomaly]:
        """Flag series whose recent level moved by over 50% from the level just before it."""
        anomalies = []
        for series in series_list:
            values = [s.value for s in series.samples]
            if len(values) < 2 * _EDGE_SAMPLES:
                continue
            cutoff = series.samples[-1].timestamp - _RECENT
            recent = [s.value for s in series.samples if s.timestamp >= cutoff]
            if len(recent) < _MIN_RECENT_SAMPLES:
                recent = values[-_MIN_RECENT_SAMPLES:]
            observed = statistics.median(recent)
            baseline, start = _baseline_before_episode(values, observed)
            delta = abs(observed - baseline)
            scale = max(abs(baseline), _ANOMALY_ABSOLUTE_FLOOR)
            if delta < _ANOMALY_ABSOLUTE_FLOOR or delta / scale < _ANOMALY_RELATIVE_CHANGE:
                continue
            if observed < baseline and LOWER_IS_BETTER.search(series.name):
                continue  # errors or latency falling is the service recovering
            started = series.samples[start].timestamp
            unit = f" {series.unit}" if series.unit else ""
            anomalies.append(
                MetricAnomaly(
                    metric=series.name,
                    baseline=baseline,
                    observed=observed,
                    started_at=started,
                    description=f"{series.name} moved from {baseline:.4g} to {observed:.4g}{unit}",
                    evidence_ids=[series.evidence_id],
                )
            )
        return sorted(anomalies, key=lambda a: a.started_at)

    @staticmethod
    def _timeline(
        problem_logs: list[LogEntry],
        anomalies: list[MetricAnomaly],
        deployments: list[DeploymentEvent],
    ) -> list[TimelineCorrelation]:
        items: list[TimelineCorrelation] = []
        for d in deployments:
            changes = ", ".join(f"{k} {old} -> {new}" for k, (old, new) in d.config_changes.items())
            items.append(
                TimelineCorrelation(
                    timestamp=d.deployed_at,
                    description=(
                        f"Changed configuration of {d.service}"
                        if d.config_changes
                        and all(k.startswith(FLAG_PREFIX) for k in d.config_changes)
                        else f"Deployed {d.service} {d.version}"
                    )
                    + (f" (config: {changes})" if changes else ""),
                    evidence_ids=[d.evidence_id],
                )
            )
        items.extend(
            TimelineCorrelation(
                timestamp=a.started_at,
                description=f"Anomaly began: {a.description}",
                evidence_ids=a.evidence_ids,
            )
            for a in anomalies
        )
        for level in ("WARN", "ERROR"):
            first = next((e for e in problem_logs if e.level == level), None)
            if first is not None:
                items.append(
                    TimelineCorrelation(
                        timestamp=first.timestamp,
                        description=f"First {level} log: {message_template(first.message)[:200]}",
                        evidence_ids=[first.evidence_id],
                    )
                )
        return sorted(items, key=lambda i: i.timestamp)[:100]


def _baseline_before_episode(values: list[float], observed: float) -> tuple[float, int]:
    """Find the level the current episode departed from, and where the episode starts.

    The window may begin inside an earlier incident that has since recovered (back-to-back
    incidents). Taking the first samples of the window as "normal" would then compare this
    incident with the last one: the healthy service would look like the anomaly, verification
    would demand the old incident's level, and impact would be dated from the old incident.

    So the series is split from the end. The current episode is the trailing run of samples
    closer to the current level than to the level before it. If that earlier level was itself a
    step in the same direction (a degradation that ramps up in stages), the episode extends back
    over it; a step in the opposite direction (the recovery from an earlier incident) ends it.
    """
    baseline, start = _split_tail(values, observed)
    while start >= 2 * _EDGE_SAMPLES:
        earlier, earlier_start = _split_tail(values[:start], baseline)
        step = baseline - earlier
        scale = max(abs(earlier), _ANOMALY_ABSOLUTE_FLOOR)
        significant = abs(step) >= _ANOMALY_ABSOLUTE_FLOOR and abs(step) / scale >= (
            _ANOMALY_RELATIVE_CHANGE
        )
        same_direction = (observed - baseline) * step > 0
        if not (significant and same_direction):
            break
        baseline, start = earlier, earlier_start
    return _down_the_slope(values, observed, baseline, start)


def _down_the_slope(
    values: list[float], observed: float, baseline: float, start: int
) -> tuple[float, int]:
    """Follow a gradual climb (a leak, growing load) back to the level where it began.

    On a slope the samples just before the split are already elevated, so the split alone finds a
    baseline half-way up. Step back one window at a time while each earlier window is still
    clearly further from the observed level.
    """
    end = start
    while end >= 2 * _EDGE_SAMPLES:
        end -= _EDGE_SAMPLES
        earlier = statistics.median(values[max(0, end - _EDGE_SAMPLES) : end])
        rise = observed - baseline
        if (baseline - earlier) * rise <= 0 or abs(baseline - earlier) < _SLOPE_STEP * abs(rise):
            break
        baseline, start = earlier, end
    return baseline, start


def _split_tail(values: list[float], level: float) -> tuple[float, int]:
    """Baseline and start index of the trailing run of samples near ``level``.

    A sample is in the run if it is closer to ``level`` than to the baseline, tolerating
    :data:`_EPISODE_GAP_SAMPLES` stray samples. The baseline starts as the window start and is
    refined to the median of the samples just before the run until it is stable.
    """
    baseline = statistics.median(values[:_EDGE_SAMPLES])
    start = len(values) - 1
    for _ in range(3):
        start, gap = len(values) - 1, 0
        for i in range(len(values) - 1, -1, -1):
            if abs(values[i] - level) < abs(values[i] - baseline):
                start, gap = i, 0
            else:
                gap += 1
                if gap > _EPISODE_GAP_SAMPLES:
                    break
        before = values[max(0, start - _EDGE_SAMPLES) : start]
        if len(before) < _MIN_RECENT_SAMPLES:
            break  # the run fills the window: keep the window-start baseline
        refined = statistics.median(before)
        if refined == baseline:
            break
        baseline = refined
    return baseline, start
