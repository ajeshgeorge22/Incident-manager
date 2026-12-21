"""When did customer impact begin? Evidence-based, used for time-to-detect and time-to-resolve.

An alert's ``startsAt`` is when the alert fired, which is after users were already affected (the
alert waits out its ``for:`` duration first). Measuring time-to-detect from it would only measure
the alerting pipeline. Impact starts when the first user-facing metric departed from its baseline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from app.schemas.log_analysis import LogAnalysis, MetricAnomaly

#: Metrics users feel directly. A cause (e.g. a config gauge stepping down at deploy time) is not
#: impact, so it must not start the time-to-detect clock.
USER_FACING = re.compile(r"(?i)http|5xx|error|latency|duration|availability|success_ratio")
#: Traffic volume. Only a drop hurts users; a rise is load.
THROUGHPUT = re.compile(r"(?i)requests?_per_second|throughput|_rps$")
#: Metrics where lower is always better, so a fall is a recovery and never a new problem.
LOWER_IS_BETTER = re.compile(r"(?i)5xx|error|latency|duration|wait_seconds")


def is_load_increase(anomaly: MetricAnomaly) -> bool:
    return bool(THROUGHPUT.search(anomaly.metric)) and anomaly.observed > anomaly.baseline


def is_user_facing(anomaly: MetricAnomaly) -> bool:
    return bool(USER_FACING.search(anomaly.metric)) and not is_load_increase(anomaly)


@dataclass(frozen=True)
class ImpactStart:
    at: datetime
    evidence_ids: tuple[str, ...]
    basis: str  # "user_facing_metric" | "earliest_signal"


def estimate_impact_start(analysis: LogAnalysis) -> ImpactStart | None:
    symptoms = [a for a in analysis.metric_anomalies if is_user_facing(a)]
    if symptoms:
        first = min(symptoms, key=lambda a: a.started_at)
        return ImpactStart(first.started_at, tuple(first.evidence_ids), "user_facing_metric")
    # No user-facing metric moved: fall back to the earliest observed problem of any kind.
    signals = [(a.started_at, a.evidence_ids) for a in analysis.metric_anomalies] + [
        (p.first_seen, p.evidence_ids) for p in analysis.error_patterns
    ]
    if not signals:
        return None
    at, ids = min(signals, key=lambda s: s[0])
    return ImpactStart(at, tuple(ids), "earliest_signal")
