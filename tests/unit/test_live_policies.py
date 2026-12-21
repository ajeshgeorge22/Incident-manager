"""Policies tuned on live telemetry (Phase 5): evidence diversity, CPU saturation, recent-level
anomaly detection, episode start, and which anomalies gate recovery verification.

Each test reproduces a failure seen against the real Prometheus/Loki stack, in miniature.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.agents.diagnosis import SIGNATURES, DiagnosisAgent
from app.agents.log_analysis import EvidenceBundle, LogAnalysisAgent
from app.agents.verification import VerificationAgent, ruled_out_evidence
from app.policy.hypotheses import diverse_evidence
from app.policy.impact import is_user_facing
from app.schemas.evidence import LogEntry, MetricSample, MetricSeries
from app.schemas.log_analysis import LogAnalysis, MetricAnomaly
from tests import factories as f

T = datetime(2026, 12, 1, 14, 0, tzinfo=f.NOW.tzinfo)
CPU = "metric:sim:dbx:cpu_utilisation"
ERRORS = "metric:sim:dbx:http_5xx_ratio"


def series(name: str, values: list[float], *, unit: str = "", step: int = 30) -> MetricSeries:
    return MetricSeries(
        evidence_id=f"metric:sim:dbx:{name}",
        name=name,
        query=name,
        labels={"service": "orders-api"},
        unit=unit,
        samples=[
            MetricSample(timestamp=T + timedelta(seconds=i * step), value=v)
            for i, v in enumerate(values)
        ],
    )


# --- evidence diversity --------------------------------------------------------------------------


def test_diverse_evidence_keeps_every_kind_under_a_flood_of_logs() -> None:
    ids = [f"log:loki:orders-api:{i}" for i in range(200)] + [
        "metric:prom:orders-api:db_pool_max_size",
        "trace:tempo:abc:def",
        "deploy:loki:orders-api:2.14.0@1",
    ]
    picked = diverse_evidence(ids, 30)
    assert len(picked) == 30
    assert {i.split(":", 1)[0] for i in picked} == {"log", "metric", "trace", "deploy"}
    # The plain slice it replaced would have kept logs only.
    assert {i.split(":", 1)[0] for i in ids[:30]} == {"log"}


def test_diverse_evidence_is_a_no_op_under_the_limit_and_deduplicates() -> None:
    ids = ["log:a:b:1", "metric:a:b:c", "log:a:b:1"]
    assert diverse_evidence(ids, 10) == ["log:a:b:1", "metric:a:b:c"]


# --- CPU saturation ------------------------------------------------------------------------------


def _cpu(observed: float, baseline: float) -> tuple[MetricSeries, MetricAnomaly]:
    s = series("cpu_utilisation", [baseline] * 5 + [observed] * 5, unit="ratio")
    anomaly = MetricAnomaly(
        metric=s.name,
        baseline=baseline,
        observed=observed,
        started_at=T,
        description="cpu moved",
        evidence_ids=[s.evidence_id],
    )
    return s, anomaly


@pytest.mark.parametrize(
    ("baseline", "observed", "below"),
    [
        (0.046, 0.113, True),  # live run: CPU more than doubled, but nowhere near saturated
        (0.30, 0.95, False),  # genuinely saturated: supports the CPU hypothesis
    ],
)
def test_relative_cpu_rise_below_saturation_does_not_support_high_cpu(
    baseline: float, observed: float, below: bool
) -> None:
    signature = next(s for s in SIGNATURES if s.key == "cpu_saturation")
    s, anomaly = _cpu(observed, baseline)
    assert DiagnosisAgent._below_saturation(signature, s, anomaly) is below


# --- anomaly detection on the recent level and the latest episode -------------------------------


def test_young_spike_is_judged_on_the_recent_level_not_the_whole_window() -> None:
    """A wide (retried) window samples sparsely; the median of the tail must still see the spike."""
    values = [0.0] * 40 + [0.3, 0.32, 0.31, 0.3]  # spike only in the last 2 minutes (30 s step)
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("http_5xx_ratio", values)])
    assert anomaly.observed == pytest.approx(0.305, abs=0.01)
    assert anomaly.started_at == T + timedelta(seconds=40 * 30)


def test_anomaly_start_ignores_an_earlier_recovered_episode() -> None:
    """The window reached back into a previous incident; impact starts with the current one."""
    values = [0.0] * 5 + [0.4] * 6 + [0.0] * 6 + [0.35] * 6
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("http_5xx_ratio", values)])
    assert anomaly.started_at == T + timedelta(seconds=17 * 30)


def test_one_normal_sample_inside_an_episode_does_not_split_it() -> None:
    values = [0.0] * 5 + [0.4, 0.4, 0.0, 0.4, 0.4, 0.4]
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("http_5xx_ratio", values)])
    assert anomaly.started_at == T + timedelta(seconds=5 * 30)


def test_window_that_starts_inside_the_previous_incident_uses_the_healthy_level_between() -> None:
    """Live run: the baseline came out as 4.7 s because the window began mid-incident."""
    values = [4.7] * 12 + [0.25] * 8 + [7.4] * 6
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("latency_p99", values)])
    assert anomaly.baseline == pytest.approx(0.25)
    assert anomaly.started_at == T + timedelta(seconds=20 * 30)


def test_degradation_in_stages_is_one_episode_from_the_healthy_level() -> None:
    values = [0.1] * 12 + [6.5] * 6 + [30.0] * 6
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("latency_p99", values)])
    assert anomaly.baseline == pytest.approx(0.1)
    assert anomaly.started_at == T + timedelta(seconds=12 * 30)


@pytest.mark.parametrize(("low", "high"), [(0.42, 0.97), (0.97, 0.42)], ids=["climb", "decline"])
def test_a_gradual_change_is_measured_from_where_it_began(low: float, high: float) -> None:
    """A leak climbs for 20 minutes: half-way up is not its normal level."""
    slope = [low + (high - low) * i / 40 for i in range(40)]
    values = [low] * 20 + slope + [high] * 8
    (anomaly,) = LogAnalysisAgent._metric_anomalies([series("heap_level", values)])
    assert anomaly.baseline == pytest.approx(low, rel=0.1)
    began = (anomaly.started_at - T).total_seconds() / 30
    assert 18 <= began <= 26


def test_a_downward_step_is_detected_with_its_previous_level() -> None:
    values = [50.0] * 15 + [5.0] * 6
    [anomaly] = LogAnalysisAgent._metric_anomalies([series("db_pool_max_size", values)])
    assert (anomaly.baseline, anomaly.observed) == (50.0, 5.0)
    assert anomaly.started_at == T + timedelta(seconds=15 * 30)


def test_a_steady_noisy_series_is_not_an_anomaly() -> None:
    values = [0.25, 0.27, 0.24, 0.26, 0.23] * 6
    assert LogAnalysisAgent._metric_anomalies([series("latency_p99", values)]) == []


# --- verification gating -------------------------------------------------------------------------


class _Now:
    """Telemetry stub returning fixed current values."""

    def __init__(self, values: dict[str, float]) -> None:
        self.values = values

    async def current_metric(self, service: str, name: str) -> MetricSample | None:
        value = self.values.get(name)
        return None if value is None else MetricSample(timestamp=f.NOW, value=value)


def _analysis() -> LogAnalysis:
    def anomaly(metric: str, evidence: str, baseline: float, observed: float) -> MetricAnomaly:
        return MetricAnomaly(
            metric=metric,
            baseline=baseline,
            observed=observed,
            started_at=T,
            description=f"{metric} moved",
            evidence_ids=[evidence],
        )

    return LogAnalysis(
        incident_id=f.INCIDENT_ID,
        evidence_index=[CPU, ERRORS],
        metric_anomalies=[
            anomaly("cpu_utilisation", CPU, 0.025, 0.13),
            anomaly("http_5xx_ratio", ERRORS, 0.0, 0.4),
        ],
    )


async def _verify(current: dict[str, float], with_diagnosis: bool) -> tuple[bool, str]:
    agent = VerificationAgent(_Now(current), lambda: f.NOW, attempts=1, interval_seconds=0)  # type: ignore[arg-type]
    metrics = [series("http_5xx_ratio", [0.0] * 10)]
    diagnosis = f.diagnosis() if with_diagnosis else None
    result = await agent.run(f.INCIDENT_ID, _analysis(), metrics, diagnosis)
    return result.recovered, result.notes


def test_ruled_out_evidence_is_what_contradicts_alternatives_only() -> None:
    assert CPU in ruled_out_evidence(f.diagnosis())
    assert ruled_out_evidence(None) == frozenset()


async def test_cpu_ruled_out_by_diagnosis_does_not_gate_recovery() -> None:
    """Live run: errors gone, CPU still warm after the restart; that is recovery."""
    recovered, notes = await _verify({"cpu_utilisation": 0.13, "http_5xx_ratio": 0.0}, True)
    assert recovered
    assert "not gating" in notes and "cpu_utilisation" in notes


async def test_without_a_diagnosis_every_anomaly_still_gates() -> None:
    recovered, _ = await _verify({"cpu_utilisation": 0.13, "http_5xx_ratio": 0.0}, False)
    assert not recovered


async def test_user_facing_symptoms_always_gate_recovery() -> None:
    recovered, _ = await _verify({"cpu_utilisation": 0.025, "http_5xx_ratio": 0.2}, True)
    assert not recovered


async def test_missing_data_still_fails_closed() -> None:
    recovered, _ = await _verify({"cpu_utilisation": 0.025}, True)
    assert not recovered


@pytest.mark.parametrize(
    ("baseline", "observed", "current", "recovered"),
    [
        (4.7, 7.4, 0.25, True),  # healthier than the baseline is recovered
        (0.25, 7.4, 0.26, True),
        (0.25, 7.4, 2.0, False),
        (50.0, 5.0, 60.0, True),  # a capacity drop recovers upwards
        (50.0, 5.0, 5.0, False),
    ],
)
async def test_recovery_is_judged_in_the_direction_of_the_degradation(
    baseline: float, observed: float, current: float, recovered: bool
) -> None:
    anomaly = MetricAnomaly(
        metric="m",
        baseline=baseline,
        observed=observed,
        started_at=T,
        description="m moved",
        evidence_ids=[ERRORS],
    )
    analysis = LogAnalysis(
        incident_id=f.INCIDENT_ID, evidence_index=[ERRORS], metric_anomalies=[anomaly]
    )
    agent = VerificationAgent(_Now({"m": current}), lambda: f.NOW, attempts=1, interval_seconds=0)  # type: ignore[arg-type]
    assert (await agent.run(f.INCIDENT_ID, analysis, [])).recovered is recovered


@pytest.mark.parametrize(("observed", "gates"), [(5.0, False), (40.0, True)])
async def test_only_rising_usage_gates_recovery(observed: float, gates: bool) -> None:
    """Live demo: the pool cap cut connections in use from 11.6 to 5. After the fix 7.6 were in
    use at lower traffic, errors and latency were back to normal, and recovery was refused."""
    in_use = MetricAnomaly(
        metric="db_pool_connections_in_use",
        baseline=11.6,
        observed=observed,
        started_at=T,
        description="pool usage moved",
        evidence_ids=[CPU],
    )
    analysis = LogAnalysis(
        incident_id=f.INCIDENT_ID, evidence_index=[CPU], metric_anomalies=[in_use]
    )
    still = 7.6 if observed < in_use.baseline else observed  # usage that rose is still high
    now = _Now({"db_pool_connections_in_use": still, "http_5xx_ratio": 0.0})
    agent = VerificationAgent(now, lambda: f.NOW, attempts=1, interval_seconds=0)  # type: ignore[arg-type]
    result = await agent.run(f.INCIDENT_ID, analysis, [series("http_5xx_ratio", [0.0] * 10)])
    assert result.recovered is not gates
    assert ("db_pool_connections_in_use" in result.notes) is not gates


def test_falling_errors_are_a_recovery_not_an_anomaly() -> None:
    falling = series("http_5xx_ratio", [0.3] * 12 + [0.0] * 8)
    assert LogAnalysisAgent._metric_anomalies([falling]) == []


@pytest.mark.parametrize(("observed", "gates"), [(40.0, False), (5.0, True)])
async def test_only_a_drop_in_traffic_is_a_user_facing_symptom(
    observed: float, gates: bool
) -> None:
    rps = MetricAnomaly(
        metric="http_requests_per_second",
        baseline=22.0,
        observed=observed,
        started_at=T,
        description="traffic moved",
        evidence_ids=[CPU],
    )
    assert is_user_facing(rps) is gates
    analysis = LogAnalysis(incident_id=f.INCIDENT_ID, evidence_index=[CPU], metric_anomalies=[rps])
    now = _Now({"http_requests_per_second": observed, "http_5xx_ratio": 0.0})
    agent = VerificationAgent(now, lambda: f.NOW, attempts=1, interval_seconds=0)  # type: ignore[arg-type]
    result = await agent.run(f.INCIDENT_ID, analysis, [series("http_5xx_ratio", [0.0] * 10)])
    assert result.recovered is not gates


def test_first_warning_and_error_ignore_logs_from_an_earlier_incident() -> None:
    def log(minute: float, level: str) -> LogEntry:
        return LogEntry(
            evidence_id=f"log:sim:dbx:{level}{minute}",
            timestamp=T + timedelta(minutes=minute),
            service="orders-api",
            level=level,
            message=f"{level} message",
        )

    # The pool shrinks at minute 10; the logs at minutes 1 and 4 belong to the previous incident.
    shrink = series("db_pool_max_size", [50.0] * 20 + [5.0] * 8)
    logs = [log(1, "WARN"), log(4, "ERROR"), log(9.5, "WARN"), log(11, "ERROR")]

    def firsts(metrics: list[MetricSeries]) -> list[datetime]:
        agent = LogAnalysisAgent(telemetry=None)  # type: ignore[arg-type]
        analysis = agent.analyze(f.INCIDENT_ID, EvidenceBundle(logs=logs, metrics=metrics))
        return [t.timestamp for t in analysis.timeline if t.description.startswith("First")]

    assert firsts([shrink]) == [T + timedelta(minutes=9.5), T + timedelta(minutes=11)]
    # Without any anomaly there is no episode to date, so nothing is hidden.
    assert firsts([]) == [T + timedelta(minutes=1), T + timedelta(minutes=4)]
