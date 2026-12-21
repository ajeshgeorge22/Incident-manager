"""Evidence from before the incident is not evidence of it, and impact is stated as measured.

Both reproduce faults seen in a live demo: a pool warning from 20 minutes before the faulty release
was cited for the root cause, and the postmortem called a measured 23% failure rate "not
quantified".
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from app.agents.diagnosis import DiagnosisAgent
from app.agents.incident_detection import IncidentDetectionAgent
from app.agents.log_analysis import EvidenceBundle, LogAnalysisAgent, current_episode
from app.agents.reasoning.diagnosis import DiagnosisReasoner
from app.llm import FakeLLM
from app.policy.impact import measured_impact
from app.schemas.evidence import DeploymentEvent, LogEntry, MetricSample, MetricSeries, TraceSpan
from app.schemas.incident import Incident
from app.schemas.log_analysis import MetricAnomaly
from simulator.harness import SimClock, SimulationHarness
from tests import factories as f
from tests.conftest import T0

T = datetime(2026, 12, 1, 14, 0, tzinfo=f.NOW.tzinfo)
ONSET = T + timedelta(minutes=20)


def log(minute: float, level: str = "ERROR") -> LogEntry:
    return LogEntry(
        evidence_id=f"log:loki:orders-api:{minute}",
        timestamp=T + timedelta(minutes=minute),
        service="orders-api",
        level=level,
        message="PoolTimeout: waiting for a database connection",
    )


def span(minute: float) -> TraceSpan:
    return TraceSpan(
        evidence_id=f"trace:tempo:t{minute}:s",
        trace_id=f"t{minute}",
        span_id="s",
        service="orders-api",
        operation="db.pool.acquire",
        start_time=T + timedelta(minutes=minute),
        duration_ms=5000,
        status="ERROR",
    )


def bundle() -> EvidenceBundle:
    errors = MetricSeries(
        evidence_id="metric:prom:orders-api:http_5xx_ratio",
        name="http_5xx_ratio",
        query="q",
        labels={"service": "orders-api"},
        unit="ratio",
        samples=[
            MetricSample(timestamp=T + timedelta(minutes=m), value=0.0 if m < 20 else 0.23)
            for m in range(26)
        ],
    )
    return EvidenceBundle(
        logs=[log(1), log(2, "INFO"), log(19.5, "WARN"), log(21)],
        metrics=[errors],
        traces=[span(1), span(21)],
    )


def incident() -> Incident:
    harness = SimulationHarness.create(t0=T0, clock=SimClock(T0 + timedelta(seconds=150)))
    return (
        IncidentDetectionAgent()
        .run(
            harness.alert_payload(),
            incident_id=f.INCIDENT_ID,
            service_tier=1,
            detected_at=harness.clock(),
        )
        .incident
    )


def test_problems_from_before_the_incident_are_not_its_evidence() -> None:
    analysis = LogAnalysisAgent(telemetry=None).analyze(f.INCIDENT_ID, bundle())  # type: ignore[arg-type]

    assert analysis.metric_anomalies[0].started_at == ONSET
    # The warning seconds before the first anomalous sample belongs to this incident.
    assert [e.evidence_id for e in analysis.relevant_logs] == [
        "log:loki:orders-api:19.5",
        "log:loki:orders-api:21",
    ]
    assert sum(p.occurrences for p in analysis.error_patterns) == 2
    assert [s.trace_id for s in analysis.relevant_traces] == ["t21"]
    # It was retrieved, and the record still says so.
    assert "log:loki:orders-api:1" in analysis.evidence_index


def test_everything_is_kept_when_no_metric_dates_the_incident() -> None:
    assert current_episode(bundle(), []) == bundle()


def test_a_symptom_older_than_the_blamed_release_is_not_cited_for_it() -> None:
    """An unrelated early wobble (here: CPU) can date the incident before the release."""
    evidence = bundle()
    evidence.metrics.append(
        evidence.metrics[0].model_copy(
            update={
                "evidence_id": "metric:prom:orders-api:cpu_utilisation",
                "name": "cpu_utilisation",
                "samples": [
                    MetricSample(timestamp=T + timedelta(minutes=m), value=0.08 if m < 10 else 0.15)
                    for m in range(26)
                ],
            }
        )
    )
    evidence.logs.insert(2, log(12))
    evidence.traces.append(span(12))
    evidence.deployments.append(
        DeploymentEvent(
            evidence_id="deploy:loki:orders-api:2.14.0",
            service="orders-api",
            version="2.14.0",
            previous_version="2.13.2",
            deployed_at=T + timedelta(minutes=19),
            deployed_by="ci",
            change_summary="Tune the pool",
            config_changes={"DATABASE_CONNECTION": ("50", "5")},
        )
    )
    analysis = LogAnalysisAgent(telemetry=None).analyze(f.INCIDENT_ID, evidence)  # type: ignore[arg-type]
    assert "log:loki:orders-api:12" in {e.evidence_id for e in analysis.relevant_logs}

    primary = DiagnosisAgent().run(incident(), analysis, evidence).primary_hypothesis
    assert "2.14.0" in primary.statement
    assert set(primary.supporting_evidence) == {
        "log:loki:orders-api:19.5",
        "log:loki:orders-api:21",
        "trace:tempo:t21:s",
        "deploy:loki:orders-api:2.14.0",
    }


async def test_the_llm_is_neither_shown_nor_may_cite_problems_from_before_the_incident() -> None:
    evidence = bundle()
    analysis = LogAnalysisAgent(telemetry=None).analyze(f.INCIDENT_ID, evidence)  # type: ignore[arg-type]
    rules = DiagnosisAgent().run(incident(), analysis, evidence)
    prompts: list[str] = []

    def answer(request: Any) -> dict[str, Any]:
        prompts.append(request.user)
        draft: dict[str, Any] = request.draft.model_dump(mode="json")
        draft["hypotheses"][0]["supporting_evidence"].append("log:loki:orders-api:1")
        return draft

    llm = FakeLLM()
    llm.script("diagnosis", answer)
    result, record = await DiagnosisReasoner(llm).run(
        incident=incident(), analysis=analysis, bundle=evidence, runbooks=[], rules=rules
    )
    assert "log:loki:orders-api:21" in prompts[0]
    assert '"log:loki:orders-api:1"' not in prompts[0]
    assert record.outcome == "fallback"
    assert result == rules  # an answer that cites it is refused


# --- impact --------------------------------------------------------------------------------------


def anomaly(metric: str, baseline: float, observed: float) -> MetricAnomaly:
    return MetricAnomaly(
        metric=metric,
        baseline=baseline,
        observed=observed,
        started_at=T,
        description="moved",
        evidence_ids=[f"metric:prom:orders-api:{metric}"],
    )


def test_impact_states_what_was_measured_and_what_is_not_known() -> None:
    text = measured_impact(
        "orders-api",
        [
            anomaly("http_5xx_ratio", 0.002, 0.23),
            anomaly("http_request_duration_seconds_p99", 0.6, 7.5),
            anomaly("db_pool_max_size", 10, 2),
        ],
    )
    assert text is not None
    assert "23% of requests failed with HTTP 5xx (normally 0.2%)" in text
    assert "at least 7.5 s (normally 0.6 s)" in text
    assert "pool" not in text
    assert "not known" in text  # customers and revenue


def test_impact_is_not_invented_without_a_request_metric() -> None:
    assert measured_impact("orders-api", [anomaly("db_pool_max_size", 10, 2)]) is None
    assert measured_impact("orders-api", [anomaly("http_5xx_ratio", 0.5, 0.1)]) is None
