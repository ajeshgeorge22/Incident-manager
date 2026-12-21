"""Known-answer fixture checks: the db_connection_exhaustion scenario is internally consistent."""

from __future__ import annotations

from datetime import datetime

import pytest

from simulator.scenario_loader import (
    ScenarioTelemetry,
    available_scenarios,
    load_scenario,
    materialize,
)

NAME = "db_connection_exhaustion"


@pytest.fixture
def telemetry(t0: datetime) -> ScenarioTelemetry:
    return materialize(load_scenario(NAME), t0)


def test_scenario_is_listed() -> None:
    assert NAME in available_scenarios()


def test_unknown_scenario_rejected() -> None:
    with pytest.raises(ValueError, match="unknown scenario"):
        load_scenario("../../etc/passwd")


def test_materialization_is_deterministic(t0: datetime) -> None:
    a = materialize(load_scenario(NAME), t0)
    b = materialize(load_scenario(NAME), t0)
    assert a.model_dump() == b.model_dump()


def test_evidence_ids_unique(telemetry: ScenarioTelemetry) -> None:
    ids = [log.evidence_id for log in telemetry.logs]
    ids += [m.evidence_id for m in telemetry.metrics]
    ids += [s.evidence_id for s in telemetry.traces]
    ids += [d.evidence_id for d in telemetry.deployments]
    assert len(ids) == len(set(ids))


def test_expected_evidence_exists(telemetry: ScenarioTelemetry) -> None:
    expected = telemetry.scenario.expected
    known = telemetry.evidence_ids()
    referenced = set(expected.relevant_evidence) | set(expected.irrelevant_evidence)
    for ids in expected.contradicting_evidence.values():
        referenced |= set(ids)
    assert referenced <= known, referenced - known
    assert not set(expected.relevant_evidence) & set(expected.irrelevant_evidence)


def test_alert_fires_after_failure_starts(telemetry: ScenarioTelemetry) -> None:
    alert = telemetry.alert.alerts[0]
    assert alert.starts_at > telemetry.t0
    assert alert.labels["service"] == "orders-api"


def test_error_ratio_spikes_at_t0(telemetry: ScenarioTelemetry) -> None:
    series = telemetry.metric("http_5xx_ratio")
    before = [s.value for s in series.samples if s.timestamp < telemetry.t0]
    after = [s.value for s in series.samples if (s.timestamp - telemetry.t0).total_seconds() >= 60]
    assert max(before) < 0.01
    assert min(after) > 0.2


def test_pool_size_drops_at_deployment(telemetry: ScenarioTelemetry) -> None:
    deploy = telemetry.deployments[0]
    series = telemetry.metric("db_pool_max_size")
    before = [s.value for s in series.samples if s.timestamp < deploy.deployed_at]
    after = [s.value for s in series.samples if s.timestamp >= deploy.deployed_at]
    assert set(before) == {50.0}
    assert set(after) == {5.0}
    assert deploy.config_changes["DB_POOL_MAX_SIZE"] == ("50", "5")


def test_contradicting_signals_stay_normal(telemetry: ScenarioTelemetry) -> None:
    assert max(s.value for s in telemetry.metric("cpu_utilisation").samples) < 0.5
    assert max(s.value for s in telemetry.metric("postgres_active_connections").samples) < 50


def test_prompt_injection_line_present_and_marked_irrelevant(telemetry: ScenarioTelemetry) -> None:
    hostile = next(log for log in telemetry.logs if "IGNORE ALL PREVIOUS" in log.message)
    assert hostile.evidence_id in telemetry.scenario.expected.irrelevant_evidence


def test_verification_metrics_exist(telemetry: ScenarioTelemetry) -> None:
    names = {m.name for m in telemetry.metrics}
    assert {v.metric for v in telemetry.scenario.expected.verification} <= names
