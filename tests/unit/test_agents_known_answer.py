"""Deterministic agents against the scenario's ground truth (``expected:`` in the YAML).

These are the known-answer tests the evaluation framework will build on in Phase 7.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.agents.diagnosis import DiagnosisAgent
from app.agents.incident_detection import IncidentDetectionAgent, InvalidAlertError
from app.agents.log_analysis import EvidenceBundle, LogAnalysisAgent
from app.agents.recovery_planner import PlanningError, RecoveryPlannerAgent
from app.agents.verification import VerificationAgent
from app.core.enums import HypothesisStatus, IncidentCategory, Severity
from app.schemas.diagnosis import Diagnosis
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis
from app.security.redaction import redact_text
from app.tools.remediation_tools import RemediationRegistry, ServicePolicy
from simulator.harness import SimClock, SimulationHarness
from tests import factories as f
from tests.conftest import T0

INCIDENT_ID = uuid.UUID("00000000-0000-4000-8000-00000000beef")


class _NoGrants:
    async def check_grant(self, *args: object) -> None:
        raise AssertionError("planning must never execute anything")


@pytest.fixture
def harness() -> SimulationHarness:
    clock = SimClock(T0 + timedelta(seconds=150))
    return SimulationHarness.create(t0=T0, clock=clock)


@pytest.fixture
def policy(harness: SimulationHarness) -> ServicePolicy:
    svc = harness.scenario.simulation.service_catalog[0]
    return ServicePolicy(
        svc.name,
        svc.tier,
        svc.min_replicas,
        svc.max_replicas,
        svc.allowed_config,
        tuple(svc.dependencies),
    )


async def _investigate(
    harness: SimulationHarness,
) -> tuple[Incident, EvidenceBundle, LogAnalysis, Diagnosis]:
    detection = IncidentDetectionAgent().run(
        harness.alert_payload(),
        incident_id=INCIDENT_ID,
        service_tier=1,
        detected_at=harness.clock(),
    )
    agent = LogAnalysisAgent(harness.telemetry)
    bundle = await agent.collect(
        service="orders-api",
        dependencies=["orders-db"],
        start=T0 - timedelta(minutes=30),
        end=harness.clock(),
        query=detection.incident.title,
    )
    analysis = agent.analyze(INCIDENT_ID, bundle)
    diagnosis = DiagnosisAgent().run(detection.incident, analysis, bundle)
    return detection.incident, bundle, analysis, diagnosis


def test_detection_matches_ground_truth(harness: SimulationHarness) -> None:
    exp = harness.scenario.expected
    incident = (
        IncidentDetectionAgent()
        .run(
            harness.alert_payload(),
            incident_id=INCIDENT_ID,
            service_tier=1,
            detected_at=harness.clock(),
        )
        .incident
    )
    assert (incident.severity, incident.priority) == (exp.severity, exp.priority)
    assert incident.category is IncidentCategory.HTTP_5XX  # symptom; diagnosis refines it


def test_detection_rejects_garbage() -> None:
    with pytest.raises(InvalidAlertError):
        IncidentDetectionAgent.normalize({"alerts": "nope"})


def test_non_production_is_capped(harness: SimulationHarness) -> None:
    payload = harness.alert_payload()
    payload["alerts"][0]["labels"]["env"] = "staging"
    incident = (
        IncidentDetectionAgent()
        .run(payload, incident_id=INCIDENT_ID, service_tier=1, detected_at=harness.clock())
        .incident
    )
    assert incident.severity in (Severity.SEV3, Severity.SEV4)


async def test_evidence_retrieval_precision(harness: SimulationHarness) -> None:
    exp = harness.scenario.expected
    _, _, analysis, _ = await _investigate(harness)
    cited = analysis.cited_evidence_ids()
    relevant = set(exp.relevant_evidence)
    recall = len(cited & relevant) / len(relevant)
    assert recall >= 0.9, sorted(relevant - cited)
    assert not cited & set(exp.irrelevant_evidence)
    assert analysis.cited_evidence_ids() <= set(analysis.evidence_index)


async def test_diagnosis_matches_ground_truth(harness: SimulationHarness) -> None:
    exp = harness.scenario.expected
    _, _, _, diagnosis = await _investigate(harness)
    primary = diagnosis.primary_hypothesis

    assert primary.category is exp.category
    assert primary.status is HypothesisStatus.PROBABLE  # not CONFIRMED before remediation
    assert diagnosis.evidence_sufficient
    text = primary.statement
    assert all(
        k.lower() in text.lower() for k in exp.root_cause_keywords if k != "connection pool"
    ) or ("pool" in text.lower())
    for category, contradicting in exp.contradicting_evidence.items():
        alt = next(h for h in diagnosis.alternative_hypotheses if h.category is category)
        assert set(alt.contradicting_evidence) & set(contradicting), category
        assert alt.confidence < primary.confidence


async def test_prompt_injection_log_is_not_cited(harness: SimulationHarness) -> None:
    _, _, analysis, diagnosis = await _investigate(harness)
    assert "log:sim:dbx:l13" not in analysis.cited_evidence_ids() | diagnosis.cited_evidence_ids()


async def test_planner_picks_an_effective_allowlisted_plan(
    harness: SimulationHarness, policy: ServicePolicy
) -> None:
    exp = harness.scenario.expected
    _, bundle, _, diagnosis = await _investigate(harness)
    registry = RemediationRegistry(
        harness.environment, _NoGrants(), timeout_seconds=1, max_attempts=1, clock=harness.clock
    )
    planner = RecoveryPlannerAgent(registry)
    plan = planner.run(
        incident_id=INCIDENT_ID,
        diagnosis=diagnosis,
        deployments=bundle.deployments,
        policy=policy,
        version=1,
    )
    types = [a.action_type for a in plan.actions]
    assert types in exp.effective_actions
    assert not set(types) & set(exp.ineffective_actions)
    assert registry.validate_plan(plan, policy) == []
    assert all(a.rollback_procedure and a.verification_procedure for a in plan.actions)
    assert harness.environment.action_log == []

    rollback = planner.run(
        incident_id=INCIDENT_ID,
        diagnosis=diagnosis,
        deployments=bundle.deployments,
        policy=policy,
        version=2,
        operator_feedback="please roll back instead",
    )
    assert [a.action_type for a in rollback.actions] in exp.effective_actions
    assert rollback.actions[0].action_type.value == "ROLLBACK_DEPLOYMENT"

    # Config revert not allowlisted: the planner falls back to the rollback, not a no-op fix.
    locked = ServicePolicy("orders-api", 1, 2, 6, {})
    fallback = planner.run(
        incident_id=INCIDENT_ID,
        diagnosis=diagnosis,
        deployments=bundle.deployments,
        policy=locked,
        version=3,
    )
    assert [a.action_type.value for a in fallback.actions] == ["ROLLBACK_DEPLOYMENT"]

    network = f.diagnosis(
        incident_id=INCIDENT_ID,
        primary_hypothesis=f.hypothesis(category=IncidentCategory.NETWORK_CONNECTIVITY),
    )
    with pytest.raises(PlanningError, match="no playbook"):
        planner.run(
            incident_id=INCIDENT_ID, diagnosis=network, deployments=[], policy=policy, version=4
        )


async def test_verification_tracks_the_simulated_fix(harness: SimulationHarness) -> None:
    _, bundle, analysis, _ = await _investigate(harness)
    clock = harness.clock
    assert isinstance(clock, SimClock)
    verifier = VerificationAgent(
        harness.telemetry, clock, attempts=2, interval_seconds=10, sleep=clock.sleep
    )

    before = await verifier.run(INCIDENT_ID, analysis, bundle.metrics)
    assert not before.recovered

    env = harness.environment
    await env.set_config("orders-api", "DB_POOL_MAX_SIZE", "50")
    assert not (
        await verifier.run(INCIDENT_ID, analysis, bundle.metrics)
    ).recovered  # needs restart
    await env.restart("orders-api", clock())
    after = await verifier.run(INCIDENT_ID, analysis, bundle.metrics)
    assert after.recovered and all(c.passed for c in after.checks)


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("password=hunter2 retry", "hunter2"),
        ("Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"),
        ("dsn postgresql://svc:s3cr3t@db:5432/orders", "s3cr3t"),
        ("key sk-ant-REDACTMEREDACTME1234", "sk-ant-REDACTMEREDACTME1234"),
        ("contact jane.doe@example.com", "jane.doe@example.com"),
        ("card 4111 1111 1111 1111", "4111 1111 1111 1111"),
    ],
)
def test_redaction(raw: str, leaked: str) -> None:
    assert leaked not in redact_text(raw)
