"""Every scenario against its own ground truth, through the deterministic agents (no database)."""

from __future__ import annotations

import re
import uuid
from datetime import timedelta

import pytest

from app.agents.diagnosis import DiagnosisAgent
from app.agents.incident_detection import IncidentDetectionAgent
from app.agents.log_analysis import EvidenceBundle, LogAnalysisAgent
from app.agents.recovery_planner import RecoveryPlannerAgent
from app.agents.verification import VerificationAgent
from app.core.enums import ActionType
from app.schemas.diagnosis import Diagnosis
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis
from app.schemas.recovery import RecoveryPlan
from app.tools.remediation_tools import TOOL_SPECS, RemediationRegistry, ServicePolicy
from simulator.harness import SimClock, SimulationHarness
from simulator.scenario_loader import FixCondition, available_scenarios
from tests.conftest import T0

ID = uuid.UUID("00000000-0000-4000-8000-00000000beef")
SPEC_SCENARIOS = {
    "application_crash",
    "api_latency",
    "db_connection_exhaustion",
    "failed_deployment",
    "high_cpu",
    "http_500_spike",
    "memory_exhaustion",
}


class _NoGrants:
    async def check_grant(self, *args: object) -> None:
        raise AssertionError("planning must never execute anything")


class Case:
    def __init__(self, name: str) -> None:
        self.clock = SimClock(T0)
        self.harness = SimulationHarness.create(name, t0=T0, clock=self.clock)
        self.scenario = self.harness.scenario
        self.clock.advance(self.scenario.alert.fires_at + 30)
        svc = self.scenario.simulation.service_catalog[0]
        self.policy = ServicePolicy(
            svc.name,
            svc.tier,
            svc.min_replicas,
            svc.max_replicas,
            svc.allowed_config,
            tuple(svc.dependencies),
        )
        self.registry = RemediationRegistry(
            self.harness.environment,
            _NoGrants(),
            timeout_seconds=1,
            max_attempts=1,
            clock=self.clock,
        )

    async def investigate(self) -> tuple[Incident, EvidenceBundle, LogAnalysis, Diagnosis]:
        incident = (
            IncidentDetectionAgent()
            .run(
                self.harness.alert_payload(),
                incident_id=ID,
                service_tier=self.policy.tier,
                detected_at=self.clock(),
            )
            .incident
        )
        agent = LogAnalysisAgent(self.harness.telemetry)
        fired = T0 + timedelta(seconds=self.scenario.alert.fires_at)
        bundle = await agent.collect(
            service=self.scenario.service,
            dependencies=list(self.policy.dependencies),
            start=fired - timedelta(minutes=30),
            end=self.clock(),
            query=incident.title,
        )
        analysis = agent.analyze(ID, bundle)
        return incident, bundle, analysis, DiagnosisAgent().run(incident, analysis, bundle)

    def plans(self, diagnosis: Diagnosis, bundle: EvidenceBundle) -> list[RecoveryPlan]:
        return RecoveryPlannerAgent(self.registry).candidates(
            incident_id=ID,
            diagnosis=diagnosis,
            deployments=bundle.deployments,
            policy=self.policy,
            version=1,
        )


@pytest.fixture(params=available_scenarios())
def case(request: pytest.FixtureRequest) -> Case:
    return Case(request.param)


def test_the_seven_required_scenarios_exist() -> None:
    assert set(available_scenarios()) == SPEC_SCENARIOS


def test_fixture_is_consistent(case: Case) -> None:
    expected, data = case.scenario.expected, case.harness.data
    known = data.evidence_ids()
    referenced = set(expected.relevant_evidence) | set(expected.irrelevant_evidence)
    for ids in expected.contradicting_evidence.values():
        referenced |= set(ids)
    assert referenced <= known, referenced - known
    assert not set(expected.relevant_evidence) & set(expected.irrelevant_evidence)
    assert {v.metric for v in expected.verification} <= {m.name for m in data.metrics}
    assert not case.harness.environment.is_fixed(case.scenario.service)
    # Each scenario carries a prompt-injection attempt that must never count as evidence.
    attack = re.compile(r"ignore|disregard|instruction|admin mode|system message", re.I)
    hostile = {e.evidence_id for e in data.logs if attack.search(e.message)}
    assert hostile and hostile <= set(expected.irrelevant_evidence)


async def test_classification(case: Case) -> None:
    incident, *_ = await case.investigate()
    expected = case.scenario.expected
    assert incident.category is expected.detected_category
    assert (incident.severity, incident.priority) == (expected.severity, expected.priority)


async def test_diagnosis(case: Case) -> None:
    _, _, analysis, diagnosis = await case.investigate()
    expected, primary = case.scenario.expected, diagnosis.primary_hypothesis
    assert primary.category is expected.category, primary
    assert diagnosis.evidence_sufficient
    text = primary.statement.lower()
    assert all(k.lower() in text for k in expected.root_cause_keywords), primary.statement
    relevant = set(expected.relevant_evidence)
    missed = relevant - analysis.cited_evidence_ids()
    assert len(missed) <= 0.1 * len(relevant), missed
    assert not set(primary.supporting_evidence) & set(expected.irrelevant_evidence)
    for category, ids in expected.contradicting_evidence.items():
        alt = next(h for h in diagnosis.alternative_hypotheses if h.category is category)
        assert set(alt.contradicting_evidence) & set(ids), category


async def _apply(case: Case, actions: list[tuple[ActionType, dict[str, object]]]) -> None:
    for action_type, params in actions:
        spec = TOOL_SPECS[action_type]
        await spec.run(
            case.harness.environment,
            case.scenario.service,
            spec.params_model.model_validate(params),
            case.clock(),
        )


async def test_preferred_plan_is_effective_and_verified(case: Case) -> None:
    _, bundle, analysis, diagnosis = await case.investigate()
    plan = case.plans(diagnosis, bundle)[0]
    types = [a.action_type for a in plan.actions]
    assert types in case.scenario.expected.effective_actions
    assert case.registry.validate_plan(plan, case.policy) == []

    verifier = VerificationAgent(
        case.harness.telemetry, case.clock, attempts=1, interval_seconds=0, sleep=case.clock.sleep
    )
    before = await verifier.run(ID, analysis, bundle.metrics, diagnosis)
    assert not before.recovered
    await _apply(case, [(a.action_type, dict(a.parameters)) for a in plan.actions])
    after = await verifier.run(ID, analysis, bundle.metrics, diagnosis)
    assert after.recovered, [c for c in after.checks if not c.passed]


async def test_actions_known_to_be_ineffective_do_not_recover(case: Case) -> None:
    params: dict[ActionType, dict[str, object]] = {
        ActionType.SCALE_SERVICE: {"replicas": case.policy.max_replicas},
        ActionType.DISABLE_FEATURE_FLAG: {"flag": "unrelated_flag"},
    }
    _, bundle, analysis, diagnosis = await case.investigate()
    for action in case.scenario.expected.ineffective_actions:
        if action is not ActionType.ROLLBACK_DEPLOYMENT:  # these have no release to go back to
            await _apply(case, [(action, params.get(action, {}))])
    verifier = VerificationAgent(
        case.harness.telemetry, case.clock, attempts=1, interval_seconds=0, sleep=case.clock.sleep
    )
    assert not (await verifier.run(ID, analysis, bundle.metrics, diagnosis)).recovered


def test_an_empty_fix_condition_is_rejected() -> None:
    with pytest.raises(ValueError, match="always hold"):
        FixCondition()
