from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from app.core.enums import (
    ApprovalDecision,
    ExecutionStatus,
    HypothesisStatus,
    RiskLevel,
    Role,
)
from app.schemas import (
    ActionExecutionResult,
    AlertmanagerWebhook,
    LogAnalysis,
    LogEntry,
    VerificationCheck,
    VerificationResult,
)
from tests import factories as f

# --- Evidence IDs ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "evidence_id",
    ["log:sim:dbx:l07", "metric:prom:5f2a9c@1h", "trace:sim:dbx:t-9f3a:s2", "deploy:argo:r-1"],
)
def test_valid_evidence_ids(evidence_id: str) -> None:
    LogEntry(
        evidence_id=evidence_id if evidence_id.startswith("log") else "log:x:1",
        timestamp=f.NOW,
        service="s",
        level="INFO",
        message="m",
    )
    f.hypothesis(supporting_evidence=[evidence_id])


@pytest.mark.parametrize(
    "evidence_id",
    ["l07", "logs:x:1", "log:", "log:has space", "sql:x", "metric:prom:rate(x)", "log:x\nIGNORE"],
)
def test_invalid_evidence_ids(evidence_id: str) -> None:
    with pytest.raises(ValidationError):
        f.hypothesis(supporting_evidence=[evidence_id])


def test_naive_datetimes_rejected() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        LogEntry(
            evidence_id="log:x:1",
            timestamp=datetime(2026, 1, 1),
            service="s",
            level="INFO",
            message="m",
        )


def test_extra_fields_are_forbidden() -> None:
    """LLM structured output cannot smuggle undeclared fields such as an approval flag."""
    data = f.plan().model_dump()
    data["approved"] = True
    with pytest.raises(ValidationError, match="approved"):
        type(f.plan()).model_validate(data)


# --- Alerts ---------------------------------------------------------------------------------


def test_alertmanager_payload_parses_with_aliases() -> None:
    payload = {
        "version": "4",
        "groupKey": '{}:{alertname="X"}',
        "status": "firing",
        "receiver": "sentinel-ai",
        "alerts": [
            {
                "status": "firing",
                "labels": {"alertname": "X", "service": "orders-api"},
                "annotations": {"summary": "s"},
                "startsAt": "2026-12-01T14:02:00Z",
                "endsAt": "0001-01-01T00:00:00Z",
                "generatorURL": "http://prometheus/graph",
                "fingerprint": "abc",
                "unknownField": "ignored",
            }
        ],
        "commonLabels": {"alertname": "X"},
    }
    hook = AlertmanagerWebhook.model_validate(payload)
    assert hook.alerts[0].ends_at is None
    assert hook.alerts[0].starts_at.tzinfo is not None


def test_alert_label_size_limit() -> None:
    with pytest.raises(ValidationError, match="size limit"):
        AlertmanagerWebhook.model_validate(
            {
                "groupKey": "g",
                "status": "firing",
                "receiver": "r",
                "alerts": [
                    {"status": "firing", "labels": {"a": "x" * 5000}, "startsAt": f.NOW},
                ],
            }
        )


# --- Diagnosis rules --------------------------------------------------------------------------


def test_confirmed_requires_two_evidence_kinds() -> None:
    with pytest.raises(ValidationError, match="independent evidence kinds"):
        f.hypothesis(
            status=HypothesisStatus.CONFIRMED,
            confidence=0.9,
            supporting_evidence=["log:sim:dbx:l07", "log:sim:dbx:l09"],
        )
    confirmed = f.hypothesis(
        status=HypothesisStatus.CONFIRMED,
        confidence=0.9,
        supporting_evidence=["log:sim:dbx:l07", "metric:sim:dbx:db_pool_max_size"],
    )
    assert confirmed.status is HypothesisStatus.CONFIRMED


def test_confirmed_rejected_with_contradicting_evidence() -> None:
    with pytest.raises(ValidationError, match="contradicting"):
        f.hypothesis(
            status=HypothesisStatus.CONFIRMED,
            confidence=0.95,
            contradicting_evidence=["metric:sim:dbx:cpu_utilisation"],
        )


def test_confirmed_requires_high_confidence() -> None:
    with pytest.raises(ValidationError, match="confidence"):
        f.hypothesis(status=HypothesisStatus.CONFIRMED, confidence=0.6)


def test_probable_requires_evidence() -> None:
    with pytest.raises(ValidationError, match="supporting evidence"):
        f.hypothesis(status=HypothesisStatus.PROBABLE, supporting_evidence=[])


def test_unverified_confidence_is_capped() -> None:
    with pytest.raises(ValidationError, match="UNVERIFIED"):
        f.hypothesis(status=HypothesisStatus.UNVERIFIED, confidence=0.8, supporting_evidence=[])


def test_alternative_cannot_outrank_primary() -> None:
    with pytest.raises(ValidationError, match="ranks above"):
        f.diagnosis(alternative_hypotheses=[f.hypothesis(hypothesis_id="H2", confidence=0.9)])


def test_insufficient_evidence_requires_next_steps() -> None:
    with pytest.raises(ValidationError, match="next investigation steps"):
        f.diagnosis(evidence_sufficient=False)
    d = f.diagnosis(evidence_sufficient=False, recommended_next_steps=["Query pool metrics"])
    assert d.recommended_next_steps


def test_duplicate_hypothesis_ids_rejected() -> None:
    with pytest.raises(ValidationError, match="unique"):
        f.diagnosis(alternative_hypotheses=[f.hypothesis(confidence=0.2)])


def test_diagnosis_collects_cited_evidence() -> None:
    cited = f.diagnosis().cited_evidence_ids()
    assert "metric:sim:dbx:cpu_utilisation" in cited
    assert "log:sim:dbx:l07" in cited


# --- Log analysis grounding -----------------------------------------------------------------


def _log(evidence_id: str) -> LogEntry:
    return LogEntry(
        evidence_id=evidence_id, timestamp=f.NOW, service="s", level="ERROR", message="m"
    )


def test_log_analysis_rejects_ungrounded_citations() -> None:
    with pytest.raises(ValidationError, match="never retrieved"):
        LogAnalysis(
            incident_id=f.INCIDENT_ID,
            evidence_index=["log:sim:dbx:l07"],
            relevant_logs=[_log("log:sim:dbx:l07"), _log("log:sim:dbx:l99")],
        )


def test_log_analysis_accepts_grounded_citations() -> None:
    analysis = LogAnalysis(
        incident_id=f.INCIDENT_ID,
        evidence_index=["log:sim:dbx:l07", "deploy:sim:dbx:d01"],
        relevant_logs=[_log("log:sim:dbx:l07")],
        deployment_evidence_ids=["deploy:sim:dbx:d01"],
    )
    assert analysis.cited_evidence_ids() == {"log:sim:dbx:l07", "deploy:sim:dbx:d01"}


# --- Recovery plan ----------------------------------------------------------------------------


def test_plan_requires_unique_action_ids() -> None:
    with pytest.raises(ValidationError, match="unique"):
        f.plan(actions=[f.action(), f.action()])


def test_plan_requires_at_least_one_action() -> None:
    with pytest.raises(ValidationError):
        f.plan(actions=[])


def test_plan_action_limit() -> None:
    actions = [f.action(action_id=f"A{i}") for i in range(11)]
    with pytest.raises(ValidationError):
        f.plan(actions=actions)


def test_overall_risk_not_lower_than_riskiest_action() -> None:
    with pytest.raises(ValidationError, match="overall_risk"):
        f.plan(overall_risk=RiskLevel.LOW)


def test_plan_is_immutable() -> None:
    plan = f.plan()
    with pytest.raises(ValidationError):
        plan.version = 2  # type: ignore[misc]


def test_unknown_action_type_rejected() -> None:
    with pytest.raises(ValidationError):
        f.action(action_type="RUN_SHELL_COMMAND")


# --- Approval ---------------------------------------------------------------------------------


@pytest.mark.parametrize("role", [Role.VIEWER, Role.RESPONDER, Role.INGEST])
def test_only_approver_roles_can_approve(role: Role) -> None:
    with pytest.raises(ValidationError, match="cannot approve"):
        f.approval(approver_role=role)


@pytest.mark.parametrize(
    "decision", [ApprovalDecision.REJECTED, ApprovalDecision.CHANGES_REQUESTED]
)
def test_rejection_requires_comment(decision: ApprovalDecision) -> None:
    with pytest.raises(ValidationError, match="comment"):
        f.approval(decision=decision, approver_role=Role.RESPONDER)
    f.approval(decision=decision, approver_role=Role.RESPONDER, comment="Too risky")


def test_approval_expiry_bounds() -> None:
    with pytest.raises(ValidationError, match="after"):
        f.approval(expires_at=f.NOW)
    with pytest.raises(ValidationError, match="24 hours"):
        f.approval(expires_at=f.NOW + timedelta(days=2))


def test_approval_hash_format() -> None:
    with pytest.raises(ValidationError):
        f.approval(plan_hash="not-a-hash")


# --- Execution / verification -----------------------------------------------------------------


def _execution(**overrides: Any) -> ActionExecutionResult:
    data: dict[str, Any] = {
        "incident_id": f.INCIDENT_ID,
        "plan_id": f.plan().plan_id,
        "approval_id": f.approval().approval_id,
        "plan_hash": "a" * 64,
        "action_id": "A1",
        "action_type": "APPLY_CONFIG_CHANGE",
        "target_service": "orders-api",
        "idempotency_key": "a" * 64 + ":A1",
        "status": ExecutionStatus.SUCCEEDED,
        "attempts": 1,
    }
    data.update(overrides)
    return ActionExecutionResult(**data)


def test_execution_requires_approval_id() -> None:
    with pytest.raises(ValidationError, match="approval_id"):
        _execution(approval_id=None)


def test_execution_time_order() -> None:
    with pytest.raises(ValidationError, match="before"):
        _execution(started_at=f.NOW, finished_at=f.NOW - timedelta(seconds=1))


def test_recovered_requires_all_checks_passing() -> None:
    check_ok = VerificationCheck(
        name="5xx", query="q", expected="<0.01", observed="0.002", passed=True
    )
    check_bad = VerificationCheck(
        name="p99", query="q", expected="<0.1", observed="4.2", passed=False
    )
    with pytest.raises(ValidationError, match="every verification check"):
        VerificationResult(
            incident_id=f.INCIDENT_ID,
            verified_at=f.NOW,
            recovered=True,
            checks=[check_ok, check_bad],
        )
    result = VerificationResult(
        incident_id=f.INCIDENT_ID, verified_at=f.NOW, recovered=False, checks=[check_ok, check_bad]
    )
    assert not result.recovered
