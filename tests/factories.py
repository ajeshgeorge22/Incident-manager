"""Builders for valid schema objects. Tests override only the fields they care about."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from app.core.enums import (
    ActionType,
    ApprovalDecision,
    HypothesisStatus,
    IncidentCategory,
    RiskLevel,
    Role,
)
from app.schemas import ApprovalRecord, Diagnosis, Hypothesis, RecoveryAction, RecoveryPlan

INCIDENT_ID = UUID("00000000-0000-4000-8000-000000000001")
NOW = datetime(2026, 12, 1, 14, 5, tzinfo=UTC)


def hypothesis(**overrides: Any) -> Hypothesis:
    data: dict[str, Any] = {
        "hypothesis_id": "H1",
        "statement": "DB_POOL_MAX_SIZE reduced from 50 to 5 in release 2.14.0 exhausts the pool.",
        "category": IncidentCategory.DATABASE_CONNECTIVITY,
        "status": HypothesisStatus.PROBABLE,
        "confidence": 0.7,
        "supporting_evidence": ["log:sim:dbx:l07", "metric:sim:dbx:db_pool_max_size"],
    }
    data.update(overrides)
    return Hypothesis(**data)


def diagnosis(**overrides: Any) -> Diagnosis:
    data: dict[str, Any] = {
        "incident_id": INCIDENT_ID,
        "primary_hypothesis": hypothesis(),
        "alternative_hypotheses": [
            hypothesis(
                hypothesis_id="H2",
                statement="CPU saturation slows request handling.",
                category=IncidentCategory.HIGH_CPU,
                status=HypothesisStatus.UNVERIFIED,
                confidence=0.1,
                supporting_evidence=[],
                contradicting_evidence=["metric:sim:dbx:cpu_utilisation"],
            )
        ],
        "evidence_sufficient": True,
    }
    data.update(overrides)
    return Diagnosis(**data)


def action(**overrides: Any) -> RecoveryAction:
    data: dict[str, Any] = {
        "action_id": "A1",
        "action_type": ActionType.APPLY_CONFIG_CHANGE,
        "description": "Restore DB_POOL_MAX_SIZE to 50",
        "target_service": "orders-api",
        "parameters": {"key": "DB_POOL_MAX_SIZE", "value": 50},
        "expected_outcome": "Pool capacity back to 50 connections",
        "risk_level": RiskLevel.LOW,
        "estimated_duration_seconds": 30,
        "verification_procedure": "db_pool_max_size == 50",
        "rollback_procedure": "Set DB_POOL_MAX_SIZE back to previous value",
    }
    data.update(overrides)
    return RecoveryAction(**data)


def plan(**overrides: Any) -> RecoveryPlan:
    data: dict[str, Any] = {
        "plan_id": UUID("00000000-0000-4000-8000-0000000000aa"),
        "incident_id": INCIDENT_ID,
        "version": 1,
        "created_at": NOW,
        "summary": "Restore pool size and restart orders-api",
        "rationale": "Release 2.14.0 cut the pool from 50 to 5; restoring it removes the cause.",
        "addresses_hypothesis_id": "H1",
        "actions": [
            action(),
            action(
                action_id="A2",
                action_type=ActionType.RESTART_SERVICE,
                description="Rolling restart of orders-api",
                parameters={},
                expected_outcome="New pool size takes effect",
                risk_level=RiskLevel.MEDIUM,
                verification_procedure="5xx ratio < 1% for 5 minutes",
                rollback_procedure="None needed; restart is non-destructive",
            ),
        ],
        "overall_risk": RiskLevel.MEDIUM,
    }
    data.update(overrides)
    return RecoveryPlan(**data)


def approval(**overrides: Any) -> ApprovalRecord:
    data: dict[str, Any] = {
        "approval_id": uuid4(),
        "incident_id": INCIDENT_ID,
        "plan_id": UUID("00000000-0000-4000-8000-0000000000aa"),
        "plan_version": 1,
        "plan_hash": "a" * 64,
        "decision": ApprovalDecision.APPROVED,
        "approver_id": "user:alice",
        "approver_role": Role.APPROVER,
        "decided_at": NOW,
        "expires_at": NOW + timedelta(minutes=30),
    }
    data.update(overrides)
    return ApprovalRecord(**data)
