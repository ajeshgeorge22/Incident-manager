"""ORM model checks that need no database."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.core.enums import IncidentStatus as S
from app.core.state_machine import InvalidTransitionError
from app.models import Base, Incident

EXPECTED_TABLES = {
    "incidents",
    "incident_events",
    "investigation_findings",
    "recovery_plans",
    "approval_records",
    "remediation_executions",
    "incident_postmortems",
    "audit_logs",
    "services",
    "runbooks",
    "users",
    "api_keys",
}


def test_all_tables_registered() -> None:
    assert set(Base.metadata.tables) == EXPECTED_TABLES


def test_execution_requires_approval_column() -> None:
    column = Base.metadata.tables["remediation_executions"].c.approval_id
    assert column.nullable is False
    assert {fk.column.table.name for fk in column.foreign_keys} == {"approval_records"}


def test_open_fingerprint_index_is_partial_unique() -> None:
    index = next(
        i
        for i in Base.metadata.tables["incidents"].indexes
        if i.name == "uq_incidents_open_fingerprint"
    )
    assert index.unique
    where = str(index.dialect_options["postgresql"]["where"])
    assert "'RESOLVED'" not in where and "'CLOSED'" not in where
    assert "'DETECTED'" in where


def _incident(status: S = S.DETECTED) -> Incident:
    return Incident(status=status, detected_at=datetime(2026, 12, 1, tzinfo=UTC))


def test_transition_updates_status_and_timestamps() -> None:
    incident = _incident(S.VERIFYING)
    at = datetime(2026, 12, 1, 15, tzinfo=UTC)
    incident.transition_to(S.RESOLVED, at)
    assert incident.status is S.RESOLVED
    assert incident.resolved_at == at
    incident.transition_to(S.CLOSED, at)
    assert incident.closed_at == at


def test_transition_rejects_skipping_approval() -> None:
    incident = _incident(S.PLANNING)
    with pytest.raises(InvalidTransitionError):
        incident.transition_to(S.EXECUTING)
    assert incident.status is S.PLANNING


def test_acknowledge_is_idempotent() -> None:
    incident = _incident()
    first = datetime(2026, 12, 1, 14, 1, tzinfo=UTC)
    incident.acknowledge(first)
    incident.acknowledge(datetime(2026, 12, 1, 14, 9, tzinfo=UTC))
    assert incident.acknowledged_at == first
