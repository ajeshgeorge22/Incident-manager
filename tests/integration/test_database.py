"""Database-level guarantees, checked against a real migrated PostgreSQL."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from alembic import command
from sqlalchemy import Connection, Engine, inspect, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.orm.exc import StaleDataError

from app.core.enums import (
    ActionType,
    ActorType,
    ApprovalDecision,
    DetectionSource,
    Environment,
    IncidentCategory,
    IncidentStatus,
    PlanStatus,
    Priority,
    RiskLevel,
    Role,
    Severity,
)
from app.db import create_session_factory
from app.models import (
    ApprovalRecordRow,
    AuditLog,
    Incident,
    RecoveryPlanRecord,
    RemediationExecution,
    Service,
)
from tests.integration.conftest import alembic_config

pytestmark = pytest.mark.integration
NOW = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)


@pytest.fixture
def conn(engine: Engine) -> Iterator[Connection]:
    """A connection whose work is rolled back after each test."""
    with engine.connect() as connection:
        trans = connection.begin()
        yield connection
        trans.rollback()


@pytest.fixture
def session(conn: Connection) -> Session:
    # Savepoints let a test hit an IntegrityError and keep using the outer transaction.
    return Session(bind=conn, join_transaction_mode="create_savepoint")


def make_service(session: Session) -> Service:
    service = Service(
        name=f"orders-api-{uuid.uuid4().hex[:6]}",
        environment=Environment.PRODUCTION,
        tier=1,
        owner_team="commerce",
        allowed_config={"DB_POOL_MAX_SIZE": {"type": "int", "min": 5, "max": 100}},
    )
    session.add(service)
    session.flush()
    return service


def make_incident(session: Session, service: Service, **overrides: Any) -> Incident:
    data: dict[str, Any] = {
        "fingerprint": "f" * 64,
        "title": "orders-api HTTP 500 spike",
        "description": "5xx ratio 27%",
        "service_id": service.id,
        "environment": Environment.PRODUCTION,
        "severity": Severity.SEV2,
        "priority": Priority.P2,
        "category": IncidentCategory.DATABASE_CONNECTIVITY,
        "detection_source": DetectionSource.ALERTMANAGER,
        "detected_at": NOW,
    }
    data.update(overrides)
    incident = Incident(**data)
    session.add(incident)
    session.flush()
    return incident


def make_plan(session: Session, incident: Incident, version: int = 1) -> RecoveryPlanRecord:
    plan = RecoveryPlanRecord(
        incident_id=incident.id,
        version=version,
        plan_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        status=PlanStatus.AWAITING_APPROVAL,
        summary="Restore pool size and restart",
        overall_risk=RiskLevel.MEDIUM,
        plan={"actions": []},
        created_by="agent:recovery_planner",
    )
    session.add(plan)
    session.flush()
    return plan


def make_approval(
    session: Session, plan: RecoveryPlanRecord, **overrides: Any
) -> ApprovalRecordRow:
    data: dict[str, Any] = {
        "incident_id": plan.incident_id,
        "plan_id": plan.id,
        "plan_version": plan.version,
        "plan_hash": plan.plan_hash,
        "decision": ApprovalDecision.APPROVED,
        "approver_id": "user:alice",
        "approver_role": Role.APPROVER,
        "decided_at": NOW,
        "expires_at": NOW + timedelta(minutes=30),
    }
    data.update(overrides)
    row = ApprovalRecordRow(**data)
    session.add(row)
    session.flush()
    return row


# --- Schema -----------------------------------------------------------------------------------


def test_all_tables_and_vector_extension_exist(conn: Connection) -> None:
    tables = set(inspect(conn).get_table_names())
    assert {
        "incidents",
        "approval_records",
        "remediation_executions",
        "audit_logs",
        "runbooks",
    } <= tables
    assert conn.execute(text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")).scalar() == 1


def test_runbook_embedding_index_uses_hnsw(conn: Connection) -> None:
    indexdef = conn.execute(
        text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_runbooks_embedding_hnsw'")
    ).scalar_one()
    assert "hnsw" in indexdef and "vector_cosine_ops" in indexdef


# --- Audit log is append-only ------------------------------------------------------------------


def _insert_audit(session: Session) -> AuditLog:
    row = AuditLog(
        event_id=uuid.uuid4(),
        occurred_at=NOW,
        actor_type=ActorType.AGENT,
        actor="agent:diagnosis",
        action="diagnosis.completed",
        details={"confidence": 0.82},
        hash="0" * 64,
    )
    session.add(row)
    session.flush()
    return row


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_logs SET actor = 'user:mallory'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
    ],
)
def test_audit_log_rejects_modification(session: Session, statement: str) -> None:
    _insert_audit(session)
    with pytest.raises(DBAPIError, match="append-only"), session.begin_nested():
        session.execute(text(statement))
    assert session.scalar(select(AuditLog.actor)) == "agent:diagnosis"


# --- Deduplication ----------------------------------------------------------------------------


def test_one_open_incident_per_fingerprint(session: Session) -> None:
    service = make_service(session)
    first = make_incident(session, service)
    with (
        pytest.raises(IntegrityError, match="uq_incidents_open_fingerprint"),
        session.begin_nested(),
    ):
        make_incident(session, service)

    # Once the first incident is closed, a recurrence may open a new incident.
    first.status = IncidentStatus.CLOSED
    session.flush()
    make_incident(session, service)


# --- Approval constraints -----------------------------------------------------------------------


def test_rejection_without_comment_is_refused_by_database(session: Session) -> None:
    plan = make_plan(session, make_incident(session, make_service(session)))
    with pytest.raises(IntegrityError, match="comment_required"), session.begin_nested():
        make_approval(session, plan, decision=ApprovalDecision.REJECTED, comment=None)


def test_viewer_cannot_approve_at_database_level(session: Session) -> None:
    plan = make_plan(session, make_incident(session, make_service(session)))
    with (
        pytest.raises(IntegrityError, match="approval_needs_approver_role"),
        session.begin_nested(),
    ):
        make_approval(session, plan, approver_role=Role.VIEWER)


def test_only_one_approval_per_plan(session: Session) -> None:
    plan = make_plan(session, make_incident(session, make_service(session)))
    make_approval(session, plan)
    with pytest.raises(IntegrityError, match="one_approval_per_plan"), session.begin_nested():
        make_approval(session, plan, approver_id="user:bob")


def test_plan_versions_unique_per_incident(session: Session) -> None:
    incident = make_incident(session, make_service(session))
    make_plan(session, incident, version=1)
    make_plan(session, incident, version=2)
    with pytest.raises(IntegrityError, match="incident_id_version"), session.begin_nested():
        make_plan(session, incident, version=2)


# --- Execution requires approval ----------------------------------------------------------------


def _execution(plan: RecoveryPlanRecord, approval_id: uuid.UUID | None) -> RemediationExecution:
    return RemediationExecution(
        incident_id=plan.incident_id,
        plan_id=plan.id,
        approval_id=approval_id,
        plan_hash=plan.plan_hash,
        action_id="A1",
        action_type=ActionType.RESTART_SERVICE,
        target_service="orders-api",
        idempotency_key=f"{plan.plan_hash}:A1",
    )


def test_execution_without_approval_is_refused(session: Session) -> None:
    plan = make_plan(session, make_incident(session, make_service(session)))
    with pytest.raises(IntegrityError, match="approval_id"), session.begin_nested():
        session.add(_execution(plan, None))
        session.flush()
    with (
        pytest.raises(IntegrityError, match="fk_remediation_executions_approval_id"),
        session.begin_nested(),
    ):
        session.add(_execution(plan, uuid.uuid4()))
        session.flush()


def test_execution_is_idempotent_per_action(session: Session) -> None:
    plan = make_plan(session, make_incident(session, make_service(session)))
    approval = make_approval(session, plan)
    session.add(_execution(plan, approval.id))
    session.flush()
    with pytest.raises(IntegrityError, match="idempotency_key"), session.begin_nested():
        session.add(_execution(plan, approval.id))
        session.flush()


# --- Concurrency ------------------------------------------------------------------------------


def test_optimistic_locking_detects_concurrent_status_change(engine: Engine) -> None:
    with Session(engine) as setup:
        service = make_service(setup)
        incident = make_incident(setup, service, fingerprint=uuid.uuid4().hex * 2)
        setup.commit()
        incident_id, service_id = incident.id, service.id
    try:
        with Session(engine) as a, Session(engine) as b:
            inc_a = a.get_one(Incident, incident_id)
            inc_b = b.get_one(Incident, incident_id)
            inc_a.transition_to(IncidentStatus.INVESTIGATING)
            a.commit()
            inc_b.transition_to(IncidentStatus.ESCALATED)
            with pytest.raises(StaleDataError):
                b.commit()
    finally:
        with engine.begin() as c:
            c.execute(text("DELETE FROM incidents WHERE id = :id"), {"id": incident_id})
            c.execute(text("DELETE FROM services WHERE id = :id"), {"id": service_id})


# --- Async driver -----------------------------------------------------------------------------


async def test_async_session_round_trip(database_url: str) -> None:
    engine = create_async_engine(database_url)
    factory = create_session_factory(engine)
    try:
        async with factory() as s:
            name = f"svc-{uuid.uuid4().hex[:6]}"
            s.add(Service(name=name, environment=Environment.STAGING, owner_team="t"))
            await s.commit()
            found = await s.scalar(select(Service).where(Service.name == name))
            assert found is not None and found.max_replicas == 4
            await s.delete(found)
            await s.commit()
    finally:
        await engine.dispose()


# --- Migrations -------------------------------------------------------------------------------


def test_downgrade_and_upgrade_round_trip(database_url: str, engine: Engine) -> None:
    cfg = alembic_config(database_url)
    command.downgrade(cfg, "base")
    with engine.connect() as c:
        assert "incidents" not in inspect(c).get_table_names()
    command.upgrade(cfg, "head")
    with engine.connect() as c:
        assert "incidents" in inspect(c).get_table_names()
