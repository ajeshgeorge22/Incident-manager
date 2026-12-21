"""Domain enumerations shared by API schemas, database models and agents.

``StrEnum`` values are persisted as plain strings, so the values are part of the database contract.
Do not rename a value without a migration.
"""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    """Incident severity. ``INFO`` routes to the non-remediation closure path."""

    SEV1 = "SEV1"  # critical service outage
    SEV2 = "SEV2"  # major service degradation
    SEV3 = "SEV3"  # moderate service degradation
    SEV4 = "SEV4"  # minor operational issue
    INFO = "INFO"  # informational, no remediation


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class IncidentCategory(StrEnum):
    APPLICATION_FAILURE = "APPLICATION_FAILURE"
    HIGH_CPU = "HIGH_CPU"
    HIGH_MEMORY = "HIGH_MEMORY"
    DATABASE_CONNECTIVITY = "DATABASE_CONNECTIVITY"
    API_LATENCY = "API_LATENCY"
    HTTP_5XX = "HTTP_5XX"
    NETWORK_CONNECTIVITY = "NETWORK_CONNECTIVITY"
    DEPLOYMENT_FAILURE = "DEPLOYMENT_FAILURE"
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    INFRASTRUCTURE_FAILURE = "INFRASTRUCTURE_FAILURE"
    UNKNOWN = "UNKNOWN"


class Environment(StrEnum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class DetectionSource(StrEnum):
    ALERTMANAGER = "ALERTMANAGER"
    LOKI_RULER = "LOKI_RULER"
    WEBHOOK = "WEBHOOK"
    SIMULATOR = "SIMULATOR"
    MANUAL = "MANUAL"


class IncidentStatus(StrEnum):
    """Lifecycle states. Allowed transitions live in :mod:`app.core.state_machine`."""

    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    DIAGNOSING = "DIAGNOSING"
    PLANNING = "PLANNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    EXECUTING = "EXECUTING"
    ROLLING_BACK = "ROLLING_BACK"
    VERIFYING = "VERIFYING"
    ESCALATED = "ESCALATED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class EvidenceKind(StrEnum):
    """Evidence types. The value is also the prefix of an evidence ID (``log:...``)."""

    LOG = "log"
    METRIC = "metric"
    TRACE = "trace"
    DEPLOYMENT = "deploy"
    CONFIG = "config"
    HISTORICAL_INCIDENT = "incident"
    RUNBOOK = "runbook"


class HypothesisStatus(StrEnum):
    CONFIRMED = "CONFIRMED"  # supported by independent evidence, nothing contradicts it
    PROBABLE = "PROBABLE"  # evidence supports it, not yet confirmed
    UNVERIFIED = "UNVERIFIED"  # plausible but lacks supporting evidence


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ActionType(StrEnum):
    """Remediation actions the tool registry can support. Anything else is rejected."""

    RESTART_SERVICE = "RESTART_SERVICE"
    SCALE_SERVICE = "SCALE_SERVICE"
    ROLLBACK_DEPLOYMENT = "ROLLBACK_DEPLOYMENT"
    CLEAR_CACHE = "CLEAR_CACHE"
    RECONNECT_DATABASE = "RECONNECT_DATABASE"
    DISABLE_FEATURE_FLAG = "DISABLE_FEATURE_FLAG"
    APPLY_CONFIG_CHANGE = "APPLY_CONFIG_CHANGE"  # only allowlisted keys per service


class PlanStatus(StrEnum):
    PROPOSED = "PROPOSED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"
    SUPERSEDED = "SUPERSEDED"
    EXECUTING = "EXECUTING"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"


class ApprovalDecision(StrEnum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    CHANGES_REQUESTED = "CHANGES_REQUESTED"


class ExecutionStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    SKIPPED = "SKIPPED"
    ROLLED_BACK = "ROLLED_BACK"


class Role(StrEnum):
    """RBAC roles. ``INGEST`` is a service principal and can never approve."""

    VIEWER = "viewer"
    RESPONDER = "responder"
    APPROVER = "approver"
    ADMIN = "admin"
    INGEST = "ingest"


class ActorType(StrEnum):
    USER = "user"
    AGENT = "agent"
    SYSTEM = "system"
    SERVICE = "service"
