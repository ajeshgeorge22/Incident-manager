"""Remediation execution and recovery verification results."""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from app.core.enums import ActionType, ExecutionStatus
from app.schemas.base import EvidenceId, FrozenModel, ShortText, UtcDatetime


class ActionExecutionResult(FrozenModel):
    execution_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    plan_id: UUID
    approval_id: UUID  # every execution is tied to the approval that authorized it
    plan_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    action_id: str = Field(pattern=r"^A[0-9]{1,3}$")
    action_type: ActionType
    target_service: str = Field(max_length=100)
    idempotency_key: str = Field(min_length=16, max_length=200)
    status: ExecutionStatus
    attempts: int = Field(ge=0, le=10)
    started_at: UtcDatetime | None = None
    finished_at: UtcDatetime | None = None
    output: dict[str, Any] = Field(default_factory=dict)
    error: str | None = Field(default=None, max_length=4000)
    simulated: bool = True
    is_rollback: bool = False

    @model_validator(mode="after")
    def _times_are_ordered(self) -> ActionExecutionResult:
        if self.started_at and self.finished_at and self.finished_at < self.started_at:
            raise ValueError("finished_at is before started_at")
        return self


class VerificationCheck(FrozenModel):
    name: ShortText
    query: str = Field(max_length=2000)
    expected: ShortText
    observed: ShortText
    passed: bool
    evidence_id: EvidenceId | None = None


class VerificationResult(FrozenModel):
    incident_id: UUID
    verified_at: UtcDatetime
    recovered: bool
    checks: list[VerificationCheck] = Field(min_length=1, max_length=50)
    notes: str = Field(default="", max_length=2000)

    @model_validator(mode="after")
    def _recovered_requires_all_checks(self) -> VerificationResult:
        if self.recovered and not all(c.passed for c in self.checks):
            raise ValueError("recovered=True requires every verification check to pass")
        return self
