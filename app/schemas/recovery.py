"""Recovery plan produced by the Recovery Planning Agent.

The plan hash (:func:`compute_plan_hash`) binds a human approval to this exact content. Any edit
to any field, including descriptions the approver read, produces a different hash and makes
earlier approvals invalid.
"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from pydantic import Field, model_validator

from app.core.enums import ActionType, RiskLevel
from app.core.hashing import content_hash
from app.schemas.base import FrozenModel, LongText, ShortText, UtcDatetime, utcnow

ParamValue = str | int | float | bool
MAX_ACTIONS_PER_PLAN = 10

ActionId = Annotated[str, Field(pattern=r"^A[0-9]{1,3}$")]


class RecoveryAction(FrozenModel):
    action_id: ActionId
    action_type: ActionType
    description: ShortText
    target_service: str = Field(min_length=1, max_length=100)
    parameters: dict[str, ParamValue] = Field(default_factory=dict, max_length=20)
    expected_outcome: ShortText
    risk_level: RiskLevel
    preconditions: list[ShortText] = Field(default_factory=list, max_length=10)
    estimated_duration_seconds: int = Field(gt=0, le=3600)
    verification_procedure: ShortText
    rollback_procedure: ShortText
    required_permissions: list[str] = Field(default_factory=list, max_length=10)
    side_effects: list[ShortText] = Field(default_factory=list, max_length=10)


class AlternativeStrategy(FrozenModel):
    summary: ShortText
    reason_not_selected: ShortText


class RecoveryPlan(FrozenModel):
    plan_id: UUID = Field(default_factory=uuid4)
    incident_id: UUID
    version: int = Field(ge=1)
    created_at: UtcDatetime = Field(default_factory=utcnow)
    summary: ShortText
    rationale: LongText
    addresses_hypothesis_id: str = Field(pattern=r"^H[0-9]{1,3}$")
    actions: list[RecoveryAction] = Field(min_length=1, max_length=MAX_ACTIONS_PER_PLAN)
    overall_risk: RiskLevel
    alternatives_considered: list[AlternativeStrategy] = Field(default_factory=list, max_length=5)
    operator_feedback_addressed: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _actions_are_consistent(self) -> RecoveryPlan:
        ids = [a.action_id for a in self.actions]
        if len(ids) != len(set(ids)):
            raise ValueError("action_id values must be unique within a plan")
        highest = max(_RISK_ORDER[a.risk_level] for a in self.actions)
        if _RISK_ORDER[self.overall_risk] < highest:
            raise ValueError("overall_risk cannot be lower than the riskiest action")
        return self


_RISK_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}


def compute_plan_hash(plan: RecoveryPlan) -> str:
    """SHA-256 over the canonical JSON of the whole plan."""
    return content_hash(plan)
