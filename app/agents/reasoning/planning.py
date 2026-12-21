"""LLM-assisted choice among *pre-validated* recovery plans.

The rule-based planner builds every plan its playbooks allow and drops any the remediation
registry rejects. The LLM sees only those survivors, labelled P1..Pn, and picks one, explaining
why in the light of the diagnosis, the runbooks and any operator feedback. It cannot edit actions,
parameters or targets, so whatever it picks is already allowlisted and within limits; the human
approval gate still follows.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

from app.agents.reasoning.common import GroundingError, LLMCallRecord, consult
from app.llm.base import LLMProvider, LLMRequest
from app.llm.safety import UNTRUSTED_DATA_NOTICE, invented_numbers, render_evidence
from app.schemas.diagnosis import Diagnosis
from app.schemas.evidence import RunbookReference
from app.schemas.recovery import RecoveryPlan

AGENT = "recovery_planner"


class PlanChoice(BaseModel):
    selected_option: str = Field(
        description='The option label, e.g. "P1".', pattern=r"^P[0-9]{1,2}$"
    )
    rationale: str = Field(
        description="Why this option is the safest effective choice.", max_length=2500
    )
    risks: list[str] = Field(
        description="Operational risks and side effects to watch.", max_length=8
    )


SYSTEM = f"""You are the recovery planning agent of SentinelAI. A human operator will review and
approve or reject whatever you recommend; you cannot execute anything.

Choose exactly one of the candidate recovery plans. Every candidate has already been validated
against the remediation allowlist and the service's limits. You cannot change their actions.

Prefer, in order: the plan that removes the diagnosed cause, the narrowest change, the lowest
risk, the easiest rollback. Operator feedback from an authorised responder states what they want
changed since the last proposal; follow its intent when the candidates allow it. Do not add
numbers, versions or timings that are not in the candidates or the diagnosis.

{UNTRUSTED_DATA_NOTICE}"""


def _option(plan: RecoveryPlan) -> dict[str, object]:
    return {
        "summary": plan.summary,
        "overall_risk": plan.overall_risk.value,
        "rule_based_rationale": plan.rationale,
        "actions": [
            {
                "type": a.action_type.value,
                "target": a.target_service,
                "parameters": a.parameters,
                "risk": a.risk_level.value,
                "expected_outcome": a.expected_outcome,
                "rollback": a.rollback_procedure,
                "side_effects": a.side_effects,
            }
            for a in plan.actions
        ],
    }


class PlanSelector:
    name = AGENT

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def choose(
        self,
        *,
        candidates: list[RecoveryPlan],
        diagnosis: Diagnosis,
        runbooks: list[RunbookReference],
        operator_feedback: str | None,
    ) -> tuple[RecoveryPlan, LLMCallRecord]:
        options = {f"P{i}": plan for i, plan in enumerate(candidates, 1)}
        primary = diagnosis.primary_hypothesis
        diagnosis_view = {
            "statement": primary.statement,
            "category": primary.category.value,
            "status": primary.status.value,
            "confidence": primary.confidence,
        }
        candidates_json = json.dumps({k: _option(p) for k, p in options.items()}, indent=1).replace(
            "<", "\\u003c"
        )
        feedback_json = (
            json.dumps(operator_feedback).replace("<", "\\u003c") if operator_feedback else "none"
        )
        user = "\n\n".join(
            [
                f"<diagnosis>\n{json.dumps(diagnosis_view).replace('<', '\\u003c')}\n</diagnosis>",
                f"<operator_feedback>\n{feedback_json}\n</operator_feedback>",
                f"<candidates>\n{candidates_json}\n</candidates>",
                render_evidence(
                    [
                        {"evidence_id": r.evidence_id, "runbook": r.title, "excerpt": r.excerpt}
                        for r in runbooks
                    ]
                ),
                "Select one option.",
            ]
        )
        reference = user

        def accept(choice: PlanChoice) -> RecoveryPlan:
            plan = options.get(choice.selected_option)
            if plan is None:
                raise GroundingError(
                    f"unknown option {choice.selected_option!r}; valid: {sorted(options)}"
                )
            invented = invented_numbers(" ".join([choice.rationale, *choice.risks]), reference)
            if invented:
                raise GroundingError(
                    f"rationale introduces figures not in the inputs: {sorted(invented)}"
                )
            rationale = choice.rationale.strip()
            if choice.risks:
                rationale += "\nRisks to watch: " + "; ".join(r.strip() for r in choice.risks)
            return plan.model_copy(update={"rationale": rationale[:8000]})

        draft = PlanChoice(
            selected_option="P1",
            rationale=candidates[0].rationale,
            risks=[e for a in candidates[0].actions for e in a.side_effects][:8],
        )
        result, record = await consult(
            self._llm,
            LLMRequest(agent=AGENT, system=SYSTEM, user=user, schema=PlanChoice, draft=draft),
            accept,
        )
        if result is None:
            return candidates[0], record
        return result, record
