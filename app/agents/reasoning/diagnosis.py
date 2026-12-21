"""LLM-assisted root-cause diagnosis.

The model proposes and ranks hypotheses with cited evidence. It does **not** set hypothesis status
or decide whether evidence is sufficient: those come from :mod:`app.policy.hypotheses`, applied to
the evidence the model cited. Confidence is capped by how many independent kinds of evidence back
it. Citations of unknown, non-observational (runbook, past incident) or injection-flagged evidence
reject the whole answer.
"""

from __future__ import annotations

import json

from pydantic import BaseModel, Field

from app.agents.log_analysis import EvidenceBundle, current_episode
from app.agents.reasoning.common import GroundingError, LLMCallRecord, consult, evidence_records
from app.core.enums import EvidenceKind, HypothesisStatus, IncidentCategory
from app.llm.base import LLMProvider, LLMRequest
from app.llm.safety import UNTRUSTED_DATA_NOTICE, flagged_ids, render_evidence, ungrounded
from app.policy.hypotheses import (
    diverse_evidence,
    evidence_is_sufficient,
    pre_remediation_status,
)
from app.schemas.base import evidence_kind
from app.schemas.diagnosis import Diagnosis, Fact, Hypothesis
from app.schemas.evidence import RunbookReference
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis

AGENT = "diagnosis"
OBSERVATIONAL = frozenset(
    {
        EvidenceKind.LOG,
        EvidenceKind.METRIC,
        EvidenceKind.TRACE,
        EvidenceKind.DEPLOYMENT,
        EvidenceKind.CONFIG,
    }
)
MAX_CONFIDENCE = 0.9


class HypothesisDraft(BaseModel):
    statement: str = Field(
        description="One or two sentences: what failed and why.", max_length=2000
    )
    category: IncidentCategory
    supporting_evidence: list[str] = Field(
        description="evidence_id values that support it", max_length=30
    )
    contradicting_evidence: list[str] = Field(
        description="evidence_id values that argue against it", max_length=30
    )
    impacted_components: list[str] = Field(max_length=10)
    confidence: float = Field(ge=0, le=1)
    justification: str = Field(
        description="Brief explanation of the evidence link.", max_length=1500
    )


class FactDraft(BaseModel):
    statement: str = Field(description="Directly observed, not inferred.", max_length=300)
    evidence_ids: list[str] = Field(max_length=10)


class DiagnosisDraft(BaseModel):
    hypotheses: list[HypothesisDraft] = Field(
        description="Most likely first.", min_length=1, max_length=8
    )
    confirmed_facts: list[FactDraft] = Field(max_length=20)
    recommended_next_steps: list[str] = Field(max_length=10)


SYSTEM = f"""You are the root-cause diagnosis agent of SentinelAI, an incident management platform
used by site reliability engineers.

Your job: explain the incident using only the retrieved evidence.

Rules:
- Cite evidence by its exact evidence_id. Never cite an ID that is not in <evidence>.
- Support a hypothesis only with observations: log, metric, trace, deploy or config evidence.
  Runbooks and past incidents are background knowledge, never proof of what happened now.
- Distinguish facts (directly observed) from hypotheses (inferred). Do not call a hypothesis
  confirmed: confirmation happens only after a fix is verified.
- List evidence that contradicts each hypothesis. A normal metric can rule a cause out.
- Calibrate confidence: below 0.5 unless several independent kinds of evidence agree.
- Consider the rule-based screening, but disagree with it when the evidence does.
- If the evidence is not enough to explain the incident, say so through low confidence and
  give concrete next investigation steps.

{UNTRUSTED_DATA_NOTICE}"""


def _rules_draft(diagnosis: Diagnosis) -> DiagnosisDraft:
    return DiagnosisDraft(
        hypotheses=[
            HypothesisDraft(
                statement=h.statement[:2000],
                category=h.category,
                supporting_evidence=diverse_evidence(h.supporting_evidence, 30),
                contradicting_evidence=diverse_evidence(h.contradicting_evidence, 30),
                impacted_components=h.impacted_components[:10],
                confidence=h.confidence,
                justification=(h.reasoning or "rule-based signature match")[:1500],
            )
            for h in diagnosis.all_hypotheses[:8]
        ],
        confirmed_facts=[
            FactDraft(statement=f.statement, evidence_ids=f.evidence_ids[:10])
            for f in diagnosis.confirmed_facts[:20]
        ],
        recommended_next_steps=diagnosis.recommended_next_steps[:10],
    )


class DiagnosisReasoner:
    name = AGENT

    def __init__(self, llm: LLMProvider) -> None:
        self._llm = llm

    async def run(
        self,
        *,
        incident: Incident,
        analysis: LogAnalysis,
        bundle: EvidenceBundle,
        runbooks: list[RunbookReference],
        rules: Diagnosis,
    ) -> tuple[Diagnosis, LLMCallRecord]:
        current = current_episode(bundle, analysis.metric_anomalies)
        records = evidence_records(current, runbooks)
        # Not citable: instruction-like text, and problems from before this incident began.
        flagged = flagged_ids(records) | (set(bundle.evidence_ids()) - set(current.evidence_ids()))
        retrieved = set(analysis.evidence_index) | {r.evidence_id for r in runbooks}
        observational = {e for e in retrieved if evidence_kind(e) in OBSERVATIONAL} - flagged

        user = "\n\n".join(
            [
                "<incident>\n"
                + render_evidence(
                    [
                        {
                            "evidence_id": "incident:current",
                            **incident.model_dump(
                                mode="json", exclude={"incident_id", "fingerprint"}
                            ),
                        }
                    ]
                )
                + "\n</incident>",
                "<rule_based_screening>\n"
                + json.dumps(
                    [
                        {
                            "statement": h.statement,
                            "category": h.category.value,
                            "confidence": h.confidence,
                            "supporting": h.supporting_evidence,
                            "contradicting": h.contradicting_evidence,
                        }
                        for h in rules.all_hypotheses
                    ],
                    indent=1,
                ).replace("<", "\\u003c")
                + "\n</rule_based_screening>",
                "<anomalies_detected>\n"
                + json.dumps(
                    [
                        {
                            "metric": a.metric,
                            "baseline": a.baseline,
                            "observed": a.observed,
                            "evidence_ids": a.evidence_ids,
                        }
                        for a in analysis.metric_anomalies
                    ]
                )
                + "\n</anomalies_detected>",
                render_evidence(records),
                "Diagnose the incident. Rank hypotheses, most likely first.",
            ]
        )

        def accept(draft: DiagnosisDraft) -> Diagnosis:
            return build_diagnosis(
                incident, draft, observational=observational, retrieved=retrieved - flagged
            )

        result, record = await consult(
            self._llm,
            LLMRequest(
                agent=AGENT,
                system=SYSTEM,
                user=user,
                schema=DiagnosisDraft,
                draft=_rules_draft(rules),
            ),
            accept,
        )
        return (result or rules), record


def build_diagnosis(
    incident: Incident, draft: DiagnosisDraft, *, observational: set[str], retrieved: set[str]
) -> Diagnosis:
    """Turn an LLM draft into a policy-conformant Diagnosis, or raise GroundingError."""
    scored: list[tuple[float, HypothesisDraft, HypothesisStatus]] = []
    for h in draft.hypotheses:
        bad = ungrounded([*h.supporting_evidence, *h.contradicting_evidence], observational)
        if bad:
            raise GroundingError(
                "hypothesis cites evidence that is unknown, non-observational or flagged: "
                f"{sorted(bad)}"
            )
        if set(h.supporting_evidence) & set(h.contradicting_evidence):
            raise GroundingError("the same evidence is cited as supporting and contradicting")
        kinds = {evidence_kind(e) for e in h.supporting_evidence}
        cap = min(MAX_CONFIDENCE, 0.35 + 0.2 * len(kinds)) if kinds else 0.3
        status, confidence = pre_remediation_status(
            h.supporting_evidence, h.contradicting_evidence, min(h.confidence, cap)
        )
        scored.append((round(confidence, 3), h, status))

    scored.sort(key=lambda item: item[0], reverse=True)
    hypotheses = [
        Hypothesis(
            hypothesis_id=f"H{i}",
            statement=h.statement,
            category=h.category,
            status=status,
            confidence=confidence,
            supporting_evidence=list(dict.fromkeys(h.supporting_evidence)),
            contradicting_evidence=list(dict.fromkeys(h.contradicting_evidence)),
            impacted_components=h.impacted_components,
            reasoning=h.justification,
        )
        for i, (confidence, h, status) in enumerate(scored, 1)
    ]
    for fact in draft.confirmed_facts:
        bad = ungrounded(fact.evidence_ids, retrieved)
        if bad or not fact.evidence_ids:
            raise GroundingError(f"fact cites unknown or flagged evidence: {sorted(bad)}")
    primary = hypotheses[0]
    sufficient = evidence_is_sufficient(primary)
    steps = [s[:500] for s in draft.recommended_next_steps]
    if not sufficient and not steps:
        steps = [
            "Collect more evidence for the affected service and its dependencies before remediating"
        ]
    return Diagnosis(
        incident_id=incident.incident_id,
        primary_hypothesis=primary,
        alternative_hypotheses=hypotheses[1:],
        confirmed_facts=[
            Fact(statement=f.statement, evidence_ids=f.evidence_ids) for f in draft.confirmed_facts
        ],
        evidence_sufficient=sufficient,
        recommended_next_steps=steps,
    )
