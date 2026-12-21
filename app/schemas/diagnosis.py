"""Output of the Root Cause Diagnosis Agent.

Status rules are enforced in the schema, not left to the LLM:

* ``CONFIRMED`` needs supporting evidence from at least two independent evidence kinds (for
  example logs and metrics), no contradicting evidence, and confidence of at least 0.8.
* ``PROBABLE`` needs at least one piece of supporting evidence.
* ``UNVERIFIED`` hypotheses are capped at confidence 0.5.
"""

from __future__ import annotations

from uuid import UUID

from pydantic import Field, model_validator

from app.core.enums import HypothesisStatus, IncidentCategory
from app.schemas.base import (
    Confidence,
    EvidenceId,
    LongText,
    SentinelModel,
    ShortText,
    evidence_kind,
)

CONFIRMED_MIN_CONFIDENCE = 0.8
CONFIRMED_MIN_EVIDENCE_KINDS = 2
UNVERIFIED_MAX_CONFIDENCE = 0.5


class Fact(SentinelModel):
    """A statement read directly from evidence, not inferred."""

    statement: ShortText
    evidence_ids: list[EvidenceId] = Field(min_length=1, max_length=20)


class Hypothesis(SentinelModel):
    hypothesis_id: str = Field(pattern=r"^H[0-9]{1,3}$")
    statement: LongText
    category: IncidentCategory
    status: HypothesisStatus
    confidence: Confidence
    supporting_evidence: list[EvidenceId] = Field(default_factory=list, max_length=50)
    contradicting_evidence: list[EvidenceId] = Field(default_factory=list, max_length=50)
    impacted_components: list[str] = Field(default_factory=list, max_length=20)
    reasoning: str = Field(default="", max_length=4000)

    @model_validator(mode="after")
    def _status_matches_evidence(self) -> Hypothesis:
        if self.status is HypothesisStatus.CONFIRMED:
            kinds = {evidence_kind(e) for e in self.supporting_evidence}
            if len(kinds) < CONFIRMED_MIN_EVIDENCE_KINDS:
                raise ValueError(
                    "CONFIRMED requires supporting evidence from at least "
                    f"{CONFIRMED_MIN_EVIDENCE_KINDS} independent evidence kinds"
                )
            if self.contradicting_evidence:
                raise ValueError("CONFIRMED is not allowed while contradicting evidence exists")
            if self.confidence < CONFIRMED_MIN_CONFIDENCE:
                raise ValueError(f"CONFIRMED requires confidence >= {CONFIRMED_MIN_CONFIDENCE}")
        elif self.status is HypothesisStatus.PROBABLE:
            if not self.supporting_evidence:
                raise ValueError("PROBABLE requires at least one supporting evidence ID")
        elif self.confidence > UNVERIFIED_MAX_CONFIDENCE:
            raise ValueError(f"UNVERIFIED confidence must be <= {UNVERIFIED_MAX_CONFIDENCE}")
        return self


class Diagnosis(SentinelModel):
    incident_id: UUID
    primary_hypothesis: Hypothesis
    alternative_hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=10)
    confirmed_facts: list[Fact] = Field(default_factory=list, max_length=50)
    evidence_sufficient: bool
    recommended_next_steps: list[str] = Field(default_factory=list, max_length=20)

    @property
    def all_hypotheses(self) -> list[Hypothesis]:
        return [self.primary_hypothesis, *self.alternative_hypotheses]

    def cited_evidence_ids(self) -> set[str]:
        cited: set[str] = set()
        for h in self.all_hypotheses:
            cited.update(h.supporting_evidence)
            cited.update(h.contradicting_evidence)
        for fact in self.confirmed_facts:
            cited.update(fact.evidence_ids)
        return cited

    @model_validator(mode="after")
    def _ranking_is_consistent(self) -> Diagnosis:
        ids = [h.hypothesis_id for h in self.all_hypotheses]
        if len(ids) != len(set(ids)):
            raise ValueError("hypothesis_id values must be unique")
        top = self.primary_hypothesis.confidence
        if any(h.confidence > top for h in self.alternative_hypotheses):
            raise ValueError("an alternative hypothesis ranks above the primary hypothesis")
        if not self.evidence_sufficient and not self.recommended_next_steps:
            raise ValueError("insufficient evidence requires recommended next investigation steps")
        return self
