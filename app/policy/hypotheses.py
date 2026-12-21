"""Hypothesis status and evidence-sufficiency policy.

The schema (:mod:`app.schemas.diagnosis`) rejects impossible combinations. This module chooses a
status from the evidence and applies one more rule from SRE practice: before remediation has
been verified, a root cause can be at most ``PROBABLE``. :func:`promote_after_recovery` upgrades
it to ``CONFIRMED`` once a fix aimed at that cause measurably restored service.
"""

from __future__ import annotations

from app.core.enums import HypothesisStatus
from app.schemas.base import evidence_kind
from app.schemas.diagnosis import (
    CONFIRMED_MIN_CONFIDENCE,
    CONFIRMED_MIN_EVIDENCE_KINDS,
    UNVERIFIED_MAX_CONFIDENCE,
    Diagnosis,
    Hypothesis,
)

#: Minimum confidence of a PROBABLE primary hypothesis for planning to proceed.
SUFFICIENT_CONFIDENCE = 0.6


def diverse_evidence(evidence_ids: list[str], limit: int) -> list[str]:
    """Trim a citation list to ``limit`` while keeping every kind of evidence represented.

    A plain ``ids[:limit]`` lets a flood of one kind (hundreds of identical error logs) push out
    the metric, trace and deployment citations, which both hides the reasoning and lowers the
    confidence that depends on independent evidence kinds. Kinds are interleaved round-robin in
    order of first appearance; order within a kind is preserved.
    """
    unique = list(dict.fromkeys(evidence_ids))
    if len(unique) <= limit:
        return unique
    by_kind: dict[str, list[str]] = {}
    for evidence_id in unique:
        by_kind.setdefault(evidence_id.split(":", 1)[0], []).append(evidence_id)
    queues = list(by_kind.values())
    picked: list[str] = []
    while len(picked) < limit:
        for queue in queues:
            if queue and len(picked) < limit:
                picked.append(queue.pop(0))
    return picked


def pre_remediation_status(
    supporting: list[str], contradicting: list[str], confidence: float
) -> tuple[HypothesisStatus, float]:
    """Return (status, confidence) for a hypothesis before any fix has been verified."""
    if supporting and not contradicting:
        return HypothesisStatus.PROBABLE, confidence
    if supporting and contradicting:
        # Mixed evidence: keep as PROBABLE only if support clearly dominates.
        if len(supporting) >= 2 * len(contradicting):
            return HypothesisStatus.PROBABLE, min(confidence, 0.6)
    return HypothesisStatus.UNVERIFIED, min(confidence, UNVERIFIED_MAX_CONFIDENCE)


def evidence_is_sufficient(diagnosis_primary: Hypothesis) -> bool:
    return (
        diagnosis_primary.status in (HypothesisStatus.PROBABLE, HypothesisStatus.CONFIRMED)
        and diagnosis_primary.confidence >= SUFFICIENT_CONFIDENCE
    )


def can_confirm(hypothesis: Hypothesis) -> bool:
    kinds = {evidence_kind(e) for e in hypothesis.supporting_evidence}
    return len(kinds) >= CONFIRMED_MIN_EVIDENCE_KINDS and not hypothesis.contradicting_evidence


def promote_after_recovery(
    diagnosis: Diagnosis, recovered: bool, addressed_id: str
) -> HypothesisStatus:
    """Root-cause status for the postmortem.

    CONFIRMED only if a fix aimed at this hypothesis restored service and the evidence rules
    hold. Otherwise the pre-remediation status stands.
    """
    primary = diagnosis.primary_hypothesis
    if recovered and addressed_id == primary.hypothesis_id and can_confirm(primary):
        return HypothesisStatus.CONFIRMED
    return primary.status


__all__ = [
    "CONFIRMED_MIN_CONFIDENCE",
    "SUFFICIENT_CONFIDENCE",
    "can_confirm",
    "evidence_is_sufficient",
    "pre_remediation_status",
    "promote_after_recovery",
]
