"""Shared LangGraph state.

The state holds JSON-compatible data only (``model_dump(mode="json")`` of the Pydantic schemas).
That keeps checkpoints portable and avoids deserializing arbitrary classes from the checkpoint
store. Nodes re-validate what they read through the schemas.

Not in state, deliberately: credentials, approval decisions (always re-read from the database),
and raw alert payloads beyond the triggering event.
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict

JsonDict = dict[str, Any]


def merge_by_evidence_id(
    current: list[JsonDict] | None, update: list[JsonDict] | None
) -> list[JsonDict]:
    """Accumulate evidence across investigation attempts without duplicates (newest wins)."""
    merged: dict[str, JsonDict] = {e["evidence_id"]: e for e in current or []}
    merged.update({e["evidence_id"]: e for e in update or []})
    return list(merged.values())


class IncidentState(TypedDict, total=False):
    # --- identity / input ------------------------------------------------------------------
    incident_id: str
    event_payload: JsonDict

    # --- detection -------------------------------------------------------------------------
    incident_details: JsonDict  # schemas.Incident
    incident_severity: str
    incident_category: str
    detected_category: str  # as classified at detection; never rewritten by diagnosis
    affected_services: list[str]  # service + dependencies
    alert_name: str
    alert_started_at: str

    # --- investigation -----------------------------------------------------------------------
    investigation_window: JsonDict  # {"start": iso, "end": iso}
    retrieved_logs: Annotated[list[JsonDict], merge_by_evidence_id]
    retrieved_metrics: Annotated[list[JsonDict], merge_by_evidence_id]
    retrieved_traces: Annotated[list[JsonDict], merge_by_evidence_id]
    deployments: Annotated[list[JsonDict], merge_by_evidence_id]
    historical_incidents: Annotated[list[JsonDict], merge_by_evidence_id]
    runbooks: list[JsonDict]  # schemas.RunbookReference, latest retrieval
    log_analysis: JsonDict  # schemas.LogAnalysis (latest attempt)
    diagnosis: JsonDict  # schemas.Diagnosis (latest attempt)

    # --- recovery ----------------------------------------------------------------------------
    recovery_plan: JsonDict  # schemas.RecoveryPlan (current version)
    recovery_plan_hash: str
    operator_feedback: str | None
    approval_status: str  # pending | approved | rejected | changes_requested
    approval_metadata: JsonDict
    invalid_resume_count: int
    execution_results: list[JsonDict]
    execution_succeeded: bool
    verification_results: JsonDict
    postmortem: JsonDict

    # --- control -----------------------------------------------------------------------------
    workflow_status: str
    retry_count: int
    replan_count: int
    escalation_reason: str | None
    failure: JsonDict | None
    error_messages: Annotated[list[str], operator.add]
    audit_events: Annotated[list[JsonDict], operator.add]
    llm_calls: Annotated[list[JsonDict], operator.add]  # agents.reasoning.LLMCallRecord
