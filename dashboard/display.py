"""Pure display logic (no Streamlit): labels, durations, action stages and text safety."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

RESPONDER_ROLES = frozenset({"responder", "approver", "admin"})
APPROVER_ROLES = frozenset({"approver", "admin"})

#: Statuses in which the workflow is still moving on its own, so the page refreshes itself.
WORKING = frozenset(
    {
        "DETECTED",
        "INVESTIGATING",
        "DIAGNOSING",
        "PLANNING",
        "APPROVED",
        "EXECUTING",
        "ROLLING_BACK",
        "VERIFYING",
        "RESOLVED",
    }
)

STATUS_ICONS = {
    "AWAITING_APPROVAL": "✋",
    "ESCALATED": "🚨",
    "RESOLVED": "✅",
    "CLOSED": "✔️",
}


def status_label(status: str) -> str:
    return f"{STATUS_ICONS.get(status, '⏳')} {humanise(status)}"


def approval_label(approval: str | None, status: str, can_approve: bool) -> str:
    """The Approval column: where the newest recovery plan stands, and what to do about it."""
    if approval is None:
        return "No plan yet" if status in WORKING else "No plan"
    if approval == "AWAITING_APPROVAL":
        if status != "AWAITING_APPROVAL":
            return "⚪ Not decided"  # the incident ended or moved on without a decision
        return "👉 Click here to approve" if can_approve else "✋ Waiting for approval"
    icon = {"APPROVED": "✅", "REJECTED": "❌", "CHANGES_REQUESTED": "🔁"}.get(approval, "⚪")
    return f"{icon} {humanise(approval)}"


_ACRONYMS = re.compile(r"(?i)\b(http|api|cpu|db)\b")


def humanise(value: str) -> str:
    text = value.replace("_", " ").strip()
    text = text[:1].upper() + text[1:].lower()
    return _ACRONYMS.sub(lambda m: m[0].upper(), text)


def duration(seconds: float | None) -> str:
    if seconds is None:
        return "–"  # noqa: RUF001 - an en dash reads as "no value"
    if seconds < 60:
        return f"{seconds:.0f} s"
    if seconds < 3600:
        return f"{seconds / 60:.1f} min"
    return f"{seconds / 3600:.1f} h"


def when(value: str | None) -> str:
    if not value:
        return ""
    return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M:%S")


_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+!|<>~$:-])")


def plain(text: object) -> str:
    """Escape text that came from logs, alerts, services or an LLM for use inside Markdown.

    Such text is untrusted: it must not be able to add links, images, headings or styling to the
    page an operator bases an approval on.
    """
    return _MARKDOWN.sub(r"\\\1", " ".join(str(text).split()))


def inert_markdown(document: str) -> str:
    """Keep a report's own layout but disable links, images and raw HTML inside it.

    The postmortem is Markdown built by SentinelAI around text that can come from logs. An image
    would make the operator's browser call an address chosen by whoever wrote the log line.
    """
    text = document.replace("<", "&lt;").replace("![", "!\\[").replace("](", "]\\(")
    text = re.sub(r"^(\s{0,3})\[", r"\1\\[", text, flags=re.MULTILINE)  # reference definitions
    # Streamlit colour/icon directives and LaTeX
    text = re.sub(r":(\w[\w-]*)\[", r"\:\1[", text).replace("$", "\\$")
    text = re.sub(r"(?i)\b(https?|ftp)://", "\\1:\u200b//", text)
    return re.sub(r"(?i)\bwww\.", "www\u200b.", text)


# --- proposed vs approved vs executed ---

PROPOSED = "🔵 Proposed: not approved, has not run"
APPROVED = "🟣 Approved: has not run yet"
REJECTED = "⚪ Not approved: will not run"
_EXECUTED = {
    "PENDING": APPROVED,
    "RUNNING": "🟠 Running",
    "SUCCEEDED": "🟢 Executed successfully",
    "FAILED": "🔴 Executed and failed",
    "TIMED_OUT": "🔴 Timed out",
    "SKIPPED": "⚪ Skipped",
    "ROLLED_BACK": "🟤 Executed, then undone",
}


def action_stage(action_id: str, plan: dict[str, Any], executions: list[dict[str, Any]]) -> str:
    """Where one action of ``plan`` stands. Only runs of this exact plan (by hash) count."""
    runs = [
        e for e in executions if e["action_id"] == action_id and e["plan_hash"] == plan["plan_hash"]
    ]
    if any(e["is_rollback"] and e["status"] == "SUCCEEDED" for e in runs):
        return _EXECUTED["ROLLED_BACK"]
    forward = [e for e in runs if not e["is_rollback"]]
    if forward:
        status = str(forward[-1]["status"])
        return _EXECUTED.get(status, humanise(status))
    decision = (plan.get("decision") or {}).get("decision")
    if decision == "APPROVED":
        return APPROVED
    if decision is not None or not plan.get("awaiting_decision"):
        return REJECTED
    return PROPOSED


def parameters(action: dict[str, Any]) -> str:
    return ", ".join(f"{k} = {v}" for k, v in (action.get("parameters") or {}).items()) or "none"


def evidence_kind(evidence_id: str) -> str:
    return evidence_id.split(":", 1)[0]
