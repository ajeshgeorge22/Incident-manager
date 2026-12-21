"""The recovery plan, the human approval gate, and what was executed."""

from __future__ import annotations

from typing import Any
from uuid import UUID

import streamlit as st

from dashboard import session
from dashboard.client import ApiError, Decision, PlanRef
from dashboard.display import action_stage, duration, humanise, parameters, plain, when

_DONE: dict[Decision, str] = {
    "approve": "Plan approved. SentinelAI checks the approval again, then runs these actions.",
    "reject": "Plan rejected. No remediation will run and the incident will be closed.",
    "request-changes": "Changes requested. A new plan version will need its own approval.",
}


def render_plan(incident_id: UUID, detail: dict[str, Any], investigation: dict[str, Any]) -> None:
    plans = session.client().recovery_plan(incident_id)
    plan = plans["current"]
    if plan is None:
        st.info("No recovery plan has been proposed yet.")
        return
    executions = session.client().execution(incident_id)["executions"]
    _plan(plan, executions)
    if plan["awaiting_decision"]:
        st.divider()
        _decision_form(incident_id, detail, plan, investigation)
    elif plan["decision"]:
        _decision(plan["decision"])
    for old in plans["previous_versions"]:
        with st.expander(f"Earlier version {old['version']}: {humanise(old['status'])}"):
            st.text(old["summary"])
            if old["decision"]:
                _decision(old["decision"])


def _plan(plan: dict[str, Any], executions: list[dict[str, Any]]) -> None:
    body = plan["plan"]
    st.subheader(f"Version {plan['version']}: {plain(plan['summary'])}")
    row = st.columns(3)
    row[0].metric("Overall risk", humanise(plan["overall_risk"]))
    row[1].metric("Actions", len(body["actions"]))
    estimate = sum(a["estimated_duration_seconds"] for a in body["actions"])
    row[2].metric("Estimated time", duration(estimate))
    st.markdown(f"**Why this plan:** {plain(body['rationale'])}")
    if body.get("operator_feedback_addressed"):
        st.markdown(f"**Your feedback:** {plain(body['operator_feedback_addressed'])}")

    for action in body["actions"]:
        with st.container(border=True):
            st.markdown(f"**{action['action_id']}. {plain(action['description'])}**")
            st.markdown(action_stage(action["action_id"], plan, executions))
            rows = {
                "Action": humanise(action["action_type"]),
                "Target service": action["target_service"],
                "Parameters": parameters(action),
                "Risk": humanise(action["risk_level"]),
                "Expected outcome": action["expected_outcome"],
                "Must be true first": "; ".join(action["preconditions"]) or "none",
                "Possible side effects": "; ".join(action["side_effects"]) or "none listed",
                "How it is verified": action["verification_procedure"],
                "How it is undone": action["rollback_procedure"],
                "Permissions": ", ".join(action["required_permissions"]) or "none",
            }
            st.table([{"Field": k, "Value": plain(v)} for k, v in rows.items()])
    if body["alternatives_considered"]:
        with st.expander("Alternatives considered"):
            st.dataframe(
                [
                    {"Alternative": a["summary"], "Why not": a["reason_not_selected"]}
                    for a in body["alternatives_considered"]
                ],
                hide_index=True,
                width="stretch",
            )
    st.caption(f"Plan fingerprint (SHA-256): {plan['plan_hash']}")


def _decision(decision: dict[str, Any]) -> None:
    st.markdown(
        f"**{humanise(decision['decision'])}** by {plain(decision['approver_id'])} "
        f"({plain(decision['approver_role'])}) at {plain(when(decision['decided_at']))} UTC"
    )
    if decision["comment"]:
        st.text(f"Comment: {decision['comment']}")


# --- the approval gate ---------------------------------------------------------------------------


def _decision_form(
    incident_id: UUID,
    detail: dict[str, Any],
    plan: dict[str, Any],
    investigation: dict[str, Any],
) -> None:
    st.subheader("Your decision")
    diagnosis = investigation["diagnosis"]
    if diagnosis is not None:
        primary = diagnosis["primary_hypothesis"]
        st.markdown(
            f"{detail['severity']} on {plain(detail['service'])}. "
            f"{humanise(primary['status'])} cause ({primary['confidence']:.0%} confidence, "
            f"{len(primary['supporting_evidence'])} pieces of evidence): "
            f"{plain(primary['statement'])}"
        )
    user = session.user()
    if not user.can_respond:
        st.info("Your role can view this plan but not decide on it.")
        return

    # Bound now, while this plan is being drawn. A click sends the version and hash the operator
    # was looking at, even if a newer plan has appeared since; the API then refuses it.
    shown = PlanRef(plan["version"], plan["plan_hash"])
    key = f"{incident_id}-{shown.plan_hash}"
    with st.form(f"decision-{key}"):
        if user.can_approve:
            st.checkbox(
                f"I have reviewed version {shown.version} and its {len(plan['plan']['actions'])} "
                "actions",
                key=f"reviewed-{key}",
            )
        st.text_area(
            "Comment (required to reject or request changes)", key=f"comment-{key}", max_chars=2000
        )
        columns = st.columns(3)
        if user.can_approve:
            columns[0].form_submit_button(
                "Approve and run",
                type="primary",
                on_click=_decide,
                args=(incident_id, "approve", shown, key),
            )
        columns[1].form_submit_button(
            "Request changes", on_click=_decide, args=(incident_id, "request-changes", shown, key)
        )
        columns[2].form_submit_button(
            "Reject", on_click=_decide, args=(incident_id, "reject", shown, key)
        )
    if not user.can_approve:
        st.caption("Only an approver can approve. You can reject the plan or request changes.")


def _decide(incident_id: UUID, decision: Decision, shown: PlanRef, key: str) -> None:
    comment = str(st.session_state.get(f"comment-{key}", ""))
    if decision == "approve" and not st.session_state.get(f"reviewed-{key}"):
        session.flash("error", "Tick the box to confirm you have reviewed the plan.")
        return
    if decision != "approve" and not comment.strip():
        session.flash("error", "Add a comment that says why.")
        return
    try:
        result = session.client().decide(incident_id, decision, shown, comment)
    except ApiError as exc:
        session.flash("error", f"The decision was not accepted: {exc.message}")
        return
    note = _DONE[decision]
    if result["workflow"] == "resume_deferred":
        note += " The job queue is unavailable, so this will continue once it is back."
    session.flash("success", note)


# --- execution -----------------------------------------------------------------------------------


def render_execution(incident_id: UUID) -> None:
    view = session.client().execution(incident_id)
    if not view["executions"]:
        st.info("Nothing has been executed for this incident.")
    else:
        st.dataframe(
            [
                {
                    "Action": e["action_id"],
                    "Type": humanise(e["action_type"]) + (" (undo)" if e["is_rollback"] else ""),
                    "Target": e["target_service"],
                    "Status": humanise(e["status"]),
                    "Attempts": e["attempts"],
                    "Started (UTC)": when(e["started_at"]),
                    "Output": ", ".join(f"{k}={v}" for k, v in e["output"].items()),
                    "Error": e["error"] or "",
                    "Mode": "Simulated" if e["simulated"] else "Real",
                }
                for e in view["executions"]
            ],
            hide_index=True,
            width="stretch",
        )
    result = view["verification"]
    st.subheader("Recovery check")
    if result is None:
        st.caption("Recovery is checked after the actions have run.")
        return
    if result["recovered"]:
        st.success(f"Recovered: verified at {when(result['verified_at'])} UTC.")
    else:
        st.error("Not recovered: at least one check failed.")
    st.dataframe(
        [
            {
                "Check": c["name"],
                "Expected": c["expected"],
                "Observed": c["observed"],
                "Result": "✅ Passed" if c["passed"] else "❌ Failed",
            }
            for c in result["checks"]
        ],
        hide_index=True,
        width="stretch",
    )
    st.caption(plain(result["notes"]))
