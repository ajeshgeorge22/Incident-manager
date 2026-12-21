"""One incident: summary, workflow, investigation, plan and approval, execution, postmortem.

Text from logs, alerts and the LLM is untrusted. It is shown in tables, ``st.text`` or escaped
Markdown (``plain``), so it cannot add links, images or styling to a page used for approvals.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

import streamlit as st

from dashboard import session
from dashboard.client import ApiError
from dashboard.display import (
    duration,
    evidence_kind,
    humanise,
    inert_markdown,
    plain,
    status_label,
    when,
)
from dashboard.views import recovery
from dashboard.workflow_graph import step_name, steps_taken, workflow_dot


def render(incident_id: UUID) -> None:
    st.button("← Back to the list", on_click=session.close_incident)
    detail = session.client().incident(incident_id)
    _watch(incident_id, detail["status"], detail["updated_at"])
    _header(detail)

    names = [
        "Summary",
        "Workflow",
        "AI investigation",
        "Recovery plan",
        "Execution",
        "Postmortem",
    ]
    if session.user().can_approve:
        names.append("Audit trail")
    opening = session.opening_tab()
    tabs = dict(
        zip(
            names, st.tabs(names, default=opening, key=f"tabs-{incident_id}-{opening}"), strict=True
        )
    )
    events = session.client().timeline(incident_id)
    investigation = session.client().investigation(incident_id)
    with tabs["Summary"]:
        _summary(incident_id, detail, events)
    with tabs["Workflow"]:
        _workflow(detail, events)
    with tabs["AI investigation"]:
        _investigation(investigation)
    with tabs["Recovery plan"]:
        recovery.render_plan(incident_id, detail, investigation)
    with tabs["Execution"]:
        recovery.render_execution(incident_id)
    with tabs["Postmortem"]:
        _postmortem(incident_id)
    if "Audit trail" in tabs:
        with tabs["Audit trail"]:
            _audit(incident_id)


@st.fragment(run_every=4)
def _watch(incident_id: UUID, status: str, updated_at: str) -> None:
    """Reload the page only when the incident changed, so typing a comment is not disturbed."""
    if status == "CLOSED":
        return
    try:
        now = session.client().incident(incident_id)
    except ApiError:
        return  # the next full render reports it
    if (now["status"], now["updated_at"]) != (status, updated_at):
        st.rerun(scope="app")


def _header(detail: dict[str, Any]) -> None:
    st.header(f"{detail['severity']} · {plain(detail['title'])}")
    row = st.columns([2.2, 1, 1.1, 1])  # "Awaiting approval" must fit
    row[0].metric("Status", status_label(detail["status"]))
    timings = detail["timings"]
    row[1].metric("Time to detect", duration(timings["time_to_detect"]))
    row[2].metric("Time to acknowledge", duration(timings["time_to_acknowledge"]))
    row[3].metric("Time to resolve", duration(timings["time_to_resolve"]))
    if detail["status"] == "AWAITING_APPROVAL":
        st.warning("A recovery plan is waiting for a decision. Nothing runs until it is approved.")
    if detail["escalation_reason"]:
        st.error(f"Handed over to people: {plain(detail['escalation_reason'])}")


def _summary(incident_id: UUID, detail: dict[str, Any], events: list[dict[str, Any]]) -> None:
    facts = {
        "Service": detail["service"],
        "Category": humanise(detail["category"]),
        "Environment": detail["environment"],
        "Priority": detail["priority"],
        "Detected by": humanise(detail["detection_source"]),
        "Impact started (UTC)": when(detail["started_at"]) or "unknown",
        "Detected (UTC)": when(detail["detected_at"]),
        "Business impact": detail["business_impact"],
        "Description": detail["description"],
    }
    st.table([{"Field": k, "Value": plain(v)} for k, v in facts.items()])
    if detail["status"] in {"ESCALATED", "RESOLVED"} and session.user().can_respond:
        with st.form("close"):
            st.write("**Close this incident** once people have finished handling it.")
            st.text_area("What was done?", key="close-comment", max_chars=2000)
            st.form_submit_button("Close incident", on_click=_close, args=(incident_id,))
    st.subheader("Timeline (UTC)")
    st.dataframe(
        [
            {"Time": when(e["occurred_at"]), "Event": e["summary"], "Source": e["source"]}
            for e in events
        ],
        hide_index=True,
        width="stretch",
    )


def _workflow(detail: dict[str, Any], events: list[dict[str, Any]]) -> None:
    steps = steps_taken(detail["detected_at"], events)
    now = steps[-1]
    st.markdown(
        f"**Started:** {step_name(steps[0].status)} at {steps[0].entered_at:%H:%M:%S} UTC  \n"
        f"**{'Finished' if now.status == 'CLOSED' else 'Current step'}:** "
        f"{step_name(now.status)} since {now.entered_at:%H:%M:%S} UTC"
    )
    st.graphviz_chart(
        workflow_dot(steps),
        width="stretch",
        alt="Steps so far: " + ", ".join(step_name(s.status) for s in steps),
    )
    st.caption(
        "Green steps are done, the thick border marks the latest one, dashed steps were not "
        "reached. All times are UTC."
    )
    st.dataframe(
        [
            {
                "Step": step_name(s.status),
                "Entered (UTC)": f"{s.entered_at:%Y-%m-%d %H:%M:%S}",
                "Time in step": "under 1 s"
                if s.seconds is not None and s.seconds < 1
                else duration(s.seconds),
                "Reason": s.reason,
            }
            for s in steps
        ],
        hide_index=True,
        width="stretch",
    )


def _close(incident_id: UUID) -> None:
    comment = str(st.session_state.get("close-comment", ""))
    if not comment.strip():
        session.flash("error", "Say what was done before closing the incident.")
        return
    try:
        session.client().close(incident_id, comment)
    except ApiError as exc:
        session.flash("error", exc.message)
    else:
        session.flash("success", "Incident closed.")


# --- AI investigation ----------------------------------------------------------------------------


def _investigation(view: dict[str, Any]) -> None:
    diagnosis, analysis = view["diagnosis"], view["log_analysis"]
    if diagnosis is None and analysis is None:
        st.info("The investigation has not finished yet.")
        return
    if diagnosis is not None:
        _diagnosis(diagnosis)
    if analysis is not None:
        _analysis(analysis)
    attempts = [h for h in view["history"] if h["finding_type"] == "diagnosis"]
    if len(attempts) > 1:
        st.caption(f"This incident was investigated {len(attempts)} times; the latest is shown.")


def _diagnosis(diagnosis: dict[str, Any]) -> None:
    primary = diagnosis["primary_hypothesis"]
    st.subheader("Most likely cause")
    st.markdown(f"**{plain(primary['statement'])}**")
    row = st.columns(3)
    row[0].metric("Confidence", f"{primary['confidence']:.0%}")
    row[1].metric(
        "Status",
        humanise(primary["status"]),
        help="Confirmed needs independent kinds of evidence and nothing contradicting it. "
        "Probable and unverified causes are not established facts.",
    )
    row[2].metric(
        "Evidence for / against",
        f"{len(primary['supporting_evidence'])} / {len(primary['contradicting_evidence'])}",
    )
    if not diagnosis["evidence_sufficient"]:
        st.warning("The evidence was not sufficient for a firm diagnosis.")
    st.subheader("All hypotheses")
    st.dataframe(
        [
            {
                "Hypothesis": h["statement"],
                "Status": humanise(h["status"]),
                "Confidence": f"{h['confidence']:.0%}",
                "Evidence for": len(h["supporting_evidence"]),
                "Evidence against": len(h["contradicting_evidence"]),
                "Reasoning": h["reasoning"],
            }
            for h in [primary, *diagnosis["alternative_hypotheses"]]
        ],
        hide_index=True,
        width="stretch",
    )
    with st.expander("Evidence cited for the most likely cause"):
        st.dataframe(
            [
                {"Kind": evidence_kind(e), "Evidence ID": e}
                for e in sorted(primary["supporting_evidence"])
            ],
            hide_index=True,
            width="stretch",
        )
    st.subheader("Confirmed facts")
    st.dataframe(
        [
            {"Fact": x["statement"], "Evidence": ", ".join(x["evidence_ids"][:3])}
            for x in diagnosis["confirmed_facts"]
        ],
        hide_index=True,
        width="stretch",
    )


def _analysis(analysis: dict[str, Any]) -> None:
    def table(title: str, rows: list[dict[str, Any]], empty: str) -> None:
        st.subheader(title)
        if rows:
            st.dataframe(rows, hide_index=True, width="stretch")
        else:
            st.caption(empty)

    table(
        "Metric anomalies",
        [
            {
                "Metric": a["metric"],
                "Normal": f"{a['baseline']:.4g}",
                "During the incident": f"{a['observed']:.4g}",
                "Since (UTC)": when(a["started_at"]),
                "Evidence": a["evidence_ids"][0],
            }
            for a in analysis["metric_anomalies"]
        ],
        "No metric left its normal range.",
    )
    table(
        "Error patterns in the logs",
        [
            {
                "Pattern": p["pattern"],
                "Occurrences": p["occurrences"],
                "First (UTC)": when(p["first_seen"]),
                "Last (UTC)": when(p["last_seen"]),
            }
            for p in analysis["error_patterns"]
        ],
        "No repeated errors were found.",
    )
    table(
        "Similar past incidents",
        [
            {
                "Similarity": f"{m['similarity']:.0%}",
                "Incident": m["title"],
                "Root cause": m["root_cause"],
                "Resolution": m["resolution"],
            }
            for m in analysis["historical_matches"]
        ],
        "No similar incident is on record.",
    )
    with st.expander(f"Retrieved log lines ({len(analysis['relevant_logs'])})"):
        st.dataframe(
            [
                {
                    "Time (UTC)": when(e["timestamp"]),
                    "Level": e["level"],
                    "Message": e["message"],
                    "Evidence ID": e["evidence_id"],
                }
                for e in analysis["relevant_logs"]
            ],
            hide_index=True,
            width="stretch",
        )
    for gap in analysis["missing_information"]:
        st.warning(f"Missing information: {plain(gap)}")


# --- postmortem and audit ------------------------------------------------------------------------


def _postmortem(incident_id: UUID) -> None:
    report = session.client().postmortem(incident_id)
    if report is None:
        st.info("The postmortem is written when the incident closes.")
        return
    st.download_button(
        "Download as Markdown",
        report["markdown"],
        file_name=f"postmortem-{incident_id}.md",
        mime="text/markdown",
    )
    st.markdown(inert_markdown(report["markdown"]))


def _audit(incident_id: UUID) -> None:
    st.caption("Append-only record. Each entry includes the hash of the one before it.")
    st.dataframe(
        [
            {
                "#": e["seq"],
                "Time (UTC)": when(e["occurred_at"]),
                "Who": e["actor"],
                "Action": e["action"],
                "Details": str(e["details"]),
                "Hash": e["hash"][:12],
            }
            for e in session.client().audit(incident_id)
        ],
        hide_index=True,
        width="stretch",
    )
