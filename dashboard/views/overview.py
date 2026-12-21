"""Overview: how many incidents, how fast they are handled, and what needs a person now."""

from __future__ import annotations

from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from dashboard import session
from dashboard.client import ApiError
from dashboard.display import duration, humanise
from dashboard.views.incidents import incident_table

_SEVERITIES = ["SEV1", "SEV2", "SEV3", "SEV4", "INFO"]
_BLUE = {"light": "#257de0", "dark": "#338ced"}


def _bars(counts: dict[str, int], order: list[str], title: str) -> None:
    """Horizontal bars in one hue: these are amounts, and the axis already names each bar."""
    data = pd.DataFrame({"name": order, "count": [counts.get(k, 0) for k in order]})
    base = alt.Chart(data, title=title).encode(
        y=alt.Y("name:N", sort=order, title=None),
        x=alt.X("count:Q", axis=None, scale=alt.Scale(domainMin=0)),
        tooltip=[alt.Tooltip("name:N", title="Group"), alt.Tooltip("count:Q", title="Incidents")],
    )
    dark = st.context.theme.type == "dark"
    bars = base.mark_bar(size=14, cornerRadiusEnd=4, color=_BLUE["dark" if dark else "light"])
    ink = "#efefef" if dark else "#191919"
    labels = base.mark_text(align="left", dx=6, color=ink).encode(text="count:Q")
    st.altair_chart((bars + labels).properties(height=alt.Step(28)), width="stretch")


def _tiles(summary: dict[str, Any]) -> None:
    status = summary["by_status"]
    row = st.columns(4)
    row[0].metric("Total incidents", summary["total_incidents"])
    row[1].metric("Open", summary["open_incidents"])
    row[2].metric("Waiting for approval", status.get("AWAITING_APPROVAL", 0))
    row[3].metric("Escalated to people", status.get("ESCALATED", 0))
    row = st.columns(4)
    row[0].metric(
        "Mean time to detect",
        duration(summary["mean_time_to_detect"]),
        help="MTTD: from the start of user impact to the incident being opened.",
    )
    row[1].metric(
        "Mean time to acknowledge",
        duration(summary["mean_time_to_acknowledge"]),
        help="MTTA: from detection to the first human decision.",
    )
    row[2].metric(
        "Mean time to resolve",
        duration(summary["mean_time_to_resolve"]),
        help="MTTR: from the start of user impact to verified recovery.",
    )
    rate = summary["recovery_success_rate"]
    row[3].metric(
        "Recovery success rate",
        duration(None) if rate is None else f"{rate:.0%}",
        help="Share of incidents where remediation ran and recovery was then verified.",
    )


def _demo_controls() -> None:
    with st.expander("Start a simulated incident"):
        scenario = st.selectbox("Scenario", session.client().scenarios(), format_func=humanise)
        if st.button("Start incident", disabled=scenario is None):
            result = session.client().trigger(scenario)
            st.success(result.get("note") or "Started. The incident appears in a few seconds.")


@st.fragment(run_every=10)
def _live() -> None:
    try:
        summary = session.client().summary()
        latest = session.client().incidents(limit=8)
    except ApiError as exc:
        session.handle(exc)
        return
    _tiles(summary)
    left, right = st.columns(2)
    with left:
        _bars(summary["by_severity"], _SEVERITIES, "Incidents by severity")
    with right:
        decisions = {humanise(k): v for k, v in summary["approvals"].items()}
        order = ["Approved", "Rejected", "Changes requested"]
        _bars(decisions, order, "Human decisions on recovery plans")
    st.subheader("Latest incidents")
    incident_table(latest["items"], key="latest")


def render() -> None:
    st.header("Overview")
    if session.user().can_respond:
        _demo_controls()
    _live()
