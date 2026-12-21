"""Incident list with filters."""

from __future__ import annotations

from typing import Any

import streamlit as st

from dashboard import session
from dashboard.display import humanise, status_label, when

_PAGE_SIZE = 25
_SEVERITIES = ["SEV1", "SEV2", "SEV3", "SEV4", "INFO"]
_STATUSES = [
    "DETECTED",
    "INVESTIGATING",
    "DIAGNOSING",
    "PLANNING",
    "AWAITING_APPROVAL",
    "APPROVED",
    "EXECUTING",
    "ROLLING_BACK",
    "VERIFYING",
    "ESCALATED",
    "RESOLVED",
    "CLOSED",
]


def incident_table(items: list[dict[str, Any]], key: str) -> None:
    """A table whose rows open the incident. Cells are plain data, never Markdown."""
    if not items:
        st.info("No incidents to show.")
        return
    rows = [
        {
            "Severity": i["severity"],
            "Status": status_label(i["status"]),
            "Service": i["service"],
            "Title": i["title"],
            "Category": humanise(i["category"]),
            "Detected (UTC)": when(i["detected_at"]),
        }
        for i in items
    ]
    # The key follows the rows, so a refresh cannot make an old selection open another incident.
    event = st.dataframe(
        rows,
        key=f"{key}-{hash(tuple(i['id'] for i in items))}",
        hide_index=True,
        width="stretch",
        on_select="rerun",
        selection_mode="single-row",
    )
    if event.selection.rows:
        session.open_incident(items[event.selection.rows[0]]["id"])
        st.rerun(scope="app")
    st.caption("Select a row to open the incident.")


def render() -> None:
    st.header("Incidents")
    cols = st.columns([1.2, 1.6, 1.2, 0.8])
    severity = cols[0].multiselect("Severity", _SEVERITIES)
    status = cols[1].multiselect("Status", _STATUSES, format_func=humanise)
    service = cols[2].text_input("Service", max_chars=100, placeholder="orders-api")
    open_only = cols[3].checkbox("Open only")

    filters = (tuple(severity), tuple(status), service, open_only)
    if st.session_state.get("list-filters") != filters:  # a new filter starts at page 1
        st.session_state["list-filters"] = filters
        st.session_state["list-page"] = 1
    page = int(st.session_state["list-page"])

    result = session.client().incidents(
        status=status,
        severity=severity,
        service=service.strip() or None,
        open_only=open_only,
        limit=_PAGE_SIZE,
        offset=(page - 1) * _PAGE_SIZE,
    )
    incident_table(result["items"], key="list")
    pages = max(1, -(-result["total"] // _PAGE_SIZE))
    st.caption(f"{result['total']} incidents, page {page} of {pages}")
    if pages > 1:
        st.number_input("Page", 1, pages, key="list-page")
