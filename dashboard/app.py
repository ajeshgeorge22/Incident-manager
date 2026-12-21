"""SentinelAI dashboard entry point: ``streamlit run dashboard/app.py``.

The user's API token lives only in Streamlit's server-side session: it is never put in a URL, a
cookie or the page, so reloading the browser signs the user out.
"""

from __future__ import annotations

import sys
from pathlib import Path
from uuid import UUID

import streamlit as st

# `streamlit run` puts this file's folder, not the project root, on the import path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dashboard import session
from dashboard.client import ApiError
from dashboard.views import incident, incidents, overview

PAGES = {"Overview": overview.render, "Incidents": incidents.render}


def _sidebar() -> None:
    with st.sidebar:
        st.title("🛡️ SentinelAI")
        st.radio("Page", list(PAGES), key="page", on_change=session.close_incident)
        st.caption("Remediation is simulated: it only changes the local demo service.")
        st.divider()
        user = session.user()
        st.text(f"{user.username} ({', '.join(user.roles)})")
        st.button("Sign out", on_click=session.sign_out)


def main() -> None:
    st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
    if not session.signed_in():
        session.sign_in_form()
        return
    _sidebar()
    session.show_flash()
    try:
        selected: UUID | None = session.selected_incident()
        if selected is not None:
            incident.render(selected)
        else:
            PAGES[st.session_state["page"]]()
    except ApiError as exc:
        session.handle(exc)


main()
