"""Sign-in state, the selected incident, and messages that survive a rerun."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

import streamlit as st

from dashboard.client import ApiError, SentinelClient
from dashboard.display import APPROVER_ROLES, RESPONDER_ROLES


@dataclass(frozen=True)
class User:
    username: str
    roles: tuple[str, ...]
    token: str

    @property
    def can_respond(self) -> bool:
        return bool(RESPONDER_ROLES & set(self.roles))

    @property
    def can_approve(self) -> bool:
        return bool(APPROVER_ROLES & set(self.roles))


def signed_in() -> bool:
    return isinstance(st.session_state.get("user"), User)


def user() -> User:
    current = st.session_state["user"]
    assert isinstance(current, User)
    return current


def client() -> SentinelClient:
    return SentinelClient(user().token)


def sign_out(message: str | None = None) -> None:
    st.session_state.clear()
    st.query_params.clear()
    if message:
        flash("warning", message)


def sign_in_form() -> None:
    show_flash()
    _, middle, _ = st.columns([1, 1.2, 1])
    with middle:
        st.title("🛡️ SentinelAI")
        with st.form("sign-in"):
            username = st.text_input("Username", max_chars=100)
            password = st.text_input("Password", type="password", max_chars=200)
            submitted = st.form_submit_button("Sign in", type="primary")
        if not submitted:
            return
        try:
            token = SentinelClient().login(username, password)
        except ApiError as exc:
            st.error(exc.message if exc.status != 422 else "Enter a username and password.")
            return
        st.session_state["user"] = User(
            token["username"], tuple(token["roles"]), token["access_token"]
        )
        st.rerun()


def selected_incident() -> UUID | None:
    """The incident in the URL (``?incident=<id>``), so a page can be shared or bookmarked."""
    raw = st.query_params.get("incident")
    if not raw:
        return None
    try:
        return UUID(raw)
    except ValueError:
        st.query_params.clear()
        return None


def open_incident(incident_id: str, tab: str = "Summary") -> None:
    st.session_state["incident-tab"] = tab
    st.query_params["incident"] = incident_id


def opening_tab() -> str:
    """The tab an incident opens on: the plan if the operator came to decide on it."""
    return str(st.session_state.get("incident-tab", "Summary"))


def close_incident() -> None:
    st.session_state.pop("incident-tab", None)
    st.query_params.clear()


def flash(kind: str, message: str) -> None:
    st.session_state["flash"] = (kind, message)


def show_flash() -> None:
    kind, message = st.session_state.pop("flash", (None, None))
    if kind == "success":
        st.success(message)
    elif kind == "warning":
        st.warning(message)
    elif kind == "error":
        st.error(message)


def handle(exc: ApiError) -> None:
    """Show an API failure; an expired or revoked session goes back to sign-in."""
    if exc.status == 401:
        sign_out("Your session has ended. Please sign in again.")
        st.rerun()
    reference = f" (request {exc.request_id})" if exc.request_id else ""
    st.error(f"{exc.message}{reference}")
