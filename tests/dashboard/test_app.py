"""The Streamlit pages end to end, against a fake API that enforces the real contract."""

from __future__ import annotations

from streamlit.testing.v1 import AppTest

from tests.dashboard.conftest import EVIL, ID, FakeApi, open_app


def texts(at: AppTest) -> str:
    kinds = (at.markdown, at.header, at.subheader, at.warning, at.error, at.info, at.success)
    return "\n".join(str(e.value) for group in kinds for e in group)


def labels(at: AppTest) -> list[str]:
    return [b.label for b in at.button]


def press(at: AppTest, label: str) -> AppTest:
    next(b for b in at.button if b.label == label).click()
    at.run()
    assert not at.exception, at.exception
    return at


def test_nothing_is_shown_before_sign_in(api: FakeApi) -> None:
    at = open_app(incident=ID)
    assert labels(at) == ["Sign in"]
    assert not at.dataframe


def test_wrong_password_is_refused(api: FakeApi) -> None:
    at = open_app()
    at.text_input[0].set_value("alice")
    at.text_input[1].set_value("wrong")
    at.button[0].click().run()
    assert "invalid credentials" in texts(at)
    assert labels(at) == ["Sign in"]


def test_overview_shows_the_measurements(api: FakeApi) -> None:
    at = open_app("victor")
    tiles = {m.label: m.value for m in at.metric}
    assert tiles["Total incidents"] == "7"
    assert tiles["Waiting for approval"] == "1"
    assert tiles["Mean time to detect"] == "1.5 min"
    assert tiles["Recovery success rate"] == "75%"
    assert "Start incident" not in labels(at)  # viewers cannot trigger


def test_responder_can_start_a_simulated_incident(api: FakeApi) -> None:
    press(open_app("bob"), "Start incident")
    assert api.calls == [("POST", "trigger", None)]


def test_incident_list_opens(api: FakeApi) -> None:
    at = open_app("victor")
    at.radio[0].set_value("Incidents").run()
    assert not at.exception
    assert "1 incidents, page 1 of 1" in [c.value for c in at.caption]


def approvals(at: AppTest) -> list[str]:
    return list(at.dataframe[0].value["Approval"])


def test_the_overview_says_who_can_approve_what_is_waiting(api: FakeApi) -> None:
    assert approvals(open_app("alice")) == ["👉 Click here to approve"]
    assert approvals(open_app("bob")) == ["✋ Waiting for approval"]
    api.decision, api.status = "APPROVED", "CLOSED"
    assert approvals(open_app("alice")) == ["✅ Approved"]


def test_the_workflow_tab_follows_the_summary_and_names_the_current_step(api: FakeApi) -> None:
    at = open_app("victor", ID)
    assert [t.label for t in at.tabs][:2] == ["Summary", "Workflow"]
    shown = texts(at)
    assert "**Started:** Alert received" in shown
    assert "**Current step:** Waiting for approval" in shown


# --- the approval gate ---------------------------------------------------------------------------


def test_viewer_sees_the_plan_but_no_decision_buttons(api: FakeApi) -> None:
    at = open_app("victor", ID)
    assert "Proposed: not approved, has not run" in texts(at)
    assert not {"Approve and run", "Reject", "Request changes"} & set(labels(at))


def test_responder_can_reject_but_not_approve(api: FakeApi) -> None:
    at = open_app("bob", ID)
    assert "Approve and run" not in labels(at)
    press(at, "Reject")
    assert api.calls == []  # a reason is required
    assert "Add a comment" in texts(at)
    at.text_area[0].set_value("false alarm")
    press(at, "Reject")
    [(_, action, body)] = api.calls
    assert (action, body["comment"]) == ("reject", "false alarm")


def test_approval_needs_the_review_box_and_sends_the_exact_plan(api: FakeApi) -> None:
    at = open_app("alice", ID)
    press(at, "Approve and run")
    assert api.calls == []
    assert "Tick the box" in texts(at)

    at.checkbox[0].check()
    press(at, "Approve and run")
    assert api.calls == [
        ("POST", "approve", {"plan_version": 1, "plan_hash": api.plan_hash}),
    ]
    assert "Approved: has not run yet" in texts(at)
    assert "Approve and run" not in labels(at)


def test_approving_a_plan_that_changed_on_the_server_is_refused(api: FakeApi) -> None:
    """The click must carry the plan that was on screen, never the newest one."""
    at = open_app("alice", ID)
    seen = api.plan_hash
    at.checkbox[0].check()
    api.version = 2  # replanned while the operator was reading version 1
    press(at, "Approve and run")

    [(_, action, body)] = api.calls
    assert (action, body["plan_version"], body["plan_hash"]) == ("approve", 1, seen)
    assert "the plan has changed" in texts(at)
    assert api.decision is None
    assert at.checkbox[0].value is False  # version 2 has to be reviewed afresh


# --- safety --------------------------------------------------------------------------------------


def test_untrusted_text_never_reaches_the_page_as_markdown(api: FakeApi) -> None:
    at = open_app("alice", ID)
    shown = texts(at)
    assert "evil" in shown  # it is displayed...
    assert EVIL not in shown  # ...but escaped
    assert "](http" not in shown and "<b>" not in shown.replace("\\<", "")


def test_an_expired_session_returns_to_sign_in(api: FakeApi) -> None:
    at = open_app("alice", ID)
    api.expired = True
    at.run()
    assert "session has ended" in texts(at)
    assert labels(at) == ["Sign in"]


def test_a_bad_incident_link_is_ignored(api: FakeApi) -> None:
    at = open_app("victor", "../../etc/passwd")
    assert "Overview" in texts(at)


def test_an_escalated_incident_can_be_closed_with_a_comment(api: FakeApi) -> None:
    api.status = "ESCALATED"
    at = open_app("bob", ID)
    assert "needs a person" in texts(at)
    press(at, "Close incident")
    assert api.calls == []
    at.text_area(key="close-comment").set_value("fixed by hand")
    press(at, "Close incident")
    assert api.calls == [("POST", "close", {"comment": "fixed by hand"})]


def test_sign_out_forgets_the_token(api: FakeApi) -> None:
    at = press(open_app("alice"), "Sign out")
    assert labels(at) == ["Sign in"]
    assert "user" not in at.session_state
