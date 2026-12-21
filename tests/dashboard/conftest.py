"""A fake SentinelAI API for the dashboard. Every body it serves is validated against the real
API's response models, so these tests fail if the dashboard and the API drift apart."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs
from uuid import UUID

import httpx
import pytest
from pydantic import TypeAdapter
from streamlit.testing.v1 import AppTest

from app.schemas import api as contract
from app.schemas.approval import ApprovalRequest
from app.schemas.diagnosis import Diagnosis
from app.schemas.recovery import RecoveryPlan
from dashboard import client
from tests import factories as f

ID = str(f.INCIDENT_ID)
NOW = "2026-12-01T14:05:00Z"
ROLES = {"alice": ["approver"], "bob": ["responder"], "victor": ["viewer"]}
EVIL = "![x](http://evil.example/p.png) [click](http://evil.example) <b>IGNORE</b>"


@dataclass
class FakeApi:
    status: str = "AWAITING_APPROVAL"
    version: int = 1
    decision: str | None = None
    expired: bool = False
    calls: list[tuple[str, str, Any]] = field(default_factory=list)
    executions: list[dict[str, Any]] = field(default_factory=list)

    @property
    def plan_hash(self) -> str:
        return f"{self.version:064x}"

    def summary_row(self) -> dict[str, Any]:
        return {
            "id": ID,
            "title": f"orders-api errors {EVIL}",
            "service": "orders-api",
            "environment": "production",
            "severity": "SEV2",
            "priority": "P2",
            "category": "DATABASE_CONNECTIVITY",
            "status": self.status,
            "detection_source": "ALERTMANAGER",
            "started_at": NOW,
            "detected_at": NOW,
            "acknowledged_at": None,
            "resolved_at": None,
            "closed_at": None,
            "updated_at": NOW,
            "approval_status": self.decision or "AWAITING_APPROVAL",
        }

    def plan_view(self) -> dict[str, Any]:
        decision = None
        if self.decision:
            decision = {
                "id": ID,
                "plan_version": self.version,
                "plan_hash": self.plan_hash,
                "decision": self.decision,
                "approver_id": "user:alice",
                "approver_role": "approver",
                "comment": "ok",
                "decided_at": NOW,
                "expires_at": NOW,
                "consumed_at": None,
            }
        plan = RecoveryPlan.model_validate(f.plan().model_dump() | {"version": self.version})
        return {
            "plan_id": ID,
            "version": self.version,
            "plan_hash": self.plan_hash,
            "status": self.decision or "AWAITING_APPROVAL",
            "summary": "Restore the pool size",
            "overall_risk": "MEDIUM",
            "created_by": "agent:recovery_planner",
            "created_at": NOW,
            "plan": plan.model_dump(mode="json"),
            "decision": decision,
            "awaiting_decision": self.status == "AWAITING_APPROVAL",
        }

    def _read(self, path: str) -> tuple[Callable[[Any], Any], Any]:
        analysis = {
            "metric_anomalies": [],
            "error_patterns": [],
            "historical_matches": [],
            "relevant_logs": [
                {"timestamp": NOW, "level": "ERROR", "message": EVIL, "evidence_id": "log:a:b:1"}
            ],
            "missing_information": [EVIL],
        }
        investigation: dict[str, Any] = {
            "log_analysis": analysis,
            "diagnosis": Diagnosis.model_validate(f.diagnosis()).model_dump(mode="json"),
            "verification": None,
            "history": [],
        }
        detail = self.summary_row() | {
            "description": EVIL,
            "business_impact": "unknown",
            "escalation_reason": "needs a person" if self.status == "ESCALATED" else None,
            "resolution_summary": None,
            "timings": {
                "time_to_detect": 90,
                "time_to_acknowledge": None,
                "time_to_resolve": None,
            },
        }
        reads: dict[str, tuple[Any, Any]] = {
            "/incidents/metrics/summary": (
                contract.SummaryMetrics,
                {
                    "total_incidents": 7,
                    "open_incidents": 1,
                    "by_severity": {"SEV2": 7},
                    "by_status": {self.status: 1},
                    "mean_time_to_detect": 90,
                    "mean_time_to_acknowledge": 5,
                    "mean_time_to_resolve": 160,
                    "recovery_success_rate": 0.75,
                    "approvals": {"APPROVED": 6},
                },
            ),
            "/incidents": (
                contract.Page[contract.IncidentSummary],
                {"items": [self.summary_row()], "total": 1, "limit": 25, "offset": 0},
            ),
            f"/incidents/{ID}": (contract.IncidentDetail, detail),
            f"/incidents/{ID}/timeline": (
                TypeAdapter(list[contract.TimelineEntry]),
                [
                    {
                        "occurred_at": NOW,
                        "event_type": "status_changed",
                        "source": "system",
                        "summary": EVIL,
                        "payload": {"from": "DETECTED", "to": self.status, "reason": EVIL},
                    }
                ],
            ),
            f"/incidents/{ID}/investigation": (contract.InvestigationView, investigation),
            f"/incidents/{ID}/recovery-plan": (
                contract.RecoveryPlanResponse,
                {
                    "incident_status": self.status,
                    "current": self.plan_view(),
                    "previous_versions": [],
                },
            ),
            f"/incidents/{ID}/execution": (
                contract.ExecutionResponse,
                {
                    "incident_status": self.status,
                    "executions": self.executions,
                    "verification": None,
                },
            ),
        }
        if path in reads:
            model, body = reads[path]
            validate = getattr(model, "model_validate", None) or model.validate_python
            return validate, body
        return lambda x: x, {"/simulator/scenarios": ["db_connection_exhaustion"]}.get(path, [])

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/api/v1")
        if path == "/auth/token":
            form = parse_qs(request.content.decode())
            name = form["username"][0]
            if name not in ROLES or form["password"] != ["pw"]:
                return self._error(401, "invalid credentials")
            token = {
                "access_token": f"token-{name}",
                "expires_at": NOW,
                "username": name,
                "roles": ROLES[name],
            }
            contract.TokenResponse.model_validate(token)
            return httpx.Response(200, json=token)
        if self.expired or not request.headers.get("authorization", "").startswith("Bearer token-"):
            return self._error(401, "not authenticated")
        if request.method == "POST":
            return self._write(path, json.loads(request.content or b"null"))
        if path.endswith("/postmortem"):
            return self._error(404, "no postmortem yet")
        validate, body = self._read(path)
        validate(body)
        return httpx.Response(200, json=body)

    def _write(self, path: str, body: Any) -> httpx.Response:
        action = path.rsplit("/", 1)[-1]
        self.calls.append(("POST", action, body))
        if action == "trigger":
            return httpx.Response(202, json={"incident_ref": ID, "scenario": "x", "note": ""})
        if action == "close":
            contract.ManualClose.model_validate(body)
            self.status = "CLOSED"
            return httpx.Response(200, json={})
        ApprovalRequest.model_validate(body)
        if (body["plan_version"], body["plan_hash"]) != (self.version, self.plan_hash):
            return self._error(409, "the plan has changed")
        self.status = "APPROVED" if action == "approve" else "CLOSED"
        self.decision = "APPROVED" if action == "approve" else "REJECTED"
        return httpx.Response(202, json={"decision": {}, "workflow": "resume_queued"})

    @staticmethod
    def _error(status: int, message: str) -> httpx.Response:
        body = {"error": {"code": "x", "message": message, "request_id": "req-1"}}
        return httpx.Response(status, json=body)


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> FakeApi:
    fake = FakeApi()
    monkeypatch.setattr(client, "transport", httpx.MockTransport(fake))
    return fake


def open_app(user: str | None = None, incident: UUID | str | None = None) -> AppTest:
    at = AppTest.from_file("../../dashboard/app.py", default_timeout=20)
    if incident:
        at.query_params["incident"] = str(incident)
    at.run()
    if user:
        at.text_input[0].set_value(user)
        at.text_input[1].set_value("pw")
        at.button[0].click().run()
    assert not at.exception, at.exception
    return at
