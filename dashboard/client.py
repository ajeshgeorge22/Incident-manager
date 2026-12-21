"""A small typed client for the SentinelAI REST API.

The API authenticates and authorises every call. This client adds no permissions and makes no
decisions: it carries the signed-in user's token and turns error responses into readable messages.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

import httpx

DEFAULT_API_URL = "http://127.0.0.1:8000"
Decision = Literal["approve", "reject", "request-changes"]

#: Replaced by tests to serve canned responses.
transport: httpx.BaseTransport | None = None


class ApiError(Exception):
    """A failed call. ``status`` is None when the API could not be reached."""

    def __init__(self, message: str, status: int | None = None, request_id: str | None = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.request_id = request_id


@dataclass(frozen=True)
class PlanRef:
    """The exact plan a decision applies to: the one that was on the operator's screen."""

    version: int
    plan_hash: str


class SentinelClient:
    def __init__(self, token: str | None = None, base_url: str | None = None) -> None:
        url = base_url or os.environ.get("SENTINEL_API_URL") or DEFAULT_API_URL
        self._base = url.rstrip("/")
        self._token = token

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else {}
        try:
            with httpx.Client(
                base_url=self._base, timeout=15, transport=transport, headers=headers
            ) as http:
                response = http.request(method, f"/api/v1{path}", **kwargs)
        except httpx.HTTPError as exc:
            raise ApiError("The SentinelAI API cannot be reached. Is it running?") from exc
        if response.is_success:
            return response.json()
        try:
            error = response.json()["error"]
            message, request_id = str(error["message"]), error.get("request_id")
        except (ValueError, KeyError, TypeError):
            message, request_id = f"Unexpected response ({response.status_code})", None
        raise ApiError(message, response.status_code, request_id)

    def _get(self, path: str, **params: Any) -> Any:
        return self._request("GET", path, params={k: v for k, v in params.items() if v})

    # --- session

    def login(self, username: str, password: str) -> dict[str, Any]:
        form = {"username": username, "password": password}
        return dict(self._request("POST", "/auth/token", data=form))

    # --- reads

    def summary(self) -> dict[str, Any]:
        return dict(self._get("/incidents/metrics/summary"))

    def incidents(
        self,
        *,
        status: list[str] | None = None,
        severity: list[str] | None = None,
        service: str | None = None,
        open_only: bool = False,
        limit: int = 25,
        offset: int = 0,
    ) -> dict[str, Any]:
        return dict(
            self._get(
                "/incidents",
                status=status,
                severity=severity,
                service=service,
                open_only=open_only,
                limit=limit,
                offset=offset,
            )
        )

    def incident(self, incident_id: UUID) -> dict[str, Any]:
        return dict(self._get(f"/incidents/{incident_id}"))

    def timeline(self, incident_id: UUID) -> list[dict[str, Any]]:
        return list(self._get(f"/incidents/{incident_id}/timeline"))

    def investigation(self, incident_id: UUID) -> dict[str, Any]:
        return dict(self._get(f"/incidents/{incident_id}/investigation"))

    def recovery_plan(self, incident_id: UUID) -> dict[str, Any]:
        return dict(self._get(f"/incidents/{incident_id}/recovery-plan"))

    def execution(self, incident_id: UUID) -> dict[str, Any]:
        return dict(self._get(f"/incidents/{incident_id}/execution"))

    def audit(self, incident_id: UUID) -> list[dict[str, Any]]:
        return list(self._get(f"/incidents/{incident_id}/audit"))

    def postmortem(self, incident_id: UUID) -> dict[str, Any] | None:
        """None until the postmortem has been written."""
        try:
            return dict(self._get(f"/incidents/{incident_id}/postmortem"))
        except ApiError as exc:
            if exc.status == 404:
                return None
            raise

    def scenarios(self) -> list[str]:
        return list(self._get("/simulator/scenarios"))

    # --- writes

    def decide(
        self, incident_id: UUID, decision: Decision, plan: PlanRef, comment: str
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"plan_version": plan.version, "plan_hash": plan.plan_hash}
        if comment.strip():
            body["comment"] = comment.strip()
        return dict(self._request("POST", f"/incidents/{incident_id}/{decision}", json=body))

    def close(self, incident_id: UUID, comment: str) -> dict[str, Any]:
        body = {"comment": comment.strip()}
        return dict(self._request("POST", f"/incidents/{incident_id}/close", json=body))

    def trigger(self, scenario: str) -> dict[str, Any]:
        return dict(self._request("POST", f"/simulator/scenarios/{scenario}/trigger"))
