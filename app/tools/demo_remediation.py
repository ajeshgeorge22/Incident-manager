"""Remediation backend for the demo services' control plane (``/admin/*`` on each demo service).

Used with ``telemetry_provider=live``. It is still the SIMULATED environment: the only targets are
the demo services listed in ``SENTINEL_DEMO_SERVICE_URLS``, and the only operations are the seven
allowlisted ones. The :class:`~app.tools.remediation_tools.RemediationRegistry` validates and
authorizes every call before it reaches this class.

Error mapping: connection problems, timeouts and HTTP 5xx are transient (the registry retries
them; every control-plane operation is idempotent); HTTP 4xx is a permanent failure.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

import httpx

from app.tools.remediation_tools import RemediationError, TransientRemediationError


class DemoServiceBackend:
    def __init__(self, client: httpx.AsyncClient, endpoints: Mapping[str, str], token: str) -> None:
        self._http = client
        self._endpoints = {name: url.rstrip("/") for name, url in endpoints.items()}
        self._headers = {"Authorization": f"Bearer {token}"}

    async def _post(
        self, service: str, path: str, body: dict[str, object] | None = None
    ) -> dict[str, object]:
        base = self._endpoints.get(service)
        if base is None:
            raise RemediationError(f"no control-plane endpoint configured for {service!r}")
        try:
            response = await self._http.post(f"{base}{path}", json=body, headers=self._headers)
        except httpx.TransportError as exc:
            raise TransientRemediationError(
                f"{service} control plane unreachable: {type(exc).__name__}"
            ) from exc
        if response.status_code >= 500:
            raise TransientRemediationError(f"{service} control plane: HTTP {response.status_code}")
        if response.status_code >= 400:
            detail = _detail(response)
            raise RemediationError(
                f"{service} rejected {path}: HTTP {response.status_code} {detail}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise RemediationError(f"{service} returned a non-JSON response") from exc
        if not isinstance(payload, dict):
            raise RemediationError(f"{service} returned an unexpected response")
        return payload

    async def restart(self, service: str, at: datetime) -> dict[str, object]:
        return await self._post(service, "/admin/restart")

    async def set_config(self, service: str, key: str, value: str) -> dict[str, object]:
        return await self._post(service, "/admin/config", {"key": key, "value": value})

    async def scale(self, service: str, replicas: int) -> dict[str, object]:
        return await self._post(service, "/admin/scale", {"replicas": replicas})

    async def rollback(self, service: str, to_version: str) -> dict[str, object]:
        return await self._post(service, "/admin/rollback", {"version": to_version})

    async def clear_cache(self, service: str) -> dict[str, object]:
        return await self._post(service, "/admin/cache/clear")

    async def reconnect_database(self, service: str) -> dict[str, object]:
        return await self._post(service, "/admin/db/reconnect")

    async def set_feature_flag(self, service: str, flag: str, enabled: bool) -> dict[str, object]:
        return await self._post(service, "/admin/flags", {"flag": flag, "enabled": enabled})


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return ""
    return str(body.get("error", ""))[:300] if isinstance(body, dict) else ""
