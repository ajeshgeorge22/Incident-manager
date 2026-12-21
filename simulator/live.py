"""Live scenario launcher: injects a fault into a running demo service. SIMULATED FAULT.

Unlike the fixture launcher (:class:`simulator.world.SimulatedWorld`), this does not return an
alert. The fault changes the demo service's real behaviour; Prometheus measures it, its alert rule
fires, and Alertmanager delivers the webhook to SentinelAI, exactly as in production.

Operator commands (run where SENTINEL_DEMO_* settings are set, e.g. the worker container):

    python -m simulator.live state orders-api
    python -m simulator.live reset orders-api            # back to the known-good release
    python -m simulator.live inject db_connection_exhaustion

Allow a few minutes of healthy traffic after a reset before injecting again, so the next
investigation has a clean pre-incident baseline.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from simulator.harness import seed_service_catalog
from simulator.scenario_loader import available_scenarios, load_scenario


class FaultInjectionError(RuntimeError):
    pass


class LiveScenarioLauncher:
    def __init__(self, client: httpx.AsyncClient, endpoints: Mapping[str, str], token: str) -> None:
        self._http = client
        self._endpoints = {k: v.rstrip("/") for k, v in endpoints.items()}
        self._headers = {"Authorization": f"Bearer {token}"}

    def scenarios(self) -> list[str]:
        """Scenarios whose service runs as a live demo service."""
        return [n for n in available_scenarios() if load_scenario(n).service in self._endpoints]

    async def seed_catalogs(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        """Register every live-capable scenario's services, so alerts arriving from Alertmanager
        find their remediation limits without a prior trigger."""
        for name in self.scenarios():
            await seed_service_catalog(load_scenario(name), session_factory)

    async def launch(
        self, name: str, session_factory: async_sessionmaker[AsyncSession]
    ) -> dict[str, Any] | None:
        if name not in self.scenarios():
            raise FaultInjectionError(f"scenario {name!r} has no live demo service")
        await seed_service_catalog(load_scenario(name), session_factory)
        await self.inject(name)
        return None  # the alert arrives through Prometheus -> Alertmanager -> /incidents/events

    async def inject(self, name: str) -> dict[str, Any]:
        """Deploy the scenario's faulty release into its demo service."""
        scenario = load_scenario(name)
        base = self._endpoints.get(scenario.service)
        if base is None:
            raise FaultInjectionError(f"scenario {name!r} has no live demo service")
        try:
            response = await self._http.post(f"{base}/admin/faults/{name}", headers=self._headers)
        except httpx.TransportError as exc:
            raise FaultInjectionError(f"{scenario.service} unreachable: {exc}") from exc
        if response.status_code >= 400:
            raise FaultInjectionError(
                f"{scenario.service} refused fault {name!r}: HTTP {response.status_code} "
                f"{response.text[:200]}"
            )
        result: dict[str, Any] = response.json()
        return result

    async def state(self, service: str) -> dict[str, Any]:
        base = self._endpoints.get(service)
        if base is None:
            raise FaultInjectionError(f"{service!r} is not a live demo service")
        response = await self._http.get(f"{base}/admin/state", headers=self._headers)
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result

    async def reset(self, service: str) -> dict[str, Any]:
        """Restore the demo service's known-good release (between demo runs)."""
        base = self._endpoints.get(service)
        if base is None:
            raise FaultInjectionError(f"{service!r} is not a live demo service")
        response = await self._http.post(f"{base}/admin/reset", headers=self._headers)
        response.raise_for_status()
        result: dict[str, Any] = response.json()
        return result


async def _cli(argv: list[str]) -> int:
    import json
    import sys

    from app.config import get_settings

    settings = get_settings()
    if len(argv) != 2 or argv[0] not in {"state", "reset", "inject"}:
        print(__doc__, file=sys.stderr)
        return 2
    command, target = argv
    token = settings.demo_admin_token.get_secret_value() if settings.demo_admin_token else ""
    async with httpx.AsyncClient(timeout=30) as client:
        launcher = LiveScenarioLauncher(client, settings.demo_service_urls, token)
        if command == "inject":
            result = await launcher.inject(target)
        elif command == "reset":
            result = await launcher.reset(target)
        else:
            result = await launcher.state(target)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    import asyncio
    import sys

    raise SystemExit(asyncio.run(_cli(sys.argv[1:])))
