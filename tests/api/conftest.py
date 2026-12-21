"""API test fixtures: the real FastAPI app over HTTP (ASGI), a real migrated Postgres database per
test, and workflows run by the in-process dispatcher on a simulated clock with the fake LLM.

``await api.drain()`` waits for the background workflow work a request started, so tests observe
the same end state the arq worker would produce, deterministically.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from app.api.container import ApiServices
from app.config import Settings
from app.host import WorkflowHost
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder
from app.llm.fake import FakeLLM
from app.main import create_app
from app.models import RemediationExecution
from app.security.rate_limit import MemoryRateLimiter
from app.services.approvals import ApprovalService
from app.services.dispatch import InlineDispatcher
from app.services.identity import IdentityService
from simulator.harness import SimClock
from tests.conftest import T0
from tests.workflows.conftest import db_url, template_db  # noqa: F401 - re-exported fixtures

pytestmark = pytest.mark.integration

PASSWORD = "local-test-password-123"
USERS = {"alice": ["approver"], "bob": ["responder"], "victor": ["viewer"], "root": ["admin"]}
SCENARIO = "db_connection_exhaustion"


@dataclass
class Api:
    client: httpx.AsyncClient
    app: FastAPI
    services: ApiServices
    host: WorkflowHost
    dispatcher: InlineDispatcher
    clock: SimClock
    ingest_key: str
    _tokens: dict[str, str]

    async def drain(self) -> None:
        await self.dispatcher.drain()
        assert not self.dispatcher.errors, self.dispatcher.errors

    async def login(self, user: str, password: str = PASSWORD) -> httpx.Response:
        return await self.client.post(
            "/api/v1/auth/token", data={"username": user, "password": password}
        )

    async def auth(self, user: str) -> dict[str, str]:
        if user not in self._tokens:
            response = await self.login(user)
            assert response.status_code == 200, response.text
            self._tokens[user] = response.json()["access_token"]
        return {"Authorization": f"Bearer {self._tokens[user]}"}

    @property
    def ingest(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.ingest_key}"}

    async def trigger(self, user: str = "bob", scenario: str = SCENARIO) -> uuid.UUID:
        """Start the scenario through the API and run the workflow to the approval gate."""
        r = await self.client.post(
            f"/api/v1/simulator/scenarios/{scenario}/trigger", headers=await self.auth(user)
        )
        assert r.status_code == 202, r.text
        await self.drain()
        return uuid.UUID(r.json()["incident_ref"])

    async def plan(self, incident_id: uuid.UUID) -> dict[str, Any]:
        r = await self.client.get(
            f"/api/v1/incidents/{incident_id}/recovery-plan", headers=await self.auth("victor")
        )
        assert r.status_code == 200, r.text
        current = r.json()["current"]
        assert current is not None
        return dict(current)

    async def decide(
        self,
        incident_id: uuid.UUID,
        action: str,
        user: str,
        *,
        plan: dict[str, Any] | None = None,
        comment: str | None = None,
    ) -> httpx.Response:
        plan = plan or await self.plan(incident_id)
        body: dict[str, Any] = {"plan_version": plan["version"], "plan_hash": plan["plan_hash"]}
        if comment is not None:
            body["comment"] = comment
        return await self.client.post(
            f"/api/v1/incidents/{incident_id}/{action}", json=body, headers=await self.auth(user)
        )

    async def executions(self) -> int:
        async with self.services.sessions() as s:
            return int(await s.scalar(select(func.count()).select_from(RemediationExecution)) or 0)


def api_settings(url: str, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "_env_file": None,
        "database_url": url,
        "log_json": False,
        "rate_limit_backend": "memory",
        "workflow_dispatch": "inline",
        "verification_attempts": 2,
        "verification_interval_seconds": 30,
    }
    values.update(overrides)
    return Settings(**values)


@asynccontextmanager
async def open_api(url: str, **overrides: Any) -> AsyncIterator[Api]:
    settings = api_settings(url, **overrides)
    clock = SimClock(T0)
    holder: dict[str, Any] = {}

    @asynccontextmanager
    async def services_factory(s: Settings) -> AsyncIterator[ApiServices]:
        host = await WorkflowHost.open(s, clock=clock, sleep=clock.sleep, llm=FakeLLM())
        dispatcher = InlineDispatcher(host.jobs)
        services = ApiServices(
            settings=s,
            engine=host.engine,
            sessions=host.sessions,
            identity=IdentityService(host.sessions, s, clock),
            approvals=ApprovalService(
                host.sessions, approval_ttl=timedelta(minutes=s.approval_ttl_minutes), clock=clock
            ),
            dispatcher=dispatcher,
            limiter=MemoryRateLimiter(),
            clock=clock,
        )
        holder.update(host=host, dispatcher=dispatcher)
        try:
            yield services
        finally:
            await dispatcher.close()
            await host.close()

    app = create_app(settings, services_factory=services_factory)
    async with app.router.lifespan_context(app):
        services: ApiServices = app.state.services
        await KnowledgeBase(services.sessions, HashingEmbedder()).seed_runbooks()
        for name, roles in USERS.items():
            await services.identity.create_user(name, PASSWORD, roles, actor="system:test")
        key, _ = await services.identity.create_api_key(
            "alertmanager", ["ingest"], actor="system:test"
        )
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield Api(
                client=client,
                app=app,
                services=services,
                host=holder["host"],
                dispatcher=holder["dispatcher"],
                clock=clock,
                ingest_key=key,
                _tokens={},
            )


@pytest.fixture
async def api(db_url: str) -> AsyncIterator[Api]:  # noqa: F811 - pytest fixture injection
    async with open_api(db_url) as a:
        yield a
