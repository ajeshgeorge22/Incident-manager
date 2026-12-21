from __future__ import annotations

import httpx

from app.config import Settings
from app.db import create_engine
from app.main import create_app


async def test_health_reports_degraded_when_database_unreachable() -> None:
    settings = Settings(
        _env_file=None,
        database_url="postgresql+psycopg://nobody:nothing@127.0.0.1:1/none",
        log_json=False,
    )
    app = create_app(settings)
    app.state.engine = create_engine(settings)
    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/api/v1/health")
    finally:
        await app.state.engine.dispose()

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["components"]["database"]["status"] == "error"
    assert body["llm_provider"] == "fake"
    assert body["remediation_mode"] == "simulation"
    # Connection details (credentials, hosts) are never exposed.
    assert "nobody" not in response.text
