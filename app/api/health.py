"""Health endpoint."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel
from sqlalchemy import text

from app import __version__

router = APIRouter(tags=["health"])


class ComponentHealth(BaseModel):
    status: Literal["ok", "error"]
    detail: str | None = None


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    environment: str
    llm_provider: str
    remediation_mode: str
    components: dict[str, ComponentHealth]


@router.get("/health", response_model=HealthResponse)
async def health(request: Request, response: Response) -> HealthResponse:
    """Report process health and database reachability. Returns 503 when degraded."""
    settings = request.app.state.settings
    components: dict[str, ComponentHealth] = {}
    try:
        async with request.app.state.engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        components["database"] = ComponentHealth(status="ok")
    except Exception as exc:  # report, never raise, from a health check
        components["database"] = ComponentHealth(status="error", detail=type(exc).__name__)

    services = getattr(request.app.state, "services", None)
    if services is not None:
        queue_ok = await services.dispatcher.ping()
        components["queue"] = ComponentHealth(
            status="ok" if queue_ok else "error",
            detail=None if queue_ok else "workflow queue unreachable",
        )

    healthy = all(c.status == "ok" for c in components.values())
    if not healthy:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(
        status="ok" if healthy else "degraded",
        version=__version__,
        environment=settings.env,
        llm_provider=settings.llm_provider,
        remediation_mode=settings.remediation_mode,
        components=components,
    )
