"""FastAPI application factory."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.auth import router as auth_router
from app.api.container import ServicesFactory, default_services
from app.api.errors import install_error_handlers
from app.api.health import router as health_router
from app.api.incidents import router as incidents_router
from app.api.middleware import RequestContextMiddleware
from app.api.simulator import router as simulator_router
from app.config import Settings, get_settings
from app.core.logging import configure_logging
from app.observability import configure_tracing, shutdown_tracing, start_metrics_server

API_PREFIX = "/api/v1"


def create_app(
    settings: Settings | None = None, *, services_factory: ServicesFactory | None = None
) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_json)
    factory = services_factory or default_services

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.metrics_port is not None:
            start_metrics_server(settings.metrics_port)
        configure_tracing(settings, "sentinelai-api")
        try:
            async with factory(settings) as services:
                app.state.services = services
                app.state.engine = services.engine
                yield
        finally:
            shutdown_tracing()

    app = FastAPI(
        title="SentinelAI",
        version=__version__,
        description=(
            "Multi-agent AI incident management and autonomous recovery platform. "
            "Remediation runs in SIMULATION mode only."
        ),
        lifespan=lifespan,
        # Interactive docs only outside production.
        docs_url="/docs" if settings.env != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.env != "production" else None,
    )
    app.state.settings = settings
    install_error_handlers(app)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )
    app.add_middleware(RequestContextMiddleware, max_body_bytes=settings.max_request_bytes)

    app.include_router(health_router, prefix=API_PREFIX)
    app.include_router(auth_router, prefix=API_PREFIX)
    app.include_router(incidents_router, prefix=API_PREFIX)
    if settings.env != "production":
        # Demo control: fixture incidents (simulated) or fault injection into demo services (live).
        app.include_router(simulator_router, prefix=API_PREFIX)
    return app


app = create_app()
