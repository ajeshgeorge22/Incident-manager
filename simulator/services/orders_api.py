"""orders-api: the demo microservice that live incident scenarios break. SIMULATED SERVICE.

The business logic is a stand-in (an order lookup is ``SELECT pg_sleep(~0.17)``), but everything
SentinelAI observes is real:

* a real psycopg connection pool against a real PostgreSQL database, so pool exhaustion, waits and
  timeouts emerge from actual load, not from scripted numbers;
* Prometheus metrics (``/metrics``), JSON logs pushed to Loki, and OpenTelemetry traces;
* deployments and configuration changes are logged as structured ``deploy`` events, which is
  where SentinelAI reads the change history from.

Control plane (``/admin/*``, bearer token): the endpoints SentinelAI's remediation tools call
(restart, config, scale, rollback, cache, database reconnect, feature flags), plus fault injection
for demos. "Restart" re-creates the connection pool with the current configuration inside the
process, which is what a container restart would change for this service; replica counts are
recorded but not acted on (there is one container). Nothing outside this process is changed.

Logs are sampled like a production pipeline would: repeated error lines at most once per 2 s per
kind, and successful request lines once per minute.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import os
import random
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Annotated, Any, Protocol

from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    ProcessCollector,
    generate_latest,
)
from pydantic import BaseModel, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from simulator.services.loki import LokiLogger
from simulator.services.tracing import ServiceTracer

BASE_VERSION = "2.13.2"
BASE_CONFIG = {"DB_POOL_MAX_SIZE": "50", "DB_POOL_TIMEOUT_SECONDS": "5"}
# Keys the control plane accepts, with inclusive integer bounds.
ALLOWED_CONFIG: dict[str, tuple[int, int]] = {
    "DB_POOL_MAX_SIZE": (1, 60),  # the database role allows 70 connections
    "DB_POOL_TIMEOUT_SECONDS": (1, 60),
}
# Fault injection: scenario -> the bad release it deploys.
FAULTS: dict[str, dict[str, Any]] = {
    "db_connection_exhaustion": {
        "version": "2.14.0",
        "config": {"DB_POOL_MAX_SIZE": "5"},
        "deployed_by": "ci-pipeline (merge of PR #482)",
        "change_summary": "Refactor DB configuration loading to environment-based settings",
    },
}
_TOKEN_MIN_LENGTH = 24


class OrdersSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ORDERS_", extra="ignore")

    service_name: str = "orders-api"
    environment: str = "production"
    db_url: str = "postgresql://orders_app:orders_app@127.0.0.1:5432/orders"
    admin_token: SecretStr | None = None
    loki_url: str | None = None
    otel_endpoint: str | None = None
    trace_sample_ratio: float = Field(default=0.1, ge=0.0, le=1.0)
    query_seconds_min: float = Field(default=0.15, ge=0.0, le=5.0)
    query_seconds_max: float = Field(default=0.20, ge=0.0, le=5.0)


# --- connection pool -------------------------------------------------------------------------


class PoolTimeoutError(Exception):
    """No connection became available within the pool timeout."""


class Pool(Protocol):
    """What the service needs from a connection pool (psycopg's, or a fake in tests)."""

    max_size: int
    timeout: float

    async def acquire(self) -> Any: ...
    async def release(self, conn: Any) -> None: ...
    async def query(self, conn: Any, seconds: float) -> None: ...
    def stats(self) -> tuple[int, int, int]: ...  # (size, available, waiting)
    async def close(self) -> None: ...


PoolFactory = Callable[[int, float], Awaitable[Pool]]


class PsycopgPool:
    """A real psycopg AsyncConnectionPool."""

    def __init__(self, inner: Any, max_size: int, timeout: float) -> None:
        self._inner = inner
        self.max_size = max_size
        self.timeout = timeout

    @classmethod
    def factory(cls, url: str) -> PoolFactory:
        async def create(max_size: int, timeout: float) -> Pool:  # noqa: ASYNC109
            from psycopg_pool import AsyncConnectionPool

            inner = AsyncConnectionPool(
                url,
                min_size=min(2, max_size),
                max_size=max_size,
                timeout=timeout,
                open=False,
                name="orders",
            )
            await inner.open(wait=True, timeout=30)
            return cls(inner, max_size, timeout)

        return create

    async def acquire(self) -> Any:
        from psycopg_pool import PoolTimeout

        try:
            return await self._inner.getconn()
        except PoolTimeout as exc:
            raise PoolTimeoutError(str(exc)) from exc

    async def release(self, conn: Any) -> None:
        await self._inner.putconn(conn)

    async def query(self, conn: Any, seconds: float) -> None:
        await conn.execute("SELECT pg_sleep(%s)", (seconds,))

    def stats(self) -> tuple[int, int, int]:
        s = self._inner.get_stats()
        return s.get("pool_size", 0), s.get("pool_available", 0), s.get("requests_waiting", 0)

    async def close(self) -> None:
        await self._inner.close(timeout=self.timeout + 5)


# --- service state ---------------------------------------------------------------------------


@dataclass
class ServiceState:
    version: str = BASE_VERSION
    previous_versions: list[str] = field(default_factory=list)
    releases: dict[str, dict[str, str]] = field(
        default_factory=lambda: {BASE_VERSION: dict(BASE_CONFIG)}
    )
    running_config: dict[str, str] = field(default_factory=lambda: dict(BASE_CONFIG))
    # Applied on the next restart, like changed environment variables.
    pending_config: dict[str, str] = field(default_factory=lambda: dict(BASE_CONFIG))
    replicas: int = 3
    flags: dict[str, bool] = field(default_factory=dict)
    cache: dict[str, str] = field(default_factory=dict)
    restarts: int = 0


class LogSampler:
    """Allow one line per key per interval (log volume control, as real pipelines do)."""

    def __init__(self) -> None:
        self._last: dict[str, float] = {}

    def allow(self, key: str, interval: float) -> bool:
        now = time.monotonic()
        if now - self._last.get(key, -1e9) < interval:
            return False
        self._last[key] = now
        return True


class Metrics:
    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        ProcessCollector(registry=self.registry)
        self.requests = Counter(
            "http_requests_total",
            "HTTP requests",
            ["method", "route", "code"],
            registry=self.registry,
        )
        self.duration = Histogram(
            "http_request_duration_seconds",
            "HTTP request latency",
            ["method", "route"],
            buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 7.5, 10, 30),
            registry=self.registry,
        )
        self.pool_wait = Histogram(
            "db_pool_wait_seconds",
            "Time spent waiting for a database connection",
            buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 2.5, 5, 7.5, 10, 30),
            registry=self.registry,
        )
        self.pool_max = Gauge("db_pool_max_size", "Configured pool size", registry=self.registry)
        self.pool_in_use = Gauge(
            "db_pool_connections_in_use",
            "Connections checked out (15 s moving average)",
            registry=self.registry,
        )
        self.pool_waiters = Gauge(
            "db_pool_waiters", "Requests waiting for a connection", registry=self.registry
        )
        self.info = Gauge("app_info", "Running release", ["version"], registry=self.registry)


class OrdersService:
    def __init__(
        self,
        settings: OrdersSettings,
        pool_factory: PoolFactory,
        logger: LokiLogger,
        tracer: ServiceTracer,
    ) -> None:
        self.settings = settings
        self._pool_factory = pool_factory
        self.log = logger
        self.tracer = tracer
        self.state = ServiceState()
        self.metrics = Metrics()
        self.sampler = LogSampler()
        self.pool: Pool | None = None
        self._lifecycle = asyncio.Lock()
        self._in_use_samples: deque[tuple[float, int]] = deque()
        self._monitor: asyncio.Task[None] | None = None

    # --- lifecycle -----------------------------------------------------------------------

    async def start(self) -> None:
        await self._open_pool()
        self._monitor = asyncio.create_task(self._monitor_pool(), name="pool-monitor")

    async def stop(self) -> None:
        if self._monitor is not None:
            self._monitor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor
        if self.pool is not None:
            await self.pool.close()

    async def _open_pool(self) -> None:
        cfg = self.state.running_config
        max_size = int(cfg["DB_POOL_MAX_SIZE"])
        timeout = float(cfg["DB_POOL_TIMEOUT_SECONDS"])
        self.log.log(
            "INFO",
            "app.startup",
            f"Starting {self.settings.service_name} version={self.state.version} "
            f"db_pool_max_size={max_size} db_pool_timeout={timeout:g}s",
        )
        new = await self._pool_factory(max_size, timeout)
        old, self.pool = self.pool, new
        self.metrics.pool_max.set(max_size)
        self.metrics.info.clear()
        self.metrics.info.labels(version=self.state.version).set(1)
        self.log.log(
            "INFO",
            "app.db",
            f"Database pool initialised: max_size={max_size} timeout={timeout:g}s "
            f"host={_db_host(self.settings.db_url)}",
        )
        if old is not None:
            # In-flight requests return their connections to the pool they took them from.
            asyncio.create_task(old.close())  # noqa: RUF006 - fire and forget drain

    async def _monitor_pool(self) -> None:
        """Sample pool usage every 250 ms; export a 15 s moving average and warn on saturation."""
        while True:
            await asyncio.sleep(0.25)
            pool = self.pool
            if pool is None:
                continue
            size, available, waiting = pool.stats()
            in_use = max(size - available, 0)
            now = time.monotonic()
            self._in_use_samples.append((now, in_use))
            while self._in_use_samples and now - self._in_use_samples[0][0] > 15:
                self._in_use_samples.popleft()
            avg = sum(v for _, v in self._in_use_samples) / len(self._in_use_samples)
            self.metrics.pool_in_use.set(round(avg, 3))
            self.metrics.pool_waiters.set(waiting)
            if in_use >= pool.max_size and waiting > 0 and self.sampler.allow("pool-high", 15):
                self.log.log(
                    "WARN",
                    "app.db",
                    f"Connection pool utilisation high: {in_use}/{pool.max_size} connections "
                    f"in use, {waiting} waiters",
                )

    # --- request handling ----------------------------------------------------------------

    async def handle(self, method: str, route: str, path: str) -> Response:
        started = time.perf_counter()
        code = 200
        with self.tracer.span(f"{method} {route}", server=True) as span:
            trace_id = self.tracer.trace_id(span)
            pool = self.pool
            try:
                if pool is None:
                    raise PoolTimeoutError("pool not initialised")
                await self._query(pool)
            except PoolTimeoutError:
                code = 500
                elapsed = time.perf_counter() - started
                span.set_attribute("http.status_code", "500")
                self.tracer.mark_error(span, "PoolTimeout")
                size, available, waiting = pool.stats() if pool else (0, 0, 0)
                if self.sampler.allow("pool-timeout", 2.0):
                    self.log.log(
                        "ERROR",
                        "app.db",
                        f"PoolTimeout: timed out after {pool.timeout if pool else 0:.1f}s "
                        "waiting for a database connection "
                        f"(size={pool.max_size if pool else 0}, in_use={size - available}, "
                        f"waiters={waiting})",
                        trace_id=trace_id,
                    )
                if self.sampler.allow("http-500", 2.0):
                    self.log.log(
                        "ERROR",
                        "app.http",
                        f"{method} {path} 500 Internal Server Error (PoolTimeout) "
                        f"{elapsed * 1000:.0f}ms",
                        trace_id=trace_id,
                    )
            except Exception as exc:
                code = 500
                self.tracer.mark_error(span, type(exc).__name__)
                if self.sampler.allow(f"error-{type(exc).__name__}", 2.0):
                    self.log.log(
                        "ERROR",
                        "app.http",
                        f"{method} {path} 500 Internal Server Error ({type(exc).__name__})",
                        trace_id=trace_id,
                    )
            else:
                span.set_attribute("http.status_code", "200")
                if self.sampler.allow("http-200", 60.0):
                    elapsed = time.perf_counter() - started
                    self.log.log(
                        "INFO",
                        "app.http",
                        f"{method} {path} 200 {elapsed * 1000:.0f}ms",
                        trace_id=trace_id,
                    )
        elapsed = time.perf_counter() - started
        self.metrics.requests.labels(method=method, route=route, code=str(code)).inc()
        self.metrics.duration.labels(method=method, route=route).observe(elapsed)
        if code == 200:
            return JSONResponse({"status": "ok"})
        return JSONResponse({"error": "internal server error"}, status_code=500)

    async def _query(self, pool: Pool) -> None:
        waited = time.perf_counter()
        with self.tracer.span("db.pool.acquire") as acquire:
            waiting = pool.stats()[2]
            acquire.set_attribute("db.pool.size", str(pool.max_size))
            acquire.set_attribute("db.pool.waiters", str(waiting))
            try:
                conn = await pool.acquire()
            except PoolTimeoutError:
                self.metrics.pool_wait.observe(time.perf_counter() - waited)
                self.tracer.mark_error(acquire, "PoolTimeout")
                raise
        self.metrics.pool_wait.observe(time.perf_counter() - waited)
        try:
            with self.tracer.span("db.query SELECT orders"):
                hold = random.uniform(  # noqa: S311 - simulated work, not security
                    self.settings.query_seconds_min, self.settings.query_seconds_max
                )
                await pool.query(conn, hold)
        finally:
            await pool.release(conn)

    # --- control plane -------------------------------------------------------------------

    async def restart(self) -> dict[str, object]:
        async with self._lifecycle:
            self.state.running_config = dict(self.state.pending_config)
            self.state.restarts += 1
            self.log.log("INFO", "app.lifecycle", "Restart requested by control plane")
            await self._open_pool()
            return {"restart_count": self.state.restarts, "replicas": self.state.replicas}

    async def reconnect_database(self) -> dict[str, object]:
        # Re-creates the pool with the *running* configuration: it does not fix a bad pool size.
        async with self._lifecycle:
            self.log.log("INFO", "app.db", "Database reconnect requested by control plane")
            await self._open_pool()
        return {"reconnected": True}

    async def set_config(self, key: str, value: str) -> dict[str, object]:
        bounds = ALLOWED_CONFIG.get(key)
        if bounds is None:
            raise HTTPException(400, f"config key {key!r} is not allowed")
        try:
            number = int(value)
        except ValueError:
            raise HTTPException(400, f"{key} must be an integer") from None
        if not bounds[0] <= number <= bounds[1]:
            raise HTTPException(400, f"{key} must be within {bounds[0]}..{bounds[1]}")
        previous = self.state.pending_config.get(key)
        self.state.pending_config[key] = str(number)
        self.log.log(
            "INFO",
            "app.config",
            f"Configuration updated: {key}={number} (was {previous}); applies on restart",
        )
        return {"key": key, "previous_value": previous, "new_value": str(number)}

    async def scale(self, replicas: int) -> dict[str, object]:
        previous, self.state.replicas = self.state.replicas, replicas
        self.log.log("INFO", "app.lifecycle", f"Scaled replicas {previous} -> {replicas}")
        return {"previous_replicas": previous, "replicas": replicas}

    async def rollback(self, version: str) -> dict[str, object]:
        if version not in self.state.previous_versions or version not in self.state.releases:
            raise HTTPException(400, f"version {version!r} is not a known previous release")
        return await self.deploy(
            version,
            dict(self.state.releases[version]),
            deployed_by="sentinelai (approved rollback)",
            change_summary=f"Rollback to {version}",
        )

    async def deploy(
        self, version: str, config: dict[str, str], *, deployed_by: str, change_summary: str
    ) -> dict[str, object]:
        async with self._lifecycle:
            previous = self.state.version
            merged = {**self.state.pending_config, **config}
            changes = {
                key: [self.state.running_config.get(key, ""), value]
                for key, value in merged.items()
                if self.state.running_config.get(key) != value
            }
            if previous != version and previous not in self.state.previous_versions:
                self.state.previous_versions.append(previous)
            self.state.version = version
            self.state.releases.setdefault(version, dict(merged))
            self.state.pending_config = dict(merged)
            self.state.running_config = dict(merged)
            self.log.log(
                "INFO",
                "app.deploy",
                f"Deployed {self.settings.service_name} {version} (previous {previous}): "
                f"{change_summary}",
                stream="deploy",
                event="deployment",
                version=version,
                previous_version=previous,
                deployed_by=deployed_by,
                change_summary=change_summary,
                config_changes=changes,
            )
            await self._open_pool()
            return {"previous_version": previous, "version": version}

    async def inject(self, scenario: str) -> dict[str, object]:
        fault = FAULTS.get(scenario)
        if fault is None:
            raise HTTPException(404, f"unknown scenario {scenario!r}")
        if self.state.version == fault["version"]:
            config = self.state.running_config
            if all(config.get(k) == v for k, v in fault["config"].items()):
                raise HTTPException(409, f"{scenario} is already active; reset first")
            # Repaired in place (config fix, release unchanged): start again from the good release.
            await self.reset()
        result = await self.deploy(
            fault["version"],
            fault["config"],
            deployed_by=fault["deployed_by"],
            change_summary=fault["change_summary"],
        )
        return {"scenario": scenario, **result}

    async def reset(self) -> dict[str, object]:
        self.state.flags.clear()
        self.state.cache.clear()
        return await self.deploy(
            BASE_VERSION,
            dict(BASE_CONFIG),
            deployed_by="demo operator (reset)",
            change_summary=f"Redeploy known-good release {BASE_VERSION}",
        )

    def snapshot(self) -> dict[str, object]:
        size, available, waiting = self.pool.stats() if self.pool else (0, 0, 0)
        return {
            "version": self.state.version,
            "previous_versions": self.state.previous_versions,
            "running_config": self.state.running_config,
            "pending_config": self.state.pending_config,
            "replicas": self.state.replicas,
            "restarts": self.state.restarts,
            "flags": self.state.flags,
            "pool": {"size": size, "in_use": size - available, "waiting": waiting},
        }


def _db_host(url: str) -> str:
    """host:port from a connection URL, never the credentials."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    return f"{parts.hostname or 'unknown'}:{parts.port or 5432}"


# --- HTTP layer ------------------------------------------------------------------------------


class ConfigBody(BaseModel):
    key: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")
    value: str = Field(max_length=64)


class ScaleBody(BaseModel):
    replicas: int = Field(ge=0, le=100)


class RollbackBody(BaseModel):
    version: str = Field(pattern=r"^[0-9A-Za-z.\-]{1,32}$")


class FlagBody(BaseModel):
    flag: str = Field(pattern=r"^[a-z0-9_.\-]{1,64}$")
    enabled: bool


class OrderBody(BaseModel):
    note: str | None = Field(default=None, max_length=2000)


def create_app(
    settings: OrdersSettings | None = None, pool_factory: PoolFactory | None = None
) -> FastAPI:
    settings = settings or OrdersSettings()
    token = settings.admin_token.get_secret_value() if settings.admin_token else None
    if token is not None and len(token) < _TOKEN_MIN_LENGTH:
        raise ValueError(f"ORDERS_ADMIN_TOKEN must be at least {_TOKEN_MIN_LENGTH} characters")
    logger = LokiLogger(settings.loki_url, service=settings.service_name, env=settings.environment)
    tracer = ServiceTracer(
        settings.service_name,
        settings.environment,
        settings.otel_endpoint,
        settings.trace_sample_ratio,
    )
    service = OrdersService(
        settings, pool_factory or PsycopgPool.factory(settings.db_url), logger, tracer
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await logger.start()
        await service.start()
        try:
            yield
        finally:
            await service.stop()
            tracer.shutdown()
            await logger.stop()

    app = FastAPI(title=settings.service_name, docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.service = service

    def require_admin(authorization: Annotated[str | None, Header()] = None) -> None:
        if token is None:
            raise HTTPException(503, "control plane disabled (ORDERS_ADMIN_TOKEN not set)")
        presented = (authorization or "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(presented.encode(), token.encode()):
            raise HTTPException(401, "invalid control-plane token")

    Admin = Depends(require_admin)

    @app.get("/orders/{order_id}")
    async def get_order(order_id: Annotated[int, Path(ge=1)]) -> Response:
        return await service.handle("GET", "/orders/{id}", f"/orders/{order_id}")

    @app.post("/orders")
    async def create_order(body: OrderBody) -> Response:
        if body.note:
            # Customer-provided text lands in the logs verbatim: untrusted data for SentinelAI.
            service.log.log("INFO", "app.orders", f"Order note from customer: '{body.note[:500]}'")
        return await service.handle("POST", "/orders", "/orders")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        # Liveness only: the process is up. It does not touch the database, like many real
        # liveness probes, which is why "health check OK" does not mean "service healthy".
        if service.sampler.allow("healthz", 60.0):
            service.log.log("INFO", "app.health", "GET /healthz 200 1ms")
        return {"status": "ok"}

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(generate_latest(service.metrics.registry), media_type=CONTENT_TYPE_LATEST)

    @app.get("/admin/state", dependencies=[Admin])
    async def admin_state() -> dict[str, object]:
        return service.snapshot()

    @app.post("/admin/restart", dependencies=[Admin])
    async def admin_restart() -> dict[str, object]:
        return await service.restart()

    @app.post("/admin/config", dependencies=[Admin])
    async def admin_config(body: ConfigBody) -> dict[str, object]:
        return await service.set_config(body.key, body.value)

    @app.post("/admin/scale", dependencies=[Admin])
    async def admin_scale(body: ScaleBody) -> dict[str, object]:
        return await service.scale(body.replicas)

    @app.post("/admin/rollback", dependencies=[Admin])
    async def admin_rollback(body: RollbackBody) -> dict[str, object]:
        return await service.rollback(body.version)

    @app.post("/admin/cache/clear", dependencies=[Admin])
    async def admin_cache_clear() -> dict[str, object]:
        service.state.cache.clear()
        service.log.log("INFO", "app.cache", "Application cache cleared by control plane")
        return {"cleared": True}

    @app.post("/admin/db/reconnect", dependencies=[Admin])
    async def admin_reconnect() -> dict[str, object]:
        return await service.reconnect_database()

    @app.post("/admin/flags", dependencies=[Admin])
    async def admin_flags(body: FlagBody) -> dict[str, object]:
        previous = service.state.flags.get(body.flag, True)
        service.state.flags[body.flag] = body.enabled
        service.log.log("INFO", "app.flags", f"Feature flag {body.flag} set to {body.enabled}")
        return {"flag": body.flag, "previous": previous, "enabled": body.enabled}

    @app.post("/admin/faults/{scenario}", dependencies=[Admin])
    async def admin_inject(
        scenario: Annotated[str, Path(pattern=r"^[a-z0-9_]{1,64}$")],
    ) -> dict[str, object]:
        return await service.inject(scenario)

    @app.post("/admin/reset", dependencies=[Admin])
    async def admin_reset() -> dict[str, object]:
        return await service.reset()

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    return app


def main() -> None:  # pragma: no cover - container entry point
    import uvicorn

    uvicorn.run(
        create_app(),
        host="0.0.0.0",  # noqa: S104 - container network only; no host port is published
        port=int(os.environ.get("ORDERS_PORT", "8080")),
        access_log=False,
    )


if __name__ == "__main__":  # pragma: no cover
    main()
