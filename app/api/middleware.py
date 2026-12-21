"""ASGI middleware: request IDs, security headers, request-size limit, access log.

Written as plain ASGI (not ``BaseHTTPMiddleware``) so the body-size limit applies while the body
streams in, including chunked requests that send no ``Content-Length``.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

import structlog
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.observability.metrics import METRICS

log = structlog.get_logger("sentinel.access")

_REQUEST_ID = re.compile(r"^[A-Za-z0-9._-]{8,64}$")
_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
]


class BodyTooLargeError(HTTPException):
    """An HTTPException so FastAPI's body parsing re-raises it instead of masking it as 400."""

    def __init__(self, limit: int) -> None:
        super().__init__(413, f"request body exceeds {limit} bytes")


# The interactive docs load their own scripts and styles.
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp, *, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        supplied = headers.get(b"x-request-id", b"").decode("latin-1")
        request_id = supplied if _REQUEST_ID.fullmatch(supplied) else uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        declared = headers.get(b"content-length")
        too_large = False
        if declared is not None:
            try:
                too_large = int(declared) > self.max_body_bytes
            except ValueError:
                too_large = True
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise BodyTooLargeError(self.max_body_bytes)
            return message

        path: str = scope.get("path", "")
        status_holder: dict[str, Any] = {}

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                extra = [(b"x-request-id", request_id.encode())]
                if not path.startswith(_DOCS_PATHS):
                    extra += _SECURITY_HEADERS
                message["headers"] = list(message.get("headers", [])) + extra
            await send(message)

        started = time.perf_counter()
        try:
            if too_large:  # declared too large: refuse before reading anything
                response = JSONResponse(
                    {
                        "error": {
                            "code": "request_too_large",
                            "message": f"request body exceeds {self.max_body_bytes} bytes",
                            "request_id": request_id,
                        }
                    },
                    status_code=413,
                )
                await response(scope, receive, send_with_headers)
                return
            await self.app(scope, limited_receive, send_with_headers)
        finally:
            elapsed = time.perf_counter() - started
            # Route template (e.g. /api/v1/incidents/{incident_id}), never the raw path: bounded
            # metric cardinality. Unmatched paths (404s, scans) share one label.
            route = getattr(scope.get("route"), "path", None) or "unmatched"
            method = str(scope.get("method", ""))
            METRICS.api_requests.labels(
                method=method, route=route, status=str(status_holder.get("status", 500))
            ).inc()
            METRICS.api_latency.labels(method=method, route=route).observe(elapsed)
            log.info(
                "request",
                method=scope.get("method"),
                path=path,  # path only: query strings may carry filters, never credentials
                status=status_holder.get("status"),
                duration_ms=round(elapsed * 1000, 1),
                request_id=request_id,
            )
