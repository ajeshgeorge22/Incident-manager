"""Uniform error responses: ``{"error": {"code", "message", "request_id"}}``.

Handlers map domain exceptions to HTTP status codes. Unexpected exceptions return a generic 500
with the request ID; the details go to the log, never to the client. Validation errors are
returned without echoing the submitted input (which could contain a password or a token).
"""

from __future__ import annotations

from typing import Any

import structlog
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.agents.incident_detection import InvalidAlertError
from app.repositories.incidents import NotFoundError
from app.security.rate_limit import RateLimiterUnavailableError
from app.services.approvals import (
    ApprovalBindingError,
    ApprovalConflictError,
    ApprovalForbiddenError,
    ApprovalInvalidError,
)
from app.services.dispatch import DispatchError
from app.services.identity import AuthenticationError
from app.services.jobs import SimulationDisabledError

log = structlog.get_logger(__name__)


class ApiError(Exception):
    status_code = status.HTTP_400_BAD_REQUEST
    code = "bad_request"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ForbiddenError(ApiError):
    status_code, code = status.HTTP_403_FORBIDDEN, "forbidden"


class ResourceNotFoundError(ApiError):
    status_code, code = status.HTTP_404_NOT_FOUND, "not_found"


class ConflictError(ApiError):
    status_code, code = status.HTTP_409_CONFLICT, "conflict"


class RateLimitedError(ApiError):
    status_code, code = status.HTTP_429_TOO_MANY_REQUESTS, "rate_limited"

    def __init__(self, retry_after: int) -> None:
        super().__init__("too many requests; retry later")
        self.retry_after = retry_after


def _body(request: Request, code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": getattr(request.state, "request_id", None),
            **extra,
        }
    }


def _respond(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    headers: dict[str, str] | None = None,
    **extra: Any,
) -> JSONResponse:
    return JSONResponse(_body(request, code, message, **extra), status_code, headers=headers)


#: Domain exception -> (status, code). The exception message is safe to show to the client.
_MAPPED: list[tuple[type[Exception], int, str]] = [
    (ApprovalForbiddenError, status.HTTP_403_FORBIDDEN, "forbidden"),
    (ApprovalBindingError, status.HTTP_409_CONFLICT, "plan_mismatch"),
    (ApprovalInvalidError, status.HTTP_409_CONFLICT, "approval_invalid"),
    (ApprovalConflictError, status.HTTP_409_CONFLICT, "conflict"),
    (NotFoundError, status.HTTP_404_NOT_FOUND, "not_found"),
    (InvalidAlertError, status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid_alert"),
    (DispatchError, status.HTTP_503_SERVICE_UNAVAILABLE, "queue_unavailable"),
    (RateLimiterUnavailableError, status.HTTP_503_SERVICE_UNAVAILABLE, "unavailable"),
    (SimulationDisabledError, status.HTTP_409_CONFLICT, "simulation_disabled"),
]


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        headers = (
            {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitedError) else None
        )
        return _respond(request, exc.status_code, exc.code, exc.message, headers)

    @app.exception_handler(AuthenticationError)
    async def _unauthenticated(request: Request, exc: AuthenticationError) -> JSONResponse:
        return _respond(
            request,
            status.HTTP_401_UNAUTHORIZED,
            "unauthorized",
            str(exc),
            {"WWW-Authenticate": "Bearer"},
        )

    for exc_type, status_code, code in _MAPPED:

        def _make(sc: int, c: str) -> Any:
            async def handler(request: Request, exc: Exception) -> JSONResponse:
                return _respond(request, sc, c, str(exc))

            return handler

        app.add_exception_handler(exc_type, _make(status_code, code))

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return _respond(
            request,
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "validation_error",
            "request validation failed",
            details=details[:50],
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed", 413: "request_too_large"}.get(
            exc.status_code, "http_error"
        )
        headers = dict(exc.headers) if exc.headers else None
        return _respond(request, exc.status_code, code, str(exc.detail), headers)

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled_error", path=request.url.path)
        return _respond(
            request,
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "internal_error",
            "an internal error occurred; quote the request_id when reporting it",
        )
