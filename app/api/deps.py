"""Request dependencies: services, authentication, role checks and rate limits.

Role matrix (enforced by :func:`authorized`; approval also re-checked in ``ApprovalService``):

==========================  ======  =========  ========  =====  ======
endpoint                    viewer  responder  approver  admin  ingest
==========================  ======  =========  ========  =====  ======
read incidents / plans       yes     yes        yes       yes    no
post alert events            no      yes        yes       yes    yes
trigger simulated scenario   no      yes        yes       yes    no
reject / request changes     no      yes        yes       yes    no
approve a recovery plan      no      no         yes       yes    no
read the audit trail         no      no         yes       yes    no
==========================  ======  =========  ========  =====  ======

Only human users (never API keys) can hold approver or admin (a database constraint), and only
human users can decide on a plan (``ApprovalService``).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Annotated, Literal

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.container import ApiServices
from app.api.errors import ForbiddenError, RateLimitedError
from app.core.enums import Role
from app.security.principal import Principal
from app.services.identity import AuthenticationError

READERS = frozenset({Role.VIEWER, Role.RESPONDER, Role.APPROVER, Role.ADMIN})
INGESTERS = frozenset({Role.INGEST, Role.RESPONDER, Role.APPROVER, Role.ADMIN})
RESPONDERS = frozenset({Role.RESPONDER, Role.APPROVER, Role.ADMIN})
APPROVERS = frozenset({Role.APPROVER, Role.ADMIN})

Scope = Literal["api", "events"]

_bearer = HTTPBearer(auto_error=False, description="JWT from /auth/token, or an API key")


def get_services(request: Request) -> ApiServices:
    services = request.app.state.services
    assert isinstance(services, ApiServices)
    return services


Services = Annotated[ApiServices, Depends(get_services)]


def client_ip(request: Request) -> str:
    # Behind a reverse proxy, run uvicorn with --proxy-headers so this is the real client.
    return request.client.host if request.client else "unknown"


async def enforce_limit(
    services: ApiServices, key: str, per_minute: int, *, fail_closed: bool = False
) -> None:
    decision = await services.limiter.hit(key, per_minute, 60, fail_closed=fail_closed)
    if not decision.allowed:
        raise RateLimitedError(decision.retry_after)


def authorized(
    allowed: frozenset[Role], *, scope: Scope = "api"
) -> Callable[..., Awaitable[Principal]]:
    """Dependency: authenticate the bearer credential, rate-limit, then check roles."""

    async def dependency(
        request: Request,
        services: Services,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> Principal:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise AuthenticationError("missing bearer credentials")
        principal = await services.identity.authenticate(credentials.credentials)
        request.state.principal = principal
        settings = services.settings
        per_minute = (
            settings.rate_limit_events_per_minute
            if scope == "events"
            else settings.rate_limit_per_minute
        )
        await enforce_limit(services, f"{scope}:{principal.actor_id}", per_minute)
        if not principal.roles & allowed:
            raise ForbiddenError("your role does not permit this action")
        return principal

    return dependency


Reader = Annotated[Principal, Depends(authorized(READERS))]
Ingester = Annotated[Principal, Depends(authorized(INGESTERS, scope="events"))]
Responder = Annotated[Principal, Depends(authorized(RESPONDERS))]
Approver = Annotated[Principal, Depends(authorized(APPROVERS))]
