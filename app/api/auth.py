"""Login and identity endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.security import OAuth2PasswordRequestForm

from app.api.deps import INGESTERS, READERS, Services, authorized, client_ip, enforce_limit
from app.schemas.api import MeResponse, TokenResponse
from app.security.principal import Principal

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/token", response_model=TokenResponse)
async def login(
    request: Request,
    services: Services,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
) -> TokenResponse:
    """Exchange a username and password (form-encoded, OAuth2 password flow) for a JWT."""
    ip = client_ip(request)
    username = form.username.strip().lower()[:64]
    per_minute = services.settings.rate_limit_login_per_minute
    # Per account (slows password guessing) and per client (slows spraying across accounts).
    # Fail closed: if the limiter is down, refuse logins rather than allow unlimited guessing.
    await enforce_limit(services, f"login:{ip}:{username}", per_minute, fail_closed=True)
    await enforce_limit(services, f"login-ip:{ip}", per_minute * 5, fail_closed=True)
    result = await services.identity.login(username, form.password)
    return TokenResponse(
        access_token=result.access_token,
        expires_at=result.expires_at,
        username=result.principal.subject,
        roles=sorted(result.principal.roles),
    )


@router.get("/me", response_model=MeResponse)
async def me(
    principal: Annotated[Principal, Depends(authorized(READERS | INGESTERS))],
) -> MeResponse:
    return MeResponse(
        subject=principal.subject,
        kind=principal.kind,
        actor_id=principal.actor_id,
        roles=sorted(principal.roles),
    )
