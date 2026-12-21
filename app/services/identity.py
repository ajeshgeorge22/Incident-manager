"""Authentication: password login, bearer-token resolution, user and API-key management.

Every failure path raises :class:`AuthenticationError` with a generic message, so a caller can't
learn whether a username exists, a key was revoked, or a token expired.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.enums import ActorType, Role
from app.models import ApiKey, User
from app.repositories import AuditRepository
from app.repositories.identity import ApiKeyRepository, UserRepository
from app.schemas.audit import AuditEvent
from app.security.credentials import (
    InvalidTokenError,
    decode_access_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    issue_access_token,
    looks_like_api_key,
    verify_password,
)
from app.security.principal import Principal

log = structlog.get_logger(__name__)

USER_ROLES = frozenset({Role.VIEWER, Role.RESPONDER, Role.APPROVER, Role.ADMIN})
API_KEY_ROLES = frozenset({Role.VIEWER, Role.RESPONDER, Role.INGEST})
_NAME = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
# last_used_at is a hint for operators; writing it on every request would be wasteful.
_TOUCH_INTERVAL = timedelta(minutes=5)


class AuthenticationError(Exception):
    """Credentials are missing or invalid. The message is safe to return to the client."""

    def __init__(self, message: str = "invalid or expired credentials") -> None:
        super().__init__(message)


class IdentityError(ValueError):
    """Invalid user or API-key management request (bad name, role, duplicate)."""


@dataclass(frozen=True)
class LoginResult:
    access_token: str
    expires_at: datetime
    principal: Principal


def _user_principal(user: User) -> Principal:
    return Principal(user.username, ActorType.USER, frozenset(Role(r) for r in user.roles))


def _key_principal(key: ApiKey) -> Principal:
    return Principal(key.name, ActorType.SERVICE, frozenset(Role(r) for r in key.roles))


def _check_name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise IdentityError("names must be 2-64 chars: lowercase letters, digits, '.', '_', '-'")
    return name


def _check_roles(roles: list[str] | list[Role], allowed: frozenset[Role]) -> list[str]:
    try:
        parsed = sorted({Role(r) for r in roles})
    except ValueError as exc:
        raise IdentityError(str(exc)) from exc
    if not parsed or not set(parsed) <= allowed:
        raise IdentityError(
            f"roles must be a non-empty subset of {sorted(r.value for r in allowed)}"
        )
    return [r.value for r in parsed]


class IdentityService:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        clock: Callable[[], datetime],
    ) -> None:
        self._sessions = session_factory
        self._settings = settings
        self._clock = clock

    @property
    def _secret(self) -> str:
        return self._settings.jwt_secret.get_secret_value()

    # --- authentication ------------------------------------------------------------------------

    async def login(self, username: str, password: str) -> LoginResult:
        now = self._clock()
        async with self._sessions() as session, session.begin():
            user = await UserRepository(session).get(username)
            ok = verify_password(password, user.password_hash if user else None)
            if user is None or not ok or not user.is_active:
                user = None
            else:
                user.last_login_at = now
                await self._audit(session, "auth.login", f"user:{user.username}", now)
        if user is None:
            # Separate transaction: the failure must be recorded even though the login fails.
            async with self._sessions() as session, session.begin():
                await self._audit(
                    session, "auth.login_failed", "system:auth", now, user=username[:64]
                )
            raise AuthenticationError("invalid username or password")
        return self._token_for(user, now)

    def _token_for(self, user: User, now: datetime) -> LoginResult:
        token, expires = issue_access_token(
            subject=user.username,
            token_version=user.token_version,
            secret=self._secret,
            issuer=self._settings.jwt_issuer,
            ttl=timedelta(minutes=self._settings.jwt_ttl_minutes),
            now=now,
        )
        return LoginResult(token, expires, _user_principal(user))

    async def authenticate(self, credential: str) -> Principal:
        """Resolve a bearer credential (JWT or API key) to a principal with current roles."""
        if not credential or len(credential) > 4096:
            raise AuthenticationError
        now = self._clock()
        if looks_like_api_key(credential):
            return await self._authenticate_key(credential, now)
        try:
            claims = decode_access_token(
                credential, secret=self._secret, issuer=self._settings.jwt_issuer, now=now
            )
        except InvalidTokenError as exc:
            log.info("token_rejected", reason=str(exc))
            raise AuthenticationError from exc
        async with self._sessions() as session:
            user = await UserRepository(session).get(claims.subject)
        if user is None or not user.is_active or user.token_version != claims.token_version:
            raise AuthenticationError
        return _user_principal(user)

    async def _authenticate_key(self, plaintext: str, now: datetime) -> Principal:
        async with self._sessions() as session, session.begin():
            key = await ApiKeyRepository(session).get_by_hash(hash_api_key(plaintext))
            if key is None or key.revoked_at is not None:
                raise AuthenticationError
            if key.expires_at is not None and key.expires_at <= now:
                raise AuthenticationError
            if key.last_used_at is None or now - key.last_used_at > _TOUCH_INTERVAL:
                key.last_used_at = now
            return _key_principal(key)

    # --- management (CLI and admin) ------------------------------------------------------------

    async def create_user(
        self, username: str, password: str, roles: list[str], *, actor: str, display_name: str = ""
    ) -> Principal:
        name, role_values = _check_name(username), _check_roles(roles, USER_ROLES)
        password_hash = hash_password(password)
        now = self._clock()
        async with self._sessions() as session, session.begin():
            users = UserRepository(session)
            if await users.get(name) is not None:
                raise IdentityError(f"user {name!r} already exists")
            user = await users.create(
                username=name,
                password_hash=password_hash,
                roles=role_values,
                display_name=display_name,
            )
            await self._audit(
                session, "identity.user_created", actor, now, user=name, roles=role_values
            )
            return _user_principal(user)

    async def update_user(
        self,
        username: str,
        *,
        actor: str,
        roles: list[str] | None = None,
        password: str | None = None,
        active: bool | None = None,
    ) -> Principal:
        """Change roles, password or active flag. Password and deactivation revoke old tokens."""
        new_hash = hash_password(password) if password is not None else None
        role_values = _check_roles(roles, USER_ROLES) if roles is not None else None
        now = self._clock()
        async with self._sessions() as session, session.begin():
            user = await UserRepository(session).get(username)
            if user is None:
                raise IdentityError(f"user {username!r} does not exist")
            changes: dict[str, object] = {}
            if role_values is not None:
                user.roles, changes["roles"] = role_values, role_values
            if new_hash is not None:
                user.password_hash, changes["password"] = new_hash, "changed"
                user.token_version += 1
            if active is not None and active != user.is_active:
                user.is_active, changes["active"] = active, active
                if not active:
                    user.token_version += 1
            await self._audit(
                session, "identity.user_updated", actor, now, user=username, **changes
            )
            return _user_principal(user)

    async def create_api_key(
        self, name: str, roles: list[str], *, actor: str, ttl_days: int | None = None
    ) -> tuple[str, Principal]:
        """Create a key and return its plaintext (shown once) and principal."""
        key_name, role_values = _check_name(name), _check_roles(roles, API_KEY_ROLES)
        plaintext, prefix, digest = generate_api_key()
        now = self._clock()
        async with self._sessions() as session, session.begin():
            keys = ApiKeyRepository(session)
            if await keys.get(key_name) is not None:
                raise IdentityError(f"API key {key_name!r} already exists")
            key = await keys.create(
                name=key_name,
                prefix=prefix,
                key_hash=digest,
                roles=role_values,
                created_by=actor,
                expires_at=now + timedelta(days=ttl_days) if ttl_days else None,
            )
            await self._audit(
                session, "identity.api_key_created", actor, now, key=key_name, roles=role_values
            )
            return plaintext, _key_principal(key)

    async def ensure_api_key(
        self, name: str, roles: list[str], current: str | None, *, actor: str
    ) -> str | None:
        """Keep ``current`` if it is a valid key of this family, else rotate.

        A family is ``name`` plus a random suffix (``alertmanager-1a2b3c4d``). Rotation revokes
        every active key of the family and creates a new one. Returns the new plaintext, or None
        when ``current`` is still valid. Used to provision machine credentials into a file.
        """
        _check_name(name)
        now = self._clock()
        if current and looks_like_api_key(current):
            async with self._sessions() as session:
                key = await ApiKeyRepository(session).get_by_hash(hash_api_key(current))
            if (
                key is not None
                and key.name.startswith(f"{name}-")
                and key.revoked_at is None
                and (key.expires_at is None or key.expires_at > now)
                and sorted(key.roles) == _check_roles(roles, API_KEY_ROLES)
            ):
                return None
        async with self._sessions() as session, session.begin():
            for key in await ApiKeyRepository(session).all():
                if key.name.startswith(f"{name}-") and key.revoked_at is None:
                    key.revoked_at = now
                    await self._audit(session, "identity.api_key_revoked", actor, now, key=key.name)
        plaintext, _ = await self.create_api_key(
            f"{name}-{secrets.token_hex(4)}", roles, actor=actor
        )
        return plaintext

    async def revoke_api_key(self, name: str, *, actor: str) -> None:
        now = self._clock()
        async with self._sessions() as session, session.begin():
            key = await ApiKeyRepository(session).get(name)
            if key is None:
                raise IdentityError(f"API key {name!r} does not exist")
            if key.revoked_at is None:
                key.revoked_at = now
                await self._audit(session, "identity.api_key_revoked", actor, now, key=name)

    async def _audit(
        self, session: AsyncSession, action: str, actor: str, at: datetime, **details: object
    ) -> None:
        kind = ActorType.USER if actor.startswith("user:") else ActorType.SYSTEM
        await AuditRepository(session).append(
            [
                AuditEvent(
                    occurred_at=at, actor_type=kind, actor=actor, action=action, details=details
                )
            ]
        )
