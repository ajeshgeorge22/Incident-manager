"""Password hashing, JWT access tokens and API keys.

* Passwords: Argon2id (``argon2-cffi`` defaults, RFC 9106 low-memory profile).
* Access tokens: HS256 JWTs with ``iss``, ``aud``, ``exp``, ``iat``, ``jti`` and a per-user
  ``ver`` claim. The token carries identity only; roles are re-read from the database on every
  request, so revoking a role or deactivating a user takes effect immediately.
* API keys: ``snt_`` + 32 random bytes (base64url). Only the SHA-256 hash is stored.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

API_KEY_PREFIX = "snt_"
_AUDIENCE = "sentinelai-api"
_ALGORITHM = "HS256"
_hasher = PasswordHasher()
# Verified against when the username does not exist, so a login takes the same time either way.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

MIN_PASSWORD_LENGTH = 12


class InvalidTokenError(Exception):
    """The bearer credential is missing, malformed, expired or not signed by us."""


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LENGTH} characters")
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Constant-work check. ``password_hash=None`` (unknown user) still performs a verification."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


@dataclass(frozen=True)
class TokenClaims:
    subject: str
    token_version: int
    jti: str
    expires_at: datetime


def issue_access_token(
    *,
    subject: str,
    token_version: int,
    secret: str,
    issuer: str,
    ttl: timedelta,
    now: datetime,
) -> tuple[str, datetime]:
    expires = now + ttl
    token = jwt.encode(
        {
            "iss": issuer,
            "aud": _AUDIENCE,
            "sub": subject,
            "ver": token_version,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": uuid.uuid4().hex,
        },
        secret,
        algorithm=_ALGORITHM,
    )
    return token, expires


def decode_access_token(token: str, *, secret: str, issuer: str, now: datetime) -> TokenClaims:
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[_ALGORITHM],  # pinned: never accept "none" or an attacker-chosen alg
            audience=_AUDIENCE,
            issuer=issuer,
            # Time claims are checked below against the injected clock (one source of time).
            options={
                "require": ["exp", "iat", "nbf", "sub", "jti", "iss", "aud"],
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(type(exc).__name__) from exc
    ts = int(now.timestamp())
    try:
        exp, nbf = int(claims["exp"]), int(claims["nbf"])
    except (TypeError, ValueError) as exc:
        raise InvalidTokenError("malformed time claims") from exc
    if exp <= ts:
        raise InvalidTokenError("ExpiredSignatureError")
    if nbf > ts + 5:  # small tolerance for clock skew between API replicas
        raise InvalidTokenError("ImmatureSignatureError")
    ver = claims.get("ver")
    if not isinstance(ver, int) or not isinstance(claims["sub"], str):
        raise InvalidTokenError("malformed claims")
    return TokenClaims(
        subject=claims["sub"],
        token_version=ver,
        jti=str(claims["jti"]),
        expires_at=datetime.fromtimestamp(exp, tz=now.tzinfo),
    )


def generate_api_key() -> tuple[str, str, str]:
    """Return ``(plaintext, display_prefix, sha256_hash)``. Show the plaintext once only."""
    plaintext = API_KEY_PREFIX + secrets.token_urlsafe(32)
    return plaintext, plaintext[:12], hash_api_key(plaintext)


def hash_api_key(plaintext: str) -> str:
    # API keys have 256 bits of entropy, so a fast hash is appropriate (no brute-force risk).
    return hashlib.sha256(plaintext.encode()).hexdigest()


def looks_like_api_key(credential: str) -> bool:
    return credential.startswith(API_KEY_PREFIX)


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
