from __future__ import annotations

import base64
import json
from datetime import timedelta

import jwt
import pytest

from app.security.credentials import (
    API_KEY_PREFIX,
    InvalidTokenError,
    decode_access_token,
    generate_api_key,
    hash_api_key,
    hash_password,
    issue_access_token,
    looks_like_api_key,
    verify_password,
)
from tests.conftest import T0

SECRET = "unit-test-secret-of-sufficient-length-000"
ISSUER = "sevman"


def _token(**overrides: object) -> str:
    args: dict[str, object] = {
        "subject": "alice",
        "token_version": 1,
        "secret": SECRET,
        "issuer": ISSUER,
        "ttl": timedelta(minutes=60),
        "now": T0,
    }
    args.update(overrides)
    token, _ = issue_access_token(**args)  # type: ignore[arg-type]
    return token


def test_password_hash_roundtrip_and_minimum_length() -> None:
    hashed = hash_password("correct horse battery")
    assert hashed.startswith("$argon2id$")
    assert verify_password("correct horse battery", hashed)
    assert not verify_password("wrong password!!", hashed)
    with pytest.raises(ValueError, match="at least 12"):
        hash_password("short")


def test_unknown_user_still_runs_a_verification_and_fails() -> None:
    assert verify_password("anything at all", None) is False
    assert verify_password("anything at all", "not-a-hash") is False


def test_token_roundtrip() -> None:
    claims = decode_access_token(_token(), secret=SECRET, issuer=ISSUER, now=T0)
    assert claims.subject == "alice"
    assert claims.token_version == 1
    assert claims.expires_at == T0 + timedelta(minutes=60)


@pytest.mark.parametrize(
    ("token_kwargs", "decode_kwargs"),
    [
        ({}, {"secret": "another-secret-that-is-long-enough-0000"}),
        ({}, {"issuer": "someone-else"}),
        ({}, {"now": T0 + timedelta(minutes=60)}),  # expired exactly at exp
        ({"now": T0 + timedelta(minutes=10)}, {}),  # not valid yet (nbf in the future)
    ],
)
def test_token_rejections(
    token_kwargs: dict[str, object], decode_kwargs: dict[str, object]
) -> None:
    kwargs: dict[str, object] = {"secret": SECRET, "issuer": ISSUER, "now": T0}
    kwargs.update(decode_kwargs)
    with pytest.raises(InvalidTokenError):
        decode_access_token(_token(**token_kwargs), **kwargs)  # type: ignore[arg-type]


def test_tampered_payload_is_rejected() -> None:
    header, payload, signature = _token().split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims["sub"] = "admin"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    with pytest.raises(InvalidTokenError):
        decode_access_token(f"{header}.{forged}.{signature}", secret=SECRET, issuer=ISSUER, now=T0)


def test_alg_none_token_is_rejected() -> None:
    unsigned = jwt.encode(
        {
            "sub": "admin",
            "iss": ISSUER,
            "aud": "sevman-api",
            "ver": 1,
            "jti": "x",
            "iat": int(T0.timestamp()),
            "nbf": int(T0.timestamp()),
            "exp": int((T0 + timedelta(hours=1)).timestamp()),
        },
        key=None,  # type: ignore[arg-type]  # deliberately unsigned: the alg "none" attack
        algorithm="none",
    )
    with pytest.raises(InvalidTokenError):
        decode_access_token(unsigned, secret=SECRET, issuer=ISSUER, now=T0)


def test_token_missing_required_claims_is_rejected() -> None:
    partial = jwt.encode({"sub": "alice"}, SECRET, algorithm="HS256")
    with pytest.raises(InvalidTokenError):
        decode_access_token(partial, secret=SECRET, issuer=ISSUER, now=T0)


def test_api_keys_are_random_and_stored_only_as_hashes() -> None:
    key, prefix, digest = generate_api_key()
    other, _, other_digest = generate_api_key()
    assert key.startswith(API_KEY_PREFIX) and looks_like_api_key(key)
    assert key != other and digest != other_digest
    assert prefix == key[:12] and len(digest) == 64
    assert hash_api_key(key) == digest and key not in digest
    assert not looks_like_api_key(_token())
