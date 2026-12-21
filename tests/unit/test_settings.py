from __future__ import annotations

import pytest
from pydantic import SecretStr, ValidationError

from app.config import Settings


def test_defaults_are_safe() -> None:
    s = Settings(_env_file=None)
    assert s.llm_provider == "fake"
    assert s.llm_model == "claude-opus-5-5"
    assert s.remediation_mode == "simulation"


def test_real_provider_requires_api_key() -> None:
    with pytest.raises(ValidationError, match="ANTHROPIC_API_KEY"):
        Settings(_env_file=None, llm_provider="anthropic")
    s = Settings(_env_file=None, llm_provider="anthropic", anthropic_api_key=SecretStr("k"))
    assert s.anthropic_api_key is not None


def test_production_rejects_default_jwt_secret() -> None:
    with pytest.raises(ValidationError, match="JWT_SECRET"):
        Settings(_env_file=None, env="production")
    Settings(_env_file=None, env="production", jwt_secret=SecretStr("x" * 40))


def test_live_remediation_is_not_accepted() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, remediation_mode="live")


def test_secrets_do_not_leak_in_repr() -> None:
    s = Settings(_env_file=None, llm_provider="anthropic", anthropic_api_key=SecretStr("sk-ant-x"))
    assert "sk-ant-x" not in repr(s)


def test_production_rejects_dev_seed_password_and_in_memory_rate_limits() -> None:
    secret = SecretStr("x" * 40)
    with pytest.raises(ValidationError, match="DEV_SEED_PASSWORD"):
        Settings(
            _env_file=None, env="production", jwt_secret=secret, dev_seed_password=SecretStr("p")
        )
    with pytest.raises(ValidationError, match="redis rate-limit"):
        Settings(_env_file=None, env="production", jwt_secret=secret, rate_limit_backend="memory")


def test_blank_secrets_count_as_unset() -> None:
    # docker compose passes unset variables as empty strings
    with pytest.raises(ValidationError, match="ANTHROPIC_API_KEY"):
        Settings(_env_file=None, llm_provider="anthropic", anthropic_api_key="")
    assert Settings(_env_file=None, dev_seed_password="  ").dev_seed_password is None
    with pytest.raises(ValidationError, match="at least 32"):
        Settings(_env_file=None, jwt_secret="")
