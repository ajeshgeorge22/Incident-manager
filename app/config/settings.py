"""Environment-based configuration.

All settings are read from environment variables prefixed with ``SEVMAN_`` (or from a local
``.env`` file in development). Secrets are typed as ``SecretStr`` so they never appear in logs or
reprs. Validation is fail-closed: an unsafe combination of settings stops the process at startup
instead of silently degrading.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_DEV_JWT_SECRET = "dev-only-insecure-jwt-secret-change-me-0000"  # noqa: S105 - dev placeholder


class Settings(BaseSettings):
    """Application settings."""

    model_config = SettingsConfigDict(
        env_prefix="SEVMAN_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- Runtime -----------------------------------------------------------------------------
    env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_json: bool = True

    # --- Storage -----------------------------------------------------------------------------
    database_url: str = "postgresql+psycopg://sevman:sevman@127.0.0.1:5432/sevman"
    database_pool_size: int = Field(default=10, ge=1, le=100)
    redis_url: str = "redis://127.0.0.1:6379/0"

    # --- LLM ---------------------------------------------------------------------------------
    # "fake" is a deterministic, offline provider driven by scenario fixtures. It is the default
    # so the platform, tests and CI run without API keys and with reproducible results.
    llm_provider: Literal["fake", "anthropic", "openai"] = "fake"
    llm_model: str = "claude-opus-5-5"
    llm_timeout_seconds: float = Field(default=120.0, gt=0, le=600)
    # Claude Opus 5.5 always thinks; effort sets how hard (its API default is "medium").
    llm_effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    llm_max_tokens: int = Field(default=16000, ge=1024, le=64000)
    llm_max_retries: int = Field(default=2, ge=0, le=5)
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    # --- Security ----------------------------------------------------------------------------
    jwt_secret: SecretStr = SecretStr(_DEV_JWT_SECRET)
    jwt_ttl_minutes: int = Field(default=60, ge=5, le=24 * 60)
    jwt_issuer: str = "sevman"
    approval_ttl_minutes: int = Field(default=30, ge=1, le=24 * 60)
    # Development only: when set (and env=development), `python -m app.cli seed-dev-users`
    # creates demo users (admin, alice/approver, bob/responder, victor/viewer) with this password.
    dev_seed_password: SecretStr | None = None
    cors_origins: list[str] = Field(default_factory=list)

    # --- API limits --------------------------------------------------------------------------
    rate_limit_backend: Literal["redis", "memory"] = "redis"
    rate_limit_per_minute: int = Field(default=240, ge=1, le=100_000)  # per principal
    rate_limit_events_per_minute: int = Field(default=600, ge=1, le=100_000)  # alert ingestion
    rate_limit_login_per_minute: int = Field(default=10, ge=1, le=1000)  # per client + username
    max_request_bytes: int = Field(default=512 * 1024, ge=1024, le=16 * 1024 * 1024)
    page_size_max: int = Field(default=100, ge=10, le=1000)

    # --- Background workflow execution -------------------------------------------------------
    # "arq": the API enqueues jobs on Redis and a separate worker runs the LangGraph workflow.
    # "inline": the API process runs workflows itself (single-process local development).
    workflow_dispatch: Literal["arq", "inline"] = "arq"
    worker_queue_name: str = Field(default="sevman:workflows", pattern=r"^[a-z0-9:_-]{1,64}$")
    worker_max_jobs: int = Field(default=4, ge=1, le=100)
    worker_job_timeout_seconds: int = Field(default=900, ge=30, le=3600)
    reconcile_interval_minutes: int = Field(default=1, ge=1, le=60)

    # --- Workflow bounds ---------------------------------------------------------------------
    max_investigation_retries: int = Field(default=2, ge=0, le=5)
    max_replans: int = Field(default=2, ge=0, le=5)
    dedup_window_minutes: int = Field(default=30, ge=1, le=24 * 60)
    investigation_lookback_minutes: int = Field(default=30, ge=5, le=24 * 60)
    max_invalid_approval_resumes: int = Field(default=5, ge=1, le=20)
    verification_attempts: int = Field(default=3, ge=1, le=20)
    verification_interval_seconds: float = Field(default=15.0, ge=0, le=600)

    # --- Remediation -------------------------------------------------------------------------
    # Only the simulated remediation environment exists. Live infrastructure adapters are a
    # deliberate non-goal of the initial implementation, so "live" is not an accepted value.
    remediation_mode: Literal["simulation"] = "simulation"
    remediation_action_timeout_seconds: float = Field(default=60.0, gt=0, le=900)
    remediation_max_attempts: int = Field(default=2, ge=1, le=5)

    # --- Telemetry sources -------------------------------------------------------------------
    # "simulated": scenario fixtures served in memory (tests, offline demo).
    # "live": Prometheus, Loki and Tempo, with remediation sent to the demo services' control
    # plane (docker compose --profile observability). Still SIMULATED services, never real infra.
    telemetry_provider: Literal["simulated", "live"] = "simulated"
    prometheus_url: str = "http://127.0.0.1:9090"
    loki_url: str = "http://127.0.0.1:3100"
    tempo_url: str = "http://127.0.0.1:3200"
    telemetry_http_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    # Control-plane base URL per demo service, e.g. {"orders-api": "http://orders-api:8080"}.
    demo_service_urls: dict[str, str] = Field(default_factory=dict)
    demo_admin_token: SecretStr | None = None
    # YAML file listing the organisation's MCP servers and which tools give which evidence
    # (docs/mcp.md). Kinds it configures are read over MCP; the rest from the provider above.
    mcp_config_path: Path | None = None

    # --- Self-observability ------------------------------------------------------------------
    # Port for SevMan's own Prometheus metrics (container network only). None = disabled.
    metrics_port: int | None = Field(default=None, ge=1024, le=65535)
    otel_exporter_otlp_endpoint: str | None = None
    # Export prompt/completion text on LLM spans (redacted text, but may contain log excerpts).
    otel_capture_content: bool = False
    langfuse_host: str | None = None
    langfuse_project_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    langfuse_public_key: SecretStr | None = None
    langfuse_secret_key: SecretStr | None = None

    @field_validator(
        "anthropic_api_key",
        "openai_api_key",
        "dev_seed_password",
        "langfuse_public_key",
        "langfuse_secret_key",
        "demo_admin_token",
        "langfuse_host",
        "langfuse_project_id",
        "otel_exporter_otlp_endpoint",
        "mcp_config_path",
        mode="before",
    )
    @classmethod
    def _blank_secret_is_unset(cls, value: object) -> object:
        # Compose passes unset variables as "" (${VAR:-}); an empty secret is no secret at all.
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        return value

    @model_validator(mode="after")
    def _validate_safety(self) -> Settings:
        if len(self.jwt_secret.get_secret_value()) < 32:
            raise ValueError("SEVMAN_JWT_SECRET must be at least 32 characters")
        if self.llm_provider == "anthropic" and self.anthropic_api_key is None:
            raise ValueError("SEVMAN_ANTHROPIC_API_KEY is required when llm_provider=anthropic")
        if self.llm_provider == "openai" and self.openai_api_key is None:
            raise ValueError("SEVMAN_OPENAI_API_KEY is required when llm_provider=openai")
        # Langfuse export is switched on by the host; it then needs the key and project together.
        if self.langfuse_host is not None and (
            self.langfuse_secret_key is None or self.langfuse_project_id is None
        ):
            raise ValueError(
                "SEVMAN_LANGFUSE_HOST requires SEVMAN_LANGFUSE_SECRET_KEY and "
                "SEVMAN_LANGFUSE_PROJECT_ID"
            )
        if self.demo_admin_token is not None and len(self.demo_admin_token) < 24:
            raise ValueError("SEVMAN_DEMO_ADMIN_TOKEN must be at least 24 characters")
        if (
            self.telemetry_provider == "live"
            and self.demo_service_urls
            and not self.demo_admin_token
        ):
            raise ValueError("SEVMAN_DEMO_ADMIN_TOKEN is required to remediate demo services")
        if self.env == "production":
            secret = self.jwt_secret.get_secret_value()
            if secret == _DEV_JWT_SECRET or len(secret) < 32:
                raise ValueError(
                    "SEVMAN_JWT_SECRET must be set to a random value of at least 32 characters "
                    "in production"
                )
            if self.dev_seed_password is not None:
                raise ValueError("SEVMAN_DEV_SEED_PASSWORD must not be set in production")
            if self.rate_limit_backend != "redis":
                raise ValueError("production requires the redis rate-limit backend")
        return self

    @property
    def langfuse_enabled(self) -> bool:
        return self.langfuse_host is not None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance (cached)."""
    return Settings()
