"""LLM providers. ``create_llm`` picks one from settings; ``fake`` is the offline default."""

from __future__ import annotations

from app.config import Settings
from app.llm.base import (
    LLMError,
    LLMOutputError,
    LLMProvider,
    LLMRefusalError,
    LLMRequest,
    LLMResult,
    LLMUsage,
)
from app.llm.fake import FakeLLM


def create_llm(settings: Settings) -> LLMProvider:
    if settings.llm_provider == "fake":
        return FakeLLM()
    if settings.llm_provider == "anthropic":
        from app.llm.anthropic_provider import AnthropicLLM

        key = settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None
        return AnthropicLLM(
            model=settings.llm_model,
            effort=settings.llm_effort,
            max_tokens=settings.llm_max_tokens,
            timeout_seconds=settings.llm_timeout_seconds,
            max_retries=settings.llm_max_retries,
            api_key=key,
        )
    raise ValueError(f"LLM provider {settings.llm_provider!r} is not implemented in this build")


__all__ = [
    "FakeLLM",
    "LLMError",
    "LLMOutputError",
    "LLMProvider",
    "LLMRefusalError",
    "LLMRequest",
    "LLMResult",
    "LLMUsage",
    "create_llm",
]
