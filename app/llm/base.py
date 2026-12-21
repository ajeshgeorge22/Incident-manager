"""Provider-neutral LLM interface.

Agents ask for a *structured* answer: a Pydantic model class. Providers return a validated
instance of it plus usage figures. Free text is never parsed for decisions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class LLMError(RuntimeError):
    """The model could not produce a usable answer. Callers fall back to rule-based output."""


class LLMRefusalError(LLMError):
    """The model (and any fallback model) declined the request."""


class LLMOutputError(LLMError):
    """The model answered, but the answer did not match the requested schema."""


@dataclass(frozen=True)
class LLMRequest[T: BaseModel]:
    agent: str
    system: str
    user: str
    schema: type[T]
    #: The rule-based answer for the same question. The fake provider returns it; real providers
    #: never see it unless the prompt includes it on purpose.
    draft: T | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LLMUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0


@dataclass(frozen=True)
class LLMResult[T: BaseModel]:
    output: T
    provider: str
    model: str
    usage: LLMUsage


class LLMProvider(Protocol):
    name: str
    model: str

    async def generate(self, request: LLMRequest[T]) -> LLMResult[T]: ...
