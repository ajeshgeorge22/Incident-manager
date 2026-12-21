"""Claude provider (Anthropic Messages API) with schema-validated structured output.

* ``client.beta.messages.parse(output_format=Model)``: the response is constrained to the JSON
  schema and validated into the Pydantic model by the SDK.
* Thinking is always on for Claude Opus 5.5; depth is controlled with ``output_config.effort``.
* ``fallbacks="default"`` (beta ``server-side-fallback-2026-07-01``): if a safety classifier
  declines, the API retries on Anthropic's recommended fallback model inside the same call.
* ``stop_reason`` is checked before the output is read. A refusal raises, and the agent falls
  back to its rule-based answer.
* The SDK retries transient errors itself (``max_retries``); there is no retry loop here.
"""

from __future__ import annotations

import time
from typing import Any, Literal

import anthropic
import structlog

from app.llm.base import (
    LLMError,
    LLMOutputError,
    LLMRefusalError,
    LLMRequest,
    LLMResult,
    LLMUsage,
    T,
)
from app.llm.pricing import estimate_cost

log = structlog.get_logger(__name__)

FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicLLM:
    name = "anthropic"

    def __init__(
        self,
        *,
        model: str,
        effort: Literal["low", "medium", "high", "xhigh", "max"],
        max_tokens: int,
        timeout_seconds: float,
        max_retries: int = 2,
        api_key: str | None = None,
        client: Any = None,
    ) -> None:
        self.model = model
        self._effort = effort
        self._max_tokens = max_tokens
        # With no explicit key the SDK resolves ANTHROPIC_API_KEY or an `ant auth login` profile.
        self._client = client or anthropic.AsyncAnthropic(
            api_key=api_key, timeout=timeout_seconds, max_retries=max_retries
        )

    async def generate(self, request: LLMRequest[T]) -> LLMResult[T]:
        started = time.perf_counter()
        try:
            response = await self._client.beta.messages.parse(
                model=self.model,
                max_tokens=self._max_tokens,
                system=request.system,
                messages=[{"role": "user", "content": request.user}],
                output_format=request.schema,
                output_config={"effort": self._effort},
                betas=[FALLBACK_BETA],
                fallbacks="default",
                metadata={"user_id": f"sentinelai:{request.agent}"},
            )
        except anthropic.APIError as exc:
            raise LLMError(f"{type(exc).__name__}: {exc}") from exc
        latency_ms = (time.perf_counter() - started) * 1000

        stop = getattr(response, "stop_reason", None)
        if stop == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None)
            raise LLMRefusalError(f"model declined the request (category={category})")
        if stop == "max_tokens":
            raise LLMOutputError("response truncated at max_tokens")
        parsed = getattr(response, "parsed_output", None)
        if parsed is None:
            raise LLMOutputError(f"no structured output (stop_reason={stop})")
        try:
            output = request.schema.model_validate(parsed)
        except Exception as exc:
            raise LLMOutputError(f"output failed validation: {exc}") from exc

        served_by = str(getattr(response, "model", self.model))
        u = response.usage
        usage = LLMUsage(
            input_tokens=int(u.input_tokens or 0),
            output_tokens=int(u.output_tokens or 0),
            cache_read_tokens=int(getattr(u, "cache_read_input_tokens", 0) or 0),
            cost_usd=estimate_cost(
                served_by,
                int(u.input_tokens or 0),
                int(u.output_tokens or 0),
                int(getattr(u, "cache_read_input_tokens", 0) or 0),
            ),
            latency_ms=latency_ms,
        )
        if served_by != self.model:
            log.warning(
                "llm_served_by_fallback",
                requested=self.model,
                served_by=served_by,
                agent=request.agent,
            )
        return LLMResult(output=output, provider=self.name, model=served_by, usage=usage)
