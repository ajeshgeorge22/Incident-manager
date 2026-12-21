"""Offline, deterministic provider: the default for development, tests and demos.

By default it returns the rule-based draft the agent supplied, so the workflow behaves exactly as
the deterministic agents do, at zero cost. Tests can script other answers (including ungrounded
or malicious ones) per agent to exercise the guards.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.llm.base import LLMError, LLMRequest, LLMResult, LLMUsage, T

Responder = Callable[[LLMRequest[Any]], Any]


class FakeLLM:
    name = "fake"

    def __init__(
        self, model: str = "fake-deterministic", responders: dict[str, Responder] | None = None
    ) -> None:
        self.model = model
        self.responders: dict[str, Responder] = dict(responders or {})
        self.requests: list[LLMRequest[Any]] = []

    def script(self, agent: str, responder: Responder) -> None:
        self.responders[agent] = responder

    async def generate(self, request: LLMRequest[T]) -> LLMResult[T]:
        self.requests.append(request)
        responder = self.responders.get(request.agent)
        if responder is not None:
            answer = responder(request)
            if isinstance(answer, Exception):
                raise answer
            output = request.schema.model_validate(answer)
        elif request.draft is not None:
            output = request.draft
        else:
            raise LLMError(f"fake provider has no answer for agent {request.agent!r}")
        # Rough token counts so usage dashboards have something realistic to show.
        usage = LLMUsage(
            input_tokens=(len(request.system) + len(request.user)) // 4,
            output_tokens=len(output.model_dump_json()) // 4,
        )
        return LLMResult(output=output, provider=self.name, model=self.model, usage=usage)
