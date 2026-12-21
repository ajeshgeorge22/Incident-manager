"""Shared plumbing for LLM-assisted agents.

Pattern used by every reasoning step:

1. The rule-based agent produces a draft. It is always available and always valid.
2. The LLM is consulted with the evidence (as untrusted data) and, where useful, the draft.
3. The answer is accepted only if it passes deterministic checks (grounding, policy, schema).
4. Otherwise the draft is used and the reason is recorded. An LLM outage, refusal, timeout or
   bad answer therefore never stops incident handling and never weakens a safety rule.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from statistics import median
from typing import Any, Literal, TypeVar

import structlog
from opentelemetry.trace import Span
from pydantic import BaseModel, ValidationError

from app.agents.log_analysis import EvidenceBundle
from app.llm.base import LLMError, LLMProvider, LLMRequest
from app.observability.metrics import METRICS
from app.observability.tracing import capture_content, set_json, span
from app.schemas.evidence import RunbookReference

log = structlog.get_logger(__name__)

T = TypeVar("T", bound=BaseModel)
R = TypeVar("R")


class GroundingError(ValueError):
    """The LLM answer is not supported by retrieved evidence or breaks a policy rule."""


@dataclass(frozen=True)
class LLMCallRecord:
    agent: str
    provider: str
    model: str
    outcome: Literal["accepted", "fallback"]
    reason: str | None
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


async def consult[T: BaseModel, R](
    llm: LLMProvider, request: LLMRequest[T], accept: Callable[[T], R]
) -> tuple[R | None, LLMCallRecord]:
    """Ask the LLM and validate the answer. Returns (None, record) when the draft must be used."""
    started = time.perf_counter()

    def record(
        outcome: Literal["accepted", "fallback"],
        reason: str | None,
        usage: Any = None,
        model: str | None = None,
    ) -> LLMCallRecord:
        return LLMCallRecord(
            agent=request.agent,
            provider=llm.name,
            model=model or llm.model,
            outcome=outcome,
            reason=reason[:500] if reason else None,
            input_tokens=getattr(usage, "input_tokens", 0),
            output_tokens=getattr(usage, "output_tokens", 0),
            cost_usd=getattr(usage, "cost_usd", 0.0),
            latency_ms=getattr(usage, "latency_ms", 0.0) or (time.perf_counter() - started) * 1000,
        )

    with span(
        f"llm.{request.agent}",
        "generation",
        **{
            "gen_ai.system": llm.name,
            "gen_ai.request.model": llm.model,
            "gen_ai.operation.name": "chat",
            "sentinel.agent": request.agent,
        },
    ) as current:
        if capture_content():
            set_json(
                current,
                "langfuse.observation.input",
                [
                    {"role": "system", "content": request.system},
                    {"role": "user", "content": request.user},
                ],
            )
        value: R | None = None
        try:
            result = await llm.generate(request)
        except LLMError as exc:
            log.warning("llm_unavailable", agent=request.agent, error=str(exc))
            rec = record("fallback", f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # provider bugs must not break incident handling either
            log.exception("llm_provider_error", agent=request.agent)
            rec = record("fallback", f"{type(exc).__name__}: {exc}")
        else:
            if capture_content():
                set_json(current, "langfuse.observation.output", result.output.model_dump())
            try:
                value = accept(result.output)
            except (GroundingError, ValidationError, ValueError) as exc:
                log.warning("llm_answer_rejected", agent=request.agent, reason=str(exc)[:300])
                rec = record("fallback", f"rejected: {exc}", result.usage, result.model)
            else:
                rec = record("accepted", None, result.usage, result.model)
        _observe(current, rec)
        return value, rec


def _observe(current: Span, rec: LLMCallRecord) -> None:
    """Record one consultation as Prometheus metrics and Langfuse generation attributes."""
    METRICS.llm_calls.labels(rec.agent, rec.provider, rec.outcome).inc()
    METRICS.llm_tokens.labels(rec.agent, rec.provider, "input").inc(rec.input_tokens)
    METRICS.llm_tokens.labels(rec.agent, rec.provider, "output").inc(rec.output_tokens)
    METRICS.llm_cost.labels(rec.agent, rec.provider).inc(rec.cost_usd)
    METRICS.llm_latency.labels(rec.agent, rec.provider).observe(rec.latency_ms / 1000)
    current.set_attribute("gen_ai.response.model", rec.model)
    current.set_attribute("gen_ai.usage.input_tokens", rec.input_tokens)
    current.set_attribute("gen_ai.usage.output_tokens", rec.output_tokens)
    set_json(
        current,
        "langfuse.observation.usage_details",
        {"input": rec.input_tokens, "output": rec.output_tokens},
    )
    set_json(current, "langfuse.observation.cost_details", {"total": rec.cost_usd})
    current.set_attribute("sentinel.llm.outcome", rec.outcome)
    if rec.outcome == "fallback":
        # Not an incident-handling error: the validated rule-based draft is used instead.
        current.set_attribute("langfuse.observation.level", "WARNING")
        current.set_attribute("langfuse.observation.status_message", (rec.reason or "")[:500])


# --- evidence rendering ----------------------------------------------------------------------


def evidence_records(
    bundle: EvidenceBundle, runbooks: list[RunbookReference] | None = None
) -> list[dict[str, Any]]:
    """Compact, model-friendly view of everything retrieved. Metric series are summarised."""
    items: list[dict[str, Any]] = []
    for e in bundle.logs[:200]:
        items.append(
            {
                "evidence_id": e.evidence_id,
                "time": e.timestamp.isoformat(),
                "service": e.service,
                "level": e.level,
                "logger": e.logger,
                "trace_id": e.trace_id,
                "message": e.message,
            }
        )
    for m in bundle.metrics:
        values = [s.value for s in m.samples]
        if not values:
            continue
        head, tail = values[: max(1, len(values) // 5)], values[-max(1, len(values) // 5) :]
        items.append(
            {
                "evidence_id": m.evidence_id,
                "metric": m.name,
                "service": m.labels.get("service"),
                "unit": m.unit,
                "early_median": round(median(head), 6),
                "recent_median": round(median(tail), 6),
                "min": round(min(values), 6),
                "max": round(max(values), 6),
                "from": m.samples[0].timestamp.isoformat(),
                "to": m.samples[-1].timestamp.isoformat(),
            }
        )
    for s in bundle.traces[:100]:
        items.append(
            {
                "evidence_id": s.evidence_id,
                "trace_id": s.trace_id,
                "service": s.service,
                "operation": s.operation,
                "status": s.status,
                "duration_ms": s.duration_ms,
                "attributes": s.attributes,
            }
        )
    for d in bundle.deployments:
        items.append(
            {
                "evidence_id": d.evidence_id,
                "service": d.service,
                "version": d.version,
                "previous_version": d.previous_version,
                "deployed_at": d.deployed_at.isoformat(),
                "change_summary": d.change_summary,
                "config_changes": {
                    k: {"old": o, "new": n} for k, (o, n) in d.config_changes.items()
                },
            }
        )
    for h in bundle.historical:
        items.append(
            {
                "evidence_id": h.evidence_id,
                "past_incident": h.title,
                "root_cause": h.root_cause,
                "resolution": h.resolution,
                "similarity": h.similarity,
            }
        )
    for r in runbooks or []:
        items.append({"evidence_id": r.evidence_id, "runbook": r.title, "excerpt": r.excerpt})
    return items
