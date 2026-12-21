"""OpenTelemetry tracing for workflows, agents, LLM calls and remediation tools.

One tracer provider per process, with up to two exporters (both OTLP over HTTP):

* the OpenTelemetry Collector (``SENTINEL_OTEL_EXPORTER_OTLP_ENDPOINT``), which forwards to Tempo;
* self-hosted Langfuse (``SENTINEL_LANGFUSE_*``), at ``/api/public/otel/v1/traces``. Spans carry
  Langfuse's attribute conventions (``langfuse.observation.type``, ``gen_ai.*`` usage, the
  incident ID as ``langfuse.session.id``) so each workflow run appears as an agent trace. Only
  SentinelAI's own spans go there; the web framework's HTTP spans would bury the agent traces.

Without either, :func:`span` produces non-recording spans at negligible cost, so instrumented code
runs unchanged in tests.

Prompt and completion text is exported only when ``SENTINEL_OTEL_CAPTURE_CONTENT=true``. It is the
same already-redacted text the model saw, but it can still contain log excerpts, so it is off by
default.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, Literal

from opentelemetry import trace
from opentelemetry.trace import Span, Status, StatusCode

if TYPE_CHECKING:
    from opentelemetry.sdk.trace import SpanProcessor, TracerProvider

    from app.config import Settings

ObservationType = Literal["span", "agent", "tool", "generation", "chain", "retriever"]

_TRACER_NAME = "sentinelai"
_SESSION_ID = "langfuse.session.id"
_MAX_CONTENT = 16_000
_provider: TracerProvider | None = None
_capture_content = False


def configure_tracing(settings: Settings, service_name: str) -> bool:
    """Install the process tracer provider. Returns True if any exporter is configured."""
    global _provider, _capture_content
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    if _provider is not None:
        return True
    processors: list[SpanProcessor] = []
    if settings.otel_exporter_otlp_endpoint:
        processors.append(
            BatchSpanProcessor(
                OTLPSpanExporter(
                    endpoint=f"{settings.otel_exporter_otlp_endpoint.rstrip('/')}/v1/traces",
                    timeout=5,
                )
            )
        )
    if settings.langfuse_enabled:
        assert settings.langfuse_host and settings.langfuse_secret_key
        exporter = OTLPSpanExporter(
            endpoint=f"{settings.langfuse_host.rstrip('/')}/api/public/otel/v1/traces",
            headers={
                "Authorization": f"Bearer {settings.langfuse_secret_key.get_secret_value()}",
                "langfuse-project-id": settings.langfuse_project_id or "",
                "x-langfuse-ingestion-version": "4",
            },
            timeout=10,
        )
        processors.append(own_spans_only(BatchSpanProcessor(exporter)))
    if not processors:
        return False
    provider = TracerProvider(
        resource=Resource.create(
            {"service.name": service_name, "deployment.environment.name": settings.env}
        )
    )
    for processor in processors:
        provider.add_span_processor(processor)
    trace.set_tracer_provider(provider)
    _provider = provider
    _capture_content = settings.otel_capture_content
    return True


def own_spans_only(inner: SpanProcessor) -> SpanProcessor:
    """Forward only spans created by :func:`span` to ``inner``."""
    from opentelemetry.context import Context
    from opentelemetry.sdk.trace import ReadableSpan, SpanProcessor
    from opentelemetry.sdk.trace import Span as SdkSpan

    class _OwnSpans(SpanProcessor):
        def on_start(self, span: SdkSpan, parent_context: Context | None = None) -> None:
            inner.on_start(span, parent_context)

        def on_end(self, span: ReadableSpan) -> None:
            scope = span.instrumentation_scope
            if scope is not None and scope.name == _TRACER_NAME:
                inner.on_end(span)

        def shutdown(self) -> None:
            inner.shutdown()

        def force_flush(self, timeout_millis: int = 30_000) -> bool:
            return inner.force_flush(timeout_millis)

    return _OwnSpans()


def shutdown_tracing() -> None:
    """Flush and stop exporters (process shutdown)."""
    if _provider is not None:
        _provider.shutdown()


def capture_content() -> bool:
    return _capture_content


@contextmanager
def span(
    name: str, observation: ObservationType = "span", **attributes: str | int | float | bool | None
) -> Iterator[Span]:
    """A span with Langfuse's observation type set. ``None`` attributes are skipped.

    Exceptions are recorded and re-raised; LangGraph's interrupt (a control-flow exception) is
    not an error, so callers mark failures explicitly via :func:`mark_error`.
    """
    parent = getattr(trace.get_current_span(), "attributes", None) or {}
    if _SESSION_ID in parent:  # Langfuse filters each observation by session, not just the root
        attributes.setdefault(_SESSION_ID, parent[_SESSION_ID])
    tracer = trace.get_tracer(_TRACER_NAME)
    with tracer.start_as_current_span(
        name, record_exception=False, set_status_on_exception=False
    ) as current:
        current.set_attribute("langfuse.observation.type", observation)
        for key, value in attributes.items():
            if value is not None:
                current.set_attribute(key, value)
        yield current


def mark_error(current: Span, message: str) -> None:
    current.set_status(Status(StatusCode.ERROR, message[:500]))
    current.set_attribute("langfuse.observation.level", "ERROR")
    current.set_attribute("langfuse.observation.status_message", message[:500])


def set_json(current: Span, key: str, value: Any) -> None:
    """Attach a JSON attribute (truncated). For content, check :func:`capture_content` first."""
    text = json.dumps(value, default=str, separators=(",", ":"))
    current.set_attribute(key, text[:_MAX_CONTENT])
