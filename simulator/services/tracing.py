"""Minimal OpenTelemetry tracing for the demo services (OTLP/HTTP to the collector).

Without an endpoint, spans are created but not exported, so the service code is the same in
tests and in the live environment.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ParentBased, TraceIdRatioBased
from opentelemetry.trace import Span, SpanKind, Status, StatusCode, format_trace_id


class ServiceTracer:
    def __init__(
        self, service: str, environment: str, endpoint: str | None, sample_ratio: float
    ) -> None:
        self._provider = TracerProvider(
            resource=Resource.create(
                {"service.name": service, "deployment.environment.name": environment}
            ),
            sampler=ParentBased(TraceIdRatioBased(sample_ratio)),
        )
        if endpoint:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            self._provider.add_span_processor(
                BatchSpanProcessor(
                    OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces", timeout=5)
                )
            )
        self._tracer = self._provider.get_tracer(service)

    @contextmanager
    def span(self, name: str, *, server: bool = False) -> Iterator[Span]:
        kind = SpanKind.SERVER if server else SpanKind.INTERNAL
        with self._tracer.start_as_current_span(
            name, kind=kind, record_exception=False, set_status_on_exception=False
        ) as span:
            yield span

    @staticmethod
    def trace_id(span: Span) -> str | None:
        """The trace ID, only when this trace is sampled (otherwise no trace exists to link)."""
        ctx = span.get_span_context()
        return format_trace_id(ctx.trace_id) if ctx.trace_flags.sampled else None

    @staticmethod
    def mark_error(span: Span, error_type: str) -> None:
        span.set_attribute("error.type", error_type)
        span.set_status(Status(StatusCode.ERROR, error_type))

    def shutdown(self) -> None:
        self._provider.shutdown()
