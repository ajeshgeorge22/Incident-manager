"""Tracing and metrics instrumentation: Langfuse-compatible span attributes, error marking,
Prometheus counters, and the configuration that switches exporters on."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode
from prometheus_client import REGISTRY
from pydantic import ValidationError

from app.config import Settings
from app.core.enums import ExecutionStatus
from app.observability.tracing import mark_error, own_spans_only, span
from tests import factories as f
from tests.unit.test_remediation_registry import POLICY, registry


@pytest.fixture
def spans(monkeypatch: pytest.MonkeyPatch) -> Iterator[InMemorySpanExporter]:
    """Route this test's spans to memory (the process-wide provider can only be set once)."""
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(trace, "get_tracer", provider.get_tracer)
    yield exporter
    provider.shutdown()


def test_span_sets_the_langfuse_observation_type_and_skips_none(
    spans: InMemorySpanExporter,
) -> None:
    with span("node.detect", "agent", **{"sentinel.node": "detect", "unused": None}):
        pass
    [recorded] = spans.get_finished_spans()
    assert recorded.name == "node.detect"
    assert recorded.attributes is not None
    assert recorded.attributes["langfuse.observation.type"] == "agent"
    assert recorded.attributes["sentinel.node"] == "detect"
    assert "unused" not in recorded.attributes


def test_mark_error_sets_status_and_langfuse_level(spans: InMemorySpanExporter) -> None:
    with span("tool.restart_service", "tool") as current:
        mark_error(current, "timed out")
    [recorded] = spans.get_finished_spans()
    assert recorded.status.status_code is StatusCode.ERROR
    assert recorded.attributes is not None
    assert recorded.attributes["langfuse.observation.level"] == "ERROR"


def test_nested_spans_inherit_the_incident_session(spans: InMemorySpanExporter) -> None:
    with (
        span("incident.workflow.start", "chain", **{"langfuse.session.id": "inc-1"}),
        span("node.diagnose", "agent"),
        span("llm.diagnosis", "generation"),
    ):
        pass
    with span("unrelated"):
        pass
    sessions = {
        s.name: (s.attributes or {}).get("langfuse.session.id") for s in spans.get_finished_spans()
    }
    assert sessions == {
        "incident.workflow.start": "inc-1",
        "node.diagnose": "inc-1",
        "llm.diagnosis": "inc-1",
        "unrelated": None,
    }


def test_langfuse_receives_only_sentinelai_spans(monkeypatch: pytest.MonkeyPatch) -> None:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(own_spans_only(SimpleSpanProcessor(exporter)))
    monkeypatch.setattr(trace, "get_tracer", provider.get_tracer)
    with provider.get_tracer("fastapi").start_as_current_span("fastapi.endpoint"), span("node.x"):
        pass
    assert [s.name for s in exporter.get_finished_spans()] == ["node.x"]


def _counter(action: str, outcome: str) -> float:
    value = REGISTRY.get_sample_value(
        "sentinel_remediation_actions_total", {"action": action, "outcome": outcome}
    )
    return value or 0.0


async def test_remediation_execution_is_traced_and_counted(spans: InMemorySpanExporter) -> None:
    reg, _ = registry()
    plan = f.plan()
    action = plan.actions[0]
    before = _counter(action.action_type.value, ExecutionStatus.SUCCEEDED.value)

    result = await reg.execute(action, plan, grant=object(), policy=POLICY)

    assert result.status is ExecutionStatus.SUCCEEDED
    assert _counter(action.action_type.value, "SUCCEEDED") == before + 1
    [recorded] = [s for s in spans.get_finished_spans() if s.name.startswith("tool.")]
    assert recorded.attributes is not None
    assert recorded.attributes["langfuse.observation.type"] == "tool"
    assert recorded.attributes["tool.target_service"] == "orders-api"
    assert recorded.attributes["tool.status"] == "SUCCEEDED"


# --- configuration -------------------------------------------------------------------------------


def test_langfuse_needs_secret_and_project_together() -> None:
    with pytest.raises(ValidationError, match="LANGFUSE_SECRET_KEY"):
        Settings(_env_file=None, langfuse_host="http://langfuse-web:3000")
    s = Settings(
        _env_file=None,
        langfuse_host="http://langfuse-web:3000",
        langfuse_secret_key="sk-lf-test",
        langfuse_project_id="sentinelai",
    )
    assert s.langfuse_enabled


def test_blank_observability_settings_count_as_unset() -> None:
    s = Settings(
        _env_file=None,
        langfuse_host="",
        langfuse_project_id="",
        otel_exporter_otlp_endpoint=" ",
        demo_admin_token="",
    )
    assert not s.langfuse_enabled
    assert s.otel_exporter_otlp_endpoint is None
    assert s.demo_admin_token is None


def test_langfuse_project_id_is_restricted() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, langfuse_project_id="x\r\nInjected: header")


def test_live_remediation_of_demo_services_needs_a_strong_token() -> None:
    urls = {"orders-api": "http://orders-api:8080"}
    with pytest.raises(ValidationError, match="DEMO_ADMIN_TOKEN is required"):
        Settings(_env_file=None, telemetry_provider="live", demo_service_urls=urls)
    with pytest.raises(ValidationError, match="at least 24"):
        Settings(_env_file=None, demo_admin_token="short")
    s = Settings(
        _env_file=None,
        telemetry_provider="live",
        demo_service_urls=urls,
        demo_admin_token="x" * 24,
    )
    assert s.demo_service_urls == urls


def test_content_capture_is_off_by_default() -> None:
    assert Settings(_env_file=None).otel_capture_content is False
