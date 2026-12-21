"""Prometheus metrics for the agents, the workflow, remediation and the API.

Label values are bounded (node names, agent names, action types, outcomes, route templates):
never incident IDs, services from untrusted alerts, or free text, so cardinality stays fixed.

The API and the worker each expose these on a separate port (``SENTINEL_METRICS_PORT``) that is
reachable on the container network only, never through the public API port.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from prometheus_client import REGISTRY, CollectorRegistry, Counter, Histogram, start_http_server

_LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300)


@dataclass(frozen=True)
class Metrics:
    node_duration: Histogram
    node_failures: Counter
    llm_calls: Counter
    llm_tokens: Counter
    llm_cost: Counter
    llm_latency: Histogram
    remediation_actions: Counter
    approval_decisions: Counter
    verifications: Counter
    investigation_retries: Counter
    workflow_outcomes: Counter
    incidents_detected: Counter
    telemetry_queries: Counter
    api_requests: Counter
    api_latency: Histogram

    @classmethod
    def create(cls, registry: CollectorRegistry = REGISTRY) -> Metrics:
        def counter(name: str, doc: str, labels: tuple[str, ...] = ()) -> Counter:
            return Counter(name, doc, labels, registry=registry)

        def histogram(name: str, doc: str, labels: tuple[str, ...]) -> Histogram:
            return Histogram(name, doc, labels, buckets=_LATENCY_BUCKETS, registry=registry)

        return cls(
            node_duration=histogram(
                "sentinel_workflow_node_duration_seconds",
                "Execution time of each LangGraph node (agent)",
                ("node",),
            ),
            node_failures=counter(
                "sentinel_workflow_node_failures_total",
                "Unexpected errors caught in a workflow node (routed to failure handling)",
                ("node",),
            ),
            llm_calls=counter(
                "sentinel_llm_calls_total",
                "LLM consultations; outcome=fallback means the rule-based draft was used",
                ("agent", "provider", "outcome"),
            ),
            llm_tokens=counter(
                "sentinel_llm_tokens_total", "LLM tokens", ("agent", "provider", "direction")
            ),
            llm_cost=counter(
                "sentinel_llm_cost_usd_total", "Estimated LLM cost in USD", ("agent", "provider")
            ),
            llm_latency=histogram(
                "sentinel_llm_latency_seconds", "LLM call latency", ("agent", "provider")
            ),
            remediation_actions=counter(
                "sentinel_remediation_actions_total",
                "Remediation tool executions by action type and result",
                ("action", "outcome"),
            ),
            approval_decisions=counter(
                "sentinel_approval_decisions_total",
                "Human decisions on recovery plans",
                ("decision",),
            ),
            verifications=counter(
                "sentinel_recovery_verifications_total",
                "Recovery verification results",
                ("outcome",),
            ),
            investigation_retries=counter(
                "sentinel_investigation_retries_total", "Targeted re-investigations"
            ),
            workflow_outcomes=counter(
                "sentinel_workflow_outcomes_total",
                "Terminal workflow outcomes (closed, escalated, ...)",
                ("outcome",),
            ),
            incidents_detected=counter(
                "sentinel_incidents_detected_total",
                "New incidents created (duplicates excluded)",
                ("severity", "category"),
            ),
            telemetry_queries=counter(
                "sentinel_telemetry_queries_total",
                "Queries to Prometheus, Loki and Tempo by result",
                ("source", "outcome"),
            ),
            api_requests=counter(
                "sentinel_api_requests_total",
                "API requests by route template and status",
                ("method", "route", "status"),
            ),
            api_latency=histogram(
                "sentinel_api_request_duration_seconds",
                "API request latency by route template",
                ("method", "route"),
            ),
        )


METRICS = Metrics.create()

_server_lock = threading.Lock()
_server_ports: set[int] = set()


def start_metrics_server(port: int) -> None:
    """Serve ``/metrics`` on ``port`` (idempotent per process)."""
    with _server_lock:
        if port in _server_ports:
            return
        start_http_server(port, addr="0.0.0.0")  # noqa: S104 - container network; not published
        _server_ports.add(port)
