"""Agent 3: Root Cause Diagnosis.

Generates competing hypotheses from failure signatures, gathers supporting and contradicting
evidence for each, ranks them, and decides whether the evidence is sufficient to plan recovery.

Statuses come from :mod:`app.policy.hypotheses`: before remediation the best a cause can be is
``PROBABLE``. A signature contradicted by healthy telemetry (normal CPU, a healthy database
server) is kept as a ruled-out alternative, so the reasoning stays visible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Literal

from app.core.enums import EvidenceKind, IncidentCategory
from app.llm.safety import looks_like_injection
from app.policy.hypotheses import (
    diverse_evidence,
    evidence_is_sufficient,
    pre_remediation_status,
)
from app.schemas.base import evidence_kind
from app.schemas.diagnosis import Diagnosis, Fact, Hypothesis
from app.schemas.evidence import FLAG_PREFIX, DeploymentEvent, LogEntry, MetricSeries
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis, MetricAnomaly

from .log_analysis import EvidenceBundle, mentions_config_key

_BASE_CONFIDENCE = 0.3
_PER_KIND = 0.15
_BREADTH_BONUS = 0.1
_CONTRADICTION_PENALTY = 0.2
_MAX_CONFIDENCE = 0.9
#: A release can explain a failure that began within this time after it.
_RELEASE_EFFECT = timedelta(minutes=30)


@dataclass(frozen=True)
class Signature:
    key: str
    category: IncidentCategory
    statement: str
    log_support: re.Pattern[str] | None = None
    log_contradiction: re.Pattern[str] | None = None
    metric: re.Pattern[str] | None = None  # anomalous -> supports, healthy -> contradicts
    span_support: re.Pattern[str] | None = None
    #: For utilisation ratios: an anomaly supports only if it reaches this absolute level.
    #: CPU doubling from 5% to 11% is a symptom of extra work, not saturation, so an anomalous
    #: series below the level counts against the hypothesis.
    saturation_ratio: float | None = None
    #: How a release can explain this failure without naming a changed setting. "optional": cite
    #: the release if the failure began shortly after it. "required": the hypothesis is about the
    #: release, so without one it is not considered.
    release: Literal["none", "optional", "required"] = "none"


SIGNATURES: list[Signature] = [
    Signature(
        key="pool_exhaustion",
        category=IncidentCategory.DATABASE_CONNECTIVITY,
        statement=(
            "Database connection pool exhaustion in {service}: requests wait for a free "
            "connection until the pool timeout and fail."
        ),
        log_support=re.compile(
            r"pool ?timeout|connection pool|waiting for a database connection|too many connections",
            re.I,
        ),
        metric=re.compile(r"db_pool_(max_size|wait)", re.I),
        span_support=re.compile(r"pool ?timeout|db\.pool", re.I),
    ),
    Signature(
        key="database_outage",
        category=IncidentCategory.INFRASTRUCTURE_FAILURE,
        statement="The database server behind {service} is down or degraded.",
        log_support=re.compile(
            r"connection refused|could not connect to server"
            r"|database system is (shutting|starting)",
            re.I,
        ),
        metric=re.compile(r"^(postgres|pg|mysql)_", re.I),
    ),
    Signature(
        key="cpu_saturation",
        category=IncidentCategory.HIGH_CPU,
        statement="CPU saturation in {service} slows request processing.",
        log_support=re.compile(r"cpu throttl", re.I),
        metric=re.compile(r"cpu", re.I),
        saturation_ratio=0.8,
    ),
    Signature(
        key="memory_exhaustion",
        category=IncidentCategory.HIGH_MEMORY,
        statement="Memory exhaustion in {service} causes failures or restarts.",
        log_support=re.compile(r"out of memory|oomkill|memoryerror", re.I),
        metric=re.compile(r"memory|heap", re.I),
        release="optional",
    ),
    Signature(
        key="application_crash",
        category=IncidentCategory.APPLICATION_FAILURE,
        statement="Instances of {service} are crashing.",
        # Exit code 137 is an out-of-memory kill, not a crash of the application itself.
        log_support=re.compile(
            r"panic|segfault|traceback|exited with code (?!137)|fatal error", re.I
        ),
        metric=re.compile(r"restarts|ready_replicas", re.I),
        log_contradiction=re.compile(r"/healthz? 200|health check (ok|passed)", re.I),
        release="optional",
    ),
    Signature(
        key="dependency_timeout",
        category=IncidentCategory.HTTP_5XX,
        statement="Calls from {service} to a dependency time out, so its requests fail.",
        log_support=re.compile(
            r"(read|connect|request) ?time(d )?out calling|upstream ?time(d )?out"
            r"|deadline exceeded calling",
            re.I,
        ),
        metric=re.compile(r"upstream_(timeout|error)", re.I),
        span_support=re.compile(r"upstream ?timeout|deadline ?exceeded", re.I),
    ),
    Signature(
        key="cache_degraded",
        category=IncidentCategory.API_LATENCY,
        statement=(
            "The cache of {service} is not serving requests, so they fall through to a slower "
            "backend."
        ),
        log_support=re.compile(r"cache (entry|entries|hit ratio|unavailable|corrupt)", re.I),
        metric=re.compile(r"cache_hit", re.I),
        span_support=re.compile(r"\bcache\.", re.I),
    ),
    Signature(
        key="release_regression",
        category=IncidentCategory.DEPLOYMENT_FAILURE,
        statement="The new release of {service} does not work: its instances fail after rollout.",
        log_support=re.compile(
            r"readiness probe failed|rollout .*(stalled|failed)|unhandled exception", re.I
        ),
        metric=re.compile(r"rollout_|unavailable_replicas", re.I),
        release="required",
    ),
]


def _change_statement(
    deploy: DeploymentEvent, key: str, old: str, new: str, service: str | None = None
) -> str:
    of = f" of {service}" if service else ""
    if key.startswith(FLAG_PREFIX):
        return f"Feature flag {key.removeprefix(FLAG_PREFIX)}{of} changed from {old} to {new}"
    return f"Release {deploy.version}{of} changed {key} from {old} to {new}"


@dataclass
class _Candidate:
    signature: Signature
    statement: str
    supporting: list[str]
    contradicting: list[str]
    components: list[str]


class DiagnosisAgent:
    name = "diagnosis"

    def run(self, incident: Incident, analysis: LogAnalysis, bundle: EvidenceBundle) -> Diagnosis:
        analysis, bundle = self._without_instructions(analysis, bundle)
        candidates = [
            c
            for sig in SIGNATURES
            if (c := self._evaluate(sig, incident, analysis, bundle)) is not None
        ]
        hypotheses = [self._to_hypothesis(c) for c in candidates]
        hypotheses.sort(key=lambda h: h.confidence, reverse=True)
        if not hypotheses or not hypotheses[0].supporting_evidence:
            hypotheses.insert(0, self._undetermined(incident))
        hypotheses = [
            h.model_copy(update={"hypothesis_id": f"H{i}"}) for i, h in enumerate(hypotheses, 1)
        ]
        primary, alternatives = hypotheses[0], hypotheses[1:]
        sufficient = evidence_is_sufficient(primary)
        return Diagnosis(
            incident_id=incident.incident_id,
            primary_hypothesis=primary,
            alternative_hypotheses=alternatives[:10],
            confirmed_facts=self._facts(analysis, bundle.deployments),
            evidence_sufficient=sufficient,
            recommended_next_steps=self._next_steps(sufficient, primary, analysis, incident),
        )

    @staticmethod
    def _without_instructions(
        analysis: LogAnalysis, bundle: EvidenceBundle
    ) -> tuple[LogAnalysis, EvidenceBundle]:
        """Leave out logs and spans that contain instruction-like text.

        Anyone who can make a service log their input can write such a line, so it is no evidence
        of a cause. The grounding checks on LLM answers apply the same rule.
        """
        flagged = {e.evidence_id for e in bundle.logs if looks_like_injection(e.message)} | {
            s.evidence_id
            for s in bundle.traces
            if looks_like_injection(f"{s.operation} {' '.join(s.attributes.values())}")
        }
        if not flagged:
            return analysis, bundle
        analysis = analysis.model_copy(
            update={
                "relevant_logs": [
                    e for e in analysis.relevant_logs if e.evidence_id not in flagged
                ],
                "relevant_traces": [
                    s for s in analysis.relevant_traces if s.evidence_id not in flagged
                ],
                "error_patterns": [
                    p for p in analysis.error_patterns if not flagged & set(p.evidence_ids)
                ],
            }
        )
        return analysis, replace(
            bundle, logs=[e for e in bundle.logs if e.evidence_id not in flagged]
        )

    # --- evaluation ----------------------------------------------------------------------------

    def _evaluate(
        self, sig: Signature, incident: Incident, analysis: LogAnalysis, bundle: EvidenceBundle
    ) -> _Candidate | None:
        supporting: list[str] = []
        contradicting: list[str] = []
        components: set[str] = set()

        if sig.log_support:
            for entry in analysis.relevant_logs:
                if entry.level != "INFO" and sig.log_support.search(entry.message):
                    supporting.append(entry.evidence_id)
                    components.add(entry.service)
        if sig.log_contradiction:
            contradicting += [
                e.evidence_id for e in bundle.logs if sig.log_contradiction.search(e.message)
            ]
        if sig.span_support:
            for span in analysis.relevant_traces:
                text = f"{span.operation} {' '.join(span.attributes.values())}"
                if span.status == "ERROR" and sig.span_support.search(text):
                    supporting.append(span.evidence_id)
                    components.add(f"{span.service}:{span.operation}")
        if sig.metric:
            anomalous = {a.metric: a for a in analysis.metric_anomalies}
            for series in bundle.metrics:
                if not sig.metric.search(series.name):
                    continue
                anomaly = anomalous.get(series.name)
                if anomaly is not None and not self._below_saturation(sig, series, anomaly):
                    supporting.append(series.evidence_id)
                    components.add(series.labels.get("service", incident.affected_service))
                else:
                    contradicting.append(series.evidence_id)

        statement = sig.statement.format(service=incident.affected_service)
        cause = self._correlated_change(sig, supporting, bundle)
        if cause is not None:
            deploy, key, (old, new) = cause
            earlier = self._before(deploy, analysis)
            supporting = [e for e in supporting if e not in earlier]
            supporting.append(deploy.evidence_id)
            statement = f"{_change_statement(deploy, key, old, new, deploy.service)}. {statement}"
        elif sig.release != "none":
            release = self._preceding_release(supporting, analysis, bundle)
            if release is not None:
                supporting.append(release.evidence_id)
                statement = (
                    f"The failure began after release {release.version} of {release.service}. "
                    + statement
                )
            elif sig.release == "required":
                return None

        if not supporting and not contradicting:
            return None
        return _Candidate(
            signature=sig,
            statement=statement,
            supporting=list(dict.fromkeys(supporting)),
            contradicting=list(dict.fromkeys(contradicting)),
            components=sorted(components),
        )

    @staticmethod
    def _below_saturation(sig: Signature, series: MetricSeries, anomaly: MetricAnomaly) -> bool:
        """True if a utilisation ratio moved but stayed below the saturation level."""
        return (
            sig.saturation_ratio is not None
            and series.unit == "ratio"
            and max(anomaly.observed, anomaly.baseline) < sig.saturation_ratio
        )

    @staticmethod
    def _before(deploy: DeploymentEvent, analysis: LogAnalysis) -> set[str]:
        """Log lines and spans older than ``deploy``: they cannot be its effect."""
        return {
            e.evidence_id for e in analysis.relevant_logs if e.timestamp < deploy.deployed_at
        } | {s.evidence_id for s in analysis.relevant_traces if s.start_time < deploy.deployed_at}

    @staticmethod
    def _correlated_change(
        sig: Signature, supporting: list[str], bundle: EvidenceBundle
    ) -> tuple[DeploymentEvent, str, tuple[str, str]] | None:
        """A deployment whose config change relates to this signature's supporting signals."""
        if not supporting:
            return None
        supporting_logs: list[LogEntry] = [e for e in bundle.logs if e.evidence_id in supporting]
        supporting_metrics = [m.name for m in bundle.metrics if m.evidence_id in supporting]
        for deploy in sorted(bundle.deployments, key=lambda d: d.deployed_at, reverse=True):
            for key, change in deploy.config_changes.items():
                if key.lower() in supporting_metrics or any(
                    e.timestamp >= deploy.deployed_at and mentions_config_key(e.message, key)
                    for e in supporting_logs
                ):
                    return deploy, key, change
        return None

    @staticmethod
    def _preceding_release(
        supporting: list[str], analysis: LogAnalysis, bundle: EvidenceBundle
    ) -> DeploymentEvent | None:
        """The last release before the failure's first signal, if it was recent enough.

        A release that shipped after the failure had already begun cannot have caused it.
        """
        cited = set(supporting)
        onsets = [e.timestamp for e in bundle.logs if e.evidence_id in cited]
        onsets += [a.started_at for a in analysis.metric_anomalies if cited & set(a.evidence_ids)]
        if not onsets:
            return None
        onset = min(onsets)
        return max(
            (
                d
                for d in bundle.deployments
                if d.previous_version
                and d.previous_version != d.version
                and onset - _RELEASE_EFFECT <= d.deployed_at <= onset
            ),
            key=lambda d: d.deployed_at,
            default=None,
        )

    @staticmethod
    def _to_hypothesis(c: _Candidate) -> Hypothesis:
        kinds = {evidence_kind(e) for e in c.supporting}
        raw = _BASE_CONFIDENCE + _PER_KIND * len(kinds)
        if len(c.supporting) >= 3:
            raw += _BREADTH_BONUS
        if not c.supporting:
            raw = 0.1
        raw -= _CONTRADICTION_PENALTY * len(c.contradicting)
        confidence = round(max(0.0, min(raw, _MAX_CONFIDENCE)), 2)
        status, confidence = pre_remediation_status(c.supporting, c.contradicting, confidence)
        reasoning = (
            f"{len(c.supporting)} supporting item(s) across {sorted(k.value for k in kinds)}; "
            f"{len(c.contradicting)} contradicting item(s)."
        )
        return Hypothesis(
            hypothesis_id="H0",  # renumbered after ranking
            statement=c.statement,
            category=c.signature.category,
            status=status,
            confidence=confidence,
            supporting_evidence=diverse_evidence(c.supporting, 50),
            contradicting_evidence=diverse_evidence(c.contradicting, 50),
            impacted_components=c.components[:20],
            reasoning=reasoning,
        )

    @staticmethod
    def _undetermined(incident: Incident) -> Hypothesis:
        return Hypothesis(
            hypothesis_id="H0",
            statement=(
                f"{incident.category.value} symptoms observed on {incident.affected_service}; "
                "no cause identified from the available evidence."
            ),
            category=incident.category,
            status=pre_remediation_status([], [], 0.1)[0],
            confidence=0.1,
            reasoning="No failure signature matched the retrieved evidence.",
        )

    # --- facts and next steps ----------------------------------------------------------------

    @staticmethod
    def _facts(analysis: LogAnalysis, deployments: list[DeploymentEvent]) -> list[Fact]:
        facts = [
            Fact(
                statement=_change_statement(d, key, old, new)[:300],
                evidence_ids=[d.evidence_id],
            )
            for d in deployments
            for key, (old, new) in d.config_changes.items()
        ]
        facts += [
            Fact(statement=a.description[:300], evidence_ids=a.evidence_ids)
            for a in analysis.metric_anomalies
        ]
        facts += [
            Fact(
                statement=f"{p.occurrences} log events match: {p.pattern}"[:300],
                evidence_ids=p.evidence_ids[:20],
            )
            for p in analysis.error_patterns
            if p.occurrences >= 2
        ]
        return facts[:50]

    @staticmethod
    def _next_steps(
        sufficient: bool, primary: Hypothesis, analysis: LogAnalysis, incident: Incident
    ) -> list[str]:
        if sufficient:
            steps = [
                "Confirm the running configuration of the affected service matches the evidence"
            ]
            if any(
                evidence_kind(e) is EvidenceKind.DEPLOYMENT for e in primary.supporting_evidence
            ):
                steps.append("Review the change that introduced the regression before re-deploying")
            return steps
        steps = [f"Gather more evidence: {m}" for m in analysis.missing_information]
        steps.append("Widen the investigation window and include dependency telemetry")
        steps.append(f"Inspect recent changes to {incident.affected_service} and its dependencies")
        return steps[:20]
