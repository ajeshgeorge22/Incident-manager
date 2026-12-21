"""Agent 3: Root Cause Diagnosis.

Generates competing hypotheses from failure signatures, gathers supporting and contradicting
evidence for each, ranks them, and decides whether the evidence is sufficient to plan recovery.

Statuses come from :mod:`app.policy.hypotheses`: before remediation the best a cause can be is
``PROBABLE``. A signature contradicted by healthy telemetry (normal CPU, a healthy database
server) is kept as a ruled-out alternative, so the reasoning stays visible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.core.enums import EvidenceKind, IncidentCategory
from app.policy.hypotheses import (
    diverse_evidence,
    evidence_is_sufficient,
    pre_remediation_status,
)
from app.schemas.base import evidence_kind
from app.schemas.diagnosis import Diagnosis, Fact, Hypothesis
from app.schemas.evidence import DeploymentEvent, LogEntry, MetricSeries
from app.schemas.incident import Incident
from app.schemas.log_analysis import LogAnalysis, MetricAnomaly

from .log_analysis import EvidenceBundle, mentions_config_key

_BASE_CONFIDENCE = 0.3
_PER_KIND = 0.15
_BREADTH_BONUS = 0.1
_CONTRADICTION_PENALTY = 0.2
_MAX_CONFIDENCE = 0.9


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
    ),
    Signature(
        key="application_crash",
        category=IncidentCategory.APPLICATION_FAILURE,
        statement="Instances of {service} are crashing.",
        log_support=re.compile(r"panic|segfault|traceback|exited with code|fatal error", re.I),
        log_contradiction=re.compile(r"/healthz? 200|health check (ok|passed)", re.I),
    ),
]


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
            supporting.append(deploy.evidence_id)
            statement = (
                f"Release {deploy.version} of {deploy.service} changed {key} from {old} to {new}. "
                + statement
            )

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
                    mentions_config_key(e.message, key) for e in supporting_logs
                ):
                    return deploy, key, change
        return None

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
                statement=f"Release {d.version} changed {key} from {old} to {new}"[:300],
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
