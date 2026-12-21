"""Agent 6: Postmortem & RCA.

Assembles a blameless postmortem from recorded facts only: incident record, timeline events,
investigation findings, diagnosis, approved plan, execution records and verification results.
Customer impact stays "Unknown" unless it was measured. The root cause is ``CONFIRMED`` only when
a fix aimed at it measurably restored service (see :func:`promote_after_recovery`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.core.enums import HypothesisStatus, Severity
from app.policy.hypotheses import promote_after_recovery
from app.policy.impact import estimate_impact_start, is_user_facing
from app.schemas.diagnosis import Diagnosis
from app.schemas.execution import ActionExecutionResult, VerificationResult
from app.schemas.log_analysis import LogAnalysis
from app.schemas.postmortem import UNKNOWN, ActionItem, Postmortem, TimelineEntry
from app.schemas.recovery import RecoveryPlan


@dataclass(frozen=True)
class IncidentFacts:
    incident_id: object
    title: str
    service: str
    severity: Severity
    detection_source: str
    alert_name: str
    business_impact: str
    detected_at: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None


@dataclass(frozen=True)
class TimelineEvent:
    at: datetime
    summary: str
    source: str


#: A warning seconds before the errors gave nobody time to act.
_MIN_WARNING_LEAD_SECONDS = 60


def _minutes(seconds: float | None) -> str:
    return "n/a" if seconds is None else f"{seconds / 60:.1f} min"


class PostmortemAgent:
    name = "postmortem"

    def run(
        self,
        *,
        facts: IncidentFacts,
        events: list[TimelineEvent],
        analysis: LogAnalysis,
        diagnosis: Diagnosis,
        plan: RecoveryPlan | None,
        approver: str | None,
        executions: list[ActionExecutionResult],
        verification: VerificationResult | None,
    ) -> Postmortem:
        primary = diagnosis.primary_hypothesis
        recovered = bool(verification and verification.recovered)
        status = promote_after_recovery(
            diagnosis, recovered, plan.addresses_hypothesis_id if plan else ""
        )

        estimate = estimate_impact_start(analysis)
        impact_start = estimate.at if estimate else None
        ttd = (facts.detected_at - impact_start).total_seconds() if impact_start else None
        tta = (
            (facts.acknowledged_at - facts.detected_at).total_seconds()
            if facts.acknowledged_at
            else None
        )
        ttr = (
            (facts.resolved_at - impact_start).total_seconds()
            if facts.resolved_at and impact_start
            else None
        )

        timeline = [
            TimelineEntry(
                timestamp=t.timestamp, event=t.description[:300], source=t.evidence_ids[0]
            )
            for t in analysis.timeline
        ] + [
            TimelineEntry(timestamp=e.at, event=e.summary[:300], source=e.source[:200])
            for e in events
        ]
        timeline.sort(key=lambda t: t.timestamp)

        performed = [
            f"{r.action_id} {r.action_type.value} on {r.target_service}: {r.status.value}"
            + (" (rollback)" if r.is_rollback else "")
            + (" [simulated]" if r.simulated else "")
            for r in executions
        ]
        ruled_out = [
            f"Ruled out: {h.statement} (contradicted by {', '.join(h.contradicting_evidence[:3])})"
            for h in diagnosis.alternative_hypotheses
            if h.contradicting_evidence and not h.supporting_evidence
        ]
        unresolved = [
            h.statement
            for h in diagnosis.alternative_hypotheses
            if h.supporting_evidence or not h.contradicting_evidence
        ]
        # The same release deployed twice in the window yields the same statement twice.
        findings = list(dict.fromkeys(f.statement for f in diagnosis.confirmed_facts))
        # A change contributed only if the diagnosis cites it. Others in the window are findings.
        cited = set(primary.supporting_evidence)
        config_facts = list(
            dict.fromkeys(
                f.statement
                for f in diagnosis.confirmed_facts
                if " changed " in f.statement and cited & set(f.evidence_ids)
            )
        )
        warn_first = next(
            (t for t in analysis.timeline if t.description.startswith("First WARN")), None
        )
        err_first = next(
            (t for t in analysis.timeline if t.description.startswith("First ERROR")), None
        )
        warning_lead = (
            (err_first.timestamp - warn_first.timestamp).total_seconds()
            if warn_first and err_first
            else None
        )

        went_poorly = []
        contributing = list(config_facts)
        if config_facts:
            went_poorly.append(
                "A configuration change reached production without a guard on its value range"
            )
        if warning_lead and warning_lead >= _MIN_WARNING_LEAD_SECONDS:
            contributing.append(
                f"Saturation warnings preceded user-facing errors by {_minutes(warning_lead)} "
                "without alerting"
            )
            went_poorly.append("Early warning signals in logs did not trigger an alert")

        return Postmortem(
            incident_id=diagnosis.incident_id,
            title=facts.title,
            severity=facts.severity,
            affected_services=[facts.service],
            executive_summary=(
                f"{facts.service} experienced a {facts.severity.value} incident ({facts.title}). "
                f"Root cause ({status.value.lower()}): {primary.statement} "
                + (
                    f"Recovery plan v{plan.version} ('{plan.summary}') was approved by {approver} "
                    "and executed; service recovery was "
                    f"{'verified' if recovered else 'NOT verified'}. "
                    if plan
                    else "No recovery plan was executed. "
                )
                + f"Time to detect: {_minutes(ttd)}; time to resolve: {_minutes(ttr)}."
            )[:8000],
            timeline=timeline[:200]
            or [
                TimelineEntry(
                    timestamp=facts.detected_at, event="Incident detected", source="system"
                )
            ],
            customer_impact=facts.business_impact or UNKNOWN,
            customer_impact_evidence=[
                a.evidence_ids[0] for a in analysis.metric_anomalies if is_user_facing(a)
            ][:20],
            detection_method=f"{facts.detection_source} alert '{facts.alert_name}'"[:300],
            technical_root_cause=primary.statement,
            root_cause_status=status,
            root_cause_evidence=primary.supporting_evidence[:50],
            unresolved_hypotheses=unresolved[:10],
            contributing_factors=contributing[:20],
            investigation_findings=(findings + ruled_out)[:30],
            recovery_actions_performed=performed[:30],
            recovery_verification=(
                f"{sum(c.passed for c in verification.checks)}/{len(verification.checks)} "
                "checks passed"
                if verification
                else "Not performed"
            ),
            went_well=[
                f"Incident detected {_minutes(ttd)} after impact began",
                f"Diagnosis cited {len(primary.supporting_evidence)} evidence items and ruled out "
                f"{len(ruled_out)} alternative(s)",
                "Remediation ran only after explicit human approval of the exact plan",
            ]
            + (["Recovery was verified against pre-incident baselines"] if recovered else []),
            went_poorly=went_poorly,
            detection_response_improvements=[
                f"Alert on leading indicators for {primary.category.value.lower()} "
                "before user impact"
            ],
            action_items=self._action_items(primary.category.value, config_facts, recovered),
            lessons_learned=[
                "Evidence-backed diagnosis shortened investigation",
                "Configuration values need the same review and validation as code",
            ]
            if config_facts
            else ["Evidence-backed diagnosis shortened investigation"],
            time_to_detect_seconds=ttd if ttd is not None and ttd >= 0 else None,
            time_to_acknowledge_seconds=tta if tta is not None and tta >= 0 else None,
            time_to_resolve_seconds=ttr if ttr is not None and ttr >= 0 else None,
        )

    @staticmethod
    def _action_items(category: str, config_facts: list[str], recovered: bool) -> list[ActionItem]:
        items = []
        if config_facts:
            items.append(
                ActionItem(
                    kind="corrective",
                    priority="P1",
                    description="Pin the corrected configuration value in source control",
                )
            )
            items.append(
                ActionItem(
                    kind="preventive",
                    priority="P2",
                    description="Validate configuration value ranges in CI before deployment",
                )
            )
        items.append(
            ActionItem(
                kind="detection",
                priority="P2",
                description=f"Add an early-warning alert for {category.lower()} saturation",
            )
        )
        if not recovered:
            items.append(
                ActionItem(
                    kind="corrective",
                    priority="P1",
                    description="Complete manual recovery and re-verify service health",
                )
            )
        return items


def render_markdown(pm: Postmortem) -> str:
    """Render a postmortem as Markdown for export and display."""

    def bullets(items: list[str]) -> str:
        return "\n".join(f"- {i}" for i in items) or "- None recorded"

    confirmed = pm.root_cause_status is HypothesisStatus.CONFIRMED
    lines = [
        f"# Postmortem: {pm.title}",
        "",
        f"**Incident:** `{pm.incident_id}` · **Severity:** {pm.severity.value} · "
        f"**Services:** {', '.join(pm.affected_services)}",
        "",
        "## Executive summary",
        pm.executive_summary,
        "",
        "## Impact",
        pm.customer_impact,
        "",
        *(
            ["Evidence: " + ", ".join(f"`{e}`" for e in pm.customer_impact_evidence), ""]
            if pm.customer_impact_evidence
            else []
        ),
        "## Detection",
        pm.detection_method,
        "",
        "## Timeline (UTC)",
        "| Time | Event | Source |",
        "|---|---|---|",
        *[f"| {t.timestamp:%Y-%m-%d %H:%M:%S} | {t.event} | `{t.source}` |" for t in pm.timeline],
        "",
        f"## Root cause ({'confirmed' if confirmed else pm.root_cause_status.value.lower()})",
        pm.technical_root_cause,
        "",
        "Evidence: " + ", ".join(f"`{e}`" for e in pm.root_cause_evidence),
        "",
        "### Unresolved hypotheses",
        bullets(pm.unresolved_hypotheses),
        "",
        "## Contributing factors",
        bullets(pm.contributing_factors),
        "",
        "## Investigation findings",
        bullets(pm.investigation_findings),
        "",
        "## Recovery",
        bullets(pm.recovery_actions_performed),
        "",
        f"**Verification:** {pm.recovery_verification}",
        "",
        "## What went well",
        bullets(pm.went_well),
        "",
        "## What went poorly",
        bullets(pm.went_poorly),
        "",
        "## Where detection or response could improve",
        bullets(pm.detection_response_improvements),
        "",
        "## Action items",
        "| Kind | Priority | Description |",
        "|---|---|---|",
        *[f"| {a.kind} | {a.priority} | {a.description} |" for a in pm.action_items],
        "",
        "## Lessons learned",
        bullets(pm.lessons_learned),
        "",
        "## Metrics",
        f"- Time to detect: {_minutes(pm.time_to_detect_seconds)}",
        f"- Time to acknowledge: {_minutes(pm.time_to_acknowledge_seconds)}",
        f"- Time to resolve: {_minutes(pm.time_to_resolve_seconds)}",
    ]
    return "\n".join(lines) + "\n"


__all__ = ["IncidentFacts", "PostmortemAgent", "TimelineEvent", "render_markdown"]
