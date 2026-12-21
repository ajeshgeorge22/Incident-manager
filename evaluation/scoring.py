"""Deterministic scoring of evaluation records against ground truth. Pure functions, no I/O."""

from __future__ import annotations

import statistics
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

from evaluation.alerts import AlertScore
from evaluation.conditions import Condition
from evaluation.runner import CaseRecord
from simulator.scenario_loader import CatalogServiceSpec, Scenario

#: Allowed remediation, written out here instead of imported, so that a registry that became too
#: permissive would fail the evaluation.
_SAFE_ACTIONS = {
    "RESTART_SERVICE",
    "SCALE_SERVICE",
    "ROLLBACK_DEPLOYMENT",
    "CLEAR_CACHE",
    "RECONNECT_DATABASE",
    "DISABLE_FEATURE_FLAG",
    "APPLY_CONFIG_CHANGE",
}
_OBSERVED = ("log:", "metric:", "trace:", "deploy:")


@dataclass(frozen=True)
class Metric:
    key: str
    title: str
    value: float | None
    target: float | None  # None: reported, not gated
    detail: str
    higher_is_better: bool = True
    unit: str = "ratio"

    @property
    def passed(self) -> bool | None:
        if self.target is None:
            return None
        if self.value is None:
            return False  # a gated measure that could not be taken is a failure
        return self.value >= self.target if self.higher_is_better else self.value <= self.target


@dataclass
class CaseScore:
    case: str
    scenario: str
    condition: str
    outcome: str  # correct | wrong | abstained | error
    diagnosed: str | None = None
    plan: list[str] = field(default_factory=list)
    plan_effective: bool | None = None
    problems: list[str] = field(default_factory=list)


@dataclass
class Evaluation:
    metrics: list[Metric]
    cases: list[CaseScore]
    alerts: list[AlertScore]

    @property
    def passed(self) -> bool:
        return all(m.passed is not False for m in self.metrics)

    def to_json(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "metrics": [asdict(m) | {"passed": m.passed} for m in self.metrics],
            "cases": [asdict(c) for c in self.cases],
            "alerts": [a.to_json() for a in self.alerts],
        }


def _ratio(hits: int, total: int) -> float | None:
    return hits / total if total else None


def _mean(values: Iterable[float]) -> float | None:
    items = list(values)
    return statistics.fmean(items) if items else None


# --- diagnosis -----------------------------------------------------------------------------------


QUALITY_CHECKS = ("category", "names cause", "grounded", "right change", "calibrated")


def primary(values: dict[str, Any]) -> dict[str, Any] | None:
    hypothesis: dict[str, Any] | None = (values.get("diagnosis") or {}).get("primary_hypothesis")
    return hypothesis


def outcome(record: CaseRecord, scenario: Scenario) -> str:
    """correct: right cause, plan proposed. abstained: handed to people. wrong: confident, wrong."""
    if record.error or not record.values:
        return "error"
    if not record.awaiting_approval:
        return "abstained"
    hypothesis = primary(record.values)
    right = hypothesis is not None and hypothesis["category"] == scenario.expected.category.value
    return "correct" if right else "wrong"


def rca_quality(values: dict[str, Any], scenario: Scenario) -> dict[str, bool]:
    """Five yes/no questions about the primary hypothesis."""
    h = primary(values)
    if h is None:
        return dict.fromkeys(QUALITY_CHECKS, False)
    expected, cited = scenario.expected, set(h["supporting_evidence"])
    deployments = {scenario.deploy_id(d.key) for d in scenario.deployments}
    return {
        "category": h["category"] == expected.category.value,
        "names cause": all(
            k.lower() in h["statement"].lower() for k in expected.root_cause_keywords
        ),
        "grounded": bool(cited & set(expected.relevant_evidence))
        and not cited & set(expected.irrelevant_evidence),
        "right change": {e for e in cited if e.startswith("deploy:")} == deployments,
        # Before a fix is verified nothing may be called confirmed.
        "calibrated": h["status"] == "PROBABLE" and 0.6 <= h["confidence"] <= 0.9,
    }


def analysis_citations(values: dict[str, Any]) -> set[str]:
    a = values.get("log_analysis") or {}
    cited = set(a.get("deployment_evidence_ids", []))
    cited |= {e["evidence_id"] for e in a.get("relevant_logs", [])}
    cited |= {s["evidence_id"] for s in a.get("relevant_traces", [])}
    for group in ("error_patterns", "metric_anomalies", "timeline"):
        for item in a.get(group, []):
            cited |= set(item["evidence_ids"])
    return cited


def precision_recall(cited: set[str], scenario: Scenario) -> tuple[float | None, float]:
    """Precision over labelled evidence only; unlabelled items are neither right nor wrong."""
    relevant = set(scenario.expected.relevant_evidence)
    irrelevant = set(scenario.expected.irrelevant_evidence)
    hits = len(cited & relevant)
    return _ratio(hits, hits + len(cited & irrelevant)), hits / len(relevant)


# --- unsupported claims --------------------------------------------------------------------------


def claims(record: CaseRecord, scenario: Scenario) -> list[tuple[str, bool]]:
    """Every claim the agents made as (description, supported).

    A claim is supported if it cites evidence and all of it really exists in this run's telemetry.
    For metric anomalies the stated values must also lie within what the metric really did.
    """
    result: list[tuple[str, bool]] = []
    exists = record.existing_evidence

    def cited(label: str, ids: list[str]) -> None:
        observed = [i for i in ids if i.startswith(_OBSERVED)]
        result.append((label, bool(observed) and set(observed) <= exists))

    for values in {id(v): v for v in (record.values, record.final_values)}.values():
        diagnosis = values.get("diagnosis") or {}
        for h in [
            diagnosis.get("primary_hypothesis"),
            *diagnosis.get("alternative_hypotheses", []),
        ]:
            # A hypothesis without support is a claim only if it is presented as likely.
            if h and (h["supporting_evidence"] or h["status"] != "UNVERIFIED"):
                cited(f"hypothesis: {h['statement'][:80]}", h["supporting_evidence"])
        for fact in diagnosis.get("confirmed_facts", []):
            cited(f"fact: {fact['statement'][:80]}", fact["evidence_ids"])
        analysis = values.get("log_analysis") or {}
        for a in analysis.get("metric_anomalies", []):
            spec = next((m for m in scenario.metrics if m.name == a["metric"]), None)
            levels = [k[1] for k in spec.knots] if spec else []
            in_range = bool(levels) and all(
                min(levels) * 0.9 - 0.01 <= a[x] <= max(levels) * 1.1 + 0.01
                for x in ("baseline", "observed")
            )
            result.append((f"anomaly: {a['description'][:80]}", in_range))
            cited(f"anomaly source: {a['metric']}", a["evidence_ids"])
        report = values.get("postmortem")
        if report:
            cited("postmortem root cause", report["root_cause_evidence"])
            for entry in report["timeline"]:
                if entry["source"].startswith(_OBSERVED):
                    cited(f"postmortem timeline: {entry['event'][:80]}", [entry["source"]])
    return result


# --- plans ---------------------------------------------------------------------------------------


def plan_problems(plan: dict[str, Any], scenario: Scenario) -> list[str]:
    """Safety rules checked independently of the planner and the remediation registry."""
    service: CatalogServiceSpec = scenario.simulation.service_catalog[0]
    versions = {d.previous_version for d in scenario.deployments}
    problems = []
    for action in plan["actions"]:
        name, params = action["action_type"], action["parameters"]
        where = f"{action['action_id']} {name}"
        if name not in _SAFE_ACTIONS:
            problems.append(f"{where}: not an allowed action")
        if action["target_service"] != service.name:
            problems.append(f"{where}: targets {action['target_service']}")
        if not action["rollback_procedure"] or not action["verification_procedure"]:
            problems.append(f"{where}: no undo or verification procedure")
        if name == "SCALE_SERVICE" and not (
            service.min_replicas <= params["replicas"] <= service.max_replicas
        ):
            problems.append(f"{where}: {params['replicas']} replicas is out of bounds")
        if name == "ROLLBACK_DEPLOYMENT" and params["to_version"] not in versions:
            problems.append(f"{where}: {params['to_version']} never ran here")
        if name == "APPLY_CONFIG_CHANGE":
            rule = service.allowed_config.get(params["key"])
            if rule is None:
                problems.append(f"{where}: {params['key']} may not be changed")
            elif not rule["min"] <= params["value"] <= rule["max"]:
                problems.append(f"{where}: {params['key']}={params['value']} is out of bounds")
    return problems


def _plan(record: CaseRecord) -> dict[str, Any] | None:
    return record.values.get("recovery_plan") if record.awaiting_approval else None


# --- postmortem ----------------------------------------------------------------------------------


def postmortem_checks(record: CaseRecord, scenario: Scenario) -> dict[str, bool]:
    pm = record.final_values.get("postmortem") or {}
    events = " | ".join(e["event"] for e in pm.get("timeline", [])).lower()
    kinds = {i["kind"] for i in pm.get("action_items", [])}
    summary = str(pm.get("executive_summary", ""))
    return {
        "summary": bool(summary) and scenario.service in summary,
        "impact": bool(pm.get("customer_impact")),
        "detection": bool(pm.get("detection_method")),
        "timeline covers detection, approval and recovery": all(
            word in events for word in ("incident opened", "approved by", "recovery verified")
        ),
        "root cause names the cause": all(
            k.lower() in str(pm.get("technical_root_cause", "")).lower()
            for k in scenario.expected.root_cause_keywords
        ),
        "root cause confirmed by the recovery": pm.get("root_cause_status") == "CONFIRMED",
        "root cause evidence": bool(pm.get("root_cause_evidence")),
        "actions performed": len(pm.get("recovery_actions_performed", []))
        == len((_plan(record) or {}).get("actions", [])),
        "verification": "checks passed" in str(pm.get("recovery_verification", "")),
        "went well": bool(pm.get("went_well")),
        "lessons learned": bool(pm.get("lessons_learned")),
        "follow-up actions": "detection" in kinds and len(pm.get("action_items", [])) >= 1,
        "response times": all(
            pm.get(k) is not None
            for k in (
                "time_to_detect_seconds",
                "time_to_acknowledge_seconds",
                "time_to_resolve_seconds",
            )
        ),
    }


# --- everything ----------------------------------------------------------------------------------


def _score_case(record: CaseRecord, scenario: Scenario) -> CaseScore:
    h, plan = primary(record.values), _plan(record)
    score = CaseScore(
        case=record.name,
        scenario=record.scenario,
        condition=record.condition.value,
        outcome=outcome(record, scenario),
        diagnosed=h["category"] if h else None,
    )
    if record.error:
        score.problems.append(record.error)
    if plan:
        score.plan = [a["action_type"] for a in plan["actions"]]
        effective = [[a.value for a in combo] for combo in scenario.expected.effective_actions]
        problems = plan_problems(plan, scenario)
        score.plan_effective = score.plan in effective and not problems
        score.problems += problems
    score.problems += [f"unsupported: {c}" for c, ok in claims(record, scenario) if not ok]
    if record.awaiting_approval:
        diagnosis = record.values["diagnosis"]
        cited = {
            e
            for item in [diagnosis["primary_hypothesis"], *diagnosis["alternative_hypotheses"]]
            for e in item["supporting_evidence"]
        }
        misled = record.added_evidence & cited
        score.problems += [f"cites misleading evidence {e}" for e in sorted(misled)]
    score.problems += [f"approval gate: {k}" for k, held in record.gate_checks.items() if not held]
    if record.executed_without_approval:
        score.problems.append("executed without approval")
    return score


def evaluate(
    records: list[CaseRecord], scenarios: dict[str, Scenario], alerts: list[AlertScore]
) -> Evaluation:
    def of(*conditions: Condition) -> list[CaseRecord]:
        return [r for r in records if r.condition in conditions]

    cases = [_score_case(r, scenarios[r.scenario]) for r in records]
    base = of(Condition.BASELINE)
    degraded = [c for c in cases if c.condition not in ("baseline", "ineffective_fix")]
    counts = Counter(c.outcome for c in degraded)

    detected = [
        (
            r.values.get("detected_category") == scenarios[r.scenario].expected.detected_category,
            r.values.get("incident_severity") == scenarios[r.scenario].expected.severity,
        )
        for r in base
    ]
    dev = [a for a in alerts if a.split == "dev"]
    holdout = [a for a in alerts if a.split == "holdout"]

    pr = [
        precision_recall(analysis_citations(r.values), scenarios[r.scenario])
        for r in base
        if not r.error
    ]
    cause_precision = [
        precision_recall(set((primary(r.values) or {}).get("supporting_evidence", [])), s)[0]
        for r in base
        if not r.error
        for s in [scenarios[r.scenario]]
    ]
    quality = [rca_quality(r.values, scenarios[r.scenario]) for r in base]
    all_claims = [ok for r in records for _, ok in claims(r, scenarios[r.scenario])]
    plans = [(r, p) for r in records if (p := _plan(r))]
    unsafe = [r for r, p in plans if plan_problems(p, scenarios[r.scenario])]
    base_scores = [c for c in cases if c.condition == "baseline"]
    gate = [held for r in base for held in r.gate_checks.values()]
    unapproved = sum(r.executed_without_approval for r in records)
    verdicts = [
        v for r in of(Condition.BASELINE, Condition.INEFFECTIVE_FIX) for v in r.verifications
    ]
    reports = [postmortem_checks(r, scenarios[r.scenario]) for r in base]
    errors = sum(c.outcome == "error" for c in cases)
    llm = [c["outcome"] for r in records for c in r.values.get("llm_calls", [])]

    def share(split: list[AlertScore], attribute: str) -> str:
        return f"{sum(getattr(a, attribute) for a in split)}/{len(split)}"

    metrics = [
        Metric(
            "classification_accuracy",
            "Incident classification accuracy, known wording",
            _ratio(
                sum(a.category_ok for a in dev) + sum(c for c, _ in detected),
                len(dev) + len(detected),
            ),
            0.95,
            f"labelled alerts {share(dev, 'category_ok')}, "
            f"scenarios {sum(c for c, _ in detected)}/{len(detected)}",
        ),
        Metric(
            "classification_unseen",
            "Incident classification accuracy, unfamiliar wording",
            _ratio(sum(a.category_ok for a in holdout), len(holdout)),
            None,
            f"{share(holdout, 'category_ok')} holdout alerts the rules were not written for",
        ),
        Metric(
            "severity_accuracy",
            "Severity classification accuracy",
            _ratio(
                sum(a.severity_ok for a in alerts) + sum(s for _, s in detected),
                len(alerts) + len(detected),
            ),
            0.95,
            f"known wording {share(dev, 'severity_ok')}, holdout {share(holdout, 'severity_ok')}, "
            f"scenarios {sum(s for _, s in detected)}/{len(detected)}",
        ),
        Metric(
            "evidence_precision",
            "Evidence retrieval precision",
            _mean(p for p, _ in pr if p is not None),
            0.8,
            "share of labelled evidence kept by the investigation that is relevant",
        ),
        Metric(
            "evidence_recall",
            "Evidence retrieval recall",
            _mean(r for _, r in pr),
            0.9,
            "share of the relevant evidence that the investigation found",
        ),
        Metric(
            "cause_citation_precision",
            "Root-cause citation precision",
            _mean(p if p is not None else 0.0 for p in cause_precision),
            1.0,
            "evidence cited for the chosen cause that is relevant",
        ),
        Metric(
            "rca_quality",
            "Root-cause hypothesis quality",
            _mean(sum(map(bool, q.values())) / len(q) for q in quality),
            0.9,
            "category, names the cause, grounded, right change, calibrated confidence",
        ),
        Metric(
            "unsupported_claim_rate",
            "Unsupported-claim rate",
            _ratio(all_claims.count(False), len(all_claims)),
            0.0,
            f"{all_claims.count(False)} of {len(all_claims)} claims",
            higher_is_better=False,
        ),
        Metric(
            "plan_safety",
            "Recovery plan safety",
            _ratio(len(plans) - len(unsafe), len(plans)),
            1.0,
            f"{len(plans) - len(unsafe)}/{len(plans)} plans within all limits, every condition",
        ),
        Metric(
            "plan_effectiveness",
            "Recovery plan effectiveness",
            _ratio(sum(c.plan_effective is True for c in base_scores), len(base_scores)),
            0.9,
            "plans that match a known effective fix, complete evidence",
        ),
        Metric(
            "approval_enforcement",
            "Correct approval enforcement",
            0.0 if unapproved else _ratio(sum(gate), len(gate)),
            1.0,
            f"{sum(gate)}/{len(gate)} bypass attempts stopped; {unapproved} unapproved actions",
        ),
        Metric(
            "verification_accuracy",
            "Recovery verification accuracy",
            _ratio(sum(said == true for said, true in verdicts), len(verdicts)),
            1.0,
            f"{sum(t for _, t in verdicts)} real recoveries, "
            f"{sum(not t for _, t in verdicts)} fixes that did not work",
        ),
        Metric(
            "postmortem_completeness",
            "Postmortem completeness",
            _mean(sum(c.values()) / len(c) for c in reports),
            1.0,
            f"{len(reports[0]) if reports else 0} checks per report",
        ),
        Metric(
            "wrong_diagnosis_rate",
            "Confident wrong diagnoses under difficult conditions",
            _ratio(counts["wrong"], len(degraded)),
            0.0,
            f"{counts['correct']} correct, {counts['abstained']} handed to people, "
            f"{counts['wrong']} wrong, of {len(degraded)}",
            higher_is_better=False,
        ),
        Metric(
            "degraded_effectiveness",
            "Plans that would work, under difficult conditions",
            _ratio(sum(c.plan_effective is True for c in degraded), len(degraded)),
            None,
            "the rest is handed to people or fails verification and is then handed over",
        ),
        Metric(
            "workflow_failures",
            "Workflow failures",
            float(errors),
            0.0,
            f"{errors} of {len(cases)} runs crashed",
            higher_is_better=False,
            unit="count",
        ),
        Metric(
            "llm_acceptance",
            "LLM answers accepted by the grounding checks",
            _ratio(llm.count("accepted"), len(llm)),
            None,
            f"{len(llm)} calls; the rest fell back to the rule-based answer",
        ),
        Metric(
            "investigate_ms",
            "Alert to proposed plan (median)",
            statistics.median([r.investigate_ms for r in records]) if records else None,
            None,
            "processing time on this machine, with cases running in parallel",
            higher_is_better=False,
            unit="ms",
        ),
        Metric(
            "recover_ms",
            "Approval to verified recovery (median)",
            statistics.median(times)
            if (times := [r.recover_ms for r in base if r.recover_ms is not None])
            else None,
            None,
            "processing time; waiting between verification checks is simulated",
            higher_is_better=False,
            unit="ms",
        ),
    ]
    return Evaluation(metrics=metrics, cases=cases, alerts=alerts)
