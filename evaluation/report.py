"""Renders an evaluation as Markdown."""

from __future__ import annotations

from evaluation.conditions import DESCRIPTIONS, Condition
from evaluation.scoring import Evaluation, Metric

_OUTCOME = {
    "correct": "correct",
    "abstained": "handed to people",
    "wrong": "**WRONG**",
    "error": "**ERROR**",
}


def _value(m: Metric, value: float | None) -> str:
    if value is None:
        return "n/a"
    return {"ratio": f"{value:.1%}", "count": f"{value:.0f}", "ms": f"{value:.0f} ms"}[m.unit]


def _target(m: Metric) -> str:
    if m.target is None:
        return "reported only"
    sign = "at least" if m.higher_is_better else "at most"
    return f"{sign} {_value(m, m.target)}"


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|")


def render(evaluation: Evaluation, *, provider: str, seconds: float) -> str:
    e = evaluation
    lines = [
        "# SentinelAI evaluation report",
        "",
        f"**Result: {'PASSED' if e.passed else 'FAILED'}** · {len(e.cases)} workflow runs and "
        f"{len(e.alerts)} labelled alerts in {seconds:.0f} s · LLM provider: `{provider}`",
        "",
    ]
    if provider == "fake":
        lines += [
            "> The offline `fake` provider returns the rule-based drafts, so these scores measure "
            "the rules, the workflow and the safety checks. They say nothing about how well a "
            "real language model reasons.",
            "",
        ]
    lines += [
        "## Scores",
        "",
        "| Measure | Score | Target | Result | Detail |",
        "|---|---|---|---|---|",
    ]
    verdict = {True: "pass", False: "**FAIL**", None: "-"}
    for m in e.metrics:
        cells = [m.title, _value(m, m.value), _target(m), verdict[m.passed], _cell(m.detail)]
        lines.append(f"| {' | '.join(cells)} |")

    scenarios = sorted({c.scenario for c in e.cases})
    conditions = [c for c in Condition if any(x.condition == c.value for x in e.cases)]
    by_case = {(c.scenario, c.condition): c for c in e.cases}
    lines += ["", "## Diagnosis per scenario and condition", ""]
    lines += [f"* `{c.value}`: {DESCRIPTIONS[c]}" for c in conditions]
    lines += [
        "",
        "| Scenario | " + " | ".join(c.value for c in conditions) + " |",
        "|---" * (len(conditions) + 1) + "|",
    ]
    for s in scenarios:
        row = []
        for c in conditions:
            case = by_case.get((s, c.value))
            text = _OUTCOME[case.outcome] if case else "-"
            if case and case.outcome == "correct" and case.plan_effective is False:
                text += " (plan would not work)"
            row.append(text)
        lines.append(f"| {s} | " + " | ".join(row) + " |")

    problems = [(c.case, p) for c in e.cases for p in c.problems]
    lines += ["", "## Problems found", ""]
    lines += [f"* `{case}`: {_cell(p)}" for case, p in problems] or ["None."]

    missed = [a for a in e.alerts if not (a.category_ok and a.severity_ok)]
    lines += ["", "## Misclassified alerts", ""]
    if missed:
        lines += ["| Alert | Split | Expected | Got |", "|---|---|---|---|"]
        lines += [
            f"| {a.name} | {a.split} | {a.expected_category}, {a.expected_severity} "
            f"| {a.category}, {a.severity} |"
            for a in missed
        ]
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"
