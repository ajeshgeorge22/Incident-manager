"""The path one incident took through the workflow, as a Graphviz graph (no Streamlit).

Built only from the recorded status changes, so it shows what happened, not what should have.
Every label is a fixed text or a time: nothing from logs, alerts or an LLM reaches the graph.
"""

from __future__ import annotations

import itertools
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from dashboard.display import humanise

#: The normal route, in order. Drawn as two rows; the second runs right to left.
MAIN_PATH = (
    "DETECTED",
    "INVESTIGATING",
    "DIAGNOSING",
    "PLANNING",
    "AWAITING_APPROVAL",
    "APPROVED",
    "EXECUTING",
    "VERIFYING",
    "RESOLVED",
    "CLOSED",
)
_ROW = len(MAIN_PATH) // 2
#: Drawn only for an incident that went there.
_DETOURS = ("ROLLING_BACK", "ESCALATED")

STEP_NAMES = {
    "DETECTED": "Alert received",
    "INVESTIGATING": "Investigating",
    "DIAGNOSING": "Finding the cause",
    "PLANNING": "Planning the fix",
    "AWAITING_APPROVAL": "Waiting for approval",
    "APPROVED": "Approved",
    "EXECUTING": "Running the fix",
    "VERIFYING": "Checking recovery",
    "RESOLVED": "Resolved",
    "CLOSED": "Closed",
    "ROLLING_BACK": "Undoing the fix",
    "ESCALATED": "Handed to people",
}


@dataclass(frozen=True)
class Step:
    status: str
    entered_at: datetime
    seconds: float | None  # None while the incident is still in this step
    reason: str


def step_name(status: str) -> str:
    return STEP_NAMES.get(status, humanise(status))


def steps_taken(detected_at: str, events: list[dict[str, Any]]) -> list[Step]:
    """Every step the incident entered, in order, repeats included."""
    changes = [
        (e["payload"]["to"], datetime.fromisoformat(e["occurred_at"]), e["payload"].get("reason"))
        for e in events
        if e["event_type"] == "status_changed" and e["payload"].get("to")
    ]
    entered = [("DETECTED", datetime.fromisoformat(detected_at), None), *changes]
    ends = [at for _, at, _ in entered[1:]]
    return [
        Step(status, at, (end - at).total_seconds() if end else None, reason or "")
        for (status, at, reason), end in zip(entered, [*ends, None], strict=True)
    ]


def _node(status: str, steps: list[Step]) -> str:
    visits = [s for s in steps if s.status == status]
    name = step_name(status)
    if not visits:
        return (
            f'{status} [label="{name}\\nnot reached", style="rounded,dashed", '
            'color="#8a8f98", fontcolor="#8a8f98"];'
        )
    detail = f"{visits[-1].entered_at:%H:%M:%S}"
    if len(visits) > 1:
        detail += f" · {len(visits)} times"
    if status != steps[-1].status:
        mark, fill, line = "✓ ", "#d8f0dd", "#2e7d43"
    elif status == "CLOSED":
        mark, fill, line = "✓ Finished: ", "#d8f0dd", "#2e7d43"
    elif status == "ESCALATED":
        mark, fill, line = "! Now: ", "#fbdcd9", "#b3261e"
    else:
        mark, fill, line = "▶ Now: ", "#ffe2a8", "#b26a00"
    width = 3 if status == steps[-1].status else 1.5
    return (
        f'{status} [label="{mark}{name}\\n{detail}", style="rounded,filled", '
        f'fillcolor="{fill}", color="{line}", fontcolor="#191919", penwidth={width}];'
    )


def workflow_dot(steps: list[Step]) -> str:
    """Graphviz source: travelled steps and arrows are solid, the rest is dashed."""
    travelled = Counter((a.status, b.status) for a, b in itertools.pairwise(steps))
    planned = list(itertools.pairwise(MAIN_PATH))
    top, bottom = MAIN_PATH[:_ROW], MAIN_PATH[_ROW:]
    detours = [d for d in _DETOURS if any(s.status == d for s in steps)]

    def look(edge: tuple[str, str]) -> str:
        count = travelled[edge]
        if not count:
            return 'style=dashed, color="#8a8f98"'
        again = f', label=" {count} times "' if count > 1 else ""
        return f'color="#2e7d43", penwidth=2.5, fontcolor="#2e7d43"{again}'

    lines = [
        "digraph workflow {",
        'bgcolor="transparent"; rankdir=TB; nodesep=0.3; ranksep=0.6;',
        'node [shape=box, fontname="sans-serif", fontsize=16, margin="0.12,0.09", '
        "width=1.9, height=0.65];",
        'edge [fontname="sans-serif", fontsize=14, arrowsize=0.8];',
        *(_node(status, steps) for status in (*MAIN_PATH, *detours)),
        f"{{rank=same; {'; '.join(top)};}}",
        f"{{rank=same; {'; '.join(bottom)};}}",
    ]
    for a, b in planned:
        if a in bottom:  # right to left: declared backwards so that Graphviz keeps that order
            lines.append(f"{b} -> {a} [dir=back, {look((a, b))}];")
        else:
            lines.append(f"{a} -> {b} [weight=10, {look((a, b))}];")
    # Invisible links keep the two rows aligned and put detours on rows of their own.
    lines += [f"VERIFYING -> {d} [style=invis];" for d in detours]
    lines += [
        f"{a} -> {b} [style=invis, weight=10];"
        for a, b in zip(top[:-1], reversed(bottom[1:]), strict=True)
    ]
    lines += [
        f"{a} -> {b} [constraint={'true' if b in detours else 'false'}, {look((a, b))}];"
        for a, b in travelled
        if (a, b) not in planned
    ]
    lines.append("}")
    return "\n".join(lines)
