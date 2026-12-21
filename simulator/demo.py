"""Interactive terminal demo of the workflow. SIMULATED: no real infrastructure is touched.

    python -m simulator.demo [--scenario NAME] [--approve | --reject] [--as USER]

Triggers a scenario (default: database connection exhaustion), prints what each agent found, then
stops at the approval gate and asks *you* to approve or reject the plan (or pass --approve /
--reject).
Needs PostgreSQL with migrations applied (``docker compose up -d postgres migrate``).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import textwrap
from typing import Any

from app.config import get_settings
from app.core.enums import ActorType, ApprovalDecision, Role
from app.db.session import create_engine, create_session_factory
from app.graph.checkpoints import postgres_checkpointer
from app.knowledge.base import KnowledgeBase
from app.knowledge.embeddings import HashingEmbedder
from app.schemas.approval import ApprovalRequest
from app.security.principal import Principal
from app.services.runtime import build_runtime
from app.services.workflow_runner import WorkflowSnapshot
from simulator.harness import SimClock, SimulationHarness
from simulator.scenario_loader import available_scenarios


def _section(title: str) -> None:
    print(f"\n\033[1m== {title}\033[0m")


def _show_investigation(v: dict[str, Any]) -> None:
    inc = v["incident_details"]
    _section("1. Detection")
    print(f"  {inc['severity']} / {inc['priority']}  {inc['title']}")
    print(f"  impact: {inc['business_impact']}")

    _section("2. Log analysis (evidence retrieved)")
    la = v["log_analysis"]
    for p in la["error_patterns"][:4]:
        print(f"  pattern x{p['occurrences']}: {p['pattern'][:90]}")
    for a in la["metric_anomalies"]:
        print(f"  anomaly: {a['metric']} {a['baseline']:g} -> {a['observed']:g}")

    for h in v.get("historical_incidents", [])[:3]:
        print(f"  similar past incident ({h['similarity']:.2f}): {h['title'][:90]}")
    for r in v.get("runbooks", [])[:3]:
        print(f"  runbook ({r['similarity']:.2f}): {r['title']}")

    _section("3. Diagnosis")
    d = v["diagnosis"]
    h = d["primary_hypothesis"]
    print(f"  [{h['status']} {h['confidence']:.2f}] {textwrap.shorten(h['statement'], 150)}")
    print(f"  supported by: {', '.join(h['supporting_evidence'][:6])} ...")
    for alt in d["alternative_hypotheses"]:
        why = ", ".join(alt["contradicting_evidence"]) or "weaker evidence"
        print(f"  ruled down: {alt['category']} ({alt['confidence']:.2f}) - contradicted by {why}")

    _section("4. Proposed recovery plan (NOT executed yet)")
    plan = v["recovery_plan"]
    print(
        f"  v{plan['version']} risk={plan['overall_risk']} hash={v['recovery_plan_hash'][:16]}..."
    )
    for a in plan["actions"]:
        print(
            f"  {a['action_id']} {a['action_type']} {a['parameters']}  -> {a['expected_outcome']}"
        )
        print(f"     rollback: {a['rollback_procedure']}")


def _show_outcome(snap: WorkflowSnapshot) -> None:
    v = snap.values
    if v.get("execution_results"):
        _section("5. Execution (simulated)")
        for r in v["execution_results"]:
            kind = "undo " if r["is_rollback"] else ""
            status = f"{r['status']} (attempts {r['attempts']})"
            print(f"  {kind}{r['action_id']} {r['action_type']}: {status}")
    if v.get("verification_results"):
        _section("6. Verification")
        for c in v["verification_results"]["checks"]:
            mark = "PASS" if c["passed"] else "FAIL"
            print(f"  {mark} {c['name']}: {c['observed']} (expected {c['expected']})")
    if v.get("postmortem"):
        pm = v["postmortem"]
        _section("7. Postmortem")
        print(textwrap.indent(textwrap.fill(pm["executive_summary"], 96), "  "))
        print(f"  root cause status: {pm['root_cause_status']}")
    calls = v.get("llm_calls", [])
    if calls:
        _section("AI reasoning")
        for c in calls:
            note = "" if c["outcome"] == "accepted" else f" -> rule-based fallback ({c['reason']})"
            cost = f", ${c['cost_usd']:.4f}" if c["cost_usd"] else ""
            print(
                f"  {c['agent']}: {c['provider']}/{c['model']} {c['outcome']}"
                f" ({c['input_tokens']}+{c['output_tokens']} tokens{cost}){note}"
            )
    _section("Result")
    print(f"  workflow: {v['workflow_status']}")
    if v.get("escalation_reason"):
        print(f"  escalated: {v['escalation_reason']}")
    print(f"  incident id: {snap.incident_id}")


async def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--scenario", choices=available_scenarios(), default="db_connection_exhaustion"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--approve", action="store_true")
    group.add_argument("--reject", action="store_true")
    parser.add_argument(
        "--as", dest="user", default="demo-operator", help="approver name to record"
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    harness = SimulationHarness.create(args.scenario)
    clock = harness.clock
    assert isinstance(clock, SimClock)
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    try:
        await harness.seed_catalog(sessions)
        await KnowledgeBase(sessions, HashingEmbedder()).seed_runbooks()
        async with postgres_checkpointer(settings.database_url) as checkpointer:
            rt = build_runtime(
                settings=settings,
                session_factory=sessions,
                telemetry=harness.telemetry,
                backend=harness.environment,
                checkpointer=checkpointer,
                clock=clock,
                sleep=clock.sleep,
            )
            snap = await rt.runner.start(harness.alert_payload())
            if snap.values.get("workflow_status") == "deduplicated":
                dup = snap.values["incident_details"]["duplicate_of"]
                print(f"Alert merged into open incident {dup}; close it first or decide on it.")
                return 1
            if not snap.awaiting_approval:
                _show_outcome(snap)
                return 1
            _show_investigation(snap.values)

            if args.approve or args.reject:
                choice = "a" if args.approve else "r"
            else:
                prompt = "\nApprove this plan? [a]pprove / [r]eject: "
                choice = (await asyncio.to_thread(input, prompt)).strip().lower()[:1]
            decision = ApprovalDecision.APPROVED if choice == "a" else ApprovalDecision.REJECTED
            human = Principal(args.user, ActorType.USER, frozenset({Role.APPROVER}))
            request = ApprovalRequest(
                plan_version=snap.values["recovery_plan"]["version"],
                plan_hash=snap.values["recovery_plan_hash"],
                comment=None if decision is ApprovalDecision.APPROVED else "rejected in demo",
            )
            print(f"\n{human.actor_id} -> {decision.value}")
            _show_outcome(
                await rt.runner.submit_decision(snap.incident_id, human, decision, request)
            )
            return 0
    finally:
        await engine.dispose()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # psycopg async
    raise SystemExit(asyncio.run(main(sys.argv[1:])))
