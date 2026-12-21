"""Command line: ``uv run python -m evaluation``. Exit code 1 if a target is missed."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
from pathlib import Path

import structlog

from app.config import Settings, get_settings
from app.llm import create_llm
from evaluation.alerts import load_alerts, score_alerts
from evaluation.conditions import Condition
from evaluation.report import render
from evaluation.runner import run_all
from evaluation.scoring import Evaluation, evaluate
from evaluation.world import Databases
from simulator.scenario_loader import available_scenarios, load_scenario

REPORTS = Path(__file__).parent / "reports"


async def run(
    settings: Settings,
    scenarios: list[str],
    conditions: list[Condition],
    *,
    configured_llm: bool = False,
    parallel: int = 4,
) -> Evaluation:
    databases = Databases(settings.database_url)
    try:
        await databases.open(settings)
        records = await run_all(
            databases,
            settings,
            scenarios,
            conditions,
            llm=create_llm(settings) if configured_llm else None,
            parallel=parallel,
        )
    finally:
        await databases.close()
    return evaluate(records, {s: load_scenario(s) for s in scenarios}, score_alerts(load_alerts()))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="evaluation", description=__doc__)
    parser.add_argument("--scenario", action="append", choices=available_scenarios())
    parser.add_argument("--condition", action="append", choices=[c.value for c in Condition])
    parser.add_argument("--parallel", type=int, default=4)
    parser.add_argument("--output", type=Path, default=REPORTS)
    parser.add_argument(
        "--configured-llm",
        action="store_true",
        help="use SENTINEL_LLM_PROVIDER instead of the offline provider (may cost money)",
    )
    args = parser.parse_args(argv)

    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    settings = get_settings()
    started = time.perf_counter()
    result = asyncio.run(
        run(
            settings,
            args.scenario or available_scenarios(),
            [Condition(c) for c in args.condition] if args.condition else list(Condition),
            configured_llm=args.configured_llm,
            parallel=args.parallel,
        ),
        # psycopg's async driver cannot run on Windows' default Proactor event loop.
        loop_factory=asyncio.SelectorEventLoop if sys.platform == "win32" else None,
    )
    provider = settings.llm_provider if args.configured_llm else "fake"
    text = render(result, provider=str(provider), seconds=time.perf_counter() - started)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "latest.md").write_text(text, encoding="utf-8", newline="\n")
    (args.output / "latest.json").write_text(
        json.dumps(result.to_json(), indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    print(text)
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    raise SystemExit(main(sys.argv[1:]))
