"""Check an MCP configuration against the real servers, before SevMan relies on it.

    python -m app.tools.mcp_check deploy/mcp/your.yaml --service orders-api [--minutes 60]

For each server: can SevMan connect, which tools does it offer, which of them SevMan may call
(allowlisted, and not marked by the server as changing anything), and what arguments each takes.
Then every source is run for the service and the evidence it yields is counted. Read-only.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

from pydantic import BaseModel

from app.schemas.base import utcnow
from app.tools.mcp_config import McpConfigError, load_mcp_config
from app.tools.mcp_telemetry import McpTelemetry, connect, failure_reason


class _Nothing:
    """Base provider for the check: evidence only from MCP."""

    async def logs(self, *a: object, **k: object) -> list[object]:
        return []

    metrics = traces = deployments = historical_incidents = logs

    async def current_metric(self, *a: object) -> None:
        return None


async def _servers(path: Path) -> int:
    config = load_mcp_config(path)
    failed = 0
    for name, server in config.servers.items():
        print(f"\n== server {name} ({server.url or ' '.join(server.command or [])})")
        try:
            async with asyncio.timeout(server.timeout_seconds * 2), connect(name, server) as s:
                listed = await s.list_tools()
        except Exception as exc:
            print(f"   cannot connect: {failure_reason(exc)}")
            print("   check the url or command, its credential variables, and that it runs")
            failed += 1
            continue
        offered = {t.name for t in listed.tools}
        for tool in sorted(listed.tools, key=lambda t: t.name):
            a = tool.annotations
            changes = a is not None and (a.read_only_hint is False or bool(a.destructive_hint))
            mark = (
                "REFUSED: marked as changing things"
                if changes and tool.name in server.tools
                else "may call"
                if tool.name in server.tools
                else "-"
            )
            schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
            args = sorted(schema.get("properties", {}))
            print(f"   {tool.name:32} {mark:36} args: {', '.join(args)}")
        for missing in sorted(set(server.tools) - offered):
            print(f"   {missing:32} allowlisted but NOT OFFERED by the server")
            failed += 1
    return failed


async def _sources(path: Path, service: str, minutes: int) -> int:
    mcp = McpTelemetry(_Nothing(), load_mcp_config(path))  # type: ignore[arg-type]
    end = utcnow()
    start = end - timedelta(minutes=minutes)
    print(f"\n== evidence for {service}, last {minutes} min")
    found: dict[str, Sequence[BaseModel]] = {
        "metrics": await mcp.metrics([service], start, end),
        "logs": await mcp.logs([service], start, end),
        "traces": await mcp.traces([service], start, end),
        "changes": await mcp.deployments(service, start, end),
        "incidents": await mcp.historical_incidents(service),
    }
    empty = 0
    for kind, items in found.items():
        configured = len(mcp._sources(kind))
        if not configured:
            print(f"   {kind:10} not configured (the base provider supplies it)")
            continue
        print(f"   {kind:10} {len(items)} item(s) from {configured} source(s)")
        empty += not items
        if kind == "metrics" and items:
            names = {getattr(item, "name", "") for item in items}
            missing = sorted({s.name or "" for s in mcp._sources(kind)} - names)
            for name in missing:
                print(f"      no data for metric {name}")
            empty += len(missing)
        for item in items[:3]:
            print("      " + json.dumps(item.model_dump(mode="json"), default=str)[:160])
    return empty


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("config", type=Path)
    parser.add_argument("--service", required=True)
    parser.add_argument("--minutes", type=int, default=60)
    args = parser.parse_args(argv)
    try:
        problems = asyncio.run(_servers(args.config))
        problems += asyncio.run(_sources(args.config, args.service, args.minutes))
    except McpConfigError as exc:
        print(f"invalid configuration: {exc}", file=sys.stderr)
        return 2
    print("\nOK" if not problems else f"\n{problems} problem(s): see above")
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
