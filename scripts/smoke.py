"""End-to-end check of a running stack in simulated mode, through the REST API only.

    docker compose up -d --build --wait api worker dashboard
    uv run python scripts/smoke.py [--api URL] [--scenario NAME ...]

For each scenario: start it, check that nothing runs before approval and that a responder cannot
approve, approve as alice, and wait for a verified recovery and a postmortem. Uses the demo users,
so the stack needs SENTINEL_DEV_SEED_PASSWORD. Exit code 1 if anything is not as expected.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Any

import httpx

from simulator.scenario_loader import available_scenarios, load_scenario


class SmokeError(RuntimeError):
    pass


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SmokeError(message)


class Stack:
    def __init__(self, url: str, password: str) -> None:
        self._http = httpx.Client(base_url=f"{url}/api/v1", timeout=30)
        self._headers = {user: self._login(user, password) for user in ("bob", "alice")}

    def _login(self, user: str, password: str) -> dict[str, str]:
        response = self._http.post("/auth/token", data={"username": user, "password": password})
        expect(response.status_code == 200, f"login as {user}: HTTP {response.status_code}")
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def call(self, user: str, method: str, path: str, **kwargs: Any) -> httpx.Response:
        return self._http.request(method, path, headers=self._headers[user], **kwargs)

    def get(self, path: str) -> Any:
        response = self.call("alice", "GET", path)
        expect(response.status_code == 200, f"GET {path}: HTTP {response.status_code}")
        return response.json()

    def wait_for(self, incident: str, statuses: set[str], seconds: float = 90) -> str:
        deadline, status = time.monotonic() + seconds, "not created yet"
        while time.monotonic() < deadline:
            response = self.call("alice", "GET", f"/incidents/{incident}")
            if response.status_code == 200:
                status = response.json()["status"]
                if status in statuses:
                    return str(status)
                expect(status != "ESCALATED", "incident was escalated")
            time.sleep(0.5)
        raise SmokeError(f"still {status} after {seconds:.0f}s, expected {sorted(statuses)}")


def run(stack: Stack, name: str) -> str:
    started = stack.call("bob", "POST", f"/simulator/scenarios/{name}/trigger")
    expect(started.status_code == 202, f"trigger: HTTP {started.status_code}")
    incident = started.json()["incident_ref"]
    expect(incident is not None, "the stack runs in live mode; this check needs simulated mode")
    stack.wait_for(incident, {"AWAITING_APPROVAL"})

    plan = stack.get(f"/incidents/{incident}/recovery-plan")["current"]
    actions = [a["action_type"] for a in plan["plan"]["actions"]]
    known = [[a.value for a in fix] for fix in load_scenario(name).expected.effective_actions]
    expect(actions in known, f"unexpected plan {actions}")

    body = {"plan_version": plan["version"], "plan_hash": plan["plan_hash"]}
    approve = f"/incidents/{incident}/approve"
    refused = stack.call("bob", "POST", approve, json=body).status_code
    expect(refused == 403, f"a responder's approval returned HTTP {refused}")
    executed = stack.get(f"/incidents/{incident}/execution")["executions"]
    expect(executed == [], "something was executed before approval")
    approved = stack.call("alice", "POST", approve, json=body).status_code
    expect(approved == 202, f"approval: HTTP {approved}")

    status = stack.wait_for(incident, {"RESOLVED", "CLOSED"})
    stack.wait_for(incident, {"CLOSED"})
    stack.get(f"/incidents/{incident}/postmortem")
    return f"{' + '.join(actions)}, {status.lower()}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--api", default="http://127.0.0.1:8000")
    parser.add_argument("--scenario", action="append", choices=available_scenarios())
    args = parser.parse_args()
    password = os.environ.get("SENTINEL_DEV_SEED_PASSWORD", "sentinel-local-demo")

    failures = 0
    try:
        stack = Stack(args.api, password)
    except (SmokeError, httpx.HTTPError) as exc:
        print(f"FAIL  cannot use the API at {args.api}: {exc}")
        return 1
    for name in args.scenario or available_scenarios():
        try:
            print(f"ok    {name}: {run(stack, name)}")
        except (SmokeError, httpx.HTTPError) as exc:
            failures += 1
            print(f"FAIL  {name}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
