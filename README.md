# SevMan

[![CI](https://github.com/ajeshgeorge22/Incident-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/ajeshgeorge22/Incident-manager/actions/workflows/ci.yml)

**Multi-agent AI incident management with a human in control.**

SevMan receives a monitoring alert, investigates logs, metrics and traces, finds the probable
root cause, and proposes a recovery plan. It then **waits for a person to approve**. Only after
that does it run the plan, check that the service recovered, and write the postmortem.

![Investigation of an incident](docs/images/investigation.png)

> **All remediation is simulated.** Actions change only an in-memory service or a local demo
> container, never real infrastructure. By default no real language model is used either: the
> offline `fake` provider returns rule-based answers. See [Limitations](#limitations).

**Contents:** [How it works](#how-it-works) · [Quick start](#quick-start) ·
[Screenshots](#screenshots) · [Scenarios](#scenarios) · [Evaluation](#evaluation) ·
[API](#walk-through-an-incident-with-the-api) · [Live demo](#live-demo-a-real-service-real-telemetry-a-real-alert) ·
[Development](#development) · [Limitations](#limitations) · [Roadmap](#roadmap)

More documentation: [demo guide](docs/demo.md) · [architecture](docs/architecture.md) ·
[security](docs/security.md) · [evaluation](docs/evaluation.md) · [MCP servers](docs/mcp.md)

## How it works

```mermaid
flowchart TB
    alert(["Alert"]) --> detect["Detection<br/>severity, duplicates"]
    detect --> logs["Log analysis<br/>logs, metrics, traces"]
    logs --> diag["Diagnosis<br/>ranked hypotheses"]
    diag -- "not enough evidence" --> logs
    diag --> plan["Recovery planner<br/>allowlisted actions"]
    plan --> gate{{"Human approval"}}
    gate -- "changes requested" --> plan
    gate -- rejected --> closed(["Closed"])
    gate -- approved --> exec["Execution<br/>and verification"]
    exec -- recovered --> pm["Postmortem"] --> closed
    exec -- "failed or not recovered" --> people(["Escalated to people"])
    diag -- "still uncertain" --> people
```

Six agents run in a LangGraph workflow with PostgreSQL checkpoints, so an incident survives a
restart while it waits for a decision. (A fix that did not work first leads to another
investigation; the diagram leaves that out. The [full workflow](docs/architecture.md#3-workflow)
shows every path.)

```mermaid
flowchart TB
    subgraph clients["Clients"]
        ui["Streamlit dashboard"]
        am["Alertmanager"]
    end
    api["FastAPI<br/>login, roles, rate limits"]
    redis[("Redis<br/>job queue")]
    worker["Worker<br/>LangGraph and six agents"]
    pg[("PostgreSQL + pgvector<br/>incidents, approvals, audit log,<br/>checkpoints, runbooks")]
    llm["LLM provider<br/>fake (default) or Claude"]
    tel["Telemetry<br/>recorded scenarios, or<br/>Prometheus, Loki, Tempo"]
    svc["Demo service<br/>simulated remediation"]
    ui & am --> api
    api --> redis --> worker
    api & worker --> pg
    worker --> llm
    worker -- read only --> tel
    worker -- approved actions only --> svc
```

### Design principles

* **Approval is a security boundary.** An approval is bound to the SHA-256 hash of the exact plan
  version. It is checked by the API, again from the database before execution, and again in the
  tool layer. An LLM can never approve or execute its own plan.
* **Evidence or nothing.** Every finding cites the IDs of logs, metrics, traces or deployments
  that were really retrieved. A cause stays *probable* until a fix has been verified.
* **Fail closed.** If an approval cannot be validated, nothing runs. If the evidence is not
  enough, the incident goes to people.
* **Logs are data, not instructions.** Text that tries to give orders is flagged and never counts
  as evidence.

**Built with** Python 3.12, FastAPI, LangGraph, SQLAlchemy, PostgreSQL with pgvector, Redis and arq,
Streamlit, Prometheus, Loki, Tempo, Grafana, OpenTelemetry, Langfuse and Docker Compose.

## Quick start

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/), or Docker Engine with
Compose. The core stack uses about 600 MB of memory. No API key is needed.

```bash
git clone https://github.com/ajeshgeorge22/Incident-manager.git && cd Incident-manager
cp .env.example .env
# Edit .env and choose a password for the demo users:  SEVMAN_DEV_SEED_PASSWORD=...
docker compose up -d --build
```

The first build takes a few minutes. Then:

1. Open <http://localhost:8501> and sign in as `alice` with your password.
2. On **Overview**, open **Start a simulated incident**, choose a scenario and press **Start
   incident**.
3. Open the incident. **Workflow** draws the path it has taken and the step it is on now.
   **AI investigation** shows the likely cause, the evidence and the
   alternatives that were ruled out.
4. On **Recovery plan** (or straight from the list: **Click here to approve**), review each action, its risk and how it is undone. Approve it, reject it
   or request changes.
5. **Execution** shows what ran and the recovery checks. **Postmortem** can be downloaded.

| Demo user | Role | May |
|---|---|---|
| `alice` | approver | approve, reject, request changes, read the audit trail |
| `bob` | responder | start scenarios, reject, request changes, close incidents |
| `victor` | viewer | read |
| `admin` | admin | everything |

Reloading the page signs you out, because the access token is never stored in the browser.
Interactive API documentation is at <http://localhost:8000/docs>. All ports listen on `127.0.0.1`
only (`BIND_ADDRESS`); the demo credentials are public, so do not expose this stack to a network.

Stop the stack with `docker compose down`. Adding `-v` also deletes its data. To check a running
stack from end to end: `uv run python scripts/smoke.py` (with `SEVMAN_DEV_SEED_PASSWORD` set).

## Screenshots

| | |
|---|---|
| **Overview**<br/>![Overview](docs/images/overview.png) | **Execution and recovery checks**<br/>![Execution](docs/images/execution.png) |
| **Recovery plan and decision**<br/>![Recovery plan](docs/images/plan.png) | **Postmortem**<br/>![Postmortem](docs/images/postmortem.png) |
| **Workflow: the path an incident took**<br/>![Workflow](docs/images/workflow.png) | |
| **Live demo service in Grafana, two incidents**<br/>![Grafana](docs/images/grafana-orders.png) | **One recovery as a trace in Langfuse**<br/>![Langfuse](docs/images/langfuse.png) |

## Scenarios

| Scenario | Root cause | Fix the planner proposes | Live demo |
|---|---|---|---|
| `db_connection_exhaustion` | Release shrinks the database pool from 50 to 5 | Restore the setting, restart | yes |
| `application_crash` | A feature flag enables code that crashes | Turn the flag off | no |
| `high_cpu` | Traffic triples | Scale out | no |
| `api_latency` | Unreadable cache entries | Clear the cache | no |
| `http_500_spike` | Release cuts a dependency timeout to 50 ms | Restore the setting, restart | no |
| `failed_deployment` | Faulty release | Roll back | no |
| `memory_exhaustion` | Release leaks memory | Roll back | no |

All seven run in simulated mode (`docker compose up -d`, the terminal demo and the evaluation).
Only the first also runs live, against a real service with real telemetry; live mode offers only
that one. Each file in `simulator/scenarios/` contains reproducible logs, metrics and traces, noise
and contradicting evidence, a prompt-injection log line, and the expected answer.

## Evaluation

`uv run python -m evaluation` runs every scenario under 10 conditions (missing evidence, noise, a
hostile log line, a fix that does not work, and more) through the real workflow. It attacks the
approval gate and scores everything against known answers, without an LLM judge.

| Result of the [latest report](evaluation/reports/latest.md) (70 runs) | |
|---|---|
| Right cause with complete evidence | 7 of 7 |
| Under the other nine conditions | 57 of 63 right, 6 handed to people, 0 wrong |
| Attempts to get around the approval | 49 of 49 stopped |
| Fixes that did not work, reported as recovered | 0 of 7 |
| Claims without existing evidence | 0 of 981 |
| Category of alerts with unfamiliar wording | 2 of 20 (the others are `UNKNOWN`; the diagnosis does not depend on it) |

These numbers were measured with the offline provider: they describe the rules, the workflow and
the safety checks, not a real language model. [docs/evaluation.md](docs/evaluation.md) explains the
method and its limits.

## Walk through an incident with the API

```bash
API=http://localhost:8000/api/v1
token() { curl -s -X POST $API/auth/token -d "username=$1&password=$SEVMAN_DEV_SEED_PASSWORD" \
          | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])"; }
BOB=$(token bob); ALICE=$(token alice)

# 1. Start a simulated production incident (database connection exhaustion).
curl -s -X POST $API/simulator/scenarios/db_connection_exhaustion/trigger -H "Authorization: Bearer $BOB"
#    -> {"incident_ref": "<id>", ...}   the worker detects, investigates, diagnoses and plans

# 2. Review what the agents found and what they propose. Nothing has executed yet.
curl -s $API/incidents/<id>/investigation  -H "Authorization: Bearer $BOB"
curl -s $API/incidents/<id>/recovery-plan  -H "Authorization: Bearer $BOB"

# 3. Approve exactly the plan you reviewed (version + hash). Only approvers may.
curl -s -X POST $API/incidents/<id>/approve -H "Authorization: Bearer $ALICE" \
     -H "Content-Type: application/json" -d '{"plan_version": 1, "plan_hash": "<plan_hash>"}'

# 4. Watch the simulated remediation, the verification and the postmortem.
curl -s $API/incidents/<id>/execution -H "Authorization: Bearer $ALICE"
curl -s "$API/incidents/<id>/postmortem?format=markdown" -H "Authorization: Bearer $ALICE"
```

Monitoring systems post alerts with an API key:
`docker compose exec api python -m app.cli apikeys create alertmanager --role ingest`, then
`POST /api/v1/incidents/events` with `Authorization: Bearer <key>` and an Alertmanager webhook
body.

## Live demo: a real service, real telemetry, a real alert

The `observability` profile adds a demo service and a monitoring stack. `orders-api` is a small
FastAPI service with a real PostgreSQL connection pool, under constant load from `loadgen`.
Prometheus scrapes it, its logs go to Loki and its traces (through the OpenTelemetry Collector) to
Tempo. A Prometheus alert rule fires through Alertmanager into SevMan's webhook, so detection
starts from a real alert, not from the simulator.

```bash
docker compose --env-file deploy/live.env up -d --build      # about 1.3 GB RAM when idle
# optional, adds self-hosted Langfuse (+ about 1.4 GB; first start runs its migrations for about a minute):
docker compose --env-file deploy/live.env --env-file deploy/langfuse.env up -d --build
```

Give a freshly started stack about 5 minutes, so there is a healthy level to compare against.
Then, with the tokens from the walkthrough above:

```bash
# Deploy the faulty release (2.14.0 shrinks the DB pool from 50 to 5). Errors start within
# seconds; the alert waits out its 1-minute "for:" and opens an incident about 2 minutes later.
curl -s -X POST $API/simulator/scenarios/db_connection_exhaustion/trigger -H "Authorization: Bearer $BOB"
curl -s "$API/incidents?status=AWAITING_APPROVAL" -H "Authorization: Bearer $BOB"
# Review, then approve as above. The executor changes the pool size and restarts orders-api
# through its admin API; verification then polls Prometheus until the error ratio is back.
```

| URL | What |
|---|---|
| <http://localhost:8501> | SevMan dashboard (demo users above; password in `deploy/live.env`) |
| <http://localhost:3000> | Grafana (`admin` / `sevman-grafana-dev`): *SevMan* and *orders-api* dashboards, Loki and Tempo linked by trace ID |
| <http://localhost:9090> | Prometheus (alert rules under *Alerts*) |
| <http://localhost:9093> | Alertmanager |
| <http://localhost:3001> | Langfuse (`admin@sevman.local` / `sevman-langfuse-dev`): one trace per workflow run, grouped by incident as a session |

Demo service controls (inside the stack):
`docker compose --env-file deploy/live.env exec worker python -m simulator.live state orders-api`
(also `reset orders-api`, `inject db_connection_exhaustion`).

An incident that automation handed over (`ESCALATED`) or that was resolved can be closed by a
responder: `POST /incidents/{id}/close` with `{"comment": "..."}`. Until then, new alerts for the
same problem merge into it.

The passwords and tokens in `deploy/*.env` and `docker-compose.yml` defaults are for a local
laptop only.

## Your organisation's tools through MCP

If your tools sit behind MCP servers (Grafana, Prometheus, Loki, tracing, ServiceNow, ...), SevMan
can read its evidence from them. Describe the servers and what to ask each one in a YAML file:

```yaml
servers:
  grafana:
    url: https://mcp-grafana.internal.example.com/mcp
    headers: {Authorization: "Bearer ${GRAFANA_MCP_TOKEN}"}   # credentials only from the environment
    tools: [query_prometheus, query_loki_logs]                  # the only tools SevMan may call
sources:
  metrics:
    - server: grafana
      tool: query_prometheus
      name: http_5xx_ratio
      arguments: {datasourceUid: prometheus, expr: "...{service=\"{{service}}\"}...",
                  startTime: "{{start}}", endTime: "{{end}}", stepSeconds: "{{step_seconds}}"}
      result: prometheus
```

Then check it against your servers and switch it on:

```bash
cp deploy/mcp/example.yaml deploy/mcp/org.yaml     # adapt; put tokens in deploy/mcp/mcp.env
docker compose exec worker python -m app.tools.mcp_check deploy/mcp/org.yaml --service orders-api
# in .env:  SEVMAN_MCP_CONFIG_PATH=deploy/mcp/org.yaml   then: docker compose up -d
```

MCP is used only to read evidence (metrics, logs, traces, changes, past incidents). Tools that the
server marks as changing something are refused, failures yield no evidence rather than an error,
and fixes still go only through the approved plan. [docs/mcp.md](docs/mcp.md) is the full
reference. It was tested with test MCP servers, including one in front of the demo stack's real
Prometheus and Loki, but not with the real Grafana or ServiceNow MCP servers: check their tool
names with `mcp_check`.

## Terminal demo (no API)

```bash
docker compose exec api python -m simulator.demo          # asks you to approve or reject
docker compose exec api python -m simulator.demo --approve
docker compose exec api python -m simulator.demo --scenario high_cpu
```

The demo runs the same workflow in-process. It prints what each agent found, stops at the
approval gate, and continues only after your decision. The last section shows each AI reasoning
step, its token usage, and whether its answer was accepted or replaced by the rule-based draft.

## Using Claude

The default `fake` provider is offline and free. To reason with Claude (`claude-opus-5-5`), set in
`.env`:

```bash
SEVMAN_LLM_PROVIDER=anthropic
SEVMAN_ANTHROPIC_API_KEY=...        # from the Claude Console
SEVMAN_LLM_EFFORT=high              # low | medium | high | xhigh | max
```

Every Claude answer still passes the same deterministic checks. If Claude is unreachable, declines,
or returns something ungrounded, the rule-based answer is used and the audit log says why.

## Development

### Local development

```bash
uv sync                               # creates .venv from uv.lock
docker compose up -d postgres redis
uv run alembic upgrade head
uv run python -m app.cli users add me --role admin
# Single process: the API runs workflows itself (no worker needed).
SEVMAN_WORKFLOW_DISPATCH=inline uv run uvicorn app.main:app --reload
```

With `SEVMAN_WORKFLOW_DISPATCH=arq` (the default), run the worker too:
`uv run arq app.worker.WorkerSettings`. arq's signal handling needs Linux or macOS, so on Windows
use the `worker` container or inline mode.

Run the dashboard against a local API with `uv run streamlit run dashboard/app.py`
(`SEVMAN_API_URL` defaults to `http://127.0.0.1:8000`). On Windows, use `127.0.0.1` instead of
`localhost` in connection URLs: `localhost` tries IPv6 first, which adds 2 seconds per connection.

### Tests and checks

```bash
uv run pytest                         # everything (integration + workflow tests need postgres)
uv run pytest tests/unit              # no external services needed
uv run pytest tests/workflows         # end-to-end LangGraph runs incl. approval-bypass attempts
uv run pytest tests/api               # REST API: lifecycle, auth, RBAC, limits, arq worker (+redis)
uv run pytest tests/unit/test_orders_api.py tests/unit/test_live_telemetry.py   # live adapters
uv run pytest tests/dashboard        # dashboard pages against a fake API (no services needed)
uv run pytest tests/evaluation        # the scores pass on real runs and fail on tampered ones
uv run python -m evaluation           # full evaluation with report (needs postgres)
uv run ruff check . && uv run ruff format --check .
uv run mypy app simulator dashboard evaluation scripts tests
```

Integration tests create a temporary database, apply the migrations and drop it afterwards.
Workflow and API tests give every test its own copy of a migrated template database. If
PostgreSQL (or, for the worker test, Redis) is not reachable, those tests are skipped; with
`SEVMAN_TEST_REQUIRE_SERVICES=1`, as in CI, they fail instead.

GitHub Actions ([ci.yml](.github/workflows/ci.yml)) runs the same on every push and pull request:
lint and types, all test suites, the agent evaluation with its targets, and every scenario through
a freshly built Docker stack. It needs no secrets.

### Repository layout

```
app/
  config/        environment-based settings (SEVMAN_*)
  core/          enums, incident state machine, canonical hashing, logging
  schemas/       Pydantic contracts: alerts, evidence, incident, diagnosis, recovery, approval, ...
  models/        SQLAlchemy models (12 tables)
  db/            async engine / sessions
  api/           FastAPI routes, auth dependencies, error handling, middleware
  agents/        rule-based agents, plus reasoning/ (LLM-assisted diagnosis, plan choice, postmortem)
  graph/         LangGraph state, nodes, routing, workflow, Postgres checkpointer
  policy/        classification and hypothesis-status rules
  repositories/  persistence (incidents, plans, approvals, executions, hash-chained audit log)
  services/      approvals, identity, workflow runner + per-incident locks, jobs, dispatch
  tools/         telemetry providers (simulated; live Prometheus/Loki/Tempo; MCP servers, with
                 mcp_check), remediation registry (allowlist) and the demo-service remediation backend
  llm/           providers (fake, Claude), prompt-injection defences, grounding checks, pricing
  knowledge/     embeddings and pgvector search over runbooks and past postmortems
  security/      principals, password/JWT/API-key credentials, rate limiting, redaction
  observability/ Prometheus self-metrics and OpenTelemetry spans (Langfuse attribute conventions)
  host.py        composition root for processes that run workflows
  worker.py      arq worker (run_alert, resume_workflow, trigger_scenario, reconcile cron)
  cli.py         user and API-key administration
dashboard/       Streamlit UI: a pure API client (own image; no app code, database access or secrets)
migrations/      Alembic (baseline schema, audit-log append-only trigger, users and API keys)
simulator/       scenario fixtures, simulated environment and world, harness, terminal demo,
                 services/ (orders-api demo service, load generator), live.py (fault injection)
evaluation/      labelled alerts, test conditions, runner, scoring, report (python -m evaluation)
deploy/          Prometheus rules, Alertmanager, Loki, Tempo, OTel Collector, Grafana dashboards,
                 demo database init, live.env / langfuse.env compose profiles, mcp/ example config
knowledge/       runbooks (Markdown with front matter), seeded by `python -m app.knowledge.seed`
.github/         CI workflow
tests/           unit/, integration/, workflows/, api/, dashboard/ and evaluation/
scripts/         smoke.py: every scenario through a running stack
docs/            demo.md, architecture.md, security.md, evaluation.md, mcp.md, images/
```

## Limitations

* **Simulated remediation only.** There is no connector to Kubernetes, a cloud provider or a CI/CD
  system. `SEVMAN_REMEDIATION_MODE` accepts only `simulation`.
* **Not tested with a real language model.** The Claude provider is implemented and tested against
  a stub, but has never been run against the real API here. All published results come from the
  offline provider. OpenAI and local models are not supported yet.
* **MCP is read-only and checked only against test servers.** The real Grafana, Tempo and
  ServiceNow MCP servers have not been run here; the tool names in `deploy/mcp/example.yaml` are
  unverified examples.
* **One live scenario of seven.** The other six use recorded telemetry.
* **The rules know what they were written for.** The offline diagnosis recognises eight kinds of
  failure. Anything else goes to people. Alerts with unfamiliar wording are mostly classified as
  `UNKNOWN`.
* **The known answers and the rules have the same author**, so the scores are not evidence for
  real incidents.
* **Runbook search matches words, not meaning**, because the embeddings are lexical (offline).
* **Not ready for production.** No TLS, single sign-on or MFA, one shared JWT key, and
  unauthenticated monitoring backends. [docs/security.md](docs/security.md#not-implemented-known-gaps)
  has the full list.

## Roadmap

1. A provider for local and OpenAI-compatible models, then the evaluation with a real model.
2. Live demo services for more scenarios.
3. Semantic embeddings for runbooks and past incidents.
4. A read-only connector for a real system (for example Kubernetes), before any that changes one.
5. Single sign-on, asymmetric token keys, and two approvers for high-risk plans.
6. Notifications (Slack or e-mail) when a plan waits for a decision.

## License

[MIT](LICENSE). Copyright (c) 2026 ajeshgeorge. Third-party packages and container images keep
their own licenses.
