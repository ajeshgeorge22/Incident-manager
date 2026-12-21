# SentinelAI

**Multi-agent AI incident management and autonomous recovery platform.**

SentinelAI detects incidents from monitoring alerts, investigates logs, metrics and traces,
diagnoses probable root causes from evidence, proposes a recovery plan, waits for **human
approval**, executes the approved (simulated) remediation, verifies recovery and writes the
postmortem. Six specialised agents are orchestrated with LangGraph.

> 🚧 **Work in progress: Phases 1–7 of 8 are complete** (foundation; LangGraph workflow; AI
> reasoning layer; REST API with authentication, RBAC and a background worker; live observability
> stack with a fault-injectable demo service, Prometheus, Loki, Tempo, Grafana, OpenTelemetry and
> self-hosted Langfuse; Streamlit dashboard; seven incident scenarios and an evaluation
> framework). See [docs/architecture.md](docs/architecture.md) for the design and the status of each phase, and [docs/security.md](docs/security.md) for the
> security controls.
> All remediation is **simulated**: it changes only the local demo container, never real
> infrastructure.

## Design principles

* **Approval is a security boundary.** An approval is bound to the SHA-256 hash of the exact plan
  version, checked again from the database before execution, and enforced by database constraints.
  An LLM can never approve or execute its own plan.
* **Evidence-based diagnosis.** Every finding cites the IDs of logs, metrics, traces or deployments
  that were actually retrieved. A hypothesis is marked `CONFIRMED` only when independent kinds of
  evidence support it and nothing contradicts it.
* **Fail closed.** If approval cannot be validated, nothing executes.
* **Runs offline.** A deterministic `fake` LLM provider is the default. Claude (`claude-opus-5-5`)
  or OpenAI can be enabled through configuration.

## Quick start

Requirements: Docker Desktop. For local development without Docker: Python 3.12 and
[uv](https://docs.astral.sh/uv/).

```bash
cp .env.example .env
# Pick a local demo password in .env (development only):  SENTINEL_DEV_SEED_PASSWORD=...
docker compose up -d --build          # postgres, redis, migrations, API, worker, dashboard
curl http://localhost:8000/api/v1/health
```

The stack seeds four demo users when `SENTINEL_DEV_SEED_PASSWORD` is set: `admin`, `alice`
(approver), `bob` (responder) and `victor` (viewer). Interactive API docs:
<http://localhost:8000/docs>.

All ports are published on `127.0.0.1` only. `BIND_ADDRESS` changes that; the demo passwords are
public, so do not expose this stack to a network.

### Walk through an incident in the dashboard

1. Open <http://localhost:8501> and sign in as `alice` (approver) with your seed password.
2. On **Overview**, open **Start a simulated incident** and press **Start incident**.
3. Open the new incident from the list. **AI investigation** shows the likely cause, its
   confidence and evidence, metric anomalies, log patterns and similar past incidents.
4. On **Recovery plan**, review each action, its risk and how it is undone, then approve, reject
   or request changes. Every action is labelled *Proposed*, *Approved* or *Executed*.
5. **Execution** shows tool outputs and the recovery checks; **Postmortem** can be downloaded as
   Markdown.

`bob` (responder) can reject or request changes but not approve; `victor` (viewer) can only read.
The page follows the incident by itself. Reloading the browser signs you out, because the access
token is never stored in the browser.

### Walk through an incident with the API

```bash
API=http://localhost:8000/api/v1
token() { curl -s -X POST $API/auth/token -d "username=$1&password=$SENTINEL_DEV_SEED_PASSWORD" \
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

### Live demo: a real service, real telemetry, a real alert

The `observability` profile adds a demo service and a monitoring stack. `orders-api` is a small
FastAPI service with a real PostgreSQL connection pool, under constant load from `loadgen`.
Prometheus scrapes it, its logs go to Loki and its traces (through the OpenTelemetry Collector) to
Tempo. A Prometheus alert rule fires through Alertmanager into SentinelAI's webhook, so detection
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
| <http://localhost:8501> | SentinelAI dashboard (demo users above; password in `deploy/live.env`) |
| <http://localhost:3000> | Grafana (`admin` / `sentinel-grafana-dev`): *SentinelAI* and *orders-api* dashboards, Loki and Tempo linked by trace ID |
| <http://localhost:9090> | Prometheus (alert rules under *Alerts*) |
| <http://localhost:9093> | Alertmanager |
| <http://localhost:3001> | Langfuse (`admin@sentinel.local` / `sentinel-langfuse-dev`): one trace per workflow run, grouped by incident as a session |

Demo service controls (inside the stack):
`docker compose --env-file deploy/live.env exec worker python -m simulator.live state orders-api`
(also `reset orders-api`, `inject db_connection_exhaustion`).

An incident that automation handed over (`ESCALATED`) or that was resolved can be closed by a
responder: `POST /incidents/{id}/close` with `{"comment": "..."}`. Until then, new alerts for the
same problem merge into it.

The passwords and tokens in `deploy/*.env` and `docker-compose.yml` defaults are for a local
laptop only.

### Terminal demo (no API)

```bash
docker compose exec api python -m simulator.demo          # asks you to approve or reject
docker compose exec api python -m simulator.demo --approve
docker compose exec api python -m simulator.demo --scenario high_cpu
```

The demo runs the same workflow in-process. It prints what each agent found, stops at the
approval gate, and continues only after your decision. The last section shows each AI reasoning
step, its token usage, and whether its answer was accepted or replaced by the rule-based draft.

### Using Claude

The default `fake` provider is offline and free. To reason with Claude (`claude-opus-5-5`), set in
`.env`:

```bash
SENTINEL_LLM_PROVIDER=anthropic
SENTINEL_ANTHROPIC_API_KEY=...        # from the Claude Console
SENTINEL_LLM_EFFORT=high              # low | medium | high | xhigh | max
```

Every Claude answer still passes the same deterministic checks. If Claude is unreachable, declines,
or returns something ungrounded, the rule-based answer is used and the audit log says why.

### Local development

```bash
uv sync                               # creates .venv from uv.lock
docker compose up -d postgres redis
uv run alembic upgrade head
uv run python -m app.cli users add me --role admin
# Single process: the API runs workflows itself (no worker needed).
SENTINEL_WORKFLOW_DISPATCH=inline uv run uvicorn app.main:app --reload
```

With `SENTINEL_WORKFLOW_DISPATCH=arq` (the default), run the worker too:
`uv run arq app.worker.WorkerSettings`. arq's signal handling needs Linux or macOS, so on Windows
use the `worker` container or inline mode.

Run the dashboard against a local API with `uv run streamlit run dashboard/app.py`
(`SENTINEL_API_URL` defaults to `http://127.0.0.1:8000`). On Windows, use `127.0.0.1` instead of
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
uv run mypy app simulator dashboard evaluation tests
```

Integration tests create a temporary database, apply the migrations and drop it afterwards.
Workflow and API tests give every test its own copy of a migrated template database. If
PostgreSQL (or, for the worker test, Redis) is not reachable, those tests are skipped.

## Repository layout

```
app/
  config/        environment-based settings (SENTINEL_*)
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
  tools/         telemetry providers (simulated; live Prometheus/Loki/Tempo), remediation registry
                 (allowlist) and the demo-service remediation backend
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
                 demo database init, live.env / langfuse.env compose profiles
knowledge/       runbooks (Markdown with front matter), seeded by `python -m app.knowledge.seed`
tests/           unit/, integration/, workflows/, api/, dashboard/ and evaluation/
docs/            architecture.md, security.md, evaluation.md
```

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

## License

To be decided.
