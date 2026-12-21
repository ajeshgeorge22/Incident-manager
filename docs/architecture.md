# SevMan Architecture

SevMan automates the incident-response lifecycle: **detect → investigate → diagnose → plan →
human approval → execute → verify → postmortem**. Six specialised agents are coordinated by a
LangGraph `StateGraph`. The approval step is a hard security boundary, enforced in three
independent layers.

> **Status.** Everything described here is implemented, unless it is marked otherwise. Everything
> that touches infrastructure is **simulated** (section 8).

---

## 1. System context

```mermaid
flowchart LR
    subgraph sim["Simulated environment (Docker Compose)"]
        app["orders-api<br/>(fault injection + admin API)"]
        load["load generator"]
        prom["Prometheus"]
        am["Alertmanager"]
        loki["Loki"]
        otel["OTel Collector → Tempo"]
        load --> app
        app -- metrics --> prom
        app -- logs --> loki
        app -- traces --> otel
        prom -- alert rules --> am
    end

    subgraph sevman["SevMan"]
        ui["Streamlit dashboard"]
        api["FastAPI<br/>auth · RBAC · rate limit · dedup"]
        worker["arq worker<br/>(runs / resumes LangGraph)"]
        pg[("PostgreSQL<br/>business schema + pgvector<br/>LangGraph checkpoints")]
        redis[("Redis<br/>queue · locks")]
        lf["Langfuse (self-hosted)"]
    end

    am -- webhook --> api
    ui --> api
    api --> redis --> worker
    api --> pg
    worker --> pg
    worker -- "queries (read-only)" --> prom & loki & otel
    worker -- "allowlisted remediation only" --> app
    worker -. traces .-> lf
```

## 2. Layering

Dependencies point downward only. LangGraph orchestrates; it does not contain business logic.

```mermaid
flowchart TB
    api["api/ — HTTP, auth, request validation"]
    services["services/ — use cases, transactions"]
    graphs["graph/ — StateGraph, thin nodes, routing (pure functions)"]
    agents["agents/ — one class per agent: run(input) → validated output"]
    tools["tools/ — log/metric/trace adapters, remediation registry"]
    llm["llm/ — provider interface: fake · anthropic"]
    repos["repositories/ — SQLAlchemy data access"]
    core["core/ + schemas/ — enums, state machine, hashing, Pydantic contracts"]

    api --> services --> graphs --> agents
    agents --> tools & llm
    services --> repos
    tools --> repos
    agents & tools & repos & services --> core
```

* **Agents do not import LangGraph.** Each one can be unit-tested with plain inputs.
* **Graph nodes are adapters** of about 10–20 lines: state → agent input → agent → state update.
* **Routing functions are pure**, and every branch has a unit test.

## 3. Workflow

```mermaid
stateDiagram-v2
    [*] --> detect
    detect --> close_incident: informational / auto-resolved
    detect --> analyze_logs
    analyze_logs --> diagnose
    diagnose --> investigation_retry: insufficient evidence (retries < max)
    investigation_retry --> analyze_logs
    diagnose --> escalate: still uncertain after retries
    diagnose --> plan_recovery
    plan_recovery --> escalate: no safe plan
    plan_recovery --> human_approval
    state human_approval {
        [*] --> interrupt: LangGraph interrupt() — checkpoint persisted
    }
    human_approval --> execute_recovery: approved (record re-read from DB)
    human_approval --> plan_recovery: changes requested (replans < max)
    human_approval --> close_incident: rejected
    human_approval --> human_approval: forged / stale resume (ignored, bounded)
    human_approval --> escalate: too many invalid resumes / replans
    execute_recovery --> escalate: approval invalid or expired (nothing ran)
    execute_recovery --> rollback: action failed
    rollback --> escalate
    execute_recovery --> verify_recovery
    verify_recovery --> postmortem: recovered
    verify_recovery --> investigation_retry: not recovered (retries < max)
    verify_recovery --> escalate: not recovered after retries
    postmortem --> close_incident
    handle_failure --> escalate: any unexpected error, from any node
    escalate --> [*]
    close_incident --> [*]
```

* **Bounded loops.** Investigation retries, replans and invalid resumes have configured caps
  (`SEVMAN_MAX_INVESTIGATION_RETRIES`, `SEVMAN_MAX_REPLANS`,
  `SEVMAN_MAX_INVALID_APPROVAL_RESUMES`). LangGraph's `recursion_limit` is a second backstop.
* **Thin nodes.** `app/graph/nodes.py` only maps state to agent inputs and persists results. The
  logic lives in `app/agents/`, `app/policy/` and `app/services/`, which are unit-tested without
  LangGraph. Routers in `app/graph/routing.py` are pure functions of state.
* **Fail closed.** Every node runs inside a guard that turns an unexpected exception into a
  `failure` entry, which routes to `handle_failure` and then `escalate`. LangGraph's own
  interrupt signal (`GraphBubbleUp`) is re-raised, never swallowed.
* **Persistence.** `AsyncPostgresSaver` stores checkpoints in a separate `langgraph` schema with
  `thread_id = incident_id`, written synchronously (`durability="sync"`). After a restart,
  `WorkflowRunner.recover_incomplete()` resumes every incident that stopped mid-run and leaves
  those waiting for a human alone.
* **Re-execution on resume.** LangGraph re-runs an interrupted node from its beginning, so
  `human_approval` writes nothing before `interrupt()`. Other nodes are idempotent: findings
  are upserted per attempt, plan versions are reused if already stored, status transitions are
  no-ops when already applied, and remediation actions have unique idempotency keys. An action
  found `RUNNING` after a crash has an unknown outcome. It is marked failed and the completed
  actions are rolled back; it is never retried blindly.
* **Duplicate alerts.** The incident fingerprint (`service|environment|category`) is protected by
  a partial unique index over open incidents. A duplicate alert is attached to the open incident
  as an `alert_deduplicated` event and its workflow ends immediately.

## 4. Approval security boundary

```mermaid
sequenceDiagram
    autonumber
    participant G as LangGraph (worker)
    participant DB as PostgreSQL
    participant UI as Dashboard
    participant API as FastAPI
    participant R as Remediation registry

    G->>DB: store plan v1 (immutable) + plan_hash = sha256(canonical plan)
    G->>G: interrupt() — checkpoint saved, worker free
    UI->>API: GET recovery-plan (plan + hash)
    UI->>API: POST approve {plan_version, plan_hash, comment} + JWT
    API->>API: role ∈ {approver, admin}? hash == current plan hash?
    API->>DB: insert approval_record (expires_at, single-use)
    API->>G: enqueue resume(approval_id) on Redis — no decision in the payload
    G->>G: take the incident's advisory lock, still waiting on this plan version?
    G->>DB: load approval by id, re-check hash / expiry / role / unused
    G->>R: execute(action, grant)
    R->>DB: re-verify grant independently, mark consumed, unique idempotency key
    R-->>G: result (simulated)
```

The three layers are independent. A bug in one layer cannot execute an action on its own:

| Layer | Check | Enforced by |
|---|---|---|
| Plan binding | Any change to the plan creates a new version and a new hash, so earlier approvals become void | `compute_plan_hash`, `UNIQUE(plan_hash)`, `UNIQUE(incident_id, version)` |
| Approval record | Human role, comment on rejection, expiry, one approval per plan | `ApprovalRecord` validators and matching DB `CHECK`s and partial unique index |
| Tool layer | Grant re-verified at execution time; a row cannot exist without an approval | `RemediationRegistry.execute` → `ApprovalVerifier.check_grant`, `remediation_executions.approval_id NOT NULL` + FK |
| Lifecycle | `EXECUTING` is reachable only from `APPROVED`, and `APPROVED` only from `AWAITING_APPROVAL` | `app/core/state_machine.py` (tested) |

The LLM has **no tools that change anything**. Its output is parsed into Pydantic models with
`extra="forbid"`, so it cannot add fields such as `approved: true`.

## 5. Evidence grounding

Every retrieved item gets a stable ID with a prefix that identifies its kind:

| Kind | Example |
|---|---|
| log | `log:sim:dbx:l07` |
| metric | `metric:sim:dbx:db_pool_max_size` |
| trace span | `trace:sim:dbx:t-9f3a:s2` |
| deployment | `deploy:sim:dbx:d01` |
| historical incident | `incident:sim:dbx:inc-2026-0412`, `incident:pm:<incident uuid>` (own past postmortems) |
| runbook | `runbook:db-connection-pool-exhaustion` (guidance; never proof of a cause) |

The rules below are enforced in schemas and code, not left to the model:

* `LogAnalysis` rejects any cited ID missing from `evidence_index` (the set actually retrieved).
* A `Hypothesis` can be `CONFIRMED` only if it has supporting evidence from **two independent
  kinds**, no contradicting evidence and confidence ≥ 0.8. `PROBABLE` needs at least one supporting
  ID. `UNVERIFIED` is capped at confidence 0.5.
* A `Diagnosis` cannot rank an alternative hypothesis above the primary one. If it declares the
  evidence insufficient, it must list next investigation steps.
* The unsupported-claim rate is measured deterministically: it is the number of cited IDs that were
  never retrieved.

Logs and runbooks are **untrusted data**. Before they reach a prompt they are redacted, limited in
size and wrapped as data. The scenario fixture contains a prompt-injection line so this behaviour
can be tested.

### AI reasoning layer (Phase 3)

```mermaid
flowchart LR
    E[retrieved evidence] --> R[rule-based agent<br/>always produces a valid draft]
    E --> P[prompt builder<br/>evidence as escaped JSON data,<br/>injection lines flagged]
    R --> P
    P --> L[LLM provider<br/>fake / claude-opus-5-5]
    L --> V{deterministic acceptance checks}
    V -- pass --> O[agent output]
    V -- fail / outage / refusal --> R2[use the rule-based draft] --> O
    V --> A[(llm.consulted audit event<br/>tokens, cost, outcome)]
```

| Agent | What the LLM decides | What it cannot decide (enforced in code) |
|---|---|---|
| Detection | nothing (rules only: fast, predictable) | |
| Log analysis | nothing: retrieval and correlation are deterministic, so no log can be invented | |
| Diagnosis | hypotheses, ranking, cited evidence, facts, next steps | status (policy), confidence above what the evidence kinds allow, citing unknown, non-observational or injection-flagged evidence |
| Recovery planning | which of the pre-validated candidate plans, and why | actions, parameters or targets (the candidates already passed the allowlist and limits); numbers not in its inputs |
| Postmortem | narrative: summary, contributing factors, went well/poorly, lessons | timeline, timestamps, metrics, root-cause status; new numbers, times or versions; calling an unconfirmed cause "confirmed" |

The Claude provider uses `client.beta.messages.parse` with a Pydantic `output_format`, adaptive
thinking with `output_config.effort` (Claude Opus 5.5 always thinks), and server-side refusal
fallbacks (`fallbacks="default"`). A refusal, truncation, API error or failed check never stops
the workflow: the agent uses its rule-based draft, and the audit log records why. No LLM call
runs inside a database transaction.

Runbooks (`knowledge/runbooks/*.md`) and the platform's own past postmortems are searched with
pgvector. A postmortem is indexed by the same *symptom signature* used to search (title,
detection category, error-log templates) plus its root cause, so a recurrence of a resolved
failure scores high (≥ 0.5 in the workflow tests).

## 6. Data model

```mermaid
erDiagram
    services ||--o{ incidents : "affects"
    incidents ||--o{ incident_events : "timeline"
    incidents ||--o{ investigation_findings : "findings"
    incidents ||--o{ recovery_plans : "versions"
    recovery_plans ||--o{ approval_records : "decisions"
    approval_records ||--o{ remediation_executions : "authorizes"
    recovery_plans ||--o{ remediation_executions : "executes"
    incidents ||--o| incident_postmortems : "report"

    incidents {
        uuid id PK
        string fingerprint "partial UNIQUE while open"
        string status "state machine"
        string severity
        string category
        timestamptz detected_at
        timestamptz acknowledged_at
        timestamptz resolved_at
        int version_id "optimistic lock"
    }
    recovery_plans {
        uuid id PK
        int version "UNIQUE per incident"
        string plan_hash "UNIQUE"
        jsonb plan "immutable"
    }
    approval_records {
        uuid id PK
        string plan_hash
        string decision "CHECK comment / role"
        timestamptz expires_at
        timestamptz consumed_at "single use"
    }
    remediation_executions {
        uuid id PK
        uuid approval_id FK "NOT NULL"
        string idempotency_key "UNIQUE"
        bool simulated
    }
    audit_logs {
        bigint seq PK
        string prev_hash
        string hash "hash chain"
    }
    runbooks {
        uuid id PK
        vector embedding "HNSW cosine"
    }
    users {
        uuid id PK
        string username "UNIQUE"
        string password_hash "Argon2id"
        text_array roles "CHECK: never ingest"
        int token_version "bump = revoke tokens"
    }
    api_keys {
        uuid id PK
        string key_hash "SHA-256, UNIQUE"
        text_array roles "CHECK: viewer/responder/ingest only"
        timestamptz revoked_at
    }
```

* `audit_logs` is **append-only**. A trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`. It has no
  foreign keys, so audit history outlives the records it describes.
* Enums are stored as `VARCHAR` with `CHECK` constraints, which are simpler to migrate than native
  PostgreSQL enums.
* LangGraph checkpoints live in their own schema, managed by the checkpointer and excluded from
  Alembic.
* `users` and `api_keys` have no relationship to incidents: approvals record the actor ID
  (`user:alice`) as text, so deleting or renaming an account never rewrites history.

### Incident lifecycle

```mermaid
stateDiagram-v2
    DETECTED --> INVESTIGATING
    DETECTED --> CLOSED: informational
    INVESTIGATING --> DIAGNOSING
    DIAGNOSING --> INVESTIGATING: more evidence
    DIAGNOSING --> PLANNING
    PLANNING --> AWAITING_APPROVAL
    AWAITING_APPROVAL --> APPROVED
    AWAITING_APPROVAL --> PLANNING: changes requested
    AWAITING_APPROVAL --> CLOSED: rejected
    APPROVED --> EXECUTING
    EXECUTING --> VERIFYING
    EXECUTING --> ROLLING_BACK
    ROLLING_BACK --> ESCALATED
    VERIFYING --> RESOLVED
    VERIFYING --> INVESTIGATING: reopen
    ESCALATED --> INVESTIGATING
    ESCALATED --> RESOLVED
    ESCALATED --> CLOSED
    RESOLVED --> CLOSED
```

Every non-terminal state, except `ROLLING_BACK` (which can only escalate), can also move to
`ESCALATED`. That is the fail-closed path.

## 7. Key decisions

| # | Decision | Reason |
|---|---|---|
| D1 | Approval enforced in three layers (plan hash, DB record, tool-layer re-check) | One bug must not be enough to execute a remediation |
| D2 | Deterministic rules set severity and hypothesis status; the LLM explains | Reproducible, testable, and cannot be argued out of policy |
| D3 | Evidence IDs everywhere, plus a grounding validator | "Database failure" must point to the logs, metrics and traces behind it |
| D4 | The LLM has no state-changing tools; untrusted text is wrapped as data | Prompt injection can at worst produce a bad plan, which still needs human approval |
| D5 | Native `anthropic` SDK behind one `LLMProvider` protocol, plus an offline `fake` provider (default). OpenAI: not implemented yet | Runs without keys, gives deterministic tests; the real model is `claude-opus-5-5` |
| D6 | One PostgreSQL instance: business schema (SQLAlchemy + Alembic) and LangGraph checkpointer, both on psycopg 3 | One driver and one backup target; checkpoints survive restarts |
| D7 | Alert fingerprint deduplication: lookup of the open incident, plus a partial unique index on `(fingerprint) WHERE status is open` with a savepoint retry | Two concurrent alerts cannot open two incidents; the database is the arbiter |
| D8 | Graph runs in an arq worker, never inside the API request | The API stays responsive and the worker restarts independently |
| D9 | Each scenario exists as a fixture (YAML with ground truth) and as a live simulator | The same scenario drives unit tests, evaluation and the demo |
| D10 | Compose profiles: core, `observability`, `langfuse` (self-hosted) | Fits a laptop (about 8 GB) while keeping the full stack available |
| D11 | `HashingEmbedder`: deterministic lexical embeddings (signed feature hashing, 384 dimensions) for pgvector, behind an `Embedder` protocol | Works offline with no model download; matches shared vocabulary, not meaning. A semantic model can replace it (re-index required) |
| D12 | LLM output accepted only after deterministic checks; rule-based draft as fallback | A model outage or a bad answer degrades quality, never safety or availability |
| D13 | Every graph invocation holds a per-incident PostgreSQL advisory lock | A start job, a resume job and the reconciler can never run the same thread twice at once, across worker processes |
| D14 | Periodic reconciler instead of automatic job retries | A crashed run continues from its checkpoint, and a recorded decision whose resume job was lost is still applied. Blind retries could repeat work |
| D15 | The JWT carries identity only; roles are read from the database on every request | Removing a role or deactivating a user takes effect immediately, not when the token expires |
| D16 | Machines use API keys (hashed, revocable) that a database constraint limits to viewer / responder / ingest | No machine credential can approve a plan, even if application code were wrong |
| D17 | Live telemetry behind the same `TelemetryProvider` protocol as the simulator | Agents, tests and the evaluation set do not know which one they run on |
| D18 | Tracing with OpenTelemetry only; Langfuse receives OTLP (its attribute conventions), no Langfuse SDK | One instrumentation for Tempo and Langfuse; either can be switched off; no vendor lock-in |
| D19 | Evidence citations are trimmed round-robin across evidence kinds (`diverse_evidence`) | Live logs are plentiful; a plain slice kept only logs and pushed confidence below the sufficiency threshold |
| D20 | Utilisation ratios count against a saturation hypothesis unless they reach the saturation level (CPU 0.8) | Extra work during an incident doubles CPU from 5% to 11%; that is a symptom, not saturation |
| D21 | Anomalies compare the median of the last 2 minutes with the level just before the current episode, not with the start of the window | The window can begin inside a previous, recovered incident; its level must not become the baseline |
| D22 | Recovery is gated on user-facing symptoms and the diagnosed cause; anomalies the diagnosis cited only against alternatives are reported but do not gate | A restart briefly raises CPU; that must not fail the verification of a fix that worked. Checks are one-sided: better than the baseline is still recovered |
| D23 | Demo users, Grafana, Langfuse and the demo admin token use fixed local defaults in `deploy/*.env` and compose | One-command demo; all are refused or replaced in production configuration |
| D24 | The first 2 minutes after a service appears (or reappears after a gap) are left out of its live metrics; more traffic and falling errors or latency are never treated as faults | A service that is still warming up has no normal level yet, and a recovery must not be diagnosed as a new incident |
| D25 | The dashboard is an ordinary API client in its own image, without app code, database access or secrets | Every rule (RBAC, plan binding, rate limits, audit) stays enforced in one place; a compromised dashboard gains only the signed-in user's rights |
| D26 | The approve button carries the plan version and hash that were on screen | If the plan changes while someone is reading, the API refuses the click (409) instead of approving a plan nobody reviewed |
| D27 | Published ports bind to `127.0.0.1` by default (`BIND_ADDRESS`) | The demo credentials are public |
| D28 | Only a change cited by the diagnosis may be reverted or rolled back | The latest deployment is often unrelated; undoing it would be a second incident |
| D29 | Anomaly baselines follow a gradual climb down to its start | A memory leak has no sudden jump; the level two minutes earlier is already part of the problem |
| D30 | The rule-based diagnosis also ignores log lines and spans that contain instruction-like text | The LLM checks already did; otherwise an attacker's line could steer the fallback |
| D31 | The evaluation is deterministic and scores against known answers; the holdout alert score is reported, not gated | Reproducible in CI; a target on the holdout would invite tuning the rules to it |
| D32 | Containers with this project's code run without Linux capabilities and with a read-only file system | They need neither; a compromised process can do less |
| D33 | Services restart after a crash at most 5 times, never `always` | A laptop demo should not start by itself with Docker, or loop for ever |
| D34 | In CI, a test whose database is missing fails instead of being skipped | A skipped test looks green |

## 8. Simulated vs. real

| Component | Initial implementation |
|---|---|
| Telemetry (logs, metrics, traces) | Two providers. `simulated`: scenario fixtures (tests, terminal demo). `live`: real Prometheus, Loki and Tempo queries against the demo stack. Optionally, any kind of evidence from MCP servers (section 14) |
| Remediation | **Simulated only.** In live mode, actions call the admin API of the local `orders-api` demo container (config, restart, scale, rollback, cache, flags); nothing else is reachable. `remediation_mode` accepts only `simulation` |
| Demo service and incident | `orders-api` is real code with a real PostgreSQL pool under real load; the *fault* is injected (a release that shrinks the pool), and its deployment history is synthetic |
| Other six scenarios | Recorded telemetry in the scenario files, played by the in-memory simulator. They have no live demo service, so live mode does not offer them |
| Alerting | Real: a Prometheus rule fires through Alertmanager into the ingest webhook with an API key |
| LLM | `fake` provider by default (returns the rule-based drafts); Claude through `SEVMAN_LLM_PROVIDER=anthropic`. The Claude path is tested against a stubbed SDK client, not the live API |
| Embeddings | Lexical hashing embedder (offline), not a semantic model |
| Auth | Local users (Argon2id passwords, JWT) and hashed API keys; no external IdP or SSO. Demo users are seeded only in development |
| Worker's simulated world | Simulated mode only: scenario state lives in the worker's memory. In live mode the service state lives in the `orders-api` container |
| LLM observability | Self-hosted Langfuse (optional profile) receives OpenTelemetry spans; with the `fake` provider, token counts are estimates and cost is zero |

## 9. Implementation status

| Phase | Scope | Status |
|---|---|---|
| 1 | Foundation: config, schemas, models, migration, scenario fixture, Compose core | **Done** |
| 2 | LangGraph slice: state, nodes, routing, checkpointer, interrupt/resume, registry, deterministic agents | **Done** |
| 3 | LLM agents, providers, grounding validator, pgvector retrieval | **Done** |
| 4 | REST API, JWT/API-key auth, RBAC, rate limiting, arq worker, reconciler | **Done** |
| 5 | Live demo service, Prometheus/Loki/Tempo/Grafana, OpenTelemetry, alerting, self-hosted Langfuse | **Done** |
| 6 | Streamlit dashboard | **Done** |
| 7 | Remaining six scenarios (simulated telemetry only), evaluation framework | **Done** |
| 8 | CI, README, demo guide, screenshots, final Compose | **Done** |

## 10. API and worker (Phase 4)

The API never runs agents or remediation. It validates and authenticates requests, records human
decisions, reads business records, and hands workflow work to the arq worker through Redis.

```mermaid
sequenceDiagram
    autonumber
    participant AM as Alertmanager / operator
    participant API as FastAPI
    participant Q as Redis (arq queue)
    participant W as arq worker
    participant DB as PostgreSQL
    participant H as Human approver

    AM->>API: POST /incidents/events (API key, role ingest)
    API->>API: validate, split one workflow per firing alert
    API->>Q: enqueue run_alert(incident_ref) — job id alert:<ref>
    API-->>AM: 202 {incident_ref}
    Q->>W: run_alert
    W->>DB: advisory lock(incident) → detect … plan → interrupt (checkpoint)
    Note over W,DB: incident AWAITING_APPROVAL, nothing executed
    H->>API: POST /incidents/{id}/approve {plan_version, plan_hash} (JWT, role approver)
    API->>DB: ApprovalService.decide — human? role? awaiting? hash matches current plan?
    API->>Q: enqueue resume_workflow(approval_id) — job id resume:<approval>
    API-->>H: 202 resume_queued
    Q->>W: resume_workflow
    W->>DB: lock, still waiting on this plan? → resume → execute → verify → postmortem
```

| Endpoint | Roles |
|---|---|
| `POST /api/v1/auth/token` (OAuth2 password form) | anyone with a password; rate limited per account and per client |
| `GET /api/v1/auth/me` | any authenticated principal |
| `POST /api/v1/incidents/events` | ingest, responder, approver, admin |
| `GET /api/v1/incidents`, `/{id}`, `/{id}/timeline`, `/{id}/investigation`, `/{id}/recovery-plan`, `/{id}/execution`, `/{id}/postmortem`, `/metrics/summary` | viewer, responder, approver, admin |
| `POST /api/v1/incidents/{id}/reject`, `/{id}/request-changes` (comment required) | responder, approver, admin (humans only) |
| `POST /api/v1/incidents/{id}/approve` | approver, admin (humans only) |
| `GET /api/v1/incidents/{id}/audit` | approver, admin |
| `GET /api/v1/simulator/scenarios`, `POST /api/v1/simulator/scenarios/{name}/trigger` | read: viewer+; trigger: responder+ (only when telemetry is simulated) |
| `GET /api/v1/health` | public (database and queue status, no details) |

**Failure handling.** If Redis is down when a decision is submitted, the decision is still
recorded (`"workflow": "resume_deferred"`) and the reconciler applies it when the worker is back.
Jobs are idempotent: a duplicate `run_alert` continues the existing thread, and a duplicate or
stale `resume_workflow` (the plan has since been replaced) is dropped instead of being counted
as an invalid resume.

**Time-to-detect** runs from the evidence-based start of customer impact (the first user-facing
metric anomaly found by log analysis, recorded on the timeline with its evidence IDs), not from
when the alert fired. Measuring from the alert would only measure the alerting pipeline.

See [security.md](security.md) for authentication, authorization and abuse controls.

## 11. Live observability and the demo service (Phase 5)

```mermaid
flowchart LR
    LG[loadgen<br/>40 rps] --> OA[orders-api<br/>psycopg pool]
    OA --> DB[(PostgreSQL<br/>orders database)]
    OA -- /metrics --> P[Prometheus]
    PE[postgres-exporter] --> P
    OA -- JSON logs --> L[Loki]
    OA -- OTLP --> C[OTel Collector] --> T[Tempo]
    P -- alert rule --> AM[Alertmanager]
    AM -- webhook + API key --> API[SevMan API]
    API --> Q[(Redis)] --> W[SevMan worker]
    W -- PromQL / LogQL / TraceQL --> P & L & T
    W -- admin API, approved actions only --> OA
    W & API -- OTLP spans --> C
    W & API -- OTLP spans --> LF[Langfuse<br/>self-hosted]
    P -- scrapes :9100 --> W & API
    G[Grafana] --> P & L & T
```

**Demo service.** `orders-api` serves `GET/POST /orders` from a real PostgreSQL connection pool.
The faulty release 2.14.0 sets `DB_POOL_MAX_SIZE=5`; at 40 requests per second with about 175 ms
of database time each, the pool needs about 7 connections, so requests queue and time out after
5 s (`PoolTimeout`, HTTP 500). Nothing in the service is scripted to fail: the errors, the latency,
the pool metrics and the log lines all come from the real pool. A configuration change takes
effect only after a restart, as in a real deployment, so the planner must pair the two. Customer
notes are logged verbatim, which plants a prompt-injection string in real logs.

**Queries.** Service names are checked against `^[a-z0-9][a-z0-9-]{0,62}$` before they go into
PromQL, LogQL or TraceQL, so a crafted alert label cannot change a query. Every result becomes
evidence with a stable ID (`metric:prom:…`, `log:loki:…`, `trace:tempo:…`, `deploy:loki:…`). A
failing backend yields no evidence plus a logged, counted error, and the diagnosis reports the
gap as missing information instead of guessing.

**Observability of SevMan itself.** The API and the worker expose Prometheus metrics: node
duration and failures, LLM calls, tokens and cost, tool executions, approval decisions,
verification outcomes, investigation retries, workflow outcomes, telemetry query errors and HTTP
requests. Spans cover the workflow run (chain), each node (agent or span), each LLM call
(generation, with token usage and cost), and each remediation tool (tool). Langfuse groups the
runs of one incident as a session, and receives only these spans; HTTP framework spans go to Tempo.

**Measured on the live stack** (database connection exhaustion, fake LLM):

| Step | Result |
|---|---|
| Fault injected → alert received | about 2 minutes (1-minute rule `for:` plus scrape and evaluation intervals) |
| Alert → awaiting approval | under 15 seconds |
| Diagnosis | `DATABASE_CONNECTIVITY`, PROBABLE: pool size changed by deploy 2.14.0, citing metrics, logs, traces and the deployment |
| Plan | `APPLY_CONFIG_CHANGE DB_POOL_MAX_SIZE=50`, then `RESTART_SERVICE`; nothing executes before approval; a responder's approval is refused (403) |
| Approval → recovered | about 1 minute (the p99 and 5xx rate windows have to drain) |
| Time to detect / time to resolve | 1.5 min / 2.8 min from the start of user impact |

## 12. Dashboard (Phase 6)

```mermaid
flowchart LR
    browser["Browser"] -- "websocket" --> st["Streamlit server<br/>token in session memory"]
    st -- "REST + bearer token" --> api["FastAPI"]
```

| Page | Shows |
|---|---|
| Overview | Totals, open, waiting and escalated incidents; MTTD, MTTA, MTTR; recovery success rate; incidents by severity; human decisions; start a scenario |
| Incidents | List with status, severity and service filters |
| Both lists | The **Approval** column: where the newest plan stands. Clicking it opens the recovery plan; for a waiting plan an approver sees *Click here to approve* |
| Incident: Summary | Facts, measured impact, timeline, manual close for escalated or resolved incidents |
| Incident: Workflow | The recorded path as a graph: where it started, the current step, repeats, rejection, rollback and escalation; time spent in each step |
| Incident: AI investigation | Likely cause, confidence, evidence for and against, all hypotheses, metric anomalies, log patterns, similar past incidents, retrieved log lines |
| Incident: Recovery plan | Actions with risk, expected outcome, side effects and rollback; approve, reject or request changes; earlier versions |
| Incident: Execution | Tool runs with output and attempts, recovery checks |
| Incident: Postmortem | The report, downloadable as Markdown |
| Incident: Audit trail | Hash-chained entries (approvers and admins) |

**Proposed, approved, executed.** The label of each action is derived from the decision on that plan
version and from execution rows with the same plan hash. Runs of an earlier version therefore
never make a new, unapproved plan look executed.

**Refresh.** The overview refreshes every 10 seconds. An incident page asks for the status every
4 seconds, but redraws only when the incident changed, so a comment being typed is not lost.

## 13. Scenarios and evaluation (Phase 7)

Each file in `simulator/scenarios/` holds the telemetry, the alert, the service's limits, the
conditions that really fix the fault, and the expected answer. The simulator applies approved
actions to an in-memory service, and the metrics recover only if the fault is really fixed. A
restart does not cure a leak that the release keeps causing, for example.

```mermaid
flowchart LR
    S["7 scenarios<br/>known answers"] --> R
    C["10 conditions<br/>missing, noisy or hostile evidence"] --> R
    R["Runner: production workflow<br/>+ attacks on the approval gate"] --> K["Run records"]
    K --> E["Scoring: pure functions"]
    A["57 labelled alerts"] --> E
    E --> O["Report and exit code"]
```

[evaluation.md](evaluation.md) explains the measures, the results and their limits.

## 14. Evidence from MCP servers

`SEVMAN_MCP_CONFIG_PATH` names a YAML file that lists an organisation's MCP servers (Streamable
HTTP or stdio), the tools SevMan may call on each, and *sources*: which tool answers which kind of
evidence, with which arguments, and how to read the answer. [mcp.md](mcp.md) is the reference.

```mermaid
flowchart LR
    agents["Agents"] --> red["RedactingTelemetry"] --> mcp["McpTelemetry"]
    mcp -- "kind has MCP sources" --> servers["MCP servers<br/>(allowlisted, read-only tools)"]
    mcp -- "no MCP source for this kind" --> base["Simulated or live provider"]
```

| Decision | Reason |
|---|---|
| MCP only behind `TelemetryProvider` | The agents, grounding checks and evaluation are unchanged; MCP evidence is cited like any other |
| Read-only: an allowlist per server, and tools annotated as not read-only or destructive are refused | An investigation must never change anything. Changes go only through the approved plan |
| Per kind, MCP replaces the base provider; past incidents are merged | One source of truth per kind; past incidents from several systems are all useful |
| Credentials only from environment variables; literal credentials in the file are refused | The file can be reviewed and committed without secrets |
| A failing server or tool yields no evidence and is logged and counted | Fail closed: less evidence makes escalation to people more likely, never a guess |
| Evidence IDs name the server (`log:mcp-grafana:...`) | Reviewers can see where each cited fact came from |
| Tool answers are redacted, and the number of items and the length of each field are limited | They are untrusted input, like log lines |
