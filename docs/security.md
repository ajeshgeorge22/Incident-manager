# SevMan Security

This document covers the controls that exist and are tested today (Phases 1–4), and lists what
is not implemented. The approval boundary is described in
[architecture.md §4](architecture.md#4-approval-security-boundary).

## What we protect, and from whom

| Asset | Threat |
|---|---|
| Remediation actions | Running without a valid human approval: by an LLM, a machine credential, a replayed request, or a changed plan |
| Approval decisions | Forgery, replay, approving a different plan than the one reviewed |
| Incident data and audit trail | Unauthorized reading; tampering with history |
| Agent reasoning | Prompt injection through logs, traces, runbooks or alert text |
| Accounts | Password guessing, stolen or stale tokens, leaked API keys |

## Authentication

**Humans: password login, then a JWT.**

* Passwords are hashed with **Argon2id**, at least 12 characters. An unknown username still runs a full hash verification, so response timing does not reveal which accounts exist.
* `POST /api/v1/auth/token` (OAuth2 password form) returns an **HS256 JWT** with `iss`, `aud`, `exp`, `nbf`, `iat`, `jti` and a per-user `ver`. The default lifetime is 60 minutes.
* Verification pins the algorithm (`alg: none` and algorithm swaps are rejected) and requires every claim. All time checks use one injected clock.
* **The token carries identity only.** On every request the user is reloaded from the database:
  * an inactive user is rejected;
  * a changed `token_version` invalidates the token (bumped on password change or deactivation);
  * roles come from the database, so removing a role takes effect immediately.
* Login is rate limited per account and per client IP. That limiter **fails closed**: if Redis is down, logins are refused rather than left unlimited.
* Wrong passwords and unknown users get the same response, and both are recorded in the audit log (`auth.login_failed`).

**Machines: API keys.**

* Keys are `snt_` followed by 256 bits of randomness. Only a SHA-256 hash is stored, and the plaintext is shown once at creation.
* Keys can expire and can be revoked. `last_used_at` is updated at most every 5 minutes.
* A **database constraint** restricts API keys to `viewer`, `responder` and `ingest`. No machine credential can hold `approver` or `admin`, even through direct SQL. Users can never hold `ingest`.

Manage accounts with the CLI. Passwords come from a prompt or stdin, never from arguments:

```bash
docker compose exec api python -m app.cli users add carol --role approver
docker compose exec api python -m app.cli users deactivate carol     # revokes her tokens
docker compose exec api python -m app.cli apikeys create alertmanager --role ingest
docker compose exec api python -m app.cli apikeys revoke alertmanager
```

## Authorization

| Capability | viewer | responder | approver | admin | ingest (API key) |
|---|:-:|:-:|:-:|:-:|:-:|
| Read incidents, evidence, plans, executions, postmortems | ✓ | ✓ | ✓ | ✓ | |
| Post alert events | | ✓ | ✓ | ✓ | ✓ |
| Trigger a simulated scenario | | ✓ | ✓ | ✓ | |
| Reject a plan / request changes (comment required) | | ✓ | ✓ | ✓ | |
| **Approve a recovery plan** | | | ✓ | ✓ | |
| Read the audit trail | | | ✓ | ✓ | |

Approval is then checked again, independently of the HTTP layer:

1. **`ApprovalService`** accepts a decision only if all of these hold:
   * the principal is a human user;
   * the role permits the decision;
   * the incident is waiting for approval;
   * the submitted `plan_version` and `plan_hash` equal the current plan, and the stored plan still hashes to that value;
   * no decision exists yet for that plan version.
2. **Database constraints:**
   * one approval per plan;
   * an approval needs the approver or admin role;
   * rejections need a comment;
   * an execution row cannot exist without an approval.
3. **`ApprovalVerifier`** re-checks everything from the database before execution and consumes the approval exactly once. The remediation registry re-checks the grant before every single action.

The workflow is resumed with nothing but the ID of the recorded decision. The graph reloads and
re-validates it. A forged, stale or repeated resume does nothing, and repeated invalid resumes
escalate the incident to a human.

## Untrusted input

* **Alert payloads:**
  * validated against strict schemas: label and annotation sizes are bounded, at most 100 alerts per webhook, and service names follow a fixed pattern;
  * an Alertmanager webhook is split into one workflow per firing alert;
  * resolved alerts are ignored: recovery is verified from telemetry, never taken from an alert.
* **Request bodies** are capped (`SEVMAN_MAX_REQUEST_BYTES`, 512 KiB by default). The cap applies to declared lengths and to chunked uploads.
* **Validation errors** report field locations and messages, but never echo the submitted values, which could contain a password or token.
* **Logs, traces, runbooks and past postmortems are data, never instructions:**
  * secrets are redacted on ingestion;
  * text is passed to the LLM inside an escaped `<evidence>` block;
  * lines that look like instructions are flagged and can never be cited as evidence, by the LLM or by the rule-based diagnosis;
  * the LLM has no tools that change anything, and its output must pass deterministic grounding checks before use.

* **Telemetry queries:** service names are checked against `^[a-z0-9][a-z0-9-]{0,62}$` before they are placed in PromQL, LogQL or TraceQL, so an alert label cannot alter a query. Query results are size-bounded, parsed defensively, and redacted before they become evidence.
* **MCP servers** ([mcp.md](mcp.md)), when configured, are used only to read evidence:
  * SevMan calls only the tools allowlisted per server, and refuses any the server annotates as not read-only or as destructive;
  * credentials come only from environment variables; a literal value in a credential-like header or variable is refused when the file is loaded;
  * arguments are filled from fixed placeholders with checked service names and a sanitised search text, and answers are bounded, parsed defensively and redacted like other telemetry;
  * a failing or slow server yields no evidence (each server call has a time limit) and is logged and counted.

## Live demo stack (Phase 5)

* **Demo service control plane.** `orders-api` changes state only through `/admin/*` endpoints that need a bearer token, compared in constant time. With no token configured they return 503, and the service refuses tokens shorter than 24 characters. Configuration keys and values are allowlisted and bounded in the service itself, on top of the registry's checks. The worker holds the token; the API process never calls the control plane for remediation.
* **Remediation path.** The demo backend is just another remediation backend behind the allowlisted tool registry, so every call still passes the approval grant check and the per-action re-validation. 4xx answers become a final failure, while transport errors and 5xx answers are retried within the bounded attempts.
* **Alertmanager credential.** The `migrate` service provisions an `ingest`-only API key and writes it to a shared volume (`/secrets/alertmanager.key`, owned by the non-root app user). Alertmanager reads it through `credentials_file`. On every start the command keeps a valid key or revokes and replaces it, so the key is never baked into an image or committed.
* **Self-metrics** (`:9100`) are published only on the compose network, not on the host.
* **Trace content.** Spans carry metadata, token counts and cost. Prompt and completion text is exported only with `SEVMAN_OTEL_CAPTURE_CONTENT=true`; it is already redacted, but it can contain log excerpts. The local Langfuse profile turns it on for the demo.
* **Fixed local credentials.** `deploy/live.env`, `deploy/langfuse.env` and the compose defaults hold fixed passwords and keys (Grafana, Langfuse, MinIO, ClickHouse, the demo admin token, the demo users) for a laptop demo. None of them is valid in production configuration, and all ports are published on `127.0.0.1` unless `BIND_ADDRESS` is changed.

## Containers and CI (Phase 8)

* Containers with this project's code run as a normal user, with all Linux capabilities dropped,
  `no-new-privileges`, and a read-only file system (only `/tmp` and mounted volumes are writable).
* The CI workflow has read-only permissions, uses no repository secrets, and pins every action to a
  commit hash.

## Dashboard (Phase 6)

* **No privileges of its own.** The dashboard container has no database access, secrets or application code. It calls the REST API with the signed-in user's token, so the API enforces every permission. Hiding a button is a convenience, not the control.
* **Token handling.** The token stays in Streamlit's server-side session memory. It is never placed in a URL, cookie or page, so a reload signs the user out.
* **Plan binding.** A decision sends the plan version and hash that were displayed. Approving also needs an explicit "I have reviewed" tick. The API refuses the decision if the plan has changed.
* **Untrusted text.** Text from logs, alerts and the LLM is escaped or shown in tables. Links, images and raw HTML in the rendered postmortem are disabled, so a log line cannot make an approver's browser call an outside address. The downloaded Markdown file is the original report, without this protection.

## Abuse controls

| Control | Default | On Redis failure |
|---|---|---|
| Requests per principal | 240 / minute | allowed, with a warning in the log |
| Alert ingestion per principal | 600 / minute | allowed (losing alerts would be worse) |
| Logins per account + client IP | 10 / minute, and 50 / minute per IP | **refused** (503) |

Limits use fixed one-minute windows in Redis, shared across API replicas. A 429 response
includes `Retry-After`.

## Responses and transport

* **Error responses** use one shape: `{"error": {"code", "message", "request_id"}}`. An unexpected error returns a generic 500 with the request ID, and the details go to the log only.
* **Response headers:** every response carries `X-Request-ID`, which is accepted from the client only if it matches a strict pattern. API responses also set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` and a restrictive `Content-Security-Policy`.
* **CORS** is off unless `SEVMAN_CORS_ORIGINS` is set.
* **Interactive docs** (`/docs`, `/openapi.json`) are disabled when `SEVMAN_ENV=production`.

## Secrets and configuration

* All secrets come from environment variables (`.env` locally, never committed) and are typed as `SecretStr`, so they never appear in logs or reprs.
* Empty values count as unset. Docker Compose passes missing variables as empty strings, so `SEVMAN_ANTHROPIC_API_KEY=""` cannot satisfy the "key required" check.
* **Production startup refuses:**
  * the development JWT secret, or any secret shorter than 32 characters;
  * a dev seed password;
  * the in-memory rate limiter.
* Demo users (`SEVMAN_DEV_SEED_PASSWORD`) are created only when `SEVMAN_ENV=development`.

## Audit

Every decision, login, account change, agent step, LLM call and tool execution is appended to
`audit_logs`:

* each row is **hash-chained** to the previous one;
* a database trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`;
* `AuditRepository.verify_chain()` detects any altered, removed or reordered row.

## Not implemented (known gaps)

* **TLS.** The API speaks plain HTTP. Put it behind a TLS-terminating reverse proxy, and run uvicorn with `--proxy-headers` so rate limits see real client IPs.
* **Accounts:** no SSO, OIDC or MFA; no refresh tokens (log in again after expiry); no account lockout beyond rate limiting; no admin HTTP API for users or keys (CLI only).
* **JWT signing** uses one shared HS256 secret. Moving to asymmetric keys (RS256 or EdDSA) with rotation is future work.
* **Dashboard logins share one client IP.** The API sees the dashboard container, so its 50 logins per minute per IP limit covers all dashboard users together. The limit per account still applies.
* **Real infrastructure.** Remediation is simulated, so least-privilege infrastructure credentials are not exercised yet.
* **Observability backends.** Prometheus, Loki and Tempo accept unauthenticated queries on the compose network (as in their default setup), and their ports are published on localhost for the demo. Real deployments need authentication in front of them.
