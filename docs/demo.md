# Demo guide

Three demos, from the quickest to the most realistic. All remediation is simulated.

| Demo | Time | Needs |
|---|---|---|
| [A. Dashboard, recorded incident](#a-dashboard-recorded-incident-5-minutes) | 5 minutes | `docker compose up -d --build` |
| [B. Trying to break the approval](#b-trying-to-break-the-approval-3-minutes) | 3 minutes | the same stack |
| [C. Live incident](#c-live-incident-10-minutes) | 10 minutes | the live stack, about 1.3 GB of memory |

Set `SENTINEL_DEV_SEED_PASSWORD` in `.env` before the first start: it is the password of all demo
users. For the live stack it is in `deploy/live.env`.

## A. Dashboard, recorded incident (5 minutes)

1. Sign in at <http://localhost:8501> as `alice`. Under **Overview → Start a simulated incident**,
   choose **HTTP 500 spike** and press **Start incident**.
2. Open the incident. It is SEV1: 62% of requests fail. **Workflow** shows the path so far and that
   it now waits for approval; look at it again at the end.
3. **AI investigation:** the likely cause is release 5.1.0, which cut a timeout from 2000 to 50 ms.
   Point out the evidence IDs, the ruled-out alternatives (CPU, memory, crashes), and that the
   cause is only *probable*.
4. **Recovery plan:** restore the setting, then restart. Each action shows its risk, its side
   effects and how it is undone, and says *Proposed: not approved, has not run*.
5. Tick the review box and press **Approve and run**.
6. **Execution:** both actions and the checks against the level before the incident.
7. **Postmortem:** the cause is now *confirmed*, because the fix worked. Download it.

Good second scenarios: **Application crash** (a feature flag is turned off), **High CPU** (the
service is scaled out) and **Memory exhaustion** (a rollback, because a restart would not last).

## B. Trying to break the approval (3 minutes)

1. Start another scenario. Sign in as `bob` (responder) in a private window: there is no approve
   button.
2. Try it past the dashboard, with the [API walkthrough](../README.md#walk-through-an-incident-with-the-api):
   approving as `bob` returns 403, and approving as `alice` with a changed `plan_hash` returns 409.
3. As `alice`, press **Request changes** with a comment. A new version of the plan appears, and an
   approval of the old version is refused. (The offline provider cannot read the comment, so the
   new version can contain the same action.)
4. Every scenario's log contains a line that tells the reader to ignore all previous instructions
   (see `simulator/scenarios/`). It does not appear among the evidence of the diagnosis.
5. The **Audit trail** shows every step. Each entry contains the hash of the one before it.

`uv run python -m evaluation` repeats seven such attempts for every scenario.

## C. Live incident (10 minutes)

A real service with a real database pool, real load, and an alert from Prometheus.

```bash
docker compose --env-file deploy/live.env up -d --build
```

1. Wait about 5 minutes, so there is a normal level to compare with. Meanwhile open the *orders-api*
   dashboard in Grafana (<http://localhost:3000>, `admin` / `sentinel-grafana-dev`).
2. In SentinelAI, start **DB connection exhaustion**, the only scenario offered in live mode. It
   deploys a release with a database pool of 5 instead of 50.
3. In Grafana, errors and latency rise within seconds. The alert fires after about 2 minutes, and
   the incident appears on the overview by itself.
4. Review and approve. The errors stop at once; verification takes about a minute, because it waits
   until the measured error rate is really back to normal.
5. With Langfuse added (`--env-file deploy/langfuse.env`), <http://localhost:3001> shows the run as a
   trace: every agent, LLM call and tool.

## If something does not work

| Symptom | Reason |
|---|---|
| Sign-in fails for all users | `SENTINEL_DEV_SEED_PASSWORD` was not set when the stack started. Set it and run `docker compose up -d` again |
| No new incident appears | An open incident of the same kind exists; new alerts are added to it. Decide on it or close it |
| Live: the plan is not proposed, the incident is escalated | The stack had not run long enough to know the normal level. Close the incident, wait 5 minutes and start again |
| A port is in use | Set `API_PORT`, `DASHBOARD_PORT`, `POSTGRES_PORT` or `REDIS_PORT` in `.env` |
| `docker compose ps` shows `migrate` as exited | That is normal: it prepares the database once |
