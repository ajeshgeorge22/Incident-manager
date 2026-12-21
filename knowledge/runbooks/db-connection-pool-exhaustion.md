---
slug: db-connection-pool-exhaustion
title: Application database connection pool exhaustion
category: DATABASE_CONNECTIVITY
service: null
tags: [database, connection pool, timeout, 5xx, latency]
---
## Symptoms
- Requests fail with PoolTimeout / "timed out waiting for a database connection"; HTTP 5xx rises.
- p99 latency approaches the pool timeout; pool wait time spikes.
- Pool in-use equals pool max size while the database server itself has spare connections.

## Diagnosis
1. Compare `db_pool_connections_in_use` with `db_pool_max_size`. Saturation at max means the pool,
   not the database, is the bottleneck.
2. Check the database server: active connections well below `max_connections` and no lock waits
   rule out a database outage.
3. Check recent deployments and config changes to pool size or timeout (`DB_POOL_MAX_SIZE`,
   `DB_POOL_TIMEOUT_SECONDS`).
4. Look for slow queries or leaked connections (in-use stays high while traffic is low).

## Remediation
- If a release reduced the pool size: restore the previous value, then perform a rolling restart
  so instances pick it up. Alternatively roll back the release.
- If connections leak: rolling restart buys time; fix the leak in code.
- Do not raise the pool size above what the database `max_connections` allows across all replicas.

## Verification
- Pool wait p99 back to baseline, HTTP 5xx ratio below 1% for 5 minutes, latency p99 at baseline.
