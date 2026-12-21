---
slug: application-crash-loop
title: Application crash loop after a change
category: APPLICATION_FAILURE
service: null
tags: [crash, restart, unhandled exception, feature flag]
---
## Symptoms
- Instances restart repeatedly, fewer replicas are ready, and a traceback precedes each exit.

## Diagnosis
1. Find the exception in the last lines before the exit. Exit code 137 or OOMKilled means memory:
   use the memory runbook instead.
2. Look for a feature flag, configuration or release change shortly before the first crash, and
   check that the failing code path belongs to it.

## Remediation
- If a feature flag enabled the failing code: turn the flag off.
- If a release introduced it: roll back.
- A restart alone does not help while the cause is still active.

## Verification
- No restarts for 5 minutes, all replicas ready, HTTP 5xx ratio below 1%.
