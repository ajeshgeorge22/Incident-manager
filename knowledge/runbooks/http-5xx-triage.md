---
slug: http-5xx-triage
title: HTTP 5xx error spike triage
category: HTTP_5XX
service: null
tags: [5xx, errors, triage, deployment, dependency]
---
## First five minutes
1. Confirm scope: which endpoints, which instances, since when. Compare with the deploy timeline.
2. Group error logs by exception type. One dominant exception usually points at one cause.
3. Follow failing traces to the first failing span: is the failure local or in a dependency?
4. Check saturation signals: CPU, memory, connection pools, thread pools, queue depth.

## Common causes
- Bad release or configuration change: roll back or revert the change.
- Dependency failure (database, cache, downstream API): check dependency health and pools.
- Resource exhaustion: scale out or restart unhealthy instances as a stopgap.

## Remediation guidance
- Prefer the narrowest change that removes the cause. Rollbacks are safe but broad.
- A restart alone rarely fixes a configuration problem; it only resets symptoms.
