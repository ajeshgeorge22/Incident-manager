---
slug: failed-deployment-rollback
title: Rolling back a failed deployment
category: DEPLOYMENT_FAILURE
service: null
tags: [deployment, release, rollback, regression]
---
## When to roll back
- Errors or latency regress within minutes of a release and correlate with the new version.
- The regression cannot be fixed by a small, allowlisted configuration change.

## Procedure
1. Identify the last known-good version from the deployment history.
2. Roll back to that version through the deployment system (never by hand on hosts).
3. Watch error ratio and latency for 10 minutes.

## Caveats
- A rollback reverts every change in the release, including unrelated fixes.
- Database migrations in the release may not be reversible; check before rolling back.
