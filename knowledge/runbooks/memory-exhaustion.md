---
slug: memory-exhaustion
title: Memory exhaustion and OOM kills
category: HIGH_MEMORY
service: null
tags: [memory, oom, leak, restart]
---
## Diagnosis
- Steadily rising resident memory followed by OOM kills and restarts indicates a leak.
- A step change in memory right after a release points at that release.

## Remediation
- Rolling restart as a stopgap; it resets memory but the leak returns.
- Roll back the release if it introduced the growth.
