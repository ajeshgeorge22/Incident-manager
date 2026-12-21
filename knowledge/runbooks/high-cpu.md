---
slug: high-cpu
title: High CPU utilisation
category: HIGH_CPU
service: null
tags: [cpu, saturation, scaling, throttling]
---
## Diagnosis
- CPU above 85% on most instances with latency rising together points at CPU saturation.
- Check whether traffic grew (scale out) or work per request grew (recent release, hot loop).

## Remediation
- Scale out within the service's replica limits.
- If a release caused it, roll back.

## Verification
- CPU below 70% per instance and latency back to baseline for 5 minutes.
