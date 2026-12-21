---
slug: api-latency-cache
title: Increased API latency from an unhealthy cache
category: API_LATENCY
service: null
tags: [latency, p99, cache, hit ratio, redis]
---
## Symptoms
- p99 latency rises while the error rate stays low; the cache hit ratio falls sharply.
- Logs report cache entries that cannot be decoded; requests fall through to the slower source.

## Diagnosis
1. Compare the cache hit ratio with latency. If they changed together, the cache is the cause.
2. Rule out CPU saturation and a slow database before blaming the cache.
3. Check whether a release changed the format of cached values.

## Remediation
- Clear the affected cache so it refills with valid entries. Expect more load on the source for a
  few minutes.
- If a release writes entries the other instances cannot read, roll it back first.

## Verification
- Hit ratio and p99 latency back at baseline for 5 minutes.
