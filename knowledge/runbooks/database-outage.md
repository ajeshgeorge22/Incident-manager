---
slug: database-outage
title: Database server unavailable
category: INFRASTRUCTURE_FAILURE
service: null
tags: [database, outage, connection refused, failover]
---
## Diagnosis
- "connection refused" or "could not connect to server" from every client at once.
- Database server metrics missing or showing restarts; replication alarms.

## Remediation
- Escalate to the database on-call. Application restarts do not help.
- Fail over to a replica only through the approved database procedure.
