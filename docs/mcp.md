# Reading evidence through your MCP servers

Many organisations put an MCP server in front of each tool: Grafana, Prometheus, Loki, a tracing
backend, ServiceNow, and so on. SevMan can be an MCP client of those servers. You describe them in
one YAML file, and SevMan's agents then get their evidence from them instead of querying the demo
stack directly.

* **Read-only.** SevMan calls MCP tools only to read evidence. Remediation still goes only through
  the approved plan and its executor. No MCP tool can change anything as a side effect of an
  investigation.
* **Allowlist.** SevMan calls only the tools you list for each server. It also refuses any tool
  that the server itself marks as not read-only or as destructive, even if you listed it.
* **Untrusted answers.** What a tool returns is evidence, like a log line. It is redacted, limited
  in size and never followed as an instruction.
* **Fail closed.** If a server is down, slow or refuses a call, that source returns no evidence and
  the failure is logged. The investigation goes on with what it has, and with less evidence the
  diagnosis is more likely to go to people.

## How it fits in

```mermaid
flowchart LR
    A["Agents<br/>log analysis, diagnosis,<br/>verification, postmortem"] --> R["Redaction"]
    R --> M["MCP telemetry"]
    M -- "kinds with MCP sources" --> S1["MCP server: Grafana"]
    M --> S2["MCP server: tracing"]
    M --> S3["MCP server: ServiceNow"]
    M -- "kinds without MCP sources" --> B["Built-in provider<br/>(simulated or live demo stack)"]
```

There are five kinds of evidence. Each kind that has at least one MCP source is read only from MCP.
A kind with no MCP source still comes from the built-in provider: the scenario fixtures in
simulated mode, or Prometheus, Loki and Tempo in live mode. Past incidents are the exception, as
they are merged from both.

| Kind | What the agents use it for | Answer format |
|---|---|---|
| `metrics` | Anomalies, the time an episode started, measured impact, recovery checks | `prometheus` |
| `logs` | Error patterns and the cited log lines | `loki` or `records` |
| `traces` | Failing spans and slow operations | `records` |
| `changes` | Releases and change requests: what changed and when | `records` |
| `incidents` | Similar past incidents and how they were resolved | `records` |

## Setting it up

1. Copy [deploy/mcp/example.yaml](../deploy/mcp/example.yaml), for example to
   `deploy/mcp/org.yaml`, and adapt it.
2. Put the credentials in `deploy/mcp/mcp.env`, one `NAME=value` per line. Git ignores
   `deploy/mcp/*.env`. In a real deployment, inject them from your secret store instead.
3. Check the file against your servers (see [Checking a configuration](#checking-a-configuration)).
4. Point SevMan at it: in `.env`, set `SEVMAN_MCP_CONFIG_PATH=deploy/mcp/org.yaml`, then
   `docker compose up -d`. Compose mounts `deploy/mcp/` read-only into the worker and loads
   `deploy/mcp/mcp.env` into it if the file exists.

Without `SEVMAN_MCP_CONFIG_PATH`, SevMan behaves exactly as before. With it set, an invalid file
stops the worker at start-up with a message that says what is wrong. It is never half-loaded.

## The configuration file

### Servers

```yaml
servers:
  grafana:
    url: https://mcp-grafana.internal.example.com/mcp   # Streamable HTTP
    headers:
      Authorization: "Bearer ${GRAFANA_MCP_TOKEN}"
    timeout_seconds: 20
    tools: [query_prometheus, query_loki_logs]

  runbooks:
    command: [npx, -y, "@example/runbook-mcp"]            # started by SevMan, stdio
    env: {RUNBOOK_API_KEY: "${RUNBOOK_API_KEY}"}
    tools: [search_runbooks]
```

| Field | Meaning |
|---|---|
| `url` | An HTTP or HTTPS address of a server that speaks Streamable HTTP. Give either this or `command` |
| `command` | A program and its arguments. SevMan starts it and talks to it over stdin and stdout |
| `headers` | HTTP headers sent with every request (HTTP servers only) |
| `env` | Extra environment variables for the program (stdio servers only) |
| `timeout_seconds` | The time allowed for each call, 20 by default and at most 300. A whole investigation step gets a few times this, per server |
| `tools` | Required. The only tools SevMan may call on this server |

**Credentials.** `${NAME}` is replaced with the environment variable `NAME` in `url`, `headers`,
`env` and `command`. A variable that isn't set stops the start-up. A header or variable whose name
suggests a credential (`Authorization`, `Cookie`, or one containing `token`, `secret`, `password`,
`api_key` or `key`) must use `${NAME}`: a literal value there is refused, so a credential can't end
up in the file by mistake.

### Sources

A source says which tool to call for a kind of evidence, with which arguments, and how to read its
answer. A kind can have several sources, for example one per metric, or logs from two systems.

```yaml
sources:
  metrics:
    - server: grafana
      tool: query_prometheus
      name: http_5xx_ratio
      unit: ratio
      arguments:
        datasourceUid: prometheus
        queryType: range
        expr: sum(rate(http_requests_total{service="{{service}}",code=~"5.."}[1m])) / ...
        startTime: "{{start}}"
        endTime: "{{end}}"
        stepSeconds: "{{step_seconds}}"
      result: prometheus
```

| Field | Meaning |
|---|---|
| `server` | A server defined above |
| `tool` | One of that server's `tools` |
| `arguments` | What to send. Values may contain placeholders (below) |
| `result` | How to read the answer: `prometheus`, `loki`, or a `records` mapping |
| `name`, `unit` | Metrics only. `name` is required and is what the rules see (see [Metric names](#metric-names)) |

### Placeholders

| Placeholder | Value |
|---|---|
| `{{service}}` | The affected service, for example `orders-api` |
| `{{services_regex}}` | The services under investigation (the affected one and its known dependencies), joined with `\|` for a regular expression |
| `{{start}}`, `{{end}}` | The investigation window, RFC 3339 in UTC |
| `{{start_unix}}`, `{{end_unix}}` | The same, in seconds since 1970 |
| `{{start_ms}}`, `{{end_ms}}`, `{{start_ns}}`, `{{end_ns}}` | The same, in milliseconds or nanoseconds |
| `{{step_seconds}}` | The resolution for range queries |
| `{{limit}}` | The most items SevMan will use |
| `{{query}}` | Incidents only: the words to search for, reduced to letters, digits, spaces and `_ . -` |

A value that is only a placeholder keeps its type: `"{{limit}}"` is sent as the number 500, not as
text. A placeholder inside a longer string is replaced as text. Unknown placeholders are refused
when the file is loaded. Service names come from SevMan's own records and must match
`^[a-z0-9][a-z0-9-]{0,62}$`, so they can't break out of a query.

### Answer formats

**`prometheus`** reads a Prometheus query answer: the whole API response
(`{"status": "success", "data": {"result": [...]}}`), its `data`, or just the `result` list. Range
answers (`values`) and instant answers (`value`) both work. Only the first series is used, because
SevMan reasons about a service, not about individual pods: write a query that aggregates to one
series (`sum`, `max`, `histogram_quantile(... sum by (le) ...)`).

**`loki`** reads a Loki query answer in the same way: streams with their labels and
`[nanoseconds, line]` values. The level is taken from the `level` label; without one a line counts
as `INFO`, so filter for problems in the LogQL itself (`|~ "(?i)warn|error|fatal"`).

**`records`** reads any list of objects, such as the answer of a ServiceNow or tracing tool.
`items` is the dotted path to the list (`result`, `data.spans`); leave it out if the answer is the
list itself. `fields` maps SevMan's field names to dotted paths in each item:

```yaml
result:
  format: records
  items: result
  fields: {deployed_at: start_date, version: u_version, service: cmdb_ci.display_value}
```

| Kind | Required fields | Optional fields |
|---|---|---|
| `logs` | `timestamp`, `message` | `level`, `service`, `trace_id` |
| `traces` | `trace_id`, `span_id`, `operation`, `start_time` | `parent_span_id`, `service`, `duration_ms`, `end_time`, `status`, `attributes` |
| `changes` | `deployed_at`, `version` | `previous_version`, `service`, `change_summary`, `deployed_by`, `config_changes` |
| `incidents` | `incident_ref`, `title` | `root_cause`, `resolution`, `category` |

Times may be RFC 3339 text or Unix time in seconds, milliseconds, microseconds or nanoseconds
(recognised by size). A time without a zone is read as UTC. `config_changes` is an object of
setting names to `[old, new]` pairs (`{"DB_POOL_MAX_SIZE": ["50", "5"]}`); other shapes are ignored.
It is what lets the diagnosis say *which* setting a release changed. A change whose `service` field names
a different service, or that falls outside the window, is ignored. Items without the required
fields, or with values that can't be read, are skipped.

### Metric names

The offline diagnosis rules recognise metrics by name. Use these names when your metric means the
same thing, and the rules work on your data as they do in the demo:

| Name | Meaning |
|---|---|
| `http_5xx_ratio` | Share of requests that failed with a 5xx, 0 to 1 |
| `http_requests_per_second` | Request rate |
| `http_request_duration_seconds_p99` | 99th percentile latency |
| `db_pool_max_size` | Configured database pool size |
| `db_pool_connections_in_use` | Connections in use (a drop here is not treated as a problem) |
| `db_pool_wait_seconds_p99` | 99th percentile wait for a connection |
| `cpu_utilisation` | CPU used, in cores |
| `postgres_active_connections` | Active database sessions |

Other names are still collected and shown as evidence. The rules also recognise names containing
`memory`, `heap`, `restarts`, `ready_replicas`, `upstream_timeout`, `upstream_error`, `cache_hit`
or `rollout_`.

Recovery checks after a fix use the same metric sources, over the last 3 minutes.

## Evidence identifiers

Everything read through MCP can be cited. Its identifier names the server it came from, so a
reviewer can tell MCP evidence from evidence read directly:

```
metric:mcp-grafana:orders-api:http_5xx_ratio
log:mcp-grafana:orders-api:<time>-<hash>
trace:mcp-tempo:<trace id>:<span id>
deploy:mcp-servicenow:orders-api:2.14.0@<time>
incident:mcp-servicenow:INC0012345
```

## Checking a configuration

Tool and argument names differ between MCP servers and between versions of one server. The names in
the example file are examples. Check yours before you rely on them:

```bash
docker compose exec worker python -m app.tools.mcp_check deploy/mcp/org.yaml --service orders-api
# or, from a checkout:  uv run python -m app.tools.mcp_check deploy/mcp/org.yaml --service orders-api
```

It connects to each server and lists its tools: which ones SevMan may call, which it refuses
because the server marks them as changing something, which allowlisted tools the server doesn't
offer, and each tool's argument names. Then it runs every source for the last 60 minutes
(`--minutes` to change), counts what came back and shows the first items. A real run against a
test server in front of the demo stack's Prometheus and Loki (long lines shortened):

```
== server observability (http://127.0.0.1:18765/mcp)
   loki_range                       may call                             args: end_ns, limit, logql, start_ns
   prometheus_range                 may call                             args: end, query, start, step

== evidence for orders-api, last 60 min
   metrics    4 item(s) from 4 source(s)
      {"evidence_id": "metric:mcp-observability:orders-api:http_5xx_ratio", "name": "http_5xx_ratio", ...
   logs       136 item(s) from 1 source(s)
      {"evidence_id": "log:mcp-observability:orders-api:1797886773791623681-d85a8f15", ...
   traces     not configured (the base provider supplies it)
   changes    not configured (the base provider supplies it)
   incidents  not configured (the base provider supplies it)

OK
```

The exit code is 0 when everything worked, 1 when a server can't be reached, a configured kind
returns nothing or a configured metric has no data, and 2 when the file itself is invalid. An empty
answer usually means a wrong argument name or query, or a service with no recent data.

When a server refuses the connection, the MCP client library doesn't pass the HTTP status on, so
the message reads `MCPError: Server returned an error response`. Check the URL, the credentials and
that the server is running.

## What has been tested

* The configuration rules, answer formats, time formats, fallbacks, the allowlist, refusing a
  destructive tool, and failing servers are covered by `tests/unit/test_mcp.py`. The tests use a
  test MCP server (`tests/fixtures/mcp_org_server.py`) over stdio and over HTTP with a bearer
  token, and check that the agents reach the right diagnosis from evidence read through it.
* Against the live demo stack: a small MCP server in front of the real Prometheus and Loki,
  reached over HTTP with a token. The agents read 4 metric series and 101 log lines through it,
  cited them, and named the release that shrank the pool.
* **Not tested:** the real Grafana, Tempo or ServiceNow MCP servers. The tool and argument names in
  `deploy/mcp/example.yaml` follow their documentation as far as is known here, but they have not
  been run. Run `mcp_check` before relying on them.
