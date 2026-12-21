"""Configuration of the MCP servers SevMan reads evidence from.

An organisation usually runs one MCP server per tool (Prometheus, Loki, Grafana, Tempo,
ServiceNow, ...). This file says how to reach each one, which of its tools SevMan may call, and
how each tool's answer becomes evidence. See ``docs/mcp.md`` and ``deploy/mcp/example.yaml``.

Rules enforced here, at load time:

* Secrets never live in the file. Header and environment values that carry credentials must be a
  ``${VARIABLE}`` reference, resolved from the process environment.
* Each server lists the tools SevMan may call (an allowlist). A source may only use a listed tool.
  MCP is used for reading evidence only; nothing reached over MCP can change a system.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

_ENV_REF = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)\}")
_SECRET_NAME = re.compile(r"(?i)authorization|cookie|token|secret|password|api[-_]?key|^key$")
_NAME = r"^[a-z][a-z0-9_-]{0,39}$"
_FIELD_PATH = r"^[A-Za-z0-9_.\-@$]{1,200}$"

#: Placeholders a source may use in its arguments, e.g. ``"{{service}}"``.
PLACEHOLDERS = frozenset(
    {
        "service",  # one service name (validated)
        "services_regex",  # a|b|c, for regex label matchers
        "start",  # RFC 3339, UTC
        "end",
        "start_unix",  # seconds
        "end_unix",
        "start_ms",
        "end_ms",
        "start_ns",
        "end_ns",
        "step_seconds",
        "limit",
        "query",  # free text for incident search, reduced to safe characters
    }
)
_PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")

EvidenceKindName = Literal["metrics", "logs", "traces", "changes", "incidents"]
ResultFormat = Literal["prometheus", "loki", "records"]


class McpConfigError(ValueError):
    """The MCP configuration is invalid. SevMan refuses to start with it."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServerConfig(_Strict):
    """One MCP server. Exactly one of ``url`` (Streamable HTTP) or ``command`` (stdio)."""

    url: str | None = Field(default=None, pattern=r"^https?://")
    command: list[str] | None = Field(default=None, min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    env: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=20.0, gt=0, le=300)
    #: The tools SevMan may call on this server. Anything else is refused.
    tools: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _one_transport(self) -> ServerConfig:
        if (self.url is None) == (self.command is None):
            raise ValueError("set exactly one of url (HTTP) or command (stdio)")
        if self.command is None and self.env:
            raise ValueError("env applies to stdio servers (command) only")
        if self.url is None and self.headers:
            raise ValueError("headers apply to HTTP servers (url) only")
        for where, values in (("headers", self.headers), ("env", self.env)):
            for key, value in values.items():
                if _SECRET_NAME.search(key) and not _ENV_REF.search(value):
                    raise ValueError(
                        f"{where}.{key} looks like a credential: write it as ${{VARIABLE}} and "
                        "set the variable in the environment, never in this file"
                    )
        return self


class RecordsResult(_Strict):
    """A JSON answer holding a list of records, and where each evidence field is in a record.

    ``items`` is a dotted path to the list (empty: the answer is the list). Field values are
    dotted paths inside one record, e.g. ``labels.service`` or ``cmdb_ci.display_value``.
    """

    format: Literal["records"] = "records"
    items: str = Field(default="", pattern=r"^[A-Za-z0-9_.\-@$]{0,200}$")
    fields: dict[str, str]

    @model_validator(mode="after")
    def _paths(self) -> RecordsResult:
        for name, path in self.fields.items():
            if not re.fullmatch(_FIELD_PATH, path):
                raise ValueError(f"fields.{name}: {path!r} is not a dotted path")
        return self


class Source(_Strict):
    """One tool call that yields evidence of one kind."""

    server: str
    tool: str = Field(min_length=1, max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: ResultFormat | RecordsResult
    #: Metrics only: the name the agents know the series by (e.g. ``http_5xx_ratio``) and its unit.
    name: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_]{0,99}$")
    unit: str = Field(default="", max_length=32)

    @model_validator(mode="after")
    def _placeholders(self) -> Source:
        unknown = set(_PLACEHOLDER.findall(str(self.arguments))) - PLACEHOLDERS
        if unknown:
            raise ValueError(f"unknown placeholders {sorted(unknown)}; use {sorted(PLACEHOLDERS)}")
        return self


_REQUIRED_FIELDS: dict[str, set[str]] = {
    "logs": {"timestamp", "message"},
    "traces": {"trace_id", "span_id", "operation", "start_time"},
    "changes": {"deployed_at", "version"},
    "incidents": {"incident_ref", "title"},
}
_FORMATS: dict[str, set[str]] = {
    "metrics": {"prometheus"},
    "logs": {"loki", "records"},
    "traces": {"records"},
    "changes": {"records"},
    "incidents": {"records"},
}


class McpConfig(_Strict):
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    sources: dict[EvidenceKindName, list[Source]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _consistent(self) -> McpConfig:
        for name in self.servers:
            if not re.fullmatch(_NAME, name):
                raise ValueError(f"server name {name!r}: lowercase letters, digits, - and _")
        for kind, sources in self.sources.items():
            for i, s in enumerate(sources):
                where = f"sources.{kind}[{i}]"
                server = self.servers.get(s.server)
                if server is None:
                    raise ValueError(f"{where}: unknown server {s.server!r}")
                if s.tool not in server.tools:
                    raise ValueError(
                        f"{where}: tool {s.tool!r} is not in the allowlist of {s.server!r}"
                    )
                fmt = s.result if isinstance(s.result, str) else s.result.format
                if fmt not in _FORMATS[kind]:
                    raise ValueError(f"{where}: result {fmt!r} cannot give {kind}")
                if kind == "metrics" and s.name is None:
                    raise ValueError(f"{where}: a metric source needs a name")
                if isinstance(s.result, RecordsResult):
                    missing = _REQUIRED_FIELDS[kind] - set(s.result.fields)
                    if missing:
                        raise ValueError(f"{where}: fields {sorted(missing)} are required")
        return self


def _resolve(value: str, environ: dict[str, str]) -> str:
    def lookup(match: re.Match[str]) -> str:
        name = match[1]
        if name not in environ:
            raise McpConfigError(f"environment variable {name} is not set")
        return environ[name]

    return _ENV_REF.sub(lookup, value)


def load_mcp_config(path: Path, environ: dict[str, str] | None = None) -> McpConfig:
    """Read and validate the file, then fill in ``${VARIABLE}`` references from the environment."""
    env = dict(os.environ if environ is None else environ)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        config = McpConfig.model_validate(raw)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise McpConfigError(f"{path}: {exc}") from exc
    servers = {
        name: server.model_copy(
            update={
                "url": _resolve(server.url, env) if server.url else None,
                "headers": {k: _resolve(v, env) for k, v in server.headers.items()},
                "env": {k: _resolve(v, env) for k, v in server.env.items()},
                "command": [_resolve(c, env) for c in server.command] if server.command else None,
            }
        )
        for name, server in config.servers.items()
    }
    return config.model_copy(update={"servers": servers})


def render_arguments(arguments: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    """Fill ``{{placeholder}}`` values. A value that is only a placeholder keeps its type."""

    def fill(item: Any) -> Any:
        if isinstance(item, dict):
            return {k: fill(v) for k, v in item.items()}
        if isinstance(item, list):
            return [fill(v) for v in item]
        if not isinstance(item, str):
            return item
        whole = _PLACEHOLDER.fullmatch(item.strip())
        if whole:
            return values[whole[1]]
        return _PLACEHOLDER.sub(lambda m: str(values[m[1]]), item)

    return {k: fill(v) for k, v in arguments.items()}
