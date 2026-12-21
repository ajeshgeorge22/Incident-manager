"""Structured JSON logging to stdout and to Grafana Loki's push API.

Each line is a JSON object ({"level", "logger", "message", "trace_id", ...}). Loki stream labels
are low-cardinality only: service, env, level and stream ("app" or "deploy"). The pusher batches
lines in a bounded queue and drops (and counts) lines when Loki is slow, so logging can never
block or exhaust the service it observes.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import time
from datetime import UTC, datetime
from typing import Any

import httpx

_QUEUE_MAX = 10_000
_BATCH_MAX = 500


class LokiLogger:
    def __init__(
        self,
        loki_url: str | None,
        *,
        service: str,
        env: str,
        flush_interval: float = 1.0,
    ) -> None:
        self._url = f"{loki_url.rstrip('/')}/loki/api/v1/push" if loki_url else None
        self._labels = {"service": service, "env": env}
        self._interval = flush_interval
        self._queue: asyncio.Queue[tuple[dict[str, str], int, str]] = asyncio.Queue(_QUEUE_MAX)
        self._task: asyncio.Task[None] | None = None
        self._client: httpx.AsyncClient | None = None
        self.dropped = 0

    async def start(self) -> None:
        if self._url is None:
            return
        self._client = httpx.AsyncClient(timeout=5.0)
        self._task = asyncio.create_task(self._run(), name="loki-pusher")

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            await self._flush()  # whatever is left
        if self._client is not None:
            await self._client.aclose()

    def log(
        self,
        level: str,
        logger: str,
        message: str,
        *,
        stream: str = "app",
        trace_id: str | None = None,
        **fields: Any,
    ) -> None:
        now_ns = time.time_ns()
        record: dict[str, Any] = {
            "ts": datetime.fromtimestamp(now_ns / 1e9, UTC).isoformat(),
            "level": level,
            "logger": logger,
            "message": message,
            **self._labels,
            **fields,
        }
        if trace_id:
            record["trace_id"] = trace_id
        line = json.dumps(record, separators=(",", ":"), default=str)
        print(line, file=sys.stdout, flush=True)
        if self._url is None:
            return
        labels = {**self._labels, "level": level, "stream": stream}
        try:
            self._queue.put_nowait((labels, now_ns, line))
        except asyncio.QueueFull:
            self.dropped += 1

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            await self._flush()

    async def _flush(self) -> None:
        if self._client is None or self._url is None:
            return
        while not self._queue.empty():
            batch: dict[tuple[tuple[str, str], ...], list[list[str]]] = {}
            for _ in range(min(_BATCH_MAX, self._queue.qsize())):
                labels, ts, line = self._queue.get_nowait()
                batch.setdefault(tuple(sorted(labels.items())), []).append([str(ts), line])
            body = {
                "streams": [
                    {"stream": dict(key), "values": values} for key, values in batch.items()
                ]
            }
            try:
                response = await self._client.post(self._url, json=body)
                response.raise_for_status()
            except httpx.HTTPError as exc:
                self.dropped += sum(len(v) for v in batch.values())
                print(
                    json.dumps({"level": "WARN", "message": f"loki push failed: {exc}"}),
                    file=sys.stderr,
                    flush=True,
                )
                return
