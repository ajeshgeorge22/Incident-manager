"""Recovery verification.

Measures whether the service actually recovered, rather than assuming success:

* every metric that was anomalous during the incident must be back to its pre-incident baseline
  (within tolerance) or better, judged in the direction in which it degraded;
* any HTTP error-ratio metric must be below the 1% SLO threshold.

An anomaly the diagnosis used only to rule out an alternative cause (for example CPU that rose
but stayed far below saturation) does not gate recovery unless it is user-facing: a restart
legitimately disturbs such metrics, and they were never the problem. Neither does a rise in
traffic (the service must cope with it, not lose it) or a fall in how much of a resource is busy,
such as connections in use: that follows traffic, and a lower number harms nobody. Rising usage
still gates. All of these are listed in the notes.

Checks are polled a bounded number of times. Missing data counts as a failed check (fail closed).
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime

from app.policy.impact import is_load_increase, is_usage_drop, is_user_facing
from app.schemas.diagnosis import Diagnosis
from app.schemas.evidence import MetricSeries
from app.schemas.execution import VerificationCheck, VerificationResult
from app.schemas.log_analysis import LogAnalysis
from app.tools.telemetry import TelemetryProvider

ERROR_RATIO_SLO = 0.01
_ERROR_RATIO_METRIC = re.compile(r"5xx|error_ratio|error_rate", re.I)
_TOLERANCE = 0.2
_ABS_FLOOR = 1e-3


class VerificationAgent:
    name = "recovery_verification"

    def __init__(
        self,
        telemetry: TelemetryProvider,
        clock: Callable[[], datetime],
        *,
        attempts: int,
        interval_seconds: float,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._telemetry = telemetry
        self._clock = clock
        self._attempts = attempts
        self._interval = interval_seconds
        self._sleep = sleep

    async def run(
        self,
        incident_id: uuid.UUID,
        analysis: LogAnalysis,
        metrics: list[MetricSeries],
        diagnosis: Diagnosis | None = None,
    ) -> VerificationResult:
        ruled_out = ruled_out_evidence(diagnosis)
        result = await self._check_once(incident_id, analysis, metrics, ruled_out)
        for _ in range(self._attempts - 1):
            if result.recovered:
                break
            await self._sleep(self._interval)
            result = await self._check_once(incident_id, analysis, metrics, ruled_out)
        return result

    async def _check_once(
        self,
        incident_id: uuid.UUID,
        analysis: LogAnalysis,
        metrics: list[MetricSeries],
        ruled_out: frozenset[str],
    ) -> VerificationResult:
        by_name = {m.name: m for m in metrics}
        checks: list[VerificationCheck] = []
        not_gating: list[str] = []

        for anomaly in analysis.metric_anomalies:
            cleared = bool(anomaly.evidence_ids) and set(anomaly.evidence_ids) <= ruled_out
            if (
                is_load_increase(anomaly)
                or is_usage_drop(anomaly)
                or (cleared and not is_user_facing(anomaly))
            ):
                not_gating.append(anomaly.metric)
                continue
            series = by_name.get(anomaly.metric)
            service = series.labels.get("service", "") if series else ""
            current = await self._telemetry.current_metric(service, anomaly.metric)
            tolerance = max(_TOLERANCE * abs(anomaly.baseline), _ABS_FLOOR)
            rose = anomaly.observed > anomaly.baseline
            # One-sided: "no worse than before" in the direction the metric degraded. Ending up
            # better than the pre-incident level is still a recovery.
            passed = current is not None and (
                current.value <= anomaly.baseline + tolerance
                if rose
                else current.value >= anomaly.baseline - tolerance
            )
            checks.append(
                VerificationCheck(
                    name=f"{anomaly.metric} back to baseline",
                    query=series.query if series else anomaly.metric,
                    expected=(
                        f"<= {anomaly.baseline + tolerance:.4g}"
                        if rose
                        else f">= {anomaly.baseline - tolerance:.4g}"
                    ),
                    observed="no data" if current is None else f"{current.value:.4g}",
                    passed=passed,
                    evidence_id=series.evidence_id if series else None,
                )
            )

        for series in metrics:
            if not _ERROR_RATIO_METRIC.search(series.name):
                continue
            current = await self._telemetry.current_metric(
                series.labels.get("service", ""), series.name
            )
            checks.append(
                VerificationCheck(
                    name=f"{series.name} below SLO",
                    query=series.query,
                    expected=f"< {ERROR_RATIO_SLO}",
                    observed="no data" if current is None else f"{current.value:.4g}",
                    passed=current is not None and current.value < ERROR_RATIO_SLO,
                    evidence_id=series.evidence_id,
                )
            )

        if not checks:
            checks.append(
                VerificationCheck(
                    name="verifiable signals available",
                    query="-",
                    expected="at least one metric to verify",
                    observed="none",
                    passed=False,
                )
            )
        recovered = all(c.passed for c in checks)
        notes = "all checks passed" if recovered else "one or more checks failed"
        if not_gating:
            notes += (
                "; not gating recovery (ruled out as causes, more traffic or less usage): "
                + ", ".join(sorted(not_gating))
            )
        return VerificationResult(
            incident_id=incident_id,
            verified_at=self._clock(),
            recovered=recovered,
            checks=checks,
            notes=notes,
        )


def ruled_out_evidence(diagnosis: Diagnosis | None) -> frozenset[str]:
    """Evidence the diagnosis cited against alternative causes and not for the primary one."""
    if diagnosis is None:
        return frozenset()
    against = {e for h in diagnosis.alternative_hypotheses for e in h.contradicting_evidence}
    return frozenset(against - set(diagnosis.primary_hypothesis.supporting_evidence))
