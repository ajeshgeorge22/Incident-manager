"""Agent 1: Incident Detection.

Normalizes incoming alerts, computes the deduplication fingerprint, and classifies category,
severity, priority and business impact with deterministic policy (:mod:`app.policy.classification`).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from app.core.enums import DetectionSource, Environment, IncidentCategory, Severity
from app.core.hashing import sha256_hex
from app.policy.classification import (
    assign_severity,
    business_impact,
    classify_category,
    priority_for,
)
from app.schemas.alerts import AlertEvent, AlertmanagerWebhook
from app.schemas.incident import Incident


class InvalidAlertError(ValueError):
    """The payload is not a supported alert format."""


@dataclass(frozen=True)
class DetectionResult:
    alert: AlertEvent
    incident: Incident

    @property
    def informational(self) -> bool:
        return self.incident.severity is Severity.INFO or self.alert.status == "resolved"


class IncidentDetectionAgent:
    name = "incident_detection"

    @staticmethod
    def normalize(payload: dict[str, Any]) -> AlertEvent:
        """Convert an Alertmanager webhook or a generic event into an :class:`AlertEvent`."""
        try:
            if "alerts" in payload:
                hook = AlertmanagerWebhook.model_validate(payload)
                alert = next((a for a in hook.alerts if a.status == "firing"), hook.alerts[0])
                labels = alert.labels
                value = alert.annotations.get("value")
                return AlertEvent(
                    source=DetectionSource.ALERTMANAGER,
                    alert_name=labels.get("alertname", "UnnamedAlert"),
                    status=alert.status,
                    service=labels.get("service") or labels.get("job") or "unknown",
                    environment=Environment(
                        labels.get("env") or labels.get("environment") or "production"
                    ),
                    started_at=alert.starts_at,
                    ended_at=alert.ends_at,
                    labels=labels,
                    annotations=alert.annotations,
                    observed_value=float(value) if value is not None else None,
                    external_fingerprint=alert.fingerprint,
                )
            return AlertEvent.model_validate(payload)
        except (ValidationError, ValueError) as exc:
            raise InvalidAlertError(f"unsupported or invalid alert payload: {exc}") from exc

    @staticmethod
    def fingerprint(alert: AlertEvent, category: IncidentCategory) -> str:
        """Correlation key: alerts with the same service, environment and category merge."""
        return sha256_hex(f"{alert.service}|{alert.environment.value}|{category.value}")

    def run(
        self,
        payload: dict[str, Any],
        *,
        incident_id: uuid.UUID,
        service_tier: int,
        detected_at: datetime,
    ) -> DetectionResult:
        alert = self.normalize(payload)
        category = classify_category(alert)
        severity = assign_severity(alert, category, service_tier)
        summary = alert.annotations.get("summary") or alert.alert_name
        description = alert.annotations.get("description") or summary
        title = summary if summary.startswith(alert.service) else f"{alert.service}: {summary}"
        incident = Incident(
            incident_id=incident_id,
            fingerprint=self.fingerprint(alert, category),
            detected_at=detected_at,
            title=title[:300],
            affected_service=alert.service,
            environment=alert.environment,
            severity=severity,
            priority=priority_for(severity),
            category=category,
            description=(
                f"{description} (alert {alert.alert_name}, "
                f"started {alert.started_at:%Y-%m-%d %H:%M:%S}Z)"
            ),
            business_impact=business_impact(alert, category, service_tier),
            detection_source=alert.source,
        )
        return DetectionResult(alert=alert, incident=incident)
