"""Incident category, severity and priority rules used by the Incident Detection Agent."""

from __future__ import annotations

import re

from app.core.enums import Environment, IncidentCategory, Priority, Severity
from app.schemas.alerts import AlertEvent

# Ordered: the first matching rule wins. Matched against alert name + summary + description, where
# the name also appears split into words ("DBPoolWaitHigh DB Pool Wait High").
#
# Keywords only cover wording someone thought of. That is acceptable because the category decides
# nothing on its own: diagnosis works from evidence and an unmatched alert becomes UNKNOWN. Alert
# authors who want a certain category set the ``category`` label.
_CATEGORY_RULES: list[tuple[re.Pattern[str], IncidentCategory]] = [
    (re.compile(r"5xx|http[_ ]?5\d\d|error.?rate|errorratio", re.I), IncidentCategory.HTTP_5XX),
    (
        re.compile(r"latenc|duration|slow|p9\d|response.?times?\b|gateway.?timeout", re.I),
        IncidentCategory.API_LATENCY,
    ),
    (
        re.compile(r"\bcpu\b|cpu.?(usage|throttl|saturat)|processor|load average", re.I),
        IncidentCategory.HIGH_CPU,
    ),
    (re.compile(r"memory|\boom\b|oomkill|\bheap\b", re.I), IncidentCategory.HIGH_MEMORY),
    (
        re.compile(r"database|\bdb\b|postgres|mysql|connection.?pool", re.I),
        IncidentCategory.DATABASE_CONNECTIVITY,
    ),
    (re.compile(r"deploy|rollout|release|canary", re.I), IncidentCategory.DEPLOYMENT_FAILURE),
    (re.compile(r"auth|login|401|403|token", re.I), IncidentCategory.AUTHENTICATION_FAILURE),
    (re.compile(r"network|dns|unreachable|packet", re.I), IncidentCategory.NETWORK_CONNECTIVITY),
    (re.compile(r"crash|down|unhealthy|restart|panic", re.I), IncidentCategory.APPLICATION_FAILURE),
    (re.compile(r"node|disk|volume|kubelet|host", re.I), IncidentCategory.INFRASTRUCTURE_FAILURE),
]

_LABEL_SEVERITY: dict[str, Severity] = {
    "critical": Severity.SEV1,
    "sev1": Severity.SEV1,
    "page": Severity.SEV2,
    "high": Severity.SEV2,
    "major": Severity.SEV2,
    "sev2": Severity.SEV2,
    "warning": Severity.SEV3,
    "medium": Severity.SEV3,
    "sev3": Severity.SEV3,
    "minor": Severity.SEV4,
    "low": Severity.SEV4,
    "sev4": Severity.SEV4,
    "info": Severity.INFO,
    "none": Severity.INFO,
}

_ORDER = [Severity.SEV1, Severity.SEV2, Severity.SEV3, Severity.SEV4, Severity.INFO]
_PRIORITY = {
    Severity.SEV1: Priority.P1,
    Severity.SEV2: Priority.P2,
    Severity.SEV3: Priority.P3,
    Severity.SEV4: Priority.P4,
    Severity.INFO: Priority.P4,
}


_WORD_START = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def classify_category(alert: AlertEvent) -> IncidentCategory:
    explicit = alert.labels.get("category", "").upper()
    if explicit in IncidentCategory.__members__:
        return IncidentCategory[explicit]
    text = " ".join(
        [
            alert.alert_name,
            _WORD_START.sub(" ", alert.alert_name),
            alert.annotations.get("summary", ""),
            alert.annotations.get("description", ""),
        ]
    )
    for pattern, category in _CATEGORY_RULES:
        if pattern.search(text):
            return category
    return IncidentCategory.UNKNOWN


def _more_severe(a: Severity, b: Severity) -> Severity:
    return a if _ORDER.index(a) <= _ORDER.index(b) else b


def _downgrade(sev: Severity) -> Severity:
    if sev in (Severity.SEV4, Severity.INFO):
        return sev
    return _ORDER[_ORDER.index(sev) + 1]


def assign_severity(alert: AlertEvent, category: IncidentCategory, service_tier: int) -> Severity:
    """Severity from the alert's label, raised by measured impact, adjusted for context.

    * The label sets the baseline (default SEV3).
    * An HTTP error ratio of 50% or more is SEV1; 5% or more is at least SEV2.
    * Tier-3 (non-critical) services are downgraded one level.
    * Non-production environments are capped at SEV3.
    """
    label = alert.labels.get("severity", "").lower()
    severity = _LABEL_SEVERITY.get(label, Severity.SEV3)
    if severity is Severity.INFO:
        return Severity.INFO
    if category is IncidentCategory.HTTP_5XX and alert.observed_value is not None:
        if alert.observed_value >= 0.5:
            severity = _more_severe(severity, Severity.SEV1)
        elif alert.observed_value >= 0.05:
            severity = _more_severe(severity, Severity.SEV2)
    if service_tier >= 3:
        severity = _downgrade(severity)
    if alert.environment is not Environment.PRODUCTION:
        severity = Severity.SEV3 if _ORDER.index(severity) < 2 else severity
    return severity


def priority_for(severity: Severity) -> Priority:
    return _PRIORITY[severity]


def business_impact(alert: AlertEvent, category: IncidentCategory, service_tier: int) -> str:
    """State only what the alert measured. Never estimate users or revenue."""
    if category is IncidentCategory.HTTP_5XX and alert.observed_value is not None:
        return (
            f"{alert.service} (tier {service_tier}) is failing {alert.observed_value:.0%} of "
            "requests with HTTP 5xx. Customer and revenue impact not yet quantified."
        )
    return (
        f"{alert.service} (tier {service_tier}) affected; impact not yet quantified from "
        "available evidence."
    )
