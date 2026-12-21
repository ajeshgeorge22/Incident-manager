"""Classification and severity accuracy on a labelled set of alerts."""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.agents.incident_detection import IncidentDetectionAgent
from app.core.enums import Environment, IncidentCategory, Severity

DATASET = Path(__file__).parent / "datasets" / "alerts.yaml"
_AT = datetime(2026, 12, 1, 14, 0, tzinfo=UTC)


class LabelledAlert(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    split: Literal["dev", "holdout"]
    name: str
    summary: str
    severity: str
    tier: int = Field(ge=1, le=3)
    value: float | None = None
    environment: Environment = Environment.PRODUCTION
    category: IncidentCategory
    expect: Severity


@dataclass(frozen=True)
class AlertScore:
    id: str
    split: str
    name: str
    expected_category: str
    category: str
    expected_severity: str
    severity: str

    @property
    def category_ok(self) -> bool:
        return self.category == self.expected_category

    @property
    def severity_ok(self) -> bool:
        return self.severity == self.expected_severity

    def to_json(self) -> dict[str, Any]:
        return asdict(self) | {"category_ok": self.category_ok, "severity_ok": self.severity_ok}


def load_alerts(path: Path = DATASET) -> list[LabelledAlert]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [LabelledAlert.model_validate(a) for a in raw["alerts"]]


def score_alerts(alerts: list[LabelledAlert]) -> list[AlertScore]:
    agent = IncidentDetectionAgent()
    scores = []
    for a in alerts:
        annotations = {"summary": a.summary}
        if a.value is not None:
            annotations["value"] = str(a.value)
        payload = {
            "version": "4",
            "status": "firing",
            "receiver": "evaluation",
            "groupKey": a.id,
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": a.name,
                        "service": "sample-api",
                        "env": a.environment.value,
                        "severity": a.severity,
                    },
                    "annotations": annotations,
                    "startsAt": _AT.isoformat(),
                }
            ],
        }
        incident = agent.run(
            payload, incident_id=uuid.UUID(int=1), service_tier=a.tier, detected_at=_AT
        ).incident
        scores.append(
            AlertScore(
                a.id,
                a.split,
                a.name,
                a.category.value,
                incident.category.value,
                a.expect.value,
                incident.severity.value,
            )
        )
    return scores
