"""Inbound alert payloads.

Two shapes are accepted: the Prometheus Alertmanager webhook (v4) and a normalized generic event.
Both are converted to :class:`AlertEvent` by the detection agent. Sizes are bounded because these
payloads come from outside the trust boundary.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import ConfigDict, Field, field_validator

from app.core.enums import DetectionSource, Environment
from app.schemas.base import SentinelModel, UtcDatetime

LabelMap = Annotated[dict[str, str], Field(max_length=64)]


def _check_label_sizes(value: dict[str, str]) -> dict[str, str]:
    for key, val in value.items():
        if len(key) > 128 or len(val) > 2048:
            raise ValueError("label or annotation exceeds size limit")
    return value


class AlertmanagerAlert(SentinelModel):
    """One alert inside an Alertmanager webhook."""

    # Accept snake_case or the camelCase names Alertmanager sends; ignore fields we do not use.
    model_config = ConfigDict(
        extra="ignore", str_strip_whitespace=True, validate_by_name=True, validate_by_alias=True
    )

    status: Literal["firing", "resolved"]
    labels: LabelMap
    annotations: LabelMap = Field(default_factory=dict)
    starts_at: UtcDatetime = Field(alias="startsAt")
    ends_at: UtcDatetime | None = Field(default=None, alias="endsAt")
    generator_url: str | None = Field(default=None, alias="generatorURL", max_length=2048)
    fingerprint: str | None = Field(default=None, max_length=128)

    _labels = field_validator("labels", "annotations")(_check_label_sizes)

    @field_validator("ends_at", mode="before")
    @classmethod
    def _zero_time_is_none(cls, value: object) -> object:
        # Alertmanager sends "0001-01-01T00:00:00Z" for alerts that are still firing.
        if isinstance(value, str) and value.startswith("0001-01-01"):
            return None
        return value


class AlertmanagerWebhook(SentinelModel):
    """Alertmanager webhook payload (version 4)."""

    # Accept snake_case or the camelCase names Alertmanager sends; ignore fields we do not use.
    model_config = ConfigDict(
        extra="ignore", str_strip_whitespace=True, validate_by_name=True, validate_by_alias=True
    )

    version: str = "4"
    group_key: str = Field(alias="groupKey", max_length=1024)
    status: Literal["firing", "resolved"]
    receiver: str = Field(max_length=256)
    alerts: list[AlertmanagerAlert] = Field(min_length=1, max_length=100)


class AlertEvent(SentinelModel):
    """Normalized alert, independent of the monitoring system it came from."""

    source: DetectionSource
    alert_name: str = Field(min_length=1, max_length=200)
    status: Literal["firing", "resolved"] = "firing"
    service: str = Field(min_length=1, max_length=100, pattern=r"^[a-z0-9][a-z0-9\-_.]*$")
    environment: Environment = Environment.PRODUCTION
    started_at: UtcDatetime
    ended_at: UtcDatetime | None = None
    labels: LabelMap = Field(default_factory=dict)
    annotations: LabelMap = Field(default_factory=dict)
    observed_value: float | None = None
    external_fingerprint: str | None = Field(default=None, max_length=128)

    _labels = field_validator("labels", "annotations")(_check_label_sizes)
