"""Shared schema base classes and field types."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from app.core.enums import EvidenceKind


class SentinelModel(BaseModel):
    """Base for all schemas.

    ``extra="forbid"`` matters for LLM output: a model cannot smuggle undeclared fields (such as
    an ``approved: true`` flag) through structured output parsing.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, use_enum_values=False)


class FrozenModel(SentinelModel):
    """Immutable schema for records that must not change after creation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, frozen=True)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _require_tz(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


#: Timezone-aware datetime, normalized to UTC.
UtcDatetime = Annotated[datetime, AfterValidator(_require_tz)]

_EVIDENCE_PREFIXES = "|".join(k.value for k in EvidenceKind)
EVIDENCE_ID_PATTERN = rf"^({_EVIDENCE_PREFIXES}):[A-Za-z0-9_.:@/\-]{{1,200}}$"

#: Stable reference to one retrieved piece of evidence, e.g. ``log:sim:dbx:l07``.
EvidenceId = Annotated[str, Field(pattern=EVIDENCE_ID_PATTERN)]

ShortText = Annotated[str, Field(min_length=1, max_length=300)]
LongText = Annotated[str, Field(min_length=1, max_length=8000)]
Confidence = Annotated[float, Field(ge=0.0, le=1.0)]


def evidence_kind(evidence_id: str) -> EvidenceKind:
    """Return the kind encoded in an evidence ID's prefix."""
    return EvidenceKind(evidence_id.split(":", 1)[0])
