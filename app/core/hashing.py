"""Canonical serialization and content hashing.

The recovery-plan hash is the anchor of the approval security boundary: an approval is valid
only for the exact plan content it was granted for. The serialization therefore has to be
deterministic (key order, whitespace, unicode) and independent of how the object was built.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel


def canonical_json(value: Any) -> str:
    """Serialize ``value`` to a deterministic JSON string.

    Pydantic models are dumped in JSON mode first, so UUIDs, datetimes and enums are rendered
    identically whether the model was built in Python or parsed from JSON.
    """
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def content_hash(value: Any) -> str:
    """SHA-256 hex digest of the canonical JSON form of ``value``."""
    return sha256_hex(canonical_json(value))
