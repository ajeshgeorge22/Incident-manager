from __future__ import annotations

import pytest

from app.core.hashing import canonical_json, content_hash
from app.schemas import RecoveryPlan, compute_plan_hash
from tests import factories as f


def test_canonical_json_ignores_key_order() -> None:
    assert canonical_json({"b": 1, "a": {"y": 2, "x": 3}}) == canonical_json(
        {"a": {"x": 3, "y": 2}, "b": 1}
    )


def test_canonical_json_rejects_nan() -> None:
    with pytest.raises(ValueError):
        canonical_json({"v": float("nan")})


def test_plan_hash_is_stable() -> None:
    assert compute_plan_hash(f.plan()) == compute_plan_hash(f.plan())


def test_plan_hash_survives_json_round_trip() -> None:
    plan = f.plan()
    restored = RecoveryPlan.model_validate_json(plan.model_dump_json())
    assert compute_plan_hash(restored) == compute_plan_hash(plan)


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"summary": "Something else"},
        {"actions": [f.action(parameters={"key": "DB_POOL_MAX_SIZE", "value": 51})]},
        {"actions": [f.action(target_service="payments-api")]},
        {"actions": [f.action(description="Restore DB_POOL_MAX_SIZE to 50 now")]},
    ],
    ids=["version", "summary", "parameter", "target", "description"],
)
def test_any_plan_change_changes_hash(change: dict[str, object]) -> None:
    """An approval bound to one hash must not cover a modified plan."""
    original = f.plan()
    modified = original.model_copy(update=change)
    assert compute_plan_hash(modified) != compute_plan_hash(original)


def test_content_hash_is_sha256_hex() -> None:
    digest = content_hash({"a": 1})
    assert len(digest) == 64
    assert int(digest, 16) >= 0
