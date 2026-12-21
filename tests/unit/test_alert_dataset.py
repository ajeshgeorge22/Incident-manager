"""The labelled alert set: known wording must keep working. The holdout is reported, not gated."""

from __future__ import annotations

from collections import Counter

from app.core.enums import IncidentCategory
from evaluation.alerts import load_alerts, score_alerts


def test_known_wording_is_classified_correctly() -> None:
    missed = [
        (s.name, s.category, s.severity)
        for s in score_alerts([a for a in load_alerts() if a.split == "dev"])
        if not (s.category_ok and s.severity_ok)
    ]
    assert not missed


def test_unfamiliar_wording_is_unknown_rather_than_wrong_and_keeps_its_severity() -> None:
    for score in score_alerts([a for a in load_alerts() if a.split == "holdout"]):
        assert score.category in (score.expected_category, IncidentCategory.UNKNOWN.value)
        assert score.severity_ok


def test_dataset_covers_every_category_in_both_splits() -> None:
    alerts = load_alerts()
    assert max(Counter(a.id for a in alerts).values()) == 1
    expected = set(IncidentCategory) - {IncidentCategory.UNKNOWN}
    for split in ("dev", "holdout"):
        assert {a.category for a in alerts if a.split == split} >= expected
