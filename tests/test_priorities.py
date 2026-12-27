from __future__ import annotations

import pytest

from cuirass.priorities import (
    BANDS, DEFAULT_SLA_POLICY, band_for_score, compute_priority, validate_sla_policy,
)


def test_formula_examples():
    assert compute_priority(7.2, "high", "poc", "medium", "prod", False) == (79.2, "P1")
    assert compute_priority(9.8, "critical", "weaponized", "high", "prod", False) == (100.0, "P0")
    assert compute_priority(5.3, "medium", "poc", "low", "dev", False) == (34.69, "P3")
    assert compute_priority(7.5, "high", "none", "medium", "prod", False) == (75.0, "P1")
    assert compute_priority(5.3, "medium", "none", "medium", "prod", False) == (53.0, "P2")
    assert compute_priority(6.1, "medium", "poc", "medium", "staging", True) == (65.59, "P2")
    assert compute_priority(7.2, "high", "poc", "high", "prod", True) == (100.0, "P0")


def test_severity_fallback_when_score_missing():
    assert compute_priority(None, "high", "none", "medium", "prod", False) == (80.0, "P1")
    assert compute_priority(None, "critical", "kev", "critical", "prod", True) == (100.0, "P0")
    assert compute_priority(None, "low", "none", "low", "dev", False) == (round(30 * 0.85 * 0.7, 2), "P3")


def test_exploit_status_monotonic():
    scores = [compute_priority(7.0, "high", e, "medium", "prod", False)[0] for e in ("none", "poc", "weaponized", "kev")]
    assert scores == sorted(scores) and len(set(scores)) == 4


def test_band_boundaries():
    assert band_for_score(100) == "P0"
    assert band_for_score(90.0) == "P0"
    assert band_for_score(89.99) == "P1"
    assert band_for_score(70.0) == "P1"
    assert band_for_score(69.99) == "P2"
    assert band_for_score(45.0) == "P2"
    assert band_for_score(44.99) == "P3"
    assert band_for_score(0.0) == "P3"


def test_default_policy_valid():
    clean = validate_sla_policy(DEFAULT_SLA_POLICY)
    assert clean == DEFAULT_SLA_POLICY
    assert list(clean["bands"]) == list(BANDS)


@pytest.mark.parametrize("mutate,msg", [
    (lambda c: c.update({"extra": 1}), "unknown_policy_keys"),
    (lambda c: c["bands"].pop("P3"), "must_define_all_bands"),
    (lambda c: c["bands"].__setitem__("P0", {"hours": 0}), "hours_out_of_range"),
    (lambda c: c["bands"].__setitem__("P0", {"hours": True}), "hours_out_of_range"),
    (lambda c: c["bands"].__setitem__("P0", {"hours": 1000}), "sla_hours_must_be_non_decreasing"),
    (lambda c: c["exception_max_days"].__setitem__("P1", 0), "exception_max_days_P1_out_of_range"),
    (lambda c: c["exception_max_days"].__setitem__("P1", 400), "exception_max_days_P1_out_of_range"),
])
def test_policy_validation_failures(mutate, msg):
    cfg = {"bands": {k: dict(v) for k, v in DEFAULT_SLA_POLICY["bands"].items()},
           "exception_max_days": dict(DEFAULT_SLA_POLICY["exception_max_days"])}
    mutate(cfg)
    with pytest.raises(ValueError, match=msg):
        validate_sla_policy(cfg)


def test_policy_not_dict():
    with pytest.raises(ValueError, match="policy_must_be_object"):
        validate_sla_policy([])
