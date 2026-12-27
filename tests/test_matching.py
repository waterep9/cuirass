from __future__ import annotations

import pytest

from cuirass.matching import (
    MatchSpecError, evaluate_advisory, evaluate_entry, normalize_affected_entry, packages_of,
)


def entry(ecosystem: str, package: str, events: list[dict] | None, **over) -> dict:
    raw: dict = {"ecosystem": ecosystem, "package": package, **over}
    if events is not None:
        raw["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    return normalize_affected_entry(raw)


def test_interval_introduced_and_fixed():
    e = entry("npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}])
    assert evaluate_entry(e, "4.17.20")[0] == "affected"
    assert evaluate_entry(e, "4.17.21")[0] == "not_affected"
    assert evaluate_entry(e, "4.17.15") == ("affected", "4.17.21")
    assert evaluate_entry(e, "3.0.0") == ("affected", "4.17.21")


def test_multi_branch_ranges_django():
    e = entry("pypi", "Django", [
        {"introduced": "2.2"}, {"fixed": "2.2.28"},
        {"introduced": "3.2"}, {"fixed": "3.2.13"},
        {"introduced": "4.0"}, {"fixed": "4.0.4"},
    ])
    assert evaluate_entry(e, "2.2.27") == ("affected", "2.2.28")
    assert evaluate_entry(e, "2.2.28")[0] == "not_affected"
    assert evaluate_entry(e, "3.1.9")[0] == "not_affected"
    assert evaluate_entry(e, "3.2.12") == ("affected", "3.2.13")
    assert evaluate_entry(e, "4.0.2") == ("affected", "4.0.4")
    assert evaluate_entry(e, "4.0.4")[0] == "not_affected"
    assert evaluate_entry(e, "4.1")[0] == "not_affected"


def test_last_affected_is_inclusive_and_limit_exclusive():
    incl = entry("npm", "x", [{"introduced": "1.0.0"}, {"last_affected": "1.5.0"}])
    assert evaluate_entry(incl, "1.5.0")[0] == "affected"
    assert evaluate_entry(incl, "1.5.1")[0] == "not_affected"
    assert evaluate_entry(incl, "1.5.0")[1] is None  # last_affected 不是 fixed 版本
    limit = entry("npm", "x", [{"introduced": "1.0.0"}, {"limit": "2.0.0"}])
    assert evaluate_entry(limit, "1.9.9")[0] == "affected"
    assert evaluate_entry(limit, "2.0.0")[0] == "not_affected"


def test_open_ended_range():
    e = entry("npm", "x", [{"introduced": "2.0.0"}])
    assert evaluate_entry(e, "99.0.0")[0] == "affected"
    assert evaluate_entry(e, "1.9.9")[0] == "not_affected"
    assert evaluate_entry(e, "99.0.0")[1] is None


def test_smallest_fixed_above_version_wins():
    e = entry("pypi", "pkg", [
        {"introduced": "0"}, {"fixed": "1.2.0"}, {"introduced": "2.0"}, {"fixed": "2.0.5"}, {"introduced": "3.0"},
    ])
    # 1.1.0 落在 [0,1.2.0) 与 [3.0,inf) 之间不连续；[2.0,2.0.5) 也不命中
    assert evaluate_entry(e, "1.1.0") == ("affected", "1.2.0")
    assert evaluate_entry(e, "2.0.1") == ("affected", "2.0.5")
    assert evaluate_entry(e, "2.5.0")[0] == "not_affected"
    assert evaluate_entry(e, "3.1.0") == ("affected", None)


def test_explicit_versions():
    e = entry("npm", "only", None, versions=["1.0.0", "1.0.2"])
    assert evaluate_entry(e, "1.0.0")[0] == "affected"
    assert evaluate_entry(e, "v1.0.2")[0] == "affected"
    assert evaluate_entry(e, "1.0.1")[0] == "not_affected"
    assert evaluate_entry(e, "1.0.0")[1] is None


def test_unparseable_version_is_unknown_only_when_package_matches():
    e = entry("npm", "lodash", [{"introduced": "0"}, {"fixed": "4.17.21"}])
    out = evaluate_advisory([e], "npm", "lodash", "not-a-version")
    assert out.status == "unknown" and out.reason == "unparseable_version"
    out2 = evaluate_advisory([e], "npm", "express", "not-a-version")
    assert out2.status == "not_affected"
    out3 = evaluate_advisory([e], "pypi", "lodash", "1.0")
    assert out3.status == "not_affected"


def test_package_name_normalization_and_multiple_entries():
    e = entry("pypi", "Django", [{"introduced": "3.2"}, {"fixed": "3.2.13"}])
    assert evaluate_advisory([e], "pypi", "django", "3.2.1").status == "affected"
    out = evaluate_advisory([e], "pypi", "django", "3.2.13")
    assert out.status == "not_affected" and out.fixed_version is None


def test_tiny_zero_version_with_introduced_zero():
    e = entry("npm", "x", [{"introduced": "0"}, {"fixed": "0.0.1"}])
    assert evaluate_entry(e, "0.0.0")[0] == "affected"
    assert evaluate_entry(e, "0.0.1")[0] == "not_affected"


class TestValidation:
    def test_unsupported_ecosystem(self):
        with pytest.raises(MatchSpecError, match="unsupported_ecosystem"):
            normalize_affected_entry({"ecosystem": "maven", "package": "x", "ranges": [{"events": [{"introduced": "0"}]}]})

    def test_must_start_with_introduced(self):
        with pytest.raises(MatchSpecError, match="range_must_start_with_introduced"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x", "ranges": [{"events": [{"fixed": "1.0.0"}]}]})

    def test_consecutive_introduced(self):
        with pytest.raises(MatchSpecError, match="consecutive_introduced"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x", "ranges": [{"events": [{"introduced": "0"}, {"introduced": "1.0.0"}]}]})

    def test_must_alternate(self):
        with pytest.raises(MatchSpecError, match="alternate"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x", "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.0"}, {"fixed": "2.0.0"}]}]})

    def test_event_single_key(self):
        with pytest.raises(MatchSpecError, match="exactly_one_key"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x", "ranges": [{"events": [{"introduced": "0", "fixed": "1.0.0"}]}]})

    def test_invalid_version_in_range(self):
        with pytest.raises(MatchSpecError, match="invalid_version"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x", "ranges": [{"events": [{"introduced": "0"}, {"fixed": "not-semver"}]}]})

    def test_requires_range_or_versions(self):
        with pytest.raises(MatchSpecError, match="requires_ranges_or_versions"):
            normalize_affected_entry({"ecosystem": "npm", "package": "x"})

    def test_packages_of_dedup(self):
        e = entry("npm", "Lodash", [{"introduced": "0"}, {"fixed": "1.0.0"}])
        assert packages_of([e, e]) == [("npm", "lodash")]

    def test_type_default_and_semver_range_type(self):
        e = normalize_affected_entry({"ecosystem": "go", "package": "golang.org/x/net",
                                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "0.4.0"}]}]})
        assert e["ranges"][0]["type"] == "SEMVER"
        assert evaluate_entry(e, "v0.2.0")[0] == "affected"
