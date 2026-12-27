from __future__ import annotations

import pytest

from cuirass.versions import (
    InvalidVersion, compare_versions, normalize_package, pep440_key, parse_version, semver_key,
)


def order(eco: str, versions: list[str]) -> list[str]:
    from functools import cmp_to_key

    return sorted(versions, key=cmp_to_key(lambda a, b: compare_versions(eco, a, b)))


class TestSemver:
    def test_ordering(self):
        vs = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2",
              "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"]
        assert order("npm", list(reversed(vs))) == vs

    def test_numeric_prerelease_vs_alphanumeric(self):
        assert compare_versions("npm", "1.0.0-1", "1.0.0-alpha") < 0
        assert compare_versions("npm", "1.0.0-2", "1.0.0-10") < 0

    def test_lenient_forms(self):
        assert compare_versions("npm", "1.2", "1.2.0") == 0
        assert compare_versions("npm", "v1.2.3", "1.2.3") == 0
        assert compare_versions("go", "v0.3.6", "v0.4.0") < 0
        assert compare_versions("npm", "1.0.0+build.5", "1.0.0+build.9") == 0
        assert compare_versions("npm", "1.0.0-rc.1+sha.1", "1.0.0") < 0

    def test_go_pseudo_version(self):
        assert compare_versions("go", "v0.0.0-20220101000000-abcdef123456", "v0.3.0") < 0
        assert compare_versions("go", "v0.3.0", "v0.3.0-0.20220101000000-abcdef123456") > 0

    @pytest.mark.parametrize("bad", ["", "abc", "1.2.3.4", "1.x.0", "1.0.0-", "1.0.0+", "1.0.0-a..b", "x" * 100])
    def test_invalid(self, bad):
        with pytest.raises(InvalidVersion):
            semver_key(bad)

    def test_non_string(self):
        with pytest.raises(InvalidVersion):
            semver_key(123)  # type: ignore[arg-type]


class TestPep440:
    def test_ordering(self):
        vs = ["1.0.dev1", "1.0a1", "1.0a1.post1", "1.0a2.dev1", "1.0a2", "1.0b1", "1.0rc1", "1.0",
              "1.0.post1", "1.0.post2.dev1", "1.0.post2", "1.1", "1.10", "2.0"]
        assert order("pypi", list(reversed(vs))) == vs

    def test_release_trailing_zeros(self):
        assert compare_versions("pypi", "1.0", "1.0.0") == 0
        assert compare_versions("pypi", "1.0.1", "1.1") < 0

    def test_aliases_and_epoch(self):
        assert pep440_key("1.0alpha1") == pep440_key("1.0a1")
        assert pep440_key("1.0beta2") == pep440_key("1.0b2")
        assert pep440_key("1.0c1") == pep440_key("1.0rc1")
        assert pep440_key("1.0preview1") == pep440_key("1.0rc1")
        assert pep440_key("1.0-1") == pep440_key("1.0.post1")
        assert pep440_key("1.0.rev1") == pep440_key("1.0.post1")
        assert compare_versions("pypi", "1!0.1", "2.0") > 0

    def test_local_versions(self):
        assert compare_versions("pypi", "1.0", "1.0+local") < 0
        assert compare_versions("pypi", "1.0+a", "1.0+1") < 0  # 字母段 < 数字段
        assert compare_versions("pypi", "1.0+1", "1.0+2") < 0
        assert compare_versions("pypi", "1.0+abc.1", "1.0+abc.2") < 0

    def test_implicit_post_and_dev(self):
        assert compare_versions("pypi", "1.0.post0.dev1", "1.0.post0") < 0
        assert compare_versions("pypi", "1.0.dev0", "1.0a0") < 0
        assert compare_versions("pypi", "1.0a1", "1.0") < 0

    @pytest.mark.parametrize("bad", ["", "abc", "1.0.x", "1..0", "1.0+", "1.0-", "1.0.devX", "v"])
    def test_invalid(self, bad):
        with pytest.raises(InvalidVersion):
            pep440_key(bad)


class TestPackages:
    def test_pypi_normalization(self):
        assert normalize_package("pypi", "Django") == "django"
        assert normalize_package("pypi", "ruamel.yaml") == "ruamel-yaml"
        assert normalize_package("pypi", "my__pkg..name") == "my-pkg-name"

    def test_npm_normalization(self):
        assert normalize_package("npm", "Lodash") == "lodash"
        assert normalize_package("go", "golang.org/x/Text") == "golang.org/x/Text"

    def test_parse_dispatch(self):
        with pytest.raises(InvalidVersion):
            parse_version("maven", "1.0")
