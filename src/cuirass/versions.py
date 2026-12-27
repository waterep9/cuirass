"""版本比较内核（纯函数，无 IO）。

支持两种比较器，覆盖四个生态：
  - semver：npm / go / cargo（SemVer 2.0.0 优先级；容忍 v 前缀、1 / 1.2 缺省段、+build 元数据忽略）
  - pep440：pypi（epoch / release / pre / post / dev / local；包名做 PEP 503 规范化）

设计取舍：
  1. 版本 key 是纯 Python 元组（元素全为 int / str 同型分段），可直接比较大小，也可排序求
     「最小修复版本」。
  2. 无法解析的版本一律抛 InvalidVersion，由匹配层转成 UNKNOWN 状态（fail-closed）——
     宁可把一个组件标成「版本待人工确认」，也绝不静默判定它不受影响。
  3. 只做「顺序比较」，不做 range 表达式解析：公告侧使用 OSV 风格的 introduced / fixed 事件，
     区间语义由 matching.py 负责。
"""

from __future__ import annotations

import re

SEMVER_ECOSYSTEMS = ("npm", "go", "cargo")
PEP440_ECOSYSTEMS = ("pypi",)
ECOSYSTEMS = SEMVER_ECOSYSTEMS + PEP440_ECOSYSTEMS

_SEMVER_IDENT = re.compile(r"^[0-9A-Za-z-]+$")
_PEP440_RE = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)
_PRE_ALIASES = {"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}
_PRE_RANK = {"a": 0, "b": 1, "rc": 2}


class InvalidVersion(ValueError):
    pass


def semver_key(version: str) -> tuple:
    if not isinstance(version, str):
        raise InvalidVersion("version must be a string")
    s = version.strip()
    if not s or len(s) > 96:
        raise InvalidVersion(f"invalid semver: {version!r}")
    if s[0] in "vV":
        s = s[1:]
    if "+" in s:
        s, build = s.split("+", 1)
        if not build or not all(_SEMVER_IDENT.match(p) for p in build.split(".")):
            raise InvalidVersion(f"invalid semver build metadata: {version!r}")
    if "-" in s:
        core, pre = s.split("-", 1)
        if not pre:
            raise InvalidVersion(f"empty semver prerelease: {version!r}")
    else:
        core, pre = s, None
    parts = core.split(".")
    if not 1 <= len(parts) <= 3:
        raise InvalidVersion(f"invalid semver core: {version!r}")
    nums = []
    for p in parts:
        if not p.isdigit():
            raise InvalidVersion(f"invalid semver component: {version!r}")
        nums.append(int(p))
    while len(nums) < 3:
        nums.append(0)
    core_key = tuple(nums)
    if pre is None:
        pre_key: tuple = (1, ())
    else:
        idents = []
        for item in pre.split("."):
            if not item or not _SEMVER_IDENT.match(item):
                raise InvalidVersion(f"invalid semver prerelease: {version!r}")
            if item.isdigit():
                idents.append((0, int(item), ""))
            else:
                idents.append((1, 0, item))
        pre_key = (0, tuple(idents))
    return (core_key, pre_key)


def pep440_key(version: str) -> tuple:
    if not isinstance(version, str):
        raise InvalidVersion("version must be a string")
    if len(version) > 128:
        raise InvalidVersion("invalid pep440 version: too long")
    m = _PEP440_RE.match(version)
    if not m:
        raise InvalidVersion(f"invalid pep440 version: {version!r}")
    epoch = int(m.group("epoch") or 0)
    release = [int(x) for x in m.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    release_key = tuple(release)

    pre_l = m.group("pre_l")
    has_dev = m.group("dev_l") is not None
    if pre_l:
        pre_norm = _PRE_ALIASES[pre_l.lower()]
        pre_n = int(m.group("pre_n") or 0)
        pre_key = (1, _PRE_RANK[pre_norm], pre_n)
    elif m.group("post") is None and has_dev:
        # 1.0.devN 排在 1.0aN 之前
        pre_key = (0, 0, 0)
    else:
        pre_key = (2, 0, 0)

    if m.group("post") is None:
        post_key = (0, 0)
    else:
        if m.group("post_n1") is not None:
            post_n = int(m.group("post_n1"))
        else:
            post_n = int(m.group("post_n2") or 0)
        post_key = (1, post_n)

    if has_dev:
        dev_key = (0, int(m.group("dev_n") or 0))
    else:
        dev_key = (1, 0)

    local_raw = m.group("local")
    if local_raw is None:
        local_key: tuple = (0, ())
    else:
        segs = []
        for seg in re.split(r"[-_.]", local_raw.lower()):
            if seg.isdigit():
                segs.append((1, int(seg), ""))
            else:
                segs.append((0, 0, seg))
        local_key = (1, tuple(segs))

    return (epoch, release_key, pre_key, post_key, dev_key, local_key)


def normalize_package(ecosystem: str, name: str) -> str:
    if not isinstance(name, str):
        raise InvalidVersion("package name must be a string")
    n = name.strip()
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    if ecosystem == "npm":
        return n.lower()
    return n


def parse_version(ecosystem: str, version: str) -> tuple:
    if ecosystem in PEP440_ECOSYSTEMS:
        return pep440_key(version)
    if ecosystem in SEMVER_ECOSYSTEMS:
        return semver_key(version)
    raise InvalidVersion(f"unsupported ecosystem: {ecosystem!r}")


def compare_versions(ecosystem: str, a: str, b: str) -> int:
    ka = parse_version(ecosystem, a)
    kb = parse_version(ecosystem, b)
    return (ka > kb) - (ka < kb)
