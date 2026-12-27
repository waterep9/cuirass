"""OSV 风格漏洞公告的规范化、校验与版本匹配（纯函数）。

公告的 `affected` 列表每项形如：
    {"ecosystem": "npm", "package": "lodash",
     "ranges": [{"type": "ECOSYSTEM",
                 "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
     "versions": ["4.17.20"]}

区间语义（与 OSV schema 对齐）：
  - 事件必须从 introduced 开始，之后 introduced 与 fixed/last_affected/limit 交替出现；
  - introduced 为下界（含），fixed / limit 为上界（不含），last_affected 为上界（含）；
  - introduced == "0" 表示「从第一个版本起」，下界为负无穷；
  - 一个 range 可有多个 introduced 区间（Django 的 2.2/3.2/4.0 分支就是典型）；
  - versions 是显式列举的受影响版本（精确相等比较）；
  - 只要任一区间或显式版本命中即 affected；fixed_version 取所有 fixed 事件中
    严格大于当前版本的最小者（没有则 None）。

fail-closed：组件版本无法被当前生态的比较器解析时，若公告确实覆盖该 (生态, 包名)，
返回 unknown 而不是 not_affected，由上层把发现标记为「版本未验证」。
"""

from __future__ import annotations

from dataclasses import dataclass

from .versions import ECOSYSTEMS, InvalidVersion, normalize_package, parse_version

EVENT_KINDS = ("introduced", "fixed", "last_affected", "limit")
MAX_EVENTS_PER_RANGE = 64
MAX_RANGES_PER_ENTRY = 32
MAX_VERSIONS_PER_ENTRY = 500


class MatchSpecError(ValueError):
    pass


@dataclass(frozen=True)
class Outcome:
    status: str  # affected | not_affected | unknown
    fixed_version: str | None = None
    reason: str | None = None


def normalize_affected_entry(raw: object) -> dict:
    """校验并规范化单条 affected 项；失败抛 MatchSpecError（API 映射为 422）。"""
    if not isinstance(raw, dict):
        raise MatchSpecError("affected_entry_must_be_object")
    eco = raw.get("ecosystem")
    if eco not in ECOSYSTEMS:
        raise MatchSpecError(f"unsupported_ecosystem:{eco}")
    pkg_raw = raw.get("package")
    if not isinstance(pkg_raw, str) or not pkg_raw.strip():
        raise MatchSpecError("package_required")
    if len(pkg_raw.strip()) > 200:
        raise MatchSpecError("package_too_long")
    pkg = normalize_package(eco, pkg_raw)

    ranges_raw = raw.get("ranges")
    if ranges_raw is None:
        ranges_raw = []
    if not isinstance(ranges_raw, list) or len(ranges_raw) > MAX_RANGES_PER_ENTRY:
        raise MatchSpecError("invalid_ranges")

    ranges = []
    for r in ranges_raw:
        if not isinstance(r, dict):
            raise MatchSpecError("range_must_be_object")
        rtype = r.get("type", "ECOSYSTEM")
        if rtype not in ("ECOSYSTEM", "SEMVER"):
            raise MatchSpecError(f"unsupported_range_type:{rtype}")
        events = r.get("events")
        if not isinstance(events, list) or not events or len(events) > MAX_EVENTS_PER_RANGE:
            raise MatchSpecError("range_events_required")
        state = "start"
        norm_events = []
        for ev in events:
            if not isinstance(ev, dict) or len(ev) != 1:
                raise MatchSpecError("event_must_have_exactly_one_key")
            (k, v), = ev.items()
            if k not in EVENT_KINDS:
                raise MatchSpecError(f"unknown_event_kind:{k}")
            if not isinstance(v, str) or not v.strip() or len(v) > 128:
                raise MatchSpecError(f"invalid_event_version:{k}")
            v = v.strip()
            if state == "start":
                if k != "introduced":
                    raise MatchSpecError("range_must_start_with_introduced")
            elif state == "open":
                if k == "introduced":
                    raise MatchSpecError("consecutive_introduced_events")
            else:  # closed
                if k != "introduced":
                    raise MatchSpecError("events_must_alternate_introduced_and_bound")
            if not (k == "introduced" and v == "0"):
                try:
                    parse_version(eco, v)
                except InvalidVersion:
                    raise MatchSpecError(f"invalid_version:{v}")
            norm_events.append({k: v})
            state = "open" if k == "introduced" else "closed"
        ranges.append({"type": rtype, "events": norm_events})

    versions_raw = raw.get("versions")
    if versions_raw is None:
        versions_raw = []
    if not isinstance(versions_raw, list) or len(versions_raw) > MAX_VERSIONS_PER_ENTRY:
        raise MatchSpecError("invalid_versions")
    versions: list[str] = []
    for v in versions_raw:
        if not isinstance(v, str) or not v.strip() or len(v) > 128:
            raise MatchSpecError("invalid_explicit_version")
        v = v.strip()
        try:
            parse_version(eco, v)
        except InvalidVersion:
            raise MatchSpecError(f"invalid_version:{v}")
        if v not in versions:
            versions.append(v)

    if not ranges and not versions:
        raise MatchSpecError("affected_entry_requires_ranges_or_versions")
    return {"ecosystem": eco, "package": pkg, "ranges": ranges, "versions": versions}


def _intervals(eco: str, entry: dict) -> list[tuple]:
    out = []
    for r in entry["ranges"]:
        start = None
        is_open = False
        for ev in r["events"]:
            k, v = next(iter(ev.items()))
            if k == "introduced":
                start = None if v == "0" else parse_version(eco, v)
                is_open = True
            elif is_open:
                bound = parse_version(eco, v)
                out.append((start, bound, k == "last_affected"))
                start = None
                is_open = False
        if is_open:
            out.append((start, None, False))
    return out


def _version_in_intervals(vk: tuple, intervals: list[tuple]) -> bool:
    for start, end, inclusive in intervals:
        if start is not None and vk < start:
            continue
        if end is not None:
            if inclusive:
                if vk > end:
                    continue
            elif vk >= end:
                continue
        return True
    return False


def _min_fixed(eco: str, entry: dict, vk: tuple) -> str | None:
    best_key = None
    best_raw = None
    for r in entry["ranges"]:
        for ev in r["events"]:
            k, v = next(iter(ev.items()))
            if k != "fixed":
                continue
            try:
                fk = parse_version(eco, v)
            except InvalidVersion:
                continue
            if fk > vk and (best_key is None or fk < best_key):
                best_key, best_raw = fk, v
    return best_raw


def evaluate_entry(entry: dict, version: str) -> tuple[str, str | None]:
    """对单条（已规范化的）affected 项求值，返回 (status, fixed_version)。"""
    eco = entry["ecosystem"]
    try:
        vk = parse_version(eco, version)
    except InvalidVersion:
        return "unknown", None
    intervals = _intervals(eco, entry)
    if _version_in_intervals(vk, intervals):
        return "affected", _min_fixed(eco, entry, vk)
    for raw in entry.get("versions", []):
        if parse_version(eco, raw) == vk:
            return "affected", _min_fixed(eco, entry, vk)
    return "not_affected", None


def evaluate_advisory(affected: list[dict], ecosystem: str, package: str, version: str) -> Outcome:
    """对一条公告（规范化后的 affected 列表）与一个组件求值。"""
    if ecosystem not in ECOSYSTEMS:
        return Outcome("unknown", None, "unsupported_ecosystem")
    pkg = normalize_package(ecosystem, package)
    entries = [e for e in affected if e["ecosystem"] == ecosystem and e["package"] == pkg]
    if not entries:
        return Outcome("not_affected")
    try:
        parse_version(ecosystem, version)
    except InvalidVersion:
        return Outcome("unknown", None, "unparseable_version")
    affected = False
    fixed_candidates: list[tuple[tuple, str]] = []
    for entry in entries:
        status, fixed = evaluate_entry(entry, version)
        if status == "affected":
            affected = True
            if fixed is not None:
                fixed_candidates.append((parse_version(ecosystem, fixed), fixed))
        elif status == "unknown":
            return Outcome("unknown", None, "unparseable_version")
    if not affected:
        return Outcome("not_affected")
    fixed_version = None
    if fixed_candidates:
        fixed_candidates.sort(key=lambda x: x[0])
        fixed_version = fixed_candidates[0][1]
    return Outcome("affected", fixed_version)


def packages_of(affected: list[dict]) -> list[tuple[str, str]]:
    seen = []
    for e in affected:
        pair = (e["ecosystem"], e["package"])
        if pair not in seen:
            seen.append(pair)
    return seen
