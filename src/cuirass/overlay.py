"""发现（finding）的「有效状态」叠加层（纯函数）。

存储层的 finding.state 只有 open / fixed / closed 三种事实状态：
  - open   当前清单里仍然命中
  - fixed  由新扫描验证组件已不存在或已不在受影响区间（带 resolved_by_scan）
  - closed 非修复原因关闭（公告撤回/公告更新不再命中/资产下线）

「有效状态」是读时叠加的：open 的 finding 如果被一条已批准且未过期的例外覆盖，
有效状态就是例外类型（risk_accepted / false_positive / mitigated），
否则若已过 SLA 截止时间就是 overdue，再否则 open。fixed / closed 原样返回。
这样例外到期、撤回都不需要回写 finding，读时天然一致；持久化侧的 sweep 只负责把
过期例外的 status 落成 expired 并发事件。
"""

from __future__ import annotations

import json


def row_to_exception(row) -> dict:
    exc = dict(row)
    return exc


def exception_matches_finding(exc: dict, finding: dict, asset: dict | None) -> bool:
    if finding.get("state") != "open":
        return False
    if exc["scope_type"] == "finding":
        return exc["finding_id"] == finding["finding_id"]
    if exc["scope_type"] != "advisory":
        return False
    if exc["advisory_id"] != finding["advisory_id"]:
        return False
    if exc.get("asset_id") and exc["asset_id"] != finding["asset_id"]:
        return False
    if asset is not None:
        if exc.get("owner_team") and exc["owner_team"] != asset["owner_team"]:
            return False
        if exc.get("environment") and exc["environment"] != asset["environment"]:
            return False
    return True


def pick_exception(finding: dict, asset: dict | None, active_exceptions: list[dict]) -> dict | None:
    """选出覆盖该 finding 的生效例外；finding 级优先于公告级，同级取最近批准的。"""
    matched = [e for e in active_exceptions if exception_matches_finding(e, finding, asset)]
    if not matched:
        return None
    matched.sort(key=lambda e: (0 if e["scope_type"] == "finding" else 1, -(e.get("decided_at") or e["created_at"]), e["exception_id"]))
    return matched[0]


def effective_status(finding: dict, asset: dict | None, active_exceptions: list[dict], now: float) -> tuple[str, str | None]:
    state = finding["state"]
    if state == "fixed":
        return "fixed", None
    if state == "closed":
        return "closed", None
    exc = pick_exception(finding, asset, active_exceptions)
    if exc is not None:
        return exc["kind"], exc["exception_id"]
    due = finding.get("sla_due_at")
    if due is not None and due < now:
        return "overdue", None
    return "open", None


def exceptions_overlap(a: dict, b: dict) -> bool:
    """两条公告级例外的范围是否（可能）重叠。

    三个范围维度是「与」关系：只有存在某个维度双方都给了具体值且不相等时，两条例外才必然
    互斥；否则（每一维都至少一方是通配 None 或双方相等）保守判定为可能重叠。
    """
    if a.get("advisory_id") != b.get("advisory_id"):
        return False
    for dim in ("asset_id", "owner_team", "environment"):
        va, vb = a.get(dim), b.get(dim)
        if va is not None and vb is not None and va != vb:
            return False
    return True


def parse_data(row) -> dict:
    try:
        return json.loads(row["data"])
    except (KeyError, TypeError, ValueError):
        return {}
