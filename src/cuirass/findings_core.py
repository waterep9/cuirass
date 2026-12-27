"""发现（finding）的核心状态转换：开启 / 更新 / 重开 / 关闭 / 重新定级。

所有入口（扫描摄入、公告重评估任务、资产变更、资产下线）都汇聚到这里，保证
优先级公式、SLA 收紧规则、事件与指标只实现一份。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from .audit import emit, canonical
from .matching import packages_of
from .priorities import BAND_RANK, compute_priority

POLICY_CACHE: dict[str, tuple[int, dict]] = {}


def current_policy(conn: sqlite3.Connection) -> tuple[int, dict]:
    row = conn.execute("SELECT version, config FROM sla_policies ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        raise RuntimeError("sla_policies 未初始化")
    return int(row["version"]), json.loads(row["config"])


def finding_id_for(asset_id: str, advisory_id: str, ecosystem: str, package: str, path: str) -> str:
    raw = canonical([asset_id, advisory_id, ecosystem, package, path])
    return "f" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:19]


def _inc(metrics, name: str, n: float = 1.0) -> None:
    if metrics is not None:
        metrics.inc(name, n)


def asset_dict(row) -> dict:
    d = dict(row)
    d["internet_exposed"] = bool(d["internet_exposed"])
    if isinstance(d.get("tags"), str):
        try:
            d["tags"] = json.loads(d["tags"])
        except ValueError:
            d["tags"] = {}
    return d


def advisory_dict(row) -> dict:
    d = dict(row)
    d["withdrawn"] = bool(d["withdrawn"])
    d["refs"] = json.loads(d["refs"])
    d["affected"] = json.loads(d["affected"])
    return d


def apply_finding(conn: sqlite3.Connection, asset: dict, adv: dict, comp: dict, fixed_version: str | None,
                  now: float, *, scan_id: str | None = None, actor: str = "system", metrics=None) -> str:
    """对一个「命中公告的组件槽位」落库，返回 opened / reopened / updated / unchanged。"""
    where = (comp["ecosystem"], comp["package"], comp["path"])
    existing = conn.execute(
        "SELECT * FROM findings WHERE asset_id=? AND advisory_id=? AND ecosystem=? AND package=? AND path=?",
        (asset["asset_id"], adv["advisory_id"], where[0], where[1], where[2]),
    ).fetchone()
    policy_version, policy_cfg = current_policy(conn)
    risk, band = compute_priority(
        adv["cvss_score"], adv["severity"], adv["exploit_status"],
        asset["criticality"], asset["environment"], bool(asset["internet_exposed"]),
    )
    unverified = 0 if comp.get("version_valid", 1) else 1
    now = round(float(now), 6)

    if existing is None:
        fid = finding_id_for(asset["asset_id"], adv["advisory_id"], where[0], where[1], where[2])
        due = round(now + policy_cfg["bands"][band]["hours"] * 3600.0, 6)
        conn.execute(
            """INSERT INTO findings(finding_id, asset_id, advisory_id, ecosystem, package, path,
                 introduced_version, detected_version, fixed_version, state, state_reason, resolved_at,
                 resolved_by_scan, first_seen_at, last_seen_at, last_scan_id, severity, cvss_score,
                 exploit_status, risk_score, priority, sla_policy_version, sla_due_at, unverified,
                 reopen_count, overdue_notified_at, revision)
               VALUES(?,?,?,?,?,?,?,?,?,'open',NULL,NULL,NULL,?,?,?,?,?,?,?,?,?,?,?,0,NULL,1)""",
            (fid, asset["asset_id"], adv["advisory_id"], where[0], where[1], where[2],
             comp["version"], comp["version"], fixed_version, now, now, scan_id,
             adv["severity"], adv["cvss_score"], adv["exploit_status"], risk, band, policy_version, due, unverified),
        )
        emit(conn, "finding.opened", fid, actor, {
            "asset_id": asset["asset_id"], "advisory_id": adv["advisory_id"], "ecosystem": where[0],
            "package": where[1], "version": comp["version"], "priority": band, "risk_score": risk,
            "sla_due_at": due, "fixed_version": fixed_version, "unverified": bool(unverified),
        }, now)
        _inc(metrics, "cuirass_findings_opened_total")
        return "opened"

    fid = existing["finding_id"]
    if existing["state"] == "open":
        old_band = existing["priority"]
        old_due = existing["sla_due_at"]
        new_due, new_policy_version = old_due, existing["sla_policy_version"]
        escalated = BAND_RANK[band] < BAND_RANK[old_band]
        if escalated or old_due is None:
            candidate = round(now + policy_cfg["bands"][band]["hours"] * 3600.0, 6)
            new_due = candidate if old_due is None else min(old_due, candidate)
            new_policy_version = policy_version
        changed: list[str] = []
        if existing["detected_version"] != comp["version"]:
            changed.append("detected_version")
        if existing["priority"] != band:
            changed.append("priority")
        if existing["exploit_status"] != adv["exploit_status"]:
            changed.append("exploit_status")
        if bool(existing["unverified"]) != bool(unverified):
            changed.append("unverified")
        if existing["fixed_version"] != fixed_version:
            changed.append("fixed_version")
        if old_due != new_due:
            changed.append("sla_due_at")
        if not changed and (scan_id is None or existing["last_scan_id"] == scan_id):
            return "unchanged"
        conn.execute(
            """UPDATE findings SET detected_version=?, fixed_version=?, last_seen_at=?,
                 last_scan_id=COALESCE(?, last_scan_id), severity=?, cvss_score=?, exploit_status=?,
                 risk_score=?, priority=?, sla_policy_version=?, sla_due_at=?, unverified=?,
                 revision=revision+1 WHERE finding_id=?""",
            (comp["version"], fixed_version, now, scan_id, adv["severity"], adv["cvss_score"],
             adv["exploit_status"], risk, band, new_policy_version, new_due, unverified, fid),
        )
        if changed:
            emit(conn, "finding.updated", fid, actor, {
                "changes": changed, "priority": band, "previous_priority": old_band,
                "risk_score": risk, "sla_due_at": new_due, "band_escalated": escalated,
            }, now)
            return "updated"
        return "unchanged"

    # fixed / closed -> reopen：SLA 从现在重新计时；保留 first_seen_at 与 reintroduced 版本
    due = round(now + policy_cfg["bands"][band]["hours"] * 3600.0, 6)
    conn.execute(
        """UPDATE findings SET state='open', state_reason=NULL, resolved_at=NULL, resolved_by_scan=NULL,
             detected_version=?, fixed_version=?, last_seen_at=?, last_scan_id=COALESCE(?, last_scan_id),
             severity=?, cvss_score=?, exploit_status=?, risk_score=?, priority=?,
             sla_policy_version=?, sla_due_at=?, unverified=?, reopen_count=reopen_count+1,
             overdue_notified_at=NULL, revision=revision+1 WHERE finding_id=?""",
        (comp["version"], fixed_version, now, scan_id, adv["severity"], adv["cvss_score"],
         adv["exploit_status"], risk, band, policy_version, due, unverified, fid),
    )
    emit(conn, "finding.reopened", fid, actor, {
        "previous_state": existing["state"], "previous_reason": existing["state_reason"],
        "priority": band, "risk_score": risk, "sla_due_at": due, "reopen_count": existing["reopen_count"] + 1,
    }, now)
    _inc(metrics, "cuirass_findings_reopened_total")
    return "reopened"


def close_finding(conn: sqlite3.Connection, row: dict, new_state: str, reason: str, now: float,
                  *, actor: str, scan_id: str | None = None, metrics=None) -> None:
    now = round(float(now), 6)
    conn.execute(
        """UPDATE findings SET state=?, state_reason=?, resolved_at=?, resolved_by_scan=?,
             last_seen_at=?, unverified=0, revision=revision+1 WHERE finding_id=?""",
        (new_state, reason, now, scan_id, now, row["finding_id"]),
    )
    event_type = "finding.fixed" if new_state == "fixed" else "finding.closed"
    emit(conn, event_type, row["finding_id"], actor, {
        "reason": reason, "asset_id": row["asset_id"], "advisory_id": row["advisory_id"],
        "priority": row["priority"], "resolved_by_scan": scan_id,
    }, now)
    _inc(metrics, "cuirass_findings_fixed_total" if new_state == "fixed" else "cuirass_findings_closed_total")


def reprioritize_asset_findings(conn: sqlite3.Connection, asset: dict, now: float, *, actor: str, metrics=None) -> int:
    """资产上下文（criticality / environment / internet_exposed）变化后重算开放发现。

    SLA 只收紧不放宽：分档升级 → 截止时间取 min(旧, now + 新档 SLA)；降级只更新优先级标签。
    """
    rows = conn.execute("SELECT * FROM findings WHERE asset_id=? AND state='open'", (asset["asset_id"],)).fetchall()
    if not rows:
        return 0
    policy_version, policy_cfg = current_policy(conn)
    changed_count = 0
    now = round(float(now), 6)
    for row in rows:
        risk, band = compute_priority(
            row["cvss_score"], row["severity"], row["exploit_status"],
            asset["criticality"], asset["environment"], bool(asset["internet_exposed"]),
        )
        escalated = BAND_RANK[band] < BAND_RANK[row["priority"]]
        old_due = row["sla_due_at"]
        new_due, new_pv = old_due, row["sla_policy_version"]
        if escalated or old_due is None:
            candidate = round(now + policy_cfg["bands"][band]["hours"] * 3600.0, 6)
            new_due = candidate if old_due is None else min(old_due, candidate)
            new_pv = policy_version
        if risk == row["risk_score"] and band == row["priority"] and new_due == old_due:
            continue
        conn.execute(
            "UPDATE findings SET risk_score=?, priority=?, sla_policy_version=?, sla_due_at=?, revision=revision+1 WHERE finding_id=?",
            (risk, band, new_pv, new_due, row["finding_id"]),
        )
        emit(conn, "finding.updated", row["finding_id"], actor, {
            "changes": ["priority", "risk_score", "sla_due_at"],
            "priority": band, "previous_priority": row["priority"], "risk_score": risk,
            "sla_due_at": new_due, "band_escalated": escalated, "reason": "asset_context_changed",
        }, now)
        changed_count += 1
    return changed_count


__all__ = [
    "current_policy", "finding_id_for", "asset_dict", "advisory_dict",
    "apply_finding", "close_finding", "reprioritize_asset_findings", "packages_of",
]
