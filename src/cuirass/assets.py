"""资产（被保护的软件资产：服务 / 仓库 / 镜像 / 主机）与资产生命周期。"""

from __future__ import annotations

import json
import sqlite3

from .audit import append_audit, emit
from .errors import Conflict, NotFound, Unprocessable
from .findings_core import asset_dict, close_finding, reprioritize_asset_findings
from .overlay import effective_status

UPDATABLE = ("name", "owner_team", "criticality", "environment", "internet_exposed", "tags")
CONTEXT_FIELDS = ("criticality", "environment", "internet_exposed")


def create_asset(conn: sqlite3.Connection, actor: str, body: dict, now: float, metrics=None) -> dict:
    asset_id = body["asset_id"]
    exists = conn.execute("SELECT 1 FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if exists is not None:
        raise Conflict(f"资产已存在: {asset_id}", code="asset_exists")
    now = round(float(now), 6)
    conn.execute(
        """INSERT INTO assets(asset_id, kind, name, owner_team, criticality, environment, internet_exposed,
             tags, state, revision, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,'active',1,?,?)""",
        (asset_id, body["kind"], body["name"], body["owner_team"], body["criticality"], body["environment"],
         1 if body.get("internet_exposed") else 0, json.dumps(body.get("tags") or {}, ensure_ascii=False), now, now),
    )
    append_audit(conn, actor, "asset.created", asset_id, {
        "kind": body["kind"], "owner_team": body["owner_team"], "criticality": body["criticality"],
        "environment": body["environment"], "internet_exposed": bool(body.get("internet_exposed")),
    }, now)
    emit(conn, "asset.created", asset_id, actor, {"owner_team": body["owner_team"], "criticality": body["criticality"]}, now)
    return get_asset(conn, asset_id)


def get_asset(conn: sqlite3.Connection, asset_id: str) -> dict:
    row = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if row is None:
        raise NotFound(f"资产不存在: {asset_id}", code="asset_not_found")
    return asset_dict(row)


def _get_asset_row(conn: sqlite3.Connection, asset_id: str) -> dict:
    row = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if row is None:
        raise NotFound(f"资产不存在: {asset_id}", code="asset_not_found")
    return dict(row)


def update_asset(conn: sqlite3.Connection, actor: str, asset_id: str, patch: dict, now: float, metrics=None) -> dict:
    row = _get_asset_row(conn, asset_id)
    if row["state"] != "active":
        raise Conflict("已下线资产不可修改", code="asset_decommissioned")
    if "revision" in patch and patch["revision"] is not None and int(patch["revision"]) != row["revision"]:
        raise Conflict(
            "资产 revision 已变化（乐观并发冲突）",
            code="revision_conflict",
            details={"current_revision": row["revision"], "provided_revision": patch["revision"]},
        )
    fields = {k: v for k, v in patch.items() if k != "revision" and k in UPDATABLE and v is not None}
    if not fields:
        raise Unprocessable("没有可更新的字段（name/owner_team/criticality/environment/internet_exposed/tags）", code="empty_update")
    current = asset_dict(row)
    changes: dict[str, list] = {}
    for k, v in fields.items():
        if k == "internet_exposed":
            v = bool(v)
        if k == "tags":
            v = dict(v)
        if current[k] != v:
            changes[k] = [current[k], v]
    if not changes:
        return {"asset": current, "changed_fields": [], "reprioritized": 0}
    now = round(float(now), 6)
    sets = ", ".join(f"{k}=?" for k in changes)
    values = []
    for k, (_, new) in changes.items():
        if k == "internet_exposed":
            values.append(1 if new else 0)
        elif k == "tags":
            values.append(json.dumps(new, ensure_ascii=False))
        else:
            values.append(new)
    conn.execute(
        f"UPDATE assets SET {sets}, revision=revision+1, updated_at=? WHERE asset_id=?",
        (*values, now, asset_id),
    )
    append_audit(conn, actor, "asset.updated", asset_id, {"changes": {k: v[1] for k, v in changes.items()}, "fields": sorted(changes)}, now)
    emit(conn, "asset.updated", asset_id, actor, {"fields": sorted(changes)}, now)
    updated = get_asset(conn, asset_id)
    reprioritized = 0
    if any(k in changes for k in CONTEXT_FIELDS):
        reprioritized = reprioritize_asset_findings(conn, updated, now, actor=actor, metrics=metrics)
    return {"asset": updated, "changed_fields": sorted(changes), "reprioritized": reprioritized}


def decommission_asset(conn: sqlite3.Connection, actor: str, asset_id: str, now: float, metrics=None) -> dict:
    row = _get_asset_row(conn, asset_id)
    if row["state"] != "active":
        raise Conflict("资产已下线", code="asset_already_decommissioned")
    now = round(float(now), 6)
    open_rows = conn.execute("SELECT * FROM findings WHERE asset_id=? AND state='open'", (asset_id,)).fetchall()
    for r in open_rows:
        close_finding(conn, dict(r), "closed", "asset_decommissioned", now, actor=actor, metrics=metrics)
    conn.execute(
        "UPDATE assets SET state='decommissioned', decommissioned_at=?, revision=revision+1, updated_at=? WHERE asset_id=?",
        (now, now, asset_id),
    )
    append_audit(conn, actor, "asset.decommissioned", asset_id, {"closed_findings": len(open_rows)}, now)
    emit(conn, "asset.decommissioned", asset_id, actor, {"closed_findings": len(open_rows)}, now)
    return {"asset": get_asset(conn, asset_id), "closed_findings": len(open_rows)}


def list_assets(conn: sqlite3.Connection, now: float, *, state: str | None = None,
                owner_team: str | None = None, environment: str | None = None,
                criticality: str | None = None) -> list[dict]:
    sql = "SELECT * FROM assets WHERE 1=1"
    args: list = []
    for col, val in (("state", state), ("owner_team", owner_team), ("environment", environment), ("criticality", criticality)):
        if val is not None:
            sql += f" AND {col}=?"
            args.append(val)
    sql += " ORDER BY asset_id ASC"
    rows = conn.execute(sql, args).fetchall()
    assets = [asset_dict(r) for r in rows]
    if not assets:
        return []
    comp_counts = {r["asset_id"]: r["n"] for r in conn.execute("SELECT asset_id, COUNT(*) AS n FROM components GROUP BY asset_id")}
    asset_map = {a["asset_id"]: a for a in assets}
    active_exc = [dict(r) for r in conn.execute(
        "SELECT * FROM exceptions WHERE status='approved' AND expires_at > ?", (float(now),)
    ).fetchall()]
    findings = conn.execute("SELECT finding_id, asset_id, advisory_id, state, sla_due_at FROM findings").fetchall()
    stats: dict[str, dict] = {a["asset_id"]: {"findings_open": 0, "findings_overdue": 0, "findings_excepted": 0,
                                              "findings_fixed": 0, "findings_closed": 0, "top_priority": None} for a in assets}
    rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    for f in findings:
        if f["asset_id"] not in stats:
            continue
        st = stats[f["asset_id"]]
        if f["state"] == "open":
            st["findings_open"] += 1
            eff, _ = effective_status(dict(f), asset_map[f["asset_id"]], active_exc, now)
            if eff == "overdue":
                st["findings_overdue"] += 1
            elif eff in ("risk_accepted", "false_positive", "mitigated"):
                st["findings_excepted"] += 1
        elif f["state"] == "fixed":
            st["findings_fixed"] += 1
        else:
            st["findings_closed"] += 1
    for r in conn.execute("SELECT asset_id, priority FROM findings WHERE state='open'"):
        if r["asset_id"] in stats:
            cur = stats[r["asset_id"]]["top_priority"]
            if cur is None or rank.get(r["priority"], 9) < rank.get(cur, 9):
                stats[r["asset_id"]]["top_priority"] = r["priority"]
    out = []
    for a in assets:
        item = dict(a)
        item["components_count"] = comp_counts.get(a["asset_id"], 0)
        item.update(stats[a["asset_id"]])
        out.append(item)
    return out


def get_asset_detail(conn: sqlite3.Connection, asset_id: str, now: float) -> dict:
    asset = get_asset(conn, asset_id)
    comp_n = conn.execute("SELECT COUNT(*) AS n FROM components WHERE asset_id=?", (asset_id,)).fetchone()["n"]
    asset["components_count"] = comp_n
    components = [dict(r) for r in conn.execute(
        "SELECT * FROM components WHERE asset_id=? ORDER BY ecosystem, package, path", (asset_id,)
    ).fetchall()]
    for c in components:
        c["direct"] = bool(c["direct"])
        c["version_valid"] = bool(c["version_valid"])
    scans = [dict(r) for r in conn.execute(
        "SELECT * FROM scans WHERE asset_id=? ORDER BY seq DESC LIMIT 10", (asset_id,)
    ).fetchall()]
    open_facts = [dict(r) for r in conn.execute(
        "SELECT finding_id, advisory_id, state, sla_due_at, priority FROM findings WHERE asset_id=?", (asset_id,)
    ).fetchall()]
    active_exc = [dict(r) for r in conn.execute(
        "SELECT * FROM exceptions WHERE status='approved' AND expires_at > ?", (float(now),)
    ).fetchall()]
    summary = {"open": 0, "overdue": 0, "excepted": 0, "fixed": 0, "closed": 0}
    for f in open_facts:
        if f["state"] == "open":
            summary["open"] += 1
            eff, _ = effective_status(f, asset, active_exc, now)
            if eff == "overdue":
                summary["overdue"] += 1
            elif eff in ("risk_accepted", "false_positive", "mitigated"):
                summary["excepted"] += 1
        elif f["state"] == "fixed":
            summary["fixed"] += 1
        else:
            summary["closed"] += 1
    return {"asset": asset, "components": components, "scans": scans, "finding_summary": summary}
