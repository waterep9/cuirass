"""发现（finding）读模型：有效状态叠加、筛选分页、总览与 SLA 报表。"""

from __future__ import annotations

import json
import sqlite3

from .errors import NotFound
from .findings_core import asset_dict, current_policy
from .overlay import effective_status, pick_exception
from .priorities import BANDS

EFFECTIVE_STATUSES = ("open", "overdue", "risk_accepted", "false_positive", "mitigated", "fixed", "closed")
EXCEPTION_KINDS = ("risk_accepted", "false_positive", "mitigated")


def load_active_exceptions(conn: sqlite3.Connection, now: float) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM exceptions WHERE status='approved' AND expires_at > ? ORDER BY decided_at ASC, exception_id ASC",
        (float(now),),
    ).fetchall()
    return [dict(r) for r in rows]


def load_assets_map(conn: sqlite3.Connection) -> dict[str, dict]:
    return {r["asset_id"]: asset_dict(r) for r in conn.execute("SELECT * FROM assets").fetchall()}


def decorate(row: dict, asset: dict | None, active_excs: list[dict], now: float) -> dict:
    eff, exc_id = effective_status(row, asset, active_excs, now)
    out = {
        "finding_id": row["finding_id"], "asset_id": row["asset_id"], "advisory_id": row["advisory_id"],
        "ecosystem": row["ecosystem"], "package": row["package"], "path": row["path"],
        "introduced_version": row["introduced_version"], "detected_version": row["detected_version"],
        "fixed_version": row["fixed_version"], "state": row["state"], "state_reason": row["state_reason"],
        "resolved_at": row["resolved_at"], "resolved_by_scan": row["resolved_by_scan"],
        "first_seen_at": row["first_seen_at"], "last_seen_at": row["last_seen_at"],
        "last_scan_id": row["last_scan_id"], "severity": row["severity"], "cvss_score": row["cvss_score"],
        "exploit_status": row["exploit_status"], "risk_score": row["risk_score"], "priority": row["priority"],
        "sla_policy_version": row["sla_policy_version"], "sla_due_at": row["sla_due_at"],
        "unverified": bool(row["unverified"]), "reopen_count": row["reopen_count"], "revision": row["revision"],
        "effective_status": eff, "exception_id": exc_id,
        "overdue": eff == "overdue",
        "sla_breached": bool(row["state"] == "fixed" and row["sla_due_at"] is not None
                             and row["resolved_at"] is not None and row["resolved_at"] > row["sla_due_at"]),
        "age_hours": round(max(0.0, (now - row["first_seen_at"]) / 3600.0), 2),
    }
    if asset is not None:
        out["asset_name"] = asset["name"]
        out["owner_team"] = asset["owner_team"]
        out["environment"] = asset["environment"]
        out["criticality"] = asset["criticality"]
        out["internet_exposed"] = asset["internet_exposed"]
    if row["state"] == "open" and row["sla_due_at"] is not None:
        out["due_in_hours"] = round((row["sla_due_at"] - now) / 3600.0, 2)
    return out


def list_findings(conn: sqlite3.Connection, now: float, *, asset_id: str | None = None,
                  advisory_id: str | None = None, priority: str | None = None, state: str | None = None,
                  effective_status: list[str] | None = None, package: str | None = None,
                  ecosystem: str | None = None, unverified: bool | None = None,
                  sort: str = "risk", limit: int = 50, offset: int = 0) -> dict:
    where = ["1=1"]
    args: list = []
    for col, val in (("asset_id", asset_id), ("advisory_id", advisory_id), ("priority", priority),
                     ("state", state), ("ecosystem", ecosystem)):
        if val is not None:
            where.append(f"{col}=?")
            args.append(val)
    if package:
        where.append("package=?")
        args.append(package)
    if unverified is not None:
        where.append("unverified=?")
        args.append(1 if unverified else 0)
    rows = [dict(r) for r in conn.execute(
        f"SELECT * FROM findings WHERE {' AND '.join(where)} ORDER BY risk_score DESC, finding_id ASC", args
    ).fetchall()]
    assets = load_assets_map(conn)
    active_excs = load_active_exceptions(conn, now)
    items = [decorate(r, assets.get(r["asset_id"]), active_excs, now) for r in rows]
    if effective_status:
        allowed = set(effective_status)
        items = [it for it in items if it["effective_status"] in allowed]
    if sort == "due":
        items.sort(key=lambda it: (it["sla_due_at"] if it["sla_due_at"] is not None else float("inf"),
                                   -it["risk_score"], it["finding_id"]))
    elif sort == "recent":
        items.sort(key=lambda it: (-it["last_seen_at"], it["finding_id"]))
    total = len(items)
    page = items[offset: offset + limit]
    return {"total": total, "limit": limit, "offset": offset, "items": page}


def get_finding_detail(conn: sqlite3.Connection, finding_id: str, now: float) -> dict:
    row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if row is None:
        raise NotFound(f"发现不存在: {finding_id}", code="finding_not_found")
    row_d = dict(row)
    assets = load_assets_map(conn)
    asset = assets.get(row_d["asset_id"])
    active_excs = load_active_exceptions(conn, now)
    out = decorate(row_d, asset, active_excs, now)
    exc = pick_exception(row_d, asset, active_excs)
    out["active_exception"] = exc
    adv_row = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (row_d["advisory_id"],)).fetchone()
    if adv_row is not None:
        d = dict(adv_row)
        out["advisory"] = {
            "advisory_id": d["advisory_id"], "revision": d["revision"], "title": d["title"],
            "severity": d["severity"], "cvss_vector": d["cvss_vector"], "cvss_score": d["cvss_score"],
            "exploit_status": d["exploit_status"], "withdrawn": bool(d["withdrawn"]),
        }
    out["asset"] = asset
    events = conn.execute(
        "SELECT * FROM events WHERE subject=? ORDER BY id ASC LIMIT 100", (finding_id,)
    ).fetchall()
    out["events"] = [
        {"id": e["id"], "ts": e["ts"], "type": e["type"], "actor": e["actor"], "data": json.loads(e["data"])}
        for e in events
    ]
    excs = conn.execute(
        "SELECT * FROM exceptions WHERE finding_id=? OR (scope_type='advisory' AND advisory_id=?) ORDER BY created_at DESC LIMIT 20",
        (finding_id, row_d["advisory_id"]),
    ).fetchall()
    out["exceptions"] = [dict(e) for e in excs]
    return out


def _aggregate(rows: list[dict]) -> dict:
    by_state = {"open": 0, "fixed": 0, "closed": 0}
    by_priority = {b: 0 for b in BANDS}
    by_eff = {"open": 0, "overdue": 0, "risk_accepted": 0, "false_positive": 0, "mitigated": 0}
    fixed_on_time = 0
    fixed_late = 0
    mttr_sum = 0.0
    mttr_n = 0
    unverified_open = 0
    for f in rows:
        st = f["state"]
        by_state[st] = by_state.get(st, 0) + 1
        if st == "open":
            by_priority[f["priority"]] = by_priority.get(f["priority"], 0) + 1
            eff = f["effective_status"]
            if eff in by_eff:
                by_eff[eff] += 1
            if f["unverified"]:
                unverified_open += 1
        elif st == "fixed":
            if f["sla_breached"]:
                fixed_late += 1
            else:
                fixed_on_time += 1
            mttr_sum += max(0.0, (f["resolved_at"] - f["first_seen_at"]) / 3600.0)
            mttr_n += 1
    resolved = fixed_on_time + fixed_late
    return {
        "by_state": by_state, "open_by_priority": by_priority, "open_by_effective_status": by_eff,
        "unverified_open": unverified_open, "fixed_on_time": fixed_on_time, "fixed_late": fixed_late,
        "open_overdue": by_eff["overdue"],
        "compliance_rate": round(fixed_on_time / resolved, 4) if resolved else None,
        "mttr_hours": round(mttr_sum / mttr_n, 2) if mttr_n else None,
        "excepted_open": by_eff["risk_accepted"] + by_eff["false_positive"] + by_eff["mitigated"],
    }


def all_decorated(conn: sqlite3.Connection, now: float) -> list[dict]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings").fetchall()]
    assets = load_assets_map(conn)
    active_excs = load_active_exceptions(conn, now)
    return [decorate(r, assets.get(r["asset_id"]), active_excs, now) for r in rows]


def overview(conn: sqlite3.Connection, now: float) -> dict:
    now = float(now)
    findings = all_decorated(conn, now)
    agg = _aggregate(findings)
    asset_rows = conn.execute("SELECT state, COUNT(*) AS n FROM assets GROUP BY state").fetchall()
    asset_counts = {"active": 0, "decommissioned": 0}
    for r in asset_rows:
        asset_counts[r["state"]] = r["n"]
    adv_rows = conn.execute("SELECT withdrawn, COUNT(*) AS n FROM advisories GROUP BY withdrawn").fetchall()
    adv = {"total_active": 0, "withdrawn": 0, "total": 0}
    for r in adv_rows:
        adv["total"] += r["n"]
        if r["withdrawn"]:
            adv["withdrawn"] = r["n"]
        else:
            adv["total_active"] = r["n"]
    scans_total = conn.execute("SELECT COUNT(*) AS n, MAX(received_at) AS last FROM scans").fetchone()
    comp_total = conn.execute("SELECT COUNT(*) AS n FROM components").fetchone()["n"]
    exc = {"pending": 0, "approved_active": 0, "approved_lazy_expired": 0, "rejected": 0, "revoked": 0, "expired": 0}
    for r in conn.execute("SELECT status, expires_at FROM exceptions").fetchall():
        st = r["status"]
        if st == "approved":
            if r["expires_at"] <= now:
                exc["approved_lazy_expired"] += 1
            else:
                exc["approved_active"] += 1
        elif st in exc:
            exc[st] += 1
    jobs = {"queued": 0, "leased": 0, "done": 0, "dead": 0}
    for r in conn.execute("SELECT status, COUNT(*) AS n FROM jobs GROUP BY status").fetchall():
        jobs[r["status"]] = r["n"]
    open_sorted = sorted([f for f in findings if f["state"] == "open"], key=lambda f: (-f["risk_score"], f["finding_id"]))
    recent_events = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 15").fetchall()
    policy_version, _ = current_policy(conn)
    return {
        "generated_at": now,
        "sla_policy_version": policy_version,
        "assets": {"total": asset_counts["active"] + asset_counts["decommissioned"], **asset_counts},
        "advisories": adv,
        "scans": {"total": scans_total["n"], "components": comp_total, "last_received_at": scans_total["last"]},
        "findings": {
            "total": len(findings),
            "by_state": agg["by_state"],
            "open_by_priority": agg["open_by_priority"],
            "open_by_effective_status": agg["open_by_effective_status"],
            "unverified_open": agg["unverified_open"],
            "excepted_open": agg["excepted_open"],
            "sla": {
                "fixed_on_time": agg["fixed_on_time"], "fixed_late": agg["fixed_late"],
                "open_overdue": agg["open_overdue"], "compliance_rate": agg["compliance_rate"],
                "mttr_hours": agg["mttr_hours"],
            },
        },
        "exceptions": exc,
        "jobs": jobs,
        "top_risks": open_sorted[:5],
        "recent_events": [
            {"id": e["id"], "ts": e["ts"], "type": e["type"], "subject": e["subject"], "actor": e["actor"],
             "data": json.loads(e["data"])} for e in recent_events
        ],
    }


def sla_report(conn: sqlite3.Connection, now: float) -> dict:
    findings = all_decorated(conn, now)
    bands: dict[str, dict] = {}
    for band in BANDS:
        subset = [f for f in findings if f["priority"] == band]
        agg = _aggregate(subset)
        bands[band] = {
            "open": agg["by_state"]["open"], "overdue": agg["open_overdue"],
            "excepted": agg["excepted_open"], "fixed_on_time": agg["fixed_on_time"],
            "fixed_late": agg["fixed_late"], "mttr_hours": agg["mttr_hours"],
            "compliance_rate": agg["compliance_rate"],
        }
    total = _aggregate(findings)
    return {
        "generated_at": float(now),
        "bands": bands,
        "totals": {
            "open": total["by_state"]["open"], "overdue": total["open_overdue"],
            "excepted": total["excepted_open"], "fixed_on_time": total["fixed_on_time"],
            "fixed_late": total["fixed_late"], "mttr_hours": total["mttr_hours"],
            "compliance_rate": total["compliance_rate"],
        },
    }


def gauge_values(conn: sqlite3.Connection, now: float) -> dict[str, float]:
    def one(sql: str, args: tuple = ()) -> int:
        return int(conn.execute(sql, args).fetchone()[0])

    return {
        "cuirass_assets_active": one("SELECT COUNT(*) FROM assets WHERE state='active'"),
        "cuirass_findings_open": one("SELECT COUNT(*) FROM findings WHERE state='open'"),
        "cuirass_findings_overdue_raw": one("SELECT COUNT(*) FROM findings WHERE state='open' AND sla_due_at IS NOT NULL AND sla_due_at < ?", (now,)),
        "cuirass_exceptions_pending": one("SELECT COUNT(*) FROM exceptions WHERE status='pending'"),
        "cuirass_jobs_queued": one("SELECT COUNT(*) FROM jobs WHERE status='queued'"),
        "cuirass_jobs_dead": one("SELECT COUNT(*) FROM jobs WHERE status='dead'"),
        "cuirass_jobs_leased": one("SELECT COUNT(*) FROM jobs WHERE status='leased'"),
    }
