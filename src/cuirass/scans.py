"""扫描快照摄入：组件清单整资产替换 + 同步匹配公告 + 发现状态对账（全部在一个写事务内）。

一致性模型：
  - 每个资产维护一份「组件清单快照」，由 (asset_id, ecosystem, package, path) 唯一确定一个槽位；
  - `scan_id` 全局唯一：重放同 scan_id 且摘要一致 → 幂等返回；摘要或资产不一致 → 409；
  - 每个资产的 `scanned_at` 必须严格递增：迟到/乱序的旧快照被 409 stale_scan 拒绝，
    防止用旧清单把已经修复的发现「扫回去」；
  - 同一扫描里重复槽位（同生态+包+路径）版本不一致 → 422 duplicate_component（fail-closed，
    不猜哪个版本是真的）；版本一致则合并；
  - 版本无法解析的组件照常入库（version_valid=0），命中公告时建立 unverified=1 的发现，
    不静默丢弃。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from .audit import append_audit, canonical, emit
from .errors import Conflict, NotFound, Unprocessable
from .findings_core import apply_finding, asset_dict, close_finding
from .matching import evaluate_advisory
from .versions import ECOSYSTEMS, InvalidVersion, normalize_package, parse_version

MAX_PATH_LEN = 300


def _inc(metrics, name: str, n: float = 1.0) -> None:
    if metrics is not None:
        metrics.inc(name, n)


def _norm_components(raw_components: list[dict], max_components: int, metrics) -> dict[tuple, dict]:
    seen: dict[tuple, dict] = {}
    for raw in raw_components:
        eco = raw.get("ecosystem", "")
        if eco not in ECOSYSTEMS:
            raise Unprocessable(f"不支持的生态: {eco}", code="unsupported_ecosystem", details={"ecosystem": eco})
        pkg_raw = raw.get("package", "")
        if not isinstance(pkg_raw, str) or not pkg_raw.strip() or len(pkg_raw) > 200:
            raise Unprocessable("package 非法", code="invalid_component")
        pkg = normalize_package(eco, pkg_raw)
        path = raw.get("path") or ""
        if not isinstance(path, str) or len(path) > MAX_PATH_LEN:
            raise Unprocessable("path 过长", code="invalid_component")
        version = (raw.get("version") or "").strip()
        if not version or len(version) > 128:
            raise Unprocessable("version 非法", code="invalid_component")
        try:
            parse_version(eco, version)
            valid = 1
        except InvalidVersion:
            valid = 0
        key = (eco, pkg, path)
        comp = {
            "ecosystem": eco, "package": pkg, "path": path, "version": version,
            "direct": 1 if raw.get("direct", True) else 0,
            "purl": (raw.get("purl") or None), "version_valid": valid,
        }
        prev = seen.get(key)
        if prev is not None:
            if prev["version"] != version:
                raise Unprocessable(
                    "同一资产同一槽位出现多个版本（请用 path 区分或修正清单）",
                    code="duplicate_component",
                    details={"ecosystem": eco, "package": pkg, "path": path, "versions": [prev["version"], version]},
                )
            prev["direct"] = max(prev["direct"], comp["direct"])
            if prev["purl"] is None:
                prev["purl"] = comp["purl"]
            continue
        seen[key] = comp
    if len(seen) > max_components:
        raise Unprocessable(f"单次扫描组件数超过上限 {max_components}", code="too_many_components")
    return seen


def scan_digest(scan_id: str, asset_id: str, scanner: str, scanned_at: float, comps: dict[tuple, dict]) -> str:
    payload = {
        "scan_id": scan_id, "asset_id": asset_id, "scanner": scanner,
        "scanned_at": round(float(scanned_at), 6),
        "components": sorted([k[0], k[1], k[2], c["version"], c["direct"], c["purl"]] for k, c in comps.items()),
    }
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def ingest_scan(conn: sqlite3.Connection, actor: str, body: dict, now: float, *,
                max_components: int = 5000, metrics=None) -> dict:
    scan_id = body["scan_id"]
    asset_id = body["asset_id"]
    scanner = body["scanner"]
    scanned_at = round(float(body["scanned_at"]), 6)

    asset_row = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if asset_row is None:
        raise NotFound(f"资产不存在: {asset_id}", code="asset_not_found")
    asset = asset_dict(asset_row)
    if asset["state"] != "active":
        raise Conflict("资产已下线，拒绝摄入扫描", code="asset_inactive")

    comps = _norm_components(body.get("components") or [], max_components, metrics)
    digest = scan_digest(scan_id, asset_id, scanner, scanned_at, comps)

    existing = conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
    if existing is not None:
        if existing["asset_id"] == asset_id and existing["digest"] == digest:
            return {
                "replayed": True, "scan_id": scan_id, "asset_id": asset_id, "seq": existing["seq"],
                "digest": digest, "component_count": existing["component_count"],
                "opened": existing["opened"], "updated": existing["updated"], "fixed": existing["fixed"],
                "reopened": existing["reopened"], "unchanged": 0,
            }
        raise Conflict("scan_id 已存在但内容或资产不一致", code="scan_id_conflict", details={"scan_id": scan_id})

    last_scanned = asset_row["last_scanned_at"]
    if last_scanned is not None and scanned_at <= float(last_scanned):
        raise Conflict(
            "扫描时间不晚于资产当前最新扫描（拒绝乱序/迟到快照）",
            code="stale_scan",
            details={"scanned_at": scanned_at, "last_scanned_at": float(last_scanned), "last_scan_id": asset_row["last_scan_id"]},
        )

    now = round(float(now), 6)
    # 1. 整资产替换组件清单
    conn.execute("DELETE FROM components WHERE asset_id=?", (asset_id,))
    conn.executemany(
        """INSERT INTO components(asset_id, ecosystem, package, path, version, direct, purl, version_valid,
             first_seen_scan, last_seen_scan) VALUES(?,?,?,?,?,?,?,?,?,?)""",
        [(asset_id, c["ecosystem"], c["package"], c["path"], c["version"], c["direct"], c["purl"],
          c["version_valid"], scan_id, scan_id) for c in comps.values()],
    )

    # 2. 针对清单涉及的 (生态, 包) 拉候选公告
    pairs = sorted({(c["ecosystem"], c["package"]) for c in comps.values()})
    candidates: dict[tuple, list[tuple[dict, list]]] = {}
    for eco, pkg in pairs:
        rows = conn.execute(
            """SELECT a.* FROM advisory_packages ap JOIN advisories a ON a.advisory_id = ap.advisory_id
               WHERE ap.ecosystem=? AND ap.package=? AND a.withdrawn=0""",
            (eco, pkg),
        ).fetchall()
        if rows:
            candidates[(eco, pkg)] = [(dict(r), json.loads(r["affected"])) for r in rows]

    # 3. 匹配
    affected_slots: dict[tuple, tuple[dict, dict, str | None]] = {}
    for comp in comps.values():
        for adv, affected in candidates.get((comp["ecosystem"], comp["package"]), []):
            outcome = evaluate_advisory(affected, comp["ecosystem"], comp["package"], comp["version"])
            _inc(metrics, "cuirass_match_evaluations_total")
            if outcome.status in ("affected", "unknown"):
                slot = (adv["advisory_id"], comp["ecosystem"], comp["package"], comp["path"])
                affected_slots[slot] = (comp, adv, outcome.fixed_version)

    counts = {"opened": 0, "updated": 0, "reopened": 0, "fixed": 0, "unchanged": 0}

    # 4. 对账：仍在影响的槽位 → 落库；曾经 open 但已不在影响集合 → fixed（由本次扫描验证）
    open_rows = [dict(r) for r in conn.execute("SELECT * FROM findings WHERE asset_id=? AND state='open'", (asset_id,)).fetchall()]
    for row in open_rows:
        slot = (row["advisory_id"], row["ecosystem"], row["package"], row["path"])
        if slot not in affected_slots:
            close_finding(conn, row, "fixed", "no_longer_detected", now, actor=actor, scan_id=scan_id, metrics=metrics)
            counts["fixed"] += 1
    for comp, adv, fixed_version in affected_slots.values():
        action = apply_finding(conn, asset, adv, comp, fixed_version, now, scan_id=scan_id, actor=actor, metrics=metrics)
        counts[action] += 1

    # 5. 扫描记录与资产指针
    seq = int(asset_row["scan_seq"]) + 1
    unverified_n = sum(1 for c in comps.values() if not c["version_valid"])
    conn.execute(
        """INSERT INTO scans(scan_id, asset_id, scanner, scanned_at, received_at, component_count, digest, seq,
             opened, updated, fixed, reopened, unverified) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (scan_id, asset_id, scanner, scanned_at, now, len(comps), digest, seq,
         counts["opened"], counts["updated"], counts["fixed"], counts["reopened"], unverified_n),
    )
    conn.execute(
        "UPDATE assets SET last_scan_id=?, last_scanned_at=?, scan_seq=?, updated_at=? WHERE asset_id=?",
        (scan_id, scanned_at, seq, now, asset_id),
    )
    append_audit(conn, actor, "scan.ingested", scan_id, {
        "asset_id": asset_id, "scanner": scanner, "scanned_at": scanned_at, "component_count": len(comps),
        "digest": digest, "counts": counts, "unverified_components": unverified_n,
    }, now)
    emit(conn, "scan.ingested", scan_id, actor, {
        "asset_id": asset_id, "component_count": len(comps), "counts": counts, "seq": seq,
        "unverified_components": unverified_n,
    }, now)
    _inc(metrics, "cuirass_scans_ingested_total")
    _inc(metrics, "cuirass_scan_components_total", len(comps))
    return {
        "replayed": False, "scan_id": scan_id, "asset_id": asset_id, "seq": seq, "digest": digest,
        "component_count": len(comps), **counts, "unverified_components": unverified_n,
    }


def list_scans(conn: sqlite3.Connection, *, asset_id: str | None = None, limit: int = 50, offset: int = 0) -> dict:
    where = ""
    args: list = []
    if asset_id:
        where = " WHERE asset_id=?"
        args.append(asset_id)
    total = conn.execute(f"SELECT COUNT(*) AS n FROM scans{where}", args).fetchone()["n"]
    rows = conn.execute(f"SELECT * FROM scans{where} ORDER BY received_at DESC, seq DESC LIMIT ? OFFSET ?", [*args, limit, offset]).fetchall()
    return {"total": total, "limit": limit, "offset": offset, "items": [dict(r) for r in rows]}


def get_scan(conn: sqlite3.Connection, scan_id: str) -> dict:
    row = conn.execute("SELECT * FROM scans WHERE scan_id=?", (scan_id,)).fetchone()
    if row is None:
        raise NotFound(f"扫描不存在: {scan_id}", code="scan_not_found")
    return dict(row)
