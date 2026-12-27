"""漏洞公告（advisory）目录：规范化发布、版本单调、撤回，以及公告变更后的重评估。

要点：
  - 公告以 (advisory_id, revision) 单调递增发布；同 revision 同内容幂等重放，
    同 revision 异内容 409 advisory_conflict，低 revision 409 stale_revision；
  - 内容摘要 content_sha 覆盖规范化后的全部语义字段（不含 revision 自身），
    服务端永远重新计算 CVSS 分数与规范化 affected，不信任客户端提交的派生值；
  - 撤回（withdrawn=true）时立即关闭该公告下所有 open 发现（state=closed,
    reason=advisory_withdrawn），并清空包名倒排索引，不再参与后续扫描匹配；
  - 发布/更新非撤回公告时，为「持有受影响包组件的资产」入队 reeval 任务（按
    advisory+asset 去重），由 worker 在租约保护下重算发现：新增命中 → opened，
    不再命中 → closed(no_longer_affected)，仍在命中 → 更新风险与 SLA（只收紧）。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from .audit import append_audit, canonical, emit
from .cvss import CvssError, score_and_severity
from .errors import Conflict, NotFound, Unprocessable
from .findings_core import apply_finding, asset_dict, close_finding, current_policy
from .jobs import enqueue
from .matching import MatchSpecError, evaluate_advisory, normalize_affected_entry, packages_of
from .priorities import EXPLOIT_LEVELS, SEVERITY_SCORE

SEVERITIES = ("low", "medium", "high", "critical")
MAX_AFFECTED_ENTRIES = 200


def _inc(metrics, name: str, n: float = 1.0) -> None:
    if metrics is not None:
        metrics.inc(name, n)


def advisory_to_dict(row) -> dict:
    d = dict(row)
    d["withdrawn"] = bool(d["withdrawn"])
    d["refs"] = json.loads(d["refs"])
    d["affected"] = json.loads(d["affected"])
    return d


def _normalize_advisory(body: dict) -> tuple[dict, list[dict]]:
    advisory_id = body["advisory_id"]
    revision = body["revision"]
    if not isinstance(revision, int) or isinstance(revision, bool) or revision < 1:
        raise Unprocessable("revision 必须是 >=1 的整数", code="invalid_revision")
    title = (body.get("title") or "").strip()
    if not title or len(title) > 200:
        raise Unprocessable("title 必须为 1..200 字符", code="invalid_title")
    summary = body.get("summary") or ""
    if len(summary) > 2000:
        raise Unprocessable("summary 超过 2000 字符", code="invalid_summary")
    exploit_status = body.get("exploit_status") or "none"
    if exploit_status not in EXPLOIT_LEVELS:
        raise Unprocessable(f"未知 exploit_status: {exploit_status}", code="invalid_exploit_status")
    published_at = float(body["published_at"])
    modified_at = float(body.get("modified_at") if body.get("modified_at") is not None else published_at)
    if modified_at < published_at:
        raise Unprocessable("modified_at 不能早于 published_at", code="invalid_timestamps")
    withdrawn = bool(body.get("withdrawn", False))
    references = body.get("references") or []
    if not isinstance(references, list) or len(references) > 20 or any(not isinstance(r, str) or len(r) > 500 for r in references):
        raise Unprocessable("references 最多 20 条且每条 <=500 字符", code="invalid_references")

    cvss_vector = body.get("cvss_vector")
    severity = body.get("severity")
    if cvss_vector is not None:
        try:
            score, derived = score_and_severity(cvss_vector)
        except CvssError as exc:
            raise Unprocessable(f"cvss_vector 非法: {exc}", code="invalid_cvss_vector")
        if severity is not None and severity != derived:
            raise Unprocessable(
                f"severity 与 CVSS 向量不一致（向量得分 {score} → {derived}）",
                code="severity_vector_mismatch",
                details={"derived_severity": derived, "provided_severity": severity, "score": score},
            )
        severity = derived
    else:
        if withdrawn and severity is None:
            severity = "medium"
        elif severity not in SEVERITIES:
            raise Unprocessable("必须提供 cvss_vector 或 severity（low/medium/high/critical）", code="severity_required")
        score = float(SEVERITY_SCORE[severity])

    raw_affected = body.get("affected") or []
    if not isinstance(raw_affected, list) or len(raw_affected) > MAX_AFFECTED_ENTRIES:
        raise Unprocessable(f"affected 最多 {MAX_AFFECTED_ENTRIES} 项", code="invalid_affected")
    affected: list[dict] = []
    seen_pairs: set[tuple[str, str]] = set()
    for raw in raw_affected:
        try:
            entry = normalize_affected_entry(raw)
        except MatchSpecError as exc:
            raise Unprocessable(f"affected 非法: {exc}", code="invalid_affected", details={"reason": str(exc)})
        pair = (entry["ecosystem"], entry["package"])
        if pair in seen_pairs:
            raise Unprocessable(f"affected 中同一 (ecosystem, package) 重复: {pair}", code="duplicate_affected_package")
        seen_pairs.add(pair)
        affected.append(entry)
    if not withdrawn and not affected:
        raise Unprocessable("非撤回公告至少需要一条 affected", code="affected_required")

    content = {
        "advisory_id": advisory_id, "title": title, "summary": summary, "severity": severity,
        "cvss_vector": cvss_vector, "cvss_score": score, "exploit_status": exploit_status,
        "published_at": round(published_at, 6), "modified_at": round(modified_at, 6),
        "withdrawn": withdrawn, "refs": references, "affected": affected,
    }
    content_sha = hashlib.sha256(canonical(content).encode("utf-8")).hexdigest()
    return {**content, "revision": revision, "content_sha": content_sha}, affected


def upsert_advisory(conn: sqlite3.Connection, actor: str, body: dict, now: float, *,
                    metrics=None, max_attempts: int = 5) -> dict:
    advisory_id = body["advisory_id"]
    content, affected = _normalize_advisory(body)
    revision = content["revision"]
    content_sha = content["content_sha"]
    existing = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    if existing is not None:
        if revision == existing["revision"]:
            if content_sha == existing["content_sha"]:
                return {
                    "replayed": True, "advisory_id": advisory_id, "revision": revision,
                    "content_sha": content_sha, "jobs_enqueued": 0, "closed_findings": 0,
                    "advisory": advisory_to_dict(existing),
                }
            raise Conflict(
                "同一 revision 的公告内容不一致", code="advisory_conflict",
                details={"advisory_id": advisory_id, "revision": revision},
            )
        if revision < existing["revision"]:
            raise Conflict(
                "公告 revision 必须单调递增", code="stale_revision",
                details={"advisory_id": advisory_id, "current_revision": existing["revision"]},
            )

    now = round(float(now), 6)
    created = existing is None
    if created:
        conn.execute(
            """INSERT INTO advisories(advisory_id, revision, content_sha, title, summary, severity, cvss_vector,
                 cvss_score, exploit_status, published_at, modified_at, withdrawn, refs, affected, created_at, updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (advisory_id, revision, content_sha, content["title"], content["summary"], content["severity"],
             content["cvss_vector"], content["cvss_score"], content["exploit_status"], content["published_at"],
             content["modified_at"], 1 if content["withdrawn"] else 0, json.dumps(content["refs"], ensure_ascii=False),
             json.dumps(affected, ensure_ascii=False), now, now),
        )
    else:
        conn.execute(
            """UPDATE advisories SET revision=?, content_sha=?, title=?, summary=?, severity=?, cvss_vector=?,
                 cvss_score=?, exploit_status=?, published_at=?, modified_at=?, withdrawn=?, refs=?, affected=?,
                 updated_at=? WHERE advisory_id=?""",
            (revision, content_sha, content["title"], content["summary"], content["severity"],
             content["cvss_vector"], content["cvss_score"], content["exploit_status"], content["published_at"],
             content["modified_at"], 1 if content["withdrawn"] else 0, json.dumps(content["refs"], ensure_ascii=False),
             json.dumps(affected, ensure_ascii=False), now, advisory_id),
        )

    pairs = packages_of(affected)
    conn.execute("DELETE FROM advisory_packages WHERE advisory_id=?", (advisory_id,))
    if not content["withdrawn"]:
        conn.executemany(
            "INSERT INTO advisory_packages(advisory_id, ecosystem, package) VALUES(?,?,?)",
            [(advisory_id, eco, pkg) for eco, pkg in pairs],
        )

    jobs_enqueued = 0
    closed_findings = 0
    if content["withdrawn"]:
        open_rows = conn.execute(
            "SELECT * FROM findings WHERE advisory_id=? AND state='open'", (advisory_id,)
        ).fetchall()
        for r in open_rows:
            close_finding(conn, dict(r), "closed", "advisory_withdrawn", now, actor=actor, metrics=metrics)
            closed_findings += 1
    else:
        asset_ids: set[str] = set()
        for eco, pkg in pairs:
            for r in conn.execute("SELECT DISTINCT asset_id FROM components WHERE ecosystem=? AND package=?", (eco, pkg)).fetchall():
                asset_ids.add(r["asset_id"])
        for aid in sorted(asset_ids):
            job_id = enqueue(
                conn, "reeval_asset_advisory", {"asset_id": aid, "advisory_id": advisory_id},
                dedupe_key=f"reeval:{advisory_id}:{aid}", now=now, max_attempts=max_attempts,
            )
            if job_id is not None:
                jobs_enqueued += 1

    action = ("advisory.created" if created else "advisory.updated") if not content["withdrawn"] else "advisory.withdrawn"
    append_audit(conn, actor, action, advisory_id, {
        "revision": revision, "content_sha": content_sha, "severity": content["severity"],
        "cvss_score": content["cvss_score"], "withdrawn": content["withdrawn"],
        "packages": [f"{e}/{p}" for e, p in pairs], "jobs_enqueued": jobs_enqueued,
        "closed_findings": closed_findings,
    }, now)
    emit(conn, "advisory.updated", advisory_id, actor, {
        "revision": revision, "created": created, "withdrawn": content["withdrawn"],
        "severity": content["severity"], "jobs_enqueued": jobs_enqueued, "closed_findings": closed_findings,
    }, now)
    _inc(metrics, "cuirass_advisories_upserted_total")
    row = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    return {
        "replayed": False, "advisory_id": advisory_id, "revision": revision, "content_sha": content_sha,
        "jobs_enqueued": jobs_enqueued, "closed_findings": closed_findings, "advisory": advisory_to_dict(row),
    }


def get_advisory(conn: sqlite3.Connection, advisory_id: str) -> dict:
    row = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    if row is None:
        raise NotFound(f"公告不存在: {advisory_id}", code="advisory_not_found")
    return advisory_to_dict(row)


def list_advisories(conn: sqlite3.Connection, *, ecosystem: str | None = None, package: str | None = None,
                    severity: str | None = None, exploit_status: str | None = None,
                    withdrawn: bool | None = None, q: str | None = None,
                    limit: int = 50, offset: int = 0) -> dict:
    where = ["1=1"]
    args: list = []
    if ecosystem or package:
        sub = ["1=1"]
        if ecosystem:
            sub.append("ap.ecosystem=?")
            args.append(ecosystem)
        if package:
            sub.append("ap.package=?")
            args.append(package)
        where.append(f"a.advisory_id IN (SELECT ap.advisory_id FROM advisory_packages ap WHERE {' AND '.join(sub)})")
    if severity:
        where.append("a.severity=?")
        args.append(severity)
    if exploit_status:
        where.append("a.exploit_status=?")
        args.append(exploit_status)
    if withdrawn is not None:
        where.append("a.withdrawn=?")
        args.append(1 if withdrawn else 0)
    if q:
        where.append("(a.advisory_id LIKE ? OR a.title LIKE ?)")
        args.extend([f"%{q}%", f"%{q}%"])
    clause = " WHERE " + " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) AS n FROM advisories a{clause}", args).fetchone()["n"]
    rows = conn.execute(
        f"SELECT a.* FROM advisories a{clause} ORDER BY a.cvss_score DESC, a.advisory_id ASC LIMIT ? OFFSET ?",
        [*args, limit, offset],
    ).fetchall()
    items = []
    for r in rows:
        d = advisory_to_dict(r)
        items.append({
            "advisory_id": d["advisory_id"], "revision": d["revision"], "title": d["title"],
            "severity": d["severity"], "cvss_score": d["cvss_score"], "cvss_vector": d["cvss_vector"],
            "exploit_status": d["exploit_status"], "withdrawn": d["withdrawn"],
            "published_at": d["published_at"], "modified_at": d["modified_at"],
            "packages": [{"ecosystem": e["ecosystem"], "package": e["package"]} for e in d["affected"]],
        })
    return {"total": total, "limit": limit, "offset": offset, "items": items}


def reeval_asset_advisory(conn: sqlite3.Connection, asset_id: str, advisory_id: str, now: float, *,
                          actor: str = "worker", metrics=None) -> dict:
    """重算「某资产 × 某公告」的发现集合（幂等）。"""
    counts = {"opened": 0, "updated": 0, "reopened": 0, "closed": 0, "unchanged": 0}
    asset_row = conn.execute("SELECT * FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
    if asset_row is None or asset_row["state"] != "active":
        return {**counts, "skipped": "asset_inactive"}
    adv_row = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
    if adv_row is None:
        return {**counts, "skipped": "advisory_missing"}
    asset = asset_dict(asset_row)
    adv = dict(adv_row)
    adv["withdrawn"] = bool(adv["withdrawn"])
    affected = json.loads(adv["affected"])
    now = round(float(now), 6)

    open_rows = [dict(r) for r in conn.execute(
        "SELECT * FROM findings WHERE asset_id=? AND advisory_id=? AND state='open'", (asset_id, advisory_id)
    ).fetchall()]
    if adv["withdrawn"]:
        for row in open_rows:
            close_finding(conn, row, "closed", "advisory_withdrawn", now, actor=actor, metrics=metrics)
            counts["closed"] += 1
        return counts

    pairs = set(packages_of(affected))
    comps = [dict(r) for r in conn.execute("SELECT * FROM components WHERE asset_id=?", (asset_id,)).fetchall()]
    matched_slots: set[tuple] = set()
    for comp in comps:
        if (comp["ecosystem"], comp["package"]) not in pairs:
            continue
        outcome = evaluate_advisory(affected, comp["ecosystem"], comp["package"], comp["version"])
        _inc(metrics, "cuirass_match_evaluations_total")
        if outcome.status in ("affected", "unknown"):
            slot = (comp["ecosystem"], comp["package"], comp["path"])
            matched_slots.add(slot)
            action = apply_finding(conn, asset, adv, comp, outcome.fixed_version, now, scan_id=None, actor=actor, metrics=metrics)
            counts[action] += 1
    for row in open_rows:
        if (row["ecosystem"], row["package"], row["path"]) not in matched_slots:
            close_finding(conn, row, "closed", "no_longer_affected", now, actor=actor, scan_id=None, metrics=metrics)
            counts["closed"] += 1
    return counts


def active_policy_cfg(conn: sqlite3.Connection) -> dict:
    _, cfg = current_policy(conn)
    return cfg
