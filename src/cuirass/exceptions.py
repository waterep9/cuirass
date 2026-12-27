"""例外（风险接受 / 误报 / 缓解）审批与到期回收。

规则：
  - 例外必须带到期时间（mandatory TTL）；上限由当前 SLA 策略的 exception_max_days 按
    「所覆盖发现中最严格的档位」给出——finding 级看该 finding 的档位，公告级看匹配到的
    当前 open 发现里最严格的档位；没有匹配发现不允许申请公告级例外（避免空白支票）；
  - 同一 finding 同时只能有一条 pending/approved 例外（部分唯一索引兜底）；
    同一公告的 pending/approved 例外在 (asset_id, owner_team, environment) 三维上
    不允许范围重叠（None 为通配）；
  - 职责分离：申请人不能审批自己的例外（按 API Key 的 key_id 判定，而非显示名）；
  - 审批通过只改例外自身状态，发现的「有效状态」是读时叠加（见 overlay.py），
    例外到期（expires_at <= now）后立即失效；sweep 任务负责把过期行落成 expired 并发事件/审计。
"""

from __future__ import annotations

import secrets
import sqlite3

from .audit import append_audit, emit
from .errors import Conflict, Forbidden, NotFound, Unprocessable
from .findings_core import current_policy
from .overlay import exceptions_overlap
from .priorities import BAND_RANK, ENVIRONMENTS
from .auth import Principal

EXCEPTION_KINDS = ("risk_accepted", "false_positive", "mitigated")


def _inc(metrics, name: str, n: float = 1.0) -> None:
    if metrics is not None:
        metrics.inc(name, n)


def exc_dict(row, now: float | None = None) -> dict:
    d = dict(row)
    if now is not None:
        if d["status"] == "approved" and d["expires_at"] <= now:
            d["live_status"] = "expired"
        else:
            d["live_status"] = d["status"]
    return d


def get_exception(conn: sqlite3.Connection, exception_id: str, now: float | None = None) -> dict:
    row = conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone()
    if row is None:
        raise NotFound(f"例外不存在: {exception_id}", code="exception_not_found")
    return exc_dict(row, now)


def _open_findings_matching(conn: sqlite3.Connection, advisory_id: str, asset_id: str | None,
                            owner_team: str | None, environment: str | None) -> list[dict]:
    sql = "SELECT f.* FROM findings f JOIN assets a ON a.asset_id = f.asset_id WHERE f.advisory_id=? AND f.state='open'"
    args: list = [advisory_id]
    if asset_id:
        sql += " AND f.asset_id=?"
        args.append(asset_id)
    if owner_team:
        sql += " AND a.owner_team=?"
        args.append(owner_team)
    if environment:
        sql += " AND a.environment=?"
        args.append(environment)
    return [dict(r) for r in conn.execute(sql, args).fetchall()]


def create_exception(conn: sqlite3.Connection, principal: Principal, body: dict, now: float, metrics=None) -> dict:
    now = round(float(now), 6)
    scope_type = body.get("scope_type")
    kind = body.get("kind")
    if kind not in EXCEPTION_KINDS:
        raise Unprocessable(f"未知例外类型: {kind}", code="invalid_exception_kind")
    justification = (body.get("justification") or "").strip()
    if not 10 <= len(justification) <= 2000:
        raise Unprocessable("justification 长度必须在 10..2000 字符", code="invalid_justification")
    expires_at = round(float(body["expires_at"]), 6)
    if expires_at <= now:
        raise Unprocessable("expires_at 必须晚于当前时间", code="exception_expires_in_past")

    policy_version, policy_cfg = current_policy(conn)
    finding_id = body.get("finding_id")
    advisory_id = body.get("advisory_id")
    asset_id = body.get("asset_id")
    owner_team = body.get("owner_team")
    environment = body.get("environment")
    matched_count = 0

    if environment is not None and environment not in ENVIRONMENTS:
        raise Unprocessable(f"未知 environment: {environment}", code="invalid_environment")

    if scope_type == "finding":
        if not finding_id:
            raise Unprocessable("finding 级例外必须提供 finding_id", code="finding_id_required")
        if asset_id or owner_team or environment or advisory_id:
            raise Unprocessable("finding 级例外不接受 advisory_id / 范围过滤字段", code="unexpected_fields")
        frow = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if frow is None:
            raise NotFound(f"发现不存在: {finding_id}", code="finding_not_found")
        if frow["state"] != "open":
            raise Conflict("只能对当前处于 open 的发现申请例外", code="finding_not_open", details={"state": frow["state"]})
        advisory_id = frow["advisory_id"]
        adv = conn.execute("SELECT withdrawn FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
        if adv is not None and adv["withdrawn"]:
            raise Conflict("公告已撤回，无需申请例外", code="advisory_withdrawn")
        existing = conn.execute(
            "SELECT exception_id, status FROM exceptions WHERE scope_type='finding' AND finding_id=? AND status IN ('pending','approved')",
            (finding_id,),
        ).fetchone()
        if existing is not None:
            raise Conflict("该发现已存在待审批或生效中的例外", code="exception_exists",
                           details={"exception_id": existing["exception_id"], "status": existing["status"]})
        band = frow["priority"]
        matched = [dict(frow)]
    elif scope_type == "advisory":
        if finding_id:
            raise Unprocessable("公告级例外不接受 finding_id", code="unexpected_field")
        if not advisory_id:
            raise Unprocessable("公告级例外必须提供 advisory_id", code="advisory_id_required")
        adv = conn.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
        if adv is None:
            raise NotFound(f"公告不存在: {advisory_id}", code="advisory_not_found")
        if adv["withdrawn"]:
            raise Conflict("公告已撤回，无需申请例外", code="advisory_withdrawn")
        if asset_id:
            arow = conn.execute("SELECT 1 FROM assets WHERE asset_id=?", (asset_id,)).fetchone()
            if arow is None:
                raise NotFound(f"资产不存在: {asset_id}", code="asset_not_found")
        matched = _open_findings_matching(conn, advisory_id, asset_id, owner_team, environment)
        if not matched:
            raise Conflict("该范围下没有 open 的发现，不能申请公告级例外", code="no_matching_findings")
        band = min((m["priority"] for m in matched), key=lambda b: BAND_RANK.get(b, 9))
        matched_count = len(matched)
        candidate = {
            "advisory_id": advisory_id, "asset_id": asset_id, "owner_team": owner_team, "environment": environment,
        }
        for row in conn.execute(
            "SELECT * FROM exceptions WHERE advisory_id=? AND status IN ('pending','approved')", (advisory_id,)
        ).fetchall():
            if exceptions_overlap(candidate, dict(row)):
                raise Conflict(
                    "与已有待审批/生效中的例外范围重叠", code="exception_scope_overlap",
                    details={"exception_id": row["exception_id"], "status": row["status"]},
                )
    else:
        raise Unprocessable("scope_type 必须是 finding 或 advisory", code="invalid_scope_type")

    max_days = int(policy_cfg["exception_max_days"][band])
    if expires_at > now + max_days * 86400.0 + 1e-6:
        raise Unprocessable(
            f"{band} 档例外最长 {max_days} 天", code="exception_ttl_exceeded",
            details={"band": band, "max_days": max_days},
        )

    exception_id = "exc_" + secrets.token_hex(8)
    conn.execute(
        """INSERT INTO exceptions(exception_id, scope_type, finding_id, advisory_id, asset_id, owner_team,
             environment, kind, justification, expires_at, status, requester, requester_id, created_at, revision)
           VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,1)""",
        (exception_id, scope_type, finding_id if scope_type == "finding" else None, advisory_id,
         asset_id, owner_team, environment, kind, justification, expires_at,
         principal.name, principal.key_id, now),
    )
    append_audit(conn, principal.name, "exception.requested", exception_id, {
        "scope_type": scope_type, "finding_id": finding_id, "advisory_id": advisory_id, "kind": kind,
        "expires_at": expires_at, "band": band, "max_days": max_days, "matched_findings": matched_count,
        "policy_version": policy_version, "requester_id": principal.key_id,
    }, now)
    emit(conn, "exception.requested", exception_id, principal.name, {
        "scope_type": scope_type, "finding_id": finding_id, "advisory_id": advisory_id, "kind": kind,
        "expires_at": expires_at, "band": band, "matched_findings": matched_count,
    }, now)
    _inc(metrics, "cuirass_exceptions_requested_total")
    out = exc_dict(conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone(), now)
    if scope_type == "advisory":
        out["matched_findings"] = matched_count
    return out


def decide_exception(conn: sqlite3.Connection, principal: Principal, exception_id: str, approve: bool,
                     note: str, now: float, metrics=None) -> dict:
    now = round(float(now), 6)
    row = conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone()
    if row is None:
        raise NotFound(f"例外不存在: {exception_id}", code="exception_not_found")
    if row["status"] != "pending":
        raise Conflict("例外已决策，不能重复审批", code="exception_already_decided", details={"status": row["status"]})
    if row["requester_id"] == principal.key_id:
        raise Forbidden("申请人不能审批自己提交的例外（职责分离）", code="self_approval_forbidden")
    if note is not None and len(note) > 500:
        raise Unprocessable("审批意见最长 500 字符", code="note_too_long")
    status = "approved" if approve else "rejected"
    conn.execute(
        "UPDATE exceptions SET status=?, reviewer=?, review_note=?, decided_at=?, revision=revision+1 WHERE exception_id=? AND status='pending'",
        (status, principal.name, (note or None), now, exception_id),
    )
    action = "exception.approved" if approve else "exception.rejected"
    append_audit(conn, principal.name, action, exception_id, {
        "kind": row["kind"], "scope_type": row["scope_type"], "finding_id": row["finding_id"],
        "advisory_id": row["advisory_id"], "expires_at": row["expires_at"], "note": note or "",
        "requester": row["requester"], "reviewer_id": principal.key_id,
    }, now)
    emit(conn, action, exception_id, principal.name, {
        "kind": row["kind"], "scope_type": row["scope_type"], "advisory_id": row["advisory_id"],
        "finding_id": row["finding_id"], "expires_at": row["expires_at"],
    }, now)
    _inc(metrics, "cuirass_exceptions_approved_total" if approve else "cuirass_exceptions_rejected_total")
    return exc_dict(conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone(), now)


def revoke_exception(conn: sqlite3.Connection, principal: Principal, exception_id: str, note: str,
                     now: float, metrics=None) -> dict:
    now = round(float(now), 6)
    row = conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone()
    if row is None:
        raise NotFound(f"例外不存在: {exception_id}", code="exception_not_found")
    if row["status"] not in ("pending", "approved"):
        raise Conflict("只有待审批或生效中的例外可以撤回", code="exception_not_active", details={"status": row["status"]})
    if note is not None and len(note) > 500:
        raise Unprocessable("撤回说明最长 500 字符", code="note_too_long")
    conn.execute(
        "UPDATE exceptions SET status='revoked', revoked_at=?, revision=revision+1 WHERE exception_id=? AND status IN ('pending','approved')",
        (now, exception_id),
    )
    append_audit(conn, principal.name, "exception.revoked", exception_id, {
        "previous_status": row["status"], "kind": row["kind"], "scope_type": row["scope_type"],
        "note": note or "", "actor_id": principal.key_id,
    }, now)
    emit(conn, "exception.revoked", exception_id, principal.name, {
        "previous_status": row["status"], "kind": row["kind"], "scope_type": row["scope_type"],
    }, now)
    _inc(metrics, "cuirass_exceptions_revoked_total")
    return exc_dict(conn.execute("SELECT * FROM exceptions WHERE exception_id=?", (exception_id,)).fetchone(), now)


def expire_exceptions(conn: sqlite3.Connection, now: float, metrics=None, actor: str = "sweeper") -> dict:
    now = round(float(now), 6)
    rows = conn.execute(
        "SELECT * FROM exceptions WHERE status='approved' AND expires_at <= ? ORDER BY exception_id", (now,)
    ).fetchall()
    ids: list[str] = []
    for r in rows:
        conn.execute(
            "UPDATE exceptions SET status='expired', expired_at=?, revision=revision+1 WHERE exception_id=? AND status='approved'",
            (now, r["exception_id"]),
        )
        ids.append(r["exception_id"])
        append_audit(conn, actor, "exception.expired", r["exception_id"], {
            "kind": r["kind"], "scope_type": r["scope_type"], "finding_id": r["finding_id"],
            "advisory_id": r["advisory_id"], "expires_at": r["expires_at"],
        }, now)
        emit(conn, "exception.expired", r["exception_id"], actor, {
            "kind": r["kind"], "scope_type": r["scope_type"], "advisory_id": r["advisory_id"],
            "finding_id": r["finding_id"], "expires_at": r["expires_at"],
        }, now)
        _inc(metrics, "cuirass_exceptions_expired_total")
    return {"expired": len(ids), "ids": ids}


def list_exceptions(conn: sqlite3.Connection, now: float, *, status: str | None = None, kind: str | None = None,
                    advisory_id: str | None = None, finding_id: str | None = None, scope_type: str | None = None,
                    limit: int = 100, offset: int = 0) -> dict:
    where = ["1=1"]
    args: list = []
    for col, val in (("status", status), ("kind", kind), ("advisory_id", advisory_id),
                     ("finding_id", finding_id), ("scope_type", scope_type)):
        if val is not None:
            where.append(f"{col}=?")
            args.append(val)
    clause = " WHERE " + " AND ".join(where)
    total = conn.execute(f"SELECT COUNT(*) AS n FROM exceptions{clause}", args).fetchone()["n"]
    rows = conn.execute(
        f"SELECT * FROM exceptions{clause} ORDER BY created_at DESC, exception_id ASC LIMIT ? OFFSET ?",
        [*args, limit, offset],
    ).fetchall()
    return {"total": total, "limit": limit, "offset": offset, "items": [exc_dict(r, now) for r in rows]}
