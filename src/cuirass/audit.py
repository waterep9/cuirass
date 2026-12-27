"""审计哈希链与领域事件流。

审计链：hash = sha256(prev | ts | actor | action | target | detail_json)，detail_json 是对
落库字符串本身做哈希（不是重建 JSON），ts 用 round(ts, 6) 后按 %.6f 参与，避免浮点表示漂移。
事件流：events 表记录领域事件（finding.opened / exception.approved / job.dead ...），
与业务写在同一事务里，供控制台「最近活动」和按 subject 追溯使用。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3


def canonical(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append_audit(conn: sqlite3.Connection, actor: str, action: str, target: str, detail: dict | None, now: float) -> int:
    row = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row is not None else "genesis"
    ts = round(float(now), 6)
    detail_json = canonical(detail or {})
    payload = f"{prev}|{ts:.6f}|{actor}|{action}|{target}|{detail_json}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO audit_log(ts, actor, action, target, detail, prev_hash, hash) VALUES(?,?,?,?,?,?,?)",
        (ts, actor, action, target, detail_json, prev, digest),
    )
    return int(cur.lastrowid)


def verify_chain(conn: sqlite3.Connection) -> dict:
    prev = "genesis"
    checked = 0
    for row in conn.execute("SELECT id, ts, actor, action, target, detail, prev_hash, hash FROM audit_log ORDER BY id ASC"):
        payload = f"{prev}|{row['ts']:.6f}|{row['actor']}|{row['action']}|{row['target']}|{row['detail']}"
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if row["prev_hash"] != prev or digest != row["hash"]:
            return {"ok": False, "checked": checked, "broken_at": int(row["id"])}
        prev = row["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None}


def emit(conn: sqlite3.Connection, type_: str, subject: str | None, actor: str, data: dict, now: float) -> int:
    cur = conn.execute(
        "INSERT INTO events(ts, type, subject, actor, data) VALUES(?,?,?,?,?)",
        (round(float(now), 6), type_, subject, actor, canonical(data)),
    )
    return int(cur.lastrowid)


def list_events(conn: sqlite3.Connection, since_id: int = 0, subject: str | None = None,
                type_: str | None = None, limit: int = 50) -> list[dict]:
    sql = "SELECT * FROM events WHERE id > ?"
    args: list = [since_id]
    if subject:
        sql += " AND subject = ?"
        args.append(subject)
    if type_:
        sql += " AND type = ?"
        args.append(type_)
    sql += " ORDER BY id ASC LIMIT ?"
    args.append(limit)
    return [
        {"id": r["id"], "ts": r["ts"], "type": r["type"], "subject": r["subject"],
         "actor": r["actor"], "data": json.loads(r["data"])}
        for r in conn.execute(sql, args).fetchall()
    ]


def list_audit(conn: sqlite3.Connection, limit: int = 100, offset: int = 0, action: str | None = None) -> dict:
    where = ""
    args: list = []
    if action:
        where = " WHERE action = ?"
        args.append(action)
    total = conn.execute(f"SELECT COUNT(*) AS n FROM audit_log{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"SELECT id, ts, actor, action, target, detail, prev_hash, hash FROM audit_log{where} ORDER BY id DESC LIMIT ? OFFSET ?",
        [*args, limit, offset],
    ).fetchall()
    items = [dict(r) for r in rows]
    for it in items:
        try:
            it["detail"] = json.loads(it["detail"])
        except ValueError:
            pass
    return {"total": total, "limit": limit, "offset": offset, "items": items}
