"""SLA 策略版本管理：只追加不可变版本，新版本作用于之后新开/重开/升级的发现。"""

from __future__ import annotations

import json
import sqlite3

from .audit import append_audit, emit
from .errors import Unprocessable
from .priorities import validate_sla_policy


def policy_dict(row) -> dict:
    d = dict(row)
    d["config"] = json.loads(d["config"])
    return d


def list_policies(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT * FROM sla_policies ORDER BY version ASC").fetchall()
    return [policy_dict(r) for r in rows]


def get_active_policy(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT * FROM sla_policies ORDER BY version DESC LIMIT 1").fetchone()
    return policy_dict(row)


def create_policy(conn: sqlite3.Connection, actor: str, config: dict, now: float) -> dict:
    try:
        clean = validate_sla_policy(config)
    except ValueError as exc:
        raise Unprocessable(f"SLA 策略非法: {exc}", code="invalid_sla_policy", details={"reason": str(exc)})
    row = conn.execute("SELECT MAX(version) AS v FROM sla_policies").fetchone()
    version = int(row["v"] or 0) + 1
    now_r = round(float(now), 6)
    conn.execute(
        "INSERT INTO sla_policies(version, config, created_at, created_by) VALUES(?,?,?,?)",
        (version, json.dumps(clean, sort_keys=True), now_r, actor),
    )
    append_audit(conn, actor, "sla_policy.created", str(version), {"config": clean}, now)
    emit(conn, "sla_policy.created", f"policy:{version}", actor, {"version": version, "config": clean}, now)
    out = policy_dict(conn.execute("SELECT * FROM sla_policies WHERE version=?", (version,)).fetchone())
    out["previous_version"] = version - 1 if version > 1 else None
    return out
