"""启动引导：建首个 SLA 策略版本、首个管理员 Key（令牌写到 <db>.token）、排入首个 sweep 任务。"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .audit import append_audit
from .auth import create_key
from .ctx import AppContext
from .findings_core import current_policy
from .jobs import enqueue
from .priorities import DEFAULT_SLA_POLICY


def token_path(db_path: str) -> str:
    return str(Path(db_path).with_suffix(".token"))


def read_token_file(db_path: str) -> str | None:
    p = token_path(db_path)
    try:
        with open(p, "r", encoding="utf-8") as fh:
            tok = fh.read().strip()
        return tok or None
    except OSError:
        return None


def bootstrap(ctx: AppContext) -> None:
    now = ctx.now()
    with ctx.db.write() as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM sla_policies").fetchone()
        if row["n"] == 0:
            conn.execute(
                "INSERT INTO sla_policies(version, config, created_at, created_by) VALUES(1, ?, ?, 'system')",
                (json.dumps(DEFAULT_SLA_POLICY, sort_keys=True), round(float(now), 6)),
            )
            append_audit(conn, "system", "sla_policy.created", "1", {"config": DEFAULT_SLA_POLICY}, now)
        key_row = conn.execute("SELECT COUNT(*) AS n FROM api_keys").fetchone()
        if key_row["n"] == 0:
            created = create_key(
                conn, "system", "admin", ["*"], now,
                ctx.config.rate_capacity, ctx.config.rate_refill,
            )
            ctx.bootstrap_token = created["token"]
            ctx.admin_key_id = created["key_id"]
            path = token_path(ctx.config.db_path)
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(created["token"] + "\n")
        else:
            ctx.bootstrap_token = read_token_file(ctx.config.db_path)
            admin = conn.execute("SELECT key_id FROM api_keys WHERE name='admin' ORDER BY created_at ASC LIMIT 1").fetchone()
            ctx.admin_key_id = admin["key_id"] if admin is not None else None
        sweep = conn.execute("SELECT job_id FROM jobs WHERE kind='sweep' AND status IN ('queued','leased') LIMIT 1").fetchone()
        if sweep is None:
            enqueue(conn, "sweep", {}, dedupe_key="sweep", now=now,
                    max_attempts=ctx.config.job_max_attempts, visible_at=now)
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema', '1')")
    version, _ = current_policy(ctx.db.conn())
    assert version >= 1
