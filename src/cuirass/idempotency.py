"""Idempotency-Key 幂等闸门（与业务写、审计、响应落在同一事务）。

语义：
  - 键按 (principal, key) 唯一；指纹 = method + path + sha256(raw_body)；
  - 同键同指纹 → 原样重放已存响应（带 Idempotent-Replay: true）；
  - 同键异指纹 → 409 idempotency_conflict；
  - 业务处理抛错时整个写事务回滚，不留幂等记录（客户端可修正后重试）。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3

from .audit import canonical
from .errors import Conflict

MAX_KEY_LEN = 128


def body_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def validate_key(key: str | None) -> str | None:
    if key is None:
        return None
    key = key.strip()
    if not key or len(key) > MAX_KEY_LEN:
        raise Conflict("Idempotency-Key 长度必须在 1..128 之间", code="invalid_idempotency_key")
    return key


def lookup(conn: sqlite3.Connection, principal_id: str, key: str, method: str, path: str, body_sha: str):
    row = conn.execute(
        "SELECT * FROM idempotency WHERE principal = ? AND key = ?", (principal_id, key)
    ).fetchone()
    if row is None:
        return None
    if row["method"] != method or row["path"] != path or row["body_sha256"] != body_sha:
        raise Conflict(
            "同一 Idempotency-Key 被用于不同的请求（方法/路径/请求体指纹不一致）",
            code="idempotency_conflict",
            details={"key": key},
        )
    return row


def store(conn: sqlite3.Connection, principal_id: str, key: str, method: str, path: str,
          body_sha: str, status: int, payload: dict, now: float) -> None:
    conn.execute(
        "INSERT INTO idempotency(principal, key, method, path, body_sha256, status, response, created_at) VALUES(?,?,?,?,?,?,?,?)",
        (principal_id, key, method, path, body_sha, status, canonical(payload), round(float(now), 6)),
    )


def replay_payload(row) -> dict:
    return json.loads(row["response"])
