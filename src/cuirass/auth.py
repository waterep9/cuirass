"""API Key 认证、作用域与进程内令牌桶限流。

- Key 明文形如 `cr_<key_id>.<secret>`，服务端只存 key_id、前缀与 sha256(明文)，
  明文只在创建时返回一次；比较用 hmac.compare_digest。
- 作用域是粗粒度能力集合：`*` 代表全部；`read` 覆盖所有 GET；写操作各自独立。
- 令牌桶放在进程内存（单进程部署下无锁竞争、也不让每个请求多开一个写事务），
  配置（容量 / 速率）随 Key 存在库里，鉴权时传入；进程重启后桶重新灌满。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass

from .audit import append_audit
from .errors import Conflict, Forbidden, NotFound, Unauthorized, Unprocessable

SCOPES = (
    "*",
    "read",
    "assets:write",
    "advisories:write",
    "scans:write",
    "exceptions:write",
    "exceptions:approve",
    "ops:write",
)
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class Principal:
    key_id: str
    name: str
    scopes: tuple[str, ...]

    def has(self, scope: str) -> bool:
        return "*" in self.scopes or scope in self.scopes


def require(principal: Principal, scope: str) -> None:
    if not principal.has(scope):
        raise Forbidden(f"缺少所需作用域: {scope}", code="insufficient_scope", details={"required_scope": scope})


def _secret_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_key(conn: sqlite3.Connection, actor: str, name: str, scopes: list[str], now: float,
               rate_capacity: float, rate_refill: float) -> dict:
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise Unprocessable("name 必须匹配 ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", code="invalid_key_name")
    if not isinstance(scopes, list) or not scopes:
        raise Unprocessable("scopes 必须是非空数组", code="invalid_scopes")
    clean: list[str] = []
    for s in scopes:
        if s not in SCOPES:
            raise Unprocessable(f"未知作用域: {s}", code="invalid_scopes")
        if s not in clean:
            clean.append(s)
    if "*" in clean:
        clean = ["*"]
    if isinstance(rate_capacity, bool) or not isinstance(rate_capacity, (int, float)) or not (1 <= rate_capacity <= 1_000_000):
        raise Unprocessable("rate_capacity 必须在 1..1000000", code="invalid_rate")
    if isinstance(rate_refill, bool) or not isinstance(rate_refill, (int, float)) or not (0.01 <= rate_refill <= 1_000_000):
        raise Unprocessable("rate_refill 必须在 0.01..1000000", code="invalid_rate")
    key_id = "k" + secrets.token_hex(6)
    prefix = f"cr_{key_id}"
    secret = secrets.token_urlsafe(24)
    token = f"{prefix}.{secret}"
    conn.execute(
        "INSERT INTO api_keys(key_id, prefix, secret_sha256, name, scopes, rate_capacity, rate_refill, created_at) VALUES(?,?,?,?,?,?,?,?)",
        (key_id, prefix, _secret_digest(token), name, json.dumps(clean), float(rate_capacity), float(rate_refill), round(float(now), 6)),
    )
    append_audit(conn, actor, "key.created", key_id, {"name": name, "scopes": clean}, now)
    return {"key_id": key_id, "name": name, "scopes": clean, "token": token,
            "rate_capacity": float(rate_capacity), "rate_refill": float(rate_refill)}


def list_keys(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute("SELECT key_id, prefix, name, scopes, rate_capacity, rate_refill, created_at, revoked_at FROM api_keys ORDER BY created_at ASC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["scopes"] = json.loads(d["scopes"])
        out.append(d)
    return out


def revoke_key(conn: sqlite3.Connection, actor: str, key_id: str, now: float) -> dict:
    row = conn.execute("SELECT * FROM api_keys WHERE key_id = ?", (key_id,)).fetchone()
    if row is None:
        raise NotFound("API Key 不存在", code="key_not_found")
    if row["revoked_at"] is not None:
        raise Conflict("API Key 已吊销", code="key_already_revoked")
    conn.execute("UPDATE api_keys SET revoked_at = ? WHERE key_id = ?", (round(float(now), 6), key_id))
    append_audit(conn, actor, "key.revoked", key_id, {"name": row["name"]}, now)
    return {"key_id": key_id, "revoked_at": round(float(now), 6)}


def authenticate(conn: sqlite3.Connection, authorization: str | None) -> tuple[Principal, float, float]:
    """返回 (Principal, rate_capacity, rate_refill)；失败抛 401。"""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise Unauthorized("缺少 Authorization: Bearer <token>", code="missing_credentials")
    token = authorization[7:].strip()
    if not token.startswith("cr_") or "." not in token:
        raise Unauthorized("API Key 格式无效", code="invalid_credentials")
    prefix, _secret = token.split(".", 1)
    row = conn.execute("SELECT * FROM api_keys WHERE prefix = ?", (prefix,)).fetchone()
    if row is None or not hmac.compare_digest(row["secret_sha256"], _secret_digest(token)):
        raise Unauthorized("API Key 无效", code="invalid_credentials")
    if row["revoked_at"] is not None:
        raise Unauthorized("API Key 已吊销", code="key_revoked")
    principal = Principal(key_id=row["key_id"], name=row["name"], scopes=tuple(json.loads(row["scopes"])))
    return principal, float(row["rate_capacity"]), float(row["rate_refill"])


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}

    def consume(self, key_id: str, capacity: float, refill: float, now: float) -> tuple[bool, float]:
        cap = max(1.0, float(capacity))
        rate = max(1e-4, float(refill))
        with self._lock:
            bucket = self._buckets.get(key_id)
            if bucket is None:
                tokens, ts = cap, now
            else:
                tokens, ts = bucket[0], bucket[1]
                tokens = min(cap, tokens + max(0.0, now - ts) * rate)
            if tokens >= 1.0:
                tokens -= 1.0
                allowed, retry_after = True, 0.0
            else:
                allowed, retry_after = False, (1.0 - tokens) / rate
            self._buckets[key_id] = [tokens, now]
            return allowed, retry_after

    def reset(self, key_id: str | None = None) -> None:
        with self._lock:
            if key_id is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key_id, None)
