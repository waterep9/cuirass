"""SQLite 租约队列原语：入队（去重）、领取（回收过期租约）、失败退避、死信。

语义与取舍：
  - `dedupe_key` 仅在「排队中」去重（部分唯一索引 WHERE status='queued'）：正在执行的任务
    不阻止再次入队，避免执行期间发生的新变更被吞掉；被领取的任务若执行期间又入队，
    会在完成后再次执行一次（幂等处理器读的是最新状态）。
  - 领取时 `attempts+1` 并发放随机 `lease_token`；处理器在同一个写事务里
    「复核 token → 执行业务 → 标记 done」，要么全部提交要么全部回滚，租约丢失时
    业务副作用一并回滚（不会出现「已完成但租约被抢」的双写）。
  - 过期租约由下一次领取回收：未达上限重新排队（立即可见），已达上限转 dead。
  - 退避：base * 2^(attempts-1)（首次失败后等一个 base），封顶 1 小时。
"""

from __future__ import annotations

import secrets
import sqlite3

from .audit import canonical, emit


def enqueue(conn: sqlite3.Connection, kind: str, payload: dict, *, now: float,
            dedupe_key: str | None = None, max_attempts: int = 5,
            visible_at: float | None = None) -> int | None:
    vis = float(now if visible_at is None else visible_at)
    try:
        cur = conn.execute(
            """INSERT INTO jobs(kind, payload, dedupe_key, status, attempts, max_attempts, visible_at, created_at, updated_at)
               VALUES(?,?,?,'queued',0,?,?,?,?)""",
            (kind, canonical(payload), dedupe_key, int(max_attempts), vis, float(now), float(now)),
        )
        return int(cur.lastrowid)
    except sqlite3.IntegrityError:
        return None


def claim(conn: sqlite3.Connection, owner: str, now: float, lease_seconds: float) -> dict | None:
    now = float(now)
    expired = conn.execute(
        "SELECT job_id, attempts, max_attempts FROM jobs WHERE status='leased' AND lease_until < ?",
        (now,),
    ).fetchall()
    for r in expired:
        if r["attempts"] >= r["max_attempts"]:
            conn.execute(
                """UPDATE jobs SET status='dead', finished_at=?, updated_at=?, lease_owner=NULL,
                     lease_token=NULL, lease_until=NULL, last_error=COALESCE(last_error, 'lease_expired')
                   WHERE job_id=?""",
                (now, now, r["job_id"]),
            )
            emit(conn, "job.dead", f"job:{r['job_id']}", owner,
                 {"job_id": r["job_id"], "attempts": r["attempts"], "reason": "lease_expired"}, now)
        else:
            conn.execute(
                """UPDATE jobs SET status='queued', visible_at=?, updated_at=?, lease_owner=NULL,
                     lease_token=NULL, lease_until=NULL, last_error='lease_expired'
                   WHERE job_id=?""",
                (now, now, r["job_id"]),
            )
    cand = conn.execute(
        "SELECT job_id FROM jobs WHERE status='queued' AND visible_at <= ? ORDER BY visible_at ASC, job_id ASC LIMIT 1",
        (now,),
    ).fetchone()
    if cand is None:
        return None
    token = secrets.token_hex(12)
    cur = conn.execute(
        """UPDATE jobs SET status='leased', lease_owner=?, lease_token=?, lease_until=?,
             attempts=attempts+1, updated_at=? WHERE job_id=? AND status='queued'""",
        (owner, token, now + lease_seconds, now, cand["job_id"]),
    )
    if cur.rowcount != 1:
        return None
    row = conn.execute("SELECT * FROM jobs WHERE job_id=?", (cand["job_id"],)).fetchone()
    return dict(row)


def fail(conn: sqlite3.Connection, job: dict, error: str, now: float, backoff_base: float) -> str:
    """把已领取的任务按尝试次数重新入队或转入死信；返回新状态 queued / dead。"""
    now = float(now)
    attempts = int(job["attempts"])
    max_attempts = int(job["max_attempts"])
    if attempts >= max_attempts:
        conn.execute(
            """UPDATE jobs SET status='dead', finished_at=?, updated_at=?, lease_owner=NULL,
                 lease_token=NULL, lease_until=NULL, last_error=? WHERE job_id=?""",
            (now, now, error[:500], job["job_id"]),
        )
        return "dead"
    delay = min(backoff_base * (2 ** (attempts - 1)), 3600.0)
    conn.execute(
        """UPDATE jobs SET status='queued', visible_at=?, updated_at=?, lease_owner=NULL,
             lease_token=NULL, lease_until=NULL, last_error=? WHERE job_id=?""",
        (now + delay, now, error[:500], job["job_id"]),
    )
    return "queued"


def job_dict(row) -> dict:
    d = dict(row)
    return d
