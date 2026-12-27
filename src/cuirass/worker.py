"""后台 worker：租约领取 → 同一写事务内复核令牌、执行任务、标记完成。

任务类型：
  - reeval_asset_advisory：公告发布/更新后重算某资产对该公告的发现集合；
  - sweep：过期例外落库、对逾期未修发现发出一次性 finding.sla_breached 事件、排入下一次 sweep。
"""

from __future__ import annotations

import json
import sqlite3
import threading

from . import jobs
from .advisories import reeval_asset_advisory
from .audit import emit
from .ctx import AppContext
from .errors import LeaseLost
from .exceptions import expire_exceptions


def run_sweep(conn: sqlite3.Connection, ctx: AppContext, now: float, actor: str = "sweeper") -> dict:
    expired = expire_exceptions(conn, now, metrics=ctx.metrics, actor=actor)
    now_r = round(float(now), 6)
    overdue_rows = conn.execute(
        "SELECT finding_id, asset_id, advisory_id, priority, sla_due_at FROM findings WHERE state='open' AND sla_due_at IS NOT NULL AND sla_due_at < ? AND overdue_notified_at IS NULL",
        (now_r,),
    ).fetchall()
    for r in overdue_rows:
        conn.execute("UPDATE findings SET overdue_notified_at=? WHERE finding_id=?", (now_r, r["finding_id"]))
        emit(conn, "finding.sla_breached", r["finding_id"], actor, {
            "asset_id": r["asset_id"], "advisory_id": r["advisory_id"], "priority": r["priority"],
            "sla_due_at": r["sla_due_at"],
        }, now_r)
    jobs.enqueue(
        conn, "sweep", {}, dedupe_key="sweep", now=now_r, max_attempts=ctx.config.job_max_attempts,
        visible_at=now_r + ctx.config.sweep_interval,
    )
    return {"expired_exceptions": expired["expired"], "expired_ids": expired["ids"], "overdue_notified": len(overdue_rows)}


def process_next(ctx: AppContext, owner: str = "worker") -> bool:
    """领取并处理一个到期任务；没有可处理任务返回 False。"""
    now = ctx.now()
    with ctx.db.write() as conn:
        job = jobs.claim(conn, owner, now, ctx.config.lease_seconds)
    if job is None:
        return False
    job_id = job["job_id"]
    token = job["lease_token"]
    try:
        with ctx.db.write() as conn:
            cur = conn.execute(
                "SELECT * FROM jobs WHERE job_id=? AND status='leased' AND lease_token=?", (job_id, token)
            ).fetchone()
            if cur is None:
                raise LeaseLost()
            now2 = ctx.now()
            payload = json.loads(cur["payload"])
            kind = cur["kind"]
            if kind == "reeval_asset_advisory":
                result = reeval_asset_advisory(
                    conn, payload["asset_id"], payload["advisory_id"], now2, actor=owner, metrics=ctx.metrics
                )
            elif kind == "sweep":
                result = run_sweep(conn, ctx, now2, actor=owner)
            else:
                raise ValueError(f"unknown_job_kind:{kind}")
            conn.execute(
                "UPDATE jobs SET status='done', finished_at=?, updated_at=?, lease_owner=NULL, lease_token=NULL, lease_until=NULL, last_error=NULL WHERE job_id=? AND lease_token=?",
                (round(float(now2), 6), round(float(now2), 6), job_id, token),
            )
            del result
        ctx.metrics.inc("cuirass_jobs_processed_total")
        return True
    except LeaseLost:
        return True
    except Exception as exc:  # noqa: BLE001 - 任务失败必须落库，不能带走 worker
        err = f"{type(exc).__name__}: {exc}"[:500]
        with ctx.db.write() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
            if row is not None and row["status"] == "leased" and row["lease_token"] == token:
                status = jobs.fail(conn, dict(row), err, ctx.now(), ctx.config.job_backoff)
                ctx.metrics.inc("cuirass_jobs_failed_total")
                if status == "dead":
                    emit(conn, "job.dead", f"job:{job_id}", owner, {
                        "job_id": job_id, "kind": row["kind"], "attempts": row["attempts"], "error": err,
                    }, ctx.now())
                    ctx.metrics.inc("cuirass_jobs_dead_total")
        return True


def run_until_idle(ctx: AppContext, max_jobs: int = 200, owner: str = "tick") -> int:
    done = 0
    while done < max_jobs:
        if not process_next(ctx, owner=owner):
            break
        done += 1
    return done


class Worker(threading.Thread):
    def __init__(self, ctx: AppContext) -> None:
        super().__init__(name="cuirass-worker", daemon=True)
        self.ctx = ctx
        self._stop_event = threading.Event()

    def run(self) -> None:
        while not self._stop_event.is_set():
            worked = False
            try:
                worked = process_next(self.ctx, owner=f"worker-{self.ident}")
            except Exception:  # noqa: BLE001
                worked = False
            if not worked:
                self._stop_event.wait(self.ctx.config.worker_interval)

    def stop(self) -> None:
        self._stop_event.set()
