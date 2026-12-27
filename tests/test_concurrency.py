from __future__ import annotations

import json
import threading

from cuirass import advisories as adv_svc
from cuirass import assets as asset_svc
from cuirass import exceptions as exc_svc
from cuirass import idempotency
from cuirass import scans as scan_svc
from cuirass.auth import Principal, create_key
from cuirass.errors import AppError
from cuirass.verify import verify_all
from helpers import BASE_NOW, asset_payload, lodash_advisory, scan_payload


def _admin(ctx) -> Principal:
    return Principal(ctx.admin_key_id, "admin", ("*",))


def _new_principal(ctx, name: str, scopes: list[str]) -> Principal:
    with ctx.db.write() as conn:
        created = create_key(conn, "test", name, scopes, BASE_NOW, 100000.0, 100000.0)
    return Principal(created["key_id"], created["name"], tuple(created["scopes"]))


def _setup_asset_and_advisory(ctx) -> None:
    with ctx.db.write() as conn:
        asset_svc.create_asset(conn, "admin", asset_payload(), BASE_NOW, ctx.metrics)
        adv_svc.upsert_advisory(conn, "admin", lodash_advisory(), BASE_NOW, metrics=ctx.metrics)


def _setup_finding(ctx) -> str:
    _setup_asset_and_advisory(ctx)
    with ctx.db.write() as conn:
        scan_svc.ingest_scan(conn, "admin", scan_payload(), BASE_NOW, metrics=ctx.metrics)
    with ctx.db.write() as conn:
        row = conn.execute("SELECT finding_id FROM findings").fetchone()
    return row["finding_id"]


def test_concurrent_scans_same_asset_only_monotonic_survive(client, ctx):
    _setup_asset_and_advisory(ctx)
    barrier = threading.Barrier(6)
    results: list[tuple[str, int]] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        payload = scan_payload(scan_id=f"c{i}", scanned_at=BASE_NOW + i, components=[
            {"ecosystem": "npm", "package": "lodash", "version": "4.17.15"}])
        barrier.wait()
        try:
            with ctx.db.write() as conn:
                scan_svc.ingest_scan(conn, f"t{i}", payload, BASE_NOW + 100, metrics=ctx.metrics)
            outcome = ("ok", i)
        except AppError as exc:
            outcome = (exc.code, i)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    assert len(results) == 6
    codes = {c for c, _ in results}
    assert codes <= {"ok", "stale_scan"}, results
    ok = sorted(i for c, i in results if c == "ok")
    assert ok and ok[-1] == 5, results  # 时间戳最大的快照一定最终生效
    conn = ctx.db.conn()
    asset = dict(conn.execute("SELECT * FROM assets WHERE asset_id='svc:checkout'").fetchone())
    assert asset["last_scanned_at"] == BASE_NOW + 5 and asset["last_scan_id"] == "c5"
    assert asset["scan_seq"] == len(ok)
    assert conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"] == len(ok)
    assert conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"] == 1
    assert verify_all(conn, BASE_NOW)["ok"] is True


def test_concurrent_exception_approve_only_one_wins(client, ctx):
    fid = _setup_finding(ctx)
    admin = _admin(ctx)
    body = {"scope_type": "finding", "finding_id": fid, "kind": "risk_accepted",
            "justification": "补偿控制已上线，等待下个发布窗口", "expires_at": BASE_NOW + 86400}
    with ctx.db.write() as conn:
        exc = exc_svc.create_exception(conn, admin, body, BASE_NOW, ctx.metrics)
    p1 = _new_principal(ctx, "approver1", ["exceptions:approve"])
    p2 = _new_principal(ctx, "approver2", ["exceptions:approve"])
    barrier = threading.Barrier(2)
    results: list[str] = []
    lock = threading.Lock()

    def worker(p: Principal) -> None:
        barrier.wait()
        try:
            with ctx.db.write() as conn:
                exc_svc.decide_exception(conn, p, exc["exception_id"], True, "ok", BASE_NOW, ctx.metrics)
            outcome = "ok"
        except AppError as err:
            outcome = err.code
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker, args=(p,)) for p in (p1, p2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    assert sorted(results) == ["exception_already_decided", "ok"]
    conn = ctx.db.conn()
    assert conn.execute("SELECT COUNT(*) AS n FROM events WHERE type='exception.approved'").fetchone()["n"] == 1
    assert conn.execute("SELECT COUNT(*) AS n FROM audit_log WHERE action='exception.approved'").fetchone()["n"] == 1
    row = conn.execute("SELECT status, reviewer FROM exceptions WHERE exception_id=?", (exc["exception_id"],)).fetchone()
    assert row["status"] == "approved" and row["reviewer"] in ("approver1", "approver2")
    assert verify_all(conn, BASE_NOW)["ok"] is True


def test_concurrent_exception_create_single_winner(client, ctx):
    fid = _setup_finding(ctx)
    admin = _admin(ctx)
    barrier = threading.Barrier(6)
    results: list[str] = []
    lock = threading.Lock()

    def worker(i: int) -> None:
        body = {"scope_type": "finding", "finding_id": fid, "kind": "mitigated",
                "justification": f"worker {i} 理由足够长足够长", "expires_at": BASE_NOW + 86400}
        barrier.wait()
        try:
            with ctx.db.write() as conn:
                exc_svc.create_exception(conn, admin, body, BASE_NOW, ctx.metrics)
            outcome = "ok"
        except AppError as err:
            outcome = err.code
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    assert results.count("ok") == 1 and results.count("exception_exists") == 5, results
    conn = ctx.db.conn()
    assert conn.execute("SELECT COUNT(*) AS n FROM exceptions").fetchone()["n"] == 1
    assert verify_all(conn, BASE_NOW)["ok"] is True


def test_concurrent_idempotent_mutation_executes_once(client, ctx):
    _setup_asset_and_advisory(ctx)
    admin = _admin(ctx)
    raw = json.dumps(scan_payload(scan_id="scan-conc", scanned_at=BASE_NOW - 10), ensure_ascii=False).encode("utf-8")
    payload = json.loads(raw)
    sha = idempotency.body_sha256(raw)
    barrier = threading.Barrier(4)
    results: list[tuple[str, int, str]] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        with ctx.db.write() as conn:
            row = idempotency.lookup(conn, admin.key_id, "k-conc", "POST", "/api/scans", sha)
            if row is not None:
                outcome = ("replay", int(row["status"]), idempotency.replay_payload(row)["scan_id"])
            else:
                status = 201
                res = scan_svc.ingest_scan(conn, "admin", payload, BASE_NOW, metrics=ctx.metrics)
                idempotency.store(conn, admin.key_id, "k-conc", "POST", "/api/scans", sha, status, res, BASE_NOW)
                outcome = ("fresh", status, res["scan_id"])
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)

    kinds = sorted(k for k, _, _ in results)
    assert kinds == ["fresh", "replay", "replay", "replay"], results
    assert all(sid == "scan-conc" and st == 201 for _, st, sid in results)
    conn = ctx.db.conn()
    assert conn.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"] == 1
    assert conn.execute("SELECT COUNT(*) AS n FROM events WHERE type='scan.ingested'").fetchone()["n"] == 1
    assert conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"] == 1
