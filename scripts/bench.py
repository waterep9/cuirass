#!/usr/bin/env python
"""Cuirass 基础压测：默认自启临时 uvicorn（种子库 + 独立端口 + 关后台 worker），
对 7 种负载 × 并发 1/4/8 各取 2 秒稳态窗口，输出吞吐 / p50 / p95 / p99 / 错误数。

用法：
  .venv/Scripts/python.exe scripts/bench.py                 # 自启临时服务
  .venv/Scripts/python.exe scripts/bench.py --duration 2 --conc 1,4,8
  .venv/Scripts/python.exe scripts/bench.py --base http://127.0.0.1:8080 --token <admin token>

口径说明：
  - 每个并发档先做 1 秒预热，再统计「所有线程都在发请求」的稳态窗口；
  - 只计入在窗口内完成的请求（窗口前完成/窗口后才返回的不计），避免固定开销污染吞吐；
  - 错误包括非 2xx 状态码与网络异常，错误数 > 0 退出码非 0。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import httpx  # noqa: E402

PROXIES = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy")


def clean_env(**extra: str) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in PROXIES}
    env.update(extra)
    return env


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_server(data_dir: str) -> tuple[subprocess.Popen, str, str]:
    db = os.path.join(data_dir, "cuirass.db")
    env = clean_env(CUIRASS_DB=db, CUIRASS_WORKER="0", PYTHONPATH=str(ROOT / "src"), PYTHONUNBUFFERED="1")
    seed = subprocess.run([sys.executable, "-m", "cuirass", "seed", "--db", db], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)
    if seed.returncode != 0:
        raise RuntimeError("seed 失败:\n" + seed.stdout[-2000:] + "\n" + seed.stderr[-2000:])
    tokens = json.loads(Path(data_dir, "demo_tokens.json").read_text(encoding="utf-8"))
    port = free_port()
    log_path = os.path.join(data_dir, "uvicorn.log")
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "cuirass.main:create_app", "--factory", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "warning"],
        cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 40
    last_err = None
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("uvicorn 提前退出:\n" + Path(log_path).read_text(encoding="utf-8", errors="replace")[-2000:])
        try:
            r = httpx.get(base + "/healthz", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.25)
    else:
        proc.terminate()
        raise RuntimeError(f"服务未在 40s 内就绪: {last_err}")
    return proc, base, tokens["admin"]


def make_bench_token(client: httpx.Client, admin: str) -> str:
    r = client.post("/api/keys", headers={"Authorization": f"Bearer {admin}"},
                    json={"name": "bench", "scopes": ["*"], "rate_capacity": 1000000, "rate_refill": 1000000})
    r.raise_for_status()
    return r.json()["token"]


def setup_workload_data(client: httpx.Client, tok: str) -> dict:
    h = {"Authorization": f"Bearer {tok}"}
    adv = {
        "advisory_id": "CVE-2021-23337", "revision": 1, "title": "lodash 命令注入",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "exploit_status": "poc",
        "published_at": 1613347200.0,
        "affected": [{"ecosystem": "npm", "package": "lodash",
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
    }
    r = client.post("/api/advisories", headers=h, json=adv)
    if r.status_code not in (200, 409):
        raise RuntimeError(f"创建压测公告失败 {r.status_code}: {r.text[:200]}")
    for i in range(8):
        for prefix, crit in (("bench:scan", "high"), ("bench:patch", "high")):
            aid = f"{prefix}:{i}"
            r = client.post("/api/assets", headers=h, json={
                "asset_id": aid, "kind": "service", "name": f"Bench {aid}", "owner_team": "team-bench",
                "criticality": crit, "environment": "prod", "internet_exposed": True, "tags": {"bench": "1"},
            })
            if r.status_code not in (201, 409):
                raise RuntimeError(f"创建压测资产失败 {r.status_code}: {r.text[:200]}")
        # patch 类资产先扫一次，留下一条开放发现供重定级
        r = client.post("/api/scans", headers=h, json={
            "scan_id": f"bench-patch-seed-{i}", "asset_id": f"bench:patch:{i}", "scanner": "bench",
            "scanned_at": time.time(), "components": [
                {"ecosystem": "npm", "package": "lodash", "version": "4.17.15", "path": "node_modules/lodash"}],
        })
        if r.status_code != 201:
            raise RuntimeError(f"预置扫描失败 {r.status_code}: {r.text[:200]}")
    ids = [x["finding_id"] for x in client.get("/api/findings?limit=60", headers=h).json()["items"]]
    return {"finding_ids": ids}


def percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    k = max(0, min(len(sorted_vals) - 1, int(round(q * (len(sorted_vals) - 1)))))
    return sorted_vals[k]


def run_phase(base: str, tok: str, fn, conc: int, seconds: float) -> dict:
    """启动 conc 个线程；线程在 barrier 后开始循环，主线程在 barrier 释放瞬间记窗口起点。"""
    local_records: list[list[tuple[float, float, bool]]] = [[] for _ in range(conc)]
    barrier = threading.Barrier(conc + 1)
    stop = threading.Event()
    errs: list[str] = []

    def worker(tid: int) -> None:
        client = httpx.Client(base_url=base, timeout=10.0, headers={"Authorization": f"Bearer {tok}"},
                              limits=httpx.Limits(max_connections=8, max_keepalive_connections=8))
        try:
            barrier.wait()
            recs = local_records[tid]
            state: dict = {}
            while not stop.is_set():
                t0 = time.perf_counter()
                ok = True
                try:
                    st = fn(client, tid, state)
                    ok = 200 <= st < 300
                except Exception as exc:  # noqa: BLE001
                    ok = False
                    if len(errs) < 8:
                        errs.append(f"{type(exc).__name__}: {exc}")
                t1 = time.perf_counter()
                recs.append((t1, t1 - t0, ok))
        finally:
            client.close()

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(conc)]
    for t in threads:
        t.start()
    barrier.wait()
    start = time.perf_counter()
    time.sleep(seconds)
    stop_at = time.perf_counter()
    stop.set()
    for t in threads:
        t.join(timeout=15)

    window = [rec for recs in local_records for rec in recs if start <= rec[0] <= stop_at]
    lats = sorted(r[1] for r in window)
    errors = sum(1 for r in window if not r[2]) + len(errs)
    elapsed = max(1e-6, stop_at - start)
    return {
        "count": len(window), "rps": len(window) / elapsed, "errors": errors,
        "p50_ms": percentile(lats, 0.50) * 1000.0, "p95_ms": percentile(lats, 0.95) * 1000.0,
        "p99_ms": percentile(lats, 0.99) * 1000.0, "max_ms": (lats[-1] * 1000.0 if lats else 0.0),
        "sample_errors": errs[:3],
    }


def build_workloads(ids: list[str]) -> list[tuple[str, callable]]:
    seq_lock = threading.Lock()
    counters: dict[str, int] = {}

    def next_id(client: httpx.Client, key: str) -> int:
        with seq_lock:
            counters[key] = counters.get(key, 0) + 1
            return counters[key]

    def read_overview(client: httpx.Client, tid: int, state: dict) -> int:
        return client.get("/api/overview").status_code

    def findings_list(client: httpx.Client, tid: int, state: dict) -> int:
        return client.get("/api/findings?sort=risk&limit=50").status_code

    def finding_detail(client: httpx.Client, tid: int, state: dict) -> int:
        state["i"] = state.get("i", tid) + 1
        fid = ids[state["i"] % len(ids)]
        return client.get(f"/api/findings/{fid}").status_code

    def assets_list(client: httpx.Client, tid: int, state: dict) -> int:
        return client.get("/api/assets").status_code

    def exceptions_list(client: httpx.Client, tid: int, state: dict) -> int:
        return client.get("/api/exceptions?limit=100").status_code

    def scan_ingest(client: httpx.Client, tid: int, state: dict) -> int:
        asset = f"bench:scan:{tid}"
        seq = state.get("seq", 0) + 1
        state["seq"] = seq
        gseq = next_id(client, "scan")
        ts = max(time.time(), state.get("ts", 0.0) + 0.002)
        state["ts"] = ts
        version = "4.17.15" if seq % 2 else "4.17.21"
        r = client.post("/api/scans", json={
            "scan_id": f"bench-scan-{tid}-{gseq}", "asset_id": asset, "scanner": "bench", "scanned_at": ts,
            "components": [{"ecosystem": "npm", "package": "lodash", "version": version, "path": "node_modules/lodash"}],
        })
        return r.status_code

    def asset_patch(client: httpx.Client, tid: int, state: dict) -> int:
        state["seq"] = state.get("seq", 0) + 1
        crit = "critical" if state["seq"] % 2 else "high"
        r = client.patch(f"/api/assets/bench:patch:{tid}", json={"criticality": crit})
        return r.status_code

    def scan_and_sweep(client: httpx.Client, tid: int, state: dict) -> int:
        st = scan_ingest(client, tid, state)
        if st >= 300:
            return st
        r = client.post("/api/jobs/tick", json={"max_jobs": 20})
        return r.status_code

    return [
        ("read_overview", read_overview),
        ("findings_list", findings_list),
        ("finding_detail", finding_detail),
        ("assets_list", assets_list),
        ("exceptions_list", exceptions_list),
        ("scan_ingest", scan_ingest),
        ("asset_patch", asset_patch),
        ("scan_and_sweep", scan_and_sweep),
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="Cuirass 基础压测")
    ap.add_argument("--base", default=None, help="已运行的服务地址；缺省自启临时服务")
    ap.add_argument("--token", default=None, help="配合 --base 使用的管理员令牌")
    ap.add_argument("--conc", default="1,4,8", help="并发档位，逗号分隔")
    ap.add_argument("--duration", type=float, default=2.0, help="每个档位的稳态窗口秒数")
    ap.add_argument("--warmup", type=float, default=0.8, help="每个档位预热秒数")
    ap.add_argument("--only", default=None, help="只跑指定负载（逗号分隔）")
    ap.add_argument("--json-out", default=None, help="把结果写入 JSON 文件")
    args = ap.parse_args()

    conc_list = [int(x) for x in args.conc.split(",") if x.strip()]
    proc = None
    data_dir = None
    try:
        if args.base:
            base, admin = args.base.rstrip("/"), args.token
            if not admin:
                print("--base 模式必须同时给 --token", file=sys.stderr)
                return 2
        else:
            data_dir = tempfile.mkdtemp(prefix="cuirass_bench_")
            proc, base, admin = start_server(data_dir)
        with httpx.Client(base_url=base, timeout=15.0) as client:
            tok = make_bench_token(client, admin)
            data = setup_workload_data(client, tok)
        workloads = build_workloads(data["finding_ids"])
        if args.only:
            want = {x.strip() for x in args.only.split(",")}
            workloads = [w for w in workloads if w[0] in want]

        results = []
        header = f"{'workload':<16}{'conc':>5}{'req/s':>10}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}{'max ms':>9}{'ok':>10}{'err':>6}"
        print(f"Cuirass bench · base={base} · warmup={args.warmup}s window={args.duration}s")
        print(header)
        print("-" * len(header))
        total_errors = 0
        for name, fn in workloads:
            for c in conc_list:
                run_phase(base, tok, fn, c, args.warmup)  # 预热（结果丢弃）
                r = run_phase(base, tok, fn, c, args.duration)
                total_errors += r["errors"]
                results.append({"workload": name, "concurrency": c, **r})
                print(f"{name:<16}{c:>5}{r['rps']:>10.1f}{r['p50_ms']:>9.2f}{r['p95_ms']:>9.2f}"
                      f"{r['p99_ms']:>9.2f}{r['max_ms']:>9.2f}{r['count']:>10}{r['errors']:>6}")
                for e in r["sample_errors"]:
                    print("    ! " + e)
        print("-" * len(header))
        print(f"共 {len(results)} 档，错误合计 {total_errors}")
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        return 0 if total_errors == 0 else 1
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
        if data_dir:
            shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
