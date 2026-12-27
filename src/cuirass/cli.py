"""命令行入口：serve / seed / tick / worker / verify / keygen。"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .auth import RateLimiter
from .bootstrap import bootstrap
from .config import Config
from .ctx import AppContext, Clock
from .db import Database
from .metrics import Metrics


def _build_ctx(db_path: str, manual_now: float | None = None) -> AppContext:
    cfg = Config.from_env(db_path)
    cfg.worker_enabled = False
    db = Database(cfg.db_path)
    ctx = AppContext(db=db, clock=Clock(manual_now) if manual_now is not None else Clock(),
                     limiter=RateLimiter(), config=cfg, metrics=Metrics())
    bootstrap(ctx)
    return ctx


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .main import create_app

    app = create_app(args.db)
    host = args.host or os.environ.get("CUIRASS_HOST", "127.0.0.1")
    port = args.port or int(os.environ.get("CUIRASS_PORT", "8080"))
    print(f"[cuirass] serving on http://{host}:{port}  db={args.db or os.environ.get('CUIRASS_DB', 'data/cuirass.db')}", flush=True)
    uvicorn.run(app, host=host, port=port, log_level=args.log_level)
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    from .seed import seed_demo

    ctx = _build_ctx(args.db)
    try:
        summary = seed_demo(ctx)
    finally:
        if ctx.worker is not None:
            ctx.worker.stop()
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_tick(args: argparse.Namespace) -> int:
    from .worker import run_until_idle

    ctx = _build_ctx(args.db)
    try:
        done = run_until_idle(ctx, max_jobs=args.max, owner="cli-tick")
    finally:
        ctx.db.close()
    print(json.dumps({"processed": done}))
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    from .worker import Worker, run_until_idle

    ctx = _build_ctx(args.db)
    ctx.clock.release() if not args.manual_now else None
    if args.once:
        try:
            done = run_until_idle(ctx, max_jobs=args.max, owner="cli-worker")
        finally:
            ctx.db.close()
        print(json.dumps({"processed": done}))
        return 0
    worker = Worker(ctx)
    ctx.worker = worker
    worker.start()
    print(f"[cuirass] worker started (interval={ctx.config.worker_interval}s)", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        ctx.close()
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .verify import verify_all

    ctx = _build_ctx(args.db, manual_now=args.now)
    try:
        report = verify_all(ctx.db.conn(), ctx.now())
    finally:
        ctx.db.close()
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


def cmd_keygen(args: argparse.Namespace) -> int:
    from .auth import create_key

    ctx = _build_ctx(args.db)
    try:
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        with ctx.db.write() as conn:
            created = create_key(conn, args.actor, args.name, scopes, ctx.now(), args.capacity, args.refill)
    finally:
        ctx.db.close()
    print(json.dumps(created, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cuirass", description="Cuirass 漏洞暴露面治理平台")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="启动 HTTP 服务与控制台")
    p.add_argument("--db", default=None)
    p.add_argument("--host", default=None)
    p.add_argument("--port", type=int, default=None)
    p.add_argument("--log-level", default="warning")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("seed", help="写入演示数据（需要空库）")
    p.add_argument("--db", default=None)
    p.set_defaults(func=cmd_seed)

    p = sub.add_parser("tick", help="在进程内处理到期任务直到队列空")
    p.add_argument("--db", default=None)
    p.add_argument("--max", type=int, default=500)
    p.set_defaults(func=cmd_tick)

    p = sub.add_parser("worker", help="运行后台任务处理器")
    p.add_argument("--db", default=None)
    p.add_argument("--once", action="store_true")
    p.add_argument("--max", type=int, default=500)
    p.add_argument("--manual-now", type=float, default=None)
    p.set_defaults(func=cmd_worker)

    p = sub.add_parser("verify", help="审计哈希链 + 领域不变量巡检")
    p.add_argument("--db", default=None)
    p.add_argument("--now", type=float, default=None)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("keygen", help="创建 API Key（明文只打印一次）")
    p.add_argument("--db", default=None)
    p.add_argument("--name", required=True)
    p.add_argument("--scopes", default="read")
    p.add_argument("--actor", default="cli")
    p.add_argument("--capacity", type=float, default=1200.0)
    p.add_argument("--refill", type=float, default=600.0)
    p.set_defaults(func=cmd_keygen)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
