"""FastAPI 路由层：鉴权、作用域、限流、幂等闸门与错误映射。"""

from __future__ import annotations

import json
import math
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from . import __version__
from . import advisories as adv_svc
from . import assets as asset_svc
from . import audit as audit_svc
from . import auth as auth_svc
from . import exceptions as exc_svc
from . import findings_read
from . import idempotency
from . import policies as policy_svc
from . import scans as scan_svc
from . import verify as verify_svc
from .auth import Principal, require
from .ctx import AppContext
from .errors import AppError, RateLimited
from .metrics import render as render_metrics
from .middleware import current_body
from .models import (
    AdvisoryIn, AssetCreate, AssetUpdate, DecisionIn, ExceptionCreate, KeyCreate,
    ScanCreate, SlaPolicyIn, TickIn,
)
from .worker import run_until_idle

router = APIRouter(prefix="/api")


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def auth(request: Request) -> Principal:
    ctx: AppContext = request.app.state.ctx
    principal, capacity, refill = auth_svc.authenticate(ctx.db.conn(), request.headers.get("authorization"))
    allowed, retry_after = ctx.limiter.consume(principal.key_id, capacity, refill, ctx.now())
    if not allowed:
        ctx.metrics.inc("cuirass_rate_limited_total")
        wait = max(1, int(math.ceil(retry_after)))
        raise RateLimited(
            "请求过于频繁，请稍后重试", code="rate_limited",
            details={"retry_after_seconds": round(retry_after, 3)}, headers={"Retry-After": str(wait)},
        )
    return principal


Ctx = Annotated[AppContext, Depends(get_ctx)]
P = Annotated[Principal, Depends(auth)]


def _json(status: int, payload: dict, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(status_code=status, content=payload, headers=headers)


def mutation(ctx: AppContext, principal: Principal, request: Request, fn, ok_status: int = 200) -> JSONResponse:
    """在单个写事务内执行「幂等查表 → 业务写 → 存响应」；带 Idempotency-Key 时支持重放。"""
    raw = current_body()
    key = idempotency.validate_key(request.headers.get("idempotency-key"))
    method = request.method
    path = request.url.path
    sha = idempotency.body_sha256(raw)
    with ctx.db.write() as conn:
        if key is not None:
            row = idempotency.lookup(conn, principal.key_id, key, method, path, sha)
            if row is not None:
                ctx.metrics.inc("cuirass_idempotent_replays_total")
                return _json(int(row["status"]), idempotency.replay_payload(row), {"Idempotent-Replay": "true"})
            status, payload = fn(conn)
            idempotency.store(conn, principal.key_id, key, method, path, sha, status, payload, ctx.now())
            return _json(status, payload, {"Idempotent-Replay": "false"})
        status, payload = fn(conn)
        return _json(status, payload, {"Idempotent-Replay": "false"} if key else None)


# ---------------------------------------------------------------- 元信息 / 身份

@router.get("/whoami")
def whoami(p: P):
    return {"key_id": p.key_id, "name": p.name, "scopes": list(p.scopes)}


@router.get("/meta")
def meta(ctx: Ctx, p: P):
    require(p, "read")
    active = policy_svc.get_active_policy(ctx.db.conn())
    return {"service": "cuirass", "version": __version__, "active_policy_version": active["version"], "time": ctx.now()}


# ---------------------------------------------------------------- API Keys

@router.post("/keys")
def create_key(body: KeyCreate, request: Request, ctx: Ctx, p: P):
    require(p, "*")

    def fn(conn):
        created = auth_svc.create_key(
            conn, p.name, body.name, body.scopes, ctx.now(),
            body.rate_capacity if body.rate_capacity is not None else ctx.config.rate_capacity,
            body.rate_refill if body.rate_refill is not None else ctx.config.rate_refill,
        )
        return 201, created

    return mutation(ctx, p, request, fn, 201)


@router.get("/keys")
def list_keys(ctx: Ctx, p: P):
    require(p, "*")
    return {"items": auth_svc.list_keys(ctx.db.conn())}


@router.post("/keys/{key_id}/revoke")
def revoke_key(key_id: str, request: Request, ctx: Ctx, p: P):
    require(p, "*")
    return mutation(ctx, p, request, lambda conn: (200, auth_svc.revoke_key(conn, p.name, key_id, ctx.now())))


# ---------------------------------------------------------------- 资产

@router.post("/assets")
def create_asset(body: AssetCreate, request: Request, ctx: Ctx, p: P):
    require(p, "assets:write")
    return mutation(ctx, p, request, lambda conn: (201, asset_svc.create_asset(conn, p.name, body.model_dump(), ctx.now(), ctx.metrics)), 201)


@router.get("/assets")
def list_assets(
    ctx: Ctx, p: P,
    state: str | None = Query(default=None),
    owner_team: str | None = Query(default=None),
    environment: str | None = Query(default=None),
    criticality: str | None = Query(default=None),
):
    require(p, "read")
    items = asset_svc.list_assets(ctx.db.conn(), ctx.now(), state=state, owner_team=owner_team,
                                  environment=environment, criticality=criticality)
    return {"total": len(items), "items": items}


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str, ctx: Ctx, p: P):
    require(p, "read")
    conn = ctx.db.conn()
    now = ctx.now()
    detail = asset_svc.get_asset_detail(conn, asset_id, now)
    detail["findings"] = findings_read.list_findings(conn, now, asset_id=asset_id, limit=200)["items"]
    return detail


@router.patch("/assets/{asset_id}")
def update_asset(asset_id: str, body: AssetUpdate, request: Request, ctx: Ctx, p: P):
    require(p, "assets:write")
    patch = body.model_dump(exclude_unset=True)
    return mutation(ctx, p, request, lambda conn: (200, asset_svc.update_asset(conn, p.name, asset_id, patch, ctx.now(), ctx.metrics)))


@router.post("/assets/{asset_id}/decommission")
def decommission_asset(asset_id: str, request: Request, ctx: Ctx, p: P):
    require(p, "assets:write")
    return mutation(ctx, p, request, lambda conn: (200, asset_svc.decommission_asset(conn, p.name, asset_id, ctx.now(), ctx.metrics)))


# ---------------------------------------------------------------- 扫描摄入

@router.post("/scans")
def create_scan(body: ScanCreate, request: Request, ctx: Ctx, p: P):
    require(p, "scans:write")
    payload = body.model_dump()

    def fn(conn):
        result = scan_svc.ingest_scan(conn, p.name, payload, ctx.now(),
                                      max_components=ctx.config.max_components, metrics=ctx.metrics)
        return 201, result

    return mutation(ctx, p, request, fn, 201)


@router.get("/scans")
def list_scans(ctx: Ctx, p: P, asset_id: str | None = Query(default=None),
               limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    require(p, "read")
    return scan_svc.list_scans(ctx.db.conn(), asset_id=asset_id, limit=limit, offset=offset)


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, ctx: Ctx, p: P):
    require(p, "read")
    return scan_svc.get_scan(ctx.db.conn(), scan_id)


# ---------------------------------------------------------------- 公告目录

@router.post("/advisories")
def upsert_advisory(body: AdvisoryIn, request: Request, ctx: Ctx, p: P):
    require(p, "advisories:write")
    payload = body.model_dump()

    def fn(conn):
        result = adv_svc.upsert_advisory(conn, p.name, payload, ctx.now(), metrics=ctx.metrics,
                                         max_attempts=ctx.config.job_max_attempts)
        return 200, result

    return mutation(ctx, p, request, fn)


@router.get("/advisories")
def list_advisories(
    ctx: Ctx, p: P,
    ecosystem: str | None = Query(default=None),
    package: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    exploit_status: str | None = Query(default=None),
    withdrawn: bool | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
):
    require(p, "read")
    return adv_svc.list_advisories(ctx.db.conn(), ecosystem=ecosystem, package=package, severity=severity,
                                   exploit_status=exploit_status, withdrawn=withdrawn, q=q, limit=limit, offset=offset)


@router.get("/advisories/{advisory_id}")
def get_advisory(advisory_id: str, ctx: Ctx, p: P):
    require(p, "read")
    conn = ctx.db.conn()
    advisory = adv_svc.get_advisory(conn, advisory_id)
    counts = {"open": 0, "fixed": 0, "closed": 0}
    for r in conn.execute("SELECT state, COUNT(*) AS n FROM findings WHERE advisory_id=? GROUP BY state", (advisory_id,)):
        counts[r["state"]] = r["n"]
    return {"advisory": advisory, "finding_counts": counts}


# ---------------------------------------------------------------- 发现

@router.get("/findings")
def list_findings(
    ctx: Ctx, p: P,
    asset_id: str | None = Query(default=None),
    advisory_id: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    state: str | None = Query(default=None),
    effective_status: str | None = Query(default=None, description="逗号分隔，如 open,overdue"),
    package: str | None = Query(default=None),
    ecosystem: str | None = Query(default=None),
    unverified: bool | None = Query(default=None),
    sort: str = Query(default="risk"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
):
    require(p, "read")
    if sort not in ("risk", "due", "recent"):
        raise AppError("sort 只支持 risk / due / recent", status=422, code="invalid_sort")
    eff = [s.strip() for s in effective_status.split(",") if s.strip()] if effective_status else None
    return findings_read.list_findings(
        ctx.db.conn(), ctx.now(), asset_id=asset_id, advisory_id=advisory_id, priority=priority, state=state,
        effective_status=eff, package=package, ecosystem=ecosystem, unverified=unverified,
        sort=sort, limit=limit, offset=offset,
    )


@router.get("/findings/{finding_id}")
def get_finding(finding_id: str, ctx: Ctx, p: P):
    require(p, "read")
    return findings_read.get_finding_detail(ctx.db.conn(), finding_id, ctx.now())


# ---------------------------------------------------------------- 例外

@router.post("/exceptions")
def create_exception(body: ExceptionCreate, request: Request, ctx: Ctx, p: P):
    require(p, "exceptions:write")
    payload = body.model_dump()
    return mutation(ctx, p, request, lambda conn: (201, exc_svc.create_exception(conn, p, payload, ctx.now(), ctx.metrics)), 201)


@router.get("/exceptions")
def list_exceptions(
    ctx: Ctx, p: P,
    status: str | None = Query(default=None), kind: str | None = Query(default=None),
    advisory_id: str | None = Query(default=None), finding_id: str | None = Query(default=None),
    scope_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=200), offset: int = Query(default=0, ge=0),
):
    require(p, "read")
    return exc_svc.list_exceptions(ctx.db.conn(), ctx.now(), status=status, kind=kind, advisory_id=advisory_id,
                                   finding_id=finding_id, scope_type=scope_type, limit=limit, offset=offset)


@router.get("/exceptions/{exception_id}")
def get_exception(exception_id: str, ctx: Ctx, p: P):
    require(p, "read")
    return exc_svc.get_exception(ctx.db.conn(), exception_id, ctx.now())


@router.post("/exceptions/{exception_id}/approve")
def approve_exception(exception_id: str, body: DecisionIn, request: Request, ctx: Ctx, p: P):
    require(p, "exceptions:approve")
    return mutation(ctx, p, request, lambda conn: (200, exc_svc.decide_exception(conn, p, exception_id, True, body.note, ctx.now(), ctx.metrics)))


@router.post("/exceptions/{exception_id}/reject")
def reject_exception(exception_id: str, body: DecisionIn, request: Request, ctx: Ctx, p: P):
    require(p, "exceptions:approve")
    return mutation(ctx, p, request, lambda conn: (200, exc_svc.decide_exception(conn, p, exception_id, False, body.note, ctx.now(), ctx.metrics)))


@router.post("/exceptions/{exception_id}/revoke")
def revoke_exception(exception_id: str, body: DecisionIn, request: Request, ctx: Ctx, p: P):
    require(p, "exceptions:write")
    return mutation(ctx, p, request, lambda conn: (200, exc_svc.revoke_exception(conn, p, exception_id, body.note, ctx.now(), ctx.metrics)))


# ---------------------------------------------------------------- SLA 策略

@router.get("/sla-policies")
def list_policies(ctx: Ctx, p: P):
    require(p, "read")
    return {"items": policy_svc.list_policies(ctx.db.conn())}


@router.get("/sla-policies/active")
def get_active_policy(ctx: Ctx, p: P):
    require(p, "read")
    return policy_svc.get_active_policy(ctx.db.conn())


@router.post("/sla-policies")
def create_policy(body: SlaPolicyIn, request: Request, ctx: Ctx, p: P):
    require(p, "*")
    config = {"bands": body.bands, "exception_max_days": body.exception_max_days}
    return mutation(ctx, p, request, lambda conn: (201, policy_svc.create_policy(conn, p.name, config, ctx.now())), 201)


# ---------------------------------------------------------------- 报表 / 事件 / 运维

@router.get("/overview")
def overview(ctx: Ctx, p: P):
    require(p, "read")
    return findings_read.overview(ctx.db.conn(), ctx.now())


@router.get("/reports/sla")
def sla_report(ctx: Ctx, p: P):
    require(p, "read")
    return findings_read.sla_report(ctx.db.conn(), ctx.now())


@router.get("/events")
def list_events(
    ctx: Ctx, p: P,
    since_id: int = Query(default=0, ge=0), subject: str | None = Query(default=None),
    type: str | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200),
):
    require(p, "read")
    return {"items": audit_svc.list_events(ctx.db.conn(), since_id=since_id, subject=subject, type_=type, limit=limit)}


@router.get("/jobs")
def list_jobs(ctx: Ctx, p: P, status: str | None = Query(default=None),
              limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    require(p, "read")
    conn = ctx.db.conn()
    where = " WHERE status=?" if status else ""
    args: list = [status] if status else []
    total = conn.execute(f"SELECT COUNT(*) AS n FROM jobs{where}", args).fetchone()["n"]
    rows = conn.execute(f"SELECT * FROM jobs{where} ORDER BY job_id DESC LIMIT ? OFFSET ?", [*args, limit, offset]).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        try:
            d["payload"] = json.loads(d["payload"])
        except ValueError:
            pass
        items.append(d)
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.post("/jobs/tick")
def tick_jobs(body: TickIn, ctx: Ctx, p: P):
    require(p, "ops:write")
    processed = run_until_idle(ctx, max_jobs=body.max_jobs, owner=f"tick:{p.key_id}")
    return {"processed": processed, "at": ctx.now()}


@router.get("/audit")
def list_audit(ctx: Ctx, p: P, action: str | None = Query(default=None),
               limit: int = Query(default=100, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    require(p, "read")
    return audit_svc.list_audit(ctx.db.conn(), limit=limit, offset=offset, action=action)


@router.get("/audit/verify")
def verify_audit(ctx: Ctx, p: P):
    require(p, "read")
    return audit_svc.verify_chain(ctx.db.conn())


@router.get("/verify")
def verify_all(ctx: Ctx, p: P):
    require(p, "read")
    return verify_svc.verify_all(ctx.db.conn(), ctx.now())


root_router = APIRouter()


@root_router.get("/metrics", response_class=PlainTextResponse)
def metrics(ctx: Ctx, p: P):
    require(p, "read")
    conn = ctx.db.conn()
    gauges = findings_read.gauge_values(conn, ctx.now())
    return PlainTextResponse(render_metrics(ctx.metrics, gauges), media_type="text/plain; version=0.0.4; charset=utf-8")
