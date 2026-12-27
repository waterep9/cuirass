"""应用工厂：装配数据库、引导数据、中间件、路由与异常映射。"""

from __future__ import annotations

import traceback
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .api import root_router, router
from .auth import RateLimiter
from .bootstrap import bootstrap
from .config import Config
from .ctx import AppContext, Clock
from .db import Database
from .errors import AppError
from .metrics import Metrics
from .middleware import RequestMiddleware
from .worker import Worker

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(db_path: str | None = None, *, clock: Clock | None = None,
               config: Config | None = None, start_worker: bool | None = None) -> FastAPI:
    cfg = config or Config.from_env(db_path)
    db = Database(cfg.db_path)
    ctx = AppContext(db=db, clock=clock or Clock(), limiter=RateLimiter(), config=cfg, metrics=Metrics())
    bootstrap(ctx)
    worker_on = cfg.worker_enabled if start_worker is None else bool(start_worker)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        c: AppContext = app.state.ctx
        if worker_on and c.worker is None:
            w = Worker(c)
            c.worker = w
            w.start()
        try:
            yield
        finally:
            c.close()

    app = FastAPI(
        title="Cuirass",
        version=__version__,
        description="Cuirass：漏洞暴露面治理平台（OSV 风格版本区间匹配 / 风险优先级 / SLA 时限 / 例外与审批治理）",
        lifespan=lifespan,
    )
    app.state.ctx = ctx
    app.state.config = cfg
    app.add_middleware(RequestMiddleware, limit=cfg.body_limit, metrics=ctx.metrics)
    app.include_router(router)
    app.include_router(root_router)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok", "service": "cuirass", "version": __version__, "time": app.state.ctx.now()}

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    if (STATIC_DIR / "index.html").exists():

        @app.get("/", include_in_schema=False)
        def console():
            return FileResponse(str(STATIC_DIR / "index.html"), media_type="text/html; charset=utf-8")

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status, content=exc.to_dict(), headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        details = []
        for err in exc.errors()[:20]:
            loc = ".".join(str(x) for x in err.get("loc", []))
            details.append({"loc": loc, "msg": str(err.get("msg", "")), "type": str(err.get("type", ""))})
        return JSONResponse(status_code=422, content={
            "error": {"code": "validation_error", "message": "请求参数校验失败", "details": details}
        })

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(status_code=exc.status_code, content={
            "error": {"code": code, "message": str(exc.detail)}
        }, headers=getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):
        traceback.print_exc()
        return JSONResponse(status_code=500, content={
            "error": {"code": "internal_error", "message": "服务器内部错误"}
        })

    return app
