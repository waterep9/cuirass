"""ASGI 中间件：请求体上限（413）、请求体捕获（供幂等指纹使用）与 HTTP 计数指标。"""

from __future__ import annotations

from contextvars import ContextVar

from starlette.datastructures import Headers

_body_var: ContextVar[bytes | None] = ContextVar("cuirass_body", default=None)


def current_body() -> bytes:
    return _body_var.get() or b""


async def _send_json_error(send, status: int, code: str, message: str) -> None:
    import json

    body = json.dumps({"error": {"code": code, "message": message}}, ensure_ascii=False).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json; charset=utf-8"),
                            (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class RequestMiddleware:
    def __init__(self, app, limit: int, metrics) -> None:
        self.app = app
        self.limit = int(limit)
        self.metrics = metrics

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        cl = headers.get("content-length")
        if cl is not None:
            try:
                n = int(cl)
            except ValueError:
                return await _send_json_error(send, 400, "bad_request", "Content-Length 非法")
            if n < 0:
                return await _send_json_error(send, 400, "bad_request", "Content-Length 非法")
            if n > self.limit:
                return await _send_json_error(send, 413, "payload_too_large", f"请求体超过上限 {self.limit} 字节")
        has_body = (cl is not None and cl != "0") or ("transfer-encoding" in headers)
        if not has_body:
            return await self._run(scope, receive, send, None)
        chunks: list[bytes] = []
        total = 0
        more = True
        while more:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunk = msg.get("body", b"")
            total += len(chunk)
            if total > self.limit:
                return await _send_json_error(send, 413, "payload_too_large", f"请求体超过上限 {self.limit} 字节")
            chunks.append(chunk)
            more = msg.get("more_body", False)
        body = b"".join(chunks)
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        return await self._run(scope, replay, send, body)

    async def _run(self, scope, receive, send, body: bytes | None) -> None:
        token = _body_var.set(body)
        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            _body_var.reset(token)
            self.metrics.inc("cuirass_http_requests_total")
            if status["code"] >= 500:
                self.metrics.inc("cuirass_http_errors_total")
