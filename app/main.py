import json
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings

from app import api, auth, db, oauth
from app.errors import AppError
from app.mcp_server import build_mcp

MAX_BODY_BYTES = 1_000_000


def _error_response(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


class BodyLimitMiddleware:
    """Limit the actual request body bytes, so chunked requests cannot bypass Content-Length."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            size += len(body)
            if size > self.max_bytes:
                await self._reject(send)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break
        full_body = b"".join(chunks)
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    async def _reject(self, send):
        payload = json.dumps(
            {
                "error": {
                    "code": "payload_too_large",
                    "message": f"request body must be at most {self.max_bytes} bytes",
                }
            }
        ).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})


def create_app(db_path: str | None = None, public_url: str | None = None) -> FastAPI:
    path = db_path or os.environ.get("MEMORY_DB") or db.DEFAULT_DB_PATH
    public_base = (
        public_url
        or os.environ.get("MEMORY_PUBLIC_URL")
        or "https://memory.demyanovskiy.ru"
    ).rstrip("/")
    db.init_db(path)
    mcp = build_mcp(path)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with mcp.session_manager.run():
            yield

    app = FastAPI(
        title="memory",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.db_path = path
    app.state.public_url = public_base

    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError):
        return _error_response(exc.status, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        errors = exc.errors()
        first = errors[0] if errors else {}
        loc = ".".join(str(part) for part in first.get("loc", ()))
        message = str(first.get("msg", "invalid request"))
        if loc:
            message = f"{loc}: {message}"
        return _error_response(422, "validation_error", message)

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):
        return _error_response(500, "internal_error", "internal server error")

    @app.middleware("http")
    async def require_mcp_auth(request: Request, call_next):
        if request.url.path == "/mcp":
            try:
                with db.open_db(path) as conn:
                    auth.authenticate(conn, request.headers.get("authorization"))
            except AppError as e:
                response = _error_response(e.status, e.code, e.message)
                if e.status == 401:
                    response.headers["WWW-Authenticate"] = oauth.www_authenticate_header(
                        public_base
                    )
                return response
        return await call_next(request)

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    app.include_router(api.router)
    app.include_router(oauth.router)
    # DNS-rebinding protection is off on purpose: auth is Bearer-only and Caddy terminates TLS;
    # the protection rejects the public Host header with 421.
    app.mount(
        "/",
        mcp.streamable_http_app(
            streamable_http_path="/mcp",
            stateless_http=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        ),
    )
    app.add_middleware(BodyLimitMiddleware, max_bytes=MAX_BODY_BYTES)
    return app
