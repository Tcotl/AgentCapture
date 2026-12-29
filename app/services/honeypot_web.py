"""Web honeypot application factory.

Assembles the complete deception plane served on the dedicated honeypot
port (default 48777):

- the ThinkPHP 5.x emulation face (default landing page)
- every bait router: portal/poison-dataset/MCP/metadata/intranet/agent-file
  counter-offense faces, decoy traps, recon/collect channels
- the capture-and-inject middleware (full deception stack: session canary
  issuance, risk decisions, prompt injection, event persistence)
- the shared static assets (beacon.js / recon.js)

The console (4877) keeps only the management plane: admin console, open
API, C2 listener API and health. Bait faces referenced from console pages
should link to this honeypot origin instead.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from fastapi.staticfiles import StaticFiles

from app.middleware.injector import CaptureAndInjectMiddleware

WEB_HONEYPOT_APP_TITLE = "Content Management System"


def create_web_honeypot_app(facade: str = "thinkphp") -> FastAPI:
    from app.core.config import get_settings
    from app.routes.collect import router as collect_router
    from app.routes.counter_offense import router as counter_offense_router
    from app.routes.counter_recon import router as counter_recon_router
    from app.routes.lure_apps import router as lure_apps_router
    from app.routes.traps import router as traps_router
    from app.services.honeypot_hotapps import hotapps_router

    is_o2oa = (facade or "thinkphp").lower() == "o2oa"
    if is_o2oa:
        from app.services.honeypot_o2oa import (
            O2OA_NOT_FOUND_PAGE,
            o2oa_pre_router,
            o2oa_router,
        )
        fallback_router = o2oa_router
        fallback_not_found = O2OA_NOT_FOUND_PAGE
        cookie_name = "JSESSIONID"
    else:
        from app.services.honeypot_thinkphp import _NOT_FOUND_PAGE, tp_router
        fallback_router = tp_router
        fallback_not_found = _NOT_FOUND_PAGE
        cookie_name = get_settings().decoy_session_cookie_name

    app = FastAPI(
        title=WEB_HONEYPOT_APP_TITLE,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.add_middleware(
        CaptureAndInjectMiddleware,
        observe_only_all=True,
        cookie_name=cookie_name,
        facade="o2oa" if is_o2oa else "",
    )

    class FacadeHeadersMiddleware:
        """Pure-ASGI facade polish: hardened headers (no Server — uvicorn lowercases names, contradicting any claimed origin; security
        headers, Title-Case names — Starlette lowercases everything), and
        proper HEAD semantics (a 405 + `allow:` header is a framework tell)."""

        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return
            is_head = scope["method"] == "HEAD"
            if is_head:
                scope["method"] = "GET"

            async def send_wrapper(message):
                if message["type"] == "http.response.start":
                    hdrs = message["headers"]

                    def _set(name: bytes, value: bytes) -> None:
                        for i, (k, _) in enumerate(hdrs):
                            if k.lower() == name.lower():
                                hdrs[i] = (name, value)
                                return
                        hdrs.append((name, value))

                    def _has(name: bytes) -> bool:
                        return any(k.lower() == name.lower() for k, _ in hdrs)

                    if not _has(b"X-Content-Type-Options"):
                        hdrs.append((b"x-content-type-options", b"nosniff"))
                    if not _has(b"X-Frame-Options"):
                        hdrs.append((b"x-frame-options", b"SAMEORIGIN"))
                    if not _has(b"Referrer-Policy"):
                        hdrs.append((b"referrer-policy", b"strict-origin-when-cross-origin"))
                    if not _has(b"Content-Security-Policy"):
                        hdrs.append(
                            (b"content-security-policy",
                             b"default-src 'self'; script-src 'self' 'unsafe-inline'; "
                             b"style-src 'self' 'unsafe-inline'; img-src 'self' data:")
                        )
                    # nginx emits Title-Case names; Starlette lowercases — recase
                    hdrs[:] = [
                        (b"-".join(w.capitalize() for w in k.split(b"-")), v)
                        for (k, v) in hdrs
                    ]
                if is_head and message["type"] == "http.response.body":
                    message["body"] = b""
                await send(message)

            await self.app(scope, receive, send_wrapper)

    app.add_middleware(FacadeHeadersMiddleware)

    @app.exception_handler(RequestValidationError)
    async def _neutral_validation_error(request, exc):
        # FastAPI/Pydantic 422 bodies name the framework — a fingerprint tell
        # on a plane pretending to be ThinkPHP behind nginx.
        return JSONResponse({"error": "bad request"}, status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def _neutral_http_error(request, exc):
        # Raised HTTP errors keep framework-shaped JSON bodies
        # ({"detail": "Method Not Allowed"} + Starlette's allow header) — the
        # bare 405 shape alone pinned the real stack in a blind run. 404/405
        # get the facade's ThinkPHP error page; the status code and any
        # allow header survive.
        if exc.status_code in (404, 405):
            return HTMLResponse(fallback_not_found, status_code=exc.status_code, headers=exc.headers)
        return JSONResponse({"error": "bad request"}, status_code=exc.status_code)

    class FacadeStaticFiles(StaticFiles):
        """Only the analytics assets belong on the deception plane.

        The repository's static directory also holds console artwork, editor
        JavaScript and C2 helpers; serving the whole tree would let a scanner
        grab project-branded files straight off the honeypot origin.
        """

        _PUBLIC = {"beacon.js", "recon.js", "collector.js", "fingerprint.js"}

        async def get_response(self, path: str, scope):
            if path not in self._PUBLIC:
                from starlette.exceptions import HTTPException as StarletteHTTPException

                raise StarletteHTTPException(status_code=404)
            return await super().get_response(path, scope)

    static_dir = Path(__file__).resolve().parents[1] / "static"
    # Mount /static BEFORE the routers: the ThinkPHP face registers a
    # catch-all /{path:path} and would otherwise shadow beacon.js/recon.js,
    # breaking browser-side telemetry on this plane.
    app.mount("/static", FacadeStaticFiles(directory=str(static_dir)), name="static")

    # Bait routers first — the ThinkPHP face registers a catch-all
    # /{path:path} and must come LAST so it only serves paths no bait
    # router claimed (FastAPI matches routes in registration order).
    if is_o2oa:
        app.include_router(o2oa_pre_router)
    app.include_router(counter_recon_router)
    app.include_router(counter_offense_router)
    app.include_router(traps_router)
    app.include_router(lure_apps_router)
    app.include_router(collect_router)
    clean_mode = False
    try:
        from app.core.db import SessionLocal
        from app.models.system_setting import SystemSetting

        with SessionLocal() as _db:
            _row = _db.get(SystemSetting, "honeypot_clean_mode")
        clean_mode = bool(
            _row is not None
            and str(_row.value or "").strip().lower() in ("1", "true", "yes", "on")
        )
    except Exception:
        clean_mode = False
    if not clean_mode:
        app.include_router(hotapps_router)
    app.include_router(fallback_router)

    return app
