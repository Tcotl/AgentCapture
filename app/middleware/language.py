"""Bind the request-scoped UI language from the ach:lang cookie.

Authenticated console routes refine it from the operator's saved profile
preference inside require_user(); setting it here first means code that runs
before auth (login page helpers, early route lookups) still sees the right
language instead of defaulting to Chinese.
"""
from __future__ import annotations

from http.cookies import SimpleCookie

from starlette.types import ASGIApp, Receive, Scope, Send

from app.services.i18n import CURRENT_LANG


class LanguageContextMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        lang = "zh"
        for key, value in scope.get("headers") or []:
            if key.lower() == b"cookie":
                cookie = SimpleCookie()
                try:
                    cookie.load(value.decode("latin-1"))
                except Exception:  # noqa: BLE001 - malformed cookies fall back to zh
                    cookie = SimpleCookie()
                morsel = cookie.get("ach:lang")
                if morsel and morsel.value == "en":
                    lang = "en"
                break
        token = CURRENT_LANG.set(lang)
        try:
            await self.app(scope, receive, send)
        finally:
            CURRENT_LANG.reset(token)
