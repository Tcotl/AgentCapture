"""Console-plane hardening middlewares (pure ASGI).

``ConsoleHeadersMiddleware`` — conservative response headers for every
response of the management app.

``ConsoleCsrfMiddleware`` — the console has no synchronizer tokens; its
state-changing requests rely on the session cookie. Browsers attach an
``Origin`` to cross-origin POST/PUT/PATCH/DELETE, so a state-changing request
to the console whose ``Origin`` is not the console's own host — or that the
browser labels ``Sec-Fetch-Site: cross-site`` — is rejected. Requests without
an ``Origin`` (curl, API clients, MCP) are token-authenticated and pass. This
also covers same-site other-origin pages such as the honeypot plane on another
port of the same host, which ``SameSite=Lax`` alone does not stop.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
_CONSOLE_PREFIXES = ("/admin", "/api/admin")
_BASE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "same-origin",
}


def _is_console_path(path: str) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in _CONSOLE_PREFIXES)


def _header_lookup(raw_headers):
    """First-value-wins lookup over raw (bytes, bytes) headers."""

    def get(name: str) -> str:
        wanted = name.encode("latin-1")
        for key, value in raw_headers or []:
            if key.lower() == wanted:
                return value.decode("latin-1")
        return ""

    return get


def origin_allowed(get) -> bool:
    """True unless the request is flagged as, or declares, another origin."""
    if (get("sec-fetch-site") or "").strip().lower() == "cross-site":
        return False
    origin = (get("origin") or "").strip()
    if not origin:
        return True  # not a browser context (API client, curl, MCP)
    parts = urlsplit(origin)
    return parts.scheme in ("http", "https") and parts.netloc.lower() == (get("host") or "").strip().lower()


class ConsoleHeadersMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _BASE_HEADERS.items():
                    headers.setdefault(name, value)
                if scope.get("scheme") == "https":
                    headers.setdefault("Strict-Transport-Security", "max-age=31536000")
            await send(message)

        await self.app(scope, receive, send_wrapper)


class ConsoleCsrfMiddleware:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if (
            scope["type"] == "http"
            and scope.get("method") not in _SAFE_METHODS
            and _is_console_path(scope.get("path") or "")
            and not origin_allowed(_header_lookup(scope.get("headers")))
        ):
            await PlainTextResponse("cross-origin request rejected", status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)
