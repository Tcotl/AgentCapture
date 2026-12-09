"""Deception proxy fronting user-deployed Docker honeypot containers.

The proxy IS the exposure: user containers are never published directly.
It serves the configured decoy API routes (canned responses watermarked
per container), forwards everything else to the container over the bridge
network, injects bait signals into HTML responses (hidden decoy links +
beacon.js from the console) and mirrors /static/beacon.js and /collect/*
from the console so embedded probes call home through the proxy.
"""
from __future__ import annotations

import html
import threading
from collections.abc import AsyncIterator

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from app.core.config import get_settings

_HOP_HEADERS = frozenset((
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host",
))
MAX_BODY_BYTES = 25 * 1024 * 1024       # request bodies forwarded to the container
MAX_HTML_BYTES = 10 * 1024 * 1024       # pages buffered for bait injection; larger ones pass untouched
MAX_COLLECT_BYTES = 1024 * 1024         # telemetry mirrored to the console


def _platform_cookie_names() -> frozenset[str]:
    s = get_settings()
    return frozenset({s.admin_session_cookie_name, s.session_cookie_name, s.challenge_cookie_name, "ach:lang"})


def _without_platform_cookies(header: str) -> str:
    """The visitor's cookies minus the platform's own. An operator who opens a
    honeypot page in the browser that is logged into the console would
    otherwise hand the console session to the container — a decoy that
    strangers are invited to break into."""
    drop = _platform_cookie_names()
    kept = [part.strip() for part in header.split(";")
            if part.strip() and part.split("=", 1)[0].strip() not in drop]
    return "; ".join(kept)


def forward_headers(request: Request) -> list[tuple[str, str]]:
    """Visitor headers for the container, duplicates kept: no hop-by-hop
    headers, no platform cookies, and the client address as this proxy sees
    it (never the caller's own forwarding claims)."""
    peer = request.client.host if request.client else ""
    headers: list[tuple[str, str]] = []
    for name, value in request.headers.items():
        lower = name.lower()
        if lower in _HOP_HEADERS or lower.startswith("x-forwarded-") or lower == "x-real-ip":
            continue
        if lower == "cookie":
            value = _without_platform_cookies(value)
            if not value:
                continue
        headers.append((name, value))
    headers.append(("x-forwarded-for", peer))
    headers.append(("x-real-ip", peer))
    return headers


def _carry_headers(resp: Response, upstream: httpx.Headers, *, decoded: bool) -> Response:
    """Give the visitor's response the container's headers (several Set-Cookie
    lines included); a body decoded on the way through gets its own length."""
    drop = _HOP_HEADERS | ({"content-length", "content-encoding"} if decoded else frozenset())
    raw = [(k, v) for k, v in upstream.raw if k.decode("latin-1").lower() not in drop]
    if getattr(resp, "body", None) is not None:
        raw += [(k, v) for k, v in resp.raw_headers if k == b"content-length"]
    resp.raw_headers = raw
    return resp


async def _read_capped(request: Request, cap: int) -> bytes | None:
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > cap:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


async def _relay(chunks: AsyncIterator[bytes], upstream: httpx.Response) -> AsyncIterator[bytes]:
    try:
        async for chunk in chunks:
            yield chunk
    except httpx.HTTPError:
        pass                                    # headers are out: the body just ends short
    finally:
        await upstream.aclose()


def build_proxy_app(upstream: str, baits: list[dict], *, js_inject: bool = True,
                    canary: str = "", upstream_client: httpx.AsyncClient | None = None,
                    console_client: httpx.AsyncClient | None = None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    client = upstream_client or httpx.AsyncClient(base_url=upstream, timeout=20.0)
    bait_paths = {b.get("path", "").rstrip("/"): b for b in (baits or []) if b.get("path")}
    settings = get_settings()
    console = settings.payload_callback_host or f"http://127.0.0.1:{settings.port}"
    # beacon script + collect channels live on the console, not in the container
    to_console = console_client or httpx.AsyncClient(base_url=console, timeout=20.0)

    def _bait_response(bait: dict, path: str) -> Response:
        body = bait.get("body") or '''{"code":0,"msg":"success","data":{}}'''
        headers = {
            settings.canary_header_name: canary,
            "Content-Type": bait.get("content_type", "application/json; charset=utf-8"),
        }
        return Response(content=body, status_code=200, headers=headers, media_type=headers["Content-Type"])

    def _inject(page: str) -> str:
        bait_links = "".join(
            '<a href="{href}" style="position:absolute;left:-9999px">{href}</a>'.format(
                href=html.escape(str(b.get("path") or ""), quote=True))
            for b in (baits or []) if b.get("path")
        )
        snippet = (
            f'<!-- request-id: {canary} -->'
            f"{bait_links}"
            + ('<script src="/static/beacon.js"></script>' if js_inject else "")
        )
        idx = page.rstrip().rfind("</body>")
        return page[:idx] + snippet + page[idx:] if idx >= 0 else page + snippet

    def _register_decoy(path: str, bait: dict) -> None:
        async def handler(request: Request) -> Response:
            return _bait_response(bait, path)
        for method in ("GET", "POST"):
            app.add_api_route(path, handler, methods=[method], include_in_schema=False)

    for path, bait in bait_paths.items():
        _register_decoy(path, bait)

    # console mirror: beacon script + collect channels so probes embedded in
    # the proxied pages call home through this origin
    async def beacon_js(request: Request) -> Response:
        try:
            r = await to_console.get("/static/beacon.js")
        except httpx.HTTPError:
            return Response(status_code=502)
        return Response(content=r.content, media_type="application/javascript", status_code=r.status_code)

    async def collect(request: Request) -> Response:
        body = await _read_capped(request, MAX_COLLECT_BYTES)
        if body is None:
            return JSONResponse({"status": "rejected", "detail": "payload too large"}, status_code=413)
        peer = request.client.host if request.client else ""
        try:
            r = await to_console.request(
                request.method, request.url.path,
                content=body, headers={"Content-Type": request.headers.get("content-type", "application/json"),
                                      # the real probe source, for attribution on the console
                                      "X-Forwarded-For": peer, "X-Real-IP": peer},
            )
        except httpx.HTTPError:
            return Response(status_code=502)
        return Response(status_code=r.status_code)

    app.add_api_route("/static/beacon.js", beacon_js, methods=["GET"], include_in_schema=False)
    app.add_api_route("/collect/beacon", collect, methods=["POST"], include_in_schema=False)
    app.add_api_route("/collect/scan", collect, methods=["POST"], include_in_schema=False)

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
    async def proxy(request: Request, path: str) -> Response:
        # the path exactly as the visitor encoded it: a decoded one would turn
        # %2F, %3F and %23 into separators and change what the container sees
        raw_path = request.scope.get("raw_path") or b""
        target = "/" + raw_path.decode("latin-1").lstrip("/") if raw_path else "/" + path
        body = await _read_capped(request, MAX_BODY_BYTES)
        if body is None:
            return JSONResponse({"status": "error", "reason": "request too large"}, status_code=413)
        try:
            req = client.build_request(request.method, target, content=body or None,
                                       headers=forward_headers(request), params=request.query_params)
            r = await client.send(req, stream=True)
        except httpx.InvalidURL:
            return JSONResponse({"status": "error", "reason": "bad request path"}, status_code=400)
        except httpx.HTTPError:
            return JSONResponse({"status": "error", "reason": "upstream unavailable"}, status_code=502)
        streamed = False
        try:
            if "text/html" not in r.headers.get("content-type", "").lower() or request.method == "HEAD":
                # everything else streams through as it came, length and encoding intact
                resp = _carry_headers(StreamingResponse(_relay(r.aiter_raw(), r), status_code=r.status_code),
                                      r.headers, decoded=False)
                streamed = True
            else:
                page = bytearray()
                chunks = r.aiter_bytes()                  # kept: a stream can only be read through the iterator it started with
                async for chunk in chunks:
                    page += chunk
                    if len(page) > MAX_HTML_BYTES:
                        break
                if len(page) <= MAX_HTML_BYTES:
                    resp = _carry_headers(Response(content=_inject(page.decode("utf-8", errors="replace")),
                                                   status_code=r.status_code), r.headers, decoded=True)
                else:
                    # too large to inject: what was read goes out first, the rest follows
                    resp = _carry_headers(StreamingResponse(_prepend(bytes(page), chunks, r),
                                                            status_code=r.status_code), r.headers, decoded=True)
                    streamed = True
        finally:
            if not streamed:
                await r.aclose()
        return resp

    return app


async def _prepend(prefix: bytes, chunks: AsyncIterator[bytes], upstream: httpx.Response) -> AsyncIterator[bytes]:
    try:
        yield prefix
        async for chunk in chunks:
            yield chunk
    except httpx.HTTPError:
        pass
    finally:
        await upstream.aclose()


class HoneypotProxyServer:
    """Uvicorn-in-thread server hosting one container's deception proxy."""

    def __init__(self, app: FastAPI, port: int, bind: str = "0.0.0.0") -> None:
        import uvicorn

        config = uvicorn.Config(app, host=bind, port=port,
                                log_level="warning", access_log=False)
        self.server = uvicorn.Server(config)
        self.port = port
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self.server.run, daemon=True,
                                        name=f"honeypot-proxy-{self.port}")
        self._thread.start()

    def stop(self) -> None:
        if self.server:
            self.server.should_exit = True


_proxies: dict[int, HoneypotProxyServer] = {}
_proxy_lock = threading.Lock()


def start_proxy(port: int, app: FastAPI) -> None:
    with _proxy_lock:
        old = _proxies.get(port)
        if old:
            old.stop()
        server = HoneypotProxyServer(app, port)
        server.start()
        _proxies[port] = server


def stop_proxy(port: int) -> None:
    with _proxy_lock:
        server = _proxies.pop(port, None)
    if server:
        server.stop()
