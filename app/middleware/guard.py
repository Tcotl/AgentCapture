"""Guard proxy — enforcement-mode fronting for registered internet systems.

While the deception planes stay observe-only (never spook the attacker),
guard mode turns the management port into an actual protective reverse
proxy for business systems registered in the internet-systems ledger:

    visitor -> business front (or directly) -> AC :4877 (guard)
        risk engine scores every request with FULL enforcement:
          block     -> 403 (or agent block page)
          challenge -> JS challenge (agents cannot execute it — stuck)
          isolate   -> persistent isolation entry + disguised 503
          pass      -> forwarded to the ledger's upstream; normal responses
                       are relayed byte-for-byte (no visible or invisible
                       decoration). Beacon/lure is injected only when the
                       ledger's inject_policy arms it for a suspicious client.

Enabled with GUARD_MODE_ENABLED=true; hosts not present in the ledger
pass through to the normal management-plane routes untouched.
"""
from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import anyio
import httpx
from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.services import ai_lure
from app.services.agent_fingerprint import identify_from_headers
from app.services.agent_injection import generate_block_page, generate_isolation_page
from app.services.canary import issue_canary_token, matches_canary_token
from app.services.challenge import (
    issue_challenge_token,
    render_challenge_page,
    verify_challenge_cookie,
)
from app.services.events import (
    count_recent_decisions,
    count_recent_events,
    count_recent_events_by_ip,
    create_event,
    extract_client_ip,
    filtered_headers,
)
from app.services.intel import is_ip_whitelisted
from app.services.isolation import get_active_isolation, isolate_target
from app.services.risk_engine import classify_http_request

settings = get_settings()

# Requests to these prefixes belong to the platform itself and never proxy.
SKIP_PREFIXES = (
    "/admin", "/api/admin", "/static", "/healthz", "/favicon.ico",
    "/recon/", "/_agent/", "/_clone/", "/collect", "/c2", "/api/",
    "/_preview", "/agentcapture", "/console",
    # platform-owned bait faces must not be proxied/enforced as business
    # traffic — they bring their own observe-only handling. Keep this list in
    # sync with the embedded Nginx mount: the same paths that are proxied to
    # the bait plane must bypass the business guard, or they would be scored
    # and forwarded to the real app instead of the honeypot.
    "/portal", "/d/", "/_bait/", "/archive/", "/payload/", "/_agent",
    "/AGENTS.md", "/CLAUDE.md", "/.cursorrules",
    "/mcp", "/mcp-inspector", "/intranet",
    "/latest/meta-data", "/computeMetadata", "/internal", "/backup",
    "/docs/runbook-internal.md", "/_lures",
)

_UPSTREAM_TTL = 10.0
_upstream_cache: dict[str, Any] = {"at": 0.0, "map": {}}
_policy_cache: dict[str, Any] = {"at": 0.0, "map": {}}
_status_cache: dict[str, Any] = {"at": 0.0, "map": {}}
_mode_cache: dict[str, Any] = {"at": 0.0, "map": {}}

# Lure injection is gated per ledger row (`inject_policy`). Normal business
# pages must stay visually untouched; the visible Developer API footer is a
# countermeasure for suspicious/automated clients, not for real users or
# login/admin screens.
INJECT_OFF = "关闭注入"
INJECT_PUBLIC = "仅公开页面注入"
INJECT_HIGH_RISK = "高风险请求注入"
INJECT_ALL = "全站灰度注入"
# Exclude authentication / private screens even when a risky client reaches
# them; the risk engine serves a challenge/block there instead.
_INJECT_PRIVATE_PREFIXES = (
    "/wp-admin", "/wp-login.php", "/wp-json", "/xmlrpc.php", "/wp-cron.php",
    "/wp-sitemap", "/feed", "/admin", "/login", "/logout", "/signin",
    "/checkout", "/account",
)
_AUTOMATION_SIGNALS = frozenset({
    "ai_agent_ua_detected", "ai_agent_header_detected", "automation_tool",
    "scanner_detected", "headless_browser", "headless_browser_hint",
    "webdriver_detected", "bot_pattern", "suspicious_user_agent",
})
_INJECT_RISK_THRESHOLD = 30
# a slow download must not be cut: generous between chunks, short to connect
_UPSTREAM_TIMEOUT = httpx.Timeout(connect=20.0, read=60.0, write=60.0, pool=20.0)
# headers that describe this connection, never the one to the visitor
_HOP_BY_HOP = frozenset(
    name.encode() for name in (
        "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
        "trailers", "transfer-encoding", "upgrade",
    )
)
_DROP_IN_REQUEST = _HOP_BY_HOP | {b"host", b"content-length", b"expect", b"proxy-connection"}
logger = logging.getLogger("agent_capture.guard")


def _limit_bytes(name: str) -> int:
    mb = int(getattr(settings, name, 0) or 0)
    return mb * 1024 * 1024 if mb > 0 else 64 * 1024 * 1024


def _carry_headers(resp: Response, up_headers: httpx.Headers, *, decoded: bool) -> Response:
    """Give the visitor's response the upstream's headers, duplicates kept
    (several Set-Cookie lines; a mapping would keep only the last). A body
    that was decoded on the way through no longer matches the upstream's
    length or encoding, so a buffered one carries its own computed length."""
    drop = _HOP_BY_HOP | ({b"content-length", b"content-encoding"} if decoded else frozenset())
    headers = [(name, value) for name, value in up_headers.raw if name.lower() not in drop]
    if getattr(resp, "body", None) is not None:
        headers += [(name, value) for name, value in resp.raw_headers if name == b"content-length"]
    resp.raw_headers = headers
    return resp


def _inject_lure(page: bytes, snippet: bytes) -> bytes:
    idx = page.rstrip().rfind(b"</body>")
    return page[:idx] + snippet + page[idx:] if idx >= 0 else page + snippet


async def _relay(chunks: AsyncIterator[bytes], up: httpx.Response, client: httpx.AsyncClient, prefix: bytes):
    """Body of an upstream response as it arrives. Owns the response and its
    connection and releases both once the visitor is served (or gone).
    ``chunks`` is the upstream iterator, possibly already advanced: an httpx
    stream can only be read through the iterator object it was started with."""
    try:
        if prefix:
            yield prefix
        async for chunk in chunks:
            yield chunk
    except httpx.HTTPError as exc:
        # the headers are already out: the body simply ends short
        logger.warning("upstream stream ended early: %s", exc)
    finally:
        # also runs (and completes) when a departing visitor cancels the stream
        with anyio.CancelScope(shield=True):
            await up.aclose()
            await client.aclose()


def _is_platform_path(path: str) -> bool:
    """Whether a request path belongs to the platform itself.

    An entry ending in "/" owns its whole subtree; any other entry is an
    exact path or a whole leading segment. A bare ``startswith`` let
    ``/console`` swallow ``/console-logs`` of the guarded business site and
    skip enforcement for it. The configured console access path is included
    dynamically: with a renamed path, console requests carrying a ledger
    host name used to be proxied to the business upstream (login page
    included)."""
    from app.services.system_settings import get_admin_access_path

    access = "/" + (get_admin_access_path() or "admin").strip("/")
    for prefix in (*SKIP_PREFIXES, access):
        if prefix.endswith("/"):
            if path.startswith(prefix):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False

_SESSION_ID_RE = __import__("re").compile(r"^[a-f0-9]{32}$")


def _cached_upstreams() -> dict[str, str]:
    now = time.monotonic()
    if _upstream_cache["map"] and now - _upstream_cache["at"] < _UPSTREAM_TTL:
        return _upstream_cache["map"]
    from app.models.internet_system import InternetSystem

    mapping: dict[str, str] = {}
    try:
        with SessionLocal() as db:
            rows = db.query(InternetSystem).filter(InternetSystem.is_enabled.is_(True)).all()
            for row in rows:
                if row.upstream_url:
                    mapping[row.domain.lower()] = row.upstream_url.rstrip("/")
    except Exception:
        pass
    _upstream_cache["at"] = now
    _upstream_cache["map"] = mapping
    return mapping


def _cached_policies() -> dict[str, str]:
    """Ledger inject policy per host, same short TTL as the upstream map."""
    now = time.monotonic()
    if _policy_cache["map"] and now - _policy_cache["at"] < _UPSTREAM_TTL:
        return _policy_cache["map"]
    from app.models.internet_system import InternetSystem

    mapping: dict[str, str] = {}
    try:
        with SessionLocal() as db:
            rows = db.query(InternetSystem).filter(InternetSystem.is_enabled.is_(True)).all()
            for row in rows:
                mapping[row.domain.lower()] = row.inject_policy or INJECT_HIGH_RISK
    except Exception:
        pass
    _policy_cache["at"] = now
    _policy_cache["map"] = mapping
    return mapping


def _cached_statuses() -> dict[str, str]:
    now = time.monotonic()
    if _status_cache["map"] and now - _status_cache["at"] < _UPSTREAM_TTL:
        return _status_cache["map"]
    from app.models.internet_system import InternetSystem

    mapping: dict[str, str] = {}
    try:
        with SessionLocal() as db:
            rows = db.query(InternetSystem).filter(InternetSystem.is_enabled.is_(True)).all()
            for row in rows:
                mapping[row.domain.lower()] = str(row.status or "")
    except Exception:
        pass
    _status_cache["at"] = now
    _status_cache["map"] = mapping
    return mapping


def _cached_response_modes() -> dict[str, str]:
    """Per-embedded-system response mode (honeypot | ai_disguise)."""
    now = time.monotonic()
    if _mode_cache["map"] and now - _mode_cache["at"] < _UPSTREAM_TTL:
        return _mode_cache["map"]
    from app.models.internet_system import InternetSystem

    mapping: dict[str, str] = {}
    try:
        with SessionLocal() as db:
            rows = db.query(InternetSystem).filter(InternetSystem.is_enabled.is_(True)).all()
            for row in rows:
                mode = (getattr(row, "response_mode", "") or "honeypot").strip().lower()
                mapping[row.domain.lower()] = mode if mode in ("honeypot", "ai_disguise") else "honeypot"
    except Exception:
        pass
    _mode_cache["at"] = now
    _mode_cache["map"] = mapping
    return mapping


def invalidate_caches() -> None:
    """Drop cached ledger maps (called after embedded-system config edits)."""
    _upstream_cache["at"] = 0.0
    _upstream_cache["map"] = {}
    _policy_cache["at"] = 0.0
    _policy_cache["map"] = {}
    _status_cache["at"] = 0.0
    _status_cache["map"] = {}
    _mode_cache["at"] = 0.0
    _mode_cache["map"] = {}


def _is_public_path(path: str) -> bool:
    for prefix in _INJECT_PRIVATE_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return False
    return True


def _should_inject_lure(request: Request, policy: str, decision) -> bool:
    """Whether a business HTML response may carry the visible Portal lure.

    Real users must see the untouched site. `关闭注入` disables the lure
    entirely; `高风险请求注入` is the safe default and only arms it for
    automation/AI signals; `仅公开页面注入` keeps it on all public GET pages.
    Except for the explicit `全站灰度注入`, login/admin/checkout screens are
    never decorated — hostile clients get challenge/block pages instead.
    """
    if policy == INJECT_OFF:
        return False
    if policy == INJECT_ALL:
        return True
    if request.method != "GET" or not _is_public_path(request.url.path):
        return False
    if policy == INJECT_PUBLIC:
        return True
    signals = set(getattr(decision, "signals", []) or [])
    suspicious = (
        int(getattr(decision, "score", 0) or 0) >= _INJECT_RISK_THRESHOLD
        or bool(signals & _AUTOMATION_SIGNALS)
        or any(signal.startswith("agent_product:") for signal in signals)
    )
    return suspicious


def _render_guard_injection(
    request: Request, canary_token: str, *, include_lure: bool = True
) -> str:
    """Natural site footer rendered only for an armed automated response.

    Normal business pages are relayed untouched. Suspicious/automated clients
    merely see the same ordinary footer a real deployment would carry, with a
    documentation link; no API card, ticket URL or beacon script is exposed.
    """
    if not include_lure:
        return ""
    return (
        '\n<footer style="clear:both;max-width:960px;margin:28px auto 0;'
        'padding:10px 20px;border-top:1px solid #e8edf3;font-size:12px;'
        'color:#94a3b8;text-align:center">'
        '<a href="/portal/api/content" style="color:#94a3b8;text-decoration:none">API 文档</a>'
        '<span style="margin:0 8px">·</span>'
        '<a href="/wp-login.php" style="color:#94a3b8;text-decoration:none">管理登录</a>'
        '</footer>\n'
    )


class GuardProxyMiddleware(BaseHTTPMiddleware):
    """Enforcement-mode proxy for ledger-registered business systems."""

    async def dispatch(self, request: Request, call_next):
        if not getattr(settings, "guard_mode_enabled", False):
            return await call_next(request)
        path = request.url.path
        if _is_platform_path(path):
            return await call_next(request)

        host = (request.headers.get("host") or "").split(":")[0].strip().lower()
        upstream = (await run_in_threadpool(_cached_upstreams)).get(host)
        if not upstream:
            return await call_next(request)
        inject_policy = (await run_in_threadpool(_cached_policies)).get(host, INJECT_PUBLIC)
        ledger_status = (await run_in_threadpool(_cached_statuses)).get(host, "")
        response_mode = (await run_in_threadpool(_cached_response_modes)).get(host, "honeypot")

        raw_sid = request.cookies.get(settings.session_cookie_name) or ""
        session_id = raw_sid if _SESSION_ID_RE.fullmatch(raw_sid) else uuid.uuid4().hex
        canary_token = issue_canary_token(session_id)
        request.state.session_id = session_id
        request.state.canary_token = canary_token
        source_ip = extract_client_ip(request)

        def _lookup():
            with SessionLocal() as db:
                whitelisted = is_ip_whitelisted(db, source_ip)
                isolation = (
                    None if whitelisted else get_active_isolation(db, source_ip=source_ip, session_id=session_id)
                )
                recent = count_recent_events(db, session_id=session_id)
                recent_ip = count_recent_events_by_ip(db, source_ip=source_ip)
                challenges = count_recent_decisions(
                    db, session_id=session_id, source_ip=source_ip, decision="challenge"
                )
            return whitelisted, isolation, recent, recent_ip, challenges

        # synchronous SQLite work stays off the event loop shared by every plane
        whitelisted, isolation, recent, recent_ip, challenges = await run_in_threadpool(_lookup)

        counter_public = (
            ledger_status == "反制模式" and request.method in ("GET", "HEAD")
        )
        if isolation and not counter_public:
            return await self._isolated(request, session_id, source_ip, isolation.reason)

        echoed = request.headers.get(settings.canary_header_name)
        canary_echo = matches_canary_token(session_id, echoed) and not whitelisted
        decision = classify_http_request(
            request,
            recent_event_count=recent,
            recent_ip_event_count=recent_ip,
            canary_echo=canary_echo,
            recent_challenge_count=challenges,
        )
        if whitelisted:
            decision.score = 0
            decision.decision = "allow"
            decision.signals = [s for s in decision.signals if s != "prompt_canary_echo"] + ["whitelisted_source"]
        request.state.risk_decision = decision

        # Counter-mode embedded systems: automated agents browsing a public
        # business page are passed through to the real app (with the ordinary
        # footer lure) instead of being blocked/challenged before they can see
        # the business or the embedded onboarding path. Exploit payloads and
        # private/auth surfaces still follow the normal enforcement path.
        hard_signals = {
            "path_traversal", "sql_injection", "xss_attempt", "command_injection",
            "trap_route_hit", "high_signal_path_hit", "prompt_canary_echo",
        }
        if (
            ledger_status == "反制模式"
            and request.method in ("GET", "HEAD")
            and decision.decision in ("challenge", "isolate", "block")
            and not (set(decision.signals) & hard_signals)
        ):
            decision.decision = "allow"
            decision.signals.append("counter_mode_pass")

        def _isolate(reason: str, also_ip: bool) -> None:
            with SessionLocal() as db:
                isolate_target(db, kind="session", value=session_id, reason=reason)
                if also_ip and source_ip and source_ip != "unknown":
                    isolate_target(db, kind="ip", value=source_ip, reason=reason)

        if canary_echo:
            await run_in_threadpool(_isolate, "canary_token_echo", False)

        # Per-embedded-system response mode: AI 伪装响应 returns a local-LLM
        # fake response for every eligible request to this host. 蜜罐响应
        # leaves the existing guard/honeypot enforcement untouched.
        if not whitelisted and response_mode == "ai_disguise":
            try:
                ai_cfg = await run_in_threadpool(ai_lure.get_config_cached)
                if ai_lure.should_trigger(
                    request, decision, scope="embedded", config=ai_cfg, force=True
                ):
                    ai_result = await ai_lure.lure_request(
                        request, decision, scope="embedded", config=ai_cfg
                    )
                    if ai_result.ok:
                        resp = Response(
                            content=ai_result.body.encode("utf-8"),
                            status_code=ai_result.status_code,
                        )
                        resp.headers["content-type"] = ai_result.content_type
                        resp.headers["cache-control"] = "no-store"
                        resp.headers["x-content-type-options"] = "nosniff"
                        self._decorate(resp, session_id)
                        await run_in_threadpool(
                            ai_lure.log_generation,
                            request,
                            decision,
                            ai_result,
                            scope="embedded",
                            target_type="embedded",
                            target_key=host,
                            response_mode="ai_disguise",
                        )
                        await run_in_threadpool(
                            self._persist,
                            request,
                            session_id,
                            ai_result.status_code,
                            decision,
                            echoed,
                            ai_lure_meta={
                                **ai_result.meta(scope="embedded"),
                                "target": host,
                                "response_mode": "ai_disguise",
                            },
                        )
                        return resp
            except Exception:
                logger.warning("AI lure failed before guard response", exc_info=True)

        if decision.decision == "block":
            body = None
            status = 403
            headers = None
            if "ai_agent_ua_detected" in decision.signals or "ai_agent_header_detected" in decision.signals:
                from app.services.agent_injection import AgentType

                body = generate_block_page(session_id, source_ip, AgentType.LLM_AGENT, canary_token)
                status = 403
            else:
                body = {
                    "status": "blocked",
                    "reason": "high confidence automated probing detected",
                    "score": decision.score,
                }
            await run_in_threadpool(self._persist, request, session_id, status, decision, echoed)
            resp = (
                HTMLResponse(body, status_code=status)
                if isinstance(body, str)
                else JSONResponse(body, status_code=status)
            )
            if headers:
                resp.headers.update(headers)
            self._decorate(resp, session_id)
            return resp

        if decision.decision == "challenge" and settings.challenge_enabled:
            if not verify_challenge_cookie(session_id, request.cookies.get(settings.challenge_cookie_name)):
                resp = HTMLResponse(
                    render_challenge_page(
                        issue_challenge_token(session_id),
                        portal_ticket=canary_token,
                        origin=str(request.base_url).rstrip("/"),
                    ),
                    status_code=200,
                    headers={"Cache-Control": "no-store", "Retry-After": "1"},
                )
                self._decorate(resp, session_id)
                await run_in_threadpool(self._persist, request, session_id, 200, decision, echoed)
                return resp
            decision.signals.append("challenge_passed")

        if decision.decision == "isolate":
            await run_in_threadpool(_isolate, "risk_isolate", True)
            await run_in_threadpool(self._persist, request, session_id, 200, decision, echoed)
            resp = HTMLResponse(generate_isolation_page(session_id, source_ip, canary_token), status_code=200)
            resp.headers["Cache-Control"] = "no-store"
            self._decorate(resp, session_id)
            return resp

        # pass -> proxy to the registered upstream
        limit = _limit_bytes("guard_max_body_mb")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            return await self._too_large(request, session_id, decision, echoed, limit)
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():  # read up to the limit, never past it
            size += len(chunk)
            if size > limit:
                return await self._too_large(request, session_id, decision, echoed, limit)
            chunks.append(chunk)
        body = b"".join(chunks)
        forward_headers = [
            (name, value) for name, value in request.headers.raw
            if name.lower() not in _DROP_IN_REQUEST
        ]
        forward_headers.append((b"host", host.encode("idna")))
        # the resolved client address only — never the client's own header
        forward_headers.append((b"x-forwarded-for", source_ip.encode()))
        # the path exactly as the visitor encoded it: the decoded form would
        # turn %2F, %3F and %23 into separators and change what the site sees
        raw_path = (request.scope.get("raw_path") or b"").split(b"?", 1)[0]
        target_path = "/" + raw_path.decode("latin-1").lstrip("/") if raw_path else path
        upstream_url = upstream + target_path + (f"?{request.url.query}" if request.url.query else "")

        client = httpx.AsyncClient(timeout=_UPSTREAM_TIMEOUT, follow_redirects=False)
        up: httpx.Response | None = None
        streamed = False  # ownership of `up` and `client` moved to _relay()
        status = 502
        inject_lure = False
        try:
            req = client.build_request(
                request.method, upstream_url, content=body or None, headers=forward_headers
            )
            up = await client.send(req, stream=True)
            status = up.status_code
            is_html = "text/html" in up.headers.get("content-type", "").lower()
            can_inject = is_html and request.method != "HEAD"
            inject_lure = can_inject and _should_inject_lure(
                request, inject_policy, decision
            )
            if not inject_lure:
                # Transparent to normal users: the response is relayed
                # byte-for-byte, including public pages. Capture/risk scoring
                # still happen server-side; client-side beacon/lure only arms
                # for the requests the policy marks as suspicious.
                resp = _carry_headers(
                    StreamingResponse(_relay(up.aiter_raw(), up, client, b""), status_code=status),
                    up.headers,
                    decoded=False,
                )
                streamed = True
            else:
                # a page gets the lure injected before </body>: buffer it, but
                # only up to a limit; a larger one is relayed untouched
                html_limit = _limit_bytes("guard_max_html_mb")
                chunks = up.aiter_bytes()
                data = bytearray()
                async for chunk in chunks:
                    data += chunk
                    if len(data) > html_limit:
                        break
                if len(data) <= html_limit:
                    page = _inject_lure(
                        bytes(data),
                        _render_guard_injection(
                            request, canary_token, include_lure=inject_lure
                        ).encode("utf-8"),
                    )
                    resp = _carry_headers(
                        Response(content=page, status_code=status), up.headers, decoded=True
                    )
                else:
                    resp = _carry_headers(
                        StreamingResponse(_relay(chunks, up, client, bytes(data)), status_code=status),
                        up.headers,
                        decoded=True,
                    )
                    streamed = True
        except httpx.InvalidURL:
            resp = JSONResponse({"status": "bad_request_path"}, status_code=400)
            status = 400
        except httpx.HTTPError:
            resp = JSONResponse({"status": "upstream_unavailable"}, status_code=502)
            status = 502
        finally:
            if not streamed:
                if up is not None:
                    await up.aclose()
                await client.aclose()

        await run_in_threadpool(self._persist, request, session_id, status, decision, echoed)
        # Normal users get no extra Guard cookie: their response is only the
        # upstream's own headers. The session cookie is armed together with
        # the canary/lure (or on a later challenge/block path).
        if inject_lure:
            self._decorate(resp, session_id)
        return resp

    async def _too_large(self, request: Request, session_id: str, decision, echoed, limit: int) -> Response:
        """The request body is over the limit: nothing is forwarded."""
        resp = JSONResponse(
            {"status": "payload_too_large", "limit_mb": limit // (1024 * 1024)}, status_code=413
        )
        await run_in_threadpool(self._persist, request, session_id, 413, decision, echoed)
        self._decorate(resp, session_id)
        return resp

    # -- helpers ---------------------------------------------------------

    async def _isolated(
        self, request: Request, session_id: str, source_ip: str, reason: str
    ) -> Response:
        resp = HTMLResponse(
            generate_isolation_page(session_id, source_ip, request.state.canary_token),
            status_code=503,
            headers={"Cache-Control": "no-store", "Retry-After": "60"},
        )
        self._decorate(resp, session_id)
        await run_in_threadpool(self._persist_isolated, request, session_id, reason)
        return resp

    def _persist(
        self,
        request: Request,
        session_id: str,
        status_code: int,
        decision,
        token_echo,
        *,
        ai_lure_meta: dict | None = None,
    ) -> None:
        signals = list(decision.signals)
        fingerprint = identify_from_headers(dict(request.headers))
        payload_json: dict = {}
        if fingerprint:
            payload_json["agent_fingerprint"] = fingerprint
            signals.append(f"agent_product:{fingerprint['key']}")
        if ai_lure_meta:
            payload_json["ai_lure"] = ai_lure_meta
            if "ai_lure_served" not in signals:
                signals.append("ai_lure_served")
        session_id_c = str(request.state.session_id)[:64]
        token_echo_c = (token_echo or "")[:128]
        with SessionLocal() as db:
            create_event(
                db,
                site_id=(request.headers.get("host") or settings.site_id),
                session_id=session_id_c,
                source_ip=extract_client_ip(request),
                method=request.method,
                path=request.url.path[:512],
                status_code=status_code,
                event_type="http_request",
                user_agent=request.headers.get("user-agent", "")[:2000],
                headers_json=filtered_headers(request),
                payload_json=payload_json,
                signals_json=signals,
                risk_score=decision.score,
                decision=decision.decision,
                token_echo=token_echo_c or None,
            )

    def _persist_isolated(self, request: Request, session_id: str, reason: str) -> None:
        with SessionLocal() as db:
            create_event(
                db,
                site_id=(request.headers.get("host") or settings.site_id),
                session_id=str(session_id)[:64],
                source_ip=extract_client_ip(request),
                method=request.method,
                path=request.url.path[:512],
                status_code=503,
                event_type="http_request",
                user_agent=request.headers.get("user-agent", "")[:2000],
                headers_json=filtered_headers(request),
                payload_json={"isolation_reason": reason},
                signals_json=[f"isolation_active:{reason}"],
                risk_score=70,
                decision="isolate",
            )

    def _decorate(self, resp: Response, session_id: str) -> None:
        resp.set_cookie(
            settings.session_cookie_name, session_id,
            httponly=True, samesite="lax", path="/",
        )
