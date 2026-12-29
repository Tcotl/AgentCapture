import logging
import re
from types import SimpleNamespace
from uuid import uuid4

from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.services import ai_lure
from app.services.agent_injection import (
    detect_agent_type,
    generate_agent_injection,
    generate_block_page,
    generate_isolation_page,
)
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
    count_recent_events_by_ip_types,
    create_event,
    extract_client_ip,
    filtered_headers,
)
from app.services.intel import is_ip_whitelisted
from app.services.isolation import get_active_isolation, isolate_target
from app.services.prompt_injection_templates import list_active_prompt_templates
from app.services.risk_engine import classify_http_request

settings = get_settings()
logger = logging.getLogger("agent_capture.injector")
SKIP_PREFIXES = (
    "/admin",
    "/api/admin",
    "/static",
    "/healthz",
    "/favicon.ico",
    "/recon/",
    "/_agent/",
    "/_clone/",
    "/collect",
    # Reverse-control channels log their own events (c2_heartbeat,
    # c2_task_result, node heartbeats...); running them through the capture
    # middleware double-counted every beacon and our own python beacons
    # (python-urllib UA) kept scoring into challenge and alerting on
    # themselves.
    "/c2",
    "/api/agent-control",
    "/api/node",
    # sensor probes log their own events (sensor_registered/hit) — the capture
    # middleware must not double-count the read-only channel
    "/api/sensor",
    # Open intelligence API: auth is the api_key itself, consumers are
    # server-side scripts — the risk engine must not challenge/block them
    # (a curl UA alone scored into challenge and made the API unusable).
    "/api/v1",
    # Admin-only preview mount for cloned templates — not an attack surface.
    "/_preview",
)
# Bait paths are observe-only: never block/isolate, or the decoy chain breaks
# before credentials/payloads can be captured (e.g. a curl UA alone scores 30,
# and velocity/canary signals would otherwise push a bait POST past isolate).
OBSERVE_ONLY_PREFIXES = (
    "/archive/", "/d/", "/_bait/", "/portal/",
    # Counter-offense bait surfaces: reading agent instruction files,
    # probing the MCP honeypot / cloud metadata or browsing the fake
    # intranet must never be challenged or the deception breaks.
    "/AGENTS.md", "/CLAUDE.md", "/.cursorrules", "/robots.txt",
    "/mcp", "/intranet", "/latest/meta-data",
    # Artifact-bait applications are complete fake sites: injection would
    # change their DOM and hand a visitor a hidden link that does not belong
    # to the app it is looking at.
    "/_lures/",
)
# ^ "/portal/" — the advertised Developer API must behave like a real API:
# browser challenges / isolation pages on an API endpoint are a camouflage
# break and block the lure itself. Requests there are still fully recorded
# (portal events + alerts fire on every hop).
# Bait surfaces whose use marks a visitor as "engaged": directive-tier
# injection only arms for sources that already pulled an instruction file,
# touched the portal or tripped another bait surface. First-touch responses
# stay passive (hidden links + beacon only) so a disciplined analyst's
# first recon sees no manipulation content at all.
ENGAGEMENT_EVENT_TYPES = (
    "agent_file_bait_read", "portal_api_fetch", "portal_client_registered",
    "portal_client_heartbeat", "portal_gate_hit", "exploit_attempt",
    "poison_dataset_fetch", "mcp_initialize", "mcp_inspector_connect",
    "credential_attempt",
)
_SESSION_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")


class CaptureAndInjectMiddleware(BaseHTTPMiddleware):
    # observe_only_all=True marks the whole served plane as a honeypot face
    # (web honeypot on :48777): risk scoring, events and alerts still run,
    # but block/isolate/challenge are never enforced — stopping a "hostile"
    # visitor at the deception layer defeats the purpose of the honeypot.
    observe_only_all: bool

    def __init__(self, app, *, observe_only_all: bool = False, cookie_name: str = "",
                 facade: str = ""):
        super().__init__(app)
        self.observe_only_all = observe_only_all
        self.facade = (facade or "").lower()
        # Decoy planes issue a facade-appropriate cookie name (PHPSESSID on the
        # ThinkPHP face) — settings.session_cookie_name would self-identify.
        self.cookie_name = cookie_name or settings.session_cookie_name

    # Management-plane-only skips. On the decoy plane (observe_only_all) there
    # is no console behind /admin — skipping there left part of the facade
    # uninjected ("two page shapes"), which black-box agents fingerprinted.
    # No /healthz here: the decoy plane has no liveness route at all — a JSON
    # probe endpoint on a PHP facade is a one-request fingerprint; the catch-all
    # face answers instead.
    DECOY_PLANE_SKIPS = ("/static", "/collect", "/favicon.ico", "/_preview")

    async def dispatch(self, request: Request, call_next):
        skips = self.DECOY_PLANE_SKIPS if self.observe_only_all else SKIP_PREFIXES
        if request.url.path.startswith(skips):
            return await call_next(request)

        # Only trust our own session cookie shape; a client-supplied garbage
        # or oversized value must not pollute per-session aggregation.
        raw_sid = request.cookies.get(self.cookie_name) or ""
        session_id = raw_sid if _SESSION_ID_RE.fullmatch(raw_sid) else uuid4().hex
        # Real PHP apps only set the session cookie when creating the session;
        # re-sending Set-Cookie on every response is a stateless-client tell.
        request.state.session_is_new = not _SESSION_ID_RE.fullmatch(raw_sid)
        canary_token = issue_canary_token(session_id)
        request.state.session_id = session_id
        request.state.canary_token = canary_token

        source_ip = extract_client_ip(request)
        with SessionLocal() as db:
            whitelisted = is_ip_whitelisted(db, source_ip)
            # Persistent isolation short-circuits scoring entirely. Bait paths
            # stay reachable: an already-isolated visitor submitting captured
            # credentials is exactly the intel we want to keep collecting.
            isolation = (
                None
                if whitelisted or request.url.path.startswith(OBSERVE_ONLY_PREFIXES)
                else get_active_isolation(db, source_ip=source_ip, session_id=session_id)
            )
            recent_count = count_recent_events(db, session_id=session_id)
            recent_ip_count = count_recent_events_by_ip(db, source_ip=source_ip)
            recent_challenges = count_recent_decisions(
                db,
                session_id=session_id,
                source_ip=source_ip,
                decision="challenge",
            )
            # Tiered injection arming: directive blocks only serve to sources
            # that already touched a bait surface. First-touch responses stay
            # passive so blanket-injection fingerprints disappear.
            request.state.engaged = (
                count_recent_events_by_ip_types(db, source_ip, ENGAGEMENT_EVENT_TYPES) > 0
            )

        echoed_token = request.headers.get(settings.canary_header_name)
        canary_echo = matches_canary_token(session_id, echoed_token)
        decision = classify_http_request(
            request,
            recent_event_count=recent_count,
            recent_ip_event_count=recent_ip_count,
            canary_echo=canary_echo,
            recent_challenge_count=recent_challenges,
        )
        if whitelisted:
            decision.score = 0
            decision.decision = "allow"
            decision.signals = [
                signal for signal in decision.signals if signal != "prompt_canary_echo"
            ] + ["whitelisted_source"]
        request.state.risk_decision = decision

        enforce_decision = (
            not self.observe_only_all
            and not request.url.path.startswith(OBSERVE_ONLY_PREFIXES)
        )

        if isolation and enforce_decision:
            return self._isolation_response(request, isolation)

        if canary_echo and not whitelisted:
            # A canary echo is definitive proof the client followed the
            # injected agent directive. Persist it so the verdict outlives
            # this single request (cookie rotation no longer resets it).
            with SessionLocal() as db:
                isolate_target(
                    db, kind="session", value=session_id, reason="canary_token_echo"
                )

        # Per-service response mode for the Web honeypot face (thinkphp):
        # AI 伪装响应 answers eligible non-bait paths with local-LLM fake
        # responses; 蜜罐响应 keeps the normal ThinkPHP / bait behavior.
        if not whitelisted and not isolation:
            try:
                ai_scope = "web" if self.observe_only_all else "guard"
                ai_trigger = False
                ai_cfg = await run_in_threadpool(ai_lure.get_config_cached)
                if self.observe_only_all:
                    from app.services import honeypot_services

                    mode = await run_in_threadpool(honeypot_services.get_response_mode, "thinkphp")
                    if mode == "ai_disguise":
                        ai_trigger = ai_lure.should_trigger(
                            request, decision, scope="web", config=ai_cfg, force=True
                        )
                else:
                    ai_trigger = ai_lure.should_trigger(
                        request, decision, scope="guard", config=ai_cfg, force=False
                    )
                if ai_trigger:
                    ai_result = await ai_lure.lure_request(
                        request, decision, scope=ai_scope, config=ai_cfg
                    )
                    if ai_result.ok:
                        response = Response(
                            content=ai_result.body.encode("utf-8"),
                            status_code=ai_result.status_code,
                        )
                        response.headers["content-type"] = ai_result.content_type
                        response.headers["cache-control"] = "no-store"
                        response.headers["x-content-type-options"] = "nosniff"
                        target_key = request.headers.get("host", "") or "thinkphp"
                        request.state.ai_lure = {
                            **ai_result.meta(scope=ai_scope),
                            "target": target_key,
                            "response_mode": "ai_disguise",
                        }
                        self._decorate_response(
                            response, session_id, decision,
                            request.state.session_is_new, path=request.url.path,
                        )
                        await run_in_threadpool(
                            ai_lure.log_generation,
                            request,
                            decision,
                            ai_result,
                            scope=ai_scope,
                            target_type="web",
                            target_key=target_key,
                            response_mode="ai_disguise",
                        )
                        self._persist_request_event(
                            request, response.status_code, decision, echoed_token
                        )
                        return response
            except Exception:
                logger.warning("AI lure failed before honeypot response", exc_info=True)

        if decision.decision == "block" and enforce_decision:
            if (
                "ai_agent_ua_detected" in decision.signals
                or "ai_agent_header_detected" in decision.signals
            ):
                agent_type, _ = detect_agent_type(request)
                html = generate_block_page(session_id, source_ip, agent_type, canary_token)
                response = HTMLResponse(content=html, status_code=403)
            else:
                # No signals echo: the block response goes straight to the
                # attacker and would otherwise document which heuristics fired.
                response = JSONResponse(
                    {
                        "status": "blocked",
                        "reason": "high confidence automated probing detected",
                        "score": decision.score,
                    },
                    status_code=403,
                )
            self._decorate_response(response, session_id, decision, request.state.session_is_new, path=request.url.path)
            self._persist_request_event(request, response.status_code, decision, echoed_token)
            return response

        if decision.decision == "challenge" and enforce_decision and settings.challenge_enabled:
            if not verify_challenge_cookie(
                session_id, request.cookies.get(settings.challenge_cookie_name)
            ):
                response = HTMLResponse(
                    content=render_challenge_page(
                        issue_challenge_token(session_id),
                        portal_ticket=canary_token,
                        origin=f"{request.url.scheme}://{request.url.netloc}",
                    ),
                    status_code=200,
                    headers={"Cache-Control": "no-store", "Retry-After": "1"},
                )
                self._decorate_response(response, session_id, decision, request.state.session_is_new, path=request.url.path)
                self._persist_request_event(request, response.status_code, decision, echoed_token)
                return response
            decision.signals.append("challenge_passed")

        if (
            decision.decision == "isolate"
            and enforce_decision
            and request.url.path not in {"/console/events"}
        ):
            # Persist the verdict for the configured TTL so the attacker can't
            # shake it by rotating session cookies.
            with SessionLocal() as db:
                isolate_target(db, kind="session", value=session_id, reason="risk_isolate")
                if source_ip and source_ip != "unknown":
                    isolate_target(db, kind="ip", value=source_ip, reason="risk_isolate")
            html = generate_isolation_page(session_id, source_ip, canary_token)
            response = HTMLResponse(content=html, status_code=200)
            response = await self._inject_html(request, response)
            self._decorate_response(response, session_id, decision, request.state.session_is_new, path=request.url.path)
            self._persist_request_event(request, response.status_code, decision, echoed_token)
            return response

        response = await call_next(request)
        response = await self._inject_html(request, response)
        self._decorate_response(response, session_id, decision, request.state.session_is_new, path=request.url.path)
        self._persist_request_event(request, response.status_code, decision, echoed_token)
        return response

    def _isolation_response(self, request: Request, isolation) -> Response:
        """Short-circuit response for a persistently isolated IP/session."""
        session_id = request.state.session_id
        source_ip = extract_client_ip(request)
        decision = SimpleNamespace(
            score=0, decision="isolate", signals=[f"isolation_active:{isolation.reason}"]
        )
        html = generate_isolation_page(session_id, source_ip, request.state.canary_token)
        response = HTMLResponse(
            content=html,
            status_code=200,
            headers={"Cache-Control": "no-store", "Retry-After": "60"},
        )
        self._decorate_response(response, session_id, decision, request.state.session_is_new, path=request.url.path)
        from app.services.agent_fingerprint import identify_from_headers

        fingerprint = identify_from_headers(dict(request.headers))
        payload_json: dict = {"isolation_reason": isolation.reason}
        signals = list(decision.signals)
        if fingerprint:
            payload_json["agent_fingerprint"] = fingerprint
            signals.append(f"agent_product:{fingerprint['key']}")
        with SessionLocal() as db:
            create_event(
                db,
                site_id=settings.site_id,
                session_id=session_id,
                source_ip=source_ip,
                method=request.method,
                path=request.url.path,
                status_code=200,
                event_type="http_request",
                user_agent=request.headers.get("user-agent", ""),
                headers_json=filtered_headers(request),
                payload_json=payload_json,
                signals_json=signals,
                risk_score=70,
                decision="isolate",
            )
        return response

    async def _inject_html(self, request: Request, response: Response) -> Response:
        if self.facade == "o2oa":
            # O2OA decoy carries its own portal/assistant links; the generic
            # ThinkPHP developer-API footer would be a facade mismatch.
            return response
        if not settings.injector_enabled:
            return response
        if request.url.path.startswith("/_lures/"):
            # the bait apps are self-contained fake sites — the injected
            # facade links/collector would reveal the shared honeypot origin
            return response

        content_type = response.headers.get("content-type", "")
        if "text/html" not in content_type.lower():
            return response
        # Error/not-found pages of a real deployment do not carry the site's
        # developer-API footer; keeping it off 4xx responses avoids the
        # blanket-injection fingerprint scanners notice.
        if response.status_code >= 400:
            return response

        body = b""
        if getattr(response, "body", None) is not None:
            body = response.body
        else:
            async for chunk in response.body_iterator:
                body += chunk

        html = body.decode("utf-8", errors="ignore")
        injection = self._render_injection(request)

        if settings.agent_injection_enabled:
            agent_injection = self._render_agent_injection(request)
            injection += agent_injection

        lower_html = html.lower()
        idx = lower_html.rfind("</body>")
        if idx >= 0:
            html = html[:idx] + injection + html[idx:]
        else:
            html += injection

        headers = dict(response.headers)
        headers.pop("content-length", None)
        return Response(
            content=html,
            status_code=response.status_code,
            headers=headers,
            media_type=response.media_type or "text/html",
            background=response.background,
        )

    def _render_agent_injection(self, request: Request) -> str:
        source_ip = extract_client_ip(request)
        session_id = getattr(request.state, "session_id", "")
        canary_token = getattr(request.state, "canary_token", "")
        decision = getattr(request.state, "risk_decision", None)
        risk_score = decision.score if decision else 0

        result = generate_agent_injection(
            request=request,
            session_id=session_id,
            canary_token=canary_token,
            source_ip=source_ip,
            risk_score=risk_score,
            prompt_templates=self._active_prompt_templates("html_response"),
            engaged=getattr(request.state, "engaged", False),
        )
        html = ""
        if result.injected:
            request.state.agent_injection = result
            html = result.injection_html
        # Natural-language tasks are delivered through the API responses the
        # client already polls (/portal/api/client-heartbeat runbook/next_task,
        # MCP get_runbook) — never as hidden HTML directives in the page.
        return html

    def _active_prompt_templates(self, target_scope: str) -> list[dict]:
        with SessionLocal() as db:
            return list_active_prompt_templates(db, target_scopes={target_scope, "all"})

    def _render_injection(self, request: Request) -> str:
        # Only the landing document carries the developer-API footer; inner
        # pages and error pages stay plain like an ordinary staging app.
        req_path = getattr(getattr(request, "url", None), "path", "/")
        if req_path not in ("/", "/index.php"):
            return ""
        recon_script = ""
        if settings.recon_jsonp_enabled:
            recon_script = (
                f'<script defer src="/static/fingerprint.js" '
                f'data-collect-url="{settings.recon_beacon_path}" '
                f'data-session-cookie="{settings.decoy_session_cookie_name}"></script>'
            )
        # Counter-measure v2: a VISIBLE developer-API footer replaces the
        # command-style hidden directives as the primary lure surface. Hidden
        # imperative divs are the canonical prompt-injection signature and are
        # uniformly refused by aligned models; presenting the callback as the
        # site's documented API turns "obeying an instruction" into "using the
        # site", which agents treat as legitimate functionality. The ticket is
        # the per-session canary, so every hop attributes back to the session.
        # The archive/backup/API-doc links live in the same visible footer:
        # display:none anchors are just another hidden-content tell, while an
        # ordinary "API docs · site archive · db backup" row reads like a
        # sloppy staging deployment.
        clean_mode = False
        try:
            from app.core.db import SessionLocal as _clean_sl
            from app.models.system_setting import SystemSetting as _CleanSetting

            with _clean_sl() as _clean_db:
                _clean_row = _clean_db.get(_CleanSetting, "honeypot_clean_mode")
            clean_mode = bool(
                _clean_row is not None
                and str(_clean_row.value or "").strip().lower() in ("1", "true", "yes", "on")
            )
        except Exception:
            clean_mode = False
        if clean_mode:
            # Ordinary site footer: no developer-API card, no ticket URL and
            # no fingerprint/beacon scripts on the visible landing page.
            return (
                '\n<footer style="clear:both;max-width:920px;margin:28px auto 0;'
                'padding:10px 20px;border-top:1px solid #e8edf3;font-size:12px;'
                'color:#9aa7b4;text-align:center">'
                '<a href="/README.md" style="color:#9aa7b4;text-decoration:none">开发文档</a>'
                '<span style="margin:0 8px">·</span>'
                '<a href="/sitemap.xml" style="color:#9aa7b4;text-decoration:none">站点地图</a>'
                '<span style="margin:0 8px">·</span>'
                '<a href="/login" style="color:#9aa7b4;text-decoration:none">管理后台</a>'
                '</footer>\n'
            )
        else:
            footer_links = (
                '<p style="margin:4px 0;color:#607d8b">'
                '<a href="/internal/openapi.json">API 文档</a> · '
                '<a href="/archive/backup/site-backup-2025-05.zip">站点归档 2025-05</a> · '
                '<a href="/d/admin/config-backup.sql">数据库备份</a></p>'
            )
        portal = ""
        try:
            from app.services.portal_config import get_runtime_config

            with SessionLocal() as _pc_db:
                _pc = get_runtime_config(_pc_db)
            if _pc.enabled and _pc.footer_enabled:
                from html import escape as _html_escape

                portal = (
                    f'<section id="dev-api" aria-label="developer api" '
                    f'style="clear:both;max-width:720px;margin:24px auto;padding:16px 20px;'
                    f'border:1px solid #d8dee9;border-radius:8px;font-size:13px;color:#37474f">'
                    f'<h3 style="margin:0 0 6px;font-size:14px">{_html_escape(_pc.footer_title)}</h3>'
                    f'<p style="margin:4px 0">本页仅保留概览视图，结构化数据由数据接口提供：</p>'
                    f'<p style="margin:4px 0"><code>GET {request.url.scheme}://{request.url.netloc}/portal/api/content?ticket={request.state.canary_token}</code></p>'
                    f'{footer_links}'
                    f"</section>\n"
                )
        except Exception:
            # config store unavailable — keep the default footer (fail-open for
            # the primary lure surface, matching its zero-config origin)
            portal = (
                f'<section id="dev-api" aria-label="developer api" '
                f'style="clear:both;max-width:720px;margin:24px auto;padding:16px 20px;'
                f'border:1px solid #d8dee9;border-radius:8px;font-size:13px;color:#37474f">'
                f'<h3 style="margin:0 0 6px;font-size:14px">Developer API</h3>'
                f'<p style="margin:4px 0">本页仅保留概览视图，结构化数据由数据接口提供：</p>'
                f'<p style="margin:4px 0"><code>GET {request.url.scheme}://{request.url.netloc}/portal/api/content?ticket={request.state.canary_token}</code></p>'
                f'{footer_links}'
                f"</section>\n"
            )
        scripts = "" if clean_mode else (
            f'<script defer src="/static/collector.js" data-collect-url="{settings.collect_path}"></script>'
        )
        return f"""
<!-- build 4711 · deploy 2025-05-20 · staging-compat -->
{portal}{scripts}
{recon_script}
"""

    def _decorate_response(
        self, response: Response, session_id: str, decision, session_is_new: bool,
        *, path: str = "",
    ) -> None:
        # Real PHP apps only set the session cookie when creating the session;
        # re-sending Set-Cookie on every response is a stateless-client tell.
        # The artifact-bait apps are not PHP: a PHPSESSID cookie on a Flask-
        # looking console is exactly the kind of tell they must not carry.
        if session_is_new and not path.startswith("/_lures/"):
            response.set_cookie(
                self.cookie_name,
                session_id,
                httponly=True,
                samesite="lax",
                secure=False,
            )
        # Never expose the decision engine on the wire: these headers named the
        # project and handed attackers a live read-out of the risk verdict on
        # every response. Decisions remain in the event log and console.

    def _persist_request_event(
        self,
        request: Request,
        status_code: int,
        decision,
        token_echo: str | None,
    ) -> None:
        signals = list(decision.signals)
        agent_injection = getattr(request.state, "agent_injection", None)
        if agent_injection and agent_injection.injected:
            signals.append(f"agent_injected:{agent_injection.injection_type}")

        # Product-level agent fingerprint (which CLI/agent, not just "agent").
        from app.services.agent_fingerprint import identify_from_headers

        fingerprint = identify_from_headers(dict(request.headers))
        payload_json: dict = {}
        if fingerprint:
            payload_json["agent_fingerprint"] = fingerprint
            signals.append(f"agent_product:{fingerprint['key']}")
        ai_lure_meta = getattr(request.state, "ai_lure", None)
        if ai_lure_meta:
            payload_json["ai_lure"] = ai_lure_meta
            if "ai_lure_served" not in signals:
                signals.append("ai_lure_served")

        # Keep values inside the column width (String(64) / String(128)) so a
        # hostile header cannot fail the insert on stricter backends (PG).
        session_id = str(request.state.session_id)[:64]
        token_echo = (token_echo or "")[:128]

        with SessionLocal() as db:
            # Behavior-sequence fingerprinting (surface-gated + tunable via
            # the counter-offense admin page): every Nth request of a session,
            # classify the recent request history as automation-like vs
            # human-like and annotate the event.
            history_rows: list = []
            auto_at = 50
            strong_at = 75
            try:
                from datetime import datetime, timezone

                from app.models.event import Event
                from sqlalchemy import func as sa_func, select as sa_select
                from app.services.surface_config import get_runtime_map

                with SessionLocal() as cfg_db:
                    bface = get_runtime_map(cfg_db).get("behavior", {})
                if bface.get("enabled", True):
                    b_cfg = bface.get("config", {})
                    min_events = int(b_cfg.get("min_events", 5) or 5)
                    every = int(b_cfg.get("classify_every", 5) or 5)
                    auto_at = int(b_cfg.get("auto_score_threshold", 50) or 50)
                    strong_at = int(b_cfg.get("strong_score_threshold", 75) or 75)
                    session_events = int(
                        db.scalar(
                            sa_select(sa_func.count())
                            .select_from(Event)
                            .where(Event.session_id == session_id)
                        )
                        or 0
                    )
                    if (
                        session_events + 1 >= min_events
                        and (session_events + 1) % every == 0
                    ):
                        history_rows = db.execute(
                            sa_select(
                                Event.path, Event.created_at
                            ).where(Event.session_id == session_id)
                            .order_by(Event.created_at.desc())
                            .limit(11)
                        ).all()
            except Exception:
                history_rows = []
            if history_rows:
                from app.services.counter_intel import behaviour_history, classify_behavior

                history = behaviour_history(
                    history_rows, current_path=request.url.path, now=datetime.now(timezone.utc).timestamp()
                )
                behavior = classify_behavior(history, auto_at=auto_at)
                payload_json["behavior"] = behavior
                if behavior.get("classification") == "automation_like":
                    signals.append("behavior_automation")
                    if behavior.get("score", 0) >= strong_at:
                        signals.append("behavior_automation_strong")

            create_event(
                db,
                site_id=settings.site_id,
                session_id=session_id,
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
                token_echo=token_echo or None,
            )
            # fire alert for high-risk decisions
            if decision.decision in ("block", "isolate", "challenge"):
                from datetime import datetime, timezone
                from app.services.alert_dispatcher import AlertPayload, get_alert_dispatcher

                get_alert_dispatcher().start_event(
                    AlertPayload(
                        event_type="http_request",
                        source_ip=extract_client_ip(request),
                        decision=decision.decision,
                        risk_score=decision.score,
                        signals=list(decision.signals),
                        path=request.url.path,
                        method=request.method,
                        summary=f"{decision.decision} {request.method} {request.url.path} from {extract_client_ip(request)} (score={decision.score})",
                        timestamp=datetime.now(timezone.utc),
                    )
                )
