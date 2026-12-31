import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import PlainTextResponse, Response

from app.core.config import enforce_secret_key, get_settings
from app.core.db import SessionLocal, init_db
from app.routes.admin import router as admin_router
from app.routes.agent_control import router as agent_control_router
from app.routes.c2 import gateway_router
from app.routes.c2 import router as c2_router
from app.routes.collect import router as collect_router
from app.routes.console import router as console_router
from app.routes.counter_recon import embedded_router as embedded_router
from app.routes.demo import router as demo_router
from app.routes.edge_api import router as edge_api_router
from app.routes.waf_api import router as waf_api_router
from app.routes.health import router as health_router
from app.routes.internal_api import router as internal_api_router
from app.routes.node_agent import router as node_agent_router
from app.routes.public_api import router as public_api_router
from app.routes.soc_api import router as soc_api_router
from app.services import deployed_server
from app.services.seeds import seed_defaults


# ---------------------------------------------------------------------------
# Fix Starlette's form parser default charset
# ---------------------------------------------------------------------------
# Starlette's FormParser hardcodes `latin-1` when decoding
# application/x-www-form-urlencoded bodies (see starlette/formparsers.py:113).
# Real browsers and CLI tools send UTF-8 without an explicit charset, so
# fields like Chinese web_stack ("OA 登录") get decoded as mojibake and
# stored as e.g. "OAç»å½".
# We monkey-patch the parser so the default charset is UTF-8 — both the
# default and any Content-Type-specified charset — while still respecting the
# charset declared by the request itself (e.g. "; charset=utf-8").
def _patch_starlette_form_parser_default_charset() -> None:
    from urllib.parse import unquote_plus

    from starlette import formparsers

    # Starlette ≥1.0 reworked FormParser internals: no legacy on_end callback
    # attribute, no self.messages protocol. The UTF-8 default-charset patch no
    # longer applies there — patching would break every form POST (400).
    # On the new parser the field bytes are still decoded latin-1 then
    # percent-decoded, which handles the common ASCII login case; non-ASCII
    # form fields on Starlette 1.x are a known upstream limitation.
    if not hasattr(formparsers.FormParser, "on_end"):
        return

    async def _patched_parse(self):  # type: ignore[no-untyped-def]
        from multipart.multipart import QuerystringParser

        callbacks = {
            "on_field_start": self.on_field_start,
            "on_field_name": self.on_field_name,
            "on_field_data": self.on_field_data,
            "on_field_end": self.on_field_end,
            "on_end": self.on_end,
        }
        parser = QuerystringParser(callbacks)
        field_name = bytearray()
        field_value = bytearray()
        items: list = []

        # Pick charset: prefer Content-Type charset, otherwise UTF-8 (was latin-1).
        charset = "utf-8"
        content_type = (self.headers.get("content-type") or "").lower()
        if "charset=" in content_type:
            try:
                charset = content_type.split("charset=", 1)[1].split(";", 1)[0].strip() or "utf-8"
            except Exception:
                charset = "utf-8"

        async for chunk in self.stream:
            if chunk:
                parser.write(chunk)
            else:
                parser.finalize()
            messages = list(self.messages)
            self.messages.clear()
            for message_type, message_bytes in messages:
                if message_type == formparsers.FormMessage.FIELD_START:
                    field_name = bytearray()
                    field_value = bytearray()
                elif message_type == formparsers.FormMessage.FIELD_NAME:
                    field_name.extend(message_bytes)
                elif message_type == formparsers.FormMessage.FIELD_DATA:
                    field_value.extend(message_bytes)
                elif message_type == formparsers.FormMessage.FIELD_END:
                    name = unquote_plus(field_name.decode(charset))
                    value = unquote_plus(field_value.decode(charset))
                    items.append((name, value))

        return formparsers.FormData(items)

    formparsers.FormParser.parse = _patched_parse


_patch_starlette_form_parser_default_charset()


settings = get_settings()
enforce_secret_key(settings)
app = FastAPI(
    title=settings.app_name,
    # Production posture: the management plane must not advertise its full
    # API surface. A black-box agent that finds the console port can pull the
    # 196KB /openapi.json and map every internal route — including decoy
    # summaries and architecture hints.
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie=settings.admin_session_cookie_name,
    same_site="lax",
    https_only=settings.session_cookie_secure,
)
# Console security path: serves /admin routes under the configured prefix
# (default /agentcapture/) and 404s the well-known /admin. Must sit inside
# SessionMiddleware (sessions are path-independent) but outside the routers.
from app.middleware.admin_path import AdminAccessPathMiddleware  # noqa: E402
from app.middleware.console_hardening import (  # noqa: E402
    ConsoleCsrfMiddleware,
    ConsoleHeadersMiddleware,
)
from app.middleware.guard import GuardProxyMiddleware  # noqa: E402

# Starlette wraps in reverse order of registration (last added = outermost).
# Resulting order, outermost first: [GuardProxy] > AdminAccessPath >
# ConsoleHeaders > ConsoleCsrf > Session. CSRF has to sit inside the
# access-path rewrite so it judges the canonical /admin path.
app.add_middleware(ConsoleCsrfMiddleware)
app.add_middleware(ConsoleHeadersMiddleware)
app.add_middleware(AdminAccessPathMiddleware)
if settings.guard_mode_enabled:
    # Enforcement-mode proxy for ledger-registered business hosts.
    app.add_middleware(GuardProxyMiddleware)
from app.middleware.language import LanguageContextMiddleware  # noqa: E402

app.add_middleware(LanguageContextMiddleware)
class _StaticFiles(StaticFiles):
    """Console static assets, minus anything that is not an asset: the payload
    sources kept next to them are delivered through their own endpoints."""

    _not_served = frozenset({".py", ".pyc", ".pem", ".key", ".db", ".env", ".sqlite"})

    async def get_response(self, path: str, scope) -> Response:
        if Path(path).suffix.lower() in self._not_served:
            raise HTTPException(status_code=404)
        return await super().get_response(path, scope)


app.mount("/static", _StaticFiles(directory=str(Path(__file__).resolve().parent / "static")), name="static")

# Serve cloned/uploaded web template assets so preview can resolve relative paths.
# On read-only filesystems (serverless) the directory cannot be created and the
# preview mount is skipped instead of failing boot.
from app.core import paths as _paths

_cloned_root = _paths.cloned_template_root()


class PreviewStaticFiles(StaticFiles):
    """Cloned-template preview assets.

    Console-session only, and every HTML document carries a sandbox CSP
    without ``allow-same-origin``: a cloned page keeps its scripts for
    preview fidelity but runs in an opaque origin, so it can neither read the
    console's cookies nor make credentialed requests against it — also when
    the URL is opened directly instead of through the preview page.
    """

    _csp = "sandbox allow-scripts allow-forms allow-popups allow-downloads"

    def __init__(self, *directories: str):
        # a requested path is looked up in each upload directory in turn;
        # each lookup stays confined to its own directory
        self._more = [StaticFiles(directory=directory) for directory in directories[1:]]
        super().__init__(directory=directories[0])

    async def get_response(self, path: str, scope) -> Response:
        try:
            return await super().get_response(path, scope)
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
        for other in self._more:
            try:
                return await other.get_response(path, scope)
            except HTTPException as exc:
                if exc.status_code != 404:
                    raise
        raise HTTPException(status_code=404)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http" and not (scope.get("session") or {}).get("user_id"):
            await PlainTextResponse("Not Found", status_code=404)(scope, receive, send)
            return

        async def _send(message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["x-content-type-options"] = "nosniff"
                if headers.get("content-type", "").startswith("text/html"):
                    headers["content-security-policy"] = self._csp
            await send(message)

        await super().__call__(scope, receive, _send)


# clones written by earlier releases under <project>/data stay previewable
# when that is not the data directory
_legacy_cloned_root = Path(__file__).resolve().parents[1] / "data" / "web_app_templates" / "cloned"
_preview_dirs = (str(_cloned_root),)
if _legacy_cloned_root.resolve() != _cloned_root.resolve() and _legacy_cloned_root.is_dir():
    _preview_dirs += (str(_legacy_cloned_root),)

try:
    _cloned_root.mkdir(parents=True, exist_ok=True)
    app.mount("/_preview/cloned", PreviewStaticFiles(*_preview_dirs), name="preview-cloned")
except OSError:
    pass

app.include_router(health_router)
app.include_router(agent_control_router)
from app.routes.sensor_api import router as sensor_api_router

app.include_router(node_agent_router)
# Gateway-facing Edge Decision API (allow/challenge/block/steer + blocklist).
app.include_router(edge_api_router)
# Community WAF adapters: log/event ingest + login-bruteforce -> Edge steer.
app.include_router(waf_api_router)
# Internal-depth telemetry ingestion (traffic sensors / EDR-lite).
app.include_router(internal_api_router)
# SOC Bridge: multi-source telemetry ingest + incident correlation.
app.include_router(soc_api_router)
# Employee-agent canary sensors (read-only sensing channel; no task capability)
app.include_router(sensor_api_router)
# Admin-plane MCP server: operate the honeypot from an operator AI agent
from app.routes.mcp_admin import router as mcp_admin_router

app.include_router(mcp_admin_router)
# Legacy /c2/* and neutral /gateway/* implant-protocol mounts: off by
# default so the management plane never advertises a C2 endpoint to
# black-box probers. Enable only for full-variant (weak-alignment agent)
# deployments. Portal-protocol beacons use /portal/api/* on the decoy plane.
if get_settings().c2_legacy_routes:
    app.include_router(c2_router)
    app.include_router(gateway_router)
app.include_router(console_router)
# 嵌入式蜜罐 channels (collect beacon/scan, recon, agent echo, payload
# distribution): handlers gate on the embedded master switch — with the
# embedded honeypot disabled (deployment default) they answer 404.
app.include_router(embedded_router)
# Decoy-bait faces on the management plane: the §5.1 path-level mount hands
# /archive /d /_bait /internal /backup prefixes to this port, so these routers
# (previously only on the web honeypot plane) must resolve here as well.
from app.routes.counter_offense import router as counter_offense_router  # noqa: E402
from app.routes.traps import router as traps_router  # noqa: E402

app.include_router(traps_router)
app.include_router(counter_offense_router)
app.include_router(collect_router)
app.include_router(public_api_router)
app.include_router(admin_router)
app.include_router(demo_router)


@app.on_event("startup")
def on_startup() -> None:
    # Serverless targets (Vercel etc.): no long-running processes, no TCP
    # listeners, ephemeral filesystem — skip everything that needs a daemon
    # and keep only the web deception layer + console + APIs.
    serverless = (
        os.environ.get("VERCEL") == "1" or os.environ.get("SERVERLESS_MODE") == "1"
    )
    init_db()
    with SessionLocal() as db:
        seed_defaults(db)
        # Hosted demo (DEMO_DATA=1): install the fictional dataset once per
        # version. Off for every normal deployment.
        from app.services.demo_data import seed_demo_data

        seed_demo_data(db)
    if serverless:
        import logging

        logging.getLogger("honeypot_services").info(
            "serverless mode: skipping deployed-server autoload, retention "
            "scheduler and protocol honeypot autostart"
        )
        return
    deployed_server.MAIN_PORT = settings.port
    deployed_server.load_from_db()
    # The builtin node represents this host — keep its heartbeat fresh so
    # the topology always reads it online while the platform runs.
    from app.services.node_runtime import start_builtin_heartbeat_scheduler

    start_builtin_heartbeat_scheduler()
    # Retention: one startup pass + hourly daemon (see services/retention.py)
    from app.services.retention import run_retention, start_retention_scheduler

    try:
        with SessionLocal() as db:
            run_retention(db)
        if not serverless:
            start_retention_scheduler()
    except Exception:
        import logging

        logging.getLogger("retention").warning("startup retention pass failed", exc_info=True)
    # SafeLine native adapter: poll detect records and reconcile block/steer.
    # The worker stays dormant until enabled with a SafeLine API token.
    from app.services.safeline_integration import start_safeline_worker

    start_safeline_worker()
    # Native API adapters for SamWaf / BT-WAF / uuWAF (dormant until enabled).
    from app.services.waf_native import start_native_worker

    start_native_worker()
    # O2OA realistic decoy facade on its own deception-plane port (opt-in).
    if getattr(settings, "o2oa_decoy_enabled", False):
        try:
            from app.services.honeypot_o2oa import O2OAHoneypotServer

            o2oa_server = O2OAHoneypotServer(
                int(getattr(settings, "o2oa_decoy_port", 48778) or 48778),
                str(getattr(settings, "o2oa_decoy_bind", "0.0.0.0") or "0.0.0.0"),
            )
            o2oa_server.start()
            app.state.o2oa_decoy_server = o2oa_server
        except OSError as exc:
            import logging

            logging.getLogger("honeypot_o2oa").warning(
                "O2OA decoy server skipped on :%s — %s",
                getattr(settings, "o2oa_decoy_port", 48778),
                exc,
            )
    # Start running honeypot services
    from sqlalchemy import select

    from app.models.service import ServiceCatalog
    from app.services import honeypot_services
    with SessionLocal() as db:
        services = db.scalars(
            select(ServiceCatalog).where(ServiceCatalog.status == "running")
        ).all()
        for svc in services:
            try:
                honeypot_services.start_service(svc.service_key, svc.default_port)
            except OSError as exc:
                import logging
                logging.getLogger("honeypot_services").warning(
                    "Skipped auto-start %s on :%d — %s", svc.service_key, svc.default_port, exc
                )
        # Reconcile DB status with the actual in-memory runtime after the
        # auto-start pass: anything still flagged running that did not bind,
        # and anything we managed to start that wasn't flagged, will be fixed.
        changed = honeypot_services.sync_services_status(db)
        if changed:
            logging.getLogger("honeypot_services").info(
                "Reconciled %d honeypot service status row(s) on startup", changed
            )
