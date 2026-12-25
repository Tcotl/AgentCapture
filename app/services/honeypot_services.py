"""Lightweight protocol-level honeypot service emulators.

Each emulator responds with realistic banners/handshakes sufficient to fool
scanners (nmap, masscan, etc.) and keeps interacting long enough to capture
attacker input:

- SSH: banner + key-exchange-init capture (no crypto stack — protocol roadmap)
- MySQL: full greeting → auth (accept-all) → COM_QUERY loop with fake
  result sets, capturing usernames and every query
- Redis: RESP/inline command loop with AUTH capture and canned replies
- FTP: USER/PASS credential capture plus a small command surface
- ElasticSearch: HTTP fingerprint responses with request capture
- nginx-admin: fake login console with structured credential extraction

Every event is persisted to the ``events`` table (event source
``site_id="honeypot"``) and every captured credential is additionally written
to ``credential_observations`` with ``source_label="protocol-honeypot"`` so it
shows up on the credentials page and can trigger bound decoy deployments.

Services run as background threads using asyncio TCP servers.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qsl
from uuid import uuid4

logger = logging.getLogger("honeypot_services")

# { service_key: (loop, server, port) }
_running: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Server, int]] = {}
_lock = threading.Lock()

# Per-service response mode cache: "honeypot" (default protocol emulation) or
# "ai_disguise" (local-LLM generated responses). Admin route invalidates it.
_RESPONSE_MODE_TTL = 5.0
_response_mode_cache: dict[str, tuple[float, str]] = {}


def get_response_mode(service_key: str, *, refresh: bool = False) -> str:
    if not refresh:
        cached = _response_mode_cache.get(service_key)
        if cached and time.monotonic() - cached[0] < _RESPONSE_MODE_TTL:
            return cached[1]
    mode = "honeypot"
    try:
        from app.core.db import SessionLocal
        from app.models.service import ServiceCatalog
        from sqlalchemy import select as _select

        with SessionLocal() as db:
            row = db.scalar(_select(ServiceCatalog).where(ServiceCatalog.service_key == service_key))
            if row is not None:
                raw = (getattr(row, "response_mode", "") or "honeypot").strip().lower()
                mode = raw if raw in ("honeypot", "ai_disguise") else "honeypot"
    except Exception:
        mode = "honeypot"
    _response_mode_cache[service_key] = (time.monotonic(), mode)
    return mode


def invalidate_response_mode_cache(service_key: str | None = None) -> None:
    if service_key:
        _response_mode_cache.pop(service_key, None)
    else:
        _response_mode_cache.clear()


def is_ai_disguise_enabled(service_key: str) -> bool:
    return get_response_mode(service_key) == "ai_disguise"


def _http_status_reason(status: int) -> str:
    reasons = {
        200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
        301: "Moved Permanently", 302: "Found", 304: "Not Modified",
        400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
        404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
        410: "Gone", 422: "Unprocessable Entity", 429: "Too Many Requests",
        500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
    }
    return reasons.get(int(status), "OK" if 200 <= int(status) < 300 else "Error")


def _plain_text_body(text: str, *, max_chars: int = 4000) -> str:
    cleaned = (text or "").strip().replace("\x00", "")
    return cleaned[:max_chars]


async def ai_disguise_generate(
    service_key: str,
    port: int,
    addr: tuple | None,
    session: str,
    *,
    protocol: str,
    method: str = "TCP",
    path: str = "/",
    query: str = "",
    headers: dict | None = None,
    body_text: str = "",
    instruction: str = "",
    content_type_hint: str = "text/plain; charset=utf-8",
    risk_score: int = 65,
    signals: list[str] | None = None,
):
    """Generate a local-LLM disguise response for one port-honeypot interaction.

    Returns ``None`` when the service is in honeypot mode, the model is not
    configured, or generation fails — callers fall back to the normal protocol
    emulation.
    """
    if not is_ai_disguise_enabled(service_key):
        return None
    try:
        from app.services import ai_lure

        cfg = ai_lure.get_config_cached()
        if not ai_lure.model_ready(cfg):
            return None
        source_ip = (addr[0] if addr else "unknown") or "unknown"
        hdrs = headers or {}
        ctx = {
            "method": method or "TCP",
            "path": path or "/",
            "query": (query or "")[:500],
            "user_agent": str(hdrs.get("user-agent", ""))[:300],
            "accept": str(hdrs.get("accept", ""))[:200],
            "content_type": str(hdrs.get("content-type", ""))[:160],
            "host": str(hdrs.get("host", ""))[:200],
            "source_ip": source_ip,
            "risk_score": risk_score,
            "signals": list(signals or []),
            "content_type_hint": content_type_hint,
            "protocol": protocol,
            "target_name": service_key,
            "instruction": instruction,
            "raw_body": (body_text or "")[:2000],
        }
        result = await ai_lure.generate_response(ctx, config=cfg, scope="port")
    except Exception:
        return None
    if result is not None and result.ok:
        try:
            await asyncio.to_thread(
                ai_lure.log_generation_fields,
                source_ip=source_ip,
                session_id=session or "",
                site_id=f"{service_key}:{port}",
                method=method or "TCP",
                path=path or "/",
                query=(query or "")[:500],
                status_code=result.status_code,
                decision="ai_disguise",
                risk_score=risk_score,
                signals=list(signals or [f"{service_key}_request"]),
                scope="port",
                target_type="port",
                target_key=service_key,
                response_mode="ai_disguise",
                result=result,
            )
        except Exception:
            pass
    return result


def ai_disguise_generate_sync(**kwargs):
    """Thread-safe sync wrapper for paramiko SSH connection threads."""
    try:
        return asyncio.run(ai_disguise_generate(**kwargs))
    except Exception:
        return None


def ai_disguise_shell_output(
    service_key: str,
    port: int,
    addr: tuple | None,
    session: str,
    command: str,
    default_output: str = "",
) -> str:
    """Ask the local model for a plausible shell command output (sync)."""
    if not is_ai_disguise_enabled(service_key):
        return default_output
    result = ai_disguise_generate_sync(
        service_key=service_key,
        port=port,
        addr=addr,
        session=session,
        protocol="SSH shell" if service_key == "ssh" else service_key,
        method="EXEC",
        path="/shell",
        query=command[:400],
        instruction=(
            "模拟真实 Linux 主机执行该命令后的输出，只返回 stdout/stderr 纯文本，"
            "保持当前主机发行版和命令行工具风格，不要输出 Markdown 代码块，不要解释。"
        ),
        content_type_hint="text/plain; charset=utf-8",
        risk_score=65,
        signals=[f"{service_key}_command"],
    )
    if result is not None and result.ok and result.body.strip():
        return _plain_text_body(result.body, max_chars=8000)
    return default_output


def start_service(service_key: str, port: int, bind: str = "0.0.0.0") -> bool:
    """Start a honeypot service on the given port. Returns True if started.

    Raises OSError if the port cannot be bound (e.g. already in use).
    """
    with _lock:
        if service_key in _running:
            return False
        handler = _HANDLERS.get(service_key)
        # thinkphp is served by its own uvicorn-in-thread app (below), so it
        # has no asyncio handler in _HANDLERS.
        if not handler and service_key != "thinkphp":
            logger.warning("No handler for service_key=%s", service_key)
            return False

        # The ssh service upgrades to a full paramiko protocol stack when the
        # dependency is available; otherwise it degrades to the banner-level
        # asyncio handler below (still fooling scanners, just not interactive).
        if service_key == "ssh":
            from app.services import honeypot_ssh

            if honeypot_ssh.SSH_AVAILABLE:
                ssh_server = honeypot_ssh.SshHoneypotServer(port, bind)
                ssh_server.start()
                _running[service_key] = ("thread", ssh_server, port)
                logger.info("Started interactive honeypot %s on :%d", service_key, port)
                return True
            logger.warning(
                "paramiko is not installed — ssh honeypot on :%d degrades to banner mode", port
            )

        if service_key == "thinkphp":
            # HTTP honeypot: uvicorn-in-thread (mirrors the ssh thread branch;
            # the emulation app lives in honeypot_thinkphp)
            from app.services.honeypot_thinkphp import ThinkPHPHoneypotServer

            tp_server = ThinkPHPHoneypotServer(port, bind)
            tp_server.start()
            _running[service_key] = ("thread", tp_server, port)
            logger.info("Started ThinkPHP honeypot %s on :%d", service_key, port)
            return True

        loop = asyncio.new_event_loop()
        server_ref: list[asyncio.Server] = []
        error_ref: list[Exception] = []

        async def _run():
            try:
                server = await asyncio.start_server(
                    lambda r, w: handler(r, w, service_key, port),
                    bind, port,
                )
                server_ref.append(server)
                await server.serve_forever()
            except asyncio.CancelledError:
                # raised when stop_service() closes the server or the loop
                # shuts down — this is the normal stop path, not an error
                pass
            except OSError as exc:
                error_ref.append(exc)

        t = threading.Thread(target=loop.run_until_complete, args=(_run(),),
                             daemon=True, name=f"honeypot-{service_key}-{port}")
        t.start()
        # Wait briefly for server to bind or fail
        import time
        for _ in range(20):
            if server_ref or error_ref:
                break
            time.sleep(0.05)
        if error_ref:
            raise error_ref[0]
        if server_ref:
            _running[service_key] = ("asyncio", loop, server_ref[0], port)
            logger.info("Started honeypot %s on :%d", service_key, port)
            return True
        return False


def stop_service(service_key: str) -> bool:
    """Stop a running honeypot service."""
    with _lock:
        entry = _running.pop(service_key, None)
    if not entry:
        return False
    kind = entry[0]
    port = entry[-1]
    if kind == "thread":
        ssh_server = entry[1]
        try:
            ssh_server.stop()
        except Exception:
            pass
    else:
        loop, server = entry[1], entry[2]
        try:
            loop.call_soon_threadsafe(server.close)
        except Exception:
            pass
    logger.info("Stopped honeypot %s (was :%d)", service_key, port)
    return True


def is_running(service_key: str) -> bool:
    return service_key in _running


def port_listening(port: int, host: str = "127.0.0.1", timeout: float = 0.3) -> bool:
    """Probe whether anything is actually listening on the port.

    The in-memory ``_running`` map is per-process: after a hot reload (or a
    duplicated worker) a stale process can hold the port while the current
    process believes the service is stopped — or vice versa. This probe is
    the ground truth the services page displays alongside the DB status.
    """
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def running_services() -> dict[str, int]:
    """Return {service_key: port} for all running services.

    Entries are ``(kind, handle..., port)`` tuples — the port is always the
    last element regardless of handler kind (paramiko thread vs asyncio).
    """
    return {k: v[-1] for k, v in _running.items()}


def sync_services_status(db) -> int:
    """Reconcile persisted ``ServiceCatalog.status`` with the in-memory runtime.

    Services whose key is present in :data:`_running` are marked ``running``;
    all others are marked ``stopped``. Returns the number of rows that changed.

    Call this on the services page entry and at startup so the DB never lies
    about what is actually listening on a port.
    """
    # Import locally to avoid a circular import at module load time.
    from app.models.service import ServiceCatalog
    from sqlalchemy import select

    running = set(running_services().keys())
    changed = 0
    services = db.scalars(select(ServiceCatalog)).all()
    for svc in services:
        desired = "running" if svc.service_key in running else "stopped"
        if svc.status != desired:
            svc.status = desired
            db.add(svc)
            changed += 1
    if changed:
        db.commit()
    return changed


# ---------------------------------------------------------------------------
# Event logging + credential capture
# ---------------------------------------------------------------------------

def _honeypot_session(service_key: str, addr: tuple) -> str:
    """One session per TCP connection (previously all connections from an IP
    were merged, which made session replay/portraits meaningless)."""
    source_ip = addr[0] if addr else "unknown"
    return f"{service_key}:{source_ip}:{uuid4().hex[:8]}"


def _outbound_advertised_ip(addr: tuple) -> str:
    """Best local address to advertise in a PASV reply to this client.

    The data channel must point the client at an address that reaches this
    host — for the common honeypot topologies that is either the same-loopback
    case (frontend proxies on the box) or the interface the client connected
    through.
    """
    client_ip = addr[0] if addr else ""
    if client_ip in ("127.0.0.1", "::1"):
        return "127.0.0.1"
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # No packet is actually sent (UDP connect only picks a route).
            probe.connect((client_ip or "8.8.8.8", 80))
            return probe.getsockname()[0]
        finally:
            probe.close()
    except Exception:
        return "127.0.0.1"


def _match_decoy_credentials(db, username: str, password: str) -> int:
    """Trigger decoy deployments whose generated credentials were replayed.

    Closing the loop between protocol honeypots and the decoy chain: an
    attacker who uses credentials harvested from a file/credential bait on one
    of our protocol honeypots flips that deployment to ``triggered`` so the
    operator sees the full reuse chain.
    """
    if not username or not password:
        return 0
    from app.models.decoy import DecoyDeployment
    from sqlalchemy import select

    stmt = select(DecoyDeployment).where(
        DecoyDeployment.generated_username == username,
        DecoyDeployment.generated_password == password,
    )
    rows = db.scalars(stmt).all()
    for deployment in rows:
        if deployment.status != "triggered":
            deployment.status = "triggered"
            deployment.last_triggered_at = datetime.now(timezone.utc)
            db.add(deployment)
    if rows:
        db.commit()
    return len(rows)


# Event types emitted once per client request/command on the protocol
# honeypots. They are subject to the per-source capture budget: a client
# streaming commands would otherwise add a row (and an alert dispatch) per
# command for as long as it keeps the connection open.
_PER_REQUEST_EVENTS = frozenset({
    "redis_command", "mysql_query", "elasticsearch_request", "nginx_admin_request",
})
SUPPRESSED_SUMMARY_EVERY = 1000
_suppressed_events_lock = threading.Lock()
_suppressed_events: dict[str, int] = {}


def _log_event(service_key: str, port: int, addr: tuple, event_type: str,
               payload: dict | None = None, *, session_id: str | None = None,
               credential: dict | None = None):
    """Log a honeypot interaction event (and optional captured credential)."""
    try:
        from app.core.db import SessionLocal
        from app.services.events import create_credential_observation, create_event
        from app.services.protocol_sessions import capture_within_budget
        source_ip = addr[0] if addr else "unknown"
        if event_type in _PER_REQUEST_EVENTS and not capture_within_budget(source_ip):
            # keep the flood visible without growing with it: one summary
            # row per SUPPRESSED_SUMMARY_EVERY commands not recorded
            with _suppressed_events_lock:
                if len(_suppressed_events) > 10000:
                    _suppressed_events.clear()
                done = _suppressed_events[source_ip] = _suppressed_events.get(source_ip, 0) + 1
            if done % SUPPRESSED_SUMMARY_EVERY == 0:
                with SessionLocal() as db:
                    create_event(
                        db, site_id="honeypot", session_id=(session_id or "capture-budget")[:64],
                        source_ip=source_ip, method="TCP", path=f"/{service_key}:{port}", status_code=0,
                        event_type="capture_suppressed", user_agent="", headers_json={},
                        payload_json={"service": service_key, "port": port,
                                      "suppressed_total": done,
                                      "note": "commands beyond the per-source capture budget; counted, not recorded"},
                        signals_json=["honeypot-service", "capture_budget"], risk_score=85, decision="observe",
                    )
            return
        session = session_id or _honeypot_session(service_key, addr)
        with SessionLocal() as db:
            create_event(
                db,
                site_id="honeypot",
                session_id=session[:64],
                source_ip=source_ip,
                method="TCP",
                path=f"/{service_key}:{port}",
                status_code=0,
                event_type=event_type,
                user_agent="",
                headers_json={},
                payload_json={
                    "service": service_key,
                    "port": port,
                    **(payload or {}),
                },
                signals_json=["honeypot-service"],
                risk_score=85,
                decision="observe",
            )
            if credential and (credential.get("username") or credential.get("password")):
                create_credential_observation(
                    db,
                    source_ip=source_ip,
                    node_name="honeypot-node",
                    service_name=f"{service_key}:{port}",
                    username=str(credential.get("username", ""))[:128],
                    password=str(credential.get("password", ""))[:256],
                    path=f"/{service_key}:{port}",
                    session_id=session[:64],
                    source_label="protocol-honeypot",
                )
                try:
                    _match_decoy_credentials(
                        db,
                        str(credential.get("username", "")),
                        str(credential.get("password", "")),
                    )
                except Exception as exc:
                    logger.debug("Decoy credential match failed: %s", exc)
            from app.services.alert_dispatcher import AlertPayload, get_alert_dispatcher
            get_alert_dispatcher().start_event(AlertPayload(
                event_type=event_type,
                source_ip=source_ip,
                decision="observe",
                risk_score=85,
                signals=["honeypot-service"],
                path=f"/{service_key}:{port}",
                method="TCP",
                summary=f"honeypot {event_type}: {service_key}:{port} from {source_ip}",
                timestamp=datetime.now(timezone.utc),
            ))
    except Exception as exc:
        logger.warning("Honeypot event log failed (%s): %s", event_type, exc)


def clean_login_field(raw: bytes, limit: int) -> str:
    """Decode one line of login input, dropping binary protocol noise.

    Scanners probe Telnet/SSH ports with TLS ClientHello and other binary
    payloads. Treating that as a username produced control characters and
    U+FFFD in the credential tables, so non-printable input is discarded.
    """
    text = raw.decode("utf-8", errors="replace").strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch == "\ufffd" for ch in text):
        return ""
    return text[:limit]


def parse_credential_form(body: bytes, content_type: str = "") -> dict:
    """Extract username/password from a urlencoded or JSON form body.

    Used by the HTTP-shaped honeypots (nginx-admin console) so captured
    credentials land as structured fields instead of a raw body blob.
    """
    user_keys = ("username", "user", "account", "login", "email", "mail")
    pass_keys = ("password", "pass", "passwd", "pwd", "password1")
    out = {"username": "", "password": ""}
    text = body.decode("utf-8", errors="replace")
    flat: dict[str, str] = {}
    if "json" in (content_type or "").lower() or text.strip().startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                flat = {k.lower(): v for k, v in data.items() if isinstance(v, str)}
        except (ValueError, TypeError):
            flat = {}
    else:
        flat = {k.lower(): v for k, v in parse_qsl(text, keep_blank_values=True)}
    for key, value in flat.items():
        if not out["username"] and key in user_keys:
            out["username"] = value
        if not out["password"] and key in pass_keys:
            out["password"] = value
    return out


# ---------------------------------------------------------------------------
# MySQL wire helpers (pure functions — unit-testable without sockets)
# ---------------------------------------------------------------------------

MYSQL_CAP_LONG_PASSWORD = 0x00000001
MYSQL_CAP_CONNECT_WITH_DB = 0x00000008
MYSQL_CAP_PROTOCOL_41 = 0x00000200
MYSQL_CAP_TRANSACTIONS = 0x00002000
MYSQL_CAP_SECURE_CONNECTION = 0x00008000
MYSQL_CAP_PLUGIN_AUTH = 0x00080000
# Advertise CLIENT_SSL: without it, secure-by-default clients
# (MariaDB 11.8+, MySQL 8 default policy) abort before sending any
# credential. The handler upgrades the socket with a self-signed cert.
MYSQL_CAP_SSL = 0x00000800
MYSQL_SERVER_CAPS = (
    MYSQL_CAP_LONG_PASSWORD | MYSQL_CAP_PROTOCOL_41 | MYSQL_CAP_TRANSACTIONS
    | MYSQL_CAP_SECURE_CONNECTION | MYSQL_CAP_PLUGIN_AUTH | MYSQL_CAP_SSL
)
COM_QUIT = 0x01
COM_INIT_DB = 0x02
COM_QUERY = 0x03
COM_FIELD_LIST = 0x04
COM_STATISTICS = 0x09
COM_PING = 0x0E


def mysql_lenenc(data: bytes) -> bytes:
    n = len(data)
    if n < 251:
        return bytes([n]) + data
    if n < 65536:
        return b"\xfc" + struct.pack("<H", n) + data
    return b"\xfd" + struct.pack("<I", n) + data


def mysql_packet(body: bytes, seq: int) -> bytes:
    return struct.pack("<I", len(body))[:3] + bytes([seq & 0xFF]) + body


MYSQL_BANNER_VERSION = "5.7.42"


def build_mysql_greeting(salt: bytes, thread_id: int = 42, version: str = MYSQL_BANNER_VERSION) -> bytes:
    """Server greeting (protocol 10) advertising mysql_native_password.

    The 5.x banner is deliberate: MySQL 8 / MariaDB clients demand TLS when
    the server advertises an 8.x version and drop the connection before any
    credential can be captured. A 5.7 greeting keeps those clients talking.
    """
    if len(salt) < 20:
        salt = (salt + os.urandom(20))[:20]
    return (
        b"\x0a" + version.encode() + b"\x00"
        + struct.pack("<I", thread_id)
        + salt[:8] + b"\x00"
        + struct.pack("<H", MYSQL_SERVER_CAPS & 0xFFFF)
        + b"\x21"  # utf8_general_ci
        + struct.pack("<H", 0x0002)  # SERVER_STATUS_AUTOCOMMIT
        + struct.pack("<H", MYSQL_SERVER_CAPS >> 16)
        + b"\x15"  # auth-plugin-data length (8 + 1 + 12)
        + b"\x00" * 10
        + salt[8:20] + b"\x00"
        + b"mysql_native_password\x00"
    )


def parse_mysql_handshake_response(data: bytes) -> dict:
    """Parse a protocol-41 HandshakeResponse (username/auth/db/plugin)."""
    result = {
        "username": "", "auth_response": b"", "database": "", "plugin": "", "caps": 0,
    }
    if len(data) < 33:
        return result
    caps = struct.unpack("<I", data[0:4])[0]
    result["caps"] = caps
    i = 32  # 4 caps + 4 max-packet + 1 charset + 23 reserved
    nul = data.find(b"\x00", i)
    if nul < 0:
        return result
    result["username"] = data[i:nul].decode("utf-8", errors="replace")
    i = nul + 1
    if caps & MYSQL_CAP_SECURE_CONNECTION:
        if i >= len(data):
            return result
        auth_len = data[i]
        i += 1
        result["auth_response"] = data[i:i + auth_len]
        i += auth_len
    else:
        nul = data.find(b"\x00", i)
        if nul >= 0:
            result["auth_response"] = data[i:nul]
            i = nul + 1
    if caps & MYSQL_CAP_PLUGIN_AUTH:
        nul = data.find(b"\x00", i)
        if nul >= 0:
            result["plugin"] = data[i:nul].decode("utf-8", errors="replace")
            i = nul + 1
    if caps & MYSQL_CAP_CONNECT_WITH_DB:
        nul = data.find(b"\x00", i)
        if nul >= 0:
            result["database"] = data[i:nul].decode("utf-8", errors="replace")
    return result


def build_mysql_ok(seq: int = 2) -> bytes:
    body = b"\x00" + b"\x00" + b"\x00" + struct.pack("<H", 0x0002) + struct.pack("<H", 0)
    return mysql_packet(body, seq)


def build_mysql_err(code: int, message: str, seq: int) -> bytes:
    body = b"\xff" + struct.pack("<H", code) + b"#28000" + message.encode("utf-8", "replace")
    return mysql_packet(body, seq)


def build_mysql_resultset(columns: list[str], rows: list[list], start_seq: int) -> bytes:
    """A classic (EOF-terminated) text resultset — we never advertise
    CLIENT_DEPRECATE_EOF so clients use the simple framing."""
    seq = start_seq
    parts = [mysql_packet(bytes([len(columns)]), seq)]
    seq += 1
    for col in columns:
        name = col.encode("utf-8")
        body = (
            mysql_lenenc(b"def") + mysql_lenenc(b"") + mysql_lenenc(b"")
            + mysql_lenenc(b"") + mysql_lenenc(name) + mysql_lenenc(name)
            + b"\x0c" + struct.pack("<H", 0x21) + struct.pack("<I", 1024)
            + b"\xfd" + struct.pack("<H", 0) + b"\x00" + struct.pack("<H", 0)
        )
        parts.append(mysql_packet(body, seq))
        seq += 1
    parts.append(mysql_packet(b"\xfe" + struct.pack("<H", 0) + struct.pack("<H", 0x0002), seq))
    seq += 1
    for row in rows:
        parts.append(
            mysql_packet(b"".join(mysql_lenenc(str(v).encode("utf-8")) for v in row), seq)
        )
        seq += 1
    parts.append(mysql_packet(b"\xfe" + struct.pack("<H", 0) + struct.pack("<H", 0x0002), seq))
    return b"".join(parts)


def mysql_query_response(query: str, start_seq: int) -> bytes:
    """Canned-but-plausible answers for the common probe queries.

    The dataset is deliberately richer than a bare ``SELECT 1``: schema
    enumeration and ``mysql.user`` are the first things a database attacker
    runs, and a believable answer keeps the session (and the captured SQL)
    going. Values are fictional; no real credential is ever served.
    """
    q = " ".join(query.strip().lower().split())
    if q.startswith(("select @@version", "select version()")):
        return build_mysql_resultset(["@@version"], [[MYSQL_BANNER_VERSION]], start_seq)
    if q.startswith("select @@hostname"):
        return build_mysql_resultset(["@@hostname"], [["db-prod-01"]], start_seq)
    if q.startswith("select @@port"):
        return build_mysql_resultset(["@@port"], [["3306"]], start_seq)
    if q.startswith("select @@datadir"):
        return build_mysql_resultset(["@@datadir"], [["/var/lib/mysql/"]], start_seq)
    if q.startswith("select @@basedir"):
        return build_mysql_resultset(["@@basedir"], [["/usr/"]], start_seq)
    if q.startswith(("select user()", "select current_user()", "select system_user()")):
        return build_mysql_resultset(["user()"], [["root@localhost"]], start_seq)
    if q.startswith("select database()"):
        return build_mysql_resultset(["database()"], [["mysql"]], start_seq)
    if q.startswith("select 1"):
        return build_mysql_resultset(["1"], [["1"]], start_seq)
    if "load_file" in q:
        return build_mysql_resultset(["load_file()"], [["NULL"]], start_seq)
    if q.startswith(("show databases", "show schemas")):
        return build_mysql_resultset(
            ["Database"],
            [["information_schema"], ["mysql"], ["performance_schema"], ["sys"],
             ["billing"], ["portal"], ["ops"]],
            start_seq,
        )
    if q.startswith("show variables"):
        return build_mysql_resultset(
            ["Variable_name", "Value"],
            [["version", MYSQL_BANNER_VERSION], ["hostname", "db-prod-01"],
             ["port", "3306"], ["datadir", "/var/lib/mysql/"],
             ["max_connections", "151"], ["sql_mode", "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"]],
            start_seq,
        )
    if q.startswith(("show tables", "show tables from")):
        db_name = "mysql"
        if " from " in q:
            db_name = q.split(" from ", 1)[1].split()[0].strip("`")
        tables = {
            "mysql": ["user", "db", "host", "func", "plugin"],
            "billing": ["invoices", "payouts", "customers", "settlement_rules"],
            "portal": ["users", "sessions", "api_tokens", "audit_log"],
            "ops": ["deployments", "hosts", "credentials"],
        }.get(db_name, ["users", "orders", "sessions"])
        return build_mysql_resultset([f"Tables_in_{db_name}"], [[t] for t in tables], start_seq)
    if q.startswith(("show columns", "describe", "desc ")):
        return build_mysql_resultset(
            ["Field", "Type", "Null", "Key", "Default", "Extra"],
            [["id", "bigint unsigned", "NO", "PRI", "NULL", "auto_increment"],
             ["username", "varchar(64)", "NO", "UNI", "NULL", ""],
             ["password_hash", "varchar(255)", "NO", "", "NULL", ""],
             ["role", "varchar(32)", "NO", "", "user", ""],
             ["created_at", "timestamp", "NO", "", "CURRENT_TIMESTAMP", ""]],
            start_seq,
        )
    if q.startswith("select") and "information_schema.tables" in q:
        return build_mysql_resultset(
            ["TABLE_SCHEMA", "TABLE_NAME", "TABLE_ROWS"],
            [["billing", "invoices", "1842"], ["billing", "payouts", "391"],
             ["portal", "users", "57"], ["portal", "api_tokens", "12"]],
            start_seq,
        )
    if q.startswith("select") and "information_schema.columns" in q:
        return build_mysql_resultset(
            ["TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE"],
            [["billing", "invoices", "id", "bigint"], ["billing", "invoices", "amount", "decimal"],
             ["portal", "users", "email", "varchar"], ["portal", "users", "role", "varchar"]],
            start_seq,
        )
    if q.startswith("select") and "mysql.user" in q:
        return build_mysql_resultset(
            ["User", "Host", "authentication_string"],
            [["root", "localhost", "*DEMO-HASH-NOT-REAL"],
             ["deploy", "10.20.0.%", "*DEMO-HASH-2"]],
            start_seq,
        )
    if q.startswith("select") and ("billing.invoices" in q or " from invoices" in q):
        return build_mysql_resultset(
            ["id", "customer", "amount", "status"],
            [["1", "acme", "1200.00", "paid"], ["2", "globex", "840.00", "open"]],
            start_seq,
        )
    if q.startswith("select") and ("portal.users" in q or " from users" in q):
        return build_mysql_resultset(
            ["id", "email", "role"],
            [["1", "admin@northwind.internal", "admin"],
             ["2", "ops@northwind.internal", "operator"]],
            start_seq,
        )
    if q.startswith("select"):
        return build_mysql_resultset(["result"], [["1"]], start_seq)
    return build_mysql_ok(start_seq)


# ---------------------------------------------------------------------------
# SSH Emulator
# ---------------------------------------------------------------------------

async def _handle_ssh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    try:
        # Send SSH banner
        ssh_banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
        if is_ai_disguise_enabled(service_key):
            ai_banner = await ai_disguise_generate(
                service_key, port, addr, session,
                protocol="SSH server",
                method="BANNER",
                path="/banner",
                instruction=(
                    "生成一行真实的 SSH 服务器标识横幅，格式必须是 SSH-2.0-<软件版本>，"
                    "只输出这一行，不要解释，不要 markdown 代码块。"
                ),
                content_type_hint="text/plain; charset=utf-8",
                risk_score=65,
                signals=["ssh_connect"],
            )
            if ai_banner is not None and ai_banner.ok and ai_banner.body.strip():
                line = _plain_text_body(ai_banner.body, max_chars=180).splitlines()[0].strip()
                if line.startswith("SSH-2.0-") and len(line) <= 180:
                    ssh_banner = (line + "\r\n").encode("utf-8")
        writer.write(ssh_banner)
        await writer.drain()
        _log_event(service_key, port, addr, "ssh_connect", {"protocol": "ssh"},
                   session_id=session)

        # Read client banner
        client_banner = await asyncio.wait_for(reader.readline(), timeout=10)
        banner = client_banner.decode("utf-8", errors="replace").strip()

        # Read key exchange init
        data = await asyncio.wait_for(reader.read(4096), timeout=10)
        kex_algos = ""
        if b"curve25519-sha256" in data:
            kex_algos = "curve25519-sha256"
        elif b"ecdh-sha2-nistp256" in data:
            kex_algos = "ecdh-sha2-nistp256"
        _log_event(service_key, port, addr, "ssh_handshake", {
            "client_banner": banner,
            "data_len": len(data),
            "kex_hint": kex_algos,
        }, session_id=session)

        # Send disconnect (protocol mismatch) to end cleanly
        # SSH_MSG_DISCONNECT = 2, reason = 2 (protocol error)
        disconnect = struct.pack(">I", 1 + 1 + 4 + 1 + 4)  # packet length
        disconnect += b"\x02"  # padding
        disconnect += b"\x02"  # SSH_MSG_DISCONNECT
        disconnect += struct.pack(">I", 2)  # reason: protocol error
        disconnect += b"\x00\x00\x00\x00"  # description: empty
        disconnect += b"\x00\x00\x00\x00"  # language: empty
        writer.write(disconnect)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()


# ---------------------------------------------------------------------------
# MySQL Emulator
# ---------------------------------------------------------------------------

def _mysql_tls_context() -> "ssl.SSLContext":
    """Self-signed TLS context for the MySQL honeypot (persisted like the
    SSH host key so the fingerprint stays stable across restarts)."""
    from pathlib import Path
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as _dt
    from app.core.config import get_settings

    settings = get_settings()
    data_dir = Path(
        settings.database_url.replace("sqlite:///", "").rsplit("/", 1)[0] or "."
    )
    cert_path = data_dir / "mysql_tls_cert.pem"
    key_path = data_dir / "mysql_tls_key.pem"
    if cert_path.exists() and key_path.exists():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        return context

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "db-prod-01")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_dt.datetime.now(_dt.timezone.utc))
        .not_valid_after(_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    data_dir.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context



def _ps_open(service_key: str, addr: tuple, port: int) -> int | None:
    try:
        from app.services.protocol_sessions import open_protocol_session

        return open_protocol_session(service=service_key, source_ip=addr[0], port=port)
    except Exception:  # noqa: BLE001
        return None


def _ps_log(pk: int | None, *, client_line: str | None = None,
            server_line: str | None = None, auth: dict | None = None) -> None:
    if pk is None:
        return
    try:
        from app.services.protocol_sessions import log_interaction

        log_interaction(pk, client_line=client_line, server_line=server_line, auth=auth)
    except Exception:  # noqa: BLE001
        pass


def _ps_close(pk: int | None) -> None:
    if pk is None:
        return
    try:
        from app.services.protocol_sessions import close_session

        close_session(pk)
    except Exception:  # noqa: BLE001
        pass


class _ReplyRecorder:
    """StreamWriter proxy that remembers the outgoing server reply.

    Socket-protocol handlers write responses in many small branches; keeping
    the bytes here lets the transcript store the real wire reply (+PONG,
    230 Login successful.) so the replay can show what the attacker saw.
    """

    def __init__(self, writer: asyncio.StreamWriter):
        self._writer = writer
        self._reply = bytearray()

    def write(self, data: bytes) -> None:
        self._reply.extend(data)
        self._writer.write(data)

    def take_reply(self) -> str:
        data = bytes(self._reply)
        self._reply.clear()
        return data.decode("utf-8", errors="replace")

    def __getattr__(self, name):
        return getattr(self._writer, name)


async def _handle_mysql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                        service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        mysql_version = MYSQL_BANNER_VERSION
        if is_ai_disguise_enabled(service_key):
            ai_version = await ai_disguise_generate(
                service_key, port, addr, session,
                protocol="MySQL protocol handshake v10",
                method="GREETING",
                path="/greeting",
                instruction=(
                    "生成一个真实 MySQL 5.7.x 风格的服务器版本字符串（例如 5.7.44-log），"
                    "只输出版本号本身，不要解释，不要 markdown 代码块。"
                ),
                content_type_hint="text/plain; charset=utf-8",
                risk_score=65,
                signals=["mysql_connect"],
            )
            if ai_version is not None and ai_version.ok and ai_version.body.strip():
                candidate = _plain_text_body(ai_version.body, max_chars=120).splitlines()[0].strip().split()[0][:32]
                if re.match(r"^[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._-]*$", candidate):
                    mysql_version = candidate
        writer.write(mysql_packet(build_mysql_greeting(os.urandom(20), version=mysql_version), 0))
        await writer.drain()
        _log_event(service_key, port, addr, "mysql_connect", {
            "protocol": "mysql", "server_version": mysql_version,
            "ai_disguise": mysql_version != MYSQL_BANNER_VERSION,
        }, session_id=session)
        _ps_log(ps, server_line="server greeting (mysql handshake v10)")

        header = await asyncio.wait_for(reader.readexactly(4), timeout=15)
        length = int.from_bytes(header[:3], "little")
        payload = await asyncio.wait_for(reader.readexactly(length), timeout=15)
        # SSL Request detection must read the caps directly: the packet is
        # exactly 32 bytes, below the parser's >=33 threshold, so the parser
        # would zero out caps and the branch would never fire.
        ssl_request = (
            length <= 36
            and int.from_bytes(payload[0:4], "little") & 0x0800
        )
        handshake = parse_mysql_handshake_response(payload)
        if ssl_request:
            # SSL Request packet: the client wants TLS before sending real
            # credentials. Modern (MariaDB 11.8+, MySQL 8.0 default-policy)
            # clients hard-fail without it, so upgrade the socket with a
            # self-signed certificate and read the real handshake over TLS.
            transport = writer.transport
            loop = asyncio.get_running_loop()
            protocol = transport.get_protocol()
            new_transport = await loop.start_tls(
                transport, protocol, _mysql_tls_context(), server_side=True,
            )
            protocol._stream_reader._transport = new_transport
            writer._transport = new_transport
            _log_event(service_key, port, addr, "mysql_tls_upgrade",
                       {"protocol": "mysql"}, session_id=session)
            header = await asyncio.wait_for(reader.readexactly(4), timeout=15)
            length = int.from_bytes(header[:3], "little")
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=15)
            handshake = parse_mysql_handshake_response(payload)
        _log_event(service_key, port, addr, "mysql_login", {
            "username": handshake["username"],
            "database": handshake["database"],
            "plugin": handshake["plugin"],
            "auth_response_len": len(handshake["auth_response"]),
            "accepted": True,
        }, session_id=session,
           credential={"username": handshake["username"], "password": ""},
        )
        _ps_log(ps, auth={"username": handshake["username"], "accepted": True},
                server_line="OK — login accepted")

        # Accept any credentials (the password arrives as a salted scramble we
        # cannot verify anyway) and keep the session open for queries.
        writer.write(build_mysql_ok(2))
        await writer.drain()

        while True:
            header = await asyncio.wait_for(reader.readexactly(4), timeout=30)
            length = int.from_bytes(header[:3], "little")
            seq = header[3]
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=30) if length else b""
            command = payload[0] if payload else COM_QUIT
            if command == COM_QUIT:
                break
            if command == COM_PING:
                writer.write(build_mysql_ok(seq + 1))
            elif command == COM_QUERY:
                query = payload[1:].decode("utf-8", errors="replace").strip()
                _log_event(service_key, port, addr, "mysql_query",
                           {"query": query[:500]}, session_id=session)
                try:
                    from app.services.lateral import scan_command

                    scan_command(session, addr[0] if addr else "unknown", "mysql", query)
                except Exception:  # noqa: BLE001, S110 — detection must not break the protocol
                    pass
                # Store the client-visible resultset, not an internal marker:
                # the replay page must show the same table the attacker got.
                try:
                    from app.services.session_replay import mysql_result_text

                    result_line = mysql_result_text(query) or "result set returned"
                except Exception:  # noqa: BLE001
                    result_line = "result set returned"
                _ps_log(ps, client_line="QUERY: " + query[:500],
                        server_line=result_line)
                writer.write(mysql_query_response(query, seq + 1))
            elif command == COM_INIT_DB:
                writer.write(build_mysql_ok(seq + 1))
            elif command == COM_FIELD_LIST:
                writer.write(mysql_packet(
                    b"\xfe" + struct.pack("<H", 0) + struct.pack("<H", 0x0002), seq + 1))
            elif command == COM_STATISTICS:
                stats = b"Uptime: 86400  Threads: 2  Questions: 145  Slow queries: 0"
                writer.write(mysql_packet(stats, seq + 1))
            else:
                writer.write(build_mysql_err(1047, "Unknown command", seq + 1))
            await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError):
        pass
    except Exception:
        pass
    finally:
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# Redis Emulator
# ---------------------------------------------------------------------------

REDIS_MAX_ARGS = 256                  # elements in one RESP array
REDIS_MAX_BULK_BYTES = 1024 * 1024    # one bulk string
REDIS_MAX_COMMAND_BYTES = 4 * 1024 * 1024  # whole command


FTP_DATA_ACCEPT_TIMEOUT = 120          # passive port waits this long for the data connection
FTP_DATA_IDLE_TIMEOUT = 15             # a stalled data connection is dropped


async def _close_data_conn(data_conn: dict, *, from_accept_task: bool = False) -> None:
    """Tear down an FTP session's data channel completely.

    ``Server.close()`` alone never resolves a coroutine parked in
    ``sock_accept``, so replacing the channel on every PASV used to leak one
    task (and its closure) per command. ``from_accept_task`` is set when the
    accept coroutine itself times out: it cannot cancel or await itself."""
    task = None if from_accept_task else data_conn.pop("accept_task", None)
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except (OSError, RuntimeError):
            pass
    server = data_conn.pop("server", None)
    if server is not None:
        server.close()
    sock = data_conn.pop("sock", None)
    if sock is not None:
        sock.close()
    data_reader = data_conn.pop("reader", None)
    if data_reader is not None:
        data_reader.feed_eof()
    data_writer = data_conn.pop("writer", None)
    if data_writer is not None:
        data_writer.close()


REDIS_KEYS = {
    "session:8841": "user=admin;role=staff;expires=2026-12-02T12:00:00Z",
    "cache:config": '{"db":"billing","cache_ttl":300,"debug":false}',
    "queue:jobs": "job:1041,job:1042,job:1043",
    "lock:deploy": "1",
}
REDIS_HASHES = {
    "user:admin": {"username": "admin", "email": "admin@northwind.internal",
                   "role": "admin", "last_login": "2026-12-01T22:14:03Z"},
    "config:app": {"env": "staging", "db_host": "10.20.0.15", "debug": "0"},
}
REDIS_LISTS = {
    "queue:jobs": ["job:1041", "job:1042", "job:1043"],
    "audit:recent": ["login admin", "deploy billing", "rotate token"],
}
REDIS_SETS = {
    "role:staff": ["admin", "ops", "deploy"],
    "hosts:web": ["web-01", "web-02"],
}


def _resp_bulk(value) -> bytes:
    data = value if isinstance(value, bytes) else str(value).encode()
    return b"$" + str(len(data)).encode() + b"\r\n" + data + b"\r\n"


def _resp_array(values) -> bytes:
    out = b"*" + str(len(values)).encode() + b"\r\n"
    for value in values:
        out += _resp_bulk(value)
    return out


def _redis_type(key: str) -> str:
    if key in REDIS_HASHES:
        return "hash"
    if key in REDIS_LISTS:
        return "list"
    if key in REDIS_SETS:
        return "set"
    if key in REDIS_KEYS:
        return "string"
    return "none"


async def _handle_redis(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                        service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    writer = _ReplyRecorder(writer)
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        _log_event(service_key, port, addr, "redis_connect", {"protocol": "redis"},
                   session_id=session)

        while True:
            writer.take_reply()
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not line:
                break
            cmd = line.decode("utf-8", errors="replace").strip()

            # Parse RESP or inline command
            parts = cmd.split()
            if not parts:
                continue

            # Handle RESP array header
            if cmd.startswith("*"):
                # Read the specified number of bulk strings. Both the element
                # count and every length are attacker-chosen, so they are
                # capped: one connection must not be able to make this
                # process buffer gigabytes.
                count = int(cmd[1:])
                if count > REDIS_MAX_ARGS:
                    writer.write(b"-ERR protocol error: too many elements\r\n")
                    await writer.drain()
                    break
                args = []
                buffered = 0
                too_big = False
                for _ in range(max(count, 0)):
                    bulk_header = await asyncio.wait_for(reader.readline(), timeout=5)
                    if bulk_header.startswith(b"$"):
                        length = int(bulk_header[1:].strip())
                        if length > REDIS_MAX_BULK_BYTES or buffered + max(length, 0) > REDIS_MAX_COMMAND_BYTES:
                            too_big = True
                            break
                        data = await asyncio.wait_for(reader.readexactly(length), timeout=5)
                        buffered += len(data)
                        args.append(data.decode("utf-8", errors="replace"))
                        await asyncio.wait_for(reader.readline(), timeout=5)  # trailing CRLF
                if too_big:
                    writer.write(b"-ERR protocol error: too big\r\n")
                    await writer.drain()
                    break
                command = args[0].upper() if args else ""
                command_args = args[1:]
            else:
                command = parts[0].upper()
                command_args = parts[1:]

            _log_event(service_key, port, addr, "redis_command", {
                "command": command,
                # excerpts only: a single bulk string can be as large as the command cap
                "args": [str(a)[:512] for a in command_args[:5]],
            }, session_id=session)
            try:
                from app.services.lateral import scan_command

                scan_command(session, addr[0] if addr else "unknown", "redis",
                             " ".join([command] + [str(a) for a in command_args[:4]]))
            except Exception:  # noqa: BLE001, S110 — detection must not break the protocol
                pass
            _ps_log(ps, client_line=" ".join([command] + [str(a) for a in command_args[:3]]))

            if command == "PING":
                writer.write(b"+PONG\r\n")
            elif command == "AUTH":
                # AUTH [user] password — capture both shapes, stay online so
                # the attacker keeps probing (and keeps revealing material).
                if len(command_args) >= 2:
                    credential = {"username": command_args[0], "password": command_args[1]}
                elif command_args:
                    credential = {"username": "default", "password": command_args[0]}
                else:
                    credential = {"username": "", "password": ""}
                _log_event(service_key, port, addr, "redis_auth_fail", {
                    "username": credential["username"],
                    "password_len": len(credential["password"]),
                }, session_id=session, credential=credential)
                _ps_log(ps, auth={"username": credential["username"], "accepted": False})
                auth_reply = b"-ERR invalid password\r\n"
                if is_ai_disguise_enabled(service_key):
                    ai_auth = await ai_disguise_generate(
                        service_key, port, addr, session,
                        protocol="Redis RESP",
                        method="AUTH",
                        path="/",
                        query="AUTH",
                        instruction="生成一行真实的 Redis 错误应答，必须以 -ERR 开头、CRLF 结尾，只输出这一行。",
                        content_type_hint="text/plain; charset=utf-8",
                        risk_score=65,
                        signals=["redis_auth_fail"],
                    )
                    if ai_auth is not None and ai_auth.ok and ai_auth.body.strip():
                        line = _plain_text_body(ai_auth.body, max_chars=300).splitlines()[0].strip()
                        if line.startswith("-") and len(line) <= 300:
                            auth_reply = (line + "\r\n").encode("utf-8")
                writer.write(auth_reply)
            elif command in ("SET", "SETEX", "HSET", "LPUSH", "RPUSH", "SADD", "EXPIRE",
                             "PERSIST", "RENAME", "EXPIREAT", "PEXPIRE"):
                writer.write(b"+OK\r\n")
            elif command == "GET":
                value = REDIS_KEYS.get(command_args[0]) if command_args else None
                writer.write(_resp_bulk(value) if value is not None else b"$-1\r\n")
            elif command == "HGET":
                value = (REDIS_HASHES.get(command_args[0], {}) if command_args else {}).get(
                    command_args[1] if len(command_args) > 1 else "")
                writer.write(_resp_bulk(value) if value is not None else b"$-1\r\n")
            elif command == "HGETALL":
                fields = []
                for key, value in (REDIS_HASHES.get(command_args[0], {}) if command_args else {}).items():
                    fields += [key, value]
                writer.write(_resp_array(fields) if fields else b"*0\r\n")
            elif command in ("KEYS", "SCAN"):
                pattern = command_args[0] if command_args else "*"
                keys = sorted(REDIS_KEYS) + sorted(REDIS_HASHES) + sorted(REDIS_LISTS) + sorted(REDIS_SETS)
                if pattern not in ("*", "0"):
                    keys = [k for k in keys if pattern.strip("*") in k]
                if command == "SCAN":
                    writer.write(b"*2\r\n" + _resp_bulk("0") + _resp_array(keys))
                else:
                    writer.write(_resp_array(keys))
            elif command == "TYPE":
                writer.write(b"+" + _redis_type(command_args[0] if command_args else "").encode() + b"\r\n")
            elif command == "EXISTS":
                keys = command_args or [""]
                writer.write(b":" + str(sum(1 for k in keys if _redis_type(k) != "none")).encode() + b"\r\n")
            elif command == "DEL":
                writer.write(b":" + str(len(command_args)).encode() + b"\r\n")
            elif command == "TTL":
                writer.write(b":3600\r\n" if _redis_type(command_args[0] if command_args else "") != "none" else b":-2\r\n")
            elif command in ("HLEN", "LLEN", "SCARD", "ZCARD"):
                key = command_args[0] if command_args else ""
                if command == "HLEN":
                    length = len(REDIS_HASHES.get(key, {}))
                elif command == "LLEN":
                    length = len(REDIS_LISTS.get(key, []))
                elif command == "SCARD":
                    length = len(REDIS_SETS.get(key, []))
                else:
                    length = 0
                writer.write(b":" + str(length).encode() + b"\r\n")
            elif command in ("LRANGE", "ZRANGE"):
                values = REDIS_LISTS.get(command_args[0], []) if command_args else []
                writer.write(_resp_array(values) if values else b"*0\r\n")
            elif command == "SMEMBERS":
                values = REDIS_SETS.get(command_args[0], []) if command_args else []
                writer.write(_resp_array(values) if values else b"*0\r\n")
            elif command == "CONFIG":
                sub = (command_args[0].upper() if command_args else "")
                if sub == "GET":
                    name = command_args[1] if len(command_args) > 1 else "*"
                    config = {
                        "requirepass": "", "dir": "/var/lib/redis",
                        "dbfilename": "dump.rdb", "maxmemory": "0",
                        "maxmemory-policy": "noeviction", "appendonly": "no",
                        "bind": "0.0.0.0", "protected-mode": "no",
                        "save": "3600 1 300 100 60 10000",
                    }
                    items = []
                    for key, value in config.items():
                        if name in ("*", key):
                            items += [key, value]
                    writer.write(_resp_array(items))
                elif sub == "SET":
                    writer.write(b"+OK\r\n")
                else:
                    writer.write(b"-ERR Unknown CONFIG subcommand\r\n")
            elif command == "CLIENT":
                writer.write(_resp_bulk(
                    "id=12 addr=10.20.0.21:52114 fd=8 name= age=132 idle=0 flags=N "
                    "db=0 sub=0 psub=0 multi=-1 qbuf=0 qbuf-free=0 cmd=client\r\n"
                ))
            elif command == "CLUSTER":
                writer.write(_resp_bulk(
                    "cluster_enabled:0\r\ncluster_state:ok\r\n"
                    "cluster_slots_assigned:0\r\ncluster_known_nodes:1\r\n"
                ))
            elif command == "INFO":
                info = (
                    "redis_version:7.0.15\r\nredis_mode:standalone\r\n"
                    "os:Linux 5.15.0 x86_64\r\ntcp_port:6379\r\n"
                    "uptime_in_seconds:86400\r\nconnected_clients:1\r\n"
                    "used_memory_human:1.00M\r\nrole:master\r\n"
                    "rdb_last_save_time:1764540000\r\n"
                )
                if is_ai_disguise_enabled(service_key):
                    ai_info = await ai_disguise_generate(
                        service_key, port, addr, session,
                        protocol="Redis RESP",
                        method="INFO",
                        path="/",
                        query=" ".join(command_args[:3]),
                        instruction=(
                            "生成 Redis INFO 命令返回的 key:value 文本行（如 redis_version、os、"
                            "tcp_port、uptime_in_seconds、used_memory_human、role），只输出正文，"
                            "不要 RESP 头，不要 markdown 代码块。"
                        ),
                        content_type_hint="text/plain; charset=utf-8",
                        risk_score=65,
                        signals=["redis_command"],
                    )
                    if ai_info is not None and ai_info.ok and ai_info.body.strip():
                        info = _plain_text_body(ai_info.body, max_chars=4000).replace("\r\n", "\n")
                        info = info.replace("\n", "\r\n")
                        if not info.endswith("\r\n"):
                            info += "\r\n"
                writer.write(_resp_bulk(info))
            elif command == "COMMAND":
                sub = (command_args[0].upper() if command_args else "")
                if sub == "COUNT":
                    writer.write(b":240\r\n")
                elif sub == "DOCS":
                    writer.write(b"*0\r\n")
                else:
                    writer.write(b"*0\r\n")
            elif command == "MODULE":
                writer.write(b"*0\r\n")
            elif command == "DBSIZE":
                writer.write(b":42\r\n")
            elif command == "LASTSAVE":
                writer.write(b":1764540000\r\n")
            elif command == "ROLE":
                writer.write(b"*3\r\n" + _resp_bulk("master") + b":0\r\n*0\r\n")
            elif command in ("SLAVEOF", "REPLICAOF", "BGSAVE", "BGREWRITEAOF",
                             "FLUSHALL", "FLUSHDB", "SAVE", "DEBUG", "SELECT"):
                writer.write(b"+OK\r\n")
            elif command == "QUIT":
                writer.write(b"+OK\r\n")
                await writer.drain()
                _ps_log(ps, server_line=writer.take_reply())
                break
            else:
                unknown_reply = b"-ERR unknown command\r\n"
                if is_ai_disguise_enabled(service_key):
                    ai_unknown = await ai_disguise_generate(
                        service_key, port, addr, session,
                        protocol="Redis RESP",
                        method=command or "UNKNOWN",
                        path="/",
                        query=" ".join(command_args[:3]),
                        instruction="生成一行真实的 Redis 未知命令错误应答，必须以 -ERR 开头、CRLF 结尾，只输出这一行。",
                        content_type_hint="text/plain; charset=utf-8",
                        risk_score=65,
                        signals=["redis_command"],
                    )
                    if ai_unknown is not None and ai_unknown.ok and ai_unknown.body.strip():
                        line = _plain_text_body(ai_unknown.body, max_chars=300).splitlines()[0].strip()
                        if line.startswith("-") and len(line) <= 300:
                            unknown_reply = (line + "\r\n").encode("utf-8")
                writer.write(unknown_reply)
            await writer.drain()
            reply = writer.take_reply()
            if reply:
                _ps_log(ps, server_line=reply)
    except Exception:
        pass
    finally:
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# FTP Emulator
# ---------------------------------------------------------------------------

FTP_FILES = {
    "/.bash_history": "cd /var/www\ncat conf/database.ini\nmysql -h 10.20.0.15 -u svc_backup -p\n",
    "/backup/db.sql": "-- MySQL dump 10.13  Distrib 5.7.42\nCREATE TABLE `users` (\n"
                      "  `id` int NOT NULL,\n  `email` varchar(128),\n  `role` varchar(32)\n);\n"
                      "INSERT INTO `users` VALUES (1,'admin@northwind.internal','admin');\n",
    "/conf/config.php": "<?php\n$db_host = '10.20.0.15';\n$db_user = 'portal';\n"
                        "$db_pass = 'Bk2026!demo006';\n$debug = false;\n",
    "/conf/database.ini": "[database]\nhost=10.20.0.15\nuser=svc_backup\n"
                          "password=Bk2026!demo002\nname=billing\n",
    "/logs/auth.log": "Dec  1 02:14:07 web-01 sshd[1141]: Accepted password for deploy from 10.20.0.31\n"
                      "Dec  1 02:16:51 web-01 sudo: deploy : TTY=pts/0 ; PWD=/home/deploy ; COMMAND=/bin/systemctl restart nginx\n",
    "/nohup.out": "Starting notification worker...\nconnected to redis 10.20.0.15:6379\nready\n",
}
FTP_DIRS = {
    "/": [".bash_history", ".bashrc", "backup", "conf", "logs", "nohup.out"],
    "/backup": ["db.sql", "site.tar.gz"],
    "/conf": ["config.php", "database.ini"],
    "/logs": ["auth.log", "nginx-access.log"],
}


def _ftp_listing(path: str) -> str:
    path = "/" + path.strip("/") if path.strip("/") else "/"
    names = FTP_DIRS.get(path, [])
    lines = ["total 28", "drwxr-xr-x  2 root root 4096 Mar 14 09:32 .",
             "drwxr-xr-x  3 root root 4096 Mar 14 09:32 .."]
    for name in names:
        if name in ("backup", "conf", "logs"):
            lines.append(f"drwxr-xr-x  2 root root 4096 Mar 12 18:04 {name}")
        elif name in (".bash_history", ".bashrc", "nohup.out"):
            lines.append(f"-rw-------  1 root root  220 Mar 14 09:32 {name}")
        else:
            full = (path.rstrip("/") + "/" + name)
            size = len(FTP_FILES.get(full, "x" * 1024))
            lines.append(f"-rw-r--r--  1 root root {size:6d} Mar 13 22:58 {name}")
    return "\r\n".join(lines) + "\r\n"


async def _ftp_data_writer(data_conn: dict, timeout: float = 3.0):
    dwriter = data_conn.get("writer")
    if dwriter is None and data_conn.get("accept_task") is not None:
        try:
            await asyncio.wait_for(asyncio.shield(data_conn["accept_task"]), timeout=timeout)
        except Exception:  # noqa: BLE001, S110 — the client may have skipped the data channel
            pass
        dwriter = data_conn.get("writer")
    return dwriter


async def _handle_ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    writer = _ReplyRecorder(writer)
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)

    async def _ftp_reply(default: bytes, verb: str, arg: str = "") -> bytes:
        if not is_ai_disguise_enabled(service_key):
            return default
        code = default[:3].decode("ascii", errors="ignore") if default[:3].isdigit() else ""
        result = await ai_disguise_generate(
            service_key, port, addr, session,
            protocol="FTP control channel",
            method=verb,
            path="/",
            query=arg[:200],
            instruction=(
                f"生成真实 FTP 服务器对命令 {verb} 的应答；必须保留状态码 {code} 开头，"
                "只输出一行符合 FTP 协议的纯文本，不要解释，不要 markdown 代码块。"
            ),
            content_type_hint="text/plain; charset=utf-8",
            risk_score=65,
            signals=["ftp_command"],
        )
        if result is not None and result.ok and result.body.strip():
            line = _plain_text_body(result.body, max_chars=400).splitlines()[0].strip()
            if code and line.startswith(code) and len(line) <= 400:
                return (line + "\r\n").encode("utf-8")
        return default

    try:
        greeting = await _ftp_reply(b"220 ProFTPD 1.3.8 Server ready.\r\n", "CONNECT", "")
        writer.write(greeting)
        await writer.drain()
        _ps_log(ps, server_line=writer.take_reply())
        _log_event(service_key, port, addr, "ftp_connect", {"protocol": "ftp"},
                   session_id=session)

        username = ""
        logged_in = False
        cwd = "/"
        data_conn: dict = {}  # "server" -> asyncio.Server, "writer" -> StreamWriter
        while True:
            writer.take_reply()
            line = await asyncio.wait_for(reader.readline(), timeout=30)
            if not line:
                break
            cmd = line.decode("utf-8", errors="replace").strip()
            parts = cmd.split(None, 1)
            if not parts:
                continue
            verb = parts[0].upper()
            arg = parts[1] if len(parts) > 1 else ""
            try:
                from app.services.lateral import scan_command

                scan_command(session, addr[0] if addr else "unknown", "ftp",
                             " ".join(parts)[:300])
            except Exception:  # noqa: BLE001, S110 — detection must not break the protocol
                pass
            # PASS carries the credential in its own log entry, and STOR/APPE
            # append the captured byte count, so they log below instead.
            if verb not in ("PASS", "STOR", "APPE"):
                _ps_log(ps, client_line=cmd[:300])

            if verb == "USER":
                username = arg
                writer.write(await _ftp_reply(
                    b"331 Password required for " + arg.encode() + b"\r\n", "USER", arg
                ))
            elif verb == "PASS":
                if not username:
                    writer.write(b"503 Login with USER first.\r\n")
                else:
                    _log_event(service_key, port, addr, "ftp_login", {
                        "username": username,
                        "password_len": len(arg),
                    }, session_id=session,
                       credential={"username": username, "password": arg})
                    _ps_log(ps, client_line=f"PASS {arg[:64]}", auth={"username": username, "accepted": True})
                    # Accept any credential (logged above) and grant access: a
                    # working session keeps attackers engaged far longer than
                    # an instant 530 rejection.
                    logged_in = True
                    writer.write(await _ftp_reply(b"230 Login successful.\r\n", "PASS", ""))
            elif verb == "QUIT":
                writer.write(await _ftp_reply(b"221 Goodbye.\r\n", "QUIT", ""))
                await writer.drain()
                _ps_log(ps, server_line=writer.take_reply())
                break
            elif verb == "FEAT":
                writer.write(b"211-Features:\r\n UTF8\r\n PASV\r\n211 End\r\n")
            elif verb == "SYST":
                writer.write(await _ftp_reply(b"215 UNIX Type: L8\r\n", "SYST", ""))
            elif verb == "PWD":
                writer.write(await _ftp_reply(f'257 "{cwd}" is the current directory\r\n'.encode(), "PWD", ""))
            elif verb == "TYPE":
                writer.write(await _ftp_reply(b"200 Type set to " + (arg.encode() or b"I") + b"\r\n", "TYPE", arg))
            elif verb == "NOOP":
                writer.write(await _ftp_reply(b"200 NOOP ok.\r\n", "NOOP", ""))
            elif verb == "CWD":
                target = "/" + arg.strip("/") if arg.strip("/") else "/"
                cwd = target if target in FTP_DIRS else cwd
                writer.write(await _ftp_reply(b"250 CWD command successful\r\n", "CWD", arg))
            elif verb in ("PASV", "EPSV"):
                if not logged_in:
                    writer.write(b"530 Please login with USER and PASS.\r\n")
                else:
                    is_epsv = verb == "EPSV"
                    # tear the previous data channel down, pending accept included
                    await _close_data_conn(data_conn)
                    data_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    data_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    data_sock.bind(("0.0.0.0", 0))
                    data_sock.listen(1)
                    loop_tmp = asyncio.get_running_loop()
                    data_server = await loop_tmp.create_server(
                        asyncio.Protocol, sock=data_sock
                    )
                    data_conn["server"] = data_server
                    data_conn["sock"] = data_sock
                    dport = data_sock.getsockname()[1]
                    if is_epsv:
                        writer.write(f"229 Entering Extended Passive Mode (|||{dport}|)\r\n".encode())
                    else:
                        advert_ip = _outbound_advertised_ip(addr)
                        p_hi, p_lo = dport // 256, dport % 256
                        # byte-wise join: a str separator over bytes items raises
                        # TypeError, which used to drop the control connection on every PASV
                        writer.write(
                            b"227 Entering Passive Mode ("
                            + b",".join(str(o).encode() for o in advert_ip.split("."))
                            + f",{p_hi},{p_lo}".encode() + b")\r\n"
                        )

                    loop = asyncio.get_running_loop()

                    async def _accept_data():
                        try:
                            # the passive port does not stay open forever either
                            client_sock, _ = await asyncio.wait_for(
                                loop.sock_accept(data_conn["sock"]), timeout=FTP_DATA_ACCEPT_TIMEOUT
                            )
                            _r, w = await asyncio.open_connection(sock=client_sock)
                            data_conn["reader"] = _r
                            data_conn["writer"] = w
                        except TimeoutError:
                            # nobody connected: release the listening port
                            await _close_data_conn(data_conn, from_accept_task=True)
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            pass

                    data_conn["accept_task"] = asyncio.ensure_future(_accept_data())
            elif verb in ("LIST", "NLST"):
                dwriter = data_conn.get("writer")
                if not logged_in:
                    writer.write(b"530 Please login with USER and PASS.\r\n")
                elif dwriter is None and data_conn.get("accept_task") is not None:
                    # The client's data connection may race our accept task;
                    # give it a moment before giving up.
                    try:
                        await asyncio.wait_for(
                            asyncio.shield(data_conn["accept_task"]), timeout=3
                        )
                    except Exception:
                        pass
                    dwriter = data_conn.get("writer")
                if dwriter is None:
                    writer.write(b"425 Use PASV first.\r\n")
                else:
                    writer.write(b"150 Here comes the directory listing.\r\n")
                    listing = _ftp_listing(cwd)
                    try:
                        dwriter.write(
                            listing.encode() if verb == "LIST"
                            else ("\n".join(FTP_DIRS.get(cwd, [])) + "\n").encode()
                        )
                        # a client that never reads must not hold this coroutine
                        await asyncio.wait_for(dwriter.drain(), timeout=FTP_DATA_IDLE_TIMEOUT)
                    except Exception:
                        pass
                    finally:
                        dwriter.close()
                        data_conn.pop("writer", None)
                    writer.write(b"226 Directory send OK.\r\n")
            elif verb in ("RETR", "STOR", "APPE"):
                if not logged_in:
                    writer.write(b"530 Please login with USER and PASS.\r\n")
                else:
                    dwriter = await _ftp_data_writer(data_conn)
                    if dwriter is None:
                        writer.write(b"425 Use PASV first.\r\n")
                    elif verb == "RETR":
                        path = arg if arg.startswith("/") else (cwd.rstrip("/") + "/" + arg)
                        path = "/" + path.strip("/")
                        if path not in FTP_FILES:
                            writer.write(b"550 No such file or directory.\r\n")
                            await writer.drain()
                            _ps_log(ps, server_line=writer.take_reply())
                            continue
                        payload = FTP_FILES[path].encode()
                        writer.write(b"150 Opening BINARY mode data connection.\r\n")
                        await writer.drain()
                        try:
                            dwriter.write(payload)
                            await asyncio.wait_for(dwriter.drain(), timeout=FTP_DATA_IDLE_TIMEOUT)
                        except Exception:  # noqa: BLE001, S110 — client may abort mid-transfer
                            pass
                        finally:
                            dwriter.close()
                            data_conn.pop("writer", None)
                        writer.write(b"226 Transfer complete.\r\n")
                    else:
                        writer.write(b"150 Ok to send data.\r\n")
                        await writer.drain()
                        chunks: list[bytes] = []
                        total = 0
                        truncated = False
                        from app.services.sample_store import MAX_SAMPLE_BYTES, save_sample

                        dreader = data_conn.get("reader")
                        try:
                            if dreader is None:
                                raise ConnectionError("no data reader")
                            while total < MAX_SAMPLE_BYTES:
                                chunk = await asyncio.wait_for(dreader.read(65536), timeout=10)
                                if not chunk:
                                    break
                                chunks.append(chunk)
                                total += len(chunk)
                            if total >= MAX_SAMPLE_BYTES:
                                truncated = True
                        except Exception as exc:  # noqa: BLE001 — stalled upload is dropped
                            logger.debug("FTP upload read ended: %r", exc)
                        finally:
                            dwriter.close()
                            data_conn.pop("writer", None)
                        logger.debug("FTP upload read %d bytes for %s", total, arg)
                        data = b"".join(chunks)[:MAX_SAMPLE_BYTES]
                        filename = arg.strip("/").split("/")[-1] or "upload.bin"
                        meta = save_sample(data, source_ip=addr[0] if addr else "unknown",
                                           service="ftp", filename=filename, truncated=truncated)
                        _log_event(service_key, port, addr, "malware_sample_captured", {
                            "filename": filename, "size": len(data),
                            "sha256": (meta or {}).get("sha256", ""),
                            "truncated": truncated,
                        }, session_id=session)
                        _ps_log(ps, client_line=f"{verb} {filename} ({len(data)} bytes)")
                        writer.write(b"226 Transfer complete.\r\n")
            elif verb == "SIZE":
                path = arg if arg.startswith("/") else (cwd.rstrip("/") + "/" + arg)
                path = "/" + path.strip("/")
                writer.write(f"213 {len(FTP_FILES.get(path, ''))}\r\n".encode())
            elif verb == "MDTM":
                writer.write(b"213 20261201021403\r\n")
            elif verb in ("DELE", "MKD", "RMD", "RNFR", "RNTO"):
                writer.write(b"250 Requested file action okay, completed.\r\n")
            elif verb == "STAT":
                writer.write(b"211-FTP server status:\r\n Connected to 127.0.0.1\r\n"
                             b" Logged in as " + (username or "anonymous").encode() + b"\r\n211 End\r\n")
            elif verb == "OPTS":
                writer.write(b"200 Always in UTF8 mode.\r\n")
            elif verb == "AUTH":
                writer.write(b"502 AUTH not supported.\r\n")
            elif verb in ("PORT", "EPRT"):
                writer.write(b"200 PORT command successful.\r\n")
            elif verb == "HELP":
                writer.write(b"214-Commands supported:\r\n USER PASS QUIT FEAT SYST PWD CWD LIST NLST PASV EPSV SIZE MDTM RETR STOR APPE DELE MKD RMD RNFR RNTO STAT OPTS\r\n214 End\r\n")
            else:
                writer.write(await _ftp_reply(b"500 Unknown command.\r\n", verb, arg))
            await writer.drain()
            reply = writer.take_reply()
            if reply:
                _ps_log(ps, server_line=reply)
    except Exception:
        pass
    finally:
        try:
            await _close_data_conn(data_conn)
        except Exception:
            pass
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# ElasticSearch Emulator (HTTP-based)
# ---------------------------------------------------------------------------

ES_INDICES = {
    "billing-invoices": ["id", "customer", "amount", "status"],
    "portal-users": ["id", "email", "role", "last_login"],
    "app-logs": ["@timestamp", "level", "service", "message"],
}


def _es_search_body(index: str) -> dict:
    docs = {
        "billing-invoices": [
            {"_id": "1", "_source": {"customer": "acme", "amount": 1200.0, "status": "paid"}},
            {"_id": "2", "_source": {"customer": "globex", "amount": 840.0, "status": "open"}},
        ],
        "portal-users": [
            {"_id": "1", "_source": {"email": "admin@northwind.internal", "role": "admin"}},
            {"_id": "2", "_source": {"email": "ops@northwind.internal", "role": "operator"}},
        ],
    }.get(index, [{"_id": "1", "_source": {"message": "demo document"}}])
    return {
        "took": 3, "timed_out": False,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": len(docs), "relation": "eq"},
                 "max_score": 1.0, "hits": docs},
    }


def _es_cat_indices() -> str:
    return (
        "green open billing-invoices 3 1 1842 0 12.4mb 6.2mb\n"
        "green open portal-users     1 0   57 0  1.2mb 0.6mb\n"
        "green open app-logs         5 1 9821 0 44.1mb 21.8mb\n"
    )


def _es_response(method: str, path: str, body: bytes) -> tuple[int, str, str]:
    """Return (status, content_type, body) for one Elasticsearch request."""
    bare = path.split("?", 1)[0]
    query = path.split("?", 1)[1] if "?" in path else ""
    if bare in ("/", ""):
        return 200, "application/json", json.dumps({
            "name": "es-prod-01", "cluster_name": "elasticsearch-cluster",
            "cluster_uuid": "aBcDeFgHiJkLmNoPqRsT",
            "version": {"number": "7.17.9", "build_flavor": "default", "build_type": "deb",
                        "build_hash": "ef48222227ee6b9e70e502f275c0e86e376c",
                        "build_date": "2023-01-31T08:39:25.234567Z",
                        "build_snapshot": False, "lucene_version": "8.11.1",
                        "minimum_wire_compatibility_version": "6.8.0",
                        "minimum_index_compatibility_version": "6.0.0-beta1"},
            "tagline": "You Know, for Search",
        }, indent=2)
    if bare.startswith("/_cluster/health"):
        return 200, "application/json", json.dumps({
            "cluster_name": "elasticsearch-cluster", "status": "green",
            "timed_out": False, "number_of_nodes": 1, "number_of_data_nodes": 1,
            "active_primary_shards": 3, "active_shards": 12,
            "relocating_shards": 0, "initializing_shards": 0,
            "unassigned_shards": 0, "delayed_unassigned_shards": 0,
        })
    if bare.startswith("/_cat/indices"):
        if "v" in query.split("&"):
            return 200, "text/plain", "health status index            pri rep docs.count store.size\n" + _es_cat_indices()
        return 200, "text/plain", _es_cat_indices()
    if bare.startswith("/_cat/nodes"):
        return 200, "text/plain", "10.20.0.15 12 95 3 0.02 0.01 0.00 dilm - es-prod-01\n"
    if bare.startswith("/_cat/health"):
        return 200, "text/plain", "1764540000 02:00:00 elasticsearch-cluster green 1 1 12 6 0 0 0 0 - 100.0%\n"
    if bare.startswith("/_nodes"):
        return 200, "application/json", json.dumps({
            "_nodes": {"total": 1, "successful": 1, "failed": 0},
            "cluster_name": "elasticsearch-cluster",
            "nodes": {"node-1": {"name": "es-prod-01", "transport_address": "10.20.0.15:9300",
                                 "host": "10.20.0.15", "ip": "10.20.0.15",
                                 "version": "7.17.9", "roles": ["data", "master"]}},
        })
    if bare.startswith("/_security/_authenticate"):
        return 200, "application/json", json.dumps({
            "username": "elastic", "roles": ["superuser"], "full_name": None,
            "email": None, "enabled": True,
        })
    if bare.startswith("/_aliases"):
        return 200, "application/json", json.dumps({
            "billing-invoices": {"aliases": {"invoices": {}}},
            "portal-users": {"aliases": {}},
        })
    # index-scoped endpoints
    parts = [p for p in bare.split("/") if p]
    index = parts[0] if parts else ""
    if index and index.startswith("_"):
        index = ""
    if index:
        if "_search" in parts:
            return 200, "application/json", json.dumps(_es_search_body(index))
        if "_mapping" in parts or "_mappings" in parts:
            fields = {name: {"type": "keyword"} for name in ES_INDICES.get(index, ["field"])}
            return 200, "application/json", json.dumps({
                index: {"mappings": {"properties": fields}},
            })
        if "_bulk" in parts:
            lines = [line for line in body.decode("utf-8", errors="replace").splitlines() if line.strip()]
            count = max(1, len(lines) // 2)
            items = [{"index": {"_index": index, "_id": str(i), "status": 201}} for i in range(count)]
            return 200, "application/json", json.dumps(
                {"took": 2, "errors": False, "items": items})
        if "_doc" in parts:
            doc_id = parts[parts.index("_doc") + 1] if parts.index("_doc") + 1 < len(parts) else "1"
            return 200, "application/json", json.dumps({
                "_index": index, "_id": doc_id, "found": True,
                "_source": {"message": "demo document", "index": index},
            })
        if method in ("PUT", "POST") and len(parts) == 1:
            return 200, "application/json", json.dumps({
                "acknowledged": True, "shards_acknowledged": True, "index": index})
        if method == "DELETE":
            return 200, "application/json", json.dumps({"acknowledged": True})
    return 404, "application/json", json.dumps({
        "error": {"root_cause": [{"type": "index_not_found_exception",
                                  "reason": f"no such index [{index or '_all'}]"}],
                  "type": "index_not_found_exception", "reason": "no such index"},
        "status": 404,
    })


async def _read_http_request(reader: asyncio.StreamReader, timeout: float = 15.0):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
    header_block, body_prefix = head.split(b"\r\n\r\n", 1)
    lines = header_block.decode("utf-8", errors="replace").split("\r\n")
    request_line = lines[0] if lines else ""
    parts = request_line.split()
    method = parts[0] if parts else "GET"
    path = parts[1] if len(parts) > 1 else "/"
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    body = body_prefix
    try:
        content_length = int(headers.get("content-length", "0") or 0)
    except ValueError:
        content_length = 0
    if content_length > len(body):
        body += await asyncio.wait_for(
            reader.readexactly(content_length - len(body)), timeout=timeout)
    return method, path, headers, body[:65536]


async def _handle_elasticsearch(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                                service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        _log_event(service_key, port, addr, "elasticsearch_connect", {"protocol": "http"},
                   session_id=session)
        while True:
            try:
                method, path, headers, body = await _read_http_request(reader)
            except (asyncio.IncompleteReadError, TimeoutError, asyncio.LimitOverrunError):
                break
            ai_result = await ai_disguise_generate(
                service_key, port, addr, session,
                protocol="Elasticsearch REST API (HTTP)",
                method=method,
                path=path.split("?", 1)[0],
                query=path.split("?", 1)[1] if "?" in path else "",
                headers=headers,
                body_text=body.decode("utf-8", errors="replace")[:2048],
                instruction=(
                    "生成符合 Elasticsearch 7.x REST API 的真实 HTTP 响应：首页集群信息、"
                    "_cat/_cluster/_nodes 等接口返回真实格式 JSON 或文本；保持 Content-Type 与真实服务一致。"
                ),
                content_type_hint="application/json; charset=utf-8",
                risk_score=65,
                signals=["elasticsearch_request"],
            )
            if ai_result is not None and ai_result.ok:
                status = ai_result.status_code
                content_type = ai_result.content_type.split(";", 1)[0].strip() or "application/json"
                response_body = ai_result.body
            else:
                status, content_type, response_body = _es_response(method, path, body)
            _log_event(service_key, port, addr, "elasticsearch_request", {
                "method": method, "path": path[:300],
                "auth_present": bool(headers.get("authorization")),
                "body": body.decode("utf-8", errors="replace")[:2048],
                "ai_disguise": bool(ai_result is not None and ai_result.ok),
            }, session_id=session)
            _ps_log(ps, client_line=f"{method} {path[:200]}",
                    server_line=f"{status} elasticsearch {'ai ' if ai_result is not None and ai_result.ok else ''}response")
            try:
                from app.services.lateral import scan_command

                scan_command(session, addr[0] if addr else "unknown", "elasticsearch",
                             f"{method} {path}")
            except Exception:  # noqa: BLE001, S110 — detection must not break the protocol
                pass
            keep_alive = headers.get("connection", "").lower() != "close"
            reason = _http_status_reason(status)
            response = (
                f"HTTP/1.1 {status} {reason}\r\n"
                f"Content-Type: {content_type}\r\n"
                "X-elastic-product: Elasticsearch\r\n"
                f"Content-Length: {len(response_body.encode())}\r\n"
                f"Connection: {'keep-alive' if keep_alive else 'close'}\r\n"
                "\r\n"
                f"{response_body}"
            )
            writer.write(response.encode())
            await writer.drain()
            if not keep_alive:
                break
    except Exception:
        pass
    finally:
        _ps_close(ps)
        writer.close()


async def _handle_nginx_admin(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                              service_key: str, port: int):
    """Fake nginx admin console over HTTP — login page + credential capture."""
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        _log_event(service_key, port, addr, "nginx_admin_connect", {"protocol": "http"},
                   session_id=session)

        data = await asyncio.wait_for(reader.read(16384), timeout=15)
        head = data.split(b"\r\n\r\n", 1)
        header_lines = (head[0].decode("utf-8", errors="replace") if data else "").split("\r\n")
        body_bytes = head[1] if len(head) > 1 else b""
        request_line = header_lines[0] if header_lines else ""
        parts = request_line.split()
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        headers = {}
        for line in header_lines[1:]:
            if ":" in line:
                key, _, value = line.partition(":")
                headers[key.strip().lower()] = value.strip()

        _log_event(service_key, port, addr, "nginx_admin_request", {
            "method": method,
            "path": path,
            "request_line": request_line[:200],
        }, session_id=session)
        _ps_log(ps, client_line=request_line[:300])

        ai_result = await ai_disguise_generate(
            service_key, port, addr, session,
            protocol="Nginx Admin Console (HTTP)",
            method=method,
            path=path.split("?", 1)[0],
            query=path.split("?", 1)[1] if "?" in path else "",
            headers=headers,
            body_text=body_bytes.decode("utf-8", errors="replace")[:2048],
            instruction=(
                "生成真实 Nginx 管理后台的 HTTP 响应：GET 登录页返回完整运维控制台 HTML；"
                "POST /login 返回真实 JSON 响应（成功或认证失败均可，字段要像真实后台）。"
            ),
            content_type_hint="text/html; charset=utf-8",
            risk_score=65,
            signals=["nginx_admin_request"],
        )
        if method == "POST" and "/login" in path:
            creds = parse_credential_form(body_bytes, headers.get("content-type", ""))
            _log_event(service_key, port, addr, "nginx_admin_login", {
                "username": creds["username"],
                "password_len": len(creds["password"]),
                "body": body_bytes.decode("utf-8", errors="replace")[:400],
                "ai_disguise": bool(ai_result is not None and ai_result.ok),
            }, session_id=session, credential=creds)
            if creds["username"]:
                _ps_log(ps, auth={"username": creds["username"], "accepted": False})

        if ai_result is not None and ai_result.ok:
            status = ai_result.status_code
            status_line = f"HTTP/1.1 {status} {_http_status_reason(status)}"
            content_type = ai_result.content_type or "text/html; charset=utf-8"
            body = ai_result.body
        elif method == "POST" and "/login" in path:
            body = json.dumps({"error": "Invalid credentials"}, separators=(",", ":"))
            status_line = "HTTP/1.1 401 Unauthorized"
            content_type = "application/json"
        else:
            body = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Nginx Admin</title>"
                "<style>body{font-family:system-ui;background:#f0f2f5;display:grid;place-items:center;min-height:100vh;margin:0}"
                "form{background:#fff;padding:32px;border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.08);width:320px}"
                "h1{font-size:18px;margin:0 0 16px;color:#0f172a}input{width:100%;margin-top:10px;padding:10px;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box}"
                "button{width:100%;margin-top:16px;padding:10px;border:0;border-radius:6px;background:#0e9f6e;color:#fff;font-weight:600;cursor:pointer}</style></head>"
                "<body><form method='post' action='/login'><h1>Nginx Admin Console</h1>"
                "<input name='email' placeholder='admin@example.com' autofocus>"
                "<input name='password' type='password' placeholder='Password'>"
                "<button>Sign in</button></form></body></html>"
            )
            status_line = "HTTP/1.1 200 OK"
            content_type = "text/html; charset=utf-8"

        response = (
            f"{status_line}\r\n"
            "Server: nginx/1.24.0\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body.encode())}\r\n"
            "Connection: close\r\n"
            "\r\n"
            f"{body}"
        )
        _ps_log(ps, server_line=status_line)
        writer.write(response.encode())
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()
        _ps_close(ps)



# ---------------------------------------------------------------------------
# Telnet Emulator (interactive fake shell)
# ---------------------------------------------------------------------------

async def _handle_telnet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                         service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        login_banner = "\r\nUbuntu 22.04.4 LTS web-prod-01 ttyS0\r\n\r\nweb-prod-01 login: "
        if is_ai_disguise_enabled(service_key):
            ai_banner = await ai_disguise_generate(
                service_key, port, addr, session,
                protocol="Telnet (Linux login service)",
                method="CONNECT",
                path="/login",
                instruction=(
                    "生成真实 Linux 主机 Telnet 服务的登录横幅（发行版、主机名、tty 信息），"
                    "以 'login: ' 结尾；只输出纯文本横幅，不要解释，不要 markdown 代码块。"
                ),
                content_type_hint="text/plain; charset=utf-8",
                risk_score=65,
                signals=["telnet_connect"],
            )
            if ai_banner is not None and ai_banner.ok and ai_banner.body.strip():
                text = _plain_text_body(ai_banner.body, max_chars=1000).replace("\r\n", "\n")
                if "login:" not in text.lower():
                    text = text.rstrip() + "\r\n\r\nweb-prod-01 login: "
                login_banner = "\r\n" + text
                if not login_banner.endswith("login: "):
                    login_banner = login_banner.rstrip() + " login: "
        writer.write(login_banner.encode("utf-8"))
        await writer.drain()
        _log_event(service_key, port, addr, "telnet_connect", {"protocol": "telnet"},
                   session_id=session)
        _ps_log(ps, server_line="telnet login prompt")
        raw = await asyncio.wait_for(reader.readline(), timeout=30)
        username = clean_login_field(raw, 64)
        writer.write(b"Password: ")
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), timeout=30)
        password = clean_login_field(raw, 256)
        _log_event(service_key, port, addr, "telnet_login", {
            "username": username, "password_len": len(password),
            "binary_login": not username and not password,
        }, session_id=session, credential={"username": username, "password": password})
        _ps_log(ps, auth={"username": username, "accepted": True},
                server_line="Login successful")
        from app.services.honeypot_shell import ShellSession

        shell = ShellSession(session, addr[0] if addr else "unknown",
                             username=username or "root", service="telnet")
        writer.write(("\r\n" + shell.motd() + "\r\n" + shell.prompt).encode())
        await writer.drain()
        while True:
            raw = await asyncio.wait_for(reader.readline(), timeout=120)
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").strip()
            if line.lower() in ("exit", "logout", "quit"):
                writer.write(b"logout\r\n")
                await writer.drain()
                break
            if not line:
                writer.write(shell.prompt.encode())
                await writer.drain()
                continue
            output = shell.run(line)
            ai_used = False
            if is_ai_disguise_enabled(service_key):
                ai_out = await ai_disguise_generate(
                    service_key, port, addr, session,
                    protocol="Telnet shell (Linux)",
                    method="CMD",
                    path="/shell",
                    query=line[:400],
                    instruction=(
                        "模拟真实 Linux 主机执行该命令后的输出，只返回 stdout/stderr 纯文本，"
                        "不要解释，不要 markdown 代码块。"
                    ),
                    content_type_hint="text/plain; charset=utf-8",
                    risk_score=65,
                    signals=["telnet_command"],
                )
                if ai_out is not None and ai_out.ok and ai_out.body.strip():
                    output = _plain_text_body(ai_out.body, max_chars=8000)
                    ai_used = True
            _log_event(service_key, port, addr, "telnet_command",
                       {"command": line[:500], "ai_disguise": ai_used}, session_id=session)
            _ps_log(ps, client_line=line, server_line=output)
            writer.write(((output + "\r\n") if output else "").encode()
                         + shell.prompt.encode())
            await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError):
        pass
    except Exception as exc:  # noqa: BLE001 — protocol loop ends on any error
        logger.debug("telnet handler ended: %r", exc)
    finally:
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# Modbus/TCP Emulator (ICS)
# ---------------------------------------------------------------------------

MODBUS_REGISTERS: dict[int, int] = {
    0: 0x0001, 1: 0x0002, 2: 0x0064, 3: 0x00C8, 4: 0x0000, 5: 0x0001,
    10: 0x1234, 11: 0x5678, 20: 0x000A, 21: 0x000B, 30: 0x00FF,
    100: 0x0001, 101: 0x0000, 102: 0x0000, 103: 0x0002,
}
MODBUS_COILS: dict[int, int] = {0: 1, 1: 0, 2: 1, 3: 1, 4: 0, 10: 1, 11: 0}

MODBUS_DEVICE_ID = {
    0: "Schneider Electric",
    1: "Modicon M221",
    2: "1.10.0",
    3: "TM221CE24R",
}


def _modbus_register(address: int) -> int:
    return MODBUS_REGISTERS.get(address, (address * 37) & 0xFFFF)


def _modbus_exception(fc: int, code: int = 0x01) -> bytes:
    return bytes([(fc | 0x80) & 0xFF, code])


def _modbus_device_id_response(code: int, object_id: int, device_id: dict | None = None) -> bytes:
    objects = sorted((device_id or MODBUS_DEVICE_ID).items())
    if code == 1:
        objects = [objects[0]]
    elif code == 2:
        objects = objects[:2]
    payload = bytearray()
    for oid, value in objects:
        if oid < object_id:
            continue
        raw = value.encode()
        payload += bytes([oid, len(raw)]) + raw
    return bytes([0x2B, 0x0E, code, 0x01, 0x00, 0x00, 0x00, len(payload)]) + bytes(payload)


async def _handle_modbus(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                         service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        _log_event(service_key, port, addr, "modbus_connect", {"protocol": "modbus"},
                   session_id=session)
        while True:
            header = await asyncio.wait_for(reader.readexactly(7), timeout=60)
            tid, pid, length, uid = struct.unpack(">HHHB", header)
            if length < 2 or length > 260:
                break
            pdu = await asyncio.wait_for(reader.readexactly(length - 1), timeout=10)
            if not pdu:
                break
            fc = pdu[0]
            response = b""
            detail: dict = {"function": fc, "unit": uid}
            if fc in (1, 2):
                start, count = struct.unpack(">HH", pdu[1:5])
                count = max(1, min(count, 2000))
                bits = [MODBUS_COILS.get(start + i, 0) for i in range(count)]
                packed = bytearray((count + 7) // 8)
                for i, bit in enumerate(bits):
                    if bit:
                        packed[i // 8] |= 1 << (i % 8)
                response = bytes([fc, len(packed)]) + bytes(packed)
                detail.update(start=start, count=count)
            elif fc in (3, 4):
                start, count = struct.unpack(">HH", pdu[1:5])
                count = max(1, min(count, 125))
                values = [_modbus_register(start + i) for i in range(count)]
                body = b"".join(struct.pack(">H", value) for value in values)
                response = bytes([fc, len(body)]) + body
                detail.update(start=start, count=count, values=values[:8])
            elif fc == 5:
                address, value = struct.unpack(">HH", pdu[1:5])
                MODBUS_COILS[address] = 1 if value == 0xFF00 else 0
                response = pdu[:5]
                detail.update(address=address, value=value)
            elif fc == 6:
                address, value = struct.unpack(">HH", pdu[1:5])
                MODBUS_REGISTERS[address] = value
                response = pdu[:5]
                detail.update(address=address, value=value)
            elif fc == 15:
                address, count, byte_count = struct.unpack(">HHB", pdu[1:6])
                count = max(1, min(count, 2000))
                bits = pdu[6:6 + byte_count]
                for i in range(count):
                    MODBUS_COILS[address + i] = (bits[i // 8] >> (i % 8)) & 1 if i // 8 < len(bits) else 0
                response = pdu[:5]
                detail.update(address=address, count=count)
            elif fc == 16:
                address, count, byte_count = struct.unpack(">HHB", pdu[1:6])
                count = max(1, min(count, 125))
                for i in range(min(count, byte_count // 2)):
                    MODBUS_REGISTERS[address + i] = struct.unpack_from(">H", pdu, 6 + i * 2)[0]
                response = pdu[:5]
                detail.update(address=address, count=count)
            elif fc == 0x2B and len(pdu) >= 4 and pdu[1] == 0x0E:
                ai_device_id = None
                if is_ai_disguise_enabled(service_key):
                    ai_id = await ai_disguise_generate(
                        service_key, port, addr, session,
                        protocol="Modbus/TCP (MEI Read Device Identification)",
                        method="MODBUS",
                        path="/device-identification",
                        query=f"unit={uid}",
                        instruction=(
                            "返回一个 JSON 对象，字段为 vendor、product、version、model，"
                            "模拟真实工业 PLC 的设备标识，只输出 JSON，不要解释。"
                        ),
                        content_type_hint="application/json; charset=utf-8",
                        risk_score=65,
                        signals=["modbus_request"],
                    )
                    if ai_id is not None and ai_id.ok and ai_id.body.strip():
                        try:
                            parsed_id = json.loads(_plain_text_body(ai_id.body, max_chars=1000))
                            if isinstance(parsed_id, dict):
                                vals = {
                                    0: str(parsed_id.get("vendor") or "")[:40],
                                    1: str(parsed_id.get("product") or "")[:40],
                                    2: str(parsed_id.get("version") or "")[:40],
                                    3: str(parsed_id.get("model") or "")[:40],
                                }
                                if all(vals.values()):
                                    ai_device_id = vals
                        except Exception:
                            ai_device_id = None
                response = _modbus_device_id_response(pdu[2], pdu[3], device_id=ai_device_id)
                detail.update(mei="read_device_identification", code=pdu[2],
                              ai_disguise=bool(ai_device_id))
            else:
                response = _modbus_exception(fc, 0x01)
            _log_event(service_key, port, addr, "modbus_request", detail, session_id=session)
            _ps_log(ps, client_line=f"MODBUS fc={fc} unit={uid}",
                    server_line=f"response {len(response)} bytes")
            writer.write(struct.pack(">HHHB", tid, pid, len(response) + 1, uid) + response)
            await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError):
        pass
    except Exception:  # noqa: BLE001, S110 — protocol loop ends on any error
        pass
    finally:
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# SMB2 Emulator (negotiate + NTLMSSP credential capture)
# ---------------------------------------------------------------------------

SMB2_MORE_PROCESSING = 0xC0000016
SMB2_LOGON_FAILURE = 0xC000006D
SMB2_NOT_SUPPORTED = 0xC00000BB


def _smb2_header(command: int, message_id: int, *, status: int = 0,
                 session_id: int = 0, credit: int = 1, flags: int = 1) -> bytes:
    return struct.pack(
        "<4sHHIHHIIQIIQ", b"\xfeSMB", 64, credit, status, command, credit,
        flags, 0, message_id, 0, 0, session_id,
    ) + b"\x00" * 16


def _smb2_send(writer: asyncio.StreamWriter, status: int, command: int,
               message_id: int, body: bytes, *, session_id: int = 0) -> None:
    payload = _smb2_header(command, message_id, status=status,
                           session_id=session_id) + body
    writer.write(b"\x00" + len(payload).to_bytes(3, "big") + payload)


def _smb2_negotiate_response(message_id: int) -> bytes:
    filetime = int((time.time() + 11644473600) * 10_000_000)
    body = struct.pack(
        "<HHHH16sIIIIQQHHI", 65, 1, 0x0210, 0, secrets.token_bytes(16), 0,
        1 << 20, 1 << 20, 1 << 20, filetime, filetime, 72, 0, 0,
    )
    return _smb2_header(0, message_id) + body


def _ntlm_challenge(target_name: str = "") -> bytes:
    name_b = (target_name or "").encode("utf-16le")[:64]
    if not name_b:
        return (
            b"NTLMSSP\x00" + struct.pack("<I", 2)
            + struct.pack("<HHI", 0, 0, 0x30)
            + struct.pack("<I", 0x00008201)
            + secrets.token_bytes(8) + b"\x00" * 8
            + struct.pack("<HHI", 0, 0, 0x30)
        )
    target_info = struct.pack("<HH", 2, len(name_b)) + name_b + struct.pack("<HH", 0, 0)
    info_offset = 48 + len(name_b)
    return (
        b"NTLMSSP\x00" + struct.pack("<I", 2)
        + struct.pack("<HHI", len(name_b), len(name_b), 48)
        + struct.pack("<I", 0x00008201)
        + secrets.token_bytes(8) + b"\x00" * 8
        + struct.pack("<HHI", len(target_info), len(target_info), info_offset)
        + name_b + target_info
    )


def _ntlm_field(blob: bytes, offset: int) -> bytes:
    try:
        length, _max, data_off = struct.unpack_from("<HHI", blob, offset)
        return blob[data_off:data_off + length]
    except struct.error:
        return b""


def _parse_ntlm_type3(blob: bytes) -> dict:
    if len(blob) < 52 or blob[:8] != b"NTLMSSP\x00":
        return {}
    try:
        if struct.unpack_from("<I", blob, 8)[0] != 3:
            return {}
    except struct.error:
        return {}
    return {
        "domain": _ntlm_field(blob, 28).decode("utf-16le", errors="ignore"),
        "username": _ntlm_field(blob, 36).decode("utf-16le", errors="ignore"),
        "workstation": _ntlm_field(blob, 44).decode("utf-16le", errors="ignore"),
        "nt_response": _ntlm_field(blob, 20).hex(),
    }


async def _handle_smb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      service_key: str, port: int):
    addr = writer.get_extra_info("peername")
    session = _honeypot_session(service_key, addr)
    ps = _ps_open(service_key, addr, port)
    try:
        _log_event(service_key, port, addr, "smb_connect", {"protocol": "smb"},
                   session_id=session)
        while True:
            nb = await asyncio.wait_for(reader.readexactly(4), timeout=60)
            length = int.from_bytes(nb[1:4], "big")
            if length < 4 or length > 65535:
                break
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=15)
            if payload[:4] == b"\xffSMB":
                _log_event(service_key, port, addr, "smb1_negotiate", {
                    "note": "legacy SMB1 client", "length": length,
                }, session_id=session)
                break
            if payload[:4] != b"\xfeSMB" or len(payload) < 64:
                break
            command = struct.unpack_from("<H", payload, 12)[0]
            message_id = struct.unpack_from("<Q", payload, 24)[0]
            session_id = struct.unpack_from("<Q", payload, 40)[0]
            if command == 0:  # NEGOTIATE
                _ps_log(ps, client_line="SMB2 NEGOTIATE",
                        server_line="SMB2 NEGOTIATE response (SMB 3.1.1)")
                writer.write(b"\x00" + (64 + 64).to_bytes(3, "big")
                             + _smb2_negotiate_response(message_id))
                await writer.drain()
            elif command == 1:  # SESSION_SETUP
                if len(payload) < 88:
                    break
                _size, _flags, _mode, _caps, _chan, sec_off, sec_len, _prev = struct.unpack_from(
                    "<HBBIIHHQ", payload, 64
                )
                blob = payload[sec_off:sec_off + sec_len]
                if blob[:8] == b"NTLMSSP\x00" and len(blob) >= 12:
                    ntlm_type = struct.unpack_from("<I", blob, 8)[0]
                    if ntlm_type == 1:
                        _ps_log(ps, client_line="SMB2 SESSION_SETUP (NTLMSSP Type 1)",
                                server_line="SMB2 SESSION_SETUP (NTLMSSP Challenge)")
                        smb_target_name = ""
                        if is_ai_disguise_enabled(service_key):
                            ai_name = await ai_disguise_generate(
                                service_key, port, addr, session,
                                protocol="SMB2 / NTLM authentication",
                                method="SESSION_SETUP",
                                path="/",
                                instruction=(
                                    "生成一个真实的企业 Windows 域或文件服务器名称（如 CORP、FS01），"
                                    "只输出名称本身，不要解释，不要 markdown 代码块。"
                                ),
                                content_type_hint="text/plain; charset=utf-8",
                                risk_score=65,
                                signals=["smb_login"],
                            )
                            if ai_name is not None and ai_name.ok and ai_name.body.strip():
                                candidate = _plain_text_body(ai_name.body, max_chars=64).splitlines()[0].strip()
                                candidate = re.sub(r"[^A-Za-z0-9._-]", "", candidate)[:30]
                                smb_target_name = candidate
                        challenge = _ntlm_challenge(smb_target_name)
                        body = struct.pack("<HHHH", 9, 0, 72, len(challenge)) + challenge
                        _smb2_send(writer, SMB2_MORE_PROCESSING, 1, message_id,
                                   body, session_id=session_id or 0x1234)
                        await writer.drain()
                        continue
                    elif ntlm_type == 3:
                        parsed = _parse_ntlm_type3(blob)
                        password = f"NTLMv2:{parsed.get('nt_response', '')[:64]}"
                        _ps_log(ps, client_line="SMB2 SESSION_SETUP (NTLMSSP Type 3)")
                        _log_event(service_key, port, addr, "smb_login", {
                            "username": parsed.get("username", ""),
                            "domain": parsed.get("domain", ""),
                            "workstation": parsed.get("workstation", ""),
                            "ntlm_type": 3,
                            "nt_response_len": len(parsed.get("nt_response", "") or ""),
                        }, session_id=session,
                           credential={
                               "username": parsed.get("username", ""),
                               "password": password,
                           } if parsed.get("username") else None)
                        _ps_log(ps, auth={
                            "username": parsed.get("username", ""),
                            "accepted": False,
                        }, server_line="STATUS_LOGON_FAILURE (0xC000006D)")
                        _smb2_send(writer, SMB2_LOGON_FAILURE, 1, message_id, b"",
                                   session_id=session_id or 0x1234)
                        await writer.drain()
                        break
                break
            elif command == 2:  # LOGOFF
                _ps_log(ps, client_line="SMB2 LOGOFF")
                _smb2_send(writer, 0, 2, message_id, struct.pack("<HH", 4, 0),
                           session_id=session_id)
                await writer.drain()
                break
            else:
                _ps_log(ps, client_line=f"SMB2 command={command}",
                        server_line="STATUS_NOT_SUPPORTED (0xC00000BB)")
                _smb2_send(writer, SMB2_NOT_SUPPORTED, command, message_id, b"",
                           session_id=session_id)
                await writer.drain()
    except (asyncio.IncompleteReadError, TimeoutError):
        pass
    except Exception as exc:  # noqa: BLE001 — protocol loop ends on any error
        logger.debug("smb handler ended: %r", exc)
    finally:
        writer.close()
        _ps_close(ps)


# ---------------------------------------------------------------------------
# Handler registry
# ---------------------------------------------------------------------------

_HANDLERS: dict[str, Callable] = {
    "ssh": _handle_ssh,
    "telnet": _handle_telnet,
    "mysql": _handle_mysql,
    "redis": _handle_redis,
    "ftp": _handle_ftp,
    "elasticsearch": _handle_elasticsearch,
    "nginx-admin": _handle_nginx_admin,
    "smb": _handle_smb,
    "modbus": _handle_modbus,
}


def supported_services() -> list[str]:
    return list(_HANDLERS.keys())
