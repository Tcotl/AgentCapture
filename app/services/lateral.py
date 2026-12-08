"""Lateral-movement signals from the protocol honeypots.

Three cheap, high-signal checks:

* ``lateral_probe`` — a session command/argument names a private-range IP or
  a known internal hostname. The attacker is trying to pivot; the target and
  the originating session are recorded.
* ``lateral_multi_service`` — one source address appears on two or more
  different honeypot services inside a short window (port sweep -> protocol
  hopping is the usual lateral reconnaissance shape).
* ``lateral_credential_reuse`` — the same username/password pair is observed
  on a different service (or from a different source), which is the
  credential-reuse leg of a pivot.

All three write ordinary ``events`` rows so they show up in the existing
attack feed, attacker profiles and alert pipeline. Per-key cooldowns keep a
chatty session from flooding the table.
"""
from __future__ import annotations

import re
import threading
import time
from datetime import UTC, datetime, timedelta

_PRIVATE_V4 = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)
_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:internal|intranet|corp|lan|local)\b",
    re.IGNORECASE,
)
_KNOWN_HOSTS = (
    "bastion.internal", "db-staging", "edge-01", "wiki", "vault.internal",
    "git.northwind.internal", "jumpbox", "dc01", "fileserver",
)

_COOLDOWN = 300.0
_LOCK = threading.Lock()
_SEEN: dict[tuple[str, ...], float] = {}


def _first_time(*key: str) -> bool:
    now = time.monotonic()
    with _LOCK:
        if len(_SEEN) > 20000:
            for old in [k for k, at in _SEEN.items() if now - at > _COOLDOWN]:
                _SEEN.pop(old, None)
        last = _SEEN.get(tuple(key))
        if last is not None and now - last < _COOLDOWN:
            return False
        _SEEN[tuple(key)] = now
        return True


def extract_targets(text: str) -> list[str]:
    text = text or ""
    found = {m.group(0).lower() for m in _PRIVATE_V4.finditer(text)}
    found.update(m.group(0).lower() for m in _INTERNAL_HOST.finditer(text))
    for host in _KNOWN_HOSTS:
        if host in text.lower():
            found.add(host)
    # the platform's own callback host is not a pivot target
    try:
        from app.core.config import get_settings
        own = get_settings()
        for item in (own.payload_callback_host, f"{own.host}:{own.port}"):
            if item:
                found.discard(item.lower())
    except Exception:  # noqa: BLE001, S110 — classification must never break a command
        pass
    return sorted(found)


def _event(*, event_type: str, source_ip: str, session_id: str, service: str,
           risk: int, signals: list[str], payload: dict) -> None:
    from app.core.db import SessionLocal
    from app.services.events import create_event

    with SessionLocal() as db:
        create_event(
            db,
            site_id="honeypot",
            session_id=(session_id or "lateral")[:64],
            source_ip=source_ip or "unknown",
            method="TCP",
            path=f"/{service or 'protocol'}/lateral",
            status_code=0,
            event_type=event_type,
            user_agent="",
            headers_json={},
            payload_json={"service": service, **payload},
            signals_json=signals,
            risk_score=risk,
            decision="observe",
        )


def scan_command(session_id: str, source_ip: str, service: str, command: str) -> list[str]:
    """Record internal targets named by one attacker command. Returns them."""
    targets = extract_targets(command)
    for target in targets:
        if not _first_time("probe", session_id or "", target):
            continue
        try:
            _event(
                event_type="lateral_probe", source_ip=source_ip,
                session_id=session_id, service=service, risk=68,
                signals=["lateral_probe", "internal_target"],
                payload={"target": target, "command": (command or "")[:300]},
            )
        except Exception:  # noqa: BLE001, S110 — a capture failure must not kill the shell
            pass
    return targets


def check_multi_service(source_ip: str, session_id: str, service: str) -> bool:
    """Emit one event when a source reaches two or more honeypot services."""
    if not source_ip or source_ip in ("unknown", "127.0.0.1", "::1"):
        return False
    try:
        from sqlalchemy import select

        from app.core.db import SessionLocal
        from app.models.honeypot_session import HoneypotSession

        cutoff = datetime.now(UTC) - timedelta(minutes=30)
        with SessionLocal() as db:
            rows = db.scalars(
                select(HoneypotSession).where(HoneypotSession.source_ip == source_ip)
            ).all()
        services = sorted({
            row.service for row in rows
            if row.service and _as_utc(row.started_at) >= cutoff
        })
        if len(services) < 2:
            return False
        if not _first_time("multi", source_ip, ",".join(services)):
            return False
        _event(
            event_type="lateral_multi_service", source_ip=source_ip,
            session_id=session_id, service=service, risk=72,
            signals=["lateral_probe", "multi_service_source"],
            payload={"services": services, "window_minutes": 30},
        )
        return True
    except Exception:  # noqa: BLE001 — presence checks must not break a new session
        return False


_HTTP_REQUEST_PREFIXES = (
    "GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE ", "PATCH ",
)


def _looks_like_credential(username: str, password: str) -> bool:
    """Reject protocol noise that is not a login attempt at all.

    Scanners routinely send an HTTP request line to a Telnet/SSH port, and
    some clients emit empty or oversized fields. Those used to become
    "credentials", then matched every other scanner sharing the same junk
    value and produced thousands of credential-reuse alerts.
    """
    if not username or not password:
        return False
    if len(username) > 64 or len(password) > 256:
        return False
    if any(ch.isspace() or ch in "/\\" for ch in username):
        return False
    if username.upper().startswith(_HTTP_REQUEST_PREFIXES):
        return False
    return not any(ord(ch) < 32 for ch in username)


def check_credential_reuse(
    db, *, source_ip: str, service: str, username: str, password: str,
    session_id: str, current_id: int | None = None,
) -> bool:
    """Emit a reuse event when the same source reuses a credential elsewhere.

    Reuse is a single actor's behaviour: matching across different sources
    turned common internet dictionary pairs (root/123456, anonymous, HTTP
    request lines) into a flood that buried the real pivot signal. Only the
    same source IP, on a different service, inside the window counts.
    """
    if not _looks_like_credential(username, password):
        return False
    current_service = (service or "").split(":", 1)[0]
    try:
        from sqlalchemy import select

        from app.models.credential import CredentialObservation

        cutoff = datetime.now(UTC) - timedelta(days=7)
        rows = db.scalars(
            select(CredentialObservation)
            .where(
                CredentialObservation.source_ip == source_ip,
                CredentialObservation.username == username,
                CredentialObservation.password == password,
                CredentialObservation.created_at >= cutoff,
            )
            .order_by(CredentialObservation.created_at.desc())
            .limit(20)
        ).all()
        for row in rows:
            if current_id is not None and row.id == current_id:
                continue
            other_service = (row.service_name or "").split(":", 1)[0]
            if other_service == current_service:
                continue
            # Keyed by the actor and credential, not the session: a scanner
            # that reconnects every second must not re-trigger each time.
            if not _first_time("reuse", source_ip, username, other_service):
                continue
            _event(
                event_type="lateral_credential_reuse", source_ip=source_ip,
                session_id=session_id, service=current_service, risk=88,
                signals=["lateral_probe", "credential_reuse", "leaked_credential_used"],
                payload={
                    "username": username,
                    "from_service": other_service,
                    "to_service": current_service,
                    "from_source_ip": row.source_ip,
                    "from_session": row.session_id,
                },
            )
            return True
        return False
    except Exception:  # noqa: BLE001 — credential capture must survive this check
        return False


def _as_utc(value) -> datetime:
    from app.services.timefmt import as_utc

    try:
        return as_utc(value) if value else datetime.min.replace(tzinfo=UTC)
    except Exception:  # noqa: BLE001
        return datetime.min.replace(tzinfo=UTC)
