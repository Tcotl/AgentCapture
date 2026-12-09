"""Lateral-movement signals for a single-host honeypot deployment.

Port scanning is not lateral movement. On one VPS every honeypot service
lives on the same host, so "same source touched two ports" is routine internet
noise, and dictionary passwords shared by scanners are noise too. The checks
below only count an attempt once the attacker holds an interactive foothold
and acts on an internal destination:

* ``lateral_probe`` — an interactive command (fake shell, RCE shell, DB query)
  invokes a pivot tool against a loopback platform service, a private /
  container address, a cloud metadata endpoint, or an internal hostname.
* ``lateral_multi_service`` — the same source runs commands on two or more
  protocol services inside a short window (interactive service hopping).
* ``lateral_credential_reuse`` — a credential is reused from a source that
  already holds an interactive session. The strong honeypot-watermark path in
  :mod:`app.services.events` stays independent of this check.

All three write ordinary ``events`` rows so they show up in the existing
attack feed, attacker profiles and alert pipeline. Per-key cooldowns keep a
chatty session from flooding the table.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import threading
import time
from datetime import UTC, datetime, timedelta

# Internal destinations a pivot can target. The ranges used to be only
# RFC1918; loopback platform services, container/CGNAT ranges and cloud
# metadata endpoints are exactly what an attacker on the same box reaches
# first, so they are extracted too and classified separately.
_PRIVATE_V4 = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|7\d|8\d|9\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"
)
_INTERNAL_HOST = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:internal|intranet|corp|lan|local|svc|cluster\.local)\b",
    re.IGNORECASE,
)
_LOOPBACK_V6 = re.compile(r"(?<![0-9a-fA-F:])::1(?![0-9a-fA-F:])")
_LOOPBACK_HOST = re.compile(r"\b(?:localhost(?:\.localdomain)?|ip6-localhost)\b", re.IGNORECASE)
_ULA_V6 = re.compile(r"(?<![0-9a-fA-F:])(f[cd][0-9a-fA-F]{2}:[0-9a-fA-F:]{2,})")
_KNOWN_HOSTS = (
    "bastion.internal", "db-staging", "edge-01", "wiki", "vault.internal",
    "git.northwind.internal", "jumpbox", "dc01", "fileserver", "instance-data",
    "metadata.tencentyun.com",
)
_METADATA_HOSTS = {
    "169.254.169.254",      # AWS / Azure / GCP IMDSv1
    "169.254.170.2",        # AWS ECS task metadata
    "100.100.100.200",      # Alibaba Cloud metadata
    "169.254.0.23",         # Tencent Cloud metadata
    "fd00:ec2::254",        # AWS IMDSv2 IPv6
    "metadata.google.internal",
    "metadata.goog",
    "metadata.tencentyun.com",
    "instance-data",
}
_LOOPBACK_HOSTS = {"localhost", "localhost.localdomain", "ip6-localhost", "::1"}

# Tools whose invocation from an interactive shell is a pivot attempt, not
# general command execution. A file listing or log grep that merely mentions
# an internal IP is therefore not flagged.
_PIVOT_TOOLS = frozenset({
    "ssh", "scp", "sftp", "rsync", "telnet", "nc", "ncat", "netcat", "socat",
    "sshpass", "chisel", "ligolo", "ligolo-ng", "proxychains", "proxychains4",
    "sshuttle", "rdesktop", "xfreerdp", "psexec", "wmiexec", "smbexec",
    "atexec", "crackmapexec", "netexec", "nxc",
    "mysql", "mariadb", "mysqldump", "psql", "redis-cli", "mongo", "mongosh",
    "sqlcmd", "smbclient", "rpcclient", "enum4linux", "ftp", "lftp",
    "curl", "wget", "http", "httpie", "xh",
    "nmap", "masscan", "zmap", "hping3", "ping", "fping", "arp-scan",
    "fscan", "gobuster", "ffuf", "nikto",
    "docker", "kubectl", "crictl", "ctr", "nerdctl", "etcdctl", "consul",
    "aws", "gcloud", "az", "aliyun", "tccli", "doctl", "openstack",
    "ibmcloud", "dig", "host", "nslookup",
})
_TOOL_SUFFIXES = (".py", ".exe", ".sh", ".pl")
_PIPELINE_SPLIT = re.compile(r"(?:\|\||&&|\n|;)")
_BASH_TCP = re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE)
# Protocol verbs that make the server itself connect to an attacker-chosen
# destination. Still lateral intent, even without a shell binary in the line.
_PROTOCOL_PIVOT_VERBS = {
    "redis": frozenset({"slaveof", "replicaof", "migrate"}),
    "ftp": frozenset({"port", "eprt"}),
}

_TARGET_RISK = {
    "metadata": 90,
    "loopback": 84,
    "private": 76,
    "internal_host": 72,
}
_TARGET_SIGNAL = {
    "metadata": "cloud_metadata_probe",
    "loopback": "loopback_service_probe",
    "private": "private_network_probe",
    "internal_host": "internal_host_probe",
}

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


def _ip_kind(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return "external"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local or addr.is_private:
        return "private"
    return "external"


def _known_host_hits(text: str) -> set[str]:
    """Match bare known hostnames without treating URL paths as hosts.

    ``curl https://example.com/wiki`` must not become a "wiki" internal
    target, while ``ssh wiki`` and ``http://wiki`` still do.
    """
    found: set[str] = set()
    lowered = text.lower()
    for host in _KNOWN_HOSTS:
        for match in re.finditer(rf"\b{re.escape(host)}\b", lowered):
            start, end = match.start(), match.end()
            if lowered[end:end + 1] == ".":      # subdomain of a public name
                continue
            if (start and lowered[start - 1] in "/."
                    and not lowered[:start].endswith("//")):
                continue                        # URL path, not host
            found.add(host)
            break
    return found


def extract_targets(text: str) -> list[str]:
    """Return internal destinations named anywhere in ``text``."""
    text = text or ""
    found: set[str] = set()
    for match in _PRIVATE_V4.finditer(text):
        target = match.group(0).lower()
        if _ip_kind(target) != "external":
            found.add(target)
    for match in _INTERNAL_HOST.finditer(text):
        found.add(match.group(0).lower())
    for match in _LOOPBACK_V6.finditer(text):
        found.add(match.group(0))
    for match in _LOOPBACK_HOST.finditer(text):
        found.add(match.group(0).lower())
    for match in _ULA_V6.finditer(text):
        target = match.group(0).lower()
        if _ip_kind(target) == "private":
            found.add(target)
    found.update(_known_host_hits(text))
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


def classify_target(target: str) -> str:
    """Classify an extracted target: metadata / loopback / private / internal_host."""
    value = (target or "").strip().lower().strip("[]").rstrip(".")
    if value in _METADATA_HOSTS:
        return "metadata"
    if value in _LOOPBACK_HOSTS:
        return "loopback"
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if value in _KNOWN_HOSTS or _INTERNAL_HOST.fullmatch(value):
            return "internal_host"
        return "external"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local or addr.is_private:
        return "private"
    return "external"


def _tool_from_word(word: str) -> str:
    word = word.strip("'\"`$()[]{};,")
    if not word:
        return ""
    scheme = re.match(r"(?:ssh|scp|sftp|telnet|redis|mysql|ftp)://", word, re.IGNORECASE)
    if scheme:
        return scheme.group(0).split("://", 1)[0].lower()
    base = os.path.basename(word.rstrip(":"))
    lowered = base.lower()
    for suffix in _TOOL_SUFFIXES:
        if lowered.endswith(suffix):
            lowered = lowered[: -len(suffix)]
            break
    if lowered.startswith("impacket-"):
        return "impacket"
    return lowered if lowered in _PIVOT_TOOLS else ""


def _pipeline_tools(pipeline: str, service: str = "") -> set[str]:
    tools: set[str] = set()
    try:
        tokens = shlex.split(pipeline, posix=True)
    except ValueError:
        tokens = re.findall(r"[^\s]+", pipeline)
    for token in tokens:
        for word in token.split():
            tool = _tool_from_word(word)
            if tool:
                tools.add(tool)
    service_key = (service or "").split(":", 1)[0].lower()
    verbs = _PROTOCOL_PIVOT_VERBS.get(service_key, frozenset())
    first = (pipeline.strip().split() or [""])[0].lower()
    if first in verbs:
        tools.add(first)
    if _BASH_TCP.search(pipeline):
        tools.add("bash-tcp")
    return tools


def pivot_evidence(command: str, service: str = "") -> dict[str, list[str]]:
    """Map each internal target to the pivot tools used against it.

    Commands are split on shell sequencing (``;``, ``&&``, ``||``, newline),
    not on ordinary pipes: ``echo 10.0.0.5 | xargs ssh`` is one intent. A
    metadata endpoint is flagged even when reached with a scripting language
    (``python -c "requests.get('http://169.254.169.254')"``), because that
    reference has no benign use inside a honeypot shell.
    """
    text = command or ""
    evidence: dict[str, set[str]] = {}
    for pipeline in _PIPELINE_SPLIT.split(text):
        if not pipeline.strip():
            continue
        tools = _pipeline_tools(pipeline, service)
        for target in extract_targets(pipeline):
            kind = classify_target(target)
            if kind == "external":
                continue
            if tools or kind == "metadata":
                evidence.setdefault(target, set()).update(tools)
    for target in extract_targets(text):
        if classify_target(target) == "metadata":
            evidence.setdefault(target, set())
    return {target: sorted(tools) for target, tools in sorted(evidence.items())}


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
    """Record pivot attempts from one interactive command. Returns targets."""
    evidence = pivot_evidence(command, service)
    for target, tools in evidence.items():
        kind = classify_target(target)
        if kind == "external":
            continue
        # Keyed by actor and destination: reconnecting shell sessions from the
        # same source must not duplicate the same attempt every few seconds.
        if not _first_time("probe", source_ip or session_id or "", target):
            continue
        signals = ["lateral_probe", "internal_target", _TARGET_SIGNAL[kind]]
        if tools:
            signals.append("pivot_tool")
        try:
            _event(
                event_type="lateral_probe", source_ip=source_ip,
                session_id=session_id, service=service, risk=_TARGET_RISK[kind],
                signals=signals,
                payload={
                    "target": target,
                    "target_kind": kind,
                    "pivot_tools": tools,
                    "command": (command or "")[:300],
                },
            )
        except Exception:  # noqa: BLE001, S110 — a capture failure must not kill the shell
            pass
    # Any interactive command can complete the second leg of service hopping.
    # The database row for this command is written after run() returns, so the
    # current command is passed in as interactive evidence explicitly. Once
    # this session has been evaluated the only change that matters is a new
    # service, which its own open (or first command) will evaluate, so the
    # per-command DB scan is limited to once per session per cooldown.
    try:
        if _first_time("multi_cmd", session_id or "", service or ""):
            check_multi_service(source_ip, session_id, service, current_interactive=True)
    except Exception:  # noqa: BLE001, S110 — correlation must not break the shell
        pass
    return sorted(evidence)


def _recent_sessions(db, source_ip: str, *, minutes: int, limit: int = 2000):
    from sqlalchemy import select

    from app.models.honeypot_session import HoneypotSession

    rows = db.scalars(
        select(HoneypotSession)
        .where(HoneypotSession.source_ip == source_ip)
        .order_by(HoneypotSession.started_at.desc())
        .limit(limit)
    ).all()
    cutoff = datetime.now(UTC) - timedelta(minutes=minutes)
    return [row for row in rows if row.service and _as_utc(row.started_at) >= cutoff]


def check_multi_service(source_ip: str, session_id: str, service: str,
                        *, current_interactive: bool = False) -> bool:
    """Emit one event when one source runs commands on two or more services.

    A source that merely connects to several ports (or lets scanners send a
    protocol banner) has ``command_count == 0`` everywhere and is ignored: on
    a single-VPS deployment that is port scanning, not lateral movement.
    """
    if not source_ip or source_ip in ("unknown", "127.0.0.1", "::1"):
        return False
    try:
        from app.core.db import SessionLocal

        current_service = (service or "").split(":", 1)[0]
        with SessionLocal() as db:
            rows = _recent_sessions(db, source_ip, minutes=30)
        # A service counts only once the client did something on it: commands
        # or a credential exchange. A bare TCP connection to a second honeypot
        # port is a port sweep on this single-VPS deployment.
        active = {
            row.service for row in rows
            if (row.command_count or 0) > 0 or (row.auth_attempts or 0) > 0
        }
        interactive = {row.service for row in rows if (row.command_count or 0) > 0}
        if current_interactive and current_service:
            active.add(current_service)
            interactive.add(current_service)
        services = sorted(active)
        if len(services) < 2 or not interactive:
            return False
        if not _first_time("multi", source_ip, ",".join(services), ",".join(sorted(interactive))):
            return False
        _event(
            event_type="lateral_multi_service", source_ip=source_ip,
            session_id=session_id, service=current_service, risk=72,
            signals=["lateral_movement", "multi_service_source", "interactive_foothold"],
            payload={
                "services": services,
                "interactive_services": sorted(interactive),
                "window_minutes": 30,
            },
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


def _has_interactive_session(db, source_ip: str) -> bool:
    from sqlalchemy import select

    from app.models.honeypot_session import HoneypotSession

    cutoff = datetime.now(UTC) - timedelta(hours=24)
    rows = db.scalars(
        select(HoneypotSession)
        .where(
            HoneypotSession.source_ip == source_ip,
            HoneypotSession.command_count > 0,
        )
        .order_by(HoneypotSession.started_at.desc())
        .limit(20)
    ).all()
    return any(_as_utc(row.started_at) >= cutoff for row in rows)


def check_credential_reuse(
    db, *, source_ip: str, service: str, username: str, password: str,
    session_id: str, current_id: int | None = None,
) -> bool:
    """Emit a reuse event when an interactive actor reuses a credential.

    Matching across different sources turned common internet dictionary pairs
    (root/123456, anonymous, HTTP request lines) into a flood that buried the
    real pivot signal. Matching from a source that only performed unauthenticated
    port scans is credential spraying, not lateral movement either. The actor
    must already hold an interactive session; the honeypot-watermark path in
    events.py remains the independent high-confidence signal.
    """
    if not _looks_like_credential(username, password):
        return False
    try:
        if not _has_interactive_session(db, source_ip):
            return False
        from sqlalchemy import select

        from app.models.credential import CredentialObservation

        current_service = (service or "").split(":", 1)[0]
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
                signals=[
                    "lateral_movement", "credential_reuse", "interactive_foothold",
                    "leaked_credential_used",
                ],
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
