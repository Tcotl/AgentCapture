"""Internal-depth detection: traffic and endpoint telemetry normalization.

Sensors (Zeek/Suricata/NetFlow/EDR-lite) POST normalized events to
``/api/internal/events``. Each event is stored as an ``Event`` row with one
of the internal event types; detection rules add signals and risk so the
same feed, profile and alert pipeline can consume it.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.models.event import Event
from app.services.events import create_event
from app.services.timefmt import as_utc

INTERNAL_EVENT_TYPES = (
    "internal_telemetry", "internal_persistence",
    "internal_lateral", "internal_covert",
)
LATERAL_PORTS = {22, 23, 135, 139, 445, 3389, 5985, 5986, 5900}
LATERAL_PROTOCOLS = {"smb", "rdp", "ssh", "winrm", "wmi", "dcom", "vnc", "telnet"}

_PERSIST_RE = re.compile(
    r"(crontab\b|systemctl\s+(?:--user\s+)?enable|schtasks\b|"
    r"reg\s+add\b.*\\run\b|launchctl\s+load|update-rc\.d\b|"
    r">>\s*\S*(?:bashrc|profile|zshrc)|authorized_keys|"
    r"useradd\b|net\s+user\b.*\/add)",
    re.IGNORECASE,
)
_COVERT_RE = re.compile(
    r"(powershell(?:\.exe)?\b.*(?:-enc|-encodedcommand)|"
    r"certutil(?:\.exe)?\b.*-decode|base64\s+-d\b|"
    r"(?:curl|wget)\b.*\|\s*(?:ba)?sh\b|/dev/tcp/|"
    r"\bnohup\b|\bsetsid\b|chmod\s+\+x\s+/tmp/|history\s+-c)",
    re.IGNORECASE,
)
_LATERAL_TOOL_RE = re.compile(
    r"\b(psexec|wmic\s+/node|winrs|smbclient|impacket-|crackmapexec|"
    r"netexec|mimikatz|procdump|wmiexec|atexec|dcomexec)\b",
    re.IGNORECASE,
)
_PERSIST_PATHS = (
    "/etc/cron", "/etc/systemd/system", "/etc/init.d",
    "/.ssh/authorized_keys", "launchagents", "startup", "run\\",
)
_INTERNAL_SUFFIXES = (".internal", ".intranet", ".corp", ".lan", ".local", ".svc")


def _settings():
    return get_settings()


def _is_internal_ip(value: str) -> bool:
    raw = (value or "").strip().strip("[]")
    if not raw:
        return False
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw.lower().endswith(_INTERNAL_SUFFIXES)
    return bool(
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr in ipaddress.ip_network("100.64.0.0/10")
    )


def _str(value: Any, limit: int = 512) -> str:
    if value is None:
        return ""
    return str(value).strip()[:limit]


def _int(value: Any) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def _safe_raw(raw: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in list(raw.items())[:32]:
        name = str(key)[:64]
        if isinstance(value, str):
            out[name] = value[:1024]
        elif isinstance(value, (int, float, bool)):
            out[name] = value
    return out


def normalize_event(raw: dict[str, Any], *, kind: str, sensor_id: str) -> dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    raw_type = _str(
        raw.get("event_type") or raw.get("type") or raw.get("raw_type") or "telemetry", 48
    ).lower()
    return {
        "sensor_id": _str(sensor_id, 64),
        "kind": _str(kind, 24),
        "raw_type": raw_type,
        "ts": _str(raw.get("ts") or raw.get("timestamp") or "", 64),
        "source_ip": _str(raw.get("source_ip") or raw.get("src_ip"), 128),
        "source_host": _str(raw.get("source_host") or raw.get("src_host") or raw.get("host"), 255),
        "dest_ip": _str(raw.get("dest_ip") or raw.get("dst_ip"), 128),
        "dest_host": _str(raw.get("dest_host") or raw.get("dst_host"), 255),
        "source_port": _int(raw.get("source_port") or raw.get("src_port")),
        "dest_port": _int(raw.get("dest_port") or raw.get("dst_port")),
        "protocol": _str(raw.get("protocol") or raw.get("proto"), 24).lower(),
        "user": _str(raw.get("user") or raw.get("username"), 128),
        "process": _str(raw.get("process") or raw.get("process_name"), 255),
        "parent_process": _str(raw.get("parent_process") or raw.get("parent"), 255),
        "command_line": _str(raw.get("command_line") or raw.get("cmdline"), 2048),
        "persistence_type": _str(raw.get("persistence_type"), 48).lower(),
        "path": _str(raw.get("path") or raw.get("file_path"), 512),
        "domain": _str(raw.get("domain") or raw.get("query") or raw.get("sni"), 255).lower(),
        "ja3": _str(raw.get("ja3"), 128),
        "ja4": _str(raw.get("ja4"), 128),
        "bytes_in": _int(raw.get("bytes_in") or raw.get("bytes")),
        "bytes_out": _int(raw.get("bytes_out")),
        "duration_ms": _int(raw.get("duration_ms")),
        "raw": _safe_raw(raw),
    }


def _classify(norm: dict[str, Any], context: dict[str, Any]) -> tuple[str, list[str], int]:
    """Return (category, signals, risk) for one normalized event."""
    raw_type = norm["raw_type"]
    cmd = norm["command_line"]
    path = norm["path"].lower()
    persistence_type = norm["persistence_type"]
    protocol = norm["protocol"]
    src_ip, dst_ip = norm["source_ip"], norm["dest_ip"]
    dest_port = norm["dest_port"]
    signals: list[str] = []
    categories: list[tuple[int, str]] = []

    # Persistence: explicit telemetry or command/file indicators.
    if persistence_type or raw_type in ("persistence", "autorun", "scheduled_task", "service"):
        signals.append("persistence_created")
        categories.append((85, "persistence"))
    if cmd and _PERSIST_RE.search(cmd):
        signals.append("persistence_command")
        categories.append((85, "persistence"))
    if path and any(marker in path for marker in _PERSIST_PATHS):
        signals.append("persistence_file")
        categories.append((80, "persistence"))

    # Lateral movement: internal admin protocol/flow or pivot tooling.
    internal_edge = (
        _is_internal_ip(src_ip) and _is_internal_ip(dst_ip)
        and src_ip and dst_ip and src_ip != dst_ip
    )
    if protocol in LATERAL_PROTOCOLS or dest_port in LATERAL_PORTS:
        if internal_edge:
            signals.append("lateral_flow")
            categories.append((70, "lateral"))
            if protocol in ("smb", "rdp", "winrm", "wmi", "dcom", "vnc"):
                signals.append("lateral_admin_protocol")
                categories.append((80, "lateral"))
    if cmd and _LATERAL_TOOL_RE.search(cmd):
        signals.append("lateral_tool")
        categories.append((80, "lateral"))
    user = norm["user"]
    if (
        user and dst_ip and _is_internal_ip(dst_ip)
        and (protocol in LATERAL_PROTOCOLS or dest_port in LATERAL_PORTS
             or raw_type in ("process", "lateral"))
    ):
        dests = context.setdefault("user_dests", {}).setdefault(user, set())
        dests.add(dst_ip)
        if len(dests) >= 2:
            signals.append("lateral_credential_reuse")
            categories.append((85, "lateral"))

    # Covert behavior: DNS tunneling, encoded execution, repeated beacon-like flows.
    domain = norm["domain"]
    if domain and (len(domain) >= 50 or max((len(p) for p in domain.split(".")), default=0) >= 30):
        signals.append("dns_tunneling_suspect")
        categories.append((75, "covert"))
    if cmd and _COVERT_RE.search(cmd):
        signals.append("covert_execution")
        categories.append((75, "covert"))
    if protocol == "tls" and dest_port and dest_port not in (443, 8443, 9443):
        signals.append("tls_nonstandard_port")
        categories.append((55, "covert"))
    if dst_ip and dest_port and (
        protocol in ("tls", "dns") or dest_port not in (80, 443, 8080, 8443)
    ):
        key = (dst_ip, dest_port)
        counts = context.setdefault("flow_counts", Counter())
        counts[key] += 1
        if counts[key] >= 5:
            signals.append("beacon_like_repetition")
            categories.append((70, "covert"))

    if not categories:
        return "telemetry", signals, 0
    risk, category = max(categories, key=lambda item: item[0])
    # Keep signals from all categories, but use the highest-severity event type.
    return category, list(dict.fromkeys(signals)), risk


def _event_type(category: str) -> str:
    return {
        "persistence": "internal_persistence",
        "lateral": "internal_lateral",
        "covert": "internal_covert",
    }.get(category, "internal_telemetry")


def ingest_events(
    db, *, sensor_id: str, kind: str, events: list[dict[str, Any]], fallback_ip: str = ""
) -> dict[str, Any]:
    settings = _settings()
    max_batch = max(1, int(settings.internal_max_batch or 200))
    if len(events) > max_batch:
        raise ValueError(f"batch exceeds {max_batch} events")
    context: dict[str, Any] = {}
    summary = {"accepted": 0, "detections": 0, "telemetry": 0, "by_type": {}}
    for raw in events:
        if not isinstance(raw, dict):
            continue
        norm = normalize_event(raw, kind=kind, sensor_id=sensor_id)
        category, signals, risk = _classify(norm, context)
        etype = _event_type(category)
        payload = {**norm, "category": category, "detections": signals}
        create_event(
            db,
            site_id=settings.site_id,
            session_id=f"internal:{sensor_id}"[:64],
            source_ip=norm["source_ip"] or fallback_ip or "unknown",
            method="EVENT",
            path=f"/internal/{norm['kind']}/{norm['raw_type']}"[:512],
            status_code=200,
            event_type=etype,
            user_agent=f"internal-sensor/{sensor_id}"[:2000],
            headers_json={"x-internal-sensor": sensor_id},
            payload_json=payload,
            signals_json=signals or [f"internal_{category}"],
            risk_score=risk,
            decision="observe",
        )
        summary["accepted"] += 1
        summary["by_type"][etype] = summary["by_type"].get(etype, 0) + 1
        if category == "telemetry":
            summary["telemetry"] += 1
        else:
            summary["detections"] += 1
    return summary


def _graph(events: list[Event]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def node(key: str, label: str, kind: str) -> str:
        if key not in nodes:
            nodes[key] = {"id": key, "label": label or key, "kind": kind}
        return key

    def edge(src: str, dst: str, label: str) -> None:
        if not src or not dst or src == dst:
            return
        key = (src, dst, label)
        if key in edges:
            edges[key]["count"] += 1
        else:
            edges[key] = {"source": src, "target": dst, "label": label, "count": 1}

    for event in events:
        p = event.payload_json or {}
        src_host = p.get("source_host") or p.get("source_ip") or ""
        dst_host = p.get("dest_host") or p.get("dest_ip") or ""
        src_id = node(f"host:{src_host}", src_host, "host") if src_host else ""
        dst_id = node(f"host:{dst_host}", dst_host, "host") if dst_host else ""
        if src_id and dst_id:
            label = p.get("protocol") or (f"port {p.get('dest_port')}" if p.get("dest_port") else "flow")
            edge(src_id, dst_id, str(label))
        if p.get("user"):
            uid = node(f"user:{p['user']}", p["user"], "user")
            if src_id:
                edge(src_id, uid, "user")
        if p.get("process"):
            pid = node(f"process:{p['process']}", p["process"], "process")
            if src_id:
                edge(src_id, pid, "spawn")
        if p.get("persistence_type") or p.get("path"):
            label = p.get("path") or p.get("persistence_type")
            xid = node(f"artifact:{label}", str(label), "artifact")
            if src_id:
                edge(src_id, xid, p.get("persistence_type") or "persistence")

    ordered_nodes = list(nodes.values())[:24]
    keep = {n["id"] for n in ordered_nodes}
    ordered_edges = [
        e for e in edges.values() if e["source"] in keep and e["target"] in keep
    ][:80]
    # Deterministic circular layout for a lightweight server-rendered SVG.
    width, height = 760, 360
    count = len(ordered_nodes)
    for idx, item in enumerate(ordered_nodes):
        if count == 1:
            x, y = width / 2, height / 2
        else:
            angle = 2 * math.pi * idx / count - math.pi / 2
            x = width / 2 + 280 * math.cos(angle)
            y = height / 2 + 130 * math.sin(angle)
        item["x"] = round(x, 1)
        item["y"] = round(y, 1)
    by_id = {n["id"]: n for n in ordered_nodes}
    for item in ordered_edges:
        src, dst = by_id.get(item["source"]), by_id.get(item["target"])
        if src and dst:
            item["x1"], item["y1"] = src["x"], src["y"]
            item["x2"], item["y2"] = dst["x"], dst["y"]
    return {"nodes": ordered_nodes, "edges": ordered_edges, "width": width, "height": height}


def internal_overview(db, *, hours: int = 24, limit: int = 500) -> dict[str, Any]:
    window = max(1, min(int(hours or 24), 24 * 30))
    cutoff = datetime.now(timezone.utc) - timedelta(hours=window)
    events = list(db.scalars(
        select(Event)
        .where(Event.event_type.in_(INTERNAL_EVENT_TYPES), Event.created_at >= cutoff)
        .order_by(Event.created_at.desc())
        .limit(limit)
    ).all())
    counts = Counter(e.event_type for e in events)
    detections = [e for e in events if e.event_type != "internal_telemetry"]
    sensors = sorted({str((e.payload_json or {}).get("sensor_id") or "") for e in events} - {""})
    hosts = sorted({
        str((e.payload_json or {}).get("source_host") or (e.payload_json or {}).get("source_ip") or "")
        for e in events
    } - {""})
    return {
        "hours": window,
        "events": events[:200],
        "detections": detections[:200],
        "graph": _graph(events[:300]),
        "stats": {
            "telemetry": counts.get("internal_telemetry", 0),
            "persistence": counts.get("internal_persistence", 0),
            "lateral": counts.get("internal_lateral", 0),
            "covert": counts.get("internal_covert", 0),
            "detections": len(detections),
            "sensors": len(sensors),
            "hosts": len(hosts),
        },
        "sensors": sensors[:50],
        "hosts": hosts[:50],
    }
