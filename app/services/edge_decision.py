"""Edge Decision API service: gateway-facing allow/challenge/block/steer.

A gateway/WAF/ADC/Node Agent submits request metadata; the platform applies
the same whitelist, isolation, blocklist and risk engine used by Guard and
returns a short-TTL decision plus any steer target.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from starlette.datastructures import Headers

from app.core.config import get_settings
from app.models.edge import EdgeBlockEntry
from app.services.agent_fingerprint import identify_from_headers
from app.services.events import (
    count_recent_decisions,
    count_recent_events_by_ip,
    create_event,
    filtered_headers,
)
from app.services.intel import is_ip_whitelisted
from app.services.isolation import get_active_isolation
from app.services.risk_engine import classify_http_request
from app.services.timefmt import as_utc

BLOCK_ACTIONS = ("block", "steer")


def _settings():
    return get_settings()


def normalize_ip(value: str) -> str:
    raw = (value or "").strip()
    if raw.startswith("[") and "]" in raw:
        raw = raw[1:raw.index("]")]
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise ValueError("invalid source IP") from exc


def _split_target(path: str, query: str = "") -> tuple[str, str]:
    raw = (path or "/").strip() or "/"
    if raw.startswith(("http://", "https://")):
        parts = urlsplit(raw)
        return parts.path or "/", parts.query
    if "?" in raw:
        base, embedded = raw.split("?", 1)
        return base or "/", query or embedded
    return raw, query


def _adapter(payload: dict[str, Any]):
    headers = {}
    for key, value in (payload.get("headers") or {}).items():
        if not isinstance(key, str) or not isinstance(value, (str, int, float)):
            continue
        headers[key[:80]] = str(value)[:2048]
    ua = str(payload.get("ua") or "").strip()
    if ua and not any(k.lower() == "user-agent" for k in headers):
        headers["user-agent"] = ua[:2000]
    path, query = _split_target(str(payload.get("path") or "/"), str(payload.get("query") or ""))
    method = str(payload.get("method") or "GET").upper()[:16]
    return SimpleNamespace(
        url=SimpleNamespace(path=path, query=query),
        method=method,
        headers=Headers(headers),
    )


def _block_active(db, ip: str) -> EdgeBlockEntry | None:
    now = datetime.now(timezone.utc)
    stmt = (
        select(EdgeBlockEntry)
        .where(
            EdgeBlockEntry.ip == ip,
            EdgeBlockEntry.expires_at > now,
            EdgeBlockEntry.revoked_at.is_(None),
        )
        .order_by(EdgeBlockEntry.created_at.desc())
    )
    return db.scalar(stmt)


def add_block(
    db,
    *,
    ip: str,
    action: str = "block",
    reason: str = "",
    rule_id: str = "",
    ttl_s: int | None = None,
    created_by: str = "edge",
    meta: dict | None = None,
) -> EdgeBlockEntry:
    ip = normalize_ip(ip)
    action = action if action in BLOCK_ACTIONS else "block"
    ttl = max(1, int(ttl_s if ttl_s is not None else (_settings().edge_block_ttl_seconds or 300)))
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ttl)
    existing = db.scalar(
        select(EdgeBlockEntry)
        .where(
            EdgeBlockEntry.ip == ip,
            EdgeBlockEntry.action == action,
            EdgeBlockEntry.expires_at > now,
            EdgeBlockEntry.revoked_at.is_(None),
        )
        .order_by(EdgeBlockEntry.created_at.desc())
    )
    if existing:
        existing.expires_at = expires
        existing.ttl_s = ttl
        existing.reason = (reason or existing.reason)[:255]
        existing.rule_id = (rule_id or existing.rule_id)[:120]
        existing.meta_json = meta or existing.meta_json or {}
        db.add(existing)
        db.commit()
        db.refresh(existing)
        return existing
    entry = EdgeBlockEntry(
        ip=ip,
        action=action,
        reason=(reason or "")[:255],
        rule_id=(rule_id or "")[:120],
        ttl_s=ttl,
        created_at=now,
        expires_at=expires,
        created_by=(created_by or "edge")[:64],
        meta_json=meta or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def revoke_blocks(db, ip: str) -> int:
    ip = normalize_ip(ip)
    now = datetime.now(timezone.utc)
    rows = db.scalars(
        select(EdgeBlockEntry).where(
            EdgeBlockEntry.ip == ip,
            EdgeBlockEntry.revoked_at.is_(None),
            EdgeBlockEntry.expires_at > now,
        )
    ).all()
    for row in rows:
        row.revoked_at = now
        db.add(row)
    db.commit()
    return len(rows)


def serialize_block(entry: EdgeBlockEntry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "ip": entry.ip,
        "action": entry.action,
        "reason": entry.reason,
        "rule_id": entry.rule_id,
        "ttl_s": entry.ttl_s,
        "created_at": as_utc(entry.created_at).isoformat().replace("+00:00", "Z")
        if entry.created_at else None,
        "expires_at": as_utc(entry.expires_at).isoformat().replace("+00:00", "Z")
        if entry.expires_at else None,
        "created_by": entry.created_by,
    }


def active_blocklist(db, *, since: datetime | None = None) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    stmt = (
        select(EdgeBlockEntry)
        .where(
            EdgeBlockEntry.expires_at > now,
            EdgeBlockEntry.revoked_at.is_(None),
        )
        .order_by(EdgeBlockEntry.created_at.asc())
    )
    if since is not None:
        stmt = stmt.where(EdgeBlockEntry.created_at >= since)
    return [serialize_block(row) for row in db.scalars(stmt).all()]


def decide(db, payload: dict[str, Any]) -> dict[str, Any]:
    """Score one gateway request and return an enforceable decision."""
    settings = _settings()
    ip = normalize_ip(str(payload.get("src_ip") or ""))
    host = str(payload.get("host") or "")[:255]
    adapter = _adapter(payload)
    path = adapter.url.path
    method = adapter.method
    ua = adapter.headers.get("user-agent") or ""
    fingerprint = identify_from_headers(dict(adapter.headers.items()))
    product = str(fingerprint.get("label") or "") if fingerprint else ""

    whitelisted = is_ip_whitelisted(db, ip)
    block = None if whitelisted else _block_active(db, ip)
    isolation = None if whitelisted else get_active_isolation(db, source_ip=ip, session_id="")
    signals: list[str] = []
    rule_id = "edge:default"
    score = 0
    risk_decision = "allow"

    if whitelisted:
        signals = ["whitelisted_source"]
        rule_id = "edge:whitelist"
        decision = "allow"
        confidence = 1.0
    elif block is not None:
        decision = block.action if block.action in BLOCK_ACTIONS else "block"
        risk_decision = "block"
        score = 100
        signals = ["edge_blocklist", f"edge_blocklist:{decision}"]
        rule_id = block.rule_id or "edge:blocklist"
        confidence = 1.0
    elif isolation is not None:
        decision = "steer" if settings.edge_steer_enabled else "block"
        risk_decision = "block"
        score = 100
        signals = [f"isolation_active:{isolation.reason}"]
        rule_id = "edge:isolation"
        confidence = 1.0
    else:
        recent_ip = count_recent_events_by_ip(db, ip)
        challenges = count_recent_decisions(
            db, session_id="", source_ip=ip, decision="challenge"
        )
        result = classify_http_request(
            adapter,
            recent_event_count=recent_ip,
            recent_ip_event_count=recent_ip,
            canary_echo=bool(payload.get("canary_echo")),
            recent_challenge_count=challenges,
        )
        score = int(result.score)
        risk_decision = result.decision
        signals = list(result.signals)
        if fingerprint:
            signals.append(f"agent_product:{fingerprint['key']}")
        rule_id = f"edge:{signals[0]}" if signals else f"edge:score:{score}"
        if risk_decision == "block":
            decision = "block"
        elif risk_decision == "isolate":
            decision = "steer" if settings.edge_steer_enabled else "block"
        elif risk_decision == "challenge":
            decision = "challenge"
        else:
            decision = "allow"
        confidence = round(min(1.0, max(0.0, score / 100)), 2)

    steer = None
    if decision == "steer":
        steer_pool = settings.edge_steer_pool or "tarpit"
        steer_target = settings.edge_steer_target or ""
        # A WAF/Edge block entry can carry its own honeypot target (for
        # example a login-bruteforce steer created by /api/waf/events).
        if block is not None and isinstance(block.meta_json, dict):
            steer_pool = str(block.meta_json.get("pool") or steer_pool)
            steer_target = str(block.meta_json.get("target") or steer_target)
        steer = {
            "pool": (steer_pool or "tarpit")[:64],
            "target": (steer_target or "")[:255],
        }
    block_ttl = int(settings.edge_block_ttl_seconds or 300) if decision in ("block", "steer") else 0
    if (
        decision in ("block", "steer")
        and settings.edge_auto_block_enabled
        and not whitelisted
        and block is None
    ):
        add_block(
            db,
            ip=ip,
            action=decision,
            reason=",".join(signals[:6])[:255],
            rule_id=rule_id,
            ttl_s=block_ttl,
            created_by="edge-auto",
            meta={"host": host, "path": path[:512]},
        )

    status_code = {"allow": 200, "challenge": 202, "block": 403, "steer": 302}.get(decision, 200)
    cache_ttl = block_ttl or int(settings.edge_cache_ttl_seconds or 60)
    event_payload = {
        "risk_decision": risk_decision,
        "confidence": confidence,
        "rule_id": rule_id,
        "steer": steer,
        "block_ttl_s": block_ttl,
        "tls": payload.get("tls") or {},
        "flow": payload.get("flow") or {},
        "agent_fingerprint": fingerprint,
    }
    event = create_event(
        db,
        site_id=(host or settings.site_id)[:64],
        session_id=f"edge:{ip}"[:64],
        source_ip=ip,
        method=method,
        path=path[:512],
        status_code=status_code,
        event_type="edge_decision",
        user_agent=ua[:2000],
        headers_json=filtered_headers(adapter),
        payload_json=event_payload,
        signals_json=signals,
        risk_score=score,
        decision=decision,
    )
    return {
        "decision": decision,
        "risk_decision": risk_decision,
        "score": score,
        "confidence": confidence,
        "signals": signals,
        "rule_id": rule_id,
        "ttl_s": cache_ttl,
        "block_ttl_s": block_ttl,
        "steer": steer,
        "agent_product": product,
        "event_id": getattr(event, "id", None),
    }
