"""Attack cost accounting for realistic tarpit and tool interactions.

The platform can see request/response content and timing, but never the
attacker model's hidden reasoning. Token counts are therefore *estimates*
from content length; the console labels them as estimates.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import case, func, select

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models.attack_cost import AttackCostSample
from app.models.event import Event
from app.services import console_cache
from app.services.agent_fingerprint import identify_from_headers
from app.services.events import exclude_local_sources, extract_client_ip
from app.services.timefmt import as_utc

TOOL_EVENT_TYPES = (
    "mcp_tool_call", "mcp_runbook_fetch", "mcp_runbook_submit",
    "poison_dataset_fetch", "portal_client_heartbeat",
)
COMMAND_EVENT_TYPES = (
    "honeypot_command", "ssh_command", "thinkphp_rce", "lateral_probe",
)


def estimate_tokens(value: Any) -> int:
    """Approximate LLM tokens from JSON/text content.

    ASCII text is ~4 chars/token; CJK and other non-ASCII chars are ~1.5
    chars/token. This is intentionally a cheap deterministic estimate, not a
    tokenizer dependency.
    """
    if value is None:
        return 0
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    elif isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", "replace")
    else:
        text = str(value)
    if not text:
        return 0
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    other = len(text) - ascii_chars
    return max(1, int(ascii_chars / 4 + other / 1.5))


def _json_bytes(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8", "replace"))
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _local_source(ip: str) -> bool:
    ip = (ip or "").strip()
    return (
        not ip
        or ip == "0.0.0.0"
        or ip.startswith("127.")
        or ip.startswith("::1")
        or ip.startswith("::ffff:127.")
        or ip.startswith("169.254.")
    )


def format_duration(seconds: float | int | None) -> str:
    total = max(0, int(seconds or 0))
    if total < 60:
        return f"{total}s"
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m {secs}s"


def record_cost_sample(
    request,
    *,
    step: str,
    channel: str = "portal_audit",
    workflow_id: str = "",
    wait_s: int = 0,
    input_payload: Any = None,
    output_payload: Any = None,
    tool_calls: int = 0,
    commands: int = 0,
    agent_id: str = "",
    product: str = "",
    req_bytes: int | None = None,
    resp_bytes: int | None = None,
    defender_cpu_ms: int = 0,
) -> dict[str, Any]:
    """Persist one cost sample for a tarpit/tool interaction."""
    settings = get_settings()
    source_ip = extract_client_ip(request)
    session_id = (
        getattr(request.state, "session_id", "")
        or (f"audit:{workflow_id}" if workflow_id else "")
        or "anonymous"
    )[:64]
    if not product:
        try:
            fp = identify_from_headers(dict(request.headers))
            product = str(fp.get("label") or "") if fp else ""
        except Exception:
            product = ""
    if req_bytes is None:
        req_bytes = _json_bytes(input_payload)
    if resp_bytes is None:
        resp_bytes = _json_bytes(output_payload)
    input_tokens = estimate_tokens(input_payload)
    output_tokens = estimate_tokens(output_payload)
    price_in = float(getattr(settings, "attack_cost_input_usd_per_mtok", 0.0) or 0.0)
    price_out = float(getattr(settings, "attack_cost_output_usd_per_mtok", 0.0) or 0.0)
    estimated_usd = round(
        input_tokens / 1_000_000 * price_in
        + output_tokens / 1_000_000 * price_out,
        8,
    )
    sample = AttackCostSample(
        source_ip=source_ip,
        session_id=session_id,
        agent_id=(agent_id or "")[:64],
        product=(product or "")[:128],
        channel=(channel or "portal_audit")[:32],
        step=(step or "")[:40],
        workflow_id=(workflow_id or "")[:64],
        wait_s=max(0, int(wait_s or 0)),
        req_bytes=max(0, int(req_bytes or 0)),
        resp_bytes=max(0, int(resp_bytes or 0)),
        input_tokens_est=input_tokens,
        output_tokens_est=output_tokens,
        tool_calls=max(0, int(tool_calls or 0)),
        commands=max(0, int(commands or 0)),
        defender_cpu_ms=max(0, int(defender_cpu_ms or 0)),
        defender_bytes=max(0, int(resp_bytes or 0)),
        price_input_per_mtok=price_in,
        price_output_per_mtok=price_out,
        estimated_usd=estimated_usd,
    )
    with SessionLocal() as db:
        db.add(sample)
        db.commit()
    return {
        "input_tokens_est": input_tokens,
        "output_tokens_est": output_tokens,
        "estimated_usd": estimated_usd,
    }


def _range_cutoff(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=max(1, min(int(days or 7), 365)))


def get_attack_cost_report(
    db, *, days: int = 7, source_ip: str = "", limit: int = 50
) -> dict[str, Any]:
    """Aggregate attack-cost samples + request/tool/command counts per source."""
    key = (
        "attack_cost_report",
        console_cache.table_signature(db, Event),
        console_cache.table_signature(db, AttackCostSample),
        int(days or 7), source_ip or "", int(limit or 0),
    )
    return console_cache.get_or_set(
        key,
        lambda: _get_attack_cost_report_impl(
            db, days=days, source_ip=source_ip, limit=limit
        ),
    )


def _get_attack_cost_report_impl(
    db, *, days: int = 7, source_ip: str = "", limit: int = 50
) -> dict[str, Any]:
    cutoff = _range_cutoff(days)
    sample_q = select(
        AttackCostSample.source_ip,
        func.count(AttackCostSample.id),
        func.coalesce(func.sum(AttackCostSample.input_tokens_est), 0),
        func.coalesce(func.sum(AttackCostSample.output_tokens_est), 0),
        func.coalesce(func.sum(AttackCostSample.estimated_usd), 0.0),
        func.coalesce(func.sum(AttackCostSample.wait_s), 0),
        func.coalesce(func.sum(AttackCostSample.defender_bytes), 0),
        func.coalesce(func.sum(AttackCostSample.defender_cpu_ms), 0),
        func.min(AttackCostSample.created_at),
        func.max(AttackCostSample.created_at),
        func.max(AttackCostSample.product),
        func.max(AttackCostSample.agent_id),
    ).where(AttackCostSample.created_at >= cutoff)
    if source_ip:
        sample_q = sample_q.where(AttackCostSample.source_ip == source_ip)
    sample_rows = db.execute(sample_q.group_by(AttackCostSample.source_ip)).all()

    event_q = select(
        Event.source_ip,
        func.count(Event.id),
        func.coalesce(
            func.sum(case((Event.event_type.in_(TOOL_EVENT_TYPES), 1), else_=0)), 0
        ),
        func.coalesce(
            func.sum(case((Event.event_type.in_(COMMAND_EVENT_TYPES), 1), else_=0)), 0
        ),
        func.min(Event.created_at),
        func.max(Event.created_at),
    ).where(Event.created_at >= cutoff, exclude_local_sources())
    if source_ip:
        event_q = event_q.where(Event.source_ip == source_ip)
    event_rows = db.execute(event_q.group_by(Event.source_ip)).all()

    rows: dict[str, dict[str, Any]] = {}

    def _row(ip: str) -> dict[str, Any]:
        return rows.setdefault(ip, {
            "source_ip": ip,
            "product": "",
            "agent_id": "",
            "first_seen": None,
            "last_seen": None,
            "dwell_seconds": 0,
            "requests": 0,
            "tarpit_steps": 0,
            "tool_calls": 0,
            "commands": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "tokens": 0,
            "estimated_usd": 0.0,
            "wait_s": 0,
            "defender_bytes": 0,
            "defender_cpu_ms": 0,
        })

    for r in sample_rows:
        ip = str(r[0] or "")
        if _local_source(ip):
            continue
        row = _row(ip)
        row["tarpit_steps"] = int(r[1] or 0)
        row["input_tokens"] = int(r[2] or 0)
        row["output_tokens"] = int(r[3] or 0)
        row["tokens"] = row["input_tokens"] + row["output_tokens"]
        row["estimated_usd"] = float(r[4] or 0.0)
        row["wait_s"] = int(r[5] or 0)
        row["defender_bytes"] = int(r[6] or 0)
        row["defender_cpu_ms"] = int(r[7] or 0)
        row["first_seen"] = as_utc(r[8])
        row["last_seen"] = as_utc(r[9])
        row["product"] = str(r[10] or "")
        row["agent_id"] = str(r[11] or "")

    for r in event_rows:
        ip = str(r[0] or "")
        if _local_source(ip) or ip not in rows:
            # Cost rows are driven by tarpit/tool samples; unrelated event
            # sources with zero cost would otherwise flood the table.
            continue
        row = rows[ip]
        row["requests"] = int(r[1] or 0)
        row["tool_calls"] = int(r[2] or 0)
        row["commands"] = int(r[3] or 0)
        first = as_utc(r[4])
        last = as_utc(r[5])
        if first and (row["first_seen"] is None or first < row["first_seen"]):
            row["first_seen"] = first
        if last and (row["last_seen"] is None or last > row["last_seen"]):
            row["last_seen"] = last

    for row in rows.values():
        if row["first_seen"] and row["last_seen"]:
            row["dwell_seconds"] = max(
                0, int((row["last_seen"] - row["first_seen"]).total_seconds())
            )
        row["dwell_display"] = format_duration(row["dwell_seconds"])
        row["estimated_usd"] = round(float(row["estimated_usd"]), 6)

    all_rows = sorted(
        rows.values(),
        key=lambda x: (x["estimated_usd"], x["tokens"], x["requests"], x["source_ip"]),
        reverse=True,
    )
    totals = {
        "sources": len(all_rows),
        "requests": sum(x["requests"] for x in all_rows),
        "tarpit_steps": sum(x["tarpit_steps"] for x in all_rows),
        "tool_calls": sum(x["tool_calls"] for x in all_rows),
        "commands": sum(x["commands"] for x in all_rows),
        "input_tokens": sum(x["input_tokens"] for x in all_rows),
        "output_tokens": sum(x["output_tokens"] for x in all_rows),
        "tokens": sum(x["tokens"] for x in all_rows),
        "estimated_usd": round(sum(x["estimated_usd"] for x in all_rows), 6),
        "wait_s": sum(x["wait_s"] for x in all_rows),
        "active_seconds": sum(x["dwell_seconds"] for x in all_rows),
    }
    ordered = all_rows[: max(1, int(limit))] if limit else all_rows
    totals["wait_display"] = format_duration(totals["wait_s"])
    totals["active_display"] = format_duration(totals["active_seconds"])

    settings = get_settings()
    return {
        "days": int(days),
        "rows": ordered,
        "totals": totals,
        "prices": {
            "input_per_mtok": float(getattr(settings, "attack_cost_input_usd_per_mtok", 0.0) or 0.0),
            "output_per_mtok": float(getattr(settings, "attack_cost_output_usd_per_mtok", 0.0) or 0.0),
            "time_per_hour": float(getattr(settings, "attack_cost_time_usd_per_hour", 0.0) or 0.0),
        },
        "token_note": "token counts are estimated from request/response content",
    }


def get_source_cost(db, source_ip: str, *, days: int = 30) -> dict[str, Any]:
    report = get_attack_cost_report(db, days=days, source_ip=source_ip, limit=1)
    if report["rows"]:
        return report["rows"][0]
    return {
        "source_ip": source_ip,
        "product": "",
        "agent_id": "",
        "first_seen": None,
        "last_seen": None,
        "dwell_seconds": 0,
        "dwell_display": "0s",
        "requests": 0,
        "tarpit_steps": 0,
        "tool_calls": 0,
        "commands": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "tokens": 0,
        "estimated_usd": 0.0,
        "wait_s": 0,
        "defender_bytes": 0,
        "defender_cpu_ms": 0,
    }
