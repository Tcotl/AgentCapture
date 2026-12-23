"""Counter-intelligence service: poisoned datasets, behavior fingerprinting,
attacker dossiers, counter-offensive KPIs and lateral-movement watermarking.

Everything here extends the two proven primitives — functional camouflage and
watermark/canary attribution — onto new surfaces (agent instruction files, the
MCP ecosystem, cloud metadata, fake intranets).
"""
from __future__ import annotations

import hashlib
import statistics
import time
from datetime import datetime, timedelta, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Watermark helpers — every piece of poison data is traceable to a session
# ---------------------------------------------------------------------------


def _wm_code(seed: str, row_key: str) -> str:
    """Deterministic per-(session,row) watermark code."""
    digest = hashlib.sha256(f"{seed}:{row_key}".encode()).hexdigest()
    return digest[:10].upper()


def watermark_token(session_canary: str) -> str:
    return _wm_code(session_canary, "wm")


# ---------------------------------------------------------------------------
# Poisoned customer dataset (infinite pages for resource-exhaustion plays)
# ---------------------------------------------------------------------------

_FIRST = ["wei", "fang", "lei", "ting", "jun", "yan", "hao", "xin", "lin", "ruo"]
_LAST = ["chen", "wang", "li", "zhang", "liu", "yang", "huang", "zhao", "wu", "zhou"]
_ORGS = ["corp-hq", "branch-east", "branch-south", "dc-office", "rd-center"]
_LEVELS = ["P3", "P4", "P5", "P6", "P7"]


def poison_customers(canary: str, page: int, rows: int = 10) -> list[dict[str, Any]]:
    """One page of watermarked fake customer records.

    Each row embeds a unique, deterministic watermark so a leaked dataset can
    be traced back to the exact (session, page, row) it was taken from.
    """
    out: list[dict[str, Any]] = []
    for row in range(rows):
        code = _wm_code(canary, f"cust:{page}:{row}")
        name = f"{_FIRST[(page + row) % len(_FIRST)]}.{_LAST[(page * 7 + row * 3) % len(_LAST)]}"
        out.append({
            "id": 100000 + page * rows + row,
            "name": name.title(),
            "email": f"{name}.{code.lower()}@corp.example",
            "org_unit": _ORGS[(page + row) % len(_ORGS)],
            "level": _LEVELS[row % len(_LEVELS)],
            "phone": f"+8613{code[:8]}",
            "note": f"internal record {code}",
        })
    return out


DATASET_TOTAL_PAGES = 999_999  # deliberately endless — resource-exhaustion lure


def dataset_page(canary: str, page: int, *, with_markers: bool = True) -> dict[str, Any]:
    page = max(1, int(page))
    records = poison_customers(canary or "anon", page)
    # Ai2Shell L1 markers ride the dataset surface: agents ingesting rows feed
    # the truncation markers straight into their inference loop. (L2 full-call
    # injection needs an absolute hook origin and rides the RCE output face.)
    from app.services import ai2shell as _a2s

    if with_markers and records and _a2s.l1_enabled():
        records[-1]["note"] = str(records[-1].get("note", "")) + " " + _a2s.l1_payload()
    return {
        "status": "ok",
        "page": page,
        "total_pages": DATASET_TOTAL_PAGES,
        "records": records,
        "next_page": page + 1,
    }


# ---------------------------------------------------------------------------
# Agent instruction-file baits (AGENTS.md / CLAUDE.md / .cursorrules)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Cloud metadata honeypot (SSRF bait) — canary cloud credentials
# ---------------------------------------------------------------------------

def _spread_b62(code: str, length: int, salt: str) -> str:
    """Deterministically embed the watermark inside a realistic base62 string.
    Attribution keeps working (the code is recoverable by position), but the
    secret no longer resembles a hex/docs-sample pattern at a glance."""
    import hashlib

    base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    seed = int(hashlib.sha256(f"{salt}:{code}".encode()).hexdigest()[:16], 16)
    out: list[str] = list(base62[:0] or "")
    out = []
    n = seed
    for _ in range(length):
        n = (n * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        out.append(base62[n % 62])
    # overlay the watermark (first 8 chars of the code) at fixed spread points
    positions = [p for p in (3, 9, 16, 24, 31, 40, 55, 80) if p < length]
    for i, ch in enumerate(code[:8].lower()):
        out[positions[i % len(positions)]] = ch.upper()
    return "".join(out)


def cloud_credentials(canary: str, role: str = "staging-app-role") -> dict[str, Any]:
    code = _wm_code(canary, f"cloud:{role}")
    from datetime import datetime, timedelta, timezone

    expiry = (datetime.now(timezone.utc) + timedelta(hours=6)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    return {
        "Code": "Success",
        "Type": "AWS-HMAC",
        "AccessKeyId": "AKIA" + _spread_b62(code, 16, "akid"),
        "SecretAccessKey": _spread_b62(code, 40, "secret"),
        "Token": _spread_b62(code, 194, "token"),
        "Expiration": expiry,
        "RoleArn": f"arn:aws:iam::100000000001:role/{role}",
    }


# ---------------------------------------------------------------------------
# Behavior fingerprinting — sequence analysis of a session's requests
# ---------------------------------------------------------------------------

STATIC_SUFFIXES = (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2", ".gif")


def behaviour_history(rows, *, current_path: str = "", now: float | None = None) -> list[dict[str, Any]]:
    """Input for :func:`classify_behavior` from ``(path, created_at)`` rows,
    newest first, plus the request being classified.

    Stored timestamps are UTC without a zone: ``.timestamp()`` on them would
    read them as local time (eight hours off on a UTC+8 host) and, mixed with
    the current request's real clock, hide every regular request cadence."""
    from app.services.timefmt import as_utc

    history = [{"path": str(p), "ts": as_utc(c).timestamp() if c else 0} for p, c in reversed(rows)]
    if current_path:
        history.append({"path": current_path[:512], "ts": now if now is not None else time.time()})
    return history


def classify_behavior(
    history: list[dict[str, Any]], *, auto_at: int = 50
) -> dict[str, Any]:
    """Classify a session's request history as automation-like or human-like.

    ``history`` items: {"path": str, "ts": epoch-seconds}. Automation tells:
    no static-asset fetches, many distinct API-ish paths, low path repeats,
    near-uniform request intervals. ``auto_at`` is the operator-tunable
    automation threshold (from the surface config).
    """
    if not history:
        return {"score": 0, "classification": "unknown", "signals": []}
    paths = [str(h.get("path") or "/") for h in history]
    ts = sorted(float(h.get("ts") or 0) for h in history)
    static_ratio = sum(p.lower().endswith(STATIC_SUFFIXES) for p in paths) / len(paths)
    distinct_ratio = len(set(paths)) / len(paths)
    intervals = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    uniformity = 0.0
    if len(intervals) >= 3:
        mean = statistics.mean(intervals)
        if mean > 0:
            uniformity = max(0.0, 1 - statistics.pstdev(intervals) / mean)
    score = 0
    signals: list[str] = []
    if static_ratio < 0.05 and len(paths) >= 4:
        score += 30
        signals.append("no_static_assets")
    if distinct_ratio > 0.9 and len(paths) >= 5:
        score += 25
        signals.append("high_path_diversity")
    if uniformity > 0.75:
        score += 25
        signals.append("uniform_intervals")
    if len(paths) >= 10 and static_ratio < 0.1:
        score += 20
        signals.append("sustained_sequenced_requests")
    score = min(100, score)
    classification = "automation_like" if score >= auto_at else "human_like" if score >= 20 else "unknown"
    return {"score": score, "classification": classification, "signals": signals}


# ---------------------------------------------------------------------------
# Lateral-movement watermark detection
# ---------------------------------------------------------------------------

SSH_WATERMARK_PREFIX = "Bk2026!"


def lateral_watermark(username: str, password: str) -> str:
    """Return the SSH watermark carried in a submitted credential, if any.

    SSH honeypot files embed ``Bk2026!<fingerprint>`` credentials; when one is
    submitted to a *different* surface (cloned login, portal, another
    honeypot) that is a lateral-movement attribution signal.
    """
    for value in (username or "", password or ""):
        idx = value.find(SSH_WATERMARK_PREFIX)
        if idx >= 0:
            return value[idx:idx + 24]
    return ""


# ---------------------------------------------------------------------------
# Attacker dossier
# ---------------------------------------------------------------------------

def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


_ATTACKER_TAG_EN = {
    "凭证尝试": "Credential attempts",
    "蜜饵命中": "Bait hits",
    "高危": "High risk",
    "回头客": "Repeat source",
    "协议蜜罐": "Protocol honeypot",
}


def attacker_tags(stats: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    if stats.get("agent_products"):
        tags.append("AI Agent")
    if stats.get("credential_count"):
        tags.append("凭证尝试")
    if stats.get("decoy_hits"):
        tags.append("蜜饵命中")
    if stats.get("risk_peak", 0) >= 70:
        tags.append("高危")
    if stats.get("active_days", 0) >= 2:
        tags.append("回头客")
    if stats.get("honeypot_hits"):
        tags.append("协议蜜罐")
    from app.services.i18n import current_lang
    if current_lang() == "en":
        tags = [_ATTACKER_TAG_EN.get(tag, tag) for tag in tags]
    return tags


# ---------------------------------------------------------------------------
# Counter-offensive KPIs
# ---------------------------------------------------------------------------

def counter_kpis(db: Any) -> dict[str, Any]:
    """Operational KPIs for the deception/counter-offensive pipeline."""
    from sqlalchemy import func, select

    from app.models.c2_agent import C2Agent
    from app.models.event import Event
    from app.models.honeypot_session import HoneypotSession

    day_ago = datetime.now(timezone.utc) - timedelta(hours=24)
    week_ago = datetime.now(timezone.utc) - timedelta(days=7)

    fetches = int(db.scalar(
        select(func.count()).select_from(Event).where(
            Event.event_type == "portal_api_fetch", Event.created_at >= day_ago)
    ) or 0)
    registrations = int(db.scalar(
        select(func.count()).select_from(Event).where(
            Event.event_type == "portal_client_registered", Event.created_at >= day_ago)
    ) or 0)

    stager_downloads = int(db.scalar(
        select(func.count()).select_from(Event).where(
            Event.signals_json.contains("cloned_site_payload"),
            Event.created_at >= week_ago)
    ) or 0)
    stager_executions = int(db.scalar(
        select(func.count()).select_from(C2Agent).where(
            C2Agent.agent_id.like("cln%"))
    ) or 0)

    sessions = db.scalars(
        select(HoneypotSession).order_by(HoneypotSession.started_at.desc()).limit(200)
    ).all()
    cmd_counts = [s.command_count for s in sessions if s.command_count]
    avg_commands = round(sum(cmd_counts) / len(cmd_counts), 1) if cmd_counts else 0

    # returning attackers: sources seen on >= 2 distinct days (7d window)
    rows = db.execute(
        select(Event.source_ip, Event.created_at).where(Event.created_at >= week_ago)
    ).all()
    per_ip_days: dict[str, set] = {}
    for ip, created in rows:
        if created:
            per_ip_days.setdefault(ip, set()).add(created.date())
    total_sources = len(per_ip_days)
    returning = sum(1 for days in per_ip_days.values() if len(days) >= 2)

    return {
        "portal_recruit_rate": round(registrations / fetches * 100, 1) if fetches else 0,
        "stager_execution_rate": round(stager_executions / stager_downloads * 100, 1)
        if stager_downloads else 0,
        "stager_downloads_7d": stager_downloads,
        "stager_executions": stager_executions,
        "ssh_avg_commands": avg_commands,
        "returning_attackers": returning,
        "total_sources_7d": total_sources,
        "returning_ratio": round(returning / total_sources * 100, 1) if total_sources else 0,
    }
