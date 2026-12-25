from collections import defaultdict
from datetime import datetime, timedelta, timezone
import platform
import socket

import psutil
from sqlalchemy import desc, func, select, text

from app.services import console_cache, event_rollup
from app.services.events import exclude_local_sources
from sqlalchemy.orm import Session, load_only

from app.core.db import APP_STARTED_AT
from app.models.credential import CredentialObservation
from app.models.decoy import DecoyDeployment, DecoyTemplate
from app.models.event import Event
from app.models.execution import ExecutionHistory
from app.models.intel import ThreatIntelEntry
from app.models.login_log import LoginLog
from app.models.node import Node
from app.models.notification import AlertChannel, AlertPolicy
from app.models.service import ServiceCatalog, ServiceTemplate
from app.models.user import User


def _system_status() -> dict:
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    uptime = datetime.now(timezone.utc) - APP_STARTED_AT
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_percent": psutil.cpu_percent(interval=0.1),
        "memory_percent": round(vm.percent, 2),
        "memory_used_mb": round(vm.used / 1024 / 1024, 2),
        "disk_percent": round(disk.percent, 2),
        "disk_used_gb": round(disk.used / 1024 / 1024 / 1024, 2),
        "uptime_seconds": int(uptime.total_seconds()),
    }


_LOCAL_SOURCE_SQL = (
    "source_ip != '0.0.0.0' AND source_ip NOT LIKE '127.%' "
    "AND source_ip NOT LIKE '::1%' AND source_ip NOT LIKE '::ffff:127.%' "
    "AND source_ip NOT LIKE '169.254.%' AND event_type NOT LIKE 'sensor%'"
)

# One sequential scan computes every event-derived dashboard counter. On the
# production 790k-row table this takes ~0.9s versus ~1.7s with the previous
# eight separate COUNT queries (and avoids the JSON `contains` scan per row
# being repeated independently).
_EVENT_SUMMARY_SQL = text(f"""
    SELECT
        COUNT(*) AS total_events,
        COALESCE(SUM(CASE WHEN risk_score >= 70 AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS high_risk_events,
        COUNT(DISTINCT CASE WHEN {_LOCAL_SOURCE_SQL} THEN source_ip END) AS unique_ips,
        COALESCE(SUM(CASE WHEN event_type = 'recon_fingerprint' AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS recon_events,
        COALESCE(SUM(CASE WHEN event_type IN ('agent_interaction', 'agent_verification') AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS agent_interactions,
        COALESCE(SUM(CASE WHEN decision = 'block' AND signals_json LIKE '%ai/_agent/_%' ESCAPE '/' AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS agent_blocks,
        COALESCE(SUM(CASE WHEN event_type = 'payload_download' AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS payload_downloads,
        COALESCE(SUM(CASE WHEN event_type = 'payload_callback' AND {_LOCAL_SOURCE_SQL} THEN 1 ELSE 0 END), 0) AS payload_callbacks
    FROM events
""")


def _event_summary_counts(db: Session) -> dict:
    if event_rollup.ensure_ready(db):
        return event_rollup.dashboard_event_counts(db)
    _no_local = exclude_local_sources()
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite":
        row = db.execute(_EVENT_SUMMARY_SQL).mappings().one()
        event_counts = {key: int(row[key] or 0) for key in (
            "total_events", "high_risk_events", "unique_ips", "recon_events",
            "agent_interactions", "agent_blocks", "payload_downloads",
            "payload_callbacks",
        )}
    else:
        event_counts = {
            "total_events": int(db.scalar(select(func.count()).select_from(Event)) or 0),
            "high_risk_events": int(
                db.scalar(
                    select(func.count()).select_from(Event).where(Event.risk_score >= 70, _no_local)
                )
                or 0
            ),
            "unique_ips": int(
                db.scalar(
                    select(func.count(func.distinct(Event.source_ip)))
                    .select_from(Event)
                    .where(_no_local)
                )
                or 0
            ),
            "recon_events": int(
                db.scalar(
                    select(func.count())
                    .select_from(Event)
                    .where(Event.event_type == "recon_fingerprint", _no_local)
                )
                or 0
            ),
            "agent_interactions": int(
                db.scalar(
                    select(func.count()).select_from(Event).where(
                        Event.event_type.in_(["agent_interaction", "agent_verification"]),
                        _no_local,
                    )
                )
                or 0
            ),
            "agent_blocks": int(
                db.scalar(
                    select(func.count()).select_from(Event).where(
                        Event.decision == "block",
                        Event.signals_json.contains("ai_agent_", autoescape=True),
                        _no_local,
                    )
                )
                or 0
            ),
            "payload_downloads": int(
                db.scalar(
                    select(func.count())
                    .select_from(Event)
                    .where(Event.event_type == "payload_download", _no_local)
                )
                or 0
            ),
            "payload_callbacks": int(
                db.scalar(
                    select(func.count())
                    .select_from(Event)
                    .where(Event.event_type == "payload_callback", _no_local)
                )
                or 0
            ),
        }
    return event_counts


def dashboard_stats(db: Session) -> dict:
    event_counts = console_cache.get_or_set(
        ("dashboard_event_counts", console_cache.table_signature(db, Event)),
        lambda: _event_summary_counts(db),
    )
    online_nodes = int(
        db.scalar(select(func.count()).select_from(Node).where(Node.status == "online")) or 0
    )
    services_count = int(db.scalar(select(func.count()).select_from(ServiceCatalog)) or 0)
    templates_count = int(db.scalar(select(func.count()).select_from(ServiceTemplate)) or 0)
    decoy_count = int(db.scalar(select(func.count()).select_from(DecoyTemplate)) or 0)
    deployments_count = int(db.scalar(select(func.count()).select_from(DecoyDeployment)) or 0)
    users_count = int(db.scalar(select(func.count()).select_from(User)) or 0)
    alert_channels = int(db.scalar(select(func.count()).select_from(AlertChannel)) or 0)
    alert_policies = int(db.scalar(select(func.count()).select_from(AlertPolicy)) or 0)
    intel_entries = int(db.scalar(select(func.count()).select_from(ThreatIntelEntry)) or 0)
    login_failures = int(
        db.scalar(
            select(func.count()).select_from(LoginLog).where(LoginLog.login_status == "failed")
        )
        or 0
    )
    credential_attempts = int(db.scalar(select(func.count()).select_from(CredentialObservation)) or 0)
    execution_count = int(db.scalar(select(func.count()).select_from(ExecutionHistory)) or 0)

    from app.services.demo_data import demo_enabled, demo_system_status

    system = demo_system_status() if demo_enabled() else _system_status()
    return {
        "system": system,
        "summary": {
            **event_counts,
            "online_nodes": online_nodes,
            "services_count": services_count,
            "templates_count": templates_count,
            "decoy_count": decoy_count,
            "deployments_count": deployments_count,
            "users_count": users_count,
            "alert_channels": alert_channels,
            "alert_policies": alert_policies,
            "intel_entries": intel_entries,
            "login_failures": login_failures,
            "credential_attempts": credential_attempts,
            "execution_count": execution_count,
        },
    }


def _day_counts(db: Session, start: datetime, end: datetime | None) -> dict[str, int]:
    """Event counts per UTC calendar day between ``start`` and ``end`` (end
    exclusive, open-ended when None), for non-local sources. Rows are stored
    as naive UTC, so the day is the first ten characters of the column."""
    if event_rollup.ensure_ready(db):
        def _day_key(value: datetime) -> str:
            if value.tzinfo is not None:
                value = value.astimezone(timezone.utc)
            return value.strftime("%Y-%m-%d")

        if end is None:
            return event_rollup.daily_counts(db, _day_key(start))
        if (end.hour, end.minute, end.second, end.microsecond) == (0, 0, 0, 0):
            return event_rollup.daily_counts(db, _day_key(start), _day_key(end))
    day = func.substr(Event.created_at, 1, 10)
    stmt = select(day, func.count()).where(Event.created_at >= start, exclude_local_sources())
    if end is not None:
        stmt = stmt.where(Event.created_at < end)
    return {str(d): int(n) for d, n in db.execute(stmt.group_by(day)).all()}


def attack_trends(db: Session, days: int = 7) -> list[dict]:
    key = ("attack_trends", console_cache.table_signature(db, Event), int(days))
    cached = console_cache.get_or_set(key, lambda: _attack_trends_impl(db, days))
    return [dict(item) for item in cached]


def _attack_trends_impl(db: Session, days: int = 7) -> list[dict]:
    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    threshold = today - timedelta(days=max(days - 1, 0))
    # grouped in SQL: loading every event of the window (JSON columns
    # included) only to count them does not scale with capture volume
    buckets = _day_counts(db, threshold, None)
    results = []
    for offset in range(days):
        day = (threshold + timedelta(days=offset)).strftime("%Y-%m-%d")
        results.append({"day": day, "count": buckets.get(day, 0)})
    return results


def attack_trends_previous(db: Session, days: int = 7) -> list[int]:
    """Event counts for the period immediately before ``attack_trends``'s window.

    Returns only the counts (aligned by offset) for the comparison line.
    """
    key = ("attack_trends_previous", console_cache.table_signature(db, Event), int(days))
    cached = console_cache.get_or_set(key, lambda: _attack_trends_previous_impl(db, days))
    return list(cached)


def _attack_trends_previous_impl(db: Session, days: int = 7) -> list[int]:
    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    end = today - timedelta(days=max(days - 1, 0))
    start = end - timedelta(days=days)
    buckets = _day_counts(db, start, end)
    return [buckets.get((start + timedelta(days=offset)).strftime("%Y-%m-%d"), 0) for offset in range(days)]


def attack_chain(db: Session) -> dict:
    key = (
        "attack_chain",
        console_cache.table_signature(db, Event),
        console_cache.table_signature(db, CredentialObservation),
    )
    cached = console_cache.get_or_set(key, lambda: _attack_chain_impl(db))
    return dict(cached)


def _attack_chain_impl(db: Session) -> dict:
    from app.services.ip_geo import is_local_source_ip

    events = [
        event
        for event in db.scalars(
            select(Event)
            .options(load_only(
                Event.source_ip, Event.event_type, Event.signals_json, Event.created_at,
            ))
            .order_by(desc(Event.created_at))
            .limit(1000)
        ).all()
        if not is_local_source_ip(event.source_ip)
    ]
    # counted in SQL rather than loading every captured credential
    keywords_len = func.coalesce(func.json_array_length(CredentialObservation.matched_keywords_json), 0)
    login_attempt, high_risk_login = db.execute(
        select(func.count(), func.count().filter(keywords_len > 0)).select_from(CredentialObservation)
    ).one()
    return {
        "scan": sum(1 for item in events if item.event_type == "scan" or "high_request_velocity" in (item.signals_json or [])),
        "attack": sum(1 for item in events if item.event_type == "http_request"),
        "login_attempt": int(login_attempt or 0),
        "high_risk_login": int(high_risk_login or 0),
        "compromise_hint": int(
            db.scalar(
                select(func.count()).select_from(DecoyDeployment).where(DecoyDeployment.status == "triggered")
            )
            or 0
        ),
    }
