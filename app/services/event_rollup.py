"""SQLite trigger-maintained rollups for the admin console's hot aggregates.

The ``events`` table is append-heavy and grows to hundreds of thousands of
rows on a live deployment. Every attack/source/dashboard request used to
GROUP BY the full history, which made navigation take seconds (even with a
covering index) whenever a new event invalidated the cache.

This module keeps small SQLite tables in sync via AFTER INSERT/UPDATE/DELETE
triggers:

* ``event_attack_sessions`` / ``event_attack_sources`` — public-event groups
  used by the attacks and sources pages (unfiltered first page).
* ``event_rollup_stats`` — dashboard event counters.
* ``event_dash_sources`` / ``event_dash_days`` — distinct public sources and
  per-day counts for the dashboard/trends.

Insert triggers increment the summaries in O(1). Any UPDATE/DELETE marks the
meta row dirty (or changes the row count); the next read rebuilds the small
summary tables from ``events`` once, then returns to incremental maintenance.
Filtered queries still fall back to the events SQL path, and non-SQLite
databases transparently use the original query path.
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

from sqlalchemy import text
from sqlalchemy.orm import Session

EVENT_LOCAL_SQL = (
    "source_ip != '0.0.0.0' AND source_ip NOT LIKE '127.%' "
    "AND source_ip NOT LIKE '::1%' AND source_ip NOT LIKE '::ffff:127.%' "
    "AND source_ip NOT LIKE '169.254.%' AND event_type NOT LIKE 'sensor%'"
)
EVENT_PUBLIC_SQL = (
    "path NOT LIKE '/admin%' AND path NOT LIKE '/api/admin%' AND " + EVENT_LOCAL_SQL
)
NEW_LOCAL_SQL = (
    "NEW.source_ip != '0.0.0.0' AND NEW.source_ip NOT LIKE '127.%' "
    "AND NEW.source_ip NOT LIKE '::1%' AND NEW.source_ip NOT LIKE '::ffff:127.%' "
    "AND NEW.source_ip NOT LIKE '169.254.%' AND NEW.event_type NOT LIKE 'sensor%'"
)
NEW_PUBLIC_SQL = (
    "NEW.path NOT LIKE '/admin%' AND NEW.path NOT LIKE '/api/admin%' AND " + NEW_LOCAL_SQL
)

_SCHEMA_DDL = (
    """
    CREATE TABLE IF NOT EXISTS event_attack_sessions (
        source_ip TEXT NOT NULL,
        site_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        event_count INTEGER NOT NULL DEFAULT 0,
        first_seen DATETIME,
        last_seen DATETIME,
        risk_score_max INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (source_ip, site_id, session_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_attack_sources (
        source_ip TEXT NOT NULL PRIMARY KEY,
        event_count INTEGER NOT NULL DEFAULT 0,
        first_seen DATETIME,
        last_seen DATETIME
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_rollup_stats (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        total_events INTEGER NOT NULL DEFAULT 0,
        high_risk_events INTEGER NOT NULL DEFAULT 0,
        recon_events INTEGER NOT NULL DEFAULT 0,
        agent_interactions INTEGER NOT NULL DEFAULT 0,
        agent_blocks INTEGER NOT NULL DEFAULT 0,
        payload_downloads INTEGER NOT NULL DEFAULT 0,
        payload_callbacks INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_dash_sources (
        source_ip TEXT NOT NULL PRIMARY KEY
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_dash_days (
        day TEXT NOT NULL PRIMARY KEY,
        event_count INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_rollup_meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        event_count INTEGER NOT NULL DEFAULT 0,
        dirty INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_event_attack_sessions_count
        ON event_attack_sessions (event_count DESC, source_ip, site_id, session_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_event_attack_sources_last
        ON event_attack_sources (last_seen DESC, source_ip)
    """,
)

_TRIGGER_NAMES = (
    "trg_event_pub_insert",
    "trg_event_dash_insert",
    "trg_event_dirty_update",
    "trg_event_dirty_delete",
)

_TRIGGER_DDL = {
    "trg_event_pub_insert": f"""
    CREATE TRIGGER trg_event_pub_insert AFTER INSERT ON events
    WHEN ({NEW_PUBLIC_SQL})
    BEGIN
        UPDATE event_attack_sessions
        SET event_count = event_count + 1,
            first_seen = CASE
                WHEN first_seen IS NULL OR NEW.created_at < first_seen
                THEN NEW.created_at ELSE first_seen END,
            last_seen = CASE
                WHEN last_seen IS NULL OR NEW.created_at > last_seen
                THEN NEW.created_at ELSE last_seen END,
            risk_score_max = CASE
                WHEN NEW.risk_score > risk_score_max
                THEN NEW.risk_score ELSE risk_score_max END
        WHERE source_ip = NEW.source_ip
          AND site_id = NEW.site_id
          AND session_id = NEW.session_id;
        INSERT INTO event_attack_sessions
            (source_ip, site_id, session_id, event_count, first_seen, last_seen, risk_score_max)
        SELECT NEW.source_ip, NEW.site_id, NEW.session_id, 1,
               NEW.created_at, NEW.created_at, COALESCE(NEW.risk_score, 0)
        WHERE NOT EXISTS (
            SELECT 1 FROM event_attack_sessions
            WHERE source_ip = NEW.source_ip
              AND site_id = NEW.site_id
              AND session_id = NEW.session_id
        );
        UPDATE event_attack_sources
        SET event_count = event_count + 1,
            first_seen = CASE
                WHEN first_seen IS NULL OR NEW.created_at < first_seen
                THEN NEW.created_at ELSE first_seen END,
            last_seen = CASE
                WHEN last_seen IS NULL OR NEW.created_at > last_seen
                THEN NEW.created_at ELSE last_seen END
        WHERE source_ip = NEW.source_ip;
        INSERT INTO event_attack_sources
            (source_ip, event_count, first_seen, last_seen)
        SELECT NEW.source_ip, 1, NEW.created_at, NEW.created_at
        WHERE NOT EXISTS (
            SELECT 1 FROM event_attack_sources WHERE source_ip = NEW.source_ip
        );
    END
    """,
    "trg_event_dash_insert": f"""
    CREATE TRIGGER trg_event_dash_insert AFTER INSERT ON events
    BEGIN
        UPDATE event_rollup_stats
        SET total_events = total_events + 1,
            high_risk_events = high_risk_events + (
                CASE WHEN ({NEW_LOCAL_SQL}) AND NEW.risk_score >= 70 THEN 1 ELSE 0 END
            ),
            recon_events = recon_events + (
                CASE WHEN ({NEW_LOCAL_SQL}) AND NEW.event_type = 'recon_fingerprint' THEN 1 ELSE 0 END
            ),
            agent_interactions = agent_interactions + (
                CASE WHEN ({NEW_LOCAL_SQL})
                          AND NEW.event_type IN ('agent_interaction', 'agent_verification')
                     THEN 1 ELSE 0 END
            ),
            agent_blocks = agent_blocks + (
                CASE WHEN ({NEW_LOCAL_SQL}) AND NEW.decision = 'block'
                          AND NEW.signals_json LIKE '%ai/_agent/_%' ESCAPE '/'
                     THEN 1 ELSE 0 END
            ),
            payload_downloads = payload_downloads + (
                CASE WHEN ({NEW_LOCAL_SQL}) AND NEW.event_type = 'payload_download' THEN 1 ELSE 0 END
            ),
            payload_callbacks = payload_callbacks + (
                CASE WHEN ({NEW_LOCAL_SQL}) AND NEW.event_type = 'payload_callback' THEN 1 ELSE 0 END
            )
        WHERE id = 1;
        INSERT OR IGNORE INTO event_dash_sources (source_ip)
        SELECT NEW.source_ip WHERE ({NEW_LOCAL_SQL});
        UPDATE event_dash_days
        SET event_count = event_count + 1
        WHERE day = substr(NEW.created_at, 1, 10) AND ({NEW_LOCAL_SQL});
        INSERT INTO event_dash_days (day, event_count)
        SELECT substr(NEW.created_at, 1, 10), 1
        WHERE ({NEW_LOCAL_SQL})
          AND NOT EXISTS (
              SELECT 1 FROM event_dash_days WHERE day = substr(NEW.created_at, 1, 10)
          );
        UPDATE event_rollup_meta SET event_count = event_count + 1 WHERE id = 1;
    END
    """,
    "trg_event_dirty_update": """
    CREATE TRIGGER trg_event_dirty_update AFTER UPDATE ON events
    BEGIN
        UPDATE event_rollup_meta SET dirty = 1 WHERE id = 1;
    END
    """,
    "trg_event_dirty_delete": """
    CREATE TRIGGER trg_event_dirty_delete AFTER DELETE ON events
    BEGIN
        UPDATE event_rollup_meta SET dirty = 1 WHERE id = 1;
    END
    """,
}

_REBUILD_STATEMENTS = (
    "DELETE FROM event_attack_sessions",
    f"""
    INSERT INTO event_attack_sessions
        (source_ip, site_id, session_id, event_count, first_seen, last_seen, risk_score_max)
    SELECT source_ip, site_id, session_id, COUNT(*), MIN(created_at), MAX(created_at),
           COALESCE(MAX(risk_score), 0)
    FROM events
    WHERE {EVENT_PUBLIC_SQL}
    GROUP BY source_ip, site_id, session_id
    """,
    "DELETE FROM event_attack_sources",
    f"""
    INSERT INTO event_attack_sources (source_ip, event_count, first_seen, last_seen)
    SELECT source_ip, COUNT(*), MIN(created_at), MAX(created_at)
    FROM events
    WHERE {EVENT_PUBLIC_SQL}
    GROUP BY source_ip
    """,
    "DELETE FROM event_rollup_stats",
    f"""
    INSERT INTO event_rollup_stats
        (id, total_events, high_risk_events, recon_events, agent_interactions,
         agent_blocks, payload_downloads, payload_callbacks)
    SELECT 1, COUNT(*),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL}) AND risk_score >= 70 THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL}) AND event_type = 'recon_fingerprint' THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL})
                              AND event_type IN ('agent_interaction', 'agent_verification')
                         THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL}) AND decision = 'block'
                              AND signals_json LIKE '%ai/_agent/_%' ESCAPE '/'
                         THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL}) AND event_type = 'payload_download' THEN 1 ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN ({EVENT_LOCAL_SQL}) AND event_type = 'payload_callback' THEN 1 ELSE 0 END), 0)
    FROM events
    """,
    "DELETE FROM event_dash_sources",
    f"""
    INSERT OR IGNORE INTO event_dash_sources (source_ip)
    SELECT DISTINCT source_ip FROM events WHERE {EVENT_LOCAL_SQL}
    """,
    "DELETE FROM event_dash_days",
    f"""
    INSERT INTO event_dash_days (day, event_count)
    SELECT substr(created_at, 1, 10), COUNT(*)
    FROM events
    WHERE {EVENT_LOCAL_SQL}
    GROUP BY substr(created_at, 1, 10)
    """,
    """
    UPDATE event_rollup_meta
    SET event_count = (SELECT COUNT(*) FROM events), dirty = 0
    WHERE id = 1
    """,
    """
    INSERT INTO event_rollup_meta (id, event_count, dirty)
    SELECT 1, (SELECT COUNT(*) FROM events), 0
    WHERE NOT EXISTS (SELECT 1 FROM event_rollup_meta WHERE id = 1)
    """,
)


def _parse_dt(value):
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return value
    return value


def _dialect_name(db: Session) -> str:
    try:
        bind = db.get_bind()
        return bind.dialect.name if bind is not None else ""
    except Exception:  # noqa: BLE001
        return ""


def _rebuild_with_conn(conn) -> None:
    for statement in _REBUILD_STATEMENTS:
        conn.execute(text(statement))


def rebuild(db: Session) -> bool:
    """Drop dirty summary tables and repopulate them from events."""
    if _dialect_name(db) != "sqlite":
        return False
    _rebuild_with_conn(db)
    # A GET request has no pending writes; make the rebuilt summary durable
    # for the next request. If a caller does have uncommitted changes, keep
    # the rebuild in the same transaction so we never commit their work.
    if not (db.new or db.dirty or db.deleted):
        db.commit()
    return True


def ensure_ready(db: Session) -> bool:
    """Return True when SQLite summary tables exist and are in sync."""
    if _dialect_name(db) != "sqlite":
        return False
    try:
        row = db.execute(
            text("SELECT event_count, dirty FROM event_rollup_meta WHERE id = 1")
        ).first()
    except Exception:  # noqa: BLE001
        return False
    if row is None:
        return False
    actual = int(db.scalar(text("SELECT COUNT(*) FROM events")) or 0)
    if int(row[0] or 0) == actual and not int(row[1] or 0):
        return True
    return rebuild(db)


def init_schema(engine) -> None:
    """Create summary tables/triggers and populate them once on first deploy."""
    if engine.dialect.name != "sqlite":
        return
    with engine.begin() as conn:
        for ddl in _SCHEMA_DDL:
            conn.execute(text(ddl))
        for name in _TRIGGER_NAMES:
            conn.execute(text(f"DROP TRIGGER IF EXISTS {name}"))
            conn.execute(text(_TRIGGER_DDL[name]))
        row = conn.execute(
            text("SELECT event_count, dirty FROM event_rollup_meta WHERE id = 1")
        ).first()
        actual = int(conn.execute(text("SELECT COUNT(*) FROM events")).scalar() or 0)
        if row is None or int(row[0] or 0) != actual or int(row[1] or 0):
            _rebuild_with_conn(conn)


def attack_totals(db: Session) -> dict:
    row = db.execute(
        text(
            "SELECT COUNT(*), COUNT(DISTINCT source_ip), "
            "COALESCE(SUM(event_count), 0), COALESCE(MAX(risk_score_max), 0) "
            "FROM event_attack_sessions"
        )
    ).one()
    return {
        "sessions": int(row[0] or 0),
        "sources": int(row[1] or 0),
        "hits": int(row[2] or 0),
        "peak": int(row[3] or 0),
    }


def top_attack_sessions(db: Session, limit: int, offset: int) -> list[SimpleNamespace]:
    rows = db.execute(
        text(
            "SELECT source_ip, site_id, session_id, event_count, first_seen, "
            "last_seen, risk_score_max FROM event_attack_sessions "
            "ORDER BY event_count DESC, source_ip ASC, site_id ASC, session_id ASC "
            "LIMIT :limit OFFSET :offset"
        ),
        {"limit": int(limit), "offset": int(offset or 0)},
    ).mappings().all()
    return [
        SimpleNamespace(
            source_ip=r["source_ip"],
            site_id=r["site_id"],
            session_id=r["session_id"],
            event_count=r["event_count"],
            first_seen=_parse_dt(r["first_seen"]),
            last_seen=_parse_dt(r["last_seen"]),
            risk_score_max=r["risk_score_max"],
        )
        for r in rows
    ]


def attack_source_total(db: Session) -> int:
    return int(db.scalar(text("SELECT COUNT(*) FROM event_attack_sources")) or 0)


def top_attack_sources(db: Session, limit: int, offset: int) -> list[SimpleNamespace]:
    rows = db.execute(
        text(
            "SELECT source_ip, event_count, first_seen, last_seen "
            "FROM event_attack_sources "
            "ORDER BY last_seen DESC, source_ip ASC "
            "LIMIT :limit OFFSET :offset"
        ),
        {"limit": int(limit), "offset": int(offset or 0)},
    ).mappings().all()
    return [
        SimpleNamespace(
            source_ip=r["source_ip"],
            event_count=r["event_count"],
            first_seen=_parse_dt(r["first_seen"]),
            last_seen=_parse_dt(r["last_seen"]),
        )
        for r in rows
    ]


def dashboard_event_counts(db: Session) -> dict:
    row = db.execute(
        text(
            "SELECT total_events, high_risk_events, recon_events, agent_interactions, "
            "agent_blocks, payload_downloads, payload_callbacks "
            "FROM event_rollup_stats WHERE id = 1"
        )
    ).mappings().one()
    unique_ips = int(db.scalar(text("SELECT COUNT(*) FROM event_dash_sources")) or 0)
    return {
        "total_events": int(row["total_events"] or 0),
        "high_risk_events": int(row["high_risk_events"] or 0),
        "unique_ips": unique_ips,
        "recon_events": int(row["recon_events"] or 0),
        "agent_interactions": int(row["agent_interactions"] or 0),
        "agent_blocks": int(row["agent_blocks"] or 0),
        "payload_downloads": int(row["payload_downloads"] or 0),
        "payload_callbacks": int(row["payload_callbacks"] or 0),
    }


def daily_counts(db: Session, start_day: str, end_day: str | None = None) -> dict[str, int]:
    stmt = "SELECT day, event_count FROM event_dash_days WHERE day >= :start"
    params = {"start": start_day}
    if end_day is not None:
        stmt += " AND day < :end"
        params["end"] = end_day
    rows = db.execute(text(stmt), params).all()
    return {str(day): int(count or 0) for day, count in rows}
