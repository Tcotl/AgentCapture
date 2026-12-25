"""Short-lived in-process cache for expensive admin console aggregates.

The console runs on a single process with a large SQLite event history. A
page load touches several full-history aggregates (attack sessions, sources,
dashboard counters, trends), so re-running them on every click made
navigation feel slow even after the queries were indexed.

Entries are scoped by the database identity and a cheap table signature
(row count, max id, max created_at). Any insert/delete (and most timestamp
updates) changes the signature so callers never observe stale data after a
write, while repeated navigations within a few seconds reuse the computed
result. TTL is only a cap on how long an unchanged result is kept.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

DEFAULT_TTL_SECONDS = 10.0
_MAX_ENTRIES = 512

_lock = threading.RLock()
_cache: dict[tuple, tuple[float, Any]] = {}


def db_scope(db: Session) -> str:
    """Stable, password-free identifier for the bound engine."""
    try:
        bind = db.get_bind()
        engine = getattr(bind, "engine", bind)
        url = getattr(engine, "url", None)
        if url is not None:
            return str(url.render_as_string(hide_password=True))
    except Exception:  # noqa: BLE001
        return str(id(db.get_bind()) if db is not None else 0)
    return str(id(db.get_bind()) if db is not None else 0)


def table_signature(db: Session, model) -> tuple:
    """Cheap version stamp for a table used as part of cache keys."""
    count = int(db.scalar(select(func.count()).select_from(model)) or 0)
    max_id = int(db.scalar(select(func.max(model.id))) or 0)
    max_created = None
    if hasattr(model, "created_at"):
        max_created = db.scalar(select(func.max(model.created_at)))
    dirty = 0
    if getattr(model, "__tablename__", "") == "events":
        # In-place event updates keep count/max/created_at unchanged; the
        # rollup dirty flag catches those so a cached result is not reused.
        try:
            row = db.execute(text("SELECT dirty FROM event_rollup_meta WHERE id = 1")).first()
            if row is not None:
                dirty = int(row[0] or 0)
        except SQLAlchemyError:
            dirty = 0
    return (
        db_scope(db), count, max_id, str(max_created) if max_created else "", dirty,
    )


def _runtime_scope() -> tuple:
    """Timezone + language stamp so date-filtered/translated results stay exact.

    Date filters are parsed in the server's local timezone and some cached
    payloads contain translated labels; switching TZ (tests run UTC+8 and UTC)
    or the console language must not reuse a previous entry.
    """
    try:
        lang = "zh"
        try:
            from app.services.i18n import current_lang

            lang = current_lang()
        except Exception:  # noqa: BLE001
            lang = "zh"
        try:
            offset = str(datetime.now().astimezone().utcoffset())
        except Exception:  # noqa: BLE001
            offset = ""
        return (offset, tuple(time.tzname), lang)
    except Exception:  # noqa: BLE001
        return ("", (), "zh")


def get_or_set(key: tuple, loader: Callable[[], Any], *, ttl: float = DEFAULT_TTL_SECONDS) -> Any:
    scoped_key = tuple(key) + (_runtime_scope(),)
    now = time.monotonic()
    with _lock:
        entry = _cache.get(scoped_key)
        if entry is not None and entry[0] > now:
            return entry[1]
    value = loader()
    expires = time.monotonic() + ttl
    with _lock:
        if len(_cache) >= _MAX_ENTRIES:
            now2 = time.monotonic()
            expired = [k for k, (exp, _) in _cache.items() if exp <= now2]
            for k in expired:
                _cache.pop(k, None)
            if len(_cache) >= _MAX_ENTRIES:
                _cache.clear()
        _cache[scoped_key] = (expires, value)
    return value


def invalidate_all() -> None:
    """Drop every cached aggregate (used by tests / explicit cache resets)."""
    with _lock:
        _cache.clear()
