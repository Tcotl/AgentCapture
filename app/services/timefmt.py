"""Display-time formatting helpers.

Events are stored timezone-aware in UTC. Operators expect wall-clock times
in the server's local timezone (deployments set TZ accordingly, e.g.
Asia/Shanghai on the CN test host), so every rendered timestamp goes
through `fmt_dt` — registered as the Jinja `dt` filter — instead of
calling `.strftime` on the raw UTC value.
"""
import os
from datetime import UTC, datetime, timezone
from zoneinfo import ZoneInfo

DEFAULT_FORMAT = "%Y-%m-%d %H:%M:%S"


def _local_tz():
    name = (os.environ.get("TZ") or "").strip().lstrip(":")
    if name:
        try:
            return ZoneInfo(name)
        except Exception:
            pass
    try:
        local = datetime.now().astimezone().tzinfo
        if local is not None:
            return local
    except Exception:
        pass
    return timezone.utc


def as_utc(value: datetime | None) -> datetime | None:
    """Normalize a datetime for arithmetic: naive values from legacy DB rows
    are treated as UTC, aware values pass through, None stays None."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)


def local_to_utc(value: datetime) -> datetime:
    """Interpret a naive wall-clock value in the server's local timezone.

    This is the timezone ``fmt_dt`` displays in, so a date the operator picks
    from the UI means the same calendar day here as the one they see. The
    offset is the one in effect now; in zones with DST a boundary that falls
    in the other season can be off by the DST step.
    """
    if value.tzinfo is not None:
        return value.astimezone(UTC)
    return value.replace(tzinfo=_local_tz()).astimezone(UTC)


def fmt_dt(value, fmt: str = DEFAULT_FORMAT, none_text: str = "—") -> str:
    """Render a datetime (or ISO string) in the server-local timezone."""
    if value is None or value == "":
        return none_text
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            return value
    if not isinstance(value, datetime):
        return str(value)
    if value.tzinfo is None:
        # Naive values in the database are UTC by convention.
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone().strftime(fmt)


def register(template_env) -> None:
    """Attach the `dt` filter to a Jinja2 environment."""
    template_env.filters["dt"] = fmt_dt
