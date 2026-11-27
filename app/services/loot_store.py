"""Storage for evidence posted to the honeypot's archival bait endpoint.

The endpoint is anonymous by design (it is part of the lure), so everything
that reaches the disk is capped: per-upload size, the total kept, and age.
Files live under the platform data directory next to the SQLite database —
never in a shared temp directory — and are referenced by a relative name so
the absolute server path is never handed back to the caller.
"""
from __future__ import annotations

import re
import secrets
import time
from datetime import UTC, datetime
from pathlib import Path

from app.core.config import get_settings

LOOT_MAX_UPLOAD_BYTES = 2 * 1024 * 1024
LOOT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
LOOT_RETENTION_SECONDS = 7 * 24 * 3600
_LOOT_DIR_NAME = "loot"


def data_dir() -> Path:
    """Directory holding the SQLite database (``./data`` when not derivable)."""
    url = (get_settings().database_url or "").split("?", 1)[0]
    if url.startswith("sqlite:///"):
        # sqlite:///./data/x.db -> ./data ; sqlite:////data/x.db -> /data
        raw = url[len("sqlite:///"):]
        if raw and raw != ":memory:":
            return Path(raw).parent
    return Path("./data")


def loot_dir() -> Path:
    path = data_dir() / _LOOT_DIR_NAME
    path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_name(filename: str | None) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", filename or "")[:80].strip("._")
    return cleaned or "upload.bin"


def _prune(directory: Path) -> None:
    """Drop files past the retention window, then the oldest ones until the
    total is back under the cap."""
    now = time.time()
    files = []
    for entry in directory.iterdir():
        try:
            if entry.is_file():
                stat = entry.stat()
                files.append((stat.st_mtime, stat.st_size, entry))
        except OSError:
            continue
    total = sum(size for _, size, _ in files)
    for mtime, size, entry in sorted(files, reverse=True):  # newest first
        if now - mtime > LOOT_RETENTION_SECONDS:
            entry.unlink(missing_ok=True)
        elif total > LOOT_MAX_TOTAL_BYTES:
            entry.unlink(missing_ok=True)
            total -= size


def save(data: bytes, filename: str | None) -> dict:
    """Persist one upload; returns a reference safe to echo back to the caller."""
    directory = loot_dir()
    _prune(directory)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}-{secrets.token_hex(4)}-{_safe_name(filename)}"
    (directory / name).write_bytes(data)
    return {"ref": f"{_LOOT_DIR_NAME}/{name}", "bytes": len(data)}
