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

from app.core import paths

LOOT_MAX_UPLOAD_BYTES = 2 * 1024 * 1024
LOOT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
LOOT_RETENTION_SECONDS = 7 * 24 * 3600


def data_dir() -> Path:
    """Directory holding the runtime files (kept as an alias of the shared helper)."""
    return paths.data_dir()


def loot_dir() -> Path:
    path = paths.loot_root()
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
    kept = []
    for item in files:
        if now - item[0] > LOOT_RETENTION_SECONDS:
            item[2].unlink(missing_ok=True)
        else:
            kept.append(item)
    total = sum(size for _, size, _ in kept)
    for _, size, entry in sorted(kept, key=lambda item: item[0]):  # oldest first
        if total <= LOOT_MAX_TOTAL_BYTES:
            break
        entry.unlink(missing_ok=True)
        total -= size


def save(data: bytes, filename: str | None) -> dict:
    """Persist one upload; returns a reference safe to echo back to the caller."""
    directory = loot_dir()
    _prune(directory)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    name = f"{stamp}-{secrets.token_hex(4)}-{_safe_name(filename)}"
    (directory / name).write_bytes(data)
    return {"ref": f"loot/{name}", "bytes": len(data)}
