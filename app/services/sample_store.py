"""Quarantined malware-sample storage for the protocol honeypots.

Uploads harvested from FTP STOR/APPE (and future SMB writes) are written to
``<data>/samples/<sha256[:2]>/<sha256>.bin`` with a JSON sidecar describing
where each copy came from. Samples are never executed, imported or served
inline; the console only offers an authenticated download. Identical bytes
are deduplicated and the sidecar keeps a per-source copy count.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path

from app.core.paths import data_dir

MAX_SAMPLE_BYTES = 20 * 1024 * 1024   # one upload; larger streams are truncated + flagged
_LOCK = threading.Lock()


def sample_root() -> Path:
    return data_dir() / "samples"


def _sidecar(sha: str) -> Path:
    return sample_root() / sha[:2] / f"{sha}.json"


def save_sample(data: bytes, *, source_ip: str, service: str, filename: str = "",
                truncated: bool = False) -> dict | None:
    """Persist one upload; returns its metadata or None when there is nothing
    to store. Callers pass at most MAX_SAMPLE_BYTES."""
    if not data:
        return None
    sha = hashlib.sha256(data).hexdigest()
    folder = sample_root() / sha[:2]
    blob = folder / f"{sha}.bin"
    now = datetime.now(UTC).isoformat()
    with _LOCK:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            if not blob.exists():
                blob.write_bytes(data)
            side = _sidecar(sha)
            meta = {}
            if side.exists():
                try:
                    meta = json.loads(side.read_text())
                except (ValueError, OSError):
                    meta = {}
            meta.setdefault("sha256", sha)
            meta.setdefault("size", len(data))
            meta.setdefault("first_seen", now)
            meta["last_seen"] = now
            meta["truncated"] = bool(meta.get("truncated")) or truncated
            copies = meta.setdefault("copies", [])
            copies.append({
                "source_ip": source_ip or "unknown",
                "service": service,
                "filename": (filename or "")[:255],
                "at": now,
            })
            meta["copies"] = copies[-50:]
            meta["count"] = int(meta.get("count", 0)) + 1
            side.write_text(json.dumps(meta, ensure_ascii=False))
            return meta
        except OSError:
            return None


def list_samples(limit: int = 200) -> list[dict]:
    root = sample_root()
    if not root.is_dir():
        return []
    items: list[dict] = []
    for side in root.glob("*/*.json"):
        try:
            meta = json.loads(side.read_text())
        except (ValueError, OSError):
            continue
        meta["path"] = str(side.with_suffix(".bin"))
        items.append(meta)
    items.sort(key=lambda m: m.get("last_seen", ""), reverse=True)
    return items[:limit]


def get_sample(sha: str) -> tuple[Path, dict] | None:
    if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha.lower()):
        return None
    blob = sample_root() / sha[:2] / f"{sha}.bin"
    side = _sidecar(sha)
    if not blob.is_file() or not side.is_file():
        return None
    try:
        meta = json.loads(side.read_text())
    except (ValueError, OSError):
        meta = {"sha256": sha}
    return blob, meta


def sample_stats() -> dict:
    items = list_samples(limit=10000)
    return {
        "total": len(items),
        "bytes": sum(int(m.get("size", 0)) for m in items),
        "services": sorted({c.get("service", "") for m in items for c in m.get("copies", []) if c.get("service")}),
    }
