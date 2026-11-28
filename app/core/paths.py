"""Where the platform keeps the files it writes at runtime.

Everything lives under one data directory so that a Docker volume (or a
backup of that directory) captures all state: the SQLite database, uploaded
templates, cloned sites, decoy files, evidence uploads and the MSF RPC
configuration. ``UPLOAD_ROOT`` overrides the directory; by default it is the
directory holding the SQLite database.
"""
from __future__ import annotations

from pathlib import Path

from app.core.config import get_settings


def data_dir() -> Path:
    """Root directory for runtime files (see module docstring)."""
    override = (get_settings().upload_root or "").strip()
    if override:
        return Path(override).expanduser()
    url = (get_settings().database_url or "").split("?", 1)[0]
    if url.startswith("sqlite:///"):
        # sqlite:///./data/x.db -> ./data ; sqlite:////data/x.db -> /data
        raw = url[len("sqlite:///"):]
        if raw and raw != ":memory:":
            return Path(raw).parent
    return Path("./data")


def stored_path(ref: str, project_root: Path) -> Path:
    """Filesystem location of a stored artifact reference.

    References are project-relative unless the file lives outside the project
    (a data directory on another mount). Earlier releases kept uploads under
    ``<project>/data``; when the file is missing there it is looked up under
    the data directory instead, so files carried over from an old container
    need no database rewrite. The result is not yet confined — callers check
    it against their root after resolving symlinks."""
    text = (ref or "").strip()
    path = Path(text)
    if not text or path.is_absolute():
        return path
    primary = project_root / path
    if not primary.exists() and len(path.parts) > 1 and path.parts[0] == "data":
        carried = data_dir().joinpath(*path.parts[1:])
        if carried.exists():
            return carried
    return primary


def web_template_root() -> Path:
    """Uploaded single-page templates and cloned sites."""
    return data_dir() / "web_app_templates"


def cloned_template_root() -> Path:
    return web_template_root() / "cloned"


def decoy_file_root() -> Path:
    """Files uploaded for download-style decoys."""
    return data_dir() / "decoy_files"


def loot_root() -> Path:
    """Evidence posted to the honeypot's archival bait endpoint."""
    return data_dir() / "loot"


def msf_config_path() -> Path:
    """MSF RPC settings (contains the RPC password; kept mode 0600)."""
    return data_dir() / "msf" / "msf_rpc.json"
