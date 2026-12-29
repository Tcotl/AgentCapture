"""Native SafeLine (雷池) WAF integration for AgentCapture Community.

Community edition adapts an existing SafeLine deployment instead of inserting
an extra reverse proxy:

* pull SafeLine detection records through ``GET /api/open/records`` and turn
  them into ``waf_event`` rows;
* push login-bruteforce ``steer`` entries into SafeLine's site nginx config
  (``custom_location`` per-IP ``proxy_pass`` to the AgentCapture honeypot);
* push ``block`` entries as SafeLine custom deny rules (``POST /api/open/policy``);
* reconcile expiry/revocation so SafeLine returns to normal business traffic.

The adapter uses SafeLine's OpenAPI token (``X-SLCE-API-TOKEN``).  The token is
created/rotated in the SafeLine console; it is stored in ``SystemSetting`` and
never returned to the browser.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.edge import EdgeBlockEntry
from app.models.system_setting import SystemSetting

logger = logging.getLogger("safeline")

SAFELINE_SETTING_KEYS = (
    "waf_safeline_enabled",
    "waf_safeline_base_url",
    "waf_safeline_api_token",
    "waf_safeline_site_id",
    "waf_safeline_honeypot_upstream",
    "waf_safeline_poll_enabled",
    "waf_safeline_sync_enabled",
    "waf_safeline_poll_interval_seconds",
    "waf_safeline_verify_tls",
)
SAFELINE_CURSOR_KEY = "waf_safeline_cursor"
SAFELINE_POLICY_PREFIX = "agentcapture-block-"
STEER_BEGIN = "# agentcapture-steer-begin"
STEER_END = "# agentcapture-steer-end"
_HONEYPOT_RE = re.compile(r"^https?://[^\s;{}]+$")

_status_lock = threading.Lock()
_status: dict[str, Any] = {
    "last_poll_at": None,
    "last_poll_summary": None,
    "last_sync_at": None,
    "last_sync_summary": None,
    "last_error": "",
}
_worker_started = False


class SafeLineError(RuntimeError):
    """Raised when SafeLine's API rejects a request or is unreachable."""


def _setting_str(db: Session, key: str, default: str = "") -> str:
    row = db.get(SystemSetting, key)
    if row is None or row.value is None:
        return default
    return str(row.value).strip()


def _setting_bool(db: Session, key: str, default: bool) -> bool:
    raw = _setting_str(db, key, "")
    if not raw:
        return default
    return raw.lower() in ("1", "true", "yes", "on")


def _setting_int(db: Session, key: str, default: int, low: int, high: int) -> int:
    raw = _setting_str(db, key, "")
    try:
        value = int(float(raw)) if raw else int(default)
    except (TypeError, ValueError):
        value = int(default)
    return max(low, min(high, value))


def _write_setting(db: Session, key: str, value: str, actor: str) -> None:
    row = db.get(SystemSetting, key)
    if row is None:
        row = SystemSetting(key=key)
        db.add(row)
    row.value = value
    row.updated_by = (actor or "admin")[:64]
    row.updated_at = datetime.now(UTC)


def _default_honeypot(db: Session) -> str:
    from app.services.waf_integrations import get_waf_settings

    return str(get_waf_settings(db).get("target") or "").strip()


def get_safeline_settings(db: Session) -> dict[str, Any]:
    cfg = get_settings()
    base_url = _setting_str(db, "waf_safeline_base_url", cfg.waf_safeline_base_url or "https://127.0.0.1:9443")
    if not base_url:
        base_url = "https://127.0.0.1:9443"
    token = _setting_str(db, "waf_safeline_api_token", cfg.waf_safeline_api_token or "")
    honeypot = _setting_str(
        db,
        "waf_safeline_honeypot_upstream",
        cfg.waf_safeline_honeypot_upstream or "",
    )
    if not honeypot:
        honeypot = _default_honeypot(db)
    return {
        "enabled": _setting_bool(db, "waf_safeline_enabled", bool(cfg.waf_safeline_enabled)),
        "base_url": base_url.rstrip("/"),
        "api_token": token,
        "has_token": bool(token),
        "site_id": _setting_int(db, "waf_safeline_site_id", int(cfg.waf_safeline_site_id or 1), 1, 999999),
        "honeypot_upstream": honeypot.rstrip("/"),
        "poll_enabled": _setting_bool(
            db, "waf_safeline_poll_enabled", bool(cfg.waf_safeline_poll_enabled)
        ),
        "sync_enabled": _setting_bool(
            db, "waf_safeline_sync_enabled", bool(cfg.waf_safeline_sync_enabled)
        ),
        "poll_interval_seconds": _setting_int(
            db,
            "waf_safeline_poll_interval_seconds",
            int(cfg.waf_safeline_poll_interval_seconds or 10),
            1,
            300,
        ),
        "verify_tls": _setting_bool(
            db, "waf_safeline_verify_tls", bool(cfg.waf_safeline_verify_tls)
        ),
    }


def save_safeline_settings(db: Session, values: dict[str, Any], actor: str = "admin") -> dict[str, Any]:
    cfg = get_settings()
    base_url = str(values.get("base_url") or cfg.waf_safeline_base_url or "https://127.0.0.1:9443").strip()
    if not re.match(r"^https?://", base_url):
        raise ValueError("base_url must start with http:// or https://")
    site_id = int(values.get("site_id") or cfg.waf_safeline_site_id or 1)
    site_id = max(1, min(999999, site_id))
    interval = int(values.get("poll_interval_seconds") or cfg.waf_safeline_poll_interval_seconds or 10)
    interval = max(1, min(300, interval))
    honeypot = str(values.get("honeypot_upstream") or "").strip().rstrip("/")
    if honeypot and not _HONEYPOT_RE.match(honeypot):
        raise ValueError("honeypot_upstream must be an http(s) URL without spaces or ';'")
    stored = {
        "waf_safeline_enabled": "1" if values.get("enabled") else "0",
        "waf_safeline_base_url": base_url[:255],
        "waf_safeline_site_id": str(site_id),
        "waf_safeline_honeypot_upstream": honeypot[:255],
        "waf_safeline_poll_enabled": "1" if values.get("poll_enabled") else "0",
        "waf_safeline_sync_enabled": "1" if values.get("sync_enabled") else "0",
        "waf_safeline_poll_interval_seconds": str(interval),
        "waf_safeline_verify_tls": "1" if values.get("verify_tls") else "0",
    }
    token = values.get("api_token")
    if token is not None:
        token = str(token).strip()
        if token:
            stored["waf_safeline_api_token"] = token[:255]
    if values.get("clear_token"):
        stored["waf_safeline_api_token"] = ""
    for key, value in stored.items():
        _write_setting(db, key, value, actor)
    db.commit()
    return get_safeline_settings(db)


def get_status() -> dict[str, Any]:
    with _status_lock:
        return dict(_status)


def _update_status(**kwargs: Any) -> None:
    with _status_lock:
        _status.update(kwargs)


class SafeLineClient:
    """Small synchronous SafeLine OpenAPI client (stdlib only)."""

    def __init__(
        self,
        base_url: str,
        api_token: str,
        *,
        site_id: int = 1,
        verify_tls: bool = False,
        timeout: int = 10,
    ) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_token = (api_token or "").strip()
        self.site_id = int(site_id or 1)
        self.timeout = timeout
        self._ctx = None if verify_tls else ssl._create_unverified_context()

    def _request(self, method: str, path: str, payload: dict | None = None,
                 params: dict[str, Any] | None = None) -> Any:
        if not self.base_url:
            raise SafeLineError("SafeLine base_url is empty")
        if not self.api_token:
            raise SafeLineError("SafeLine API token is empty")
        url = self.base_url + path
        if params:
            clean = {k: v for k, v in params.items() if v not in (None, "")}
            if clean:
                url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean)
        headers = {"X-SLCE-API-TOKEN": self.api_token, "Accept": "application/json"}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=self._ctx, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:300] if exc.fp else ""
            raise SafeLineError(f"SafeLine HTTP {exc.code}: {body}") from exc
        except urllib.error.URLError as exc:
            raise SafeLineError(f"SafeLine unreachable: {exc.reason}") from exc
        except TimeoutError as exc:
            raise SafeLineError("SafeLine request timed out") from exc
        try:
            obj = json.loads(raw) if raw else {}
        except ValueError as exc:
            raise SafeLineError(f"SafeLine returned non-JSON: {raw[:200]}") from exc
        if not isinstance(obj, dict):
            raise SafeLineError("SafeLine returned an unexpected payload")
        if obj.get("err") or obj.get("msg"):
            raise SafeLineError(str(obj.get("err") or obj.get("msg")))
        return obj.get("data")

    # -- read -------------------------------------------------------------
    def get_site(self, site_id: int | None = None) -> dict[str, Any]:
        sid = int(site_id or self.site_id)
        data = self._request("GET", f"/api/open/site/{sid}")
        return data if isinstance(data, dict) else {}

    def get_site_nginx_config(self, site_id: int | None = None) -> dict[str, Any]:
        sid = int(site_id or self.site_id)
        data = self._request("GET", f"/api/open/site/{sid}/nginx_config")
        return data if isinstance(data, dict) else {}

    def fetch_records(
        self,
        *,
        page: int = 1,
        page_size: int = 100,
        start: int | None = None,
        end: int | None = None,
    ) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            "/api/open/records",
            params={"page": page, "page_size": page_size, "start": start, "end": end},
        )
        if isinstance(data, dict):
            rows = data.get("data")
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
        return []

    def list_policies(self, *, action: int = 1, page_size: int = 100) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while page <= 10:
            data = self._request(
                "GET",
                "/api/open/policy",
                params={"page": page, "page_size": page_size, "action": action},
            )
            if isinstance(data, dict):
                rows = data.get("data")
                if not isinstance(rows, list):
                    break
            elif isinstance(data, list):
                rows = data
            else:
                break
            out.extend(r for r in rows if isinstance(r, dict))
            if len(rows) < page_size:
                break
            page += 1
        return out

    # -- write ------------------------------------------------------------
    def test_connection(self) -> dict[str, Any]:
        site = self.get_site()
        return {
            "ok": True,
            "site_id": site.get("id"),
            "server_names": site.get("server_names") or [],
            "ports": site.get("ports") or [],
            "upstreams": site.get("upstreams") or [],
        }

    def set_site_custom_location(self, lines: list[str], site_id: int | None = None) -> None:
        sid = int(site_id or self.site_id)
        self._request(
            "PUT",
            f"/api/open/site/{sid}/nginx_config",
            {"custom_location": [str(x) for x in lines]},
        )

    def create_block_policy(self, ip: str, name: str | None = None) -> int:
        policy_name = (name or f"{SAFELINE_POLICY_PREFIX}{ip}")[:120]
        data = self._request(
            "POST",
            "/api/open/policy",
            {
                "name": policy_name,
                "is_enabled": True,
                "action": 1,
                "log": True,
                "auth_source_ids": [],
                "pattern": [[{"k": "src_ip", "op": "eq", "v": [ip], "sub_k": ""}]],
            },
        )
        try:
            return int(data)
        except (TypeError, ValueError):
            return 0

    def delete_policy(self, policy_id: int) -> None:
        self._request("DELETE", "/api/open/policy", {"id": int(policy_id)})


# ---------------------------------------------------------------------------
# Normalization and reconciliation
# ---------------------------------------------------------------------------

_ACTION_MAP = {0: "allow", 1: "block", 2: "inspect"}


def _record_event_id(record: dict[str, Any]) -> str:
    raw = record.get("event_id") or record.get("EventId") or ""
    if raw:
        return str(raw)
    return ":".join(
        str(record.get(k) or "")
        for k in ("src_ip", "timestamp", "created_at", "url_path", "rule_id")
    )


def safeline_record_to_event(record: dict[str, Any]) -> dict[str, Any]:
    """Convert a SafeLine ``/api/open/records`` row into a WAF event."""
    action_raw = record.get("action")
    try:
        action = _ACTION_MAP.get(int(action_raw), str(action_raw))
    except (TypeError, ValueError):
        action = str(action_raw or "block")
    attack = record.get("attack_type")
    if isinstance(attack, (int, float)):
        attack = str(int(attack))
    detect = {
        "event_id": _record_event_id(record),
        "src_ip": record.get("src_ip") or record.get("socket_ip") or "",
        "host": record.get("host") or "",
        "url_path": record.get("url_path") or record.get("path") or "/",
        "query_string": record.get("query_string") or "",
        "method": record.get("method") or "GET",
        "status_code": record.get("status_code") or 0,
        "attack_type": attack or record.get("module") or "",
        "action": action,
        "rule_id": record.get("rule_id") or record.get("short_rule_id") or "",
        "reason": record.get("reason") or "",
        "timestamp": record.get("timestamp") or record.get("created_at"),
        "is_login_failure": False,
    }
    return {"detect_log": detect}


def _load_cursor(db: Session) -> dict[str, Any]:
    raw = _setting_str(db, SAFELINE_CURSOR_KEY, "")
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except ValueError:
        return {}
    return obj if isinstance(obj, dict) else {}


def _save_cursor(db: Session, cursor: dict[str, Any]) -> None:
    _write_setting(db, SAFELINE_CURSOR_KEY, json.dumps(cursor, ensure_ascii=False), "safeline-poller")
    db.commit()


def poll_safeline_records(
    db: Session,
    client: SafeLineClient | None = None,
    *,
    dry_run: bool = False,
    lookback_seconds: int = 300,
) -> dict[str, Any]:
    """Fetch new SafeLine detect records and ingest them as WAF events."""
    cfg = get_safeline_settings(db)
    if not cfg["enabled"] or not cfg["poll_enabled"]:
        return {"ok": False, "skipped": True, "reason": "disabled"}
    if not cfg["api_token"]:
        raise SafeLineError("SafeLine API token is not configured")
    client = client or SafeLineClient(
        cfg["base_url"], cfg["api_token"], site_id=cfg["site_id"], verify_tls=cfg["verify_tls"]
    )
    cursor = _load_cursor(db)
    now = int(time.time())
    start = int(cursor.get("last_ts") or (now - max(1, lookback_seconds)))
    seen = [str(x) for x in (cursor.get("seen_ids") or [])]
    seen_set = set(seen)
    rows: list[dict[str, Any]] = []
    for page in range(1, 6):
        batch = client.fetch_records(page=page, page_size=100, start=start)
        if not batch:
            break
        rows.extend(batch)
        if len(batch) < 100:
            break
    new_rows: list[dict[str, Any]] = []
    max_ts = start
    for row in rows:
        try:
            site_uuid = str(row.get("site_uuid") or "")
        except (TypeError, ValueError):
            site_uuid = ""
        if cfg["site_id"] and site_uuid and site_uuid != str(cfg["site_id"]):
            continue
        eid = _record_event_id(row)
        try:
            ts = int(row.get("timestamp") or row.get("created_at") or 0)
        except (TypeError, ValueError):
            ts = 0
        if ts:
            max_ts = max(max_ts, ts)
        if eid in seen_set:
            continue
        seen_set.add(eid)
        new_rows.append(row)
    events = [safeline_record_to_event(r) for r in new_rows]
    ingest_summary: dict[str, Any] = {}
    if events and not dry_run:
        from app.services.waf_integrations import ingest_events

        ingest_summary = ingest_events(db, "safeline", events, dry_run=False)
    if not dry_run:
        new_seen = (seen + [_record_event_id(r) for r in new_rows])[-1000:]
        _save_cursor(db, {"last_ts": max_ts, "seen_ids": new_seen})
    summary = {
        "ok": True,
        "fetched": len(rows),
        "new": len(new_rows),
        "ingested": int(ingest_summary.get("accepted", 0)),
        "dry_run": dry_run,
        "last_ts": max_ts,
    }
    _update_status(last_poll_at=datetime.now(UTC).isoformat(), last_poll_summary=summary, last_error="")
    return summary


def _strip_managed_steer(lines: list[str]) -> list[str]:
    out: list[str] = []
    skip = False
    for line in lines:
        s = str(line).strip()
        if s == STEER_BEGIN:
            skip = True
            continue
        if s == STEER_END:
            skip = False
            continue
        if not skip:
            out.append(str(line))
    return out


def merge_steer_custom_location(
    existing: list[str] | None,
    ips: list[str],
    honeypot_upstream: str,
) -> list[str]:
    """Preserve non-managed custom_location lines and replace our steer block."""
    base = _strip_managed_steer(list(existing or []))
    if not ips:
        return base
    target = (honeypot_upstream or "").strip().rstrip("/")
    if not _HONEYPOT_RE.match(target):
        raise SafeLineError("honeypot_upstream must be an http(s) URL without spaces or ';'")
    rules: list[str] = [STEER_BEGIN]
    for raw_ip in sorted(set(ips)):
        try:
            ip = str(ipaddress.ip_address(raw_ip.strip()))
        except ValueError:
            continue
        rules.extend([
            f'if ($remote_addr = "{ip}") {{',
            f'    proxy_pass {target};',
            "}",
        ])
    if len(rules) > 1:
        rules.append(STEER_END)
        base.extend(rules)
    return base


def reconcile_safeline(db: Session, client: SafeLineClient | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Push active AgentCapture steer/block entries into SafeLine."""
    cfg = get_safeline_settings(db)
    if not cfg["enabled"] or not cfg["sync_enabled"]:
        return {"ok": False, "skipped": True, "reason": "disabled"}
    if not cfg["api_token"]:
        raise SafeLineError("SafeLine API token is not configured")
    client = client or SafeLineClient(
        cfg["base_url"], cfg["api_token"], site_id=cfg["site_id"], verify_tls=cfg["verify_tls"]
    )
    now = datetime.now(UTC)
    entries = db.scalars(
        select(EdgeBlockEntry).where(
            EdgeBlockEntry.expires_at > now,
            EdgeBlockEntry.revoked_at.is_(None),
        )
    ).all()
    steer_ips = sorted({e.ip for e in entries if e.action == "steer"})
    block_ips = sorted({e.ip for e in entries if e.action == "block"} - set(steer_ips))

    summary: dict[str, Any] = {
        "ok": True,
        "steer_ips": steer_ips,
        "block_ips": block_ips,
        "custom_location_updated": False,
        "policies_created": [],
        "policies_deleted": [],
        "dry_run": dry_run,
    }
    if steer_ips:
        current = client.get_site_nginx_config().get("custom_location")
        existing = current if isinstance(current, list) else []
        desired = merge_steer_custom_location(existing, steer_ips, cfg["honeypot_upstream"])
        if desired != existing:
            if not dry_run:
                client.set_site_custom_location(desired)
            summary["custom_location_updated"] = True
    else:
        # Clear only our managed block if it exists; leave other custom_location lines.
        current = client.get_site_nginx_config().get("custom_location")
        existing = current if isinstance(current, list) else []
        if any(str(x).strip() == STEER_BEGIN for x in existing):
            desired = _strip_managed_steer(existing)
            if not dry_run:
                client.set_site_custom_location(desired)
            summary["custom_location_updated"] = True

    policies = client.list_policies(action=1)
    managed: dict[str, dict[str, Any]] = {}
    for p in policies:
        name = str(p.get("name") or "")
        if name.startswith(SAFELINE_POLICY_PREFIX):
            managed[name[len(SAFELINE_POLICY_PREFIX):]] = p
    for ip in block_ips:
        if ip in managed:
            continue
        if dry_run:
            summary["policies_created"].append(ip)
            continue
        pid = client.create_block_policy(ip)
        summary["policies_created"].append(ip)
        for e in entries:
            if e.action == "block" and e.ip == ip and pid:
                meta = dict(e.meta_json or {})
                meta["safeline_policy_id"] = pid
                e.meta_json = meta
                db.add(e)
        db.commit()
    for ip, p in managed.items():
        if ip in block_ips:
            continue
        pid = int(p.get("id") or 0)
        if not dry_run and pid:
            client.delete_policy(pid)
        summary["policies_deleted"].append(ip)
    _update_status(last_sync_at=datetime.now(UTC).isoformat(), last_sync_summary=summary, last_error="")
    return summary


def test_connection(
    *,
    base_url: str,
    api_token: str,
    site_id: int = 1,
    verify_tls: bool = False,
) -> dict[str, Any]:
    client = SafeLineClient(base_url, api_token, site_id=site_id, verify_tls=verify_tls)
    try:
        result = client.test_connection()
        _update_status(last_error="")
        return result
    except SafeLineError as exc:
        _update_status(last_error=str(exc))
        raise


def _loop() -> None:
    from app.core.db import SessionLocal

    while True:
        interval = 10
        try:
            with SessionLocal() as db:
                cfg = get_safeline_settings(db)
                interval = cfg["poll_interval_seconds"]
                if cfg["enabled"] and cfg["api_token"]:
                    if cfg["poll_enabled"]:
                        poll_safeline_records(db)
                    if cfg["sync_enabled"]:
                        reconcile_safeline(db)
        except Exception as exc:  # noqa: BLE001 - defensive daemon must not die
            logger.warning("SafeLine integration loop failed: %s", exc)
            _update_status(last_error=str(exc))
        time.sleep(max(1, int(interval)))


def start_safeline_worker() -> None:
    global _worker_started
    if _worker_started:
        return
    _worker_started = True
    threading.Thread(target=_loop, daemon=True, name="safeline-integration").start()
