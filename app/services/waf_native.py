"""Native API integrations for SamWaf, BT-WAF, uuWAF, Sangfor AD and Sangfor AF.

Each adapter talks to the device's own management API:

* SamWaf: OpenAPI Key (``X-API-Key``) -> attack logs, site host list,
  IP blacklist add/list/delete. SamWaf has no per-IP upstream rewrite API,
  so ``steer`` entries are enforced as IP blocks; transparent steering still
  requires the optional Edge Router.
* BT-WAF (堡塔云 WAF): signed API (``waf_request_time`` /
  ``waf_request_token``) -> attack report logs, IP blacklist, and custom
  redirect rules used for native steering.
* uuWAF (南墙): ``Api-Token`` -> attack logs and a managed Lua rule named
  ``agentcapture-native`` that blocks or redirects listed IPs.
* Sangfor AD (深信服 AD 应用交付): REST API ``/api/ad/v3`` (session cookie
  from ``POST /login`` or ``x-token-sangforad``) -> block ACLs
  ``agentcapture-block-<IP>`` and per-source-IP DNAT rules
  ``agentcapture-steer-<IP>`` pointing at the honeypot upstream. Logs are
  forwarded through Syslog; the adapter does not poll attack logs.
* Sangfor AF (深信服下一代防火墙): REST API
  ``/api/v1/namespaces/{namespace}`` (``POST /login`` -> token cookie) ->
  IP blacklist entries with description prefix ``agentcapture:``. AF has no
  per-source-IP transparent steering API, so ``steer`` entries fall back to
  blocks. Logs are forwarded through Syslog.

Settings are stored in ``SystemSetting``; tokens and passwords are never
returned to the browser. The worker stays dormant until an adapter is enabled
with credentials.
"""
from __future__ import annotations

import hashlib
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

logger = logging.getLogger("waf_native")

NATIVE_KEYS = ("samwaf", "btwaf", "uuwaf", "sangfor_ad", "sangfor_af")
_HONEYPOT_RE = re.compile(r"^https?://[^\s;{}'\"]+$")
_NATIVE_RULE_NAME = "agentcapture-native"
_STEER_RULE_PREFIX = "agentcapture-steer-"
_AD_BLOCK_PREFIX = "agentcapture-block-"
_AD_STEER_PREFIX = "agentcapture-steer-"
_BLOCK_NOTE_PREFIX = "agentcapture:"
_UUWAF_RULE_DESC = "AgentCapture native block/steer"
_AF_BLACKLIST_PAGE_SIZE = 200
_AF_MAX_BLACKLIST_PAGES = 200

NATIVE_ADAPTERS: dict[str, dict[str, Any]] = {
    "samwaf": {
        "key": "samwaf",
        "name": "SamWaf 原生对接",
        "name_en": "Native SamWaf integration",
        "base_url_placeholder": "http://127.0.0.1:26666",
        "site_label": "站点 Host Code 或域名",
        "site_label_en": "Site host code or domain",
        "token_label": "OpenAPI Key（X-API-Key）",
        "token_label_en": "OpenAPI Key (X-API-Key)",
        "token_placeholder": "在 SamWaf 开放平台生成 API Key",
        "token_placeholder_en": "Generate an API key in SamWaf Open Platform",
        "note": "通过 SamWaf OpenAPI 拉取攻击日志并同步 IP 黑名单；SamWaf 无按 IP 上游重写接口，steer 条目会降级为封禁（透明牵引请配合 Edge Router）。",
        "note_en": "Polls attack logs and reconciles the IP blacklist through SamWaf OpenAPI; SamWaf has no per-IP upstream rewrite API, so steer entries fall back to blocks (use the Edge Router for transparent steering).",
    },
    "btwaf": {
        "key": "btwaf",
        "name": "堡塔云 WAF（BT-WAF）原生对接",
        "name_en": "Native BT-WAF integration",
        "base_url_placeholder": "https://127.0.0.1:8379",
        "site_label": "站点域名（server_name）",
        "site_label_en": "Site domain (server_name)",
        "token_label": "API 密钥（API SK）",
        "token_label_en": "API key (API SK)",
        "token_placeholder": "在 BT-WAF API 设置中获取接口密钥",
        "token_placeholder_en": "Get the API key from BT-WAF API settings",
        "note": "通过签名 API 拉取拦截日志、同步 IP 黑名单，并用自定义重定向规则实现按 IP 的 302 牵引；需要在 BT-WAF API 白名单中加入 AgentCapture 出口 IP。",
        "note_en": "Polls attack logs, reconciles the IP blacklist and uses per-IP custom redirect rules for 302 steering; add the AgentCapture egress IP to the BT-WAF API allowlist.",
    },
    "uuwaf": {
        "key": "uuwaf",
        "name": "南墙 uuWAF 原生对接",
        "name_en": "Native uuWAF integration",
        "base_url_placeholder": "https://127.0.0.1:4443",
        "site_label": "站点域名（可选，用于日志过滤）",
        "site_label_en": "Site domain (optional, for log filtering)",
        "token_label": "Api-Token",
        "token_label_en": "Api-Token",
        "token_placeholder": "在南墙系统设置中获取 Api-Token",
        "token_placeholder_en": "Get the Api-Token from uuWAF system settings",
        "note": "通过 REST API 拉取攻击日志并维护托管 Lua 规则 agentcapture-native：命中封禁 IP 返回 403，命中牵引 IP 返回 302 跳转蜜罐。",
        "note_en": "Polls attack logs and maintains the managed agentcapture-native Lua rule: blocked IPs get 403 and steered IPs are redirected (302) to the honeypot.",
    },
    "sangfor_ad": {
        "key": "sangfor_ad",
        "name": "深信服 AD 应用交付（负载均衡）",
        "name_en": "Sangfor AD (Application Delivery)",
        "base_url_placeholder": "https://127.0.0.1",
        "site_label": "入接口链路（可选，逗号分隔；默认 ALL）",
        "site_label_en": "Inbound links (optional, comma-separated; default ALL)",
        "token_label": "API Token（x-token-sangforad，可选）",
        "token_label_en": "API token (x-token-sangforad, optional)",
        "token_placeholder": "可选：AD 会话令牌；留空则用管理账号/密码登录",
        "token_placeholder_en": "Optional AD session token; leave blank to log in with username/password",
        "username_label": "管理账号",
        "username_label_en": "Admin username",
        "password_label": "管理密码",
        "password_label_en": "Admin password",
        "supports_password": True,
        "default_poll_enabled": False,
        "note": "通过 AD REST API（/api/ad/v3）登录后维护封禁 ACL（agentcapture-block-*）与按源 IP 的 DNAT 牵引规则（agentcapture-steer-* → 蜜罐上游）；日志通过 Syslog 转发（适配器不轮询攻击日志）。",
        "note_en": "Logs in through the AD REST API (/api/ad/v3) and maintains block ACLs (agentcapture-block-*) plus per-source-IP DNAT steering rules (agentcapture-steer-* -> honeypot upstream); logs are forwarded via Syslog (no attack-log polling).",
    },
    "sangfor_af": {
        "key": "sangfor_af",
        "name": "深信服 AF 下一代防火墙",
        "name_en": "Sangfor AF Next-Generation Firewall",
        "base_url_placeholder": "https://127.0.0.1",
        "site_label": "命名空间（默认 public）",
        "site_label_en": "Namespace (default public)",
        "token_label": "会话 Token（可选）",
        "token_label_en": "Session token (optional)",
        "token_placeholder": "可选：AF 会话 Token；留空则用管理账号/密码登录",
        "token_placeholder_en": "Optional AF session token; leave blank to log in with username/password",
        "username_label": "管理账号",
        "username_label_en": "Admin username",
        "password_label": "管理密码",
        "password_label_en": "Admin password",
        "supports_password": True,
        "default_poll_enabled": False,
        "note": "通过 AF REST API（/api/v1/namespaces/{namespace}）登录后维护黑白名单（描述前缀 agentcapture:），把 block/steer 条目统一封禁；AF 无按源 IP 透明牵引接口，steer 降级为封禁；日志通过 Syslog 转发（适配器不轮询攻击日志）。",
        "note_en": "Logs in through the AF REST API (/api/v1/namespaces/{namespace}) and maintains blacklist entries (description prefix agentcapture:) blocking both block and steer entries; AF has no per-source-IP transparent steering API, so steer degrades to block; logs are forwarded via Syslog (no attack-log polling).",
    },
}

_status_lock = threading.Lock()
_statuses: dict[str, dict[str, Any]] = {
    key: {
        "last_poll_at": None,
        "last_poll_summary": None,
        "last_sync_at": None,
        "last_sync_summary": None,
        "last_error": "",
    }
    for key in NATIVE_KEYS
}
_worker_started = False


class NativeWafError(RuntimeError):
    """Raised when a native WAF API rejects a request or is unreachable."""


# ---------------------------------------------------------------------------
# Settings / status
# ---------------------------------------------------------------------------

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


def _default_base_url(key: str) -> str:
    cfg = get_settings()
    return str(getattr(cfg, f"waf_{key}_base_url", "") or "").strip()


def _has_credentials(cfg: dict[str, Any]) -> bool:
    return bool(cfg.get("api_token") or (cfg.get("username") and cfg.get("password")))


def get_native_settings(db: Session, key: str) -> dict[str, Any]:
    if key not in NATIVE_ADAPTERS:
        raise ValueError(f"unknown native WAF adapter: {key}")
    meta = NATIVE_ADAPTERS[key]
    default_url = _default_base_url(key) or meta["base_url_placeholder"]
    token = _setting_str(db, f"waf_{key}_api_token", str(getattr(get_settings(), f"waf_{key}_api_token", "") or ""))
    username = _setting_str(db, f"waf_{key}_username", str(getattr(get_settings(), f"waf_{key}_username", "") or ""))
    password = _setting_str(db, f"waf_{key}_password", str(getattr(get_settings(), f"waf_{key}_password", "") or ""))
    honeypot = _setting_str(db, f"waf_{key}_honeypot_upstream", str(getattr(get_settings(), f"waf_{key}_honeypot_upstream", "") or ""))
    if not honeypot:
        honeypot = _default_honeypot(db)
    return {
        "key": key,
        "enabled": _setting_bool(db, f"waf_{key}_enabled", bool(getattr(get_settings(), f"waf_{key}_enabled", False))),
        "base_url": _setting_str(db, f"waf_{key}_base_url", default_url).rstrip("/"),
        "api_token": token,
        "has_token": bool(token),
        "username": username,
        "password": password,
        "has_password": bool(password),
        "site": _setting_str(db, f"waf_{key}_site", ""),
        "honeypot_upstream": honeypot.rstrip("/"),
        "poll_enabled": _setting_bool(db, f"waf_{key}_poll_enabled", bool(meta.get("default_poll_enabled", True))),
        "sync_enabled": _setting_bool(db, f"waf_{key}_sync_enabled", True),
        "poll_interval_seconds": _setting_int(db, f"waf_{key}_poll_interval_seconds", 10, 1, 300),
        "verify_tls": _setting_bool(db, f"waf_{key}_verify_tls", False),
    }


def save_native_settings(db: Session, key: str, values: dict[str, Any], actor: str = "admin") -> dict[str, Any]:
    if key not in NATIVE_ADAPTERS:
        raise ValueError(f"unknown native WAF adapter: {key}")
    base_url = str(values.get("base_url") or _default_base_url(key) or NATIVE_ADAPTERS[key]["base_url_placeholder"]).strip()
    if not re.match(r"^https?://", base_url):
        raise ValueError("base_url must start with http:// or https://")
    site = str(values.get("site") or "").strip()[:255]
    honeypot = str(values.get("honeypot_upstream") or "").strip().rstrip("/")
    if honeypot and not _HONEYPOT_RE.match(honeypot):
        raise ValueError("honeypot_upstream must be an http(s) URL without spaces, quotes or ';'")
    try:
        interval = int(values.get("poll_interval_seconds") or 10)
    except (TypeError, ValueError):
        interval = 10
    interval = max(1, min(300, interval))
    stored = {
        f"waf_{key}_enabled": "1" if values.get("enabled") else "0",
        f"waf_{key}_base_url": base_url[:255],
        f"waf_{key}_site": site,
        f"waf_{key}_honeypot_upstream": honeypot[:255],
        f"waf_{key}_poll_enabled": "1" if values.get("poll_enabled") else "0",
        f"waf_{key}_sync_enabled": "1" if values.get("sync_enabled") else "0",
        f"waf_{key}_poll_interval_seconds": str(interval),
        f"waf_{key}_verify_tls": "1" if values.get("verify_tls") else "0",
    }
    token = values.get("api_token")
    if token is not None:
        token = str(token).strip()
        if token:
            stored[f"waf_{key}_api_token"] = token[:255]
    if values.get("clear_token"):
        stored[f"waf_{key}_api_token"] = ""
    if "username" in values:
        stored[f"waf_{key}_username"] = str(values.get("username") or "").strip()[:255]
    password = values.get("password")
    if password is not None:
        password = str(password).strip()
        if password:
            stored[f"waf_{key}_password"] = password[:255]
    if values.get("clear_password"):
        stored[f"waf_{key}_password"] = ""
    for k, v in stored.items():
        _write_setting(db, k, v, actor)
    db.commit()
    return get_native_settings(db, key)


def list_native_adapters(lang: str = "zh") -> list[dict[str, Any]]:
    en = lang == "en"
    out = []
    for key in NATIVE_KEYS:
        meta = NATIVE_ADAPTERS[key]
        out.append({
            "key": key,
            "name": meta["name_en"] if en else meta["name"],
            "base_url_placeholder": meta["base_url_placeholder"],
            "site_label": meta["site_label_en"] if en else meta["site_label"],
            "token_label": meta["token_label_en"] if en else meta["token_label"],
            "token_placeholder": meta["token_placeholder_en"] if en else meta["token_placeholder"],
            "note": meta["note_en"] if en else meta["note"],
            "supports_password": bool(meta.get("supports_password")),
            "username_label": meta.get("username_label_en" if en else "username_label", ""),
            "password_label": meta.get("password_label_en" if en else "password_label", ""),
            "default_poll_enabled": bool(meta.get("default_poll_enabled", True)),
        })
    return out


def get_native_status(key: str) -> dict[str, Any]:
    with _status_lock:
        return dict(_statuses.get(key, {}))


def _update_status(key: str, **kwargs: Any) -> None:
    with _status_lock:
        _statuses.setdefault(key, {}).update(kwargs)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    payload: Any = None,
    params: dict[str, Any] | None = None,
    timeout: int = 10,
    verify_tls: bool = False,
    return_headers: bool = False,
) -> Any:
    if params:
        clean = {k: v for k, v in params.items() if v not in (None, "")}
        if clean:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean)
    data = None
    hdrs = {"Accept": "application/json", **(headers or {})}
    if payload is not None:
        hdrs.setdefault("Content-Type", "application/json")
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = None if verify_tls else ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            resp_headers = resp.headers
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:300] if exc.fp else ""
        raise NativeWafError(f"HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise NativeWafError(f"unreachable: {exc.reason}") from exc
    except TimeoutError as exc:
        raise NativeWafError("request timed out") from exc
    parsed: Any = {}
    if raw.strip():
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise NativeWafError(f"non-JSON response: {raw[:200]}") from exc
    if return_headers:
        return parsed, resp_headers
    return parsed


def _extract_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in ("list", "data", "rows", "items", "sites", "rules"):
            val = data.get(k)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


# ---------------------------------------------------------------------------
# SamWaf
# ---------------------------------------------------------------------------

class SamWafClient:
    def __init__(self, base_url: str, api_key: str, *, verify_tls: bool = False, timeout: int = 10) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = (api_key or "").strip()
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _req(self, method: str, path: str, payload: dict | None = None, params: dict | None = None) -> Any:
        if not self.base_url or not self.api_key:
            raise NativeWafError("SamWaf base_url or API key is empty")
        obj = _request_json(method, self.base_url + path, headers={"X-API-Key": self.api_key}, payload=payload, params=params, timeout=self.timeout, verify_tls=self.verify_tls)
        if isinstance(obj, dict):
            code = obj.get("code")
            if code not in (None, 0, 200):
                raise NativeWafError(str(obj.get("msg") or obj.get("message") or f"SamWaf code {code}"))
            return obj.get("data", obj)
        return obj

    def list_hosts(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("POST", "/api/v1/wafhost/host/list", {"pageIndex": 1, "pageSize": 200}))

    def resolve_host_code(self, site: str) -> str:
        site = (site or "").strip()
        hosts = self.list_hosts()
        if site:
            want = site.lower().split(":")[0]
            for h in hosts:
                code = str(h.get("code") or "")
                host = str(h.get("host") or "").lower().split(":")[0]
                if code == site or host == want:
                    return code
            raise NativeWafError(f"SamWaf host not found: {site}")
        if len(hosts) == 1:
            return str(hosts[0].get("code") or "")
        raise NativeWafError("SamWaf site is required when multiple hosts exist")

    def list_attack_logs(self, host_code: str, begin_ts: int, end_ts: int, page: int = 1, page_size: int = 100) -> list[dict[str, Any]]:
        payload = {"pageIndex": page, "pageSize": page_size, "host_code": host_code, "unix_add_time_begin": str(begin_ts), "unix_add_time_end": str(end_ts)}
        return _extract_list(self._req("POST", "/api/v1/waflog/attack/list", payload))

    def list_ip_blocks(self, host_code: str, page: int = 1, page_size: int = 500) -> list[dict[str, Any]]:
        payload = {"pageIndex": page, "pageSize": page_size, "host_code": host_code, "ip": ""}
        return _extract_list(self._req("POST", "/api/v1/wafhost/ipblock/list", payload))

    def add_ip_block(self, host_code: str, ip: str, remarks: str) -> None:
        self._req("POST", "/api/v1/wafhost/ipblock/add", {"host_code": host_code, "ip": ip, "remarks": remarks})

    def delete_ip_block(self, block_id: str) -> None:
        self._req("GET", "/api/v1/wafhost/ipblock/del", params={"id": block_id})


# ---------------------------------------------------------------------------
# BT-WAF
# ---------------------------------------------------------------------------

class BTWafClient:
    def __init__(self, base_url: str, api_sk: str, *, verify_tls: bool = False, timeout: int = 10) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_sk = (api_sk or "").strip()
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        if not self.api_sk:
            raise NativeWafError("BT-WAF API key is empty")
        ts = str(int(time.time()))
        sk_hash = hashlib.md5(self.api_sk.encode("utf-8")).hexdigest()
        token = hashlib.md5((ts + sk_hash).encode("utf-8")).hexdigest()
        return {"waf_request_time": ts, "waf_request_token": token, "Content-Type": "application/json"}

    def _req(self, path: str, payload: dict | None = None) -> Any:
        if not self.base_url:
            raise NativeWafError("BT-WAF base_url is empty")
        obj = _request_json("POST", self.base_url + path, headers=self._headers(), payload=payload or {}, timeout=self.timeout, verify_tls=self.verify_tls)
        if isinstance(obj, dict):
            code = obj.get("code")
            if code not in (None, 0, 200):
                raise NativeWafError(str(obj.get("msg") or obj.get("message") or f"BT-WAF code {code}"))
            return obj.get("data", obj)
        return obj

    def get_sites(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("/api/wafmastersite/get_site_list", {"p": 1, "p_size": 200, "site_name": ""}))

    def attack_logs(self) -> list[dict[str, Any]]:
        data = self._req("/api/report/attack_report_log", {"p": 1, "p_size": 100, "query_data": "", "keyword": "", "filters": []})
        return _extract_list(data)

    def list_ip_blocks(self) -> list[Any]:
        data = self._req("/api/limit/get_ip", {"p": 1, "types": 1, "p_size": 1000, "keyword": ""})
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for k in ("list", "data", "rows", "items"):
                if isinstance(data.get(k), list):
                    return data[k]
        return []

    def add_ip_block(self, ip: str, notes: str) -> None:
        self._req("/api/limit/set_ip", {"types": 1, "ip_type": 0, "start": ip, "end": ip, "notes": notes})

    def delete_ip_blocks(self, indexes: list[str]) -> None:
        if indexes:
            self._req("/api/limit/del_data", {"types": 1, "index": indexes})

    def list_steer_rules(self) -> list[dict[str, Any]]:
        data = self._req("/api/customize/list", {"keyword": _STEER_RULE_PREFIX, "p": 1, "p_size": 500, "type": 3})
        return _extract_list(data)

    def create_steer_rule(self, ip: str, target: str, site: str) -> None:
        servers = [s.strip() for s in (site or "").split(",") if s.strip()]
        entry = {
            "name": f"{_STEER_RULE_PREFIX}{ip}",
            "servers": servers,
            "priority": 100,
            "status": 1,
            "is_global": 0 if servers else 1,
            "src": 3,
            "execute_phase": "access",
            "action": {"type": "redirect", "response": {"type": "302", "status": 302, "headers": {}, "body": target}},
            "root": {"type": "block", "logic": "and", "children": [{"type": "option", "option": {"type": "ip", "left_factor": "", "operator": "eq", "right_factor": ip}}]},
        }
        self._req("/api/customize/create", entry)

    def delete_steer_rules(self, ids: list[int]) -> None:
        if ids:
            self._req("/api/customize/remove", {"ids": ids})


# ---------------------------------------------------------------------------
# uuWAF
# ---------------------------------------------------------------------------

class UUWafClient:
    def __init__(self, base_url: str, api_token: str, *, verify_tls: bool = False, timeout: int = 10) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_token = (api_token or "").strip()
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _req(self, method: str, path: str, payload: Any = None) -> Any:
        if not self.base_url or not self.api_token:
            raise NativeWafError("uuWAF base_url or Api-Token is empty")
        obj = _request_json(method, self.base_url + path, headers={"Api-Token": self.api_token}, payload=payload, timeout=self.timeout, verify_tls=self.verify_tls)
        if isinstance(obj, dict) and obj.get("err"):
            raise NativeWafError(str(obj.get("err")))
        return obj

    def list_sites(self) -> list[dict[str, Any]]:
        data = self._req("GET", "/api/v1/sites")
        if isinstance(data, dict):
            return _extract_list(data)
        return _extract_list(data)

    def list_logs(self, page: int = 1, page_size: int = 100) -> tuple[list[dict[str, Any]], int]:
        data = self._req("POST", "/api/v1/logs", {"page": page, "page_size": page_size})
        rows = _extract_list(data)
        total = 0
        if isinstance(data, dict):
            try:
                total = int(data.get("total") or 0)
            except (TypeError, ValueError):
                total = 0
        return rows, total

    def list_rules(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("GET", "/api/v1/rules"))

    def create_rule(self, payload: dict[str, Any]) -> None:
        self._req("POST", "/api/v1/rules", payload)

    def update_rule(self, payload: dict[str, Any]) -> None:
        self._req("PUT", "/api/v1/rules", payload)

    def delete_rule(self, rule_id: int) -> None:
        self._req("DELETE", f"/api/v1/rules/{int(rule_id)}")


# ---------------------------------------------------------------------------
# Sangfor AD (Application Delivery / load balancer)
# ---------------------------------------------------------------------------

class SangforADClient:
    """Sangfor AD REST API client (``/api/ad/v3``).

    Authentication uses ``POST /api/ad/v3/login`` (returns the ``session_id``
    cookie) or an ``x-token-sangforad`` header when an API token is provided.
    """

    def __init__(
        self,
        base_url: str,
        *,
        username: str = "",
        password: str = "",
        api_token: str = "",
        inbound_links: list[str] | None = None,
        verify_tls: bool = False,
        timeout: int = 10,
    ) -> None:
        base = (base_url or "").rstrip("/").removesuffix("/api/ad/v3")
        self.base_url = base
        self.api_root = f"{base}/api/ad/v3"
        self.username = (username or "").strip()
        self.password = password or ""
        self.token = (api_token or "").strip()
        self.session_id = ""
        links = [str(x).strip() for x in (inbound_links or []) if str(x).strip()]
        self.inbound_links = links or ["ALL"]
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        if self.token:
            return {"x-token-sangforad": self.token}
        if self.session_id:
            return {"Cookie": f"session_id={self.session_id}"}
        return {}

    def _login(self) -> None:
        if not self.username or not self.password:
            raise NativeWafError("Sangfor AD username/password or token is required")
        obj, headers = _request_json(
            "POST",
            self.api_root + "/login",
            payload={"username": self.username, "password": self.password},
            timeout=self.timeout,
            verify_tls=self.verify_tls,
            return_headers=True,
        )
        session_id = ""
        cookie_values: list[str] = []
        if headers is not None and hasattr(headers, "get_all"):
            cookie_values = headers.get_all("Set-Cookie") or []
        elif isinstance(headers, dict):
            raw = headers.get("Set-Cookie") or headers.get("set-cookie")
            if raw:
                cookie_values = [str(raw)]
        for raw in cookie_values:
            match = re.search(r"session_id=([^;\s]+)", raw or "")
            if match:
                session_id = match.group(1)
                break
        if not session_id and isinstance(obj, dict):
            data = obj.get("data") if isinstance(obj.get("data"), dict) else obj
            session_id = str(data.get("session_id") or data.get("sessionId") or "")
        if not session_id:
            msg = obj.get("message") if isinstance(obj, dict) else ""
            raise NativeWafError(f"Sangfor AD login failed: {msg or 'no session_id returned'}")
        self.session_id = session_id

    def _req(self, method: str, path: str, payload: Any = None, params: dict[str, Any] | None = None) -> Any:
        if not self.base_url:
            raise NativeWafError("Sangfor AD base_url is empty")
        if not self.token and not self.session_id:
            self._login()
        for attempt in range(2):
            try:
                obj = _request_json(
                    method,
                    self.api_root + path,
                    headers=self._headers(),
                    payload=payload,
                    params=params,
                    timeout=self.timeout,
                    verify_tls=self.verify_tls,
                )
            except NativeWafError as exc:
                if attempt == 0 and not self.token and self.username and self.password and ("401" in str(exc) or "403" in str(exc)):
                    self.session_id = ""
                    self._login()
                    continue
                raise
            if isinstance(obj, dict):
                code = obj.get("code", obj.get("status"))
                if code is not None:
                    try:
                        numeric = int(code)
                    except (TypeError, ValueError):
                        numeric = 200 if str(code).lower() in ("ok", "success") else 0
                    if numeric in (401, 403) and attempt == 0 and not self.token and self.username and self.password:
                        self.session_id = ""
                        self._login()
                        continue
                    if numeric not in (0, 200):
                        raise NativeWafError(str(obj.get("message") or obj.get("msg") or f"Sangfor AD code {code}"))
                if isinstance(obj.get("data"), (dict, list)):
                    return obj["data"]
            return obj
        raise NativeWafError("Sangfor AD authentication failed")

    def version(self) -> dict[str, Any]:
        data = self._req("GET", "/version")
        if isinstance(data, list) and data:
            return data[0] if isinstance(data[0], dict) else {}
        return data if isinstance(data, dict) else {}

    def list_virtual_services(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("GET", "/slb/virtual-service/"))

    def list_acl(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("GET", "/net/acl/"))

    def create_acl(self, ip: str, name: str, description: str) -> None:
        self._req("POST", "/net/acl/", payload={
            "name": name,
            "description": (description or "")[:255],
            "state": "ENABLE",
            "inbound_links": self.inbound_links,
            "source_address": {"type": "IP-ADDRESS", "address": ip},
            "destination_address": {"type": "ALL"},
            "protocol": "ALL",
            "source_ports": "ALL",
            "destination_ports": "ALL",
            "policy": "DENY",
        })

    def delete_acl(self, name: str) -> None:
        self._req("DELETE", "/net/acl/" + urllib.parse.quote(name, safe=""))

    def list_dnat(self) -> list[dict[str, Any]]:
        return _extract_list(self._req("GET", "/net/dnat/"))

    def create_dnat(self, ip: str, name: str, description: str, host: str, port: int) -> None:
        self._req("POST", "/net/dnat/", payload={
            "name": name,
            "description": (description or "")[:255],
            "state": "ENABLE",
            "type": "IPV6" if ":" in ip else "IPV4",
            "inbound_links": self.inbound_links,
            "source_address": {"type": "IP-ADDRESS", "address": ip},
            "destination_address": {"type": "ALL"},
            "protocol": "ALL",
            "source_port": "ALL",
            "destination_ports": ["ALL"],
            "dnat_process": {
                "translated_address": {"type": "IP-ADDRESS", "address": host},
                "translated_ports": [str(int(port))],
            },
        })

    def delete_dnat(self, name: str) -> None:
        self._req("DELETE", "/net/dnat/" + urllib.parse.quote(name, safe=""))


# ---------------------------------------------------------------------------
# Sangfor AF (Next-Generation Firewall)
# ---------------------------------------------------------------------------

class SangforAFClient:
    """Sangfor AF REST API client (``/api/v1/namespaces/{namespace}``).

    Authentication uses ``POST .../login`` (returns ``data.loginResult.token``
    sent as ``Cookie: token=...`` and the legacy ``token`` header) or a
    pre-issued token passed as ``api_token``.
    """

    AUTH_CODES = frozenset({1003, 1012})

    def __init__(
        self,
        base_url: str,
        *,
        username: str = "",
        password: str = "",
        api_token: str = "",
        namespace: str = "public",
        verify_tls: bool = False,
        timeout: int = 10,
    ) -> None:
        base = (base_url or "").rstrip("/").removesuffix("/api/v1")
        self.base_url = base
        self.namespace = (namespace or "public").strip() or "public"
        self.api_root = f"{base}/api/v1/namespaces/{self.namespace}"
        self.username = (username or "").strip()
        self.password = password or ""
        self.token = (api_token or "").strip()
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        if not self.token:
            return {}
        return {"Cookie": f"token={self.token}", "token": self.token}

    def _login(self) -> None:
        if not self.username or not self.password:
            raise NativeWafError("Sangfor AF username/password or token is required")
        obj = _request_json(
            "POST",
            self.api_root + "/login",
            payload={"name": self.username, "password": self.password},
            timeout=self.timeout,
            verify_tls=self.verify_tls,
        )
        data = obj.get("data") if isinstance(obj, dict) else None
        token = ""
        if isinstance(data, dict):
            login_result = data.get("loginResult")
            if isinstance(login_result, dict):
                token = str(login_result.get("token") or "")
            token = token or str(data.get("token") or "")
        if not token:
            msg = obj.get("message") if isinstance(obj, dict) else ""
            raise NativeWafError(f"Sangfor AF login failed: {msg or 'no token returned'}")
        self.token = token

    def _req(self, method: str, path: str, payload: Any = None, params: dict[str, Any] | None = None) -> Any:
        if not self.base_url:
            raise NativeWafError("Sangfor AF base_url is empty")
        if not self.token:
            self._login()
        for attempt in range(2):
            try:
                obj = _request_json(
                    method,
                    self.api_root + path,
                    headers=self._headers(),
                    payload=payload,
                    params=params,
                    timeout=self.timeout,
                    verify_tls=self.verify_tls,
                )
            except NativeWafError as exc:
                if attempt == 0 and self.username and self.password and ("401" in str(exc) or "403" in str(exc)):
                    self.token = ""
                    self._login()
                    continue
                raise
            if isinstance(obj, dict):
                code = obj.get("code")
                if code is not None:
                    try:
                        numeric = int(code)
                    except (TypeError, ValueError):
                        numeric = 0
                    if numeric in self.AUTH_CODES and attempt == 0 and self.username and self.password:
                        self.token = ""
                        self._login()
                        continue
                    if numeric not in (0, 200):
                        raise NativeWafError(str(obj.get("message") or f"Sangfor AF code {code}"))
                return obj.get("data", obj) if "data" in obj else obj
            return obj
        raise NativeWafError("Sangfor AF authentication failed")

    def keepalive(self) -> Any:
        return self._req("GET", "/keepalive")

    def list_blacklist(self, page_size: int = _AF_BLACKLIST_PAGE_SIZE) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        start = 0
        limit = max(1, min(200, int(page_size)))
        for _ in range(_AF_MAX_BLACKLIST_PAGES):
            data = self._req("GET", "/whiteblacklist", params={"type": "BLACK", "_start": start, "_length": limit})
            items = _extract_list(data)
            rows.extend(items)
            total = 0
            if isinstance(data, dict):
                try:
                    total = int(data.get("totalItems") or data.get("total_items") or 0)
                except (TypeError, ValueError):
                    total = 0
            if len(items) < limit or (total and len(rows) >= total):
                break
            start += len(items)
        return rows

    def add_blacklist(self, ip: str, description: str) -> None:
        self._req("POST", "/whiteblacklist", payload={
            "url": ip,
            "enable": True,
            "type": "BLACK",
            "urlType": 0,
            "description": (description or "")[:95],
        })

    def delete_blacklist(self, ip: str) -> None:
        self._req("DELETE", "/whiteblacklist/" + urllib.parse.quote(ip, safe=""))


def _client_for(key: str, cfg: dict[str, Any]):
    if key == "samwaf":
        return SamWafClient(cfg["base_url"], cfg["api_token"], verify_tls=cfg["verify_tls"])
    if key == "btwaf":
        return BTWafClient(cfg["base_url"], cfg["api_token"], verify_tls=cfg["verify_tls"])
    if key == "uuwaf":
        return UUWafClient(cfg["base_url"], cfg["api_token"], verify_tls=cfg["verify_tls"])
    if key == "sangfor_ad":
        links = [x.strip() for x in str(cfg.get("site") or "").split(",") if x.strip()]
        return SangforADClient(
            cfg["base_url"],
            username=cfg.get("username", ""),
            password=cfg.get("password", ""),
            api_token=cfg.get("api_token", ""),
            inbound_links=links,
            verify_tls=cfg["verify_tls"],
        )
    if key == "sangfor_af":
        return SangforAFClient(
            cfg["base_url"],
            username=cfg.get("username", ""),
            password=cfg.get("password", ""),
            api_token=cfg.get("api_token", ""),
            namespace=cfg.get("site") or "public",
            verify_tls=cfg["verify_tls"],
        )
    raise ValueError(f"unknown native WAF adapter: {key}")


# ---------------------------------------------------------------------------
# Cursor / polling
# ---------------------------------------------------------------------------

def _load_cursor(db: Session, key: str) -> dict[str, Any]:
    raw = _setting_str(db, f"waf_{key}_cursor", "")
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except ValueError:
        return {}
    return obj if isinstance(obj, dict) else {}


def _save_cursor(db: Session, key: str, cursor: dict[str, Any]) -> None:
    _write_setting(db, f"waf_{key}_cursor", json.dumps(cursor, ensure_ascii=False), f"{key}-poller")
    db.commit()


def _event_id(key: str, row: dict[str, Any]) -> str:
    if key == "samwaf":
        raw = row.get("req_uuid") or row.get("REQ_UUID") or ""
        if raw:
            return str(raw)
        return ":".join(str(row.get(k) or "") for k in ("src_ip", "create_time", "url", "rule"))
    if key == "btwaf":
        raw = row.get("id")
        if raw not in (None, ""):
            return f"id:{raw}"
        return ":".join(str(row.get(k) or "") for k in ("ip", "time", "uri", "filter_rule"))
    raw = row.get("id")
    if raw not in (None, ""):
        return f"id:{raw}"
    return ":".join(str(row.get(k) or "") for k in ("ip", "updated_at", "url", "rule_id"))


def poll_native_records(db: Session, key: str, client: Any = None, *, dry_run: bool = False) -> dict[str, Any]:
    cfg = get_native_settings(db, key)
    if not cfg["enabled"] or not cfg["poll_enabled"]:
        return {"ok": False, "skipped": True, "reason": "disabled", "adapter": key}
    if not _has_credentials(cfg):
        raise NativeWafError(f"{key} API token or username/password is not configured")
    if key in ("sangfor_ad", "sangfor_af"):
        summary = {
            "ok": True,
            "adapter": key,
            "skipped": True,
            "reason": "logs_via_syslog",
            "fetched": 0,
            "new": 0,
            "ingested": 0,
            "dry_run": dry_run,
        }
        _update_status(key, last_poll_at=datetime.now(UTC).isoformat(), last_poll_summary=summary, last_error="")
        return summary
    client = client or _client_for(key, cfg)
    cursor = _load_cursor(db, key)
    seen = [str(x) for x in (cursor.get("seen_ids") or [])]
    seen_set = set(seen)
    new_rows: list[dict[str, Any]] = []
    fetched = 0
    max_ts = int(cursor.get("last_ts") or 0)

    if key == "samwaf":
        host_code = client.resolve_host_code(cfg["site"])
        now = int(time.time())
        begin = int(cursor.get("last_ts") or (now - 300))
        for page in range(1, 6):
            rows = client.list_attack_logs(host_code, begin, now + 60, page=page, page_size=100)
            if not rows:
                break
            fetched += len(rows)
            for row in rows:
                eid = _event_id(key, row)
                try:
                    ts = int(row.get("unix_add_time") or 0)
                except (TypeError, ValueError):
                    ts = 0
                if ts > max_ts:
                    max_ts = ts
                if eid in seen_set:
                    continue
                seen_set.add(eid)
                new_rows.append(row)
            if len(rows) < 100:
                break
        if not max_ts:
            max_ts = now
    elif key == "btwaf":
        rows = client.attack_logs()
        fetched = len(rows)
        for row in rows:
            eid = _event_id(key, row)
            if eid in seen_set:
                continue
            seen_set.add(eid)
            new_rows.append(row)
    else:  # uuwaf
        for page in range(1, 6):
            rows, total = client.list_logs(page=page, page_size=100)
            if not rows:
                break
            fetched += len(rows)
            for row in rows:
                eid = _event_id(key, row)
                if eid in seen_set:
                    continue
                seen_set.add(eid)
                new_rows.append(row)
            if len(rows) < 100 or (total and fetched >= total):
                break

    ingest_summary: dict[str, Any] = {}
    if new_rows and not dry_run:
        from app.services.waf_integrations import ingest_events

        ingest_summary = ingest_events(db, key, new_rows, dry_run=False)
    if not dry_run:
        new_seen = (seen + [_event_id(key, r) for r in new_rows])[-1000:]
        cursor_out: dict[str, Any] = {"seen_ids": new_seen}
        if key == "samwaf":
            cursor_out["last_ts"] = max_ts
        _save_cursor(db, key, cursor_out)
    summary = {
        "ok": True,
        "adapter": key,
        "fetched": fetched,
        "new": len(new_rows),
        "ingested": int(ingest_summary.get("accepted", 0)),
        "dry_run": dry_run,
    }
    _update_status(key, last_poll_at=datetime.now(UTC).isoformat(), last_poll_summary=summary, last_error="")
    return summary


# ---------------------------------------------------------------------------
# Reconcile block/steer entries
# ---------------------------------------------------------------------------

def _active_entries(db: Session) -> list[EdgeBlockEntry]:
    now = datetime.now(UTC)
    return list(db.scalars(
        select(EdgeBlockEntry).where(
            EdgeBlockEntry.expires_at > now,
            EdgeBlockEntry.revoked_at.is_(None),
        )
    ).all())


def _entry_target(entry: EdgeBlockEntry, fallback: str) -> str:
    meta = entry.meta_json or {}
    target = str(meta.get("target") or "").strip().rstrip("/")
    return target or fallback


def _parse_honeypot_target(target: str) -> tuple[str, int] | None:
    """Return (host, port) for an http(s) URL or bare host[:port] target."""
    raw = (target or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parts = urllib.parse.urlsplit(raw)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return host, int(port)


def _ad_object_name(prefix: str, ip: str) -> str:
    safe = re.sub(r"[^0-9A-Za-z._-]", "_", (ip or "").strip())
    return (prefix + safe)[:64]


def _bt_row_fields(row: Any) -> tuple[str, str, str]:
    """Return (ip, notes, index) from a BT-WAF IP blacklist row."""
    if isinstance(row, dict):
        start = str(row.get("start") or row.get("ip") or "")
        if row.get("ip_type") == 0 and row.get("start") and row.get("end") and row.get("start") != row.get("end"):
            start = f"{row.get('start')}-{row.get('end')}"
        notes = str(row.get("notes") or row.get("remarks") or "")
        index = str(row.get("index") or row.get("id") or "")
        return start, notes, index
    if isinstance(row, (list, tuple)):
        start = str(row[0]) if len(row) > 0 else ""
        if len(row) > 1 and row[1] not in (None, "", row[0]):
            start = f"{row[0]}-{row[1]}"
        notes = str(row[2]) if len(row) > 2 and row[2] is not None else ""
        index = str(row[7]) if len(row) > 7 and row[7] is not None else ""
        return start, notes, index
    return "", "", ""


def _uuwaf_rule_content(blocked: dict[str, bool], steered: dict[str, str]) -> str:
    def lua_str(v: str) -> str:
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'

    lines = ["local blocked = {"]
    for ip in sorted(blocked):
        lines.append(f"  [{lua_str(ip)}] = true,")
    lines.append("}")
    lines.append("local steered = {")
    for ip in sorted(steered):
        lines.append(f"  [{lua_str(ip)}] = {lua_str(steered[ip])},")
    lines.append("}")
    lines.append("local ip = waf.ip")
    lines.append("if blocked[ip] then")
    lines.append('  return waf.RULE_BLOCK, "agentcapture native block"')
    lines.append("end")
    lines.append("local target = steered[ip]")
    lines.append("if target then")
    lines.append("  return waf.redirect(target, 302)")
    lines.append("end")
    lines.append("return false")
    return "\n".join(lines)


def reconcile_native(db: Session, key: str, client: Any = None, *, dry_run: bool = False) -> dict[str, Any]:
    cfg = get_native_settings(db, key)
    if not cfg["enabled"] or not cfg["sync_enabled"]:
        return {"ok": False, "skipped": True, "reason": "disabled", "adapter": key}
    if not _has_credentials(cfg):
        raise NativeWafError(f"{key} API token or username/password is not configured")
    client = client or _client_for(key, cfg)
    entries = _active_entries(db)
    summary: dict[str, Any] = {"ok": True, "adapter": key, "dry_run": dry_run}

    if key == "samwaf":
        host_code = client.resolve_host_code(cfg["site"])
        desired: dict[str, EdgeBlockEntry] = {}
        for e in entries:
            if e.action in ("block", "steer"):
                desired[e.ip] = e
        existing = client.list_ip_blocks(host_code)
        managed: dict[str, str] = {}
        for row in existing:
            if not isinstance(row, dict):
                continue
            notes = str(row.get("remarks") or row.get("notes") or "")
            ip = str(row.get("ip") or "")
            if ip and notes.startswith(_BLOCK_NOTE_PREFIX):
                managed[ip] = str(row.get("id") or "")
        added: list[str] = []
        deleted: list[str] = []
        for ip, entry in desired.items():
            if ip in managed:
                continue
            if not dry_run:
                client.add_ip_block(host_code, ip, f"{_BLOCK_NOTE_PREFIX}{entry.action}:{entry.rule_id or ''}")
            added.append(ip)
        for ip, block_id in managed.items():
            if ip in desired:
                continue
            if not dry_run and block_id:
                client.delete_ip_block(block_id)
            deleted.append(ip)
        summary.update({
            "host_code": host_code,
            "block_ips": sorted(e.ip for e in entries if e.action == "block"),
            "steer_ips": sorted(e.ip for e in entries if e.action == "steer"),
            "steer_fallback_to_block": True,
            "added": added,
            "deleted": deleted,
        })
    elif key == "btwaf":
        block_entries = {e.ip: e for e in entries if e.action == "block"}
        steer_entries = {e.ip: e for e in entries if e.action == "steer" and e.ip not in block_entries}
        rows = client.list_ip_blocks()
        managed: dict[str, str] = {}
        for row in rows:
            ip, notes, index = _bt_row_fields(row)
            if ip and notes.startswith(_BLOCK_NOTE_PREFIX) and index:
                managed[ip] = index
        added: list[str] = []
        deleted: list[str] = []
        for ip, entry in block_entries.items():
            if ip in managed:
                continue
            if not dry_run:
                client.add_ip_block(ip, f"{_BLOCK_NOTE_PREFIX}block:{entry.rule_id or ''}")
            added.append(ip)
        stale_indexes: list[str] = []
        for ip, index in managed.items():
            if ip in block_entries:
                continue
            stale_indexes.append(index)
            deleted.append(ip)
        if not dry_run and stale_indexes:
            client.delete_ip_blocks(stale_indexes)
        rules = client.list_steer_rules()
        managed_rules: dict[str, int] = {}
        for rule in rules:
            name = str(rule.get("name") or "")
            if not name.startswith(_STEER_RULE_PREFIX):
                continue
            ip = name[len(_STEER_RULE_PREFIX):]
            try:
                rid = int(rule.get("id") or 0)
            except (TypeError, ValueError):
                rid = 0
            if ip and rid:
                managed_rules[ip] = rid
        steer_added: list[str] = []
        steer_deleted: list[str] = []
        for ip, entry in steer_entries.items():
            if ip in managed_rules:
                continue
            target = _entry_target(entry, cfg["honeypot_upstream"])
            if not target:
                continue
            if not dry_run:
                client.create_steer_rule(ip, target, cfg["site"])
            steer_added.append(ip)
        stale_ids: list[int] = []
        for ip, rid in managed_rules.items():
            if ip in steer_entries:
                continue
            stale_ids.append(rid)
            steer_deleted.append(ip)
        if not dry_run and stale_ids:
            client.delete_steer_rules(stale_ids)
        summary.update({
            "block_ips": sorted(block_entries),
            "steer_ips": sorted(steer_entries),
            "added": added,
            "deleted": deleted,
            "steer_rules_added": steer_added,
            "steer_rules_deleted": steer_deleted,
        })
    elif key == "sangfor_af":
        block_entries = {e.ip: e for e in entries if e.action in ("block", "steer")}
        existing = client.list_blacklist()
        managed: dict[str, str] = {}
        for row in existing:
            if not isinstance(row, dict):
                continue
            ip = str(row.get("url") or "")
            desc = str(row.get("description") or "")
            if ip and desc.startswith(_BLOCK_NOTE_PREFIX):
                managed[ip] = desc
        added: list[str] = []
        deleted: list[str] = []
        for ip, entry in block_entries.items():
            if ip in managed:
                continue
            if not dry_run:
                client.add_blacklist(ip, f"{_BLOCK_NOTE_PREFIX}{entry.action}:{entry.rule_id or ''}"[:95])
            added.append(ip)
        for ip in managed:
            if ip in block_entries:
                continue
            if not dry_run:
                client.delete_blacklist(ip)
            deleted.append(ip)
        summary.update({
            "namespace": cfg.get("site") or "public",
            "block_ips": sorted(e.ip for e in entries if e.action == "block"),
            "steer_ips": sorted(e.ip for e in entries if e.action == "steer"),
            "steer_fallback_to_block": True,
            "added": added,
            "deleted": deleted,
        })
    elif key == "sangfor_ad":
        block_entries = {e.ip: e for e in entries if e.action == "block"}
        steer_entries = {e.ip: e for e in entries if e.action == "steer" and e.ip not in block_entries}
        fallback_ips: list[str] = []
        dnat_plan: dict[str, tuple[str, int]] = {}
        for ip, entry in steer_entries.items():
            target = _entry_target(entry, cfg["honeypot_upstream"])
            parsed = _parse_honeypot_target(target)
            if parsed:
                dnat_plan[ip] = parsed
            else:
                fallback_ips.append(ip)
                block_entries[ip] = entry
        desired_acl = {_ad_object_name(_AD_BLOCK_PREFIX, ip): (ip, entry) for ip, entry in block_entries.items()}
        existing_acl = client.list_acl()
        managed_acl: set[str] = set()
        for row in existing_acl:
            if isinstance(row, dict):
                name = str(row.get("name") or "")
                if name.startswith(_AD_BLOCK_PREFIX):
                    managed_acl.add(name)
        added_acl: list[str] = []
        deleted_acl: list[str] = []
        for name, (ip, entry) in desired_acl.items():
            if name in managed_acl:
                continue
            if not dry_run:
                client.create_acl(ip, name, f"{_BLOCK_NOTE_PREFIX}block:{entry.rule_id or ''}")
            added_acl.append(ip)
        for name in sorted(managed_acl):
            if name in desired_acl:
                continue
            if not dry_run:
                client.delete_acl(name)
            deleted_acl.append(name)
        desired_dnat = {_ad_object_name(_AD_STEER_PREFIX, ip): (ip, target) for ip, target in dnat_plan.items()}
        existing_dnat = client.list_dnat()
        managed_dnat: set[str] = set()
        for row in existing_dnat:
            if isinstance(row, dict):
                name = str(row.get("name") or "")
                if name.startswith(_AD_STEER_PREFIX):
                    managed_dnat.add(name)
        added_dnat: list[str] = []
        deleted_dnat: list[str] = []
        for name, (ip, (host, port)) in desired_dnat.items():
            if name in managed_dnat:
                continue
            if not dry_run:
                client.create_dnat(ip, name, f"{_BLOCK_NOTE_PREFIX}steer:{ip}", host, port)
            added_dnat.append(ip)
        for name in sorted(managed_dnat):
            if name in desired_dnat:
                continue
            if not dry_run:
                client.delete_dnat(name)
            deleted_dnat.append(name)
        summary.update({
            "block_ips": sorted(block_entries),
            "steer_ips": sorted(steer_entries),
            "steer_dnat_ips": sorted(dnat_plan),
            "steer_fallback_ips": sorted(fallback_ips),
            "added": added_acl,
            "deleted": deleted_acl,
            "steer_added": added_dnat,
            "steer_deleted": deleted_dnat,
            "inbound_links": list(getattr(client, "inbound_links", ["ALL"]) or ["ALL"]),
        })
    else:  # uuwaf
        blocked = {e.ip: True for e in entries if e.action == "block"}
        steered: dict[str, str] = {}
        for e in entries:
            if e.action != "steer" or e.ip in blocked:
                continue
            target = _entry_target(e, cfg["honeypot_upstream"])
            if target:
                steered[e.ip] = target
        desired_content = _uuwaf_rule_content(blocked, steered)
        rules = client.list_rules()
        existing = None
        for rule in rules:
            if str(rule.get("name") or "") == _NATIVE_RULE_NAME:
                existing = rule
                break
        action_taken = "none"
        if not blocked and not steered:
            if existing is not None:
                if not dry_run:
                    client.delete_rule(int(existing.get("id") or 0))
                action_taken = "deleted"
        else:
            payload = {
                "name": _NATIVE_RULE_NAME,
                "level": 4,
                "phase": 0,
                "type": 1,
                "description": _UUWAF_RULE_DESC,
                "content": desired_content,
            }
            if existing is None:
                if not dry_run:
                    client.create_rule(payload)
                action_taken = "created"
            elif str(existing.get("content") or "") != desired_content:
                payload["id"] = int(existing.get("id") or 0)
                if not dry_run:
                    client.update_rule(payload)
                action_taken = "updated"
        summary.update({
            "block_ips": sorted(blocked),
            "steer_ips": sorted(steered),
            "rule_name": _NATIVE_RULE_NAME,
            "rule_action": action_taken,
            "rule_id": int(existing.get("id") or 0) if existing else 0,
        })
    _update_status(key, last_sync_at=datetime.now(UTC).isoformat(), last_sync_summary=summary, last_error="")
    return summary


# ---------------------------------------------------------------------------
# Connection test
# ---------------------------------------------------------------------------

def test_native_connection(
    key: str,
    *,
    base_url: str | None = None,
    api_token: str | None = None,
    site: str | None = None,
    username: str | None = None,
    password: str | None = None,
    verify_tls: bool | None = None,
    db: Session | None = None,
) -> dict[str, Any]:
    if key not in NATIVE_ADAPTERS:
        raise ValueError(f"unknown native WAF adapter: {key}")
    if db is not None:
        cfg = get_native_settings(db, key)
    else:
        cfg = {
            "base_url": _default_base_url(key) or NATIVE_ADAPTERS[key]["base_url_placeholder"],
            "api_token": "",
            "site": "",
            "username": "",
            "password": "",
            "verify_tls": False,
        }
    if base_url:
        cfg["base_url"] = base_url.rstrip("/")
    if api_token:
        cfg["api_token"] = api_token.strip()
    if site is not None:
        cfg["site"] = site.strip()
    if username is not None:
        cfg["username"] = username.strip()
    if password is not None:
        cfg["password"] = password
    if verify_tls is not None:
        cfg["verify_tls"] = bool(verify_tls)
    client = _client_for(key, cfg)
    try:
        if key == "samwaf":
            hosts = client.list_hosts()
            resolved = ""
            if cfg.get("site"):
                resolved = client.resolve_host_code(cfg["site"])
            result = {"ok": True, "adapter": key, "hosts": [str(h.get("host") or "") for h in hosts[:10]], "host_count": len(hosts), "host_code": resolved}
        elif key == "btwaf":
            sites = client.get_sites()
            result = {"ok": True, "adapter": key, "sites": [str(s.get("site_name") or s.get("name") or s.get("server_name") or "") for s in sites[:10]], "site_count": len(sites)}
        elif key == "sangfor_af":
            client.keepalive()
            rows = client.list_blacklist(page_size=50)
            result = {"ok": True, "adapter": key, "namespace": client.namespace, "blacklist_count": len(rows)}
        elif key == "sangfor_ad":
            version = client.version()
            vss = client.list_virtual_services()
            acls = client.list_acl()
            dnats = client.list_dnat()
            result = {
                "ok": True,
                "adapter": key,
                "version": str(version.get("system") or version.get("api") or ""),
                "virtual_services": [str(v.get("name") or "") for v in vss[:10]],
                "virtual_service_count": len(vss),
                "acl_count": len(acls),
                "dnat_count": len(dnats),
                "inbound_links": list(client.inbound_links),
            }
        else:
            sites = client.list_sites()
            rules = client.list_rules()
            result = {"ok": True, "adapter": key, "sites": [str(s.get("description") or s.get("hosts") or "") for s in sites[:10]], "site_count": len(sites), "rule_count": len(rules)}
        _update_status(key, last_error="")
        return result
    except NativeWafError as exc:
        _update_status(key, last_error=str(exc))
        raise


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------

def _worker_loop() -> None:
    from app.core.db import SessionLocal

    next_poll: dict[str, float] = {}
    next_sync: dict[str, float] = {}
    while True:
        for key in NATIVE_KEYS:
            try:
                with SessionLocal() as db:
                    cfg = get_native_settings(db, key)
                    if not cfg["enabled"] or not _has_credentials(cfg):
                        continue
                    now = time.monotonic()
                    interval = max(1, int(cfg["poll_interval_seconds"]))
                    if cfg["poll_enabled"] and now >= next_poll.get(key, 0):
                        poll_native_records(db, key)
                        next_poll[key] = now + interval
                    if cfg["sync_enabled"] and now >= next_sync.get(key, 0):
                        reconcile_native(db, key)
                        next_sync[key] = now + interval
            except Exception as exc:  # noqa: BLE001 - defensive daemon must not die
                logger.warning("native WAF integration loop failed for %s: %s", key, exc)
                _update_status(key, last_error=str(exc))
        time.sleep(5)


def start_native_worker() -> None:
    global _worker_started
    if _worker_started:
        return
    _worker_started = True
    threading.Thread(target=_worker_loop, daemon=True, name="waf-native-integration").start()
