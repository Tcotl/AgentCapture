"""Community WAF integrations: adapter registry, config artifacts, log
normalization and login-bruteforce -> Edge steer.

The community edition does not embed a WAF engine. It integrates with WAFs
that are already deployed in front of a business site:

- SafeLine (雷池): reverse-proxy WAF; site/upstream stays managed by SafeLine;
  the Edge router does dynamic steering because SafeLine CE sites only have a
  single upstream.
- ModSecurity + OWASP CRS / Coraza: SecLang engines behind Nginx/Apache/Caddy/
  Traefik/Envoy; JSON audit logs are shipped to ``/api/waf/events``.
- BunkerWeb: Nginx-based WAF with a Lua plugin surface; ModSecurity JSON audit
  logs or the plugin log hook are shipped to AgentCapture.
- CrowdSec: IPS/behavior engine; HTTP notifications carry alert JSON and a
  bouncer (or custom remediation) enforces decisions.
- SamWaf: self-contained reverse-proxy WAF; WebLog JSON via Kafka/log file
  (or OpenAPI log query) is shipped to AgentCapture.
- BT-WAF (堡塔云 WAF): OpenResty/Lua reverse-proxy WAF; Syslog UDP JSON rows or
  the signed attack-report API are shipped to AgentCapture.
- uuWAF (南墙): Nginx/LuaJIT reverse-proxy WAF; a log_post_filter Lua plugin
  pushes JSON events (rule_id/ip/host/url/data/req) to AgentCapture.
- generic: any other WAF/gateway that can POST normalized JSON events.

Everything in this module is intentionally dependency-light and reusable by
the admin page, the ingest API and the standalone log shipper script.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.event import Event
from app.models.system_setting import SystemSetting
from app.services.edge_decision import add_block, normalize_ip, serialize_block
from app.services.events import create_event
from app.services.intel import is_ip_whitelisted

DEFAULT_LOGIN_PATHS = (
    "/admin,/login,/signin,/wp-login.php,/user/login,/api/login,/oauth/token"
)

# SystemSetting keys editable from the admin page.
WAF_SETTING_KEYS = (
    "waf_ingest_enabled",
    "waf_auto_steer_enabled",
    "waf_bruteforce_threshold",
    "waf_bruteforce_window_seconds",
    "waf_lure_ttl_seconds",
    "waf_lure_target",
    "waf_login_paths",
)

_CAP_CONFIG = "config"
_CAP_INGEST = "log_ingest"
_CAP_BRUTE = "login_bruteforce"
_CAP_STEER = "edge_steer"
_CAP_ENFORCE = "native_enforce"


@dataclass(frozen=True)
class WafAdapter:
    key: str
    name: str
    name_en: str
    kind: str
    kind_en: str
    deployment: str
    deployment_en: str
    capabilities: tuple[str, ...]
    log_sources: str
    log_sources_en: str
    limitation: str
    limitation_en: str


ADAPTERS: dict[str, WafAdapter] = {
    "safeline": WafAdapter(
        key="safeline",
        name="雷池 SafeLine WAF",
        name_en="SafeLine WAF",
        kind="反向代理 WAF",
        kind_en="Reverse-proxy WAF",
        deployment="SafeLine 站点直接对外 + OpenAPI（无需额外 Edge；Edge Router 可选）",
        deployment_en="SafeLine site as the public entry + OpenAPI (no extra Edge; Edge Router optional)",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_ENFORCE, _CAP_STEER),
        log_sources="OpenAPI /api/open/records、Syslog JSON、DetectLog JSON、访问日志（登录失败）",
        log_sources_en="OpenAPI /api/open/records, Syslog JSON, DetectLog JSON, access log (login failures)",
        limitation="开源版站点只有单 upstream 和 location ^~ /；封禁走 /api/open/policy，按 IP 透明牵引通过站点 custom_location 写入（SafeLine CE 9.2.7 内部接口，升级需复验）；被 steer 的 IP 仍经过 WAF 检测。",
        limitation_en="The open-source site model supports one upstream and location ^~ / only; blocking uses /api/open/policy, while per-IP transparent steering writes the site custom_location (an internal SafeLine CE 9.2.7 API, re-verify after upgrades); steered IPs still pass WAF inspection.",
    ),
    "modsecurity": WafAdapter(
        key="modsecurity",
        name="ModSecurity + OWASP CRS",
        name_en="ModSecurity + OWASP CRS",
        kind="SecLang WAF 引擎",
        kind_en="SecLang WAF engine",
        deployment="Nginx/Apache 连接器 + Edge Router",
        deployment_en="Nginx/Apache connector + Edge Router",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="JSON audit log（SecAuditLogFormat JSON）",
        log_sources_en="JSON audit log (SecAuditLogFormat JSON)",
        limitation="无内置挑战/动态上游；路由和分流由连接器与前置 Edge 完成。",
        limitation_en="No built-in challenge or dynamic upstream; routing/steering stays in the connector and fronting Edge.",
    ),
    "coraza": WafAdapter(
        key="coraza",
        name="Coraza WAF",
        name_en="Coraza WAF",
        kind="SecLang WAF 引擎",
        kind_en="SecLang WAF engine",
        deployment="Caddy/Traefik/Envoy/Nginx 连接器 + Edge Router",
        deployment_en="Caddy/Traefik/Envoy/Nginx connector + Edge Router",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="JSON/JsonLegacy/OCSF audit log、Syslog、HTTPS",
        log_sources_en="JSON/JsonLegacy/OCSF audit log, Syslog, HTTPS",
        limitation="无原生 challenge/动态上游；需连接器 + Edge Router，插件为编译期 Go 插件。",
        limitation_en="No native challenge or dynamic upstream; needs connector + Edge Router; extensions are compiled Go plugins.",
    ),
    "bunkerweb": WafAdapter(
        key="bunkerweb",
        name="BunkerWeb",
        name_en="BunkerWeb",
        kind="Nginx + WAF 平台",
        kind_en="Nginx + WAF platform",
        deployment="BunkerWeb 自定义 Lua 插件 + Edge Router",
        deployment_en="BunkerWeb custom Lua plugin + Edge Router",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="ModSecurity JSON audit log / Lua log hook",
        log_sources_en="ModSecurity JSON audit log / Lua log hook",
        limitation="原生 webhook 只发送 markdown 且无鉴权；结构化接入应使用自定义插件或 JSON audit 日志。",
        limitation_en="The stock webhook is markdown-only and unauthenticated; use a custom plugin or JSON audit log for structured ingest.",
    ),
    "crowdsec": WafAdapter(
        key="crowdsec",
        name="CrowdSec",
        name_en="CrowdSec",
        kind="IPS / 行为引擎",
        kind_en="IPS / behavior engine",
        deployment="CrowdSec + Nginx/OpenResty bouncer + Edge Router",
        deployment_en="CrowdSec + Nginx/OpenResty bouncer + Edge Router",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="HTTP notification / LAPI alerts",
        log_sources_en="HTTP notification / LAPI alerts",
        limitation="不是代理/WAF；需 bouncer 或自定义 remediation 执行封禁/挑战，Edge Router 负责动态 steer。",
        limitation_en="Not a proxy/WAF; a bouncer or custom remediation enforces bans/challenges, while the Edge Router handles dynamic steer.",
    ),
    "samwaf": WafAdapter(
        key="samwaf",
        name="SamWaf",
        name_en="SamWaf",
        kind="反向代理 WAF",
        kind_en="Reverse-proxy WAF",
        deployment="SamWaf 直接对外 + Kafka/日志文件 JSON；Edge Router 可选",
        deployment_en="SamWaf as the public entry + Kafka/log-file JSON; Edge Router optional",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="WebLog JSON（Kafka 日志导出、日志文件自定义 JSON 模板、OpenAPI 日志查询）",
        log_sources_en="WebLog JSON (Kafka log export, custom JSON log-file template, OpenAPI log query)",
        limitation="Webhook 通知模板只提供 Title/Content 等摘要变量，结构化接入应使用 Kafka 或日志文件 JSON；无内置挑战/动态上游，透明牵引由 Edge Router 完成。",
        limitation_en="The webhook notification template only exposes summary variables such as Title/Content; use Kafka or log-file JSON for structured ingest. No built-in challenge or dynamic upstream; transparent steering is handled by the Edge Router.",
    ),
    "btwaf": WafAdapter(
        key="btwaf",
        name="堡塔云 WAF（BT-WAF）",
        name_en="BT-WAF (aaPanel Cloud WAF)",
        kind="OpenResty + Lua WAF",
        kind_en="OpenResty + Lua WAF",
        deployment="BT-WAF 直接对外 + Syslog UDP JSON / 攻击报表 API；Edge Router 可选",
        deployment_en="BT-WAF as the public entry + Syslog UDP JSON / attack report API; Edge Router optional",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="Syslog UDP JSON（totla_log 行）、/api/report/attack_report_log",
        log_sources_en="Syslog UDP JSON (totla_log rows), /api/report/attack_report_log",
        limitation="攻击报表 API 需要 waf_request_time/waf_request_token 签名与 IP 白名单；Syslog 为单行 JSON；透明牵引由 Edge Router 完成。",
        limitation_en="The attack report API requires waf_request_time/waf_request_token signatures and an IP allowlist; Syslog emits one JSON object per datagram; transparent steering is handled by the Edge Router.",
    ),
    "uuwaf": WafAdapter(
        key="uuwaf",
        name="南墙 uuWAF",
        name_en="UUSEC WAF (uuWAF)",
        kind="Nginx + LuaJIT WAF",
        kind_en="Nginx + LuaJIT WAF",
        deployment="uuWAF 直接对外 + Lua 插件日志（JSONL/HTTP/Kafka）；Edge Router 可选",
        deployment_en="uuWAF as the public entry + Lua plugin log (JSONL/HTTP/Kafka); Edge Router optional",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="Lua 插件 log_post_filter JSON（rule_id/ip/host/url/data/req）",
        log_sources_en="Lua plugin log_post_filter JSON (rule_id/ip/host/url/data/req)",
        limitation="原生日志主要写库；结构化接入推荐自定义 log_post_filter 插件推送 JSON；透明牵引由 Edge Router 完成。",
        limitation_en="Native logs are primarily database-backed; structured ingest should use a custom log_post_filter plugin that pushes JSON; transparent steering is handled by the Edge Router.",
    ),
    "sangfor_ad": WafAdapter(
        key="sangfor_ad",
        name="深信服 AD 应用交付（负载均衡）",
        name_en="Sangfor AD (Application Delivery)",
        kind="负载均衡 / ADC",
        kind_en="Load balancer / ADC",
        deployment="AD 直接对外 + 原生 REST API（/api/ad/v3）；日志经 Syslog 转发；Edge Router 可选",
        deployment_en="AD as the public entry + native REST API (/api/ad/v3); logs via Syslog; Edge Router optional",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_ENFORCE, _CAP_STEER),
        log_sources="Syslog（服务/告警日志，经 scripts/waf_log_shipper.py）；原生 API 不提供攻击日志查询",
        log_sources_en="Syslog (service/alert logs via scripts/waf_log_shipper.py); the native API does not expose attack-log queries",
        limitation="按源 IP 的 DNAT 牵引（保留原始 URL/Host）与 ACL 封禁依赖 AD 7.x REST API 与账号权限；日志需 Syslog 转发，适配器不轮询攻击日志。",
        limitation_en="Per-source-IP DNAT steering (preserving original URL/Host) and ACL blocking depend on the AD 7.x REST API and account permissions; logs require Syslog forwarding and the adapter does not poll attack logs.",
    ),
    "sangfor_af": WafAdapter(
        key="sangfor_af",
        name="深信服 AF 下一代防火墙",
        name_en="Sangfor AF Next-Generation Firewall",
        kind="下一代防火墙",
        kind_en="Next-generation firewall",
        deployment="AF 直接对外 + 原生 REST API（/api/v1/namespaces/{namespace}）；日志经 Syslog 转发；Edge Router 可选",
        deployment_en="AF as the public entry + native REST API (/api/v1/namespaces/{namespace}); logs via Syslog; Edge Router optional",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_ENFORCE, _CAP_STEER),
        log_sources="Syslog（防火墙日志，经 scripts/waf_log_shipper.py）；原生 API 不提供攻击日志查询",
        log_sources_en="Syslog (firewall logs via scripts/waf_log_shipper.py); the native API does not expose attack-log queries",
        limitation="原生封禁走黑白名单（描述前缀 agentcapture:），无按源 IP 透明牵引接口，steer 条目降级为封禁（透明牵引由 AD / Edge Router 完成）；日志需 Syslog 转发，适配器不轮询攻击日志。",
        limitation_en="Native blocking uses the IP blacklist (description prefix agentcapture:); there is no per-source-IP transparent steering API, so steer entries fall back to blocks (use AD or the Edge Router for transparent steering); logs require Syslog forwarding and the adapter does not poll attack logs.",
    ),
    "generic": WafAdapter(
        key="generic",
        name="通用 WAF / 网关",
        name_en="Generic WAF / Gateway",
        kind="通用适配",
        kind_en="Generic adapter",
        deployment="任意网关 + Edge Router",
        deployment_en="Any gateway + Edge Router",
        capabilities=(_CAP_CONFIG, _CAP_INGEST, _CAP_BRUTE, _CAP_STEER),
        log_sources="标准化 JSON（POST /api/waf/events）",
        log_sources_en="Normalized JSON (POST /api/waf/events)",
        limitation="需要网关/采集器按统一字段推送事件。",
        limitation_en="The gateway/collector must push events using the normalized fields.",
    ),
}

_KIND_LABELS = {
    "waf": "WAF",
    "ips": "IPS",
    "generic": "Generic",
}
_CAP_LABELS = {
    "zh": {
        _CAP_CONFIG: "配置生成",
        _CAP_INGEST: "日志接入",
        _CAP_BRUTE: "登录爆破联动",
        _CAP_STEER: "Edge steer",
        _CAP_ENFORCE: "原生封禁/牵引",
    },
    "en": {
        _CAP_CONFIG: "Config artifacts",
        _CAP_INGEST: "Log ingest",
        _CAP_BRUTE: "Bruteforce detection",
        _CAP_STEER: "Edge steer",
        _CAP_ENFORCE: "Native block/steer",
    },
}


def list_adapters(lang: str = "zh") -> list[dict[str, Any]]:
    en = lang == "en"
    out = []
    for key, a in ADAPTERS.items():
        out.append({
            "key": key,
            "name": a.name_en if en else a.name,
            "kind": a.kind_en if en else a.kind,
            "deployment": a.deployment_en if en else a.deployment,
            "capabilities": [_CAP_LABELS["en" if en else "zh"].get(c, c) for c in a.capabilities],
            "log_sources": a.log_sources_en if en else a.log_sources,
            "limitation": a.limitation_en if en else a.limitation,
        })
    return out


def adapter_public(key: str, lang: str = "zh") -> dict[str, Any]:
    if key not in ADAPTERS:
        raise ValueError(f"unknown WAF adapter: {key}")
    for item in list_adapters(lang):
        if item["key"] == key:
            return item
    raise ValueError(f"unknown WAF adapter: {key}")


# ---------------------------------------------------------------------------
# Settings (SystemSetting overrides, env defaults)
# ---------------------------------------------------------------------------

def _setting_row(db: Session, key: str) -> str | None:
    row = db.get(SystemSetting, key)
    if row is None:
        return None
    return row.value if row.value is not None else ""


def _setting_bool(db: Session, key: str, default: bool) -> bool:
    raw = _setting_row(db, key)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _setting_int(db: Session, key: str, default: int, low: int, high: int) -> int:
    raw = _setting_row(db, key)
    if raw is None or raw.strip() == "":
        return max(low, min(high, int(default)))
    try:
        value = int(float(raw.strip()))
    except (TypeError, ValueError):
        value = int(default)
    return max(low, min(high, value))


def _setting_str(db: Session, key: str, default: str) -> str:
    raw = _setting_row(db, key)
    if raw is None:
        return default
    return raw.strip()


def get_waf_settings(db: Session) -> dict[str, Any]:
    cfg = get_settings()
    target = _setting_str(db, "waf_lure_target", cfg.waf_lure_target or "")
    if not target:
        target = (cfg.edge_steer_target or "").strip()
    login_paths = _setting_str(db, "waf_login_paths", cfg.waf_login_paths or DEFAULT_LOGIN_PATHS)
    if not login_paths:
        login_paths = DEFAULT_LOGIN_PATHS
    return {
        "enabled": _setting_bool(db, "waf_ingest_enabled", bool(cfg.waf_ingest_enabled)),
        "auto_steer": _setting_bool(
            db, "waf_auto_steer_enabled", bool(cfg.waf_auto_steer_enabled)
        ),
        "threshold": _setting_int(
            db, "waf_bruteforce_threshold", int(cfg.waf_bruteforce_threshold or 5), 1, 1000
        ),
        "window_seconds": _setting_int(
            db,
            "waf_bruteforce_window_seconds",
            int(cfg.waf_bruteforce_window_seconds or 60),
            5,
            86400,
        ),
        "ttl_seconds": _setting_int(
            db, "waf_lure_ttl_seconds", int(cfg.waf_lure_ttl_seconds or 600), 1, 86400
        ),
        "target": target[:255],
        "login_paths": login_paths[:256],
        "max_batch": max(1, int(cfg.waf_max_batch or 200)),
    }


def save_waf_settings(db: Session, values: dict[str, Any], actor: str = "admin") -> dict[str, Any]:
    cfg = get_settings()
    threshold = max(1, min(1000, int(values.get("threshold") or cfg.waf_bruteforce_threshold or 5)))
    window = max(
        5, min(86400, int(values.get("window_seconds") or cfg.waf_bruteforce_window_seconds or 60))
    )
    ttl = max(1, min(86400, int(values.get("ttl_seconds") or cfg.waf_lure_ttl_seconds or 600)))
    target = str(values.get("target") or "").strip()[:255]
    login_paths = str(values.get("login_paths") or "").strip()[:256] or DEFAULT_LOGIN_PATHS
    enabled = "1" if bool(values.get("enabled")) else "0"
    auto_steer = "1" if bool(values.get("auto_steer")) else "0"
    stored = {
        "waf_ingest_enabled": enabled,
        "waf_auto_steer_enabled": auto_steer,
        "waf_bruteforce_threshold": str(threshold),
        "waf_bruteforce_window_seconds": str(window),
        "waf_lure_ttl_seconds": str(ttl),
        "waf_lure_target": target,
        "waf_login_paths": login_paths,
    }
    now = datetime.now(UTC)
    for key, value in stored.items():
        row = db.get(SystemSetting, key)
        if row is None:
            row = SystemSetting(key=key)
            db.add(row)
        row.value = value
        row.updated_by = (actor or "admin")[:64]
        row.updated_at = now
    db.commit()
    return get_waf_settings(db)


def parse_login_paths(value: str | None) -> tuple[str, ...]:
    raw = (value or "").strip() or DEFAULT_LOGIN_PATHS
    out: list[str] = []
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        if not p.startswith("/"):
            p = "/" + p
        out.append(p.lower().rstrip("*"))
    return tuple(dict.fromkeys(out)) or tuple(DEFAULT_LOGIN_PATHS.split(","))


# ---------------------------------------------------------------------------
# Log normalization
# ---------------------------------------------------------------------------

def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _s(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False)[:2000]
        except (TypeError, ValueError):
            return default
    return str(value).strip()


def _first(d: dict, *keys: str, default: Any = "") -> Any:
    for key in keys:
        if key in d and d.get(key) not in (None, ""):
            return d.get(key)
    return default


def _nested(d: dict, *path: str, default: Any = "") -> Any:
    cur: Any = d
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur.get(key)
    return cur if cur is not None else default


def _meta_dict(value: Any) -> dict:
    if isinstance(value, dict):
        return value
    out: dict[str, Any] = {}
    for item in _list(value):
        if isinstance(item, dict) and item.get("key") is not None:
            out[str(item.get("key"))] = item.get("value")
    return out


def _headers_dict(value: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for k, v in list(value.items())[:40]:
            out[str(k)[:80]] = _s(v)[:2048]
        return out
    if isinstance(value, list):
        for item in value[:40]:
            if isinstance(item, dict):
                k = item.get("name") or item.get("key")
                if k is not None:
                    out[str(k)[:80]] = _s(item.get("value"))[:2048]
    return out


def _parse_header_string(value: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in str(value or "").splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        if key:
            out[key[:80]] = val.strip()[:2048]
    return out


def _split_path_query(value: Any) -> tuple[str, str]:
    text = str(value or "/").strip() or "/"
    if "?" in text:
        path, query = text.split("?", 1)
        return path or "/", query
    return text, ""


def _parse_raw_request(value: Any) -> tuple[str, str, str, str]:
    """Best-effort parser for a raw HTTP request captured by a WAF plugin."""
    lines = str(value or "").splitlines()
    method = path = host = ua = ""
    if lines:
        parts = lines[0].split()
        if len(parts) >= 2:
            method = parts[0].upper()
            path = parts[1]
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        if key == "host":
            host = val.strip()
        elif key == "user-agent":
            ua = val.strip()
    return method, path, host, ua


def _parse_raw(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            obj = json.loads(text)
            return obj if isinstance(obj, dict) else {"value": obj}
        except (TypeError, ValueError):
            return {"message": text[:4000]}
    return {}


def _normalize_action(value: Any, *, default: str = "allow") -> str:
    if isinstance(value, bool):
        return "block" if value else "allow"
    if isinstance(value, (int, float)):
        # SafeLine uses integer action flags; non-zero means a disruptive action.
        return "block" if value else "allow"
    text = _s(value).lower()
    if not text:
        return default
    if any(k in text for k in ("deny", "block", "drop", "reject", "ban", "403", "拦截", "阻断", "阻止", "封禁", "拒绝")):
        return "block"
    if any(k in text for k in ("challenge", "captcha", "验证", "挑战")):
        return "challenge"
    if any(k in text for k in ("allow", "pass", "log", "ignore", "200", "放行", "通过", "观察")):
        return "allow"
    return default


def _path_matches(path: str, login_paths: tuple[str, ...]) -> bool:
    p = (path or "/").split("?", 1)[0].lower()
    for prefix in login_paths:
        if p == prefix or p.startswith(prefix + "/"):
            return True
        if prefix.endswith("/") and p.startswith(prefix):
            return True
    return False


_LOGIN_WORDS = (
    "brute", "bruteforce", "brute-force", "brute_force", "credential",
    "login", "signin", "sign-in", "auth failure", "failed login",
    "爆破", "暴力破解", "撞库", "登录失败",
)


def _looks_like_login_failure(
    path: str,
    status_code: int,
    attack_type: str,
    rule_id: str,
    message: str,
    login_paths: tuple[str, ...],
) -> bool:
    blob = f"{attack_type} {rule_id} {message}".lower()
    keyword = any(word in blob for word in _LOGIN_WORDS)
    on_login_path = _path_matches(path, login_paths)
    return bool(
        (keyword and (on_login_path or status_code in (401, 403, 429)))
        or (on_login_path and status_code in (401, 403, 429))
    )


def _normalize_common(
    *,
    adapter: str,
    src_ip: str,
    host: str,
    path: str,
    query: str,
    method: str,
    status_code: int,
    headers: dict[str, str],
    user_agent: str,
    rule_id: str,
    attack_type: str,
    action: str,
    message: str,
    timestamp: Any,
    login_paths: tuple[str, ...],
    explicit_login_failure: bool = False,
) -> dict[str, Any]:
    raw_ip = (src_ip or "").strip()
    try:
        ip = normalize_ip(raw_ip) if raw_ip else ""
    except ValueError:
        ip = raw_ip[:128]
    status = 0
    try:
        status = int(status_code or 0)
    except (TypeError, ValueError):
        status = 0
    p = (path or "/").strip() or "/"
    if len(p) > 512:
        p = p[:512]
    action_n = _normalize_action(action, default="block" if attack_type else "allow")
    is_login = bool(explicit_login_failure) or _looks_like_login_failure(
        p, status, attack_type, rule_id, message, login_paths
    )
    return {
        "adapter": adapter,
        "src_ip": ip,
        "host": (host or "").strip()[:255],
        "path": p,
        "query": (query or "").strip()[:512],
        "method": (method or "GET").upper()[:16],
        "status_code": status,
        "headers": headers,
        "user_agent": (user_agent or headers.get("user-agent") or headers.get("User-Agent") or "")[:2000],
        "rule_id": (rule_id or "").strip()[:200],
        "attack_type": (attack_type or "").strip()[:120],
        "action": action_n,
        "message": (message or "").strip()[:1000],
        "timestamp": timestamp,
        "is_login_failure": is_login,
    }


def _parse_safeline(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    d = _dict(raw.get("detect_log")) or raw
    # /api/open/events may return aggregated node rows; keep them usable.
    node = _dict(d.get("node")) if d.get("node") else {}
    headers = _headers_dict(_first(d, "req_header", "headers", "request_headers", default={}))
    status = _first(d, "status_code", "status", default=0)
    host = _first(d, "host", "domain", default="")
    path = _first(d, "url_path", "path", "uri", default="/")
    attack = _first(d, "attack_type", "attack", "module", default="")
    if isinstance(attack, (int, float)):
        attack = str(int(attack))
    rule = _first(d, "rule_id", "ruleId", "event_id", default="")
    action = _first(d, "action", "decision", default="block" if rule else "allow")
    return _normalize_common(
        adapter="safeline",
        src_ip=_first(d, "src_ip", "socket_ip", "ip", "client_ip", default=_first(node, "ip", default="")),
        host=host,
        path=str(path),
        query=_first(d, "query_string", "query", default=""),
        method=_first(d, "method", "http_method", default="GET"),
        status_code=status,
        headers=headers,
        user_agent=_first(d, "user_agent", "ua", default=headers.get("user-agent", "")),
        rule_id=str(rule),
        attack_type=str(attack),
        action=str(action),
        message=_first(d, "reason", "message", "payload", default=""),
        timestamp=_first(d, "timestamp", "time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(d.get("login_failure") or d.get("is_login_failure")),
    )


def _parse_modsec(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    tx = _dict(raw.get("transaction")) or raw
    req = _dict(tx.get("request")) or _dict(raw.get("request"))
    rsp = _dict(tx.get("response")) or _dict(raw.get("response"))
    headers = _headers_dict(req.get("headers") or tx.get("headers") or {})
    msgs = _list(tx.get("messages")) or _list(raw.get("messages"))
    first = _dict(msgs[0]) if msgs else {}
    details = _dict(first.get("details")) or _dict(first.get("rule"))
    rule_id = _first(details, "ruleId", "rule_id", "id", default=_first(first, "ruleId", "id", default=""))
    message = _first(first, "message", "msg", default=_first(details, "msg", "message", default=""))
    attack_type = _first(details, "attack_type", "tags", default=_first(first, "tags", default=""))
    if isinstance(attack_type, list):
        attack_type = ",".join(str(x) for x in attack_type[:4])
    host = _first(tx, "host", default=_first(req, "host", default=""))
    if not host:
        host = headers.get("host") or headers.get("Host") or ""
    action = _first(tx, "action", "decision", default="")
    if not action:
        action = "block" if (tx.get("is_interrupted") or raw.get("is_interrupted")) else "allow"
    if action in ("", None):
        action = "block" if rule_id else "allow"
    return _normalize_common(
        adapter="modsecurity",
        src_ip=_first(tx, "client_ip", "client_ipv6", default=_first(raw, "client_ip", "src_ip", default="")),
        host=str(host),
        path=_first(req, "uri", "path", default=_first(raw, "uri", "path", default="/")),
        query=_first(req, "query", "query_string", default=_first(raw, "query", default="")),
        method=_first(req, "method", default=_first(raw, "method", default="GET")),
        status_code=_first(rsp, "status", default=_first(raw, "status", "status_code", default=0)),
        headers=headers,
        user_agent=_first(req, "user_agent", default=headers.get("user-agent", headers.get("User-Agent", ""))),
        rule_id=str(rule_id),
        attack_type=str(attack_type),
        action=str(action),
        message=str(message),
        timestamp=_first(tx, "time_stamp", "timestamp", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(raw.get("login_failure") or tx.get("login_failure")),
    )


def _parse_coraza(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    out = _parse_modsec(raw, login_paths)
    out["adapter"] = "coraza"
    return out


def _parse_bunkerweb(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    if isinstance(raw.get("transaction"), dict):
        out = _parse_modsec(raw, login_paths)
        out["adapter"] = "bunkerweb"
        return out
    headers = _headers_dict(raw.get("headers") or raw.get("request_headers") or {})
    return _normalize_common(
        adapter="bunkerweb",
        src_ip=_first(raw, "client_ip", "src_ip", "ip", "remote_addr", default=""),
        host=_first(raw, "host", "server_name", default=headers.get("host", "")),
        path=_first(raw, "uri", "path", "request_uri", default="/"),
        query=_first(raw, "query", "args", default=""),
        method=_first(raw, "method", "request_method", default="GET"),
        status_code=_first(raw, "status", "status_code", default=0),
        headers=headers,
        user_agent=_first(raw, "user_agent", "ua", default=headers.get("user-agent", "")),
        rule_id=_first(raw, "rule_id", "ruleId", default=""),
        attack_type=_first(raw, "attack_type", "reason", default=""),
        action=_first(raw, "action", "decision", default="allow"),
        message=_first(raw, "message", "reason", "detail", default=""),
        timestamp=_first(raw, "timestamp", "time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(raw.get("login_failure") or raw.get("is_login_failure")),
    )


def _parse_crowdsec(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    source = _dict(raw.get("source"))
    meta = _meta_dict(raw.get("meta"))
    decisions = _list(raw.get("decisions"))
    decision = _dict(decisions[0]) if decisions else {}
    scenario = _first(raw, "scenario", "rule_id", default="")
    action = _first(decision, "type", "action", default="")
    if not action:
        action = "block" if decisions else "allow"
    path = _first(meta, "http_path", "path", "uri", default=_first(raw, "path", "uri", default="/"))
    status = _first(meta, "http_status", "status", default=_first(raw, "status", "status_code", default=0))
    host = _first(meta, "target_host", "host", "domain", default=_first(raw, "host", default=""))
    return _normalize_common(
        adapter="crowdsec",
        src_ip=_first(source, "ip", "value", default=_first(raw, "src_ip", "ip", default="")),
        host=str(host),
        path=str(path),
        query=_first(meta, "http_query", "query", default=""),
        method=_first(meta, "http_method", "method", default="GET"),
        status_code=status,
        headers={},
        user_agent=_first(meta, "http_user_agent", "user_agent", default=""),
        rule_id=str(scenario),
        attack_type=str(scenario),
        action=str(action),
        message=_first(raw, "message", "scenario", default=str(scenario)),
        timestamp=_first(raw, "created_at", "timestamp", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(raw.get("login_failure") or raw.get("is_login_failure")),
    )


def _parse_samwaf(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    d = raw
    for wrapper in ("weblog", "web_log", "web_logs"):
        if isinstance(raw.get(wrapper), dict):
            d = raw[wrapper]
            break
    headers = _headers_dict(d.get("headers") or {})
    if not headers:
        headers = _parse_header_string(_first(d, "header", "req_header", "request_headers", default=""))
    path_raw = _first(d, "url", "path", "uri", default="/")
    path, split_query = _split_path_query(path_raw)
    query = _first(d, "raw_query", "query", "query_string", default=split_query)
    rule = _first(d, "rule", "rule_id", "rule_name", default="")
    attack = _first(d, "attack_type", "attack", default=rule)
    message = _first(d, "message", "msg", "match_detail", default=rule)
    return _normalize_common(
        adapter="samwaf",
        src_ip=_first(d, "src_ip", "client_ip", "ip", "remote_addr", default=""),
        host=_first(d, "host", "domain", default=headers.get("host", headers.get("Host", ""))),
        path=path,
        query=query,
        method=_first(d, "method", default="GET"),
        status_code=_first(d, "status_code", "status", default=0),
        headers=headers,
        user_agent=_first(d, "user_agent", "ua", default=headers.get("user-agent", headers.get("User-Agent", ""))),
        rule_id=str(rule),
        attack_type=str(attack),
        action=_first(d, "action", "decision", default=""),
        message=str(message),
        timestamp=_first(d, "create_time", "timestamp", "time", "unix_add_time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(d.get("login_failure") or d.get("is_login_failure")),
    )


def _parse_btwaf(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    d = _dict(raw.get("data")) or raw
    headers = _headers_dict(d.get("headers") or {})
    if not headers:
        headers = _parse_header_string(_first(d, "header", "req_header", default=""))
    path_raw = _first(d, "uri", "path", "request_uri", "url", default="/")
    path, split_query = _split_path_query(path_raw)
    query = _first(d, "query", "query_string", default=split_query)
    risk = _first(d, "risk_type", "attack_type", "attack", default="")
    rule = _first(d, "filter_rule", "rule_id", "ruleId", "rule", default="")
    action = _first(d, "action", "decision", default="")
    return _normalize_common(
        adapter="btwaf",
        src_ip=_first(d, "ip", "src_ip", "client_ip", "remote_addr", default=""),
        host=_first(d, "server_name", "host", "domain", default=headers.get("host", headers.get("Host", ""))),
        path=path,
        query=query,
        method=_first(d, "method", default="GET"),
        status_code=_first(d, "status_code", "status", default=0),
        headers=headers,
        user_agent=_first(d, "user_agent", "ua", default=headers.get("user-agent", headers.get("User-Agent", ""))),
        rule_id=str(rule),
        attack_type=str(risk),
        action=str(action),
        message=str(_first(d, "message", "msg", "risk_type", default=risk)),
        timestamp=_first(d, "time", "timestamp", "create_time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(d.get("login_failure") or d.get("is_login_failure")),
    )


def _parse_uuwaf(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    d = raw
    for wrapper in ("event", "log"):
        if isinstance(raw.get(wrapper), dict):
            d = raw[wrapper]
            break
    headers = _headers_dict(d.get("headers") or {})
    req_method, req_path, req_host, req_ua = _parse_raw_request(_first(d, "req", "request", "raw_request", default=""))
    path_raw = _first(d, "url", "uri", "path", "request_uri", default=req_path or "/")
    path, split_query = _split_path_query(path_raw)
    query = _first(d, "query", "query_string", default=split_query)
    rule = _first(d, "rule_id", "ruleId", "rule", default="")
    message = _first(d, "data", "exploit", "message", "msg", "attack_type", default="")
    attack = _first(d, "attack_type", "attack", default=message)
    action = _first(d, "action", "decision", default="")
    if not action and (rule or message):
        action = "block"
    return _normalize_common(
        adapter="uuwaf",
        src_ip=_first(d, "ip", "src_ip", "client_ip", "remote_addr", default=""),
        host=_first(d, "host", "domain", default=req_host or headers.get("host", headers.get("Host", ""))),
        path=path,
        query=query,
        method=_first(d, "method", default=req_method or "GET"),
        status_code=_first(d, "status_code", "status", default=0),
        headers=headers,
        user_agent=_first(d, "user_agent", "ua", default=req_ua or headers.get("user-agent", headers.get("User-Agent", ""))),
        rule_id=str(rule),
        attack_type=str(attack),
        action=str(action),
        message=str(message),
        timestamp=_first(d, "create_at", "create_time", "updated_at", "timestamp", "time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(d.get("login_failure") or d.get("is_login_failure")),
    )


def _parse_sangfor_common(adapter: str, raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    """Parse Sangfor AF/AD syslog JSON or CEF/key-value lines."""
    d = raw
    for wrapper in ("event", "log", "data"):
        if isinstance(raw.get(wrapper), dict):
            d = raw[wrapper]
            break
    fields = dict(d)
    text = str(fields.get("message") or raw.get("message") or "")
    if text and not any(k in fields for k in ("src_ip", "srcIP", "sip", "source_ip", "client_ip", "ip")):
        for key, value in re.findall(r"([A-Za-z_][A-Za-z0-9_.-]*)=(\"[^\"]*\"|'[^']*'|\S+)", text):
            fields.setdefault(key, value.strip("\"'"))
    headers = _headers_dict(fields.get("headers") or {})
    path_raw = _first(fields, "url", "uri", "path", "request_url", "http_url", "request_uri", "request", default="/")
    path, split_query = _split_path_query(path_raw)
    query = _first(fields, "query", "query_string", "raw_query", default=split_query)
    rule = _first(fields, "rule_id", "ruleId", "rule", "sid", "signature", "module", "cs1", default="")
    attack = _first(fields, "attack_type", "attack", "threat", "category", "event_type", default="")
    action = _first(fields, "action", "act", "decision", default="")
    message = _first(fields, "msg", "reason", "detail", "description", "message", default="")
    return _normalize_common(
        adapter=adapter,
        src_ip=_first(fields, "src_ip", "srcIP", "sip", "source_ip", "client_ip", "src", "ip", default=""),
        host=_first(fields, "host", "domain", "dhost", "server_name", "vhost", "vs_name", default=headers.get("host", headers.get("Host", ""))),
        path=path,
        query=query,
        method=_first(fields, "method", "request_method", "requestMethod", default="GET"),
        status_code=_first(fields, "status_code", "status", default=0),
        headers=headers,
        user_agent=_first(fields, "user_agent", "ua", "requestClientApplication", default=headers.get("user-agent", headers.get("User-Agent", ""))),
        rule_id=str(rule),
        attack_type=str(attack),
        action=str(action),
        message=str(message),
        timestamp=_first(fields, "timestamp", "time", "rt", "start", "create_time", "create_at", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(fields.get("login_failure") or fields.get("is_login_failure")),
    )


def _parse_sangfor_ad(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    return _parse_sangfor_common("sangfor_ad", raw, login_paths)


def _parse_sangfor_af(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    return _parse_sangfor_common("sangfor_af", raw, login_paths)


def _parse_generic(raw: dict, login_paths: tuple[str, ...]) -> dict[str, Any]:
    headers = _headers_dict(raw.get("headers") or {})
    return _normalize_common(
        adapter="generic",
        src_ip=_first(raw, "src_ip", "client_ip", "ip", "remote_addr", default=""),
        host=_first(raw, "host", "domain", "site", default=headers.get("host", "")),
        path=_first(raw, "path", "uri", "url_path", "url", default="/"),
        query=_first(raw, "query", "query_string", default=""),
        method=_first(raw, "method", default="GET"),
        status_code=_first(raw, "status_code", "status", default=0),
        headers=headers,
        user_agent=_first(raw, "user_agent", "ua", default=headers.get("user-agent", "")),
        rule_id=_first(raw, "rule_id", "ruleId", default=""),
        attack_type=_first(raw, "attack_type", "attack", default=""),
        action=_first(raw, "action", "decision", default="allow"),
        message=_first(raw, "message", "reason", "detail", default=""),
        timestamp=_first(raw, "timestamp", "time", default=None),
        login_paths=login_paths,
        explicit_login_failure=bool(raw.get("login_failure") or raw.get("is_login_failure")),
    )


def normalize_event(adapter_key: str, raw: Any, *, login_paths: tuple[str, ...] | None = None) -> dict[str, Any]:
    if adapter_key not in ADAPTERS:
        raise ValueError(f"unknown WAF adapter: {adapter_key}")
    data = _parse_raw(raw)
    paths = login_paths or parse_login_paths(DEFAULT_LOGIN_PATHS)
    if adapter_key == "safeline":
        return _parse_safeline(data, paths)
    if adapter_key == "modsecurity":
        return _parse_modsec(data, paths)
    if adapter_key == "coraza":
        return _parse_coraza(data, paths)
    if adapter_key == "bunkerweb":
        return _parse_bunkerweb(data, paths)
    if adapter_key == "crowdsec":
        return _parse_crowdsec(data, paths)
    if adapter_key == "samwaf":
        return _parse_samwaf(data, paths)
    if adapter_key == "btwaf":
        return _parse_btwaf(data, paths)
    if adapter_key == "uuwaf":
        return _parse_uuwaf(data, paths)
    if adapter_key == "sangfor_ad":
        return _parse_sangfor_ad(data, paths)
    if adapter_key == "sangfor_af":
        return _parse_sangfor_af(data, paths)
    return _parse_generic(data, paths)


def sample_event(adapter_key: str) -> dict[str, Any]:
    """Small realistic sample used by the admin test button and tests."""
    if adapter_key == "safeline":
        return {
            "detect_log": {
                "event_id": "sl-test-001",
                "src_ip": "203.0.113.20",
                "host": "oa.example.com",
                "url_path": "/admin",
                "method": "POST",
                "status_code": 401,
                "attack_type": "暴力破解",
                "risk_level": 3,
                "action": "deny",
                "rule_id": "m_rule/10001",
                "timestamp": 1767225600000,
            }
        }
    if adapter_key in ("modsecurity", "coraza"):
        return {
            "transaction": {
                "client_ip": "203.0.113.21",
                "host": "oa.example.com",
                "time_stamp": "2026-01-01T00:00:00Z",
                "is_interrupted": True,
                "request": {"uri": "/admin", "method": "POST", "headers": {"Host": "oa.example.com", "User-Agent": "curl/8.0"}},
                "response": {"status": 401},
                "messages": [{
                    "message": "Login brute force detected",
                    "details": {"ruleId": "949110", "msg": "Login brute force detected", "severity": "CRITICAL"},
                }],
            }
        }
    if adapter_key == "bunkerweb":
        return {
            "client_ip": "203.0.113.22",
            "host": "oa.example.com",
            "uri": "/admin",
            "method": "POST",
            "status": 401,
            "rule_id": "modsec-949110",
            "attack_type": "brute_force",
            "action": "deny",
            "message": "login brute force",
        }
    if adapter_key == "crowdsec":
        return {
            "type": "alert",
            "scenario": "crowdsecurity/http-bf",
            "message": "login brute force",
            "source": {"ip": "203.0.113.23", "cn": "CN"},
            "decisions": [{"type": "ban", "duration": "4h"}],
            "meta": {"http_path": "/admin", "http_method": "POST", "target_host": "oa.example.com"},
        }
    if adapter_key == "samwaf":
        return {
            "src_ip": "203.0.113.25",
            "host": "oa.example.com",
            "url": "/admin",
            "raw_query": "",
            "method": "POST",
            "status_code": 401,
            "user_agent": "curl/8.0",
            "action": "阻止",
            "rule": "暴力破解",
            "risk_level": 3,
            "create_time": "2026-01-01 00:00:00",
            "req_uuid": "samwaf-test-001",
        }
    if adapter_key == "btwaf":
        return {
            "ip": "203.0.113.26",
            "server_name": "oa.example.com",
            "uri": "/admin",
            "request_uri": "/admin",
            "method": "POST",
            "action": 1,
            "risk_type": "暴力破解",
            "filter_rule": "login-brute",
            "time": 1767225600,
            "user_agent": "curl/8.0",
        }
    if adapter_key == "uuwaf":
        return {
            "ip": "203.0.113.27",
            "host": "oa.example.com",
            "url": "/admin",
            "data": "login brute force",
            "rule_id": "10001",
            "req": "POST /admin HTTP/1.1\r\nHost: oa.example.com\r\nUser-Agent: curl/8.0\r\n\r\n",
            "country": "CN",
            "create_at": "2026-01-01 00:00:00",
        }
    if adapter_key == "sangfor_ad":
        return {
            "src_ip": "203.0.113.30",
            "host": "oa.example.com",
            "url": "/admin",
            "method": "POST",
            "status_code": 401,
            "rule_id": "ad-login-fail",
            "attack_type": "brute_force",
            "action": "block",
            "message": "login failure",
            "timestamp": "2026-01-01 00:00:00",
        }
    if adapter_key == "sangfor_af":
        return {
            "src_ip": "203.0.113.31",
            "host": "oa.example.com",
            "url": "/admin",
            "method": "POST",
            "status_code": 401,
            "rule_id": "af-brute",
            "attack_type": "brute_force",
            "action": "block",
            "message": "login failure",
            "timestamp": "2026-01-01 00:00:00",
        }
    return {
        "src_ip": "203.0.113.24",
        "host": "oa.example.com",
        "path": "/admin",
        "method": "POST",
        "status_code": 401,
        "rule_id": "generic-bf",
        "attack_type": "brute_force",
        "action": "block",
        "message": "failed login",
    }


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

def _count_login_failures(db: Session, *, source_ip: str, host: str, window_seconds: int) -> int:
    if not source_ip:
        return 0
    cutoff = datetime.now(UTC) - timedelta(seconds=max(1, int(window_seconds)))
    stmt = select(func.count()).select_from(Event).where(
        Event.source_ip == source_ip,
        Event.event_type == "waf_login_failure",
        Event.created_at >= cutoff,
    )
    if host:
        stmt = stmt.where(Event.site_id == host[:64])
    return int(db.scalar(stmt) or 0)


def _safe_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in list((headers or {}).items())[:40]:
        k = str(key)[:80]
        if k.lower() in ("authorization", "cookie", "set-cookie", "x-api-key", "x-client-token"):
            out[k] = "[redacted]"
        else:
            out[k] = str(value)[:1024]
    return out


def _raw_summary(raw: Any) -> dict:
    data = _parse_raw(raw)
    text = json.dumps(data, ensure_ascii=False)
    if len(text) > 6000:
        return {"truncated": True, "preview": text[:6000]}
    return data


def ingest_events(
    db: Session,
    adapter_key: str,
    events: list[Any],
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    if adapter_key not in ADAPTERS:
        raise ValueError(f"unknown WAF adapter: {adapter_key}")
    waf_cfg = get_waf_settings(db)
    login_paths = parse_login_paths(waf_cfg["login_paths"])
    normalized: list[dict[str, Any]] = []
    accepted = 0
    login_failures = 0
    blocks: list[dict[str, Any]] = []
    steer_triggered = False
    would_steer = False
    seen_failures: dict[tuple[str, str], int] = {}

    for raw in events:
        norm = normalize_event(adapter_key, raw, login_paths=login_paths)
        normalized.append(norm)
        accepted += 1
        if not norm["is_login_failure"]:
            continue
        login_failures += 1
        key = (norm["src_ip"], norm["host"])
        seen_failures[key] = seen_failures.get(key, 0) + 1
        if dry_run:
            prior = _count_login_failures(
                db,
                source_ip=norm["src_ip"],
                host=norm["host"],
                window_seconds=waf_cfg["window_seconds"],
            )
            if waf_cfg["auto_steer"] and prior + seen_failures[key] >= waf_cfg["threshold"]:
                would_steer = True
            continue
        if not norm["src_ip"]:
            continue
        event = create_event(
            db,
            site_id=(norm["host"] or f"waf:{adapter_key}")[:64],
            session_id=f"waf:{adapter_key}:{norm['src_ip']}"[:64],
            source_ip=norm["src_ip"],
            method=norm["method"],
            path=norm["path"],
            status_code=norm["status_code"] or 401,
            event_type="waf_login_failure",
            user_agent=norm["user_agent"],
            headers_json=_safe_headers(norm["headers"]),
            payload_json={
                "adapter": adapter_key,
                "rule_id": norm["rule_id"],
                "attack_type": norm["attack_type"],
                "action": norm["action"],
                "message": norm["message"],
                "raw": _raw_summary(raw),
            },
            signals_json=[x for x in (f"waf:{adapter_key}", f"waf_rule:{norm['rule_id']}", "waf_login_failure") if x and not x.endswith(":")],
            risk_score=65,
            decision=norm["action"] if norm["action"] in ("block", "challenge", "allow") else "allow",
        )
        count = _count_login_failures(
            db,
            source_ip=norm["src_ip"],
            host=norm["host"],
            window_seconds=waf_cfg["window_seconds"],
        )
        if (
            waf_cfg["auto_steer"]
            and count >= waf_cfg["threshold"]
            and not is_ip_whitelisted(db, norm["src_ip"])
        ):
            target = waf_cfg["target"] or get_settings().edge_steer_target or ""
            action = "steer" if target else "block"
            entry = add_block(
                db,
                ip=norm["src_ip"],
                action=action,
                reason=f"waf_login_bruteforce:{count}",
                rule_id="waf:login_bruteforce",
                ttl_s=waf_cfg["ttl_seconds"],
                created_by="waf-ingest",
                meta={
                    "host": norm["host"],
                    "path": norm["path"],
                    "adapter": adapter_key,
                    "target": target,
                    "pool": "honeypot" if target else "tarpit",
                    "task_id": getattr(event, "id", None),
                },
            )
            steer_triggered = steer_triggered or action == "steer"
            blocks.append(serialize_block(entry))
        continue

    # Non-login WAF events are still recorded for visibility/attack timeline.
    if not dry_run:
        for raw, norm in zip(events, normalized):
            if norm["is_login_failure"]:
                continue
            if not norm["src_ip"]:
                continue
            create_event(
                db,
                site_id=(norm["host"] or f"waf:{adapter_key}")[:64],
                session_id=f"waf:{adapter_key}:{norm['src_ip']}"[:64],
                source_ip=norm["src_ip"],
                method=norm["method"],
                path=norm["path"],
                status_code=norm["status_code"] or 0,
                event_type="waf_event",
                user_agent=norm["user_agent"],
                headers_json=_safe_headers(norm["headers"]),
                payload_json={
                    "adapter": adapter_key,
                    "rule_id": norm["rule_id"],
                    "attack_type": norm["attack_type"],
                    "action": norm["action"],
                    "message": norm["message"],
                    "raw": _raw_summary(raw),
                },
                signals_json=[x for x in (f"waf:{adapter_key}", f"waf_rule:{norm['rule_id']}", f"waf_attack:{norm['attack_type']}") if x and not x.endswith(":")],
                risk_score=85 if norm["action"] == "block" else 55,
                decision=norm["action"],
            )

    result: dict[str, Any] = {
        "adapter": adapter_key,
        "received": len(events),
        "accepted": accepted,
        "login_failures": login_failures,
        "steer_triggered": steer_triggered,
        "would_steer": would_steer,
        "blocks": blocks,
        "dry_run": dry_run,
    }
    if dry_run:
        result["normalized"] = normalized[:20]
    return result


def list_recent_waf_events(db: Session, limit: int = 20) -> list[Event]:
    stmt = (
        select(Event)
        .where(Event.event_type.in_(("waf_event", "waf_login_failure")))
        .order_by(Event.created_at.desc(), Event.id.desc())
        .limit(max(1, min(int(limit or 20), 100)))
    )
    return list(db.scalars(stmt).all())


# ---------------------------------------------------------------------------
# Config artifacts
# ---------------------------------------------------------------------------

def _split_upstream(value: str, default_scheme: str = "https") -> tuple[str, str]:
    raw = (value or "").strip().rstrip("/")
    if raw.startswith("https://"):
        return "https", raw[len("https://"):]
    if raw.startswith("http://"):
        return "http", raw[len("http://"):]
    return default_scheme, raw


def _login_regex(login_paths: str) -> str:
    paths = parse_login_paths(login_paths)
    escaped = "|".join(re.escape(p.strip("/")) for p in paths if p.strip("/"))
    return f"^/({escaped})(/|$)" if escaped else "^/(admin|login)(/|$)"


def _edge_router_config(
    *,
    domain: str,
    waf_upstream: str,
    honeypot_upstream: str,
    edge_decision_url: str,
    login_paths: str,
) -> str:
    waf_scheme, waf_host = _split_upstream(waf_upstream, "https")
    hp_scheme, hp_host = _split_upstream(honeypot_upstream or "http://ac:48777", "http")
    return f"""# --- AgentCapture community WAF edge router (OpenResty) ---
# Normal traffic -> WAF upstream -> real business; lured/blocked IP -> AC honeypot.
# Every decision call is short-timeout and FAIL-OPEN: on error the request
# continues to the WAF upstream, so an AgentCapture outage cannot break business.
upstream waf_upstream {{
    server {waf_host or '10.0.0.10:443'};
    keepalive 64;
}}
upstream ac_honeypot {{
    server {hp_host or '10.0.0.20:48777'};
    keepalive 32;
}}

server {{
    listen 443 ssl;
    http2 on;
    server_name {domain or 'oa.example.com'};
    ssl_certificate     /etc/nginx/certs/{domain or 'oa.example.com'}.crt;
    ssl_certificate_key /etc/nginx/certs/{domain or 'oa.example.com'}.key;

    access_by_lua_block {{
        local http = require "resty.http"
        local cjson = require "cjson.safe"
        local httpc = http.new()
        httpc:set_timeout(80) -- ms; fail-open on slow/unavailable AC
        local body = cjson.encode({{
            src_ip = ngx.var.remote_addr,
            host = ngx.var.host,
            path = ngx.var.uri,
            query = ngx.var.args or "",
            method = ngx.req.get_method(),
            ua = ngx.var.http_user_agent or "",
            headers = ngx.req.get_headers(30, true),
        }})
        local res, err = httpc:request_uri("{edge_decision_url or 'http://ac:4877/api/edge/decision'}", {{
            method = "POST",
            body = body,
            headers = {{
                ["Content-Type"] = "application/json",
                ["X-Node-Token"] = os.getenv("NODE_AUTH_TOKEN") or "",
            }},
        }})
        if err or not res or res.status ~= 200 then
            return -- fail-open: normal traffic -> WAF upstream
        end
        local data = cjson.decode(res.body)
        if not data then return end
        if data.decision == "steer" then
            return ngx.exec("@ac_honeypot")
        elseif data.decision == "block" then
            return ngx.exit(403)
        end
        -- allow / challenge: keep normal WAF path (challenge can be handled by the WAF)
    }}

    location / {{
        proxy_pass {waf_scheme}://waf_upstream;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name $host;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
    }}

    location @ac_honeypot {{
        internal;
        proxy_pass {hp_scheme}://ac_honeypot;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection "";
    }}
}}
# Login paths observed by AgentCapture/WAF: {login_paths}
"""


def render_artifacts(
    adapter_key: str,
    *,
    domain: str = "oa.example.com",
    business_upstream: str = "http://10.0.0.30:80",
    waf_upstream: str = "https://10.0.0.10:443",
    honeypot_upstream: str = "http://10.0.0.20:48777",
    edge_decision_url: str = "http://ac:4877/api/edge/decision",
    ingest_url: str = "http://ac:4877/api/waf/events",
    login_paths: str = DEFAULT_LOGIN_PATHS,
    lang: str = "zh",
) -> dict[str, str]:
    if adapter_key not in ADAPTERS:
        raise ValueError(f"unknown WAF adapter: {adapter_key}")
    domain = (domain or "oa.example.com").strip()
    business_upstream = (business_upstream or "http://10.0.0.30:80").strip()
    waf_upstream = (waf_upstream or "https://10.0.0.10:443").strip()
    honeypot_upstream = (honeypot_upstream or "http://10.0.0.20:48777").strip()
    edge_decision_url = (edge_decision_url or "http://ac:4877/api/edge/decision").strip()
    ingest_url = (ingest_url or "http://ac:4877/api/waf/events").strip()
    login_paths = login_paths or DEFAULT_LOGIN_PATHS
    edge_router = _edge_router_config(
        domain=domain,
        waf_upstream=waf_upstream,
        honeypot_upstream=honeypot_upstream,
        edge_decision_url=edge_decision_url,
        login_paths=login_paths,
    )
    regex = _login_regex(login_paths)
    shipper = (
        "python3 scripts/waf_log_shipper.py "
        f"--adapter {adapter_key} --file <waf-log-file> --url {ingest_url} --token $WAF_INGEST_TOKEN"
    )
    verify = f"""# 1) push a normalized test event (dry-run does not persist or block)
curl -s -X POST {ingest_url} \\
  -H "X-WAF-Token: $WAF_INGEST_TOKEN" -H "Content-Type: application/json" \\
  -d '{{"adapter":"{adapter_key}","dry_run":true,"events":[{{"src_ip":"203.0.113.20","host":"{domain}","path":"/admin","method":"POST","status_code":401,"rule_id":"test","attack_type":"brute_force","action":"block","message":"failed login"}}]}}'
# 2) Edge decision for the same source (after threshold it should return steer)
curl -s -X POST {edge_decision_url} -H "X-Node-Token: $NODE_AUTH_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"src_ip":"203.0.113.20","host":"{domain}","path":"/admin","method":"POST"}}'"""

    native_enforcement = ""
    if adapter_key == "safeline":
        waf_config = f"""# --- SafeLine (雷池) CE 9.2.x 原生适配 ---
# SafeLine open-source site model: one server_name + one upstream + location ^~ /.
# 推荐：SafeLine 直接作为业务入口，无需额外 OpenResty Edge。
# 1) 在雷池控制台创建/保留站点：{domain} -> {business_upstream}
# 2) 生成 OpenAPI Token（系统设置 -> API Token），在 AgentCapture「WAF 适配」页填入：
#    base_url=https://<safeline>:9443, site_id=<站点 ID>, api_token=<token>
# 3) 攻击日志：AgentCapture 轮询 GET /api/open/records（X-SLCE-API-TOKEN）
# 4) 登录失败：SafeLine 默认不把 401 写入 detect log；开启站点访问日志并转发，
#    或使用 scripts/waf_log_shipper.py 转发 401 到 {ingest_url}
# 5) 封禁：AgentCapture 调 POST /api/open/policy 创建 src_ip eq <IP> 的 deny 规则
# 6) 按 IP 透明牵引：AgentCapture 调 PUT /api/open/site/<id>/nginx_config
#    写入 custom_location: if ($remote_addr = "<IP>") {{ proxy_pass <honeypot>; }}
#    注意：custom_location 为 SafeLine CE 9.2.7 内部接口，升级前复验；被 steer IP 仍经过 WAF 检测。
# 7) 可选：如仍使用 Edge Router，参考 edge_router 片段。
"""
        log_forwarding = f"""# 1) 攻击日志：AgentCapture 原生适配器轮询 SafeLine OpenAPI
curl -sk -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" \
  "https://<safeline>:9443/api/open/records?page=1&page_size=100"
# 2) 登录失败（401）访问日志 -> AgentCapture
python3 scripts/waf_log_shipper.py --adapter safeline --file <safeline-access.log> \
  --url {ingest_url} --token $WAF_INGEST_TOKEN
# 3) 或直接 POST（adapter=safeline）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{{"adapter":"safeline","events":[{{"detect_log":{{"src_ip":"203.0.113.20","host":"{domain}","url_path":"/admin","method":"POST","status_code":401,"attack_type":"暴力破解","action":"deny","rule_id":"m_rule/10001"}}}}]}}'"""
        native_enforcement = f"""# SafeLine 原生封禁/牵引（使用 X-SLCE-API-TOKEN）
# 1) 测试 Token 与站点：
curl -sk -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" \\
  "https://<safeline>:9443/api/open/site/<SITE_ID>"
# 2) 封禁 IP（custom deny policy，action=1）：
curl -sk -X POST "https://<safeline>:9443/api/open/policy" \\
  -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" -H "Content-Type: application/json" \\
  -d '{{"name":"agentcapture-block-203.0.113.20","is_enabled":true,"action":1,"log":true,"auth_source_ids":[],"pattern":[[{{"k":"src_ip","op":"eq","v":["203.0.113.20"],"sub_k":""}}]]}}'
# 3) 按 IP 牵引到蜜罐（site custom_location，透明代理，URL 不变）：
curl -sk -X PUT "https://<safeline>:9443/api/open/site/<SITE_ID>/nginx_config" \\
  -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" -H "Content-Type: application/json" \\
  -d '{{"custom_location":["if ($remote_addr = \"203.0.113.20\") {{","    proxy_pass {honeypot_upstream};","}}"]}}'
# 4) 解封：DELETE /api/open/policy -d '{{"id":<policy_id>}}'；steer 过期/撤销后移除 custom_location 托管块。
# 注意：custom_location 是 SafeLine CE 9.2.7 内部接口；升级 SafeLine 后需复验。
"""
    elif adapter_key in ("modsecurity", "coraza"):
        label = "ModSecurity v3 + OWASP CRS" if adapter_key == "modsecurity" else "Coraza"
        waf_config = f"""# --- {label} ---
SecRuleEngine DetectionOnly
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLogType Serial
SecAuditLog /var/log/{adapter_key}/audit.json
SecAuditLogParts ABCFHZ
# Observe login endpoints; Edge Router handles steer after AgentCapture threshold.
SecRule REQUEST_URI "@rx {regex}" "id:900100,phase:2,pass,log,msg:'AgentCapture login endpoint observation'"
# Keep your existing CRS include (crs-setup.conf + OWASP CRS rules).
# For {adapter_key}, audit JSON is the structured event source; ship it to AgentCapture.
# Connector/routing stays in Nginx/Apache/Caddy/Traefik/Envoy; Edge Router is in front.
"""
        log_forwarding = f"""# {label}: JSON audit log -> AgentCapture
{shipper}
# File/HTTPS collector: ensure the audit log is JSON and bounded; protect it with mTLS/auth if using HTTPS.
# POST batch (adapter={adapter_key}):
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"{adapter_key}","events":[{{"transaction":{{"client_ip":"203.0.113.21","request":{{"uri":"/admin","method":"POST"}},"response":{{"status":401}},"is_interrupted":true,"messages":[{{"message":"login brute force","details":{{"ruleId":"949110"}}}}]}}}}]}}'"""
    elif adapter_key == "bunkerweb":
        waf_config = f"""# --- BunkerWeb ---
USE_MODSECURITY=yes
MODSECURITY_SEC_RULE_ENGINE=DetectionOnly
MODSECURITY_SEC_AUDIT_ENGINE=RelevantOnly
MODSECURITY_SEC_AUDIT_LOG=/var/log/bunkerweb/modsec_audit.log
MODSECURITY_SEC_AUDIT_LOG_FORMAT=JSON
MODSECURITY_SEC_AUDIT_LOG_PARTS=BCFH
# Existing reverse proxy: keep BunkerWeb as WAF upstream; Edge Router in front does dynamic steer.
# Optional custom Lua plugin (plugins/ac-waf/): in access hook call
#   {edge_decision_url} and ngx.exec("@ac_honeypot") on steer;
# in log hook emit a JSON event to /api/waf/events with host/path/status/action.
# Stock webhook is markdown-only and unauthenticated; prefer JSON audit or custom plugin.
"""
        log_forwarding = f"""# BunkerWeb: ModSecurity JSON audit log or custom Lua log hook
{shipper}
# Or custom plugin posts structured events to {ingest_url} with X-WAF-Token.
# Plugin example fields: {{"client_ip":"...","host":"{domain}","uri":"/admin","method":"POST","status":401,"rule_id":"...","attack_type":"brute_force","action":"deny","message":"..."}}"""
    elif adapter_key == "crowdsec":
        waf_config = f"""# --- CrowdSec (IPS / behavior engine, not a WAF proxy) ---
# /etc/crowdsec/notifications/http.yaml
name: agentcapture_waf
type: http
url: {ingest_url}
method: POST
headers:
  Content-Type: application/json
  X-WAF-Token: <WAF_INGEST_TOKEN>
format: |
  {{{{ range . }}}}
  {{"adapter":"crowdsec","events":[{{{{ . | toJson }}}}]}}
  {{{{ end }}}}
# Add agentcapture_waf to the notifications list of your profile in /etc/crowdsec/profiles.yaml.
# Enforcement: Nginx/OpenResty bouncer (ban/captcha) or custom remediation; Edge Router
# consumes AgentCapture /api/edge/decision for dynamic steer to the honeypot.
# Acquisition example (/etc/crowdsec/acquis.yaml):
#   source: file
#   filenames: ["/var/log/nginx/access.log"]
#   labels: {{ type: nginx }}
"""
        log_forwarding = f"""# CrowdSec: HTTP notification (recommended) or LAPI alerts
# Notification config above posts each alert array to {ingest_url}.
# Manual test:
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"crowdsec","events":[{{"type":"alert","scenario":"crowdsecurity/http-bf","source":{{"ip":"203.0.113.23"}},"decisions":[{{"type":"ban"}}],"meta":{{"http_path":"/admin","http_method":"POST","target_host":"{domain}"}}}}]}}'"""
    elif adapter_key == "samwaf":
        waf_config = f"""# --- SamWaf ---
# 推荐：SamWaf 日志导出为 WebLog JSON（Kafka 或日志文件自定义 JSON 模板）。
# 方式 A（推荐）：SamWaf 配置 -> Kafka 日志导出，topic 由 scripts/waf_log_shipper.py --adapter samwaf 消费。
# 方式 B：通知渠道 -> 日志文件，自定义格式模板（示例）：
#   {{"src_ip":"${{src_ip}}","host":"${{host}}","url":"${{url}}","raw_query":"${{raw_query}}","method":"${{method}}","status_code":${{status_code}},"user_agent":"${{user_agent}}","action":"${{action}}","rule":"${{rule}}","risk_level":${{risk_level}},"create_time":"${{create_time}}","req_uuid":"${{req_uuid}}"}}
# 注意：通用 Webhook 通知模板只暴露 Title/Content/Time/MessageType/Severity/ServerName，不适合结构化字段。
# 正常流量经 SamWaf；如需透明牵引到蜜罐，前置 Edge Router 使用 /api/edge/decision。
# 登录路径观察：{regex}
"""
        log_forwarding = f"""# SamWaf WebLog JSON -> AgentCapture
{shipper}
# 或直接 POST（adapter=samwaf）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"samwaf","events":[{{"src_ip":"203.0.113.25","host":"{domain}","url":"/admin","method":"POST","status_code":401,"action":"阻止","rule":"暴力破解","risk_level":3,"create_time":"2026-01-01 00:00:00"}}]}}'
# 可选：SamWaf OpenAPI 日志查询（OpenAPI Key + 日志接口），按 create_time/req_uuid 增量拉取。"""
    elif adapter_key == "btwaf":
        waf_config = f"""# --- 堡塔云 WAF（BT-WAF）---
# 方式 A（推荐）：Syslog UDP JSON：BT-WAF 设置 -> Syslog，host=<采集端>, port=<UDP 端口>
# 每条为 totla_log JSON，字段：ip, server_name, uri, request_uri, method, action, risk_type,
# filter_rule, user_agent, time, host, http_log_path；由 scripts/waf_log_shipper.py --adapter btwaf 转发。
# 方式 B：攻击报表 API：POST https://<btwaf>:8379/api/report/attack_report_log
#   需要 Header: waf_request_time、waf_request_token = md5(time + md5(api_sk))，并在 WAF API 设置里加 IP 白名单。
# 注意：Syslog 为单行 JSON；若需透明牵引到蜜罐，前置 Edge Router 使用 /api/edge/decision。
# 登录路径观察：{regex}
"""
        log_forwarding = f"""# BT-WAF Syslog JSON -> AgentCapture
{shipper}
# 直接 POST 示例（adapter=btwaf）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"btwaf","events":[{{"ip":"203.0.113.26","server_name":"{domain}","uri":"/admin","request_uri":"/admin","method":"POST","action":1,"risk_type":"暴力破解","filter_rule":"login-brute","time":1767225600}}]}}'"""
    elif adapter_key == "uuwaf":
        waf_config = f"""# --- 南墙 uuWAF ---
# 推荐：在 uuWAF 插件目录放置自定义插件，在 log_post_filter(waf) 中把攻击事件以 JSON 推送到 AgentCapture：
# plugins/agentcapture-logger.lua（示例）:
# local http = require "resty.http"
# local log = require("waf.log")
# function _M.log_post_filter(waf)
#   if not waf.msg then return end
#   local info = {{ rule_id = waf.rule_id, ip = waf.ip, host = waf.host, url = waf.reqUri, data = log.utf8(waf.msg), req = log.utf8(log.getReq()), create_at = ngx.localtime() }}
#   local httpc = http.new(); httpc:set_timeout(300)
#   httpc:request_uri("{ingest_url}", {{ method = "POST", body = log.encodeJson({{ adapter = "uuwaf", events = {{ info }} }}), headers = {{ ["Content-Type"] = "application/json", ["X-WAF-Token"] = os.getenv("WAF_INGEST_TOKEN") or "" }} }})
# end
# 也可使用 log.broker + Kafka 插件，或写入 JSONL 文件后由 shipper --adapter uuwaf 转发。
# 注意：uuWAF 原生攻击日志主要写库；自定义 log_post_filter 是结构化接入点。
# 登录路径观察：{regex}
"""
        log_forwarding = f"""# uuWAF Lua plugin JSON -> AgentCapture
{shipper}
# 直接 POST 示例（adapter=uuwaf）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"uuwaf","events":[{{"ip":"203.0.113.27","host":"{domain}","url":"/admin","data":"login brute force","rule_id":"10001","req":"POST /admin HTTP/1.1\\r\\nHost: {domain}\\r\\nUser-Agent: curl/8.0\\r\\n\\r\\n","create_at":"2026-01-01 00:00:00"}}]}}'"""
    elif adapter_key == "sangfor_ad":
        waf_config = f"""# --- 深信服 AD 应用交付（负载均衡）---
# 管理 API：https://<AD 管理地址>/api/ad/v3
# 认证：POST /api/ad/v3/login {{"username":"<账号>","password":"<密码>"}} → Set-Cookie: session_id=...
#      或 Header: x-token-sangforad: <token>
# 登录路径观察：{regex}
# 日志：在 AD 系统设置 -> Syslog 中把服务/告警日志外发到采集端，由
#       scripts/waf_log_shipper.py --adapter sangfor_ad 转发到 /api/waf/events。
# 原生封禁/牵引：AgentCapture 后台线程通过 AD REST API 维护 ACL 与 DNAT 规则（见 native_enforcement.txt）。
"""
        log_forwarding = f"""# Sangfor AD Syslog -> AgentCapture
{shipper}
# 直接 POST 示例（adapter=sangfor_ad）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"sangfor_ad","events":[{{"src_ip":"203.0.113.30","host":"{domain}","url":"/admin","method":"POST","status_code":401,"rule_id":"ad-login-fail","attack_type":"brute_force","action":"block","message":"login failure"}}]}}'"""
        native_enforcement = """# 深信服 AD 原生封禁 / 牵引（AgentCapture 自动同步）
# API 基址：https://<AD>/api/ad/v3
# 认证：POST /api/ad/v3/login {"username":"...","password":"..."} → Set-Cookie: session_id=...；或 Header x-token-sangforad
# 封禁：POST /api/ad/v3/net/acl/
#   {"name":"agentcapture-block-<IP>","state":"ENABLE","inbound_links":["ALL"],
#    "source_address":{"type":"IP-ADDRESS","address":"<IP>"},
#    "destination_address":{"type":"ALL"},"protocol":"ALL","policy":"DENY"}
# 牵引：POST /api/ad/v3/net/dnat/
#   {"name":"agentcapture-steer-<IP>","state":"ENABLE","type":"IPV4","inbound_links":["ALL"],
#    "source_address":{"type":"IP-ADDRESS","address":"<IP>"},
#    "destination_address":{"type":"ALL"},"protocol":"ALL","destination_ports":["ALL"],
#    "dnat_process":{"translated_address":{"type":"IP-ADDRESS","address":"<蜜罐IP>"},
#                    "translated_ports":["<蜜罐端口>"]}}
# 到期/撤销：DELETE /api/ad/v3/net/acl/{name}、DELETE /api/ad/v3/net/dnat/{name}
# 说明：DNAT 规则按源 IP 把流量牵引到蜜罐上游（保留原始 Host/path/query）；无蜜罐上游时 steer 降级为 ACL 封禁。
"""
    elif adapter_key == "sangfor_af":
        waf_config = f"""# --- 深信服 AF 下一代防火墙 ---
# 管理 API：https://<AF 管理地址>/api/v1/namespaces/<namespace>（默认 public）
# 认证：POST /api/v1/namespaces/<namespace>/login {{"name":"<账号>","password":"<密码>"}}
#      → data.loginResult.token；后续请求 Cookie: token=<token>（兼容旧版 Header: token）
# 登录路径观察：{regex}
# 日志：在 AF 系统设置 -> 日志设置中把防火墙日志外发到 Syslog 采集端，由
#       scripts/waf_log_shipper.py --adapter sangfor_af 转发到 /api/waf/events。
# 原生封禁：AgentCapture 后台线程维护黑白名单条目（描述前缀 agentcapture:，见 native_enforcement.txt）。
"""
        log_forwarding = f"""# Sangfor AF Syslog -> AgentCapture
{shipper}
# 直接 POST 示例（adapter=sangfor_af）：
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"sangfor_af","events":[{{"src_ip":"203.0.113.31","host":"{domain}","url":"/admin","method":"POST","status_code":401,"rule_id":"af-brute","attack_type":"brute_force","action":"block","message":"login failure"}}]}}'"""
        native_enforcement = """# 深信服 AF 原生封禁（AgentCapture 自动同步）
# API 基址：https://<AF>/api/v1/namespaces/<namespace>（默认 public）
# 登录：POST /api/v1/namespaces/<namespace>/login {"name":"<账号>","password":"<密码>"}
# 黑白名单：GET/POST /api/v1/namespaces/<namespace>/whiteblacklist
#   POST {"url":"<IP>","enable":true,"type":"BLACK","urlType":0,"description":"agentcapture:block:<rule_id>"}
#   删除：DELETE /api/v1/namespaces/<namespace>/whiteblacklist/<IP>
# 托管条目描述前缀：agentcapture:block:<rule_id> / agentcapture:steer:<rule_id>（steer 降级为封禁）
# 可选联动封锁 API：POST /api/batch/v1/namespaces/<namespace>/blockip（attack=PLT-HONEYPOT，blockTime=10m）
# 注意：不同 AF 版本/授权对 OpenAPI 的开放范围不同，请先在「测试连接」确认。
"""
    else:
        waf_config = f"""# --- Generic WAF / Gateway ---
# The gateway must POST normalized JSON events to {ingest_url} with X-WAF-Token.
# Required fields: src_ip, host, path, method, status_code, rule_id, attack_type, action, message.
# Edge Router stays in front of the gateway/WAF; normal traffic passes to waf_upstream.
"""
        log_forwarding = f"""# Generic WAF: ship JSONL (one object per line) to AgentCapture
{shipper}
# Direct test:
curl -s -X POST {ingest_url} -H "X-WAF-Token: $WAF_INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{{"adapter":"generic","events":[{{"src_ip":"203.0.113.24","host":"{domain}","path":"/admin","method":"POST","status_code":401,"rule_id":"generic-bf","attack_type":"brute_force","action":"block","message":"failed login"}}]}}'"""

    if not native_enforcement:
        native_enforcement = (
            "# This adapter enforces through its own WAF/ADC/gateway; use the "
            "block/steer actions or Edge Decision API as documented above.\n"
        )
    return {
        "edge_router": edge_router,
        "waf_config": waf_config,
        "log_forwarding": log_forwarding,
        "native_enforcement": native_enforcement,
        "verify": verify,
        "adapter": adapter_key,
        "domain": domain,
    }
