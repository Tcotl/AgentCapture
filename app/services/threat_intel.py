"""Unified third-party threat-intelligence lookup adapters.

Domestic providers supported (see ``intel_providers.PROVIDERS``):

- 微步在线 ThreatBook — v3 scene/ip_reputation (delegates to threatbook.py)
- 奇安信 QiAnXin — TI v2 compromise detection
- 绿盟 NSFOCUS NTI — bundle API v2.0 IOC objects
- 安恒 DBAPPSecurity Next-TI — oapi v1 compromise detection

All adapters degrade to a normalized ``ok=False`` result with an ``error``
message instead of raising, and successful lookups are TTL-cached per
(provider, IP). Output keys match the ThreatBook normalized shape:
``{ip, ok, malicious, severity, confidence, judgments, location, carrier,
scene, asn, permalink, update_time, error}`` plus ``provider`` /
``provider_name`` / optional ``context``.
"""
from __future__ import annotations

import threading
import time
from typing import Any
from urllib.parse import quote

import httpx

from app.services.intel_providers import (
    get_provider,
    intel_current_lang,
    is_provider_enabled,
    list_providers,
    provider_config_error,
)

LOOKUP_TIMEOUT_SECONDS = 8.0
_CACHE_TTL_SECONDS = 600.0
_CACHE_MAX = 2048

QIANXIN_API_URL = "https://ti.qianxin.com/api/v2/compromise"
NSFOCUS_API_URL = "https://nti.nsfocus.com/api/v2/objects/ioc-ipv4/"
ANHENG_API_URL = "https://ti.dbappsecurity.com.cn/oapi/v1/compromise-detection"

_cache_lock = threading.Lock()
_cache: dict[tuple[str, str], tuple[float, dict]] = {}

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def invalidate_lookup_cache() -> None:
    with _cache_lock:
        _cache.clear()


def _msg(zh: str, en: str) -> str:
    return en if intel_current_lang() == "en" else zh


def _base(ip: str, provider_key: str) -> dict[str, Any]:
    return {
        "ip": ip,
        "provider": provider_key,
        "ok": False,
        "malicious": False,
        "severity": "info",
        "confidence": "",
        "judgments": [],
        "location": "",
        "carrier": "",
        "scene": "",
        "asn": "",
        "context": "",
        "permalink": "",
        "update_time": "",
        "error": "",
    }


def _with_meta(result: dict[str, Any], spec: dict | None) -> dict[str, Any]:
    out = dict(result)
    if spec is not None:
        out["provider"] = spec["key"]
        en = intel_current_lang() == "en"
        out["provider_name"] = (spec.get("short_en") if en else spec.get("short")) or spec["key"]
        out["provider_name_zh"] = spec.get("short") or spec["key"]
    else:
        out.setdefault("provider", "")
        out.setdefault("provider_name", out.get("provider", ""))
    out.setdefault("judgments", [])
    out.setdefault("context", "")
    out.setdefault("error", "")
    return out


def _cache_get(provider_key: str, ip: str) -> dict | None:
    entry = _cache.get((provider_key, ip))
    if entry and time.monotonic() - entry[0] < _CACHE_TTL_SECONDS:
        return entry[1]
    return None


def _cache_set(provider_key: str, ip: str, result: dict[str, Any]) -> None:
    with _cache_lock:
        if len(_cache) >= _CACHE_MAX:
            _cache.pop(next(iter(_cache)))
        _cache[(provider_key, ip)] = (time.monotonic(), result)


def _request_json(
    method: str,
    url: str,
    *,
    base: dict[str, Any],
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    content: bytes | None = None,
    auth_error: str = "",
) -> dict[str, Any] | None:
    try:
        if method.upper() == "POST":
            resp = httpx.post(
                url,
                content=content,
                headers=headers,
                timeout=LOOKUP_TIMEOUT_SECONDS,
            )
        else:
            resp = httpx.get(
                url,
                params=params,
                headers=headers,
                timeout=LOOKUP_TIMEOUT_SECONDS,
            )
        status = getattr(resp, "status_code", None)
        if isinstance(status, int) and status in (401, 403):
            base["error"] = auth_error or _msg(
                "API 凭据无效或无权限", "API credentials are invalid or unauthorized"
            )
            return None
        resp.raise_for_status()
        body = resp.json()
    except Exception as exc:  # noqa: BLE001 — intel must degrade, not raise
        if intel_current_lang() == "en":
            base["error"] = f"Query failed: {type(exc).__name__}"
        else:
            base["error"] = f"查询失败：{type(exc).__name__}"
        return None
    if not isinstance(body, dict):
        base["error"] = _msg("返回数据格式异常", "Unexpected response format")
        return None
    return body


def _as_records(data: Any, ip: str) -> list[dict]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        for key in ("list", "items", "records", "results", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        if isinstance(data.get(ip), dict):
            return [data[ip]]
        if data and all(isinstance(v, dict) for v in data.values()):
            return list(data.values())
        if any(k in data for k in ("ioc", "alert_name", "is_malicious", "risk", "risk_level")):
            return [data]
    return []


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes", "malicious", "是", "恶意")
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)


def _clean_judgments(values: Any, limit: int = 25) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    def walk(value: Any) -> None:
        if value is None or len(out) >= limit:
            return
        if isinstance(value, str):
            token = value.strip()
            if token and token not in seen:
                seen.add(token)
                out.append(token[:240])
            return
        if isinstance(value, (list, tuple, set)):
            for item in value:
                walk(item)
            return
        if isinstance(value, dict):
            picked = False
            for key in (
                "alert_name", "name", "name_cn", "title", "threat_type",
                "sub_threat_type", "category", "tag_values", "value", "family",
                "malicious_family", "campaign",
            ):
                nested = value.get(key)
                if nested not in (None, "", [], {}):
                    walk(nested)
                    picked = True
                    break
            if not picked:
                for nested in value.values():
                    walk(nested)
            return
        walk(str(value))

    walk(values)
    return out


def _normalize_severity(value: Any, default: str = "info") -> str:
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        number = float(value)
        if number >= 4.5:
            return "critical"
        if number >= 3.5:
            return "high"
        if number >= 2.5:
            return "medium"
        if number >= 1.5:
            return "low"
        if number >= 0.5:
            return "info"
        return default
    text = str(value).strip().lower()
    if not text:
        return default
    if any(token in text for token in ("critical", "严重", "紧急", "致命")):
        return "critical"
    if any(token in text for token in ("high", "高")):
        return "high"
    if any(token in text for token in ("medium", "中")):
        return "medium"
    if any(token in text for token in ("low", "低")):
        return "low"
    if any(token in text for token in ("info", "none", "无", "unknown", "未知")):
        return "info"
    try:
        return _normalize_severity(float(text), default=default)
    except ValueError:
        return default


def _max_severity(values: list[Any], default: str = "info") -> str:
    best = default
    best_rank = _SEVERITY_RANK.get(best, 0)
    for value in values:
        normalized = _normalize_severity(value, default=default)
        rank = _SEVERITY_RANK.get(normalized, 0)
        if rank > best_rank:
            best, best_rank = normalized, rank
    return best


def _confidence_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _confidence_text(item)
            if text:
                return text
        return ""
    if isinstance(value, dict):
        for key in ("level", "value", "confidence", "name", "text"):
            if key in value:
                return _confidence_text(value.get(key))
    return str(value).strip()


def _confidence_score(text: str) -> float:
    lowered = text.strip().lower()
    if lowered in ("critical", "very high", "很高"):
        return 4.0
    if lowered in ("high", "高", "可信度高"):
        return 3.0
    if lowered in ("medium", "中", "中等", "中等可信"):
        return 2.0
    if lowered in ("low", "低", "低可信"):
        return 1.0
    try:
        number = float(lowered.rstrip("%"))
    except ValueError:
        return 0.5
    # Support both 0-1 and 0-100 scales so numeric scores compare sanely
    # against bucketed text levels.
    if number <= 1.0:
        number *= 100.0
    return min(number, 100.0) / 100.0 * 4.0


def _pick_confidence(values: list[Any]) -> str:
    best = ""
    best_score = -1.0
    for value in values:
        text = _confidence_text(value)
        if not text:
            continue
        score = _confidence_score(text)
        if score > best_score:
            best, best_score = text, score
    return best


def _first_text(records: list[dict], keys: tuple[str, ...]) -> str:
    for record in records:
        for key in keys:
            value = record.get(key)
            if value not in (None, ""):
                if isinstance(value, (dict, list)):
                    collected = _clean_judgments(value)
                    if collected:
                        return ", ".join(collected)
                else:
                    return str(value).strip()
    return ""


def _location_from_record(record: dict) -> str:
    location = record.get("location")
    if isinstance(location, str) and location.strip():
        return location.strip()
    if isinstance(location, dict):
        parts = [
            str(location.get(part) or "").strip()
            for part in ("country", "province", "city")
        ]
        joined = " ".join(p for p in parts if p)
        if joined:
            return joined
    parts = [
        str(record.get(part) or "").strip()
        for part in ("country", "province", "city", "region")
    ]
    return " ".join(p for p in parts if p)


def _lookup_qianxin(ip: str, key: str, base: dict[str, Any]) -> dict[str, Any]:
    body = _request_json(
        "GET",
        QIANXIN_API_URL,
        params={"apikey": key, "param": ip},
        base=base,
        auth_error=_msg(
            "奇安信 API Key 无效或无权限", "QiAnXin API Key is invalid or unauthorized"
        ),
    )
    if body is None:
        return base
    if body.get("status") not in (10000, "10000"):
        message = body.get("msg") or body.get("message") or body.get("status")
        base["error"] = _msg("奇安信返回错误：", "QiAnXin error: ") + str(message)
        return base
    records = _as_records(body.get("data"), ip)
    malicious = bool(records)
    risks: list[Any] = []
    confidences: list[Any] = []
    judgments_values: list[Any] = []
    for record in records:
        risks.append(record.get("risk") or record.get("risk_level") or record.get("severity"))
        confidences.extend([
            record.get("confidence"),
            record.get("confidence_level"),
        ])
        judgments_values.extend([
            record.get("alert_name"), record.get("malicious_family"),
            record.get("campaign"), record.get("kill_chain"),
            record.get("malicious_type"), record.get("tags"), record.get("tag"),
            record.get("ioc_category"),
        ])
    base.update({
        "ok": True,
        "malicious": malicious,
        "severity": _max_severity(risks, default="medium" if malicious else "info"),
        "confidence": _pick_confidence(confidences),
        "judgments": _clean_judgments(judgments_values),
        "location": (
            _first_text(records, ("location", "ip_location"))
            or (_location_from_record(records[0]) if records else "")
        ),
        "carrier": _first_text(records, ("carrier", "isp", "owner")),
        "scene": _first_text(records, ("scene",)),
        "asn": _first_text(records, ("asn",)),
        "update_time": _first_text(records, ("update_time", "time", "first_seen", "last_seen")),
        "permalink": f"https://ti.qianxin.com/v2/search?type=ip&value={quote(ip, safe='')}",
    })
    return base


def _lookup_nsfocus(ip: str, key: str, base: dict[str, Any]) -> dict[str, Any]:
    body = _request_json(
        "GET",
        NSFOCUS_API_URL,
        params={"query": ip},
        headers={
            "X-Ns-Nti-Key": key,
            "Accept": "application/nsfocus.nti.spec+json; version=2.0",
        },
        base=base,
        auth_error=_msg(
            "绿盟 NTI API Key 无效或无权限", "NSFOCUS NTI API Key is invalid or unauthorized"
        ),
    )
    if body is None:
        return base
    objects = body.get("objects")
    if objects is None:
        objects = []
    records = [item for item in objects if isinstance(item, dict)] if isinstance(objects, list) else []
    malicious = bool(records)
    levels: list[Any] = []
    confidences: list[Any] = []
    judgments_values: list[Any] = []
    for record in records:
        levels.append(record.get("threat_level") or record.get("severity"))
        confidences.extend([record.get("confidence"), record.get("confidence_level")])
        judgments_values.append(record.get("threat_types"))
        judgments_values.append(record.get("threat_type"))
        judgments_values.append(record.get("tags"))
    base.update({
        "ok": True,
        "malicious": malicious,
        "severity": _max_severity(levels, default="medium" if malicious else "info"),
        "confidence": _pick_confidence(confidences),
        "judgments": _clean_judgments(judgments_values),
        "location": (
            _first_text(records, ("location", "ip_location"))
            or (_location_from_record(records[0]) if records else "")
        ),
        "carrier": _first_text(records, ("carrier", "isp")),
        "scene": _first_text(records, ("scene",)),
        "asn": _first_text(records, ("asn",)),
        "update_time": _first_text(records, ("modified", "modified_time", "updated_at", "created")),
        "permalink": f"https://ti.nsfocus.com/ip?query={quote(ip, safe='')}",
    })
    return base


def _lookup_anheng(ip: str, key: str, base: dict[str, Any]) -> dict[str, Any]:
    body = _request_json(
        "GET",
        ANHENG_API_URL,
        params={"iocs": ip},
        headers={"X-API-Key": key, "Accept": "application/json"},
        base=base,
        auth_error=_msg(
            "安恒 Next-TI API Key 无效或无权限", "Anheng Next-TI API Key is invalid or unauthorized"
        ),
    )
    if body is None:
        return base
    code = body.get("code")
    if code not in (0, "0", 200, "200"):
        message = body.get("message") or body.get("msg") or code
        base["error"] = _msg("安恒 Next-TI 返回错误：", "Anheng Next-TI error: ") + str(message)
        return base
    records = _as_records(body.get("data"), ip)
    malicious = any(_to_bool(record.get("is_malicious")) for record in records)
    risks: list[Any] = []
    confidences: list[Any] = []
    judgments_values: list[Any] = []
    for record in records:
        risks.append(record.get("risk_level") or record.get("severity") or record.get("risk"))
        confidences.extend([record.get("confidence"), record.get("confidence_level")])
        judgments_values.extend([
            record.get("threat_type"), record.get("sub_threat_type"),
            record.get("tags"), record.get("labels"),
            record.get("apt_groups"), record.get("attack_groups"),
            record.get("apt_organization"), record.get("campaign"),
            record.get("malicious_family"), record.get("malware_family"),
        ])
        if _to_bool(record.get("is_apt")):
            judgments_values.append("APT")
    base.update({
        "ok": True,
        "malicious": malicious,
        "severity": _max_severity(risks, default="medium" if malicious else "info"),
        "confidence": _pick_confidence(confidences),
        "judgments": _clean_judgments(judgments_values),
        "location": (
            _first_text(records, ("location", "ip_location"))
            or (_location_from_record(records[0]) if records else "")
        ),
        "carrier": _first_text(records, ("carrier", "isp", "owner")),
        "scene": _first_text(records, ("scene",)),
        "asn": _first_text(records, ("asn",)),
        "context": _first_text(records, ("context", "description", "summary")),
        "update_time": _first_text(records, ("update_time", "time", "last_seen", "first_seen")),
        "permalink": f"https://ti.dbappsecurity.com.cn/ip/{quote(ip, safe='')}",
    })
    return base


def lookup_ip(
    provider_key: str,
    ip: str,
    *,
    lang: str = "zh",
    refresh: bool = False,
) -> dict[str, Any]:
    """Look up one IP against one configured provider (normalized result)."""
    ip = (ip or "").strip()
    spec = get_provider(provider_key)
    if spec is None:
        base = _base(ip, provider_key)
        base["error"] = _msg("未知的数源类型", "Unknown threat-intel provider")
        return _with_meta(base, None)
    if not ip:
        base = _base(ip, provider_key)
        base["error"] = _msg("未提供 IP", "No IP provided")
        return _with_meta(base, spec)

    if provider_key == "threatbook":
        from app.services import threatbook

        result = dict(threatbook.lookup_ip(ip, lang=lang, refresh=refresh))
        result.setdefault("context", "")
        result.setdefault("provider", provider_key)
        return _with_meta(result, spec)

    if not refresh:
        cached = _cache_get(provider_key, ip)
        if cached is not None:
            return _with_meta(cached, spec)
    if not is_provider_enabled(provider_key):
        base = _base(ip, provider_key)
        base["error"] = provider_config_error(spec)
        return _with_meta(base, spec)

    from app.services.intel_providers import get_provider_config

    values = get_provider_config(provider_key)
    base = _base(ip, provider_key)
    if provider_key == "qianxin":
        result = _lookup_qianxin(ip, values.get("api_key", ""), base)
    elif provider_key == "nsfocus":
        result = _lookup_nsfocus(ip, values.get("api_key", ""), base)
    elif provider_key == "anheng":
        result = _lookup_anheng(ip, values.get("api_key", ""), base)
    else:
        result = base
        result["error"] = _msg("该数源暂未实现查询逻辑", "Lookup is not implemented for this provider")
    if result.get("ok"):
        _cache_set(provider_key, ip, result)
    return _with_meta(result, spec)


def lookup_all_enabled(ip: str, *, refresh: bool = False) -> dict[str, Any]:
    """Look up one IP across every configured & enabled provider."""
    ip = (ip or "").strip()
    enabled = [spec for spec in list_providers() if is_provider_enabled(spec["key"])]
    if not enabled:
        return {
            "ip": ip,
            "ok": False,
            "results": [],
            "error": _msg(
                "未启用任何第三方数源，请先填写凭据并启用",
                "No threat-intel feed is enabled; configure and enable one first.",
            ),
        }
    results = [lookup_ip(spec["key"], ip, refresh=refresh) for spec in enabled]
    return {
        "ip": ip,
        "ok": any(bool(item.get("ok")) for item in results),
        "results": results,
    }
