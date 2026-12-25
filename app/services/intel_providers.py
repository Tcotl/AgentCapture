"""Third-party threat-intelligence data-source registry (第三方数源接入).

Each entry is an integration template: the 快速接入 modal renders its fields
from the spec, the status table reads its live state, and the save endpoint
dispatches by provider key. Adding a new provider is a data change here plus
a lookup adapter in ``app/services/threat_intel.py`` — no page rework.

Field spec types: password | text | number | bool
"""
from __future__ import annotations

import contextlib
import threading
import time
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.system_setting import SystemSetting

PROVIDERS: list[dict] = [
    {
        "key": "threatbook",
        "name": "微步在线 · IP 信誉情报",
        "short": "微步在线",
        "name_en": "ThreatBook · IP Reputation",
        "short_en": "ThreatBook",
        "category": "IP 信誉情报",
        "category_en": "IP Reputation",
        "docs_url": "https://x.threatbook.com/apiDocs",
        "description": "IP 信誉研判：恶意判定、严重级别、威胁类型标签、地理归属。",
        "description_en": "IP reputation lookup: malicious verdict, severity, threat-type tags and geolocation.",
        "required": ["api_key"],
        "fields": [
            {"key": "api_key", "label": "API Key", "type": "password",
             "placeholder": "微步控制台「个人中心 → API Key」",
             "placeholder_en": "ThreatBook console \"Profile → API Key\""},
            {"key": "enabled", "label": "保存后立即启用查询", "type": "bool",
             "label_en": "Enable lookup immediately after saving"},
        ],
    },
    {
        "key": "qianxin",
        "name": "奇安信 · 失陷检测情报",
        "short": "奇安信",
        "name_en": "QiAnXin · Compromise Detection",
        "short_en": "QiAnXin",
        "category": "失陷检测 / IOC 情报",
        "category_en": "Compromise / IOC Intelligence",
        "docs_url": "https://ti.qianxin.com/",
        "description": "IP 失陷检测：风险等级、告警名称、恶意家族、攻击团伙与置信度。",
        "description_en": "IP compromise detection: risk level, alert name, malware family, campaign and confidence.",
        "required": ["api_key"],
        "fields": [
            {"key": "api_key", "label": "API Key", "type": "password",
             "placeholder": "奇安信威胁情报中心「个人中心 → API Key」",
             "placeholder_en": "QiAnXin TI Center \"Profile → API Key\""},
            {"key": "enabled", "label": "保存后立即启用查询", "type": "bool",
             "label_en": "Enable lookup immediately after saving"},
        ],
    },
    {
        "key": "nsfocus",
        "name": "绿盟威胁情报云 · NTI",
        "short": "绿盟 NTI",
        "name_en": "NSFOCUS Threat Intelligence · NTI",
        "short_en": "NSFOCUS NTI",
        "category": "IP 信誉情报",
        "category_en": "IP Reputation",
        "docs_url": "https://ti.nsfocus.com/",
        "description": "NTI IP 情报查询：威胁等级、置信度、威胁类型与标签。",
        "description_en": "NTI IP intelligence: threat level, confidence, threat types and tags.",
        "required": ["api_key"],
        "fields": [
            {"key": "api_key", "label": "API Key", "type": "password",
             "placeholder": "绿盟威胁情报云 NTI 控制台 API Key",
             "placeholder_en": "NSFOCUS NTI console API Key"},
            {"key": "enabled", "label": "保存后立即启用查询", "type": "bool",
             "label_en": "Enable lookup immediately after saving"},
        ],
    },
    {
        "key": "anheng",
        "name": "安恒威胁情报中心 · Next-TI",
        "short": "安恒 Next-TI",
        "name_en": "DBAPPSecurity Threat Intelligence · Next-TI",
        "short_en": "Anheng Next-TI",
        "category": "失陷检测 / IP 情报",
        "category_en": "Compromise / IP Intelligence",
        "docs_url": "https://ti.dbappsecurity.com.cn/api-docs",
        "description": "Next-TI 失陷检测：恶意判定、风险等级、威胁类型、APT 与上下文标签。",
        "description_en": "Next-TI compromise detection: malicious verdict, risk level, threat type, APT and context tags.",
        "required": ["api_key"],
        "fields": [
            {"key": "api_key", "label": "API Key", "type": "password",
             "placeholder": "安恒 Next-TI 控制台「API Key 管理」",
             "placeholder_en": "Anheng Next-TI console \"API Key management\""},
            {"key": "enabled", "label": "保存后立即启用查询", "type": "bool",
             "label_en": "Enable lookup immediately after saving"},
        ],
    },
]

_CONFIG_TTL = 5.0
_config_lock = threading.Lock()
_config_cache: dict[str, tuple[float, dict[str, str]]] = {}


def list_providers() -> list[dict]:
    return PROVIDERS


def get_provider(key: str) -> dict | None:
    return next((p for p in PROVIDERS if p["key"] == key), None)


def provider_field_keys(spec: dict) -> list[str]:
    return [field["key"] for field in spec.get("fields", []) if field.get("type") != "bool"]


def _setting_key(provider_key: str, field_key: str) -> str:
    return f"{provider_key}_{field_key}"


def _read_config_db(db: Session, key: str) -> dict[str, str]:
    spec = get_provider(key)
    out: dict[str, str] = {}
    if spec is None:
        return out
    for field in spec.get("fields", []):
        row = db.get(SystemSetting, _setting_key(key, field["key"]))
        out[field["key"]] = (row.value or "").strip() if row is not None else ""
    return out


def get_provider_config(key: str, *, refresh: bool = False) -> dict[str, str]:
    """Cached provider settings (field values + enabled flag)."""
    if not refresh:
        cached = _config_cache.get(key)
        if cached and time.monotonic() - cached[0] < _CONFIG_TTL:
            return cached[1]
    values: dict[str, str] = {}
    try:
        from app.core.db import SessionLocal

        with SessionLocal() as db:
            values = _read_config_db(db, key)
    except Exception:  # noqa: BLE001 — intel must degrade, not raise
        values = {}
    with _config_lock:
        _config_cache[key] = (time.monotonic(), values)
    return values


def intel_current_lang() -> str:
    try:
        from app.services.i18n import current_lang

        return current_lang()
    except Exception:  # noqa: BLE001
        return "zh"


def provider_config_error(spec: dict) -> str:
    if intel_current_lang() == "en":
        return f"{spec.get('short_en') or spec['short']} integration is disabled or missing credentials"
    return f"{spec['short']} 接入未启用或未填写凭据"


def invalidate_config_cache() -> None:
    with _config_lock:
        _config_cache.clear()
    # ThreatBook keeps its own settings cache for legacy callers.
    with contextlib.suppress(Exception):
        from app.services import threatbook

        threatbook.invalidate_config_cache()
    with contextlib.suppress(Exception):
        from app.services import threat_intel

        threat_intel.invalidate_lookup_cache()


def is_provider_enabled(key: str) -> bool:
    spec = get_provider(key)
    if spec is None:
        return False
    if key == "threatbook":
        try:
            from app.services import threatbook

            return threatbook.is_enabled()
        except Exception:  # noqa: BLE001
            return False
    values = get_provider_config(key)
    if any(not values.get(field_key) for field_key in spec.get("required", [])):
        return False
    return values.get("enabled") == "1"


def _mask_secret(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) > 8:
        return value[:4] + "****" + value[-4:]
    return "****"


def provider_status(db: Session, key: str) -> dict:
    """Live state per provider key: connected/enabled/detail/field_states."""
    spec = get_provider(key)
    if spec is None:
        return {"connected": False, "enabled": False, "detail": "", "field_states": {}}
    values = _read_config_db(db, key)
    try:
        from app.services.i18n import current_lang

        en = current_lang() == "en"
    except Exception:  # noqa: BLE001
        en = False

    field_states: dict[str, dict] = {}
    for field in spec.get("fields", []):
        if field.get("type") == "bool":
            continue
        val = values.get(field["key"], "")
        configured = bool(val)
        sensitive = bool(field.get("sensitive")) or field.get("type") == "password"
        field_states[field["key"]] = {
            "configured": configured,
            "masked": (_mask_secret(val) if sensitive else val) if configured else "",
        }

    required = spec.get("required", [])
    missing = [field_key for field_key in required if not values.get(field_key)]
    connected = not missing
    enabled = connected and values.get("enabled") == "1"

    if connected:
        parts: list[str] = []
        for field in spec.get("fields", []):
            if field.get("type") == "bool" or not field_states.get(field["key"], {}).get("configured"):
                continue
            label = field.get("label_en") if en else field.get("label")
            parts.append(f"{label or field['key']} {field_states[field['key']]['masked']}")
        detail = " · ".join(parts)
    else:
        labels = []
        for field in spec.get("fields", []):
            if field["key"] in missing:
                labels.append((field.get("label_en") if en else field.get("label")) or field["key"])
        detail = ("Missing: " if en else "未配置 ") + " / ".join(labels)

    return {
        "connected": connected,
        "enabled": enabled,
        "detail": detail,
        "field_states": field_states,
    }


def _required_error(spec: dict, missing: list[str]) -> str:
    try:
        from app.services.i18n import current_lang

        en = current_lang() == "en"
    except Exception:  # noqa: BLE001
        en = False
    labels = []
    for field in spec.get("fields", []):
        if field["key"] in missing:
            labels.append((field.get("label_en") if en else field.get("label")) or field["key"])
    if en:
        return (
            f"Enabling {spec.get('short_en') or spec['short']} requires: "
            + " / ".join(labels)
        )
    return f"启用{spec['short']}需要先填写 " + " / ".join(labels)


def save_provider_config(
    db: Session,
    key: str,
    values: dict[str, Any],
    *,
    enabled: bool,
    actor: str,
) -> dict:
    """Persist one provider's fields. Empty secret inputs keep stored values.

    Raises ``ValueError`` when enabling without the required credentials.
    Returns the refreshed provider status dict.
    """
    spec = get_provider(key)
    if spec is None:
        raise ValueError("未知的数源类型")
    existing = _read_config_db(db, key)
    updated: dict[str, str] = {}
    for field in spec.get("fields", []):
        fkey = field["key"]
        if field.get("type") == "bool":
            continue
        raw = str(values.get(fkey) or "").strip()
        if not raw:
            raw = existing.get(fkey, "")
            if not raw and field.get("default"):
                raw = str(field["default"])
        updated[fkey] = raw

    if enabled:
        missing = [fkey for fkey in spec.get("required", []) if not updated.get(fkey)]
        if missing:
            raise ValueError(_required_error(spec, missing))

    now = datetime.now(UTC)
    rows: list[tuple[str, str]] = [
        (_setting_key(key, fkey), value) for fkey, value in updated.items()
    ]
    rows.append((_setting_key(key, "enabled"), "1" if enabled else "0"))
    for setting_key, value in rows:
        row = db.get(SystemSetting, setting_key)
        if row is None:
            row = SystemSetting(key=setting_key)
            db.add(row)
        row.value = value
        row.updated_by = (actor or "")[:64]
        row.updated_at = now
    db.commit()
    invalidate_config_cache()
    return provider_status(db, key)
