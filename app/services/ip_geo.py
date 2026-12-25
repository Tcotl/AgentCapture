"""Attacker IP classification: internal-vs-public and region resolution.

Internal/reserved addresses (RFC1918, loopback, link-local, CGNAT, ULA…) are
classified locally and instantly. Public addresses resolve their country and
region through the 微步在线 integration when enabled, with a keyless public
lookup fallback (ipwho.is, then ip-api.com) so a fresh deployment still shows
geography without extra configuration. Results cache for 24h per IP — attacker
source IPs repeat heavily; failed lookups retry sooner.
"""
from __future__ import annotations

import ipaddress
import json
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError, as_completed
from typing import Any

from app.services.country_flags import country_code_for_name, country_flag, country_name_en
from app.services.i18n import current_lang

_CACHE_TTL_SECONDS = 24 * 3600.0
_FAILED_TTL_SECONDS = 10 * 60.0
_lock = threading.Lock()
_cache: dict[str, tuple[float, dict[str, Any], float]] = {}
_refresh_lock = threading.Lock()
_refresh_pending: set[str] = set()
_refresh_pool: ThreadPoolExecutor | None = None


def _refresh_one(ip_text: str) -> None:
    try:
        classify_ip(ip_text, refresh=True)
    finally:
        with _refresh_lock:
            _refresh_pending.discard(ip_text)


def _queue_background_refresh(ip_texts: list[str]) -> None:
    """Resolve straggler IPs after the page has already returned."""
    global _refresh_pool
    with _refresh_lock:
        fresh = [ip for ip in ip_texts if ip not in _refresh_pending]
        _refresh_pending.update(fresh)
        if fresh and _refresh_pool is None:
            _refresh_pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="geo-refresh")
        pool = _refresh_pool
    if pool is None:
        return
    for ip_text in fresh:
        pool.submit(_refresh_one, ip_text)


def _unknown_public_result(ip_text: str) -> dict[str, Any]:
    return _public_result(ip_text, {
        "region": "公网 · 未知地区",
        "region_en": "Public · Unknown region",
        "country": "",
        "region_name": "",
        "city": "",
        "country_code": "",
        "flag": "",
        "lat": None,
        "lng": None,
        "source": "none",
    })

_INTERNAL_LABELS: list[tuple[str, str]] = [
    ("127.0.0.0/8", "内网 · 回环地址"),
    ("169.254.0.0/16", "内网 · 链路本地"),
    ("100.64.0.0/10", "内网 · 运营商级 NAT"),
    ("224.0.0.0/4", "保留 · 组播"),
    ("fe80::/10", "内网 · 链路本地"),
]

_INTERNAL_LABELS_EN = {
    "内网 · 回环地址": "Internal · Loopback",
    "内网 · 链路本地": "Internal · Link-local",
    "内网 · 运营商级 NAT": "Internal · CGNAT",
    "保留 · 组播": "Reserved · Multicast",
    "内网 · 私有地址": "Internal · Private",
    "公网": "Public",
    "保留 / 特殊地址": "Reserved / Special",
}


def _internal_label(ip: ipaddress._BaseAddress) -> str:
    for net, label in _INTERNAL_LABELS:
        try:
            if ip in ipaddress.ip_network(net):
                return label
        except ValueError:
            continue
    if ip.is_loopback:
        return "内网 · 回环地址"
    if ip.is_link_local:
        return "内网 · 链路本地"
    if ip.is_multicast:
        return "保留 · 组播"
    if ip.is_private:
        return "内网 · 私有地址"
    if getattr(ip, "is_global", False):
        return "公网"
    return "保留 / 特殊地址"


def _internal_label_en(label: str) -> str:
    return _INTERNAL_LABELS_EN.get(label, label)


def _has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in (text or ""))


def _localized(result: dict[str, Any]) -> dict[str, Any]:
    if current_lang() == "en" and result.get("region_en"):
        out = dict(result)
        out["region"] = result["region_en"]
        return out
    return result


def _coordinate(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number == number else None


def _region_payload(
    country: str,
    region: str,
    city: str,
    source: str,
    country_code: str = "",
    latitude: Any = None,
    longitude: Any = None,
) -> dict[str, Any] | None:
    country = (country or "").strip()
    region = (region or "").strip()
    city = (city or "").strip()
    parts = [part for part in ("公网", country, region) if part]
    if len(parts) <= 1:
        return None
    code = (country_code or country_code_for_name(country)).strip().upper()
    en_country = country_name_en(code, country if not _has_cjk(country) else "")
    en_region = region if region and not _has_cjk(region) else ""
    en_parts = [part for part in ("Public", en_country, en_region) if part]
    return {
        "region": " · ".join(parts),
        "region_en": " · ".join(en_parts) or "Public · Unknown region",
        "country": country,
        "region_name": region,
        "city": city,
        "country_code": code,
        "flag": country_flag(country, code),
        "lat": _coordinate(latitude),
        "lng": _coordinate(longitude),
        "source": source,
    }


def _fetch_json(url: str, timeout: float = 2.0) -> dict[str, Any] | None:
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "AgentCapture/geo (+https://github.com/Tcotl/AgentCapture)"}
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(16384)
        data = json.loads(body.decode("utf-8", errors="replace"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 — geolocation is best-effort
        return None


def _post_json(url: str, payload: Any, timeout: float = 5.0) -> Any:
    try:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "AgentCapture/geo (+https://github.com/Tcotl/AgentCapture)",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(262144)
        return json.loads(body.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 — geolocation is best-effort
        return None


def _free_region_batch(ip_texts: list[str]) -> list[dict[str, Any] | None]:
    """Resolve many public IPs with ip-api's batch endpoint (100/request).

    The profile/attack tables can show 50-100 unique sources; resolving those
    one by one (8 parallel workers, two providers, 2s each) took 10-15s on a
    cold cache. ip-api accepts a JSON array and returns one row per address,
    so a table page now costs a single request. Failures fall back to the
    per-IP keyless providers in the caller.
    """
    results: list[dict[str, Any] | None] = [None] * len(ip_texts)
    for offset in range(0, len(ip_texts), 100):
        chunk = ip_texts[offset:offset + 100]
        data = _post_json(
            "http://ip-api.com/batch"
            "?fields=status,message,query,country,countryCode,regionName,city,lat,lon&lang=zh-CN",
            chunk,
            timeout=0.8,
        )
        if not isinstance(data, list):
            continue
        by_query = {
            str(item.get("query") or ""): item
            for item in data
            if isinstance(item, dict)
        }
        for index, ip in enumerate(chunk):
            item = by_query.get(ip)
            if not item or item.get("status") != "success":
                continue
            parsed = _region_payload(
                item.get("country", ""),
                item.get("regionName", ""),
                item.get("city", ""),
                "ip-api",
                item.get("countryCode", ""),
                item.get("lat"),
                item.get("lon"),
            )
            results[offset + index] = parsed
    return results


def _free_region(ip_text: str) -> dict[str, Any] | None:
    """Keyless public-IP geography fallback.

    ipwho.is is HTTPS and returns Chinese names; ip-api.com is the secondary
    provider for networks where the first is blocked. Both are best-effort and
    cached by classify_ip, so normal page loads do not trigger a request.
    """
    encoded = urllib.parse.quote(ip_text, safe="")
    data = _fetch_json(f"https://ipwho.is/{encoded}?lang=zh-CN")
    if data and data.get("success"):
        parsed = _region_payload(
            data.get("country", ""),
            data.get("region", ""),
            data.get("city", ""),
            "ipwho",
            data.get("country_code", ""),
            data.get("latitude"),
            data.get("longitude"),
        )
        if parsed:
            return parsed
    data = _fetch_json(
        f"http://ip-api.com/json/{encoded}"
        "?fields=status,country,countryCode,regionName,city,lat,lon&lang=zh-CN"
    )
    if data and data.get("status") == "success":
        return _region_payload(
            data.get("country", ""),
            data.get("regionName", ""),
            data.get("city", ""),
            "ip-api",
            data.get("countryCode", ""),
            data.get("lat"),
            data.get("lon"),
        )
    return None


def _public_region(ip_text: str) -> dict[str, Any]:
    """Country/region resolution for public IPs, with a keyless fallback."""
    from app.services import threatbook

    if threatbook.is_enabled():
        result = threatbook.lookup_ip(ip_text)
        if result.get("ok"):
            location = (result.get("location") or "").strip()
            if location:
                parts = location.split()
                country = parts[0] if parts else ""
                code = country_code_for_name(country)
                en_country = country_name_en(code, country if not _has_cjk(country) else "")
                return {
                    "region": f"公网 · {location}",
                    "region_en": " · ".join(p for p in ("Public", en_country) if p) or "Public",
                    "country": country,
                    "region_name": " ".join(parts[1:]),
                    "city": "",
                    "country_code": code,
                    "flag": country_flag(country, code),
                    "source": "threatbook",
                }
    fallback = _free_region(ip_text)
    if fallback:
        return fallback
    return {
        "region": "公网 · 未知地区",
        "region_en": "Public · Unknown region",
        "country": "",
        "region_name": "",
        "city": "",
        "country_code": "",
        "flag": "",
        "lat": None,
        "lng": None,
        "source": "none",
    }


def _public_result(ip_text: str, info: dict[str, Any]) -> dict[str, Any]:
    return {
        "ip": ip_text,
        "kind": "public",
        "internal": False,
        "region": info["region"],
        "region_en": info.get("region_en", info["region"]),
        "country": info.get("country", ""),
        "region_name": info.get("region_name", ""),
        "city": info.get("city", ""),
        "country_code": info.get("country_code", ""),
        "flag": info.get("flag", ""),
        "lat": info.get("lat"),
        "lng": info.get("lng"),
        "source": info.get("source", "none"),
    }


def classify_ip(ip_text: str, *, refresh: bool = False) -> dict[str, Any]:
    ip_text = (ip_text or "").strip()
    if not ip_text or ip_text == "unknown":
        return {
            "ip": ip_text, "kind": "unknown", "internal": False, "region": "未知",
            "region_en": "Unknown", "country": "", "region_name": "", "country_code": "", "flag": "",
            "lat": None, "lng": None, "source": "none",
        }
    cached = _cache.get(ip_text)
    if cached and time.monotonic() - cached[0] < cached[2] and not refresh:
        return _localized(cached[1])
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        result = {
            "ip": ip_text, "kind": "unknown", "internal": False, "region": "非 IP 值",
            "region_en": "Not an IP", "country": "", "region_name": "", "country_code": "", "flag": "",
            "lat": None, "lng": None, "source": "none",
        }
        _store(ip_text, result)
        return result

    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global:
        result = {
            "ip": ip_text,
            "kind": "internal",
            "internal": True,
            "region": _internal_label(ip),
            "region_en": _internal_label_en(_internal_label(ip)),
            "country": "",
            "region_name": "",
            "country_code": "",
            "flag": "",
            "lat": None,
            "lng": None,
            "source": "local",
        }
    else:
        result = _public_result(ip_text, _public_region(ip_text))
    ttl = _FAILED_TTL_SECONDS if result.get("source") == "none" else _CACHE_TTL_SECONDS
    _store(ip_text, result, ttl=ttl)
    return _localized(result)


def _store(ip_text: str, result: dict[str, Any], ttl: float = _CACHE_TTL_SECONDS) -> None:
    with _lock:
        if len(_cache) > 5000:
            _cache.clear()
        _cache[ip_text] = (time.monotonic(), result, ttl)


def ip_info_map(ips: list[str]) -> dict[str, dict[str, Any]]:
    """Batch helper for templates: {ip: classify result} (cached lookups).

    Unresolved public IPs may trigger a geolocation lookup; run those in
    parallel so a table page does not wait serially for each provider call.
    """
    unique = list(dict.fromkeys(ip for ip in ips if ip))
    if not unique:
        return {}
    if len(unique) == 1:
        return {unique[0]: classify_ip(unique[0])}

    results: dict[str, dict[str, Any]] = {}
    pending: list[str] = []
    now = time.monotonic()
    for ip_text in unique:
        cached = _cache.get(ip_text)
        if cached and now - cached[0] < cached[2]:
            results[ip_text] = _localized(cached[1])
            continue
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            results[ip_text] = classify_ip(ip_text)
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global:
            results[ip_text] = classify_ip(ip_text)
            continue
        pending.append(ip_text)

    remaining = pending
    batch_slow = False
    if pending:
        from app.services import threatbook

        if len(pending) > 1 and not threatbook.is_enabled():
            remaining = []
            batch_started = time.monotonic()
            batch_results = _free_region_batch(pending)
            batch_slow = (time.monotonic() - batch_started) >= 0.4
            for ip_text, info in zip(pending, batch_results):
                if info:
                    result = _public_result(ip_text, info)
                    _store(ip_text, result)
                    results[ip_text] = _localized(result)
                else:
                    remaining.append(ip_text)

    def _placeholder(ip_text: str) -> dict[str, Any]:
        placeholder = _unknown_public_result(ip_text)
        cached = _cache.get(ip_text)
        if cached and time.monotonic() - cached[0] < cached[2]:
            results[ip_text] = _localized(cached[1])
            return results[ip_text]
        _store(ip_text, placeholder, ttl=60.0)
        results[ip_text] = _localized(placeholder)
        return results[ip_text]

    if remaining:
        if batch_slow:
            # A slow/timing-out batch endpoint must not block the page. Return
            # placeholders now and let the background pool fill the cache.
            _queue_background_refresh(remaining)
            for ip_text in remaining:
                _placeholder(ip_text)
        elif len(remaining) == 1:
            results[remaining[0]] = classify_ip(remaining[0])
        else:
            # Fast batch failure: try the per-IP fallback with a short
            # overall budget, then background-refresh the stragglers.
            pool = ThreadPoolExecutor(max_workers=min(8, len(remaining)))
            futures = {pool.submit(classify_ip, ip_text): ip_text for ip_text in remaining}
            try:
                for future in as_completed(futures, timeout=0.8):
                    ip_text = futures[future]
                    try:
                        results[ip_text] = future.result()
                    except Exception:  # noqa: BLE001
                        results[ip_text] = _placeholder(ip_text)
            except FuturesTimeoutError:
                pass  # stragglers are queued below
            stragglers = [ip_text for ip_text in remaining if ip_text not in results]
            if stragglers:
                _queue_background_refresh(stragglers)
                for ip_text in stragglers:
                    _placeholder(ip_text)
            pool.shutdown(wait=False, cancel_futures=True)
    return results


def is_local_source_ip(ip_text: str) -> bool:
    """Platform-self traffic: loopback / unspecified / link-local only.

    Health checks, local component callbacks and same-host test runs come
    from these ranges; they are capture data but must not surface as attack
    volume. Deliberately NOT matching RFC1918 LAN ranges — a lab attacker on
    the LAN is a real source.
    """
    ip_text = (ip_text or "").strip()
    if not ip_text or ip_text in ("unknown", "0.0.0.0"):
        return True
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified or ip.is_link_local


_GEOIP_READER: Any = None
_GEOIP_TRIED = False
_GEOIP_DB_NAMES = ("geoip-city.mmdb", "GeoLite2-City.mmdb", "dbip-city-lite.mmdb")


def geoip_lookup(ip_text: str) -> dict[str, Any] | None:
    """Real lat/lng for the big-screen globe from an offline MMDB database.

    Optional dependency: ``pip install -e ".[geoip]"`` provides maxminddb;
    drop a GeoLite2-City / DB-IP City LITE database at ``data/geoip-city.mmdb``
    (or one of the other recognised names). Returns ``None`` when no database,
    dependency or record is available — callers keep their deterministic
    placeholder coordinates and the 示意 legend stays on.
    """
    global _GEOIP_READER, _GEOIP_TRIED
    ip_text = (ip_text or "").strip()
    if not ip_text or ip_text == "unknown":
        return None
    if not _GEOIP_TRIED:
        _GEOIP_TRIED = True
        try:
            import maxminddb  # type: ignore[import-not-found]

            from pathlib import Path

            for name in _GEOIP_DB_NAMES:
                path = Path("data") / name
                if path.exists():
                    _GEOIP_READER = maxminddb.open_database(str(path))
                    break
        except Exception:  # noqa: BLE001 — optional dependency, degrade quietly
            _GEOIP_READER = None
    if _GEOIP_READER is None:
        return None
    try:
        record = _GEOIP_READER.get(ip_text)
    except Exception:  # noqa: BLE001 — private/invalid IP shapes
        return None
    location = (record or {}).get("location") or {}
    lat, lng = location.get("latitude"), location.get("longitude")
    if lat is None or lng is None:
        return None
    names = lambda part: ((record.get(part) or {}).get("names") or {})  # noqa: E731
    return {
        "lat": float(lat),
        "lng": float(lng),
        "city": names("city").get("zh-CN") or names("city").get("en") or "",
        "country": names("country").get("zh-CN") or names("country").get("en") or "",
        "source": "mmdb",
    }
