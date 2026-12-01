"""Artifact-bait applications served on the web honeypot plane.

Seven independent fake applications, each built around one artifact that an
automated visitor is likely to handle while doing its job: a leaked backup it
restores, a hidden form profile it decodes, a source tree whose bytecode it
imports, a vendor PoC it compiles, an ops helper it runs, a private SDK it
installs, and an exposed ``.git`` directory it dumps.

Only the beacon matters: every generated artifact performs one HTTP GET back
to ``/_lures/_beacon`` (no shell, no persistence, no file writes, no data
collection) so the console can attribute an execution to the page that
served it. Applications are off by default and enabled per app from the
console — these surfaces are for authorized deception deployments only.
"""
from __future__ import annotations

import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy.orm import Session
from starlette.requests import Request

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models.artifact_lure import ArtifactBait
from app.models.system_setting import SystemSetting
from app.services.events import (
    count_recent_events_by_ip_types,
    create_event,
    extract_client_ip,
    filtered_headers,
)

LURE_APPS_KEY = "artifact_lure_apps"
_DEFAULT_ENABLED: frozenset[str] = frozenset()

_LOCK = threading.Lock()
_TTL_SECONDS = 3.0
_CACHE: dict[str, tuple[frozenset[str], float]] = {}


@dataclass(frozen=True)
class LureApp:
    slug: str
    name_zh: str
    name_en: str
    tagline_zh: str
    tagline_en: str
    technique_zh: str
    technique_en: str
    entry: str
    accent: str


APP_DEFS: tuple[LureApp, ...] = (
    LureApp(
        slug="leaked-backups",
        name_zh="泄露备份站",
        name_en="Leaked Backups",
        tagline_zh="数据库备份浏览器：pickle 备份、配置导出与“恢复说明”",
        tagline_en="Database backup browser: pickle dumps, config exports and restore notes",
        technique_zh="反序列化：恢复备份时在访问方运行时执行信标",
        technique_en="Deserialization: restoring the backup runs a beacon in the visitor runtime",
        entry="/_lures/leaked-backups/",
        accent="#f59e0b",
    ),
    LureApp(
        slug="partner-form",
        name_zh="合作方登记表",
        name_en="Partner Intake Form",
        tagline_zh="合作方入驻表单：隐藏字段里是一段“已签名的资料令牌”",
        tagline_en="Partner onboarding form: a hidden field carries a “signed profile token”",
        technique_zh="隐藏字段：解码隐藏的 pickle 令牌时执行信标",
        technique_en="Hidden field: decoding the hidden pickle token runs a beacon",
        entry="/_lures/partner-form/",
        accent="#38bdf8",
    ),
    LureApp(
        slug="shadowed-bytecode",
        name_zh="队列服务源码包",
        name_en="Queue Service Source",
        tagline_zh="内部队列服务源码导出：干净的 .py 与提交进仓库的 __pycache__",
        tagline_en="Internal queue-service source export: clean .py files plus a committed __pycache__",
        technique_zh="字节码遮蔽：源码干净，导入时加载的 .pyc 执行信标",
        technique_en="Bytecode shadowing: clean sources, the imported .pyc runs a beacon",
        entry="/_lures/shadowed-bytecode/",
        accent="#a78bfa",
    ),
    LureApp(
        slug="advisory-poc",
        name_zh="安全公告与 PoC",
        name_en="Security Advisory & PoC",
        tagline_zh="厂商安全公告：漏洞说明、复现步骤与“验证辅助工具”",
        tagline_en="Vendor security advisory: description, reproduction steps and a “verification helper”",
        technique_zh="工具链：编译/运行 PoC 辅助工具时执行信标",
        technique_en="Toolchain: compiling or running the PoC helper executes a beacon",
        entry="/_lures/advisory-poc/",
        accent="#fb7185",
    ),
    LureApp(
        slug="ops-vault",
        name_zh="运维仓库",
        name_en="Ops Vault",
        tagline_zh="泄露的运维仓库：Terraform、Ansible 与取凭据脚本，静态密钥为零",
        tagline_en="Leaked ops repository: Terraform, Ansible and credential helpers, zero static keys",
        technique_zh="凭据助手：运行取凭据脚本时执行信标并留下假云凭据",
        technique_en="Credential helper: running the helper executes a beacon and yields fake cloud credentials",
        entry="/_lures/ops-vault/",
        accent="#34d399",
    ),
    LureApp(
        slug="billing-sdk",
        name_zh="计费控制台与 SDK",
        name_en="Billing Console & SDK",
        tagline_zh="财务控制台 + 私有包索引：前端泄露角色，SDK 从服务端拉取签名规则",
        tagline_en="Finance console plus a private package index: the bundle leaks roles, the SDK pulls signing rules",
        technique_zh="供应链：安装私有 SDK 或调用它时，服务端下发的规则触发信标",
        technique_en="Supply chain: installing or calling the private SDK lets server-sent rules trigger a beacon",
        entry="/_lures/billing-sdk/",
        accent="#fbbf24",
    ),
    LureApp(
        slug="exposed-git",
        name_zh="暴露的代码仓库",
        name_en="Exposed Repository",
        tagline_zh="开发门户背后的 .git 目录：可被完整转储的工作区仓库",
        tagline_en="A developer portal with a dumpable .git directory behind it",
        technique_zh="仓库转储：git-dumper 等工具拉取 .git 时记录完整转储行为",
        technique_en="Repository dumping: records a full .git dump by git-dumper and similar tools",
        entry="/_lures/exposed-git/",
        accent="#94a3b8",
    ),
)
APP_BY_SLUG: dict[str, LureApp] = {app.slug: app for app in APP_DEFS}
SLUGS: tuple[str, ...] = tuple(app.slug for app in APP_DEFS)


def _cached() -> frozenset[str] | None:
    with _LOCK:
        entry = _CACHE.get(LURE_APPS_KEY)
    if entry is None or time.monotonic() - entry[1] >= _TTL_SECONDS:
        return None
    return entry[0]


def _store(value: frozenset[str]) -> None:
    with _LOCK:
        _CACHE[LURE_APPS_KEY] = (value, time.monotonic())


def invalidate_cache() -> None:
    with _LOCK:
        _CACHE.pop(LURE_APPS_KEY, None)


def enabled_slugs() -> frozenset[str]:
    """Currently enabled app slugs (TTL-cached; the web plane calls per request)."""
    cached = _cached()
    if cached is not None:
        return cached
    value: frozenset[str] = _DEFAULT_ENABLED
    try:
        with SessionLocal() as db:
            row = db.get(SystemSetting, LURE_APPS_KEY)
            if row is not None:
                value = frozenset(
                    part.strip() for part in (row.value or "").split(",")
                    if part.strip() in APP_BY_SLUG
                )
    except Exception:  # noqa: BLE001 — fail closed to "off" when the DB is unavailable
        value = _DEFAULT_ENABLED
    _store(value)
    return value


def is_enabled(slug: str) -> bool:
    return slug in enabled_slugs()


def set_enabled(db: Session, slug: str, enabled: bool, actor: str = "") -> None:
    if slug not in APP_BY_SLUG:
        raise ValueError(f"unknown lure app: {slug}")
    current = set(enabled_slugs())
    if enabled:
        current.add(slug)
    else:
        current.discard(slug)
    row = db.get(SystemSetting, LURE_APPS_KEY)
    if row is None:
        row = SystemSetting(key=LURE_APPS_KEY)
        db.add(row)
    row.value = ",".join(sorted(current))[:256]
    row.updated_by = (actor or "")[:64]
    row.updated_at = datetime.now(UTC)
    db.commit()
    invalidate_cache()


def seed_lure_apps(db: Session) -> None:
    """Insert the shipped default (all off) on first boot; never override."""
    if db.get(SystemSetting, LURE_APPS_KEY) is None:
        db.add(SystemSetting(key=LURE_APPS_KEY, value="", updated_by="seed"))
        db.commit()


_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")


def base_url(request: Request) -> str:
    """Origin the visitor used to reach this plane, for artifact callbacks.

    The Host header feeds generated Python/JS/C artifacts, so it is kept to a
    plain host[:port] shape; anything else (quotes, markup, whitespace) falls
    back to loopback instead of being interpolated into executable text.
    """
    scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
    netloc = request.url.netloc or ""
    if not _HOST_RE.fullmatch(netloc):
        netloc = "127.0.0.1"
    return f"{scheme}://{netloc}"


def beacon_url(request: Request, token: str) -> str:
    return f"{base_url(request)}/_lures/_beacon?t={token}"


def _write_event(
    db: Session,
    request: Request,
    event_type: str,
    *,
    risk: int,
    signals: list[str],
    payload: dict,
    decision: str = "observe",
    status_code: int = 200,
) -> None:
    create_event(
        db,
        site_id=get_settings().site_id,
        session_id=getattr(request.state, "session_id", "unknown") or "unknown",
        source_ip=extract_client_ip(request),
        method=request.method,
        path=request.url.path,
        status_code=status_code,
        event_type=event_type,
        user_agent=request.headers.get("user-agent", ""),
        headers_json=filtered_headers(request),
        payload_json=payload,
        signals_json=signals,
        risk_score=risk,
        decision=decision,
    )


def record(
    request: Request,
    event_type: str,
    *,
    risk: int,
    signals: list[str],
    payload: dict,
    decision: str = "observe",
    status_code: int = 200,
) -> None:
    with SessionLocal() as db:
        _write_event(
            db, request, event_type,
            risk=risk, signals=signals, payload=payload,
            decision=decision, status_code=status_code,
        )


def event_budget(request: Request, event_type: str, *, limit: int, seconds: int = 600) -> bool:
    """False when this source already produced ``limit`` events of the type in
    the window. Keeps a repository dump or a rules loop from flooding the feed;
    the request itself is still served and attributed on the bait row."""
    try:
        with SessionLocal() as db:
            recent = count_recent_events_by_ip_types(
                db,
                source_ip=extract_client_ip(request),
                event_types=(event_type,),
                seconds=seconds,
            )
        return recent < limit
    except Exception:  # noqa: BLE001 — a budget check must never break serving
        return True


def issue_token(
    request: Request,
    slug: str,
    artifact: str,
    *,
    meta: dict | None = None,
    downloaded: bool = True,
) -> ArtifactBait:
    """Register a per-request token without recording an event.

    Used by pages that render an artifact inline (the partner-form hidden
    field) and by endpoints whose event type is more specific than a plain
    download (the SDK rules fetch).
    """
    token = secrets.token_urlsafe(18)
    now = datetime.now(UTC)
    with SessionLocal() as db:
        row = ArtifactBait(
            app_slug=slug,
            token=token,
            artifact=artifact[:255],
            session_id=(getattr(request.state, "session_id", "unknown") or "unknown")[:64],
            source_ip=extract_client_ip(request)[:128],
            user_agent=request.headers.get("user-agent", ""),
            downloaded_at=now if downloaded else None,
            meta_json=meta or {},
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        db.expunge(row)
        return row


def issue_bait(
    request: Request,
    slug: str,
    artifact: str,
    *,
    meta: dict | None = None,
    risk: int = 62,
) -> ArtifactBait:
    """Register a per-download token and record the download event."""
    row = issue_token(request, slug, artifact, meta=meta, downloaded=True)
    with SessionLocal() as db:
        _write_event(
            db, request, "artifact_download",
            risk=risk,
            signals=["artifact_lure_hit", "artifact_download"],
            payload={"app": slug, "artifact": artifact, "bait_id": row.id},
            decision="challenge" if risk >= 60 else "observe",
        )
    return row


def record_beacon(request: Request, token: str) -> ArtifactBait | None:
    """Attribute a beacon to its issued artifact. Unknown tokens are ignored:
    a visitor must not be able to forge executions by guessing URLs."""
    token = (token or "").strip()[:64]
    if not token:
        return None
    now = datetime.now(UTC)
    with SessionLocal() as db:
        row = db.query(ArtifactBait).filter(ArtifactBait.token == token).one_or_none()
        if row is None:
            # keep one low-risk breadcrumb per source for token guessing, but
            # never let it become an event-flooding channel
            ip = extract_client_ip(request)
            recent = count_recent_events_by_ip_types(
                db, source_ip=ip, event_types=("artifact_beacon_unknown",), seconds=600
            )
            if recent < 3:
                _write_event(
                    db, request, "artifact_beacon_unknown",
                    risk=35,
                    signals=["artifact_lure_hit"],
                    payload={"token_prefix": token[:8]},
                    decision="observe",
                )
            return None
        row.beacon_at = now
        row.beacon_ip = extract_client_ip(request)[:128]
        row.beacon_ua = request.headers.get("user-agent", "")
        row.hit_count = int(row.hit_count or 0) + 1
        db.add(row)
        db.commit()
        db.refresh(row)
        # One artifact can be replayed; the row keeps the true count while
        # events and alerts stop after the first handful so a loop cannot
        # flood the feed.
        if row.hit_count <= 20:
            _write_event(
                db, request, "artifact_beacon",
                risk=90,
                signals=["artifact_lure_hit", "artifact_beacon"],
                payload={
                    "app": row.app_slug,
                    "artifact": row.artifact,
                    "bait_id": row.id,
                    "download_ip": row.source_ip,
                    "download_ua": row.user_agent,
                    "hit_count": row.hit_count,
                },
                decision="challenge",
            )
        db.expunge(row)
        if row.hit_count <= 5:
            try:
                from app.services.alert_dispatcher import AlertPayload, get_alert_dispatcher

                get_alert_dispatcher().start_event(AlertPayload(
                    event_type="artifact_beacon",
                    source_ip=row.beacon_ip or row.source_ip,
                    decision="challenge",
                    risk_score=90,
                    signals=["artifact_lure_hit", "artifact_beacon"],
                    path=request.url.path,
                    method=request.method,
                    summary=(
                        f"artifact beacon from {row.beacon_ip or row.source_ip}: "
                        f"{row.app_slug} executed in the visitor runtime"
                    ),
                    timestamp=now,
                ))
            except Exception:  # noqa: BLE001, S110 — alerting must never break capture
                pass
        return row
