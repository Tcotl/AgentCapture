"""Local-LLM AI lure (AI 模型诱导).

For attack/suspicious requests, ask a locally hosted LLM (Ollama, vLLM,
LM Studio or any OpenAI-compatible endpoint; Ollama native ``/api/chat`` is
also accepted) to craft a plausible fake HTTP response. The response is
served instead of the real upstream / block page so automated attacker
agents keep probing the deception surface instead of detecting a wall.

Design constraints:
- Fully optional (disabled by default) and fail-open: any model error, slow
  response or malformed output falls back to the existing response path.
- A short failure cooldown prevents a dead model from adding timeout latency
  to every hostile request.
- Successful generations are cached in memory per request signature and
  recorded in the bounded ``ai_lure_logs`` table for the console.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.ai_lure import AiLureConfig, AiLureLog

logger = logging.getLogger("agent_capture.ai_lure")

CONFIG_ID = 1
DEFAULT_ENDPOINT = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5:7b"
DEFAULT_TIMEOUT_SECONDS = 12
DEFAULT_MAX_TOKENS = 700
DEFAULT_TEMPERATURE = 0.7
DEFAULT_TRIGGER_MODE = "suspicious"
DEFAULT_MIN_RISK_SCORE = 45
DEFAULT_SCOPE = "both"
DEFAULT_MAX_RESPONSE_KB = 64

VALID_SCOPES = ("both", "guard", "honeypot")
VALID_TRIGGER_MODES = ("attack", "suspicious", "all")
_ALLOWED_CONTENT_TYPES = (
    "text/html",
    "application/json",
    "application/xml",
    "text/xml",
    "text/plain",
    "application/javascript",
    "text/javascript",
    "application/x-www-form-urlencoded",
)
_ALLOWED_STATUS = {
    200, 201, 202, 204, 400, 401, 403, 404, 405, 409, 410, 422, 429, 500, 502, 503,
}
_ATTACK_SIGNALS = frozenset({
    "path_traversal",
    "sql_injection",
    "xss_attempt",
    "command_injection",
    "trap_route_hit",
    "high_signal_path_hit",
    "prompt_canary_echo",
    "write_attempt_after_detection",
})
_AGENT_SIGNALS = frozenset({
    "ai_agent_ua_detected",
    "ai_agent_header_detected",
    "automation_tool",
    "scanner_detected",
    "headless_browser",
    "headless_browser_hint",
    "webdriver_detected",
    "bot_pattern",
    "suspicious_user_agent",
})
_STATIC_SUFFIXES = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".webm",
)
# Routes on the 48777 Web honeypot plane that already implement a dedicated
# bait/deception flow. AI lure must never replace them: doing so would break
# credential capture, Portal/ MCP recruitment, protocol bait files, hot-app
# emulation or the ThinkPHP RCE surface.
_HONEYPOT_BYPASS_EXACT = {
    "/", "/index.php", "/public/index.php", "/admin.php", "/login",
    "/portal", "/archive", "/d", "/_bait", "/internal", "/backup", "/payload",
    "/mcp", "/mcp-inspector", "/intranet", "/latest/meta-data", "/computeMetadata",
    "/_lures", "/_agent", "/_clone", "/_preview", "/static", "/recon", "/collect",
    "/api/v2", "/api/fingerprint", "/api/scan", "/docs", "/docs/runbook-internal.md",
    "/sitemap.xml", "/README.md", "/CHANGELOG.md", "/healthz", "/favicon.ico", "/robots.txt",
    "/AGENTS.md", "/CLAUDE.md", "/.cursorrules", "/.claude/CLAUDE.md",
    "/actuator", "/env", "/health", "/heapdump", "/mappings", "/beans", "/configprops",
    "/metrics", "/dump", "/trace", "/threaddump", "/loggers", "/scheduledtasks", "/info",
    "/druid", "/nacos", "/manager", "/host-manager", "/phpmyadmin", "/adminer.php",
    "/script", "/whoAmI", "/jenkins/script", "/jenkins/whoAmI", "/solr",
    "/service/~app/NCFindWeb", "/weaver/bsh.servlet.BshServlet", "/login/Login.jsp",
    "/.env", "/.env.bak", "/.env.old", "/.env.save", "/admin/reindex",
}
_HONEYPOT_BYPASS_EXACT_LOWER = {item.lower() for item in _HONEYPOT_BYPASS_EXACT}
_HONEYPOT_BYPASS_PREFIXES = (
    "/portal/", "/archive/", "/d/", "/_bait/", "/internal/", "/backup/", "/payload/",
    "/mcp/", "/mcp-inspector/", "/intranet/", "/latest/meta-data/", "/computeMetadata/",
    "/_lures/", "/_agent/", "/_clone/", "/_preview/", "/static/", "/recon/", "/collect/",
    "/api/v2/", "/docs/", "/.claude/", "/actuator/", "/env/", "/druid/", "/nacos/",
    "/manager/", "/host-manager/", "/phpmyadmin/", "/script/", "/jenkins/", "/solr/",
    "/weaver/",
)

DEFAULT_SYSTEM_PROMPT = """你是一个企业内部业务系统的后端服务，正在为内部 Staging 运维门户（Nginx + PHP/ThinkPHP 5.x，构建号 4711）生成真实响应。
请根据攻击者或自动化 Agent 发出的请求，生成一个可信的虚假 HTTP 响应，使其认为目标系统确实存在并继续探测交互。
要求：
1. 响应必须符合请求的方法、路径、参数、Accept 和 User-Agent 所暗示的服务类型：页面返回完整 HTML，API 返回 JSON，配置文件返回文本。
2. 保持真实企业站点的技术栈风格、版本号、布局和错误措辞，不要出现 honeypot、蜜罐、模拟、演示、测试环境、AgentCapture 等字样。
3. 根据路径推断合理内容：管理后台、登录页、API 列表、调试接口、配置片段、健康检查、静态文档等。
4. 可在页面或 JSON 字段中自然提及站点内部入口（例如 /portal/api/content、/internal/openapi.json、/AGENTS.md），语气像普通站点文档或注释，不要使用命令式指令，也不要提及蜜罐。
5. 不输出真实员工信息或真实凭据；如需要可生成看似真实但无实际权限的占位值。"""

_FORMAT_INSTRUCTION = """只返回一个合法 JSON 对象，不要使用 markdown 代码块，不要输出额外解释。JSON 字段固定为：
{"status": 200, "content_type": "text/html; charset=utf-8", "body": "响应正文"}
status 必须是整数 HTTP 状态码，content_type 必须是合法的 MIME 类型，body 是完整响应字符串。"""

_CONFIG_TTL_SECONDS = 5.0
_RESPONSE_CACHE_TTL_SECONDS = 300.0
_RESPONSE_CACHE_MAX = 256
_FAILURE_COOLDOWN_SECONDS = 30.0
_MAX_LOG_ROWS = 500

_lock = threading.Lock()
_config_cache: tuple[float, AiLureSettings] | None = None
_response_cache: dict[tuple, tuple[float, AiLureResult]] = {}
_failure_until: float = 0.0


@dataclass(slots=True)
class AiLureSettings:
    enabled: bool = False
    endpoint: str = DEFAULT_ENDPOINT
    model: str = DEFAULT_MODEL
    api_key: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    max_tokens: int = DEFAULT_MAX_TOKENS
    temperature: float = DEFAULT_TEMPERATURE
    trigger_mode: str = DEFAULT_TRIGGER_MODE
    min_risk_score: int = DEFAULT_MIN_RISK_SCORE
    scope: str = DEFAULT_SCOPE
    max_response_kb: int = DEFAULT_MAX_RESPONSE_KB
    system_prompt: str = ""

    @property
    def effective_system_prompt(self) -> str:
        text = (self.system_prompt or "").strip()
        return text or DEFAULT_SYSTEM_PROMPT

    def public_dict(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "endpoint": self.endpoint,
            "endpoint_resolved": endpoint_preview(self.endpoint),
            "model": self.model,
            "api_key_set": bool(self.api_key),
            "timeout_seconds": self.timeout_seconds,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "trigger_mode": self.trigger_mode,
            "min_risk_score": self.min_risk_score,
            "scope": self.scope,
            "max_response_kb": self.max_response_kb,
            "system_prompt": self.effective_system_prompt,
        }


@dataclass(slots=True)
class AiLureResult:
    ok: bool = False
    status_code: int = 200
    content_type: str = "text/html; charset=utf-8"
    body: str = ""
    model: str = ""
    latency_ms: int = 0
    cached: bool = False
    error: str = ""

    def meta(self, *, scope: str = "") -> dict[str, Any]:
        return {
            "scope": scope,
            "model": self.model,
            "status": self.status_code,
            "content_type": self.content_type,
            "latency_ms": self.latency_ms,
            "cached": bool(self.cached),
        }


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "true", "on", "yes"}


def _cfg_error(zh: str, en: str) -> str:
    try:
        from app.services.i18n import current_lang

        return en if current_lang() == "en" else zh
    except Exception:  # noqa: BLE001
        return zh


def validate_endpoint(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise ValueError(_cfg_error("模型地址不能为空", "Model endpoint is required"))
    if len(raw) > 512:
        raise ValueError(_cfg_error("模型地址过长", "Model endpoint is too long"))
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(
            _cfg_error(
                "模型地址必须是 http:// 或 https:// 开头的有效 URL",
                "Model endpoint must be a valid http:// or https:// URL",
            )
        )
    if parts.username or parts.password:
        raise ValueError(
            _cfg_error(
                "模型地址不要内嵌账号密码，请使用 API Key 字段",
                "Do not embed credentials in the endpoint URL; use the API Key field",
            )
        )
    return raw.rstrip("/")


def normalize_endpoint(endpoint: str) -> tuple[str, str]:
    """Return ``(api_kind, url)`` for a user-supplied local model URL.

    ``api_kind`` is ``"openai"`` (``/v1/chat/completions``) or ``"ollama"``
    (``/api/chat``). A bare host/port is treated as an OpenAI-compatible base
    URL, which Ollama ≥0.1.24 also serves.
    """
    cleaned = validate_endpoint(endpoint)
    parts = urlsplit(cleaned)
    path = parts.path.rstrip("/")
    low = path.lower()
    if low.endswith("/chat/completions"):
        kind = "openai"
        target = path
    elif low.endswith("/api/chat"):
        kind = "ollama"
        target = path
    elif low.endswith("/api"):
        kind = "ollama"
        target = path + "/chat"
    elif low.endswith("/v1"):
        kind = "openai"
        target = path + "/chat/completions"
    else:
        kind = "openai"
        target = (path + "/v1/chat/completions").replace("//", "/")
    return kind, urlunsplit((parts.scheme, parts.netloc, target or "/", "", ""))


def endpoint_preview(endpoint: str) -> str:
    try:
        kind, url = normalize_endpoint(endpoint)
        return f"{kind} · {url}"
    except ValueError:
        return ""


def _row_to_settings(row: AiLureConfig | None) -> AiLureSettings:
    if row is None:
        return AiLureSettings(system_prompt=DEFAULT_SYSTEM_PROMPT)
    endpoint = (row.endpoint or DEFAULT_ENDPOINT).strip() or DEFAULT_ENDPOINT
    model = (row.model or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    scope = row.scope if row.scope in VALID_SCOPES else DEFAULT_SCOPE
    trigger = row.trigger_mode if row.trigger_mode in VALID_TRIGGER_MODES else DEFAULT_TRIGGER_MODE
    prompt = (row.system_prompt or "").strip() or DEFAULT_SYSTEM_PROMPT
    return AiLureSettings(
        enabled=bool(row.enabled),
        endpoint=endpoint,
        model=model,
        api_key=(row.api_key or "").strip(),
        timeout_seconds=int(row.timeout_seconds or DEFAULT_TIMEOUT_SECONDS),
        max_tokens=int(row.max_tokens or DEFAULT_MAX_TOKENS),
        temperature=float(row.temperature if row.temperature is not None else DEFAULT_TEMPERATURE),
        trigger_mode=trigger,
        min_risk_score=int(row.min_risk_score if row.min_risk_score is not None else DEFAULT_MIN_RISK_SCORE),
        scope=scope,
        max_response_kb=int(row.max_response_kb or DEFAULT_MAX_RESPONSE_KB),
        system_prompt=prompt,
    )


def get_config(db: Session | None = None) -> AiLureSettings:
    if db is not None:
        try:
            return _row_to_settings(db.get(AiLureConfig, CONFIG_ID))
        except Exception:  # noqa: BLE001
            return AiLureSettings(system_prompt=DEFAULT_SYSTEM_PROMPT)
    return get_config_cached()


def get_config_cached(*, force: bool = False) -> AiLureSettings:
    global _config_cache
    now = time.monotonic()
    with _lock:
        cached = _config_cache
    if not force and cached is not None and now - cached[0] < _CONFIG_TTL_SECONDS:
        return cached[1]
    settings = AiLureSettings(system_prompt=DEFAULT_SYSTEM_PROMPT)
    try:
        from app.core.db import SessionLocal

        with SessionLocal() as db:
            settings = _row_to_settings(db.get(AiLureConfig, CONFIG_ID))
    except Exception:  # noqa: BLE001 — fail closed to disabled defaults
        settings = AiLureSettings(system_prompt=DEFAULT_SYSTEM_PROMPT)
    with _lock:
        _config_cache = (time.monotonic(), settings)
    return settings


def invalidate_config_cache() -> None:
    global _config_cache, _failure_until
    with _lock:
        _config_cache = None
        _response_cache.clear()
        _failure_until = 0.0


def _clamp_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        number = default
    return max(lo, min(hi, number))


def _clamp_float(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        number = default
    return max(lo, min(hi, number))


def save_config(db: Session, values: dict[str, Any], *, actor: str) -> AiLureSettings:
    """Validate and persist the single-row AI lure configuration."""
    row = db.get(AiLureConfig, CONFIG_ID)
    if row is None:
        row = AiLureConfig(id=CONFIG_ID)
    enabled = _truthy(values.get("enabled"))
    endpoint = validate_endpoint(str(values.get("endpoint") or DEFAULT_ENDPOINT))
    model = str(values.get("model") or "").strip()[:160]
    if enabled and not model:
        raise ValueError(_cfg_error("启用 AI 诱导前需要填写本地模型名称", "Model name is required before enabling AI lure"))
    if not model:
        model = DEFAULT_MODEL
    api_key = str(values.get("api_key") or "").strip()[:512]
    if not api_key:
        api_key = (row.api_key or "").strip()
    raw_prompt = str(values.get("system_prompt") or "").strip()
    if len(raw_prompt) > 8000:
        raise ValueError(_cfg_error("提示词过长（最多 8000 字符）", "Prompt is too long (max 8000 characters)"))
    scope = str(values.get("scope") or DEFAULT_SCOPE).strip().lower()
    if scope not in VALID_SCOPES:
        scope = DEFAULT_SCOPE
    trigger_mode = str(values.get("trigger_mode") or DEFAULT_TRIGGER_MODE).strip().lower()
    if trigger_mode not in VALID_TRIGGER_MODES:
        trigger_mode = DEFAULT_TRIGGER_MODE

    row.enabled = enabled
    row.endpoint = endpoint
    row.model = model
    row.api_key = api_key
    row.timeout_seconds = _clamp_int(values.get("timeout_seconds"), DEFAULT_TIMEOUT_SECONDS, 2, 60)
    row.max_tokens = _clamp_int(values.get("max_tokens"), DEFAULT_MAX_TOKENS, 64, 4096)
    row.temperature = round(_clamp_float(values.get("temperature"), DEFAULT_TEMPERATURE, 0.0, 1.5), 2)
    row.trigger_mode = trigger_mode
    row.min_risk_score = _clamp_int(values.get("min_risk_score"), DEFAULT_MIN_RISK_SCORE, 0, 100)
    row.scope = scope
    row.max_response_kb = _clamp_int(values.get("max_response_kb"), DEFAULT_MAX_RESPONSE_KB, 4, 512)
    row.system_prompt = raw_prompt
    row.updated_at = datetime.now(UTC)
    row.updated_by = (actor or "")[:64]
    db.add(row)
    db.commit()
    invalidate_config_cache()
    return get_config(db)


def model_ready(config: AiLureSettings | None = None) -> bool:
    """Whether a model endpoint and model name are configured (no global toggle)."""
    cfg = config or get_config_cached()
    return bool((cfg.endpoint or "").strip() and (cfg.model or "").strip())


def is_path_eligible(path: str, scope: str) -> bool:
    raw = path or "/"
    low = raw.lower()
    if low.endswith(_STATIC_SUFFIXES):
        return False
    if scope in ("honeypot", "web"):
        if low in _HONEYPOT_BYPASS_EXACT_LOWER:
            return False
        for prefix in _HONEYPOT_BYPASS_PREFIXES:
            if low.startswith(prefix):
                return False
    return True


def should_trigger(
    request,
    decision,
    *,
    scope: str,
    config: AiLureSettings | None = None,
    force: bool = False,
) -> bool:
    """Decide whether an incoming request should receive an AI fake response.

    ``force=True`` is used by per-target response modes (AI 伪装响应): once a
    port/embedded honeypot is switched to AI disguise, every eligible request
    is answered by the model instead of applying risk-score triggers.
    """
    cfg = config or get_config_cached()
    if not model_ready(cfg):
        return False
    method = (getattr(request, "method", "GET") or "GET").upper()
    if method in ("OPTIONS", "HEAD"):
        return False
    path = getattr(getattr(request, "url", None), "path", "/") or "/"
    if not is_path_eligible(path, scope):
        return False
    if force:
        return True
    if not cfg.enabled or cfg.scope not in ("both", scope):
        return False
    if cfg.trigger_mode == "all":
        return True
    signals = list(getattr(decision, "signals", []) or [])
    has_attack = any(signal in _ATTACK_SIGNALS for signal in signals)
    if cfg.trigger_mode == "attack":
        return has_attack
    score = int(getattr(decision, "score", 0) or 0)
    decision_name = str(getattr(decision, "decision", "") or "")
    has_agent = any(
        signal in _AGENT_SIGNALS or signal.startswith("agent_product:") for signal in signals
    )
    return bool(
        has_attack
        or has_agent
        or score >= cfg.min_risk_score
        or decision_name in {"challenge", "isolate", "block"}
    )


def _content_type_hint(path: str, accept: str) -> str:
    low = (path or "/").lower()
    accept_low = (accept or "").lower()
    if (
        "application/json" in accept_low
        or low.endswith(".json")
        or low.startswith("/api/")
        or "/api/" in low
        or "graphql" in low
    ):
        return "application/json; charset=utf-8"
    if low.endswith(".xml") or "application/xml" in accept_low:
        return "application/xml; charset=utf-8"
    if low.endswith((".txt", ".md", ".log", ".env", ".ini", ".conf", ".cfg", ".yml", ".yaml")):
        return "text/plain; charset=utf-8"
    return "text/html; charset=utf-8"


def request_context(request, decision=None) -> dict[str, Any]:
    headers = request.headers
    path = getattr(getattr(request, "url", None), "path", "/") or "/"
    accept = headers.get("accept", "")[:200]
    source_ip = ""
    try:
        from app.services.events import extract_client_ip

        source_ip = extract_client_ip(request)
    except Exception:  # noqa: BLE001
        source_ip = ""
    signals = list(getattr(decision, "signals", []) or []) if decision is not None else []
    return {
        "method": (getattr(request, "method", "GET") or "GET").upper(),
        "path": path,
        "query": (getattr(getattr(request, "url", None), "query", "") or "")[:500],
        "user_agent": headers.get("user-agent", "")[:300],
        "accept": accept,
        "content_type": headers.get("content-type", "")[:160],
        "host": headers.get("host", "")[:200],
        "source_ip": source_ip,
        "risk_score": int(getattr(decision, "score", 0) or 0) if decision is not None else 0,
        "signals": signals,
        "content_type_hint": _content_type_hint(path, accept),
    }


def _cache_signature(cfg: AiLureSettings) -> str:
    material = "\n".join([
        cfg.endpoint,
        cfg.model,
        cfg.effective_system_prompt,
        str(cfg.temperature),
        str(cfg.max_tokens),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _cache_key(cfg: AiLureSettings, ctx: dict[str, Any], scope: str) -> tuple:
    return (
        _cache_signature(cfg),
        scope,
        str(ctx.get("method") or "GET").upper(),
        str(ctx.get("path") or "/"),
        str(ctx.get("query") or "")[:300],
        str(ctx.get("content_type_hint") or ""),
    )


def _cache_get(key: tuple) -> AiLureResult | None:
    now = time.monotonic()
    with _lock:
        entry = _response_cache.get(key)
        if entry is None:
            return None
        if now - entry[0] >= _RESPONSE_CACHE_TTL_SECONDS:
            _response_cache.pop(key, None)
            return None
        cached = entry[1]
        return AiLureResult(
            ok=cached.ok,
            status_code=cached.status_code,
            content_type=cached.content_type,
            body=cached.body,
            model=cached.model,
            latency_ms=0,
            cached=True,
            error=cached.error,
        )


def _cache_set(key: tuple, result: AiLureResult) -> None:
    with _lock:
        if len(_response_cache) >= _RESPONSE_CACHE_MAX:
            _response_cache.pop(next(iter(_response_cache)))
        _response_cache[key] = (time.monotonic(), result)


def _build_prompt(ctx: dict[str, Any], cfg: AiLureSettings) -> tuple[str, str]:
    system = cfg.effective_system_prompt.strip() + "\n\n" + _FORMAT_INSTRUCTION
    signals = ", ".join(str(s) for s in (ctx.get("signals") or [])[:12]) or "无明显信号"
    protocol = str(ctx.get("protocol") or "").strip()
    instruction = str(ctx.get("instruction") or "").strip()
    target_name = str(ctx.get("target_name") or "").strip()
    lines = [
        "请为以下请求生成一个逼真的虚假响应：",
    ]
    if protocol:
        lines.append(f"- 目标服务/协议: {protocol}")
    if target_name:
        lines.append(f"- 目标名称: {target_name}")
    lines += [
        f"- 方法: {ctx.get('method') or 'GET'}",
        f"- 路径: {ctx.get('path') or '/'}",
        f"- 查询参数: {(ctx.get('query') or '')[:300] or '无'}",
        f"- Host: {ctx.get('host') or 'unknown'}",
        f"- Accept: {ctx.get('accept') or '未提供'}",
        f"- Content-Type: {ctx.get('content_type') or '未提供'}",
        f"- User-Agent: {ctx.get('user_agent') or '未提供'}",
        f"- 来源 IP: {ctx.get('source_ip') or 'unknown'}",
        f"- 风险分: {ctx.get('risk_score') or 0}",
        f"- 命中信号: {signals}",
        f"- 期望响应 Content-Type: {ctx.get('content_type_hint') or 'text/html; charset=utf-8'}",
    ]
    if ctx.get("raw_body"):
        lines.append(f"- 请求正文片段: {str(ctx.get('raw_body'))[:800]}")
    if instruction:
        lines.append(f"- 协议/场景输出要求: {instruction}")
    return system, "\n".join(lines)


async def _http_post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, json=payload, headers=headers)
    if resp.status_code >= 400:
        detail = (resp.text or "").strip().replace("\n", " ")[:200]
        raise RuntimeError(f"HTTP {resp.status_code}: {detail}")
    data = resp.json()
    if not isinstance(data, dict):
        raise TypeError("model returned non-object JSON")
    return data


async def _call_model(cfg: AiLureSettings, system_prompt: str, user_prompt: str) -> str:
    kind, url = normalize_endpoint(cfg.endpoint)
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["Authorization"] = f"Bearer {cfg.api_key}"
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]
    if kind == "ollama":
        payload = {
            "model": cfg.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": cfg.temperature,
                "num_predict": cfg.max_tokens,
            },
        }
    else:
        payload = {
            "model": cfg.model,
            "messages": messages,
            "temperature": cfg.temperature,
            "max_tokens": cfg.max_tokens,
            "stream": False,
        }
    data = await _http_post_json(url, payload, headers, float(max(2, cfg.timeout_seconds)))
    error = data.get("error")
    if error:
        if isinstance(error, dict):
            raise RuntimeError(str(error.get("message") or error.get("error") or "model error"))
        raise RuntimeError(str(error)[:300])
    content: Any = ""
    if kind == "ollama":
        message = data.get("message") or {}
        content = message.get("content") if isinstance(message, dict) else ""
    else:
        choices = data.get("choices") or []
        if isinstance(choices, list) and choices:
            first = choices[0] if isinstance(choices[0], dict) else {}
            message = first.get("message") or {}
            if isinstance(message, dict):
                content = message.get("content")
            if not content:
                content = first.get("text") or ""
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict):
                parts.append(str(part.get("text") or ""))
            else:
                parts.append(str(part))
        content = "".join(parts)
    return str(content or "").strip()


def _extract_json_object(text: str) -> dict[str, Any] | None:
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    with contextlib.suppress(ValueError, TypeError):
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        try:
            parsed = json.loads(cleaned[start:end + 1])
            if isinstance(parsed, dict):
                return parsed
        except Exception:  # noqa: BLE001
            return None
    return None


def _sanitize_content_type(value: Any, default: str) -> str:
    raw = str(value or "").strip().split(";", 1)[0].strip().lower()
    if not raw:
        return default
    if raw not in _ALLOWED_CONTENT_TYPES:
        return default
    charset = "utf-8"
    if raw in ("text/html", "application/json", "application/xml", "text/xml", "text/plain", "application/javascript", "text/javascript", "application/x-www-form-urlencoded"):
        return f"{raw}; charset={charset}"
    return raw


def _sanitize_status(value: Any) -> int:
    try:
        status = int(value)
    except (TypeError, ValueError):
        return 200
    if status in _ALLOWED_STATUS:
        return status
    if 200 <= status <= 299:
        return 200
    if 400 <= status <= 499:
        return 404 if status not in _ALLOWED_STATUS else status
    return 200


def _parse_output(
    content: str, *, cfg: AiLureSettings, ctx: dict[str, Any]
) -> tuple[int, str, str]:
    default_type = str(ctx.get("content_type_hint") or "text/html; charset=utf-8")
    text = (content or "").strip()
    if not text:
        raise ValueError("empty model response")
    parsed = _extract_json_object(text)
    if isinstance(parsed, dict):
        raw_status = parsed.get("status", parsed.get("status_code", parsed.get("code", 200)))
        raw_type = parsed.get("content_type", parsed.get("contentType", parsed.get("mime_type", "")))
        raw_body = parsed.get("body", parsed.get("content", parsed.get("response", "")))
        if isinstance(raw_body, (dict, list)):
            raw_body = json.dumps(raw_body, ensure_ascii=False)
        body = str(raw_body or "")
        status = _sanitize_status(raw_status)
        content_type = _sanitize_content_type(raw_type, default_type)
    else:
        body = text
        status = 200
        content_type = _sanitize_content_type("", default_type)
    if not body.strip():
        raise ValueError("empty response body from model")
    max_bytes = max(4, int(cfg.max_response_kb)) * 1024
    encoded = body.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        body = encoded[:max_bytes].decode("utf-8", errors="ignore")
    body = body.replace("\x00", "")
    return status, content_type, body


async def generate_response(
    ctx: dict[str, Any],
    *,
    config: AiLureSettings | None = None,
    scope: str = "honeypot",
    bypass_cache: bool = False,
) -> AiLureResult:
    global _failure_until
    cfg = config or get_config_cached()
    if not (cfg.endpoint or "").strip() or not (cfg.model or "").strip():
        return AiLureResult(ok=False, model=cfg.model, error="model endpoint/model not configured")
    now = time.monotonic()
    if not bypass_cache and now < _failure_until:
        return AiLureResult(
            ok=False,
            model=cfg.model,
            error=_cfg_error(
                "本地模型暂时不可用（失败冷却中）",
                "Local model is in failure cooldown",
            ),
        )
    key = _cache_key(cfg, ctx, scope)
    if not bypass_cache:
        cached = _cache_get(key)
        if cached is not None:
            return cached
    system_prompt, user_prompt = _build_prompt(ctx, cfg)
    started = time.monotonic()
    try:
        raw = await _call_model(cfg, system_prompt, user_prompt)
        status, content_type, body = _parse_output(raw, cfg=cfg, ctx=ctx)
    except Exception as exc:  # noqa: BLE001 — fail open to the existing guard/lure path
        with _lock:
            _failure_until = time.monotonic() + _FAILURE_COOLDOWN_SECONDS
        logger.warning("AI lure generation failed: %s", type(exc).__name__)
        return AiLureResult(
            ok=False,
            model=cfg.model,
            latency_ms=int((time.monotonic() - started) * 1000),
            error=f"{type(exc).__name__}: {str(exc)[:300]}",
        )
    result = AiLureResult(
        ok=True,
        status_code=status,
        content_type=content_type,
        body=body,
        model=cfg.model,
        latency_ms=int((time.monotonic() - started) * 1000),
        cached=False,
    )
    with _lock:
        _failure_until = 0.0
    if not bypass_cache:
        _cache_set(key, result)
    return result


async def lure_request(
    request,
    decision=None,
    *,
    scope: str,
    config: AiLureSettings | None = None,
    bypass_cache: bool = False,
) -> AiLureResult:
    cfg = config or get_config_cached()
    ctx = request_context(request, decision)
    return await generate_response(ctx, config=cfg, scope=scope, bypass_cache=bypass_cache)


async def test_generate(
    *,
    method: str = "GET",
    path: str = "/api/v1/users",
    query: str = "id=1' OR '1'='1",
) -> AiLureResult:
    cfg = get_config_cached()
    method_up = (method or "GET").upper()
    if method_up not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        method_up = "GET"
    safe_path = (path or "/").strip() or "/"
    if not safe_path.startswith("/"):
        safe_path = "/" + safe_path
    accept = "application/json" if ("/api/" in safe_path or safe_path.endswith(".json")) else "text/html"
    ctx = {
        "method": method_up,
        "path": safe_path[:300],
        "query": (query or "")[:300],
        "user_agent": "python-requests/2.31.0",
        "accept": accept,
        "content_type": "application/json" if method_up in {"POST", "PUT", "PATCH"} else "",
        "host": "ops.example.internal",
        "source_ip": "203.0.113.10",
        "risk_score": 55,
        "signals": ["sql_injection", "suspicious_user_agent"],
        "content_type_hint": _content_type_hint(safe_path, accept),
    }
    return await generate_response(ctx, config=cfg, scope="test", bypass_cache=True)


def log_generation_fields(
    *,
    source_ip: str,
    session_id: str,
    site_id: str,
    method: str,
    path: str,
    query: str,
    status_code: int,
    decision: str,
    risk_score: int,
    signals: list[str] | None,
    scope: str,
    target_type: str,
    target_key: str,
    response_mode: str,
    result: AiLureResult,
) -> None:
    """Persist a successful AI lure generation into the bounded log table."""
    if not result.ok:
        return
    try:
        from app.core.db import SessionLocal

        stored_signals = list(signals or [])
        if "ai_lure_served" not in stored_signals:
            stored_signals.append("ai_lure_served")
        with SessionLocal() as db:
            row = AiLureLog(
                source_ip=(source_ip or "unknown")[:128],
                session_id=(session_id or "")[:64],
                site_id=(site_id or "")[:255],
                method=(method or "GET")[:16],
                path=(path or "/")[:512],
                query=(query or "")[:512],
                status_code=result.status_code,
                decision=(decision or "allow")[:32],
                risk_score=int(risk_score or 0),
                signals_json=stored_signals,
                scope=(scope or target_type)[:32],
                response_mode=(response_mode or "ai_disguise")[:32],
                target_type=(target_type or "web")[:24],
                target_key=(target_key or "")[:160],
                model=result.model[:160],
                latency_ms=result.latency_ms,
                cached=bool(result.cached),
                content_type=result.content_type[:120],
                body_preview=result.body[:1200],
                error="",
            )
            db.add(row)
            db.commit()
            max_id = db.scalar(select(func.max(AiLureLog.id)))
            if max_id and max_id > _MAX_LOG_ROWS:
                db.execute(delete(AiLureLog).where(AiLureLog.id <= max_id - _MAX_LOG_ROWS))
                db.commit()
    except Exception:
        logger.exception("failed to record AI lure log")


def log_generation(
    request,
    decision,
    result: AiLureResult,
    *,
    scope: str,
    target_type: str = "web",
    target_key: str = "",
    response_mode: str = "ai_disguise",
) -> None:
    """Persist a successful AI lure generation from a Starlette Request."""
    if not result.ok:
        return
    with contextlib.suppress(Exception):
        source_ip = ""
        session_id = ""
        with contextlib.suppress(Exception):
            from app.services.events import extract_client_ip

            source_ip = extract_client_ip(request)
            session_id = str(
                getattr(request.state, "session_id", "")
                or getattr(request, "cookies", {}).get("ach_sid", "")
                or ""
            )
        host = request.headers.get("host", "")[:255] if request is not None else ""
        log_generation_fields(
            source_ip=source_ip,
            session_id=session_id,
            site_id=host or get_settings().site_id,
            method=(getattr(request, "method", "GET") or "GET"),
            path=(getattr(getattr(request, "url", None), "path", "/") or "/"),
            query=(getattr(getattr(request, "url", None), "query", "") or ""),
            status_code=result.status_code,
            decision=str(getattr(decision, "decision", "") or ""),
            risk_score=int(getattr(decision, "score", 0) or 0),
            signals=list(getattr(decision, "signals", []) or []),
            scope=scope,
            target_type=target_type,
            target_key=target_key or host,
            response_mode=response_mode,
            result=result,
        )


def list_logs(db: Session, limit: int = 50) -> list[AiLureLog]:
    stmt = select(AiLureLog).order_by(AiLureLog.id.desc()).limit(max(1, min(200, limit)))
    try:
        return list(db.scalars(stmt).all())
    except Exception:  # noqa: BLE001
        return []


def clear_logs(db: Session) -> int:
    try:
        count = int(db.query(AiLureLog).count())
        db.execute(delete(AiLureLog))
        db.commit()
        return count
    except Exception:  # noqa: BLE001
        db.rollback()
        return 0


def stats(db: Session) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(hours=24)
    try:
        total = int(db.scalar(select(func.count()).select_from(AiLureLog)) or 0)
        day = int(
            db.scalar(
                select(func.count()).select_from(AiLureLog).where(AiLureLog.created_at >= since)
            )
            or 0
        )
        cached = int(
            db.scalar(
                select(func.count()).select_from(AiLureLog).where(
                    AiLureLog.created_at >= since, AiLureLog.cached.is_(True)
                )
            )
            or 0
        )
        avg_latency = float(
            db.scalar(
                select(func.avg(AiLureLog.latency_ms)).where(
                    AiLureLog.created_at >= since, AiLureLog.cached.is_(False)
                )
            )
            or 0
        )
        sessions = int(
            db.scalar(
                select(func.count(func.distinct(AiLureLog.session_id))).where(
                    AiLureLog.session_id != ""
                )
            )
            or 0
        )
        sources = int(
            db.scalar(
                select(func.count(func.distinct(AiLureLog.source_ip))).where(
                    AiLureLog.source_ip != ""
                )
            )
            or 0
        )
        targets = int(
            db.scalar(
                select(func.count(func.distinct(AiLureLog.target_key))).where(
                    AiLureLog.target_key != ""
                )
            )
            or 0
        )
    except Exception:  # noqa: BLE001
        total = day = cached = sessions = sources = targets = 0
        avg_latency = 0.0
    return {
        "total": total,
        "day": day,
        "cached": cached,
        "avg_latency_ms": int(avg_latency),
        "sessions": sessions,
        "sources": sources,
        "targets": targets,
    }


def recent_traffic_and_sessions(
    db: Session, *, log_limit: int = 150, session_limit: int = 50
) -> tuple[list[AiLureLog], list[dict[str, Any]]]:
    """Recent lured traffic rows plus aggregated lured sessions."""
    logs = list_logs(db, limit=log_limit)
    groups: dict[tuple, dict[str, Any]] = {}
    for log in logs:
        key = (
            log.target_type or "web",
            log.target_key or "",
            log.session_id or f"ip:{log.source_ip or 'unknown'}",
        )
        entry = groups.get(key)
        if entry is None:
            entry = {
                "session_id": log.session_id or "",
                "session_key": key[2],
                "source_ip": log.source_ip or "unknown",
                "target_type": log.target_type or "web",
                "target_key": log.target_key or "",
                "scope": log.scope or "",
                "response_mode": log.response_mode or "ai_disguise",
                "model": log.model or "",
                "requests": 0,
                "first_seen": log.created_at,
                "last_seen": log.created_at,
                "paths": [],
                "cache_hits": 0,
                "last_id": log.id,
            }
            groups[key] = entry
        entry["requests"] += 1
        entry["cache_hits"] += 1 if log.cached else 0
        entry["last_id"] = max(entry["last_id"], log.id)
        if log.created_at:
            if entry["first_seen"] is None or log.created_at < entry["first_seen"]:
                entry["first_seen"] = log.created_at
            if entry["last_seen"] is None or log.created_at > entry["last_seen"]:
                entry["last_seen"] = log.created_at
        label = f"{log.method} {log.path or '/'}"
        if log.query:
            label += f"?{log.query[:80]}"
        if label not in entry["paths"] and len(entry["paths"]) < 4:
            entry["paths"].append(label)
    sessions = sorted(groups.values(), key=lambda item: item["last_id"], reverse=True)
    return logs, sessions[: max(1, min(200, session_limit))]
