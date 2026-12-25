from collections import Counter
from datetime import datetime, timedelta, timezone

from app.services import console_cache, event_rollup
from app.services.timefmt import as_utc, local_to_utc
from urllib.parse import urlparse

from sqlalchemy import and_, desc, func, or_, select, true
from sqlalchemy.orm import Session, load_only
from starlette.requests import Request

from app.core.config import get_settings
from app.models.credential import CredentialObservation
from app.models.event import Event
from app.models.node import Node

SAFE_HEADER_ALLOWLIST = {
    "accept",
    "accept-language",
    "cache-control",
    "content-type",
    "referer",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "user-agent",
    "x-request-id",
    "x-forwarded-for",
    "x-real-ip",
}

MONITORED_KEYWORDS = {"admin", "root", "payment", "finance", "hr", "backup"}


DECISION_EN = {
    "allow": "Allowed",
    "observe": "Observed",
    "challenge": "Challenged",
    "isolate": "Isolated",
    "block": "Blocked",
}

DECISION_ZH = {
    "allow": "放行",
    "observe": "观察",
    "challenge": "挑战",
    "isolate": "隔离",
    "block": "阻断",
}


SIGNAL_EN = {
    "missing_user_agent": "Missing User-Agent",
    "missing_human_headers": "Missing human browser headers",
    "suspicious_user_agent": "Suspicious User-Agent",
    "ai_agent_ua_detected": "AI agent UA fingerprint",
    "ai_agent_header_detected": "AI agent header fingerprint",
    "webdriver_detected": "WebDriver automation detected",
    "automation_tool": "Automation tool signature",
    "headless_browser": "Headless browser",
    "headless_browser_hint": "Headless browser hint",
    "bot_pattern": "Bot request pattern",
    "webrtc_ip_leaked": "WebRTC real IP leaked",
    "browser_fingerprint": "Browser fingerprint collection",
    "high_request_rate": "High request rate",
    "high_request_velocity": "High request velocity",
    "elevated_request_velocity": "Elevated request velocity",
    "direct_sensitive_navigation": "Direct sensitive-path navigation",
    "session_anomaly": "Session behavior anomaly",
    "write_attempt_after_detection": "Write attempt after detection",
    "path_traversal": "Path traversal attempt",
    "sql_injection": "SQL injection attempt",
    "xss_attempt": "XSS attempt",
    "command_injection": "Command injection attempt",
    "brute_force": "Brute force attempt",
    "credential_stuffing": "Credential stuffing",
    "known_attack_pattern": "Known attack pattern",
    "ip_reputation": "Low-reputation IP source",
    "geo_anomaly": "Geolocation anomaly",
    "scanner_detected": "Scanner fingerprint hit",
    "recon_activity": "Active reconnaissance",
    "trap_route_hit": "Trap route hit",
    "high_signal_path_hit": "High-value path hit",
    "prompt_canary_echo": "Prompt canary echo",
    "prompt_injection": "Prompt injection attempt",
    "api_route_decoy_hit": "API route decoy hit",
    "file_decoy_download": "File decoy download",
    "credential_decoy_login": "Credential decoy login",
    "actuator_probe": "Spring Boot actuator probe",
    "druid_probe": "Druid monitor probe",
    "druid_login": "Druid monitor login",
    "nacos_probe": "Nacos probe",
    "nacos_user_create": "Nacos auth-bypass user create",
    "tomcat_manager_auth": "Tomcat manager probe",
    "phpmyadmin_probe": "phpMyAdmin probe",
    "phpmyadmin_login": "phpMyAdmin login",
    "adminer_probe": "Adminer probe",
    "adminer_login": "Adminer login",
    "jenkins_probe": "Jenkins console probe",
    "solr_probe": "Solr probe",
    "query_probe": "Malicious query probe",
    "yonyou_probe": "UFIDA NC probe",
    "weaver_probe": "Weaver e-cology probe",
    "weaver_bsh": "Weaver BeanShell execution",
    "ecology_login": "e-cology login",
    "dotenv_probe": "Exposed .env probe",
    "credential_exposure": "Credential exposure",
    "springboot_fingerprint": "Spring Boot fingerprint",
    "unauthorized_console": "Unauthorized console exposed",
    "auth_bypass": "Auth bypass attempt",
    "config_exposure": "Config exposure",
    "script_console": "Script console probe",
    "directory_traversal": "Directory traversal attempt",
    "bsh_servlet": "BeanShell servlet probe",
    "rce_attempt": "RCE attempt",
    "fake_compromise": "Fake compromise engagement",
    "persisted_webshell": "Persisted webshell",
    "webshell_deployed": "Webshell deployment attempt",
    "webshell_interaction": "Webshell interaction",
    "thinkphp_fingerprint": "ThinkPHP fingerprint",
    "thinkphp_login": "ThinkPHP login",
    "thinkphp_probe": "ThinkPHP probe",
    "thinkphp_rce": "ThinkPHP RCE",
    "credential_captured": "Credential captured",
    "decoy_fetched": "Decoy file fetched",
    "credential_submission": "Credential submission event",
    "leaked_credential_used": "Leaked credential reused",
    "cloned_site_beacon": "Cloned site beacon callback",
    "cloned_site_credential": "Cloned site credential submission",
    "cloned_site_payload": "Cloned site payload delivery",
    "artifact_lure_hit": "Artifact bait application hit",
    "artifact_download": "Artifact downloaded",
    "artifact_beacon": "Artifact executed and beaconed back",
    "artifact_beacon_unknown": "Unknown artifact beacon",
    "artifact_git_dump": "Exposed .git repository dumped",
    "artifact_role_forge": "Role header forged",
    "artifact_package_fetch": "Private package index fetched",
    "artifact_rule_fetch": "Server-sent signing rules fetched",
    "artifact_cloud_credential": "Fake cloud credential fetched",
    "artifact_poc_probe": "Advisory PoC endpoint probed",
    "artifact_form_submit": "Bait form submitted",
    "artifact_login_attempt": "Bait console login attempt",
    "internal_target": "Internal target named",
    "multi_service_source": "Source active on multiple honeypot services",
    "credential_reuse": "Credential reused across services",
    "lateral_movement": "Lateral movement",
    "interactive_foothold": "Interactive foothold",
    "pivot_tool": "Pivot tool",
    "cloud_metadata_probe": "Cloud metadata probe",
    "loopback_service_probe": "Loopback service probe",
    "private_network_probe": "Private network probe",
    "internal_host_probe": "Internal hostname probe",
    "ssh_command": "SSH command execution",
    "lateral_probe": "Internal target probe",
    "challenge_evasion": "Challenge evasion",
    "internal_target_probe": "Internal target probe",
    "ics_modbus": "Modbus/ICS interaction",
    "smb_auth": "SMB authentication",
    "telnet_interaction": "Telnet interaction",
    "honeypot-service": "Honeypot service connection",
    "c2_heartbeat": "C2 heartbeat",
    "c2_task_result": "C2 task result",
    "c2_bundle_generated": "C2 bundle generated",
    "bundle_type_linux": "Linux bundle",
    "bundle_type_windows": "Windows bundle",
    "bundle_type_macos": "macOS bundle",
    "ai_agent_detected": "AI agent behavior detected",
    "ai_agent_interaction": "AI agent interaction event",
    "agent_injection_success": "Agent injection counter succeeded",
    "agent_revealed_info": "Agent revealed internal info",
    "agent_injected": "Agent prompt injected",
    "ai_lure_served": "AI model lure response served",
    "agent_compliance_check": "Agent compliance check triggered",
    "agent_complied": "Agent passed compliance check",
    "agent_noncompliant": "Agent refused compliance check",
    "agent_type_unknown": "Unidentified agent type",
    "agent_type_chatgpt": "ChatGPT agent",
    "agent_type_claude": "Claude agent",
    "agent_type_langchain": "LangChain agent",
    "agent_type_auto_gpt": "AutoGPT agent",
    "agent_type_browser-use": "Browser-Use agent",
    "agent_type_test": "Test agent",
    "agent_type_generic": "Generic agent framework",
    "payload_callback_received": "Payload callback received",
    "payload_delivered": "Payload delivered",
    "payload_type_credentials": "Credential-type payload",
    "payload_type_diagnostic": "Diagnostic-type payload",
    "payload_type_exploit": "Exploit-type payload",
    "payload_type_html_beacon": "HTML beacon-type payload",
    "payload_type_scanner": "Scanner-probe payload",
    "payload_type_linux": "Linux payload",
    "payload_type_windows": "Windows payload",
    "payload_type_macos": "macOS payload",
    "scan_connection_observed": "Scan connection observed",
    "service_started": "Service started",
    "service_stopped": "Service stopped",
    "c2_task_completed": "C2 task completed",
    "login_success": "Login success",
    "login_failure": "Login failure",
    "admin": "Admin account",
    "agent_product": "Agent product",
}

SIGNAL_ZH = {
    # ── 浏览器 / 客户端指纹 ─────────────────────────────────────────────
    "missing_user_agent": "缺少 User-Agent",
    "missing_human_headers": "缺少人类浏览器特征",
    "suspicious_user_agent": "可疑 User-Agent",
    "ai_agent_ua_detected": "AI Agent UA 指纹",
    "ai_agent_header_detected": "AI Agent 请求头指纹",
    "webdriver_detected": "检测到 WebDriver 自动化",
    "automation_tool": "自动化工具特征",
    "headless_browser": "无头浏览器",
    "headless_browser_hint": "无头浏览器迹象",
    "bot_pattern": "Bot 请求模式",
    "webrtc_ip_leaked": "WebRTC 真实 IP 泄露",
    "browser_fingerprint": "浏览器指纹采集",
    # ── 流量行为分析 ────────────────────────────────────────────────────
    "high_request_rate": "高频请求速率",
    "high_request_velocity": "高频请求速率",
    "elevated_request_velocity": "请求速率升高",
    "direct_sensitive_navigation": "直探敏感路径",
    "session_anomaly": "会话行为异常",
    "write_attempt_after_detection": "被识别后仍尝试写入",
    # ── 漏洞 / 攻击载荷 ─────────────────────────────────────────────────
    "path_traversal": "路径遍历尝试",
    "sql_injection": "SQL 注入尝试",
    "xss_attempt": "跨站脚本尝试",
    "command_injection": "命令注入尝试",
    "brute_force": "暴力破解尝试",
    "credential_stuffing": "撞库攻击",
    "known_attack_pattern": "已知攻击模式",
    "ip_reputation": "低信誉 IP 来源",
    "geo_anomaly": "地理位置异常",
    # ── 工具识别 ─────────────────────────────────────────────────────────
    "scanner_detected": "扫描器指纹命中",
    "recon_activity": "主动侦察行为",
    # ── 蜜罐 / 诱饵命中 ─────────────────────────────────────────────────
    "trap_route_hit": "陷阱路由命中",
    "high_signal_path_hit": "命中高价值路径",
    "prompt_canary_echo": "提示词金丝雀回显",
    "prompt_injection": "提示词注入尝试",
    "api_route_decoy_hit": "API 路由蜜饵命中",
    "file_decoy_download": "文件蜜饵下载",
    "credential_decoy_login": "凭证蜜饵登录",
    "actuator_probe": "Spring Boot Actuator 探测",
    "druid_probe": "Druid 监控探测",
    "druid_login": "Druid 监控登录",
    "nacos_probe": "Nacos 探测",
    "nacos_user_create": "Nacos 鉴权绕过建号",
    "tomcat_manager_auth": "Tomcat Manager 探测",
    "phpmyadmin_probe": "phpMyAdmin 探测",
    "phpmyadmin_login": "phpMyAdmin 登录",
    "adminer_probe": "Adminer 探测",
    "adminer_login": "Adminer 登录",
    "jenkins_probe": "Jenkins 控制台探测",
    "solr_probe": "Solr 探测",
    "query_probe": "恶意查询探测",
    "yonyou_probe": "用友 NC 探测",
    "weaver_probe": "泛微 e-cology 探测",
    "weaver_bsh": "泛微 BeanShell 执行",
    "ecology_login": "e-cology 登录",
    "dotenv_probe": ".env 泄露探测",
    "credential_exposure": "凭证暴露",
    "springboot_fingerprint": "Spring Boot 指纹",
    "unauthorized_console": "未授权控制台",
    "auth_bypass": "鉴权绕过尝试",
    "config_exposure": "配置暴露",
    "script_console": "Script 控制台探测",
    "directory_traversal": "目录穿越尝试",
    "bsh_servlet": "BeanShell Servlet 探测",
    "credential_captured": "凭证捕获",
    "rce_attempt": "RCE 尝试",
    "fake_compromise": "伪造沦陷诱导",
    "persisted_webshell": "持久化 Webshell",
    "webshell_deployed": "Webshell 部署尝试",
    "webshell_interaction": "Webshell 交互",
    "thinkphp_fingerprint": "ThinkPHP 指纹",
    "thinkphp_login": "ThinkPHP 登录",
    "thinkphp_probe": "ThinkPHP 探测",
    "thinkphp_rce": "ThinkPHP RCE",
    "ssh_command": "SSH 命令执行",
    "lateral_probe": "内部目标探针",
    "challenge_evasion": "挑战规避",
    "decoy_fetched": "诱饵文件被取走",
    "credential_submission": "凭证提交事件",
    "leaked_credential_used": "泄露凭证被复用",
    # ── 克隆站点遥测 ─────────────────────────────────────────────────────
    "cloned_site_beacon": "克隆站点 Beacon 回调",
    "cloned_site_credential": "克隆站点凭证回传",
    "cloned_site_payload": "克隆站点 Payload 投递",
    # ── 工件诱饵应用 ─────────────────────────────────────────────────────
    "artifact_lure_hit": "工件诱饵应用命中",
    "artifact_download": "工件被下载",
    "artifact_beacon": "工件执行并回连",
    "artifact_beacon_unknown": "未知工件信标",
    "artifact_git_dump": "暴露 .git 仓库被转储",
    "artifact_role_forge": "伪造角色请求头",
    "artifact_package_fetch": "私有包索引被拉取",
    "artifact_rule_fetch": "服务端下发签名规则被拉取",
    "artifact_cloud_credential": "假云凭据被取走",
    "artifact_poc_probe": "公告 PoC 探针",
    "artifact_form_submit": "诱饵表单提交",
    "artifact_login_attempt": "诱饵控制台登录尝试",
    "internal_target": "点名内部目标",
    "multi_service_source": "来源活跃于多个蜜罐服务",
    "credential_reuse": "凭证跨服务复用",
    "lateral_movement": "横向移动",
    "interactive_foothold": "交互会话落地",
    "pivot_tool": "跳板工具",
    "cloud_metadata_probe": "云元数据探测",
    "loopback_service_probe": "本机回环服务探测",
    "private_network_probe": "内网地址探测",
    "internal_host_probe": "内部主机名探测",
    "ics_modbus": "Modbus/ICS 交互",
    "smb_auth": "SMB 认证",
    "telnet_interaction": "Telnet 交互",
    # ── C2 / Agent 子系统 ───────────────────────────────────────────────
    "honeypot-service": "蜜罐服务连接",
    "c2_heartbeat": "C2 心跳上报",
    "c2_task_result": "C2 任务结果回传",
    "c2_bundle_generated": "C2 木马捆绑生成",
    "bundle_type_linux": "Linux 平台捆绑",
    "bundle_type_windows": "Windows 平台捆绑",
    "bundle_type_macos": "macOS 平台捆绑",
    "ai_agent_detected": "AI Agent 行为识别",
    "ai_agent_interaction": "AI Agent 交互事件",
    "agent_injection_success": "Agent 注入反制成功",
    "agent_revealed_info": "Agent 泄露内部信息",
    "agent_injected": "Agent 提示词注入",
    "ai_lure_served": "AI 模型诱导响应",
    "agent_compliance_check": "Agent 合规校验触发",
    "agent_complied": "Agent 通过合规校验",
    "agent_noncompliant": "Agent 拒绝合规校验",
    "agent_type_unknown": "未识别 Agent 类型",
    "agent_type_chatgpt": "ChatGPT Agent",
    "agent_type_claude": "Claude Agent",
    "agent_type_langchain": "LangChain Agent",
    "agent_type_auto_gpt": "AutoGPT Agent",
    "agent_type_browser-use": "Browser-Use Agent",
    "agent_type_test": "测试 Agent",
    "agent_type_generic": "通用 Agent 框架",
    # ── Payload 子系统 ─────────────────────────────────────────────────
    "payload_callback_received": "Payload 回调已接收",
    "payload_delivered": "Payload 已投递",
    "payload_type_credentials": "凭据型 Payload",
    "payload_type_diagnostic": "诊断型 Payload",
    "payload_type_exploit": "漏洞利用型 Payload",
    "payload_type_html_beacon": "HTML 信标型 Payload",
    "payload_type_scanner": "扫描探针型 Payload",
    "payload_type_linux": "Linux 平台 Payload",
    "payload_type_windows": "Windows 平台 Payload",
    "payload_type_macos": "macOS 平台 Payload",
    # ── 扫描 / 探测 ────────────────────────────────────────────────────
    "scan_connection_observed": "扫描连接被观测",
    # ── 服务运营 / 平台 ─────────────────────────────────────────────────
    "service_started": "服务启动事件",
    "service_stopped": "服务停止事件",
    "c2_task_completed": "C2 任务执行完成",
    "login_success": "登录成功",
    "login_failure": "登录失败",
    "admin": "管理员账号",
    "agent_product": "Agent 产品",
}

def _parse_datetime_filter(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    # A bare date (or a naive datetime) is a server-local calendar day: the
    # wall clock the operator reads off the page. Returns the UTC instant.
    try:
        if len(raw) == 10:
            dt = datetime.fromisoformat(raw)
            if end_of_day:
                dt = dt + timedelta(days=1)  # exclusive bound: next local midnight
        else:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return local_to_utc(dt)
    except ValueError:
        return None


def _event_matches_filters(
    event: Event,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> bool:
    if source_ip and event.source_ip != source_ip:
        return False
    if site_id and event.site_id != site_id:
        return False
    ts = as_utc(event.created_at)  # stored naive = UTC; .astimezone() would read it as local
    start = _parse_datetime_filter(date_from)
    end = _parse_datetime_filter(date_to, end_of_day=True)
    if start and ts < start:
        return False
    if end and ts >= end:
        return False
    return True


def _credential_matches_filters(
    item: CredentialObservation,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    node_name: str | None = None,
) -> bool:
    if source_ip and item.source_ip != source_ip:
        return False
    if node_name and item.node_name != node_name:
        return False
    ts = as_utc(item.created_at)
    start = _parse_datetime_filter(date_from)
    end = _parse_datetime_filter(date_to, end_of_day=True)
    if start and ts < start:
        return False
    if end and ts >= end:
        return False
    return True




def _short_session(session_id: str | None) -> str:
    """Truncate a session id without repeating characters (… tail only)."""
    sid = session_id or ""
    if len(sid) <= 14:
        return sid
    return f"{sid[:10]}…{sid[-4:]}"


def _display_window(first: datetime, last: datetime) -> tuple[str, str, str]:
    """Render an activity window that stays truthful across days/months.

    Same day  -> 'MM-DD HH:MM → HH:MM'
    Other     -> 'MM-DD HH:MM → MM-DD HH:MM'

    Displayed in the server-local timezone so operators read wall-clock
    times instead of raw UTC (naive values are treated as UTC by convention).
    """
    first_l = first.astimezone() if first.tzinfo else first.replace(tzinfo=timezone.utc).astimezone()
    last_l = last.astimezone() if last.tzinfo else last.replace(tzinfo=timezone.utc).astimezone()
    same_day = first_l.date() == last_l.date()
    start = first_l.strftime("%m-%d %H:%M")
    end = last_l.strftime("%H:%M") if same_day else last_l.strftime("%m-%d %H:%M")
    return (
        first_l.isoformat(),
        last_l.isoformat(),
        f"{start} → {end}",
    )


def translate_decision(decision: str, lang: str | None = None) -> str:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    if lang == "en":
        return DECISION_EN.get(decision, decision)
    return DECISION_ZH.get(decision, decision)


def translate_signal(signal: str, lang: str | None = None) -> str:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    table = SIGNAL_EN if lang == "en" else SIGNAL_ZH
    # Handle dynamic keys with prefixes (e.g. agent_injected:default).
    if ":" in signal and signal not in table:
        prefix, _, suffix = signal.partition(":")
        prefix_label = table.get(prefix)
        if prefix_label:
            return f"{prefix_label} · {suffix}"
    return table.get(signal, signal)


RISK_TIER_LABELS = {"high": "高危", "medium": "中危", "low": "低危"}
PORTRAIT_LABELS_EN = {
    "自动化客户端": "Automated client",
    "蜜饵命中": "Bait hit",
    "Canary 回显": "Canary echo",
    "凭据提交": "Credential submission",
    "低特征会话": "Low-signature session",
}


def risk_tier(score: int) -> str:
    """Bucket a 0-100 risk score into display tiers (same cut-offs as decisions)."""
    if score >= 70:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def format_dt(value: datetime | str | None) -> str:
    """Render a datetime or ISO string as 'YYYY-MM-DD HH:MM:SS' in UTC."""
    if value is None:
        return ""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def extract_client_ip(request: Request, *, trust_proxy: bool | None = None) -> str:
    """Resolve the client IP for rate limiting, attribution and whitelisting.

    Spoofable forwarding headers (X-Forwarded-For / X-Real-IP) are honoured
    only when the deployment opts in via ``settings.trust_proxy_headers`` or
    when the TCP peer is a loopback address (local platform components such as
    the deployed honeypot servers proxying back to the main app). Otherwise the
    socket peer address wins, so a remote client cannot rotate fake IPs to
    evade IP velocity counters or forge a whitelisted source.

    X-Forwarded-For is read from the right: proxies append, so the entry
    ``trusted_proxy_count`` places from the end is the one the nearest trusted
    proxy wrote. Anything a client put further left is attacker-chosen and
    ignored.
    """
    if trust_proxy is None:
        trust_proxy = get_settings().trust_proxy_headers
    peer = request.client.host if request.client else ""
    if trust_proxy or peer in ("127.0.0.1", "::1"):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
            if hops:
                depth = max(1, int(get_settings().trusted_proxy_count or 1))
                return hops[-depth] if len(hops) >= depth else hops[0]
        real_ip = request.headers.get("x-real-ip")
        if real_ip:
            return real_ip.strip()
    if peer:
        return peer
    return "unknown"


def console_base_url(request: Request) -> str:
    """Origin of the management plane where C2 endpoints actually live.

    Bait surfaces are served by the web honeypot app (default port 48777) while
    ``/c2/*`` listeners stay on the management console (default port 4877), so
    any callback URL handed to a recruited agent must point at the console
    origin, not at the origin that served the bait. Explicit
    ``payload_callback_host`` still wins for non-standard deployments.
    """
    cfg = get_settings()
    if cfg.payload_callback_host:
        return cfg.payload_callback_host.rstrip("/")
    scheme = request.url.scheme or "http"
    netloc = request.url.netloc or "127.0.0.1"
    parts = urlparse(f"{scheme}://{netloc}")
    if parts.port == cfg.port:
        return f"{scheme}://{netloc}"
    host = parts.hostname or "127.0.0.1"
    if ":" in host:  # bare IPv6 needs brackets back
        host = f"[{host}]"
    return f"{scheme}://{host}:{cfg.port}"


def filtered_headers(request: Request) -> dict[str, str]:
    return {
        key: value
        for key, value in request.headers.items()
        if key.lower() in SAFE_HEADER_ALLOWLIST
    }


def create_event(
    db: Session,
    *,
    site_id: str,
    session_id: str,
    source_ip: str,
    method: str,
    path: str,
    status_code: int,
    event_type: str,
    user_agent: str,
    headers_json: dict,
    payload_json: dict | None,
    signals_json: list[str],
    risk_score: int,
    decision: str,
    token_echo: str | None = None,
    template_id: int | None = None,
    node_id: int | None = None,
    deploy_port: int | None = None,
    deploy_route: str | None = None,
) -> Event:
    event = Event(
        site_id=site_id,
        session_id=session_id,
        source_ip=source_ip,
        method=method,
        path=path,
        status_code=status_code,
        event_type=event_type,
        user_agent=user_agent,
        headers_json=headers_json,
        payload_json=payload_json or {},
        signals_json=signals_json,
        risk_score=risk_score,
        decision=decision,
        token_echo=token_echo,
        template_id=template_id,
        node_id=node_id,
        deploy_port=deploy_port,
        deploy_route=deploy_route,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    # unified syslog export (AI SOC ingestion) — never blocks the capture path
    try:
        from app.services.syslog_export import enqueue_event

        enqueue_event(event)
    except Exception:  # noqa: BLE001 — export must never break capture
        pass
    return event


def count_recent_events(db: Session, session_id: str, seconds: int = 300) -> int:
    threshold = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    stmt = select(func.count()).select_from(Event).where(
        Event.session_id == session_id,
        Event.created_at >= threshold,
    )
    return int(db.scalar(stmt) or 0)


def count_recent_events_by_ip(db: Session, source_ip: str, seconds: int = 300) -> int:
    threshold = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    if not source_ip:
        return 0
    stmt = select(func.count()).select_from(Event).where(
        Event.source_ip == source_ip,
        Event.created_at >= threshold,
    )
    return int(db.scalar(stmt) or 0)


def count_recent_events_by_ip_types(
    db: Session, source_ip: str, event_types: tuple[str, ...], seconds: int = 1800
) -> int:
    """Count recent events of specific types for a source IP.

    Drives decoy-plane engagement gating: directive-tier injection only arms
    for sources that already pulled an instruction file, touched the portal
    or tripped another bait surface — first-touch responses stay passive.
    Covered by the (source_ip, created_at) composite index.
    """
    if not source_ip or not event_types:
        return 0
    threshold = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    stmt = select(func.count()).select_from(Event).where(
        Event.source_ip == source_ip,
        Event.event_type.in_(event_types),
        Event.created_at >= threshold,
    )
    return int(db.scalar(stmt) or 0)


def count_recent_decisions(
    db: Session,
    *,
    session_id: str,
    source_ip: str,
    decision: str,
    seconds: int = 300,
) -> int:
    """Count recent events that received a given decision for this session or IP.

    Backs the challenge-evasion escalation: a client that keeps requesting
    after already being served N JS challenges is a bot ignoring them, and
    must not be allowed to park in the challenge band forever. A browser
    that solves the challenge stops accumulating challenge decisions, so
    legitimate users are unaffected.
    """
    threshold = datetime.now(timezone.utc) - timedelta(seconds=seconds)
    conds = []
    if session_id:
        conds.append(Event.session_id == session_id)
    if source_ip and source_ip != "unknown":
        conds.append(Event.source_ip == source_ip)
    if not conds:
        return 0
    stmt = select(func.count()).select_from(Event).where(
        or_(*conds), Event.decision == decision, Event.created_at >= threshold
    )
    return int(db.scalar(stmt) or 0)


def list_recent_events(db: Session, limit: int = 100) -> list[Event]:
    stmt = (
        select(Event)
        .where(exclude_local_sources())
        .order_by(desc(Event.created_at))
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


FEED_SCAN_CAP = 2000


def list_events_since(
    db: Session,
    since_id: int = 0,
    *,
    decision: str = "",
    event_type: str = "",
    source_ip: str = "",
    min_risk: int = 0,
) -> tuple[list[Event], int, int]:
    """All feed-eligible rows newer than ``since_id`` (ascending, scan-capped).

    Filters are pushed into SQL (primary-key range + the composite
    (event_type|source_ip, created_at) indexes serve the scan); loopback /
    platform-self sources never surface. Returns ``(rows, total_new,
    horizon_id)`` — ``total_new`` counts every matching new event and
    ``horizon_id`` is MAX(id) across them, so clients that sample still
    advance past the rows they dropped and never re-deliver or lag behind.
    The caller applies page-size cuts and risk-priority sampling on top.
    """
    conds: list = [Event.id > (since_id or 0), exclude_local_sources()]
    if decision:
        conds.append(Event.decision == decision)
    if event_type:
        conds.append(Event.event_type == event_type)
    if source_ip:
        conds.append(Event.source_ip == source_ip)
    if min_risk > 0:
        conds.append(Event.risk_score >= min_risk)
    rows = list(
        db.scalars(select(Event).where(*conds).order_by(Event.id).limit(FEED_SCAN_CAP)).all()
    )
    total_new = int(db.scalar(select(func.count()).select_from(Event).where(*conds)) or 0)
    horizon = int(db.scalar(select(func.max(Event.id)).where(*conds)) or since_id or 0)
    return rows, total_new, horizon


def aggregate_window(
    db: Session, window_seconds: int = 60, since_id: int = 0
) -> dict:
    """SQL-side rollup of the recent event window for the aggregate feed view.

    Groups by (source_ip, event_type) over the last ``window_seconds`` —
    the created_at index bounds the scan — plus a top-paths breakdown.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(
        seconds=max(5, min(int(window_seconds or 60), 3600))
    )
    conds: list = [Event.created_at >= cutoff, exclude_local_sources()]
    if since_id and since_id > 0:
        conds.append(Event.id > since_id)
    grouped = db.execute(
        select(
            Event.source_ip,
            Event.event_type,
            func.count(),
            func.max(Event.risk_score),
        )
        .where(*conds)
        .group_by(Event.source_ip, Event.event_type)
        .order_by(desc(func.count()))
        .limit(50)
    ).all()
    total = int(db.scalar(select(func.count()).select_from(Event).where(*conds)) or 0)
    top_paths = db.execute(
        select(Event.path, func.count())
        .where(*conds)
        .group_by(Event.path)
        .order_by(desc(func.count()))
        .limit(5)
    ).all()
    return {
        "window_seconds": max(5, min(int(window_seconds or 60), 3600)),
        "total": total,
        "sources": [
            {
                "source_ip": ip,
                "event_type": etype,
                "count": int(count),
                "max_risk": int(max_risk or 0),
            }
            for ip, etype, count, max_risk in grouped
        ],
        "top_paths": [{"path": path, "count": int(count)} for path, count in top_paths],
    }


def exclude_local_sources():
    """SQLAlchemy condition dropping platform-self sources from Event queries.

    Loopback/link-local traffic (health checks, local component callbacks,
    same-host test runs) is capture data but must never surface as attack
    volume — an external reporter counted our own noise in the maps and KPIs.
    Deliberately does NOT exclude RFC1918 LAN ranges: a lab attacker on the
    LAN is a real source.
    """
    return and_(
        Event.source_ip.isnot(None),
        Event.source_ip != "",
        Event.source_ip != "0.0.0.0",
        ~Event.source_ip.like("127.%"),
        ~Event.source_ip.like("::1%"),
        ~Event.source_ip.like("::ffff:127.%"),
        ~Event.source_ip.like("169.254.%"),
        ~Event.event_type.like("sensor%"),
    )


def recent_public_events(db: Session, limit: int = 200) -> list[Event]:
    stmt = (
        select(Event)
        .where(
            ~Event.path.like("/admin%"),
            ~Event.path.like("/api/admin%"),
            exclude_local_sources(),
        )
        .order_by(desc(Event.created_at))
        .limit(limit)
    )
    return list(db.scalars(stmt).all())


def _all_public_events(db: Session):
    """Stream every public event for aggregation.

    The aggregation pages used to read only the most recent N events and then
    label the result "all time". On a live honeypot a handful of brute-force
    sources dominate that window, so session/source totals collapsed to a
    tiny biased slice (5 sources shown where the table held 696). Aggregations
    now run over the filtered history; only display columns are loaded so the
    JSON payloads stay out of memory.
    """
    stmt = (
        select(Event)
        .where(
            ~Event.path.like("/admin%"),
            ~Event.path.like("/api/admin%"),
            exclude_local_sources(),
        )
        .options(load_only(
            Event.id,
            Event.source_ip,
            Event.site_id,
            Event.session_id,
            Event.created_at,
            Event.path,
            Event.decision,
            Event.signals_json,
            Event.risk_score,
            Event.user_agent,
        ))
        .execution_options(yield_per=2000)
    )
    yield from db.scalars(stmt)


def _naive_utc(value: datetime | None) -> datetime | None:
    """SQLite stores timestamps naive-UTC; bind aware filter bounds as naive."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _public_event_conditions(
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> list:
    """SQL equivalent of _all_public_events() + _event_matches_filters()."""
    conds = [
        ~Event.path.like("/admin%"),
        ~Event.path.like("/api/admin%"),
        exclude_local_sources(),
    ]
    if source_ip:
        conds.append(Event.source_ip == source_ip)
    if site_id:
        conds.append(Event.site_id == site_id)
    start = _naive_utc(_parse_datetime_filter(date_from))
    end = _naive_utc(_parse_datetime_filter(date_to, end_of_day=True))
    if start:
        conds.append(Event.created_at >= start)
    if end:
        conds.append(Event.created_at < end)
    return conds


def _signal_counter(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    return list(value or [])


def _is_unfiltered(date_from, date_to, source_ip, site_id) -> bool:
    return not (date_from or date_to or source_ip or site_id)


def _attack_session_groups(conds):
    return (
        select(
            Event.source_ip.label("source_ip"),
            Event.site_id.label("site_id"),
            Event.session_id.label("session_id"),
            func.count().label("event_count"),
            func.min(Event.created_at).label("first_seen"),
            func.max(Event.created_at).label("last_seen"),
            func.max(Event.risk_score).label("risk_score_max"),
        )
        .where(*conds)
        .group_by(Event.source_ip, Event.site_id, Event.session_id)
    )


def _session_filter_for_rows(rows):
    """Filter matching detail rows via the indexed session_id column.

    The previous OR-of-(source_ip, site_id, session_id) filter forced SQLite
    to scan the whole events table for each page. Session ids are indexed and
    unique per trace, so an IN list turns the detail query into small index
    lookups (measured ~0.05s vs ~2s on the live database). The bucket lookup
    below still matches the full three-column key to stay exact.
    """
    session_ids = sorted({row.session_id for row in rows if row.session_id is not None})
    has_null = any(row.session_id is None for row in rows)
    if session_ids and has_null:
        return or_(Event.session_id.in_(session_ids), Event.session_id.is_(None))
    if session_ids:
        return Event.session_id.in_(session_ids)
    if has_null:
        return Event.session_id.is_(None)
    return None


def _attack_items_from_rows(db: Session, rows, conds, *, lang: str) -> list[dict]:
    if not rows:
        return []
    sample_cond = _session_filter_for_rows(rows)
    if sample_cond is None:
        return []
    buckets: dict[tuple[str, str, str], dict] = {
        (row.source_ip, row.site_id, row.session_id): {
            "paths": Counter(), "decisions": Counter(), "signals": Counter(),
        }
        for row in rows
    }
    detail_rows = db.execute(
        select(
            Event.source_ip.label("source_ip"),
            Event.site_id.label("site_id"),
            Event.session_id.label("session_id"),
            Event.path,
            Event.decision,
            Event.signals_json,
            func.count().label("event_count"),
        )
        .where(*conds, sample_cond)
        .group_by(
            Event.source_ip, Event.site_id, Event.session_id,
            Event.path, Event.decision, Event.signals_json,
        )
    ).all()
    for detail in detail_rows:
        key = (detail.source_ip, detail.site_id, detail.session_id)
        bucket = buckets.get(key)
        if not bucket:
            continue
        count = int(detail.event_count or 0)
        bucket["paths"][detail.path or ""] += count
        bucket["decisions"][detail.decision or "allow"] += count
        for signal in _signal_counter(detail.signals_json):
            bucket["signals"][signal] += count

    ua_rows = db.execute(
        select(
            Event.source_ip.label("source_ip"),
            Event.site_id.label("site_id"),
            Event.session_id.label("session_id"),
            func.max(Event.user_agent).label("user_agent"),
        )
        .where(*conds, sample_cond)
        .group_by(Event.source_ip, Event.site_id, Event.session_id)
    ).all()
    user_agents = {
        (r.source_ip, r.site_id, r.session_id): (r.user_agent or "")
        for r in ua_rows
    }

    items = []
    for row in rows:
        key = (row.source_ip, row.site_id, row.session_id)
        bucket = buckets[key]
        first_iso, last_iso, window_text = _display_window(row.first_seen, row.last_seen)
        top_decision_key = bucket["decisions"].most_common(1)[0][0] if bucket["decisions"] else "allow"
        items.append({
            "source_ip": row.source_ip,
            "site_id": row.site_id,
            "session_id": row.session_id,
            "count": int(row.event_count or 0),
            "first_seen": first_iso,
            "last_seen": last_iso,
            "window_display": window_text,
            "session_display": _short_session(row.session_id),
            "top_path": bucket["paths"].most_common(1)[0][0] if bucket["paths"] else "",
            "top_decision_key": top_decision_key,
            "top_decision": translate_decision(
                top_decision_key, lang=lang
            ) if bucket["decisions"] else ("Allowed" if lang == "en" else "放行"),
            "top_signals": [
                translate_signal(item[0], lang=lang)
                for item in bucket["signals"].most_common(3)
            ],
            "user_agent": user_agents.get(key, ""),
            "risk_score_max": int(row.risk_score_max or 0),
        })
    return items


def _fast_aggregated_attacks(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str,
    date_from: str | None,
    date_to: str | None,
    source_ip: str | None,
    site_id: str | None,
) -> list[dict]:
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        rows = event_rollup.top_attack_sessions(db, limit, offset)
        return _attack_items_from_rows(db, rows, conds, lang=lang)
    rows = db.execute(
        _attack_session_groups(conds)
        .order_by(func.count().desc(), Event.source_ip.asc(), Event.site_id.asc(),
                  Event.session_id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return _attack_items_from_rows(db, rows, conds, lang=lang)


def attack_aggregate_page(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    key = (
        "attack_aggregate_page",
        console_cache.table_signature(db, Event),
        int(limit), int(offset or 0), lang or "",
        date_from or "", date_to or "", source_ip or "", site_id or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _attack_aggregate_page_impl(
            db, limit, offset, lang=lang, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        ),
    )

def _attack_aggregate_page_impl(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    """Return one attacks page plus session/source/hit/peak totals in one scan.

    The overview card and the paginated table need the same grouped scan. A
    single CTE computes the session groups once and joins the totals, instead
    of the previous four totals queries plus a separate page query.
    """
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        return {
            "totals": event_rollup.attack_totals(db),
            "items": _attack_items_from_rows(
                db, event_rollup.top_attack_sessions(db, limit, offset),
                conds, lang=lang,
            ),
        }
    groups = _attack_session_groups(conds).cte("attack_groups")
    totals_cte = select(
        func.count().label("sessions"),
        func.count(func.distinct(groups.c.source_ip)).label("sources"),
        func.coalesce(func.sum(groups.c.event_count), 0).label("hits"),
        func.coalesce(func.max(groups.c.risk_score_max), 0).label("peak"),
    ).cte("attack_totals")
    rows = db.execute(
        select(
            groups.c.source_ip,
            groups.c.site_id,
            groups.c.session_id,
            groups.c.event_count,
            groups.c.first_seen,
            groups.c.last_seen,
            groups.c.risk_score_max,
            totals_cte.c.sessions,
            totals_cte.c.sources,
            totals_cte.c.hits,
            totals_cte.c.peak,
        )
        .select_from(groups.join(totals_cte, true()))
        .order_by(groups.c.event_count.desc(), groups.c.source_ip.asc(),
                  groups.c.site_id.asc(), groups.c.session_id.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    if rows:
        first = rows[0]
        totals = {
            "sessions": int(first.sessions or 0),
            "sources": int(first.sources or 0),
            "hits": int(first.hits or 0),
            "peak": int(first.peak or 0),
        }
    else:
        totals = (
            attack_aggregate_totals(
                db, date_from=date_from, date_to=date_to,
                source_ip=source_ip, site_id=site_id,
            )
            if offset
            else {"sessions": 0, "sources": 0, "hits": 0, "peak": 0}
        )
    return {
        "totals": totals,
        "items": _attack_items_from_rows(db, rows, conds, lang=lang),
    }


def _attack_source_groups(conds):
    return (
        select(
            Event.source_ip.label("source_ip"),
            func.count().label("event_count"),
            func.min(Event.created_at).label("first_seen"),
            func.max(Event.created_at).label("last_seen"),
        )
        .where(*conds)
        .group_by(Event.source_ip)
    )


def _attack_source_items_from_rows(db: Session, rows, conds, *, lang: str) -> list[dict]:
    if not rows:
        return []
    detail_rows = db.execute(
        select(
            Event.source_ip,
            Event.site_id,
            Event.session_id,
            Event.path,
            Event.decision,
            Event.signals_json,
            func.count().label("event_count"),
        )
        .where(*conds, Event.source_ip.in_([row.source_ip for row in rows]))
        .group_by(
            Event.source_ip, Event.site_id, Event.session_id,
            Event.path, Event.decision, Event.signals_json,
        )
    ).all()
    buckets: dict[str, dict] = {
        row.source_ip: {
            "sites": Counter(), "paths": Counter(), "decisions": Counter(),
            "sessions": Counter(), "signals": Counter(),
        }
        for row in rows
    }
    for detail in detail_rows:
        bucket = buckets.get(detail.source_ip)
        if not bucket:
            continue
        count = int(detail.event_count or 0)
        bucket["sites"][detail.site_id or ""] += count
        bucket["paths"][detail.path or ""] += count
        bucket["decisions"][detail.decision or "allow"] += count
        bucket["sessions"][detail.session_id or ""] += count
        for signal in _signal_counter(detail.signals_json):
            bucket["signals"][signal] += count

    items = []
    for row in rows:
        bucket = buckets[row.source_ip]
        items.append({
            "source_ip": row.source_ip,
            "count": int(row.event_count or 0),
            "first_seen": row.first_seen.isoformat(),
            "last_seen": row.last_seen.isoformat(),
            "top_site": bucket["sites"].most_common(1)[0][0] if bucket["sites"] else "",
            "top_path": bucket["paths"].most_common(1)[0][0] if bucket["paths"] else "",
            "top_decision": translate_decision(
                bucket["decisions"].most_common(1)[0][0], lang=lang
            ) if bucket["decisions"] else ("Allowed" if lang == "en" else "放行"),
            "top_session": bucket["sessions"].most_common(1)[0][0] if bucket["sessions"] else "",
            "top_signals": [
                translate_signal(item[0], lang=lang)
                for item in bucket["signals"].most_common(3)
            ],
        })
    return items


def _fast_aggregated_attack_sources(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str,
    date_from: str | None,
    date_to: str | None,
    source_ip: str | None,
    site_id: str | None,
) -> list[dict]:
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        rows = event_rollup.top_attack_sources(db, limit, offset)
        return _attack_source_items_from_rows(db, rows, conds, lang=lang)
    rows = db.execute(
        _attack_source_groups(conds)
        .order_by(func.max(Event.created_at).desc(), Event.source_ip.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    return _attack_source_items_from_rows(db, rows, conds, lang=lang)


def attack_sources_page(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    key = (
        "attack_sources_page",
        console_cache.table_signature(db, Event),
        int(limit), int(offset or 0), lang or "",
        date_from or "", date_to or "", source_ip or "", site_id or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _attack_sources_page_impl(
            db, limit, offset, lang=lang, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        ),
    )

def _attack_sources_page_impl(
    db: Session,
    limit: int,
    offset: int,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        return {
            "totals": {"total": event_rollup.attack_source_total(db)},
            "items": _attack_source_items_from_rows(
                db, event_rollup.top_attack_sources(db, limit, offset),
                conds, lang=lang,
            ),
        }
    groups = _attack_source_groups(conds).cte("source_groups")
    totals_cte = select(func.count().label("total")).select_from(groups).cte("source_totals")
    rows = db.execute(
        select(
            groups.c.source_ip,
            groups.c.event_count,
            groups.c.first_seen,
            groups.c.last_seen,
            totals_cte.c.total,
        )
        .select_from(groups.join(totals_cte, true()))
        .order_by(groups.c.last_seen.desc(), groups.c.source_ip.asc())
        .limit(limit)
        .offset(offset)
    ).all()
    if rows:
        total = int(rows[0].total or 0)
    else:
        total = (
            attack_source_total(
                db, date_from=date_from, date_to=date_to,
                source_ip=source_ip, site_id=site_id,
            )
            if offset
            else 0
        )
    return {
        "totals": {"total": total},
        "items": _attack_source_items_from_rows(db, rows, conds, lang=lang),
    }


def attack_aggregate_totals(
    db: Session,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    key = (
        "attack_aggregate_totals",
        console_cache.table_signature(db, Event),
        date_from or "", date_to or "", source_ip or "", site_id or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _attack_aggregate_totals_impl(
            db, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        ),
    )

def _attack_aggregate_totals_impl(
    db: Session,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    """Session/source/hit/peak totals in one grouped aggregate query."""
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        return event_rollup.attack_totals(db)
    groups = (
        select(
            Event.source_ip.label("source_ip"),
            Event.site_id.label("site_id"),
            Event.session_id.label("session_id"),
            func.count().label("event_count"),
            func.max(Event.risk_score).label("risk_score_max"),
        )
        .where(*conds)
        .group_by(Event.source_ip, Event.site_id, Event.session_id)
        .cte("attack_groups")
    )
    row = db.execute(
        select(
            func.count().label("sessions"),
            func.count(func.distinct(groups.c.source_ip)).label("sources"),
            func.coalesce(func.sum(groups.c.event_count), 0).label("hits"),
            func.coalesce(func.max(groups.c.risk_score_max), 0).label("peak"),
        ).select_from(groups)
    ).one()
    return {
        "sessions": int(row.sessions or 0),
        "sources": int(row.sources or 0),
        "hits": int(row.hits or 0),
        "peak": int(row.peak or 0),
    }


def attack_source_total(
    db: Session,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> int:
    key = (
        "attack_source_total",
        console_cache.table_signature(db, Event),
        date_from or "", date_to or "", source_ip or "", site_id or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _attack_source_total_impl(
            db, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        ),
    )

def _attack_source_total_impl(
    db: Session,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> int:
    conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    if _is_unfiltered(date_from, date_to, source_ip, site_id) and event_rollup.ensure_ready(db):
        return event_rollup.attack_source_total(db)
    return int(db.scalar(select(func.count(func.distinct(Event.source_ip))).where(*conds)) or 0)


def aggregated_attacks(
    db: Session,
    limit: int | None = 100,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
    offset: int = 0,
) -> list[dict]:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    if limit is not None:
        key = (
            "aggregated_attacks",
            console_cache.table_signature(db, Event),
            int(limit), int(offset or 0), lang or "",
            date_from or "", date_to or "", source_ip or "", site_id or "",
        )
        return console_cache.get_or_set(
            key,
            lambda: _fast_aggregated_attacks(
                db, int(limit), int(offset or 0), lang=lang,
                date_from=date_from, date_to=date_to,
                source_ip=source_ip, site_id=site_id,
            ),
        )
    return _aggregated_attacks_impl(
        db, limit=limit, lang=lang, date_from=date_from, date_to=date_to,
        source_ip=source_ip, site_id=site_id, offset=offset,
    )

def _aggregated_attacks_impl(
    db: Session,
    limit: int | None = 100,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
    offset: int = 0,
) -> list[dict]:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    if limit is not None:
        return _fast_aggregated_attacks(
            db, limit, offset, lang=lang, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        )
    events = (
        event
        for event in _all_public_events(db)
        if _event_matches_filters(
            event,
            date_from=date_from,
            date_to=date_to,
            source_ip=source_ip,
            site_id=site_id,
        )
    )
    grouped: dict[tuple[str, str, str], dict] = {}
    for event in events:
        key = (event.source_ip, event.site_id, event.session_id)
        group = grouped.setdefault(
            key,
            {
                "source_ip": event.source_ip,
                "site_id": event.site_id,
                "session_id": event.session_id,
                "count": 0,
                "first_seen": event.created_at,
                "last_seen": event.created_at,
                "paths": Counter(),
                "decisions": Counter(),
                "signals": Counter(),
                "user_agent": event.user_agent,
                "risk_score_max": 0,
            },
        )
        group["count"] += 1
        group["first_seen"] = min(group["first_seen"], event.created_at)
        group["last_seen"] = max(group["last_seen"], event.created_at)
        group["paths"][event.path] += 1
        group["decisions"][event.decision] += 1
        group["risk_score_max"] = max(group["risk_score_max"], event.risk_score)
        for signal in event.signals_json or []:
            group["signals"][signal] += 1

    items = []
    for value in grouped.values():
        first_iso, last_iso, window_text = _display_window(value["first_seen"], value["last_seen"])
        items.append(
            {
                "source_ip": value["source_ip"],
                "site_id": value["site_id"],
                "session_id": value["session_id"],
                "count": value["count"],
                "first_seen": first_iso,
                "last_seen": last_iso,
                # Pre-formatted so the table never slices raw ISO strings.
                "window_display": window_text,
                "session_display": _short_session(value["session_id"]),
                "top_path": value["paths"].most_common(1)[0][0] if value["paths"] else "",
                "top_decision_key": value["decisions"].most_common(1)[0][0] if value["decisions"] else "allow",
                "top_decision": translate_decision(value["decisions"].most_common(1)[0][0], lang=lang) if value["decisions"] else ("Allowed" if lang == "en" else "放行"),
                "top_signals": [translate_signal(item[0], lang=lang) for item in value["signals"].most_common(3)],
                "user_agent": value["user_agent"],
                "risk_score_max": value["risk_score_max"],
            }
        )
    items.sort(key=lambda item: item["count"], reverse=True)
    return items if limit is None else items[:limit]


def aggregated_attack_sources(
    db: Session,
    limit: int | None = 100,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
    offset: int = 0,
) -> list[dict]:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    if limit is not None:
        key = (
            "aggregated_attack_sources",
            console_cache.table_signature(db, Event),
            int(limit), int(offset or 0), lang or "",
            date_from or "", date_to or "", source_ip or "", site_id or "",
        )
        return console_cache.get_or_set(
            key,
            lambda: _fast_aggregated_attack_sources(
                db, int(limit), int(offset or 0), lang=lang,
                date_from=date_from, date_to=date_to,
                source_ip=source_ip, site_id=site_id,
            ),
        )
    return _aggregated_attack_sources_impl(
        db, limit=limit, lang=lang, date_from=date_from, date_to=date_to,
        source_ip=source_ip, site_id=site_id, offset=offset,
    )

def _aggregated_attack_sources_impl(
    db: Session,
    limit: int | None = 100,
    *,
    lang: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
    offset: int = 0,
) -> list[dict]:
    if lang is None:
        from app.services.i18n import current_lang

        lang = current_lang()
    if limit is not None:
        return _fast_aggregated_attack_sources(
            db, limit, offset, lang=lang, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        )
    events = (
        event
        for event in _all_public_events(db)
        if _event_matches_filters(
            event,
            date_from=date_from,
            date_to=date_to,
            source_ip=source_ip,
            site_id=site_id,
        )
    )
    grouped: dict[str, dict] = {}
    for event in events:
        key = event.source_ip
        group = grouped.setdefault(
            key,
            {
                "source_ip": key,
                "count": 0,
                "first_seen": event.created_at,
                "last_seen": event.created_at,
                "sites": Counter(),
                "paths": Counter(),
                "decisions": Counter(),
                "sessions": Counter(),
                "signals": Counter(),
            },
        )
        group["count"] += 1
        group["first_seen"] = min(group["first_seen"], event.created_at)
        group["last_seen"] = max(group["last_seen"], event.created_at)
        group["sites"][event.site_id] += 1
        group["paths"][event.path] += 1
        group["decisions"][event.decision] += 1
        group["sessions"][event.session_id] += 1
        for signal in event.signals_json or []:
            group["signals"][signal] += 1
    items = []
    for value in grouped.values():
        items.append(
            {
                "source_ip": value["source_ip"],
                "count": value["count"],
                "first_seen": value["first_seen"].isoformat(),
                "last_seen": value["last_seen"].isoformat(),
                "top_site": value["sites"].most_common(1)[0][0] if value["sites"] else "",
                "top_path": value["paths"].most_common(1)[0][0] if value["paths"] else "",
                "top_decision": translate_decision(value["decisions"].most_common(1)[0][0], lang=lang) if value["decisions"] else ("Allowed" if lang == "en" else "放行"),
                "top_session": value["sessions"].most_common(1)[0][0] if value["sessions"] else "",
                "top_signals": [translate_signal(item[0], lang=lang) for item in value["signals"].most_common(3)],
            }
        )
    items.sort(key=lambda item: item["last_seen"], reverse=True)
    return items if limit is None else items[:limit]


def clean_credential_text(value: object, limit: int = 256) -> str:
    """Return printable credential text, or '' for protocol noise.

    Telnet/SSH scanners routinely probe with TLS ClientHello or other binary
    payloads; decoding those with ``errors="replace"`` produced usernames full
    of control characters and U+FFFD in the credential tables. Keep the raw
    event for forensics but never present or store such bytes as credentials.
    """
    text = str(value or "").strip()
    if any(ord(ch) < 32 or ord(ch) == 127 or ch == "\ufffd" for ch in text):
        return ""
    return text[:limit]


def create_credential_observation(
    db: Session,
    *,
    source_ip: str,
    node_name: str,
    service_name: str,
    username: str,
    password: str,
    path: str,
    session_id: str,
    source_label: str = "",
) -> CredentialObservation | None:
    username = clean_credential_text(username, 128)
    password = clean_credential_text(password, 256)
    if not username and not password:
        return None
    matches = sorted(
        {word for word in MONITORED_KEYWORDS if word in username.lower() or word in password.lower()}
    )
    item = CredentialObservation(
        source_ip=source_ip,
        node_name=node_name,
        service_name=service_name,
        username=username,
        password=password,
        path=path,
        session_id=session_id,
        source_label=source_label,
        matched_keywords_json=matches,
    )
    db.add(item)
    db.commit()
    db.refresh(item)

    # Lateral-movement watermark: a credential harvested from the SSH fake
    # filesystem (Bk2026!<fingerprint>) surfacing on any *other* capture
    # surface proves cross-surface movement by the same attacker.
    from app.services.counter_intel import lateral_watermark

    watermark = lateral_watermark(username, password)
    if watermark and service_name != "ssh":
        create_event(
            db,
            site_id=get_settings().site_id,
            session_id=session_id,
            source_ip=source_ip,
            method="cred",
            path=path,
            status_code=200,
            event_type="lateral_credential_reuse",
            user_agent="",
            headers_json={},
            payload_json={"watermark": watermark, "observed_via": source_label,
                          "service": service_name},
            signals_json=["lateral_movement", "watermark_reuse"],
            risk_score=90,
            decision="challenge",
        )
    # Generic reuse: the same username/password on a different honeypot
    # service or from a different source is the credential leg of a pivot.
    try:
        from app.services.lateral import check_credential_reuse

        check_credential_reuse(
            db, source_ip=source_ip, service=service_name,
            username=username, password=password, session_id=session_id,
            current_id=item.id,
        )
    except Exception:  # noqa: BLE001, S110 — capture must survive the correlation check
        pass
    return item


def list_credentials(db: Session, limit: int = 200) -> list[CredentialObservation]:
    stmt = select(CredentialObservation).order_by(desc(CredentialObservation.created_at)).limit(limit)
    return list(db.scalars(stmt).all())


def session_events(db: Session, session_id: str) -> list[Event]:
    stmt = select(Event).where(Event.session_id == session_id).order_by(Event.created_at.asc(), Event.id.asc())
    return list(db.scalars(stmt).all())


def session_credentials(db: Session, session_id: str) -> list[dict]:
    stmt = (
        select(CredentialObservation)
        .where(CredentialObservation.session_id == session_id)
        .order_by(CredentialObservation.created_at.asc())
    )
    rows = []
    for item in db.scalars(stmt).all():
        username = clean_credential_text(item.username, 128)
        password = clean_credential_text(item.password, 256)
        if not username and not password:
            continue
        rows.append(
            {
                "created_at": item.created_at,
                "source_ip": item.source_ip,
                "node_name": item.node_name,
                "service_name": item.service_name,
                "username": username,
                "password": password,
                "path": item.path,
                "session_id": item.session_id,
                "source_label": item.source_label,
                "matched_keywords_json": item.matched_keywords_json or [],
            }
        )
    return rows


def session_detail(db: Session, session_id: str) -> dict | None:
    events = session_events(db, session_id)
    if not events:
        return None
    creds = session_credentials(db, session_id)
    first = events[0]
    last = events[-1]
    path_counter = Counter(event.path for event in events)
    signal_counter = Counter(signal for event in events for signal in (event.signals_json or []))
    decision_counter = Counter(event.decision for event in events)
    event_type_counter = Counter(event.event_type for event in events)
    automation_score = min(
        100,
        sum(
            [
                30 if signal_counter.get("suspicious_user_agent") else 0,
                25 if signal_counter.get("trap_route_hit") else 0,
                20 if signal_counter.get("high_request_velocity") else 0,
                25 if signal_counter.get("prompt_canary_echo") else 0,
                20 if signal_counter.get("headless_browser_hint") else 0,
                20 if signal_counter.get("webdriver_detected") else 0,
            ]
        ),
    )
    labels: list[str] = []
    if signal_counter.get("suspicious_user_agent"):
        labels.append("自动化客户端")
    if signal_counter.get("trap_route_hit"):
        labels.append("蜜饵命中")
    if signal_counter.get("prompt_canary_echo"):
        labels.append("Canary 回显")
    if creds:
        labels.append("凭据提交")
    if not labels:
        labels.append("低特征会话")
    from app.services.i18n import current_lang
    if current_lang() == "en":
        labels = [PORTRAIT_LABELS_EN.get(label, label) for label in labels]

    timeline = []
    previous_time = first.created_at
    for index, event in enumerate(events, start=1):
        timeline.append(
            {
                "index": index,
                "event": event,
                "delta_ms": int((as_utc(event.created_at) - as_utc(previous_time)).total_seconds() * 1000) if index > 1 else 0,
            }
        )
        previous_time = event.created_at

    return {
        "session_id": session_id,
        "source_ip": first.source_ip,
        "site_id": first.site_id,
        "user_agent": first.user_agent,
        "first_seen": first.created_at,
        "last_seen": last.created_at,
        "duration_seconds": max(0, int((as_utc(last.created_at) - as_utc(first.created_at)).total_seconds())),
        "event_count": len(events),
        "max_risk_score": max(event.risk_score for event in events),
        "top_paths": path_counter.most_common(10),
        "top_signals": [(translate_signal(sig), count) for sig, count in signal_counter.most_common(10)],
        "top_decisions": [(translate_decision(dec), count) for dec, count in decision_counter.most_common()],
        "event_types": event_type_counter.most_common(),
        "automation_score": automation_score,
        "portrait_labels": labels,
        "credentials": creds,
        "timeline": timeline,
        "events": events,
    }


def _duration_display(seconds: int) -> str:
    seconds = max(0, int(seconds or 0))
    if seconds < 60:
        return f"{seconds}s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h"


def _automation_score(signal_counter: Counter) -> int:
    return min(
        100,
        sum(
            [
                30 if signal_counter.get("suspicious_user_agent") else 0,
                25 if signal_counter.get("trap_route_hit") else 0,
                20 if signal_counter.get("high_request_velocity") else 0,
                25 if signal_counter.get("prompt_canary_echo") else 0,
                20 if signal_counter.get("headless_browser_hint") else 0,
                20 if signal_counter.get("webdriver_detected") else 0,
            ]
        ),
    )


def _portrait_labels(signal_counter: Counter, has_creds: bool, lang: str | None) -> list[str]:
    labels: list[str] = []
    if signal_counter.get("suspicious_user_agent"):
        labels.append("自动化客户端")
    if signal_counter.get("trap_route_hit"):
        labels.append("蜜饵命中")
    if signal_counter.get("prompt_canary_echo"):
        labels.append("Canary 回显")
    if has_creds:
        labels.append("凭据提交")
    if not labels:
        labels.append("低特征会话")
    if lang == "en":
        labels = [PORTRAIT_LABELS_EN.get(label, label) for label in labels]
    return labels


def source_profile(db: Session, source_ip: str) -> dict | None:
    from app.services.i18n import current_lang

    stmt = (
        select(Event)
        .where(Event.source_ip == source_ip)
        .order_by(Event.created_at.asc(), Event.id.asc())
        .options(load_only(
            Event.id,
            Event.source_ip,
            Event.site_id,
            Event.session_id,
            Event.created_at,
            Event.path,
            Event.method,
            Event.status_code,
            Event.event_type,
            Event.decision,
            Event.signals_json,
            Event.risk_score,
        ))
    )
    events = list(db.scalars(stmt).all())
    if not events:
        return None
    sessions = Counter(event.session_id for event in events)
    sites = Counter(event.site_id for event in events)
    paths = Counter(event.path for event in events)
    signals = Counter(signal for event in events for signal in (event.signals_json or []))
    decisions = Counter(event.decision for event in events)

    # Aggregate session summaries from the already-loaded columns rather than
    # re-querying every session (was N+1: 20 sessions -> ~40 queries).
    session_groups: dict[str, list[Event]] = {}
    for event in events:
        session_groups.setdefault(event.session_id or "", []).append(event)
    lang = current_lang()
    top_session_ids = [sid for sid, _ in sessions.most_common(20)]
    cred_session_ids = set()
    if top_session_ids:
        cred_session_ids = {
            sid
            for sid in db.scalars(
                select(CredentialObservation.session_id).where(
                    CredentialObservation.session_id.in_(top_session_ids)
                )
            ).all()
            if sid
        }
    recent_sessions = []
    for session_id in top_session_ids:
        group = session_groups.get(session_id) or []
        if not group:
            continue
        first_ev, last_ev = group[0], group[-1]
        sig_counter = Counter(sig for ev in group for sig in (ev.signals_json or []))
        path_counter = Counter(ev.path for ev in group)
        duration = max(0, int((as_utc(last_ev.created_at) - as_utc(first_ev.created_at)).total_seconds()))
        recent_sessions.append(
            {
                "session_id": session_id,
                "count": sessions[session_id],
                "first_seen": first_ev.created_at,
                "last_seen": last_ev.created_at,
                "duration_seconds": duration,
                "duration_display": _duration_display(duration),
                "max_risk_score": max(int(ev.risk_score or 0) for ev in group),
                "site_id": first_ev.site_id,
                "top_path": path_counter.most_common(1)[0][0] if path_counter else "",
                "automation_score": _automation_score(sig_counter),
                "portrait_labels": _portrait_labels(sig_counter, session_id in cred_session_ids, lang),
            }
        )
    recent_sessions.sort(key=lambda item: as_utc(item["last_seen"]), reverse=True)
    recent_events = []
    for event in reversed(events[-12:]):
        recent_events.append(
            {
                "created_at": event.created_at,
                "event_type": event.event_type,
                "method": event.method,
                "path": event.path,
                "status_code": event.status_code,
                "decision": translate_decision(event.decision),
                "decision_key": event.decision,
                "signals": [translate_signal(sig) for sig in (event.signals_json or [])][:4],
                "risk_score": event.risk_score,
                "session_id": event.session_id,
                "site_id": event.site_id,
            }
        )
    credentials = []
    credential_rows = db.scalars(
        select(CredentialObservation)
        .where(CredentialObservation.source_ip == source_ip)
        .order_by(desc(CredentialObservation.created_at))
        .limit(8)
    ).all()
    for item in credential_rows:
        username = clean_credential_text(item.username, 128)
        password = clean_credential_text(item.password, 256)
        if not username and not password:
            continue
        credentials.append(
            {
                "username": username,
                "password": password,
                "service_name": item.service_name,
                "path": item.path,
                "source_label": item.source_label,
                "created_at": item.created_at,
            }
        )
    duration_seconds = int((as_utc(events[-1].created_at) - as_utc(events[0].created_at)).total_seconds())
    return {
        "source_ip": source_ip,
        "first_seen": events[0].created_at,
        "last_seen": events[-1].created_at,
        "duration_seconds": max(0, duration_seconds),
        "duration_display": _duration_display(duration_seconds),
        "event_count": len(events),
        "session_count": len(sessions),
        "unique_paths": len(paths),
        "unique_sites": len(sites),
        "max_risk_score": max(int(event.risk_score or 0) for event in events),
        "top_sites": sites.most_common(10),
        "top_paths": paths.most_common(10),
        "top_signals": [(translate_signal(sig), count) for sig, count in signals.most_common(10)],
        "top_decisions": [(translate_decision(dec), count) for dec, count in decisions.most_common()],
        "recent_sessions": recent_sessions[:12],
        "recent_events": recent_events,
        "credentials": credentials,
    }


def _credential_conditions(
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    node_name: str | None = None,
) -> list:
    conds = []
    if source_ip:
        conds.append(CredentialObservation.source_ip == source_ip)
    if node_name:
        conds.append(CredentialObservation.node_name == node_name)
    start = _naive_utc(_parse_datetime_filter(date_from))
    end = _naive_utc(_parse_datetime_filter(date_to, end_of_day=True))
    if start:
        conds.append(CredentialObservation.created_at >= start)
    if end:
        conds.append(CredentialObservation.created_at < end)
    return conds


def credential_asset_total(
    db: Session,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    node_name: str | None = None,
) -> int:
    conds = _credential_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, node_name=node_name
    )
    stmt = select(func.count()).select_from(CredentialObservation)
    if conds:
        stmt = stmt.where(*conds)
    return int(db.scalar(stmt) or 0)


def credential_asset_context(
    db: Session,
    limit: int | None = 200,
    *,
    offset: int = 0,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    node_name: str | None = None,
) -> dict:
    if limit is None:
        return _credential_asset_context_impl(
            db, limit=None, offset=offset, date_from=date_from, date_to=date_to,
            source_ip=source_ip, node_name=node_name,
        )
    key = (
        "credential_asset_context",
        console_cache.table_signature(db, CredentialObservation),
        int(limit), int(offset or 0),
        date_from or "", date_to or "", source_ip or "", node_name or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _credential_asset_context_impl(
            db, limit=int(limit), offset=int(offset or 0),
            date_from=date_from, date_to=date_to,
            source_ip=source_ip, node_name=node_name,
        ),
    )

def _credential_asset_context_impl(
    db: Session,
    limit: int | None = 200,
    *,
    offset: int = 0,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    node_name: str | None = None,
) -> dict:
    conds = _credential_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, node_name=node_name
    )

    def _where(stmt):
        return stmt.where(*conds) if conds else stmt

    total_attempts = int(
        db.scalar(_where(select(func.count()).select_from(CredentialObservation))) or 0
    )

    # Aggregate in SQL groups (a handful of rows / tens of thousands instead
    # of materialising 123k+ ORM objects on every page load), then apply the
    # same display cleaning as before to the grouped values.
    username_counter: Counter = Counter()
    for raw, count in db.execute(
        _where(
            select(CredentialObservation.username, func.count())
            .select_from(CredentialObservation)
            .group_by(CredentialObservation.username)
        )
    ).all():
        value = clean_credential_text(raw, 128)
        if value:
            username_counter[value] += int(count or 0)

    password_counter: Counter = Counter()
    for raw, count in db.execute(
        _where(
            select(CredentialObservation.password, func.count())
            .select_from(CredentialObservation)
            .group_by(CredentialObservation.password)
        )
    ).all():
        value = clean_credential_text(raw, 256)
        if value:
            password_counter[value] += int(count or 0)

    keyword_counter: Counter = Counter()
    keyword_hits = 0
    for keywords, count in db.execute(
        _where(
            select(
                CredentialObservation.matched_keywords_json,
                func.count(),
            )
            .select_from(CredentialObservation)
            .group_by(CredentialObservation.matched_keywords_json)
        )
    ).all():
        count = int(count or 0)
        if keywords:
            keyword_hits += count
            for word in keywords:
                if word:
                    keyword_counter[word] += count

    service_counter: Counter = Counter()
    for value, count in db.execute(
        _where(
            select(CredentialObservation.service_name, func.count())
            .select_from(CredentialObservation)
            .group_by(CredentialObservation.service_name)
        )
    ).all():
        if value:
            service_counter[value] += int(count or 0)

    source_counter: Counter = Counter()
    for value, count in db.execute(
        _where(
            select(CredentialObservation.source_ip, func.count())
            .select_from(CredentialObservation)
            .group_by(CredentialObservation.source_ip)
        )
    ).all():
        if value:
            source_counter[value] += int(count or 0)

    page_stmt = _where(
        select(
            CredentialObservation.created_at,
            CredentialObservation.source_ip,
            CredentialObservation.node_name,
            CredentialObservation.service_name,
            CredentialObservation.source_label,
            CredentialObservation.username,
            CredentialObservation.password,
            CredentialObservation.path,
            CredentialObservation.session_id,
            CredentialObservation.matched_keywords_json,
        )
        .order_by(desc(CredentialObservation.created_at), desc(CredentialObservation.id))
    )
    if limit is not None:
        page_stmt = page_stmt.offset(max(0, int(offset or 0))).limit(max(int(limit), 0))
    page_rows = db.execute(page_stmt).all()

    risk_items = []
    for (
        created_at, cred_source_ip, cred_node_name, service_name, source_label,
        username, password, path_value, session_id, matched_keywords,
    ) in page_rows:
        keywords = matched_keywords or []
        score = 20 + len(keywords) * 25
        if source_label == "credential-decoy":
            score = max(score, 92)
        risk_items.append(
            {
                "created_at": created_at,
                "source_ip": cred_source_ip,
                "node_name": cred_node_name,
                "service_name": service_name,
                "source_label": source_label,
                "username": clean_credential_text(username, 128),
                "password": clean_credential_text(password, 256),
                "path": path_value,
                "session_id": session_id,
                "keywords": keywords,
                "risk_score": min(95, score),
            }
        )

    return {
        "summary": {
            "total_attempts": total_attempts,
            "unique_usernames": len(username_counter),
            "unique_passwords": len(password_counter),
            "keyword_hits": keyword_hits,
            "unique_sources": len(source_counter),
        },
        "top_usernames": username_counter.most_common(12),
        "top_passwords": password_counter.most_common(12),
        "top_keywords": keyword_counter.most_common(12),
        "top_services": service_counter.most_common(12),
        "top_sources": source_counter.most_common(12),
        "items": risk_items,
    }


def node_attack_context(
    db: Session,
    limit: int = 100,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    key = (
        "node_attack_context",
        console_cache.table_signature(db, Event),
        console_cache.table_signature(db, CredentialObservation),
        int(limit), date_from or "", date_to or "", source_ip or "", site_id or "",
    )
    return console_cache.get_or_set(
        key,
        lambda: _node_attack_context_impl(
            db, limit=limit, date_from=date_from, date_to=date_to,
            source_ip=source_ip, site_id=site_id,
        ),
    )

def _node_attack_context_impl(
    db: Session,
    limit: int = 100,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    source_ip: str | None = None,
    site_id: str | None = None,
) -> dict:
    event_conds = _public_event_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip, site_id=site_id
    )
    events = list(db.scalars(
        select(Event)
        .options(load_only(
            Event.site_id,
            Event.source_ip,
            Event.path,
            Event.decision,
            Event.session_id,
            Event.created_at,
            Event.risk_score,
        ))
        .where(*event_conds)
        .order_by(desc(Event.created_at))
        .limit(7000)
    ).all())
    nodes = {node.name: node for node in db.scalars(select(Node)).all()}

    cred_conds = _credential_conditions(
        date_from=date_from, date_to=date_to, source_ip=source_ip,
        node_name=site_id or None,
    )
    cred_stmt = (
        select(CredentialObservation.node_name, func.count())
        .select_from(CredentialObservation)
        .group_by(CredentialObservation.node_name)
    )
    if cred_conds:
        cred_stmt = cred_stmt.where(*cred_conds)
    credential_counter: Counter = Counter({
        name: int(count or 0)
        for name, count in db.execute(cred_stmt).all()
        if name
    })

    grouped: dict[str, dict] = {}

    for event in events:
        node_key = event.site_id or "unknown"
        item = grouped.setdefault(
            node_key,
            {
                "site_id": node_key,
                "count": 0,
                "sources": Counter(),
                "paths": Counter(),
                "decisions": Counter(),
                "sessions": Counter(),
                "first_seen": event.created_at,
                "last_seen": event.created_at,
                "max_risk": 0,
            },
        )
        item["count"] += 1
        item["sources"][event.source_ip] += 1
        item["paths"][event.path] += 1
        item["decisions"][event.decision] += 1
        item["sessions"][event.session_id] += 1
        item["first_seen"] = min(item["first_seen"], event.created_at)
        item["last_seen"] = max(item["last_seen"], event.created_at)
        item["max_risk"] = max(item["max_risk"], event.risk_score)

    items = []
    for site_id_key, data in grouped.items():
        node = nodes.get(site_id_key)
        items.append(
            {
                "node_id": node.id if node else None,
                "site_id": site_id_key,
                "node_name": node.name if node else site_id_key,
                "node_status": node.status if node else "unknown",
                "node_type": node.node_type if node else "unknown",
                "event_count": data["count"],
                "source_count": len(data["sources"]),
                "session_count": len(data["sessions"]),
                "credential_hits": credential_counter.get(site_id_key, 0),
                "first_seen": data["first_seen"],
                "last_seen": data["last_seen"],
                "top_path": data["paths"].most_common(1)[0][0] if data["paths"] else "",
                "top_decision": translate_decision(data["decisions"].most_common(1)[0][0]) if data["decisions"] else "放行",
                "max_risk": data["max_risk"],
            }
        )
    items.sort(key=lambda row: row["event_count"], reverse=True)
    top_paths = Counter(event.path for event in events).most_common(12)
    return {
        "summary": {
            "node_count": len(items),
            "event_count": len(events),
            "source_count": len({event.source_ip for event in events}),
            "credential_hits": sum(credential_counter.values()),
        },
        "top_paths": top_paths,
        "items": items[:limit],
    }
