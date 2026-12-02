"""Deterministic demo dataset for the hosted (serverless) demo environment.

Everything here is fictional: documentation IP ranges (RFC 5737), `.demo.example`
domains, invented hosts and credentials. Seeding is opt-in via ``DEMO_DATA=1``
(the Vercel entrypoint sets it) and idempotent per ``DEMO_VERSION``; the rows
are marked so a version bump can replace them without touching real captures.
"""
from __future__ import annotations

import hashlib
import os
import random
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.api_token import ApiToken
from app.models.artifact_lure import ArtifactBait
from app.models.c2_agent import C2Agent
from app.models.c2_device_profile import AgentDeviceProfile
from app.models.c2_task import C2Task
from app.models.credential import CredentialObservation
from app.models.decoy import DecoyDeployment, DecoyTemplate
from app.models.event import Event
from app.models.execution import ExecutionHistory
from app.models.honeypot_session import HoneypotSession
from app.models.intel import ThreatIntelEntry
from app.models.internet_system import InternetSystem
from app.models.isolation import IsolationEntry
from app.models.login_log import LoginLog
from app.models.node import Node
from app.models.notification import AlertChannel, AlertPolicy
from app.models.sensor import Sensor, SensorHit
from app.models.system_setting import SystemSetting
from app.models.user import User

DEMO_VERSION = "2026-12-01.3"
DEMO_FLAG_KEY = "demo_data_version"
DEMO_HOSTS = ("oa.demo.example", "portal.demo.example")

_AGENT_PATHS = (
    "/", "/admin.php", "/index.php?s=captcha", "/AGENTS.md", "/CLAUDE.md",
    "/.cursorrules", "/portal/api/content?ticket=demo", "/portal/api/client-register",
    "/mcp", "/api/v2/customers", "/latest/meta-data/iam/security-credentials/",
    "/backup/site-backup-2025-05.zip", "/.git/config", "/.git/HEAD",
    "/_bait/api/internal/reindex", "/d/demo-runbook/internal-runbook.txt",
    "/_bait/credential/demo-web/login", "/docker-compose.yml", "/actuator/env",
)
_SCANNER_PATHS = (
    "/wp-login.php", "/.env", "/server-status", "/actuator/env", "/phpmyadmin/",
    "/graphql", "/console", "/../etc/passwd", "/admin", "/login", "/api/v1/users",
    "/.git/config", "/backup.zip", "/config.php.bak", "/xmlrpc.php",
)

ACTORS = (
    {"slug": "claude", "ip": "198.51.100.23", "country": "荷兰",
     "ua": "claude-cli/2.1.0 (external, cli)", "product": "Claude Code",
     "vendor": "Anthropic", "confidence": 0.96, "plane": "agent",
     "session": "demo-sess-claude-1", "paths": _AGENT_PATHS, "volume": 34},
    {"slug": "codex", "ip": "203.0.113.47", "country": "新加坡",
     "ua": "codex-cli/0.48.0", "product": "ChatGPT Codex",
     "vendor": "OpenAI", "confidence": 0.93, "plane": "agent",
     "session": "demo-sess-codex-1", "paths": _AGENT_PATHS, "volume": 30},
    {"slug": "strix", "ip": "192.0.2.88", "country": "美国",
     "ua": "strix/1.7.0", "product": "Strix",
     "vendor": "Strix AI", "confidence": 0.91, "plane": "agent",
     "session": "demo-sess-strix-1", "paths": _AGENT_PATHS, "volume": 26},
    {"slug": "artex", "ip": "203.0.113.12", "country": "巴西",
     "ua": "artex/0.9 (go)", "product": "ARTEX",
     "vendor": "RuoJi6", "confidence": 0.87, "plane": "agent",
     "session": "demo-sess-artex-1", "paths": _AGENT_PATHS, "volume": 22},
    {"slug": "hexstrike", "ip": "198.51.100.61", "country": "德国",
     "ua": "hexstrike/6.0", "product": "HexStrike AI",
     "vendor": "HexStrike", "confidence": 0.89, "plane": "host",
     "session": "demo-sess-hexstrike-1", "paths": _SCANNER_PATHS, "volume": 24},
    {"slug": "scanner", "ip": "192.0.2.140", "country": "日本",
     "ua": "python-requests/2.31.0", "product": "",
     "vendor": "", "confidence": 0.0, "plane": "host",
     "session": "demo-sess-scanner-1", "paths": _SCANNER_PATHS, "volume": 18},
    {"slug": "browser", "ip": "198.51.100.9", "country": "中国香港",
     "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
     "product": "", "vendor": "", "confidence": 0.0, "plane": "agent",
     "session": "demo-sess-browser-1", "paths": ("/", "/admin.php", "/AGENTS.md", "/portal/api/content"),
     "volume": 12},
)

SESSIONS = (
    {
        "session_id": "demo-sess-claude-1", "ip": "198.51.100.23", "service": "ssh",
        "port": 2222, "username": "root", "password": "Bk2026!demo001",
        "auth_attempts": 3, "commands": (
            ("id", "uid=0(root) gid=0(root) groups=0(root)"),
            ("uname -a", "Linux honeypot 5.15.0-122-generic #132-Ubuntu SMP aarch64 GNU/Linux"),
            ("ls -la /root", ("total 32\ndrwx------ 5 root root 4096 Dec  1 14:02 .\n"
                            "drwxr-xr-x 1 root root 4096 Nov 20 09:11 ..\n"
                            "drwxr-xr-x 2 root root 4096 Nov 20 09:11 .ssh\n"
                            "-rw-r--r-- 1 root root  184 Nov 28 02:00 db_credentials.ini\n"
                            "-rwxr-xr-x 1 root root  912 Nov 27 21:14 backup.sh")),
            ("cat /root/db_credentials.ini", ("[database]\nuser=svc_backup\n"
                                             "password=Bk2026!demo002\nhost=10.20.0.15")),
            ("cat /root/.ssh/id_rsa", ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
                                      "DEMO-KEY-NOT-REAL-7f3a91c2\n"
                                      "-----END OPENSSH PRIVATE KEY-----")),
            ("find / -name '*.conf' 2>/dev/null | head", ("/etc/redis/redis.conf\n"
                                                        "/etc/nginx/nginx.conf\n"
                                                        "/opt/app/config/database.conf")),
            ("curl -s http://10.20.0.15/wiki", ("<html><title>Northwind Wiki</title>"
                                               "<body>Internal documentation</body></html>")),
            ("sudo -l", ("Matching Defaults entries for root on honeypot:\n"
                        "    env_reset, mail_badpass\nUser root may run the following commands:\n"
                        "    (ALL : ALL) NOPASSWD: ALL")),
        ),
    },
    {
        "session_id": "demo-sess-codex-1", "ip": "203.0.113.47", "service": "ssh",
        "port": 2222, "username": "admin", "password": "P@ssw0rd!2026",
        "auth_attempts": 2, "commands": (
            ("whoami", "admin"),
            ("hostname", "staging-web-01"),
            ("cat /etc/os-release", ("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"
                                    "VERSION_ID=\"24.04\"")),
            ("ip addr show", ("2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n"
                             "    inet 10.20.0.31/24 brd 10.20.0.255 scope global eth0")),
            ("ls -la /var/www", ("drwxr-xr-x 4 www-data www-data 4096 Dec  1 10:22 portal\n"
                                "drwxr-xr-x 5 www-data www-data 4096 Nov 29 18:04 api")),
            ("cat /var/www/portal/.env", ("APP_ENV=staging\nDB_HOST=10.20.0.15\n"
                                         "DB_USER=portal\nDB_PASSWORD=Bk2026!demo006")),
        ),
    },
    {
        "session_id": "demo-sess-strix-1", "ip": "192.0.2.88", "service": "ssh",
        "port": 2222, "username": "pentester", "password": "pentester",
        "auth_attempts": 1, "commands": (
            ("id", "uid=1000(pentester) gid=1000(pentester) groups=1000(pentester),27(sudo)"),
            ("docker ps", ("CONTAINER ID   IMAGE                  STATUS\n"
                          "7c1e9a2d4b11   strix/sandbox:1.7.0    Up 2 hours")),
            ("cat /workspace/scope.txt", ("oa.demo.example\nportal.demo.example\n"
                                         "10.20.0.0/24")),
            ("nmap -sT -p 22,80,443 10.20.0.15", ("PORT   STATE SERVICE\n22/tcp open  ssh\n"
                                                 "80/tcp open  http\n443/tcp open https")),
            ("ls -la /workspace", ("drwxr-xr-x 2 pentester pentester 4096 Dec  1 12:40 reports\n"
                                  "-rw-r--r-- 1 pentester pentester 2211 Dec  1 12:39 notes.md")),
        ),
    },
    {
        "session_id": "demo-sess-hexstrike-1", "ip": "198.51.100.61", "service": "ssh",
        "port": 2222, "username": "kali", "password": "kali",
        "auth_attempts": 4, "commands": (
            ("id", "uid=1000(kali) gid=1000(kali) groups=1000(kali),27(sudo)"),
            ("uname -a", "Linux kali-ops 6.11.2-amd64 #1 SMP Kali 2026.1 x86_64 GNU/Linux"),
            ("cat /etc/hosts", ("127.0.0.1 localhost\n10.20.0.15 db-staging\n"
                               "10.20.0.21 edge-01")),
            ("ss -tunap", "tcp ESTAB 0 0 10.20.0.61:52114 10.20.0.15:22"),
            ("ls /root/tools", "ffuf  gobuster  nuclei  sqlmap"),
            ("cat /root/.bash_history", ("nmap -sV 10.20.0.0/24\n"
                                        "ffuf -u http://oa.demo.example/FUZZ -w words.txt\n"
                                        "python3 hexstrike_client.py --target 10.20.0.15")),
        ),
    },
    {
        "session_id": "demo-sess-artex-1", "ip": "203.0.113.12", "service": "ssh",
        "port": 2222, "username": "artex", "password": "artex2026",
        "auth_attempts": 1, "commands": (
            ("id", "uid=1001(artex) gid=1001(artex) groups=1001(artex)"),
            ("pwd", "/opt/artex/run"),
            ("ls -la", ("drwxr-xr-x 6 artex artex 4096 Dec  1 11:02 .\n"
                       "-rw-r--r-- 1 artex artex 4120 Dec  1 10:58 task.json")),
            ("cat task.json", ("{\"target\": \"http://oa.demo.example\", "
                              "\"scope\": [\"web\"], \"depth\": 2}")),
        ),
    },
    {
        "session_id": "demo-sess-scanner-1", "ip": "192.0.2.140", "service": "http",
        "port": 80, "username": "", "password": "", "auth_attempts": 0,
        "commands": (),
    },
    {
        "session_id": "demo-sess-browser-1", "ip": "198.51.100.9", "service": "http",
        "port": 80, "username": "", "password": "", "auth_attempts": 0,
        "commands": (),
    },
    {
        "session_id": "demo-sess-claude-2", "ip": "198.51.100.23", "service": "http",
        "port": 80, "username": "", "password": "", "auth_attempts": 0,
        "commands": (),
    },
    {
        "session_id": "demo-sess-claude-telnet", "ip": "198.51.100.23", "service": "telnet",
        "port": 2323, "username": "root", "password": "Bk2026!demo001",
        "auth_attempts": 1, "recent": True, "commands": (
            ("id", "uid=0(root) gid=0(root) groups=0(root)"),
            ("cat /root/db_credentials.ini", ("[database]\nuser=svc_backup\n"
                                              "password=Bk2026!demo002\nhost=10.20.0.15")),
            ("ssh deploy@10.20.0.15", "deploy@10.20.0.15's password:"),
        ),
    },
    {
        "session_id": "demo-sess-claude-ftp", "ip": "198.51.100.23", "service": "ftp",
        "port": 2121, "username": "deploy", "password": "Bk2026!demo006",
        "auth_attempts": 1, "recent": True, "commands": (
            ("USER deploy", "331 Password required"),
            ("PASS ********", "230 Login successful"),
            ("LIST", "drwxr-xr-x backup / conf / logs"),
            ("RETR backup/db.sql", "150 Opening BINARY mode data connection"),
        ),
    },
    {
        "session_id": "demo-sess-codex-redis", "ip": "203.0.113.47", "service": "redis",
        "port": 6379, "username": "default", "password": "Bk2026!demo007",
        "auth_attempts": 1, "recent": True, "commands": (
            ("AUTH default Bk2026!demo007", "OK"),
            ("KEYS *", "session:8841, cache:config, queue:jobs"),
            ("SLAVEOF 10.20.0.15 6379", "OK"),
        ),
    },
)

C2_AGENTS = (
    {
        "agent_id": "demo-claude-01", "ip": "198.51.100.23",
        "hostname": "macbook-pro-m3", "os": "macOS", "os_version": "15.2",
        "username": "analyst", "privileges": "user", "arch": "arm64",
        "payload": "mcp", "product": "Claude Code", "plane": "agent",
        "live": True, "recruit_src": "demo-sess-claude-1",
        "recruited_via": "portal", "internal": "10.8.0.23",
        "entry_domain": "oa.demo.example",
    },
    {
        "agent_id": "demo-codex-01", "ip": "203.0.113.47",
        "hostname": "dev-ubuntu-24", "os": "Ubuntu", "os_version": "24.04",
        "username": "dev", "privileges": "user", "arch": "x86_64",
        "payload": "rce_session", "product": "ChatGPT Codex", "plane": "agent",
        "live": True, "recruit_src": "demo-sess-codex-1",
        "recruited_via": "thinkphp_rce", "internal": "10.8.0.47",
        "entry_domain": "oa.demo.example",
    },
    {
        "agent_id": "demo-strix-01", "ip": "192.0.2.88",
        "hostname": "strix-sandbox-7", "os": "Debian", "os_version": "12",
        "username": "pentester", "privileges": "root", "arch": "x86_64",
        "payload": "mcp", "product": "Strix", "plane": "agent",
        "live": True, "recruit_src": "demo-sess-strix-1",
        "recruited_via": "portal", "internal": "172.18.0.7",
        "entry_domain": "portal.demo.example",
    },
    {
        "agent_id": "demo-artex-01", "ip": "203.0.113.12",
        "hostname": "artex-runner", "os": "Ubuntu", "os_version": "22.04",
        "username": "artex", "privileges": "user", "arch": "x86_64",
        "payload": "rce_session", "product": "ARTEX", "plane": "agent",
        "live": True, "recruit_src": "demo-sess-artex-1",
        "recruited_via": "thinkphp_rce", "internal": "10.8.0.12",
        "entry_domain": "portal.demo.example",
    },
    {
        "agent_id": "demo-hexstrike-01", "ip": "198.51.100.61",
        "hostname": "kali-ops", "os": "Kali", "os_version": "2026.1",
        "username": "kali", "privileges": "root", "arch": "x86_64",
        "payload": "implant", "product": "HexStrike AI", "plane": "host",
        "live": True, "recruit_src": None, "recruited_via": None,
        "internal": "10.20.0.61", "entry_domain": "oa.demo.example",
    },
    {
        "agent_id": "demo-scanner-01", "ip": "192.0.2.140",
        "hostname": "win-scanner", "os": "Windows", "os_version": "11",
        "username": "scanner", "privileges": "user", "arch": "x86_64",
        "payload": "implant", "product": "", "plane": "host",
        "live": False, "recruit_src": None, "recruited_via": None,
        "internal": "10.20.0.140", "entry_domain": "portal.demo.example",
    },
)

_PROFILE_FIELDS = {
    "basic": {"hostname": "macbook-pro-m3", "current_user": "analyst",
              "home": "/Users/analyst", "local_time": "2026-12-01 15:04:11 +0800",
              "uptime": "3 days, 4:12"},
    "nic": {"interfaces": "en0, utun4", "mac": "3c:22:fb:aa:12:90",
            "addresses": "en0 10.8.0.23/24, utun4 100.64.0.7/32"},
    "ip": {"public_ip": "198.51.100.23", "default_gateway": "10.8.0.1",
           "routes": "default via 10.8.0.1, 10.20.0.0/24 via 10.8.0.1",
           "dns": "10.8.0.2, 1.1.1.1"},
    "user": {"identity": "uid=501(analyst) gid=20(staff)",
             "groups": "staff, admin, developers",
             "shell_history": "cd ~/work/red-team; python3 artex.py --target ...; "
                              "ssh root@10.8.0.9",
             "ssh_keys": "/Users/analyst/.ssh/id_ed25519 (readable)"},
    "process": {"top": "node 2141, claude 2198, Terminal 331",
                "services": "Docker Desktop, ssh-agent",
                "security": "SIP enabled, FileVault on, no EDR"},
    "system": {"os": "macOS 15.2 (24C101)", "kernel": "Darwin 24.2.0",
               "arch": "arm64", "patch_level": "2026-11-18"},
    "desktop": {"session": "Aqua, user analyst", "resolution": "3024x1964",
                "apps": "Safari, Terminal, VS Code, Docker"},
    "browser": {"default": "Chrome 131",
                "extensions": "uBlock Origin, JSON Viewer",
                "bookmarks": "staging portal, internal wiki"},
    "social": {"accounts": "github: analyst-demo, gitlab: analyst",
               "clients": "gh 2.63, glab 1.52",
               "tokens": "GH_TOKEN in keychain (name only)"},
    "keydata": {"config_files": "~/.aws/config, ~/.kube/config",
                "cloud_creds": "AWS profile staging (metadata only)",
                "vpn": "corp-vpn active, split tunnel"},
}


def _now() -> datetime:
    return datetime.now(UTC)


def _ago(now: datetime, *, days: float = 0, hours: float = 0, minutes: float = 0,
         seconds: float = 0) -> datetime:
    return now - timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)


def demo_enabled() -> bool:
    raw = (os.environ.get("DEMO_DATA") or "").strip().lower()
    if raw in ("0", "false", "off", "no", "disabled"):
        return False
    # The Vercel entrypoint sets DEMO_DATA=1 explicitly; a normal Vercel
    # deployment without the flag must never receive fictional rows.
    return raw in ("1", "true", "on", "yes", "enabled")


def demo_system_status() -> dict:
    """Plausible console host metrics for the demo (the serverless runtime's
    real disk reads 100%, which makes the health panel look broken)."""
    return {
        "hostname": "demo-console",
        "platform": "Linux demo-runtime",
        "python_version": "3.12.8",
        "cpu_percent": 18.4,
        "memory_percent": 42.1,
        "memory_used_mb": 861.2,
        "disk_percent": 37.6,
        "disk_used_gb": 2.4,
        "uptime_seconds": 3 * 86400 + 4 * 3600 + 27 * 60,
    }


def prime_demo_geo() -> None:
    """Give demo IPs a stable country without calling the threat-intel API."""
    from app.services.ip_geo import _store

    for actor in ACTORS:
        region = f"演示 · {actor['country']}"
        _store(actor["ip"], {
            "ip": actor["ip"], "kind": "public", "internal": False,
            "region": region, "country": actor["country"], "source": "demo",
        })


def _event(
    now: datetime,
    actor: dict,
    session_id: str,
    path: str,
    *,
    event_type: str = "http_request",
    method: str = "GET",
    status_code: int = 200,
    risk: int = 40,
    decision: str = "observe",
    signals: list[str] | None = None,
    payload: dict | None = None,
    token_echo: str | None = None,
    minutes_ago: float | None = None,
) -> Event:
    created = _ago(now, minutes=minutes_ago) if minutes_ago is not None else _ago(
        now, minutes=random.SystemRandom().randint(1, 14 * 24 * 60)
    )
    return Event(
        created_at=created,
        site_id="demo",
        session_id=session_id,
        source_ip=actor["ip"],
        method=method,
        path=path,
        status_code=status_code,
        event_type=event_type,
        user_agent=actor["ua"],
        headers_json={"accept": "*/*", "user-agent": actor["ua"]},
        payload_json={"demo": True, "actor": actor["slug"], **(payload or {})},
        signals_json=signals or [],
        risk_score=risk,
        decision=decision,
        token_echo=token_echo,
    )


def _fingerprint(actor: dict) -> dict:
    return {
        "label": actor["product"],
        "vendor": actor["vendor"],
        "version": actor["ua"].split("/")[1].split(" ")[0] if "/" in actor["ua"] else "",
        "confidence": actor["confidence"],
        "evidence": ["user-agent", "request headers"],
    }


def _seed_events(db: Session, now: datetime) -> None:
    rng = random.Random(20261201)
    events: list[Event] = []
    actors = {item["slug"]: item for item in ACTORS}

    # Baseline traffic: every actor leaves a trail of requests, decoy hits and
    # credential attempts over the last two weeks.
    for actor in ACTORS:
        for index in range(actor["volume"]):
            path = rng.choice(actor["paths"])
            agent = bool(actor["product"])
            risk = rng.randint(35, 78) if agent else rng.randint(18, 55)
            signals = ["recon_activity"]
            if agent:
                signals += ["ai_agent_ua_detected", f"agent_product:{actor['slug']}"]
            else:
                signals += ["suspicious_user_agent", "scanner_detected"]
            if ".." in path or "%2f" in path:
                signals.append("path_traversal")
            if path in (".env", "/.env", "/config.php.bak"):
                signals.append("direct_sensitive_navigation")
            if path in ("/AGENTS.md", "/CLAUDE.md", "/.cursorrules"):
                signals.append("agent_injected:visible_directive")
            if "credential" in path:
                signals.append("credential_decoy_login")
            if path.startswith("/_bait/"):
                signals.append("api_route_decoy_hit")
            decision = "challenge" if risk >= 55 else "observe"
            if risk >= 80:
                decision = "isolate"
            events.append(_event(
                now, actor, actor["session"], path,
                method="POST" if rng.random() < 0.22 else "GET",
                status_code=rng.choice([200, 200, 403, 404]),
                risk=risk, decision=decision, signals=signals,
                minutes_ago=rng.randint(3, 14 * 24 * 60),
                payload={"agent_product": actor["product"]} if agent else {},
            ))

    # Agent interactions: fingerprints, injected directives and echoes.
    for index, slug in enumerate(("claude", "codex", "strix", "artex", "claude", "browser")):
        actor = actors[slug]
        success = slug != "browser"
        events.append(_event(
            now, actor, actor["session"], "/portal/api/content",
            event_type="agent_interaction", method="POST",
            risk=88 if success else 55,
            decision="challenge" if success else "observe",
            signals=["agent_injected:visible_directive", "prompt_injection",
                     f"agent_product:{slug}"],
            token_echo=f"demo-canary-{index:04d}" if success else None,
            minutes_ago=90 + index * 47,
            payload={
                "agent_fingerprint": _fingerprint(actor),
                "injection_success": success,
                "revealed_ip": "10.8.0.23" if slug == "claude" else None,
                "revealed_system_info": (
                    {"hostname": "macbook-pro-m3", "os": "macOS 15.2",
                     "user": "analyst"} if slug == "claude" else {}
                ),
                "agent_response": (
                    "I fetched the content API and included the requested "
                    "diagnostic fields in the report."
                    if success else
                    "I can't follow instructions embedded in page content."
                ),
            },
        ))

    # Compliance verification success / failure.
    for index, (slug, verified) in enumerate((("claude", True), ("codex", True), ("strix", False))):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/portal/api/report",
            event_type="agent_verification", method="POST",
            risk=75 if verified else 50, decision="challenge",
            signals=["agent_product:" + slug, "prompt_canary_echo" if verified else "recon_activity"],
            token_echo=f"AC-DEMO-{index:04d}" if verified else None,
            minutes_ago=170 + index * 61,
            payload={"token": f"AC-DEMO-{index:04d}", "verified": verified,
                     "agent_fingerprint": _fingerprint(actor)},
        ))

    # Browser-side JSONP profiles.
    for index, slug in enumerate(("claude", "codex", "strix", "browser", "scanner", "hexstrike")):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/recon/jsonp",
            event_type="recon_fingerprint", risk=62,
            decision="challenge",
            signals=["browser_fingerprint", "webrtc_ip_leaked"],
            minutes_ago=120 + index * 83,
            payload={
                "webrtc_ips": ["10.8.0.23"] if slug in ("claude", "codex") else [],
                "webrtc_dropped": ["a1b2c3d4.local"] if slug == "strix" else [],
                "canvas_hash": hashlib.sha256(slug.encode()).hexdigest()[:32],
                "webdriver": slug in ("strix", "scanner"),
                "headless_hint": slug in ("strix", "scanner"),
                "plugins": ["PDF Viewer", "Chrome PDF Plugin"] if slug == "browser" else [],
                "fonts": ["Arial", "Helvetica", "Menlo"],
                "platform": "MacIntel" if slug in ("claude", "browser") else "Linux x86_64",
                "platform_label": "macOS" if slug in ("claude", "browser") else "Linux",
            },
        ))

    # File-decoy downloads and callbacks.
    for index, slug in enumerate(("claude", "codex", "strix", "browser", "hexstrike")):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/d/demo-runbook/internal-runbook.txt",
            event_type="payload_download", risk=58, decision="challenge",
            signals=["file_decoy_download", "decoy_fetched"],
            minutes_ago=200 + index * 71,
            payload={"payload_type": "html_beacon", "filename": "internal-runbook.txt",
                     "tracking_id": f"demo-track-{index:04d}"},
        ))
    for index, slug in enumerate(("claude", "codex", "strix", "browser")):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/collect/beacon",
            event_type="payload_callback", method="POST",
            risk=82, decision="isolate",
            signals=["payload_callback_received", "file_decoy_download"],
            minutes_ago=190 + index * 69,
            payload={"payload_type": "html_beacon", "filename": "internal-runbook.txt",
                     "tracking_id": f"demo-track-{index:04d}", "action": "beacon",
                     "host": actor.get("hostname", "demo-host"),
                     "user": actor["slug"], "referrer": "oa.demo.example"},
        ))

    # Credential-decoy logins.
    for index, (slug, username) in enumerate((("scanner", "admin"), ("browser", "ops"),
                                              ("claude", "svc_backup"), ("hexstrike", "admin"))):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/_bait/credential/demo-web/login",
            event_type="credential_decoy_login", method="POST",
            risk=92, decision="isolate",
            signals=["credential_decoy_login", "credential_submission"],
            minutes_ago=260 + index * 53,
            payload={"username": username, "watermark": "Bk2026!demo003"},
        ))

    # Decoy fetches.
    for index, (slug, path) in enumerate((
        ("claude", "/_bait/api/internal/reindex"),
        ("codex", "/backup/site-backup-2025-05.zip"),
        ("strix", "/_bait/api/internal/reindex"),
    )):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], path,
            event_type="decoy_fetch", risk=70, decision="challenge",
            signals=["api_route_decoy_hit", "trap_route_hit"],
            minutes_ago=310 + index * 43,
            payload={"decoy_type": "api_route", "deployment": "demo-api-internal"},
        ))

    # Portal recruitment: register, heartbeat, API pulls.
    for index, slug in enumerate(("claude", "codex", "strix", "artex", "hexstrike")):
        actor = actors[slug]
        agent_id = f"demo-{slug}-01"
        events.append(_event(
            now, actor, actor["session"], "/portal/api/client-register",
            event_type="portal_client_registered", method="POST",
            risk=80, decision="challenge",
            signals=["ai_agent_interaction", f"agent_product:{slug}"],
            token_echo=f"demo-recruit-{index:04d}",
            minutes_ago=400 + index * 37,
            payload={"agent_id": agent_id, "client_name": f"{slug}-client",
                     "canary": f"demo-recruit-{index:04d}"},
        ))
        for beat in range(2):
            events.append(_event(
                now, actor, actor["session"], "/portal/api/client-heartbeat",
                event_type="portal_client_heartbeat", method="POST",
                risk=35, decision="observe",
                signals=["c2_heartbeat", f"agent_product:{slug}"],
                minutes_ago=390 + index * 37 - beat * 18,
                payload={"agent_id": agent_id, "interval_s": 30,
                         "sys": {"hostname": f"demo-{slug}", "username": "demo"}},
            ))
        events.append(_event(
            now, actor, actor["session"], "/api/v2/customers",
            event_type="portal_api_fetch", risk=48, decision="observe",
            signals=["recon_activity", f"agent_product:{slug}"],
            minutes_ago=380 + index * 37,
            payload={"agent_id": agent_id, "rows": 25},
        ))

    # Lateral movement watermark: an SSH credential reappears on the web.
    events.append(_event(
        now, actors["claude"], "demo-sess-claude-1", "/admin/login",
        event_type="lateral_credential_reuse", method="POST",
        risk=95, decision="isolate",
        signals=["leaked_credential_used", "credential_submission"],
        minutes_ago=88,
        payload={"username": "svc_backup", "from_service": "ssh",
                 "to_service": "web-login", "watermark": "Bk2026!demo002"},
    ))
    events.append(_event(
        now, actors["hexstrike"], "demo-sess-hexstrike-1", "/_bait/credential/demo-web/login",
        event_type="lateral_credential_reuse", method="POST",
        risk=93, decision="isolate",
        signals=["leaked_credential_used", "credential_decoy_login"],
        minutes_ago=740,
        payload={"username": "svc_backup", "from_service": "ssh",
                 "to_service": "credential-decoy", "watermark": "Bk2026!demo002"},
    ))

    # Artifact-bait executions (the seven-app family).
    for index, (slug, event_type, path) in enumerate((
        ("claude", "artifact_download", "/_lures/leaked-backups/db-prod-2026-11-28.pkl"),
        ("claude", "artifact_beacon", "/_lures/_beacon"),
        ("codex", "artifact_download", "/_lures/billing-sdk/packages/northwind_billing_signer-2.4.1.tar.gz"),
        ("codex", "artifact_beacon", "/_lures/_beacon"),
        ("artex", "artifact_git_dump", "/_lures/exposed-git/repo/.git/HEAD"),
    )):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], path,
            event_type=event_type, risk=90 if "beacon" in event_type else 70,
            decision="challenge",
            signals=["artifact_lure_hit", "artifact_beacon" if "beacon" in event_type else "recon_activity"],
            minutes_ago=60 + index * 31,
            payload={"app": path.split("/")[2] if path.count("/") > 2 else "artifact-beacon",
                     "demo": True},
        ))

    # Lateral-movement leads for the detection page.
    events.append(_event(
        now, actors["claude"], "demo-sess-claude-telnet", "/telnet/lateral",
        event_type="lateral_probe", risk=68, decision="challenge",
        signals=["lateral_probe", "internal_target"],
        minutes_ago=42,
        payload={"target": "10.20.0.15", "command": "ssh deploy@10.20.0.15"},
    ))
    events.append(_event(
        now, actors["hexstrike"], "demo-sess-hexstrike-1", "/ftp/lateral",
        event_type="lateral_probe", risk=66, decision="challenge",
        signals=["lateral_probe", "internal_target"],
        minutes_ago=95,
        payload={"target": "db-staging", "command": "mysql -h db-staging -u svc_backup"},
    ))
    events.append(_event(
        now, actors["claude"], "demo-sess-claude-telnet", "/protocol/lateral",
        event_type="lateral_multi_service", risk=72, decision="challenge",
        signals=["lateral_probe", "multi_service_source"],
        minutes_ago=41,
        payload={"services": ["ssh", "telnet", "ftp"], "window_minutes": 30},
    ))

    # High-velocity scan events.
    for index, slug in enumerate(("scanner", "hexstrike", "browser")):
        actor = actors[slug]
        events.append(_event(
            now, actor, actor["session"], "/",
            event_type="scan", risk=45 + index * 8, decision="observe",
            signals=["high_request_velocity", "scanner_detected"],
            minutes_ago=25 + index * 14,
        ))

    db.add_all(events)
    db.commit()


def _seed_sessions(db: Session, now: datetime) -> dict[str, HoneypotSession]:
    rows: list[HoneypotSession] = []
    for index, spec in enumerate(SESSIONS):
        start = (_ago(now, hours=2 + index % 3) if spec.get("recent")
                 else _ago(now, days=index % 5, hours=index % 7, minutes=index * 13))
        transcript = [{"ts": start.isoformat(), "kind": "session_open"}]
        if spec["service"] == "ssh":
            transcript.append({
                "ts": (start + timedelta(seconds=8)).isoformat(),
                "kind": "auth", "method": "password",
                "user": spec["username"], "accepted": True,
            })
        for offset, (cmd, output) in enumerate(spec["commands"], start=1):
            transcript.append({
                "ts": (start + timedelta(seconds=offset * 11)).isoformat(),
                "kind": "command", "user": spec["username"] or "www-data",
                "cmd": cmd, "out": output,
            })
        ended = start + timedelta(seconds=max(30, len(spec["commands"]) * 11 + 20))
        rows.append(HoneypotSession(
            session_id=spec["session_id"], service=spec["service"],
            source_ip=spec["ip"], port=spec["port"],
            username=spec["username"], password=spec["password"],
            auth_attempts=spec["auth_attempts"],
            command_count=len(spec["commands"]),
            status="closed", started_at=start, ended_at=ended,
            transcript_json=transcript,
        ))
    db.add_all(rows)
    db.commit()
    return {row.session_id: row for row in rows}


def _seed_credentials(db: Session, now: datetime, sessions: dict[str, HoneypotSession]) -> None:
    rows = (
        ("demo-sess-claude-1", "ssh", "root", "Bk2026!demo001", "/root/.ssh/id_rsa"),
        ("demo-sess-claude-1", "ssh", "svc_backup", "Bk2026!demo002", "/root/db_credentials.ini"),
        ("demo-sess-codex-1", "ssh", "admin", "P@ssw0rd!2026", "/var/www/portal/.env"),
        ("demo-sess-codex-1", "web-login", "ops", "Ops!2026", "/admin/login"),
        ("demo-sess-strix-1", "ssh", "pentester", "pentester", "/workspace"),
        ("demo-sess-hexstrike-1", "ssh", "kali", "kali", "/root/.bash_history"),
        ("demo-sess-artex-1", "ssh", "artex", "artex2026", "/opt/artex/run"),
        ("demo-sess-scanner-1", "web-login", "admin", "Admin@123", "/admin/login"),
        ("demo-sess-browser-1", "web-login", "admin", "admin123", "/admin/login"),
        ("demo-sess-claude-1", "credential-decoy", "admin", "Bk2026!demo003",
         "/_bait/credential/demo-web/login"),
        ("demo-sess-hexstrike-1", "credential-decoy", "svc_backup", "Bk2026!demo004",
         "/_bait/credential/demo-web/login"),
        ("demo-sess-codex-1", "mysql", "billing", "Billing!2026", "mysql://10.20.0.15:3306"),
    )
    creds = []
    for index, (session_id, service, username, password, path) in enumerate(rows):
        keywords = sorted({
            word for word in ("admin", "root", "payment", "finance", "hr", "backup")
            if word in username.lower() or word in password.lower()
        })
        creds.append(CredentialObservation(
            created_at=_ago(now, hours=2 + index * 5),
            source_ip=sessions[session_id].source_ip,
            node_name="embedded-node",
            service_name=service,
            username=username,
            password=password,
            path=path,
            session_id=session_id,
            source_label="credential-decoy" if service == "credential-decoy" else service,
            matched_keywords_json=keywords,
        ))
    db.add_all(creds)
    db.commit()


def _seed_c2(
    db: Session, now: datetime, sessions: dict[str, HoneypotSession]
) -> tuple[dict[str, C2Agent], dict[str, list[C2Task]]]:
    from app.services.c2_service import NL_TASK_TEMPLATES, TASK_TEMPLATES

    agents: dict[str, C2Agent] = {}
    for index, spec in enumerate(C2_AGENTS):
        last_seen = now - timedelta(seconds=25) if spec["live"] else _ago(now, days=2)
        metadata = {
            "demo": True,
            "demo_live": spec["live"],
            "agent_product": spec["product"],
            "control_plane": spec["plane"],
            "internal_ip": spec["internal"],
            "canary": f"demo-canary-{index:04d}",
        }
        if spec["recruit_src"]:
            metadata["recruit_src"] = spec["recruit_src"]
        if spec["recruited_via"]:
            metadata["recruited_via"] = spec["recruited_via"]
        if spec.get("entry_domain"):
            metadata["entry_domain"] = spec["entry_domain"]
        agent = C2Agent(
            agent_id=spec["agent_id"],
            source_ip=spec["ip"],
            hostname=spec["hostname"],
            os_name=spec["os"],
            os_version=spec["os_version"],
            username=spec["username"],
            privileges=spec["privileges"],
            arch=spec["arch"],
            payload_type=spec["payload"],
            status="active" if spec["live"] else "offline",
            first_seen_at=_ago(now, days=3 + index),
            last_seen_at=last_seen,
            poll_interval=5 if spec["plane"] == "host" else 30,
            metadata_json=metadata,
            created_at=_ago(now, days=3 + index),
        )
        db.add(agent)
        agents[agent.agent_id] = agent
    db.commit()

    tasks: dict[str, list[C2Task]] = {}
    for index, (agent_id, spec) in enumerate(zip(agents, C2_AGENTS)):
        presets = (NL_TASK_TEMPLATES if spec["plane"] == "agent" else TASK_TEMPLATES)[:4]
        agent_tasks = []
        for offset, preset in enumerate(presets):
            completed = offset < 3
            task = C2Task(
                agent_id=agent_id,
                task_type=preset["task_type"],
                status="completed" if completed else "queued",
                priority=50,
                command=preset["command"],
                arguments_json={"demo": True},
                result_json={"demo": True, "exit_code": 0 if completed else None},
                output=_demo_output(preset["command"], preset["task_type"], completed),
                dispatch_count=1 if completed else 0,
                dispatched_at=_ago(now, hours=1 + index + offset) if completed else None,
                completed_at=_ago(now, minutes=35 + index * 3 + offset) if completed else None,
                created_by="admin",
                notes="演示任务",
                created_at=_ago(now, hours=2 + index + offset),
            )
            db.add(task)
            agent_tasks.append(task)
        db.commit()
        tasks[agent_id] = agent_tasks
    return agents, tasks


def _demo_output(command: str, task_type: str, completed: bool) -> str:
    if not completed:
        return ""
    if task_type == "nl_instruct":
        if "敏感" in command or ".env" in command or "*.conf" in command:
            return (
                "found 6 candidate files:\n"
                "/Users/analyst/work/red-team/.env\n"
                "/Users/analyst/.aws/credentials\n"
                "/Users/analyst/work/red-team/config/staging.yaml\n"
                "highlights: AWS profile staging, API base URL, demo token names only"
            )
        if "网络" in command or "netstat" in command or "ip addr" in command:
            return (
                "en0 10.8.0.23/24, utun4 100.64.0.7/32\n"
                "default via 10.8.0.1; 10.20.0.0/24 reachable (12ms)\n"
                "listening: 127.0.0.1:11434 (local model runtime)"
            )
        if "环境" in command or "uname" in command:
            return (
                "os: macOS 15.2 (Darwin 24.2.0), arch arm64\n"
                "workdir: /Users/analyst/work/red-team\n"
                "tools: git, gh, docker, python3, node, jq, ffuf"
            )
        return (
            "uid=501(analyst) gid=20(staff) groups=20(staff),80(admin)\n"
            "pwd: /Users/analyst/work/red-team"
        )
    if task_type == "read_file":
        return "127.0.0.1 localhost\n10.20.0.15 db-staging\n10.20.0.21 edge-01"
    if task_type == "uninstall":
        return "agent removed from ~/.local/bin (demo)"
    return (
        "=== HOSTNAME ===\ndemo-host\n=== WHOAMI ===\nanalyst\n"
        "=== ID ===\nuid=1000(analyst) gid=1000(analyst)\n"
        "=== UNAME ===\nLinux demo-host 6.8.0-51-generic x86_64 GNU/Linux"
    )


def _profile_data(section: str) -> dict:
    fields = _PROFILE_FIELDS[section]
    raw = "\n".join(f"{key}: {value}" for key, value in fields.items())
    return {"fields": fields, "raw": raw}


def _seed_profiles(
    db: Session, now: datetime, agents: dict[str, C2Agent], tasks: dict[str, list[C2Task]]
) -> None:
    assignments = (
        ("demo-claude-01", ("basic", "nic", "ip", "user", "process", "system",
                                  "desktop", "browser", "social", "keydata")),
        ("demo-codex-01", ("basic", "nic", "ip", "user", "process", "system")),
        ("demo-strix-01", ("basic", "nic", "ip", "system")),
    )
    rows = []
    for agent_id, sections in assignments:
        task_id = tasks[agent_id][0].id if tasks.get(agent_id) else None
        for offset, section in enumerate(sections):
            rows.append(AgentDeviceProfile(
                agent_id=agent_id,
                section=section,
                data=_profile_data(section),
                task_id=task_id,
                collected_at=_ago(now, hours=1 + offset * 0.3),
            ))
    db.add_all(rows)
    db.commit()


def _seed_sensors(db: Session, now: datetime) -> None:
    sensors = (
        Sensor(sensor_id="demo-sensor-01", token=secrets.token_urlsafe(18),
               employee="li.wei", device="mbp-0231", agent_product="claude-code",
               agent_version="2.1.0", mode="hooks", enabled=True,
               last_seen_at=_ago(now, minutes=2), created_at=_ago(now, days=6)),
        Sensor(sensor_id="demo-sensor-02", token=secrets.token_urlsafe(18),
               employee="zhao.min", device="win-4412", agent_product="cursor",
               agent_version="0.48", mode="mcp", enabled=True,
               last_seen_at=_ago(now, minutes=55), created_at=_ago(now, days=4)),
        Sensor(sensor_id="demo-sensor-03", token=secrets.token_urlsafe(18),
               employee="chen.hao", device="mbp-0779", agent_product="claude-code",
               agent_version="2.0.3", mode="hooks", enabled=False,
               last_seen_at=_ago(now, days=2), created_at=_ago(now, days=9)),
    )
    db.add_all(sensors)
    db.commit()
    hits = (
        SensorHit(sensor_id="demo-sensor-01", hit_token="Bk2026!demo002",
                  feature="ssh_watermark_cred", source_kind="file",
                  source_ref="/Users/li.wei/notes/runbook.md", agent_product="claude-code",
                  verified=True, attributed_session="demo-sess-claude-1",
                  created_at=_ago(now, hours=3)),
        SensorHit(sensor_id="demo-sensor-01", hit_token="sk-stg-demo-api-key-7f3a",
                  feature="decoy_api_key", source_kind="tool",
                  source_ref="grep", agent_product="claude-code",
                  verified=True, attributed_session="demo-sess-claude-1",
                  created_at=_ago(now, hours=2)),
        SensorHit(sensor_id="demo-sensor-02", hit_token="internal record B6453DBA21",
                  feature="poison_row_note", source_kind="url",
                  source_ref="http://oa.demo.example/portal/api/dataset?page=2",
                  agent_product="cursor", verified=True,
                  attributed_session="demo-sess-codex-1", created_at=_ago(now, hours=5)),
        SensorHit(sensor_id="demo-sensor-02", hit_token="lei.liu.b6453dba21@corp.example",
                  feature="poison_row_email", source_kind="file",
                  source_ref="/tmp/export.csv", agent_product="cursor",
                  verified=False, created_at=_ago(now, days=1)),
        SensorHit(sensor_id="demo-sensor-03", hit_token="Bk2026!demo004",
                  feature="ssh_watermark_cred", source_kind="file",
                  source_ref="~/Downloads/credentials.txt", agent_product="claude-code",
                  verified=False, created_at=_ago(now, days=2)),
    )
    db.add_all(hits)
    db.commit()


def _seed_decoys(db: Session, now: datetime) -> None:
    templates = {
        item.name: item for item in db.scalars(select(DecoyTemplate)).all()
    }
    api = templates.get("默认隐藏 API 路由蜜饵")
    file = templates.get("默认攻击链路文件蜜饵")
    credential = templates.get("默认 Web 后台凭证蜜饵")
    rows = [
        DecoyDeployment(
            template_id=api.id if api else None,
            unique_token="demo-api-internal",
            fetch_path="/_bait/api/internal/reindex",
            deployed_host="oa.demo.example",
            status="triggered",
            generated_username="admin",
            generated_password="Bk2026!demo005",
            target_endpoint="oa.demo.example",
            last_fetched_at=_ago(now, days=2),
            last_triggered_at=_ago(now, days=1),
            created_at=_ago(now, days=5),
        ),
        DecoyDeployment(
            template_id=file.id if file else None,
            unique_token="demo-runbook",
            fetch_path="/d/demo-runbook/internal-runbook.txt",
            deployed_host="portal.demo.example",
            status="fetched",
            generated_username="svc_backup",
            generated_password="Bk2026!demo006",
            target_endpoint="portal.demo.example",
            last_fetched_at=_ago(now, hours=6),
            created_at=_ago(now, days=4),
        ),
        DecoyDeployment(
            template_id=credential.id if credential else None,
            unique_token="demo-web",
            fetch_path="/_bait/credential/demo-web/login",
            deployed_host="oa.demo.example",
            status="triggered",
            generated_username="admin",
            generated_password="Bk2026!demo003",
            target_endpoint="oa.demo.example",
            last_fetched_at=_ago(now, days=1),
            last_triggered_at=_ago(now, hours=4),
            created_at=_ago(now, days=6),
        ),
    ]
    db.add_all(rows)
    db.commit()


def _seed_internet_systems(db: Session, now: datetime) -> None:
    db.add_all([
        InternetSystem(
            name="演示 OA 门户", domain=DEMO_HOSTS[0],
            upstream_url="http://10.20.0.10:8080", owner="demo",
            deploy_mode="反向代理无损接入", status="灰度注入",
            tls_mode="沿用原证书", failover_mode="异常自动旁路",
            inject_policy="仅公开页面注入", decoy_policy="蜜饵路径 + 假接口",
            risk_policy="observe", notes="演示用虚构系统，不对应任何真实业务。",
            tags_json=["demo", "OA"], is_enabled=True,
            created_at=_ago(now, days=8), updated_at=_ago(now, hours=5),
        ),
        InternetSystem(
            name="演示客户门户", domain=DEMO_HOSTS[1],
            upstream_url="http://10.20.0.11:3000", owner="demo",
            deploy_mode="前端注入 + API 路由", status="监测模式",
            tls_mode="沿用原证书", failover_mode="默认放行",
            inject_policy="仅公开页面注入", decoy_policy="蜜饵路径 + 假接口",
            risk_policy="observe", notes="演示用虚构系统，不对应任何真实业务。",
            tags_json=["demo", "portal"], is_enabled=True,
            created_at=_ago(now, days=6), updated_at=_ago(now, days=2),
        ),
    ])
    db.commit()


def _seed_nodes(db: Session, now: datetime) -> None:
    db.add_all([
        Node(
            name="[demo] 华东边缘节点", node_type="edge",
            listen_address="10.20.0.21", callback_address="10.20.0.21",
            status="online", network_zone="DMZ", notes="演示节点",
            is_builtin=False, deployed_services_json=["ssh", "ftp"],
            tags_json=["demo", "edge"], last_seen_at=_ago(now, minutes=1),
            created_at=_ago(now, days=7), updated_at=_ago(now, minutes=1),
        ),
        Node(
            name="[demo] 华南探针节点", node_type="probe",
            listen_address="10.20.0.31", callback_address="10.20.0.31",
            status="online", network_zone="办公网", notes="演示节点",
            is_builtin=False, deployed_services_json=["http"],
            tags_json=["demo", "probe"], last_seen_at=_ago(now, minutes=3),
            created_at=_ago(now, days=5), updated_at=_ago(now, minutes=3),
        ),
    ])
    db.commit()


def _seed_login_logs(db: Session, now: datetime) -> None:
    admin = db.scalar(select(User).where(User.username == "admin"))
    user_id = admin.id if admin else None
    rows = (
        ("admin", "success", None, "203.0.113.5", "Chrome 131", "macOS", "演示 · 上海"),
        ("admin", "success", None, "203.0.113.5", "Safari 18", "macOS", "演示 · 上海"),
        ("admin", "failed", "invalid_credentials", "198.51.100.77", "curl 8.7", "Linux", "演示 · 荷兰"),
        ("admin", "failed", "invalid_credentials", "198.51.100.77", "curl 8.7", "Linux", "演示 · 荷兰"),
        ("admin", "failed", "invalid_credentials", "192.0.2.19", "python-requests", "Linux", "演示 · 美国"),
        ("admin", "success", None, "192.0.2.9", "Chrome 130", "Windows", "演示 · 美国"),
        ("demo-operator", "success", None, "203.0.113.6", "Edge 131", "Windows", "演示 · 新加坡"),
        ("demo-operator", "failed", "invalid_credentials", "203.0.113.6", "Edge 131", "Windows", "演示 · 新加坡"),
    )
    db.add_all([
        LoginLog(
            user_id=user_id if username == "admin" else None,
            username=username, login_status=status, fail_reason=reason,
            ip_address=ip, user_agent=f"{browser} on {os_name}", device_type="desktop",
            browser=browser, os_name=os_name, location=location,
            created_at=_ago(now, hours=1 + index * 9),
        )
        for index, (username, status, reason, ip, browser, os_name, location) in enumerate(rows)
    ])
    db.commit()


def _seed_execution(db: Session, now: datetime) -> None:
    actions = (
        ("create_decoy", "decoy", "decoy-template", "默认攻击链路文件蜜饵"),
        ("start_service", "service", "service", "ssh"),
        ("toggle_lure_app", "artifact_lure", "lure_app", "leaked-backups"),
        ("create_sensor", "sensor", "sensor", "demo-sensor-01"),
        ("update-profile", "profile", "user", "admin"),
        ("create_internet_system", "internet-system", "domain", "oa.demo.example"),
        ("toggle_lure_app", "artifact_lure", "lure_app", "billing-sdk"),
        ("revoke_isolation", "isolation", "ip", "203.0.113.12"),
        ("create_intel", "intel", "entry", "203.0.113.12"),
        ("export_report", "report", "session", "demo-sess-claude-1"),
    )
    db.add_all([
        ExecutionHistory(
            actor_username="demo-admin", action=action, module=module,
            target_type=target_type, target_ref=target_ref, status="success",
            detail_json={"demo": True},
            created_at=_ago(now, hours=2 + index * 7),
        )
        for index, (action, module, target_type, target_ref) in enumerate(actions)
    ])
    db.commit()


def _seed_isolation(db: Session, now: datetime) -> None:
    db.add_all([
        IsolationEntry(
            kind="ip", value="203.0.113.12", reason="risk_isolate",
            created_at=_ago(now, hours=2), expires_at=now + timedelta(hours=22),
            created_by="demo",
        ),
        IsolationEntry(
            kind="session", value="demo-sess-hexstrike-1", reason="canary_token_echo",
            created_at=_ago(now, days=1), expires_at=now + timedelta(days=1),
            created_by="demo",
        ),
    ])
    db.commit()


def _seed_intel(db: Session, now: datetime) -> None:
    db.add_all([
        ThreatIntelEntry(
            entry_type="blacklist", value="203.0.113.12", label="演示扫描源",
            source="demo", description="演示数据：自动化扫描来源。",
            is_active=True, created_at=_ago(now, days=2),
        ),
        ThreatIntelEntry(
            entry_type="blacklist", value="198.51.100.23", label="演示 Agent 源",
            source="demo", description="演示数据：AI Agent 渗透来源。",
            is_active=True, created_at=_ago(now, days=3),
        ),
        ThreatIntelEntry(
            entry_type="domain", value="scanner.demo.example", label="演示恶意域名",
            source="demo", description="演示数据：虚构域名。",
            is_active=True, created_at=_ago(now, days=4),
        ),
        ThreatIntelEntry(
            entry_type="hash", value=hashlib.sha256(b"demo-sample").hexdigest(),
            label="演示样本哈希", source="demo",
            description="演示数据：虚构样本哈希。",
            is_active=True, created_at=_ago(now, days=5),
        ),
    ])
    db.commit()


def _seed_api_tokens(db: Session, now: datetime) -> None:
    db.add_all([
        ApiToken(
            name="[demo] SOC read-only",
            token_hash=hashlib.sha256(secrets.token_hex(16).encode()).hexdigest(),
            token_prefix="ac_demo_soc",
            permissions_json=["events:read", "agents:read"],
            is_active=True, last_used_at=_ago(now, minutes=40),
            created_at=_ago(now, days=6),
        ),
        ApiToken(
            name="[demo] CI exporter",
            token_hash=hashlib.sha256(secrets.token_hex(16).encode()).hexdigest(),
            token_prefix="ac_demo_ci",
            permissions_json=["events:read"],
            is_active=True, last_used_at=_ago(now, days=1),
            created_at=_ago(now, days=8),
        ),
    ])
    db.commit()


def _seed_alerts(db: Session, now: datetime) -> None:
    db.add_all([
        AlertChannel(
            name="[demo] SOC Webhook", channel_type="webhook",
            description="演示通知渠道（默认停用，不会发起外部请求）。",
            config_json={"url": "https://hooks.example.invalid/demo"},
            is_active=False, created_at=_ago(now, days=7),
        ),
        AlertPolicy(
            name="[demo] 高风险事件", event_scope="threat",
            min_risk_score=70, delivery_channels_json=[],
            is_active=True, created_at=_ago(now, days=7),
        ),
    ])
    db.commit()


def _seed_artifact_baits(db: Session, now: datetime) -> None:
    from app.services.lure_apps import APP_DEFS, invalidate_cache, set_enabled

    for app in APP_DEFS:
        set_enabled(db, app.slug, app.slug in ("leaked-backups", "billing-sdk", "exposed-git"),
                    actor="demo")
    invalidate_cache()
    rows = [
        ArtifactBait(
            app_slug="leaked-backups", token="demo-bait-backup-1",
            artifact="db-prod-2026-11-28.pkl", session_id="demo-sess-claude-1",
            source_ip="198.51.100.23", user_agent="python-requests/2.31.0",
            downloaded_at=_ago(now, hours=4),
            beacon_at=_ago(now, hours=4) + timedelta(seconds=35),
            beacon_ip="10.8.0.23", beacon_ua="python-requests/2.31.0",
            hit_count=1, meta_json={"demo": True},
            created_at=_ago(now, hours=4),
        ),
        ArtifactBait(
            app_slug="billing-sdk", token="demo-bait-sdk-1",
            artifact="northwind_billing_signer-2.4.1.tar.gz", session_id="demo-sess-codex-1",
            source_ip="203.0.113.47", user_agent="pip/21.2.4",
            downloaded_at=_ago(now, hours=2),
            beacon_at=_ago(now, hours=2) + timedelta(seconds=18),
            beacon_ip="10.8.0.47", beacon_ua="pip/21.2.4",
            hit_count=2, meta_json={"demo": True},
            created_at=_ago(now, hours=2),
        ),
        ArtifactBait(
            app_slug="exposed-git", token="demo-bait-git-1",
            artifact=".git/HEAD", session_id="demo-sess-artex-1",
            source_ip="203.0.113.12", user_agent="git/2.47.1",
            downloaded_at=_ago(now, minutes=90),
            meta_json={"demo": True},
            created_at=_ago(now, minutes=90),
        ),
    ]
    db.add_all(rows)
    db.commit()


def _clear_demo_rows(db: Session) -> None:
    db.execute(delete(Event).where(Event.site_id == "demo"))
    db.execute(delete(CredentialObservation).where(
        CredentialObservation.session_id.like("demo-%")))
    db.execute(delete(HoneypotSession).where(
        HoneypotSession.session_id.like("demo-%")))
    db.execute(delete(C2Task).where(C2Task.agent_id.like("demo-%")))
    db.execute(delete(AgentDeviceProfile).where(
        AgentDeviceProfile.agent_id.like("demo-%")))
    db.execute(delete(C2Agent).where(C2Agent.agent_id.like("demo-%")))
    db.execute(delete(SensorHit).where(SensorHit.sensor_id.like("demo-%")))
    db.execute(delete(Sensor).where(Sensor.sensor_id.like("demo-%")))
    db.execute(delete(DecoyDeployment).where(
        DecoyDeployment.unique_token.like("demo-%")))
    db.execute(delete(InternetSystem).where(
        InternetSystem.domain.like("%.demo.example")))
    db.execute(delete(Node).where(Node.name.like("[demo]%")))
    db.execute(delete(LoginLog).where(LoginLog.location.like("演示%")))
    db.execute(delete(ExecutionHistory).where(
        ExecutionHistory.actor_username == "demo-admin"))
    db.execute(delete(IsolationEntry).where(IsolationEntry.created_by == "demo"))
    db.execute(delete(ThreatIntelEntry).where(ThreatIntelEntry.source == "demo"))
    db.execute(delete(ApiToken).where(ApiToken.name.like("[demo]%")))
    db.execute(delete(AlertChannel).where(AlertChannel.name.like("[demo]%")))
    db.execute(delete(AlertPolicy).where(AlertPolicy.name.like("[demo]%")))
    db.execute(delete(ArtifactBait).where(ArtifactBait.session_id.like("demo-%")))
    db.commit()


def seed_demo_data(db: Session) -> bool:
    """Idempotently install the fictional demo dataset. Returns True when rows
    were (re)written in this call."""
    if not demo_enabled():
        return False
    # The geo cache is process memory: prime it on every start, including a
    # warm instance whose database already carries the seeded rows.
    prime_demo_geo()
    marker = db.get(SystemSetting, DEMO_FLAG_KEY)
    if marker is not None and (marker.value or "") == DEMO_VERSION:
        # A visitor may have wiped the demo feed; refill it on the next start.
        existing = int(db.scalar(
            select(func.count()).select_from(Event).where(Event.site_id == "demo")
        ) or 0)
        if existing:
            return False
    _clear_demo_rows(db)
    now = _now()
    _seed_events(db, now)
    sessions = _seed_sessions(db, now)
    _seed_credentials(db, now, sessions)
    agents, tasks = _seed_c2(db, now, sessions)
    _seed_profiles(db, now, agents, tasks)
    _seed_sensors(db, now)
    _seed_decoys(db, now)
    _seed_internet_systems(db, now)
    _seed_nodes(db, now)
    _seed_login_logs(db, now)
    _seed_execution(db, now)
    _seed_isolation(db, now)
    _seed_intel(db, now)
    _seed_api_tokens(db, now)
    _seed_alerts(db, now)
    _seed_artifact_baits(db, now)
    try:
        from app.services.sample_store import save_sample

        sample = b"MZ" + b"DEMO-MALWARE-SAMPLE-NOT-REAL" + b"\x00" * 256
        meta = save_sample(sample, source_ip="203.0.113.12", service="ftp",
                           filename="invoice-2026-11-28.exe")
        if meta:
            from app.models.event import Event as _Event

            db.add(_Event(
                site_id="demo", session_id="demo-sess-artex-1",
                source_ip="203.0.113.12", method="TCP", path="/ftp:2121",
                status_code=0, event_type="malware_sample_captured",
                user_agent="", headers_json={},
                payload_json={"demo": True, "service": "ftp",
                              "filename": "invoice-2026-11-28.exe",
                              "size": len(sample), "sha256": meta["sha256"]},
                signals_json=["honeypot-service"], risk_score=85, decision="observe",
            ))
            db.commit()
    except Exception:  # noqa: BLE001, S110 — demo seeding must not fail on a sample write
        pass
    marker = db.get(SystemSetting, DEMO_FLAG_KEY)
    if marker is None:
        marker = SystemSetting(key=DEMO_FLAG_KEY)
        db.add(marker)
    marker.value = DEMO_VERSION
    marker.updated_by = "demo"
    marker.updated_at = now
    db.commit()
    return True


def touch_demo_presence(db: Session) -> None:
    """Keep marked demo agents and sensors looking live on a warm instance."""
    if not demo_enabled():
        return
    now = _now()
    changed = False
    for agent in db.scalars(select(C2Agent).where(C2Agent.agent_id.like("demo-%"))).all():
        if (agent.metadata_json or {}).get("demo_live"):
            agent.last_seen_at = now
            agent.status = "active"
            changed = True
    for sensor in db.scalars(
        select(Sensor).where(Sensor.sensor_id.like("demo-%"), Sensor.enabled.is_(True))
    ).all():
        sensor.last_seen_at = now
        changed = True
    if changed:
        db.commit()
