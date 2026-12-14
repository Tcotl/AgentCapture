"""Integration artifacts — turn an internet-system ledger row into ready to
paste deployment pieces (E: 台账登记补齐).

The ledger registers intent (domain, upstream, mode, policies); this module
renders the concrete config snippets an operator has to apply elsewhere:
Nginx deception-path mount, DNS records, protocol-honeypot DNAT forwarding
and the Guard-mode enforcement checklist. Everything is plain text on
purpose — the operator copies it onto the boxes they already own.
"""
from __future__ import annotations

from typing import Any

# Deception prefixes proxied to AC (mirrors docs/integration.md §5.1.4).
# Includes the AI-agent surfaces (instruction files are exact paths below,
# MCP / MCP Inspector / fake intranet are prefixes) so a path-level mount
# does not silently leave half the bait plane behind on the business domain.
NGINX_LOCATION_RE = (
    "^/(portal|recon|collect|archive|d|_bait|_clone|_agent|internal|payload|"
    "backup|mcp|mcp-inspector|intranet|api/v2)(/|$)"
)

# Exact paths that cannot be covered by NGINX_LOCATION_RE.
NGINX_EXACT_PATHS = (
    ("/AGENTS.md", "Agent 指令文件蜜饵"),
    ("/CLAUDE.md", "Agent 指令文件蜜饵"),
    ("/.cursorrules", "Agent 指令文件蜜饵"),
    ("/static/beacon.js", "beacon 采集脚本"),
    ("/static/recon.js", "JSONP 画像脚本"),
    ("/docs/runbook-internal.md", "假运维手册"),
)

# Cloud metadata probes use two fixed API roots (SSRF bait).
NGINX_METADATA_RES = (
    "^/latest/meta-data(/|$)",
    "^/computeMetadata/v1(/|$)",
)


def nginx_deception_mount(base: str) -> str:
    """Render the complete path-level decoy mount for one server block.

    Every registered bait surface must be reachable through the business
    domain; otherwise scanners can see the real app but the AI-agent surfaces
    only exist on the platform port, which is exactly the coverage gap this
    block is meant to close.
    """
    headers = (
        "    proxy_set_header Host $host;\n"
        "    proxy_set_header X-Real-IP $remote_addr;\n"
        "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "    proxy_set_header X-Forwarded-Proto $scheme;\n"
        "    proxy_http_version 1.1;\n"
    )
    blocks = [
        "location ~ " + NGINX_LOCATION_RE + " {\n"
        f"    proxy_pass {base};\n"
        f"{headers}"
        "}"
    ]
    for path, label in NGINX_EXACT_PATHS:
        blocks.append(
            f"# {label}\n"
            f"location = {path} {{\n"
            f"    proxy_pass {base}{path};\n"
            f"{headers}"
            "}"
        )
    for regex in NGINX_METADATA_RES:
        blocks.append(
            f"# 云元数据 SSRF 蜜饵\n"
            f"location ~ {regex} {{\n"
            f"    proxy_pass {base};\n"
            f"{headers}"
            "}"
        )
    return "\n".join(blocks)

# Protocol honeypot exposure: standard intranet port -> AC honeypot port.
PROTOCOL_DEFAULTS: list[dict[str, Any]] = [
    {"key": "ssh", "label": "SSH", "node_port": 22, "ac_port": 2222},
    {"key": "mysql", "label": "MySQL", "node_port": 3306, "ac_port": 33060},
    {"key": "redis", "label": "Redis", "node_port": 6379, "ac_port": 63790},
    {"key": "ftp", "label": "FTP", "node_port": 21, "ac_port": 2121},
    {"key": "elasticsearch", "label": "ElasticSearch", "node_port": 9200, "ac_port": 19200},
]


def build_artifacts(
    *,
    domain: str,
    upstream_url: str,
    deploy_mode: str = "反向代理无损接入",
    tls_mode: str = "沿用原证书",
    failover_mode: str = "异常自动旁路",
    ac_host: str = "",
    ac_port: int = 4877,
) -> dict[str, str]:
    """Render the four copy-ready artifact blocks for one ledger row."""
    ac = (ac_host or "<AC_IP>").strip()
    base = f"http://{ac}:{ac_port}" if ac_port != 80 else f"http://{ac}"
    domain = (domain or "app.intra.example.com").strip()

    nginx = f"""# --- 边缘接入层（{domain}）--------------------------------
# 放入业务 Nginx / 内网入口反代的现有 server {{ }} 内；证书与真实路径不动。
# 覆盖全部诱饵面：Portal / MCP / Inspector / Agent 指令文件 / 元数据 /
# 内网 Wiki / 蜜饵文件 / 回调脚本；ThinkPHP 门面仍由平台端口独立提供。
{nginx_deception_mount(base)}

# MCP 面自定义入口路径（面配置里的 mount_path）不在默认清单内，需按实际
# 路径追加 location，否则该面只在平台端口可达。
#
# （可选）方式三：真实页面注入采集脚本 —— sub_filter 与 gzip 互斥
# proxy_set_header Accept-Encoding "";
# sub_filter_once off;
# sub_filter '</body>' '<script defer src="{base}/static/beacon.js" data-collect-url="/collect/beacon"></script></body>';

# Guard 串联（可选）：把真实业务整体交给 AC 执法（GUARD_MODE_ENABLED=true 时）
# location / {{
#     proxy_pass {base};
#     proxy_set_header Host $host;
#     proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
# }}
# AC 侧台账 upstream = {upstream_url}｜TLS：{tls_mode}｜回退 = 删除本段后 reload"""

    dns = f"""# 内网 DNS（或测试用 hosts）—— 把业务域名指向 AC
{domain}.  IN  A  <AC_IP>
# hosts 行等价写法：
# <AC_IP>    {domain}
#
# Guard 串联生效条件：客户端解析到的 {domain} 必须是 AC（或其前置层）。
# 回退 = 恢复原解析记录，业务立即脱离欺骗层。"""

    dnat_rules = " \\\n".join(
        f"  iptables -t nat -A PREROUTING -p tcp --dport {item['node_port']:5d} -j DNAT --to-destination <AC_IP>:{item['ac_port']}"
        for item in PROTOCOL_DEFAULTS
    )
    dnat = f"""# 协议端口旁挂 —— 在网段内网关/跳板机（root）执行，把标准端口扫描导流到 AC
sysctl -w net.ipv4.ip_forward=1
{dnat_rules}
# 低端口绑定为 AC 容器侧能力：docker compose 服务级 cap_add: [NET_BIND_SERVICE]
# 回退 = 将 -A 换成 -D 逐条删除，或 iptables -t nat -F PREROUTING（谨慎：清空整表）"""

    guard = f"""# Guard 执法串联检查单（{domain}）
# 1) AC .env.docker 追加并重启：
GUARD_MODE_ENABLED=true
FORWARDED_ALLOW_IPS=<前置 Nginx 的 IP/CIDR>   # 透传真实 IP 与 HTTPS scheme
# 2) 内网 DNS 把 {domain} 指向 AC（见 DNS 产物）
# 3) 台账 upstream 必须是真实业务的内部地址（不要填业务域名本身，避免环路）：
#    {upstream_url}
# 4) failover：{failover_mode} —— 前置 Nginx 必须对 502 配置 error_page 直回真实后端，
#    否则 AC 故障会中断业务；Guard 正常返回的 403/503 是反制页，不要回退掩盖
# 5) 验证：
#   curl -s -o /dev/null -w '%{{http_code}}\\n' http://{ac}:{ac_port}/ -H 'Host: {domain}'
#   状态码由 Guard 决策决定（403 阻断 / 503 隔离 / 200 放行）；决策详情只看控制台事件流
# 6) 回退：关 GUARD_MODE_ENABLED 重启，或把 DNS 切回原业务入口"""

    return {
        "nginx": nginx,
        "dns": dns,
        "dnat": dnat,
        "guard": guard,
        "ac_base": base,
    }
