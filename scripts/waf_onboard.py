#!/usr/bin/env python3
"""One-stop onboarding wizard for AgentCapture WAF integrations.

Examples:
  python3 scripts/waf_onboard.py --adapter samwaf --ac-url http://127.0.0.1:4877 \
      --base-url http://127.0.0.1:26666 --site oa.example.com --api-token "$SAMWAF_KEY" \
      --honeypot-upstream http://127.0.0.1:48778

  python3 scripts/waf_onboard.py --adapter safeline --base-url https://127.0.0.1:9443 \
      --site 2 --api-token "$SAFELINE_TOKEN" --honeypot-upstream http://127.0.0.1:80

  python3 scripts/waf_onboard.py --adapter modsecurity --domain oa.example.com \
      --business-upstream http://10.0.0.30:80 --waf-upstream https://10.0.0.10:443 \
      --honeypot-upstream http://10.0.0.20:48777

  python3 scripts/waf_onboard.py --adapter sangfor_ad --base-url https://10.0.0.10 \
      --username admin --password "$AD_PASSWORD" --honeypot-upstream http://10.0.0.20:48778

  python3 scripts/waf_onboard.py --adapter sangfor_af --base-url https://10.0.0.11 \
      --username admin --password "$AF_PASSWORD" --site public

Without flags, the script prompts interactively. It logs in to the AgentCapture
console, saves the native adapter settings (for SafeLine/SamWaf/BT-WAF/uuWAF/
Sangfor AD/Sangfor AF), runs test + sync, and writes generated config artifacts
to --output-dir.
"""
from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

NATIVE = {
    "safeline": {
        "name": "雷池 SafeLine（原生 OpenAPI）",
        "base_placeholder": "https://127.0.0.1:9443",
        "site_label": "SafeLine 站点 ID",
        "site_default": "1",
        "token_label": "SafeLine OpenAPI Token",
    },
    "samwaf": {
        "name": "SamWaf（原生 OpenAPI）",
        "base_placeholder": "http://127.0.0.1:26666",
        "site_label": "站点 Host Code 或域名",
        "site_default": "oa.example.com",
        "token_label": "SamWaf OpenAPI Key",
    },
    "btwaf": {
        "name": "堡塔云 WAF（原生签名 API）",
        "base_placeholder": "https://127.0.0.1:8379",
        "site_label": "站点域名（server_name）",
        "site_default": "oa.example.com",
        "token_label": "BT-WAF API 密钥（API SK）",
    },
    "uuwaf": {
        "name": "南墙 uuWAF（原生 REST API）",
        "base_placeholder": "https://127.0.0.1:4443",
        "site_label": "站点域名（可选）",
        "site_default": "oa.example.com",
        "token_label": "uuWAF Api-Token",
    },
    "sangfor_ad": {
        "name": "深信服 AD 应用交付（负载均衡）",
        "base_placeholder": "https://127.0.0.1",
        "site_label": "入接口链路（可选，逗号分隔；默认 ALL）",
        "site_default": "",
        "token_label": "API Token（可选）",
        "needs_password": True,
    },
    "sangfor_af": {
        "name": "深信服 AF 下一代防火墙",
        "base_placeholder": "https://127.0.0.1",
        "site_label": "命名空间（默认 public）",
        "site_default": "public",
        "token_label": "会话 Token（可选）",
        "needs_password": True,
    },
}
LOG_ADAPTERS = {
    "modsecurity": "ModSecurity + OWASP CRS",
    "coraza": "Coraza",
    "bunkerweb": "BunkerWeb",
    "crowdsec": "CrowdSec",
    "generic": "Generic WAF / Gateway",
}
ALL_ADAPTERS = {**NATIVE, **LOG_ADAPTERS}
DEFAULT_LOGIN_PATHS = "/admin,/login,/signin,/wp-login.php,/user/login,/api/login,/oauth/token"


class Console:
    def __init__(self, ac_url: str, console_path: str | None = None):
        self.ac_url = ac_url.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))
        self.prefix = ""
        candidates = [console_path] if console_path else ["/ac-ops", "/agentcapture", ""]
        self.candidates = [c.rstrip("/") for c in candidates if c is not None]

    def login(self, username: str, password: str) -> str:
        data = urllib.parse.urlencode({"username": username, "password": password}).encode()
        last_err = ""
        for prefix in self.candidates:
            try:
                r = self.op.open(self.ac_url + prefix + "/admin/login", data=data, timeout=20)
                body = r.read().decode("utf-8", "replace")
                if "/admin/login" in r.geturl() or "name=\"password\"" in body:
                    last_err = f"login failed at {prefix or '/'}"
                    continue
                self.prefix = prefix
                return prefix
            except urllib.error.HTTPError as exc:
                last_err = f"HTTP {exc.code} at {prefix or '/'}"
            except Exception as exc:  # noqa: BLE001
                last_err = f"{type(exc).__name__}: {exc}"
        raise SystemExit(f"AgentCapture login failed: {last_err}")

    def form_post(self, path: str, fields: dict) -> tuple[int, str]:
        data = urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(self.ac_url + self.prefix + path, data=data, method="POST")
        try:
            with self.op.open(req, timeout=30) as r:
                return r.status, r.read().decode("utf-8", "replace")[:2000]
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")[:2000]

    def json_post(self, path: str, payload: dict) -> tuple[int, dict]:
        body = json.dumps(payload, ensure_ascii=False).encode()
        req = urllib.request.Request(self.ac_url + self.prefix + path, data=body, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with self.op.open(req, timeout=60) as r:
                raw = r.read().decode("utf-8", "replace")
                try:
                    return r.status, json.loads(raw)
                except ValueError:
                    return r.status, {"raw": raw[:1000]}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", "replace")
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {"error": raw[:1000]}


def ask(label: str, default: str = "", secret: bool = False) -> str:
    suffix = f" [{default}]" if default and not secret else ""
    if secret:
        value = getpass.getpass(f"{label}: ")
    else:
        value = input(f"{label}{suffix}: ").strip()
    return value or default


def write_artifacts(out_dir: Path, artifacts: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    mapping = {
        "edge_router": "edge_router.conf",
        "waf_config": "waf_config.conf",
        "log_forwarding": "log_forwarding.txt",
        "native_enforcement": "native_enforcement.txt",
        "verify": "verify.sh",
    }
    for key, name in mapping.items():
        if key in artifacts:
            path = out_dir / name
            path.write_text(str(artifacts[key]), encoding="utf-8")
            if name == "verify.sh":
                path.chmod(0o755)
    (out_dir / "artifacts.json").write_text(json.dumps(artifacts, ensure_ascii=False, indent=2), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Onboard an AgentCapture WAF adapter")
    ap.add_argument("--adapter", choices=sorted(ALL_ADAPTERS), help="WAF adapter key")
    ap.add_argument("--ac-url", default="http://127.0.0.1:4877")
    ap.add_argument("--console-path", default="", help="console security path, e.g. /ac-ops or /agentcapture (auto-detect when omitted)")
    ap.add_argument("--admin-user", default=os.environ.get("ADMIN_USER", "admin"))
    ap.add_argument("--admin-password", default=os.environ.get("ADMIN_PASSWORD", ""))
    ap.add_argument("--base-url", default="", help="WAF management URL")
    ap.add_argument("--site", default="", help="site id / host_code / domain / namespace / inbound links")
    ap.add_argument("--api-token", default="", help="WAF API token/key (optional for Sangfor AD/AF)")
    ap.add_argument("--username", default="", help="management username (Sangfor AD/AF)")
    ap.add_argument("--password", default="", help="management password (Sangfor AD/AF)")
    ap.add_argument("--honeypot-upstream", default="")
    ap.add_argument("--domain", default="oa.example.com")
    ap.add_argument("--business-upstream", default="http://10.0.0.30:80")
    ap.add_argument("--waf-upstream", default="https://10.0.0.10:443")
    ap.add_argument("--edge-decision-url", default="")
    ap.add_argument("--login-paths", default=DEFAULT_LOGIN_PATHS)
    ap.add_argument("--poll-interval", type=int, default=10)
    ap.add_argument("--threshold", type=int, default=5)
    ap.add_argument("--window", type=int, default=60)
    ap.add_argument("--ttl", type=int, default=600)
    ap.add_argument("--verify-tls", action="store_true")
    ap.add_argument("--output-dir", default="")
    ap.add_argument("--no-configure", action="store_true", help="only generate artifacts, do not save settings")
    args = ap.parse_args(argv)

    adapter = args.adapter
    if not adapter:
        print("可用适配器：")
        for i, (k, v) in enumerate(ALL_ADAPTERS.items(), 1):
            print(f"  {i}. {k:12s} {v if isinstance(v, str) else v['name']}")
        choice = ask("选择编号或 key", "1")
        if choice.isdigit() and 1 <= int(choice) <= len(ALL_ADAPTERS):
            adapter = list(ALL_ADAPTERS)[int(choice) - 1]
        else:
            adapter = choice
        if adapter not in ALL_ADAPTERS:
            raise SystemExit(f"未知适配器: {adapter}")

    is_native = adapter in NATIVE
    meta = NATIVE.get(adapter, {})
    if is_native:
        if args.no_configure:
            args.base_url = args.base_url or meta["base_placeholder"]
            args.site = args.site or meta["site_default"]
            args.honeypot_upstream = args.honeypot_upstream or "http://127.0.0.1:48777"
        else:
            if not args.base_url:
                args.base_url = ask(f"{meta['name']} 管理地址", meta["base_placeholder"])
            if not args.site:
                args.site = ask(meta["site_label"], meta["site_default"])
            if meta.get("needs_password"):
                if not args.username:
                    args.username = ask("管理账号", "admin")
                if not args.password:
                    args.password = ask("管理密码", secret=True)
                if not args.api_token:
                    args.api_token = ask("API Token（可选，留空使用账号密码登录）", secret=True)
            elif not args.api_token:
                args.api_token = ask(meta["token_label"], secret=True)
            if not args.honeypot_upstream:
                args.honeypot_upstream = ask("蜜罐上游（AgentCapture 欺骗面）", "http://127.0.0.1:48777")
    else:
        if not args.domain:
            args.domain = ask("业务域名", "oa.example.com")
        if not args.business_upstream:
            args.business_upstream = ask("业务上游", "http://10.0.0.30:80")
        if not args.waf_upstream:
            args.waf_upstream = ask("WAF 上游", "https://10.0.0.10:443")
        if not args.honeypot_upstream:
            args.honeypot_upstream = ask("蜜罐上游（AgentCapture 欺骗面）", "http://10.0.0.20:48777")

    if not args.admin_password:
        args.admin_password = ask("AgentCapture 管理员密码", secret=True)
    out_dir = Path(args.output_dir or f"./waf-onboarding/{adapter}")

    con = Console(args.ac_url, args.console_path or None)
    prefix = con.login(args.admin_user, args.admin_password)
    print(f"[ok] 已登录 AgentCapture（console path: {prefix or '/'}）")

    if is_native and not args.no_configure:
        if adapter == "safeline":
            fields = {
                "enabled": "on", "poll_enabled": "on", "sync_enabled": "on",
                "base_url": args.base_url, "api_token": args.api_token,
                "site_id": args.site, "honeypot_upstream": args.honeypot_upstream,
                "poll_interval_seconds": str(args.poll_interval),
            }
            if args.verify_tls:
                fields["verify_tls"] = "on"
            code, body = con.form_post("/admin/waf-integrations/safeline/settings", fields)
            print(f"[{'ok' if code in (200, 303) else 'warn'}] 保存 SafeLine 原生设置 HTTP {code}")
            code, result = con.json_post("/api/admin/waf-integrations/safeline/test", {})
            print(f"[{'ok' if code == 200 and result.get('ok') else 'warn'}] 测试连接: {json.dumps(result, ensure_ascii=False)[:500]}")
            code, result = con.json_post("/api/admin/waf-integrations/safeline/sync", {})
            print(f"[{'ok' if code == 200 and result.get('ok') else 'warn'}] 立即同步: {json.dumps(result, ensure_ascii=False)[:800]}")
        else:
            fields = {
                "enabled": "on", "sync_enabled": "on",
                "base_url": args.base_url, "api_token": args.api_token,
                "site": args.site, "honeypot_upstream": args.honeypot_upstream,
                "poll_interval_seconds": str(args.poll_interval),
            }
            if meta.get("needs_password"):
                fields["username"] = args.username
                fields["password"] = args.password
            else:
                fields["poll_enabled"] = "on"
            if args.verify_tls:
                fields["verify_tls"] = "on"
            code, body = con.form_post(f"/admin/waf-integrations/native/{adapter}/settings", fields)
            print(f"[{'ok' if code in (200, 303) else 'warn'}] 保存 {adapter} 原生设置 HTTP {code}")
            code, result = con.json_post(f"/api/admin/waf-integrations/native/{adapter}/test", {})
            print(f"[{'ok' if code == 200 and result.get('ok') else 'warn'}] 测试连接: {json.dumps(result, ensure_ascii=False)[:500]}")
            code, result = con.json_post(f"/api/admin/waf-integrations/native/{adapter}/sync", {})
            print(f"[{'ok' if code == 200 and result.get('ok') else 'warn'}] 立即同步: {json.dumps(result, ensure_ascii=False)[:800]}")
    elif not is_native and not args.no_configure:
        code, body = con.form_post("/admin/waf-integrations/settings", {
            "enabled": "on", "auto_steer": "on", "threshold": str(args.threshold),
            "window_seconds": str(args.window), "ttl_seconds": str(args.ttl),
            "target": args.honeypot_upstream, "login_paths": args.login_paths,
        })
        print(f"[{'ok' if code in (200, 303) else 'warn'}] 保存日志接入与登录爆破设置 HTTP {code}")

    # Generate config artifacts for every adapter.
    payload = {
        "adapter": adapter,
        "domain": args.domain,
        "business_upstream": args.business_upstream,
        "waf_upstream": args.waf_upstream,
        "honeypot_upstream": args.honeypot_upstream,
        "edge_decision_url": args.edge_decision_url,
        "login_paths": args.login_paths,
    }
    code, result = con.json_post("/api/admin/waf-integrations/artifacts", payload)
    if code == 200 and result.get("artifacts"):
        write_artifacts(out_dir, result["artifacts"])
        print(f"[ok] 配置产物已写入 {out_dir}/（edge_router.conf / waf_config.conf / log_forwarding.txt / native_enforcement.txt / verify.sh）")
    else:
        print(f"[warn] 生成配置产物失败 HTTP {code}: {json.dumps(result, ensure_ascii=False)[:400]}")
    print("完成。后续：按输出目录中的配置片段部署/校验，并在 AgentCapture「WAF 适配」页查看同步状态。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
