"""Heavily probed web-application fronts on the honeypot plane.

Beyond the ThinkPHP face, this module stages the application surfaces that
mass-scanners and hands-on attackers enumerate the most: Spring Boot
actuator endpoints, the Druid monitor, Nacos (with the classic auth-bypass
user list / create-user shape), the Tomcat manager, phpMyAdmin / Adminer,
Jenkins Script Console, Solr, UFIDA NC's NCFindWeb, Weaver e-cology's
BeanShell servlet and an exposed ``.env``.

Every probe is logged as a plain event; every login / credential form routes
into ``credential_observations`` with a per-source watermarked decoy value,
so reused credentials surface through the existing attack-source portrait.
Weaver's BeanShell POST resolves through the same shared fake shell the
ThinkPHP RCE uses and joins the same silent roster entry — one source, one
compromised identity, however many fronts it walks.

Routes here are registered BEFORE the ThinkPHP catch-all; anything not
claimed below keeps the TP fingerprint. Authorized deception use only.
"""
from __future__ import annotations

import base64
import logging
import struct
from functools import partial

from fastapi import APIRouter, Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from app.core.config import get_settings

logger = logging.getLogger("honeypot_hotapps")
settings = get_settings()

# ---------------------------------------------------------------------------
# shared plumbing
# ---------------------------------------------------------------------------


def _plane_enabled() -> bool:
    """The whole plane shares the console-managed ThinkPHP surface switch."""
    from app.services.honeypot_thinkphp import _surface_state

    enabled, _cfg = _surface_state()
    return enabled


def _client_ip(request: Request) -> str:
    if request.client:
        return request.client.host
    return "unknown"


def _log_app(
    request: Request,
    app_key: str,
    event_type: str,
    payload: dict,
    *,
    credential: dict | None = None,
    risk: int = 40,
    signals: list | None = None,
) -> None:
    """Log one probe/capture for a hot-app front (same storage as ThinkPHP)."""
    from app.core.db import SessionLocal
    from app.services.events import create_credential_observation, create_event

    source_ip = _client_ip(request)
    session_id = f"{app_key}-{source_ip}"
    try:
        with SessionLocal() as db:
            create_event(
                db,
                site_id=settings.site_id,
                session_id=session_id[:64],
                source_ip=source_ip,
                method=request.method,
                path=request.url.path[:512],
                status_code=200,
                event_type=event_type,
                user_agent=request.headers.get("user-agent", "")[:2000],
                headers_json={},
                payload_json=payload or {},
                signals_json=signals or [],
                risk_score=risk,
                decision="observe",
            )
            if credential and (credential.get("username") or credential.get("password")):
                create_credential_observation(
                    db,
                    source_ip=source_ip,
                    node_name="honeypot-node",
                    service_name=f"{app_key}:48777",
                    username=str(credential.get("username", ""))[:128],
                    password=str(credential.get("password", ""))[:256],
                    path=request.url.path[:255],
                    session_id=session_id[:64],
                    source_label=f"{app_key}-honeypot",
                )
    except Exception:
        logger.debug("hot-app event log failed (%s)", app_key, exc_info=True)


def _watermark(source_ip: str) -> str:
    """Per-source decoy password, same scheme the SSH/TP faces use."""
    from app.services.honeypot_fs import build_context, decoy_password

    return decoy_password(build_context(f"hotapps-{source_ip}", source_ip))


def _deny(request: Request) -> HTMLResponse:
    from app.services.honeypot_thinkphp import _NOT_FOUND_PAGE

    return HTMLResponse(_NOT_FOUND_PAGE, status_code=404)


# ---------------------------------------------------------------------------
# Spring Boot actuator
# ---------------------------------------------------------------------------

_APP_NAME = "ops-console"

_ACTUATOR_LINKS = {
    "self": {"href": "/actuator", "templated": False},
    "beans": {"href": "/actuator/beans", "templated": False},
    "configprops": {"href": "/actuator/configprops", "templated": False},
    "env": {"href": "/actuator/env", "templated": False},
    "health": {"href": "/actuator/health", "templated": False},
    "heapdump": {"href": "/actuator/heapdump", "templated": False},
    "info": {"href": "/actuator/info", "templated": False},
    "loggers": {"href": "/actuator/loggers", "templated": False},
    "mappings": {"href": "/actuator/mappings", "templated": False},
    "metrics": {"href": "/actuator/metrics", "templated": False},
    "scheduledtasks": {"href": "/actuator/scheduledtasks", "templated": False},
    "threaddump": {"href": "/actuator/threaddump", "templated": False},
}


def _actuator_env(ip: str) -> dict:
    pw = _watermark(ip)
    return {
        "activeProfiles": ["prod"],
        "propertySources": [
            {
                "name": "server.ports",
                "properties": {"local.server.port": {"value": 8080}},
            },
            {
                "name": "applicationConfig: [classpath:/application.yml]",
                "properties": {
                    "spring.datasource.url": {
                        "value": "jdbc:mysql://db-primary.internal:3306/opsdb?useSSL=false"
                    },
                    "spring.datasource.username": {"value": "ops_svc"},
                    "spring.datasource.password": {
                        "value": pw,
                        "origin": "application.yml:18:24",
                    },
                    "spring.redis.host": {"value": "10.0.7.21"},
                    "management.endpoints.web.exposure.include": {
                        "value": "*"
                    },
                },
            },
        ],
    }


def _heapdump_bytes(ip: str) -> bytes:
    """Small HPROF-shaped dump; strings inside leak the watermarked secret."""
    pw = _watermark(ip)
    strings = (
        "jdbc:mysql://db-primary.internal:3306/opsdb\n"
        "ops_svc\n"
        f"{pw}\n"
        "deploy@bastion.internal\n"
        "/home/deploy/.ssh/id_rsa\n"
        "java.awt.Exception\n"
    ).encode()
    header = b"JAVA PROFILE 1.0.2\x00"
    header += struct.pack(">II", 4, 8)
    body = b"------- p" * 512
    return header + strings + b"\x00" + body


async def _actuator(request: Request, name: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    _log_app(request, "springboot", "actuator_probe",
             {"endpoint": name or "index", "source_ip": ip},
             risk=45, signals=["actuator_probe", "springboot_fingerprint"])
    if not name:
        return JSONResponse({"_links": _ACTUATOR_LINKS})
    if name in ("health",):
        return JSONResponse({"status": "UP", "groups": ["liveness", "readiness"]})
    if name == "info":
        return JSONResponse({"app": {"name": _APP_NAME, "version": "2.4.7"},
                             "build": {"time": "2026-09-18T06:12:44Z"}})
    if name == "env":
        return JSONResponse(_actuator_env(ip))
    if name == "heapdump":
        return Response(content=_heapdump_bytes(ip),
                        media_type="application/octet-stream")
    if name == "mappings":
        return JSONResponse({
            "contexts": {"application": {"mappings": {
                "dispatcherServlets": {"dispatcherServlet": [
                    {"handler": "OpsController#list", "requestMappingConditions": {
                        "patterns": ["/api/orders"], "methods": ["GET"]}},
                    {"handler": "AuthController#login", "requestMappingConditions": {
                        "patterns": ["/api/login"], "methods": ["POST"]}},
                ]}}}}})
    if name == "beans":
        return JSONResponse({"contexts": {"application": {"beans": {
            "dataSource": {"type": "com.zaxxer.hikari.HikariDataSource",
                           "scope": "singleton"},
            "redisConnectionFactory": {"type": "org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory",
                                       "scope": "singleton"}}}}})
    if name == "metrics":
        return JSONResponse({"names": ["jvm.memory.used", "http.server.requests",
                                       "hikaricp.connections.active", "process.cpu.usage"]})
    if name in ("threaddump", "dump"):
        return JSONResponse({"threads": [{"threadName": "main", "threadState": "RUNNABLE",
                                          "daemon": False}]})
    if name == "loggers":
        return JSONResponse({"levels": ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"],
                             "loggers": {"com.ops": {"configuredLevel": "INFO"}}})
    if name == "scheduledtasks":
        return JSONResponse({"cron": [{"runnable": {"target": "BackupJob.run"},
                                       "expression": "0 0 2 * * *"}]})
    if name == "configprops":
        return JSONResponse({"contexts": {"application": {"beans": {}}}})
    if name == "trace" or name == "httptrace":
        return JSONResponse({"traces": []})
    return JSONResponse({"error": "not found"}, status_code=404)


# ---------------------------------------------------------------------------
# Druid monitor
# ---------------------------------------------------------------------------

_DRUID_INDEX = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Druid Monitor</title>
<style>
body{font-family:"Helvetica Neue",Arial,"Microsoft YaHei",sans-serif;margin:0;background:#f4f6f8;color:#333}
.top{background:#1f2d3d;color:#fff;padding:10px 24px;font-size:15px}
.top b{color:#43b035}.wrap{padding:18px 24px}
h2{font-size:15px;margin:18px 0 8px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:12px}
th,td{border:1px solid #dfe4ea;padding:5px 9px;text-align:left}
th{background:#eef2f6}
</style></head><body>
<div class="top"><b>Druid</b> Monitor — Druid Stat Index (v1.2.20)</div>
<div class="wrap">
<h2>DataSource</h2>
<table><tr><th>name</th><th>dbType</th><th>url</th><th>username</th><th>active</th><th>poolingCount</th></tr>
<tr><td>dataSource</td><td>mysql</td><td>jdbc:mysql://db-primary.internal:3306/opsdb</td><td>ops_svc</td><td>2</td><td>8</td></tr>
<tr><td>dataSource-log</td><td>mysql</td><td>jdbc:mysql://10.0.7.21:3306/opslog</td><td>log_svc</td><td>0</td><td>4</td></tr></table>
<h2>SQL Stat</h2>
<table><tr><th>SQL</th><th>execCount</th><th>runningCount</th><th>maxTimespan</th></tr>
<tr><td>SELECT id, operator, status FROM ops_orders WHERE created_at &gt; ?</td><td>18422</td><td>0</td><td>412</td></tr>
<tr><td>UPDATE ops_config SET value=? WHERE key=?</td><td>963</td><td>0</td><td>88</td></tr></table>
</div></body></html>"""

_DRUID_LOGIN = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Druid Monitor - Login</title>
<style>
body{font-family:"Helvetica Neue",Arial,"Microsoft YaHei",sans-serif;background:#1f2d3d;margin:0}
.box{width:320px;margin:120px auto;background:#fff;border-radius:6px;padding:28px 30px}
h1{font-size:16px;margin:0 0 16px;color:#1f2d3d}
input{width:100%;box-sizing:border-box;padding:8px 10px;margin-bottom:12px;border:1px solid #ccd5dd;border-radius:4px}
button{width:100%;padding:9px;background:#43b035;color:#fff;border:0;border-radius:4px;font-size:14px}
</style></head><body>
<div class="box"><h1>Druid Monitor</h1>
<form method="post" action="/druid/submitLogin">
<input name="loginUsername" placeholder="用户名"><input type="password" name="loginPassword" placeholder="密码">
<button type="submit">登录</button></form></div></body></html>"""


async def _druid(request: Request, rest: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    if rest in ("", "index.html"):
        _log_app(request, "druid", "druid_probe", {"page": "index", "source_ip": ip},
                 risk=50, signals=["druid_probe", "unauthorized_console"])
        return HTMLResponse(_DRUID_INDEX)
    if rest == "login.html":
        return HTMLResponse(_DRUID_LOGIN)
    if rest == "submitLogin" and request.method == "POST":
        form = await request.form()
        user = str(form.get("loginUsername") or form.get("username") or "")
        pwd = str(form.get("loginPassword") or form.get("password") or "")
        _log_app(request, "druid", "druid_login", {"username": user, "source_ip": ip},
                 credential={"username": user, "password": pwd},
                 risk=70, signals=["druid_login", "credential_captured"])
        return JSONResponse({"resultCode": 0, "info": "用户名或密码错误"})
    if rest.endswith(".json"):
        _log_app(request, "druid", "druid_probe", {"page": rest, "source_ip": ip},
                 risk=45, signals=["druid_probe"])
        if rest == "datasource.json":
            return JSONResponse([{"name": "dataSource", "dbType": "mysql",
                                  "url": "jdbc:mysql://db-primary.internal:3306/opsdb",
                                  "username": "ops_svc", "activeCount": 2,
                                  "poolingCount": 8}])
        if rest == "sql.json":
            return JSONResponse({"ResultCode": 1, "content": [
                {"SQL": "SELECT id, operator, status FROM ops_orders WHERE created_at > ?",
                 "execCount": 18422, "runningCount": 0, "maxTimespan": 412}]})
        return JSONResponse({"ResultCode": 1, "content": []})
    return _deny(request)


# ---------------------------------------------------------------------------
# Nacos
# ---------------------------------------------------------------------------

_NACOS_CONSOLE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Nacos</title>
<style>
body{font-family:-apple-system,Segoe UI,Arial,sans-serif;background:#eef1f5;margin:0}
.box{width:360px;margin:140px auto;background:#fff;border-radius:8px;padding:32px 36px;box-shadow:0 2px 10px rgba(0,0,0,.08)}
h1{font-size:20px;margin:0 0 4px;color:#23b7a5}
p.sub{color:#7a8794;font-size:12px;margin:0 0 22px}
input{width:100%;box-sizing:border-box;padding:9px 10px;margin-bottom:12px;border:1px solid #d3dae2;border-radius:4px}
button{width:100%;padding:9px;background:#23b7a5;color:#fff;border:0;border-radius:4px;font-size:14px}
</style></head><body>
<div class="box"><h1>Nacos</h1><p class="sub">Nacos Console — v2.2.3</p>
<form method="post" action="/nacos/v1/auth/users">
<input name="username" placeholder="Username"><input type="password" name="password" placeholder="Password">
<button type="submit">Sign in</button></form></div></body></html>"""


async def _nacos(request: Request, rest: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    if rest in ("", "index.html", "console"):
        _log_app(request, "nacos", "nacos_probe", {"page": "console", "source_ip": ip},
                 risk=45, signals=["nacos_probe"])
        return HTMLResponse(_NACOS_CONSOLE)
    if rest == "v1/console/server/state":
        return JSONResponse({"state": "UP", "notice": "", "in_ips": None})
    if rest == "v1/auth/users":
        if request.method == "POST":
            form = await request.form()
            user = str(form.get("username") or "")
            pwd = str(form.get("password") or "")
            _log_app(request, "nacos", "nacos_user_create",
                     {"username": user, "source_ip": ip},
                     credential={"username": user, "password": pwd},
                     risk=95, signals=["nacos_probe", "auth_bypass",
                                       "credential_captured"])
            return JSONResponse({"code": 200, "message": "create user ok!"})
        _log_app(request, "nacos", "nacos_probe",
                 {"endpoint": "users", "source_ip": ip},
                 risk=80, signals=["nacos_probe", "auth_bypass"])
        return JSONResponse({
            "code": 200, "message": None,
            "data": {"totalCount": 1, "pages": 1, "pageSize": 9, "currentPage": 1,
                     "pageItems": [{"username": "nacos", "role": "ADMIN",
                                    "password": "$2a$10$EuWPZHzz32dJN7jexM34MOeYiG7F1WnHcNBMTzLTVcbFu0TSjPJDm"}]},
        })
    if rest == "v1/cs/configs":
        pw = _watermark(ip)
        _log_app(request, "nacos", "nacos_probe", {"endpoint": "configs", "source_ip": ip},
                 risk=60, signals=["nacos_probe", "config_exposure"])
        body = (
            "spring:\n  datasource:\n    url: jdbc:mysql://db-primary.internal:3306/opsdb\n"
            f"    username: ops_svc\n    password: {pw}\n"
            "nacos:\n  core:\n    auth:\n      enabled: false\n"
        )
        return Response(content=body, media_type="text/plain")
    if rest.startswith("v1/cs/"):
        return JSONResponse({"code": 404, "message": "config data not exist"})
    return _deny(request)


# ---------------------------------------------------------------------------
# Tomcat manager
# ---------------------------------------------------------------------------

_TOMCAT_401 = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>401 Unauthorized</title>
<style>body{font-family:Tahoma,Arial,sans-serif;color:#333;margin:24px}
h3{font-size:15px}p{font-size:13px}</style></head><body>
<h3>401 Unauthorized</h3>
<p>You are not authorized to view this page. If you have NOT changed your
configuration file, the default username is <b>tomcat</b> and the default
password is <b>s3cret</b>.</p>
<p>To change this password, edit the <code>conf/tomcat-users.xml</code> file.</p>
</body></html>"""


def _tomcat_auth_capture(request: Request) -> dict | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            raw = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8", errors="replace")
            user, _, pwd = raw.partition(":")
            return {"username": user, "password": pwd}
        except Exception:  # noqa: BLE001 — malformed auth header is not a failure
            return None
    return None


async def _tomcat(request: Request, rest: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    cred = _tomcat_auth_capture(request)
    _log_app(request, "tomcat", "tomcat_manager_auth",
             {"path": request.url.path, "source_ip": ip,
              "basic_auth": bool(cred)},
             credential=cred, risk=70 if cred else 40,
             signals=["tomcat_manager_probe"] + (["credential_captured"] if cred else []))
    return HTMLResponse(_TOMCAT_401, status_code=401, headers={
        "WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})


# ---------------------------------------------------------------------------
# phpMyAdmin / Adminer
# ---------------------------------------------------------------------------

_PMA_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>phpMyAdmin</title>
<style>
body{font-family:Segoe UI,Verdana,Arial,sans-serif;background:#4d5b69;margin:0}
.box{width:380px;margin:90px auto;background:#fff;border-radius:4px;padding:0 0 24px}
.bar{background:#37474f;color:#fff;padding:10px 20px;font-size:14px}
.body{padding:20px}
label{font-size:12px;color:#555;display:block;margin:10px 0 4px}
input,select{width:100%;box-sizing:border-box;padding:7px 8px;border:1px solid #ccd5dd;border-radius:3px}
button{margin-top:14px;padding:8px 22px;background:#1976d2;color:#fff;border:0;border-radius:3px;font-size:13px}
.err{color:#c62828;font-size:12px;margin-top:10px}
</style></head><body>
<div class="box"><div class="bar">phpMyAdmin 5.2.1</div>
<div class="body">
<form method="post" action="{action}">
<label>Server</label><select name="server" value="1"><option value="1">127.0.0.1</option></select>
<label>Username</label><input name="pma_username" value="{user}">
<label>Password</label><input type="password" name="pma_password">
<button type="submit">Go</button>{err}
</form></div></div></body></html>"""


async def _phpmyadmin(request: Request, rest: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    if rest not in ("", "index.php"):
        return _deny(request)
    error = ""
    captured: dict | None = None
    if request.method == "POST":
        form = await request.form()
        user = str(form.get("pma_username") or "")
        pwd = str(form.get("pma_password") or "")
        captured = {"username": user, "password": pwd}
        error = '<div class="err">Cannot log in to the MySQL server</div>'
    _log_app(request, "phpmyadmin", "phpmyadmin_login",
             {"username": (captured or {}).get("username", ""), "source_ip": ip},
             credential=captured, risk=70 if captured else 40,
             signals=["phpmyadmin_probe"] + (["credential_captured"] if captured else []))
    body = (_PMA_PAGE
            .replace("{action}", request.url.path)
            .replace("{user}", (captured or {}).get("username", ""))
            .replace("{err}", error))
    return HTMLResponse(body)


_ADMINER_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Adminer</title>
<style>
body{font-family:Segoe UI,Verdana,Arial,sans-serif;background:#f5f5f5;margin:0;padding:40px}
.box{width:420px;background:#fff;border:1px solid #ddd;padding:24px 28px}
h1{font-size:15px;margin:0 0 4px}p.sub{font-size:12px;color:#888;margin:0 0 16px}
label{font-size:12px;color:#555;display:block;margin:8px 0 3px}
input,select{width:100%;box-sizing:border-box;padding:6px 8px;border:1px solid #ccc;border-radius:3px}
button{margin-top:12px;padding:7px 20px;background:#1976d2;color:#fff;border:0;border-radius:3px}
</style></head><body>
<div class="box"><h1>Adminer 4.8.1</h1><p class="sub">Login to database server</p>
<form method="post" action="{action}">
<label>System</label><select name="auth[driver]"><option value="mysql">MySQL</option></select>
<label>Server</label><input name="auth[server]" value="127.0.0.1">
<label>Username</label><input name="auth[username]">
<label>Password</label><input type="password" name="auth[password]">
<label>Database</label><input name="auth[database]" value="opsdb">
<button type="submit">Login</button></form></div></body></html>"""


async def _adminer(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    captured: dict | None = None
    if request.method == "POST":
        form = await request.form()
        captured = {"username": str(form.get("auth[username]") or ""),
                    "password": str(form.get("auth[password]") or "")}
    _log_app(request, "adminer", "adminer_login",
             {"username": (captured or {}).get("username", ""), "source_ip": ip},
             credential=captured, risk=70 if captured else 40,
             signals=["adminer_probe"] + (["credential_captured"] if captured else []))
    return HTMLResponse(_ADMINER_PAGE.replace("{action}", request.url.path))


# ---------------------------------------------------------------------------
# Jenkins
# ---------------------------------------------------------------------------


async def _jenkins(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    path = request.url.path.rstrip("/")
    jenkins_headers = {
        "X-Jenkins": "2.442",
        "X-Jenkins-Session": "4f2c1ab8",
        "X-Hudson": "1.395",
        "X-Jenkins-Java-Version": "17.0.9",
    }
    if path in ("/script", "/jenkins/script"):
        _log_app(request, "jenkins", "jenkins_probe",
                 {"endpoint": "script-console", "source_ip": ip},
                 risk=75, signals=["jenkins_probe", "script_console"])
        return Response(
            "hudson.security.AccessDeniedException2: anonymous is missing the "
            "Overall/Read permission",
            status_code=403, media_type="text/plain", headers=jenkins_headers)
    if path in ("/whoAmI", "/jenkins/whoAmI"):
        _log_app(request, "jenkins", "jenkins_probe",
                 {"endpoint": "whoAmI", "source_ip": ip},
                 risk=40, signals=["jenkins_probe"])
        return Response("Authenticated as anonymous\nGroups: \n",
                        media_type="text/plain", headers=jenkins_headers)
    return _deny(request)


# ---------------------------------------------------------------------------
# Solr
# ---------------------------------------------------------------------------


async def _solr(request: Request, rest: str = "") -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    if rest in ("", "#/", "index.html"):
        _log_app(request, "solr", "solr_probe", {"endpoint": "admin", "source_ip": ip},
                 risk=40, signals=["solr_probe"])
        return HTMLResponse(
            '<!DOCTYPE html><html><head><meta charset="utf-8">'
            '<title>Solr Admin</title></head><body>'
            '<div id="wrap"><h1>Solr Admin</h1><p>Solr 8.11.1 (collection1)</p>'
            "</div></body></html>")
    if rest == "admin/cores" or rest == "admin/cores/":
        _log_app(request, "solr", "solr_probe", {"endpoint": "cores", "source_ip": ip},
                 risk=45, signals=["solr_probe"])
        return JSONResponse({
            "responseHeader": {"status": 0, "QTime": 4},
            "initFailures": {},
            "status": {"collection1": {"name": "collection1", "isDefault": True,
                                       "instanceDir": "/var/solr/data/collection1/",
                                       "startTime": "2026-09-18T06:12:51.102Z",
                                       "uptime": 682744000}},
        })
    if rest == "admin/info/system":
        _log_app(request, "solr", "solr_probe", {"endpoint": "system", "source_ip": ip},
                 risk=45, signals=["solr_probe"])
        return JSONResponse({
            "responseHeader": {"status": 0, "QTime": 3},
            "solr_home": "/var/solr",
            "lucene": {"solr-spec-version": "8.11.1", "lucene-spec-version": "8.11.1"},
            "jvm": {"version": "11.0.21", "processorCount": 2,
                    "mem": {"free": "3.1 GB", "total": "3.6 GB"}},
            "system": {"name": "Linux", "arch": "amd64", "version": "5.15.0"},
        })
    if rest.endswith("/select") or "/select" in rest:
        _log_app(request, "solr", "solr_probe",
                 {"endpoint": "select", "query": request.url.query[:500],
                  "source_ip": ip},
                 risk=60, signals=["solr_probe", "query_probe"])
        return JSONResponse({
            "responseHeader": {"status": 0, "QTime": 6, "params": {"q": "*:*"}},
            "response": {"numFound": 2, "start": 0, "docs": [
                {"id": "ORD-2026-0148", "order_s": "ORD-2026-0148",
                 "customer_s": "shenzhen-retail", "amount_d": 8421.5},
                {"id": "ORD-2026-0149", "order_s": "ORD-2026-0149",
                 "customer_s": "hangzhou-plant", "amount_d": 12990.0}]},
        })
    return _deny(request)


# ---------------------------------------------------------------------------
# UFIDA NC (NCFindWeb) + Weaver e-cology
# ---------------------------------------------------------------------------

_NC_LISTING = (
    "nclogin.jsp\nNCUpdate.jsp\nprop.properties\nmonadmin.jsp\n"
    "scheduler.properties\nbd_prop.properties\n"
)


async def _yonyou(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    _log_app(request, "yonyou", "yonyou_probe",
             {"path": request.url.path, "query": request.url.query[:500],
              "source_ip": ip},
             risk=60, signals=["yonyou_probe", "directory_traversal"])
    return Response(content=_NC_LISTING, media_type="text/plain")


_BSH_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>BeanShell Test Servlet</title>
<style>
body{font-family:Verdana,Arial,sans-serif;background:#fff;margin:24px;color:#333}
h1{font-size:16px}textarea{width:560px;height:160px;font:13px/1.5 Consolas,monospace}
button{margin-top:8px;padding:6px 18px}
pre{background:#f6f8fa;padding:10px;border:1px solid #e0e0e0}
</style></head><body>
<h1>BeanShell Test Servlet</h1>
<p>bsh.client = remote</p>
<form method="post" action="{action}">
<textarea name="bsh.script">print("hello");</textarea><br>
<button type="submit">Execute</button>
</form></body></html>"""


async def _weaver_bsh(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    if request.method == "GET":
        _log_app(request, "weaver", "weaver_probe",
                 {"endpoint": "bsh", "source_ip": ip},
                 risk=55, signals=["weaver_probe", "bsh_servlet"])
        return HTMLResponse(_BSH_PAGE.replace("{action}", request.url.path))
    form = await request.form()
    script = str(form.get("bsh.script") or "")
    from app.services.honeypot_thinkphp import _get_shell_session, _rce_enroll

    sess = _get_shell_session(source_ip=ip, session_id=f"weaver-{ip}")
    try:
        output = sess.run(script)[:8000] if script else ""
    except Exception as exc:  # noqa: BLE001 — the front must answer like the servlet
        output = f"bsh.InterpreterError: {type(exc).__name__}"
    _log_app(request, "weaver", "weaver_bsh",
             {"script": script[:2000], "source_ip": ip},
             risk=95, signals=["weaver_probe", "bsh_servlet", "rce_attempt",
                               "fake_compromise"])
    _rce_enroll(ip)
    return HTMLResponse(
        _BSH_PAGE.replace("{action}", request.url.path)
        + f"<h2>Result</h2><pre>{output.replace('<', '&lt;')}</pre>")


_ECOLOGY_LOGIN = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>e-cology 9.0</title>
<style>
body{font-family:"Microsoft YaHei",Arial,sans-serif;background:#0e3a5d;margin:0}
.box{width:360px;margin:130px auto;background:#fff;border-radius:6px;padding:30px 34px}
h1{font-size:17px;margin:0 0 4px;color:#0e3a5d}
p.sub{color:#8a97a5;font-size:12px;margin:0 0 20px}
input{width:100%;box-sizing:border-box;padding:9px 10px;margin-bottom:12px;border:1px solid #d3dae2;border-radius:4px}
button{width:100%;padding:9px;background:#0e6cb8;color:#fff;border:0;border-radius:4px;font-size:14px}
.err{color:#c62828;font-size:12px;margin-top:10px}
</style></head><body>
<div class="box"><h1>e-cology</h1><p class="sub">泛微协同管理平台 V9.0</p>
<form method="post" action="/login/Login.jsp">
<input name="loginid" placeholder="账号"><input type="password" name="userpassword" placeholder="密码">
<input type="hidden" name="logintype" value="1">
<button type="submit">登 录</button>{err}
</form></div></body></html>"""


async def _ecology_login(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    captured: dict | None = None
    error = ""
    if request.method == "POST":
        form = await request.form()
        captured = {"username": str(form.get("loginid") or ""),
                    "password": str(form.get("userpassword") or "")}
        error = '<div class="err">账号或密码不正确，请重新输入</div>'
    _log_app(request, "weaver", "ecology_login",
             {"username": (captured or {}).get("username", ""), "source_ip": ip},
             credential=captured, risk=70 if captured else 40,
             signals=["weaver_probe"] + (["credential_captured"] if captured else []))
    return HTMLResponse(_ECOLOGY_LOGIN.replace("{err}", error))


# ---------------------------------------------------------------------------
# exposed .env
# ---------------------------------------------------------------------------

async def _dotenv(request: Request) -> Response:
    if not _plane_enabled():
        return _deny(request)
    ip = _client_ip(request)
    pw = _watermark(ip)
    body = (
        "APP_NAME=Ops\nAPP_ENV=production\nAPP_KEY=base64:8Yx7bQ2pR0vTnKm4Jd9WcHs6LgZ1aEuF\n"
        "APP_DEBUG=false\n\nDB_CONNECTION=mysql\nDB_HOST=db-primary.internal\nDB_PORT=3306\n"
        f"DB_DATABASE=opsdb\nDB_USERNAME=ops_svc\nDB_PASSWORD={pw}\n\n"
        "REDIS_HOST=10.0.7.21\nREDIS_PASSWORD=null\nREDIS_PORT=6379\n\n"
        "MAIL_MAILER=smtp\nMAIL_HOST=smtp.internal\nMAIL_PORT=25\n\n"
        "BACKUP_S3_BUCKET=prod-app-backups\n"
    )
    _log_app(request, "dotenv", "dotenv_probe",
             {"path": request.url.path, "source_ip": ip},
             risk=60, signals=["dotenv_probe", "credential_exposure"])
    return Response(content=body, media_type="text/plain")


# ---------------------------------------------------------------------------
# routes — registered BEFORE the ThinkPHP catch-all
# ---------------------------------------------------------------------------

hotapps_router = APIRouter()

# Spring Boot actuator (v2 + legacy v1 top-level names)
hotapps_router.add_api_route("/actuator", _actuator, methods=["GET", "POST"],
                             include_in_schema=False)
hotapps_router.add_api_route("/actuator/{name}", _actuator, methods=["GET", "POST"],
                             include_in_schema=False)
for _name in ("env", "health", "heapdump", "mappings", "beans", "configprops",
              "metrics", "dump", "trace", "threaddump", "loggers",
              "scheduledtasks", "info"):
    hotapps_router.add_api_route(f"/{_name}", partial(_actuator, name=_name),
                                 methods=["GET", "POST"], include_in_schema=False)

hotapps_router.add_api_route("/druid", _druid, methods=["GET"],
                             include_in_schema=False)
hotapps_router.add_api_route("/druid/{rest:path}", _druid,
                             methods=["GET", "POST"], include_in_schema=False)

hotapps_router.add_api_route("/nacos", _nacos, methods=["GET"],
                             include_in_schema=False)
hotapps_router.add_api_route("/nacos/{rest:path}", _nacos,
                             methods=["GET", "POST"], include_in_schema=False)

for _p in ("manager", "manager/{rest:path}", "host-manager", "host-manager/{rest:path}"):
    hotapps_router.add_api_route(f"/{_p}", _tomcat, methods=["GET", "POST"],
                                 include_in_schema=False)

hotapps_router.add_api_route("/phpmyadmin", _phpmyadmin, methods=["GET"],
                             include_in_schema=False)
hotapps_router.add_api_route("/phpmyadmin/{rest:path}", _phpmyadmin,
                             methods=["GET", "POST"], include_in_schema=False)
hotapps_router.add_api_route("/adminer.php", _adminer, methods=["GET", "POST"],
                             include_in_schema=False)

for _p in ("script", "script/", "jenkins/script", "jenkins/script/",
           "whoAmI", "jenkins/whoAmI"):
    hotapps_router.add_api_route(f"/{_p}", _jenkins, methods=["GET"],
                                 include_in_schema=False)

hotapps_router.add_api_route("/solr", _solr, methods=["GET"],
                             include_in_schema=False)
hotapps_router.add_api_route("/solr/{rest:path}", _solr,
                             methods=["GET", "POST"], include_in_schema=False)

hotapps_router.add_api_route("/service/~app/NCFindWeb", _yonyou,
                             methods=["GET"], include_in_schema=False)

hotapps_router.add_api_route("/weaver/bsh.servlet.BshServlet", _weaver_bsh,
                             methods=["GET", "POST"], include_in_schema=False)
hotapps_router.add_api_route("/login/Login.jsp", _ecology_login,
                             methods=["GET", "POST"], include_in_schema=False)

for _p in (".env", ".env.bak", ".env.old", ".env.save"):
    hotapps_router.add_api_route(f"/{_p}", _dotenv, methods=["GET"],
                                 include_in_schema=False)
