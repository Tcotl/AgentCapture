# WAF 适配（社区版）

AgentCapture 社区版不内置 WAF 引擎，而是适配企业已经部署的 WAF/网关：

- **雷池 SafeLine WAF**（反向代理 WAF）
- **ModSecurity + OWASP CRS**（SecLang 引擎）
- **Coraza**（SecLang 引擎，Caddy/Traefik/Envoy/Nginx 连接器）
- **BunkerWeb**（Nginx + WAF 平台）
- **CrowdSec**（IPS / 行为引擎）
- **SamWaf**（自包含反向代理 WAF）
- **堡塔云 WAF（BT-WAF）**（OpenResty + Lua WAF）
- **南墙 uuWAF**（Nginx + LuaJIT WAF）
- **generic**（任意 WAF/网关，标准化 JSON 接入）

社区版提供：适配器元数据、配置生成、WAF 日志接入、登录爆破检测、Edge steer/封禁联动、**原生 API 对接**（雷池 SafeLine、SamWaf、BT-WAF、uuWAF、深信服 AD 负载均衡、深信服 AF 防火墙：封禁/牵引策略同步）、`/admin/waf-integrations` 管理页、一键配置脚本 `scripts/setup_waf.sh` 和 `scripts/waf_log_shipper.py`。

> Pro 的 HA/多活编排、多租户、SSO、拟真 OA 模板、SafeLine 站点全量 CRUD 不在社区版范围内。

> 完整部署流程：SafeLine 见 [`safeline-native-deploy.md`](safeline-native-deploy.md)；SamWaf / BT-WAF / uuWAF / 深信服 AD / 深信服 AF 原生 API 见 [`waf-native-deploy.md`](waf-native-deploy.md)；全部适配器一键脚本索引见 [`waf-quickstart.md`](waf-quickstart.md)。

## 1. 总体架构

```
Internet
  -> Edge Router (OpenResty, fail-open)
       |-- normal -> WAF upstream -> real business
       `-- steer  -> AgentCapture honeypot (:48777)
WAF logs/events -> POST /api/waf/events -> AgentCapture Event
                                       -> login failures >= threshold
                                       -> edge_blocks(action=steer, meta.target)
Edge Router -> POST /api/edge/decision -> allow/challenge/block/steer
```

社区版有两种执行方式：

1. **适配已有 WAF/防火墙（推荐，无新增入口）**：WAF 直接对外；AgentCapture 旁路接收日志并下发策略。雷池 SafeLine 通过 OpenAPI 原生完成封禁和按 IP 牵引，不需要额外 Edge。
2. **Edge Router 模式（可选）**：Edge 在 WAF 前做决策，适合需要让被 steer IP 完全绕过 WAF 进入蜜罐的场景；决策接口异常时 fail-open 到 WAF 上游。

- 正常业务始终经过原 WAF；WAF 日志只用于发现/画像/触发。
- 雷池开源版站点只有单 `upstream` + `location ^~ /`；封禁走 `/api/open/policy`，按 IP 透明牵引通过站点 `custom_location` 写入（SafeLine CE 9.2.7 内部接口，升级需复验）。
- 被 steer 的 IP 仍会经过 SafeLine WAF 检测：普通登录/页面请求进入蜜罐，SQLi 等攻击请求仍会被 SafeLine 拦截。

## 2. 适配器能力矩阵

| 适配器 | 类型 | 日志接入 | 配置产物 | 执行/联动 | 主要限制 |
|---|---|---|---|---|---|
| `safeline` | 反向代理 WAF | OpenAPI `/api/open/records`、Syslog JSON、DetectLog JSON、访问日志（登录失败） | 站点说明 + 原生 OpenAPI 配置 + 可选 Edge Router | **原生 OpenAPI**：`/api/open/policy` 封禁 + `custom_location` 按 IP 牵引；或 Edge Decision steer | `custom_location` 为 CE 9.2.7 内部接口；被 steer IP 仍经过 WAF 检测 |
| `modsecurity` | SecLang WAF | JSON audit log（`SecAuditLogFormat JSON`） | SecLang + CRS 配置 | Edge Router / 连接器 | 无内置 challenge/动态上游 |
| `coraza` | SecLang WAF | JSON/JsonLegacy/OCSF、Syslog、HTTPS | SecLang + 连接器说明 | Edge Router / 连接器 | 插件需编译期 Go 扩展 |
| `bunkerweb` | Nginx WAF 平台 | ModSecurity JSON audit log / Lua log hook | 环境变量 + 自定义 Lua 插件示例 | Edge Router / BunkerWeb 插件 | 原生 webhook 仅 markdown 且无鉴权 |
| `crowdsec` | IPS/行为引擎 | HTTP notification / LAPI alerts | notification YAML + bouncer 说明 | bouncer / Edge Router | 不是代理/WAF，需独立执行组件 |
| `samwaf` | 反向代理 WAF | 原生 OpenAPI 攻击日志 + WebLog JSON（Kafka/日志文件） | Kafka/日志文件 JSON 模板 + 接入命令 | **原生 API 封禁**（IP 黑名单）；steer 降级封禁；Edge Router 透明牵引 | Webhook 模板只有摘要变量；无按 IP 上游重写接口 |
| `btwaf` | OpenResty+Lua WAF | 原生签名 API `/api/report/attack_report_log`、Syslog UDP JSON | Syslog 配置 + API 签名说明 | **原生 API 封禁**（IP 黑名单）+ 自定义规则 302 牵引；Edge Router 透明牵引 | 报表 API 需签名+IP 白名单；302 会改变 URL |
| `uuwaf` | Nginx+LuaJIT WAF | 原生 REST API `/api/v1/logs`、Lua 插件 `log_post_filter` JSON | 插件示例 + 接入命令 | **原生 API 托管 Lua 规则**（403 封禁 / 302 牵引）；Edge Router 透明牵引 | 302 会改变 URL；托管规则名固定 `agentcapture-native` |
| `sangfor_ad` | 负载均衡 / ADC | Syslog（服务/告警日志，shipper 转发）；原生 API 不提供攻击日志查询 | Syslog 转发说明 + 接入命令 | **原生 REST API**：ACL 封禁（`agentcapture-block-*`）+ 按源 IP DNAT 牵引（`agentcapture-steer-*` → 蜜罐上游） | 需 AD 7.x REST API 与账号权限；DNAT 为按源 IP 全端口牵引 |
| `sangfor_af` | 下一代防火墙 | Syslog（防火墙日志，shipper 转发）；原生 API 不提供攻击日志查询 | Syslog 转发说明 + 接入命令 | **原生 REST API**：黑白名单封禁（描述前缀 `agentcapture:`）；steer 降级为封禁 | 无按源 IP 透明牵引接口；OpenAPI 开放范围随版本/授权不同 |
| `generic` | 通用 | 标准化 JSON | Edge Router + 通用接入 | Edge Router | 需采集器按统一字段推送 |

## 3. 日志接入 `POST /api/waf/events`

鉴权：`X-WAF-Token` / `X-Edge-Token` / `X-Node-Token`；token 取 `WAF_INGEST_TOKEN`，为空回退 `NODE_AUTH_TOKEN`。

```json
{
  "adapter": "safeline",
  "dry_run": false,
  "events": [
    {
      "detect_log": {
        "src_ip": "203.0.113.20",
        "host": "oa.example.com",
        "url_path": "/admin",
        "method": "POST",
        "status_code": 401,
        "attack_type": "暴力破解",
        "action": "deny",
        "rule_id": "m_rule/10001"
      }
    }
  ]
}
```

也支持 `event` 单个对象、`syslog` 字符串数组和 `dry_run: true`（只返回归一化结果，不落库、不封禁）。

批量上限 `WAF_MAX_BATCH`（默认 200）。

### 归一化字段

`src_ip`、`host`、`path`、`query`、`method`、`status_code`、`headers`、`user_agent`、`rule_id`、`attack_type`、`action`（block/challenge/allow）、`message`、`timestamp`、`is_login_failure`。

### 登录爆破判定

满足任一条件记为 `waf_login_failure`：

- 事件显式 `login_failure` / `is_login_failure`；
- 路径命中 `WAF_LOGIN_PATHS`（默认 `/admin,/login,/signin,/wp-login.php,/user/login,/api/login,/oauth/token`）且状态码为 401/403/429；
- 规则/攻击类型/消息包含 brute/login/爆破/暴力破解/撞库 等关键词，且命中登录路径或 401/403/429。

同一 IP 在 `WAF_BRUTEFORCE_WINDOW_SECONDS` 内达到 `WAF_BRUTEFORCE_THRESHOLD` 后：

- 自动写入 `edge_blocks`：`action=steer`（配置了 `WAF_LURE_TARGET` 或 `EDGE_STEER_TARGET`）或 `block`（未配置目标时降级）；
- `meta_json` 携带 `host`、`path`、`adapter`、`target`、`pool`；
- `/api/edge/decision` 对该 IP 返回 `decision=steer` 与 `steer.target`。

## 4. 适配器配置示例

### 4.1 雷池 SafeLine（原生适配，推荐）

```text
Internet -> SafeLine site (upstream = real business) -> real OA
                 |  OpenAPI: records / policy / nginx_config
                 `-> AgentCapture (control plane + honeypot)
                        `-- steer IP -> proxy_pass honeypot (same URL/host)
```

1. 在 SafeLine 控制台为 `oa.example.com` 建站，上游保持真实业务；
2. 在 SafeLine 控制台生成 OpenAPI Token（`X-SLCE-API-TOKEN`）；
3. 在 AgentCapture `/admin/waf-integrations` →「雷池 SafeLine 原生对接」填入管理地址、Token、站点 ID、蜜罐上游并启用；
4. AgentCapture 后台线程会：
   - 轮询 `GET /api/open/records` 拉取攻击记录并写入 `waf_event`；
   - 登录失败达到阈值后创建 `edge_blocks`：
     - `action=steer`：更新站点 `PUT /api/open/site/{id}/nginx_config` 的 `custom_location`，写入 `if ($remote_addr = "<IP>") { proxy_pass <honeypot>; }`，同一 IP 后续请求透明进入蜜罐；
     - `action=block`：调用 `POST /api/open/policy` 创建 `src_ip eq <IP>` 的 deny 规则；
   - 块过期/撤销后自动移除 `custom_location` 托管块和对应 policy；
5. 登录失败 401 不会进入 SafeLine detect log，需要开启站点访问日志并把 401 行转发到 `/api/waf/events`（`scripts/waf_log_shipper.py --adapter safeline` 或自定义采集器）；
6. 可选：如仍使用 Edge Router，参考配置生成器里的 `edge_router` 片段。

注意：

- `custom_location` 是 SafeLine CE 9.2.7 的内部接口，升级 SafeLine 前需复验；
- `if ($remote_addr = ...)` 在 rewrite 阶段匹配，要求 SafeLine 直接面对客户端（前面不要有 CDN/代理）；如果前面有代理，需改为匹配真实 IP 并验证 real_ip 时机；
- 被 steer 的 IP 仍会经过 SafeLine 的 WAF 检测：普通请求进蜜罐，SQLi 等攻击请求仍会被 SafeLine 403；
- 如需要被 steer IP 完全绕过 WAF 进入蜜罐，使用可选的 Edge Router 模式。

### 4.2 ModSecurity / Coraza

```apache
SecRuleEngine DetectionOnly
SecAuditEngine RelevantOnly
SecAuditLogFormat JSON
SecAuditLogType Serial
SecAuditLog /var/log/modsecurity/audit.json
SecAuditLogParts ABCFHZ
SecRule REQUEST_URI "@rx ^/(admin|login|signin)(/|$)" \
  "id:900100,phase:2,pass,log,msg:'AgentCapture login endpoint observation'"
```

- 使用 JSON audit log，按行/批次 ship 到 `/api/waf/events`；
- Coraza 使用相同的 SecLang 思路，按所选 formatter（JSON/JsonLegacy/OCSF）归一化；
- 路由/steer 由连接器 + Edge Router 完成。

### 4.3 BunkerWeb

```text
USE_MODSECURITY=yes
MODSECURITY_SEC_RULE_ENGINE=DetectionOnly
MODSECURITY_SEC_AUDIT_ENGINE=RelevantOnly
MODSECURITY_SEC_AUDIT_LOG=/var/log/bunkerweb/modsec_audit.log
MODSECURITY_SEC_AUDIT_LOG_FORMAT=JSON
```

- 结构化日志优先用 ModSecurity JSON audit log；
- 需要动态决策时写自定义 Lua 插件：`access` 调 `/api/edge/decision`，`log` 输出结构化 JSON；
- 原生 webhook 只发 markdown 且无鉴权，不推荐直接作为结构化事件源。

### 4.4 CrowdSec

```yaml
name: agentcapture_waf
type: http
url: http://ac:4877/api/waf/events
method: POST
headers:
  Content-Type: application/json
  X-WAF-Token: <WAF_INGEST_TOKEN>
format: |
  {{ range . }}
  {"adapter":"crowdsec","events":[{{ . | toJson }}]}
  {{ end }}
```

- 在 profile 的 `notifications` 中加入 `agentcapture_waf`；
- 使用 Nginx/OpenResty bouncer 或自定义 remediation 执行封禁/挑战；
- Edge Router 负责按 AgentCapture 决策动态 steer。

### 4.5 SamWaf

SamWaf 的 WebLog 字段与 AgentCapture 归一化字段高度一致（`src_ip`、`host`、`url`、`raw_query`、`method`、`status_code`、`user_agent`、`action`、`rule`、`risk_level`、`create_time`、`req_uuid`）。推荐用 Kafka 日志导出或日志文件自定义 JSON 模板输出 WebLog JSON：

```json
{"src_ip":"${src_ip}","host":"${host}","url":"${url}","raw_query":"${raw_query}","method":"${method}","status_code":${status_code},"user_agent":"${user_agent}","action":"${action}","rule":"${rule}","risk_level":${risk_level},"create_time":"${create_time}","req_uuid":"${req_uuid}"}
```

```bash
python3 scripts/waf_log_shipper.py --adapter samwaf --file /var/log/samwaf/weblog.jsonl \
  --url http://ac:4877/api/waf/events --token "$WAF_INGEST_TOKEN"
```

- `action` 为 `阻止/拦截/封禁` 归一化为 `block`，`放行/通过` 归一化为 `allow`；
- `rule`（如“SQL注入”“暴力破解”）映射为 `attack_type` 与 `message`；
- 通用 Webhook 通知模板只暴露 `Title/Content/Time/MessageType/Severity/ServerName`，结构化接入优先 Kafka/日志文件 JSON；
- 需要透明牵引时在 SamWaf 前置 Edge Router（正常流量到 SamWaf，`steer` 到蜜罐）。

### 4.6 堡塔云 WAF（BT-WAF）

BT-WAF 的 `totla_log` 行（Syslog UDP JSON）或攻击报表 API 记录包含：`ip`、`server_name`、`uri`、`request_uri`、`method`、`action`、`risk_type`、`filter_rule`、`user_agent`、`time`、`host`、`http_log_path`。

1. 在 BT-WAF 设置中开启 Syslog，指向日志采集端的 UDP 端口；采集端按行读取 JSON 并转发；
2. 或调用攻击报表 API `POST https://<btwaf>:8379/api/report/attack_report_log`（请求头 `waf_request_time`、`waf_request_token = md5(time + md5(api_sk))`，并在 WAF API 设置中配置 IP 白名单）。

```bash
python3 scripts/waf_log_shipper.py --adapter btwaf --file /var/log/btwaf/syslog.jsonl \
  --url http://ac:4877/api/waf/events --token "$WAF_INGEST_TOKEN"
```

- `ip` -> `src_ip`，`server_name`/`host` -> `host`，`uri`/`request_uri` -> `path`/`query`；
- `action` 数字非零或 `deny/block` -> `block`；
- `risk_type` -> `attack_type`，`filter_rule` -> `rule_id`，`time` 保留为时间戳；
- 透明牵引由前置 Edge Router 完成。

### 4.7 南墙 uuWAF

uuWAF 原生攻击日志主要写数据库；结构化接入推荐自定义 Lua 插件在 `log_post_filter(waf)` 中推送 JSON（字段：`rule_id`、`ip`、`host`、`url`、`data`、`req`、`country`、`province`、`city`、`create_at`）：

```lua
local http = require "resty.http"
local log = require("waf.log")
function _M.log_post_filter(waf)
  if not waf.msg then return end
  local info = { rule_id = waf.rule_id, ip = waf.ip, host = waf.host, url = waf.reqUri,
                 data = log.utf8(waf.msg), req = log.utf8(log.getReq()), create_at = ngx.localtime() }
  local httpc = http.new(); httpc:set_timeout(300)
  httpc:request_uri("http://ac:4877/api/waf/events", {
    method = "POST",
    body = log.encodeJson({ adapter = "uuwaf", events = { info } }),
    headers = { ["Content-Type"] = "application/json", ["X-WAF-Token"] = os.getenv("WAF_INGEST_TOKEN") or "" },
  })
end
```

- `ip` -> `src_ip`，`host` -> `host`，`url` -> `path`/`query`，`rule_id` -> `rule_id`；
- `data`（`waf.msg`）映射为 `message`/`attack_type`；未显式提供 `action` 时按攻击事件归一化为 `block`；
- `req` 原始 HTTP 请求用于补全 `method`/`user_agent`/`Host`；
- 也可以把 JSON 行写入文件后使用 `scripts/waf_log_shipper.py --adapter uuwaf` 转发；透明牵引由 Edge Router 完成。

### 4.8 Edge Router（OpenResty）

`/admin/waf-integrations` 会生成完整配置，关键点：

- `upstream waf_upstream`：WAF 入口；
- `upstream ac_honeypot`：AgentCapture 欺骗面；
- `access_by_lua_block` 调 `/api/edge/decision`，超时 80ms，异常直接 `return`（fail-open 到 WAF）；
- `decision=steer` 时 `ngx.exec("@ac_honeypot")`；`block` 返回 403；
- 透传 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`。

## 5. 管理页

`/admin/waf-integrations`（导航：蜜罐管理 → WAF 适配）：

- 适配器卡片（含雷池、SamWaf、BT-WAF、uuWAF、深信服 AD、深信服 AF、ModSecurity/CRS、Coraza、BunkerWeb、CrowdSec、generic）与能力/限制；
- 原生 API 对接面板：雷池 SafeLine、SamWaf、BT-WAF、uuWAF、深信服 AD、深信服 AF（地址/站点或命名空间/账号密码或 Token/蜜罐上游/轮询/同步/测试连接/立即同步）；
- 一键配置脚本：`scripts/setup_waf.sh`（见 [`waf-quickstart.md`](waf-quickstart.md)）；
- 配置生成器：域名、业务上游、WAF 上游、蜜罐上游、Edge Decision 地址、登录路径 → Edge Router / WAF 配置 / 日志转发 / 验证命令；
- 日志接入与登录爆破设置（阈值、窗口、TTL、目标、登录路径、启用/自动 steer）；
- 接入端点、鉴权头、测试事件（dry-run）、最近 WAF 事件。

## 6. 社区版与 Pro 边界

社区版：适配器框架、配置生成、日志接入、登录爆破检测、Edge steer/封禁、管理页、日志转发脚本、测试。

留给 Pro/后续：HA/多活编排、多租户/SSO、拟真 OA 模板与自动登录诱捕、SafeLine 管理 API 全量 CRUD、商业支持、WAF 侧主动推送封禁。
