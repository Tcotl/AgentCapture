# WAF 适配（社区版）

AgentCapture 社区版不内置 WAF 引擎，而是适配企业已经部署的 WAF/网关：

- **雷池 SafeLine WAF**（反向代理 WAF）
- **ModSecurity + OWASP CRS**（SecLang 引擎）
- **Coraza**（SecLang 引擎，Caddy/Traefik/Envoy/Nginx 连接器）
- **BunkerWeb**（Nginx + WAF 平台）
- **CrowdSec**（IPS / 行为引擎）
- **generic**（任意 WAF/网关，标准化 JSON 接入）

社区版提供：适配器元数据、Edge Router / WAF / 日志转发 / 验证配置生成、WAF 日志接入、登录爆破检测、Edge steer/封禁联动、`/admin/waf-integrations` 管理页和 `scripts/waf_log_shipper.py`。

> Pro 的 HA/多活编排、多租户、SSO、拟真 OA 模板、SafeLine 管理 API 全量 CRUD 不在社区版范围内。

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

- 正常业务始终经过原 WAF；Edge 决策超时/异常默认 fail-open 到 WAF 上游。
- WAF 日志只用于发现/画像/触发；动态分流由 Edge Router 执行。
- 雷池开源版站点只有单 `upstream` + `location ^~ /`，因此**不要**尝试在雷池里按路径做蜜罐分流；把 Edge Router 放在雷池前面。
- 不要手改雷池 `tengine` 生成的站点配置，它由管理面维护。

## 2. 适配器能力矩阵

| 适配器 | 类型 | 日志接入 | 配置产物 | 执行/联动 | 主要限制 |
|---|---|---|---|---|---|
| `safeline` | 反向代理 WAF | Syslog JSON / DetectLog JSON / `/api/open/events` | 站点/观察模式说明 + Edge Router | Edge Decision steer | CE 单 upstream，无原生 Edge API |
| `modsecurity` | SecLang WAF | JSON audit log（`SecAuditLogFormat JSON`） | SecLang + CRS 配置 | Edge Router / 连接器 | 无内置 challenge/动态上游 |
| `coraza` | SecLang WAF | JSON/JsonLegacy/OCSF、Syslog、HTTPS | SecLang + 连接器说明 | Edge Router / 连接器 | 插件需编译期 Go 扩展 |
| `bunkerweb` | Nginx WAF 平台 | ModSecurity JSON audit log / Lua log hook | 环境变量 + 自定义 Lua 插件示例 | Edge Router / BunkerWeb 插件 | 原生 webhook 仅 markdown 且无鉴权 |
| `crowdsec` | IPS/行为引擎 | HTTP notification / LAPI alerts | notification YAML + bouncer 说明 | bouncer / Edge Router | 不是代理/WAF，需独立执行组件 |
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

### 4.1 雷池 SafeLine

```text
Edge Router (TLS, OpenResty) -> SafeLine site (upstream = real business) -> real OA
```

- 在 SafeLine 控制台为 `oa.example.com` 建站，上游保持真实业务；
- 在 SafeLine 策略组中将登录路径的爆破规则设为观察/放行，避免 WAF 403 早于假登录；
- 在 SafeLine 开启 Syslog JSON 或使用 `GET /api/open/events`（`X-SLCE-API-TOKEN`）；
- 用 `scripts/waf_log_shipper.py --adapter safeline` 或直接 POST 到 `/api/waf/events`；
- Edge Router 的 WAF 上游指向 SafeLine 入口。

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

### 4.5 Edge Router（OpenResty）

`/admin/waf-integrations` 会生成完整配置，关键点：

- `upstream waf_upstream`：WAF 入口；
- `upstream ac_honeypot`：AgentCapture 欺骗面；
- `access_by_lua_block` 调 `/api/edge/decision`，超时 80ms，异常直接 `return`（fail-open 到 WAF）；
- `decision=steer` 时 `ngx.exec("@ac_honeypot")`；`block` 返回 403；
- 透传 `Host`、`X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`。

## 5. 管理页

`/admin/waf-integrations`（导航：蜜罐管理 → WAF 适配）：

- 5 类适配器卡片与能力/限制；
- 配置生成器：域名、业务上游、WAF 上游、蜜罐上游、Edge Decision 地址、登录路径 → Edge Router / WAF 配置 / 日志转发 / 验证命令；
- 日志接入与登录爆破设置（阈值、窗口、TTL、目标、登录路径、启用/自动 steer）；
- 接入端点、鉴权头、测试事件（dry-run）、最近 WAF 事件。

## 6. 社区版与 Pro 边界

社区版：适配器框架、配置生成、日志接入、登录爆破检测、Edge steer/封禁、管理页、日志转发脚本、测试。

留给 Pro/后续：HA/多活编排、多租户/SSO、拟真 OA 模板与自动登录诱捕、SafeLine 管理 API 全量 CRUD、商业支持、WAF 侧主动推送封禁。
