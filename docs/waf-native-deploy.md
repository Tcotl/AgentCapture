# 原生 API 对接部署指南（SafeLine / SamWaf / BT-WAF / uuWAF / 深信服 AD / 深信服 AF）

社区版为雷池 SafeLine 以及 SamWaf、堡塔云 WAF（BT-WAF）、南墙 uuWAF、深信服 AD 应用交付（负载均衡）、深信服 AF 下一代防火墙提供原生 API 对接：AgentCapture 后台线程直接调用设备管理 API，同步封禁/牵引策略；部分设备支持日志拉取，其余通过 Syslog 转发日志。

| 适配器 | 管理 API 鉴权 | 日志拉取 | 原生封禁 | 原生牵引（steer） | 一键配置 |
|---|---|---|---|---|---|
| `safeline` | `X-SLCE-API-TOKEN` | `GET /api/open/records` | `POST /api/open/policy` | 站点 `custom_location` 按 IP 透明 `proxy_pass` 到蜜罐 | `./scripts/setup_waf.sh --adapter safeline ...` |
| `samwaf` | `X-API-Key` | `POST /api/v1/waflog/attack/list` | `POST /api/v1/wafhost/ipblock/add` | API 无按 IP 上游重写，steer 条目降级为封禁；透明牵引需 Edge Router | `./scripts/setup_waf.sh --adapter samwaf ...` |
| `btwaf` | `waf_request_time` + `waf_request_token` 签名 | `POST /api/report/attack_report_log` | `POST /api/limit/set_ip`（IP 黑名单） | 自定义规则按 IP 302 跳转蜜罐（URL 会变化） | `./scripts/setup_waf.sh --adapter btwaf ...` |
| `uuwaf` | `Api-Token` | `POST /api/v1/logs` | 托管 Lua 规则 `agentcapture-native` 返回 403 | 同一规则对牵引 IP 返回 `waf.redirect(..., 302)` | `./scripts/setup_waf.sh --adapter uuwaf ...` |
| `sangfor_ad` | `POST /api/ad/v3/login`（`session_id` Cookie）或 `x-token-sangforad` | Syslog 转发（`--adapter sangfor_ad`） | ACL `agentcapture-block-<IP>`（DENY） | DNAT `agentcapture-steer-<IP>` 按源 IP 透明牵引到蜜罐上游 | `./scripts/setup_waf.sh --adapter sangfor_ad ...` |
| `sangfor_af` | `POST /api/v1/namespaces/{ns}/login`（`token` Cookie/Header） | Syslog 转发（`--adapter sangfor_af`） | 黑白名单 `type=BLACK`（描述前缀 `agentcapture:`） | 无按源 IP 透明牵引接口，steer 条目降级为封禁 | `./scripts/setup_waf.sh --adapter sangfor_af ...` |

> SafeLine 的完整部署流程（站点、OpenAPI Token、访问日志、custom_location）见 [`safeline-native-deploy.md`](safeline-native-deploy.md)。
>
> 所有适配器（包括 ModSecurity/CRS、Coraza、BunkerWeb、CrowdSec、generic）的日志接入与配置产物见 [`waf-integrations.md`](waf-integrations.md) 和 [`waf-quickstart.md`](waf-quickstart.md)。

## 0. 通用准备

1. AgentCapture 已部署并可访问控制台（VPS 默认 `http://<host>:4877/ac-ops/`，本地 Docker 默认 `http://127.0.0.1:8000/agentcapture/`）。
2. 在 WAF 控制台生成 API Token/Key，并允许 AgentCapture 所在主机访问 WAF 管理端口。
3. 准备蜜罐上游地址（如 O2OA 拟真蜜罐 `http://<host>:48778`，或蜜罐平面 `http://<host>:48777`）。
4. 使用一键脚本或页面 `/admin/waf-integrations` →「其他 WAF 原生对接」保存设置；令牌只保存在 AgentCapture 服务端，不回显。

```bash
# 交互式向导（不带参数运行，逐项输入）
./scripts/setup_waf.sh

# 或直接传入参数（示例：SamWaf）
./scripts/setup_waf.sh --adapter samwaf \
  --ac-url http://127.0.0.1:4877 \
  --base-url http://127.0.0.1:26666 \
  --site oa.example.com \
  --api-token "$SAMWAF_API_KEY" \
  --honeypot-upstream http://127.0.0.1:48778 \
  --output-dir ./waf-onboarding/samwaf
```

脚本会：
- 登录 AgentCapture 控制台（自动探测 `/ac-ops`、`/agentcapture` 等安全路径）；
- 保存对应原生适配器设置并启用轮询/同步；
- 调用测试连接与立即同步接口；
- 生成配置产物到 `--output-dir`：`edge_router.conf`、`waf_config.conf`、`log_forwarding.txt`、`native_enforcement.txt`、`verify.sh`。

---

## 1. SamWaf 原生对接

### 1.1 在 SamWaf 生成 API Key

1. 登录 SamWaf 管理台（默认 `http://<host>:26666`）。
2. 打开开放平台/API Key 管理，生成 API Key；如设置了 IP 白名单，将 AgentCapture 出口 IP 加入白名单。
3. 确认 AgentCapture 能访问 SamWaf 管理端口。

### 1.2 字段

| 字段 | 说明 | 示例 |
|---|---|---|
| 管理地址 | SamWaf 管理台地址 | `http://127.0.0.1:26666` |
| 站点 / Host Code | SamWaf 站点 `host`（域名）或 `host_code` | `oa.example.com` |
| API Key | `X-API-Key` | `$SAMWAF_API_KEY` |
| 蜜罐上游 | 牵引目标；SamWaf 原生无按 IP 重写，steer 降级为封禁 | `http://127.0.0.1:48778` |

### 1.3 使用的 API

- `POST /api/v1/wafhost/host/list`：解析域名对应的 `host_code`。
- `POST /api/v1/waflog/attack/list`：按 `host_code` + 时间范围增量拉取攻击日志，写入 `waf_event`。
- `POST /api/v1/wafhost/ipblock/list`、`POST /api/v1/wafhost/ipblock/add`、`GET /api/v1/wafhost/ipblock/del`：维护托管 IP 黑名单（备注前缀 `agentcapture:`）。

### 1.4 封禁与牵引边界

- **原生封禁**：有效 `EdgeBlockEntry`（`block` 或 `steer`）会写入 SamWaf IP 黑名单；到期/撤销后自动删除托管条目。
- **牵引**：SamWaf 没有按 IP 动态改写上游的 API，因此原生同步将 `steer` 条目降级为封禁。需要透明牵引时，在 SamWaf 前置 Edge Router（Edge 先做 `/api/edge/decision`，`steer` 直接进蜜罐，正常流量到 SamWaf）。

### 1.5 一键配置

```bash
./scripts/setup_waf.sh --adapter samwaf \
  --ac-url http://127.0.0.1:4877 \
  --base-url http://127.0.0.1:26666 \
  --site oa.example.com --api-token "$SAMWAF_API_KEY" \
  --honeypot-upstream http://127.0.0.1:48778
```

验证：`/admin/waf-integrations` 显示 SamWaf 设置已保存；点击「测试连接」返回 host 列表；「立即同步」返回 `block_ips`/`steer_ips`/`added`；SamWaf 黑名单出现 `agentcapture:` 备注条目。

---

## 2. 堡塔云 WAF（BT-WAF）原生对接

### 2.1 在 BT-WAF 开启 API

1. 登录 BT-WAF 管理台（默认 `https://<host>:8379`）。
2. 在「WAF 设置 → API 接口」中启用 API，获取接口密钥（API SK），并在 API 访问白名单中加入 AgentCapture 出口 IP。
3. 确保 AgentCapture 主机时间与 BT-WAF 时间差小于 2 分钟（签名 `waf_request_token = md5(time + md5(api_sk))` 要求）。

### 2.2 字段

| 字段 | 说明 | 示例 |
|---|---|---|
| 管理地址 | BT-WAF 管理台地址 | `https://127.0.0.1:8379` |
| 站点域名 | BT-WAF 的 `server_name`（多个用逗号分隔） | `oa.example.com` |
| API 密钥 | API SK | `$BTWAF_API_SK` |
| 蜜罐上游 | 牵引跳转目标 | `http://127.0.0.1:48778` |

### 2.3 使用的 API

- `POST /api/report/attack_report_log`：拉取拦截日志（`totla_log` 行），写入 `waf_event`。
- `POST /api/limit/get_ip` / `set_ip` / `del_data`：维护 IP 黑名单（`types=1`，备注前缀 `agentcapture:`）。
- `POST /api/customize/list` / `create` / `remove`：维护 `agentcapture-steer-<IP>` 自定义规则（`src=3`，条件 `ip eq <IP>`，动作 302 跳转蜜罐）。

### 2.4 封禁与牵引边界

- **原生封禁**：`block` 条目写入 BT-WAF IP 黑名单，到期/撤销自动删除。
- **原生牵引**：`steer` 条目创建自定义重定向规则，命中 IP 返回 302 到蜜罐。该方式会改变 URL（跳到蜜罐地址），不是透明反向代理；如需保留原始 URL/Host，请配合 Edge Router。
- 自定义规则会同步写入 BT-WAF 配置并触发其规则重载；生产环境请先在测试站点验证规则优先级。

### 2.5 一键配置

```bash
./scripts/setup_waf.sh --adapter btwaf \
  --ac-url http://127.0.0.1:4877 \
  --base-url https://127.0.0.1:8379 \
  --site oa.example.com --api-token "$BTWAF_API_SK" \
  --honeypot-upstream http://127.0.0.1:48778
```

---

## 3. 南墙 uuWAF 原生对接

### 3.1 获取 Api-Token

1. 登录 uuWAF 控制台（默认 `https://<host>:4443`）。
2. 在「系统设置」中复制 `Api-Token`。
3. 确认 AgentCapture 能访问 uuWAF 控制台端口。

### 3.2 字段

| 字段 | 说明 | 示例 |
|---|---|---|
| 管理地址 | uuWAF 控制台地址 | `https://127.0.0.1:4443` |
| 站点域名 | 可选，用于日志过滤/标识 | `oa.example.com` |
| Api-Token | `Api-Token` 请求头 | `$UUWAF_API_TOKEN` |
| 蜜罐上游 | 牵引跳转目标 | `http://127.0.0.1:48778` |

### 3.3 使用的 API

- `POST /api/v1/logs`：分页拉取攻击日志，写入 `waf_event`。
- `GET /api/v1/rules`、`POST /api/v1/rules`、`PUT /api/v1/rules`、`DELETE /api/v1/rules/{id}`：维护托管 Lua 规则 `agentcapture-native`。

规则内容示例（由 AgentCapture 自动生成）：

```lua
local blocked = {
  ["203.0.113.10"] = true,
}
local steered = {
  ["203.0.113.11"] = "http://127.0.0.1:48778",
}
local ip = waf.ip
if blocked[ip] then
  return waf.RULE_BLOCK, "agentcapture native block"
end
local target = steered[ip]
if target then
  return waf.redirect(target, 302)
end
return false
```

### 3.4 封禁与牵引边界

- **原生封禁**：`block` 条目进入 `blocked` 表，命中返回 403。
- **原生牵引**：`steer` 条目进入 `steered` 表，命中返回 302 跳转到蜜罐（URL 会变化；透明牵引用 Edge Router）。
- 规则名固定为 `agentcapture-native`；请勿在 uuWAF 控制台手工修改同名规则，否则会被下一次同步覆盖。无有效条目时托管规则会被删除。

### 3.5 一键配置

```bash
./scripts/setup_waf.sh --adapter uuwaf \
  --ac-url http://127.0.0.1:4877 \
  --base-url https://127.0.0.1:4443 \
  --site oa.example.com --api-token "$UUWAF_API_TOKEN" \
  --honeypot-upstream http://127.0.0.1:48778
```

---

## 4. 深信服 AD 应用交付（负载均衡）原生对接

### 4.1 接口依据与认证

基于深信服 AD RESTful API（v3，接口文档 v7.0.21）：

- 基础路径：`https://<AD 管理地址>/api/ad/v3`
- 登录：`POST /api/ad/v3/login`，Body `{"username":"<账号>","password":"<密码>"}`，响应返回 `Set-Cookie: session_id=...`；后续请求携带 `Cookie: session_id=...`
- API Token：请求头 `x-token-sangforad: <token>`（与账号密码二选一，页面可只填账号密码）
- 会话失效时适配器自动重新登录一次。

### 4.2 使用的 API

| 用途 | 方法与路径 | 说明 |
|---|---|---|
| 版本/连通性 | `GET /api/ad/v3/version` | 测试连接读取系统版本 |
| 虚拟服务列表 | `GET /api/ad/v3/slb/virtual-service/` | 测试连接返回前 10 个虚拟服务名 |
| ACL 封禁 | `GET/POST /api/ad/v3/net/acl/`、`DELETE /api/ad/v3/net/acl/{name}` | 源地址 IP、目的 ALL、协议 ALL、`policy: DENY` |
| DNAT 牵引 | `GET/POST /api/ad/v3/net/dnat/`、`DELETE /api/ad/v3/net/dnat/{name}` | 按源 IP 匹配，`dnat_process.translated_address` 指向蜜罐 IP、`translated_ports` 指向蜜罐端口 |

### 4.3 字段

| 字段 | 说明 | 示例 |
|---|---|---|
| 管理地址 | AD 管理口地址（可带 `/api/ad/v3` 后缀） | `https://10.0.0.10` |
| 管理账号 / 密码 | AD 管理员账号与密码（需允许网络/SLB 配置 API） | `admin` / `$AD_PASSWORD` |
| API Token（可选） | `x-token-sangforad`；留空则用账号密码登录 |  |
| 入接口链路（`site`） | 逗号分隔的入接口链路，写入 ACL/DNAT 的 `inbound_links`；留空默认 `ALL` | `WAN_1` 或 `WAN_1,WAN_2` |
| 蜜罐上游 | steer 目标（`http://<蜜罐IP>:<端口>`）；为空时 steer 降级为 ACL 封禁 | `http://10.0.0.20:48778` |

### 4.4 封禁与牵引边界

- **原生封禁**：有效 `block` 条目 → ACL `agentcapture-block-<IP>`（`source_address` 为该 IP，`destination_address: ALL`，`protocol: ALL`，`policy: DENY`）。
- **原生牵引**：有效 `steer` 条目 → DNAT `agentcapture-steer-<IP>`：`source_address` 为该 IP、`destination_address: ALL`、`dnat_process.translated_address` 为蜜罐 IP、`translated_ports` 为蜜罐端口。该牵引在 L3/L4 透明转发，保留原始 Host/path/query；当前适配器使用 `destination_ports: ["ALL"]`（按源 IP 全端口牵引）。
- 无有效蜜罐目标时，`steer` 条目自动降级为 ACL 封禁（摘要中 `steer_fallback_ips` 标出）。
- 条目到期或撤销后，下一次同步自动删除对应的 `agentcapture-block-*` / `agentcapture-steer-*` 对象；请勿手工修改同名对象。
- 日志：AD 原生 API 不提供攻击日志查询，适配器不轮询日志；在 AD「系统设置 → Syslog」将服务/告警日志外发到采集端，由 `scripts/waf_log_shipper.py --adapter sangfor_ad` 转发。

### 4.5 一键配置

```bash
./scripts/setup_waf.sh --adapter sangfor_ad \
  --ac-url http://127.0.0.1:4877 \
  --base-url https://10.0.0.10 \
  --username admin --password "$AD_PASSWORD" \
  --site WAN_1 \
  --honeypot-upstream http://10.0.0.20:48778
```

验证：`/admin/waf-integrations` 显示「深信服 AD 应用交付（负载均衡）」；「测试连接」返回版本与虚拟服务数量；「立即同步」返回 `block_ips`/`steer_ips`/`steer_dnat_ips`；AD 上出现 `agentcapture-block-*` ACL 与 `agentcapture-steer-*` DNAT。

---

## 5. 深信服 AF 下一代防火墙原生对接

### 5.1 接口依据与认证

基于深信服 AF API 文档（AF 8.0.x，`/api/v1/namespaces/{namespace}`）：

- 基础路径：`https://<AF 管理地址>/api/v1/namespaces/<namespace>`（物理系统默认 `public`）
- 登录：`POST /api/v1/namespaces/<namespace>/login`，Body `{"name":"<账号>","password":"<密码>"}`，响应 `data.loginResult.token`
- 后续请求携带 `Cookie: token=<token>`（同时发送兼容旧版本的 `token` 请求头）
- 保活：`GET /api/v1/namespaces/<namespace>/keepalive`；会话失效（code 1003/1012）自动重新登录一次

### 5.2 使用的 API

| 用途 | 方法与路径 | 说明 |
|---|---|---|
| 登录/保活 | `POST .../login`、`GET .../keepalive` | 获取/校验会话 Token |
| 黑白名单列表 | `GET .../whiteblacklist?type=BLACK&_start=0&_length=200` | 分页拉取，按 `description` 前缀识别托管条目 |
| 添加黑名单 | `POST .../whiteblacklist` | `{"url":"<IP>","enable":true,"type":"BLACK","urlType":0,"description":"agentcapture:..."}` |
| 删除黑名单 | `DELETE .../whiteblacklist/{url}` | 到期/撤销后自动删除 |

> 参考：AF 另有「封锁攻击者 IP」接口 `POST /api/batch/v1/namespaces/{namespace}/blockip`（`attack: PLT-HONEYPOT`、`blockTime` 支持 TTL），但该接口无描述字段、不便于按托管前缀做幂等清理，因此适配器默认使用黑白名单（`whiteblacklist`）维护 TTL 同步。

### 5.3 字段

| 字段 | 说明 | 示例 |
|---|---|---|
| 管理地址 | AF 管理口地址（可带 `/api/v1` 后缀） | `https://10.0.0.11` |
| 管理账号 / 密码 | AF 管理员账号与密码（需允许 OpenAPI/配置权限） | `admin` / `$AF_PASSWORD` |
| 会话 Token（可选） | 已登录 Token；留空则用账号密码登录 |  |
| 命名空间（`site`） | AF 命名空间，物理系统默认 `public` | `public` |
| 蜜罐上游 | 仅记录/展示；AF 无按源 IP 透明牵引，steer 降级为封禁 | `http://10.0.0.20:48778` |

### 5.4 封禁与牵引边界

- **原生封禁**：有效 `block` 与 `steer` 条目统一写入 AF 黑白名单（`type: BLACK`），描述为 `agentcapture:block:<rule_id>` 或 `agentcapture:steer:<rule_id>`；到期/撤销后自动删除。
- **牵引**：AF 适配器不支持按源 IP 透明牵引，`steer` 条目降级为封禁（摘要中 `steer_fallback_to_block: true`）。透明牵引请使用 AD 负载均衡（DNAT）或前置 Edge Router。
- 日志：AF 原生 API 文档未提供攻击日志查询接口，适配器不轮询日志；在 AF「系统设置 → 日志设置」把防火墙日志外发到 Syslog 采集端，由 `scripts/waf_log_shipper.py --adapter sangfor_af` 转发。
- 不同 AF 版本/授权对 OpenAPI 的开放范围不同；如「测试连接」返回 401/403 或 404，请确认管理口已开启 API、账号权限与版本支持。

### 5.5 一键配置

```bash
./scripts/setup_waf.sh --adapter sangfor_af \
  --ac-url http://127.0.0.1:4877 \
  --base-url https://10.0.0.11 \
  --username admin --password "$AF_PASSWORD" \
  --site public \
  --honeypot-upstream http://10.0.0.20:48778
```

验证：`/admin/waf-integrations` 显示「深信服 AF 下一代防火墙」；「测试连接」返回命名空间与黑名单数量；「立即同步」返回 `block_ips`/`steer_ips`/`added`/`deleted`；AF 黑白名单出现描述以 `agentcapture:` 开头的条目。

---

## 6. 验证与排障

1. 页面 `/admin/waf-integrations` 各原生适配器卡片显示最近错误/同步摘要；
2. 点击「测试连接」应返回 WAF 站点/规则信息；
3. 点击「立即同步」应返回 `block_ips`/`steer_ips` 及新增/删除数量；
4. 在 WAF 侧确认：
   - SafeLine：policy 名称 `agentcapture-block-<IP>` / `custom_location` 托管块；
   - SamWaf：IP 黑名单备注 `agentcapture:`；
   - BT-WAF：IP 黑名单备注 `agentcapture:` / 自定义规则 `agentcapture-steer-<IP>`；
   - uuWAF：规则列表存在 `agentcapture-native`；
   - 深信服 AD：ACL `agentcapture-block-<IP>`、DNAT `agentcapture-steer-<IP>`；
   - 深信服 AF：黑白名单描述前缀 `agentcapture:`；
5. 触发一次登录失败/攻击，确认 `/admin/waf-integrations` 最近事件出现 `waf_event`/`waf_login_failure`，达到阈值后生成 `edge_blocks` 并下发到 WAF。

常见问题：
- **401/403**：Token/Key/账号密码错误、过期或 IP 不在 WAF API 白名单；深信服设备请确认已开启 OpenAPI/接口权限；
- **BT-WAF 签名失败**：检查服务器时间同步（NTP）；
- **连接超时**：检查 AgentCapture 到 WAF 管理端口的网络/安全组，以及 `verify_tls`（自签证书保持关闭）；
- **steer 不透明**：SamWaf/AF 原生为封禁降级；BT-WAF/uuWAF 原生为 302 跳转；需要保持原始 URL/Host 时请使用 AD 的 DNAT 牵引或 Edge Router 模式；
- **深信服 AD DNAT 影响面**：当前按源 IP 全端口牵引，如需仅牵引 HTTP/HTTPS，请在 AD 上调整 `destination_ports` 或先在小范围验证。
