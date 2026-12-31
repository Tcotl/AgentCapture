# 原生 API 对接部署指南（SafeLine / SamWaf / BT-WAF / uuWAF）

社区版为雷池 SafeLine 以及 SamWaf、堡塔云 WAF（BT-WAF）、南墙 uuWAF 提供原生 API 对接：AgentCapture 后台线程直接调用 WAF 管理 API，拉取攻击日志并同步封禁/牵引策略，无需手工搬运日志。

| 适配器 | 管理 API 鉴权 | 日志拉取 | 原生封禁 | 原生牵引（steer） | 一键配置 |
|---|---|---|---|---|---|
| `safeline` | `X-SLCE-API-TOKEN` | `GET /api/open/records` | `POST /api/open/policy` | 站点 `custom_location` 按 IP 透明 `proxy_pass` 到蜜罐 | `./scripts/setup_waf.sh --adapter safeline ...` |
| `samwaf` | `X-API-Key` | `POST /api/v1/waflog/attack/list` | `POST /api/v1/wafhost/ipblock/add` | API 无按 IP 上游重写，steer 条目降级为封禁；透明牵引需 Edge Router | `./scripts/setup_waf.sh --adapter samwaf ...` |
| `btwaf` | `waf_request_time` + `waf_request_token` 签名 | `POST /api/report/attack_report_log` | `POST /api/limit/set_ip`（IP 黑名单） | 自定义规则按 IP 302 跳转蜜罐（URL 会变化） | `./scripts/setup_waf.sh --adapter btwaf ...` |
| `uuwaf` | `Api-Token` | `POST /api/v1/logs` | 托管 Lua 规则 `agentcapture-native` 返回 403 | 同一规则对牵引 IP 返回 `waf.redirect(..., 302)` | `./scripts/setup_waf.sh --adapter uuwaf ...` |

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

## 4. 验证与排障

1. 页面 `/admin/waf-integrations` 各原生适配器卡片显示最近错误/同步摘要；
2. 点击「测试连接」应返回 WAF 站点/规则信息；
3. 点击「立即同步」应返回 `block_ips`/`steer_ips` 及新增/删除数量；
4. 在 WAF 侧确认：
   - SafeLine：policy 名称 `agentcapture-block-<IP>` / `custom_location` 托管块；
   - SamWaf：IP 黑名单备注 `agentcapture:`；
   - BT-WAF：IP 黑名单备注 `agentcapture:` / 自定义规则 `agentcapture-steer-<IP>`；
   - uuWAF：规则列表存在 `agentcapture-native`；
5. 触发一次登录失败/攻击，确认 `/admin/waf-integrations` 最近事件出现 `waf_event`/`waf_login_failure`，达到阈值后生成 `edge_blocks` 并下发到 WAF。

常见问题：
- **401/403**：Token/Key 错误、过期或 IP 不在 WAF API 白名单；
- **BT-WAF 签名失败**：检查服务器时间同步（NTP）；
- **连接超时**：检查 AgentCapture 到 WAF 管理端口的网络/安全组，以及 `verify_tls`（自签证书保持关闭）；
- **steer 不透明**：SamWaf 原生为封禁降级；BT-WAF/uuWAF 原生为 302 跳转；需要保持原始 URL/Host 时请使用 Edge Router 模式。
