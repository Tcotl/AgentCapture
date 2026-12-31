# WAF 适配快速索引与一键部署

AgentCapture 社区版支持以下 WAF/网关。原生 API 适配器可直接拉日志、下发封禁/牵引；日志型适配器通过 `POST /api/waf/events` + Edge Router 联动。

| 适配器 | 接入方式 | 详细文档 | 一键部署命令 |
|---|---|---|---|
| `safeline` | 原生 OpenAPI：记录轮询、policy 封禁、custom_location 按 IP 透明牵引 | [`safeline-native-deploy.md`](safeline-native-deploy.md) | `./scripts/setup_waf.sh --adapter safeline --base-url https://<safeline>:9443 --site <site_id> --api-token "$SAFELINE_TOKEN" --honeypot-upstream http://<honeypot>:80` |
| `samwaf` | 原生 OpenAPI：攻击日志、IP 黑名单；steer 降级封禁（透明牵引用 Edge Router） | [`waf-native-deploy.md`](waf-native-deploy.md#1-samwaf-原生对接) | `./scripts/setup_waf.sh --adapter samwaf --base-url http://<samwaf>:26666 --site oa.example.com --api-token "$SAMWAF_KEY" --honeypot-upstream http://<honeypot>:48778` |
| `btwaf` | 原生签名 API：拦截日志、IP 黑名单、自定义规则 302 牵引 | [`waf-native-deploy.md`](waf-native-deploy.md#2-堡塔云-wafbt-waf原生对接) | `./scripts/setup_waf.sh --adapter btwaf --base-url https://<btwaf>:8379 --site oa.example.com --api-token "$BTWAF_API_SK" --honeypot-upstream http://<honeypot>:48778` |
| `uuwaf` | 原生 REST API：攻击日志、托管 Lua 规则（403/302 牵引） | [`waf-native-deploy.md`](waf-native-deploy.md#3-南墙-uuwaf-原生对接) | `./scripts/setup_waf.sh --adapter uuwaf --base-url https://<uuwaf>:4443 --site oa.example.com --api-token "$UUWAF_API_TOKEN" --honeypot-upstream http://<honeypot>:48778` |
| `sangfor_ad` | 深信服 AD REST API（`/api/ad/v3`）：ACL 封禁 + 按源 IP 的 DNAT 牵引；日志走 Syslog | [`waf-native-deploy.md`](waf-native-deploy.md#4-深信服-ad-应用交付负载均衡原生对接) | `./scripts/setup_waf.sh --adapter sangfor_ad --base-url https://<ad>:443 --username admin --password "$AD_PASSWORD" --site WAN_1 --honeypot-upstream http://<honeypot>:48778` |
| `sangfor_af` | 深信服 AF REST API（`/api/v1/namespaces/{ns}`）：黑白名单封禁；steer 降级封禁；日志走 Syslog | [`waf-native-deploy.md`](waf-native-deploy.md#5-深信服-af-下一代防火墙原生对接) | `./scripts/setup_waf.sh --adapter sangfor_af --base-url https://<af>:443 --username admin --password "$AF_PASSWORD" --site public --honeypot-upstream http://<honeypot>:48778` |
| `modsecurity` | JSON audit log → `/api/waf/events`；Edge Router 做 steer | [`waf-integrations.md`](waf-integrations.md#42-modsecurity--coraza) | `./scripts/setup_waf.sh --adapter modsecurity --domain oa.example.com --business-upstream http://<business>:80 --waf-upstream https://<waf>:443 --honeypot-upstream http://<honeypot>:48777` |
| `coraza` | JSON/OCSF audit log 或连接器日志；Edge Router 做 steer | [`waf-integrations.md`](waf-integrations.md#42-modsecurity--coraza) | `./scripts/setup_waf.sh --adapter coraza --domain oa.example.com --business-upstream http://<business>:80 --waf-upstream https://<waf>:443 --honeypot-upstream http://<honeypot>:48777` |
| `bunkerweb` | ModSecurity JSON audit log 或自定义 Lua 插件；Edge Router 做 steer | [`waf-integrations.md`](waf-integrations.md#43-bunkerweb) | `./scripts/setup_waf.sh --adapter bunkerweb --domain oa.example.com --business-upstream http://<business>:80 --waf-upstream https://<waf>:443 --honeypot-upstream http://<honeypot>:48777` |
| `crowdsec` | HTTP notification / LAPI alerts；bouncer + Edge Router | [`waf-integrations.md`](waf-integrations.md#44-crowdsec) | `./scripts/setup_waf.sh --adapter crowdsec --domain oa.example.com --business-upstream http://<business>:80 --waf-upstream https://<waf>:443 --honeypot-upstream http://<honeypot>:48777` |
| `generic` | 标准化 JSON 事件；Edge Router | [`waf-integrations.md`](waf-integrations.md) | `./scripts/setup_waf.sh --adapter generic --domain oa.example.com --business-upstream http://<business>:80 --waf-upstream https://<waf>:443 --honeypot-upstream http://<honeypot>:48777` |

## 一键脚本用法

```bash
# 交互式向导（提示输入适配器、地址、站点、Token、蜜罐上游等）
./scripts/setup_waf.sh

# 直接传参（以 SamWaf 为例）
./scripts/setup_waf.sh --adapter samwaf \
  --ac-url http://127.0.0.1:4877 \
  --base-url http://127.0.0.1:26666 \
  --site oa.example.com --api-token "$SAMWAF_KEY" \
  --honeypot-upstream http://127.0.0.1:48778 \
  --output-dir ./waf-onboarding/samwaf

# 只生成配置产物，不改 AgentCapture 设置
./scripts/setup_waf.sh --adapter modsecurity --domain oa.example.com \
  --business-upstream http://10.0.0.30:80 --waf-upstream https://10.0.0.10:443 \
  --honeypot-upstream http://10.0.0.20:48777 --no-configure
```

常用参数：

- `--adapter`：`safeline|samwaf|btwaf|uuwaf|sangfor_ad|sangfor_af|modsecurity|coraza|bunkerweb|crowdsec|generic`
- `--ac-url`：AgentCapture 地址，默认 `http://127.0.0.1:4877`
- `--console-path`：控制台安全路径（默认自动探测 `/ac-ops`、`/agentcapture`）
- `--admin-user` / `--admin-password`：管理员凭据（也可用环境变量 `ADMIN_USER`/`ADMIN_PASSWORD`，未提供时提示输入）
- `--base-url` / `--site` / `--api-token`：原生 WAF/设备管理地址、站点标识（AD 为入接口链路、AF 为命名空间）、API Token/Key（深信服 AD/AF 可选）
- `--username` / `--password`：深信服 AD/AF 管理账号与密码（二选一与 API Token 配合）
- `--honeypot-upstream`：蜜罐上游
- `--domain` / `--business-upstream` / `--waf-upstream`：配置产物所需业务参数
- `--poll-interval`、`--threshold`、`--window`、`--ttl`：轮询与登录爆破联动参数
- `--output-dir`：配置产物输出目录，默认 `./waf-onboarding/<adapter>`
- `--no-configure`：仅生成配置产物，不修改 AgentCapture 设置

脚本输出：

- `edge_router.conf`：OpenResty Edge Router（fail-open，可选）
- `waf_config.conf`：对应 WAF 的配置片段
- `log_forwarding.txt`：日志转发/采集命令
- `native_enforcement.txt`：原生 API 封禁/牵引说明（原生适配器）
- `verify.sh`：验证命令

## 日志型适配器部署步骤

1. 运行脚本生成 `waf_config.conf` 与 `log_forwarding.txt`；
2. 按 `waf_config.conf` 配置 WAF 输出 JSON 日志；
3. 用 `scripts/waf_log_shipper.py --adapter <key>` 持续转发到 AgentCapture `/api/waf/events`；
4. 如需透明牵引，部署 `edge_router.conf`（Edge Decision 80ms 超时，异常 fail-open 到 WAF 上游）；
5. 在 `/admin/waf-integrations` 查看事件并测试登录爆破联动。

## 排障入口

- 页面：`/admin/waf-integrations`（适配器卡片、原生对接、日志接入、测试事件、最近事件）
- 原生 API 测试/同步：`POST /api/admin/waf-integrations/native/<key>/test|sync`（SafeLine 为 `/api/admin/waf-integrations/safeline/test|sync`）
- 日志接入：`POST /api/waf/events`，鉴权 `X-WAF-Token` / `X-Edge-Token` / `X-Node-Token`
- 服务日志：`docker logs agent-capture-honeypot`（查找 `waf_native` / `safeline` / `waf_integrations` 关键字）
