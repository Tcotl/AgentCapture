# SafeLine 原生适配完整部署流程（AgentCapture 社区版）

本文给出一套**不依赖 OpenResty Edge** 的部署流程：雷池 SafeLine 直接作为业务入口，AgentCapture 社区版通过 SafeLine OpenAPI 旁路完成攻击记录采集、登录爆破检测、封禁和按 IP 的蜜罐牵引。

> 当前 VPS 联调环境：SafeLine 管理台 `https://1.14.255.206:9443`，业务验证站点 `http://1.14.255.206:18085`，AgentCapture 控制台 `http://1.14.255.206:4877/ac-ops/`，真实 OA 仅监听 `127.0.0.1:18081`。

## 1. 架构

```text
                         ┌──────────────────────────────┐
公网客户端 ──────────────▶│ SafeLine site (18085/443)     │
                         │  upstream = 真实 OA            │
                         └──────────────┬───────────────┘
                                        │ 正常请求
                                        ▼
                              真实 OA 127.0.0.1:18081
                                        ▲
             SafeLine OpenAPI           │ 被 steer IP 的请求
             records / policy /         │ custom_location proxy_pass
             nginx_config               │
                         ┌──────────────┴───────────────┐
                         │ AgentCapture 社区版（旁路）    │
                         │  - 控制台 4877 /ac-ops        │
                         │  - 蜜罐 127.0.0.1:80 (48777)  │
                         │  - SafeLine 同步线程           │
                         └──────────────────────────────┘
```

- 正常业务流量：公网 → SafeLine → 真实 OA。
- 登录失败达到阈值后：AgentCapture 生成 `steer` 块，SafeLine 站点 `custom_location` 写入按 IP 的 `proxy_pass`，同一 IP 后续请求透明进入 AgentCapture 蜜罐（URL/Host 不变）。
- `block` 动作：AgentCapture 调用 SafeLine `/api/open/policy` 创建 `src_ip eq <IP>` 的 deny 规则。
- 被 steer 的 IP 仍会经过 SafeLine WAF 检测：普通登录/页面请求进蜜罐，SQLi 等攻击请求仍会被 SafeLine 403 拦截。

## 2. 端口与前置条件

| 组件 | 端口 | 暴露范围 | 说明 |
|---|---|---|---|
| SafeLine 管理台 | 9443 (HTTPS) | 管理 IP / VPN（联调环境暂开公网） | 浏览器访问 `https://<host>:9443` |
| SafeLine 业务站点 | 18085（联调）/ 80/443（生产） | 公网 | 反向代理到真实 OA |
| 真实 OA | 18081 | 仅 `127.0.0.1` | 模拟内网业务，不能公网直连 |
| AgentCapture 控制台 | 4877 | 管理 IP / 内网 | `/ac-ops/` |
| AgentCapture 蜜罐 | 80 → 容器 48777 | 仅本机/内网 | SafeLine `custom_location` 的 `proxy_pass` 目标 |

前置条件：

- Linux 主机，Docker + Docker Compose v2；
- 已安装/可拉取 SafeLine CE（联调用 9.2.7）；
- AgentCapture 社区版镜像/代码（含 `safeline_integration.py`，提交 `c031e7b` 及之后）；
- 真实业务系统可被本机访问（如 `127.0.0.1:18081`）；
- 如启用 443，准备域名证书；联调可用自签证书。

## 3. 部署真实 OA（内网，以 O2OA 为例）

联调环境用开源 OA **O2OA**（`o2oa/o2server:9.5.4`）替代静态 mock，容器只绑定 `127.0.0.1:18081:80`，不直接暴露公网。

`/home/ubuntu/o2oa-lab/compose.yaml`：

```yaml
services:
  o2oa:
    image: o2oa/o2server:9.5.4
    container_name: o2oa
    restart: unless-stopped
    ports:
      - "127.0.0.1:18081:80"
    volumes:
      - ./data/config:/opt/o2server/config
      - ./data/local:/opt/o2server/local
      - ./data/mysql:/var/lib/mysql
    entrypoint: ["/bin/bash", "-c"]
    command:
      - |
        set -e
        if [ -z "$$(ls -A /opt/o2server/config)" ]; then
          cp -a /opt/init/opt/o2server/config/. /opt/o2server/config/
          cp -a /opt/init/opt/o2server/local/. /opt/o2server/local/
          cp -a /opt/init/etc/mysql/. /etc/mysql/
          chown -R mysql:mysql /etc/mysql
          cp -a /opt/init/var/lib/mysql/. /var/lib/mysql/
          chown -R mysql:mysql /var/lib/mysql
        fi
        service mysql start
        for i in $$(seq 1 60); do mysqladmin ping --silent && break; sleep 1; done
        cd /opt/o2server
        export MALLOC_ARENA_MAX=1
        exec /opt/o2server/jvm/linux_java11/bin/java \
          -javaagent:/opt/o2server/console.jar -server -Djava.awt.headless=true \
          -Xms512m -Xmx1200m -XX:MinHeapFreeRatio=15 -XX:MaxHeapFreeRatio=30 \
          -Duser.timezone=GMT+08 -XX:+HeapDumpOnOutOfMemoryError \
          -XX:+UnlockExperimentalVMOptions -XX:+EnableJVMCI \
          --module-path=/opt/o2server/commons/module_java11 \
          --upgrade-module-path=/opt/o2server/commons/module_java11/compiler.jar:/opt/o2server/commons/module_java11/compiler-management.jar \
          -jar /opt/o2server/console.jar
```

说明：

- 官方 `start_linux.sh` 默认 `-Xms4g -Xmx4g`，小内存 VPS 上会 OOM；示例用 `-Xms512m -Xmx1200m`，按实际内存调整。
- 首次启动需要初始化 xadmin 密码（8 位以上，含字母、数字、特殊字符 `#?!@$%^&*-`）：
  ```bash
  curl -s -X POST http://127.0.0.1:18081/jaxrs/secret/set \
    -H 'Content-Type: application/json' -d '{"secret":"<strong-password>"}'
  curl -s http://127.0.0.1:18081/jaxrs/server/execute
  # 轮询 /jaxrs/server/execute/status；部署全部 war 后 root 返回 200
  ```
  联调密码保存在 `/home/ubuntu/o2oa-lab/.admin_pw`（0600），不写入文档。
- 启动完成后 `GET /` 返回 meta refresh 到 `./x_desktop/index.html`，登录页为 `/x_desktop/index.html`。
- 登录接口：`POST /x_organization_assemble_authentication/jaxrs/authentication`，JSON `{"credential":"xadmin","password":"..."}`：
  - 成功：HTTP 200，`type=success`，返回 token；
  - 失败：HTTP **500**，`type=error`，`message=用户不存在或者密码错误`。
- 因此 SafeLine 访问日志里 O2OA 登录失败是 `POST ... 500`；日志转发器需要把该路径的 500 也判定为登录失败（见第 6 节）。

验证：

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/
# 期望 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/x_desktop/index.html
# 期望 200
```

> 如果换回其他业务系统，只需把 SafeLine 上游指向其内网地址，并调整 `login_paths` 与日志转发器的失败状态码判定。

## 4. 部署雷池 SafeLine CE

### 4.1 启动

```bash
cd /home/ubuntu/safeline
sudo docker compose up -d
sudo docker ps --format '{{.Names}}\t{{.Status}}' | grep safeline
```

`.env` 至少包含：

```dotenv
SAFELINE_DIR=/home/ubuntu/safeline
POSTGRES_PASSWORD=<strong-random-password>
MGT_PORT=9443
IMAGE_PREFIX=chaitin
IMAGE_TAG=9.2.7
SUBNET_PREFIX=172.28.0
MGT_BOOTSTRAP_WINDOW=0
```

### 4.2 管理台映射到互联网（联调便利）

在 `docker-compose.yaml` 的 `mgt.ports` 使用：

```yaml
ports:
  - "0.0.0.0:${MGT_PORT:-9443}:1443"
```

然后：

```bash
cd /home/ubuntu/safeline
sudo docker compose up -d mgt
```

访问：`https://<公网IP>:9443`（自签证书会有浏览器告警）。

> 安全建议：生产环境不要把 9443 无条件暴露公网。优先使用 SSH 隧道（`ssh -L 9443:127.0.0.1:9443 user@host`）或云安全组只放行管理员 IP；公网暴露时务必设置强口令、限制来源 IP、定期轮换 Token。联调环境当前为方便查看已映射公网 9443。

登录账号 `admin`，忘记口令可执行：

```bash
sudo docker exec safeline-mgt /app/mgt reset-admin
```

### 4.3 创建站点

在 SafeLine 控制台创建反向代理站点（或通过 API `POST /api/open/site`）：

- 站点类型：反向代理；
- 域名：`<业务域名>` 或服务器公网 IP；
- 监听端口：联调 `18085`；生产 `443`（配置证书）；
- 上游：`http://127.0.0.1:18081`。

验证站点配置：

```bash
curl -s -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" \
  https://127.0.0.1:9443/api/open/site/<SITE_ID>
```

### 4.4 生成 OpenAPI Token

在 SafeLine 控制台生成/重置 OpenAPI Token（`X-SLCE-API-TOKEN`）。保存到权限 0600 的文件：

```bash
umask 077
printf '%s' '<token>' > /home/ubuntu/waf-lab/.safeline_token
chmod 600 /home/ubuntu/waf-lab/.safeline_token
```

注意：`GET /api/open/auth/token` 在部分版本可能返回旧/无效 Token；建议在控制台生成，或使用管理员 JWT 调 `PUT /api/open/auth/token` 生成后保存。

### 4.5 开启站点访问日志（用于 401 登录失败）

SafeLine CE 默认只把 SQLi 等攻击写入 detect log，**不把 401 登录失败写入 detect log**。需要在站点 `custom_location` 中加入：

```nginx
access_log /var/log/nginx/lab_access.log combined;
```

`custom_location` 可通过 SafeLine API 维护：

```bash
curl -sk -X PUT "https://127.0.0.1:9443/api/open/site/<SITE_ID>/nginx_config" \
  -H "X-SLCE-API-TOKEN: $SAFELINE_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"custom_location":["access_log /var/log/nginx/lab_access.log combined;"]}'
```

> AgentCapture 同步 steer 规则时会保留这条 `access_log`，只替换 `# agentcapture-steer-begin/end` 之间的托管块。

## 5. 部署 AgentCapture 社区版

```bash
cd ~/AgentCapture
PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple \
  docker compose --env-file .env.docker up -d --build honeypot
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4877/healthz
```

首次登录控制台 `http://<host>:4877/ac-ops/`，按提示修改默认口令。

### 5.1 配置日志接入与登录爆破

进入 `/admin/waf-integrations` →「日志接入与登录爆破设置」：

- 启用 `/api/waf/events` 日志接入；
- 启用自动 steer/封禁；
- 失败阈值：3（联调）/ 5（默认）；
- 统计窗口：60s；
- 封禁/steer TTL：600s；
- 蜜罐 steer 目标：`http://127.0.0.1:80`（容器视角；如 AgentCapture 使用其他地址/端口，填实际蜜罐可达地址）；
- 登录路径：`/admin,/login,/x_organization_assemble_authentication/jaxrs/authentication`（O2OA 登录接口）。

### 5.2 配置 SafeLine 原生对接

进入 `/admin/waf-integrations` →「雷池 SafeLine 原生对接」：

| 字段 | 联调值 | 说明 |
|---|---|---|
| SafeLine 管理地址 | `https://172.18.0.1:9443` | AgentCapture 容器经 Docker 网桥网关访问宿主机 SafeLine mgt |
| API Token | `<4.4 生成的 Token>` | 留空表示保持已保存 Token |
| 站点 ID | `2` | 联调站点 2（`18085`） |
| 蜜罐上游 | `http://127.0.0.1:80` | `custom_location` 中 `proxy_pass` 的目标 |
| 轮询间隔 | `2`（联调）/ `10`（默认） | 秒 |
| 启用 SafeLine 原生适配 | 勾选 | 后台线程才会运行 |
| 轮询攻击记录 | 勾选 | 拉取 `/api/open/records` |
| 同步封禁 / 牵引策略 | 勾选 | 同步 `steer`/`block` |
| 校验 TLS 证书 | 不勾选（自签） | 生产证书有效时勾选 |

> 为什么是 `172.18.0.1`：AgentCapture 容器在 compose 网络内，`127.0.0.1` 是容器自己；`172.18.0.1` 是容器默认网关（宿主机 Docker 网桥）。SafeLine mgt 需监听该网关地址，或让 AgentCapture 使用 host 网络/可路由的宿主机地址。联调环境 SafeLine compose 将 mgt 映射为 `0.0.0.0:9443`（或同时绑定 `127.0.0.1` 与 `172.18.0.1`）。

保存后点击「测试连接」，应返回站点 2 的 `server_names/ports/upstreams`。

## 6. 登录失败日志转发

AgentCapture 侧需要收到 401 登录失败事件。两种方式：

### 方式 A：转发 SafeLine 访问日志（联调使用）

SafeLine 访问日志路径：`/home/ubuntu/safeline/logs/nginx/lab_access.log`。

联调脚本 `/home/ubuntu/waf-lab/ship_safeline_access.py` 逐行 tail 该日志，筛选：

- `POST` 登录路径（`/admin`、`/login`、O2OA 的 `/x_organization_assemble_authentication/jaxrs/authentication` 等）；
- 状态码 `401/403/429`；O2OA 登录接口额外接受 `500`（O2OA 密码错误返回 500）；

转换为 SafeLine 事件并 POST 到 `http://127.0.0.1:4877/api/waf/events`（`X-WAF-Token` 使用 AgentCapture node token 或 `WAF_INGEST_TOKEN`）。以 systemd 常驻：

```bash
sudo systemctl status waf-lab-shipper.service
```

> 仓库自带 `scripts/waf_log_shipper.py` 接受 JSONL/数组/纯文本；如果 SafeLine 访问日志是 combined 格式，需要先用类似 `ship_safeline_access.py` 的解析器转成事件，或由自定义采集器直接 POST 标准化事件。

### 方式 B：从真实 OA 访问日志/应用日志转发

如果企业已有日志平台，可直接把 OA 登录 401 日志转成标准事件：

```json
{
  "adapter": "safeline",
  "events": [{
    "detect_log": {
      "src_ip": "203.0.113.20",
      "host": "oa.example.com",
      "url_path": "/admin",
      "method": "POST",
      "status_code": 401,
      "is_login_failure": true,
      "rule_id": "access_log"
    }
  }]
}
```

POST 到 `http://<agentcapture>:4877/api/waf/events`，头 `X-WAF-Token`。

## 7. 验证清单

1. **正常业务**：浏览器访问 SafeLine 业务站点，返回真实 OA 登录页。
2. **WAF 防护**：访问 `/?id=1' OR '1'='1`，返回 SafeLine 403。
3. **OpenAPI 连接**：控制台「测试连接」成功。
4. **攻击记录轮询**：触发一次 SQLi 后，在「最近 WAF 事件」看到 `waf_event`（`rule_id=m_sqli`），重复刷新不重复入库。
5. **登录爆破 → 自动 steer**：
   - 同一 IP 对登录接口连续 3 次错误登录（O2OA：`POST /x_organization_assemble_authentication/jaxrs/authentication` 返回 500；mock/其他系统通常为 401）；
   - 查看 AgentCapture `edge_blocks` 出现 `steer` 块；
   - SafeLine 站点 `custom_location` 出现：
     ```nginx
     # agentcapture-steer-begin
     if ($remote_addr = "<attacker-ip>") {
         proxy_pass http://127.0.0.1:80;
     }
     # agentcapture-steer-end
     ```
   - 该 IP 再访问业务站点进入 AgentCapture 蜜罐；
   - 其他 IP 仍进入真实 OA。
6. **撤销/过期清理**：撤销 steer 块或等待 TTL 到期，`custom_location` 托管块自动移除，访问恢复真实 OA。
7. **block 动作**：创建 `action=block` 块（如通过 `/api/edge/block` 或管理 API）后，SafeLine 出现 `agentcapture-block-<IP>` policy，该 IP 访问返回 403；撤销/TTL 到期后 policy 自动删除。
8. **管理页**：`/ac-ops/admin/waf-integrations` 200，SafeLine 面板、测试连接、立即同步正常。

## 8. 安全加固

- **9443 管理台**：生产环境优先 SSH 隧道或云安全组限制管理员 IP；如必须公网暴露，强口令 + 定期改密 + 限制来源；不要把 SafeLine 管理台和业务入口混在同一无保护端口。
- **API Token**：权限等同 SafeLine 管理 API，保存在 0600 文件/受控配置中，不写入日志/页面；泄露后立即在 SafeLine 控制台重置。
- **真实 OA**：只绑定 `127.0.0.1` 或内网地址，安全组禁止公网访问 18081。
- **蜜罐上游**：只允许 SafeLine 本机/内网访问，不要把蜜罐端口直接暴露公网。
- **TLS**：生产环境为业务站点配置有效证书；自签仅限联调。
- **版本兼容**：`custom_location` 是 SafeLine CE 9.2.7 的内部接口，升级 SafeLine 前需在测试环境复验；`page_size` 上限为 100。
- **故障回退**：AgentCapture 停止/异常不影响 SafeLine 正常业务（旁路）；如需紧急停止策略同步，在控制台关闭「同步封禁 / 牵引策略」并撤销相关块。

## 9. 常见问题

| 现象 | 排查 |
|---|---|
| 测试连接 502/连接拒绝 | AgentCapture 容器能否访问 `base_url`；SafeLine mgt 是否监听 `0.0.0.0` 或 Docker 网桥网关；mgt 是否 healthy |
| 测试连接返回 `invalid-permission` | API Token 无效/旧；在 SafeLine 控制台重新生成，或确认使用 `X-SLCE-API-TOKEN` |
| 登录失败未触发 steer | 访问日志是否包含 401 行；`waf-lab-shipper` 是否运行；AgentCapture WAF 设置阈值/TTL；登录路径是否匹配 |
| steer 后仍是真实 OA | 检查 SafeLine 站点 `custom_location` 是否有托管块；`$remote_addr` 是否为真实客户端 IP（前面是否有 CDN/代理）；是否访问了正确的站点端口 |
| steer 后 SQLi 仍 403 | 预期行为：被 steer IP 仍经过 SafeLine WAF，攻击请求会被拦截；普通页面/登录请求才进蜜罐 |
| block 不生效 | 查看 `/api/open/policy?action=1` 是否有 `agentcapture-block-<IP>`；确认 policy 创建成功且 `is_enabled=true` |
| 页面 404/502 | 检查 SafeLine 上游 `http://127.0.0.1:18081` 和真实 OA 容器健康状态 |
