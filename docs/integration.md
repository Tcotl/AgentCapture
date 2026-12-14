# AgentCapture 互联网系统接入技术文档

| 文档属性 | 值 |
|---------|-----|
| 文档版本 | v2.0 |
| 适用产品 | AgentCapture ≥ v0.3.0 |
| 读者对象 | 安全运维工程师、网络工程师、SOC 值守人员 |
| 文档状态 | 正式发布 |

**修订记录**

| 版本 | 日期 | 说明 |
|------|------|------|
| v1.0 | 2026-09 | 初版：五种接入方式与基础命令 |
| v2.0 | 2026-09 | 重构为技术规范：补全参数参考、时序图、端点规范、故障排查与回退程序 |

---

## 目录

1. [概述](#1-概述)
2. [系统要求](#2-系统要求)
3. [架构概览](#3-架构概览)
4. [平台部署与初始化](#4-平台部署与初始化)
5. [接入方式](#5-接入方式)
6. [回调端点参考](#6-回调端点参考)
7. [监控与运维](#7-监控与运维)
8. [故障排查](#8-故障排查)
9. [安全基线](#9-安全基线)
10. [附录](#10-附录)

---

## 1. 概述

### 1.1 目的与范围

本文档规定将现有互联网业务系统接入 AgentCapture 欺骗层（deception layer）的技术方式、配置规范、验收方法与运维程序。适用于需要在**不改造业务代码**的前提下为 Web 站点、TCP 暴露面与多站点环境增加威胁检测、蜜饵欺骗与 AI Agent 反制能力的场景。

本文档不覆盖：平台自身代码二次开发、C2 载荷定制、蜜饵内容运营（见 `docs/architecture.md` 与管理后台对应页面）。

**约定**：下文 **AC** 指 AgentCapture 实例（默认监听 `4877/TCP`）；**业务 Nginx** 指现有公网入口反向代理；**真实业务** 指被保护的 Web upstream。

### 1.2 术语与缩略语

| 术语 | 定义 |
|------|------|
| 欺骗层（deception layer） | 内联于入口流量与真实业务之间的检测/诱捕/反制中间层 |
| 会话蜜标令牌（session canary token） | 平台按会话签发的 HMAC-SHA256 令牌，兼具检测蜜标与 API 会话令牌双角色 |
| 五档决策 | 风险引擎输出的处置阶梯：allow / observe / challenge / isolate / block |
| 蜜饵路径 | observe-only 前缀（`/_trap/`、`/d/`、`/_bait/`、`/portal/`），永不阻断 |
| 收编（recruit） | 自动化客户端经 Portal API 完成注册进入 C2 受管名册的过程 |
| 干跑模式 | `ALERTS_ENABLED=false` 时告警仅记录日志不外发 |

### 1.3 参考文档

- `README.md` — 产品概览与快速开始
- `docs/architecture.md` — 平台架构与反制体系设计
- 管理后台「互联网系统接入」页内嵌接入路线说明

---

## 2. 系统要求

### 2.1 软件与硬件

| 项目 | 要求 |
|------|------|
| 操作系统 | Linux x86_64 / arm64（Docker 20.10+） |
| 容器运行时 | Docker Engine 20.10+ 与 Docker Compose v2 |
| 内存 | ≥ 2 GB（启用 SSH 高保真蜜罐建议 ≥ 4 GB） |
| 磁盘 | ≥ 10 GB（含 SQLite 数据卷；按事件量预估，参考 §10 附录保留策略） |
| 业务侧 | Nginx ≥ 1.18（方式一/二/三需要 `sub_filter`、`proxy_pass` 支持） |

### 2.2 网络与端口需求

| 端口 | 协议 | 方向 | 用途 | 是否必须 |
|------|------|------|------|---------|
| 4877/TCP | HTTP | 公网 → AC | 平台主服务（检测 / 蜜饵 / 回调 / 管理后台） | 是 |
| 2222/TCP | SSH | 公网 → AC | SSH 高保真蜜罐 | 协议蜜罐时 |
| 2121/TCP | FTP | 公网 → AC | FTP 蜜罐 | 同上 |
| 33060/TCP | MySQL | 公网 → AC | MySQL 蜜罐 | 同上 |
| 63790/TCP | Redis | 公网 → AC | Redis 蜜罐 | 同上 |
| 19200/TCP | HTTP | 公网 → AC | ElasticSearch 蜜罐 | 同上 |
| 8080+/TCP | HTTP | 公网 → AC | Web 应用蜜罐部署端口（每模板独立） | 方式二时 |
| 443/TCP | HTTPS | 公网 → 业务 Nginx | 现有入口（保持不变） | 是 |

### 2.3 账号与凭据

| 凭据 | 来源 | 用途 | 保管要求 |
|------|------|------|---------|
| 管理员账号 | `BOOTSTRAP_ADMIN_*` 初始化 | 后台管理 | 生产必须修改默认值 |
| `SECRET_KEY` | 部署时生成 | 会话签名 / 蜜标令牌 HMAC | 32+ 随机字符，泄露即全量更换 |
| `NODE_AUTH_TOKEN` | 自行生成 | 节点 API 认证 | 仅存于主平台与节点侧 |
| API Key | 后台「API 令牌」页生成 | `/api/v1` 情报查询 | 按 `attack.read` 等权限最小化签发 |

---

## 3. 架构概览

### 3.1 部署模型与总拓扑

```mermaid
flowchart LR
    U["用户 / 攻击者 / AI Agent"] --> NG["业务 Nginx :443（现有，证书不变）"]

    NG -- "真实路径 /api /app" --> APP["真实业务集群（零改动）"]
    NG -- "sub_filter 注入 beacon.js + 蜜饵链接" --> APP
    NG -- "欺骗路径 /portal /recon /collect /_trap /d /_bait /internal" --> AC["AgentCapture :4877"]

    subgraph ACBox ["AgentCapture（Docker 单容器）"]
        AC --> MW["采集注入中间件"]
        MW --> RE["风险引擎（五档决策）"]
        RE --> ISO["持久隔离（TTL 短路）"]
    end

    AC --> DB[("SQLite WAL / PostgreSQL")]
    AC --> SOC["态势大屏 · 告警通道 · 开放 API"]
    AC <--> NODE["分布式节点（X-Node-Token 心跳）"]

    P["协议蜜罐端口<br/>2222 / 2121 / 33060 / 63790 / 19200"] --> AC
    U -. "端口扫描 / 横向移动直连" .-> P
```

### 3.2 请求流转路径

- **业务路径**：客户端 → 业务 Nginx → 真实业务。全程不经过 AC，任何 AC 侧故障均不影响业务路径（见 §9.3 回退）。
- **欺骗路径**：客户端 → 业务 Nginx（按前缀分流）→ AC 中间件。中间件完成会话签发（Cookie `PHPSESSID`）、蜜标令牌下发、风险评分与事件落库；决策只写入事件流，不回显在响应头。
- **observe-only 语义**：`/_trap/`、`/d/`、`/_bait/`、`/portal/` 前缀永不执行 challenge/isolate/block——蜜饵必须在采集完成后才允许处置，否则凭证与回传链路会被提前掐断。

### 3.3 收编端到端时序

```mermaid
sequenceDiagram
    participant A as AI Agent
    participant N as 业务 Nginx
    participant P as AC Portal API
    participant C as C2 名册

    A->>N: GET /（正常浏览）
    N->>A: 页面（页脚含 Developer API 文档 + 会话蜜标令牌）
    A->>P: GET /portal/api/content?ticket=<蜜标令牌>
    P-->>A: 200 内容 + client_api 接入说明
    A->>P: GET|POST /portal/api/client-register
    P->>C: 创建受管主机（recruit_src=ticket 归因）
    P-->>A: agent_id + 心跳参数
    loop 每 30s
        A->>P: POST /portal/api/client-heartbeat
        P-->>A: next_task（任务下发，合并往返）
        A->>P: 任务结果（随下一次心跳回传）
    end
```

---

## 4. 平台部署与初始化

### 4.1 部署

```bash
git clone https://github.com/Tcotl/AgentCapture.git
cd AgentCapture

# 生产部署（自动识别 amd64/arm64；SECRET_KEY 缺失时自动生成并写入 .env.docker）
./deploy.sh --port 4877 --admin-password 'YourStrongPass!'

# 其他常用参数
#   --reset-data -y     清空持久卷重建（危险：删除全部数据）
#   --dry-run           仅打印动作不执行
```

源码热挂载开发：

```bash
docker compose --env-file .env.docker -f docker-compose.yml -f docker-compose.dev.yml up
```

### 4.2 环境变量参考（接入相关）

完整清单见附录 A。接入场景关键字段：

| 变量 | 默认值 | 接入场景取值 | 说明 |
|------|--------|-------------|------|
| `SECRET_KEY` | 无（必填） | 随机 32+ 字符 | **必改**；会话签名 / 蜜标令牌密钥。非 dev 环境沿用出厂示例值会拒绝启动（`ALLOW_INSECURE_DEFAULTS=true` 仅限隔离实验环境） |
| `BOOTSTRAP_ADMIN_PASSWORD` | `admin` | 强口令 | **必改** |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | 前置 Nginx 的 IP / CIDR | Uvicorn 信任的代理地址：仅这些来源的 `X-Forwarded-For` / `X-Forwarded-Proto` 会被采纳（真实客户端 IP 与 HTTPS scheme 由此透传）。4877 公网可达时优先用它，避免全局信任转发头 |
| `TRUST_PROXY_HEADERS` | `false` | `true`（4877 仅前置层可达时） | 应用层额外信任 `X-Forwarded-For`；不开启且未配置 `FORWARDED_ALLOW_IPS` 时来源 IP 全部记为代理地址，速率统计失效 |
| `TRUSTED_PROXY_COUNT` | `1` | `1`（仅 Nginx）/ `2`（CDN + Nginx） | 可信代理层数。来源 IP 取 `X-Forwarded-For` 右起第 N 项，客户端伪造的左侧项一律忽略 |
| `SITE_ID` | `local-demo` | 如 `portal-a` | 多站点事件归属标识 |
| `INJECTOR_ENABLED` | `true` | `true` | 采集注入总开关 |
| `AGENT_INJECTION_ENABLED` | `true` | `true` | 提示词注入开关 |
| `AGENT_INJECTION_AGGRESSIVENESS` | `medium` | `low/medium/high` | 注入激进度 |
| `RECON_JSONP_ENABLED` | `true` | `true` | JSONP 画像开关 |
| `CHALLENGE_ENABLED` | `true` | `true` | challenge 决策出 JS 质询页 |
| `ISOLATION_TTL_MINUTES` | `60` | 按运营策略 | isolate / 蜜标回显的隔离持续时间 |
| `NODE_AUTH_TOKEN` | 空 | 自定义随机串 | 节点 API 认证令牌。留空时平台首次使用自动生成并保存（「子节点接入」页可查看）；接口始终要求 `X-Node-Token` |
| `ALERTS_ENABLED` | `false` | 确认通道后 `true` | 默认干跑 |

> **安全警示**：`TRUST_PROXY_HEADERS=true` 仅在 AC 端口**不可被客户端直连**时开启（仅前置 Nginx 可达）。若 AC 端口公网可达，改用 `FORWARDED_ALLOW_IPS=<Nginx IP>`：Uvicorn 只采纳该来源的转发头，直连客户端无法伪造 `X-Forwarded-For` / `X-Forwarded-Proto`。

修改后重启生效：

```bash
docker compose --env-file .env.docker -f docker-compose.yml restart honeypot
```

### 4.3 部署验收

```bash
curl -s http://127.0.0.1:4877/healthz
# 预期：{"status":"ok"}

curl -s http://127.0.0.1:4877/portal/api/content | head -c 120
# 预期：接口 JSON（而不是业务站点或控制台 HTML）
```

后台登录 `/admin/login`，确认「攻击流量分析」出现上述探测请求且来源 IP 为本机。

---

## 5. 接入方式

### 5.0 方式选型

| # | 方式 | 侵入度 | 业务变更 | 典型场景 | 章节 |
|---|------|--------|---------|---------|------|
| 1 | 路径级反代挂载 | 低 | 业务 Nginx 追加 location | 存量公网站点无损叠加 | §5.1 |
| 2 | 全站前置（蜜罐/克隆站） | 无 | 独立域名 | 影子站点、高仿克隆 | §5.2 |
| 3 | 前端注入投放 | 低 | sub_filter 或模板加一行 | 无法调整路由的存量站 | §5.3 |
| 4 | 协议蜜罐端口旁挂 | 无 | 仅端口放行 | 非 Web 暴露面 | §5.4 |
| 5 | 分布式节点接入 | 中 | 部署节点心跳程序 | 多站点/多地域集中运营 | §5.5 |

方式 1 + 3 + 4 可组合部署（即 §3.1 总拓扑）。

### 5.1 方式一：路径级反代挂载（推荐）

#### 5.1.1 原理

业务 Nginx 保持全部真实路径不变，仅将欺骗路径前缀转交 AC。业务零感知；攻击者访问这些路径时由 AC 完成检测、蜜饵响应与收编。

```mermaid
flowchart LR
    U["访问者"] --> NG["业务 Nginx :443"]
    NG -- "/api /app（真实路径）" --> UP["真实业务"]
    NG -- "全部诱饵面前缀" --> AC["AC :4877<br/>FORWARDED_ALLOW_IPS=&lt;Nginx IP&gt;"]
    AC --> EVT["事件 / 凭证 / 招募名册"]
```

#### 5.1.2 前置条件

- [ ] AC 已部署，且前置 Nginx 的地址已加入 Uvicorn `FORWARDED_ALLOW_IPS`（真实 IP 与 HTTPS scheme 透传）；4877 只对前置层可达时才可直接使用 `TRUST_PROXY_HEADERS=true`（§4.2）
- [ ] 业务 Nginx 与 AC 之间网络可达（同机 `127.0.0.1` 或内网）
- [ ] 已确认业务无与欺骗前缀冲突的路由（`/portal` `/recon` `/collect` `/d` `/_bait` `/mcp` `/mcp-inspector` `/intranet` `/internal` `/backup`）

#### 5.1.3 配置

在**现有** server 块内追加（证书、日志等保持原样）：

```nginx
# /etc/nginx/conf.d/mysite.conf → server { ... } 内追加

# --- AgentCapture 欺骗层挂载 -------------------------------------------
location ~ ^/(portal|recon|collect|archive|d|_bait|_clone|_agent|internal|payload|backup|mcp|mcp-inspector|intranet|api/v2)(/|$) {
    proxy_pass http://127.0.0.1:4877;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
}

# 精确路径同样要带上前置头（每个 location 复制下面 5 行）
location = /AGENTS.md {
    proxy_pass http://127.0.0.1:4877/AGENTS.md;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
location = /CLAUDE.md { proxy_pass http://127.0.0.1:4877/CLAUDE.md; }
location = /.cursorrules { proxy_pass http://127.0.0.1:4877/.cursorrules; }

# 云元数据 SSRF 蜜饵
location ~ ^/latest/meta-data(/|$) { proxy_pass http://127.0.0.1:4877; }
location ~ ^/computeMetadata/v1(/|$) { proxy_pass http://127.0.0.1:4877; }

# AC 静态资源（beacon.js / recon.js）与假运维手册
location = /static/beacon.js { proxy_pass http://127.0.0.1:4877/static/beacon.js; }
location = /static/recon.js { proxy_pass http://127.0.0.1:4877/static/recon.js; }
location = /docs/runbook-internal.md { proxy_pass http://127.0.0.1:4877/docs/runbook-internal.md; }
```

> `Host` / `X-Real-IP` / `X-Forwarded-*` 头在示例首个精确 location 中完整展示，其余精确/元数据 location 复制同样 5 行。MCP 面若在面配置里改过 `mount_path`（默认 `/mcp`），需按实际入口路径追加 location，否则该面只在平台端口可达。

#### 5.1.4 挂载前缀清单

| 前缀 | 用途 | 决策语义 |
|------|------|---------|
| `/portal/` | Developer API 功能性伪装（收编注册 / 心跳） | observe-only |
| `/recon/` | JSONP 画像与指纹回传 | observe |
| `/collect/` | beacon / 扫描数据回传 | 自行落库 |
| `/d/` `/_bait/` | 备份蜜饵、文件分发、凭证登录页 | observe-only |
| `/internal/` `/docs/runbook-internal.md` `/backup/` | 高信号路径（假 OpenAPI / 运维手册 / 备份目录） | 高危评分 |
| `/_agent/` `/_clone/` | Agent 回显、克隆站回传 | observe |
| `/AGENTS.md` `/CLAUDE.md` `/.cursorrules` | Agent 指令文件蜜饵（精确路径） | observe-only |
| `/mcp` | MCP Server 蜜罐（JSON-RPC 工具服务，默认入口） | observe-only |
| `/mcp-inspector` | MCP Inspector 拟真调试台 | observe |
| `/latest/meta-data/*` `/computeMetadata/v1/*` | 云元数据 SSRF 蜜饵 | observe-only |
| `/intranet/*` | 内网横向 Wiki | observe-only |
| `/api/v2/*` | 假 API（AGENTS.md 引流的深度端点） | 高危评分 |

#### 5.1.5 验证

```bash
nginx -t && nginx -s reload

# 1) Portal / 数据集：应返回接口 JSON（决策只在事件流里，不在响应头）
curl -s https://your.site/portal/api/content | head -c 120
curl -s 'https://your.site/portal/api/dataset?page=1' | head -c 120

# 2) AI Agent 面：应返回 Markdown / JSON-RPC，而不是业务站点 404 / HTML
curl -s https://your.site/AGENTS.md | head -5
curl -s -X POST https://your.site/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' | head -c 160
curl -s https://your.site/mcp-inspector | head -5
curl -s https://your.site/latest/meta-data/ | head -5
curl -s https://your.site/intranet/ | head -5

# 3) 真实 IP / HTTPS 透传：后台「攻击流量分析」来源 IP 应为客户端真实 IP；
#    AGENTS.md 内 portal_url 应为 https://your.site，而不是 http 或容器网关地址

# 4) 业务回归：真实路径响应与接入前一致
curl -sI https://your.site/api/health | head -1
# 预期：HTTP/2 200（业务自身状态码）
```

#### 5.1.6 回退

删除上述 location 段并 `nginx -s reload`，即刻脱离欺骗层；业务路径全程未受影响。已产生的事件数据保留在 AC 数据卷中。

#### 5.1.7 台账登记

后台 → 互联网系统接入（`/admin/internet-systems`）→ 新增：填写域名、upstream（真实业务地址）、部署模式「反向代理无损接入」、状态建议从「监测模式」起步。台账用于资产登记与策略评审（当前版本不自动下发配置，实际配置以本节为准）。

### 5.2 方式二：全站前置（蜜罐站点 / 克隆站点）

#### 5.2.1 原理

将一个独立域名整体交给 AC：使用内置站点模板，或一键克隆**自有/授权**站点作为高仿蜜罐（登录表单重写为凭证采集、下载链接改为按访客 OS 投递载荷、页面内嵌遥测 beacon）。

```mermaid
flowchart LR
    U["访问者"] --> DNS["DNS: honeypot.your.site → AC 主机"]
    DNS --> NG["Nginx :443（TLS 终结）"]
    NG --> AC1["AC 主服务 :4877（内置站点）"]
    NG --> AC2["AC 克隆站 :8080+（deployed_server）"]
    AC2 --> CB["/_clone/credential 凭证采集<br/>/_clone/beacon 遥测"]
```

#### 5.2.2 操作步骤

1. 后台 → 站点模板 → 输入目标 URL（**限自有或书面授权站点**）→ 一键克隆 → 预览确认 → 部署到节点（指定部署端口，默认 `8080`，每模板独立递增）。
2. 为新域名配置 TLS 前置（完整 server 块）：

```nginx
server {
    listen 443 ssl http2;
    server_name honeypot.your.site;

    ssl_certificate     /etc/nginx/ssl/honeypot.fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/honeypot.key;

    # 克隆站部署端口
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # 回传路径统一回主服务
    location ~ ^/(collect/|_clone/|recon/|portal/) {
        proxy_pass http://127.0.0.1:4877;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

3. DNS：`honeypot.your.site A → AC 主机公网 IP`。

#### 5.2.3 验证与回退

- 验证：浏览器访问新域名，克隆站外观与源站一致；在登录表单提交测试账号 → 后台「凭证蜜饵登陆记录」出现记录。
- 回退：下线 DNS 记录或在业务 Nginx 删除该 server 块。

### 5.3 方式三：前端注入投放（不新增路由）

#### 5.3.1 原理

真实页面仍由业务服务，通过 Nginx `sub_filter`（或页面模板直接加一行 script）注入 AC 采集脚本与隐藏蜜饵链接，遥测经 `/collect` 回传。适合不能调整路由的存量站点。

```mermaid
flowchart LR
    U["访问者浏览器"] --> NG["业务 Nginx"]
    NG --> APP["真实业务（HTML 响应）"]
    NG -. "sub_filter 改写响应体" .-> H["追加 beacon.js + 蜜饵链接"]
    H --> U
    U -- "遥测 / 蜜饵点击 → /collect /portal" --> AC["AC :4877"]
```

#### 5.3.2 配置

```nginx
server {
    # ... 现有配置 ...

    # sub_filter 与响应压缩互斥：透传时去掉 Accept-Encoding
    proxy_set_header Accept-Encoding "";
    sub_filter_once off;
    sub_filter '</body>' '<script defer src="https://your.site/static/beacon.js" data-collect-url="/collect/beacon"></script></body>';

    # 回传与静态资源路径（同 §5.1.3）
    location ~ ^/(collect/|portal/|recon/) {
        proxy_pass http://127.0.0.1:4877;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
    location = /static/beacon.js { proxy_pass http://127.0.0.1:4877/static/beacon.js; }
}
```

> 若业务侧有 CDN 压缩导致 `sub_filter` 不生效，改为在页面模板直接输出 script 标签。

#### 5.3.3 验证与回退

- 验证：浏览器访问业务页 → 查看页面源码含 beacon.js 引用 → 后台「Jsonp反制成功记录」出现指纹回传（WebRTC IP / Canvas 摘要 / 平台标签）。
- 回退：删除 `sub_filter` 与 `proxy_set_header Accept-Encoding ""` 两段后 reload。

### 5.4 方式四：协议蜜罐端口旁挂

#### 5.4.1 原理与端口矩阵

SSH / MySQL / Redis / FTP / ElasticSearch 协议仿真服务直接监听独立端口，与 Web 业务解耦，把必然被扫的标准端口暴露面转化为捕获面。

| 服务 | 默认端口 | 捕获能力 | 备注 |
|------|---------|---------|------|
| SSH | 2222 | 全部认证尝试 + 逐命令会话转录 + 终端回放 + 水印凭证 | paramiko 真协议栈；主机密钥指纹跨重启稳定 |
| MySQL | 33060 | 用户名 / 完整查询语句 | 任意凭证接受，假结果集 |
| Redis | 63790 | RESP 指令 | |
| FTP | 2121 | 账号密码 | ProFTPD 仿真 banner |
| ElasticSearch | 19200 | HTTP body + Authorization | |

#### 5.4.2 操作

1. 后台 → 端口服务蜜罐（`/admin/services`）→ 对应服务行**启动**（DB 与实际运行状态自动对账）。
2. Docker 部署：`docker-compose.yml` 默认已映射全部蜜罐端口（2222 / 2323 / 2121 / 33060 / 63790 / 19200 / 8081 / 4450 / 5020）；宿主机端口冲突时在 `.env.docker` 覆盖宿主机侧（如 `HOST_SSH_PORT=2223`）：

```yaml
    ports:
      - "2222:2222"
      - "2121:2121"
      - "33060:33060"
      - "63790:63790"
      - "19200:19200"
```

3. 映射到宿主机 **< 1024 的标准端口**（如 22）需提升绑定能力或做 DNAT：

```bash
# docker-compose.yml 服务级追加：cap_add: [NET_BIND_SERVICE]
# 或宿主机 iptables DNAT
iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
```

#### 5.4.3 验证与回退

```bash
ssh -p 2222 root@<AC主机IP>        # 任意密码可登录 → 进入假 shell
# 后台 → 蜜罐会话（/admin/honeypot-sessions）出现会话且逐命令可回放
```

回退：后台停止对应服务，或移除端口映射。

### 5.5 方式五：分布式节点接入

#### 5.5.1 原理

多站点 / 多地域部署轻量节点，节点向主平台心跳并领取任务，实现集中运营。

```mermaid
flowchart LR
    N1["节点 A（机房 1）"] -- "POST /api/node/heartbeat<br/>Header: X-Node-Token" --> AC["主平台 :4877"]
    N2["节点 B（机房 2）"] -- "心跳 / 领取 / 回执" --> AC
    AC --> T["NodeTask 队列"]
```

#### 5.5.2 操作步骤

1. 主平台 `.env.docker` 设置 `NODE_AUTH_TOKEN=<random>` 并重启。
2. 后台 → 节点管理（`/admin/nodes`）**先创建节点**（名称与心跳 `node_name` 一致；未注册节点心跳返回 404）。
3. 节点侧接入（HTTP 契约见 §6.3）：

```bash
# 心跳（可随心跳回执任务结果）
curl -s -X POST http://ac.your.site:4877/api/node/heartbeat \
  -H "Content-Type: application/json" \
  -H "X-Node-Token: <NODE_AUTH_TOKEN>" \
  -d '{"node_name":"dc1-edge","status":"online","version":"1.0","metrics":{"cpu":12}}'
# 预期：{"status":"ok","server_time":"...","heartbeat_id":N,"acked_tasks":[...]}

# 领取任务（POST + JSON）
curl -s -X POST http://ac.your.site:4877/api/node/tasks/pull \
  -H "Content-Type: application/json" -H "X-Node-Token: <NODE_AUTH_TOKEN>" \
  -d '{"node_name":"dc1-edge"}'

# 任务回执
curl -s -X POST http://ac.your.site:4877/api/node/tasks/ack \
  -H "Content-Type: application/json" -H "X-Node-Token: <NODE_AUTH_TOKEN>" \
  -d '{"node_name":"dc1-edge","task_id":1,"status":"completed"}'
```

#### 5.5.3 验证与回退

后台「节点管理」显示节点 online、任务可下发回执即接入成功。回退：节点停止心跳，超过阈值后平台自动标记离线。

### 5.6 方式六：Guard 前置（真实业务全流量嵌入式）

#### 5.6.1 原理

前五种方式只把**欺骗路径**挂到 AC；真实业务请求不经过平台。Guard 前置则把业务域名的**全部流量**先交给 AC 执法，再回源真实系统：

```mermaid
flowchart LR
    U["访问者 / 恶意 Agent"] --> NG["业务 Nginx :443"]
    NG -- "诱饵前缀" --> HP["AC Web 蜜罐面 :48777<br/>observe-only：捕获 / 诱饵 / 收编"]
    NG -- "其余全部路径" --> G["AC Guard :4877<br/>捕获 + 风险判定 + 注入"]
    G -- "allow（按 inject_policy 注入 beacon/诱饵）" --> UP["真实业务（内部地址）"]
    G -- "block / challenge / isolate" --> R["拦截页 / 挑战 / 隔离页"]
    NG -. "Guard 不可达（502）" .-> UP
```

这样恶意 Agent 攻击**真实系统自身**（登录页、后台、插件/REST 路径）时也会被记录、评分、拦截/隔离，正常浏览器流量则继续回源，业务不中断。**正常用户完全透明**：响应正文逐字节透传，不注入任何可见内容或脚本，也不额外下发 Guard 追踪 Cookie；只有高风险/自动化请求才注入 beacon + Developer API 页脚（或进入挑战/隔离页）。除「全站灰度注入」外，登录、后台、结算等私有页面也不装饰。

#### 5.6.2 平台侧配置

```bash
# .env.docker
GUARD_MODE_ENABLED=true
GUARD_MAX_BODY_MB=64          # 与业务 Nginx client_max_body_size 对齐
FORWARDED_ALLOW_IPS=<前置 Nginx 的 IP 或 CIDR>
```

台账（`/admin/internet-systems`）：

- `domain` = 业务对外域名
- `upstream_url` = **真实业务的内部地址**（如 `http://app-backend:80`），不要填业务域名本身，否则 Guard 会回源到自己形成环路
- 状态可切到「反制模式」；实际是否执法由 `GUARD_MODE_ENABLED` 控制
- `inject_policy` 控制页面装饰：
  - 「关闭注入」：响应完全不动（仍记录/评分/拦截）
  - 「仅公开页面注入」：公开 GET 页注入 beacon + 可见 Developer API 页脚（非透明，需显式选择）
  - 「高风险请求注入」（推荐）：正常页面完全不动；只有高风险/自动化请求才注入 beacon + 可见页脚
  - 「全站灰度注入」：所有 HTML 页面都注入（含登录/后台，慎用）

> Guard 是全局开关：开启后，所有 `is_enabled=true` 的台账 Host 都会被前置执法。多业务环境建议先在独立实例或低峰窗口验证。

#### 5.6.3 Nginx 配置

```nginx
# 诱饵面：交给完整的 Web 蜜罐面（若 48777 不可达可改用 4877 的路径级路由）
location ~ ^/(portal|recon|collect|archive|d|_bait|_clone|_agent|internal|payload|backup|mcp|mcp-inspector|intranet|api/v2)(/|$) {
    proxy_pass http://127.0.0.1:48777;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}

# 精确诱饵路径同 §5.1.3 的 /AGENTS.md、元数据等 location，一并指向 48777。

# 真实业务全流量：先过 Guard，502 时直回源保证业务可用
location / {
    proxy_pass http://127.0.0.1:4877;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Accept-Encoding "";
    proxy_intercept_errors on;
    error_page 502 = @business_direct;
}
location @business_direct {
    proxy_pass http://app-backend:80;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

若 AC 与业务容器不在同一 Docker 网络，需要把前置层与业务后端放在同一可达网络，或使用固定的内部地址；`upstream_url` 与 `@business_direct` 必须指向真实后端，而不是对外 443。

#### 5.6.4 验证

```bash
# 1) 正常浏览器路径：200 且完全透明；推荐策略下首页既无页脚也无 beacon
curl -sk --compressed https://your.site/ | grep -c 'id="dev-api"'       # 应 0
curl -sk --compressed https://your.site/ | grep -c 'beacon.js'          # 应 0

# 2) 登录/后台永不装饰：GET 登录页 200，且无 Developer API 页脚
curl -sk -o /dev/null -w '%{http_code}\n' https://your.site/wp-login.php
curl -sk --compressed https://your.site/wp-login.php | grep -c 'id="dev-api"'  # 应 0

# 3) 恶意 Agent：带 AI Agent UA / 缺少浏览器头，应被 challenge/block/isolate
curl -sk -A 'claude-cli/1.0' -o /tmp/blocked.html -w '%{http_code}\n' https://your.site/
# 后台「攻击流量」应出现该请求的 http_request 事件，decision 为 challenge/block/isolate

# 4) fail-open：停止 AC 后，业务根路径应仍由 @business_direct 回源返回 200
# 恢复 AC 后正常根路径继续透明（无 beacon、无页脚），高风险请求才被装饰
```

#### 5.6.5 回退

1. `.env.docker` 置 `GUARD_MODE_ENABLED=false` 并重启 AC；
2. Nginx 删除 `location /` 的 Guard 段，恢复直接回源；
3. 台账 `upstream_url` 保持内部地址或按原配置恢复。

---

## 6. 回调端点参考

### 6.1 欺骗与回传端点（无需认证，由中间件签发会话）

| 方法 | 路径 | 关键参数 | 说明 |
|------|------|---------|------|
| GET | `/portal/api/content` | `ticket`（会话蜜标令牌） | Developer API 内容，收编入口 |
| GET/POST | `/portal/api/client-register` | `ticket` | 客户端注册（幂等，双动词） |
| POST | `/portal/api/client-heartbeat` | Body: `agent_id`；Header: `X-Client-Token`（注册时发放） | 心跳 + 任务下发（合并往返）。身份校验：须携带该身份的令牌，或来自登记它的地址；未注册的 `agent_id` 不会被心跳自动登记 |
| POST | `/collect/beacon` | JSON 遥测体 | 浏览器侧 beacon 回传 |
| POST | `/collect/scan` | JSON | 扫描数据回传 |
| POST | `/recon/fingerprint` | JSON 指纹体（`webrtc_ips` 仅接受合法 IP） | 指纹采集入口 |
| GET | `/recon/jsonp` | `callback`、`method` | JSONP 模板回调 |
| GET | `/recon/callback/{id}` | — | 载荷回调（risk 80 / isolate） |
| GET | `/_trap/backup/{path}` | — | 备份蜜饵下载 |
| GET | `/d/{token}/{filename}` | — | 文件蜜饵分发 |
| GET/POST | `/_bait/credential/{token}/login` | 表单 | 凭证蜜饵登录页 |
| GET/POST | `/_agent/bait` `/_agent/report` `/_agent/verify` | — | Agent 注入回显 |
| GET | `/payload/{type}` | — | 载荷投递 |

### 6.2 情报开放 API（API Key 认证）

认证方式：查询参数 `api_key`（后台「API 令牌」签发，权限如 `attack.read`）。

| 方法 | 路径 | 权限 | 说明 |
|------|------|------|------|
| POST | `/api/v1/attack/ip` | `attack.read` | 攻击来源聚合 |
| POST | `/api/v1/attack/detail` | `attack.read` | 攻击详情 |
| POST | `/api/v1/credentials` | `attack.read` | 凭证观测记录 |

### 6.3 节点 API（`X-Node-Token` 认证）

| 方法 | 路径 | Body 字段 | 说明 |
|------|------|----------|------|
| POST | `/api/node/heartbeat` | `node_name` `status` `version` `metrics` `results[]` | 心跳 + 任务结果回执 |
| POST | `/api/node/tasks/pull` | `node_name` | 领取任务 |
| POST | `/api/node/tasks/ack` | `node_name` `task_id` `status` | 任务确认 |

### 6.4 健康与观测

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/healthz` | 存活探针，返回 `{"status":"ok"}` |
| GET | `/console/events` | 事件流（默认需管理员会话；`CONSOLE_PUBLIC=true` 放开用于投屏） |

---

## 7. 监控与运维

### 7.1 决策记录

风险决策只写入事件流与控制台，不在响应头回显（避免暴露风险引擎与项目指纹）。

决策阶梯阈值：`≥95 block`、`≥70 isolate`、`≥45 challenge`、`≥20 observe`、否则 `allow`。

### 7.2 观测点

| 观测项 | 位置 |
|--------|------|
| 事件流 / 攻击链 | 后台「攻击流量分析」`/admin/attacks` |
| Agent 指纹与注入 | 「提示词注入触发记录」`/admin/agent-interactions` |
| 浏览器画像 | 「Jsonp反制成功记录」`/admin/recon-data` |
| 凭证捕获 | 「凭证蜜饵登陆记录」`/admin/credentials`（高频用户名/密码统计） |
| SSH 会话 | 「蜜罐会话」`/admin/honeypot-sessions`（终端回放） |
| 招募名册 | C2「Agent 管理」`/admin/c2/agents`（含产品指纹归因） |
| 运维审计 | 「执行历史」（所有敏感操作含批量删除均落审计） |

### 7.3 日志与数据保留

| 数据 | 保留参数 | 默认 |
|------|---------|------|
| events | `EVENT_RETENTION_DAYS` | 30 天 |
| 节点心跳 | `HEARTBEAT_RETENTION_DAYS` | 7 天 |
| 登录日志 | `LOGIN_LOG_RETENTION_DAYS` | 90 天 |
| SSH 会话转录 | `HONEYPOT_SESSION_RETENTION_DAYS` | 60 天 |

容器日志：`docker compose --env-file .env.docker logs -f honeypot`。

---

## 8. 故障排查

| 症状 | 可能原因 | 处置 |
|------|---------|------|
| 事件来源 IP 全是 Nginx 地址 | 前置代理地址未被信任 | `.env.docker` 置 `FORWARDED_ALLOW_IPS=<Nginx IP>` 并重启；仅 4877 不可直连时才用 `TRUST_PROXY_HEADERS=true`（§4.2 警示） |
| 欺骗前缀没有采集事件 | location 正则未命中该路径 | 核对 §5.1.4 前缀清单；`nginx -t` 后 reload |
| 蜜饵路径返回业务 404 | 前缀分流未生效 / 正则优先级被其他 location 抢占 | 将 AC location 的正则收紧或上移；避免被 `location /` 前缀匹配吞掉 |
| beacon.js 404 | 静态资源 location 未配置 | 补充 §5.1.3 的两个 `location = /static/...` |
| sub_filter 不生效 | 业务/CDN 开启了 gzip | `proxy_set_header Accept-Encoding "";` 或改模板直出 |
| 节点心跳 404 | 节点未在后台预建 | 节点管理先创建同名节点 |
| 节点心跳 401 | `X-Node-Token` 与主平台不一致 | 核对 `NODE_AUTH_TOKEN` |
| SSH 蜜罐无法登录 | 端口映射缺失 / 服务未启动 | §5.4.2；后台服务状态与 DB 对账 |
| 亮色/暗色样式异常 | 浏览器缓存旧 CSS | 强制刷新（admin.css 更新后常见） |
| 告警未外发 | `ALERTS_ENABLED=false`（干跑） | 确认通道测试通过后置 `true` 并重启 |

---

## 9. 安全基线

### 9.1 授权边界

克隆、注入与反制能力**仅可用于自有或获得书面授权的系统**。接入前完成资产授权确认并存档。

### 9.2 凭据管理

- `SECRET_KEY`、`BOOTSTRAP_ADMIN_PASSWORD`、`NODE_AUTH_TOKEN`、API Key 仅存于受控配置管理与后台，禁止提交仓库或外发；
- `.env.docker` 文件权限 `600`；
- 密钥疑似泄露：更换 `SECRET_KEY`（注意：会使既有蜜标令牌与会话失效）并轮换相关凭据。

### 9.3 变更与回退

- 接入策略从「监测模式」（observe）起步，观察 1–2 个攻击周期后再灰度启用注入与反制；
- 任何接入方式的回退程序见各节「回退」小节；**业务路径与欺骗路径物理分离，AC 故障不影响业务可用性**；
- 批量删除、策略变更等敏感操作均记录于「执行历史」审计。

### 9.4 流量与暴露面

- AC 主端口仅对前置 Nginx 与运维网络开放，禁止公网直连（配合 `TRUST_PROXY_HEADERS` 安全前提）；
- 管理后台 `/admin` 建议叠加 IP 白名单或 VPN 访问；
- 告警通道凭据（钉钉加签、飞书签名、SMTP 密码）在后台以掩码显示。

---

## 10. 附录

### 附录 A：环境变量完整参考

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `APP_ENV` | `dev` | 运行环境标识 |
| `HOST` / `PORT` | `0.0.0.0` / `4877` | 监听地址与端口 |
| `SITE_ID` | `local-demo` | 站点归属标识 |
| `DATABASE_URL` | `sqlite:///./agent_capture.db` | 数据库（可切 PostgreSQL） |
| `UPLOAD_ROOT` | 空 | 运行期文件根目录（上传/克隆的模板、诱饵文件、采集证据、MSF RPC 配置）；留空 = SQLite 数据库所在目录，Docker 部署即数据卷 `/data`，备份数据卷即备份全部状态 |
| `MAX_TEMPLATE_UPLOAD_MB` | `25` | 单个模板 / 诱饵文件上传上限（MB） |
| `MAX_DOCKER_IMAGE_MB` | `4096` | Docker 镜像 tar 导入上限（MB），镜像包流式送给 Docker、不占内存 |
| `MSF_RPC_CAFILE` | 空 | 远程 msfrpcd 的 TLS 证书按系统信任库校验；其使用私有 CA 签发时填 CA 证书路径。本机（回环）msfrpcd 的自签证书不校验，由 RPC 口令确认身份；口令保存在数据目录 `msf/msf_rpc.json`（权限 600），经环境变量传给 msfrpcd，不出现在进程列表 |
| `GUARD_MAX_BODY_MB` | `25` | 守护模式转发的请求体上限（MB），超过直接返回 413，不送达业务站；请求体按此上限流式读取 |
| `GUARD_MAX_HTML_MB` | `10` | 守护模式注入诱饵的 HTML 页面上限（MB），更大的页面原样流式转发、不注入 |
| `CHROMIUM_NO_SANDBOX` | `false` | 站点克隆用的无头浏览器默认带沙箱运行；仅在运行环境本身已隔离（如受限容器）且沙箱无法启动时置 `true` |
| `SECRET_KEY` | 无（必填） | 会话签名 / 蜜标令牌密钥；非 dev 环境沿用出厂示例值拒绝启动 |
| `ALLOW_INSECURE_DEFAULTS` | `false` | 允许非 dev 环境使用出厂默认 `SECRET_KEY`（仅限隔离实验环境） |
| `DEMO_LANDING` | `false` | `/`、`/help` 跳转控制台登录；默认 404，公开演示需显式设为 `1`，否则根路径会泄露安全路径 |
| `SESSION_COOKIE_SECURE` | `false` | HTTPS 部署置 `true`，会话 Cookie 加 `Secure` |
| `SESSION_COOKIE_NAME` | `ach_sid` | 公开会话 Cookie 名 |
| `ADMIN_SESSION_COOKIE_NAME` | `ach_admin` | 管理会话 Cookie 名 |
| `CANARY_HEADER_NAME` | `X-Request-Id` | 蜜标回显头名（伪装成常规请求 ID） |
| `INJECTOR_ENABLED` | `true` | 采集注入总开关 |
| `COLLECT_PATH` | `/collect/beacon` | beacon 回传路径 |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | 初始管理员 |
| `BOOTSTRAP_ADMIN_PASSWORD` | `admin` | 初始密码（必改） |
| `BOOTSTRAP_ADMIN_EMAIL` | `admin@example.local` | 初始邮箱 |
| `PUBLIC_API_DEFAULT_LIMIT` | `100` | 开放 API 分页上限 |
| `AGENT_INJECTION_ENABLED` | `true` | 提示词注入开关 |
| `AGENT_INJECTION_AGGRESSIVENESS` | `medium` | 注入激进度 |
| `RECON_JSONP_ENABLED` | `true` | JSONP 画像开关 |
| `RECON_BEACON_PATH` | `/recon/fingerprint` | 指纹回传路径 |
| `PAYLOAD_CALLBACK_HOST` | 空 | 载荷回调对外主机名 |
| `C2_ENABLED` | `true` | C2 子系统开关 |
| `C2_POLL_INTERVAL` | `5` | implant 轮询间隔（秒） |
| `C2_REGISTER_MAX_PER_IP_HOUR` | `10` | 单 IP 每小时匿名注册上限 |
| `NODE_AUTH_TOKEN` | 空 | 节点 API 认证令牌（留空则自动生成） |
| `ALERTS_ENABLED` | `false` | 告警真实投递开关 |
| `TRUST_PROXY_HEADERS` | `false` | 信任转发头（见 §4.2 警示） |
| `TRUSTED_PROXY_COUNT` | `1` | 可信代理层数（来源 IP 自 `X-Forwarded-For` 右起第 N 项取） |
| `CHALLENGE_ENABLED` | `true` | JS 质询开关 |
| `CHALLENGE_COOKIE_NAME` | `ach_chal` | 质询 Cookie 名 |
| `ISOLATION_TTL_MINUTES` | `60` | 隔离持续时间 |
| `CONSOLE_PUBLIC` | `false` | 事件控制台免登录 |
| `EVENT_RETENTION_DAYS` | `30` | 事件保留 |
| `HEARTBEAT_RETENTION_DAYS` | `7` | 心跳保留 |
| `LOGIN_LOG_RETENTION_DAYS` | `90` | 登录日志保留 |
| `HONEYPOT_SESSION_RETENTION_DAYS` | `60` | SSH 会话保留 |
| `SSH_ACCEPT_ALL` | `true` | SSH 任意凭证接受 |
| `SSH_HOSTNAME` | `web-prod-01` | 假 shell 主机名 |

### 附录 B：Cookie 与响应头速查

| 名称 | 类型 | 说明 |
|------|------|------|
| `ach_sid` | Cookie | 控制台会话标识（管理面） |
| `ach_chal` | Cookie | 控制台 JS 质询通过凭证 |
| `PHPSESSID` | Cookie | 欺骗面会话标识（伪装成常规 PHP 会话） |
| `X-Request-Id` | 请求头 | 蜜标回显命中即判定 Agent |
| `X-Node-Token` | 请求头 | 节点 API 认证 |

### 附录 C：常见问题（FAQ）

**Q1：接入后会影响业务性能吗？**
业务路径不经过 AC（方式一/三），仅新增 Nginx 一条前缀分流，性能影响可忽略；欺骗路径的延迟由 AC 承担。

**Q2：多个站点可以共用一个 AC 实例吗？**
可以。通过业务 Nginx 分别挂载不同域名的欺骗路径，配合 `SITE_ID` 与互联网系统台账区分归属；规模化建议方式五节点化。

**Q3：蜜标令牌会话结束后还能溯源吗？**
能。事件、招募名册与凭证观测按 `recruit_src` / session_id 持久关联，溯源不依赖在线会话。

**Q4：隔离误伤正常用户怎么办？**
后台「告警配置 → 主动隔离」可即时解除单条隔离；白名单 IP 强制 allow；必要时缩短 `ISOLATION_TTL_MINUTES`。

**Q5：升级 AC 会丢数据吗？**
全部运行期状态（数据库、上传/克隆的模板、证据、MSF RPC 配置）都在数据卷 `/data` 下，随 named volume 持久化；升级前建议 `docker compose stop honeypot` 后备份卷目录。从旧版本升级时，部署脚本会把旧容器内的上传文件自动迁入数据卷。

### 附录 D：依赖锁定

| 文件 | 内容 | 使用者 |
|------|------|--------|
| `requirements.lock` | 运行依赖的精确版本，附每个发行包的 SHA-256，对所有受支持的平台与 Python 版本通用 | Docker 镜像、`install.sh` 原生安装 |
| `requirements-full.lock` | 运行依赖 + 全部可选功能（站点克隆、Metasploit RPC、PostgreSQL、GeoIP），与前者版本一致 | 需要可选功能的原生部署；与 `requirements.lock` 二选一 |
| `requirements-dev.lock` | 运行依赖 + 测试与静态检查工具（可与 `requirements-full.lock` 一起安装） | 本地开发 |
| `api/requirements.txt` | `requirements.lock` 去掉服务器组件（Vercel 无服务器环境） | Vercel 部署 |

安装时 pip 逐包校验哈希（清单中全部条目带哈希即自动启用），任一包被篡改或版本漂移都会安装失败。`pyproject.toml` 中的直接依赖只给出已验证可用的版本区间，部署环境不会自行解析到未经测试的新版本。

升级依赖：修改 `pyproject.toml` 的区间后，在仓库根目录执行各锁文件头部记录的命令重新生成，跑完全部测试再重建镜像。
