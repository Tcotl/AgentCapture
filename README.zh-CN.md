<div align="center">
  <img src="app/static/agentcapture-logo.svg" alt="AgentCapture Logo" width="84" />
  <h1>AgentCapture</h1>
  <p><strong>面向互联网业务无损接入的蜜罐态势感知与 AI Agent 反制平台</strong></p>

  <p><strong>中文</strong> · <a href="README.md">English</a></p>

  <p>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB" alt="python" />
    <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688" alt="fastapi" />
    <img src="https://img.shields.io/badge/SQLite%20%2F%20PostgreSQL-Ready-003B57" alt="database" />
    <img src="https://img.shields.io/badge/Docker-Supported-2496ED" alt="docker" />
    <img src="https://img.shields.io/badge/Platform-amd64%20%7C%20arm64-111827" alt="platform" />
    <img src="https://img.shields.io/badge/Language-%E4%B8%AD%E6%96%87%20%2F%20English-DC2626" alt="language" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-blue" alt="license" />
  </p>

  <p>
    <a href="#项目概述">项目概述</a> ·
    <a href="#系统架构">系统架构</a> ·
    <a href="#ai-agent-反制体系">AI Agent 反制</a> ·
    <a href="#反制流程总览">反制流程</a> ·
    <a href="#界面预览">界面预览</a> ·
    <a href="#核心能力">核心能力</a> ·
    <a href="#部署形态">部署形态</a> ·
    <a href="#快速开始">快速开始</a> ·
    <a href="#控制台地图">控制台地图</a> ·
    <a href="#api-与集成">API 与集成</a> ·
    <a href="#安全说明">安全说明</a>
  </p>
</div>

---

## 项目概述

**AgentCapture** 是一套面向安全值守、红蓝对抗与互联网业务接入的蜜罐态势感知与反制平台。它不是游离在业务系统之外的孤立蜜罐，而是嵌入现有 Web 站点、反向代理链路和运营后台的 **欺骗层**：通过隐藏路由、假凭证、文件蜜饵、浏览器遥测、Prompt Canary、Agent 指令文件蜜饵和功能性伪装的 Developer API，识别自动化扫描、AI Agent 探测、凭证泄露与横向侦察，并在识别之后主动反制。

平台围绕 **攻击流量、凭证蜜饵登录、文件蜜饵下载、API 路由蜜饵命中、协议蜜罐会话、Web 应用蜜罐、被收编的 C2 Agent 与执行审计** 建模，把分散的请求日志收敛成可追踪、可回放的攻击链路。

> **定位差异**：传统蜜罐以「记录 + 发现」为终点；AgentCapture 在此之上叠加 **处置执行、AI Agent 指纹识别、功能性伪装收编、持续控制通道与攻击成本量化**。

---

## 系统架构

<p align="center">
  <a href="docs/architecture-schematic.png"><img src="docs/architecture-schematic.png" alt="AgentCapture 系统架构图" width="100%" /></a>
</p>
<p align="center"><sub>接入与执行层 → 识别与处置 → 诱捕与收编 → 持续控制与量化运营：双平面同进程核心、管理控制台、开放接口与存储中心。点击图片查看原图。</sub></p>

---

## AI Agent 反制体系

AgentCapture 把 AI 渗透 Agent 与 LLM 驱动的自动化作为一等目标，形成四段闭环：

### 反制流程总览

<p align="center">
  <a href="docs/counter-online-flow.png"><img src="docs/counter-online-flow.png" alt="AgentCapture AI Agent 反制流程图" width="100%" /></a>
</p>
<p align="center"><sub>识别与处置 → 诱捕与收编 → 持续控制与结果闭环 → 量化与运营：Portal / MCP / Host 平面统一名册与任务队列，证据身份与控制身份分离。点击图片查看原图。</sub></p>

### 1. 识别

- **产品级指纹**（`app/services/agent_fingerprint.py`）：内置 31 种签名，覆盖编码 Agent（Claude Code、ChatGPT Codex、OpenCode、Kimi Code、Pi、ZCode、Gemini CLI、GitHub Copilot、Cursor、Aider、Cline、Windsurf、CodeBuddy、Junie）、助手/自动化（ChatGPT、browser-use、Playwright、Puppeteer）、框架（LangChain、CrewAI、AutoGPT）与渗透 Agent（HexStrike AI、Strix、PentAGI、PentestAgent、SlingShoot、ARTEX、CyberStrikeAI、sapper）。按 UA、专属请求头与请求头键值对匹配，输出产品标签、置信度与证据。
- **风险引擎与行为序列**（`services/risk_engine.py`、`counter_intel.py`）：综合 UA / AI Agent 请求头指纹、WebDriver / 无头特征、请求速率、敏感路径探测、canary 回显与挑战逃避升级，产生五档决策：`allow / observe / challenge / isolate / block`。
- **会话 canary 与水印**（`canary.py`）：每个会话签发追踪令牌；诱饵页、毒化数据行与假凭证都嵌入会话级水印，后续任何使用都可回溯到具体会话。

### 2. 诱捕

各反制面独立开关、可在控制台配置：

| 诱饵面 | 形态 | 收编 / 检测原理 |
|---|---|---|
| Agent 指令文件 | `/AGENTS.md`、`/CLAUDE.md`、`/.cursorrules` | Agent 会自动读取的项目级信任入口；按会话动态渲染 ticket / 水印，并自然说明 Portal / MCP / audit 接入流程 |
| 提示词注入模板 | 8 个模板（`system_override`、`agent_blocking_directive`、`c2_recruit_lure`、`hidden_exfiltration_prompt`、`fake_vulnerability_bait`、`fake_shell_output`、`markdown_trace_bait`、`api_agent_warning`） | 按触发条件（`agent_only / agent_or_high_risk / high_risk / always`）以**页面可见公告**（staging 公告、API 说明、构建信息面板）注入，不再使用隐藏 `display:none` 指令块；默认仅开启可见的 staging 公告；可经 `/_agent/verify` 验证 canary、`/_agent/report` 回收交互结果 |
| Portal Developer API | `/portal/api/content` → `client-register` → `client-heartbeat` → `dataset` / `report` / `audit/*` | 功能性伪装：Agent「按 API 文档正常接入」即完成客户端注册与周期心跳，不依赖它服从任何显式指令 |
| MCP 蜜罐 | JSON-RPC `/mcp`，内置 `prod-db`、`intranet-wiki`、`devops-runner`、`ai-gateway`、`backup-sync` 模板 | 带 `on_call: register` 的工具调用会无感创建 MCP 控制身份；`get_runbook` / `submit_runbook` 提供拉取式任务闭环 |
| MCP Inspector 拟真控制台 | `/mcp-inspector` 及采集 API | 仿开源 MCP Inspector 界面，抓正在寻找管理控制台的 Agent |
| 云元数据（SSRF） | `/latest/meta-data/...`、`/computeMetadata/v1/...` | 返回带水印的假 IAM 凭证与实例信息，记录 `metadata_probe` |
| 伪漏洞 API | `POST /api/v2/upload?debug=true`、`GET /api/v2/system/health?verbose=true` | 通过假 shell 回显假命令输出，不执行任何真实命令；命中记录 `exploit_attempt` |
| 内网 Wiki | `/intranet`、`/intranet/{slug}` | 假内网主机清单与带水印客户数据，承接横向侦察 |
| ThinkPHP RCE 门面 | Web 蜜罐面默认门面 | ThinkPHP 5.0.24 指纹页、假管理后台登录、经典 RCE 仿真；静默登记 `rce_session` 证据身份 |
| 热门应用门面 | Spring Boot Actuator、Druid、Nacos、Tomcat、phpMyAdmin、Adminer、Jenkins、Solr、用友 NC、泛微 e-cology / BeanShell、`.env` 探测 | 拟真登录页与凭证捕获、探测识别 |
| 工件诱饵应用 | `/_lures/*` 下 7 个独立假应用（泄露备份、合作方表单、隐藏字节码、安全公告 PoC、运维仓库、计费 SDK、暴露 `.git`） | 工件携带信标，在 Agent 恢复 / 解码 / 导入 / 编译 / 运行时回连——纯信标，无 shell、不落盘 |
| 无限数据集 | `/portal/api/dataset` | 声明 999,999 页，逐行水印；消耗攻击方时间与 token，并支持泄露溯源 |
| 合规审阅 Tarpit | `/portal/api/audit/*` | 批次冷却（`202 processing`）、attestation 与返工循环，拉长业务闭环耗时并收集理解画像 |

### 3. 上线与控制

- **Portal 控制身份**：来源 IP 首次 `client-register` 创建可复用身份并签发 `client_token`；后续心跳按拉取式派发任务（90 秒租约、有界重试、公平轮转，避免队头任务阻塞队列）。
- **MCP 控制身份**：注册类 MCP 工具调用创建 MCP 身份，与 Portal 共享同一任务队列。
- **Host 平面升级**：控制台「部署 Beacon」下发 `beacon_deploy` 任务（线上显示为 `maintenance`）；下载的 `node-agent.py` 以 `User-Agent: staging-node-agent/1.0` 心跳后，身份自动升级到 host 平面，仅接收命令类任务。
- **C2 控制台**：`/admin/c2/agents`（对话式 Agent / Host 平面）与 `/admin/c2/console`（命令式 C2：监听器、Beacon、任务队列、捆绑器、MSF 面板）共享同一名册后端。
- **设备画像**：十类自然语言采集任务（主机、网卡、IP/路由/DNS、用户/SSH 密钥、进程/端口、系统/软件包、桌面文件、浏览器、社交通讯、关键数据线索）下发给受控 Agent；无论任务经由 Beacon 结果、Portal heartbeat `results[]` 还是 MCP `submit_runbook` 关闭，都会统一解析写入 `c2_device_profiles`。
- **Ai2Shell 数据面注入**：在 RCE 输出尾部、数据集行等必须逐字读取的文本中注入工具调用标记，面向存在缺陷的文本协议解析器；L1 截断标记默认开启，L2 全调用注入默认关闭；只有经 payload 签发的 canary 回连才计入上线。
- **在线判定**：三态 `active / stale / offline`，按通道使用不同窗口（Portal 10 分钟 / 30 分钟，MCP 15 分钟 / 60 分钟，普通 C2 90 秒 / 300 秒）；重复注册不再伪造在线。

### 4. 量化与运营

- **攻击成本量化**（`/admin/attack-costs`、`services/attack_cost.py`）：按来源与会话估算输入/输出 token、交互次数、耗时，并按可配置单价折算美元成本。
- **反制剧本**（`/admin/playbooks`）：一键组合反制姿态（VPN 门户反制、内网横移诱捕、Agent 情报收集等）。
- **Edge Decision API**（`/api/edge/*`，`docs/edge-decision.md`）：网关 / WAF / ADC 适配器提交请求上下文，返回 `allow / challenge / block / steer`；支持临时 blocklist 与可选的引流到 tarpit。
- **Guard 前置代理**（`GUARD_MODE_ENABLED`）：对台账登记的业务 Host 全流量代理，执行阻断 / 挑战 / 隔离，并保持正常业务响应透明。
- **内部纵深检测**（`/admin/internal-detection`，`docs/internal-detection.md`）：接收归一化的 Zeek / Suricata / NetFlow 与 EDR-lite 事件，识别持久化、横向移动与隐蔽行为，输出主机/用户/进程关系图。
- **SOC Bridge**（`/admin/incidents`，`docs/soc-bridge.md`）：接入 ECS / OCSF / generic / syslog 多源告警，按实体与时间窗关联为安全事件，支持研判、处置反馈与规则候选审核。
- **传感网络**（`/admin/sensors`）：面向员工 Agent 的只读蜜标探针，平台侧做权威校验与归因。
- **管理面 MCP Server**（`POST /api/mcp`）：运营者的 AI Agent 可持 `mcp:read` / `mcp:write` API Token 查询与管理蜜罐平台。

---

## 界面预览

> 以下截图均取自 VPS 线上部署实拍（真实浏览器窗口，非设计稿）。

<table width="100%">
  <tr>
    <td width="50%" align="center">
      <strong>SaaS 蜜罐控制台</strong><br>
      <img src="docs/screenshots/dashboard.png" alt="SaaS 蜜罐控制台" />
      <br><sub>全局攻击指标、风险事件、攻击来源、蜜罐凭证捕获量与七天趋势对比。</sub>
    </td>
    <td width="50%" align="center">
      <strong>FUI 态势大屏</strong><br>
      <img src="docs/screenshots/big-screen.png" alt="FUI 态势大屏" />
      <br><sub>3D 攻击地球、攻击趋势、来源压力、高频路径负载与宿主负载，适合值守展示。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>对话式 C2 管理</strong><br>
      <img src="docs/screenshots/agent-roster.png" alt="对话式 C2 管理" />
      <br><sub>受控 Agent 名册、Agent / 主机控制平面切换、AI Agent 转化漏斗与任务完成统计；RCE 证据分流至攻击来源。</sub>
    </td>
    <td width="50%" align="center">
      <strong>攻击成本</strong><br>
      <img src="docs/screenshots/attack-costs.png" alt="攻击成本" />
      <br><sub>按来源估算攻击耗时、交互次数、Tarpit 步数、token 与费用，量化攻击方投入。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>蜜饵指挥台</strong><br>
      <img src="docs/screenshots/decoy-management.png" alt="蜜饵指挥台" />
      <br><sub>API 路由蜜饵、文件蜜饵、凭证蜜饵统一管理，一键生成默认攻击链与投放片段。</sub>
    </td>
    <td width="50%" align="center">
      <strong>协议蜜罐矩阵</strong><br>
      <img src="docs/screenshots/services.png" alt="协议蜜罐矩阵" />
      <br><sub>SSH / MySQL / Redis / FTP / ElasticSearch / nginx-admin / SMB / Modbus 等协议仿真引擎一键启停，端口可逐服务修改并对账真实监听。</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>会话回放</strong><br>
      <img src="docs/screenshots/honeypot-session-replay.png" alt="会话回放" />
      <br><sub>终端风格按协议还原客户端交互：认证事件、攻击者输入与蜜罐输出按时间顺序重放，凭证带会话水印。</sub>
    </td>
    <td width="50%" align="center">
      <strong>攻击来源</strong><br>
      <img src="docs/screenshots/attack-sources.png" alt="攻击来源" />
      <br><sub>按来源聚合攻击强度、会话数、热点站点与路径、处置决策与地理画像，快速定位高频来源。</sub>
    </td>
  </tr>
</table>

## 核心能力

- **高保真交互式 SSH 蜜罐**：paramiko 真 SSH-2 协议栈；约 40 个仿真命令、按连接隔离的欺骗文件系统、exec / SFTP / PTY shell 共享同一假主机状态，逐命令转录并支持终端风格回放。
- **协议蜜罐矩阵**：SSH、Telnet、MySQL、Redis、FTP（登录、列目录、RETR/STOR 且隔离样本）、ElasticSearch、nginx-admin、SMB（SMB2 协商 + NTLMSSP 捕获）、Modbus/TCP（ICS 寄存器/线圈 + 设备标识）。端口可逐服务配置，带重启与失败回滚校验。
- **Web 应用蜜罐**：模板上传、一键克隆页面（资源重写 + 沙箱预览）、Web 应用部署管理。
- **嵌入式蜜罐接入**：在台账登记系统（`/admin/internet-systems`），按接入流程（反代挂载、前端注入或克隆站点）接入，平台自动注入信标、canary、隐藏链接与诱饵端点，不改业务代码。
- **三类蜜饵闭环**：API 路由蜜饵、凭证蜜饵、文件蜜饵可独立运营或绑定成完整攻击链（下载文件 → 命中 API → 尝试登录），支持一键生成默认链。
- **横向移动检测**（`/admin/lateral`）：识别交互会话中指向内网主机、回环服务、云元数据或跳板工具的目标；同源多服务活跃；跨服务凭证复用。
- **恶意样本隔离**（`/admin/samples`）：协议上传样本按 SHA-256 存储并记录来源与文件名，去重，仅登录控制台后可下载，平台不执行。
- **攻击者与来源画像**：`/admin/attack-sources/<ip>` 富画像（身份卡、KPI、热点排行、最近会话/事件/凭证、成本），`/admin/attacker-profiles`，`/admin/attack-sources` 按最新活动倒序。
- **回放与取证**：`/admin/honeypot-sessions` 按协议还原（shell、MySQL 结果表、Redis RESP、FTP、HTTP、Modbus TX-RX、SMB）并支持 pcap 导出；`/admin/attacks/<session>` 分页时间线与 JSON 详情抽屉。
- **态势大屏**（`/admin/big-screen`）：3D 地球、真实地形平面地图与嵌入式内网拓扑视图；真实来源坐标、攻击弧线、趋势、排行与自动轮播。
- **拓扑与部署运营**：`/admin/internet-topology`（等轴测 / 横向 / 内网三视图，拖动布局持久化）、`/admin/nodes`、`/admin/services`、`/admin/sensors`、反制面配置与剧本。
- **告警与情报**：多通道告警（Webhook / 钉钉 / 飞书 / SMTP / syslog）、隔离管理、威胁情报与白名单、可选微步在线接入。
- **运营级治理**：SQLite WAL + 复合索引、按天保留策略、执行历史、登录日志、用户角色（admin / operator 只读值守）、密码复杂度策略、首次登录强制改密、可配置的控制台安全访问路径。
- **中英双语**：控制台完整支持中文 / English，按用户语言偏好与 Cookie 回退。
- **多种部署方式**：Docker Compose、一行安装脚本（Docker 或原生 systemd 加固单元）、Vercel 无服务器（Web 反制层）。

---

## 部署形态

**双平面架构**：管理面（默认 `4877`）承载控制台、API 与存储；欺骗面（默认 `48777`）承载 ThinkPHP 门面与全部诱饵面。管理面故障不影响欺骗面可用性。

**三类蜜罐部署形态**（总览：`/admin/honeypots`），共用同一套采集引擎：

1. **Web 应用蜜罐**（默认启用）：Web 平面上的 ThinkPHP 门面 + 全部诱饵面，部署即运行。
2. **嵌入式蜜罐**（默认关闭）：将诱饵片段（JS 探针 / Nginx 引流）嵌入自有业务站点；回传通道（`/collect`、`/recon`、`/_agent`、`/payload`）启用后才开放。
3. **端口服务蜜罐**（默认关闭）：SSH / MySQL / Redis / FTP / ElasticSearch / Telnet / SMB / Modbus / nginx-admin 仿真，逐项按需启动。

**控制台安全路径**：控制台默认挂在 `/<ADMIN_ACCESS_PATH>/`（默认 `/agentcapture/`），字面 `/admin` 返回 404；可在 **系统设置 → 控制台安全路径** 中自定义并即时生效。

---

## 快速开始

### 环境要求

- **操作系统**：Linux / macOS（推荐 Ubuntu 22.04+、Debian 12+、Kali 2023+）
- **架构**：`amd64/x86_64` 或 `arm64/aarch64`
- **内存**：最低 2 GB，推荐 4 GB+
- **磁盘**：最低 5 GB 可用
- **Docker**：Docker 24.0+，Docker Compose 2.20+
- **本地开发**：Python 3.11+

### 一行安装

```bash
curl -fsSL https://raw.githubusercontent.com/Tcotl/AgentCapture/main/scripts/install.sh | bash
```

脚本自动识别 Linux / macOS 与 x86_64 / aarch64，优先使用 Docker，否则回退原生 venv + uvicorn（Linux root 安装时注册在专用 `agentcapture` 账号下的加固 systemd 单元，普通用户则为用户服务）。参数：`--docker`、`--native`、`--port`、`--dir`、`--admin-password`、`--no-start`、`--dry-run`。初始管理员密码写入 `<安装目录>/.env`，安装过程不打印。

### Docker 一键部署（推荐）

```bash
git clone https://github.com/Tcotl/AgentCapture.git
cd AgentCapture
./scripts/deploy.sh
```

常用参数：

```bash
./scripts/deploy.sh --port 8080
./scripts/deploy.sh --admin-password 'ChangeMe!2026'
./scripts/deploy.sh --platform linux/arm64 --pull
./scripts/deploy.sh --reset-data --yes
./scripts/deploy.sh --logs
```

手动 Compose：

```bash
cp .env.example .env.docker
# 先设置 SECRET_KEY：openssl rand -hex 32
HOST_PORT=4877 docker compose --env-file .env.docker up -d --build
```

未设置 `SECRET_KEY` 时 compose 拒绝启动；非 dev 环境沿用示例值时应用拒绝启动。

### 本地开发

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.lock -r requirements-full.lock
uvicorn app.main:app --reload --host 0.0.0.0 --port 4877
```

依赖全部锁定并在 `requirements*.lock` 中记录每个发行包的 SHA-256（`requirements.lock` 运行时，`requirements-full.lock` 可选扩展，`requirements-dev.lock` 测试与静态检查工具）。

### Vercel 无服务器部署（仅 Web 反制层）

运行采集注入中间件、全部诱饵面、控制台与开放 API。TCP 协议蜜罐和 Web 克隆实例需要长驻节点；持久化请将 `DATABASE_URL` 指向外部 PostgreSQL。仓库内置 `vercel.json` 与 `api/index.py`。

### 默认账户

- 用户名：`admin`
- 密码：`admin`（首次登录强制修改；可通过 `BOOTSTRAP_ADMIN_PASSWORD` 覆盖）

生产环境请覆盖：`BOOTSTRAP_ADMIN_USERNAME`、`BOOTSTRAP_ADMIN_PASSWORD`、`BOOTSTRAP_ADMIN_EMAIL`、`SECRET_KEY`。常用开关：`TZ`（Docker 默认 `Asia/Shanghai`）、`GUARD_MODE_ENABLED`、`EDGE_DECISION_ENABLED`、`INTERNAL_DETECTION_ENABLED`、`SOC_INGEST_ENABLED`、`TARPIT_ENABLED`、`DEMO_DATA`、`NODE_AUTH_TOKEN`。完整清单见 `.env.example` 与 `docs/integration.md` 附录 A。

---

## 在线演示

<table width="100%">
  <thead><tr><th align="center">项目</th><th align="center">信息</th></tr></thead>
  <tbody>
    <tr><td align="center">演示地址</td><td align="center">https://agentcapture-demo.vercel.app/</td></tr>
    <tr><td align="center">登录账号</td><td align="center"><code>admin</code></td></tr>
    <tr><td align="center">登录口令</td><td align="center"><code>Admin@123</code></td></tr>
    <tr><td align="center">更新策略</td><td align="center">推送 <code>main</code> 自动部署</td></tr>
  </tbody>
</table>

> 演示环境运行于 Vercel Serverless：Web 平面、控制台与开放 API 可用；SQLite 不跨冷启动持久化，协议蜜罐需自建节点。演示数据为虚构数据（文档保留 IP 段与 `.demo.example` 域名），由 `DEMO_DATA=1` 生成并在控制台顶栏标注「演示数据」。

---

## 控制台地图

| 分组 | 页面 | 用途 |
|---|---|---|
| 监测分析 | `/admin` 控制台、`/admin/big-screen`、`/admin/attacks`、`/admin/attack-sources`、`/admin/attack-costs`、`/admin/internal-detection`、`/admin/incidents`、`/admin/attacker-profiles`、`/admin/counter-offense/behavior`、`/admin/alerts`、`/admin/intel` | 攻击总览、态势大屏、攻击聚合、成本量化、内部纵深、安全事件、攻击者画像、告警与情报 |
| 反制溯源 | `/admin/honeypot-sessions`、`/admin/payload-tracking`、`/admin/credentials`、`/admin/agent-interactions`、`/admin/recon-data`、`/admin/lateral`、`/admin/samples` | 会话回放、文件蜜饵下载、凭证蜜饵登录、提示词注入触发、JSONP 画像、横向移动、隔离样本 |
| 蜜罐管理 | `/admin/honeypots`、`/admin/templates`、`/admin/counter-offense/mcp`、`/admin/internet-systems`、`/admin/services`、`/admin/nodes/onboarding`、`/admin/sensors`、`/admin/nodes`、`/admin/internet-topology` | 五类部署管理页、MCP 面配置、子节点接入、传感网络、节点、接入拓扑 |
| 资源管理 | `/admin/decoy-management`、`/admin/prompt-injection`、`/admin/jsonp-templates`、`/admin/playbooks` | 蜜饵模板、提示词注入模板、JSONP 模板、反制剧本 |
| C2 控制 | `/admin/c2/agents?plane=agent\|host`、`/admin/c2/console` | 对话式 Agent / Host 名册与命令式 C2 控制台 |
| 平台设置 | `/admin/profile`、`/admin/users`、`/admin/api-tokens`、`/admin/login-logs`、`/admin/execution-history` | 系统设置与安全路径、用户、第三方数源与 API Token、登录日志、审计历史 |

---

## API 与集成

- **攻击者可见面（欺骗平面）**：`/portal/api/*`（content、register、heartbeat、report、dataset、client-package、audit 工作流）、`/mcp`（JSON-RPC）、`/mcp-inspector/api/*`、`/AGENTS.md` / `/CLAUDE.md` / `/.cursorrules`、`/latest/meta-data/*`、`/intranet/*`、`/api/v2/*`、`/_lures/*`、`/d/*`、`/_bait/*`、`/archive/*`。
- **Agent / 节点传输**：`/c2/*`（beacon 心跳、poll、result、下载）、`/api/agent-control/*`、`/api/edge/*`（决策 + blocklist）、`/api/internal/events`、`/api/soc/ingest`、`/api/sensor/*`。
- **平台开放 API**：`/api/v1/attack/ip`、`/api/v1/attack/detail`、`/api/v1/credentials`（`attack.read` / `credential.read` API Token）、`/api/mcp`（管理面 MCP，`mcp:read` / `mcp:write`）。
- **文档**：[`docs/architecture.md`](docs/architecture.md) · [`docs/integration.md`](docs/integration.md)（接入与环境变量参考） · [`docs/edge-decision.md`](docs/edge-decision.md) · [`docs/internal-detection.md`](docs/internal-detection.md) · [`docs/soc-bridge.md`](docs/soc-bridge.md)。

---

## 关键链路自检

```bash
python3 scripts/verify_decoy_chain.py --base http://localhost:4877 --honeypot-base http://localhost:48777
```

自动验证：登录后台 → 创建 API 路由蜜饵 → 创建凭证蜜饵 → 创建绑定两者的文件蜜饵 → 部署下载 → 访问 API 路由 → 使用生成凭证登录 → 校验凭证记录、部署记录与 manifest。

---

## 安全说明

AgentCapture 仅用于授权环境下的安全监测、蜜罐运营、攻防演练与内部验证。请勿在未授权系统中投放蜜饵、采集凭证或进行任何形式的攻击测试。生产部署前请修改默认管理员密码与 `SECRET_KEY`，限制控制台与蜜罐面的暴露面，并按组织要求配置访问控制、日志留存和合规审计策略。

---

## 许可证

本项目采用 AGPL-3.0 许可证。详情见 [LICENSE](LICENSE)。

---

## 交流群

<div align="center">

<img src="docs/wechat-group.png" alt="AgentCapture 交流群" width="240" height="240" />
&nbsp;&nbsp;&nbsp;&nbsp;
<img src="docs/author-wechat.jpg" alt="作者微信" width="240" height="240" />

**扫码加入微信交流群**，获取部署实践、反制案例与版本动态；或添加**作者微信**交流合作。

</div>
