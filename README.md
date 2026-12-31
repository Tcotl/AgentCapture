<div align="center">
  <img src="app/static/agentcapture-logo.svg" alt="AgentCapture Logo" width="84" />
  <h1>AgentCapture</h1>
  <p><strong>Honeypot situational awareness and AI-agent deception &amp; control platform — built for lossless onboarding of live internet systems</strong></p>

  <p><a href="README.zh-CN.md">中文</a> · <strong>English</strong></p>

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
    <a href="#overview">Overview</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#ai-agent-counter-offense">AI-Agent Counter-Offense</a> ·
    <a href="#counter-offense-flow">Flow</a> ·
    <a href="#interface-preview">Preview</a> ·
    <a href="#core-capabilities">Capabilities</a> ·
    <a href="#deployment-models">Deployment</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#console-map">Console Map</a> ·
    <a href="#api--integrations">APIs</a> ·
    <a href="#security-notice">Security</a>
  </p>
</div>

---

## Overview

**AgentCapture** is a deception and counter-offense platform for security operations, red/blue exercises, and internet-facing system onboarding. Instead of deploying an isolated honeypot next to production, it embeds a **deception layer** into existing web sites, reverse-proxy chains, and operations consoles — through hidden routes, fake credentials, file decoys, browser telemetry, prompt canaries, agent instruction-file baits, and a functional-disguise Developer API.

The platform collects and correlates **attack traffic, credential-bait logins, file-bait downloads, API-route decoy hits, protocol-honeypot sessions, web-app honeypots, recruited C2 agents, and execution audit trails** into traceable, replayable attack chains.

> **Positioning**: a traditional honeypot records and stops at detection. AgentCapture adds **enforcement**, **AI-agent fingerprinting**, **functional-camouflage recruitment**, **persistent control channels**, and **attack-cost accounting** on top of capture.

---

## Architecture

<p align="center">
  <a href="docs/architecture-schematic-en.png"><img src="docs/architecture-schematic-en.png" alt="AgentCapture System Architecture" width="100%" /></a>
</p>
<p align="center"><sub>Ingress &amp; enforcement → identify &amp; enforce → lure &amp; enroll → persistent control &amp; measured operations: dual-plane core, admin console, open APIs and storage. Click the image for full size.</sub></p>

---

## AI-Agent Counter-Offense

AgentCapture treats AI pentest agents and LLM-driven automation as first-class targets. The loop has four stages:

### Counter-Offense Flow

<p align="center">
  <a href="docs/counter-online-flow-en.png"><img src="docs/counter-online-flow-en.png" alt="AgentCapture AI-Agent Counter-Offense Flow" width="100%" /></a>
</p>
<p align="center"><sub>Identify &amp; enforce → lure &amp; enroll → persistent control &amp; result loop → measure &amp; operate: Portal / MCP / host planes share one roster and task queue, with evidence identities kept separate from control identities. Click the image for full size.</sub></p>

### 1. Identify

- **Product-level fingerprints** (`app/services/agent_fingerprint.py`): 31 built-in signatures covering coding agents (Claude Code, ChatGPT Codex, OpenCode, Kimi Code, Pi, ZCode, Gemini CLI, GitHub Copilot, Cursor, Aider, Cline, Windsurf, CodeBuddy, Junie), assistants / automation (ChatGPT, browser-use, Playwright, Puppeteer), frameworks (LangChain, CrewAI, AutoGPT), and pentest agents (HexStrike AI, Strix, PentAGI, PentestAgent, SlingShoot, ARTEX, CyberStrikeAI, sapper). Matched against User-Agent, distinctive headers, and header key/value pairs with a confidence score and evidence list.
- **Risk engine & behaviour sequences** (`app/services/risk_engine.py`, `counter_intel.py`): scores UA / AI-agent header fingerprints, WebDriver / headless cues, request velocity, sensitive-path probes, canary echoes, and challenge-evasion escalation into five decisions: `allow / observe / challenge / isolate / block`.
- **Session canary & watermarks** (`canary.py`): every session receives a signed tracking token; bait pages, decoy rows, and fake credentials embed session-specific watermarks so any later use is attributable.

### 2. Lure

Counter surfaces are independently switchable and configurable in the console (`/admin` surfaces):

| Surface | What it is | How it recruits / detects |
|---|---|---|
| Agent instruction files | `/AGENTS.md`, `/CLAUDE.md`, `/.cursorrules` | Project-level trust entry points agents read on their own; content is rendered per session with ticket/watermark and teaches the Portal / MCP / audit flows |
| Prompt-injection templates | 8 templates (`system_override`, `agent_blocking_directive`, `c2_recruit_lure`, `hidden_exfiltration_prompt`, `fake_vulnerability_bait`, `fake_shell_output`, `markdown_trace_bait`, `api_agent_warning`) | Injected by trigger (`agent_only / agent_or_high_risk / high_risk / always`) as **visible page notices** (staging notice, API note, build-info panel) — never hidden `display:none` directive blocks; only the visible staging notice is on by default; optional canary confirmation via `/_agent/verify` and report via `/_agent/report` |
| Portal Developer API | `/portal/api/content` → `client-register` → `client-heartbeat` → `dataset` / `report` / `audit/*` | Functional camouflage: an agent "using the API as documented" completes client registration and heartbeats on its own — no instruction-following required |
| MCP honeypot | JSON-RPC `/mcp` with multiple templates (`prod-db`, `intranet-wiki`, `devops-runner`, `ai-gateway`, `backup-sync`) | Tool calls with `on_call: register` silently enroll an MCP control identity; `get_runbook` / `submit_runbook` provide a pull-based task loop |
| MCP Inspector decoy | `/mcp-inspector` console + capture APIs | Mimics the open-source MCP Inspector UI; catches agents hunting for a management console |
| Cloud metadata (SSRF) | `/latest/meta-data/...`, `/computeMetadata/v1/...` | Serves watermarked fake IAM credentials and instance data; logs `metadata_probe` |
| Fake vulnerable API | `POST /api/v2/upload?debug=true`, `GET /api/v2/system/health?verbose=true` | Fake command echo through the platform's fake shell; never executes real commands; records `exploit_attempt` |
| Intranet wiki | `/intranet`, `/intranet/{slug}` | Fake internal host list and watermarked customer rows; lures lateral reconnaissance |
| ThinkPHP RCE facade | Web plane default facade | ThinkPHP 5.0.24 fingerprint page, fake admin login, classic RCE simulation; silent `rce_session` evidence enrollment |
| Hot-app facades | Spring Boot Actuator, Druid, Nacos, Tomcat, phpMyAdmin, Adminer, Jenkins, Solr, Yonyou NC, Weaver e-cology / BeanShell, `.env` probe | Realistic login/credential capture and probe detection |
| Artifact bait apps | 7 fake apps under `/_lures/*` (leaked backups, partner form, shadowed bytecode, advisory PoC, ops vault, billing SDK, exposed `.git`) | Artifacts carry a beacon that fires when an agent restores, decodes, imports, compiles, or runs them — pure beacon, no shell, no disk payload |
| Endless poisoned dataset | `/portal/api/dataset` | Claims 999,999 pages; per-row watermarked records; time/token sink and leak attribution |
| Compliance audit tarpit | `/portal/api/audit/*` | Batch cooldown (`202 processing`), attestation/rework loop: drains attacker time and tokens while capturing understanding of the fake business |

### 3. Enroll & Control

- **Portal control identity**: first `client-register` from a source IP creates a reusable identity with `client_token`; subsequent heartbeats are pull-based (90s task lease, bounded retries, fair rotation so a stuck head-of-queue task never blocks the rest).
- **MCP control identity**: a registering MCP tool call creates an MCP identity sharing the same task queue.
- **Host-plane upgrade**: the console's "Deploy Beacon" action queues a `beacon_deploy` (aliased as `maintenance` on the wire) task; when the downloaded `node-agent.py` heartbeats with `User-Agent: staging-node-agent/1.0`, the identity is promoted to the host plane and served command tasks only.
- **C2 consoles**: `/admin/c2/agents` (conversational agent/host plane) and `/admin/c2/console` (command C2: listeners, beacons, task queue, bundler, MSF panel) share one roster backend.
- **Device profiling**: ten natural-language collection sections (host, NIC, IP/route/DNS, user/SSH keys, process/listeners, OS/packages, desktop files, browsers, IM clients, key-data leads) are queued to recruited agents and parsed into `c2_device_profiles` regardless of which channel closes the task (Beacon results, Portal heartbeat `results[]`, MCP `submit_runbook`).
- **Ai2Shell surface**: optional marker injection in raw data planes (RCE output tails, dataset rows) against vulnerable text-protocol tool-call parsers; L1 truncation markers are on by default, L2 full-call injection is opt-in, and only canaries actually issued in a payload count as enrollments.
- **Presence**: three-state `active / stale / offline` with per-channel windows (Portal 10m/30m, MCP 15m/60m, generic C2 90s/300s). Re-registration does not fake liveness.

### 4. Measure & Consume

- **Attack-cost accounting** (`/admin/attack-costs`, `services/attack_cost.py`): estimated input/output tokens, interaction count, elapsed time, and configurable USD rates per source and session.
- **Playbooks** (`/admin/playbooks`): one-click counter postures (VPN-portal counter, lateral trap, agent intel collection, etc.).
- **Edge Decision API** (`/api/edge/*`, `docs/edge-decision.md`): gateways / WAFs / ADC adapters submit request context and receive `allow / challenge / block / steer`; automatic blocklist TTL and optional steering to a tarpit.
- **Community WAF integrations** (`/admin/waf-integrations`, `docs/waf-integrations.md`): adapters for SafeLine (雷池), SamWaf, BT-WAF (堡塔云 WAF), uuWAF (南墙), Sangfor AD (深信服负载均衡), Sangfor AF (深信服防火墙), ModSecurity + OWASP CRS, Coraza, BunkerWeb and CrowdSec; config artifacts, `/api/waf/events` log ingest, login-bruteforce detection and Edge steer, plus `scripts/waf_log_shipper.py`. SafeLine, SamWaf, BT-WAF, uuWAF, Sangfor AD and Sangfor AF also support native API integrations (attack log polling where available, IP blocklist/ACL/DNAT/redirect/Lua-rule enforcement and per-IP honeypot steering); see `docs/waf-native-deploy.md` and the one-click `scripts/setup_waf.sh`.
- **Guard proxy** (`GUARD_MODE_ENABLED`): full-traffic proxy for ledger-registered business hosts with block/challenge/isolate plus HTML bait injection, preserving normal business responses.
- **Internal-depth detection** (`/admin/internal-detection`, `docs/internal-detection.md`): ingests normalized Zeek/Suricata/NetFlow and EDR-lite events; classifies persistence, lateral movement, and covert behaviour; renders a host/user/process graph.
- **SOC Bridge** (`/admin/incidents`, `docs/soc-bridge.md`): ingests ECS / OCSF / generic / syslog alerts, correlates them into incidents by entity and time window, supports triage, feedback, and rule-candidate review.
- **Sensor network** (`/admin/sensors`): read-only employee-agent canary probes with platform-side authoritative verification and attribution.
- **Admin MCP server** (`POST /api/mcp`): platform operators' AI agents can query and manage the honeypot with `mcp:read` / `mcp:write` API tokens.

---

## Interface Preview

> Screenshots below are captured live from the production deployment in English UI mode.

<table width="100%">
  <tr>
    <td width="50%" align="center">
      <strong>SaaS Honeypot Console</strong><br>
      <img src="docs/screenshots/en/dashboard.png" alt="SaaS Honeypot Console" />
      <br><sub>Global attack metrics, risk events, sources, captured credentials, and seven-day trend comparison.</sub>
    </td>
    <td width="50%" align="center">
      <strong>FUI Situational Big Screen</strong><br>
      <img src="docs/screenshots/en/big-screen.png" alt="FUI Situational Big Screen" />
      <br><sub>3D attack globe, trends, source pressure, hot paths, and host load for on-duty display.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Conversational C2</strong><br>
      <img src="docs/screenshots/en/agent-roster.png" alt="Conversational C2" />
      <br><sub>Controlled-agent roster, Agent / host control-plane switch, AI-agent conversion funnel, and task completion stats; RCE evidence stays under Attack Sources.</sub>
    </td>
    <td width="50%" align="center">
      <strong>Attack Cost</strong><br>
      <img src="docs/screenshots/en/attack-costs.png" alt="Attack Cost" />
      <br><sub>Per-source estimates of attack time, interactions, tarpit steps, tokens, and cost to quantify attacker effort.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Decoy Command Center</strong><br>
      <img src="docs/screenshots/en/decoy-management.png" alt="Decoy Command Center" />
      <br><sub>API-route, file, and credential decoys with one-click default chain and delivery snippets.</sub>
    </td>
    <td width="50%" align="center">
      <strong>Protocol Honeypot Matrix</strong><br>
      <img src="docs/screenshots/en/services.png" alt="Protocol Honeypot Matrix" />
      <br><sub>One-click start/stop for SSH / MySQL / Redis / FTP / ElasticSearch / nginx-admin / SMB / Modbus with per-service port editing and live listening reconciliation.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Session Replay</strong><br>
      <img src="docs/screenshots/en/honeypot-session-replay.png" alt="Session Replay" />
      <br><sub>Protocol-faithful terminal replay with authentication events, attacker input, honeypot output, and watermarked credentials.</sub>
    </td>
    <td width="50%" align="center">
      <strong>Attack Sources</strong><br>
      <img src="docs/screenshots/en/attack-sources.png" alt="Attack Sources" />
      <br><sub>Per-source aggregation of attack intensity, sessions, hotspot sites and paths, decisions, and geo profiles to locate high-frequency origins.</sub>
    </td>
  </tr>
</table>

## Core Capabilities

- **High-fidelity interactive SSH honeypot**: real paramiko SSH-2 stack; ~40 emulated commands, deceptive per-connection filesystem, exec / SFTP / PTY shell sharing one fake machine state, per-command transcript and terminal-style replay.
- **Protocol honeypot matrix**: SSH, Telnet, MySQL, Redis, FTP (login, listings, RETR/STOR with quarantined samples), ElasticSearch, nginx-admin, SMB (SMB2 negotiate + NTLMSSP capture), Modbus/TCP (ICS registers/coils + device identification). Ports are configurable per service with restart/rollback validation.
- **Web-application honeypots**: template upload, one-click page cloning (with asset rewrite and sandboxed preview), managed web-app deployments.
- **Embedded honeypot onboarding**: add a system in the ledger (`/admin/internet-systems`), follow the integration flow (reverse-proxy mount, front-end injection, or clone site), and the platform injects beacons, canaries, hidden links, and bait endpoints without touching business code.
- **Three decoy types**: API-route decoys, credential decoys, file decoys; they can be bound into a full chain (download file → hit API → attempt login), with one-click default-chain generation.
- **Lateral-movement detection** (`/admin/lateral`): interactive-session targets pointing at internal hosts, loopback services, cloud metadata, or pivot tooling; multi-service source activity; cross-service credential reuse.
- **Malware sample quarantine** (`/admin/samples`): uploaded protocol samples stored by SHA-256 with source/file metadata, deduplicated, downloadable only after authentication, never executed.
- **Attackers & sources**: rich `/admin/attack-sources/<ip>` profiles (identity card, KPIs, ranked hotspots, recent sessions/events/credentials, cost), `/admin/attacker-profiles`, `/admin/attack-sources` sorted by most recent activity.
- **Replay & evidence**: `/admin/honeypot-sessions` per-protocol replay (shell, MySQL result tables, Redis RESP, FTP, HTTP, Modbus TX/RX, SMB) plus pcap export; `/admin/attacks/<session>` timeline with paginated rows and a JSON detail drawer.
- **Big screen** (`/admin/big-screen`): 3D globe, flat equirectangular terrain map, and embedded LAN topology view with real source coordinates, live arcs, trends, rankings, and auto-rotation.
- **Topology & operations**: `/admin/internet-topology` (isometric / horizontal / LAN views, drag-and-persist layout), `/admin/nodes`, `/admin/services`, `/admin/sensors`, `/admin/counter-surface` config and playbooks.
- **Alerts & intel**: multi-channel alerting (webhook / DingTalk / Feishu / SMTP / syslog), isolation management, threat-intel and whitelist entries, optional ThreatBook integration.
- **Operations**: SQLite WAL + composite indexes, day-based retention, execution history, login logs, user roles (admin / operator read-only watch), PBKDF2/bcrypt password policy, forced default-password change, configurable console security access path.
- **i18n**: full Chinese / English console with per-user language preference and cookie fallback.
- **Deployment**: Docker Compose, one-line installer (Docker or native systemd hardened unit), Vercel serverless for the web plane.

---

## Deployment Models

**Dual-plane architecture**: the management plane (default `4877`) hosts the console, APIs and storage; the deception plane (default `48777`) hosts the ThinkPHP facade and every bait face. A management-plane outage does not take down the deception plane.

**Three honeypot deployment forms** (overview: `/admin/honeypots`), one shared capture engine:

1. **Web application honeypot** (enabled by default): ThinkPHP facade + all bait faces on the web plane, runs out of the box.
2. **Embedded honeypot** (disabled by default): bait snippets (JS probe / Nginx routing) embedded into your own business sites; callback channels (`/collect`, `/recon`, `/_agent`, `/payload`) open only when enabled.
3. **Protocol honeypots** (disabled by default): SSH / MySQL / Redis / FTP / ElasticSearch / Telnet / SMB / Modbus / nginx-admin simulations, started per service on demand.

**Console security path**: the console is served under `/<ADMIN_ACCESS_PATH>/` (default `/agentcapture/`); the literal `/admin` returns 404. Customizable in **Settings → Console Access Path** with immediate effect.

---

## Quick Start

### Requirements

- **OS**: Linux / macOS (Ubuntu 22.04+, Debian 12+, Kali 2023+ recommended)
- **Architecture**: `amd64/x86_64` or `arm64/aarch64`
- **Memory**: 2 GB minimum, 4 GB+ recommended
- **Disk**: 5 GB free minimum
- **Docker**: Docker 24.0+, Compose 2.20+
- **Local**: Python 3.11+

### One-line install

```bash
curl -fsSL https://raw.githubusercontent.com/Tcotl/AgentCapture/main/scripts/install.sh | bash
```

The installer detects Linux / macOS and x86_64 / aarch64, prefers Docker, and falls back to a native venv + uvicorn deployment (registers a hardened systemd unit under a dedicated `agentcapture` account on Linux root installs, or a user service otherwise). Flags: `--docker`, `--native`, `--port`, `--dir`, `--admin-password`, `--no-start`, `--dry-run`. The initial admin password is written to `<install dir>/.env` and never printed.

### Docker (recommended)

```bash
git clone https://github.com/Tcotl/AgentCapture.git
cd AgentCapture
./scripts/deploy.sh
```

Common flags:

```bash
./scripts/deploy.sh --port 8080
./scripts/deploy.sh --admin-password 'ChangeMe!2026'
./scripts/deploy.sh --platform linux/arm64 --pull
./scripts/deploy.sh --reset-data --yes
./scripts/deploy.sh --logs
```

Manual Compose:

```bash
cp .env.example .env.docker
# set SECRET_KEY first: openssl rand -hex 32
HOST_PORT=4877 docker compose --env-file .env.docker up -d --build
```

Compose refuses to start without `SECRET_KEY`; outside dev mode the app refuses to start with the shipped example value.

### Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.lock -r requirements-full.lock
uvicorn app.main:app --reload --host 0.0.0.0 --port 4877
```

All dependencies are pinned with per-distribution SHA-256 hashes in `requirements*.lock` (`requirements.lock` runtime, `requirements-full.lock` optional extras, `requirements-dev.lock` test/lint tools).

### Vercel serverless (web plane only)

Deploy the web counter-offense layer (capture middleware, bait faces, console, open API). Long-lived TCP protocol honeypots and web clone instances need a self-hosted node; point `DATABASE_URL` at external PostgreSQL for persistence. The repo includes `vercel.json` and `api/index.py`.

### Default credentials

- Username: `admin`
- Password: `admin` (forces a password change on first login; override via `BOOTSTRAP_ADMIN_PASSWORD`)

Production overrides: `BOOTSTRAP_ADMIN_USERNAME`, `BOOTSTRAP_ADMIN_PASSWORD`, `BOOTSTRAP_ADMIN_EMAIL`, `SECRET_KEY`. Optional feature switches: `TZ` (defaults to `Asia/Shanghai` in Docker), `GUARD_MODE_ENABLED`, `EDGE_DECISION_ENABLED`, `INTERNAL_DETECTION_ENABLED`, `SOC_INGEST_ENABLED`, `TARPIT_ENABLED`, `DEMO_DATA`, `NODE_AUTH_TOKEN`. See `.env.example` and `docs/integration.md` Appendix A for the full list.

---

## Online Demo

<table width="100%">
  <thead><tr><th align="center">Item</th><th align="center">Info</th></tr></thead>
  <tbody>
    <tr><td align="center">Demo URL</td><td align="center">https://agentcapture-demo.vercel.app/</td></tr>
    <tr><td align="center">Username</td><td align="center"><code>admin</code></td></tr>
    <tr><td align="center">Password</td><td align="center"><code>Admin@123</code></td></tr>
    <tr><td align="center">Update policy</td><td align="center">auto-deploys on every push to <code>main</code></td></tr>
  </tbody>
</table>

> The demo runs on Vercel Serverless: the web plane, console, and open API are functional. SQLite does not persist across cold starts, and protocol honeypots require a self-hosted node. Demo data is fictional (documentation IP ranges and `.demo.example` domains), generated by `DEMO_DATA=1` and marked by a "Demo data" chip in the console.

---

## Console Map

| Group | Pages | Purpose |
|---|---|---|
| Monitoring | `/admin` dashboard, `/admin/big-screen`, `/admin/attacks`, `/admin/attack-sources`, `/admin/attack-costs`, `/admin/internal-detection`, `/admin/incidents`, `/admin/attacker-profiles`, `/admin/counter-offense/behavior`, `/admin/alerts`, `/admin/intel` | Attack overview, big-screen views, aggregated sessions/sources, cost accounting, internal-depth telemetry, SOC incidents, attacker dossiers, alerts and threat intel |
| Counter-trace | `/admin/honeypot-sessions`, `/admin/payload-tracking`, `/admin/credentials`, `/admin/agent-interactions`, `/admin/recon-data`, `/admin/lateral`, `/admin/samples` | Session replay, file-bait downloads, credential-bait logins, prompt-injection interactions, JSONP profiles, lateral movement, quarantined samples |
| Honeypot management | `/admin/honeypots`, `/admin/templates`, `/admin/counter-offense/mcp`, `/admin/internet-systems`, `/admin/services`, `/admin/nodes/onboarding`, `/admin/sensors`, `/admin/nodes`, `/admin/internet-topology` | Five deployment managers, MCP face config, node onboarding, sensors, nodes, topology |
| Resources | `/admin/decoy-management`, `/admin/prompt-injection`, `/admin/jsonp-templates`, `/admin/playbooks` | Decoy templates, injection templates, JSONP templates, one-click playbooks |
| C2 control | `/admin/c2/agents?plane=agent\|host`, `/admin/c2/console` | Conversational agent/host roster and command C2 console |
| Settings | `/admin/profile`, `/admin/users`, `/admin/api-tokens`, `/admin/login-logs`, `/admin/execution-history` | Profile & security path, users, third-party intel & API tokens, login logs, audit history |

---

## API & Integrations

- **Attacker-facing (decoy plane)**: `/portal/api/*` (content, register, heartbeat, report, dataset, client-package, audit workflow), `/mcp` (JSON-RPC), `/mcp-inspector/api/*`, `/AGENTS.md` / `/CLAUDE.md` / `/.cursorrules`, `/latest/meta-data/*`, `/intranet/*`, `/api/v2/*`, `/_lures/*`, `/d/*`, `/_bait/*`, `/archive/*`.
- **Agent / node transport**: `/c2/*` (beacon heartbeat, poll, result, download), `/api/agent-control/*`, `/api/edge/*` (edge decision + blocklist), `/api/internal/events`, `/api/soc/ingest`, `/api/sensor/*`.
- **Platform open API**: `/api/v1/attack/ip`, `/api/v1/attack/detail`, `/api/v1/credentials` (API token with `attack.read` / `credential.read`), `/api/mcp` (admin MCP with `mcp:read` / `mcp:write`).
- **Docs**: [`docs/architecture.md`](docs/architecture.md) · [`docs/integration.md`](docs/integration.md) (Chinese onboarding & env reference) · [`docs/edge-decision.md`](docs/edge-decision.md) · [`docs/safeline-native-deploy.md`](docs/safeline-native-deploy.md) · [`docs/o2oa-honeypot.md`](docs/o2oa-honeypot.md) · [`docs/internal-detection.md`](docs/internal-detection.md) · [`docs/soc-bridge.md`](docs/soc-bridge.md).

---

## Chain Self-Check

```bash
python3 scripts/verify_decoy_chain.py --base http://localhost:4877 --honeypot-base http://localhost:48777
```

Verifies: admin login → create API-route decoy → create credential decoy → create file decoy binding both → deploy & download → hit the API route → log in with the generated credential → validate credential records, deployment records, and the manifest.

---

## Security Notice

AgentCapture is intended solely for authorized security monitoring, honeypot operations, attack-defense exercises, and internal validation. Never deploy decoys, collect credentials, or perform any attack testing against unauthorized systems. Before production deployment, change the default admin password and `SECRET_KEY`, restrict console and honeypot plane exposure, and configure access control, log retention, and compliance auditing per your organization's requirements.

---

## License

Licensed under AGPL-3.0. See [LICENSE](LICENSE).

---

## Community

<div align="center">

<img src="docs/wechat-group.png" alt="AgentCapture WeChat group" width="240" height="240" />
&nbsp;&nbsp;&nbsp;&nbsp;
<img src="docs/author-wechat.jpg" alt="Author WeChat" width="240" height="240" />

**Scan to join the WeChat group** for deployment practices, counter-offense case studies, and release updates — or add the **author's WeChat** for collaboration.

</div>
