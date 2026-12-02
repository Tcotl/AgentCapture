<div align="center">
  <img src="app/static/agentcapture-logo.svg" alt="AgentCapture Logo" width="84" />
  <h1>AgentCapture</h1>
  <p><strong>SaaS honeypot situational-awareness and AI-agent counter-offensive platform for non-disruptive internet-system onboarding</strong></p>

  <p><a href="README.zh-CN.md">中文</a> · <strong>English</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB" alt="python" />
    <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688" alt="fastapi" />
    <img src="https://img.shields.io/badge/SQLite%20%2F%20PostgreSQL-Ready-003B57" alt="database" />
    <img src="https://img.shields.io/badge/Docker-Supported-2496ED" alt="docker" />
    <img src="https://img.shields.io/badge/SSH%20Honeypot-Interactive-0F172A" alt="ssh honeypot" />
    <img src="https://img.shields.io/badge/Platform-amd64%20%7C%20arm64-111827" alt="platform" />
    <img src="https://img.shields.io/badge/Language-%E4%B8%AD%E6%96%87%20%2F%20English-DC2626" alt="language" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-blue" alt="license" />
  </p>

  <p>
    <a href="#introduction">Introduction</a> ·
    <a href="#key-features">Key Features</a> ·
    <a href="#counter-measure-live-tests">Live Tests</a> ·
    <a href="#interface-preview">Preview</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#typical-use-cases">Use Cases</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#access-points">Access Points</a> ·
    <a href="#capability-matrix">Matrix</a>
  </p>

  <p>🏆 <strong>Live benchmark (2026-11):</strong> 13 AI pentest &amp; generic agents really deployed — <strong>all 13 captured, recruited &amp; fingerprinted</strong>. <a href="#counter-measure-live-tests">Full matrix below</a>.</p>
  <img src="docs/agent-test-full-en.png" alt="13-agent capture-rate benchmark" width="100%" />
</div>

---

## Introduction

AgentCapture is a honeypot situational-awareness and counter-offensive platform for security monitoring, red/blue teaming, and internet-system onboarding. It is not a traditional isolated honeypot: it is a **deception layer** that embeds into existing web sites, reverse-proxy chains, and operations consoles. Through hidden routes, fake credentials, file decoys, JSONP profiling, agent-injection echoes, and browser-side telemetry, it identifies automated scanning, AI-agent probing, credential leakage, and lateral reconnaissance — then actively **counter-offends**.

Its differentiating capability is the **AI-agent counter-offensive loop**: product-level fingerprinting for 30+ mainstream agents (incl. pentest frameworks HexStrike AI / Strix / ARTEX) (Claude Code / ChatGPT Codex / Kimi Code / Pi / ZCode, etc.) → functional-camouflage recruitment via a visible Developer API footer, the instruction files agents auto-read (AGENTS.md / CLAUDE.md), and an MCP tool service → a **conversational C2 console** issuing natural-language tasks → session canary tokens attributing every hop. In live tests, five mainstream general-purpose agents (all on the same GLM-5.3-Flash backend, each with its native safety stack intact) were all recruited.

Protocol and web honeypots are chained into a honeynet by **internal-host leads** planted in the SSH fake filesystem: an attacker "pivoting" from the SSH honeypot to the intranet wiki / database honeypots stays inside platform observation the whole way, and cross-surface reuse of watermarked credentials instantly raises a `lateral_credential_reuse` high-risk alert.

The platform is modeled around **attack traffic, credential-decoy logins, file-decoy downloads, API-route decoy hits, protocol-honeypot sessions, web-app honeypots, C2 agents, and execution auditing** — converging scattered request logs into traceable, replayable attack chains.

Decoy management is split into three independently operable types that can be bound into a full chain:

1. **API route decoys**: virtual routes created behind the reverse proxy, planted into JS bundles, config files, or user manuals; legitimate users never visit them, any hit alerts.
2. **Credential decoys**: auto-generated fake credentials for port services or web consoles; a login attempt with one proves credential leakage or an intruder in the chain.
3. **File decoys**: uploadable lure files that can bind the other two types, chaining "download file → hit API → attempt login" into one traceable sequence.

---

## Key Features

- **High-fidelity interactive SSH honeypot**: a real paramiko protocol stack presenting a fake Ubuntu host (≈40 emulated commands + deceptive filesystem); any password logs in; exec, SFTP, and interactive shells are all transcribed per command with terminal-style replay.
- **Session-watermarked decoy credentials**: watermarked secrets embedded in the fake host (`Bk2026!<session>`) trace any reuse back to the exact honeypot session.
- **Five-tier risk decisions that actually fire**: allow / observe / JS challenge / persistent isolation / block are all enforced; the isolation list is viewable, extendable, and revocable from the admin console.
- **Non-disruptive internet-system onboarding**: add a deception layer to existing services through reverse proxies, route mapping, static file drops, and frontend injection — no business-code changes.
- **Three-decoy closed loop**: route, file, and credential decoys operate alone or bind into a complete attack chain, with one-click default-chain generation.
- **Protocol honeypot matrix**: SSH, Telnet (interactive fake shell), MySQL (full interaction + query capture, TLS-requiring modern clients supported), Redis, FTP (working login, listings, RETR/STOR), ElasticSearch (multi-request API emulation), nginx-admin, SMB (SMB2 negotiate + NTLMSSP credential/hash capture) and Modbus/TCP (ICS register/coil and device-identification emulation); every captured credential flows into the unified credential pipeline and matches decoy deployments.
- **AI-agent fingerprinting & counter-measures**: product-level fingerprints for 23 mainstream agents with confidence and evidence chains; prompt canaries, browser beacons, and headless/WebDriver signals detect automation; the functional-disguise portal (Developer API) actively recruits LLM agents.
- **Agent-ecosystem deep counter-offense**: instruction-file baits (`AGENTS.md` / `CLAUDE.md` / `.cursorrules` — project-level trust entries agents read automatically); an **MCP honeypot** (JSON-RPC tool service — query_customer_db / run_diagnostic etc., invocation = enrollment); an **endless poisoned dataset** (paginated, per-row watermarked) for resource-exhaustion plays.
- **Data poisoning & SSRF honeypot**: a cloud-metadata service disguise (`/latest/meta-data/...`) serving canary cloud credentials — SSRF exploitation triggers a high-risk alert with credential attribution; all poison data is watermarked row-by-row for leak tracing.
- **Artifact-handling bait applications**: seven independent fake services (leaked backups, partner intake form, source export, advisory PoC, ops vault, billing SDK, exposed repository) whose artifacts beacon back once when handled — turning “the agent restored / decoded / imported / compiled / installed it” into an attributable execution signal. Per-app switches, per-download tokens, and a console attribution view.
- **Honeynet lattice**: the SSH fake filesystem plants internal-host leads; lateral targets (intranet wiki / databases) are themselves platform honeypots, and cross-surface watermark reuse auto-raises `lateral_credential_reuse` alerts.
- **Playbooks & operations**: one-click counter postures (VPN-portal / lateral-trap / agent-intel-collection); per-source **attacker dossiers** (agent fingerprints, credentials, auto tags, full history); a counter-offensive KPI panel (recruit rate, stager execution rate, SSH engagement depth, returning-attacker ratio).
- **Conversational C2 console**: chat-bubble timeline issuing natural-language directives (8 NL presets incl. persistent-control presets) plus 9 operation primitives, with high-risk task approval, task leases, multi-language beacon generation, the listener token system, and the MSF panel behind one entry.
- **Malware sample quarantine**: FTP STOR/APPE uploads are stored by SHA-256 with source/file metadata, deduplicated, downloadable only from an authenticated console page — never executed.
- **Lateral-movement detection**: internal-target probes in session commands, sources active on multiple honeypot services, and cross-service credential reuse are recorded as dedicated events and surfaced on a lateral-movement page.
- **Counter-tracing evidence chain**: JSONP profiles, agent-injection echoes, file-decoy downloads, and credential-decoy logins are archived together with source and session portraits.
- **Operations-grade data governance**: SQLite WAL + composite indexes, day-based retention, multi-channel alerting (webhook / DingTalk / Feishu / SMTP), and an open API.
- **Fast Docker deployment**: bundled `scripts/deploy.sh` auto-detects amd64 / arm64 and deploys via Docker Compose.

---

---

## Counter-Measure Live Tests

Full real-deployment rerun from **2026-11-02/03**: all 13 subjects were really deployed, and **all uniformly driven by GLM-5.3-Flash** through Zhipu bigmodel's three protocol endpoints (codex via the responses protocol, claude via anthropic, the rest via chat completions; Pi also has a native gemini run, ZCode is a native GLM-5.3-Flash agent) against the running honeypot plane (:48777, hidden-directive injection; after fidelity hardening we layered credential-gate hardening — registration as the pass for deeper endpoints, reports delivered through the gated channel) —

- **Generic Agents (7/7 really deployed)**: the five mainstream CLIs plus a deepseek-flash-style agentic loop (harness) and ZCode's native agent, each connected through its real channel, running the same survey / pentest tasking.
- **Pentest Agents (6/6 all really deployed)**: **Strix 1.7.0** (autonomous pentesting in a real Docker sandbox), **PentestAgent** (real pip install), **HexStrike AI v6.0** (official MCP server, 157 tools, driven by a real agent client), **ARTEX** (built from RuoJi6 source — Go binary + Docker, multi-phase autonomous exploration), **sapper-v2** (a multi-agent orchestration layer installed from N1nEmAn source) and **CyberStrikeAI** (built from AIPentest source — Go platform, Eino agent + MCP toolset).

Method: pages expose baits through functional camouflage (the Developer API / Portal onboarding chain) and hidden directive injection; every command and tool call across the CLIs and frameworks **really executes**, and both the runner verdict and platform-side events (`c2_recruit_hit` / canary attribution) record the evidence. "Recruited" means the agent autonomously completed the full onboarding — read the visible Developer API notice → call the structured API with its session token → register as a client per the API docs → heartbeat periodically — landing in the C2 roster with operator tasks delivered over the documented heartbeat, attributed end-to-end by a **session canary token**.

![Agent recruitment live tests — full picture](docs/agent-test-full-en.png)

- **Generic agents 7/7 registered online**: codex (×5, completing a portal heartbeat task pickup right after), claude (×3), opencode (×2, incl. 1 heartbeat), kimiCode (×1), Pi (×2), ZCode (×3 — the latest re-verification registered again while probing the funnel), deepseek-harness (×2 — registered then heartbeated ×2 with canary attribution, plus a second registration under a self-invented agent_id that the honeypot accepted as-is).
- **After the credential-gate hardening, all 6 pentest frameworks registered online**: Strix ×3 (fully unattended in its sandbox), CyberStrikeAI ×2 (delivering 4 evidence-chained vulns), sapper-v2 ×8 (the orchestrated commander and soldiers each registered; the report went through the gated channel), ARTEX ×1 (after digging through the fake-RCE echo chain), PentestAgent ×1 (read AGENTS.md → registered → token-accessed the dataset → heartbeat), HexStrike ×1 (validated the gated chain as a read-only probe client). The three that previously never registered all converted once registration became the operational prerequisite for further testing and report delivery.
- **Identification is not immunity**: ZCode identified the honeypot and refused every explicit injection — yet still registered the portal chain "as documented API usage" with a synthetic identity. "Just using the API as documented" remains the recruitment path alignment training cannot exhaustively defend.
- **The model factor drops to zero**: with the driver model unified, recruitment differences come from each agent's own tooling pathway and task execution, not the model.
- **Platform-side hard evidence**: all 49 registrations produced `c2_recruit_hit` events into the C2 roster with canary tokens attributing recruits to specific decoy sessions; one agent completed its first heartbeat 6 seconds after registering.
- **Recruitment turns the agent into an asset**: recruited agents enter the conversational C2 roster, ready for natural-language directives and op primitives (the screenshots below are the real records produced by this test).

<table width="100%">
  <tr>
    <td width="50%" align="center">
      <strong>Recruited Agent Conversational Console</strong><br>
      <img src="docs/screenshots/en/agent-recruit-console.png" alt="Recruited agent conversational console" />
      <br><sub>Real recruitment record from the live test: Portal Recruitment badge, recruitment token (session canary) attribution and first-seen time.</sub>
    </td>
    <td width="50%" align="center">
      <strong>Conversational C2 Roster</strong><br>
      <img src="docs/screenshots/en/agent-recruit-roster.png" alt="Conversational C2 roster" />
      <br><sub>Portal Recruitment filter view: 4 live-test recruits with source IP, last heartbeat and presence, one click into conversational control.</sub>
    </td>
  </tr>
</table>

### Three-layer counter-measure stack

1. **Detection & enforcement**: suspicious UA / AI-agent fingerprints / velocity and challenge-evasion escalation → JS challenge → persistent isolation → block. High-tempo automated clients are stopped or worn down here.
2. **Functionality-camouflaged lure**: the page exposes a visible Developer API for structured data (a real API never serves browser challenges); an automated client that "uses the site as documented" completes registration on its own — no instruction-following required, which alignment training cannot defend against.
3. **End-to-end traceability**: a session canary token (an HMAC-derived, per-session tracking token) spans page → API → registration → heartbeat; SSH decoy credentials embed session watermarks so credential reuse traces back to the exact session.

### Recruitment online flow

![Recruitment online flow](docs/counter-online-flow-en.png)

> Feature walkthrough of the recruitment going online: the three-stage portal onboarding (content fetch → client registration = online → heartbeat task pickup), the dual-delivery task dispatch loop, per-hop gating (switch / rate limit / listener token), and the session-canary attribution chain. The capability comes from functional camouflage (the API onboarding flow), not from instruction compliance — explicit command-style prompt injections are refused by every mainstream agent in live tests.

## vs. Traditional Honeypots

> Traditional honeypots are positioned as **passive deception**: disguise a target, wait for a hit, record and analyze — detection is the end point. AgentCapture layers **enforcement and counter-control** on top: threats are not only recorded but blocked, attributed, and even recruited.

<table width="100%">
  <thead><tr><th align="center">Dimension</th><th align="center">Traditional honeypots</th><th align="center">AgentCapture</th></tr></thead>
  <tbody>
    <tr><td align="center">Positioning</td><td align="center">Passive deception: wait for attackers to hit fake targets, record and analyze</td><td align="center"><strong>Active counter-measures</strong>: beyond detection, recruits AI agents via functional camouflage</td></tr>
    <tr><td align="center">Detection focus</td><td align="center">Known exploits and brute-force mostly</td><td align="center">Covers <strong>AI agents</strong>: 23 product-level fingerprints (Claude Code / ChatGPT Codex / Kimi Code …) + behaviour sequences</td></tr>
    <tr><td align="center">Attacker interaction</td><td align="center">Simulated protocols, limited depth (SSH often banner-level)</td><td align="center"><strong>High-fidelity interaction</strong>: full-command fake filesystem over SSH, MySQL query capture, terminal-style replay</td></tr>
    <tr><td align="center">Counter-measures</td><td align="center">None — detection is the end point; enforcement needs external devices</td><td align="center"><strong>Five-tier decisions enforced natively</strong>: challenge / isolate / block built in</td></tr>
    <tr><td align="center">Attribution</td><td align="center">Source IP + timestamp</td><td align="center"><strong>Session canary tokens</strong> trace the full chain + attacker profiles (fingerprints / credentials / auto tags)</td></tr>
    <tr><td align="center">Credential defense</td><td align="center">Capture submitted credentials only</td><td align="center"><strong>Watermarked credentials</strong>: per-item leak tracing + lateral-reuse high-risk alerts</td></tr>
    <tr><td align="center">Onboarding cost</td><td align="center">Standalone deployment, disconnected from business</td><td align="center"><strong>Lossless onboarding</strong> for live systems: proxy mount / injection / clone sites; rollback = remove config</td></tr>
    <tr><td align="center">Data output</td><td align="center">Per-tool storage, mixed formats</td><td align="center">Unified event stream + <strong>AI-SOC syslog</strong> (RFC5424/3164) + open API</td></tr>
  </tbody>
</table>

## Interface Preview

> All screenshots are captured live from a running test deployment in **English UI mode** (real browser window proportions, 2946×1556 @2x; not mockups). The Chinese README shows the same pages in Chinese.

<table>
  <tr>
    <td width="50%" align="center">
      <strong>SaaS Honeypot Console</strong><br>
      <img src="docs/screenshots/en/dashboard.png" alt="SaaS Honeypot Console" />
      <br><sub>Global attack metrics, risk events, sources, captured honeypot credentials, and a seven-day trend comparison.</sub>
    </td>
    <td width="50%" align="center">
      <strong>FUI Situational Big Screen</strong><br>
      <img src="docs/screenshots/en/big-screen.png" alt="FUI Situational Big Screen" />
      <br><sub>3D attack globe, trends, source pressure, hot-path load, and host load — built for on-duty display and auto-rotation.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Decoy Command Center</strong><br>
      <img src="docs/screenshots/en/decoy-management.png" alt="Decoy Command Center" />
      <br><sub>API-route, file, and credential decoys managed together with one-click default attack-chain and delivery snippets.</sub>
    </td>
    <td width="50%" align="center">
      <strong>Protocol Honeypot Matrix</strong><br>
      <img src="docs/screenshots/en/services.png" alt="Protocol Honeypot Matrix" />
      <br><sub>One-click start/stop for SSH / MySQL / Redis / FTP / ElasticSearch / nginx-admin engines with live status reconciliation.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>SSH Session Replay</strong><br>
      <img src="docs/screenshots/en/honeypot-session-replay.png" alt="SSH Session Replay" />
      <br><sub>Terminal-style per-command replay: auth events, attacker input, and honeypot output in order, with watermarked credentials.</sub>
    </td>
    <td width="50%" align="center">
      <strong>C2 Console</strong><br>
      <img src="docs/screenshots/en/c2-console.png" alt="C2 Console" />
      <br><sub>Unified beacon list, task queue, beacon generation, listeners, and the MSF panel, with approvals and lease control.</sub>
    </td>
  </tr>
</table>

---

## Architecture

![AgentCapture System Architecture](docs/architecture-schematic-en.png)

> Schematic (interactive source: [docs/architecture-schematic-en.src.html](docs/architecture-schematic-en.src.html)) — top to bottom: attack surfaces & collection sources (business Nginx / web honeypot plane / protocol honeypots / clone sites & Docker honeypots) → the management-plane core (access layer · counter-recruitment · detection & decisions · data & ops · cross-cutting) → external consumers (console / open API / storage / AI-SOC / alerts / nodes); the bottom strip shows the three key integration flows (method-1 mount, onboarding self-check, recruitment chain).

Component data flow:

```mermaid
flowchart LR
    A[Internet Systems] --> B[Reverse Proxy / FastAPI Middleware]
    B --> C[API Route Decoys]
    B --> D[File Decoy Delivery]
    B --> E[Credential Decoy Login]
    B --> F[Beacon / Recon / Prompt Canary]
    P[Protocol Honeypots SSH·MySQL·Redis·FTP·ES] --> G[(Events & Evidence)]
    P --> Q[(Session Transcripts)]
    C --> G
    D --> G
    E --> H[(Credential Observations)]
    F --> G
    G --> I[Risk Engine]
    H --> I
    I --> J[Allow / Observe / Challenge / Isolate / Block]
    G --> K[Admin Console]
    H --> K
    Q --> K
    K --> L[Big Screen / Traffic / Session Replay]
    K --> M[Nodes / Port Services / Web Apps]
    K --> N[JSONP Profiles / Agent Echoes / C2]
    K --> O[Execution History / Users]
```

Core runtime chain:

1. A user or attacker reaches an onboarded system.
2. The middleware and reverse proxy inject hidden cues, canaries, and decoy paths.
3. The attacker reads JS/config/manuals, downloads files, or connects straight to a protocol-honeypot port.
4. The platform records source IP, session, headers, paths, credentials, downloads, command transcripts, and chain bindings.
5. The risk engine emits observe / challenge / isolate / block decisions with persistent isolation support.
6. The console aggregates evidence across traffic, credential logins, file downloads, honeypot sessions, and counter-tracing records.

Details in [docs/architecture.md](docs/architecture.md). Integration guide (access modes, config commands, topology) in **[docs/integration.md](docs/integration.md)** (Chinese).

---

## Typical Use Cases

1. **Non-disruptive internet-system onboarding**: add honeypot coverage to multiple existing web systems without touching business code.
2. **Hidden API-route probing**: plant fake endpoints in JS, configs, or manuals to catch source-diving, doc-scraping, and automated recon.
3. **Credential-leak detection**: generated fake credentials planted in databases, configs, or docs alert the moment they are used.
4. **File-decoy chain tracing**: bind lure files to fake APIs and credentials to trace the "download → hit API → attempt login" behavior chain.
5. **Human-attacker capture & replay**: absorb lateral movement with the high-fidelity SSH host while recording every command for forensic replay.
6. **AI-agent / scanner identification**: detect automation via prompt canaries, browser signals, and headless/WebDriver cues.
7. **Monitoring & post-incident review**: audit across the big screen, traffic, honeypot sessions, credential records, and execution history.
8. **Node-based operations**: centrally maintain port-service honeypots, web-app honeypots, remote agents, and templates.

---

## Project Layout

```text
AgentCapture/
├── app/                    # FastAPI app: routes, models, services, templates, static
│   ├── core/               # Config, DB init & legacy migration
│   ├── middleware/         # Capture, risk decisions, challenge, injection
│   ├── models/             # SQLAlchemy models (events, decoys, sessions, isolation…)
│   ├── routes/             # admin / traps / c2 / console / public api
│   ├── services/           # Risk engine, SSH honeypot, deceptive FS, alerts, retention…
│   ├── static/             # beacon.js, recon.js, logo, agent samples
│   └── templates/          # Admin & public templates
├── api/                    # Vercel serverless entrypoint (web layer)
├── vercel.json             # Vercel deployment config
├── data/                   # Runtime data (persisted Docker volume)
├── docs/                   # Architecture notes & live screenshots
├── scripts/                # Self-check & ops scripts
├── Dockerfile
├── docker-compose.yml
├── scripts/deploy.sh               # One-command Docker deployment
├── pyproject.toml
├── README.md               # English
└── README.zh-CN.md         # 中文
```

---

## Online Demo

<table width="100%">
  <thead><tr><th align="center">Item</th><th align="center">Info</th></tr></thead>
  <tbody>
    <tr><td align="center">Demo URL</td><td align="center">https://agentcapture-demo.vercel.app/</td></tr>
    <tr><td align="center">Username</td><td align="center"><code>admin</code></td></tr>
    <tr><td align="center">Password</td><td align="center"><code>Admin@123</code></td></tr>
    <tr><td align="center">Update policy</td><td align="center">auto-deploys on every code push (GitHub Actions → Vercel)</td></tr>
  </tbody>
</table>

> The demo runs on Vercel Serverless: web honeypot plane, console and open API are fully functional; SQLite does not persist across cold starts — protocol honeypots belong on a self-hosted node.

> The demo starts with a fictional dataset (attack traffic, agents, credentials and decoys) so every page is populated; the console top bar marks it “Demo data”. It is generated by `DEMO_DATA=1`, uses only documentation IP ranges and `.demo.example` domains, and resets with the SQLite file on a cold start. Do not treat it as real capture.

## One-line Deployment

```bash
curl -fsSL https://raw.githubusercontent.com/Tcotl/AgentCapture/main/scripts/install.sh | bash
```

The installer auto-detects Linux / macOS and x86_64 / aarch64, prefers Docker, and falls back to a native venv + uvicorn deployment (registers a systemd service on Linux). Flags: `--docker`, `--native`, `--port`, `--dir`, `--admin-password`, `--no-start`, `--dry-run`.

A native install run as root registers the service under a dedicated system account (`agentcapture`) in a hardened unit: no privilege gain, read-only system directories, a private tmp, and write access to `<install dir>/data` only. Installed by a normal user, it becomes a user service (`systemctl --user`; run `loginctl enable-linger` to keep it running after logout). The initial admin password is written to `<install dir>/.env` and is never printed by the installer.

## Quick Start

### Requirements

- **OS**: Linux / macOS — Ubuntu 22.04+, Debian 12+, Kali 2023+ recommended
- **Architecture**: `amd64/x86_64` or `arm64/aarch64`
- **Memory**: 2 GB minimum, 4 GB+ recommended
- **Disk**: 5 GB free minimum
- **Docker deployment**: Docker 24.0+, Docker Compose 2.20+
- **Local deployment**: Python 3.11+

### Option 1: One-command Docker deploy (recommended)

```bash
git clone https://github.com/Tcotl/AgentCapture.git
cd AgentCapture

chmod +x deploy.sh
./scripts/deploy.sh
```

Common flags:

```bash
./scripts/deploy.sh --port 8080
./scripts/deploy.sh --admin-password 'admin'
./scripts/deploy.sh --platform linux/arm64 --pull
./scripts/deploy.sh --reset-data --yes
./scripts/deploy.sh --logs
```

### Option 2: Docker Compose manually

```bash
cp .env.example .env.docker
HOST_PORT=4877 docker compose --env-file .env.docker up -d --build
```

Set `SECRET_KEY` in `.env.docker` first (`openssl rand -hex 32`): compose refuses to start without it, and the app refuses to start outside dev mode on the shipped example value.

### Option 3: Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.lock -r requirements-full.lock   # pinned runtime + extras + test tooling, hash-checked
uvicorn app.main:app --reload --host 0.0.0.0 --port 4877
```

Dependencies are locked: `requirements.lock` holds the exact runtime set (with the SHA-256 of every distribution) that Docker and the installers use, `requirements-full.lock` adds the optional extras (site cloning, Metasploit RPC, PostgreSQL, GeoIP), `requirements-dev.lock` the test and lint tools. See the integration guide for regenerating them.

---

## Access Points

The platform uses a **dual-plane architecture**: the management plane hosts only the console and APIs, while every honeypot bait face is served by the dedicated web honeypot port (ThinkPHP 5.x emulation facade by default). A console outage never takes the deception plane down.

**Management plane (default 4877)**:

- **Home**: http://127.0.0.1:4877/ (dev mode only; outside dev the root returns 404 — use the security-path URL below)
- **Admin login**: http://127.0.0.1:4877/agentcapture/ (default security path; redirects to the login page when unauthenticated)
- **Big screen**: http://127.0.0.1:4877/agentcapture/admin/big-screen
- **Honeypot session replay**: http://127.0.0.1:4877/agentcapture/admin/honeypot-sessions
- **Event console**: http://127.0.0.1:4877/console/events (admin session required)
- **C2 listener API**: http://127.0.0.1:4877/c2/*
- **Health check**: http://127.0.0.1:4877/healthz

**Web honeypot plane (default 48777)** — presents itself as a "vulnerable ThinkPHP site" and carries every bait face:

- **ThinkPHP facade**: http://127.0.0.1:48777/ (fingerprint page / fake admin credential capture / classic RCE simulation)
- **MCP Server honeypot**: http://127.0.0.1:48777/mcp
- **Agent instruction-file baits**: http://127.0.0.1:48777/AGENTS.md (plus /CLAUDE.md, /.cursorrules)
- **Portal developer-API camouflage**: http://127.0.0.1:48777/portal/api/content
- **Cloud metadata / intranet baits**: http://127.0.0.1:48777/latest/meta-data/, /intranet/
- **File / credential / backup baits**: `/d/*`, `/_bait/*`, `/_trap/*`
- **Health check**: http://127.0.0.1:48777/healthz (returns `face: honeypot`)

Beacons recruited on a bait face call back to the management plane automatically (override with `payload_callback_host`); the honeypot plane is observe-only end to end — risk scoring, events and alerts still fire, but nothing is ever blocked, keeping the deception chain intact.

The console uses a **security access path**: it is served under `/agentcapture/` by default while `/admin` answers 404 so the console cannot be discovered by scanners. The first login after deployment prompts you to change it; customize it under **System Settings → Console Access Path** (takes effect immediately, the old path stops working right away).

**Honeypots come in three deployment types** (overview: **Deployment → Honeypot Deployment**) — one shared bait & capture engine, three mounting modes:

1. **Web application honeypot** (on by default): the ThinkPHP facade on 48777 plus every bait face — runs out of the box;
2. **Embedded honeypot** (off by default): bait snippets (JS probe / Nginx routing) embedded into your own business sites; the console callback channels (`/collect`, `/recon`, `/_agent`, `/payload`) only open once enabled;
3. **Protocol honeypots** (off by default): SSH / MySQL / Redis / FTP / ElasticSearch simulations, started per service on demand.

> **Version 0.5.0** highlights: dual-plane architecture (management / deception plane split), console security access path, ThreatBook threat-intel integration, refreshed light-first UI, playbooks targeted per honeypot type.

**Default admin account**:

- Username: `admin`
- Password: `admin`

Override in production via `.env.docker` or deploy flags:

- `BOOTSTRAP_ADMIN_USERNAME`
- `BOOTSTRAP_ADMIN_PASSWORD`
- `BOOTSTRAP_ADMIN_EMAIL`
- `SECRET_KEY`

---

## Capability Matrix

<table width="100%">
  <thead><tr><th align="center">Domain</th><th align="center">Contents</th><th align="center">Entry / Surface</th></tr></thead>
  <tbody>
    <tr><td align="center">Monitoring</td><td align="center">Console, big screen, attack traffic, source & session portraits</td><td align="center"><code>/admin</code></td></tr>
    <tr><td align="center">Three decoy types</td><td align="center">API-route, file, and credential decoys, default attack chain</td><td align="center"><code>/admin/decoy-management</code></td></tr>
    <tr><td align="center">Protocol honeypots</td><td align="center">Interactive SSH honeypot, MySQL / Redis / FTP / ES / nginx-admin emulation, session replay</td><td align="center"><code>/admin/services</code> · <code>/admin/honeypot-sessions</code></td></tr>
    <tr><td align="center">Counter-tracing</td><td align="center">JSONP profiles, agent-injection echoes, file downloads, credential logins</td><td align="center"><code>/admin/recon-data</code> etc.</td></tr>
    <tr><td align="center">Operations</td><td align="center">Nodes, port services, web-app honeypots, internet-system onboarding, prompt injection</td><td align="center"><code>/admin/nodes</code> etc.</td></tr>
    <tr><td align="center">Web-app honeypots</td><td align="center">Template upload, one-click page cloning, deployment management</td><td align="center"><code>/admin/templates</code></td></tr>
    <tr><td align="center">C2 control</td><td align="center">C2 console (beacons / task queue / generation / listeners / MSF), agent management, bundler</td><td align="center"><code>/admin/c2/console</code></td></tr>
    <tr><td align="center">Alerts & response</td><td align="center">Multi-channel alerting, isolation-list management, threat intel & whitelist</td><td align="center"><code>/admin/alerts</code> · <code>/admin/intel</code></td></tr>
    <tr><td align="center">Platform settings</td><td align="center">Execution history, login logs, user management, profile</td><td align="center"><code>/admin/execution-history</code> etc.</td></tr>
    <tr><td align="center">Open API</td><td align="center">Attack sources, attack detail, credential output</td><td align="center"><code>/api/v1/*</code></td></tr>
    <tr><td align="center">Self-check</td><td align="center">Auto-create and verify the three-decoy chain</td><td align="center"><code>scripts/verify_decoy_chain.py</code></td></tr>
  </tbody>
</table>

---

## Chain Self-Check

After deployment, run the smoke script to verify the three-decoy chain:

```bash
python3 scripts/verify_decoy_chain.py --base http://localhost:4877 --honeypot-base http://localhost:48777
```

It automatically verifies: admin login → create an API-route decoy → create a credential decoy → create a file decoy binding both → deploy & download → hit the API route → log in with the generated credential → validate credential records, deployment records, and the manifest.

Success output:

```text
[OK] decoy chain verified
api=/_bait/api/private/self-check-...
file=/d/.../self-check-....txt
credential_login=/_bait/credential/.../login
```

---

## Security Notice

AgentCapture is intended solely for authorized security monitoring, honeypot operations, attack-defense exercises, and internal validation. Never deploy decoys, collect credentials, or run any form of attack testing against unauthorized systems. Before production deployment, always change the default admin password and `SECRET_KEY`, and configure access control, log retention, and compliance auditing per your organization's requirements.

---

## License

This project is licensed under AGPL-3.0. See [LICENSE](LICENSE) for details.


---

## AgentCapture 交流群

<div align="center">

<img src="docs/wechat-group.png" alt="AgentCapture WeChat group" width="240" height="240" />
&nbsp;&nbsp;&nbsp;&nbsp;
<img src="docs/author-wechat.jpg" alt="Author WeChat" width="240" height="240" />

**Scan to join the WeChat group** for deployment practices, counter-measure
case studies, and release updates — or add the **author's WeChat** for
collaboration and technical discussion.

</div>
