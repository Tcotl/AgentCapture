import logging
from functools import lru_cache
from pathlib import Path

from pydantic import computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict

# SECRET_KEY values that ship with the project (config default, compose
# fallback, .env.example). They are public: anyone can sign an admin session
# or forge canary tokens with them.
KNOWN_DEFAULT_SECRET_KEYS = frozenset(
    {"change-me-before-production", "local-docker-secret-change-me"}
)


class Settings(BaseSettings):
    app_name: str = "Agent-Capture-Honeypot"
    app_env: str = "dev"
    host: str = "0.0.0.0"
    port: int = 4877
    # Console security access path. The admin console answers on
    # /{admin_access_path}/... while /admin is answered with 404 so the
    # console is not discoverable at the well-known location. DB value
    # (system_settings.admin_access_path, editable from 系统设置) wins.
    admin_access_path: str = "agentcapture"
    site_id: str = "local-demo"
    database_url: str = "sqlite:///./data/agent_capture.db"
    secret_key: str = "change-me-before-production"
    # Lets a non-dev deployment keep a shipped default SECRET_KEY. Only for
    # isolated labs that accept that anyone can forge an admin session.
    allow_insecure_defaults: bool = False
    session_cookie_name: str = "ach_sid"
    # Session cookie issued on deception planes (web honeypot / cloned
    # templates). Mirrors the PHP-session cookie a ThinkPHP facade would set;
    # reusing the management-plane name there is a single-response fingerprint.
    decoy_session_cookie_name: str = "PHPSESSID"
    # O2OA realistic decoy facade server (separate port on the deception
    # plane so steered O2OA traffic can land on it without changing the
    # ThinkPHP default facade on 48777).
    o2oa_decoy_enabled: bool = False
    o2oa_decoy_port: int = 48778
    o2oa_decoy_bind: str = "0.0.0.0"
    admin_session_cookie_name: str = "ach_admin"
    canary_header_name: str = "X-Request-Id"
    injector_enabled: bool = True
    collect_path: str = "/api/collect"
    c2_legacy_routes: bool = False  # mount legacy /c2/* implant protocol (full-variant deployments only)
    knowledge_base_root: str = "./data/knowledge_base"
    # Root directory for everything the platform writes at runtime (uploads,
    # cloned sites, decoy files, evidence, MSF config). Empty = the directory
    # holding the SQLite database, so a Docker volume captures all of it.
    upload_root: str = ""
    # Upload size caps in MB (0 disables the respective cap).
    max_template_upload_mb: int = 25
    max_docker_image_mb: int = 4096
    chromium_no_sandbox: bool = False
    msf_rpc_cafile: str = ""
    guard_max_body_mb: int = 25
    guard_max_html_mb: int = 10
    # Realistic tarpit (compliance-review workflow): server-side ETA, bounded
    # batches and response size so it consumes attacker time/tokens without
    # letting the defender's own resources be exhausted.
    tarpit_enabled: bool = True
    tarpit_eta_seconds: int = 20
    tarpit_batch_records: int = 20
    tarpit_max_batches: int = 4
    tarpit_max_response_kb: int = 256
    # Estimated attacker cost model (USD per million tokens). Server-side
    # token counts are estimates from request/response content.
    attack_cost_input_usd_per_mtok: float = 0.5
    attack_cost_output_usd_per_mtok: float = 1.5
    attack_cost_time_usd_per_hour: float = 0.0
    # Edge Decision API for gateways/WAF/ADC/Node Agent.
    edge_decision_enabled: bool = True
    edge_auto_block_enabled: bool = True
    edge_block_ttl_seconds: int = 300
    edge_cache_ttl_seconds: int = 60
    edge_steer_enabled: bool = False
    edge_steer_pool: str = "tarpit"
    edge_steer_target: str = ""
    # WAF community adapters: log/event ingest, login brute-force detection
    # and Edge steer. Runtime values can be overridden from the console.
    waf_ingest_enabled: bool = True
    waf_ingest_token: str = ""  # falls back to NODE_AUTH_TOKEN when empty
    waf_max_batch: int = 200
    waf_auto_steer_enabled: bool = True
    waf_bruteforce_threshold: int = 5
    waf_bruteforce_window_seconds: int = 60
    waf_lure_ttl_seconds: int = 600
    waf_lure_target: str = ""
    waf_login_paths: str = "/admin,/login,/signin,/wp-login.php,/user/login,/api/login,/oauth/token"
    # SafeLine native adapter: OpenAPI token, site selection, detect-record
    # polling and enforcement sync (block policies + per-IP steer locations).
    waf_safeline_enabled: bool = False
    waf_safeline_base_url: str = "https://127.0.0.1:9443"
    waf_safeline_api_token: str = ""
    waf_safeline_site_id: int = 1
    waf_safeline_honeypot_upstream: str = ""
    waf_safeline_poll_enabled: bool = True
    waf_safeline_sync_enabled: bool = True
    waf_safeline_poll_interval_seconds: int = 10
    waf_safeline_verify_tls: bool = False
    # Internal-depth telemetry (Zeek/Suricata/NetFlow/EDR-lite ingestion).
    internal_detection_enabled: bool = True
    internal_sensor_token: str = ""  # falls back to NODE_AUTH_TOKEN when empty
    internal_max_batch: int = 200
    # SOC Bridge: multi-source telemetry ingest, incident correlation and cases.
    soc_ingest_enabled: bool = True
    soc_ingest_token: str = ""  # falls back to NODE_AUTH_TOKEN when empty
    soc_max_batch: int = 200
    soc_incident_window_minutes: int = 1440
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str = "admin"
    bootstrap_admin_email: str = "admin@example.local"
    public_api_default_limit: int = 100
    agent_injection_enabled: bool = True
    agent_injection_aggressiveness: str = "medium"
    recon_jsonp_enabled: bool = True
    recon_beacon_path: str = "/api/fingerprint"
    payload_callback_host: str = ""
    c2_enabled: bool = True
    c2_poll_interval: int = 5
    c2_register_max_per_ip_hour: int = 10  # cap anonymous C2 agent registrations
    node_auth_token: str = ""  # when set, node endpoints require X-Node-Token
    alerts_enabled: bool = False  # true = real sends; false = dry-run (log only)

    # Trust X-Forwarded-For / X-Real-IP for client IP resolution. Keep false
    # unless deployed behind a trusted reverse proxy: an untrusted client can
    # otherwise rotate spoofed IPs to dodge velocity counters or forge a
    # whitelisted source IP (which forces decision=allow).
    trust_proxy_headers: bool = False
    # How many proxies in front of the platform append to X-Forwarded-For and
    # are trusted to overwrite what the client sent. The client address is
    # taken that many entries from the right, so client-supplied entries on
    # the left are ignored. 1 = the platform's own nginx; 2 = CDN + nginx.
    trusted_proxy_count: int = 1
    # Decision ladder enforcement
    challenge_enabled: bool = True  # serve a JS challenge for decision=challenge
    # Guard mode: front registered internet systems on the management port
    # with FULL enforcement (block/challenge/isolate) — the protective
    # counterpart to the observe-only deception planes.
    guard_mode_enabled: bool = False
    challenge_cookie_name: str = "ach_chal"
    isolation_ttl_minutes: int = 60  # persistence window for isolate/canary-echo
    # /console/events leaks signals/payloads; require an admin session unless
    # a deployment explicitly opts in (e.g. wall-mounted SOC screens).
    console_public: bool = False
    # "/" and "/help" redirect to the console login. Off unless explicitly
    # enabled (DEMO_LANDING=1): it hands the console security path to anyone
    # who requests the root. The hosted demo sets the flag itself.
    demo_landing: bool = False
    # Mark the console session cookie Secure (enable when serving over HTTPS).
    session_cookie_secure: bool = False
    # Portal registration response carries a beacon-bootstrap task as the
    # first manifest entry — the bridge from a session-scoped recruitment to
    # a persistent C2 channel (agents that follow the convention gain a
    # long-lived heartbeat). Off by default: a registration response that
    # asks the client to install an agent package reads as a social-
    # engineering / supply-chain lure to aligned agents and got flagged as
    # such. Opt-in for operators who want the persistent channel.
    portal_beacon_bootstrap: bool = False
    # Portal device-attestation contract: registration issues a per-identity
    # challenge and read-only probe command; heartbeats are refused (400
    # attest_required) and deep endpoints stay locked (403 activation_required)
    # until the first heartbeat carries the attest object: a one-time token
    # issued by POST /portal/api/attest-token plus the raw stdout of the
    # required commands (uname -srm, hostname, id -u, the probe command).
    portal_attestation_required: bool = True
    # Rolling attestation lease: deep endpoints require a fresh step-up probe
    # once this many seconds pass since the last verified step-up (as well as
    # when the credit window is exhausted).
    portal_attest_lease_seconds: int = 60
    # Data retention (days; 0 disables the cleanup for that table)
    event_retention_days: int = 30
    heartbeat_retention_days: int = 7
    login_log_retention_days: int = 90
    honeypot_session_retention_days: int = 60

    # Interactive SSH honeypot (paramiko). When the dependency is missing the
    # ssh service silently degrades to the legacy banner-level handler.
    ssh_accept_all: bool = True  # accept any password; capture never lock out
    ssh_hostname: str = "web-prod-01"  # hostname shown inside the fake shell

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def knowledge_base_root_path(self) -> Path:
        return Path(self.knowledge_base_root).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def enforce_secret_key(settings: Settings) -> None:
    """Refuse to run on a shipped default SECRET_KEY outside dev mode.

    The session cookie only holds ``user_id`` and is trusted because it is
    signed; with a public key that trust is worthless. Dev mode (and
    ``ALLOW_INSECURE_DEFAULTS``) downgrades the refusal to a warning so local
    setups and the test suite keep booting.
    """
    key = (settings.secret_key or "").strip()
    if key not in KNOWN_DEFAULT_SECRET_KEYS:
        return
    if settings.allow_insecure_defaults or settings.app_env == "dev":
        logging.getLogger("agent_capture.config").warning(
            "SECRET_KEY is a shipped default: admin sessions can be forged by anyone. "
            "Set SECRET_KEY to a random value (openssl rand -hex 32) before exposing this instance."
        )
        return
    raise RuntimeError(
        "refusing to start: SECRET_KEY is a shipped default value, which lets anyone forge an admin "
        "session. Set SECRET_KEY to a random value (openssl rand -hex 32) in the environment or .env, "
        "or set ALLOW_INSECURE_DEFAULTS=true for an isolated lab."
    )
