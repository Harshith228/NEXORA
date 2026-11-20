"""SaaS backend settings (environment variables, see config/saas.env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _path(p: str) -> Path:
    q = Path(p)
    return q if q.is_absolute() else ROOT / q


@dataclass
class RetentionPolicy:
    """Retention per table. 0 = keep forever (disabled).

    Operational data is pruned by default. Compliance evidence (received payloads + SHA-256, the audit log and
    the data-transfer audit) is NEVER deleted unless an explicit, non-zero policy is configured.
    Rows protected regardless of policy: metric points not yet rolled up, metric points/events of sources with an
    open incident, events whose analytics have not completed, anomalies linked to open incidents.
    """
    metric_points_hours: float = 48          # raw points; hourly/daily rollups keep the history
    perf_samples_days: float = 7
    anomalies_days: float = 30               # only cleared anomalies of resolved/no incidents
    received_events_days: float = 0          # compliance evidence: disabled unless explicitly set
    audit_log_days: float = 0                # compliance evidence: disabled unless explicitly set
    ingest_audit_days: float = 0             # compliance evidence: disabled unless explicitly set
    incident_protection_hours: float = 1     # keep raw data from this long before an open incident started
    batch_size: int = 5000                   # max rows deleted per table per pass (keeps SQLite locks short)

    @classmethod
    def from_env(cls) -> "RetentionPolicy":
        e, d = os.environ, cls()
        def f(name, default):
            return float(e.get(f"SAAS_RETENTION_{name}", default))
        return cls(metric_points_hours=f("METRIC_POINTS_HOURS", d.metric_points_hours),
                   perf_samples_days=f("PERF_SAMPLES_DAYS", d.perf_samples_days),
                   anomalies_days=f("ANOMALIES_DAYS", d.anomalies_days),
                   received_events_days=f("RECEIVED_EVENTS_DAYS", d.received_events_days),
                   audit_log_days=f("AUDIT_LOG_DAYS", d.audit_log_days),
                   ingest_audit_days=f("INGEST_AUDIT_DAYS", d.ingest_audit_days),
                   incident_protection_hours=f("INCIDENT_PROTECTION_HOURS", d.incident_protection_hours),
                   batch_size=int(f("BATCH_SIZE", d.batch_size)))


@dataclass
class Settings:
    db_path: Path
    jwt_secret: str
    enrollment_tokens: dict[str, str]          # tenant_id -> enrollment token (synthetic)
    demo_password: str
    tls_cert: Path | None = None
    tls_key: Path | None = None
    host: str = "127.0.0.1"
    port: int = 8443
    heartbeat_timeout_s: float = 30.0
    stale_after_s: float = 15.0
    maintenance_interval_s: float = 5.0
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])
    run_background: bool = True
    # ingestion limits
    max_ingest_bytes: int = 1_048_576        # whole /ingest request body
    max_event_bytes: int = 8 * 1024          # one canonical event
    max_heartbeat_bytes: int = 16 * 1024
    processing_max_attempts: int = 5         # analytics retries before an event is dead-lettered (kept, reported)
    # data lifecycle
    lifecycle_interval_s: float = 60.0       # rollups + retention cadence
    retention: RetentionPolicy = field(default_factory=RetentionPolicy)
    # identity & sessions
    demo_mode: bool = False                  # seeds synthetic demo users + exposes /auth/demo-users (never in prod)
    access_token_minutes: float = 15
    refresh_token_hours: float = 12          # idle lifetime of a refresh token (rotated on every use)
    session_max_hours: float = 24            # absolute cap of a normal (browser-session) sign-in
    remember_me_days: float = 14             # absolute cap of a "remember me" sign-in (persistent cookie)
    cookie_secure: bool = True               # refresh cookie only over HTTPS (localhost counts as secure)
    login_max_failures: int = 5              # consecutive failures before an account is locked
    login_lockout_minutes: float = 15
    login_ip_max_failures: int = 20          # failed logins per client address per window
    login_ip_window_s: float = 600
    register_ip_max: int = 20                 # collector registration attempts per client address per window
    register_ip_window_s: float = 600
    ingest_max_per_window: int = 600          # ingest requests per collector per window (each carries <= 500 events)
    ingest_window_s: float = 60
    password_reset_minutes: float = 30
    invitation_ttl_hours: float = 72         # human-user invitations (single use)
    registration_verify_hours: float = 24    # self-registration e-mail verification links (single use)
    registration_link_max_days: float = 90   # organisation access links
    invitation_max_ttl_hours: float = 24 * 7
    # enrollment tokens
    enrollment_default_ttl_hours: float = 24
    enrollment_max_ttl_hours: float = 24 * 30
    enrollment_max_uses_limit: int = 100
    bootstrap_token_max_uses: int = 25       # explicit policy for env-seeded (SAAS_ENROLLMENT_TOKENS) tokens
    bootstrap_token_ttl_hours: float = 0     # 0 = no expiry for bootstrap tokens (dev); set in production
    # alerting & notifications (all external providers optional)
    alert_engine_interval_s: float = 5.0
    notification_max_attempts: int = 5
    notification_timeout_s: float = 5.0
    webhook_allow_private: bool = False      # allow webhooks to private/loopback hosts (dev only)
    secrets_key: str | None = None           # Fernet key for channel secrets (derived from jwt_secret if unset)
    smtp_host: str | None = None             # email channel disabled unless configured
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "nexora-alerts@localhost"
    smtp_starttls: bool = True
    public_url: str = "http://localhost:5175"  # base for account links (invitations, reset, verify): onboard site
    # the three web applications (one identity, separate sessions); used for the handoff redirect allow-list
    app_url: str = "http://localhost:5173"          # SaaS Orchestrator
    collector_app_url: str = "http://localhost:5174"  # NEXORA Collector
    onboard_url: str = "http://localhost:5175"      # unified onboarding / sign-in

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ
        tokens = {}
        for item in e.get("SAAS_ENROLLMENT_TOKENS", "").split(","):
            if ":" in item:
                t, _, tok = item.partition(":")
                tokens[t.strip()] = tok.strip()
        return cls(
            db_path=_path(e.get("SAAS_DB_PATH", "data/saas/saas.db")),
            jwt_secret=e["SAAS_JWT_SECRET"],
            enrollment_tokens=tokens,
            demo_password=e.get("SAAS_DEMO_PASSWORD", "Demo#2026"),
            tls_cert=_path(e["SAAS_TLS_CERT"]) if e.get("SAAS_TLS_CERT") else None,
            tls_key=_path(e["SAAS_TLS_KEY"]) if e.get("SAAS_TLS_KEY") else None,
            host=e.get("SAAS_HOST", "127.0.0.1"),
            port=int(e.get("SAAS_PORT", "8443")),
            heartbeat_timeout_s=float(e.get("SAAS_HEARTBEAT_TIMEOUT_S", "30")),
            stale_after_s=float(e.get("SAAS_STALE_AFTER_S", "15")),
            cors_origins=[o.strip() for o in e.get("SAAS_CORS_ORIGINS", "http://localhost:5173").split(",")],
            max_ingest_bytes=int(e.get("SAAS_MAX_INGEST_BYTES", "1048576")),
            max_event_bytes=int(e.get("SAAS_MAX_EVENT_BYTES", "8192")),
            max_heartbeat_bytes=int(e.get("SAAS_MAX_HEARTBEAT_BYTES", "16384")),
            processing_max_attempts=int(e.get("SAAS_PROCESSING_MAX_ATTEMPTS", "5")),
            lifecycle_interval_s=float(e.get("SAAS_LIFECYCLE_INTERVAL_S", "60")),
            retention=RetentionPolicy.from_env(),
            demo_mode=e.get("SAAS_DEMO_MODE", "false").lower() == "true",
            access_token_minutes=float(e.get("SAAS_ACCESS_TOKEN_MINUTES", "15")),
            refresh_token_hours=float(e.get("SAAS_REFRESH_TOKEN_HOURS", "12")),
            session_max_hours=float(e.get("SAAS_SESSION_MAX_HOURS", "24")),
            remember_me_days=float(e.get("SAAS_REMEMBER_ME_DAYS", "14")),
            cookie_secure=e.get("SAAS_COOKIE_SECURE", "true").lower() != "false",
            login_max_failures=int(e.get("SAAS_LOGIN_MAX_FAILURES", "5")),
            login_lockout_minutes=float(e.get("SAAS_LOGIN_LOCKOUT_MINUTES", "15")),
            login_ip_max_failures=int(e.get("SAAS_LOGIN_IP_MAX_FAILURES", "20")),
            login_ip_window_s=float(e.get("SAAS_LOGIN_IP_WINDOW_S", "600")),
            register_ip_max=int(e.get("SAAS_REGISTER_IP_MAX", "20")),
            register_ip_window_s=float(e.get("SAAS_REGISTER_IP_WINDOW_S", "600")),
            ingest_max_per_window=int(e.get("SAAS_INGEST_MAX_PER_WINDOW", "600")),
            ingest_window_s=float(e.get("SAAS_INGEST_WINDOW_S", "60")),
            password_reset_minutes=float(e.get("SAAS_PASSWORD_RESET_MINUTES", "30")),
            invitation_ttl_hours=float(e.get("SAAS_INVITATION_TTL_HOURS", "72")),
            registration_verify_hours=float(e.get("SAAS_REGISTRATION_VERIFY_HOURS", "24")),
            enrollment_default_ttl_hours=float(e.get("SAAS_ENROLLMENT_DEFAULT_TTL_HOURS", "24")),
            enrollment_max_ttl_hours=float(e.get("SAAS_ENROLLMENT_MAX_TTL_HOURS", str(24 * 30))),
            bootstrap_token_max_uses=int(e.get("SAAS_BOOTSTRAP_TOKEN_MAX_USES", "25")),
            bootstrap_token_ttl_hours=float(e.get("SAAS_BOOTSTRAP_TOKEN_TTL_HOURS", "0")),
            notification_max_attempts=int(e.get("SAAS_NOTIFICATION_MAX_ATTEMPTS", "5")),
            webhook_allow_private=e.get("SAAS_WEBHOOK_ALLOW_PRIVATE", "false").lower() == "true",
            secrets_key=e.get("SAAS_SECRETS_KEY") or None,
            smtp_host=e.get("SAAS_SMTP_HOST") or None,
            smtp_port=int(e.get("SAAS_SMTP_PORT", "587")),
            smtp_username=e.get("SAAS_SMTP_USERNAME") or None,
            smtp_password=e.get("SAAS_SMTP_PASSWORD") or None,
            smtp_from=e.get("SAAS_SMTP_FROM", "nexora-alerts@localhost"),
            smtp_starttls=e.get("SAAS_SMTP_STARTTLS", "true").lower() != "false",
            public_url=e.get("SAAS_PUBLIC_URL", e.get("SAAS_ONBOARD_URL", "http://localhost:5175")),
            app_url=e.get("SAAS_APP_URL", "http://localhost:5173"),
            collector_app_url=e.get("SAAS_COLLECTOR_APP_URL", "http://localhost:5174"),
            onboard_url=e.get("SAAS_ONBOARD_URL", "http://localhost:5175"),
        )


TENANTS = [
    {"id": "tenant-alpha", "name": "Customer Alpha", "region": "eu-west-1"},
    {"id": "tenant-beta", "name": "Customer Beta", "region": "ap-south-1"},
]
DEMO_USERS = [
    # demo mode only; e-mail addresses use the reserved .test TLD (never deliverable, never real customers)
    {"username": "alpha.admin", "role": "tenant_admin", "tenant_id": "tenant-alpha", "display": "Alpha Admin",
     "email": "admin@alpha.demo.test"},
    {"username": "beta.admin", "role": "tenant_admin", "tenant_id": "tenant-beta", "display": "Beta Admin",
     "email": "admin@beta.demo.test"},
    {"username": "alpha.responder", "role": "incident_responder", "tenant_id": "tenant-alpha",
     "display": "Alpha Responder", "email": "responder@alpha.demo.test"},
    {"username": "alpha.viewer", "role": "tenant_viewer", "tenant_id": "tenant-alpha", "display": "Alpha Viewer",
     "email": "viewer@alpha.demo.test"},
    {"username": "platform.operator", "role": "platform_operator", "tenant_id": None, "display": "Platform Operator",
     "email": "operator@nexora.demo.test"},
]
