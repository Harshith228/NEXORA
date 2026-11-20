"""Environment-backed configuration for the local telemetry collector."""

from __future__ import annotations

import os


def _int_env(name: str, default: int) -> int:
    """Read an integer setting, falling back cleanly for invalid values."""
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _float_env(name: str, default: float) -> float:
    """Read a float setting, falling back cleanly for invalid values."""
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


INGEST_URL: str = os.getenv("INGEST_URL", "http://127.0.0.1:8000/ingest")
HEARTBEAT_URL: str = os.getenv("HEARTBEAT_URL", "http://127.0.0.1:8000/heartbeat")
API_KEY: str = os.getenv("API_KEY", "dev-key-change-me")          # legacy dummy-ingest transport only
TENANT_ID: str = os.getenv("TENANT_ID", "tenant-dev")              # matches the contract ^tenant-[a-z0-9-]{1,32}$
COLLECTOR_ID: str = os.getenv("COLLECTOR_ID", "col-dev-01")        # matches the contract ^col-[a-z0-9-]{1,40}$
COLLECTOR_VERSION: str = os.getenv("COLLECTOR_VERSION", "0.1.0")
SOURCE_SALT: str = os.getenv("SOURCE_SALT", "change-me")
SOURCE_TZ: str = os.getenv("SOURCE_TZ", "Asia/Kolkata")
STREAM_PATH: str = os.getenv("STREAM_PATH", "data/stream.jsonl")
SEND_TIMEOUT_S: float = _float_env("SEND_TIMEOUT_S", 3.0)
SENDER_IDLE_S: float = _float_env("SENDER_IDLE_S", 0.2)
HEARTBEAT_INTERVAL_S: float = _float_env("HEARTBEAT_INTERVAL_S", 10.0)
HEARTBEAT_S: float = _float_env("HEARTBEAT_S", HEARTBEAT_INTERVAL_S)
BACKOFF_MAX_S: float = _float_env("BACKOFF_MAX_S", 10.0)
BACKOFF_BASE_S: float = _float_env("BACKOFF_BASE_S", 1.0)
BACKOFF_JITTER: float = _float_env("BACKOFF_JITTER", 0.2)
POLL_INTERVAL_S: float = _float_env("POLL_INTERVAL_S", 0.5)
VERIFY_TLS: bool = os.getenv("VERIFY_TLS", "true").strip().lower() not in {"0", "false", "no", "off"}
CA_CERT: str | None = os.getenv("CA_CERT") or None
PROBE_INTERVAL_S: float = _float_env("PROBE_INTERVAL_S", 5.0)
PROBE_MODE: str = os.getenv("PROBE_MODE", "mock").strip().lower()
PROBE_TIMEOUT_S: float = _float_env("PROBE_TIMEOUT_S", 3.0)
BANKING_HEALTH_URL: str = os.getenv("BANKING_HEALTH_URL", "http://banking-app:8000/health")
PAYMENT_HEALTH_URL: str = os.getenv("PAYMENT_HEALTH_URL", "http://payment-service:8000/health")
POSTGRES_HOST: str = os.getenv("POSTGRES_HOST", "postgres")
POSTGRES_PORT: int = _int_env("POSTGRES_PORT", 5432)
POSTGRES_DB: str = os.getenv("POSTGRES_DB", "postgres")
POSTGRES_USER: str = os.getenv("POSTGRES_USER", "collector_readonly")
POSTGRES_PASSWORD: str = os.getenv("POSTGRES_PASSWORD", "")
POSTGRES_SSLMODE: str = os.getenv("POSTGRES_SSLMODE", "prefer")
FAILED_LOGIN_THRESHOLD: int = _int_env("FAILED_LOGIN_THRESHOLD", 5)
ANOMALY_Z: float = _float_env("ANOMALY_Z", 3.0)
BASELINE_MIN_SAMPLES: int = _int_env("BASELINE_MIN_SAMPLES", 20)
FORCE_OFFLINE_FLAG: str = os.getenv("FORCE_OFFLINE_FLAG", "data/FORCE_OFFLINE_FLAG")
ALLOW_DEV_DEFAULTS: bool = os.getenv("ALLOW_DEV_DEFAULTS", "").strip().lower() in {"1", "true", "yes", "on"}
# --- NEXORA SaaS transport (the real protocol). TRANSPORT=legacy keeps the original dummy-ingest flow.
TRANSPORT: str = os.getenv("COLLECTOR_TRANSPORT", "saas").strip().lower()
SAAS_URL: str = os.getenv("SAAS_URL", "https://127.0.0.1:8443").rstrip("/")
CREDENTIAL_PATH: str = os.getenv("CREDENTIAL_PATH", "data/credential.json")
ENROLLMENT_TOKEN: str = os.getenv("ENROLLMENT_TOKEN", "")              # one-time; only used when not enrolled yet
COLLECTOR_ENVIRONMENT: str = os.getenv("COLLECTOR_ENVIRONMENT", "").strip().lower()
BATCH_SIZE: int = _int_env("BATCH_SIZE", 50)
LOG_TAIL_PATHS: str = os.getenv("LOG_TAIL_PATHS", "")                 # opt-in: host=path;host=path (read-only)
# --- telemetry source. real = this machine via psutil (host_probe.py); synthetic = mock records (dev/demo only).
# Default follows the legacy PROBE_MODE (real -> real, otherwise synthetic). There is NO silent fallback between them.
TELEMETRY_MODE: str = os.getenv("TELEMETRY_MODE", "real" if PROBE_MODE == "real" else "synthetic").strip().lower()
HOST_LABEL: str = os.getenv("HOST_LABEL", "").strip()                   # local name; pseudonymised before egress
NET_CHECK_TARGETS: str = os.getenv("NET_CHECK_TARGETS", "")             # host:port;host:port  (TCP connect checks)
COLLECT_INTERVALS: dict = {g: _float_env(f"{g.upper()}_INTERVAL_S", d) for g, d in
                           {"cpu": 10.0, "memory": 10.0, "disk": 30.0, "network": 10.0, "net_check": 15.0}.items()}
HOST_STATUS_PATH: str = os.getenv("HOST_STATUS_PATH", "data/host_status.json")

DEFAULT_SECRETS = {"SOURCE_SALT": "change-me", "API_KEY": "dev-key-change-me"}


def unsafe_defaults() -> list[str]:
    """Names of settings still holding a well-known default secret (re-read from the environment)."""
    return [name for name, default in DEFAULT_SECRETS.items() if os.getenv(name, default) == default]


def require_safe_config() -> None:
    """Refuse to start with well-known default secrets unless ALLOW_DEV_DEFAULTS=1 (mock/dev scripts only)."""
    if os.getenv("ALLOW_DEV_DEFAULTS", "").strip().lower() in {"1", "true", "yes", "on"}:
        return
    bad = unsafe_defaults()
    if os.getenv("COLLECTOR_TRANSPORT", "saas").strip().lower() == "saas":
        bad = [b for b in bad if b != "API_KEY"]            # the API key is only used by the legacy transport
        url = os.getenv("SAAS_URL", "https://127.0.0.1:8443")
        if not url.startswith("https://"):
            raise SystemExit("refusing to start: SAAS_URL must use https:// (plaintext is refused)")
        ca = os.getenv("CA_CERT")
        if not ca or not os.path.exists(ca):
            raise SystemExit("refusing to start: CA_CERT must point to the CA that signed the SaaS certificate")
        if os.getenv("VERIFY_TLS", "true").strip().lower() in {"0", "false", "no", "off"}:
            raise SystemExit("refusing to start: VERIFY_TLS=false is not allowed for the SaaS transport")
    if bad:
        raise SystemExit(
            "refusing to start: default value for " + ", ".join(bad)
            + " — set real values (or ALLOW_DEV_DEFAULTS=1 for local mock/dev runs only)"
        )
