"""Real NEXORA SaaS protocol for the customer-environment collector.

  enrollment  POST /api/v1/collectors/register   one-time enrollment token -> per-collector bearer credential
  ingest      POST /api/v1/ingest                 body EXACTLY {"events":[...]} built from the stored canonical bytes
  heartbeat   POST /api/v1/collectors/heartbeat   shared.contract.HeartbeatPayload
  proof       GET  /api/v1/collectors/me/received/{event_id}   SaaS-side SHA-256 of what it stored
  reconcile   POST /api/v1/collectors/me/reconcile             which delivered ids are missing on the SaaS
  status      GET  /api/v1/collectors/me/status

TLS: https only, certificate verified against CA_CERT (never verify=False), minimum TLS 1.2. http:// is refused
unless ALLOW_DEV_DEFAULTS=1. Tokens are never logged.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import ssl
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from requests.adapters import HTTPAdapter

import config
import credentials
from egress_log import append_entry
from queue_store import QueueStore

_LOGGER = logging.getLogger(__name__)
_START = time.monotonic()


class TransportConfigError(RuntimeError):
    """Unsafe or incomplete transport configuration (refuse to start)."""


class AuthRejected(RuntimeError):
    """The SaaS rejected the collector credential (401/403): pause, keep data queued."""


def _dev_allowed() -> bool:
    return os.getenv("ALLOW_DEV_DEFAULTS", "").strip().lower() in {"1", "true", "yes", "on"}


def tls_context(ca_cert: str | None) -> ssl.SSLContext:
    if not ca_cert or not Path(ca_cert).exists():
        raise TransportConfigError("CA_CERT must point to the CA certificate that signed the SaaS server certificate")
    context = ssl.create_default_context(cafile=ca_cert)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class _TLSAdapter(HTTPAdapter):
    def __init__(self, context: ssl.SSLContext, **kwargs: Any) -> None:
        self._context = context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = self._context
        super().init_poolmanager(*args, **kwargs)


class SaasClient:
    """HTTPS client bound to one SaaS base URL and CA. Thread-safe enough for one sender + one heartbeat thread."""

    def __init__(self, base_url: str | None = None, ca_cert: str | None = None,
                 credential_path: str | Path | None = None, timeout: tuple[float, float] = (3.0, 10.0)) -> None:
        self.base_url = (base_url or config.SAAS_URL).rstrip("/")
        if not self.base_url.startswith("https://"):
            if not (self.base_url.startswith("http://") and _dev_allowed()):
                raise TransportConfigError("SAAS_URL must use https:// (plaintext is refused)")
        self.ca_cert = ca_cert if ca_cert is not None else config.CA_CERT
        self.credential_path = Path(credential_path or config.CREDENTIAL_PATH)
        self.timeout = timeout
        self._session = requests.Session()
        if self.base_url.startswith("https://"):
            self._session.mount("https://", _TLSAdapter(tls_context(self.ca_cert)))
            self._verify: bool | str = str(self.ca_cert)
        else:
            self._verify = True
        self._token: str | None = None

    # ------------------------------------------------------------------ credential
    def token(self) -> str | None:
        if self._token is None:
            data = credentials.load_credential(self.credential_path)
            self._token = data.get("collector_token") if data else None
        return self._token

    def _headers(self, auth: bool = True, json_body: bool = False) -> dict[str, str]:
        headers = {"User-Agent": f"nexora-collector/{config.COLLECTOR_VERSION}"}
        if json_body:
            headers["Content-Type"] = "application/json"
        if auth:
            token = self.token()
            if not token:
                raise AuthRejected("collector is not enrolled")
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _request(self, method: str, path: str, *, auth: bool = True, data: bytes | None = None,
                 json_body: Any = None) -> requests.Response:
        body = data if data is not None else (json.dumps(json_body).encode("utf-8") if json_body is not None else None)
        response = self._session.request(method, self.base_url + path, data=body,
                                         headers=self._headers(auth, body is not None), timeout=self.timeout,
                                         verify=self._verify)
        if response.status_code in (401, 403) and auth:
            raise AuthRejected(f"SaaS refused the collector credential (HTTP {response.status_code})")
        return response

    # ------------------------------------------------------------------ protocol
    def enroll(self, enrollment_token: str, *, tenant_id: str | None = None, collector_id: str | None = None,
               environment: str | None = None) -> dict[str, Any]:
        """Exchange a one-time enrollment token for the collector credential (stored owner-only)."""
        body: dict[str, Any] = {"tenant_id": tenant_id or config.TENANT_ID, "collector_id": collector_id or config.COLLECTOR_ID,
                                "enrollment_token": enrollment_token, "version": config.COLLECTOR_VERSION}
        if environment or config.COLLECTOR_ENVIRONMENT:
            body["environment"] = environment or config.COLLECTOR_ENVIRONMENT
        response = self._request("POST", "/api/v1/collectors/register", auth=False, json_body=body)
        if response.status_code != 200:
            raise AuthRejected(f"enrollment refused (HTTP {response.status_code})")
        data = response.json()
        meta = credentials.save_credential(self.credential_path, tenant_id=data["tenant_id"],
                                           collector_id=data["collector_id"], token=data["collector_token"],
                                           saas_url=self.base_url)
        self._token = data["collector_token"]
        _LOGGER.info("enrolled as %s (credential stored)", data["collector_id"])     # never the token
        return meta

    def ingest(self, wires: list[str]) -> list[dict[str, Any]]:
        """Send the stored canonical event bytes verbatim inside {"events":[...]}."""
        body = ('{"events":[' + ",".join(wires) + "]}").encode("utf-8")
        response = self._request("POST", "/api/v1/ingest", data=body)
        if response.status_code == 429 or response.status_code >= 500:
            raise requests.ConnectionError(f"SaaS busy (HTTP {response.status_code})")
        if response.status_code != 200:
            raise ValueError(f"ingest refused (HTTP {response.status_code})")
        return response.json().get("results", [])

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        response = self._request("POST", "/api/v1/collectors/heartbeat", json_body=payload)
        response.raise_for_status()
        return response.json()

    def received(self, event_id: str) -> dict[str, Any] | None:
        response = self._request("GET", f"/api/v1/collectors/me/received/{event_id}")
        return response.json() if response.status_code == 200 else None

    def reconcile(self, event_ids: list[str]) -> dict[str, Any]:
        response = self._request("POST", "/api/v1/collectors/me/reconcile", json_body={"event_ids": event_ids})
        response.raise_for_status()
        return response.json()

    def status(self) -> dict[str, Any]:
        response = self._request("GET", "/api/v1/collectors/me/status")
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self._session.close()


def config_hash() -> str:
    """12-hex fingerprint of the non-secret configuration (reported in heartbeats for drift detection)."""
    text = "|".join([config.TENANT_ID, config.COLLECTOR_ID, config.SAAS_URL, config.COLLECTOR_VERSION,
                     config.PROBE_MODE, str(config.PROBE_INTERVAL_S)])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _iso_ms(moment: datetime | None = None) -> str:
    moment = (moment or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


class SaasSender:
    """Drain the outbox to the SaaS in batches (exact canonical bytes), send heartbeats, reconcile after outages."""

    def __init__(self, store: QueueStore, stop_event: threading.Event, *, client: SaasClient | None = None,
                 egress_path: str | Path | None = None, offline_flag: str | Path | None = None,
                 batch_size: int | None = None, heartbeat_s: float | None = None,
                 backoff_base_s: float | None = None, backoff_max_s: float | None = None,
                 reconcile_path: str | Path | None = None) -> None:
        self.store = store
        self.stop_event = stop_event
        self.client = client or SaasClient()
        self.egress_path = Path(egress_path) if egress_path is not None else None
        self.offline_flag = Path(offline_flag) if offline_flag is not None else Path(config.FORCE_OFFLINE_FLAG)
        self.batch_size = max(1, min(int(batch_size or config.BATCH_SIZE), 500))
        self.heartbeat_s = config.HEARTBEAT_S if heartbeat_s is None else heartbeat_s
        self.backoff_base_s = config.BACKOFF_BASE_S if backoff_base_s is None else backoff_base_s
        self.backoff_max_s = config.BACKOFF_MAX_S if backoff_max_s is None else backoff_max_s
        self.reconcile_path = Path(reconcile_path) if reconcile_path is not None else \
            Path(config.STREAM_PATH).parent / "reconcile.json"
        self._backoff_s = self.backoff_base_s
        self._rng = random.Random()
        self.auth_failed = False
        self.outage = False                 # set during transport failures / forced offline; triggers reconcile
        self.last_success: datetime | None = None
        self.counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "retries": 0}

    # ------------------------------------------------------------------ sending
    def _backoff(self) -> float:
        delay = min(self.backoff_max_s, self._backoff_s * (1 + self._rng.uniform(0, config.BACKOFF_JITTER)))
        self._backoff_s = min(self.backoff_max_s, max(self.backoff_base_s, self._backoff_s * 2))
        return delay

    def send_batch(self) -> tuple[str, float]:
        """Send one batch. Returns (outcome, retry_delay): idle | sent | retry | auth."""
        rows = [r for r in self.store.next_batch(self.batch_size)]
        if not rows:
            return "idle", 0.0
        sendable = [r for r in rows if r.get("wire")]
        for row in rows:
            if not row.get("wire"):                       # legacy row without a contract payload: never sent
                self.store.mark_rejected(row["payload_id"])
                append_entry("rejected", row["body"], [{"field": "payload", "reason": "no_contract_payload"}],
                             path=self.egress_path)
        if not sendable:
            return "sent", 0.0
        for row in sendable:
            self.store.mark_attempt(row["payload_id"])
        try:
            results = self.client.ingest([r["wire"] for r in sendable])
        except AuthRejected:
            self.auth_failed = True
            _LOGGER.error("SaaS rejected the collector credential; sending paused, data stays queued")
            return "auth", 0.0
        except (requests.RequestException, ValueError, OSError):
            self.outage = True
            self.counts["retries"] += 1
            for row in sendable:
                append_entry("retried", row["body"], path=self.egress_path, wire=json.loads(row["wire"]))
            return "retry", self._backoff()
        by_id = {r.get("event_id"): r for r in results}
        for row in sendable:
            wire = json.loads(row["wire"])
            result = by_id.get(wire["event_id"], {"status": "rejected", "reason": "no result returned"})
            status = result.get("status")
            if status in ("accepted", "duplicate"):
                self.store.mark_acked(row["payload_id"])
                self.counts[status] += 1
                append_entry("acked" if status == "accepted" else "duplicate", row["body"],
                             [{"field": "saas", "reason": status}], path=self.egress_path, wire=wire)
            else:
                self.store.mark_rejected(row["payload_id"])
                self.counts["rejected"] += 1
                append_entry("rejected", row["body"], [{"field": "saas", "reason": str(result.get("reason", ""))[:200]}],
                             path=self.egress_path, wire=wire)
        self._backoff_s = self.backoff_base_s
        self.last_success = datetime.now(timezone.utc)
        if self.outage:
            self.outage = False
            self.reconcile()
        return "sent", 0.0

    # ------------------------------------------------------------------ reconcile & heartbeat
    def reconcile(self, limit: int = 500) -> dict[str, Any] | None:
        """After an outage: ask the SaaS which of our delivered ids it does not have (expected: 0)."""
        ids = self.store.acked_ids(limit)
        if not ids:
            return None
        try:
            result = self.client.reconcile(ids)
        except (requests.RequestException, AuthRejected, ValueError):
            return None
        record = {"at": _iso_ms(), "checked": result.get("checked"), "present": result.get("present"),
                  "missing": result.get("missing")}
        self.reconcile_path.parent.mkdir(parents=True, exist_ok=True)
        self.reconcile_path.write_text(json.dumps(record), encoding="utf-8")
        return record

    def heartbeat_payload(self) -> dict[str, Any]:
        stats = self.store.stats()
        try:
            import psutil  # optional
            proc = psutil.Process()
            cpu, mem = float(proc.cpu_percent(interval=None)), proc.memory_info().rss / (1024 * 1024)
        except Exception:   # noqa: BLE001 - optional metrics
            cpu, mem = 0.0, 0.0
        payload = {
            "schema_version": "1.2", "tenant_id": config.TENANT_ID, "collector_id": config.COLLECTOR_ID,
            "sent_at": _iso_ms(), "version": config.COLLECTOR_VERSION, "uptime_s": int(time.monotonic() - _START),
            "agent_cpu_pct": round(cpu, 2), "agent_mem_mb": round(mem, 2),
            "queue_pending": int(stats.get("pending", 0)), "queue_retrying": int(self.store.retrying_count()),
            "queue_delivered": int(stats.get("acked", 0)), "queue_failed": int(stats.get("rejected", 0)),
            "policy_blocked": int(self.store.counter("policy_blocked")), "config_hash": config_hash(),
            "payloads_approved_total": int(stats.get("total", 0)),
        }
        if self.last_success is not None:
            payload["last_successful_send_at"] = _iso_ms(self.last_success)
        if config.TELEMETRY_MODE in ("real", "synthetic", "hybrid"):
            payload["telemetry_mode"] = config.TELEMETRY_MODE
        try:   # last time the sampler wrote a record to the local stream (absent when nothing was collected yet)
            payload["last_collection_at"] = _iso_ms(datetime.fromtimestamp(Path(config.STREAM_PATH).stat().st_mtime, timezone.utc))
        except OSError:
            pass
        return payload

    def send_heartbeat(self) -> bool:
        try:
            self.client.heartbeat(self.heartbeat_payload())
            return True
        except AuthRejected:
            self.auth_failed = True
            return False
        except (requests.RequestException, ValueError):
            self.outage = True
            return False

    def _heartbeat_loop(self) -> None:
        due = time.monotonic()
        while not self.stop_event.is_set():
            if time.monotonic() >= due:
                if not self.offline_flag.exists() and not self.auth_failed:
                    self.send_heartbeat()
                due = time.monotonic() + max(self.heartbeat_s, 0.5)
            self.stop_event.wait(0.2)

    def run(self) -> None:
        heartbeat = threading.Thread(target=self._heartbeat_loop, name="collector-heartbeat", daemon=True)
        heartbeat.start()
        try:
            while not self.stop_event.is_set():
                if self.offline_flag.exists():
                    self.outage = True                       # simulated network partition (FORCE_OFFLINE_FLAG)
                    self.stop_event.wait(config.SENDER_IDLE_S)
                    continue
                if self.auth_failed:
                    self.stop_event.wait(max(config.SENDER_IDLE_S, 1.0))
                    continue
                outcome, delay = self.send_batch()
                if outcome == "retry":
                    self.stop_event.wait(delay)
                elif outcome == "idle":
                    if self.outage:
                        self.outage = False
                        self.reconcile()
                    self.stop_event.wait(config.SENDER_IDLE_S)
        finally:
            heartbeat.join(timeout=1.5)
            self.client.close()
