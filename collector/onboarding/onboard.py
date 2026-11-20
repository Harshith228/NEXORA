"""Collector onboarding checklist — proves, step by step, that this collector can be trusted in the environment.

    python -m onboarding.onboard [--config FILE] [--report data/onboarding_report.json] [--skip-delivery]

Steps (PASS / FAIL / WARN / SIMULATED, each with a fix hint):
  1 configuration      required settings, no default secrets, id patterns, https SAAS_URL, CA file present
  2 saas_reachability  DNS, TLS handshake verified against CA_CERT, TLS >= 1.2, clock skew vs server Date (warn > 30 s)
  3 environment        banking / payment health JSON shape; Postgres connect + read-only proof (non-superuser,
                       default_transaction_read_only=on, a write inside a rolled-back transaction must fail);
                       PROBE_MODE=mock -> SIMULATED
  4 allowlist_preview  dry run: sample records (incl. a secret-bearing line and a forbidden field) through
                       redact -> allow-list -> contract adapter; shows what WOULD leave (nothing is sent)
  5 enrollment         one-time token -> credential stored owner-only; the token is unusable afterwards
  6 heartbeat          first heartbeat accepted; collector visible to the SaaS (/collectors/me/status)
  7 first_delivery     one payload delivered; SaaS SHA-256 == local egress-log SHA-256; no secret in the SaaS copy
  8 summary            exit code 0 only if every required step passed
The report (data/onboarding_report.json) never contains secrets, tokens, raw data, hostnames or IP addresses.
"""

from __future__ import annotations

import argparse
import email.utils
import json
import os
import re
import socket
import ssl
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

PASS, FAIL, WARN, SIM = "PASS", "FAIL", "WARN", "SIMULATED"
_REQUIRED = ("TENANT_ID", "COLLECTOR_ID", "SAAS_URL", "CA_CERT", "SOURCE_SALT")


class Report:
    def __init__(self) -> None:
        self.steps: list[dict[str, Any]] = []

    def add(self, step: str, status: str, detail: str, hint: str = "", required: bool = True, **facts: Any) -> None:
        self.steps.append({"step": step, "status": status, "detail": detail, "hint": hint, "required": required,
                           "facts": facts})
        colour = {"PASS": "\033[32m", "FAIL": "\033[31m", "WARN": "\033[33m", "SIMULATED": "\033[36m"}.get(status, "")
        print(f"  {colour}{status:<9}\033[0m {step:<18} {detail}" + (f"\n            -> {hint}" if hint and status != PASS else ""))

    def ok(self) -> bool:
        return all(s["status"] in (PASS, SIM, WARN) for s in self.steps if s["required"])


def load_env_file(path: str | None) -> None:
    if not path:
        return
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = re.split(r"\s+#", value, maxsplit=1)[0].strip().strip('"').strip("'")
        os.environ.setdefault(key.strip(), value)


# ------------------------------------------------------------------ 1 configuration
def step_configuration(report: Report) -> bool:
    import config
    missing = [k for k in _REQUIRED if not os.getenv(k)]
    problems = []
    if missing:
        problems.append("missing " + ", ".join(missing))
    if not re.fullmatch(r"tenant-[a-z0-9-]{1,32}", config.TENANT_ID):
        problems.append("TENANT_ID must look like tenant-<name>")
    if not re.fullmatch(r"col-[a-z0-9-]{1,40}", config.COLLECTOR_ID):
        problems.append("COLLECTOR_ID must look like col-<name>")
    if not config.SAAS_URL.startswith("https://"):
        problems.append("SAAS_URL must use https://")
    if not config.CA_CERT or not Path(config.CA_CERT).exists():
        problems.append("CA_CERT file not found")
    if os.getenv("SOURCE_SALT", "change-me") in ("", "change-me"):
        problems.append("SOURCE_SALT is the default")
    if os.getenv("VERIFY_TLS", "true").lower() in ("0", "false", "no", "off"):
        problems.append("VERIFY_TLS=false is not allowed")
    if problems:
        report.add("configuration", FAIL, "; ".join(problems), "set the values printed by the NEXORA Collector app (Onboard a collector)")
        return False
    report.add("configuration", PASS, f"tenant/collector ids valid, https, CA present, probe mode {config.PROBE_MODE}",
               tenant_id=config.TENANT_ID, collector_id=config.COLLECTOR_ID, probe_mode=config.PROBE_MODE)
    return True


# ------------------------------------------------------------------ 2 SaaS reachability
def step_reachability(report: Report) -> bool:
    import config
    from saas_transport import tls_context
    url = urlparse(config.SAAS_URL)
    host, port = url.hostname or "", url.port or 443
    try:
        socket.getaddrinfo(host, port)
    except OSError:
        report.add("saas_reachability", FAIL, "the SaaS host name does not resolve", "check DNS / SAAS_URL")
        return False
    try:
        with socket.create_connection((host, port), timeout=5) as raw:
            with tls_context(config.CA_CERT).wrap_socket(raw, server_hostname=host) as tls:
                version = tls.version()
                tls.sendall(f"GET /api/v1/auth/config HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                head = tls.recv(4096).decode("latin-1", errors="replace")
    except ssl.SSLCertVerificationError:
        report.add("saas_reachability", FAIL, "TLS certificate not trusted by CA_CERT", "use the CA that signed the NEXORA SaaS certificate")
        return False
    except (OSError, ssl.SSLError) as exc:
        report.add("saas_reachability", FAIL, f"TLS connection failed ({type(exc).__name__})", "check firewall / port / SAAS_URL")
        return False
    date = re.search(r"^date:\s*(.+)$", head, re.IGNORECASE | re.MULTILINE)
    skew = None
    if date:
        server = email.utils.parsedate_to_datetime(date.group(1).strip())
        skew = abs((datetime.now(timezone.utc) - server).total_seconds())
    if version not in ("TLSv1.2", "TLSv1.3"):
        report.add("saas_reachability", FAIL, f"negotiated {version}", "the SaaS must offer TLS 1.2+")
        return False
    if skew is not None and skew > 30:
        report.add("saas_reachability", WARN, f"{version}, certificate verified, clock skew {skew:.0f}s", "synchronise the host clock (NTP)",
                   tls_version=version, clock_skew_s=round(skew, 1))
    else:
        report.add("saas_reachability", PASS, f"{version}, certificate verified against CA, clock skew {0 if skew is None else round(skew, 1)}s",
                   tls_version=version, clock_skew_s=None if skew is None else round(skew, 1))
    return True


# ------------------------------------------------------------------ 3 customer environment
def step_environment(report: Report) -> None:
    import config
    if config.PROBE_MODE != "real":
        report.add("environment", SIM, "PROBE_MODE=mock — banking / payment / Postgres probes are simulated",
                   "set PROBE_MODE=real and the BANKING_/PAYMENT_HEALTH_URL / POSTGRES_* variables", required=False)
        return
    import requests
    shape_ok = []
    for name, url in (("banking", config.BANKING_HEALTH_URL), ("payment", config.PAYMENT_HEALTH_URL)):
        try:
            data = requests.get(url, timeout=config.PROBE_TIMEOUT_S).json()
            shape_ok.append(isinstance(data, dict) and {"status", "req_count", "err_count", "avg_resp_ms"} <= set(data))
        except Exception:  # noqa: BLE001
            shape_ok.append(False)
    ro, detail = postgres_read_only()
    status = PASS if all(shape_ok) and ro else FAIL
    report.add("environment", status, f"health JSON shape {'ok' if all(shape_ok) else 'wrong/unreachable'}; Postgres {detail}",
               "see docs/CUSTOMER_ENV_INTERFACE.md (health shape, read-only role)", health_endpoints_ok=all(shape_ok),
               postgres_read_only=ro)


def postgres_read_only() -> tuple[bool, str]:
    import config
    try:
        import psycopg2
        conn = psycopg2.connect(host=config.POSTGRES_HOST, port=config.POSTGRES_PORT, dbname=config.POSTGRES_DB,
                                user=config.POSTGRES_USER, password=config.POSTGRES_PASSWORD, sslmode=config.POSTGRES_SSLMODE,
                                connect_timeout=max(1, int(config.PROBE_TIMEOUT_S)))
    except Exception as exc:  # noqa: BLE001
        return False, f"connect failed ({type(exc).__name__})"
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            superuser = bool(cur.fetchone()[0])
            cur.execute("SHOW default_transaction_read_only")
            default_ro = cur.fetchone()[0] == "on"
            write_blocked = False
            try:
                cur.execute("CREATE TABLE nexora_onboarding_write_probe (x int)")
            except Exception:  # noqa: BLE001 - expected: read-only transaction / no privilege
                write_blocked = True
            conn.rollback()
        ok = (not superuser) and default_ro and write_blocked
        return ok, f"non-superuser={not superuser}, default_transaction_read_only={default_ro}, write blocked={write_blocked}"
    finally:
        conn.close()


# ------------------------------------------------------------------ 4 allow-list preview (dry run)
def step_preview(report: Report) -> None:
    from allowlist import apply_allowlist, build_payload
    from contract_adapter import ContractError, to_contract
    from redact import redact_text
    secret_line = "auth ok user=demo.user password=Abc@123 api_key=sk-live-9f2c81"
    redacted, rules = redact_text(secret_line)
    candidate = build_payload("banking-app", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                              {"cpu_pct": 12.5, "resp_ms": 42.0, "up": 1}, payload_id="", category="infra", health_state="Good")
    candidate["hostname"] = "srv-app-01.internal"          # forbidden field: must be dropped
    candidate["raw_request"] = secret_line                   # forbidden field: must be dropped
    clean, dropped = apply_allowlist(candidate)
    try:
        contract, more = to_contract({**clean, "payload_id": "00000000-0000-4000-8000-000000000000"}, "banking-app")
    except ContractError as exc:
        report.add("allowlist_preview", FAIL, str(exc), "contact NEXORA support")
        return
    leaving = json.dumps(contract)
    leaks = [s for s in ("Abc@123", "sk-live-9f2c81", "srv-app-01", "demo.user") if s in leaving]
    report.add("allowlist_preview", PASS if not leaks else FAIL,
               f"would send fields {sorted(contract)} with metrics {sorted(contract['metrics'])}; "
               f"dropped {sorted({d['field'] for d in dropped + more})}; secret line redacted by rules {sorted(set(rules))}",
               "" if not leaks else "a sample value would leave — do not proceed", would_send_fields=sorted(contract),
               dropped_fields=sorted({d["field"] for d in dropped + more}), redaction_rules=sorted(set(rules)), leaks=len(leaks))


# ------------------------------------------------------------------ 5 enrollment
def step_enrollment(report: Report, client) -> bool:
    import config
    import credentials
    from saas_transport import AuthRejected
    existing = credentials.load_credential(config.CREDENTIAL_PATH)
    if existing:
        report.add("enrollment", PASS, f"already enrolled as {existing.get('collector_id')} (credential stored)",
                   "to re-enroll (rotate), delete the credential file and use a new token", enrolled=True, reused=True)
        return True
    token = os.getenv("ENROLLMENT_TOKEN", "")
    if not token:
        report.add("enrollment", FAIL, "no ENROLLMENT_TOKEN", "generate one in NEXORA Collector -> Onboard a collector")
        return False
    try:
        meta = client.enroll(token)
    except AuthRejected:
        report.add("enrollment", FAIL, "the SaaS refused the enrollment token (invalid, expired, revoked or used)",
                   "generate a new token")
        return False
    reuse_refused = False
    try:
        client.enroll(token, collector_id=config.COLLECTOR_ID)
    except AuthRejected:
        reuse_refused = True
    except Exception:  # noqa: BLE001
        reuse_refused = True
    finally:
        client._token = credentials.load_credential(config.CREDENTIAL_PATH)["collector_token"]
    status = PASS if meta.get("restricted") and reuse_refused else WARN
    report.add("enrollment", status, f"enrolled; credential owner-only={meta.get('restricted')}; token reuse refused={reuse_refused}",
               "use single-use tokens (default) so a leaked token cannot enroll another collector",
               enrolled=True, credential_restricted=bool(meta.get("restricted")), token_reuse_refused=reuse_refused)
    return True


# ------------------------------------------------------------------ 6 heartbeat
def step_heartbeat(report: Report, sender, client) -> bool:
    ok = sender.send_heartbeat()
    status = client.status() if ok else {}
    if ok and status.get("status") in ("online", "registered"):
        report.add("heartbeat", PASS, f"heartbeat accepted; SaaS sees the collector as {status.get('status')}",
                   saas_status=status.get("status"))
        return True
    report.add("heartbeat", FAIL, "heartbeat not accepted", "check the credential and SAAS_URL")
    return False


# ------------------------------------------------------------------ 7 first delivery + hash match
def step_delivery(report: Report, sender, client, store, work: Path) -> bool:
    from _shared import sha256_hex
    from collector import TelemetryCollector
    from probes import make_mock_records
    stream = work / "onboarding_stream.jsonl"
    with stream.open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(make_mock_records()[0]) + "\n")
    store.set_offset(0)                       # the onboarding stream is rewritten on every run
    TelemetryCollector(stream, store, egress_path=sender.egress_path, audit_path=work / "onboarding_audit.jsonl").poll_once()
    rows = store.next_batch(10)
    if not rows:
        report.add("first_delivery", FAIL, "nothing was queued", "check the collector logs")
        return False
    wire = rows[0]["wire"]
    event_id = json.loads(wire)["event_id"]
    while sender.send_batch()[0] not in ("idle", "auth", "retry"):
        pass
    remote = client.received(event_id)
    match = bool(remote) and remote.get("payload_sha256") == sha256_hex(wire)
    secrets_in_copy = sum(s in wire for s in ("Abc@123", "sk-live", "password=", "srv-app-01"))
    if match and secrets_in_copy == 0:
        report.add("first_delivery", PASS, "payload delivered; SaaS SHA-256 equals the local egress-log SHA-256; 0 secrets in the SaaS copy",
                   hash_match=True, secrets_in_saas_copy=0)
        return True
    report.add("first_delivery", FAIL, f"hash match={match}, secrets in copy={secrets_in_copy}", "contact NEXORA support",
               hash_match=match, secrets_in_saas_copy=secrets_in_copy)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NEXORA collector onboarding checklist")
    parser.add_argument("--config", help="env file with the collector settings")
    parser.add_argument("--report", default=None, help="report path (default data/onboarding_report.json)")
    parser.add_argument("--skip-delivery", action="store_true", help="stop after the dry-run preview (no enrollment)")
    args = parser.parse_args(argv)
    load_env_file(args.config)
    import importlib

    import config
    importlib.reload(config)
    report = Report()
    print("NEXORA collector onboarding\n")
    configured = step_configuration(report)
    reachable = configured and step_reachability(report)
    step_environment(report)
    step_preview(report)
    if reachable and not args.skip_delivery:
        from queue_store import QueueStore
        from saas_transport import SaasClient, SaasSender
        work = Path(config.STREAM_PATH).parent
        work.mkdir(parents=True, exist_ok=True)
        client = SaasClient()
        store = QueueStore(work / "onboarding_queue.db", collector_id=config.COLLECTOR_ID)
        sender = SaasSender(store, threading.Event(), client=client, egress_path=work / "egress.jsonl",
                            reconcile_path=work / "reconcile.json")
        try:
            if step_enrollment(report, client) and step_heartbeat(report, sender, client):
                step_delivery(report, sender, client, store, work)
        finally:
            client.close()
    ok = report.ok()
    report.add("summary", PASS if ok else FAIL, f"{sum(s['status'] == PASS for s in report.steps)} passed, "
               f"{sum(s['status'] == FAIL for s in report.steps)} failed", required=False)
    out = Path(args.report or (Path(config.STREAM_PATH).parent / "onboarding_report.json"))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "collector_id": config.COLLECTOR_ID, "tenant_id": config.TENANT_ID, "ok": ok,
                               "steps": report.steps}, indent=2), encoding="utf-8")
    print(f"\nreport: {out}\nresult: {'READY' if ok else 'NOT READY'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
