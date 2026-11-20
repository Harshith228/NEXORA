"""Collector onboarding CLI (collector/onboarding) against the REAL SaaS over TLS, plus the opt-in log tailer."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import httpx

from conftest import PASSWORD

ROOT = Path(__file__).resolve().parents[1]


def _single_use_token(url: str, ca: str) -> str:
    with httpx.Client(base_url=url, verify=ca) as c:
        tok = c.post("/api/v1/auth/login", json={"username": "alpha.admin", "password": PASSWORD}).json()["token"]
        r = c.post("/api/v1/admin/enrollment-tokens", headers={"Authorization": f"Bearer {tok}"},
                   json={"environment": "production", "ttl_hours": 1})
        assert r.status_code == 201, r.text
        return r.json()["token"]


def _run(env: dict, *args: str) -> tuple[int, str, dict | None]:
    out = subprocess.run([sys.executable, "-m", "onboarding.onboard", *args], cwd=ROOT / "collector",
                         env={**os.environ, **env}, capture_output=True, text=True, timeout=120)
    report_path = Path(env["STREAM_PATH"]).parent / "onboarding_report.json"
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else None
    return out.returncode, out.stdout + out.stderr, report


def test_onboarding_cli_end_to_end(tls_saas, certs, tmp_path):
    url = f"https://127.0.0.1:{tls_saas['port']}"
    token = _single_use_token(url, certs["ca_cert"])
    env = {"TENANT_ID": "tenant-alpha", "COLLECTOR_ID": "col-alpha-onboard", "SAAS_URL": url, "CA_CERT": certs["ca_cert"],
           "SOURCE_SALT": "synthetic-salt-SYNTH-0001", "ENROLLMENT_TOKEN": token, "PROBE_MODE": "mock",
           "STREAM_PATH": str(tmp_path / "data" / "stream.jsonl"), "CREDENTIAL_PATH": str(tmp_path / "data" / "credential.json")}
    code, output, report = _run(env)
    assert code == 0, output
    status = {s["step"]: s["status"] for s in report["steps"]}
    assert status == {"configuration": "PASS", "saas_reachability": "PASS", "environment": "SIMULATED",
                      "allowlist_preview": "PASS", "enrollment": "PASS", "heartbeat": "PASS", "first_delivery": "PASS",
                      "summary": "PASS"}, output
    facts = {s["step"]: s["facts"] for s in report["steps"]}
    assert facts["saas_reachability"]["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert facts["enrollment"]["token_reuse_refused"] is True and facts["enrollment"]["credential_restricted"] is True
    assert facts["first_delivery"] == {"hash_match": True, "secrets_in_saas_copy": 0}
    assert {"hostname", "raw_request"} <= set(facts["allowlist_preview"]["dropped_fields"])
    text = json.dumps(report)
    for forbidden in (token, "127.0.0.1", "localhost", "Abc@123", "sk-live-9f2c81", "srv-app-01", "collector_token"):
        assert forbidden not in text, forbidden                        # no secrets, hosts, IPs or raw data
    # second run: already enrolled, the single-use token is not needed again
    code2, output2, report2 = _run({**env, "ENROLLMENT_TOKEN": ""})
    assert code2 == 0, output2
    assert next(s for s in report2["steps"] if s["step"] == "enrollment")["facts"]["reused"] is True
    # the proof panel renders the report read-only
    panel = subprocess.run([sys.executable, "-c", "import sys,json; from egress_panel import create_app; "
                            "c=create_app(sys.argv[1]).test_client(); print(json.dumps(c.get('/api/onboarding').get_json())); "
                            "print(c.get('/onboarding').status_code)", str(tmp_path / "data")],
                           cwd=ROOT / "collector", capture_output=True, text=True, env={**os.environ, **env})
    lines = panel.stdout.strip().splitlines()
    assert json.loads(lines[0])["ok"] is True and lines[1] == "200"


def test_onboarding_cli_refuses_unsafe_configuration(tmp_path, certs):
    env = {"TENANT_ID": "tenant-alpha", "COLLECTOR_ID": "col-alpha-x", "SAAS_URL": "http://127.0.0.1:9",
           "CA_CERT": certs["ca_cert"], "SOURCE_SALT": "change-me", "PROBE_MODE": "mock",
           "STREAM_PATH": str(tmp_path / "data" / "stream.jsonl"), "CREDENTIAL_PATH": str(tmp_path / "data" / "c.json")}
    code, output, report = _run(env)
    assert code == 1
    cfg = next(s for s in report["steps"] if s["step"] == "configuration")
    assert cfg["status"] == "FAIL" and "https" in cfg["detail"] and "SOURCE_SALT" in cfg["detail"]
    assert not (tmp_path / "data" / "c.json").exists()                 # nothing enrolled


def test_log_tailer_feeds_failed_logins_without_leaking_raw_lines(tmp_path):
    code = r'''
import json, sys, tempfile
from pathlib import Path
from log_tail import LogTailer, parse_paths
from collector import TelemetryCollector
from queue_store import QueueStore
root = Path(sys.argv[1]); log = root / "auth.log"
log.write_text("".join(f"FAILED login user=admin{i} ip=10.0.0.{i}\n" for i in range(7)) + "partial line without newline")
tailer = LogTailer(parse_paths(f"banking-app={log}"), root / "stream.jsonl", root / "offsets.json")
first = tailer.poll_once()
second = tailer.poll_once()                      # nothing new: offsets persisted
store = QueueStore(root / "q.db", collector_id="tail")
TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "e.jsonl", audit_path=root / "a.jsonl").poll_once()
wires = [r["wire"] for r in store.next_batch(100)]
print(json.dumps({"first": first, "second": second, "codes": [json.loads(w).get("context_code") for w in wires],
                  "wire_text": "".join(wires)}))
'''
    out = subprocess.run([sys.executable, "-c", code, str(tmp_path)], cwd=ROOT / "collector", capture_output=True, text=True,
                         env={**os.environ, "SOURCE_SALT": "synthetic-salt-SYNTH", "ALLOW_DEV_DEFAULTS": "1"})
    assert out.returncode == 0, out.stderr
    r = json.loads(out.stdout.strip().splitlines()[-1])
    assert r["first"] == 7 and r["second"] == 0                         # the partial last line waits
    assert "AUTH_FAILURE_BURST" in r["codes"]
    for leak in ("admin0", "10.0.0.", "FAILED login"):
        assert leak not in r["wire_text"]
