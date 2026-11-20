"""Shreya's collector (collector/) against the REAL SaaS over TLS: enrollment, batched ingest of the exact canonical
bytes, heartbeat, SaaS-side hash match for every delivered payload, reconcile, and no raw data in SaaS storage."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

from conftest import ENROLL

ROOT = Path(__file__).resolve().parents[1]
PLANTED = ("Abc@123", "sk-live-9f2c81", "eyJhbGciOi", "demo.user", "10.0.0.7", "banking-app", "payment-service",
           "postgres", "srv-app-01")

_RUN = r'''
import json, random, sys, tempfile, threading
from pathlib import Path
from probes import inject_scenario
from generator import inject
from collector import TelemetryCollector
from queue_store import QueueStore
from saas_transport import SaasClient, SaasSender
from _shared import sha256_hex
url, ca, token, root = sys.argv[1], sys.argv[2], sys.argv[3], Path(sys.argv[4])
stream = root / "stream.jsonl"
for s in ("db_down", "app_down", "conn_flood"):
    inject_scenario(s, stream)
inject("secret", random.Random(5), str(stream))
inject("fails", random.Random(5), str(stream))
store = QueueStore(root / "queue.db", collector_id="tls-it")
TelemetryCollector(stream, store, egress_path=root / "egress.jsonl", audit_path=root / "audit.jsonl").poll_once()
wires = {json.loads(r["wire"])["event_id"]: r["wire"] for r in store.next_batch(1000)}
client = SaasClient(url, ca_cert=ca, credential_path=root / "credential.json")
meta = client.enroll(token)
sender = SaasSender(store, threading.Event(), client=client, egress_path=root / "egress.jsonl",
                    offline_flag=root / "OFFLINE", batch_size=7, reconcile_path=root / "reconcile.json")
while sender.send_batch()[0] != "idle":
    pass
hb = sender.send_heartbeat()
status = client.status()
matches = []
for eid, wire in wires.items():
    rec = client.received(eid)
    matches.append(bool(rec) and rec["payload_sha256"] == sha256_hex(wire))
rec = sender.reconcile()
from egress_panel import create_app
panel = create_app(root).test_client()
panel_verify = panel.get("/api/saas/verify-latest?n=20").get_json()
panel_summary = panel.get("/api/saas/summary").get_json()
print(json.dumps({"panel_verify": panel_verify, "panel_summary": panel_summary, "meta": meta, "queued": len(wires), "counts": sender.counts, "stats": store.stats(), "heartbeat": hb,
                  "status": status, "matches": matches, "reconcile": rec,
                  "egress_text": (root / "egress.jsonl").read_text(encoding="utf-8"),
                  "audit_text": (root / "audit.jsonl").read_text(encoding="utf-8")}))
'''


def test_collector_delivers_over_tls_with_hash_match_and_no_raw_data_in_saas(tls_saas, certs, tmp_path):
    url = f"https://127.0.0.1:{tls_saas['port']}"
    env = {**os.environ, "TENANT_ID": "tenant-alpha", "COLLECTOR_ID": "col-alpha-01",
           "SOURCE_SALT": "synthetic-salt-SYNTH", "ALLOW_DEV_DEFAULTS": "1", "SAAS_URL": url, "CA_CERT": certs["ca_cert"]}
    out = subprocess.run([sys.executable, "-c", _RUN, url, certs["ca_cert"], ENROLL["tenant-alpha"], str(tmp_path)],
                         cwd=ROOT / "collector", env=env, capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr[-2000:]
    r = json.loads(out.stdout.strip().splitlines()[-1])
    assert r["meta"]["collector_id"] == "col-alpha-01" and "collector_token" not in json.dumps(r["meta"])
    assert r["queued"] > 0 and r["stats"]["acked"] == r["queued"] and r["counts"]["rejected"] == 0
    assert r["heartbeat"] is True and r["status"]["status"] in ("online", "registered")
    assert r["matches"] and all(r["matches"])                       # 100 % SaaS-side SHA-256 match
    assert r["reconcile"]["missing"] == 0
    # the collector-side proof panel verifies against the SaaS: every checked payload matches
    pv = r["panel_verify"]
    assert pv["available"] and pv["checked"] > 0 and pv["matched"] == pv["checked"]
    assert r["panel_summary"]["enrolled"] and r["panel_summary"]["delivered"] == r["queued"]
    assert r["panel_summary"]["reconcile"]["missing"] == 0
    # the raw secret line exists ONLY locally (redaction audit), never in the egress log or SaaS storage
    assert "Abc@123" in r["audit_text"] and "Abc@123" not in r["egress_text"]
    db_text = _dump(Path(tls_saas["settings"].db_path))
    for needle in PLANTED:
        assert needle not in db_text, needle


def test_tls_rejects_untrusted_ca_and_plaintext(tls_saas, tmp_path):
    from scripts.gen_certs import generate
    other = generate(tmp_path / "other-ca", force=True)
    code = ("import sys; from saas_transport import SaasClient\n"
            "c = SaasClient(sys.argv[1], ca_cert=sys.argv[2], credential_path=sys.argv[3])\n"
            "try:\n    c.enroll('enr_unused_SYNTH_0000')\nexcept Exception as e:\n    print(type(e).__name__)\n")
    env = {**os.environ, "ALLOW_DEV_DEFAULTS": ""}
    out = subprocess.run([sys.executable, "-c", code, f"https://127.0.0.1:{tls_saas['port']}", other["ca_cert"],
                          str(tmp_path / "c.json")], cwd=ROOT / "collector", env=env, capture_output=True, text=True)
    assert "SSLError" in out.stdout or "SSLError" in out.stderr                # wrong CA -> handshake refused
    plain = subprocess.run([sys.executable, "-c", code, f"http://127.0.0.1:{tls_saas['port']}", "x", str(tmp_path / "c.json")],
                           cwd=ROOT / "collector", env=env, capture_output=True, text=True)
    assert "TransportConfigError" in plain.stderr                              # http:// refused before connecting


def _dump(db_path: Path) -> str:
    con = sqlite3.connect(db_path)
    try:
        parts = []
        for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            for row in con.execute(f'SELECT * FROM "{table}"'):
                parts.append(" ".join(str(v) for v in row))
        return "\n".join(parts)
    finally:
        con.close()
