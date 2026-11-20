"""SaaS transport (mocked client): TLS rules, credential storage, exact wire bytes, per-event outcomes, reconcile."""

from __future__ import annotations

import json
import logging
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest
import requests

import credentials
import saas_transport
from collector import TelemetryCollector
from probes import inject_scenario
from queue_store import QueueStore
from saas_transport import AuthRejected, SaasClient, SaasSender, TransportConfigError, tls_context

from shared.contract import HeartbeatPayload

COLLECTOR_DIR = Path(__file__).resolve().parents[1]


class FakeClient:
    """Stands in for SaasClient: records exactly what would be sent, returns scripted per-event results."""

    def __init__(self, script):
        self.script, self.sent, self.reconciled, self.heartbeats = list(script), [], [], []

    def ingest(self, wires):
        self.sent.append(list(wires))
        step = self.script.pop(0) if self.script else "accepted"
        if step == "network":
            raise requests.ConnectionError("down")
        if step == "auth":
            raise AuthRejected("401")
        return [{"event_id": json.loads(w)["event_id"], "status": step, "reason": "schema: x" if step == "rejected" else None}
                for w in wires]

    def reconcile(self, ids):
        self.reconciled.append(list(ids))
        return {"checked": len(ids), "present": len(ids), "missing": 0}

    def heartbeat(self, payload):
        self.heartbeats.append(payload)
        return {"ok": True}

    def close(self):
        pass


def _queued(root: Path, scenario: str = "db_down") -> QueueStore:
    stream = root / "stream.jsonl"
    inject_scenario(scenario, stream)
    store = QueueStore(root / "queue.db", collector_id="transport-test")
    TelemetryCollector(stream, store, egress_path=root / "egress.jsonl", audit_path=root / "audit.jsonl").poll_once()
    return store


def _sender(root: Path, store: QueueStore, client: FakeClient) -> SaasSender:
    return SaasSender(store, threading.Event(), client=client, egress_path=root / "egress.jsonl",
                      offline_flag=root / "OFFLINE", batch_size=2, reconcile_path=root / "reconcile.json",
                      backoff_base_s=0.01, backoff_max_s=0.02)


def test_plaintext_and_missing_ca_are_refused(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("ALLOW_DEV_DEFAULTS", raising=False)
    with pytest.raises(TransportConfigError):
        SaasClient("http://127.0.0.1:8443", ca_cert=None, credential_path=tmp_path / "c.json")
    with pytest.raises(TransportConfigError):
        SaasClient("https://127.0.0.1:8443", ca_cert=str(tmp_path / "missing.pem"), credential_path=tmp_path / "c.json")
    monkeypatch.setenv("ALLOW_DEV_DEFAULTS", "1")
    SaasClient("http://127.0.0.1:8000", ca_cert=None, credential_path=tmp_path / "c.json").close()   # dev only


def test_tls_context_requires_tls12_and_verification(tmp_path) -> None:
    ca = tmp_path / "ca.pem"
    sys.path.insert(0, str(COLLECTOR_DIR.parent))
    from scripts.gen_certs import generate  # noqa: PLC0415
    certs = generate(tmp_path / "certs", force=True)
    context = tls_context(certs["ca_cert"])
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert not ca.exists()


def test_credential_is_owner_only_and_never_described_or_logged(tmp_path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    meta = credentials.save_credential(tmp_path / "credential.json", tenant_id="tenant-dev", collector_id="col-dev-01",
                                       token="ctk_SYNTHETIC_secret_value_000", saas_url="https://127.0.0.1:8443")
    assert "collector_token" not in meta and meta["restricted"] is True
    if os.name == "posix":
        assert (tmp_path / "credential.json").stat().st_mode & 0o077 == 0
    else:
        acl = subprocess.run(["icacls", str(tmp_path / "credential.json")], capture_output=True, text=True).stdout
        assert "(I)" not in acl                          # no inherited permissions remain
    assert "ctk_SYNTHETIC" not in json.dumps(credentials.describe(tmp_path / "credential.json"))
    assert "ctk_SYNTHETIC" not in caplog.text
    # re-enrollment rotates (overwrites) the credential
    credentials.save_credential(tmp_path / "credential.json", tenant_id="tenant-dev", collector_id="col-dev-01",
                                token="ctk_SYNTHETIC_rotated_111", saas_url="https://127.0.0.1:8443")
    assert credentials.load_credential(tmp_path / "credential.json")["collector_token"] == "ctk_SYNTHETIC_rotated_111"


def test_batches_send_the_exact_stored_bytes_and_outcomes_are_recorded() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        store = _queued(root)
        stored = sorted(r["wire"] for r in store.next_batch(100))      # canonical bytes captured at enqueue time
        client = FakeClient(["accepted", "duplicate"])
        sender = _sender(root, store, client)
        assert sender.send_batch()[0] == "sent" and sender.send_batch()[0] == "sent"
        sent = [w for batch in client.sent for w in batch]
        assert len(sent) == 3 and sorted(sent) == stored               # byte-for-byte what was validated & logged
        assert store.stats()["acked"] == 3 and store.stats()["pending"] == 0
        statuses = [json.loads(line)["status"] for line in (root / "egress.jsonl").read_text().splitlines()]
        assert statuses.count("acked") == 2 and statuses.count("duplicate") == 1


def test_rejections_auth_failures_and_outage_reconcile() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        store = _queued(root)
        client = FakeClient(["rejected", "network", "accepted", "auth"])
        sender = _sender(root, store, client)
        assert sender.send_batch()[0] == "sent"                       # batch of 2 rejected by the SaaS
        assert store.stats()["rejected"] == 2
        outcome, delay = sender.send_batch()                           # network failure -> retry, outage flagged
        assert outcome == "retry" and 0 < delay <= 0.03 and sender.outage
        assert sender.send_batch()[0] == "sent"                        # recovery -> reconcile runs
        assert client.reconciled and json.loads((root / "reconcile.json").read_text())["missing"] == 0
        inject_scenario("db_up", root / "stream.jsonl")
        TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "egress.jsonl",
                           audit_path=root / "audit.jsonl").poll_once()
        assert sender.send_batch()[0] == "auth" and sender.auth_failed      # paused, data stays queued
        assert store.stats()["pending"] >= 1


def test_heartbeat_payload_is_contract_valid() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        store = _queued(root)
        client = FakeClient([])
        sender = _sender(root, store, client)
        sender.send_batch()
        payload = sender.heartbeat_payload()
        HeartbeatPayload.model_validate(payload)
        assert payload["queue_delivered"] == 2 and payload["config_hash"] == saas_transport.config_hash()
        assert sender.send_heartbeat() and client.heartbeats


@pytest.mark.parametrize("env,needle", [({"SAAS_URL": "http://127.0.0.1:8443"}, "https"),
                                        ({"CA_CERT": "missing-ca.pem"}, "CA_CERT"),
                                        ({"VERIFY_TLS": "false"}, "VERIFY_TLS")])
def test_saas_transport_startup_guards(env, needle, tmp_path) -> None:
    ca = tmp_path / "ca.pem"
    ca.write_text("synthetic", encoding="utf-8")
    base = {k: v for k, v in os.environ.items() if k not in ("ALLOW_DEV_DEFAULTS",)}
    base.update({"COLLECTOR_TRANSPORT": "saas", "SAAS_URL": "https://127.0.0.1:8443", "CA_CERT": str(ca),
                 "SOURCE_SALT": "synthetic-salt-0001", **env})
    result = subprocess.run([sys.executable, "-c", "import config; config.require_safe_config()"], cwd=COLLECTOR_DIR,
                            env=base, capture_output=True, text=True)
    assert result.returncode != 0 and needle in result.stderr
