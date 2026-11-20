"""Contract adapter: every collector event type maps to a VALID shared-contract payload; nothing unmappable leaks."""

from __future__ import annotations

import json
import random
import tempfile
from pathlib import Path

import pytest

import contract_adapter
from _shared import canonical_json, sha256_hex
from collector import TelemetryCollector
from contract_adapter import ContractError, contract_time, source_role_for, to_contract
from egress_log import verify_chain
from generator import inject
from probes import inject_scenario, make_mock_records
from queue_store import QueueStore

from shared.contract import EgressPayload

EVENT_TYPES = ("cpu_anomaly", "mem_anomaly", "latency_anomaly", "packet_loss_anomaly", "auth_failures",
               "secret_redacted", "db_unavailable", "db_recovered", "service_down", "db_conn_saturation",
               "error_rate_spike")


def _clean(event_type: str | None = None, **over) -> dict:
    base = {"payload_id": "0d6f6f0e-1a2b-4c3d-8e4f-5a6b7c8d9e0f", "tenant_id": "tenant-dev",
            "collector_id": "col-dev-01", "collector_version": "0.1.0", "source_id": "src-0123456789ab",
            "event_time_utc": "2026-11-20T21:03:45Z", "source_tz": "Asia/Kolkata", "category": "infra",
            "health_state": "Good"}
    if event_type:
        base.update(category="security" if event_type in ("auth_failures", "secret_redacted") else "infra",
                    event={"type": event_type, "severity": "high", "count": 7}, alert_context="free text",
                    affected_services=["postgres"])
    base.update(over)
    return base


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_every_event_type_round_trips_through_the_contract(event_type: str) -> None:
    contract, dropped = to_contract(_clean(event_type), "postgres")
    EgressPayload.model_validate(contract)                                  # strict, extra=forbid
    assert contract["schema_version"] == "1.1" and contract["context_code"]
    assert contract["context_params"] == {"count": 7} and contract["severity"] == "critical"
    assert contract["event_time"] == contract["window_start"] == "2026-11-20T21:03:45.000Z"
    assert {d["field"] for d in dropped} >= {"alert_context", "affected_services", "source_tz", "collector_version"}
    assert "free text" not in canonical_json(contract)                     # free text never leaves
    if event_type == "auth_failures":
        assert contract["category"] == "security_summary" and contract["metrics"] == {"auth_failures": 7}


def test_metric_mapping_types_and_unknown_fields() -> None:
    clean = _clean(metrics={"cpu_pct": 12.5, "up": 1, "resp_ms": 42, "bandwidth_mbps": 3, "req_count": 20,
                            "db_up": 0, "db_conn_active": 12.0, "db_size_mb": 256, "mystery": 5})
    contract, dropped = to_contract(clean, "banking-app")
    m = contract["metrics"]
    assert m == {"cpu_pct": 12.5, "app_up": True, "app_response_ms": 42.0, "net_mbps": 3.0, "req_count": 20,
                 "db_up": False, "db_conn_active": 12, "db_size_mb": 256.0}
    assert contract["category"] == "metrics" and contract["source_role"] == "app" and contract["health_state"] == "good"
    assert {"field": "metrics.mystery", "reason": "not_in_contract"} in dropped


@pytest.mark.parametrize("host,role", [("banking-app", "app"), ("payment-service", "api"), ("postgres", "db"),
                                       ("router-01", "network"), ("srv-app-01", "app"), ("srv-db-01", "db"),
                                       ("web-01", "web"), ("mystery-box", "host")])
def test_source_roles(host: str, role: str) -> None:
    assert source_role_for(host) == role


def test_times_and_invalid_payloads_are_blocked_not_guessed() -> None:
    assert contract_time("2026-11-20T21:03:45Z") == "2026-11-20T21:03:45.000Z"
    assert contract_time("2026-11-20T21:03:45.5Z") == "2026-11-20T21:03:45.500Z"
    with pytest.raises(ContractError):
        to_contract(_clean(tenant_id="Legacy_Tenant"), "postgres")        # tenant pattern violated
    with pytest.raises(ContractError):
        to_contract(_clean(source_id="src-1234"), "postgres")              # 8-hex legacy source id


def test_pipeline_stores_validated_wire_bytes_and_hash_chain_covers_them() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        stream = root / "stream.jsonl"
        for scenario in ("db_down", "app_down", "conn_flood", "error_spike"):
            inject_scenario(scenario, stream)
        inject("fails", random.Random(7), str(stream))
        inject("secret", random.Random(7), str(stream))
        store = QueueStore(root / "queue.db", collector_id="adapter-test")
        collector = TelemetryCollector(stream, store, egress_path=root / "egress.jsonl", audit_path=root / "audit.jsonl")
        collector.poll_once()
        rows = store.next_batch(500)
        assert rows and all(row["wire"] for row in rows)
        codes = set()
        for row in rows:
            wire = json.loads(row["wire"])
            EgressPayload.model_validate(wire)
            assert row["wire"] == canonical_json(wire)                         # exact canonical bytes
            codes.add(wire.get("context_code"))
            for leak in ("Abc@123", "sk-live-9f2c81", "eyJhbGciOi", "demo.user", "10.0.0.7", "postgres", "banking-app"):
                assert leak not in row["wire"], leak
        assert {"DB_UNAVAILABLE", "SERVICE_DOWN", "DB_CONN_SATURATION", "ERROR_RATE_SPIKE", "AUTH_FAILURE_BURST",
                "SECRET_REDACTED"} <= codes
        entries = [json.loads(line) for line in (root / "egress.jsonl").read_text(encoding="utf-8").splitlines()]
        queued = [e for e in entries if e["status"] == "queued"]
        by_id = {json.loads(r["wire"])["event_id"]: r["wire"] for r in rows}
        assert all(e["wire_sha256"] == sha256_hex(by_id[e["wire"]["event_id"]]) for e in queued)
        assert verify_chain(root / "egress.jsonl")


def test_tampering_with_a_wire_payload_breaks_the_chain() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        stream = root / "stream.jsonl"
        inject_scenario("db_down", stream)
        collector = TelemetryCollector(stream, QueueStore(root / "q.db", collector_id="t"),
                                       egress_path=root / "e.jsonl", audit_path=root / "a.jsonl")
        collector.poll_once()
        path = root / "e.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["wire"]["metrics"]["cpu_pct"] = 99.0
        lines[0] = json.dumps(entry)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert verify_chain(path) is False


def test_mock_probe_records_all_map() -> None:
    for record in make_mock_records():
        from allowlist import apply_allowlist, build_payload
        candidate = build_payload(record["host"], record["ts"], record["metrics"], payload_id="", category="infra",
                                  health_state="Good")
        clean, _ = apply_allowlist(candidate)
        contract, _ = to_contract(clean, record["host"])
        EgressPayload.model_validate(contract)
    assert contract_adapter.SCHEMA_VERSION == "1.1"
