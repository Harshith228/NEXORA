"""Contract 1.2: real-host metrics, REAL/SYNTHETIC/HYBRID labels, heartbeat telemetry mode. Synthetic data only."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from conftest import login, payload, register, send
from shared.contract import EgressPayload, HeartbeatPayload, iso

NEW = {"disk_read_mb_s": 1.5, "disk_write_mb_s": 3.25, "disk_iops": 120.0, "net_pkts_in_s": 300.0,
       "net_pkts_out_s": 150.0, "net_errors": 0, "net_drops": 2, "host_uptime_h": 26.5}


def _p12(origin=None, t=None, source="src-aaaaaaaaaaaa", **m):
    p = payload(t=t, source=source, **{**NEW, **m})
    p["schema_version"] = "1.2"
    if origin:
        p["data_origin"] = origin
    return p


def test_contract_accepts_12_and_rejects_bad_labels_and_counters():
    EgressPayload.model_validate(_p12("real"))
    for bad in ({"data_origin": "production"}, {"metrics": {"net_errors": -1}}, {"metrics": {"disk_iops": "fast"}}):
        p = _p12("real")
        p.update({k: ({**p["metrics"], **v} if k == "metrics" else v) for k, v in bad.items()})
        with pytest.raises(ValidationError):
            EgressPayload.model_validate(p)
    old = payload()                                                       # 1.0 payloads stay valid, unlabelled
    assert EgressPayload.model_validate(old).data_origin is None


def test_ingest_stores_new_metrics_and_labels_source(client):
    tok = register(client)
    r = send(client, tok, [_p12("real")])
    assert r.json()["accepted"] == 1, r.text
    h = login(client)
    s = client.get("/api/v1/sources/src-aaaaaaaaaaaa", headers=h).json()
    assert s["data_origin"] == "real" and s["metrics"]["net_drops"] == 2 and s["metrics"]["disk_iops"] == 120.0
    hist = client.get("/api/v1/metrics/history?metric=disk_write_mb_s&minutes=10", headers=h).json()
    assert hist["unit"] == "MB/s" and [x["source_id"] for x in hist["sources"]] == ["src-aaaaaaaaaaaa"]


def test_mixed_labels_become_hybrid_and_unlabelled_stays_unlabelled(client):
    tok = register(client)
    t = datetime.now(timezone.utc)
    send(client, tok, [_p12("real", t=t), _p12("synthetic", t=t + timedelta(seconds=3))])
    send(client, tok, [payload(source="src-bbbbbbbbbbbb", t=t)])          # legacy 1.0, no label
    h = login(client)
    by = {s["source_id"]: s for s in client.get("/api/v1/sources", headers=h).json()}
    assert by["src-aaaaaaaaaaaa"]["data_origin"] == "hybrid"
    assert by["src-bbbbbbbbbbbb"]["data_origin"] is None                   # shown as UNLABELLED, never guessed


def test_heartbeat_12_reports_mode_and_last_collection(client):
    tok = register(client)
    now = datetime.now(timezone.utc)
    hb = {"schema_version": "1.2", "tenant_id": "tenant-alpha", "collector_id": "col-alpha-01", "sent_at": iso(now),
          "version": "1.0.0", "uptime_s": 10, "agent_cpu_pct": 1.0, "agent_mem_mb": 40.0, "queue_pending": 0,
          "queue_retrying": 0, "queue_delivered": 5, "queue_failed": 0, "policy_blocked": 0,
          "config_hash": "abcdef012345", "telemetry_mode": "real", "last_collection_at": iso(now - timedelta(seconds=4))}
    HeartbeatPayload.model_validate(hb)
    r = client.post("/api/v1/collectors/heartbeat", content=json.dumps(hb), headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.text
    c = client.get("/api/v1/collectors", headers=login(client)).json()[0]
    assert c["telemetry_mode"] == "real" and c["last_collection_at"]
    with pytest.raises(ValidationError):
        HeartbeatPayload.model_validate({**hb, "telemetry_mode": "mixed"})
