"""Schema 1.1: real collector-generated payloads (Shreya's collector + contract adapter) through SaaS ingest,
correlation rules R-DB-01 / R-DB-02 / R-SVC-01 / R-SEC-01, and backward compatibility with schema 1.0."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import select

from saas_backend.models.models import Anomaly, Incident, Recommendation
from shared.contract import EgressPayload

from conftest import login, payload, register, send

ROOT = Path(__file__).resolve().parents[1]

_GEN = r'''
import json, random, sys, tempfile
from pathlib import Path
from probes import inject_scenario
from generator import inject
from collector import TelemetryCollector
from queue_store import QueueStore
root = Path(tempfile.mkdtemp())
stream = root / "stream.jsonl"
for step in sys.argv[1].split(","):
    if step in ("fails", "secret"):
        inject(step, random.Random(3), str(stream))
    else:
        inject_scenario(step, stream)
store = QueueStore(root / "q.db", collector_id="v11")
TelemetryCollector(stream, store, egress_path=root / "e.jsonl", audit_path=root / "a.jsonl").poll_once()
print(json.dumps([json.loads(r["wire"]) for r in store.next_batch(1000)]))
'''


def collector_wires(steps: str, tenant="tenant-alpha", collector="col-alpha-01") -> list[dict]:
    env = {**os.environ, "TENANT_ID": tenant, "COLLECTOR_ID": collector, "SOURCE_SALT": "synthetic-salt-SYNTH",
           "ALLOW_DEV_DEFAULTS": "1"}
    out = subprocess.run([sys.executable, "-c", _GEN, steps], cwd=ROOT / "collector", env=env, capture_output=True,
                         text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def _incidents(client):
    with client.app.state.SessionLocal() as db:
        return {i.rule_id: i for i in db.scalars(select(Incident).where(Incident.tenant_id == "tenant-alpha")).all()}


def test_every_collector_payload_is_accepted_and_hash_matches(client):
    token = register(client)
    wires = collector_wires("db_down,app_down,conn_flood,error_spike,fails,secret")
    assert wires and all(EgressPayload.model_validate(w) for w in wires)
    r = send(client, token, wires)
    assert r.status_code == 200, r.text
    results = r.json()["results"]
    assert {x["status"] for x in results} == {"accepted"}
    from shared.contract import canonical_json, sha256_hex
    by_id = {w["event_id"]: sha256_hex(canonical_json(w)) for w in wires}
    assert all(x["sha256"] == by_id[x["event_id"]] for x in results)       # collector hash == SaaS hash
    again = send(client, token, wires).json()["results"]
    assert {x["status"] for x in again} == {"duplicate"}                     # replay -> duplicates only


def test_db_outage_with_service_failure_opens_r_db_01_with_hypothesis_and_recommendations(client):
    token = register(client)
    assert send(client, token, collector_wires("db_down,app_down")).status_code == 200
    incs = _incidents(client)
    assert "R-DB-01" in incs, list(incs)
    inc = incs["R-DB-01"]
    assert inc.title == "Database outage impacting banking services"
    assert "hypothesis" in inc.probable_cause.lower()
    assert "DB_UNAVAILABLE" in inc.explanation and "SERVICE_DOWN" in inc.explanation
    with client.app.state.SessionLocal() as db:
        recs = {r.action_code for r in db.scalars(select(Recommendation).where(Recommendation.incident_id == inc.id)).all()}
        assert {"CHECK_DB_AVAILABILITY", "CHECK_SERVICE_HEALTH", "RESTART_DEPENDENT_SERVICES"} <= recs
        signals = {a.metric for a in db.scalars(select(Anomaly).where(Anomaly.incident_id == inc.id)).all()}
        assert signals == {"db_unavailable", "service_down"}
    # the incident API exposes it like any other incident (tenant scoped)
    body = client.get(f"/api/v1/aiops/incidents/{inc.id}", headers=login(client)).json()
    assert body["rule_id"] == "R-DB-01" and body["recommendations"]


def test_connection_saturation_and_service_down_rules(client):
    token = register(client)
    send(client, token, collector_wires("conn_flood"))
    assert "R-DB-02" in _incidents(client)
    token_b = register(client, "tenant-beta", "col-beta-01")
    send(client, token_b, collector_wires("app_down", "tenant-beta", "col-beta-01"))
    with client.app.state.SessionLocal() as db:
        beta = {i.rule_id for i in db.scalars(select(Incident).where(Incident.tenant_id == "tenant-beta")).all()}
    assert "R-SVC-01" in beta and "R-SVC-01" not in _incidents(client)          # tenant isolation


def test_failed_login_burst_still_produces_r_sec_01_with_counts_only(client):
    token = register(client)
    wires = collector_wires("fails")
    burst = [w for w in wires if w.get("context_code") == "AUTH_FAILURE_BURST"]
    assert burst and burst[0]["category"] == "security_summary" and burst[0]["metrics"]["auth_failures"] >= 5
    send(client, token, wires)
    inc = _incidents(client)["R-SEC-01"]
    assert "admin" not in inc.explanation and "10.0.0.7" not in inc.explanation      # counts only
    with client.app.state.SessionLocal() as db:
        for row in db.execute(select(Incident.explanation, Incident.signals_json)).all():
            assert "10.0.0.7" not in str(row)


def test_schema_1_0_payloads_unchanged(client):
    token = register(client)
    old = payload()
    assert old["schema_version"] == "1.0"
    assert send(client, token, [old]).json()["results"][0]["status"] == "accepted"
    bad = payload()
    bad["schema_version"] = "2.0"
    assert send(client, token, [bad]).json()["results"][0]["status"] == "rejected"
    v11_extra = collector_wires("db_down")[0]
    v11_extra["free_text"] = "nope"
    assert send(client, token, [v11_extra]).json()["results"][0]["status"] == "rejected"   # extra=forbid holds


def test_rule_change_keeps_the_full_recommendation_set(client):
    """Regression: when an incident's matched rule changed, recommendations shared with the previous rule were
    deleted but not re-created (unflushed delete counted as 'existing'). Existing metric rules are affected too."""
    from datetime import timedelta
    from saas_backend.correlation.engine import correlate
    from saas_backend.database.db import utcnow
    now = utcnow()

    def anomaly(metric):
        return Anomaly(tenant_id="tenant-alpha", source_id="src-aaaaaaaaaaaa", metric=metric, observed=95.0, peak=95.0,
                       baseline_median=40.0, baseline_mad=2.0, baseline_points=30, expected_low=30.0, expected_high=50.0,
                       robust_z=9.0, deviation_pct=100.0, severity="warning", method="test", reason="synthetic",
                       breach_time=now, event_time=now, detected_at=now, last_seen_at=now)
    with client.app.state.SessionLocal() as db:
        a = anomaly("cpu_pct")
        db.add(a)
        db.flush()
        inc = correlate(db, a, "col-alpha-01", now)
        assert inc.rule_id == "R-CPU-01"
        b = anomaly("mem_pct")
        db.add(b)
        db.flush()
        inc = correlate(db, b, "col-alpha-01", now + timedelta(seconds=5))
        db.commit()
        assert inc.rule_id == "R-RES-04"
        codes = {r.action_code for r in db.scalars(select(Recommendation).where(Recommendation.incident_id == inc.id)).all()}
        assert codes == {"INVESTIGATE_PROCESSES", "SCALE_OUT"}
