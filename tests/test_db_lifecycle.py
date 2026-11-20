"""Database reliability: migrations, retention, rollups, ingestion limits, duplicates, failure recovery."""
from __future__ import annotations

import dataclasses
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select

from saas_backend.config import RetentionPolicy
from saas_backend.database.db import Base, make_engine, utcnow
from saas_backend.database.migrate import (BASELINE_REVISION, SchemaMismatch, alembic_config, head_revision,
                                           run_migrations)
from saas_backend.main import create_app
from saas_backend.models.models import (Anomaly, AuditLog, Incident, IngestAudit, MetricPoint, MetricRollup,
                                        PerfSample, ReceivedEvent, RetentionRun)
from saas_backend.services.lifecycle import run_retention
from saas_backend.services.rollups import run_rollups

from conftest import login, payload, register, send


# =============================================================== helpers
def _alembic_to(url: str, rev: str) -> None:
    cfg = alembic_config()
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, rev)


def _legacy_db(path, drop_heartbeats=False, empty_version_table=False):
    """A database exactly as create_all() produced it before migrations existed (baseline schema, no version)."""
    _alembic_to(f"sqlite:///{path}", BASELINE_REVISION)
    c = sqlite3.connect(path)
    if empty_version_table:
        c.execute("DELETE FROM alembic_version")
    else:
        c.execute("DROP TABLE alembic_version")
    if drop_heartbeats:
        c.execute("DROP TABLE collector_heartbeats")
    c.execute("INSERT INTO tenants(id,name,region,created_at) VALUES ('tenant-alpha','Customer Alpha','eu-west-1','2026-01-01 00:00:00')")
    for i in range(3):
        c.execute("INSERT INTO received_events(tenant_id,event_id,collector_id,source_id,category,event_time,window_start,"
                  "received_at,health_state,severity,context_code,payload_json,payload_sha256) VALUES "
                  "('tenant-alpha',?,'col-alpha-01','src-aaaaaaaaaaaa','metrics','2026-01-01 00:00:0'||?,"
                  "'2026-01-01 00:00:00','2026-01-01 00:00:05','excellent','info',NULL,?,?)",
                  (f"00000000-0000-4000-8000-00000000000{i}", str(i), json.dumps({"n": i}), f"{i:064d}"))
        c.execute("INSERT INTO metric_points(tenant_id,source_id,metric,value,event_time,z,is_anomalous) VALUES "
                  "('tenant-alpha','src-aaaaaaaaaaaa','cpu_pct',?, '2026-01-01 00:00:0'||?, NULL, 0)", (40.0 + i, str(i)))
    c.execute("INSERT INTO audit_log(at,actor,tenant_id,action,target,detail) VALUES ('2026-01-01 00:00:00','x','tenant-alpha','login',NULL,'{}')")
    c.commit()
    c.close()


def _point(db, tenant, source, metric, value, at, anomalous=False):
    mp = MetricPoint(tenant_id=tenant, source_id=source, metric=metric, value=value, event_time=at,
                     is_anomalous=anomalous)
    db.add(mp)
    db.flush()
    return mp


# =============================================================== 1. migrations
def test_migrations_and_models_are_in_sync(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    _alembic_to(url, "head")
    with create_engine(url).connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == [], f"models drifted from migrations: {diff}"


def test_migration_from_populated_legacy_database_preserves_data(tmp_path):
    path = tmp_path / "legacy.db"
    _legacy_db(path, drop_heartbeats=True)           # oldest release: no collector_heartbeats yet
    before = sqlite3.connect(path).execute(
        "SELECT event_id, payload_json, payload_sha256 FROM received_events ORDER BY event_id").fetchall()
    res = run_migrations(make_engine(path))
    assert res == {"action": "adopt", "from": BASELINE_REVISION, "to": head_revision()}
    c = sqlite3.connect(path)
    assert c.execute("SELECT event_id, payload_json, payload_sha256 FROM received_events ORDER BY event_id").fetchall() == before
    assert c.execute("SELECT COUNT(*) FROM metric_points").fetchone()[0] == 3
    assert c.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0] == 1
    # backfill: rows ingested by the old inline pipeline count as processed
    assert c.execute("SELECT COUNT(*) FROM received_events WHERE processed_at IS NULL").fetchone()[0] == 0
    assert c.execute("SELECT processing_attempts FROM received_events LIMIT 1").fetchone()[0] == 0
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"collector_heartbeats", "metric_rollups", "rollup_state", "retention_runs"} <= tables
    c.close()
    assert run_migrations(make_engine(path))["action"] == "upgrade"     # idempotent re-run


def test_legacy_database_with_empty_version_table_is_adopted(tmp_path):
    path = tmp_path / "half.db"
    _legacy_db(path, empty_version_table=True)       # e.g. left by an interrupted earlier attempt
    assert run_migrations(make_engine(path))["action"] == "adopt"


def test_unknown_schema_is_refused_not_guessed(tmp_path):
    path = tmp_path / "odd.db"
    _legacy_db(path)
    c = sqlite3.connect(path)
    c.execute("ALTER TABLE tenants ADD COLUMN surprise TEXT")
    c.commit()
    c.close()
    with pytest.raises(SchemaMismatch, match="unknown columns"):
        run_migrations(make_engine(path))


def test_app_serves_migrated_legacy_database(tmp_path, settings):
    path = tmp_path / "legacy_app.db"
    _legacy_db(path)
    app = create_app(dataclasses.replace(settings, db_path=path))
    assert app.state.migration["action"] == "adopt"
    with TestClient(app) as c:
        tok = register(c)
        assert send(c, tok, [payload()]).json()["accepted"] == 1
        assert c.get("/api/v1/sources", headers=login(c)).status_code == 200


# =============================================================== 2. retention
def test_retention_policies_and_protections(client):
    SL = client.app.state.SessionLocal
    now = utcnow()
    old = now - timedelta(days=60)
    with SL() as db:
        for _ in range(3):
            _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", 10, old)          # rolled + old -> delete
        _point(db, "tenant-alpha", "src-bbbbbbbbbbbb", "cpu_pct", 10, old)              # protected by incident
        db.add(Incident(id="INC-OPEN01", tenant_id="tenant-alpha", title="t", severity="warning", status="open",
                        source_ids_json='["src-bbbbbbbbbbbb"]', opened_at=old + timedelta(minutes=30),
                        updated_at=now))
        db.commit()
        run_rollups(db, now)                                                             # watermark covers them
        _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", 10, old)              # NOT rolled yet -> keep
        anom = dict(tenant_id="tenant-alpha", source_id="s", metric="cpu_pct", observed=1, peak=1, baseline_median=1,
                    baseline_mad=1, baseline_points=1, expected_low=0, expected_high=1, robust_z=5, deviation_pct=1,
                    severity="warning", method="m", reason="r", breach_time=old, event_time=old, detected_at=old,
                    last_seen_at=old)
        db.add_all([Anomaly(**anom, status="cleared"),                                   # delete
                    Anomaly(**anom, status="cleared", incident_id="INC-OPEN01"),         # open incident -> keep
                    Anomaly(**anom, status="active")])                                   # active -> keep
        db.add_all([PerfSample(at=old, tenant_id="tenant-alpha", kind="dashboard_latency", value=1),
                    AuditLog(at=old, actor="x", tenant_id="tenant-alpha", action="login", detail="{}"),
                    IngestAudit(at=old, endpoint="/api/v1/ingest", outcome="ok")])
        db.commit()
        rep = run_retention(db, now, RetentionPolicy())                                  # defaults
        assert rep["metric_points"]["deleted"] == 3
        remaining = db.scalars(select(MetricPoint.source_id)).all()
        assert sorted(remaining) == ["src-aaaaaaaaaaaa", "src-bbbbbbbbbbbb"]           # unrolled + protected
        assert db.scalar(select(func.count()).select_from(Anomaly)) == 2
        assert db.scalar(select(func.count()).select_from(PerfSample)) == 0
        # compliance evidence untouched by default
        assert db.scalar(select(func.count()).select_from(AuditLog)) >= 1
        assert db.scalar(select(func.count()).select_from(IngestAudit)) >= 1
        assert "disabled" in rep["audit_log"]["policy"] and "disabled" in rep["received_events"]["policy"]
        runs = {r.table_name: r.deleted for r in db.scalars(select(RetentionRun)).all()}
        assert runs == {"metric_points": 3, "anomalies": 1, "perf_samples": 1}


def test_received_events_retention_only_with_explicit_policy_and_never_unprocessed(client):
    tok = register(client)
    send(client, tok, [payload(), payload()])
    SL = client.app.state.SessionLocal
    now = utcnow()
    with SL() as db:
        rows = db.scalars(select(ReceivedEvent)).all()
        for r in rows:
            r.received_at = now - timedelta(days=100)
        rows[0].processed_at = None                                          # analytics pending -> protected
        db.commit()
        assert run_retention(db, now, RetentionPolicy())["received_events"]["deleted"] == 0
        rep = run_retention(db, now, RetentionPolicy(received_events_days=90, audit_log_days=1))
        assert rep["received_events"]["deleted"] == 1
        assert db.scalar(select(ReceivedEvent.event_id)) == rows[0].event_id


def test_collector_outbox_and_egress_audit_retention(tmp_path):
    from local_collector.local_db import LocalDB
    from shared.contract import iso
    db = LocalDB(tmp_path / "local.db")
    old, new = iso(datetime.now(timezone.utc) - timedelta(days=3)), iso(datetime.now(timezone.utc))
    rows = [("e-old-delivered", "delivered", old), ("e-new-delivered", "delivered", new),
            ("e-old-pending", "pending", None), ("e-old-retrying", "retrying", None)]
    for eid, status, delivered in rows:
        db.execute("INSERT INTO outbox(event_id,payload_json,sha256,event_time,created_at,status,attempts,next_attempt_at,"
                   "delivered_at) VALUES (?,?,?,?,0,?,1,0,?)", (eid, "{}", "x", old, status, delivered))
        db.execute("INSERT INTO egress_audit(event_id,kind,destination,created_at,payload_json,sha256,policy_allowed,status) "
                   "VALUES (?, 'event', 'd', ?, '{}', 'x', 1, ?)",
                   (eid, old, "delivered" if status == "delivered" else "retrying"))
    res = db.prune_lifecycle(24, 0, iso)                        # egress audit disabled by default
    assert res == {"outbox_deleted": 1, "egress_audit_deleted": 0}
    assert {r["event_id"] for r in db.query("SELECT event_id FROM outbox")} == {"e-new-delivered", "e-old-pending", "e-old-retrying"}
    res = db.prune_lifecycle(24, 1, iso)                        # explicit egress-audit policy
    left = {r["event_id"] for r in db.query("SELECT event_id FROM egress_audit")}
    assert res["egress_audit_deleted"] == 2 and left == {"e-old-pending", "e-old-retrying"}   # in-flight proof kept


# =============================================================== 3. rollups
def test_rollup_accuracy_idempotence_and_late_data(client):
    SL = client.app.state.SessionLocal
    h0 = datetime(2026, 11, 19, 10, 0, 0)
    with SL() as db:
        vals_h0 = [10.0, 20.0, 30.0]
        vals_h1 = [5.0, 50.0]
        for i, v in enumerate(vals_h0):
            _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", v, h0 + timedelta(minutes=i), anomalous=(v == 30.0))
        for i, v in enumerate(vals_h1):
            _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", v, h0 + timedelta(hours=1, minutes=i))
        db.commit()
        r = run_rollups(db, utcnow())
        assert r["merged_points"] == 5

        def bucket(gran, start):
            return db.scalar(select(MetricRollup).where(MetricRollup.granularity == gran,
                                                        MetricRollup.bucket_start == start))
        b0 = bucket("hour", h0)
        assert (b0.count, b0.sum, b0.min, b0.max, b0.anomalous_count) == (3, 60.0, 10.0, 30.0, 1)
        day = bucket("day", h0.replace(hour=0))
        assert (day.count, day.sum, day.min, day.max) == (5, 115.0, 5.0, 50.0)
        # idempotent: nothing new -> nothing changes
        assert run_rollups(db, utcnow())["merged_points"] == 0
        db.expire_all()
        assert bucket("hour", h0).count == 3 and bucket("day", h0.replace(hour=0)).count == 5
        # late point for the already-rolled hour (e.g. buffered during an outage) -> merged exactly once
        _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", 2.0, h0 + timedelta(minutes=30))
        db.commit()
        run_rollups(db, utcnow())
        run_rollups(db, utcnow())
        db.expire_all()
        b0 = bucket("hour", h0)
        assert (b0.count, b0.sum, b0.min) == (4, 62.0, 2.0)
        assert bucket("day", h0.replace(hour=0)).count == 6
        # deleting raw points afterwards does not change the rollups
        db.query(MetricPoint).delete()
        db.commit()
        run_rollups(db, utcnow())
        db.expire_all()
        assert bucket("hour", h0).count == 4


def test_rollup_endpoint_is_tenant_isolated(client):
    SL = client.app.state.SessionLocal
    now = utcnow().replace(minute=0, second=0, microsecond=0)
    with SL() as db:
        _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", 40, now - timedelta(hours=1))
        _point(db, "tenant-beta", "src-bbbbbbbbbbbb", "cpu_pct", 90, now - timedelta(hours=1))
        db.commit()
        run_rollups(db, utcnow())
    ha, hb = login(client, "alpha.admin"), login(client, "beta.admin")
    ra = client.get("/api/v1/metrics/rollups?metric=cpu_pct&granularity=hour&periods=24", headers=ha).json()
    assert ra["sources"] == ["src-aaaaaaaaaaaa"] and ra["buckets"][0]["avg"] == 40
    assert client.get("/api/v1/metrics/rollups?metric=cpu_pct&source_id=src-bbbbbbbbbbbb", headers=ha).json()["buckets"] == []
    assert client.get("/api/v1/metrics/rollups?metric=cpu_pct", headers={**ha, "X-Tenant-Id": "tenant-beta"}).status_code == 403
    rb = client.get("/api/v1/metrics/rollups?metric=cpu_pct&granularity=day&periods=2", headers=hb).json()
    assert rb["sources"] == ["src-bbbbbbbbbbbb"] and rb["buckets"][0]["max"] == 90
    assert client.get("/api/v1/metrics/rollups?metric=cpu_pct&granularity=week", headers=ha).status_code == 400


# =============================================================== 4. ingestion limits
@pytest.fixture
def small_client(settings):
    app = create_app(dataclasses.replace(settings, max_ingest_bytes=4000, max_event_bytes=1200,
                                         max_heartbeat_bytes=600))
    with TestClient(app) as c:
        yield c


def test_oversized_payloads_are_rejected_and_audited(small_client):
    c = small_client
    tok = register(c)
    auth = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    big = '{"events":[' + ",".join(json.dumps(payload()) for _ in range(10)) + "]}"
    assert len(big) > 4000
    r = c.post("/api/v1/ingest", content=big, headers=auth)
    assert r.status_code == 413
    # chunked upload without Content-Length is cut off while streaming
    def chunks():
        for i in range(0, len(big), 500):
            yield big[i:i + 500].encode()
    assert c.post("/api/v1/ingest", content=chunks(), headers=auth).status_code == 413
    # one oversized event is rejected, the rest of the batch is accepted
    fat = payload()
    fat["padding"] = "x" * 1500                  # size is checked before schema validation
    ok = payload()
    res = c.post("/api/v1/ingest", content='{"events":[' + json.dumps(ok) + "," + json.dumps(fat) + "]}",
                 headers=auth).json()
    assert res["accepted"] == 1 and res["rejected"] == 1 and res["results"][1]["reason"].startswith("size:")
    hb = {"x": "y" * 700}
    assert c.post("/api/v1/collectors/heartbeat", content=json.dumps(hb), headers=auth).status_code == 413
    with c.app.state.SessionLocal() as db:
        too_large = db.scalars(select(IngestAudit).where(IngestAudit.detail.like("payload too large%"))).all()
        assert len(too_large) == 3


# =============================================================== 5. duplicates + failure recovery
def test_duplicates_are_idempotent_across_retries(client):
    tok = register(client)
    batch = [payload(), payload()]
    first = send(client, tok, batch).json()
    again = send(client, tok, batch).json()
    assert first["accepted"] == 2 and again["accepted"] == 0 and again["duplicates"] == 2
    with client.app.state.SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(ReceivedEvent)) == 2
        assert db.scalar(select(func.count()).select_from(MetricPoint)) == 2 * 7     # 7 numeric metrics per payload, analysed exactly once


def test_analytics_failure_keeps_events_durable_and_recovers(client, monkeypatch):
    import saas_backend.services.ingest as ingest
    tok = register(client)
    real = ingest._process

    def boom(*a, **k):
        raise RuntimeError("simulated analytics crash")
    monkeypatch.setattr(ingest, "_process", boom)
    p1, p2 = payload(), payload()
    r = send(client, tok, [p1, p2]).json()
    assert r["accepted"] == 2 and r["processing"] == {"processed": 0, "failed": 2}     # acknowledged = durable
    SL = client.app.state.SessionLocal
    with SL() as db:
        rows = db.scalars(select(ReceivedEvent)).all()
        assert all(x.processed_at is None and x.processing_attempts == 1 for x in rows)
        assert "simulated analytics crash" in rows[0].processing_error
        assert db.scalar(select(func.count()).select_from(MetricPoint)) == 0
    assert send(client, tok, [p1]).json()["duplicates"] == 1         # retry by collector: still a duplicate
    monkeypatch.setattr(ingest, "_process", real)
    res = client.app.state.maintenance_once()
    assert res["reprocess"]["processed"] == 2
    with SL() as db:
        assert db.scalar(select(func.count()).select_from(ReceivedEvent).where(ReceivedEvent.processed_at.is_(None))) == 0
        assert db.scalar(select(func.count()).select_from(MetricPoint)) == 2 * 7
    h = login(client)
    assert client.get("/api/v1/platform/data-lifecycle", headers=h).json()["processing"]["pending"] == 0


def test_poison_event_is_dead_lettered_not_lost(client, monkeypatch):
    import saas_backend.services.ingest as ingest
    tok = register(client)
    real = ingest._process
    bad = payload(cpu_pct=66.6)

    def selective(db, p, *a, **k):
        if p.event_id == bad["event_id"]:
            raise ValueError("poison")
        return real(db, p, *a, **k)
    monkeypatch.setattr(ingest, "_process", selective)
    r = send(client, tok, [payload(), bad]).json()
    assert r["processing"] == {"processed": 1, "failed": 1}           # the good event is not blocked
    for _ in range(6):
        client.app.state.maintenance_once()
    with client.app.state.SessionLocal() as db:
        row = db.get(ReceivedEvent, ("tenant-alpha", bad["event_id"]))
        assert row is not None and row.processed_at is None and row.processing_attempts == 5
    lc = client.get("/api/v1/platform/data-lifecycle", headers=login(client)).json()
    assert lc["processing"]["dead_lettered"] == 1


def test_storage_failure_before_commit_acknowledges_nothing(settings):
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as c:
        tok = register(c)
        from sqlalchemy.orm import Session
        real_commit = Session.commit
        calls = {"n": 0}

        def flaky_commit(self):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("disk full (simulated)")
            return real_commit(self)
        p = payload()
        Session.commit = flaky_commit
        try:
            r = send(c, tok, [p])
        finally:
            Session.commit = real_commit
        assert r.status_code == 500                                    # collector will retry
        with app.state.SessionLocal() as db:
            assert db.get(ReceivedEvent, ("tenant-alpha", p["event_id"])) is None
        r2 = send(c, tok, [p]).json()
        assert r2["accepted"] == 1 and r2["duplicates"] == 0           # accepted exactly once on retry
