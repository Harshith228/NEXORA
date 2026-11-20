"""Cross-tenant fleet analytics: access control, combined totals, filters, empty environments, aggregation accuracy."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from saas_backend.database.db import utcnow
from saas_backend.models.models import AuditLog, Incident, MetricPoint
from saas_backend.services.rollups import run_rollups

from conftest import login, payload, register, send

ENDPOINTS = ("summary", "tenants", "infrastructure", "trends")


def _get(c, h, ep, **params):
    return c.get(f"/api/v1/analytics/fleet/{ep}", headers=h, params=params)


def _point(db, tenant, source, metric, value, at):
    db.add(MetricPoint(tenant_id=tenant, source_id=source, metric=metric, value=value, event_time=at, is_anomalous=False))


@pytest.fixture
def fleet(client):
    """alpha + beta (demo) and an EMPTY staging tenant gamma; known metrics, collectors, incidents."""
    op = login(client, "platform.operator")
    r = client.post("/api/v1/admin/tenants", headers=op, json={"name": "Gamma Labs", "region": "eu-central-1",
                                                                 "tenant_id": "tenant-gamma"})
    assert r.status_code == 201
    client.patch("/api/v1/admin/tenants/tenant-gamma", headers=op, json={"settings": {"environment": "staging"}})
    ta = register(client, "tenant-alpha", "col-alpha-01")
    register(client, "tenant-beta", "col-beta-01")                     # registered, never heart-beats
    hb = {"schema_version": "1.0", "tenant_id": "tenant-alpha", "collector_id": "col-alpha-01",
          "sent_at": payload()["event_time"], "version": "1.0.0", "uptime_s": 1, "agent_cpu_pct": 1.0,
          "agent_mem_mb": 10.0, "queue_pending": 0, "queue_retrying": 0, "queue_delivered": 0, "queue_failed": 0,
          "policy_blocked": 0, "config_hash": "0123456789ab"}
    client.post("/api/v1/collectors/heartbeat", content=json.dumps(hb), headers={"Authorization": f"Bearer {ta}"})
    assert send(client, ta, [payload(), payload()]).json()["accepted"] == 2     # 2 ingested events (alpha)
    now = utcnow()
    with client.app.state.SessionLocal() as db:
        db.query(MetricPoint).delete()                                  # exact control over metric values
        for v in (10.0, 20.0, 30.0):
            _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", v, now - timedelta(minutes=5))
        _point(db, "tenant-beta", "src-bbbbbbbbbbbb", "cpu_pct", 50.0, now - timedelta(minutes=5))
        _point(db, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", 99.0, now - timedelta(hours=3))   # outside 60 min
        for tid, sev, status in (("tenant-alpha", "critical", "open"), ("tenant-beta", "warning", "acknowledged"),
                                 ("tenant-alpha", "warning", "resolved")):
            db.add(Incident(id=f"INC-{tid[-4:]}{sev[:2]}{status[:2]}", tenant_id=tid, title="t", severity=sev,
                            status=status, opened_at=now - timedelta(minutes=10), updated_at=now,
                            resolved_at=now if status == "resolved" else None, source_ids_json="[]"))
        db.commit()
    return op


def test_cross_tenant_analytics_is_operator_only(client, fleet):
    for user in ("alpha.admin", "alpha.viewer", "alpha.responder", "beta.admin"):
        h = login(client, user)
        for ep in ENDPOINTS:
            assert _get(client, h, ep).status_code == 403, (user, ep)
    for ep in ENDPOINTS:
        assert _get(client, fleet, ep).status_code == 200
    with client.app.state.SessionLocal() as db:
        denied = db.scalars(select(AuditLog).where(AuditLog.action == "permission_denied",
                                                   AuditLog.target == "fleet:analytics")).all()
    assert len(denied) == 16
    # existing tenant-scoped endpoints keep their behaviour for tenant admins
    alpha = login(client, "alpha.admin")
    assert [c["id"] for c in client.get("/api/v1/fleet", headers=alpha).json()["collectors"]] == ["col-alpha-01"]


def test_combined_summary(client, fleet):
    s = _get(client, fleet, "summary", minutes=60).json()
    assert s["tenants"]["total"] == 3
    assert s["collectors"] == {"total": 2, "online": 1, "degraded": 0, "offline": 0, "registered": 1}
    assert s["incidents"] == {"active": 2, "critical": 1, "opened_in_window": 3}
    assert s["ingestion"]["events"] == 2 and s["ingestion"]["per_minute"] == round(2 / 60, 2)
    assert "staging" in s["facets"]["environments"] and "eu-central-1" in s["facets"]["regions"]
    assert s["tenants"]["healthy_environments"] <= 1          # gamma (no data) can never count as healthy


def test_aggregation_accuracy_raw_window(client, fleet):
    inf = _get(client, fleet, "infrastructure", minutes=60).json()
    assert inf["data_source"] == "raw"
    cpu = inf["fleet"]["cpu_pct"]
    assert cpu["samples"] == 4 and cpu["avg"] == 27.5 and cpu["max"] == 50.0    # 99 is outside the window
    per = {t["tenant_id"]: t["metrics"] for t in inf["per_tenant"]}
    assert per["tenant-alpha"]["cpu_pct"] == {"avg": 20.0, "max": 30.0, "samples": 3}
    assert per["tenant-gamma"] == {}
    tr = _get(client, fleet, "trends", metric="cpu_pct", minutes=60).json()
    assert tr["bucket"] == "minute" and len(tr["points"]) == 1
    pt = tr["points"][0]
    assert pt["tenant-alpha"] == 20.0 and pt["tenant-beta"] == 50.0 and pt["fleet"] == 27.5 and pt["fleet_max"] == 50.0
    cmp_ = {r["tenant_id"]: r for r in _get(client, fleet, "tenants", minutes=60).json()["tenants"]}
    assert cmp_["tenant-alpha"]["performance"]["cpu_pct"] == 20.0
    assert cmp_["tenant-alpha"]["incidents"]["active"] == 1 and cmp_["tenant-alpha"]["incidents"]["critical"] == 1
    assert cmp_["tenant-alpha"]["collectors"]["availability_pct"] == 100.0
    assert cmp_["tenant-beta"]["collectors"]["availability_pct"] == 0.0
    assert cmp_["tenant-alpha"]["ingestion"]["events"] == 2


def test_long_windows_use_weighted_rollups(client, fleet):
    with client.app.state.SessionLocal() as db:
        run_rollups(db, utcnow())
    inf = _get(client, fleet, "infrastructure", minutes=360).json()
    assert inf["data_source"] == "rollup_hour"
    cpu = inf["fleet"]["cpu_pct"]
    # 5 points within ~6 h: 10, 20, 30, 50 and the 3-h-old 99 -> weighted mean, not a mean of tenant means
    assert cpu["samples"] == 5 and cpu["avg"] == round((10 + 20 + 30 + 50 + 99) / 5, 4) and cpu["max"] == 99.0
    assert _get(client, fleet, "trends", metric="cpu_pct", minutes=360).json()["bucket"] == "hour"
    assert _get(client, fleet, "infrastructure", minutes=60 * 24 * 30).json()["data_source"] == "rollup_day"


def test_filters_and_empty_environments(client, fleet):
    only_beta = _get(client, fleet, "tenants", tenant_id="tenant-beta").json()["tenants"]
    assert [t["tenant_id"] for t in only_beta] == ["tenant-beta"]
    assert [t["tenant_id"] for t in _get(client, fleet, "tenants", region="ap-south-1").json()["tenants"]] == ["tenant-beta"]
    two = _get(client, fleet, "infrastructure", tenant_id=["tenant-alpha", "tenant-beta"]).json()
    assert {t["tenant_id"] for t in two["per_tenant"]} == {"tenant-alpha", "tenant-beta"}
    staging = _get(client, fleet, "summary", environment="staging").json()
    assert staging["tenants"]["total"] == 1 and staging["collectors"]["total"] == 0 and staging["ingestion"]["events"] == 0
    gamma = _get(client, fleet, "tenants", environment="staging").json()["tenants"][0]
    assert gamma["tenant_id"] == "tenant-gamma" and gamma["health"]["sources"] == 0
    assert gamma["collectors"]["availability_pct"] is None and gamma["performance"] == {}
    empty_inf = _get(client, fleet, "infrastructure", environment="staging").json()
    assert empty_inf["fleet"]["cpu_pct"] == {"label": "CPU", "unit": "%", "avg": None, "max": None, "samples": 0}
    nothing = _get(client, fleet, "summary", region="mars-north-1").json()
    assert nothing["tenants"]["total"] == 0 and nothing["collectors"]["total"] == 0
    assert _get(client, fleet, "trends", region="mars-north-1").json()["points"] == []
    # suspended tenants are excluded unless explicitly requested
    client.post("/api/v1/admin/tenants/tenant-gamma/deactivate", headers=fleet, json={"reason": "test"})
    assert _get(client, fleet, "summary").json()["tenants"]["total"] == 2
    assert _get(client, fleet, "summary", include_suspended="true").json()["tenants"]["total"] == 3
    assert _get(client, fleet, "summary", minutes=1).status_code == 422          # window bounds enforced
    assert _get(client, fleet, "trends", metric="secrets").status_code == 400
