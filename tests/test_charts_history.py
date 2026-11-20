"""Chart history API (GET /metrics/history): ranges 1 min .. 30 days, resolution choice, bucket maths, rollups,
panning, anomaly propagation, honest history start, tenant isolation, and the overview endpoints' effective windows.

Metric points / rollups are inserted directly with synthetic values so every expected number is known exactly.
"""
from __future__ import annotations

from datetime import timedelta, timezone

from saas_backend.database.db import utcnow
from saas_backend.models.models import MetricPoint, MetricRollup

from conftest import login

SRC_A, SRC_B = "src-aaaaaaaaaaaa", "src-bbbbbbbbbbbb"


def _ms(dt):
    return int(dt.replace(tzinfo=timezone.utc).timestamp() * 1000)


def _add_points(client, rows):
    with client.app.state.SessionLocal() as db:
        for tenant, src, metric, value, at, anomalous in rows:
            db.add(MetricPoint(tenant_id=tenant, source_id=src, metric=metric, value=value, event_time=at, is_anomalous=anomalous))
        db.commit()


def _hist(client, h, **q):
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    r = client.get(f"/api/v1/metrics/history?{qs}", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def test_raw_and_bucketed_resolution_with_exact_means(client):
    h = login(client, "alpha.admin")
    now = utcnow().replace(microsecond=0)
    base = now - timedelta(minutes=30)
    rows = [("tenant-alpha", SRC_A, "cpu_pct", float(v), base + timedelta(seconds=i), False) for i, v in enumerate([10, 20, 30, 40])]
    # an older point for the 6 h window, inside one 60 s bucket together with its neighbour
    old = (now - timedelta(hours=3)).replace(second=0)
    rows += [("tenant-alpha", SRC_A, "cpu_pct", 50.0, old + timedelta(seconds=5), True),
             ("tenant-alpha", SRC_A, "cpu_pct", 70.0, old + timedelta(seconds=25), False),
             ("tenant-beta", SRC_B, "cpu_pct", 99.0, base, False)]                          # other tenant
    _add_points(client, rows)

    raw = _hist(client, h, metric="cpu_pct", minutes=60)
    assert raw["resolution"] == "raw" and raw["unit"] == "%" and raw["live"] is True
    assert [p[SRC_A] for p in raw["points"]] == [10, 20, 30, 40]
    assert raw["points"][0]["t"] == _ms(base) and {s["source_id"] for s in raw["sources"]} == {SRC_A}   # no tenant-beta
    assert raw["end"] - raw["start"] == 60 * 60 * 1000

    six = _hist(client, h, metric="cpu_pct", minutes=360)
    assert six["resolution"] == "60s" and six["bucket_seconds"] == 60
    assert len(six["points"]) <= 600
    bucket = next(p for p in six["points"] if p["t"] == _ms(old))
    assert bucket[SRC_A] == 60.0 and bucket["_anomalous"] == [SRC_A]                       # mean of 50 & 70, anomaly kept
    recent = [p for p in six["points"] if p["t"] >= _ms(base.replace(second=0))]
    assert recent[0][SRC_A] == 25.0                                                         # mean of 10..40 (same minute)
    assert six["data_from"] == _ms(old + timedelta(seconds=5))


def test_long_ranges_use_rollups_and_report_where_history_starts(client):
    h = login(client, "alpha.admin")
    now = utcnow()
    day3 = (now - timedelta(days=3)).replace(minute=0, second=0, microsecond=0)
    day20 = (now - timedelta(days=20)).replace(hour=0, minute=0, second=0, microsecond=0)
    with client.app.state.SessionLocal() as db:
        db.add(MetricRollup(tenant_id="tenant-alpha", source_id=SRC_A, metric="latency_ms", granularity="hour",
                            bucket_start=day3, count=4, sum=100.0, min=10.0, max=40.0, anomalous_count=1))
        db.add(MetricRollup(tenant_id="tenant-alpha", source_id=SRC_A, metric="latency_ms", granularity="day",
                            bucket_start=day20, count=10, sum=300.0, min=20.0, max=40.0, anomalous_count=0))
        db.add(MetricRollup(tenant_id="tenant-beta", source_id=SRC_B, metric="latency_ms", granularity="hour",
                            bucket_start=day3, count=1, sum=999.0, min=999.0, max=999.0, anomalous_count=0))
        db.commit()
    week = _hist(client, h, metric="latency_ms", minutes=7 * 1440)
    assert week["resolution"] == "hour" and week["unit"] == "ms"
    (p,) = week["points"]
    assert p["t"] == _ms(day3) and p[SRC_A] == 25.0 and p["_anomalous"] == [SRC_A]          # sum / count
    assert week["data_from"] == _ms(day3)
    month = _hist(client, h, metric="latency_ms", minutes=30 * 1440)
    assert month["resolution"] == "day" and [x[SRC_A] for x in month["points"]] == [30.0]
    assert SRC_B not in str(month)                                                          # tenant isolation
    assert _hist(client, h, metric="latency_ms", minutes=999999)["minutes"] == 30 * 1440      # clamped


def test_panning_with_before_source_filter_and_validation(client):
    h = login(client, "alpha.admin")
    now = utcnow().replace(microsecond=0)
    _add_points(client, [("tenant-alpha", SRC_A, "mem_pct", 11.0, now - timedelta(minutes=50), False),
                         ("tenant-alpha", SRC_A, "mem_pct", 22.0, now - timedelta(minutes=5), False),
                         ("tenant-alpha", SRC_B, "mem_pct", 33.0, now - timedelta(minutes=5), False)])
    before = _ms(now - timedelta(minutes=30))
    older = _hist(client, h, metric="mem_pct", minutes=30, before=before)
    assert older["end"] == before and older["live"] is False
    assert [p[SRC_A] for p in older["points"]] == [11.0]
    only_b = _hist(client, h, metric="mem_pct", minutes=15, source_id=SRC_B)
    assert [s["source_id"] for s in only_b["sources"]] == [SRC_B]
    future = _hist(client, h, metric="mem_pct", minutes=15, before=_ms(now + timedelta(days=1)))   # clamped to now
    assert future["end"] <= _ms(utcnow()) + 1000
    empty = _hist(client, h, metric="mem_pct", minutes=15, before=_ms(now - timedelta(days=200)))
    assert empty["points"] == [] and empty["data_from"] > empty["end"]                      # UI explains, never invents
    assert client.get("/api/v1/metrics/history?metric=nope&minutes=5", headers=h).status_code == 400
    assert client.get("/api/v1/metrics/history?metric=cpu_pct&minutes=5&before=-1", headers=h).status_code == 422
    assert client.get("/api/v1/metrics/history?metric=cpu_pct&minutes=5").status_code == 401
    assert client.get("/api/v1/metrics/history?metric=cpu_pct&minutes=5", headers={**h, "X-Tenant-Id": "tenant-beta"}).status_code == 403


def test_overview_endpoints_report_the_window_actually_used(client):
    h = login(client, "alpha.admin")
    net = client.get("/api/v1/network/overview?minutes=10080", headers=h).json()
    assert (net["minutes"], net["requested_minutes"], net["max_minutes"]) == (240, 10080, 240)
    sec = client.get("/api/v1/security/overview?minutes=43200", headers=h).json()
    assert (sec["minutes"], sec["requested_minutes"]) == (1440, 43200)
    assert client.get("/api/v1/network/overview?minutes=60", headers=h).json()["minutes"] == 60
