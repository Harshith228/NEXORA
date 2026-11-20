"""AIOps detector: abnormal decreases and slow drift (Stage 7). Synthetic data only."""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from conftest import login, payload, register, send


def _send_series(client, tok, points):
    for i in range(0, len(points), 50):
        r = send(client, tok, points[i:i + 50])
        assert r.status_code == 200 and r.json()["accepted"] == len(points[i:i + 50]), r.text


def _anoms(client, metric):
    return [a for a in client.get("/api/v1/aiops/anomalies", headers=login(client)).json() if a["metric"] == metric]


def test_slow_disk_growth_is_caught_by_drift_check_not_by_zscore(client):
    tok = register(client)
    rnd = random.Random(7)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=55)
    pts = []
    for i in range(300):                                      # one point / 10 s: 20 min flat, then +0.1 pts per point
        disk = 50 + rnd.uniform(-0.2, 0.2) + (0.1 * (i - 120) if i >= 120 else 0)
        pts.append(payload(t=t0 + timedelta(seconds=10 * i), disk_pct=round(disk, 2)))
    _send_series(client, tok, pts)
    a = _anoms(client, "disk_pct")
    assert a, "gradual disk growth was not detected"
    assert all("slow-drift" in x["method"].lower() for x in a)          # the short rolling baseline learned it
    assert "drifted" in a[0]["reason"] and "upward trend" in a[0]["reason"]
    assert a[0]["observed"] >= 60                                       # only after a real drift, not at the start


def test_flat_noisy_disk_never_triggers_drift(client):
    tok = register(client)
    rnd = random.Random(3)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=55)
    _send_series(client, tok, [payload(t=t0 + timedelta(seconds=10 * i), disk_pct=round(50 + rnd.uniform(-1.5, 1.5), 2))
                               for i in range(300)])
    assert _anoms(client, "disk_pct") == []


def test_throughput_collapse_is_an_abnormal_decrease(client):
    tok = register(client)
    rnd = random.Random(5)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=10)
    base = [payload(t=t0 + timedelta(seconds=3 * i), net_mbps=round(100 * (1 + 0.2 * rnd.uniform(-1, 1)), 2))
            for i in range(60)]
    _send_series(client, tok, base)
    assert _anoms(client, "net_mbps") == []                             # +/-20 % oscillation is normal
    t = t0 + timedelta(seconds=3 * 60)
    _send_series(client, tok, [payload(t=t, net_mbps=8.0), payload(t=t + timedelta(seconds=3), net_mbps=6.0)])
    a = _anoms(client, "net_mbps")
    assert len(a) == 1 and "below its rolling median" in a[0]["reason"] and "decrease" in a[0]["method"]
    assert a[0]["peak"] == 6.0 and a[0]["robust_z"] < 0                 # a decrease keeps its minimum, not its max


def test_increase_metrics_ignore_decreases(client):
    tok = register(client)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
    rnd = random.Random(9)
    _send_series(client, tok, [payload(t=t0 + timedelta(seconds=3 * i), cpu_pct=60 + rnd.uniform(-3, 3)) for i in range(40)])
    _send_series(client, tok, [payload(t=t0 + timedelta(seconds=3 * 40), cpu_pct=2.0)])     # CPU going idle is not a fault
    assert _anoms(client, "cpu_pct") == []
