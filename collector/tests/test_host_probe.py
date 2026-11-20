"""REAL host telemetry (host_probe.py): actual OS readings, counter-reset handling, no zero-for-missing, privacy."""
from __future__ import annotations

import json
import socket
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import host_probe
from collector import TelemetryCollector
from host_probe import HostSampler, clamp_interval, parse_targets, tcp_check
from probes import append_records
from queue_store import QueueStore

SRC = (Path(__file__).resolve().parents[1] / "host_probe.py").read_text(encoding="utf-8")


def _fast(**kw):
    return HostSampler(host_label="test-host-SYNTH", intervals={g: 5.0 for g in host_probe.DEFAULT_INTERVALS}, **kw)


def test_no_random_values_in_real_probe():
    assert "import random" not in SRC and "random." not in SRC


def test_real_readings_from_this_machine(tmp_path):
    s = _fast(status_path=tmp_path / "host_status.json")
    r = s.sample(now=1000.0)
    m = r["metrics"]
    assert 0 <= m["cpu_pct"] <= 100 and 0 < m["mem_pct"] <= 100 and 0 < m["disk_pct"] <= 100
    assert "bandwidth_mbps" not in m                                   # first network reading: no rate yet
    st = json.loads((tmp_path / "host_status.json").read_text())
    assert st["telemetry_mode"] == "real" and st["memory"]["total"] > 0 and st["disk"]["total"] > 0
    assert st["logical_cpus"] >= 1 and st["uptime_s"] > 0 and "collector_process" in st
    r2 = s.sample(now=1006.0)
    assert r2["metrics"]["bandwidth_mbps"] >= 0                         # rate from counter difference


def test_counter_reset_yields_no_value_not_a_guess(monkeypatch):
    s = _fast()
    seq = iter([SimpleNamespace(bytes_sent=10_000_000, bytes_recv=20_000_000, packets_sent=1, packets_recv=1, errin=0,
                                errout=0, dropin=0, dropout=0),
                SimpleNamespace(bytes_sent=500, bytes_recv=900, packets_sent=1, packets_recv=1, errin=0, errout=0,
                                dropin=0, dropout=0),       # reboot / NIC reset: counters went backwards
                SimpleNamespace(bytes_sent=1_250_500, bytes_recv=900, packets_sent=2, packets_recv=1, errin=0,
                                errout=0, dropin=0, dropout=0)])
    monkeypatch.setattr(host_probe.psutil, "net_io_counters", lambda: next(seq))
    s._network(100.0)
    s._network(110.0)
    assert "bandwidth_mbps" not in s._cache and s.local_status()["network"]["counter_reset"] is True
    s._network(120.0)
    assert s._cache["bandwidth_mbps"] == 1.0                             # 1.25 MB in 10 s = 1 Mbit/s


def test_unreadable_metric_is_omitted_not_zero(monkeypatch):
    s = _fast()
    def boom(*a, **k):
        raise OSError("not available")
    monkeypatch.setattr(host_probe.psutil, "virtual_memory", boom)
    m = s.sample(now=2000.0)["metrics"]
    assert "mem_pct" not in m and "cpu_pct" in m


def test_intervals_are_clamped_and_targets_parsed():
    assert clamp_interval(0.1) == 5.0 and clamp_interval(10_000) == 300.0
    assert parse_targets("a.example:443; bad ;b:99999;[::1]:8443") == [("a.example", 443), ("::1", 8443)]


def test_tcp_check_measures_latency_and_loss():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    try:
        ok = tcp_check([("127.0.0.1", port)], attempts=2, timeout=1)
        assert ok["packet_loss_pct"] == 0 and ok["latency_ms"] >= 0
    finally:
        srv.close()
    down = tcp_check([("127.0.0.1", port)], attempts=2, timeout=0.5)
    assert down == {"packet_loss_pct": 100.0}                           # no latency invented for failed connects


def test_real_record_passes_privacy_pipeline_without_host_name():
    s = _fast()
    s.sample(now=3000.0)
    rec = s.sample(now=3010.0)
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        append_records([rec], root / "stream.jsonl")
        store = QueueStore(root / "q.db", collector_id="host")
        TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "e.jsonl",
                           audit_path=root / "a.jsonl").poll_once()
        wires = [r["wire"] for r in store.next_batch(10)]
        assert wires, "real record was blocked"
        doc = json.loads(wires[0])
        assert doc["schema_version"] == "1.2" and doc["source_id"].startswith("src-") and doc["source_role"] == "host"
        assert {"cpu_pct", "mem_pct", "disk_pct", "net_mbps"} <= set(doc["metrics"])
        text = "".join(wires)
        assert "test-host-SYNTH" not in text and socket.gethostname() not in text


def test_packet_error_drop_deltas_and_disk_io_rates(monkeypatch):
    s = _fast()
    nets = iter([SimpleNamespace(bytes_sent=0, bytes_recv=0, packets_sent=100, packets_recv=200, errin=1, errout=0,
                                 dropin=5, dropout=0),
                 SimpleNamespace(bytes_sent=0, bytes_recv=0, packets_sent=150, packets_recv=400, errin=3, errout=1,
                                 dropin=5, dropout=2)])
    monkeypatch.setattr(host_probe.psutil, "net_io_counters", lambda: next(nets))
    s._network(0.0)
    s._network(10.0)
    assert s._cache["net_pkts_out_s"] == 5.0 and s._cache["net_pkts_in_s"] == 20.0
    assert s._cache["net_errors"] == 3 and s._cache["net_drops"] == 2      # per-window deltas, not cumulative
    ios = iter([SimpleNamespace(read_bytes=0, write_bytes=0, read_count=0, write_count=0),
                SimpleNamespace(read_bytes=20_000_000, write_bytes=50_000_000, read_count=100, write_count=300)])
    monkeypatch.setattr(host_probe.psutil, "disk_io_counters", lambda: next(ios))
    s._disk_io(0.0)
    s._disk_io(10.0)
    assert s._cache["disk_read_mb_s"] == 2.0 and s._cache["disk_write_mb_s"] == 5.0 and s._cache["disk_iops"] == 40.0


def test_disk_io_unavailable_is_omitted(monkeypatch):
    s = _fast()
    monkeypatch.setattr(host_probe.psutil, "disk_io_counters", lambda: None)
    s._disk_io(0.0)
    assert not {"disk_read_mb_s", "disk_write_mb_s", "disk_iops"} & set(s._cache)


def test_real_record_is_labelled_and_carries_schema_12_fields():
    s = _fast()
    s.sample(now=5000.0)
    rec = s.sample(now=5010.0)
    assert rec["origin"] == "real"
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        append_records([rec], root / "stream.jsonl")
        store = QueueStore(root / "q.db", collector_id="host12")
        TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "e.jsonl", audit_path=root / "a.jsonl").poll_once()
        doc = json.loads(store.next_batch(10)[0]["wire"])
        assert doc["data_origin"] == "real" and doc["schema_version"] == "1.2"
        assert {"net_pkts_in_s", "net_errors", "net_drops", "disk_iops", "host_uptime_h"} <= set(doc["metrics"])


def test_forged_origin_value_is_dropped_by_allowlist():
    from allowlist import apply_allowlist, build_payload
    clean, dropped = apply_allowlist(build_payload("h", "2026-11-20T10:00:00Z", {"cpu_pct": 1.0}, data_origin="production"))
    assert "data_origin" not in clean and {"field": "data_origin", "reason": "invalid_value_or_wrong_type"} in dropped


def test_heartbeat_reports_telemetry_mode_and_last_collection(tmp_path, monkeypatch):
    import config
    import saas_transport
    from shared.contract import HeartbeatPayload
    stream = tmp_path / "stream.jsonl"
    stream.write_text("{}\n")
    monkeypatch.setattr(config, "STREAM_PATH", str(stream))
    monkeypatch.setattr(config, "TELEMETRY_MODE", "real")
    sender = saas_transport.SaasSender.__new__(saas_transport.SaasSender)
    sender.store = QueueStore(tmp_path / "q.db", collector_id="hb")
    sender.last_success = None
    hb = sender.heartbeat_payload()
    HeartbeatPayload.model_validate(hb)                                     # strict contract
    assert hb["telemetry_mode"] == "real" and hb["last_collection_at"].endswith("Z")
