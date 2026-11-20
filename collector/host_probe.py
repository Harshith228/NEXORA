"""REAL host telemetry from the operating system (psutil). No random values anywhere in this module.

What leaves the machine (after the normal allow-list -> contract -> secret-scan -> egress-audit pipeline):
  cpu_pct, mem_pct, disk_pct, bandwidth_mbps (-> net_mbps), latency_ms, packet_loss_pct, and (schema 1.2)
  disk_read_mb_s, disk_write_mb_s, disk_iops, net_pkts_in_s, net_pkts_out_s, net_errors, net_drops (per-window
  deltas), host_uptime_h. Every record carries origin="real".
What stays LOCAL only (data/host_status.json): raw cumulative counters, RAM/disk byte totals, OS name/release,
  load average, collector self-overhead (the collector's own health goes to the SaaS in the heartbeat).

Rules:
  * CPU is interval-based: psutil.cpu_percent(None) measures since the previous call (primed at start).
  * Bandwidth is the difference of cumulative byte counters divided by elapsed time. A counter that went
    backwards (reboot / NIC reset / wrap) or an elapsed time <= 0 yields NO value for that window, never a guess.
  * A metric that cannot be read is OMITTED - never reported as a measured zero.
  * Network checks are TCP connects to explicitly configured targets (no raw ICMP: needs admin rights on Windows).
"""
from __future__ import annotations

import json
import os
import platform
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError:  # pragma: no cover - real mode refuses to start without it
    psutil = None  # type: ignore[assignment]

MIN_INTERVAL_S, MAX_INTERVAL_S = 5.0, 300.0
DEFAULT_INTERVALS = {"cpu": 10.0, "memory": 10.0, "disk": 30.0, "disk_io": 10.0, "network": 10.0, "net_check": 15.0}


class RealTelemetryUnavailable(RuntimeError):
    """Real collection cannot run. The collector stops; it never falls back to synthetic data."""


def clamp_interval(value: float) -> float:
    return min(MAX_INTERVAL_S, max(MIN_INTERVAL_S, float(value)))


def parse_targets(spec: str) -> list[tuple[str, int]]:
    """'host:port;host:port' -> [(host, port)]. Invalid entries are ignored."""
    out = []
    for part in (spec or "").replace(",", ";").split(";"):
        host, _, port = part.strip().rpartition(":")
        if host and port.isdigit() and 0 < int(port) < 65536:
            out.append((host.strip("[]"), int(port)))
    return out


def system_disk_root() -> str:
    if os.name == "nt":
        return os.environ.get("SystemDrive", "C:") + "\\"
    return "/"


def tcp_check(targets: list[tuple[str, int]], attempts: int = 3, timeout: float = 2.0) -> dict[str, float]:
    """Median TCP connect time (latency_ms) and failed-connect ratio (packet_loss_pct) over all attempts."""
    if not targets:
        return {}
    times, failures, total = [], 0, 0
    for host, port in targets:
        for _ in range(attempts):
            total += 1
            start = time.perf_counter()
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    times.append((time.perf_counter() - start) * 1000)
            except OSError:
                failures += 1
    out = {"packet_loss_pct": round(100.0 * failures / total, 2)}
    if times:
        times.sort()
        out["latency_ms"] = round(times[len(times) // 2], 2)
    return out


@dataclass
class HostSampler:
    host_label: str
    net_targets: list[tuple[str, int]] = field(default_factory=list)
    intervals: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_INTERVALS))
    status_path: Path | None = None
    _last: dict[str, float] = field(default_factory=dict)
    _cache: dict[str, float] = field(default_factory=dict)
    _net_prev: tuple | None = None
    _io_prev: tuple | None = None
    last_collection_at: str | None = None
    _local: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if psutil is None:
            raise RealTelemetryUnavailable("TELEMETRY_MODE=real needs psutil (pip install psutil)")
        self.intervals = {k: clamp_interval(v) for k, v in {**DEFAULT_INTERVALS, **self.intervals}.items()}
        psutil.cpu_percent(interval=None)                       # prime: the first real reading measures from here
        self._proc = psutil.Process(os.getpid())
        self._proc.cpu_percent(interval=None)
        time.sleep(0.5)       # an immediate first read would cover ~0 s and report a meaningless 0.0 % CPU

    def _due(self, group: str, now: float) -> bool:
        if now - self._last.get(group, -1e18) >= self.intervals[group]:
            self._last[group] = now
            return True
        return False

    def _network(self, now: float) -> None:
        try:
            c = psutil.net_io_counters()
        except Exception:
            self._cache.pop("bandwidth_mbps", None)
            return
        cur = (now, int(c.bytes_sent), int(c.bytes_recv), int(c.packets_sent), int(c.packets_recv),
               int(c.errin) + int(c.errout), int(c.dropin) + int(c.dropout))
        self._local["network"] = {"bytes_sent": c.bytes_sent, "bytes_recv": c.bytes_recv,
                                  "packets_sent": c.packets_sent, "packets_recv": c.packets_recv,
                                  "errin": c.errin, "errout": c.errout, "dropin": c.dropin, "dropout": c.dropout}
        prev, self._net_prev = self._net_prev, cur
        keys = ("bandwidth_mbps", "net_pkts_out_s", "net_pkts_in_s", "net_errors", "net_drops")
        if prev is None:
            return                                              # first reading: no rate yet
        dt = cur[0] - prev[0]
        if dt <= 0 or any(c < p for c, p in zip(cur[1:], prev[1:])):   # counter reset / reboot: skip this window
            for k in keys:
                self._cache.pop(k, None)
            self._local["network"]["counter_reset"] = True
            return
        d = [c - p for c, p in zip(cur[1:], prev[1:])]
        self._cache["bandwidth_mbps"] = round((d[0] + d[1]) * 8 / dt / 1_000_000, 3)
        self._cache["net_pkts_out_s"] = round(d[2] / dt, 2)
        self._cache["net_pkts_in_s"] = round(d[3] / dt, 2)
        self._cache["net_errors"] = d[4]                        # errors in this window (delta, not cumulative)
        self._cache["net_drops"] = d[5]

    def _disk_io(self, now: float) -> None:
        keys = ("disk_read_mb_s", "disk_write_mb_s", "disk_iops")
        try:
            io = psutil.disk_io_counters()
        except Exception:
            io = None
        if io is None:                                          # not available (e.g. some VMs): omit, never 0
            for k in keys:
                self._cache.pop(k, None)
            return
        cur = (now, int(io.read_bytes), int(io.write_bytes), int(io.read_count) + int(io.write_count))
        self._local["disk_io"] = {"read_bytes": io.read_bytes, "write_bytes": io.write_bytes,
                                  "read_count": io.read_count, "write_count": io.write_count}
        prev, self._io_prev = self._io_prev, cur
        if prev is None:
            return
        dt = cur[0] - prev[0]
        if dt <= 0 or any(c < p for c, p in zip(cur[1:], prev[1:])):
            for k in keys:
                self._cache.pop(k, None)
            self._local["disk_io"]["counter_reset"] = True
            return
        self._cache["disk_read_mb_s"] = round((cur[1] - prev[1]) / dt / 1_000_000, 3)
        self._cache["disk_write_mb_s"] = round((cur[2] - prev[2]) / dt / 1_000_000, 3)
        self._cache["disk_iops"] = round((cur[3] - prev[3]) / dt, 2)

    def sample(self, now: float | None = None) -> dict[str, Any] | None:
        """One local stream record with whatever groups are due, or None when nothing is due."""
        now = time.monotonic() if now is None else now
        due = [g for g in ("cpu", "memory", "disk", "disk_io", "network", "net_check") if self._due(g, now)]
        if not due:
            return None
        if "cpu" in due:
            try:
                self._cache["cpu_pct"] = round(float(psutil.cpu_percent(interval=None)), 2)
            except Exception:
                self._cache.pop("cpu_pct", None)
        if "memory" in due:
            try:
                vm = psutil.virtual_memory()
                self._cache["mem_pct"] = round(float(vm.percent), 2)
                self._local["memory"] = {"total": vm.total, "available": vm.available, "used": vm.used}
            except Exception:
                self._cache.pop("mem_pct", None)
        if "disk" in due:
            try:
                du = psutil.disk_usage(system_disk_root())
                self._cache["disk_pct"] = round(float(du.percent), 2)
                self._local["disk"] = {"total": du.total, "used": du.used, "free": du.free}
            except Exception:
                self._cache.pop("disk_pct", None)
            try:
                self._cache["host_uptime_h"] = round((time.time() - psutil.boot_time()) / 3600, 2)
            except Exception:
                self._cache.pop("host_uptime_h", None)
        if "disk_io" in due:
            self._disk_io(now)
        if "network" in due:
            self._network(now)
        if "net_check" in due:
            for k in ("latency_ms", "packet_loss_pct"):
                self._cache.pop(k, None)
            self._cache.update(tcp_check(self.net_targets))
        self._write_status(due)
        if not self._cache:
            return None
        self.last_collection_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        return {"ts": self.last_collection_at, "host": self.host_label, "origin": "real", "metrics": dict(self._cache)}

    def _write_status(self, due: list[str]) -> None:
        try:
            load = list(os.getloadavg()) if hasattr(os, "getloadavg") else None
        except OSError:
            load = None
        try:
            mem = self._proc.memory_info().rss
            self._local["collector_process"] = {"cpu_pct": self._proc.cpu_percent(interval=None), "rss_bytes": mem}
        except Exception:
            pass
        self._local.update({"telemetry_mode": "real", "logical_cpus": psutil.cpu_count(logical=True), "load_avg": load,
                            "os": platform.system(), "os_release": platform.release(),
                            "uptime_s": int(time.time() - psutil.boot_time()),
                            "intervals_s": self.intervals, "last_groups": due, "egress_metrics": dict(self._cache),
                            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        if self.status_path is not None:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._local, indent=2), encoding="utf-8")
            os.replace(tmp, self.status_path)

    def local_status(self) -> dict[str, Any]:
        return dict(self._local)
