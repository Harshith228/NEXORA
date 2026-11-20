"""Regression tests for the integration fixes (Phase 2): payload ids, safety scan, canonical JSON, defaults."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import config
from _shared import UUID4_RE, canonical_json, stable_event_id
from collector import TelemetryCollector, safety_scan
from egress_log import append_entry
from queue_store import QueueStore

COLLECTOR_DIR = Path(__file__).resolve().parents[1]


def _db_down_lines(start: datetime) -> str:
    metrics = {"cpu_pct": 0.0, "mem_pct": 95.7, "disk_pct": 51.7, "db_up": 0, "db_conn_active": 0,
               "db_conn_max": 100, "db_size_mb": 256.0, "db_conn_errors": 1}
    return "".join(json.dumps({"ts": (start + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                               "host": "postgres", "metrics": metrics}) + "\n" for i in range(2))


def _collector(root: Path, stream: str) -> tuple[TelemetryCollector, QueueStore]:
    (root / "stream.jsonl").write_text(stream, encoding="utf-8")
    store = QueueStore(root / "queue.db", collector_id="integrity-test")
    return TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "egress.jsonl",
                              audit_path=root / "audit.jsonl"), store


def test_timestamps_never_trigger_the_secret_scan() -> None:
    """Regression: ~18 % of ISO timestamps scored as 'high entropy' and the payload was silently dropped."""
    base = datetime(2026, 11, 20, 21, 0, 0, tzinfo=timezone.utc)
    blocked = []
    for seconds in range(0, 3600, 5):                      # one hour of timestamps, incl. 21:03:44/45
        with tempfile.TemporaryDirectory() as directory:
            collector, store = _collector(Path(directory), _db_down_lines(base + timedelta(seconds=seconds)))
            collector.poll_once()
            if collector.blocked_count:
                blocked.append(seconds)
            assert store.stats()["total"] == 3                 # 2 metric payloads + 1 db_unavailable event
    assert blocked == []


def test_secrets_in_non_structural_fields_are_still_blocked() -> None:
    clean = {"payload_id": stable_event_id("col-dev-01", {"x": 1}), "event_time_utc": "2026-11-20T21:03:45Z",
             "source_id": "src-0123456789ab", "category": "infra"}
    assert safety_scan(clean) == (False, [])
    for field, secret in (("source_tz", "sk-live-9f2c81abcdef"), ("alert_context", "token=eyJhbGciOi.abc.def"),
                          ("collector_version", "Zx9QwErTy7UiOp3AsDfGh2JkL")):
        blocked, rules = safety_scan({**clean, field: secret})
        assert blocked and rules, field
    # a structural field that does not match its strict format is scanned, not trusted
    assert safety_scan({**clean, "event_time_utc": "Zx9QwErTy7UiOp3AsDfGh2JkL1"})[0] is True


def test_payload_ids_are_deterministic_contract_uuids_and_replays_deduplicate() -> None:
    start = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        collector, store = _collector(root, _db_down_lines(start))
        collector.poll_once()
        first = sorted(r["payload_id"] for r in store.next_batch(100))
        assert len(first) == 3 and all(UUID4_RE.match(pid) for pid in first)
        assert len(set(first)) == 3
        # an identical replay of the same records produces the same ids -> the outbox ignores the duplicates
        with (root / "stream.jsonl").open("a", encoding="utf-8") as handle:
            handle.write(_db_down_lines(start))
        TelemetryCollector(root / "stream.jsonl", store, egress_path=root / "egress.jsonl",
                           audit_path=root / "audit.jsonl").poll_once()     # new instance = restart
        assert sorted(r["payload_id"] for r in store.next_batch(100)) == first
    # ids also match the SaaS contract pattern
    sys.path.insert(0, str(COLLECTOR_DIR.parent))
    from shared.contract import _UUID_RE  # noqa: PLC0415
    import re
    assert all(re.match(_UUID_RE, pid) for pid in first)


def test_affected_services_reach_the_payload() -> None:
    with tempfile.TemporaryDirectory() as directory:
        collector, store = _collector(Path(directory), _db_down_lines(datetime(2026, 11, 20, 10, 0, tzinfo=timezone.utc)))
        collector.poll_once()
        event = next(r["body"] for r in store.next_batch(100) if r["body"].get("event", {}).get("type") == "db_unavailable")
        assert event["affected_services"] == ["postgres", "banking-app", "payment-service"]


def test_egress_hash_uses_the_shared_canonical_json_including_non_ascii() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "egress.jsonl"
        payload = {"payload_id": "p", "alert_context": "température élevée", "category": "infra"}
        append_entry("queued", payload, [], [], path=path)
        entry = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])
        expected = hashlib.sha256(canonical_json({k: v for k, v in payload.items()}).encode("utf-8")).hexdigest()
        assert entry["payload_sha256"] == expected
        assert "\\u00e9" in canonical_json(payload)                       # ensure_ascii=True, like the SaaS


def test_default_secrets_refuse_to_start_unless_dev_defaults_allowed() -> None:
    env = {k: v for k, v in os.environ.items() if k not in ("SOURCE_SALT", "API_KEY", "ALLOW_DEV_DEFAULTS")}
    env["COLLECTOR_TRANSPORT"] = "legacy"          # legacy transport: both default secrets are relevant
    code = "import config; config.require_safe_config(); print('started')"
    refused = subprocess.run([sys.executable, "-c", code], cwd=COLLECTOR_DIR, env=env, capture_output=True, text=True)
    assert refused.returncode != 0 and "SOURCE_SALT" in refused.stderr and "API_KEY" in refused.stderr
    allowed = subprocess.run([sys.executable, "-c", code], cwd=COLLECTOR_DIR, env={**env, "ALLOW_DEV_DEFAULTS": "1"},
                             capture_output=True, text=True)
    assert allowed.returncode == 0 and "started" in allowed.stdout
    real = subprocess.run([sys.executable, "-c", code], cwd=COLLECTOR_DIR,
                          env={**env, "SOURCE_SALT": "synthetic-salt-0001", "API_KEY": "synthetic-key-0001"},
                          capture_output=True, text=True)
    assert real.returncode == 0


def test_defaults_match_contract_patterns_and_no_legacy_tenant() -> None:
    import re
    assert re.fullmatch(r"tenant-[a-z0-9-]{1,32}", config.TENANT_ID)
    assert re.fullmatch(r"col-[a-z0-9-]{1,40}", config.COLLECTOR_ID)
    for path in COLLECTOR_DIR.rglob("*.py"):
        if "data" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        assert "city" + "-hospital" not in text, path
        assert "ra" + "hul" not in text, path


@pytest.mark.parametrize("host", ["banking-app", "srv-db-01"])
def test_source_ids_are_twelve_hex(host: str) -> None:
    from allowlist import source_id_for_host
    import re
    assert re.fullmatch(r"src-[0-9a-f]{12}", source_id_for_host(host))
