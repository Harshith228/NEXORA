"""Schema migrations for the SaaS database (Alembic), including adoption of pre-migration databases.

`run_migrations(engine)` is called at application start-up instead of `create_all()`:

* fresh / empty database           → `alembic upgrade head`
* database already under Alembic   → `alembic upgrade head`
* legacy database (made by create_all(), no `alembic_version` table)
      1. verify every baseline table/column exists exactly as in revision 0001 (else refuse — no guessing)
      2. create baseline tables that older releases did not have yet (collector_heartbeats), using the
         baseline migration's own DDL
      3. `alembic stamp 0001_baseline`, then `alembic upgrade head` — existing rows are untouched.
"""
from __future__ import annotations

import importlib.util
import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import inspect
from sqlalchemy.engine import Engine

log = logging.getLogger("saas.migrate")

BACKEND_DIR = Path(__file__).resolve().parents[1]
ALEMBIC_INI = BACKEND_DIR / "alembic.ini"
BASELINE_REVISION = "0001_baseline"

# Frozen copy of the schema created by create_all() before migrations existed (revision 0001).
BASELINE_COLUMNS: dict[str, set[str]] = {
    "anomalies": {'id', 'tenant_id', 'source_id', 'metric', 'observed', 'peak', 'baseline_median', 'baseline_mad', 'baseline_points', 'expected_low', 'expected_high', 'robust_z', 'deviation_pct', 'severity', 'method', 'reason', 'breach_time', 'event_time', 'detected_at', 'last_seen_at', 'points', 'status', 'incident_id'},
    "audit_log": {'id', 'at', 'actor', 'tenant_id', 'action', 'target', 'detail'},
    "collector_heartbeats": {'id', 'tenant_id', 'collector_id', 'at', 'sent_at', 'queue_pending', 'queue_retrying', 'queue_delivered', 'queue_failed', 'agent_cpu_pct', 'agent_mem_mb', 'policy_blocked', 'counters_json'},
    "collectors": {'id', 'tenant_id', 'token_hash', 'version', 'registered_at', 'last_heartbeat_at', 'last_heartbeat_sent_at', 'status', 'status_changed_at', 'status_reason', 'uptime_s', 'agent_cpu_pct', 'agent_mem_mb', 'queue_pending', 'queue_retrying', 'queue_delivered', 'queue_failed', 'policy_blocked', 'config_hash', 'expected_config_hash', 'heartbeats'},
    "enrollment_tokens": {'token_hash', 'tenant_id', 'created_at', 'uses'},
    "health_transitions": {'id', 'tenant_id', 'entity_type', 'entity_id', 'prev_state', 'new_state', 'trigger_metric', 'reason', 'at'},
    "incidents": {'id', 'tenant_id', 'kind', 'title', 'status', 'severity', 'rule_id', 'probable_cause', 'cause_label', 'explanation', 'source_ids_json', 'signals_json', 'collector_id', 'opened_at', 'updated_at', 'acknowledged_at', 'resolved_at', 'resolution_note'},
    "ingest_audit": {'id', 'at', 'tenant_id', 'collector_id', 'endpoint', 'outcome', 'accepted', 'duplicates', 'rejected', 'request_bytes', 'detail'},
    "metric_points": {'id', 'tenant_id', 'source_id', 'metric', 'value', 'event_time', 'z', 'is_anomalous'},
    "perf_samples": {'id', 'at', 'tenant_id', 'kind', 'value', 'detail'},
    "received_events": {'tenant_id', 'event_id', 'collector_id', 'source_id', 'category', 'event_time', 'window_start', 'received_at', 'health_state', 'severity', 'context_code', 'payload_json', 'payload_sha256'},
    "recommendations": {'id', 'tenant_id', 'incident_id', 'action_code', 'title', 'rationale', 'kind', 'requires_approval', 'status', 'created_at', 'updated_at'},
    "remediation_actions": {'id', 'tenant_id', 'recommendation_id', 'incident_id', 'action_code', 'approved_by', 'status', 'detail', 'created_at', 'reverted_at'},
    "sources": {'tenant_id', 'source_id', 'collector_id', 'role', 'first_seen', 'last_event_time', 'last_received_at', 'latest_metrics_json', 'reported_health', 'health_state', 'health_trigger', 'health_reason', 'health_changed_at', 'stale'},
    "tenants": {'id', 'name', 'region', 'created_at'},
    "thresholds": {'tenant_id', 'metric', 'excellent_below', 'good_below', 'fair_below'},
    "users": {'id', 'username', 'display_name', 'password_hash', 'role', 'tenant_id'},
}
# Baseline tables that early releases did not have yet; adoption creates them instead of refusing.
LATE_BASELINE_TABLES = {"collector_heartbeats"}


class SchemaMismatch(RuntimeError):
    """The existing database does not match the known baseline; refusing to stamp/upgrade it blindly."""


def alembic_config() -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    return cfg


def head_revision() -> str:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def _baseline_module():
    path = BACKEND_DIR / "migrations" / "versions" / "0001_baseline.py"
    spec = importlib.util.spec_from_file_location("nexora_migration_0001", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_legacy_schema(engine: Engine) -> list[str]:
    """Return the late baseline tables that must be created; raise SchemaMismatch on anything unexpected."""
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    problems, to_create = [], []
    for table, expected in BASELINE_COLUMNS.items():
        if table not in tables:
            if table in LATE_BASELINE_TABLES:
                to_create.append(table)
            else:
                problems.append(f"missing table {table}")
            continue
        cols = {c["name"] for c in insp.get_columns(table)}
        if expected - cols:
            problems.append(f"{table}: missing columns {sorted(expected - cols)}")
        if cols - expected:
            problems.append(f"{table}: unknown columns {sorted(cols - expected)}")
    if problems:
        raise SchemaMismatch("existing database does not match baseline 0001: " + "; ".join(problems))
    return to_create


def current_revision(engine: Engine) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def run_migrations(engine: Engine) -> dict:
    """Bring the database to the latest revision. Returns a summary of what was done."""
    tables = set(inspect(engine).get_table_names())
    cfg = alembic_config()
    head = head_revision()
    # Decide by the *recorded revision*, not by the presence of the version table: an empty
    # alembic_version table (e.g. left by an interrupted earlier attempt) must not trigger a from-scratch run.
    rev = current_revision(engine) if "alembic_version" in tables else None
    has_baseline_tables = bool(tables & BASELINE_COLUMNS.keys())
    if rev is not None or not has_baseline_tables:
        action = "upgrade" if rev is not None else "fresh"
        before = rev
    else:
        action, before = "adopt", None
        to_create = check_legacy_schema(engine)
        with engine.begin() as conn:
            if to_create:
                mod = _baseline_module()
                with Operations.context(MigrationContext.configure(conn)):
                    for t in to_create:
                        getattr(mod, f"_create_{t}")()
            cfg.attributes["connection"] = conn
            command.stamp(cfg, BASELINE_REVISION)
        log.warning("adopted legacy database (created by create_all) at %s; created %s", BASELINE_REVISION,
                    to_create or "no tables")
        before = BASELINE_REVISION
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "head")
    after = current_revision(engine)
    if after != head:
        raise RuntimeError(f"migration ended at {after}, expected {head}")
    if before != after:
        log.info("database migrated (%s): %s -> %s", action, before, after)
    return {"action": action, "from": before, "to": after}
