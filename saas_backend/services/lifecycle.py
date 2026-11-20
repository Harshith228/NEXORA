"""Data lifecycle: retention with protection rules, scheduled together with rollups.

Every pass deletes at most `batch_size` rows per table (short SQLite write locks) and writes a
`retention_runs` audit row whenever something was deleted. Protection rules apply regardless of policy:

* metric_points  — never rows not yet merged into rollups (id > rollup watermark), never rows of a source with an
                   open/acknowledged incident from `incident_protection_hours` before it opened
* received_events — (disabled by default: compliance evidence) never rows whose analytics are pending, never rows
                   of a source with an open incident (same window)
* anomalies      — only `cleared` anomalies whose incident is resolved (or none)
* audit_log / ingest_audit — disabled by default (compliance evidence); simple age cutoff when enabled
* perf_samples   — age cutoff
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, not_, or_, select
from sqlalchemy.orm import Session

from saas_backend.config import RetentionPolicy
from saas_backend.models.models import (Anomaly, AuditLog, IngestAudit, Incident, MetricPoint, PasswordResetToken,
                                        PerfSample, ReceivedEvent, RefreshToken, RetentionRun, RevokedToken)
from saas_backend.services.rollups import run_rollups, watermark

ACTIVE = ("open", "acknowledged")


def _protected_windows(db: Session, now: datetime, hours: float) -> list[tuple[str, str, datetime]]:
    """(tenant, source, keep_since) for every source involved in an open/acknowledged incident."""
    out = []
    for inc in db.scalars(select(Incident).where(Incident.status.in_(ACTIVE))).all():
        since = inc.opened_at - timedelta(hours=hours)
        for sid in json.loads(inc.source_ids_json or "[]"):
            out.append((inc.tenant_id, sid, since))
    return out


def _not_protected(model, windows):
    if not windows:
        return None
    return not_(or_(*[and_(model.tenant_id == t, model.source_id == s, model.event_time >= since)
                      for t, s, since in windows]))


def _delete_batch(db: Session, model, pk, conditions: list, batch: int) -> int:
    ids = select(pk).where(*[c for c in conditions if c is not None]).limit(batch)
    res = db.execute(delete(model).where(pk.in_(ids)).execution_options(synchronize_session=False))
    return res.rowcount or 0


def run_retention(db: Session, now: datetime, policy: RetentionPolicy) -> dict:
    windows = _protected_windows(db, now, policy.incident_protection_hours)
    wm = watermark(db)
    report: dict[str, dict] = {}

    def record(table: str, policy_text: str, cutoff: datetime | None, deleted: int, detail: dict | None = None):
        report[table] = {"policy": policy_text, "cutoff": cutoff.isoformat() + "Z" if cutoff else None,
                         "deleted": deleted, **(detail or {})}
        if deleted:
            db.add(RetentionRun(at=now, table_name=table, policy=policy_text, cutoff=cutoff, deleted=deleted,
                                detail=json.dumps(detail or {})))

    # metric_points (raw) -------------------------------------------------------------
    if policy.metric_points_hours > 0:
        cutoff = now - timedelta(hours=policy.metric_points_hours)
        n = _delete_batch(db, MetricPoint, MetricPoint.id,
                          [MetricPoint.event_time < cutoff, MetricPoint.id <= wm,
                           _not_protected(MetricPoint, windows)], policy.batch_size)
        record("metric_points", f"raw {policy.metric_points_hours:g}h after rollup", cutoff, n,
               {"rollup_watermark": wm, "protected_sources": len(windows)})
    else:
        record("metric_points", "disabled (keep forever)", None, 0)

    # received_events (compliance evidence) -------------------------------------------
    if policy.received_events_days > 0:
        cutoff = now - timedelta(days=policy.received_events_days)
        sub = select(ReceivedEvent.tenant_id, ReceivedEvent.event_id).where(
            ReceivedEvent.received_at < cutoff, ReceivedEvent.processed_at.is_not(None),
            *[c for c in [_not_protected(ReceivedEvent, windows)] if c is not None]).limit(policy.batch_size)
        keys = db.execute(sub).all()
        n = 0
        for t, e in keys:
            n += db.execute(delete(ReceivedEvent).where(ReceivedEvent.tenant_id == t,
                                                        ReceivedEvent.event_id == e)).rowcount or 0
        record("received_events", f"explicit {policy.received_events_days:g}d", cutoff, n)
    else:
        record("received_events", "disabled — compliance evidence (set SAAS_RETENTION_RECEIVED_EVENTS_DAYS)",
               None, 0)

    # anomalies ------------------------------------------------------------------------
    if policy.anomalies_days > 0:
        cutoff = now - timedelta(days=policy.anomalies_days)
        active_ids = select(Incident.id).where(Incident.status.in_(ACTIVE))
        n = _delete_batch(db, Anomaly, Anomaly.id,
                          [Anomaly.detected_at < cutoff, Anomaly.status == "cleared",
                           or_(Anomaly.incident_id.is_(None), Anomaly.incident_id.not_in(active_ids))],
                          policy.batch_size)
        record("anomalies", f"cleared & not in open incident, {policy.anomalies_days:g}d", cutoff, n)
    else:
        record("anomalies", "disabled (keep forever)", None, 0)

    # simple age-based tables -------------------------------------------------------------
    for table, model, ts, days, evidence in (
            ("audit_log", AuditLog, AuditLog.at, policy.audit_log_days, True),
            ("ingest_audit", IngestAudit, IngestAudit.at, policy.ingest_audit_days, True),
            ("perf_samples", PerfSample, PerfSample.at, policy.perf_samples_days, False)):
        if days > 0:
            cutoff = now - timedelta(days=days)
            n = _delete_batch(db, model, model.id, [ts < cutoff], policy.batch_size)
            record(table, f"{'explicit ' if evidence else ''}{days:g}d", cutoff, n)
        else:
            record(table, "disabled — compliance evidence" if evidence else "disabled (keep forever)", None, 0)

    # expired session artefacts: denylisted access tokens past expiry, expired refresh / reset tokens (> 1 day)
    grace = now - timedelta(days=1)
    n = db.execute(delete(RevokedToken).where(RevokedToken.expires_at < now)).rowcount or 0
    n += db.execute(delete(RefreshToken).where(RefreshToken.expires_at < grace)).rowcount or 0
    n += db.execute(delete(PasswordResetToken).where(PasswordResetToken.expires_at < grace)).rowcount or 0
    record("session_tokens", "expired tokens", now, n)
    db.commit()
    return report


def run_lifecycle(db: Session, now: datetime, policy: RetentionPolicy) -> dict:
    """Rollups first (so raw points become eligible), then retention."""
    rollups = {"merged_points": 0, "batches": 0}
    for _ in range(10):                        # bounded catch-up (e.g. first run on an existing database)
        r = run_rollups(db, now)
        rollups["merged_points"] += r["merged_points"]
        rollups["batches"] += 1
        rollups["watermark"] = r["watermark"]
        if not r.get("remaining"):
            break
    retention = run_retention(db, now, policy)
    return {"at": now.isoformat() + "Z", "rollups": rollups, "retention": retention}
