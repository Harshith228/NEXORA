"""Metadata ingestion: validate → tenant-bind → idempotent store → metrics → health → AIOps."""
from __future__ import annotations

import json
from datetime import datetime

from pydantic import ValidationError
import logging

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from saas_backend.ai_engine import detector
from saas_backend.correlation.engine import EVENT_SIGNALS, correlate, record_event_signal
from saas_backend.models.models import Collector, IngestAudit, MetricPoint, ReceivedEvent, Source
from saas_backend.services.health import evaluate_source, tenant_thresholds
from shared.contract import EgressPayload, canonical_json, parse_iso, sha256_hex

log = logging.getLogger("saas.ingest")

MAX_BATCH = 500
MAX_EVENT_BYTES = 8 * 1024
NUMERIC_METRICS = ("cpu_pct", "mem_pct", "disk_pct", "net_mbps", "latency_ms", "packet_loss_pct",
                   "app_response_ms", "auth_failures",
                   # schema 1.1 (only present in payloads from the customer-environment collector)
                   "err_count", "req_count", "db_conn_active", "db_conn_errors", "db_size_mb",
                   # schema 1.2 (real host I/O / network rates and per-window deltas)
                   "disk_read_mb_s", "disk_write_mb_s", "disk_iops", "net_pkts_in_s", "net_pkts_out_s",
                   "net_errors", "net_drops", "host_uptime_h")


class BadRequest(Exception):
    pass


def _naive(ts: str) -> datetime:
    return parse_iso(ts).replace(tzinfo=None)


def ingest_batch(db: Session, collector: Collector, body: bytes, now: datetime, stale_after_s: float,
                 max_event_bytes: int = MAX_EVENT_BYTES, process: bool = True) -> dict:
    """Two-phase ingestion.

    Phase 1 (durable acceptance): validate, de-duplicate and store every event with its SHA-256 evidence and the
    ingest audit row, then COMMIT. Only events committed here are reported as "accepted" - nothing is
    acknowledged before it is durable.
    Phase 2 (analytics): metric points, health, anomaly detection and correlation run after the commit. A failure
    here never loses or un-acknowledges an event: it stays `processed_at IS NULL` and the recovery job retries it.
    """
    try:
        doc = json.loads(body)
    except ValueError:
        raise BadRequest("body is not valid JSON")
    if not isinstance(doc, dict) or set(doc.keys()) != {"events"} or not isinstance(doc["events"], list):
        raise BadRequest('body must be exactly {"events": [...]}')
    if len(doc["events"]) > MAX_BATCH:
        raise BadRequest(f"batch larger than {MAX_BATCH}")

    results, counts = [], {"accepted": 0, "duplicate": 0, "rejected": 0}
    accepted: list[EgressPayload] = []
    for raw in doc["events"]:
        eid = raw.get("event_id") if isinstance(raw, dict) else None
        if not isinstance(raw, dict):
            results.append({"event_id": None, "status": "rejected", "reason": "event is not an object"})
            counts["rejected"] += 1
            continue
        canonical = canonical_json(raw)
        size = len(canonical.encode())
        if size > max_event_bytes:
            results.append({"event_id": eid if isinstance(eid, str) else None, "status": "rejected",
                            "reason": f"size: event is {size} bytes (limit {max_event_bytes})"})
            counts["rejected"] += 1
            continue
        sha = sha256_hex(canonical)          # hash of exactly what was received
        try:
            p = EgressPayload.model_validate(raw)
        except ValidationError as e:
            errs = "; ".join(f"{err['type']} at {'.'.join(map(str, err['loc']))}" for err in e.errors()[:5])
            results.append({"event_id": eid, "status": "rejected", "reason": f"schema: {errs}"})
            counts["rejected"] += 1
            continue
        if p.tenant_id != collector.tenant_id or p.collector_id != collector.id:
            results.append({"event_id": eid, "status": "rejected",
                            "reason": "identity: payload tenant/collector does not match authenticated collector"})
            counts["rejected"] += 1
            continue
        if db.get(ReceivedEvent, (p.tenant_id, p.event_id)) is not None:
            results.append({"event_id": eid, "status": "duplicate"})
            counts["duplicate"] += 1
            continue
        try:
            with db.begin_nested():
                db.add(ReceivedEvent(tenant_id=p.tenant_id, event_id=p.event_id, collector_id=p.collector_id,
                                     source_id=p.source_id, category=p.category, event_time=_naive(p.event_time),
                                     window_start=_naive(p.window_start), received_at=now,
                                     health_state=p.health_state, severity=p.severity, context_code=p.context_code,
                                     payload_json=canonical, payload_sha256=sha, processed_at=None,
                                     processing_attempts=0))
        except IntegrityError:
            results.append({"event_id": eid, "status": "duplicate"})
            counts["duplicate"] += 1
            continue
        accepted.append(p)
        results.append({"event_id": eid, "status": "accepted", "sha256": sha})
        counts["accepted"] += 1

    outcome = "ok" if counts["rejected"] == 0 else ("rejected" if counts["accepted"] == 0 else "partial")
    db.add(IngestAudit(tenant_id=collector.tenant_id, collector_id=collector.id, endpoint="/api/v1/ingest",
                       outcome=outcome, accepted=counts["accepted"], duplicates=counts["duplicate"],
                       rejected=counts["rejected"], request_bytes=len(body),
                       detail=json.dumps([r for r in results if r["status"] == "rejected"][:20])))
    db.commit()                                   # ---- durable acceptance point ----

    processing = {"processed": 0, "failed": 0}
    if process and accepted:
        processing = process_events(db, collector.tenant_id, accepted, now, stale_after_s)
    return {"accepted": counts["accepted"], "duplicates": counts["duplicate"], "rejected": counts["rejected"],
            "results": results, "processing": processing}


def _mark_done(db: Session, tenant_id: str, payloads: list[EgressPayload], now: datetime) -> None:
    ids = [p.event_id for p in payloads]
    db.query(ReceivedEvent).filter(ReceivedEvent.tenant_id == tenant_id, ReceivedEvent.event_id.in_(ids)) \
        .update({ReceivedEvent.processed_at: now, ReceivedEvent.processing_error: None,
                 ReceivedEvent.processing_attempts: ReceivedEvent.processing_attempts + 1},
                synchronize_session=False)


def _analyse(db: Session, tenant_id: str, payloads: list[EgressPayload], now: datetime, stale_after_s: float) -> None:
    thresholds = tenant_thresholds(db, tenant_id)
    touched: dict[str, Source] = {}
    for p in sorted(payloads, key=lambda x: x.event_time):        # analyse in event-time order
        src = _process(db, p, now, thresholds)
        if src is not None:
            touched[src.source_id] = src
    collectors: dict = {}
    for src in touched.values():
        col = collectors.setdefault(src.collector_id, db.get(Collector, src.collector_id))
        evaluate_source(db, src, col, thresholds, now, stale_after_s)
    _mark_done(db, tenant_id, payloads, now)


def process_events(db: Session, tenant_id: str, payloads: list[EgressPayload], now: datetime,
                   stale_after_s: float) -> dict:
    """Phase 2. One transaction for the batch; on failure fall back to one transaction per event so a single
    poisonous event cannot block the others. Failures are recorded and left for the recovery job."""
    try:
        _analyse(db, tenant_id, payloads, now, stale_after_s)
        db.commit()
        return {"processed": len(payloads), "failed": 0}
    except Exception:
        db.rollback()
        log.exception("analytics failed for a batch of %d event(s); retrying individually", len(payloads))
    done = failed = 0
    for p in payloads:
        try:
            _analyse(db, tenant_id, [p], now, stale_after_s)
            db.commit()
            done += 1
        except Exception as e:  # noqa: BLE001 - recorded, retried later
            db.rollback()
            db.query(ReceivedEvent).filter(ReceivedEvent.tenant_id == tenant_id,
                                           ReceivedEvent.event_id == p.event_id) \
                .update({ReceivedEvent.processing_attempts: ReceivedEvent.processing_attempts + 1,
                         ReceivedEvent.processing_error: f"{type(e).__name__}: {e}"[:300]},
                        synchronize_session=False)
            db.commit()
            failed += 1
    return {"processed": done, "failed": failed}


def reprocess_pending(db: Session, now: datetime, stale_after_s: float, max_attempts: int,
                      limit: int = 200) -> dict:
    """Recovery job: re-run phase 2 for durably stored events whose analytics did not complete.
    Events that failed `max_attempts` times are left in place (dead-lettered) and reported, never deleted."""
    rows = db.scalars(select(ReceivedEvent).where(ReceivedEvent.processed_at.is_(None),
                                                  ReceivedEvent.processing_attempts < max_attempts)
                      .order_by(ReceivedEvent.event_time).limit(limit)).all()
    by_tenant: dict[str, list[EgressPayload]] = {}
    for r in rows:
        by_tenant.setdefault(r.tenant_id, []).append(EgressPayload.model_validate_json(r.payload_json))
    out = {"picked": len(rows), "processed": 0, "failed": 0}
    for tenant_id, payloads in by_tenant.items():
        res = process_events(db, tenant_id, payloads, now, stale_after_s)
        out["processed"] += res["processed"]
        out["failed"] += res["failed"]
    out["dead_lettered"] = db.scalar(select(func.count()).select_from(ReceivedEvent).where(
        ReceivedEvent.processed_at.is_(None), ReceivedEvent.processing_attempts >= max_attempts))
    return out


def _process(db: Session, p: EgressPayload, now: datetime, thresholds: dict) -> Source | None:
    if p.category != "metrics":
        # schema 1.1: locally detected service/database/auth events become correlated evidence (counts only).
        # schema 1.0 summaries/alerts are stored as received events exactly as before.
        if p.schema_version in ("1.1", "1.2") and p.context_code in EVENT_SIGNALS:
            count = p.context_params.get("count", 1)
            record_event_signal(db, p.tenant_id, p.source_id, p.collector_id, p.context_code,
                                int(count) if isinstance(count, (int, float)) else 1, p.severity,
                                _naive(p.event_time), now)
        return None
    et = _naive(p.event_time)
    ws = _naive(p.window_start)
    src = db.get(Source, (p.tenant_id, p.source_id))
    if src is None:
        src = Source(tenant_id=p.tenant_id, source_id=p.source_id, collector_id=p.collector_id, role=p.source_role,
                     first_seen=now, health_state="excellent", latest_metrics_json="{}")
        db.add(src)
    if p.data_origin is not None:           # REAL / SYNTHETIC label; a source that reported both is HYBRID
        if src.data_origin is None:
            src.data_origin = p.data_origin
        elif src.data_origin != p.data_origin:
            src.data_origin = "hybrid"
    m = p.metrics.model_dump(exclude_none=True)
    # Out-of-order handling: an older event never overwrites the latest known state.
    if src.last_event_time is None or et >= src.last_event_time:
        src.last_event_time = et
        src.latest_metrics_json = json.dumps(m)
        src.reported_health = p.health_state
    src.last_received_at = now
    db.flush()
    for metric in NUMERIC_METRICS:
        if metric not in m:
            continue
        point = MetricPoint(tenant_id=p.tenant_id, source_id=p.source_id, metric=metric, value=float(m[metric]),
                            event_time=et)
        db.add(point)
        db.flush()
        anomaly, _ = detector.evaluate(db, point, ws, now, thresholds)
        if anomaly is not None:
            correlate(db, anomaly, p.collector_id, now)
    return src
