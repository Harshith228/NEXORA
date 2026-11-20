"""Hourly and daily metric rollups.

Exactly-once aggregation via a point-id watermark (`rollup_state.last_point_id`):

* each run reads only metric_points with  last_point_id < id <= upper  (bounded batch),
* groups them by (tenant, source, metric, hour) and MERGES the deltas into `metric_rollups`
  (count += n, sum += s, min = MIN(min, m), max = MAX(max, M)) for both the hour and the day bucket,
* advances the watermark to `upper` in the same transaction.

Because every point is merged exactly once, re-running never double counts, late / out-of-order points
(e.g. delivered after an outage) land in the correct historical bucket, and rollups never need the raw history
again — raw retention cannot corrupt them. Correctness relies on committed ids being monotonic, which holds for
SQLite (single writer). A PostgreSQL migration must revisit this (e.g. per-bucket recompute or a staging table).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from saas_backend.models.models import MetricPoint, MetricRollup, RollupState

STATE_NAME = "metric_rollups"
GRANULARITIES = ("hour", "day")

_DELTA_SQL = text("""
    SELECT tenant_id, source_id, metric,
           strftime('%Y-%m-%d %H:00:00', event_time) AS hour_bucket,
           COUNT(*) AS n, SUM(value) AS s, MIN(value) AS mn, MAX(value) AS mx,
           SUM(CASE WHEN is_anomalous THEN 1 ELSE 0 END) AS anom
    FROM metric_points
    WHERE id > :lo AND id <= :hi
    GROUP BY tenant_id, source_id, metric, hour_bucket
""")


def watermark(db: Session) -> int:
    st = db.get(RollupState, STATE_NAME)
    return st.last_point_id if st else 0


def _merge(db: Session, rows: list[dict], now: datetime) -> None:
    if not rows:
        return
    stmt = sqlite_insert(MetricRollup)
    stmt = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "source_id", "metric", "granularity", "bucket_start"],
        set_={
            "count": MetricRollup.count + stmt.excluded.count,
            "sum": MetricRollup.sum + stmt.excluded.sum,
            "min": func.min(MetricRollup.min, stmt.excluded.min),       # SQLite scalar MIN(a, b)
            "max": func.max(MetricRollup.max, stmt.excluded.max),
            "anomalous_count": MetricRollup.anomalous_count + stmt.excluded.anomalous_count,
            "computed_at": stmt.excluded.computed_at,
        })
    db.execute(stmt, [{**r, "computed_at": now} for r in rows])


def run_rollups(db: Session, now: datetime, batch_points: int = 50_000) -> dict:
    """Merge the next batch of not-yet-rolled points. Safe to call repeatedly; returns what was merged."""
    st = db.get(RollupState, STATE_NAME)
    if st is None:
        st = RollupState(name=STATE_NAME, last_point_id=0, updated_at=now)
        db.add(st)
        db.flush()
    lo = st.last_point_id
    max_id = db.scalar(select(func.max(MetricPoint.id)))
    if not max_id or max_id <= lo:
        db.commit()
        return {"merged_points": 0, "watermark": lo, "hour_buckets": 0, "day_buckets": 0}
    hi = min(max_id, lo + batch_points)
    deltas = db.execute(_DELTA_SQL, {"lo": lo, "hi": hi}).mappings().all()
    hours, days = [], defaultdict(lambda: {"count": 0, "sum": 0.0, "min": None, "max": None, "anomalous_count": 0})
    merged = 0
    for d in deltas:
        hb = datetime.strptime(d["hour_bucket"], "%Y-%m-%d %H:%M:%S")
        hours.append({"tenant_id": d["tenant_id"], "source_id": d["source_id"], "metric": d["metric"],
                      "granularity": "hour", "bucket_start": hb, "count": d["n"], "sum": float(d["s"]),
                      "min": float(d["mn"]), "max": float(d["mx"]), "anomalous_count": int(d["anom"] or 0)})
        key = (d["tenant_id"], d["source_id"], d["metric"], hb.replace(hour=0))
        agg = days[key]
        agg["count"] += d["n"]
        agg["sum"] += float(d["s"])
        agg["min"] = float(d["mn"]) if agg["min"] is None else min(agg["min"], float(d["mn"]))
        agg["max"] = float(d["mx"]) if agg["max"] is None else max(agg["max"], float(d["mx"]))
        agg["anomalous_count"] += int(d["anom"] or 0)
        merged += d["n"]
    day_rows = [{"tenant_id": t, "source_id": s, "metric": m, "granularity": "day", "bucket_start": b, **v}
                for (t, s, m, b), v in days.items()]
    _merge(db, hours, now)
    _merge(db, day_rows, now)
    st.last_point_id = hi
    st.updated_at = now
    db.commit()                       # deltas + watermark are one atomic step -> exactly once
    return {"merged_points": merged, "watermark": hi, "hour_buckets": len(hours), "day_buckets": len(day_rows),
            "remaining": max(0, max_id - hi)}


def query_rollups(db: Session, tenant_id: str, metric: str, granularity: str, since: datetime,
                  source_id: str | None = None) -> list[MetricRollup]:
    q = select(MetricRollup).where(MetricRollup.tenant_id == tenant_id, MetricRollup.metric == metric,
                                   MetricRollup.granularity == granularity, MetricRollup.bucket_start >= since)
    if source_id:
        q = q.where(MetricRollup.source_id == source_id)
    return list(db.scalars(q.order_by(MetricRollup.bucket_start)).all())


def floor_bucket(dt: datetime, granularity: str) -> datetime:
    dt = dt.replace(minute=0, second=0, microsecond=0)
    return dt.replace(hour=0) if granularity == "day" else dt


def since_for(now: datetime, granularity: str, periods: int) -> datetime:
    step = timedelta(hours=1) if granularity == "hour" else timedelta(days=1)
    return floor_bucket(now, granularity) - step * (periods - 1)
