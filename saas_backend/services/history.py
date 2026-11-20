"""Metric history for charts: one endpoint, any window from 1 minute to 30 days.

Resolution is chosen so a chart never receives more than ~`max_points` buckets per series:
  * raw          window <= 2 h and inside the raw-retention horizon: every point (1 s resolution)
  * <n>s bucket  window inside the raw-retention horizon: raw points averaged into fixed buckets (SQL GROUP BY)
  * hour / day   older or longer windows: the hourly / daily rollups (count-weighted mean = sum / count)
A bucket is flagged anomalous if any raw point in it was. Values are never invented: empty buckets are simply
absent, and `data_from` tells the UI where recorded history begins so it can say so instead of drawing gaps.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, literal_column, select
from sqlalchemy.orm import Session

from saas_backend.database.db import utcnow
from saas_backend.models.models import MetricPoint, MetricRollup

MAX_MINUTES = 30 * 24 * 60
RAW_MAX_MINUTES = 120
BUCKETS_S = (5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600)


def _ms(dt: datetime) -> int:
    return int(dt.replace(tzinfo=timezone.utc).timestamp() * 1000)


def _from_ms(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).replace(tzinfo=None)


def resolve_window(minutes: int, before_ms: int | None, now: datetime) -> tuple[int, datetime, datetime]:
    minutes = max(1, min(int(minutes), MAX_MINUTES))
    end = min(_from_ms(before_ms), now) if before_ms else now
    return minutes, end - timedelta(minutes=minutes), end


def choose_resolution(minutes: int, since: datetime, now: datetime, raw_hours: float, max_points: int) -> tuple[str, int]:
    raw_horizon = now - timedelta(hours=raw_hours) if raw_hours > 0 else datetime.min
    if since >= raw_horizon - timedelta(minutes=1):
        if minutes <= RAW_MAX_MINUTES:
            return "raw", 1
        span_s = minutes * 60
        for b in BUCKETS_S:
            if span_s / b <= max_points:
                return f"{b}s", b
        return "3600s", 3600
    return ("hour", 3600) if minutes <= 14 * 24 * 60 else ("day", 86400)


def metric_history(db: Session, tenant_id: str, metric: str, minutes: int, source_id: str | None,
                   before_ms: int | None, raw_hours: float, max_points: int = 600) -> dict:
    now = utcnow()
    minutes, since, end = resolve_window(minutes, before_ms, now)
    max_points = max(60, min(int(max_points), 2000))
    resolution, bucket_s = choose_resolution(minutes, since, now, raw_hours, max_points)
    buckets: dict[int, dict] = {}
    srcs: list[str] = []

    def put(t_ms: int, sid: str, value: float, anomalous: bool):
        b = buckets.setdefault(t_ms, {"t": t_ms})
        b[sid] = round(value, 3) if value is not None else None
        if anomalous:
            b.setdefault("_anomalous", []).append(sid)
        if sid not in srcs:
            srcs.append(sid)

    if resolution == "raw":
        q = select(MetricPoint.source_id, MetricPoint.value, MetricPoint.event_time, MetricPoint.is_anomalous).where(
            MetricPoint.tenant_id == tenant_id, MetricPoint.metric == metric,
            MetricPoint.event_time >= since, MetricPoint.event_time <= end)
        if source_id:
            q = q.where(MetricPoint.source_id == source_id)
        for r in db.execute(q.order_by(MetricPoint.event_time)).all():
            put(_ms(r.event_time) // 1000 * 1000, r.source_id, r.value, bool(r.is_anomalous))
    elif resolution.endswith("s"):
        # integer bucket index; bucket_s comes from the fixed BUCKETS_S whitelist (never from user input)
        bucket = literal_column(f"(CAST(strftime('%s', metric_points.event_time) AS INTEGER) / {int(bucket_s)})").label("b")
        q = select(MetricPoint.source_id, bucket, func.avg(MetricPoint.value).label("v"),
                   func.max(MetricPoint.is_anomalous).label("a")).where(
            MetricPoint.tenant_id == tenant_id, MetricPoint.metric == metric,
            MetricPoint.event_time >= since, MetricPoint.event_time <= end)
        if source_id:
            q = q.where(MetricPoint.source_id == source_id)
        for r in db.execute(q.group_by(MetricPoint.source_id, bucket).order_by(bucket)).all():
            put(int(r.b) * bucket_s * 1000, r.source_id, r.v, bool(r.a))
    else:
        start = since.replace(minute=0, second=0, microsecond=0)
        if resolution == "day":
            start = start.replace(hour=0)
        q = select(MetricRollup).where(MetricRollup.tenant_id == tenant_id, MetricRollup.metric == metric,
                                       MetricRollup.granularity == resolution, MetricRollup.bucket_start >= start,
                                       MetricRollup.bucket_start <= end)
        if source_id:
            q = q.where(MetricRollup.source_id == source_id)
        for r in db.scalars(q.order_by(MetricRollup.bucket_start)).all():
            if r.count:
                put(_ms(r.bucket_start), r.source_id, r.sum / r.count, (r.anomalous_count or 0) > 0)

    # where recorded history begins (raw points or rollups), so the UI can explain short histories honestly
    def first(model, col, extra):
        q = select(func.min(col)).where(model.tenant_id == tenant_id, model.metric == metric, *extra)
        if source_id:
            q = q.where(model.source_id == source_id)
        return db.scalar(q)
    candidates = [first(MetricPoint, MetricPoint.event_time, []),
                  first(MetricRollup, MetricRollup.bucket_start, [MetricRollup.granularity == "hour"])]
    data_from = min([c for c in candidates if c is not None], default=None)
    return {"minutes": minutes, "start": _ms(since), "end": _ms(end), "resolution": resolution,
            "bucket_seconds": bucket_s, "live": before_ms is None or end >= now - timedelta(seconds=5),
            "data_from": _ms(data_from) if data_from else None,
            "sources": srcs, "points": [buckets[k] for k in sorted(buckets)]}

