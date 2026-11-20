"""Cross-tenant fleet analytics for platform operators.

All aggregation happens in SQL (COUNT / AVG / MAX with GROUP BY) — raw metric points are never loaded into Python.
Data source by window length:
  window <= RAW_MAX_MINUTES    -> metric_points       (index ix_mp_tenant_metric_time: tenant, metric, event_time)
  window <= ROLLUP_HOUR_MAX    -> metric_rollups hour (index ix_rollup_query)
  longer                       -> metric_rollups day
Rollup averages are weighted correctly: SUM(sum) / SUM(count), never an average of averages.
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from saas_backend.models.models import Collector, Incident, MetricPoint, MetricRollup, ReceivedEvent, Source, Tenant
from saas_backend.services.health import summarise
from shared.contract import METRIC_LABELS, METRIC_UNITS

RAW_MAX_MINUTES = 120
ROLLUP_HOUR_MAX_MINUTES = 14 * 24 * 60
MAX_WINDOW_MINUTES = 90 * 24 * 60
INFRA_METRICS = ("cpu_pct", "mem_pct", "disk_pct", "latency_ms", "packet_loss_pct")
DEFAULT_ENVIRONMENT = "production"


@dataclass
class FleetFilter:
    tenant_ids: list[str] = field(default_factory=list)
    region: str | None = None
    environment: str | None = None
    minutes: int = 60
    include_suspended: bool = False


def environment_of(t: Tenant) -> str:
    try:
        env = json.loads(t.settings_json or "{}").get("environment")
    except ValueError:
        env = None
    return str(env) if env else DEFAULT_ENVIRONMENT


def resolve_tenants(db: Session, f: FleetFilter) -> list[Tenant]:
    q = select(Tenant).order_by(Tenant.id)
    if f.tenant_ids:
        q = q.where(Tenant.id.in_(f.tenant_ids))
    if f.region:
        q = q.where(Tenant.region == f.region)
    if not f.include_suspended:
        q = q.where(Tenant.status == "active")
    tenants = list(db.scalars(q).all())
    if f.environment:
        tenants = [t for t in tenants if environment_of(t) == f.environment]
    return tenants


def facets(db: Session) -> dict:
    ts = db.scalars(select(Tenant).order_by(Tenant.id)).all()
    return {"tenants": [{"id": t.id, "name": t.name, "status": t.status} for t in ts],
            "regions": sorted({t.region for t in ts}),
            "environments": sorted({environment_of(t) for t in ts})}


def data_source(minutes: int) -> str:
    if minutes <= RAW_MAX_MINUTES:
        return "raw"
    return "rollup_hour" if minutes <= ROLLUP_HOUR_MAX_MINUTES else "rollup_day"


def _window_start(now: datetime, minutes: int, source: str) -> datetime:
    since = now - timedelta(minutes=minutes)
    if source == "rollup_hour":
        return since.replace(minute=0, second=0, microsecond=0)
    if source == "rollup_day":
        return since.replace(hour=0, minute=0, second=0, microsecond=0)
    return since


# ------------------------------------------------------------------ building blocks (all SQL-aggregated)
def collector_states(db: Session, tenant_ids: list[str], now: datetime) -> dict[str, dict]:
    from saas_backend.api.insights_routes import _collector_health      # reuse the existing degraded logic
    out: dict[str, dict] = {t: {"total": 0, "online": 0, "degraded": 0, "offline": 0, "registered": 0}
                            for t in tenant_ids}
    if not tenant_ids:
        return out
    for c in db.scalars(select(Collector).where(Collector.tenant_id.in_(tenant_ids))).all():
        status = "revoked" if c.revoked_at else _collector_health(c, now)[0]
        row = out[c.tenant_id]
        if status == "revoked":
            continue                                          # revoked collectors are not part of the fleet
        row["total"] += 1
        row[status] += 1
    return out


def incident_counts(db: Session, tenant_ids: list[str], since: datetime) -> dict[str, dict]:
    out = {t: {"active": 0, "critical": 0, "warning": 0, "info": 0, "opened_in_window": 0, "resolved_in_window": 0}
           for t in tenant_ids}
    if not tenant_ids:
        return out
    active = db.execute(select(Incident.tenant_id, Incident.severity, func.count())
                        .where(Incident.tenant_id.in_(tenant_ids), Incident.status.in_(("open", "acknowledged")))
                        .group_by(Incident.tenant_id, Incident.severity)).all()
    for tid, sev, n in active:
        out[tid]["active"] += n
        out[tid][sev if sev in ("critical", "warning", "info") else "info"] += n
    window = db.execute(select(Incident.tenant_id,
                               func.sum(case((Incident.opened_at >= since, 1), else_=0)),
                               func.sum(case((Incident.resolved_at >= since, 1), else_=0)))
                        .where(Incident.tenant_id.in_(tenant_ids)).group_by(Incident.tenant_id)).all()
    for tid, opened, resolved in window:
        out[tid]["opened_in_window"], out[tid]["resolved_in_window"] = int(opened or 0), int(resolved or 0)
    return out


def ingestion(db: Session, tenant_ids: list[str], since: datetime, minutes: int) -> dict[str, dict]:
    out = {t: {"events": 0, "per_minute": 0.0, "avg_delay_s": None} for t in tenant_ids}
    if not tenant_ids:
        return out
    delay = (func.julianday(ReceivedEvent.received_at) - func.julianday(ReceivedEvent.event_time)) * 86400.0
    rows = db.execute(select(ReceivedEvent.tenant_id, func.count(), func.avg(delay))
                      .where(ReceivedEvent.tenant_id.in_(tenant_ids), ReceivedEvent.received_at >= since)
                      .group_by(ReceivedEvent.tenant_id)).all()
    for tid, n, d in rows:
        out[tid] = {"events": int(n), "per_minute": round(n / max(minutes, 1), 2),
                    "avg_delay_s": round(float(d), 3) if d is not None else None}
    return out


def health(db: Session, tenant_ids: list[str]) -> dict[str, dict]:
    by_tenant: dict[str, list[Source]] = defaultdict(list)
    if tenant_ids:
        for s in db.scalars(select(Source).where(Source.tenant_id.in_(tenant_ids))).all():
            by_tenant[s.tenant_id].append(s)
    return {t: {**summarise(by_tenant.get(t, [])), "sources": len(by_tenant.get(t, []))} for t in tenant_ids}


def metric_aggregates(db: Session, tenant_ids: list[str], now: datetime, minutes: int,
                      metrics: tuple[str, ...] = INFRA_METRICS) -> dict:
    """{'source', 'since', 'per_tenant': {tid: {metric: {avg, max, samples}}}, 'fleet': {metric: {...}}}"""
    source = data_source(minutes)
    since = _window_start(now, minutes, source)
    per: dict[str, dict] = {t: {} for t in tenant_ids}
    if tenant_ids:
        if source == "raw":
            rows = db.execute(select(MetricPoint.tenant_id, MetricPoint.metric, func.sum(MetricPoint.value),
                                     func.count(), func.max(MetricPoint.value))
                              .where(MetricPoint.tenant_id.in_(tenant_ids), MetricPoint.metric.in_(metrics),
                                     MetricPoint.event_time >= since)
                              .group_by(MetricPoint.tenant_id, MetricPoint.metric)).all()
        else:
            gran = "hour" if source == "rollup_hour" else "day"
            rows = db.execute(select(MetricRollup.tenant_id, MetricRollup.metric, func.sum(MetricRollup.sum),
                                     func.sum(MetricRollup.count), func.max(MetricRollup.max))
                              .where(MetricRollup.tenant_id.in_(tenant_ids), MetricRollup.metric.in_(metrics),
                                     MetricRollup.granularity == gran, MetricRollup.bucket_start >= since)
                              .group_by(MetricRollup.tenant_id, MetricRollup.metric)).all()
        for tid, metric, total, n, mx in rows:
            per[tid][metric] = {"sum": float(total), "count": int(n), "max": float(mx)}
    fleet = {}
    for m in metrics:
        parts = [per[t][m] for t in tenant_ids if m in per[t]]
        n = sum(p["count"] for p in parts)
        fleet[m] = {"label": METRIC_LABELS[m], "unit": METRIC_UNITS[m],
                    "avg": round(sum(p["sum"] for p in parts) / n, 4) if n else None,
                    "max": max((p["max"] for p in parts), default=None), "samples": n}
    per_out = {t: {m: {"avg": round(v["sum"] / v["count"], 4) if v["count"] else None, "max": v["max"],
                       "samples": v["count"]} for m, v in per[t].items()} for t in tenant_ids}
    return {"source": source, "since": since, "per_tenant": per_out, "fleet": fleet}


# ------------------------------------------------------------------ public API
def summary(db: Session, f: FleetFilter, now: datetime) -> dict:
    tenants = resolve_tenants(db, f)
    tids = [t.id for t in tenants]
    since = now - timedelta(minutes=f.minutes)
    cols = collector_states(db, tids, now)
    inc = incident_counts(db, tids, since)
    ing = ingestion(db, tids, since, f.minutes)
    hl = health(db, tids)
    healthy = [t for t in tids if hl[t]["sources"] > 0 and hl[t]["state"] in ("excellent", "good")
               and hl[t]["stale_sources"] == 0 and cols[t]["offline"] == 0]
    total_events = sum(v["events"] for v in ing.values())
    return {
        "window_minutes": f.minutes,
        "tenants": {"total": len(tids), "healthy_environments": len(healthy),
                    "with_issues": len(tids) - len(healthy)},
        "collectors": {k: sum(c[k] for c in cols.values()) for k in ("total", "online", "degraded", "offline",
                                                                     "registered")},
        "incidents": {"active": sum(i["active"] for i in inc.values()),
                      "critical": sum(i["critical"] for i in inc.values()),
                      "opened_in_window": sum(i["opened_in_window"] for i in inc.values())},
        "ingestion": {"events": total_events, "per_minute": round(total_events / max(f.minutes, 1), 2)},
        "sources": sum(h["sources"] for h in hl.values()),
        "facets": facets(db),
    }


def tenant_comparison(db: Session, f: FleetFilter, now: datetime) -> dict:
    tenants = resolve_tenants(db, f)
    tids = [t.id for t in tenants]
    since = now - timedelta(minutes=f.minutes)
    cols, inc, ing, hl = (collector_states(db, tids, now), incident_counts(db, tids, since),
                          ingestion(db, tids, since, f.minutes), health(db, tids))
    perf = metric_aggregates(db, tids, now, f.minutes, ("cpu_pct", "mem_pct", "latency_ms", "packet_loss_pct"))
    rows = []
    for t in tenants:
        c = cols[t.id]
        rows.append({
            "tenant_id": t.id, "name": t.name, "region": t.region, "environment": environment_of(t),
            "status": t.status, "health": hl[t.id], "incidents": inc[t.id],
            "collectors": {**c, "availability_pct": round(100 * (c["online"] + c["degraded"]) / c["total"], 1)
                           if c["total"] else None},
            "ingestion": ing[t.id],
            "performance": {m: v["avg"] for m, v in perf["per_tenant"][t.id].items()},
            "performance_max": {m: v["max"] for m, v in perf["per_tenant"][t.id].items()},
        })
    return {"window_minutes": f.minutes, "data_source": perf["source"], "tenants": rows}


def infrastructure(db: Session, f: FleetFilter, now: datetime) -> dict:
    tenants = resolve_tenants(db, f)
    agg = metric_aggregates(db, [t.id for t in tenants], now, f.minutes)
    return {"window_minutes": f.minutes, "data_source": agg["source"],
            "since": agg["since"].replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z"),
            "fleet": agg["fleet"],
            "per_tenant": [{"tenant_id": t.id, "name": t.name, "metrics": agg["per_tenant"][t.id]} for t in tenants]}


def trends(db: Session, f: FleetFilter, metric: str, now: datetime) -> dict:
    tenants = resolve_tenants(db, f)
    tids = [t.id for t in tenants]
    source = data_source(f.minutes)
    since = _window_start(now, f.minutes, source)
    rows = []
    if tids:
        if source == "raw":
            bucket = func.strftime("%Y-%m-%d %H:%M:00", MetricPoint.event_time)
            rows = db.execute(select(MetricPoint.tenant_id, bucket, func.sum(MetricPoint.value), func.count(),
                                     func.max(MetricPoint.value))
                              .where(MetricPoint.tenant_id.in_(tids), MetricPoint.metric == metric,
                                     MetricPoint.event_time >= since)
                              .group_by(MetricPoint.tenant_id, bucket)).all()
        else:
            gran = "hour" if source == "rollup_hour" else "day"
            rows = db.execute(select(MetricRollup.tenant_id, MetricRollup.bucket_start, func.sum(MetricRollup.sum),
                                     func.sum(MetricRollup.count), func.max(MetricRollup.max))
                              .where(MetricRollup.tenant_id.in_(tids), MetricRollup.metric == metric,
                                     MetricRollup.granularity == gran, MetricRollup.bucket_start >= since)
                              .group_by(MetricRollup.tenant_id, MetricRollup.bucket_start)).all()
    buckets: dict[int, dict] = {}
    fleet_acc: dict[int, list] = defaultdict(lambda: [0.0, 0, None])
    for tid, b, total, n, mx in rows:
        dt = b if isinstance(b, datetime) else datetime.strptime(str(b)[:19], "%Y-%m-%d %H:%M:%S")
        t = int(dt.replace(tzinfo=timezone.utc).timestamp() * 1000)
        buckets.setdefault(t, {"t": t})[tid] = round(total / n, 4)
        acc = fleet_acc[t]
        acc[0] += total
        acc[1] += n
        acc[2] = mx if acc[2] is None else max(acc[2], mx)
    for t, (total, n, mx) in fleet_acc.items():
        buckets[t]["fleet"] = round(total / n, 4)
        buckets[t]["fleet_max"] = mx
    return {"metric": metric, "label": METRIC_LABELS[metric], "unit": METRIC_UNITS[metric], "data_source": source,
            "bucket": {"raw": "minute", "rollup_hour": "hour", "rollup_day": "day"}[source],
            "window_minutes": f.minutes, "series": [{"tenant_id": t.id, "name": t.name} for t in tenants],
            "points": [buckets[k] for k in sorted(buckets)]}
