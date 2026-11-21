"""Alert rule engine and alert lifecycle.

Incidents vs alerts: incidents (correlation/engine.py) describe operational problems; alerts are notification-
worthy occurrences produced by RULES. This module only READS incidents/collectors/metric points — it never
creates or modifies an incident, so notification retries can never duplicate incidents.

Evaluation is level-triggered on every maintenance tick:
  metric rules  — SQL AVG(value) per source over `window_s`, compared with `threshold` (gt/gte/lt/lte)
  event rules   — collector_offline | critical_incident | security_incident (current state)
Lifecycle per (rule, tenant, subject) = dedup_key; the database allows only ONE unresolved alert per key.
  condition true, alert open        -> de-duplicate (fire_count++, last_fired_at, observed value)
  condition true, recently resolved -> within cooldown: auto-resolved -> silent reopen; manually resolved -> hold
  condition true, maintenance window-> stored as `suppressed` (no notifications); un-suppressed when it ends
  condition true, otherwise         -> new alert + durable notification deliveries (same transaction)
  condition false / gone            -> auto-resolve
History is written to the audit log (alert_fired / alert_acknowledged / ... ).
"""
from __future__ import annotations

import json
import operator
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from saas_backend.models.models import Alert, AlertRule, AuditLog, Collector, Incident, MetricPoint, Tenant
from saas_backend.services.notifications import (PLATFORM_SCOPE, active_maintenance, load_prefs,
                                                 plan_notifications)
from shared.contract import METRIC_LABELS, METRIC_UNITS

METRIC_RULE_METRICS = ("cpu_pct", "mem_pct", "disk_pct", "packet_loss_pct", "latency_ms", "app_response_ms",
                       "net_mbps",
                       # contract 1.2 (real hosts): rates and per-window deltas
                       "disk_read_mb_s", "disk_write_mb_s", "disk_iops", "net_pkts_in_s", "net_pkts_out_s",
                       "net_errors", "net_drops")
EVENT_TYPES = {"collector_offline": "collector", "critical_incident": "incident", "security_incident": "security"}
CONDITIONS = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
COND_TEXT = {"gt": ">", "gte": "≥", "lt": "<", "lte": "≤"}
OPEN = ("firing", "acknowledged", "suppressed")

DEFAULT_RULES = [
    dict(name="Critical incident opened", kind="event", event_type="critical_incident", severity="critical",
         window_s=60, cooldown_s=600, description="Any open critical incident needs attention."),
    dict(name="Collector offline", kind="event", event_type="collector_offline", severity="critical",
         window_s=60, cooldown_s=600, description="A collector stopped sending heartbeats (telemetry gap)."),
    dict(name="Security incident", kind="event", event_type="security_incident", severity="critical",
         window_s=60, cooldown_s=900, description="Repeated authentication failures were correlated into an incident."),
    dict(name="CPU sustained high", kind="metric", metric="cpu_pct", condition="gt", threshold=90, severity="warning",
         window_s=300, cooldown_s=900, description="5-minute average CPU above 90%."),
    dict(name="Memory sustained high", kind="metric", metric="mem_pct", condition="gt", threshold=90,
         severity="warning", window_s=300, cooldown_s=900, description="5-minute average memory above 90%."),
    dict(name="Disk nearly full", kind="metric", metric="disk_pct", condition="gt", threshold=90, severity="warning",
         window_s=600, cooldown_s=3600, description="10-minute average disk utilisation above 90%."),
    dict(name="Packet loss", kind="metric", metric="packet_loss_pct", condition="gt", threshold=2, severity="warning",
         window_s=120, cooldown_s=600, description="2-minute average packet loss above 2%."),
    dict(name="Application latency", kind="metric", metric="app_response_ms", condition="gt", threshold=2000,
         severity="warning", window_s=120, cooldown_s=600, description="2-minute average response time above 2 s."),
]


def new_id(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(4).upper()}"


def category_of(rule: AlertRule) -> str:
    return "metric" if rule.kind == "metric" else EVENT_TYPES.get(rule.event_type, "incident")


def seed_default_rules(db: Session, now: datetime) -> None:
    if db.scalar(select(func.count()).select_from(AlertRule)):
        return
    for spec in DEFAULT_RULES:
        r = dict(spec)                                   # never mutate the module-level defaults
        db.add(AlertRule(id=new_id("RULE"), tenant_id=None, created_by="system", created_at=now, enabled=True,
                         condition=r.pop("condition", "gt"), threshold=r.pop("threshold", None), **r))


def _audit(db: Session, tenant_id: str, action: str, alert: Alert, actor: str = "alert-engine", **detail) -> None:
    db.add(AuditLog(actor=actor, tenant_id=tenant_id, action=action, target=alert.id,
                    detail=json.dumps({"rule_id": alert.rule_id, "dedup_key": alert.dedup_key, **detail})))


@dataclass
class Hit:
    subject: str
    title: str
    summary: str
    source_id: str | None = None
    collector_id: str | None = None
    incident_id: str | None = None
    metric: str | None = None
    observed: float | None = None


def _fmt(metric: str, v: float) -> str:
    u = METRIC_UNITS.get(metric, "")
    return f"{v:.1f}%" if u == "%" else f"{v:,.0f} ms" if u == "ms" else f"{v:g}"


def evaluate(db: Session, rule: AlertRule, tenant_id: str, now: datetime) -> tuple[list[Hit], set[str] | None]:
    """Returns (hits, clear_subjects). clear_subjects=None means 'every open alert not in hits is clear'."""
    if rule.kind == "metric":
        if rule.threshold is None or rule.condition not in CONDITIONS:
            return [], set()                             # misconfigured rule: never fire, never crash the engine
        since = now - timedelta(seconds=rule.window_s)
        rows = db.execute(select(MetricPoint.source_id, func.avg(MetricPoint.value), func.count())
                          .where(MetricPoint.tenant_id == tenant_id, MetricPoint.metric == rule.metric,
                                 MetricPoint.event_time >= since)
                          .group_by(MetricPoint.source_id)).all()
        hits, clear = [], set()
        cmp_ = CONDITIONS[rule.condition]
        label = METRIC_LABELS.get(rule.metric, rule.metric)
        for sid, avg, n in rows:
            if cmp_(avg, rule.threshold):
                hits.append(Hit(sid, f"{label} {COND_TEXT[rule.condition]} {_fmt(rule.metric, rule.threshold)} on {sid}",
                                f"{label} averaged {_fmt(rule.metric, avg)} over the last {rule.window_s // 60 or 1} min "
                                f"on source {sid} ({n} samples; threshold {COND_TEXT[rule.condition]} "
                                f"{_fmt(rule.metric, rule.threshold)}).", source_id=sid, metric=rule.metric,
                                observed=round(float(avg), 3)))
            else:
                clear.add(sid)
        return hits, clear                     # sources without data in the window keep their state
    if rule.event_type == "collector_offline":
        cols = db.scalars(select(Collector).where(Collector.tenant_id == tenant_id, Collector.status == "offline",
                                                  Collector.revoked_at.is_(None))).all()
        return [Hit(c.id, f"Collector {c.id} offline", f"No heartbeat from collector {c.id}: "
                    f"{c.status_reason or 'heartbeat timeout'}. Sources behind it have no current telemetry.",
                    collector_id=c.id) for c in cols], None
    q = select(Incident).where(Incident.tenant_id == tenant_id, Incident.status.in_(("open", "acknowledged")))
    q = q.where(Incident.severity == "critical") if rule.event_type == "critical_incident" else \
        q.where(Incident.rule_id == "R-SEC-01")
    hits = []
    for i in db.scalars(q).all():
        src = (json.loads(i.source_ids_json or "[]") or [None])[0]
        hits.append(Hit(i.id, f"{i.title} ({i.id})",
                        f"Incident {i.id} — {i.title}. Possible cause (hypothesis): {i.probable_cause or 'n/a'}",
                        source_id=src, collector_id=i.collector_id, incident_id=i.id))
    return hits, None


def _related_incident(db: Session, tenant_id: str, source_id: str | None) -> str | None:
    if not source_id:
        return None
    return db.scalar(select(Incident.id).where(Incident.tenant_id == tenant_id,
                                               Incident.status.in_(("open", "acknowledged")),
                                               Incident.source_ids_json.like(f'%"{source_id}"%'))
                     .order_by(Incident.opened_at.desc()).limit(1))


def fire(db: Session, rule: AlertRule, tenant_id: str, hit: Hit, now: datetime, settings, stats: dict) -> None:
    key = f"{rule.id}:{tenant_id}:{hit.subject}"
    open_alert = db.scalar(select(Alert).where(Alert.dedup_key == key, Alert.status.in_(OPEN)))
    prefs = load_prefs(db, tenant_id)
    mw = active_maintenance(prefs, now)
    if open_alert is not None:                                         # de-duplicate
        open_alert.last_fired_at, open_alert.fire_count = now, open_alert.fire_count + 1
        open_alert.observed_value, open_alert.updated_at = hit.observed, now
        if open_alert.status == "suppressed" and mw is None:           # maintenance ended, still breaching
            open_alert.status, open_alert.suppressed_reason = "firing", None
            _audit(db, tenant_id, "alert_unsuppressed", open_alert)
            plan_notifications(db, open_alert, "fired", now, settings)
        stats["deduplicated"] += 1
        return
    recent = db.scalar(select(Alert).where(Alert.dedup_key == key, Alert.status == "resolved",
                                           Alert.resolved_at >= now - timedelta(seconds=rule.cooldown_s))
                       .order_by(Alert.resolved_at.desc()).limit(1))
    if recent is not None:
        if recent.resolution == "manual":                              # a human closed it: hold until cooldown ends
            stats["cooldown_hold"] += 1
            return
        recent.status, recent.resolved_at, recent.resolved_by, recent.resolution = "firing", None, None, None
        recent.reopened_count += 1
        recent.last_fired_at, recent.fire_count, recent.observed_value, recent.updated_at = now, recent.fire_count + 1, hit.observed, now
        _audit(db, tenant_id, "alert_reopened", recent, reason="re-fired within cooldown (no new notification)")
        stats["reopened"] += 1
        return
    alert = Alert(id=new_id("ALT"), tenant_id=tenant_id, rule_id=rule.id, rule_name=rule.name,
                  category=category_of(rule), dedup_key=key, status="suppressed" if mw else "firing",
                  severity=rule.severity, title=hit.title[:200], summary=hit.summary[:500], source_id=hit.source_id,
                  collector_id=hit.collector_id,
                  incident_id=hit.incident_id or _related_incident(db, tenant_id, hit.source_id),
                  metric=hit.metric, observed_value=hit.observed, threshold=rule.threshold, first_fired_at=now,
                  last_fired_at=now, fire_count=1, created_at=now, updated_at=now,
                  suppressed_reason=f"maintenance window: {mw.get('reason', '')}"[:200] if mw else None)
    db.add(alert)
    db.flush()
    if mw:
        _audit(db, tenant_id, "alert_suppressed", alert, reason=alert.suppressed_reason)
        stats["suppressed"] += 1
        return
    _audit(db, tenant_id, "alert_fired", alert, severity=alert.severity)
    plan_notifications(db, alert, "fired", now, settings)               # durable rows, same transaction
    stats["fired"] += 1


def resolve_alert(db: Session, alert: Alert, now: datetime, settings, actor: str, resolution: str) -> None:
    alert.status, alert.resolved_at, alert.resolved_by, alert.resolution, alert.updated_at = \
        "resolved", now, actor, resolution, now
    _audit(db, alert.tenant_id, "alert_resolved", alert, actor=actor, resolution=resolution)
    if load_prefs(db, alert.tenant_id).notify_on_resolve:
        plan_notifications(db, alert, "resolved", now, settings)


def _tenants_for(db: Session, rule: AlertRule) -> list[str]:
    q = select(Tenant.id).where(Tenant.status == "active")
    if rule.tenant_id:
        q = q.where(Tenant.id == rule.tenant_id)
    return list(db.scalars(q).all())


def run_alert_engine(db: Session, now: datetime, settings) -> dict:
    stats = {"fired": 0, "deduplicated": 0, "reopened": 0, "suppressed": 0, "resolved": 0, "cooldown_hold": 0,
             "escalated": 0}
    rules = db.scalars(select(AlertRule).where(AlertRule.deleted_at.is_(None))).all()
    for rule in rules:
        if not rule.enabled:
            for a in db.scalars(select(Alert).where(Alert.rule_id == rule.id, Alert.status.in_(OPEN))).all():
                resolve_alert(db, a, now, settings, "alert-engine", "rule_disabled")
                stats["resolved"] += 1
            continue
        for tid in _tenants_for(db, rule):
            hits, clear = evaluate(db, rule, tid, now)
            hit_subjects = {h.subject for h in hits}
            for h in hits:
                fire(db, rule, tid, h, now, settings, stats)
            for a in db.scalars(select(Alert).where(Alert.rule_id == rule.id, Alert.tenant_id == tid,
                                                    Alert.status.in_(OPEN))).all():
                subject = a.dedup_key.rsplit(":", 1)[1]
                gone = (subject in clear) if clear is not None else (subject not in hit_subjects)
                if gone:
                    resolve_alert(db, a, now, settings, "alert-engine", "auto")
                    stats["resolved"] += 1
    # deleted rules: close their open alerts
    for a in db.scalars(select(Alert).join(AlertRule, AlertRule.id == Alert.rule_id)
                        .where(AlertRule.deleted_at.is_not(None), Alert.status.in_(OPEN))).all():
        resolve_alert(db, a, now, settings, "alert-engine", "rule_deleted")
        stats["resolved"] += 1
    # escalation: firing and unacknowledged for longer than the tenant's escalation delay
    for a in db.scalars(select(Alert).where(Alert.status == "firing", Alert.escalated_at.is_(None))).all():
        esc = load_prefs(db, a.tenant_id).escalation or {}
        if esc.get("enabled") and esc.get("channel_ids") and \
                a.first_fired_at <= now - timedelta(minutes=int(esc.get("after_minutes", 15))):
            plan_notifications(db, a, "escalated", now, settings, only_channel_ids=list(esc["channel_ids"]),
                               respect_quiet_hours=False)
            a.escalated_at = now
            _audit(db, a.tenant_id, "alert_escalated", a, after_minutes=esc.get("after_minutes"))
            stats["escalated"] += 1
    db.commit()
    return stats


__all__ = ["run_alert_engine", "fire", "resolve_alert", "evaluate", "seed_default_rules", "PLATFORM_SCOPE",
           "METRIC_RULE_METRICS", "EVENT_TYPES", "CONDITIONS", "new_id"]
