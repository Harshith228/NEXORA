"""Alerts and alert rules API (tenant-isolated; RBAC on every endpoint).

Scope: tenant users see/manage their own tenant's rules and alerts (tenant from the user row). Platform-wide rules
(tenant_id NULL) are visible read-only to tenants and manageable only by platform operators (`scope=platform`).
"""
from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import Alert, AlertRule, AuditLog, NotificationDelivery
from saas_backend.security.auth import TenantContext, get_db, require_permission
from saas_backend.security.rbac import PLATFORM_OPERATOR
from saas_backend.services.alerting import (EVENT_TYPES, METRIC_RULE_METRICS, OPEN, _audit, category_of, new_id,
                                            resolve_alert)

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

Severity = Literal["info", "warning", "critical"]


# ------------------------------------------------------------------ models
class RuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=3, max_length=120)
    description: str = Field("", max_length=500)
    kind: Literal["metric", "event"]
    metric: str | None = None
    event_type: str | None = None
    condition: Literal["gt", "gte", "lt", "lte"] = "gt"
    threshold: float | None = None
    severity: Severity = "warning"
    window_s: int = Field(300, ge=30, le=86400)
    cooldown_s: int = Field(600, ge=0, le=7 * 86400)
    enabled: bool = True
    scope: Literal["tenant", "platform"] = "tenant"

    @model_validator(mode="after")
    def _shape(self):
        if self.kind == "metric":
            if self.metric not in METRIC_RULE_METRICS:
                raise ValueError(f"metric must be one of {', '.join(METRIC_RULE_METRICS)}")
            if self.threshold is None:
                raise ValueError("metric rules need a threshold")
            self.event_type = None
        else:
            if self.event_type not in EVENT_TYPES:
                raise ValueError(f"event_type must be one of {', '.join(EVENT_TYPES)}")
            self.metric, self.threshold = None, None
        return self


class RuleOut(BaseModel):
    id: str
    scope: Literal["tenant", "platform"]
    tenant_id: str | None
    name: str
    description: str
    kind: str
    category: str
    metric: str | None
    event_type: str | None
    condition: str
    threshold: float | None
    severity: str
    window_s: int
    cooldown_s: int
    enabled: bool
    editable: bool
    created_by: str
    created_at: str | None
    updated_at: str | None


class AlertOut(BaseModel):
    id: str
    tenant_id: str
    rule_id: str
    rule_name: str
    category: str
    status: str
    severity: str
    title: str
    summary: str
    source_id: str | None
    collector_id: str | None
    incident_id: str | None
    metric: str | None
    observed_value: float | None
    threshold: float | None
    first_fired_at: str | None
    last_fired_at: str | None
    fire_count: int
    acknowledged_at: str | None
    acknowledged_by: str | None
    resolved_at: str | None
    resolved_by: str | None
    resolution: str | None
    reopened_count: int
    suppressed_reason: str | None
    escalated_at: str | None


class AlertHistoryItem(BaseModel):
    at: str | None
    action: str
    actor: str
    detail: dict


class DeliverySummary(BaseModel):
    id: str
    channel_kind: str
    channel_id: str | None
    event: str
    status: str
    attempts: int
    created_at: str | None
    delivered_at: str | None
    last_error: str | None


class AlertDetail(AlertOut):
    history: list[AlertHistoryItem]
    deliveries: list[DeliverySummary]


class AlertList(BaseModel):
    total: int
    counts: dict[str, int]
    alerts: list[AlertOut]


def rule_out(r: AlertRule, ctx: TenantContext) -> RuleOut:
    editable = (r.tenant_id is None and ctx.principal.role == PLATFORM_OPERATOR) or \
               (r.tenant_id is not None and r.tenant_id == ctx.tenant_id)
    return RuleOut(id=r.id, scope="platform" if r.tenant_id is None else "tenant", tenant_id=r.tenant_id, name=r.name,
                   description=r.description or "", kind=r.kind, category=category_of(r), metric=r.metric,
                   event_type=r.event_type, condition=r.condition, threshold=r.threshold, severity=r.severity,
                   window_s=r.window_s, cooldown_s=r.cooldown_s, enabled=r.enabled, editable=editable,
                   created_by=r.created_by, created_at=to_iso(r.created_at), updated_at=to_iso(r.updated_at))


def alert_out(a: Alert) -> AlertOut:
    return AlertOut(**{k: getattr(a, k) for k in ("id", "tenant_id", "rule_id", "rule_name", "category", "status",
                                                  "severity", "title", "summary", "source_id", "collector_id",
                                                  "incident_id", "metric", "observed_value", "threshold", "fire_count",
                                                  "acknowledged_by", "resolved_by", "resolution", "reopened_count",
                                                  "suppressed_reason")},
                    first_fired_at=to_iso(a.first_fired_at), last_fired_at=to_iso(a.last_fired_at),
                    acknowledged_at=to_iso(a.acknowledged_at), resolved_at=to_iso(a.resolved_at),
                    escalated_at=to_iso(a.escalated_at))


# ------------------------------------------------------------------ rules (declared before /{alert_id})
def _rule_for_write(db: Session, ctx: TenantContext, rule_id: str) -> AlertRule:
    r = db.get(AlertRule, rule_id)
    if r is None or r.deleted_at is not None:
        raise HTTPException(404, "not found")
    if r.tenant_id is None:
        if ctx.principal.role != PLATFORM_OPERATOR:
            raise HTTPException(403, "platform-wide rules are managed by platform operators")
    elif r.tenant_id != ctx.tenant_id:
        db.add(AuditLog(actor=ctx.principal.username, tenant_id=ctx.tenant_id, action="cross_tenant_denied",
                        target=rule_id, detail=json.dumps({"via": "alert rule id"})))
        db.commit()
        raise HTTPException(404, "not found")
    return r


@router.get("/rules", response_model=list[RuleOut])
def list_rules(scope: Literal["all", "tenant", "platform"] = "all",
               ctx: TenantContext = Depends(require_permission("telemetry:read")), db: Session = Depends(get_db)):
    q = select(AlertRule).where(AlertRule.deleted_at.is_(None))
    if scope == "tenant":
        q = q.where(AlertRule.tenant_id == ctx.tenant_id)
    elif scope == "platform":
        q = q.where(AlertRule.tenant_id.is_(None))
    else:
        q = q.where(or_(AlertRule.tenant_id == ctx.tenant_id, AlertRule.tenant_id.is_(None)))
    return [rule_out(r, ctx) for r in db.scalars(q.order_by(AlertRule.created_at)).all()]


@router.post("/rules", response_model=RuleOut, status_code=201)
def create_rule(req: RuleIn, ctx: TenantContext = Depends(require_permission("alert_rules:manage")),
                db: Session = Depends(get_db)):
    if req.scope == "platform" and ctx.principal.role != PLATFORM_OPERATOR:
        raise HTTPException(403, "platform-wide rules require platform_operator")
    now = utcnow()
    data = req.model_dump(exclude={"scope"})
    r = AlertRule(id=new_id("RULE"), tenant_id=None if req.scope == "platform" else ctx.tenant_id,
                  created_by=ctx.principal.username, created_at=now, updated_at=now, **data)
    db.add(r)
    db.add(AuditLog(actor=ctx.principal.username, tenant_id=r.tenant_id, action="alert_rule_created", target=r.id,
                    detail=json.dumps({"name": r.name, "scope": req.scope})))
    db.commit()
    return rule_out(r, ctx)


@router.put("/rules/{rule_id}", response_model=RuleOut)
def update_rule(rule_id: str, req: RuleIn, ctx: TenantContext = Depends(require_permission("alert_rules:manage")),
                db: Session = Depends(get_db)):
    r = _rule_for_write(db, ctx, rule_id)
    if (req.scope == "platform") != (r.tenant_id is None):
        raise HTTPException(422, "rule scope cannot be changed")
    for k, v in req.model_dump(exclude={"scope"}).items():
        setattr(r, k, v)
    r.updated_at = utcnow()
    db.add(AuditLog(actor=ctx.principal.username, tenant_id=r.tenant_id, action="alert_rule_updated", target=r.id,
                    detail=json.dumps({"enabled": r.enabled})))
    db.commit()
    return rule_out(r, ctx)


@router.delete("/rules/{rule_id}", status_code=204)
def delete_rule(rule_id: str, ctx: TenantContext = Depends(require_permission("alert_rules:manage")),
                db: Session = Depends(get_db)):
    r = _rule_for_write(db, ctx, rule_id)
    r.deleted_at = r.updated_at = utcnow()          # soft delete: open alerts are closed by the engine
    db.add(AuditLog(actor=ctx.principal.username, tenant_id=r.tenant_id, action="alert_rule_deleted", target=r.id,
                    detail=json.dumps({"name": r.name})))
    db.commit()


# ------------------------------------------------------------------ alerts
@router.get("", response_model=AlertList)
def list_alerts(status: str = Query("open", pattern="^(open|firing|acknowledged|suppressed|resolved|all)$"),
                severity: Literal["info", "warning", "critical"] | None = None, q: str | None = Query(None, max_length=80),
                category: str | None = None, rule_id: str | None = None, source_id: str | None = None,
                limit: int = Query(100, ge=1, le=500),
                ctx: TenantContext = Depends(require_permission("telemetry:read")), db: Session = Depends(get_db)):
    base = select(Alert).where(Alert.tenant_id == ctx.tenant_id)
    counts = {s: 0 for s in ("firing", "acknowledged", "suppressed", "resolved")}
    for a in db.scalars(base).all():
        counts[a.status] = counts.get(a.status, 0) + 1
    if status == "open":
        base = base.where(Alert.status.in_(OPEN))
    elif status != "all":
        base = base.where(Alert.status == status)
    if severity:
        base = base.where(Alert.severity == severity)
    if category:
        base = base.where(Alert.category == category)
    if rule_id:
        base = base.where(Alert.rule_id == rule_id)
    if source_id:
        base = base.where(Alert.source_id == source_id)
    if q:
        like = f"%{q.strip()}%"
        base = base.where(or_(Alert.id.ilike(like), Alert.title.ilike(like), Alert.rule_name.ilike(like),
                              Alert.source_id.ilike(like), Alert.incident_id.ilike(like)))
    rows = db.scalars(base.order_by(Alert.last_fired_at.desc()).limit(limit)).all()
    return AlertList(total=len(rows), counts=counts, alerts=[alert_out(a) for a in rows])


def _alert(db: Session, ctx: TenantContext, alert_id: str) -> Alert:
    a = db.get(Alert, alert_id)
    if a is None or a.tenant_id != ctx.tenant_id:
        if a is not None:
            db.add(AuditLog(actor=ctx.principal.username, tenant_id=ctx.tenant_id, action="cross_tenant_denied",
                            target=alert_id, detail=json.dumps({"via": "alert id"})))
            db.commit()
        raise HTTPException(404, "not found")
    return a


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: str, ctx: TenantContext = Depends(require_permission("telemetry:read")),
              db: Session = Depends(get_db)):
    a = _alert(db, ctx, alert_id)
    hist = db.scalars(select(AuditLog).where(AuditLog.tenant_id == ctx.tenant_id, AuditLog.target == a.id)
                      .order_by(AuditLog.at)).all()
    dels = db.scalars(select(NotificationDelivery).where(NotificationDelivery.tenant_id == ctx.tenant_id,
                                                         NotificationDelivery.alert_id == a.id)
                      .order_by(NotificationDelivery.created_at)).all()
    return AlertDetail(**alert_out(a).model_dump(),
                       history=[AlertHistoryItem(at=to_iso(h.at), action=h.action, actor=h.actor,
                                                 detail=json.loads(h.detail or "{}")) for h in hist],
                       deliveries=[DeliverySummary(id=d.id, channel_kind=d.channel_kind, channel_id=d.channel_id,
                                                   event=d.event, status=d.status, attempts=d.attempts,
                                                   created_at=to_iso(d.created_at), delivered_at=to_iso(d.delivered_at),
                                                   last_error=d.last_error) for d in dels])


@router.post("/{alert_id}/acknowledge", response_model=AlertOut)
def acknowledge_alert(alert_id: str, ctx: TenantContext = Depends(require_permission("alerts:write")),
                      db: Session = Depends(get_db)):
    a = _alert(db, ctx, alert_id)
    if a.status != "firing":
        raise HTTPException(409, f"only firing alerts can be acknowledged (status: {a.status})")
    now = utcnow()
    a.status, a.acknowledged_at, a.acknowledged_by, a.updated_at = "acknowledged", now, ctx.principal.username, now
    _audit(db, a.tenant_id, "alert_acknowledged", a, actor=ctx.principal.username)
    db.commit()
    return alert_out(a)


@router.post("/{alert_id}/resolve", response_model=AlertOut)
def resolve_alert_api(alert_id: str, request: Request, ctx: TenantContext = Depends(require_permission("alerts:write")),
                      db: Session = Depends(get_db)):
    a = _alert(db, ctx, alert_id)
    if a.status == "resolved":
        raise HTTPException(409, "alert already resolved")
    resolve_alert(db, a, utcnow(), request.app.state.settings, ctx.principal.username, "manual")
    db.commit()
    return alert_out(a)


@router.post("/{alert_id}/reopen", response_model=AlertOut)
def reopen_alert(alert_id: str, ctx: TenantContext = Depends(require_permission("alerts:write")),
                 db: Session = Depends(get_db)):
    a = _alert(db, ctx, alert_id)
    if a.status != "resolved":
        raise HTTPException(409, "only resolved alerts can be reopened")
    if db.scalar(select(Alert.id).where(Alert.dedup_key == a.dedup_key, Alert.status.in_(OPEN))):
        raise HTTPException(409, "a newer open alert already exists for this rule and subject")
    now = utcnow()
    a.status, a.resolved_at, a.resolved_by, a.resolution = "firing", None, None, None
    a.reopened_count, a.updated_at, a.acknowledged_at, a.acknowledged_by = a.reopened_count + 1, now, None, None
    _audit(db, a.tenant_id, "alert_reopened", a, actor=ctx.principal.username, reason="manual")
    db.commit()
    return alert_out(a)

