"""Notifications API: in-app feed, preferences, channels, delivery history.

Tenant admins manage only their own tenant (`notifications:manage`); platform operators manage the platform-wide
scope with `scope=platform`. Channel secrets are write-only (encrypted at rest, never returned).
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import (Alert, AuditLog, NotificationChannel, NotificationDelivery,
                                        NotificationPreference, User)
from saas_backend.security.auth import TenantContext, get_db, require_permission
from saas_backend.security.rbac import PLATFORM_OPERATOR
from saas_backend.services.alerting import new_id
from saas_backend.services.notifications import (CATEGORIES, PLATFORM_SCOPE, ChannelConfigError,
                                                 encrypt_secret, plan_test, validate_channel_config)

router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])
Scope = Literal["tenant", "platform"]


def _scope_id(ctx: TenantContext, scope: str) -> str:
    if scope == "platform":
        if ctx.principal.role != PLATFORM_OPERATOR:
            raise HTTPException(403, "platform scope requires platform_operator")
        return PLATFORM_SCOPE
    return ctx.tenant_id


def _audit(db: Session, ctx: TenantContext, action: str, target: str, **detail) -> None:
    db.add(AuditLog(actor=ctx.principal.username, tenant_id=ctx.tenant_id, action=action, target=target,
                    detail=json.dumps(detail)))


# ------------------------------------------------------------------ in-app feed
class FeedItem(BaseModel):
    id: str
    alert_id: str | None
    event: str
    severity: str
    title: str
    status: str | None
    source_id: str | None
    incident_id: str | None
    created_at: str | None
    unread: bool


class Feed(BaseModel):
    unread_count: int
    items: list[FeedItem]


@router.get("", response_model=Feed)
def feed(limit: int = Query(30, ge=1, le=200), ctx: TenantContext = Depends(require_permission("telemetry:read")),
         db: Session = Depends(get_db)):
    user = db.get(User, ctx.principal.user_id)
    seen = user.notifications_seen_at if user else None
    base = select(NotificationDelivery).where(NotificationDelivery.tenant_id == ctx.tenant_id,
                                              NotificationDelivery.channel_kind == "in_app")
    unread = db.scalar(select(func.count()).select_from(NotificationDelivery).where(
        NotificationDelivery.tenant_id == ctx.tenant_id, NotificationDelivery.channel_kind == "in_app",
        *([NotificationDelivery.created_at > seen] if seen else [])))
    rows = db.scalars(base.order_by(NotificationDelivery.created_at.desc()).limit(limit)).all()
    alerts = {a.id: a for a in db.scalars(select(Alert).where(Alert.id.in_([r.alert_id for r in rows if r.alert_id] or [""])))}
    items = []
    for r in rows:
        a = alerts.get(r.alert_id)
        items.append(FeedItem(id=r.id, alert_id=r.alert_id, event=r.event, severity=r.severity,
                              title=a.title if a else r.subject, status=a.status if a else None,
                              source_id=a.source_id if a else None, incident_id=a.incident_id if a else None,
                              created_at=to_iso(r.created_at), unread=seen is None or r.created_at > seen))
    return Feed(unread_count=unread or 0, items=items)


@router.post("/read")
def mark_read(ctx: TenantContext = Depends(require_permission("telemetry:read")), db: Session = Depends(get_db)):
    user = db.get(User, ctx.principal.user_id)
    user.notifications_seen_at = utcnow()
    db.commit()
    return {"ok": True, "seen_at": to_iso(user.notifications_seen_at)}


# ------------------------------------------------------------------ preferences
class QuietHours(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")


class MaintenanceWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: datetime
    end: datetime
    reason: str = Field("", max_length=200)

    @field_validator("end")
    @classmethod
    def _order(cls, v, info):
        if "start" in info.data and v <= info.data["start"]:
            raise ValueError("end must be after start")
        return v


class Escalation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    after_minutes: int = Field(15, ge=1, le=1440)
    channel_ids: list[str] = Field(default_factory=list, max_length=10)


class PreferencesIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    min_severity: Literal["info", "warning", "critical"] = "warning"
    categories: list[Literal["metric", "collector", "security", "incident"]] = Field(default_factory=lambda: list(CATEGORIES))
    channel_ids: list[str] = Field(default_factory=list, max_length=20)
    quiet_hours: QuietHours | None = None
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list, max_length=20)
    escalation: Escalation = Field(default_factory=Escalation)
    notify_on_resolve: bool = False


class PreferencesOut(PreferencesIn):
    scope: str
    updated_by: str | None = None
    updated_at: str | None = None


def _prefs_out(p: NotificationPreference | None, scope_id: str) -> PreferencesOut:
    if p is None:
        return PreferencesOut(scope=scope_id)
    return PreferencesOut(scope=scope_id, min_severity=p.min_severity, categories=json.loads(p.categories_json),
                          channel_ids=json.loads(p.channel_ids_json), quiet_hours=json.loads(p.quiet_hours_json or "{}") or None,
                          maintenance_windows=json.loads(p.maintenance_windows_json or "[]"),
                          escalation=json.loads(p.escalation_json or "{}") or Escalation(),
                          notify_on_resolve=p.notify_on_resolve, updated_by=p.updated_by, updated_at=to_iso(p.updated_at))


@router.get("/preferences", response_model=PreferencesOut)
def get_preferences(scope: Scope = "tenant", ctx: TenantContext = Depends(require_permission("telemetry:read")),
                    db: Session = Depends(get_db)):
    sid = _scope_id(ctx, scope)
    return _prefs_out(db.get(NotificationPreference, sid), sid)


@router.put("/preferences", response_model=PreferencesOut)
def put_preferences(req: PreferencesIn, scope: Scope = "tenant",
                    ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    sid = _scope_id(ctx, scope)
    owner = None if sid == PLATFORM_SCOPE else sid
    for cid in set(req.channel_ids) | set(req.escalation.channel_ids):      # only own channels can be referenced
        ch = db.get(NotificationChannel, cid)
        if ch is None or ch.deleted_at is not None or ch.tenant_id != owner:
            raise HTTPException(422, f"unknown channel {cid}")
    p = db.get(NotificationPreference, sid) or NotificationPreference(scope=sid)
    p.min_severity, p.categories_json = req.min_severity, json.dumps(sorted(set(req.categories)))
    p.channel_ids_json = json.dumps(req.channel_ids)
    p.quiet_hours_json = json.dumps(req.quiet_hours.model_dump() if req.quiet_hours else {})
    p.maintenance_windows_json = json.dumps([{"start": w.start.replace(tzinfo=None).isoformat(),
                                              "end": w.end.replace(tzinfo=None).isoformat(), "reason": w.reason}
                                             for w in req.maintenance_windows])
    p.escalation_json = json.dumps(req.escalation.model_dump())
    p.notify_on_resolve, p.updated_by, p.updated_at = req.notify_on_resolve, ctx.principal.username, utcnow()
    db.merge(p)
    _audit(db, ctx, "notification_preferences_updated", sid, min_severity=req.min_severity,
           channels=len(req.channel_ids), maintenance_windows=len(req.maintenance_windows))
    db.commit()
    return _prefs_out(db.get(NotificationPreference, sid), sid)


# ------------------------------------------------------------------ channels
class ChannelIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["email", "webhook"]
    name: str = Field(min_length=2, max_length=100)
    config: dict
    secret: str | None = Field(None, min_length=16, max_length=200, description="webhook signing secret (write-only)")
    enabled: bool = True


class ChannelUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(None, min_length=2, max_length=100)
    config: dict | None = None
    secret: str | None = Field(None, min_length=16, max_length=200)
    clear_secret: bool = False
    enabled: bool | None = None


class ChannelOut(BaseModel):
    id: str
    scope: str
    kind: str
    name: str
    config: dict
    has_secret: bool
    enabled: bool
    created_by: str
    created_at: str | None
    updated_at: str | None


def _channel_out(c: NotificationChannel) -> ChannelOut:
    return ChannelOut(id=c.id, scope="platform" if c.tenant_id is None else "tenant", kind=c.kind, name=c.name,
                      config=json.loads(c.config_json or "{}"), has_secret=bool(c.secret_encrypted), enabled=c.enabled,
                      created_by=c.created_by, created_at=to_iso(c.created_at), updated_at=to_iso(c.updated_at))


def _channel(db: Session, ctx: TenantContext, cid: str, scope: str) -> NotificationChannel:
    owner = None if _scope_id(ctx, scope) == PLATFORM_SCOPE else ctx.tenant_id
    c = db.get(NotificationChannel, cid)
    if c is None or c.deleted_at is not None or c.tenant_id != owner:
        if c is not None and c.tenant_id not in (owner, None):
            _audit(db, ctx, "cross_tenant_denied", cid, via="notification channel id")
            db.commit()
        raise HTTPException(404, "not found")
    return c


@router.get("/channels", response_model=list[ChannelOut])
def list_channels(scope: Scope = "tenant", ctx: TenantContext = Depends(require_permission("notifications:manage")),
                  db: Session = Depends(get_db)):
    owner = None if _scope_id(ctx, scope) == PLATFORM_SCOPE else ctx.tenant_id
    q = select(NotificationChannel).where(NotificationChannel.deleted_at.is_(None))
    q = q.where(NotificationChannel.tenant_id.is_(None) if owner is None else NotificationChannel.tenant_id == owner)
    return [_channel_out(c) for c in db.scalars(q.order_by(NotificationChannel.created_at)).all()]


@router.post("/channels", response_model=ChannelOut, status_code=201)
def create_channel(req: ChannelIn, request: Request, scope: Scope = "tenant",
                   ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    owner = None if _scope_id(ctx, scope) == PLATFORM_SCOPE else ctx.tenant_id
    try:
        cfg = validate_channel_config(req.kind, req.config, st.webhook_allow_private)
    except ChannelConfigError as e:
        raise HTTPException(422, str(e))
    if req.secret and req.kind != "webhook":
        raise HTTPException(422, "secrets are only supported for webhook channels")
    now = utcnow()
    c = NotificationChannel(id=new_id("CH"), tenant_id=owner, kind=req.kind, name=req.name, config_json=json.dumps(cfg),
                            secret_encrypted=encrypt_secret(st, req.secret) if req.secret else None, enabled=req.enabled,
                            created_by=ctx.principal.username, created_at=now, updated_at=now)
    db.add(c)
    _audit(db, ctx, "notification_channel_created", c.id, kind=req.kind, scope=scope, has_secret=bool(req.secret))
    db.commit()
    return _channel_out(c)


@router.put("/channels/{channel_id}", response_model=ChannelOut)
def update_channel(channel_id: str, req: ChannelUpdate, request: Request, scope: Scope = "tenant",
                   ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    c = _channel(db, ctx, channel_id, scope)
    if req.config is not None:
        try:
            c.config_json = json.dumps(validate_channel_config(c.kind, req.config, st.webhook_allow_private))
        except ChannelConfigError as e:
            raise HTTPException(422, str(e))
    if req.name is not None:
        c.name = req.name
    if req.enabled is not None:
        c.enabled = req.enabled
    if req.clear_secret:
        c.secret_encrypted = None
    elif req.secret:
        if c.kind != "webhook":
            raise HTTPException(422, "secrets are only supported for webhook channels")
        c.secret_encrypted = encrypt_secret(st, req.secret)
    c.updated_at = utcnow()
    _audit(db, ctx, "notification_channel_updated", c.id, secret_rotated=bool(req.secret), cleared=req.clear_secret)
    db.commit()
    return _channel_out(c)


@router.delete("/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: str, scope: Scope = "tenant",
                   ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    c = _channel(db, ctx, channel_id, scope)
    c.deleted_at, c.enabled, c.secret_encrypted = utcnow(), False, None       # secret destroyed on delete
    _audit(db, ctx, "notification_channel_deleted", c.id)
    db.commit()


class TestResult(BaseModel):
    delivery_id: str
    status: str
    note: str


@router.post("/channels/{channel_id}/test", response_model=TestResult, status_code=202)
def test_channel(channel_id: str, request: Request, scope: Scope = "tenant",
                 ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    c = _channel(db, ctx, channel_id, scope)
    d = plan_test(db, c, utcnow(), request.app.state.settings, ctx.principal.username)
    _audit(db, ctx, "notification_channel_tested", c.id)
    db.commit()
    return TestResult(delivery_id=d.id, status=d.status,
                      note="queued; check GET /notifications/deliveries for the provider-confirmed result")


# ------------------------------------------------------------------ delivery history
class DeliveryOut(BaseModel):
    id: str
    alert_id: str | None
    channel_id: str | None
    channel_name: str | None
    channel_kind: str
    event: str
    status: str
    severity: str
    subject: str
    attempts: int
    max_attempts: int
    last_error: str | None
    provider_response: str | None
    created_at: str | None
    next_attempt_at: str | None
    delivered_at: str | None


class DeliveryList(BaseModel):
    counts: dict[str, int]
    deliveries: list[DeliveryOut]


@router.get("/deliveries", response_model=DeliveryList)
def deliveries(status: str | None = Query(None, pattern="^(pending|sending|retrying|delivered|failed|skipped)$"),
               channel_kind: str | None = Query(None, pattern="^(in_app|email|webhook)$"), alert_id: str | None = None,
               scope: Scope = "tenant", limit: int = Query(100, ge=1, le=500),
               ctx: TenantContext = Depends(require_permission("notifications:manage")), db: Session = Depends(get_db)):
    sid = _scope_id(ctx, scope)
    base = select(NotificationDelivery)
    if sid == PLATFORM_SCOPE:   # platform channels' deliveries (any tenant) + platform test deliveries
        pch = select(NotificationChannel.id).where(NotificationChannel.tenant_id.is_(None))
        base = base.where(or_(NotificationDelivery.channel_id.in_(pch), NotificationDelivery.tenant_id == PLATFORM_SCOPE))
    else:
        base = base.where(NotificationDelivery.tenant_id == sid)
    sub = base.subquery()
    counts = {st_: n for st_, n in db.execute(select(sub.c.status, func.count()).group_by(sub.c.status)).all()}
    if status:
        base = base.where(NotificationDelivery.status == status)
    if channel_kind:
        base = base.where(NotificationDelivery.channel_kind == channel_kind)
    if alert_id:
        base = base.where(NotificationDelivery.alert_id == alert_id)
    rows = db.scalars(base.order_by(NotificationDelivery.created_at.desc()).limit(limit)).all()
    names = {c.id: c.name for c in db.scalars(select(NotificationChannel).where(
        NotificationChannel.id.in_([r.channel_id for r in rows if r.channel_id] or [""])))}
    return DeliveryList(counts=counts, deliveries=[DeliveryOut(
        id=r.id, alert_id=r.alert_id, channel_id=r.channel_id, channel_name=names.get(r.channel_id), channel_kind=r.channel_kind,
        event=r.event, status=r.status, severity=r.severity, subject=r.subject, attempts=r.attempts,
        max_attempts=r.max_attempts, last_error=r.last_error, provider_response=r.provider_response,
        created_at=to_iso(r.created_at), next_attempt_at=to_iso(r.next_attempt_at), delivered_at=to_iso(r.delivered_at))
        for r in rows])

