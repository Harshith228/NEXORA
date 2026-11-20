"""Administration API: tenants, enrollment tokens, collectors and users.

Tenant scoping rules (never trust client-supplied tenant ids):
  * tenant-bound roles act only on their own tenant (from the user row). A different tenant id in a request body
    is rejected with 403 and audited; another tenant's object ids return 404 (existence is not revealed).
  * platform operators act on the tenant selected via X-Tenant-Id (validated) or named in the path.
Secrets (enrollment tokens, password set/reset tokens) are returned exactly once and stored only as hashes.
"""
from __future__ import annotations

import json
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import (AuditLog, Collector, CollectorRegistration, EnrollmentToken, Invitation,
                                        Source, Tenant, Threshold, User)
from saas_backend.security.auth import (Principal, TenantContext, get_db, hash_password, hash_token,
                                        require_global_permission, require_permission)
from saas_backend.security.rbac import PLATFORM_OPERATOR, TENANT_ADMIN, TENANT_ROLES, assignable_roles
from saas_backend.security.sessions import issue_reset_token, revoke_user_sessions
from saas_backend.services.onboarding import (build_invitation, email_enabled, invitation_email, invitation_state,
                                              invite_link, new_invitation_token, normalize_email, reset_link,
                                              token_sha)
from shared.health import DEFAULT_THRESHOLDS

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
TENANT_ID_RE = re.compile(r"^tenant-[a-z0-9-]{1,32}$")      # must satisfy the egress contract pattern
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,79}$")
ENV_PATTERN = r"^[a-z0-9][a-z0-9-]{0,19}$"


def _audit(db: Session, actor: str, tenant_id: str | None, action: str, target: str | None = None, **detail):
    db.add(AuditLog(actor=actor, tenant_id=tenant_id, action=action, target=target, detail=json.dumps(detail)))


def _deny_cross_tenant(db: Session, ctx: TenantContext, target: str, via: str):
    _audit(db, ctx.principal.username, ctx.tenant_id, "cross_tenant_denied", target, via=via)
    db.commit()


# ================================================================== tenants (platform operator)
class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=100)
    region: str = Field(pattern=r"^[a-z]{2}-[a-z]+-\d$")
    tenant_id: str | None = Field(None, pattern=r"^tenant-[a-z0-9-]{1,32}$")
    first_admin_username: str | None = Field(None, max_length=80)
    first_admin_display_name: str | None = Field(None, max_length=100)


class TenantUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(None, min_length=2, max_length=100)
    region: str | None = Field(None, pattern=r"^[a-z]{2}-[a-z]+-\d$")
    settings: dict[str, str | int | float | bool] | None = Field(None, max_length=20)


class Reason(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field("", max_length=200)


def _tenant_json(db: Session, t: Tenant) -> dict:
    return {"id": t.id, "name": t.name, "region": t.region, "status": t.status,
            "settings": json.loads(t.settings_json or "{}"), "created_at": to_iso(t.created_at),
            "updated_at": to_iso(t.updated_at),
            "users": db.scalar(select(func.count()).select_from(User).where(User.tenant_id == t.id)),
            "admins": db.scalar(select(func.count()).select_from(User).where(
                User.tenant_id == t.id, User.role == TENANT_ADMIN, User.is_active.is_(True))),
            "pending_invitations": db.scalar(select(func.count()).select_from(Invitation).where(
                Invitation.tenant_id == t.id, Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None),
                Invitation.expires_at > utcnow())),
            "collectors": db.scalar(select(func.count()).select_from(Collector).where(Collector.tenant_id == t.id)),
            "collectors_online": db.scalar(select(func.count()).select_from(Collector).where(
                Collector.tenant_id == t.id, Collector.status == "online", Collector.revoked_at.is_(None))),
            "sources": db.scalar(select(func.count()).select_from(Source).where(Source.tenant_id == t.id))}


def _slug(name: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", name.lower())).strip("-")[:24] or "org"


def _create_user(db: Session, actor: Principal, username: str, display: str, role: str, tenant_id: str | None,
                 reset_minutes: float) -> tuple[User, str, object]:
    if not USERNAME_RE.match(username):
        raise HTTPException(422, "username must be 3-80 chars of a-z, 0-9, '.', '_' or '-'")
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        raise HTTPException(409, "username already exists")
    # unusable random password until the user sets one with the one-time setup token
    user = User(username=username, display_name=display or username, role=role, tenant_id=tenant_id,
                password_hash=hash_password(secrets.token_urlsafe(32)), is_active=True, must_change_password=True,
                created_at=utcnow())
    db.add(user)
    db.flush()
    raw, exp = issue_reset_token(db, user, actor.username, "setup", reset_minutes)
    return user, raw, exp


@router.post("/tenants", status_code=201)
def create_tenant(req: TenantCreate, request: Request, p: Principal = Depends(require_global_permission("tenants:manage")),
                  db: Session = Depends(get_db)):
    tid = req.tenant_id or f"tenant-{_slug(req.name)}"
    if db.get(Tenant, tid) is not None:
        if req.tenant_id:
            raise HTTPException(409, "tenant id already exists")
        tid = f"{tid[:31]}-{secrets.token_hex(2)}"
    if not TENANT_ID_RE.match(tid):
        raise HTTPException(422, "derived tenant id is invalid; supply tenant_id explicitly")
    now = utcnow()
    db.add(Tenant(id=tid, name=req.name, region=req.region, status="active", settings_json="{}", created_at=now,
                  updated_at=now))
    db.flush()
    for metric, (a, b, c) in DEFAULT_THRESHOLDS.items():
        db.add(Threshold(tenant_id=tid, metric=metric, excellent_below=a, good_below=b, fair_below=c))
    out = {"tenant": None, "first_admin": None}
    if req.first_admin_username:
        user, raw, exp = _create_user(db, p, req.first_admin_username, req.first_admin_display_name or "",
                                      TENANT_ADMIN, tid, request.app.state.settings.password_reset_minutes)
        out["first_admin"] = {"username": user.username, "setup_token": raw, "setup_token_expires_at": to_iso(exp),
                              "note": "shown once; the user sets a password via POST /api/v1/auth/password-reset/confirm"}
        _audit(db, p.username, tid, "user_created", user.username, role=TENANT_ADMIN)
    _audit(db, p.username, tid, "tenant_created", tid, name=req.name, region=req.region)
    db.commit()
    out["tenant"] = _tenant_json(db, db.get(Tenant, tid))
    return out


@router.get("/tenants")
def list_tenants(p: Principal = Depends(require_global_permission("tenants:manage")), db: Session = Depends(get_db)):
    return [_tenant_json(db, t) for t in db.scalars(select(Tenant).order_by(Tenant.id)).all()]


def _tenant_or_404(db: Session, tid: str) -> Tenant:
    t = db.get(Tenant, tid)
    if t is None:
        raise HTTPException(404, "not found")
    return t


@router.get("/tenants/{tenant_id}")
def get_tenant(tenant_id: str, p: Principal = Depends(require_global_permission("tenants:manage")),
               db: Session = Depends(get_db)):
    return _tenant_json(db, _tenant_or_404(db, tenant_id))


@router.patch("/tenants/{tenant_id}")
def update_tenant(tenant_id: str, req: TenantUpdate, p: Principal = Depends(require_global_permission("tenants:manage")),
                  db: Session = Depends(get_db)):
    t = _tenant_or_404(db, tenant_id)
    changed = {}
    if req.name is not None and req.name != t.name:
        changed["name"], t.name = [t.name, req.name], req.name
    if req.region is not None and req.region != t.region:
        changed["region"], t.region = [t.region, req.region], req.region
    if req.settings is not None:
        changed["settings_keys"] = sorted(req.settings)
        t.settings_json = json.dumps(req.settings)
    t.updated_at = utcnow()
    _audit(db, p.username, t.id, "tenant_updated", t.id, **changed)
    db.commit()
    return _tenant_json(db, t)


@router.post("/tenants/{tenant_id}/deactivate")
def deactivate_tenant(tenant_id: str, req: Reason, p: Principal = Depends(require_global_permission("tenants:manage")),
                      db: Session = Depends(get_db)):
    t = _tenant_or_404(db, tenant_id)
    t.status, t.updated_at = "suspended", utcnow()
    _audit(db, p.username, t.id, "tenant_deactivated", t.id, reason=req.reason)
    db.commit()
    return _tenant_json(db, t)


@router.post("/tenants/{tenant_id}/activate")
def activate_tenant(tenant_id: str, p: Principal = Depends(require_global_permission("tenants:manage")),
                    db: Session = Depends(get_db)):
    t = _tenant_or_404(db, tenant_id)
    t.status, t.updated_at = "active", utcnow()
    _audit(db, p.username, t.id, "tenant_activated", t.id)
    db.commit()
    return _tenant_json(db, t)


# ================================================================== enrollment tokens (tenant-scoped)
class EnrollmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field("", max_length=200)
    ttl_hours: float | None = Field(None, gt=0)
    max_uses: int = Field(1, ge=1)               # single-use unless a limit is set explicitly
    environment: str | None = Field(None, pattern=ENV_PATTERN)   # label inherited by collectors (e.g. production)


def _token_json(e: EnrollmentToken, now) -> dict:
    state = ("revoked" if e.revoked_at else "expired" if e.expires_at and e.expires_at <= now
             else "exhausted" if e.max_uses is not None and e.uses >= e.max_uses else "active")
    return {"id": e.public_id, "tenant_id": e.tenant_id, "description": e.description, "state": state,
            "environment": e.environment,
            "uses": e.uses, "max_uses": e.max_uses, "created_at": to_iso(e.created_at), "created_by": e.created_by,
            "expires_at": to_iso(e.expires_at), "last_used_at": to_iso(e.last_used_at),
            "revoked_at": to_iso(e.revoked_at), "revoked_by": e.revoked_by}


@router.post("/enrollment-tokens", status_code=201)
def create_enrollment_token(req: EnrollmentCreate, request: Request,
                            ctx: TenantContext = Depends(require_permission("enrollment:manage")),
                            db: Session = Depends(get_db)):
    st = request.app.state.settings
    ttl = req.ttl_hours or st.enrollment_default_ttl_hours
    if ttl > st.enrollment_max_ttl_hours:
        raise HTTPException(422, f"ttl_hours exceeds the maximum of {st.enrollment_max_ttl_hours:g}")
    if req.max_uses > st.enrollment_max_uses_limit:
        raise HTTPException(422, f"max_uses exceeds the maximum of {st.enrollment_max_uses_limit}")
    raw = "enr_" + secrets.token_urlsafe(24)
    now = utcnow()
    e = EnrollmentToken(token_hash=hash_token(raw), tenant_id=ctx.tenant_id, created_at=now, uses=0,
                        public_id="enr-" + secrets.token_hex(6), description=req.description or None,
                        expires_at=now + timedelta(hours=ttl), max_uses=req.max_uses, created_by=ctx.principal.username,
                        environment=req.environment)
    db.add(e)
    _audit(db, ctx.principal.username, ctx.tenant_id, "enrollment_token_created", e.public_id,
           max_uses=req.max_uses, ttl_hours=ttl, environment=req.environment)
    db.commit()
    return {**_token_json(e, now), "token": raw,
            "note": "shown once — configure it as COLLECTOR_ENROLLMENT_TOKEN on the collector"}


@router.get("/enrollment-tokens")
def list_enrollment_tokens(ctx: TenantContext = Depends(require_permission("enrollment:manage")),
                           db: Session = Depends(get_db)):
    now = utcnow()
    return [_token_json(e, now) for e in db.scalars(select(EnrollmentToken).where(
        EnrollmentToken.tenant_id == ctx.tenant_id).order_by(EnrollmentToken.created_at.desc())).all()]


@router.post("/enrollment-tokens/{public_id}/revoke")
def revoke_enrollment_token(public_id: str, ctx: TenantContext = Depends(require_permission("enrollment:manage")),
                            db: Session = Depends(get_db)):
    e = db.scalar(select(EnrollmentToken).where(EnrollmentToken.public_id == public_id))
    if e is None or e.tenant_id != ctx.tenant_id:
        if e is not None:
            _deny_cross_tenant(db, ctx, public_id, "enrollment token id")
        raise HTTPException(404, "not found")
    if e.revoked_at is None:
        e.revoked_at, e.revoked_by = utcnow(), ctx.principal.username
        _audit(db, ctx.principal.username, ctx.tenant_id, "enrollment_token_revoked", public_id)
        db.commit()
    return _token_json(e, utcnow())


# ================================================================== collectors (tenant-scoped)
def _collector_json(c: Collector, db: Session | None = None) -> dict:
    from saas_backend.api.insights_routes import _collector_health      # shared health derivation
    fleet_status, health, reasons = _collector_health(c, utcnow())
    if c.revoked_at:
        fleet_status, health, reasons = "revoked", "unknown", ["credential revoked"]
    sources = (db.scalar(select(func.count()).select_from(Source).where(Source.tenant_id == c.tenant_id,
                                                                       Source.collector_id == c.id))
               if db is not None else None)
    return {"id": c.id, "tenant_id": c.tenant_id, "status": "revoked" if c.revoked_at else c.status,
            "fleet_status": fleet_status, "health_state": health, "health_reasons": reasons,
            "environment": c.environment, "sources": sources, "kind": "device",
            "version": c.version, "registered_at": to_iso(c.registered_at),
            "last_heartbeat_at": to_iso(c.last_heartbeat_at), "credential_version": c.credential_version,
            "telemetry_mode": c.telemetry_mode, "last_collection_at": to_iso(c.last_collection_at),
            "credential_issued_at": to_iso(c.credential_issued_at), "enrollment_token_id": c.enrollment_token_id,
            "revoked_at": to_iso(c.revoked_at), "revoked_by": c.revoked_by, "revocation_reason": c.revocation_reason}


def _own_collector(db: Session, ctx: TenantContext, cid: str) -> Collector:
    c = db.get(Collector, cid)
    if c is None or c.tenant_id != ctx.tenant_id:
        if c is not None:
            _deny_cross_tenant(db, ctx, cid, "collector id")
        raise HTTPException(404, "not found")
    return c


@router.get("/collectors")
def list_collectors(ctx: TenantContext = Depends(require_permission("collectors:manage")),
                    db: Session = Depends(get_db)):
    return [_collector_json(c, db) for c in db.scalars(select(Collector).where(Collector.tenant_id == ctx.tenant_id)
                                                       .order_by(Collector.id)).all()]


@router.post("/collectors/{collector_id}/revoke")
def revoke_collector(collector_id: str, req: Reason, ctx: TenantContext = Depends(require_permission("collectors:manage")),
                     db: Session = Depends(get_db)):
    c = _own_collector(db, ctx, collector_id)
    if c.revoked_at is None:
        now = utcnow()
        # the credential stops working immediately: its hash no longer matches any issued token
        c.token_hash = hash_token("revoked:" + secrets.token_urlsafe(32))
        c.revoked_at, c.revoked_by, c.revocation_reason = now, ctx.principal.username, req.reason or None
        c.status, c.status_changed_at, c.status_reason = "revoked", now, "credential revoked"
        db.add(CollectorRegistration(tenant_id=c.tenant_id, collector_id=c.id, at=now, action="revoked",
                                     actor=ctx.principal.username, credential_version=c.credential_version,
                                     detail=json.dumps({"reason": req.reason})))
        _audit(db, ctx.principal.username, ctx.tenant_id, "collector_revoked", c.id, reason=req.reason)
        db.commit()
    return _collector_json(c, db)


@router.get("/collectors/{collector_id}/registrations")
def collector_registrations(collector_id: str, ctx: TenantContext = Depends(require_permission("collectors:manage")),
                            db: Session = Depends(get_db)):
    c = _own_collector(db, ctx, collector_id)
    rows = db.scalars(select(CollectorRegistration).where(CollectorRegistration.collector_id == c.id,
                                                          CollectorRegistration.tenant_id == ctx.tenant_id)
                      .order_by(CollectorRegistration.at)).all()
    return [{"at": to_iso(r.at), "action": r.action, "actor": r.actor, "enrollment_token_id": r.enrollment_token_id,
             "credential_version": r.credential_version, "detail": json.loads(r.detail or "{}")} for r in rows]


# ================================================================== users
class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=80)
    display_name: str = Field("", max_length=100)
    role: str
    email: str | None = Field(None, max_length=254)
    tenant_id: str | None = None          # ignored/validated — tenant admins can only create in their own tenant


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(None, max_length=100)
    role: str | None = None


def _user_json(u: User) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "email": u.email, "role": u.role,
            "tenant_id": u.tenant_id, "is_active": u.is_active, "must_change_password": u.must_change_password,
            "locked_until": to_iso(u.locked_until), "last_login_at": to_iso(u.last_login_at),
            "created_at": to_iso(u.created_at),
            "updated_at": to_iso(u.updated_at), "password_changed_at": to_iso(u.password_changed_at)}


def _target_user(db: Session, ctx: TenantContext, user_id: int) -> User:
    u = db.get(User, user_id)
    actor = ctx.principal
    visible = u is not None and (
        (actor.role == PLATFORM_OPERATOR and (u.tenant_id is None or u.tenant_id == ctx.tenant_id))
        or (actor.role in TENANT_ROLES and u.tenant_id == ctx.tenant_id))
    if not visible:
        if u is not None:
            _deny_cross_tenant(db, ctx, f"user:{user_id}", "user id")
        raise HTTPException(404, "not found")
    return u


def _would_orphan_tenant(db: Session, u: User) -> bool:
    """True if `u` is the last active tenant_admin of its tenant."""
    if u.role != TENANT_ADMIN or not u.is_active or u.tenant_id is None:
        return False
    others = db.scalar(select(func.count()).select_from(User).where(
        User.tenant_id == u.tenant_id, User.role == TENANT_ADMIN, User.is_active.is_(True), User.id != u.id))
    return others == 0


@router.get("/users")
def list_users(scope: str = "tenant", ctx: TenantContext = Depends(require_permission("users:manage")),
               db: Session = Depends(get_db)):
    if scope == "platform":
        if ctx.principal.role != PLATFORM_OPERATOR:
            raise HTTPException(403, "platform scope requires platform_operator")
        q = select(User).where(User.tenant_id.is_(None), User.role == PLATFORM_OPERATOR)
    else:
        q = select(User).where(User.tenant_id == ctx.tenant_id)
    return [_user_json(u) for u in db.scalars(q.order_by(User.username)).all()]


@router.post("/users", status_code=201)
def create_user(req: UserCreate, request: Request, ctx: TenantContext = Depends(require_permission("users:manage")),
                db: Session = Depends(get_db)):
    actor = ctx.principal
    if req.role not in assignable_roles(actor.role):
        _audit(db, actor.username, ctx.tenant_id, "permission_denied", "users:create", role=req.role)
        db.commit()
        raise HTTPException(403, f"role '{req.role}' cannot be assigned by {actor.role}")
    if req.role == PLATFORM_OPERATOR:
        tenant_id = None
    elif actor.role == PLATFORM_OPERATOR:
        tenant_id = req.tenant_id or ctx.tenant_id
        if db.get(Tenant, tenant_id) is None:
            raise HTTPException(404, "unknown tenant")
    else:
        if req.tenant_id is not None and req.tenant_id != ctx.tenant_id:     # never trust a client tenant id
            _deny_cross_tenant(db, ctx, req.tenant_id, "user create body tenant_id")
            raise HTTPException(403, "tenant access denied")
        tenant_id = ctx.tenant_id
    email = None
    if req.email:
        email = normalize_email(req.email)
        if email is None:
            raise HTTPException(422, "invalid email address")
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            raise HTTPException(409, "email address already in use")
    user, raw, exp = _create_user(db, actor, req.username, req.display_name, req.role, tenant_id,
                                  request.app.state.settings.password_reset_minutes)
    user.email = email
    _audit(db, actor.username, tenant_id, "user_created", user.username, role=req.role)
    db.commit()
    return {"user": _user_json(user), "setup_token": raw, "setup_token_expires_at": to_iso(exp),
            "setup_url": reset_link(request.app.state.settings, raw),
            "note": "shown once; the user sets a password via POST /api/v1/auth/password-reset/confirm"}


@router.patch("/users/{user_id}")
def update_user(user_id: int, req: UserUpdate, ctx: TenantContext = Depends(require_permission("users:manage")),
                db: Session = Depends(get_db)):
    u = _target_user(db, ctx, user_id)
    actor = ctx.principal
    if req.display_name is not None:
        u.display_name = req.display_name
    if req.role is not None and req.role != u.role:
        allowed = assignable_roles(actor.role)
        if req.role not in allowed or u.role not in allowed:
            _audit(db, actor.username, ctx.tenant_id, "permission_denied", f"user:{u.id}", role=req.role)
            db.commit()
            raise HTTPException(403, f"role change {u.role} -> {req.role} not permitted for {actor.role}")
        if (req.role == PLATFORM_OPERATOR) != (u.role == PLATFORM_OPERATOR):
            raise HTTPException(422, "cannot convert between platform and tenant roles; create a new user")
        if req.role != TENANT_ADMIN and _would_orphan_tenant(db, u):
            raise HTTPException(409, "cannot demote the last active tenant_admin of the tenant")
        old = u.role
        u.role = req.role
        revoke_user_sessions(db, u, "role_changed")            # new role takes effect on next login
        _audit(db, actor.username, u.tenant_id, "user_role_changed", u.username, old=old, new=req.role)
    u.updated_at = utcnow()
    _audit(db, actor.username, u.tenant_id, "user_updated", u.username)
    db.commit()
    return _user_json(u)


@router.post("/users/{user_id}/deactivate")
def deactivate_user(user_id: int, ctx: TenantContext = Depends(require_permission("users:manage")),
                    db: Session = Depends(get_db)):
    u = _target_user(db, ctx, user_id)
    if u.id == ctx.principal.user_id:
        raise HTTPException(409, "you cannot deactivate your own account")
    if _would_orphan_tenant(db, u):
        raise HTTPException(409, "cannot deactivate the last active tenant_admin of the tenant")
    if u.is_active:
        u.is_active, u.updated_at = False, utcnow()
        revoke_user_sessions(db, u, "deactivated")
        _audit(db, ctx.principal.username, u.tenant_id, "user_deactivated", u.username)
        db.commit()
    return _user_json(u)


@router.post("/users/{user_id}/activate")
def activate_user(user_id: int, ctx: TenantContext = Depends(require_permission("users:manage")),
                  db: Session = Depends(get_db)):
    u = _target_user(db, ctx, user_id)
    if not u.is_active:
        u.is_active, u.updated_at, u.failed_logins, u.locked_until = True, utcnow(), 0, None
        _audit(db, ctx.principal.username, u.tenant_id, "user_activated", u.username)
        db.commit()
    return _user_json(u)


@router.post("/users/{user_id}/password-reset")
def admin_password_reset(user_id: int, request: Request, ctx: TenantContext = Depends(require_permission("users:manage")),
                         db: Session = Depends(get_db)):
    u = _target_user(db, ctx, user_id)
    raw, exp = issue_reset_token(db, u, ctx.principal.username, "reset", request.app.state.settings.password_reset_minutes)
    _audit(db, ctx.principal.username, u.tenant_id, "password_reset_issued", u.username)
    db.commit()
    return {"user": u.username, "reset_token": raw, "reset_url": reset_link(request.app.state.settings, raw),
            "expires_at": to_iso(exp), "note": "shown once; deliver it to the user out of band"}



# ================================================================== invitations (human users, tenant-scoped)
class InvitationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)
    role: str
    display_name: str = Field("", max_length=100)
    ttl_hours: float | None = Field(None, gt=0)
    tenant_id: str | None = None          # validated exactly like user creation; never trusted from tenant roles


def _invitation_json(inv: Invitation, now=None) -> dict:
    return {"id": inv.public_id, "tenant_id": inv.tenant_id, "email": inv.email, "display_name": inv.display_name,
            "role": inv.role, "state": invitation_state(inv, now), "created_by": inv.created_by,
            "created_at": to_iso(inv.created_at), "expires_at": to_iso(inv.expires_at),
            "sent_count": inv.sent_count, "last_sent_at": to_iso(inv.last_sent_at), "delivery": inv.delivery,
            "accepted_at": to_iso(inv.accepted_at), "revoked_at": to_iso(inv.revoked_at),
            "revoked_by": inv.revoked_by}


def _own_invitation(db: Session, ctx: TenantContext, public_id: str) -> Invitation:
    inv = db.scalar(select(Invitation).where(Invitation.public_id == public_id))
    if inv is None or inv.tenant_id != ctx.tenant_id:
        if inv is not None:
            _deny_cross_tenant(db, ctx, public_id, "invitation id")
        raise HTTPException(404, "not found")
    return inv


def _deliver(db: Session, settings, inv: Invitation, raw: str, inviter: str) -> dict:
    """Email the link when SMTP is configured; the link is also returned once to the inviting administrator."""
    link = invite_link(settings, raw)
    if email_enabled(settings):
        tenant = db.get(Tenant, inv.tenant_id)
        from saas_backend.services import mailer
        subject, body = invitation_email(settings, tenant.name, inv.role, inviter, link, inv.expires_at)
        status = mailer.notify(db, settings, "invitation", inv.email, subject, body, tenant_id=inv.tenant_id,
                               related_id=inv.public_id)
        ok, detail = status == "sent", ("SMTP accepted" if status == "sent" else "delivery failed")
        inv.delivery = "email_sent" if ok else "email_failed"
    else:
        ok, detail = False, "email not configured — share the link with the invitee securely"
        inv.delivery = "manual"
    return {"invite_url": link, "token": raw, "email_sent": ok, "delivery_detail": detail,
            "note": "the link is shown once and works once; only a hash is stored"}


@router.post("/invitations", status_code=201)
def create_invitation(req: InvitationCreate, request: Request,
                      ctx: TenantContext = Depends(require_permission("users:manage")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    actor = ctx.principal
    if req.role == PLATFORM_OPERATOR or req.role not in assignable_roles(actor.role):
        _audit(db, actor.username, ctx.tenant_id, "permission_denied", "invitations:create", role=req.role)
        db.commit()
        raise HTTPException(403, f"role '{req.role}' cannot be granted by invitation from {actor.role}")
    if actor.role == PLATFORM_OPERATOR:
        tenant_id = req.tenant_id or ctx.tenant_id
    else:
        if req.tenant_id is not None and req.tenant_id != ctx.tenant_id:          # never trust a client tenant id
            _deny_cross_tenant(db, ctx, req.tenant_id, "invitation body tenant_id")
            raise HTTPException(403, "tenant access denied")
        tenant_id = ctx.tenant_id
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        raise HTTPException(404, "unknown tenant")
    if tenant.status != "active":
        raise HTTPException(409, "tenant is suspended — activate it before inviting users")
    email = normalize_email(req.email)
    if email is None:
        raise HTTPException(422, "invalid email address")
    ttl = req.ttl_hours or st.invitation_ttl_hours
    if ttl > st.invitation_max_ttl_hours:
        raise HTTPException(422, f"ttl_hours exceeds the maximum of {st.invitation_max_ttl_hours:g}")
    if db.scalar(select(User.id).where(User.email == email, User.tenant_id == tenant_id)) is not None:
        raise HTTPException(409, "a user with this email address already belongs to this organisation")
    now = utcnow()
    pending = db.scalar(select(Invitation).where(Invitation.tenant_id == tenant_id, Invitation.email == email,
                                                 Invitation.accepted_at.is_(None), Invitation.revoked_at.is_(None),
                                                 Invitation.expires_at > now))
    if pending is not None:
        raise HTTPException(409, "an invitation for this email address is already pending — resend or revoke it")
    inv, raw = build_invitation(tenant_id, email, req.role, req.display_name, actor.username, ttl)
    db.add(inv)
    out = _deliver(db, st, inv, raw, actor.username)
    _audit(db, actor.username, tenant_id, "invitation_created", inv.public_id, role=req.role,
           delivery=inv.delivery, ttl_hours=ttl)
    db.commit()
    return {"invitation": _invitation_json(inv), **out}


@router.get("/invitations")
def list_invitations(state: str | None = None, ctx: TenantContext = Depends(require_permission("users:manage")),
                     db: Session = Depends(get_db)):
    now = utcnow()
    rows = [_invitation_json(i, now) for i in db.scalars(select(Invitation).where(
        Invitation.tenant_id == ctx.tenant_id).order_by(Invitation.created_at.desc()).limit(500)).all()]
    return [r for r in rows if not state or r["state"] == state]


@router.post("/invitations/{public_id}/revoke")
def revoke_invitation(public_id: str, ctx: TenantContext = Depends(require_permission("users:manage")),
                      db: Session = Depends(get_db)):
    inv = _own_invitation(db, ctx, public_id)
    if invitation_state(inv) == "accepted":
        raise HTTPException(409, "invitation already accepted — deactivate the user instead")
    if inv.revoked_at is None:
        inv.revoked_at, inv.revoked_by = utcnow(), ctx.principal.username
        _audit(db, ctx.principal.username, ctx.tenant_id, "invitation_revoked", public_id)
        db.commit()
    return _invitation_json(inv)


@router.post("/invitations/{public_id}/resend")
def resend_invitation(public_id: str, request: Request, ctx: TenantContext = Depends(require_permission("users:manage")),
                      db: Session = Depends(get_db)):
    """Issue a NEW token for a pending/expired invitation; the previous link stops working immediately."""
    st = request.app.state.settings
    inv = _own_invitation(db, ctx, public_id)
    state = invitation_state(inv)
    if state in ("accepted", "revoked"):
        raise HTTPException(409, f"invitation is {state}")
    if db.get(Tenant, inv.tenant_id).status != "active":
        raise HTTPException(409, "tenant is suspended")
    raw = new_invitation_token()
    now = utcnow()
    inv.token_hash, inv.expires_at = token_sha(raw), now + timedelta(hours=st.invitation_ttl_hours)
    inv.sent_count, inv.last_sent_at = (inv.sent_count or 1) + 1, now
    out = _deliver(db, st, inv, raw, ctx.principal.username)
    _audit(db, ctx.principal.username, ctx.tenant_id, "invitation_resent", public_id, delivery=inv.delivery)
    db.commit()
    return {"invitation": _invitation_json(inv), **out}
