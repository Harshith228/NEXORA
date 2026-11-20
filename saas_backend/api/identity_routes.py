"""Unified onboarding identity: which applications a person may open, and a secure single-use handoff to them.

Three web applications share one identity but keep independent sessions and authorisation:
  onboard    sign-in, registration, invitations, password reset (the single entry point)
  app        NEXORA SaaS Orchestrator (fleet, AIOps, incidents, users, audit, ...)
  collector  NEXORA Collector (onboarding, enrollment, registrations; local panels talk to the agent directly)

Handoff (OAuth-style authorization code + PKCE, no long-lived token in any URL):
  1. the target app creates a PKCE verifier and sends the user to onboard with (app, redirect_uri, state, challenge)
  2. the signed-in user's onboard session calls POST /identity/authorize -> a 60 s, single-use code bound to that
     user, app, exact allow-listed redirect URI and challenge
  3. the target app calls POST /identity/token with code + verifier -> its OWN session (access token whose `app`
     claim is that app + an HttpOnly refresh cookie with an app-specific name)
Destinations come from trusted records (role + permissions + account/tenant status) — never from e-mail or domain.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import AuditLog, AuthCode, Tenant, User
from saas_backend.security.auth import Principal, get_db, require_user
from saas_backend.security.rbac import ALL_ROLES, has_permission

router = APIRouter(prefix="/api/v1/identity", tags=["identity"])
CODE_TTL_S = 60
APPS = {"app": "NEXORA SaaS Orchestrator", "collector": "NEXORA Collector"}
_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")


def _audit(db: Session, actor: str, tenant_id: str | None, action: str, target: str | None = None, **detail):
    db.add(AuditLog(actor=actor[:80], tenant_id=tenant_id, action=action, target=target, detail=json.dumps(detail)))


def app_urls(settings) -> dict[str, str]:
    return {"app": settings.app_url.rstrip("/"), "collector": settings.collector_app_url.rstrip("/"),
            "onboard": settings.onboard_url.rstrip("/")}


def allowed_redirect(settings, app: str) -> str:
    """The ONLY redirect URI accepted for an app (exact match; no open redirects)."""
    return f"{app_urls(settings)[app]}/auth/callback"


def eligible(user: User, app: str) -> bool:
    if not user.is_active or user.role not in ALL_ROLES:          # applicants have no application access
        return False
    if app == "app":
        return True
    if app == "collector":                                        # collector management (tenant admin / operator)
        return has_permission(user.role, "collectors:manage") or has_permission(user.role, "enrollment:manage")
    return False


def _tenant_ok(db: Session, user: User) -> bool:
    if user.tenant_id is None:
        return True
    tenant = db.get(Tenant, user.tenant_id)
    return tenant is not None and tenant.status == "active"


def destinations_for(db: Session, user: User, settings) -> list[dict]:
    if not _tenant_ok(db, user):
        return []
    urls = app_urls(settings)
    return [{"app": a, "name": APPS[a], "url": urls[a]} for a in ("app", "collector") if eligible(user, a)]


@router.get("/destinations")
def destinations(request: Request, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    user = db.get(User, p.user_id)
    tenant = db.get(Tenant, user.tenant_id) if user.tenant_id else None
    return {"user": {"display_name": user.display_name, "email": user.email, "role": user.role,
                     "organization": tenant.name if tenant else ("All organisations" if user.tenant_id is None and user.role == "platform_operator" else None)},
            "destinations": destinations_for(db, user, request.app.state.settings),
            "applicant": user.role == "applicant"}


class AuthorizeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    app: str
    redirect_uri: str = Field(max_length=300)
    code_challenge: str = Field(max_length=128)
    code_challenge_method: str = "S256"
    state: str = Field("", max_length=128)


@router.post("/authorize")
def authorize(req: AuthorizeIn, request: Request, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    st = request.app.state.settings
    if req.app not in APPS:
        raise HTTPException(422, "unknown application")
    if req.redirect_uri != allowed_redirect(st, req.app):
        _audit(db, p.username, p.tenant_id, "handoff_denied", req.app, reason="redirect_uri not allow-listed")
        db.commit()
        raise HTTPException(400, "redirect_uri is not allowed for this application")
    if req.code_challenge_method != "S256" or not _CHALLENGE_RE.match(req.code_challenge):
        raise HTTPException(422, "a PKCE S256 code_challenge is required")
    user = db.get(User, p.user_id)
    if not eligible(user, req.app) or not _tenant_ok(db, user):
        _audit(db, p.username, p.tenant_id, "handoff_denied", req.app, reason="not authorised for application")
        db.commit()
        raise HTTPException(403, "your account is not authorised for this application")
    code = "ac_" + secrets.token_urlsafe(32)
    now = utcnow()
    db.add(AuthCode(id=str(uuid.uuid4()), code_hash=hashlib.sha256(code.encode()).hexdigest(), user_id=user.id,
                    app=req.app, redirect_uri=req.redirect_uri, code_challenge=req.code_challenge, created_at=now,
                    expires_at=now + timedelta(seconds=CODE_TTL_S)))
    _audit(db, p.username, p.tenant_id, "handoff_code_issued", req.app)
    db.commit()
    sep = "&" if "?" in req.redirect_uri else "?"
    return {"redirect": f"{req.redirect_uri}{sep}code={code}&state={req.state}", "expires_in": CODE_TTL_S}


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    app: str
    code: str = Field(min_length=10, max_length=200)
    code_verifier: str = Field(min_length=43, max_length=128)
    redirect_uri: str = Field(max_length=300)


def _s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


@router.post("/token")
def token(req: TokenIn, request: Request, db: Session = Depends(get_db)):
    """Exchange a one-time code (+ PKCE verifier) for the target application's own session."""
    from saas_backend.api.auth_routes import _client_key, _session_response   # shared session issuing
    st = request.app.state.settings
    limiter = request.app.state.login_limiter
    key = "handoff:" + _client_key(request)
    if limiter.retry_after(key):
        raise HTTPException(429, "too many attempts — try again later")
    invalid = HTTPException(400, "invalid, expired or already used authorization code")
    ac = db.scalar(select(AuthCode).where(AuthCode.code_hash == hashlib.sha256(req.code.encode()).hexdigest()))
    now = utcnow()
    if (ac is None or ac.used_at is not None or ac.expires_at <= now or ac.app != req.app
            or ac.redirect_uri != req.redirect_uri or _s256(req.code_verifier) != ac.code_challenge):
        limiter.failure(key)
        if ac is not None and ac.used_at is not None:
            _audit(db, f"user:{ac.user_id}", None, "handoff_code_reuse", ac.app)
            db.commit()
        raise invalid
    res = db.execute(update(AuthCode).where(AuthCode.id == ac.id, AuthCode.used_at.is_(None)).values(used_at=now))
    if res.rowcount != 1:                                       # single use, also under concurrency
        db.rollback()
        raise invalid
    user = db.get(User, ac.user_id)
    if user is None or not eligible(user, ac.app) or not _tenant_ok(db, user):
        db.commit()
        raise HTTPException(403, "your account is not authorised for this application")
    user.last_login_at = now
    _audit(db, user.username, user.tenant_id, "handoff_completed", ac.app, at=to_iso(now))
    return _session_response(request, db, user, app=ac.app)


# ------------------------------------------------------------------ NEXORA Collector application helpers
collector_app = APIRouter(prefix="/api/v1/collector-app", tags=["collector app"])


@collector_app.get("/organizations")
def collector_app_organizations(p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    """Organisations whose collectors this person may manage (operator: all active; tenant admin: own only)."""
    user = db.get(User, p.user_id)
    if not eligible(user, "collector"):
        raise HTTPException(403, "collector management not permitted")
    q = select(Tenant).where(Tenant.status == "active").order_by(Tenant.name)
    if user.role != "platform_operator":
        q = q.where(Tenant.id == user.tenant_id)
    return [{"id": t.id, "name": t.name, "region": t.region} for t in db.scalars(q).all()]
