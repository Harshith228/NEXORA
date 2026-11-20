"""Self-service accounts and access requests with administrator approval.

A person can (1) CREATE AN ACCOUNT and (2) REQUEST ACCESS to an organisation — in one step (when they hold an
organisation access link) or separately (create the account, verify the e-mail, sign in, then request access).

Public (no session):
  POST /api/v1/auth/registration/organization   resolve an organisation access link (token-gated)
  POST /api/v1/auth/registration                create an applicant account (+ optional access request)
  POST /api/v1/auth/registration/verify         prove e-mail ownership (single-use, expiring token)
  POST /api/v1/auth/registration/resend         new verification link (always 202)
Applicant (signed in, role "applicant" — no tenant, no permissions):
  GET  /api/v1/me/organizations                 organisations that opted in to access requests
  GET  /api/v1/me/access-requests               own requests and their status
  POST /api/v1/me/access-requests               request a role in an organisation
  POST /api/v1/me/access-requests/{id}/cancel
Administration (JWT + access_requests:review; tenant-scoped, operators may review every tenant):
  /api/v1/admin/registration-links[/{id}/revoke], /api/v1/admin/registration-settings
  /api/v1/admin/access-requests[/summary|/{id}/approve|/{id}/reject|/{id}/request-info]

Security model
  * An applicant account has role "applicant": no tenant and no permissions, so every data API refuses it
    (tenant_context -> 403). Access is granted only when an administrator approves a request, which turns the
    same account into a member of that tenant with the APPROVED role (requested_role and approved_role are kept
    apart). An account belongs to one organisation; approving one request cancels the applicant's other requests.
  * Organisations are never listed to anonymous visitors. Signed-in, e-mail-verified applicants see only
    organisations that opted in ("access_requests_discoverable") and have an active administrator; otherwise an
    access link created by the organisation's administrator is required. Tenant ids from the browser are only
    accepted after this server-side check.
  * Duplicate e-mails receive the identical public answer and create nothing (the owner is told by e-mail).
  * Reviewers cannot decide their own request; tenant admins only see their own tenant (other ids -> 404, audited).
"""
from __future__ import annotations

import json
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import (OPEN_REQUEST_STATES, AccessRequest, AuditLog, PasswordResetToken,
                                        RegistrationLink, Tenant, User)
from saas_backend.security.auth import Principal, TenantContext, get_db, hash_password, require_permission, require_user
from saas_backend.security.rbac import APPLICANT, PLATFORM_OPERATOR, TENANT_ADMIN, TENANT_ROLES, assignable_roles
from saas_backend.security.sessions import issue_reset_token, password_problems
from saas_backend.services import mailer
from saas_backend.services.notifications import decrypt_secret, encrypt_secret
from saas_backend.services.onboarding import normalize_email, token_sha

public = APIRouter(prefix="/api/v1/auth/registration", tags=["registration"])
me = APIRouter(prefix="/api/v1/me", tags=["applicant"])
admin = APIRouter(prefix="/api/v1/admin", tags=["access requests"])

ROLE_INFO = {
    "tenant_admin": {"label": "Tenant Admin", "summary": "Manage organisation users, collectors and settings; review access requests."},
    "incident_responder": {"label": "Incident Responder", "summary": "Investigate, acknowledge and resolve incidents; view related metrics."},
    "tenant_viewer": {"label": "Tenant Viewer", "summary": "Read-only dashboards, metrics, incidents and reports."},
}
ROLES_PUBLIC = [{"value": r, **ROLE_INFO[r]} for r in TENANT_ROLES]
REVIEWABLE = ("pending_approval", "info_requested")
DISCOVERABLE = "access_requests_discoverable"
MAX_OPEN_PER_APPLICANT = 5
INVALID_LINK = "this organisation access link is invalid or has expired — ask your administrator for a new one"
ACCEPTED = {"status": "submitted",
            "message": "If the details are valid, we've sent a verification link to the e-mail address. Verify it, then "
                       "sign in to request access (or follow your request). Your organisation's administrator must "
                       "approve your account before you can access NEXORA."}
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def _audit(db: Session, actor: str, tenant_id: str | None, action: str, target: str | None = None, **detail):
    db.add(AuditLog(actor=actor[:80], tenant_id=tenant_id, action=action, target=target, detail=json.dumps(detail)))


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _guard(request: Request, scope: str) -> str:
    key = f"{scope}:ip:{_client(request)}"
    wait = request.app.state.login_limiter.retry_after(key)
    if wait:
        raise HTTPException(429, "too many attempts — try again later", headers={"Retry-After": str(int(wait))})
    return key


def _has_active_admin(db: Session, tenant_id: str) -> bool:
    return db.scalar(select(User.id).where(User.tenant_id == tenant_id, User.role == TENANT_ADMIN,
                                           User.is_active.is_(True)).limit(1)) is not None


def _accepting(db: Session, tenant: Tenant | None) -> bool:
    """An organisation accepts access requests only while active and administered."""
    return tenant is not None and tenant.status == "active" and _has_active_admin(db, tenant.id)


def _discoverable(t: Tenant) -> bool:
    return bool(json.loads(t.settings_json or "{}").get(DISCOVERABLE))


def _usable_link(db: Session, raw: str) -> RegistrationLink | None:
    link = db.scalar(select(RegistrationLink).where(RegistrationLink.token_hash == token_sha(raw)))
    if link is None or link.revoked_at is not None or link.expires_at <= utcnow():
        return None
    if link.max_uses is not None and link.uses >= link.max_uses:
        return None
    return link if _accepting(db, db.get(Tenant, link.tenant_id)) else None


def _domains(link: RegistrationLink | None) -> list[str]:
    return [d for d in ((link.allowed_domains if link else "") or "").split(",") if d]


def _consume_link(db: Session, link: RegistrationLink) -> bool:
    res = db.execute(update(RegistrationLink).where(
        RegistrationLink.id == link.id, RegistrationLink.revoked_at.is_(None),
        or_(RegistrationLink.max_uses.is_(None), RegistrationLink.uses < RegistrationLink.max_uses))
        .values(uses=RegistrationLink.uses + 1, last_used_at=utcnow()))
    return res.rowcount == 1


def _base(st) -> str:
    return st.public_url.rstrip("/")


def link_url(st, raw: str) -> str:
    """Shareable organisation access link: /request-access/<token> (the SPA strips the token from the address bar)."""
    return f"{_base(st)}/request-access/{raw}"


def _new_request(user: User, tenant_id: str, role: str, status: str, link_id: str | None) -> AccessRequest:
    now = utcnow()
    return AccessRequest(id=str(uuid.uuid4()), public_id="req-" + secrets.token_hex(6), tenant_id=tenant_id,
                         registration_link_id=link_id, full_name=user.display_name, email=user.email,
                         requested_role=role, status=status, user_id=user.id, email_verified_at=user.email_verified_at,
                         created_at=now, updated_at=now)


def _notify_admins(db: Session, st, ar: AccessRequest) -> list[str]:
    tenant = db.get(Tenant, ar.tenant_id)
    admins = db.scalars(select(User).where(User.tenant_id == ar.tenant_id, User.role == TENANT_ADMIN,
                                           User.is_active.is_(True), User.email.is_not(None))).all()
    return [mailer.notify(db, st, "access_request_new", a.email, f"New access request for {tenant.name}",
                          f"{ar.full_name} <{ar.email}> requested access to {tenant.name} as "
                          f"{ROLE_INFO[ar.requested_role]['label']}.\n\nReview it in NEXORA: {_base(st)}/admin/access-requests\n",
                          tenant_id=ar.tenant_id, related_id=ar.public_id) for a in admins]


def _send_verification(db: Session, st, user: User, org_name: str | None) -> tuple[str, str]:
    raw, _ = issue_reset_token(db, user, "self-registration", "verify", st.registration_verify_hours * 60)
    url = f"{_base(st)}/verify-email#token={raw}"
    what = f"your request to join {org_name}" if org_name else "creating your NEXORA account"
    status = mailer.notify(db, st, "email_verification", user.email, "Verify your e-mail address for NEXORA",
                           f"Hello {user.display_name},\n\nConfirm this address to continue {what}:\n{url}\n\n"
                           f"The link works once and expires in {st.registration_verify_hours:g} hours. If you didn't "
                           "sign up, ignore this message.\n", related_id=f"user:{user.id}")
    return status, url


def _check_role(role: str, db: Session, tenant_id: str | None) -> None:
    if role not in TENANT_ROLES:                    # platform_operator / applicant can never be requested
        _audit(db, "anonymous", tenant_id, "registration_role_rejected", None, role=role[:40])
        db.commit()
        raise HTTPException(422, "requested_role must be one of: " + ", ".join(TENANT_ROLES))


# ================================================================== public
class LinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(min_length=10, max_length=200)


class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")            # tenant_id / approved_role / status cannot be supplied
    full_name: str = Field(min_length=2, max_length=100)
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    code: str | None = Field(None, min_length=10, max_length=200)   # optional organisation access link
    requested_role: str | None = None                                # required together with code


class TokenIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)


class ResendIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)


@public.post("/organization")
def resolve_link(req: LinkIn, request: Request, db: Session = Depends(get_db)):
    key = _guard(request, "reglink")
    link = _usable_link(db, req.code)
    if link is None:
        request.app.state.login_limiter.failure(key)
        raise HTTPException(400, INVALID_LINK)
    return {"organization": db.get(Tenant, link.tenant_id).name, "allowed_domains": _domains(link), "roles": ROLES_PUBLIC}


@public.post("", status_code=202)
def register(req: RegisterIn, request: Request, db: Session = Depends(get_db)):
    st = request.app.state.settings
    key = _guard(request, "register")
    request.app.state.login_limiter.failure(key)          # every sign-up counts towards the per-client window
    link = None
    if req.code is not None:
        link = _usable_link(db, req.code)
        if link is None:
            raise HTTPException(400, INVALID_LINK)
        if req.requested_role is None:
            raise HTTPException(422, "choose the role you are requesting")
    if req.requested_role is not None:
        if link is None:
            raise HTTPException(422, "a role can be requested here only with an organisation access link; "
                                     "otherwise sign in after verifying your e-mail and request access")
        _check_role(req.requested_role, db, link.tenant_id)
    email = normalize_email(req.email)
    if email is None:
        raise HTTPException(422, "enter a valid work e-mail address")
    domains = _domains(link)
    if domains and email.split("@", 1)[1] not in domains:
        raise HTTPException(422, "use your work e-mail address for this organisation (" + ", ".join(domains) + ")")
    problems = password_problems(req.password, email.split("@")[0])
    if problems:
        raise HTTPException(422, "password policy: " + "; ".join(problems))

    if db.scalar(select(User.id).where(User.email == email)) is not None:
        # identical public answer; tell the address owner instead (no enumeration, nothing created)
        mailer.notify(db, st, "registration_duplicate", email, "Your NEXORA sign-up",
                      "Someone (probably you) tried to create a NEXORA account with this address, but an account "
                      f"already exists. Sign in or use 'Forgot password':\n{_base(st)}/login\n")
        _audit(db, "anonymous", link.tenant_id if link else None, "registration_duplicate", None)
        db.commit()
        return {**ACCEPTED, "verification_email": "sent" if mailer.provider_configured(st) else "pending"}
    if link is not None and not _consume_link(db, link):
        db.rollback()
        raise HTTPException(400, INVALID_LINK)

    now = utcnow()
    user = User(username=_username_for(db, email), display_name=req.full_name.strip(), email=email, role=APPLICANT,
                tenant_id=None, password_hash=hash_password(req.password), is_active=True, created_at=now,
                password_changed_at=now)
    db.add(user)
    db.flush()
    org = None
    if link is not None:
        org = db.get(Tenant, link.tenant_id).name
        ar = _new_request(user, link.tenant_id, req.requested_role, "pending_email_verification", link.public_id)
        db.add(ar)
        _audit(db, "anonymous", link.tenant_id, "access_request_submitted", ar.public_id,
               requested_role=req.requested_role, link=link.public_id)
    delivery, url = _send_verification(db, st, user, org)
    _audit(db, "anonymous", None, "applicant_account_created", user.username, verification_email=delivery,
           with_request=link is not None)
    db.commit()
    out = {**ACCEPTED, "verification_email": delivery, "account_created": True, "request_submitted": link is not None}
    if st.demo_mode and delivery == "pending":
        out["dev_verification_url"] = url       # DEMO MODE ONLY: no e-mail provider, so show the link on screen
    return out


@public.post("/verify")
def verify_email(req: TokenIn, request: Request, db: Session = Depends(get_db)):
    st = request.app.state.settings
    key = _guard(request, "verify")
    now = utcnow()
    pr = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_sha(req.token)))
    if pr is None or pr.purpose != "verify" or pr.used_at is not None or pr.expires_at <= now:
        request.app.state.login_limiter.failure(key)
        raise HTTPException(400, "this verification link is invalid, expired or has already been used")
    res = db.execute(update(PasswordResetToken).where(PasswordResetToken.id == pr.id, PasswordResetToken.used_at.is_(None))
                     .values(used_at=now))
    if res.rowcount != 1:                                           # single use, also under concurrency
        db.rollback()
        raise HTTPException(400, "this verification link is invalid, expired or has already been used")
    user = db.get(User, pr.user_id)
    user.email_verified_at = user.email_verified_at or now
    pending = db.scalars(select(AccessRequest).where(AccessRequest.user_id == user.id,
                                                     AccessRequest.status == "pending_email_verification")).all()
    orgs = []
    for ar in pending:
        ar.status, ar.email_verified_at, ar.updated_at = "pending_approval", now, now
        db.flush()
        outcomes = _notify_admins(db, st, ar)
        orgs.append(db.get(Tenant, ar.tenant_id).name)
        _audit(db, f"applicant:{user.username}", ar.tenant_id, "access_request_email_verified", ar.public_id,
               admins_notified=outcomes.count("sent"), admins_pending=outcomes.count("pending"))
    _audit(db, user.username, None, "email_verified", user.username)
    db.commit()
    return {"status": "pending_approval" if orgs else "verified", "organizations": orgs,
            "message": ("Your access request has been submitted. Your organization's administrator must approve your "
                        "account before you can access NEXORA.") if orgs else
                       "Your e-mail address is verified. Sign in to request access to your organisation."}


@public.post("/resend", status_code=202)
def resend_verification(req: ResendIn, request: Request, db: Session = Depends(get_db)):
    st = request.app.state.settings
    key = _guard(request, "verify")
    request.app.state.login_limiter.failure(key)
    email = normalize_email(req.email)
    user = db.scalar(select(User).where(User.email == email)) if email else None
    out = {"accepted": True, "message": "If an unverified account exists for this address, a new link has been sent."}
    if user is not None and user.role == APPLICANT and user.email_verified_at is None and user.is_active:
        delivery, url = _send_verification(db, st, user, None)
        _audit(db, "anonymous", None, "verification_resent", user.username, verification_email=delivery)
        db.commit()
        if st.demo_mode and delivery == "pending":
            out["dev_verification_url"] = url
    return out


def _username_for(db: Session, email: str) -> str:
    base = re.sub(r"[^a-z0-9._-]", "", email.split("@")[0].lower()).lstrip("._-")[:60] or "user"
    base = base if len(base) >= 3 else f"{base}-user"
    name, n = base, 1
    while db.scalar(select(User.id).where(User.username == name)) is not None:
        n += 1
        name = f"{base}-{n}"
    return name


# ================================================================== applicant (signed in)
def _applicant(p: Principal, db: Session) -> User:
    user = db.get(User, p.user_id)
    if user is None or user.role != APPLICANT:
        raise HTTPException(403, "only accounts without an organisation can request access")
    if user.email_verified_at is None:
        raise HTTPException(403, "verify your e-mail address first")
    return user


def _my_json(db: Session, ar: AccessRequest) -> dict:
    t = db.get(Tenant, ar.tenant_id)
    return {"id": ar.public_id, "organization": t.name if t else "—", "requested_role": ar.requested_role,
            "approved_role": ar.approved_role, "status": ar.status, "created_at": to_iso(ar.created_at),
            "updated_at": to_iso(ar.updated_at), "decided_at": to_iso(ar.reviewed_at),
            "rejection_reason": ar.rejection_reason, "info_message": ar.info_message}   # reviewer identity not exposed


class MyRequestIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requested_role: str
    organization_id: str | None = Field(None, max_length=40)       # validated: must be discoverable
    code: str | None = Field(None, min_length=10, max_length=200)  # or an organisation access link


@me.get("/organizations")
def discoverable_orgs(p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    _applicant(p, db)
    out = [{"id": t.id, "name": t.name} for t in db.scalars(select(Tenant).where(Tenant.status == "active")
                                                               .order_by(Tenant.name)).all()
           if _discoverable(t) and _has_active_admin(db, t.id)]
    return {"organizations": out, "roles": ROLES_PUBLIC}


@me.get("/access-requests")
def my_requests(p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    return [_my_json(db, ar) for ar in db.scalars(select(AccessRequest).where(AccessRequest.user_id == p.user_id)
                                                  .order_by(AccessRequest.created_at.desc())).all()]


@me.post("/access-requests", status_code=201)
def create_my_request(req: MyRequestIn, request: Request, p: Principal = Depends(require_user),
                      db: Session = Depends(get_db)):
    st = request.app.state.settings
    user = _applicant(p, db)
    link = None
    if req.code:
        link = _usable_link(db, req.code)
        if link is None:
            raise HTTPException(400, INVALID_LINK)
        tenant = db.get(Tenant, link.tenant_id)
        domains = _domains(link)
        if domains and user.email.split("@", 1)[1] not in domains:
            raise HTTPException(422, "this access link is limited to " + ", ".join(domains) + " addresses")
    elif req.organization_id:
        tenant = db.get(Tenant, req.organization_id)
        if tenant is None or not _discoverable(tenant) or not _accepting(db, tenant):
            _audit(db, user.username, None, "access_request_target_denied", req.organization_id[:40])
            db.commit()
            raise HTTPException(404, "organisation not found")       # never confirm hidden organisations
    else:
        raise HTTPException(422, "choose an organisation or paste an organisation access link")
    _check_role(req.requested_role, db, tenant.id)
    open_q = select(AccessRequest).where(AccessRequest.user_id == user.id, AccessRequest.status.in_(OPEN_REQUEST_STATES))
    if any(ar.tenant_id == tenant.id for ar in db.scalars(open_q).all()):
        raise HTTPException(409, "you already have an open request for this organisation")
    if db.scalar(select(func.count()).select_from(open_q.subquery())) >= MAX_OPEN_PER_APPLICANT:
        raise HTTPException(429, f"at most {MAX_OPEN_PER_APPLICANT} open requests at a time")
    if link is not None and not _consume_link(db, link):
        db.rollback()
        raise HTTPException(400, INVALID_LINK)
    ar = _new_request(user, tenant.id, req.requested_role, "pending_approval", link.public_id if link else None)
    db.add(ar)
    db.flush()
    outcomes = _notify_admins(db, st, ar)
    _audit(db, user.username, tenant.id, "access_request_submitted", ar.public_id, requested_role=ar.requested_role,
           via="access link" if link else "organisation list", admins_notified=outcomes.count("sent"))
    db.commit()
    return _my_json(db, ar)


@me.post("/access-requests/{public_id}/cancel")
def cancel_my_request(public_id: str, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    ar = db.scalar(select(AccessRequest).where(AccessRequest.public_id == public_id, AccessRequest.user_id == p.user_id))
    if ar is None:
        raise HTTPException(404, "not found")
    if ar.status not in OPEN_REQUEST_STATES:
        raise HTTPException(409, f"request is already {ar.status}")
    ar.status, ar.updated_at = "cancelled", utcnow()
    _audit(db, p.username, ar.tenant_id, "access_request_cancelled", ar.public_id)
    db.commit()
    return _my_json(db, ar)


# ================================================================== administration: links & settings
class LinkCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    description: str = Field("", max_length=200)
    ttl_days: float = Field(30, gt=0)
    max_uses: int | None = Field(None, ge=1, le=10_000)
    allowed_domains: list[str] = Field(default_factory=list, max_length=10)


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    discoverable: bool


class SendLinkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    emails: list[str] = Field(min_length=1, max_length=20)
    message: str = Field("", max_length=500)


def _link_state(link: RegistrationLink, now) -> str:
    return ("revoked" if link.revoked_at else "expired" if link.expires_at <= now
            else "exhausted" if link.max_uses is not None and link.uses >= link.max_uses else "active")


def _link_json(link: RegistrationLink, now=None, *, st=None, db: Session | None = None) -> dict:
    now = now or utcnow()
    state = _link_state(link, now)
    out = {"id": link.public_id, "tenant_id": link.tenant_id, "description": link.description, "state": state,
           "allowed_domains": _domains(link), "uses": link.uses, "max_uses": link.max_uses,
           "created_by": link.created_by, "created_at": to_iso(link.created_at), "expires_at": to_iso(link.expires_at),
           "last_used_at": to_iso(link.last_used_at), "revoked_at": to_iso(link.revoked_at)}
    if st is not None and state == "active":                    # only live links can be copied again
        raw = decrypt_secret(st, link.token_encrypted)
        out["url"] = link_url(st, raw) if raw else None
    if db is not None:
        rows = db.execute(select(AccessRequest.status, func.count()).where(
            AccessRequest.registration_link_id == link.public_id).group_by(AccessRequest.status)).all()
        counts = {s: n for s, n in rows}
        out["requests"] = {"total": sum(counts.values()), "open": sum(counts.get(s, 0) for s in OPEN_REQUEST_STATES),
                           "approved": counts.get("approved", 0), "rejected": counts.get("rejected", 0)}
    return out


@admin.get("/registration-settings")
def get_registration_settings(ctx: TenantContext = Depends(require_permission("access_requests:review")),
                              db: Session = Depends(get_db)):
    t = db.get(Tenant, ctx.tenant_id)
    return {"tenant_id": t.id, "discoverable": _discoverable(t), "has_active_admin": _has_active_admin(db, t.id)}


@admin.put("/registration-settings")
def put_registration_settings(req: SettingsIn, ctx: TenantContext = Depends(require_permission("access_requests:review")),
                              db: Session = Depends(get_db)):
    t = db.get(Tenant, ctx.tenant_id)
    if req.discoverable and not _has_active_admin(db, t.id):
        raise HTTPException(409, "this organisation has no active administrator yet")
    s = json.loads(t.settings_json or "{}")
    s[DISCOVERABLE] = req.discoverable
    t.settings_json, t.updated_at = json.dumps(s), utcnow()
    _audit(db, ctx.principal.username, t.id, "registration_settings_changed", t.id, discoverable=req.discoverable)
    db.commit()
    return {"tenant_id": t.id, "discoverable": req.discoverable, "has_active_admin": True}


@admin.post("/registration-links", status_code=201)
def create_link(req: LinkCreate, request: Request, ctx: TenantContext = Depends(require_permission("access_requests:review")),
                db: Session = Depends(get_db)):
    st = request.app.state.settings
    if req.ttl_days > st.registration_link_max_days:
        raise HTTPException(422, f"ttl_days exceeds the maximum of {st.registration_link_max_days:g}")
    tenant = db.get(Tenant, ctx.tenant_id)
    if tenant.status != "active":
        raise HTTPException(409, "organisation is suspended")
    if not _has_active_admin(db, ctx.tenant_id):
        raise HTTPException(409, "this organisation has no active administrator yet — invite the initial tenant "
                                 "admin before opening self-registration")
    domains = sorted({d.strip().lower().lstrip("@") for d in req.allowed_domains if d.strip()})
    bad = [d for d in domains if not DOMAIN_RE.match(d)]
    if bad:
        raise HTTPException(422, f"invalid domain: {bad[0]}")
    raw = "org_" + secrets.token_urlsafe(32)
    now = utcnow()
    link = RegistrationLink(id=str(uuid.uuid4()), public_id="lnk-" + secrets.token_hex(6), tenant_id=ctx.tenant_id,
                            token_hash=token_sha(raw), token_encrypted=encrypt_secret(st, raw),
                            description=req.description or None,
                            allowed_domains=",".join(domains) or None, created_by=ctx.principal.username,
                            created_at=now, expires_at=now + timedelta(days=req.ttl_days), max_uses=req.max_uses)
    db.add(link)
    _audit(db, ctx.principal.username, ctx.tenant_id, "registration_link_created", link.public_id,
           ttl_days=req.ttl_days, max_uses=req.max_uses, domains=domains)
    db.commit()
    return {**_link_json(link, now), "url": link_url(st, raw), "code": raw,
            "note": "anyone holding this link can REQUEST access — every request still needs approval"}


@admin.get("/registration-links")
def list_links(request: Request, ctx: TenantContext = Depends(require_permission("access_requests:review")),
               db: Session = Depends(get_db)):
    now, st = utcnow(), request.app.state.settings
    return [_link_json(x, now, st=st, db=db) for x in db.scalars(select(RegistrationLink).where(
        RegistrationLink.tenant_id == ctx.tenant_id).order_by(RegistrationLink.created_at.desc())).all()]


@admin.post("/registration-links/{public_id}/send")
def send_link(public_id: str, req: SendLinkIn, request: Request,
              ctx: TenantContext = Depends(require_permission("access_requests:review")), db: Session = Depends(get_db)):
    """E-mail an active access link to colleagues. Each result is 'sent' only if the provider accepted it."""
    st = request.app.state.settings
    link = db.scalar(select(RegistrationLink).where(RegistrationLink.public_id == public_id))
    if link is None or link.tenant_id != ctx.tenant_id:
        if link is not None:
            _audit(db, ctx.principal.username, ctx.tenant_id, "cross_tenant_denied", public_id, via="registration link id")
            db.commit()
        raise HTTPException(404, "not found")
    raw = decrypt_secret(st, link.token_encrypted)
    if _link_state(link, utcnow()) != "active" or not raw:
        raise HTTPException(409, "only active links can be sent")
    tenant = db.get(Tenant, link.tenant_id)
    domains = _domains(link)
    results = []
    for e in req.emails:
        email = normalize_email(e)
        if email is None:
            results.append({"email": e[:254], "status": "invalid"})
            continue
        if domains and email.split("@", 1)[1] not in domains:
            results.append({"email": email, "status": "domain_not_allowed"})
            continue
        body = (f"You've been invited to request access to {tenant.name} on NEXORA."
                + (f"\n\n{req.message}" if req.message else "")
                + f"\n\nCreate your account and request a role here:\n{link_url(st, raw)}\n\n"
                "An administrator reviews every request before access is granted.\n")
        status = mailer.notify(db, st, "access_link", email, f"Request access to {tenant.name} on NEXORA", body,
                               tenant_id=tenant.id, related_id=link.public_id)
        results.append({"email": email, "status": status})
    _audit(db, ctx.principal.username, ctx.tenant_id, "registration_link_sent", public_id,
           sent=sum(r["status"] == "sent" for r in results), pending=sum(r["status"] == "pending" for r in results))
    db.commit()
    return {"results": results}


@admin.post("/registration-links/{public_id}/revoke")
def revoke_link(public_id: str, ctx: TenantContext = Depends(require_permission("access_requests:review")),
                db: Session = Depends(get_db)):
    link = db.scalar(select(RegistrationLink).where(RegistrationLink.public_id == public_id))
    if link is None or link.tenant_id != ctx.tenant_id:
        if link is not None:
            _audit(db, ctx.principal.username, ctx.tenant_id, "cross_tenant_denied", public_id, via="registration link id")
            db.commit()
        raise HTTPException(404, "not found")
    if link.revoked_at is None:
        link.revoked_at, link.revoked_by = utcnow(), ctx.principal.username
        _audit(db, ctx.principal.username, ctx.tenant_id, "registration_link_revoked", public_id)
        db.commit()
    return _link_json(link)


# ================================================================== administration: access requests
def _verification(db: Session, ar: AccessRequest, now) -> str:
    if ar.email_verified_at:
        return "verified"
    if ar.user_id:
        u = db.get(User, ar.user_id)
        if u is not None and u.email_verified_at:
            return "verified"
    if ar.verification_expires_at and ar.verification_expires_at <= now:
        return "expired"
    return "pending"


def _req_json(db: Session, ar: AccessRequest, now=None) -> dict:
    now = now or utcnow()
    tenant = db.get(Tenant, ar.tenant_id)
    return {"id": ar.public_id, "tenant_id": ar.tenant_id, "organization": tenant.name if tenant else ar.tenant_id,
            "full_name": ar.full_name, "email": ar.email, "requested_role": ar.requested_role,
            "approved_role": ar.approved_role, "status": ar.status, "email_verification": _verification(db, ar, now),
            "email_verified_at": to_iso(ar.email_verified_at), "created_at": to_iso(ar.created_at),
            "updated_at": to_iso(ar.updated_at), "reviewed_by": ar.reviewed_by, "reviewed_at": to_iso(ar.reviewed_at),
            "rejection_reason": ar.rejection_reason, "info_message": ar.info_message,
            "registration_link": ar.registration_link_id}


def _scope_query(ctx: TenantContext, scope: str):
    if scope == "all":
        if ctx.principal.role != PLATFORM_OPERATOR:
            raise HTTPException(403, "scope=all requires platform_operator")
        return select(AccessRequest)
    return select(AccessRequest).where(AccessRequest.tenant_id == ctx.tenant_id)


def _own_request(db: Session, ctx: TenantContext, public_id: str) -> AccessRequest:
    ar = db.scalar(select(AccessRequest).where(AccessRequest.public_id == public_id))
    allowed = ar is not None and (ctx.principal.role == PLATFORM_OPERATOR or ar.tenant_id == ctx.tenant_id)
    if not allowed:
        if ar is not None:
            _audit(db, ctx.principal.username, ctx.tenant_id, "cross_tenant_denied", public_id, via="access request id")
            db.commit()
        raise HTTPException(404, "not found")
    return ar


@admin.get("/access-requests")
def list_requests(status: str | None = None, scope: str = "tenant", link: str | None = None,
                  ctx: TenantContext = Depends(require_permission("access_requests:review")), db: Session = Depends(get_db)):
    q = _scope_query(ctx, scope)
    if link:
        q = q.where(AccessRequest.registration_link_id == link)
    if status == "open":
        q = q.where(AccessRequest.status.in_(OPEN_REQUEST_STATES))
    elif status:
        q = q.where(AccessRequest.status == status)
    now = utcnow()
    return [_req_json(db, ar, now) for ar in db.scalars(q.order_by(AccessRequest.created_at.desc()).limit(1000)).all()]


@admin.get("/access-requests/summary")
def requests_summary(scope: str = "tenant", ctx: TenantContext = Depends(require_permission("access_requests:review")),
                     db: Session = Depends(get_db)):
    q = _scope_query(ctx, scope).with_only_columns(AccessRequest.status, func.count()).group_by(AccessRequest.status)
    counts = {s: n for s, n in db.execute(q).all()}
    return {"counts": counts, "awaiting_review": sum(counts.get(s, 0) for s in REVIEWABLE)}


class ApproveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str | None = None              # approve a different permitted role than requested


class RejectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field("", max_length=500)


class InfoIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=3, max_length=500)


def _reviewer_guard(db: Session, ctx: TenantContext, ar: AccessRequest) -> None:
    reviewer = db.get(User, ctx.principal.user_id)
    if reviewer is not None and (reviewer.email == ar.email or ar.user_id == reviewer.id):
        _audit(db, ctx.principal.username, ar.tenant_id, "self_approval_denied", ar.public_id)
        db.commit()
        raise HTTPException(403, "you cannot review your own access request")


@admin.post("/access-requests/{public_id}/approve")
def approve(public_id: str, req: ApproveIn, request: Request,
            ctx: TenantContext = Depends(require_permission("access_requests:review")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    ar = _own_request(db, ctx, public_id)
    _reviewer_guard(db, ctx, ar)
    if ar.status == "pending_email_verification":
        raise HTTPException(409, "the applicant has not verified their e-mail address yet")
    if ar.status not in REVIEWABLE:
        raise HTTPException(409, f"request is already {ar.status}")
    role = req.role or ar.requested_role
    if role not in TENANT_ROLES or role not in assignable_roles(ctx.principal.role):
        _audit(db, ctx.principal.username, ar.tenant_id, "permission_denied", ar.public_id, role=role[:40])
        db.commit()
        raise HTTPException(403, f"role '{role}' cannot be granted here")
    tenant = db.get(Tenant, ar.tenant_id)
    if tenant is None or tenant.status != "active":
        raise HTTPException(409, "organisation is suspended")
    user = db.get(User, ar.user_id) if ar.user_id else None
    if user is not None:
        if user.role != APPLICANT or user.tenant_id is not None:
            raise HTTPException(409, "this account already belongs to an organisation")
        if not user.is_active or user.email_verified_at is None:
            raise HTTPException(409, "the applicant account is inactive or unverified")
    elif db.scalar(select(User.id).where(User.email == ar.email)) is not None:
        raise HTTPException(409, "an account with this e-mail address already exists")
    now = utcnow()
    res = db.execute(update(AccessRequest).where(AccessRequest.id == ar.id, AccessRequest.status.in_(REVIEWABLE))
                     .values(status="approved", approved_role=role, reviewed_by=ctx.principal.username,
                             reviewed_at=now, updated_at=now))
    if res.rowcount != 1:                                           # concurrent decision
        db.rollback()
        raise HTTPException(409, "request was already decided")
    if user is not None:                                            # activate membership on the SAME account
        user.role, user.tenant_id, user.updated_at = role, ar.tenant_id, now
    else:                                                           # legacy request without an account (rev. 0007)
        user = User(username=_username_for(db, ar.email), display_name=ar.full_name, email=ar.email, role=role,
                    tenant_id=ar.tenant_id, password_hash=ar.password_hash, is_active=True, created_at=now,
                    password_changed_at=now, email_verified_at=ar.email_verified_at or now)
        db.add(user)
    db.flush()
    db.execute(update(AccessRequest).where(AccessRequest.id == ar.id).values(user_id=user.id, password_hash=None))
    # an account belongs to one organisation: the applicant's other open requests are withdrawn
    db.execute(update(AccessRequest).where(AccessRequest.user_id == user.id, AccessRequest.id != ar.id,
                                           AccessRequest.status.in_(OPEN_REQUEST_STATES))
               .values(status="cancelled", updated_at=now))
    delivery = mailer.notify(db, st, "access_request_approved", ar.email, f"Your access to {tenant.name} on NEXORA was approved",
                             f"Hello {ar.full_name},\n\nYour request to join {tenant.name} was approved with the role "
                             f"{ROLE_INFO[role]['label']}. Sign in with your e-mail address and password:\n{_base(st)}/login\n",
                             tenant_id=ar.tenant_id, related_id=ar.public_id)
    _audit(db, ctx.principal.username, ar.tenant_id, "access_request_approved", ar.public_id,
           requested_role=ar.requested_role, approved_role=role, user=user.username, applicant_notified=delivery)
    _audit(db, ctx.principal.username, ar.tenant_id, "user_activated_in_tenant", user.username, role=role,
           via="access_request")
    db.commit()
    db.refresh(ar)
    return {**_req_json(db, ar), "user": {"id": user.id, "username": user.username}, "applicant_notification": delivery}


@admin.post("/access-requests/{public_id}/reject")
def reject(public_id: str, req: RejectIn, request: Request,
           ctx: TenantContext = Depends(require_permission("access_requests:review")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    ar = _own_request(db, ctx, public_id)
    _reviewer_guard(db, ctx, ar)
    if ar.status not in OPEN_REQUEST_STATES:
        raise HTTPException(409, f"request is already {ar.status}")
    now = utcnow()
    res = db.execute(update(AccessRequest).where(AccessRequest.id == ar.id, AccessRequest.status.in_(OPEN_REQUEST_STATES))
                     .values(status="rejected", rejection_reason=req.reason or None, reviewed_by=ctx.principal.username,
                             reviewed_at=now, updated_at=now, password_hash=None, verification_token_hash=None))
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(409, "request was already decided")
    tenant = db.get(Tenant, ar.tenant_id)
    delivery = "skipped"
    if _verification(db, ar, now) == "verified":                     # only write to addresses proven to be theirs
        delivery = mailer.notify(db, st, "access_request_rejected", ar.email, f"Your access request to {tenant.name}",
                                 f"Hello {ar.full_name},\n\nYour request to join {tenant.name} on NEXORA was not approved."
                                 + (f"\n\nReason: {req.reason}" if req.reason else "")
                                 + "\n\nContact your organisation's administrator if you think this is a mistake.\n",
                                 tenant_id=ar.tenant_id, related_id=ar.public_id)
    _audit(db, ctx.principal.username, ar.tenant_id, "access_request_rejected", ar.public_id,
           requested_role=ar.requested_role, reason=req.reason, applicant_notified=delivery)
    db.commit()
    db.refresh(ar)
    return {**_req_json(db, ar), "applicant_notification": delivery}


@admin.post("/access-requests/{public_id}/request-info")
def request_info(public_id: str, req: InfoIn, request: Request,
                 ctx: TenantContext = Depends(require_permission("access_requests:review")), db: Session = Depends(get_db)):
    st = request.app.state.settings
    ar = _own_request(db, ctx, public_id)
    _reviewer_guard(db, ctx, ar)
    if ar.status not in REVIEWABLE:
        raise HTTPException(409, "only verified, undecided requests can be queried")
    now = utcnow()
    ar.status, ar.info_message, ar.updated_at = "info_requested", req.message, now
    tenant = db.get(Tenant, ar.tenant_id)
    delivery = mailer.notify(db, st, "access_request_info", ar.email, f"More information needed for your {tenant.name} access request",
                             f"Hello {ar.full_name},\n\nYour organisation's administrator needs more information before "
                             f"deciding on your NEXORA access request:\n\n{req.message}\n\nThe message is also shown when you "
                             "sign in. Please reply to your administrator through your organisation's usual channel.\n",
                             tenant_id=ar.tenant_id, related_id=ar.public_id)
    _audit(db, ctx.principal.username, ar.tenant_id, "access_request_info_requested", ar.public_id,
           applicant_notified=delivery)
    db.commit()
    return {**_req_json(db, ar), "applicant_notification": delivery}
