"""Authentication endpoints: login (rate-limited), refresh rotation, logout / revocation, password change & reset.

Browser session model
  * access token: short-lived JWT returned in the JSON body; the SPA keeps it in memory only.
  * refresh token: HttpOnly + Secure + SameSite=Strict cookie scoped to /api/v1/auth — JavaScript cannot read it.
  * cookie-authenticated endpoints (/auth/refresh, /auth/logout) additionally require the custom header
    `X-Requested-With: nexora` (a cross-site form cannot set it) as CSRF defence in depth.
"""
from __future__ import annotations

import json
from datetime import timedelta

from fastapi import APIRouter, Body, Cookie, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from saas_backend.config import DEMO_USERS
from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import AuditLog, Invitation, RefreshToken, Tenant, User
from saas_backend.security.auth import (Principal, get_db, hash_password, needs_rehash, require_user,
                                        verify_password)
from saas_backend.security.rbac import APPLICANT, permissions_for
from saas_backend.security.sessions import (REFRESH_COOKIE, REFRESH_COOKIE_PATH, RefreshError, audience_of, consume_reset_token,
                                            family_of, issue_access_token, issue_refresh_token, issue_reset_token,
                                            password_problems, revoke_access_token, revoke_family,
                                            revoke_user_sessions, rotate_refresh_token)
from saas_backend.services.onboarding import (email_enabled, invitation_state, normalize_email, reset_email,
                                              reset_link, token_sha)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
CSRF_HEADER_VALUE = "nexora"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(max_length=254)      # email address (or legacy username)
    password: str = Field(max_length=200)
    remember: bool = False                     # persistent cookie + longer absolute lifetime (still rotated)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


class ResetConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str | None = Field(None, max_length=254)      # legacy field name
    identifier: str | None = Field(None, max_length=254)    # username or email


class InvitationToken(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)


class InvitationAccept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)
    username: str = Field(max_length=80)
    display_name: str = Field("", max_length=100)
    password: str = Field(max_length=200)


def _audit(db: Session, actor: str, tenant_id: str | None, action: str, target: str | None = None, **detail):
    db.add(AuditLog(actor=actor[:80], tenant_id=tenant_id, action=action, target=target, detail=json.dumps(detail)))


def _user_json(u: User) -> dict:
    return {"username": u.username, "display_name": u.display_name, "email": u.email, "role": u.role,
            "tenant_id": u.tenant_id, "permissions": permissions_for(u.role),
            "must_change_password": u.must_change_password, "email_verified": u.email_verified_at is not None}


def find_user(db: Session, identifier: str) -> User | None:
    """Look a human user up by username, or by email address when the identifier contains '@'."""
    ident = (identifier or "").strip()
    if "@" in ident:
        email = normalize_email(ident)
        return db.scalar(select(User).where(User.email == email)) if email else None
    return (db.scalar(select(User).where(User.username == ident))
            or db.scalar(select(User).where(User.username == ident.lower())))


APP_COOKIES = {"app": REFRESH_COOKIE, "collector": REFRESH_COOKIE + "_collector", "onboard": REFRESH_COOKIE + "_onboard"}


def app_of(request: Request) -> str:
    """Which web application is calling (X-Nexora-App). Each has its own refresh cookie and token audience."""
    app = (request.headers.get("x-nexora-app") or "app").strip().lower()
    return app if app in APP_COOKIES else "app"


def login_app(request: Request) -> str:
    """Password / invitation sign-in yields an onboard or SaaS session — never a collector one (handoff only)."""
    app = app_of(request)
    return "onboard" if app == "collector" else app


def _session_response(request: Request, db: Session, user: User, family_id: str | None = None,
                      raw_refresh: str | None = None, rt: RefreshToken | None = None,
                      remember: bool = False, app: str = "app") -> JSONResponse:
    """Access token in the body (kept in memory by the SPA) + refresh token in an HttpOnly cookie.

    Normal sign-in: session cookie (no Max-Age, gone when the browser closes) and an absolute cap of
    session_max_hours. Remember me: persistent cookie and an absolute cap of remember_me_days. Rotation never
    extends either cap."""
    st = request.app.state.settings
    token, _, exp = issue_access_token(user, st.jwt_secret, st.access_token_minutes, app)
    if raw_refresh is None:
        now = utcnow()
        cap = now + (timedelta(days=st.remember_me_days) if remember else timedelta(hours=st.session_max_hours))
        ttl = st.remember_me_days * 24 if remember else st.refresh_token_hours
        raw_refresh, rt = issue_refresh_token(db, user, ttl, family_id, persistent=remember, absolute_expires_at=cap,
                                              user_agent=request.headers.get("user-agent"),
                                              client_ip=request.client.host if request.client else None,
                                              audience=app)
    db.commit()
    resp = JSONResponse({"token": token, "access_token": token, "token_type": "bearer",
                         "expires_in": int(st.access_token_minutes * 60), "expires_at": to_iso(exp),
                         "session": {"persistent": bool(rt.persistent) if rt else False,
                                     "expires_at": to_iso(rt.expires_at) if rt else None},
                         "app": app, "user": _user_json(user)})
    max_age = None
    if rt is not None and rt.persistent:
        max_age = max(1, int((rt.expires_at - utcnow()).total_seconds()))
    resp.set_cookie(APP_COOKIES[app], raw_refresh, max_age=max_age, httponly=True,
                    secure=st.cookie_secure, samesite="strict", path=REFRESH_COOKIE_PATH)
    return resp


def _client_key(request: Request) -> str:
    return f"ip:{request.client.host if request.client else 'unknown'}"


def _require_csrf_header(x_requested_with: str | None) -> None:
    if x_requested_with != CSRF_HEADER_VALUE:
        raise HTTPException(403, "missing X-Requested-With header")


# ------------------------------------------------------------------ endpoints
@router.get("/config")
def auth_config(request: Request):
    """Non-secret sign-in page configuration (no user names, no credentials)."""
    st = request.app.state.settings
    return {"demo_mode": st.demo_mode, "password_reset": "email" if email_enabled(st) else "administrator",
            "login_identifiers": ["username", "email"]}


@router.get("/demo-users")
def demo_users(request: Request):
    """Synthetic demo accounts — only exposed in demo mode."""
    if not request.app.state.settings.demo_mode:
        raise HTTPException(404, "not found")
    return [{"username": u["username"], "role": u["role"], "tenant_id": u["tenant_id"], "display": u["display"]}
            for u in DEMO_USERS]


@router.post("/login")
def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    st = request.app.state.settings
    limiter = request.app.state.login_limiter
    key = _client_key(request)
    now = utcnow()
    wait = limiter.retry_after(key)
    if wait:
        _audit(db, req.username, None, "login_throttled", None, scope="client")
        db.commit()
        raise HTTPException(429, "too many failed login attempts — try again later",
                            headers={"Retry-After": str(int(wait))})
    user = find_user(db, req.username)
    if user is not None and user.locked_until and user.locked_until > now:
        _audit(db, user.username, user.tenant_id, "login_throttled", user.username, scope="account")
        db.commit()
        retry = int((user.locked_until - now).total_seconds()) + 1
        raise HTTPException(429, "too many failed login attempts — try again later", headers={"Retry-After": str(retry)})
    ok = user is not None and verify_password(req.password, user.password_hash)
    if not ok:
        limiter.failure(key)
        if user is not None:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= st.login_max_failures:
                user.locked_until = now + timedelta(minutes=st.login_lockout_minutes)
                user.failed_logins = 0
                _audit(db, user.username, user.tenant_id, "account_locked", user.username,
                       minutes=st.login_lockout_minutes)
        _audit(db, user.username if user else req.username[:80], user.tenant_id if user else None, "login_failed",
               ip=request.client.host if request.client else None)
        db.commit()
        raise HTTPException(401, "invalid username or password")
    reason = None
    if not user.is_active:
        reason = "user inactive"
    elif user.tenant_id is not None:
        tenant = db.get(Tenant, user.tenant_id)
        if tenant is None or tenant.status != "active":
            reason = "tenant suspended"
    if reason:
        # The password was correct, so the caller already proved they own the account: tell them why access is
        # refused. A wrong password never reaches this point (generic 401 above), so account state is not leaked.
        _audit(db, user.username, user.tenant_id, "login_denied", user.username, reason=reason)
        db.commit()
        raise HTTPException(403, "account deactivated" if reason == "user inactive" else "organisation suspended")
    if user.role == APPLICANT and user.email_verified_at is None:
        # only revealed to someone who knows the password; resend via POST /auth/registration/resend
        _audit(db, user.username, None, "login_denied", user.username, reason="email not verified")
        db.commit()
        raise HTTPException(403, "email address not verified")
    user.failed_logins, user.locked_until, user.last_login_at = 0, None, now
    if needs_rehash(user.password_hash):                       # transparent upgrade to the current work factor
        user.password_hash = hash_password(req.password)
    _audit(db, user.username, user.tenant_id, "login", remember=req.remember,
           ip=request.client.host if request.client else None)
    return _session_response(request, db, user, remember=req.remember, app=login_app(request))


@router.post("/refresh")
def refresh(request: Request, x_requested_with: str | None = Header(None), body: dict | None = Body(None),
            db: Session = Depends(get_db)):
    """Rotate the calling application's refresh cookie. A refresh token only works for the application it was
    issued to (independent sessions per web app)."""
    app = app_of(request)
    cookie_name = APP_COOKIES[app]
    refresh_cookie = request.cookies.get(cookie_name)
    raw = refresh_cookie or (body or {}).get("refresh_token")
    if refresh_cookie:
        _require_csrf_header(x_requested_with)
    if not raw:
        raise HTTPException(401, "no refresh token")
    try:
        st = request.app.state.settings
        if audience_of(db, raw) not in (None, app):
            raise RefreshError("refresh token issued to another application")
        user, new_raw, new_rt = rotate_refresh_token(db, raw, st.refresh_token_hours, st.remember_me_days * 24,
                                                     client_ip=request.client.host if request.client else None)
        if user.tenant_id is not None:
            t = db.get(Tenant, user.tenant_id)
            if t is None or t.status != "active":
                raise RefreshError("tenant suspended", user.id)
    except RefreshError as e:
        if e.reason == "refresh token reuse detected":
            _audit(db, f"user:{e.user_id}", None, "refresh_token_reuse_detected", str(e.user_id))
        db.commit()
        resp = JSONResponse({"detail": "invalid refresh token"}, status_code=401)
        resp.delete_cookie(cookie_name, path=REFRESH_COOKIE_PATH)
        return resp
    return _session_response(request, db, user, raw_refresh=new_raw, rt=new_rt, app=app)


@router.post("/logout")
def logout(request: Request, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    app = app_of(request)
    revoke_access_token(db, p.jti, p.user_id, p.token_exp, "logout")
    refresh_cookie = request.cookies.get(APP_COOKIES[app])
    if refresh_cookie:
        fam = family_of(db, refresh_cookie)
        if fam:
            revoke_family(db, fam, "logout")
    _audit(db, p.username, p.tenant_id, "logout", app=app)
    db.commit()
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(APP_COOKIES[app], path=REFRESH_COOKIE_PATH)
    return resp


@router.post("/logout-all")
def logout_all(p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    user = db.get(User, p.user_id)
    revoke_user_sessions(db, user, "logout_all")
    _audit(db, p.username, p.tenant_id, "logout_all")
    db.commit()
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(REFRESH_COOKIE, path=REFRESH_COOKIE_PATH)
    return resp


@router.get("/me")
def me(p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    u = db.get(User, p.user_id)
    tenant = db.get(Tenant, u.tenant_id) if u.tenant_id else None
    return {**_user_json(u), "session_expires_at": to_iso(p.token_exp), "tenant_name": tenant.name if tenant else None,
            "last_login_at": to_iso(u.last_login_at), "password_changed_at": to_iso(u.password_changed_at)}


# ------------------------------------------------------------------ own sessions & sign-in activity
AUTH_ACTIONS = ("login", "login_failed", "login_denied", "login_throttled", "account_locked", "logout", "logout_all",
                "password_changed", "password_change_failed", "password_reset_completed", "password_reset_requested",
                "password_reset_email_sent", "session_revoked", "refresh_token_reuse_detected", "invitation_accepted",
                "operator_bootstrapped")


@router.get("/sessions")
def my_sessions(p: Principal = Depends(require_user), refresh_cookie: str | None = Cookie(None, alias=REFRESH_COOKIE),
                db: Session = Depends(get_db)):
    """Active sign-ins of the CURRENT user only (one row per refresh-token family)."""
    now = utcnow()
    current = family_of(db, refresh_cookie) if refresh_cookie else None
    rows = db.scalars(select(RefreshToken).where(RefreshToken.user_id == p.user_id, RefreshToken.revoked_at.is_(None),
                                                 RefreshToken.expires_at > now)
                      .order_by(RefreshToken.issued_at.desc())).all()
    out, seen = [], set()
    for rt in rows:
        if rt.family_id in seen:
            continue
        seen.add(rt.family_id)
        out.append({"id": rt.family_id, "current": rt.family_id == current, "persistent": bool(rt.persistent),
                    "started_at": to_iso(rt.session_started_at or rt.issued_at), "last_active_at": to_iso(rt.issued_at),
                    "expires_at": to_iso(rt.expires_at), "user_agent": rt.user_agent, "client_ip": rt.client_ip})
    return out


@router.post("/sessions/{family_id}/revoke")
def revoke_my_session(family_id: str, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    owned = db.scalar(select(RefreshToken.id).where(RefreshToken.family_id == family_id,
                                                    RefreshToken.user_id == p.user_id).limit(1))
    if owned is None:
        raise HTTPException(404, "not found")                  # never reveal other users' sessions
    revoke_family(db, family_id, "revoked_by_user")
    _audit(db, p.username, p.tenant_id, "session_revoked", family_id[:8])
    db.commit()
    return {"ok": True}


@router.get("/activity")
def my_activity(limit: int = 50, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    """Recent authentication events of the CURRENT user (from the audit log)."""
    rows = db.scalars(select(AuditLog).where(AuditLog.actor == p.username, AuditLog.action.in_(AUTH_ACTIONS))
                      .order_by(AuditLog.id.desc()).limit(max(1, min(limit, 200)))).all()
    out = []
    for a in rows:
        d = json.loads(a.detail or "{}") if (a.detail or "").startswith("{") else {}
        out.append({"id": a.id, "at": to_iso(a.at), "action": a.action, "ip": d.get("ip"), "remember": d.get("remember"),
                    "reason": d.get("reason")})
    return out


@router.post("/password")
def change_password(req: PasswordChange, p: Principal = Depends(require_user), db: Session = Depends(get_db)):
    user = db.get(User, p.user_id)
    if not verify_password(req.current_password, user.password_hash):
        _audit(db, p.username, p.tenant_id, "password_change_failed")
        db.commit()
        raise HTTPException(400, "current password is incorrect")
    problems = password_problems(req.new_password, user.username)
    if problems:
        raise HTTPException(422, "password policy: " + "; ".join(problems))
    user.password_hash, user.password_changed_at, user.must_change_password = hash_password(req.new_password), utcnow(), False
    revoke_user_sessions(db, user, "password_changed")          # every other session must log in again
    _audit(db, p.username, p.tenant_id, "password_changed", user.username)
    db.commit()
    return {"ok": True, "sessions_revoked": True}


@router.post("/password-reset/request", status_code=202)
def request_reset(req: ResetRequest, request: Request, db: Session = Depends(get_db)):
    """Self-service request. Always 202 with the same body (no account enumeration) and rate-limited per client.

    With SMTP configured, an active user with an email address receives a single-use reset link. Otherwise the
    request is audited for an administrator to act on (POST /admin/users/{id}/password-reset)."""
    st = request.app.state.settings
    limiter = request.app.state.login_limiter
    key = "reset:" + _client_key(request)
    accepted = {"accepted": True, "message": "If the account exists, password reset instructions have been sent."}
    if limiter.retry_after(key):
        return accepted                                          # silently dropped: same response, no work
    limiter.failure(key)                                         # every request counts towards the window
    ident = req.identifier or req.username or ""
    user = find_user(db, ident) if ident else None
    tenant_ok = user is not None and (user.tenant_id is None or
                                      getattr(db.get(Tenant, user.tenant_id), "status", None) == "active")
    if user is not None and user.is_active and tenant_ok and user.email and email_enabled(st):
        raw, _ = issue_reset_token(db, user, "self-service", "reset", st.password_reset_minutes)
        subject, body = reset_email(reset_link(st, raw), st.password_reset_minutes)
        from saas_backend.services import mailer
        ok = mailer.notify(db, st, "password_reset", user.email, subject, body, tenant_id=user.tenant_id) == "sent"
        detail = "SMTP accepted" if ok else "delivery failed"
        _audit(db, "anonymous", user.tenant_id, "password_reset_email_sent" if ok else "password_reset_email_failed",
               user.username, detail=detail)
    else:
        _audit(db, "anonymous", user.tenant_id if user else None, "password_reset_requested",
               user.username if user else None)
    db.commit()
    return accepted


@router.post("/password-reset/confirm")
def confirm_reset(req: ResetConfirm, db: Session = Depends(get_db)):
    pr = consume_reset_token(db, req.token)
    if pr is None or pr.purpose not in ("setup", "reset"):      # e-mail verification tokens cannot set passwords
        db.rollback()
        raise HTTPException(400, "invalid or expired reset token")
    user = db.get(User, pr.user_id)
    problems = password_problems(req.new_password, user.username)
    if problems:
        db.rollback()                                            # token stays usable until it expires
        raise HTTPException(422, "password policy: " + "; ".join(problems))
    user.password_hash, user.password_changed_at = hash_password(req.new_password), utcnow()
    user.must_change_password, user.failed_logins, user.locked_until = False, 0, None
    revoke_user_sessions(db, user, f"password_{pr.purpose}")
    _audit(db, f"user:{user.username}", user.tenant_id, "password_reset_completed", user.username, purpose=pr.purpose)
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ invitations (public, token-authenticated)
INVALID_INVITE = "this invitation is invalid, expired or has already been used"


def _invite_guard(request: Request) -> str:
    key = "invite:" + _client_key(request)
    wait = request.app.state.login_limiter.retry_after(key)
    if wait:
        raise HTTPException(429, "too many attempts — try again later", headers={"Retry-After": str(int(wait))})
    return key


def _usable_invitation(db: Session, raw: str) -> Invitation | None:
    inv = db.scalar(select(Invitation).where(Invitation.token_hash == token_sha(raw)))
    if inv is None or invitation_state(inv) != "pending":
        return None
    tenant = db.get(Tenant, inv.tenant_id)
    if tenant is None or tenant.status != "active":
        return None
    return inv


@router.post("/invitations/inspect")
def inspect_invitation(req: InvitationToken, request: Request, db: Session = Depends(get_db)):
    """What the invitee is about to accept. The tenant and role come from the stored invitation only."""
    key = _invite_guard(request)
    inv = _usable_invitation(db, req.token)
    if inv is None:
        request.app.state.login_limiter.failure(key)
        raise HTTPException(400, INVALID_INVITE)
    tenant = db.get(Tenant, inv.tenant_id)
    return {"email": inv.email, "display_name": inv.display_name, "role": inv.role, "tenant_name": tenant.name,
            "expires_at": to_iso(inv.expires_at), "invited_by": inv.created_by}


@router.post("/invitations/accept")
def accept_invitation(req: InvitationAccept, request: Request, db: Session = Depends(get_db)):
    """Create the invited human account (single use) and sign it in. The browser chooses only the username,
    display name and password; tenant, role and email are taken from the invitation row."""
    from saas_backend.api.admin_routes import USERNAME_RE      # local import: admin routes import nothing from here
    key = _invite_guard(request)
    inv = _usable_invitation(db, req.token)
    if inv is None:
        request.app.state.login_limiter.failure(key)
        _audit(db, "anonymous", None, "invitation_accept_failed", None, reason="invalid token")
        db.commit()
        raise HTTPException(400, INVALID_INVITE)
    username = req.username.strip().lower()
    if not USERNAME_RE.match(username):
        raise HTTPException(422, "username must be 3-80 characters: a-z, 0-9, '.', '_' or '-'")
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        raise HTTPException(409, "that username is taken — choose another")
    if db.scalar(select(User.id).where(User.email == inv.email)) is not None:
        raise HTTPException(409, "an account with this email address already exists — sign in instead")
    problems = password_problems(req.password, username)
    if problems:
        raise HTTPException(422, "password policy: " + "; ".join(problems))
    now = utcnow()
    # single use, enforced atomically: only one concurrent accept can flip accepted_at
    res = db.execute(update(Invitation).where(Invitation.id == inv.id, Invitation.accepted_at.is_(None),
                                              Invitation.revoked_at.is_(None), Invitation.expires_at > now)
                     .values(accepted_at=now))
    if res.rowcount != 1:
        db.rollback()
        raise HTTPException(400, INVALID_INVITE)
    user = User(username=username, display_name=(req.display_name or inv.display_name or username).strip()[:100],
                email=inv.email, role=inv.role, tenant_id=inv.tenant_id, password_hash=hash_password(req.password),
                is_active=True, must_change_password=False, password_changed_at=now, created_at=now,
                last_login_at=now, email_verified_at=now)                # the invitation link proved the address
    db.add(user)
    db.flush()
    db.execute(update(Invitation).where(Invitation.id == inv.id).values(accepted_user_id=user.id))
    _audit(db, username, inv.tenant_id, "invitation_accepted", inv.public_id, role=inv.role, invited_by=inv.created_by)
    _audit(db, username, inv.tenant_id, "user_created", username, role=inv.role, via="invitation")
    _audit(db, username, inv.tenant_id, "login", via="invitation")
    return _session_response(request, db, user, app=login_app(request))
