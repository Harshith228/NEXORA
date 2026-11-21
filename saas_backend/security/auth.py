"""Authentication & tenant authorisation.

* Collectors authenticate with a per-collector bearer token (only its SHA-256 is stored).
* Dashboard users authenticate with a signed JWT (HS256).
* `TenantContext` is resolved server-side from the authenticated principal. Tenant admins are
  pinned to their own tenant; any attempt to address another tenant is rejected and audited.
  Every repository query filters on `ctx.tenant_id` — the UI is never trusted for isolation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from saas_backend.database.db import utcnow
from saas_backend.models.models import AuditLog, Collector, IngestAudit, Tenant, User
from saas_backend.security.rbac import PLATFORM_OPERATOR, TENANT_ROLES, has_permission, permissions_for
from saas_backend.security.sessions import decode_access_token, is_revoked, issue_access_token

JWT_ALG = "HS256"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_collector_token() -> str:
    return "col_" + secrets.token_urlsafe(32)


# PBKDF2-HMAC-SHA256 (stdlib, constant-time compare). 600 000 iterations follows current OWASP guidance; hashes
# carry their own iteration count, so older hashes still verify and are upgraded transparently at the next login.
PBKDF2_ITERATIONS = max(100_000, int(os.environ.get("SAAS_PBKDF2_ITERATIONS", "600000")))


def hash_password(pw: str, salt: bytes | None = None, iterations: int | None = None) -> str:
    iterations = iterations or PBKDF2_ITERATIONS
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iterations)
    return f"pbkdf2${iterations}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt, h = stored.split("$")
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
    return hmac.compare_digest(dk.hex(), h)


def needs_rehash(stored: str) -> bool:
    try:
        scheme, it, _, _ = stored.split("$")
        return scheme != "pbkdf2" or int(it) < PBKDF2_ITERATIONS
    except ValueError:
        return True


def issue_jwt(user: User, secret: str, minutes: float = 15) -> str:
    """Backwards-compatible helper: a short-lived access token (see security/sessions.py)."""
    return issue_access_token(user, secret, minutes)[0]


# ----------------------------------------------------------------------- dependencies
def get_db(request: Request):
    # reads (GET/HEAD) never take the write lock; every other method gets an IMMEDIATE (write-locked) transaction
    factory = getattr(request.app.state, "ReadSessionLocal", None) if request.method in ("GET", "HEAD") else None
    db: Session = (factory or request.app.state.SessionLocal)()
    try:
        yield db
    finally:
        db.close()


def _bearer(authorization: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def require_collector(request: Request, authorization: str | None = Header(None),
                      db: Session = Depends(get_db)) -> Collector:
    token = _bearer(authorization)
    col = db.scalar(select(Collector).where(Collector.token_hash == hash_token(token))) if token else None
    if col is None or col.revoked_at is not None:
        db.add(IngestAudit(endpoint=request.url.path, outcome="auth_failed",
                           tenant_id=col.tenant_id if col else None, collector_id=col.id if col else None,
                           detail="revoked collector credential" if col else "missing or invalid collector token"))
        db.commit()
        raise HTTPException(401, "invalid collector credentials")
    tenant = db.get(Tenant, col.tenant_id)
    if tenant is None or tenant.status != "active":
        db.add(IngestAudit(endpoint=request.url.path, outcome="tenant_suspended", tenant_id=col.tenant_id,
                           collector_id=col.id, detail="tenant is not active"))
        db.commit()
        raise HTTPException(403, "tenant suspended")       # collector keeps buffering locally and retries
    return col


@dataclass
class Principal:
    username: str
    role: str
    tenant_id: str | None
    user_id: int | None = None
    jti: str | None = None
    token_exp: datetime | None = None
    app: str = "app"

    @property
    def permissions(self) -> list[str]:
        return permissions_for(self.role)


def require_user(request: Request, authorization: str | None = Header(None),
                 db: Session = Depends(get_db)) -> Principal:
    """Authenticate the access token, then load identity, role and tenant from the DATABASE (never from claims).
    Rejects: bad/expired signature, revoked jti (logout), stale token_version (deactivation, role/password
    change, logout-all), inactive users and users of suspended tenants."""
    token = _bearer(authorization)
    if not token:
        raise HTTPException(401, "missing bearer token")
    try:
        claims = decode_access_token(token, request.app.state.settings.jwt_secret)
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        raise HTTPException(401, "invalid or expired token")
    user = db.get(User, user_id)
    if (user is None or not user.is_active or claims["ver"] != user.token_version
            or is_revoked(db, claims["jti"])):
        raise HTTPException(401, "invalid or expired token")
    if user.tenant_id is not None:
        tenant = db.get(Tenant, user.tenant_id)
        if tenant is None or tenant.status != "active":
            raise HTTPException(403, "tenant suspended")
    app = claims.get("app", "app")
    scope = APP_SCOPES.get(app)
    if scope is not None and not request.url.path.startswith(scope):
        # independent authorisation per application: e.g. a NEXORA Collector session cannot call SaaS AIOps APIs
        raise HTTPException(403, f"this {app} session cannot access this endpoint")
    exp = datetime.fromtimestamp(claims["exp"], tz=timezone.utc).replace(tzinfo=None)
    return Principal(user.username, user.role, user.tenant_id, user.id, claims["jti"], exp, app)


# Endpoints reachable per web application. None = unrestricted (the SaaS Orchestrator, and legacy tokens).
APP_SCOPES: dict[str, tuple[str, ...] | None] = {
    "app": None,
    "collector": ("/api/v1/auth/", "/api/v1/identity/", "/api/v1/admin/enrollment-tokens",
                  "/api/v1/admin/collectors", "/api/v1/collector-app/"),
    "onboard": ("/api/v1/auth/", "/api/v1/identity/", "/api/v1/me/"),
}


@dataclass
class TenantContext:
    tenant_id: str
    principal: Principal


def tenant_context(principal: Principal = Depends(require_user), db: Session = Depends(get_db),
                   x_tenant_id: str | None = Header(None)) -> TenantContext:
    """Resolve the tenant scope server-side. Tenant-bound roles are pinned to their own tenant (a different
    X-Tenant-Id is rejected and audited); platform operators may select an existing tenant."""
    if principal.role in TENANT_ROLES:
        if x_tenant_id and x_tenant_id != principal.tenant_id:
            db.add(AuditLog(actor=principal.username, tenant_id=principal.tenant_id, action="cross_tenant_denied",
                            target=x_tenant_id, detail=json.dumps({"via": "X-Tenant-Id header"})))
            db.commit()
            raise HTTPException(403, "tenant access denied")
        return TenantContext(principal.tenant_id, principal)
    if principal.role == PLATFORM_OPERATOR:
        tid = x_tenant_id or db.scalar(select(Tenant.id).order_by(Tenant.id))
        if not tid or db.get(Tenant, tid) is None:
            raise HTTPException(404, "unknown tenant")
        return TenantContext(tid, principal)
    raise HTTPException(403, "role not permitted")


def require_permission(permission: str):
    """Dependency factory: tenant-scoped context + RBAC check (denials are audited)."""
    def dep(ctx: TenantContext = Depends(tenant_context), db: Session = Depends(get_db)) -> TenantContext:
        if not has_permission(ctx.principal.role, permission):
            db.add(AuditLog(actor=ctx.principal.username, tenant_id=ctx.tenant_id, action="permission_denied",
                            target=permission, detail=json.dumps({"role": ctx.principal.role})))
            db.commit()
            raise HTTPException(403, f"permission '{permission}' required")
        return ctx
    return dep


def require_global_permission(permission: str):
    """For platform-level endpoints that are not scoped to one tenant (e.g. tenant management)."""
    def dep(principal: Principal = Depends(require_user), db: Session = Depends(get_db)) -> Principal:
        if not has_permission(principal.role, permission):
            db.add(AuditLog(actor=principal.username, tenant_id=principal.tenant_id, action="permission_denied",
                            target=permission, detail=json.dumps({"role": principal.role})))
            db.commit()
            raise HTTPException(403, f"permission '{permission}' required")
        return principal
    return dep


def audit(db: Session, ctx: TenantContext | None, action: str, target: str | None = None, detail: dict | None = None,
          actor: str | None = None) -> None:
    db.add(AuditLog(actor=actor or (ctx.principal.username if ctx else "system"),
                    tenant_id=ctx.tenant_id if ctx else None, action=action, target=target,
                    detail=json.dumps(detail or {})))
