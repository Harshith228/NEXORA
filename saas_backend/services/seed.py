"""Start-up seeding (idempotent).

* demo mode only  : the synthetic demo tenants and demo users (shared demo password).
* always          : default thresholds for every tenant that has none; the explicit bootstrap policy
                    (usage limit / expiry) for enrollment tokens supplied via SAAS_ENROLLMENT_TOKENS.
* optional        : the first platform operator from PLATFORM_OPERATOR_EMAIL / PLATFORM_OPERATOR_PASSWORD (or the
                    legacy SAAS_BOOTSTRAP_OPERATOR_USERNAME / _PASSWORD) — created ONLY when no platform operator
                    exists yet; an existing account is never modified (rotate with POST /auth/password or
                    scripts/create_operator.py). Alternatively use scripts/create_operator.py.
"""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from saas_backend.config import DEMO_USERS, TENANTS, Settings
from saas_backend.database.db import utcnow
from saas_backend.models.models import AuditLog, EnrollmentToken, Tenant, Threshold, User
from saas_backend.security.auth import hash_password, hash_token
from saas_backend.security.rbac import PLATFORM_OPERATOR
from saas_backend.security.sessions import password_problems
from shared.health import DEFAULT_THRESHOLDS

log = logging.getLogger("saas.seed")


def ensure_thresholds(db: Session, tenant_id: str) -> None:
    for metric, (a, b, c) in DEFAULT_THRESHOLDS.items():
        if db.get(Threshold, (tenant_id, metric)) is None:
            db.add(Threshold(tenant_id=tenant_id, metric=metric, excellent_below=a, good_below=b, fair_below=c))


def seed(db: Session, settings: Settings) -> None:
    now = utcnow()
    if settings.demo_mode:
        for t in TENANTS:
            existing = db.get(Tenant, t["id"])
            if existing is None:
                # demo tenants are listed on the applicant "request access" page (opt-in setting)
                db.add(Tenant(**t, status="active", settings_json=json.dumps({"access_requests_discoverable": True}),
                              created_at=now))
            else:
                s = json.loads(existing.settings_json or "{}")
                if "access_requests_discoverable" not in s:
                    s["access_requests_discoverable"] = True
                    existing.settings_json = json.dumps(s)
        db.flush()
        for u in DEMO_USERS:
            existing = db.scalar(select(User).where(User.username == u["username"]))
            email_free = db.scalar(select(User.id).where(User.email == u["email"])) is None
            if existing is None:
                db.add(User(username=u["username"], display_name=u["display"], role=u["role"],
                            tenant_id=u["tenant_id"], password_hash=hash_password(settings.demo_password),
                            email=u["email"] if email_free else None, is_active=True, created_at=now,
                            email_verified_at=now))
            elif existing.email is None and email_free:
                existing.email = u["email"]                        # synthetic demo address (demo mode only)
                existing.email_verified_at = now
    # bootstrap enrollment tokens: an explicit policy is always applied (never silently unlimited)
    for tenant_id, token in settings.enrollment_tokens.items():
        if db.get(Tenant, tenant_id) is None:
            continue
        h = hash_token(token)
        e = db.get(EnrollmentToken, h)
        if e is None:
            e = EnrollmentToken(token_hash=h, tenant_id=tenant_id, created_at=now, uses=0)
            db.add(e)
        e.public_id = e.public_id if (e.public_id and not e.public_id.startswith("enr-legacy-")) else f"enr-boot-{h[:12]}"
        e.description = "bootstrap token from SAAS_ENROLLMENT_TOKENS"
        e.created_by = e.created_by or "bootstrap"
        e.max_uses = settings.bootstrap_token_max_uses or None
        e.expires_at = (e.created_at + timedelta(hours=settings.bootstrap_token_ttl_hours)
                        if settings.bootstrap_token_ttl_hours > 0 else None)
    for (tid,) in db.execute(select(Tenant.id)).all():
        ensure_thresholds(db, tid)
    bootstrap_operator(db, settings)
    db.commit()


def _derive_username(db: Session, email: str) -> str:
    base = re.sub(r"[^a-z0-9._-]", "", email.split("@")[0].lower()).lstrip("._-")[:60] or "operator"
    if len(base) < 3:
        base = f"{base}-ops"
    name, n = base, 1
    while db.scalar(select(User.id).where(User.username == name)) is not None:
        n += 1
        name = f"{base}-{n}"
    return name


def bootstrap_operator(db: Session, settings: Settings) -> str | None:
    """Create the first platform operator from the environment — once. Returns the outcome (for tests/logs).

    Never creates a second operator and never changes an existing account (no silent password resets from env)."""
    env = os.environ
    email_raw = env.get("PLATFORM_OPERATOR_EMAIL")
    pw = env.get("PLATFORM_OPERATOR_PASSWORD") or env.get("SAAS_BOOTSTRAP_OPERATOR_PASSWORD")
    uname = env.get("SAAS_BOOTSTRAP_OPERATOR_USERNAME")
    if not pw or not (email_raw or uname):
        return None
    if db.scalar(select(User.id).where(User.role == PLATFORM_OPERATOR)) is not None:
        log.info("platform operator already provisioned — bootstrap skipped (existing account left unchanged)")
        return "skipped_existing"
    email = None
    if email_raw:
        from saas_backend.services.onboarding import normalize_email
        email = normalize_email(email_raw)
        if email is None:
            log.error("bootstrap operator not created — PLATFORM_OPERATOR_EMAIL is not a valid address")
            return "invalid_email"
        if db.scalar(select(User.id).where(User.email == email)) is not None:
            log.error("bootstrap operator not created — that email already belongs to another account")
            return "email_in_use"
    username = uname.lower() if uname else _derive_username(db, email)
    if db.scalar(select(User.id).where(User.username == username)) is not None:
        log.error("bootstrap operator not created — username already in use")
        return "username_in_use"
    if settings.demo_password and pw == settings.demo_password:
        log.error("bootstrap operator not created — the shared demo password must not be used")
        return "weak_password"
    problems = password_problems(pw, username)
    if problems:
        log.error("bootstrap operator not created — password policy: %s", "; ".join(problems))
        return "weak_password"
    now = utcnow()
    db.add(User(username=username, display_name="Platform Operator", role=PLATFORM_OPERATOR, tenant_id=None,
                email=email, password_hash=hash_password(pw), is_active=True, created_at=now,
                password_changed_at=now))
    db.add(AuditLog(actor="bootstrap", tenant_id=None, action="operator_bootstrapped", target=username,
                    detail=json.dumps({"via": "environment", "has_email": bool(email)})))
    log.warning("platform operator %s created from the environment — remove PLATFORM_OPERATOR_PASSWORD now", username)
    return "created"
