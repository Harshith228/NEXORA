"""Session security: access tokens, refresh-token rotation, revocation, password policy, login throttling.

Access token  — HS256 JWT, short-lived (default 15 min). Claims: sub (user id), jti, ver (user.token_version), exp.
                Role and tenant are NOT trusted from the token; `require_user` loads them from the database.
Refresh token — opaque random value (only its SHA-256 is stored), sent as an HttpOnly + Secure + SameSite=Strict
                cookie restricted to /api/v1/auth. Rotated on every use; presenting an already-rotated token is
                treated as theft and revokes the whole token family.
Revocation    — logout adds the access-token jti to `revoked_tokens`; bumping user.token_version (deactivation,
                role change, password change/reset, "log out everywhere") invalidates every token at once.
"""
from __future__ import annotations

import secrets
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timedelta

import jwt
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from saas_backend.database.db import utcnow
from saas_backend.models.models import PasswordResetToken, RefreshToken, RevokedToken, User

JWT_ALG = "HS256"
REFRESH_COOKIE = "nexora_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def _sha(v: str) -> str:
    import hashlib
    return hashlib.sha256(v.encode()).hexdigest()


# ------------------------------------------------------------------ access tokens
APPS = ("app", "collector", "onboard")


def issue_access_token(user: User, secret: str, ttl_minutes: float, app: str = "app") -> tuple[str, str, datetime]:
    """`app` scopes the token to one web application (enforced in require_user); tokens without it count as app."""
    now = utcnow()
    jti = str(uuid.uuid4())
    exp = now + timedelta(minutes=ttl_minutes)
    token = jwt.encode({"sub": str(user.id), "uname": user.username, "jti": jti, "ver": user.token_version,
                        "app": app, "iat": int(_ts(now)), "exp": int(_ts(exp))}, secret, algorithm=JWT_ALG)
    return token, jti, exp


def _ts(dt: datetime) -> float:
    from datetime import timezone
    return dt.replace(tzinfo=timezone.utc).timestamp()


def decode_access_token(token: str, secret: str) -> dict:
    return jwt.decode(token, secret, algorithms=[JWT_ALG], options={"require": ["sub", "jti", "exp", "ver"]})


def revoke_access_token(db: Session, jti: str, user_id: int | None, exp: datetime, reason: str) -> None:
    if db.get(RevokedToken, jti) is None:
        db.add(RevokedToken(jti=jti, user_id=user_id, expires_at=exp, reason=reason))


def is_revoked(db: Session, jti: str) -> bool:
    return db.get(RevokedToken, jti) is not None


# ------------------------------------------------------------------ refresh tokens
def issue_refresh_token(db: Session, user: User, ttl_hours: float, family_id: str | None = None, *,
                        persistent: bool = False, absolute_expires_at=None, session_started_at=None,
                        user_agent: str | None = None, client_ip: str | None = None,
                        audience: str = "app") -> tuple[str, RefreshToken]:
    """Issue one refresh token. `absolute_expires_at` caps the session: rotation never extends past it."""
    raw = "rt_" + secrets.token_urlsafe(32)
    now = utcnow()
    exp = now + timedelta(hours=ttl_hours)
    if absolute_expires_at is not None and absolute_expires_at < exp:
        exp = absolute_expires_at
    rt = RefreshToken(id=str(uuid.uuid4()), user_id=user.id, token_hash=_sha(raw),
                      family_id=family_id or str(uuid.uuid4()), issued_at=now, expires_at=exp,
                      persistent=persistent, absolute_expires_at=absolute_expires_at,
                      session_started_at=session_started_at or now,
                      user_agent=(user_agent or "")[:160] or None, client_ip=(client_ip or "")[:45] or None,
                      audience=audience)
    db.add(rt)
    return raw, rt


class RefreshError(Exception):
    def __init__(self, reason: str, user_id: int | None = None):
        super().__init__(reason)
        self.reason = reason
        self.user_id = user_id


def rotate_refresh_token(db: Session, raw: str, ttl_hours: float, persistent_ttl_hours: float | None = None,
                         client_ip: str | None = None) -> tuple[User, str, RefreshToken]:
    """Validate and rotate. Raises RefreshError; on re-use of a rotated token the whole family is revoked.
    The new token keeps the family's persistence flag and absolute expiry."""
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == _sha(raw)))
    now = utcnow()
    if rt is None:
        raise RefreshError("unknown refresh token")
    if rt.revoked_at is not None:
        if rt.replaced_by:                         # a rotated token came back -> likely stolen: kill the family
            revoke_family(db, rt.family_id, "reuse_detected")
            raise RefreshError("refresh token reuse detected", rt.user_id)
        raise RefreshError("refresh token revoked", rt.user_id)
    if rt.expires_at <= now or (rt.absolute_expires_at is not None and rt.absolute_expires_at <= now):
        raise RefreshError("refresh token expired", rt.user_id)
    user = db.get(User, rt.user_id)
    if user is None or not user.is_active:
        raise RefreshError("user inactive", rt.user_id)
    ttl = persistent_ttl_hours if (rt.persistent and persistent_ttl_hours) else ttl_hours
    new_raw, new_rt = issue_refresh_token(db, user, ttl, family_id=rt.family_id, persistent=bool(rt.persistent),
                                          absolute_expires_at=rt.absolute_expires_at,
                                          session_started_at=rt.session_started_at or rt.issued_at,
                                          user_agent=rt.user_agent, client_ip=client_ip or rt.client_ip,
                                          audience=rt.audience or "app")
    rt.revoked_at, rt.revoke_reason, rt.replaced_by = now, "rotated", new_rt.id
    return user, new_raw, new_rt


def revoke_family(db: Session, family_id: str, reason: str) -> None:
    db.execute(update(RefreshToken).where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
               .values(revoked_at=utcnow(), revoke_reason=reason))


def revoke_user_sessions(db: Session, user: User, reason: str) -> None:
    """Invalidate every access token (token_version bump) and every refresh token of a user."""
    user.token_version = (user.token_version or 0) + 1
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
               .values(revoked_at=utcnow(), revoke_reason=reason))


def audience_of(db: Session, raw: str) -> str | None:
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == _sha(raw)))
    return (rt.audience or "app") if rt else None


def family_of(db: Session, raw: str) -> str | None:
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == _sha(raw)))
    return rt.family_id if rt else None


# ------------------------------------------------------------------ password set / reset tokens
def issue_reset_token(db: Session, user: User, created_by: str, purpose: str, ttl_minutes: float) -> tuple[str, datetime]:
    # one outstanding token per user: older unused ones are invalidated
    db.execute(update(PasswordResetToken).where(PasswordResetToken.user_id == user.id,
                                                PasswordResetToken.used_at.is_(None))
               .values(used_at=utcnow()))
    raw = "pr_" + secrets.token_urlsafe(32)
    exp = utcnow() + timedelta(minutes=ttl_minutes)
    db.add(PasswordResetToken(id=str(uuid.uuid4()), user_id=user.id, token_hash=_sha(raw), purpose=purpose,
                              created_by=created_by, expires_at=exp))
    return raw, exp


def consume_reset_token(db: Session, raw: str) -> PasswordResetToken | None:
    pr = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == _sha(raw)))
    if pr is None or pr.used_at is not None or pr.expires_at <= utcnow():
        return None
    pr.used_at = utcnow()
    return pr


# ------------------------------------------------------------------ password policy
COMMON = {"password", "password123", "123456789012", "qwertyuiopas", "letmein12345", "welcome12345", "demo#2026"}


def password_problems(pw: str, username: str) -> list[str]:
    problems = []
    if len(pw) < 12:
        problems.append("at least 12 characters")
    if len(pw) > 128:
        problems.append("at most 128 characters")
    classes = sum(bool(any(f(c) for c in pw)) for f in (str.islower, str.isupper, str.isdigit,
                                                          lambda c: not c.isalnum()))
    if classes < 3:
        problems.append("at least 3 of: lowercase, uppercase, digit, symbol")
    if username and username.lower() in pw.lower():
        problems.append("must not contain the username")
    if pw.lower() in COMMON:
        problems.append("too common")
    return problems


# ------------------------------------------------------------------ login throttling (per client IP, in memory)
class LoginRateLimiter:
    """Sliding-window limiter of FAILED logins per client address. Per-account lockout is persisted on the user
    row (failed_logins / locked_until) so it survives restarts; this limiter stops spraying across accounts."""

    def __init__(self, max_failures: int, window_s: float):
        self.max_failures, self.window_s = max_failures, window_s
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque:
        q = self._hits.setdefault(key, deque())
        while q and q[0] <= now - self.window_s:
            q.popleft()
        return q

    def retry_after(self, key: str) -> float:
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) >= self.max_failures:
                return max(1.0, self.window_s - (now - q[0]))
            return 0.0

    def failure(self, key: str) -> None:
        with self._lock:
            self._prune(key, time.monotonic()).append(time.monotonic())

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
