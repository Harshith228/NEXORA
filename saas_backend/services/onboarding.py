"""Human-user onboarding: invitations and account-recovery email.

Design rules
  * Collectors (devices) are never human users: they enroll with an enrollment token and receive a collector
    credential (see api/collector_routes.py). Nothing in this module is reachable from collector authentication.
  * Invitation and reset tokens are 256-bit random values; only their SHA-256 is stored. They are single-use and
    expire. Links put the token in the URL *fragment* (#token=...) so it is never sent to a server or written to
    access logs by the SPA host.
  * Email is optional. Without SMTP the link is shown once to the inviting administrator, who delivers it out of
    band. A message is reported as sent only when the SMTP server accepted it.
"""
from __future__ import annotations

import hashlib
import logging
import re
import secrets
import uuid
from datetime import timedelta
from email.message import EmailMessage

from saas_backend.database.db import utcnow
from saas_backend.models.models import Invitation
from saas_backend.services.notifications import EmailProvider

log = logging.getLogger("saas.onboarding")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$")
ROLE_LABEL = {"tenant_admin": "Tenant administrator", "incident_responder": "Incident responder",
              "tenant_viewer": "Viewer", "platform_operator": "Platform operator"}


def normalize_email(value: str | None) -> str | None:
    if value is None:
        return None
    v = value.strip().lower()
    return v if EMAIL_RE.match(v) else None


def token_sha(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_invitation_token() -> str:
    return "inv_" + secrets.token_urlsafe(32)


def invite_link(settings, raw: str) -> str:
    return f"{settings.public_url.rstrip('/')}/accept-invite#token={raw}"


def reset_link(settings, raw: str) -> str:
    return f"{settings.public_url.rstrip('/')}/reset-password#token={raw}"


def invitation_state(inv: Invitation, now=None) -> str:
    now = now or utcnow()
    if inv.accepted_at is not None:
        return "accepted"
    if inv.revoked_at is not None:
        return "revoked"
    if inv.expires_at <= now:
        return "expired"
    return "pending"


def build_invitation(tenant_id: str, email: str, role: str, display_name: str | None, created_by: str,
                     ttl_hours: float) -> tuple[Invitation, str]:
    raw = new_invitation_token()
    now = utcnow()
    inv = Invitation(id=str(uuid.uuid4()), public_id="inv-" + secrets.token_hex(6), tenant_id=tenant_id, email=email,
                     display_name=display_name or None, role=role, token_hash=token_sha(raw), created_by=created_by,
                     created_at=now, expires_at=now + timedelta(hours=ttl_hours), sent_count=1, last_sent_at=now,
                     delivery="manual")
    return inv, raw


def email_enabled(settings) -> bool:
    return bool(settings.smtp_host)


def send_email(settings, to: str, subject: str, body: str) -> tuple[bool, str]:
    """Synchronous SMTP send. Returns (accepted, detail). Never raises; never logs the body (it holds a link)."""
    if not settings.smtp_host:
        return False, "email not configured"
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
    msg.set_content(body)
    try:
        with EmailProvider.smtp_factory(settings.smtp_host, settings.smtp_port,
                                        timeout=settings.notification_timeout_s) as smtp:
            if settings.smtp_starttls:
                smtp.starttls()
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password or "")
            refused = smtp.send_message(msg)
        if refused:
            return False, "recipient refused"
        return True, "SMTP accepted"
    except Exception as e:  # noqa: BLE001 - delivery failure is reported, not raised
        log.warning("email delivery failed: %s", type(e).__name__)
        return False, f"SMTP error: {type(e).__name__}"


def invitation_email(settings, tenant_name: str, role: str, inviter: str, link: str, expires_at) -> tuple[str, str]:
    subject = f"You're invited to {tenant_name} on NEXORA"
    body = (f"{inviter} invited you to join {tenant_name} on NEXORA as {ROLE_LABEL.get(role, role)}.\n\n"
            f"Accept the invitation and create your account:\n{link}\n\n"
            f"This link can be used once and expires at {expires_at:%Y-%m-%d %H:%M} UTC.\n"
            "If you were not expecting this invitation you can ignore this message.\n")
    return subject, body


def reset_email(link: str, minutes: float) -> tuple[str, str]:
    return ("Reset your NEXORA password",
            "A password reset was requested for your NEXORA account.\n\n"
            f"Choose a new password:\n{link}\n\n"
            f"The link can be used once and expires in {minutes:g} minutes. If you did not request this, ignore this "
            "message — your password is unchanged.\n")
