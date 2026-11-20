"""Account e-mail notifications (verification, access requests, decisions, invitations).

Extensible: transports are looked up by name (SAAS_MAIL_PROVIDER, default "smtp"); add an HTTP e-mail API by
registering another callable in TRANSPORTS. Every attempt is recorded in email_notifications WITHOUT the body
(bodies may contain single-use links). Status is honest:
  sent     the provider accepted the message (SMTP 250 / API 2xx)
  pending  no provider is configured — the message was NOT delivered
  failed   the provider refused it or was unreachable
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from saas_backend.models.models import EmailNotification
from saas_backend.services.onboarding import email_enabled, send_email


def _smtp(settings, to: str, subject: str, body: str) -> tuple[bool, str]:
    return send_email(settings, to, subject, body)


TRANSPORTS = {"smtp": _smtp}


def provider_configured(settings) -> bool:
    return getattr(settings, "mail_provider", "smtp") in TRANSPORTS and email_enabled(settings)


def notify(db: Session, settings, kind: str, to: str, subject: str, body: str, *, tenant_id: str | None = None,
           related_id: str | None = None) -> str:
    """Send one account e-mail and record the outcome. Returns 'sent' | 'pending' | 'failed'. Never raises."""
    if not provider_configured(settings):
        status, detail = "pending", "no e-mail provider configured — not delivered"
    else:
        ok, detail = TRANSPORTS[getattr(settings, "mail_provider", "smtp")](settings, to, subject, body)
        status = "sent" if ok else "failed"
    db.add(EmailNotification(tenant_id=tenant_id, kind=kind, recipient=to, subject=subject[:200], status=status,
                             detail=(detail or "")[:200], related_id=related_id))
    return status
