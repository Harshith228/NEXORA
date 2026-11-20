"""Notification delivery: templates, channel providers, durable delivery planning and the background dispatcher.

Guarantees
* Durable first: `plan_notifications` only INSERTS delivery rows (status pending) inside the caller's transaction;
  nothing is sent until that transaction commits. The dispatcher runs separately in the background.
* No duplicates: `idempotency_key` (alert:event:channel) is UNIQUE; the dispatcher claims a row with a conditional
  UPDATE (pending/retrying -> sending) before sending, so concurrent workers cannot both send it. Webhook receivers
  get the same `X-Nexora-Delivery` id on every retry and can de-duplicate (at-least-once with a stable id).
* Truthful status: a delivery is `delivered` only when the provider confirms (HTTP 2xx / SMTP accepted all
  recipients). Otherwise it is `retrying` with exponential backoff, then `failed`.
* Secrets: channel secrets are Fernet-encrypted at rest, never returned by the API, and scrubbed from errors.
* Metadata only: templates use an allow-list of alert fields — never raw telemetry or payloads.
Extending: implement `Provider.send()` and register it in `PROVIDERS` (e.g. "slack", "teams").
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import smtplib
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage
from urllib.parse import urlparse

import httpx
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso
from saas_backend.models.models import Alert, NotificationChannel, NotificationDelivery, NotificationPreference

log = logging.getLogger("saas.notifications")

SEVERITIES = ("info", "warning", "critical")
CATEGORIES = ("metric", "collector", "security", "incident")
PLATFORM_SCOPE = "__platform__"
STALE_CLAIM = timedelta(minutes=5)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")

TEMPLATES = {
    "fired": ("[{severity_uc}] {title}",
              "{summary}\n\nTenant: {tenant_id}\nSource: {source}\nRule: {rule_name}\nSeverity: {severity}\n"
              "Fired at: {fired_at}\nIncident: {incident_link}\nAlert: {alert_link}\n\n"
              "NEXORA sends metadata only — no raw telemetry or customer logs are included."),
    "escalated": ("[ESCALATED][{severity_uc}] {title}",
                  "Not acknowledged after {escalate_minutes} minutes.\n\n{summary}\n\nTenant: {tenant_id}\n"
                  "Source: {source}\nAlert: {alert_link}"),
    "resolved": ("[RESOLVED] {title}", "{summary}\n\nResolved at: {resolved_at} ({resolution})\nAlert: {alert_link}"),
    "test": ("[TEST] NEXORA notification channel test",
             "This is a test notification for channel '{channel_name}'. If you received it, the channel works."),
}


# ------------------------------------------------------------------ secrets
def _fernet(settings) -> Fernet:
    key = settings.secrets_key
    if not key:   # derived key for dev; set SAAS_SECRETS_KEY (Fernet.generate_key()) in production
        key = base64.urlsafe_b64encode(hashlib.sha256((settings.jwt_secret + ":channel-secrets").encode()).digest())
    return Fernet(key)


def encrypt_secret(settings, secret: str) -> str:
    return _fernet(settings).encrypt(secret.encode()).decode()


def decrypt_secret(settings, token: str | None) -> str | None:
    if not token:
        return None
    try:
        return _fernet(settings).decrypt(token.encode()).decode()
    except InvalidToken:
        return None


def sanitize(msg: str, secrets: list[str | None] = ()) -> str:
    out = str(msg)
    for s in secrets:
        if s:
            out = out.replace(s, "***")
    out = re.sub(r"(https?://[^\s?]+)\?[^\s]*", r"\1?***", out)          # drop query strings (tokens)
    return out[:300]


# ------------------------------------------------------------------ channel validation (SSRF guard)
class ChannelConfigError(ValueError):
    pass


def validate_webhook_url(url: str, allow_private: bool) -> str:
    u = urlparse(url)
    if u.scheme != "https":
        raise ChannelConfigError("webhook URL must use https://")
    if not u.hostname or u.username or u.password:
        raise ChannelConfigError("webhook URL must have a host and no embedded credentials")
    if allow_private:
        return url
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)}
    except socket.gaierror:
        raise ChannelConfigError("webhook host does not resolve")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise ChannelConfigError("webhook host resolves to a private or reserved address")
    return url


def validate_channel_config(kind: str, config: dict, allow_private: bool) -> dict:
    if kind == "email":
        rec = config.get("recipients")
        if not isinstance(rec, list) or not 1 <= len(rec) <= 20 or not all(isinstance(r, str) and EMAIL_RE.match(r) for r in rec):
            raise ChannelConfigError("email channel needs 1-20 valid recipient addresses")
        return {"recipients": rec}
    if kind == "webhook":
        return {"url": validate_webhook_url(str(config.get("url", "")), allow_private)}
    raise ChannelConfigError(f"unsupported channel kind '{kind}'")


# ------------------------------------------------------------------ providers
@dataclass
class ProviderResult:
    ok: bool
    response: str = ""
    retryable: bool = True


class Provider:
    def send(self, d: NotificationDelivery, ch: NotificationChannel, settings) -> ProviderResult:  # pragma: no cover
        raise NotImplementedError


class EmailProvider(Provider):
    """SMTP. Optional: without SAAS_SMTP_HOST the delivery fails as 'not configured' (never reported as sent)."""
    smtp_factory = smtplib.SMTP

    def send(self, d, ch, settings):
        if not settings.smtp_host:
            return ProviderResult(False, "email provider not configured (SAAS_SMTP_HOST)", retryable=False)
        rec = json.loads(ch.config_json or "{}").get("recipients", [])
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, ", ".join(rec), d.subject
        msg["Message-ID"] = f"<{d.id}@nexora>"                     # stable id per delivery (receiver dedupe)
        msg["X-Nexora-Delivery"] = d.id
        msg.set_content(d.body)
        with self.smtp_factory(settings.smtp_host, settings.smtp_port, timeout=settings.notification_timeout_s) as smtp:
            if settings.smtp_starttls:
                smtp.starttls()
            if settings.smtp_username:
                smtp.login(settings.smtp_username, settings.smtp_password or "")
            refused = smtp.send_message(msg)
        if refused:
            return ProviderResult(False, f"SMTP refused {len(refused)} recipient(s)", retryable=False)
        return ProviderResult(True, f"SMTP accepted {len(rec)} recipient(s)")


class WebhookProvider(Provider):
    """Generic HTTPS webhook with optional HMAC-SHA256 signature over '<timestamp>.<body>'."""

    def __init__(self, transport: httpx.BaseTransport | None = None):
        self.transport = transport

    def send(self, d, ch, settings):
        url = json.loads(ch.config_json or "{}").get("url", "")
        secret = decrypt_secret(settings, ch.secret_encrypted)
        try:
            validate_webhook_url(url, settings.webhook_allow_private)         # re-check at send time
        except ChannelConfigError as e:
            return ProviderResult(False, str(e), retryable=False)
        ts = str(int(time.time()))
        body = d.payload_json
        headers = {"Content-Type": "application/json", "User-Agent": "nexora-notifier/1",
                   "X-Nexora-Delivery": d.id, "X-Nexora-Event": d.event, "X-Nexora-Timestamp": ts}
        if secret:
            sig = hmac.new(secret.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
            headers["X-Nexora-Signature"] = f"sha256={sig}"
        try:
            with httpx.Client(timeout=settings.notification_timeout_s, follow_redirects=False,
                              transport=self.transport) as c:
                r = c.post(url, content=body, headers=headers)
        except httpx.HTTPError as e:
            return ProviderResult(False, sanitize(f"{type(e).__name__}: {e}", [secret]), retryable=True)
        if 200 <= r.status_code < 300:
            return ProviderResult(True, f"HTTP {r.status_code}")
        retryable = r.status_code >= 500 or r.status_code == 429
        return ProviderResult(False, f"HTTP {r.status_code}", retryable=retryable)


PROVIDERS: dict[str, Provider] = {"email": EmailProvider(), "webhook": WebhookProvider()}


# ------------------------------------------------------------------ preferences
@dataclass
class Prefs:
    min_severity: str = "warning"
    categories: tuple = CATEGORIES
    channel_ids: tuple = ()
    quiet_hours: dict | None = None            # {"start": "22:00", "end": "07:00"} UTC
    maintenance_windows: tuple = ()            # [{"start": iso, "end": iso, "reason": str}]
    escalation: dict | None = None             # {"enabled": bool, "after_minutes": int, "channel_ids": [...]}
    notify_on_resolve: bool = False


def load_prefs(db: Session, scope: str) -> Prefs:
    p = db.get(NotificationPreference, scope)
    if p is None:
        return Prefs()
    return Prefs(p.min_severity, tuple(json.loads(p.categories_json or "[]")), tuple(json.loads(p.channel_ids_json or "[]")),
                 json.loads(p.quiet_hours_json or "{}") or None, tuple(json.loads(p.maintenance_windows_json or "[]")),
                 json.loads(p.escalation_json or "{}") or None, p.notify_on_resolve)


def _hhmm(s: str) -> int:
    h, m = s.split(":")
    return int(h) * 60 + int(m)


def in_quiet_hours(prefs: Prefs, now: datetime) -> bool:
    q = prefs.quiet_hours
    if not q or not q.get("start") or not q.get("end"):
        return False
    cur, a, b = now.hour * 60 + now.minute, _hhmm(q["start"]), _hhmm(q["end"])
    return a <= cur < b if a <= b else (cur >= a or cur < b)        # window may wrap midnight


def active_maintenance(prefs: Prefs, now: datetime) -> dict | None:
    for w in prefs.maintenance_windows:
        try:
            start = datetime.fromisoformat(w["start"].replace("Z", "")).replace(tzinfo=None)
            end = datetime.fromisoformat(w["end"].replace("Z", "")).replace(tzinfo=None)
        except (KeyError, ValueError):
            continue
        if start <= now < end:
            return w
    return None


# ------------------------------------------------------------------ rendering & planning
def _context(alert: Alert, settings, extra: dict | None = None) -> dict:
    base = settings.public_url.rstrip("/")
    return {"severity": alert.severity, "severity_uc": alert.severity.upper(), "title": alert.title,
            "summary": alert.summary, "tenant_id": alert.tenant_id, "rule_name": alert.rule_name,
            "source": alert.source_id or alert.collector_id or "-", "fired_at": to_iso(alert.first_fired_at),
            "resolved_at": to_iso(alert.resolved_at) or "-", "resolution": alert.resolution or "-",
            "incident_link": f"{base}/incidents?incident={alert.incident_id}" if alert.incident_id else "-",
            "alert_link": f"{base}/alerts?alert={alert.id}", **(extra or {})}


def _payload(alert: Alert, event: str, settings) -> dict:
    """Allow-listed, metadata-only webhook payload."""
    ctx = _context(alert, settings)
    return {"type": f"alert.{event}", "alert_id": alert.id, "tenant_id": alert.tenant_id, "rule_id": alert.rule_id,
            "rule_name": alert.rule_name, "category": alert.category, "severity": alert.severity,
            "status": alert.status, "title": alert.title, "summary": alert.summary, "source_id": alert.source_id,
            "collector_id": alert.collector_id, "incident_id": alert.incident_id, "metric": alert.metric,
            "observed_value": alert.observed_value, "threshold": alert.threshold,
            "first_fired_at": to_iso(alert.first_fired_at), "fire_count": alert.fire_count,
            "links": {"alert": ctx["alert_link"], "incident": None if ctx["incident_link"] == "-" else ctx["incident_link"]}}


def _add_delivery(db: Session, *, tenant_id: str, alert: Alert | None, channel: NotificationChannel | None, kind: str,
                  event: str, subject: str, body: str, payload: dict, severity: str, now: datetime, settings,
                  status: str = "pending", reason: str | None = None) -> NotificationDelivery | None:
    key = f"{alert.id if alert else 'test-' + uuid.uuid4().hex}:{event}:{channel.id if channel else kind}"
    if db.scalar(select(NotificationDelivery.id).where(NotificationDelivery.idempotency_key == key)):
        return None                                      # already planned -> never twice
    d = NotificationDelivery(id=str(uuid.uuid4()), tenant_id=tenant_id, alert_id=alert.id if alert else None,
                             channel_id=channel.id if channel else None, channel_kind=kind, event=event,
                             idempotency_key=key, status=status, attempts=0,
                             max_attempts=settings.notification_max_attempts, next_attempt_at=now,
                             subject=subject[:200], body=body, payload_json=json.dumps(payload, sort_keys=True),
                             severity=severity, created_at=now, updated_at=now, last_error=reason,
                             delivered_at=now if status == "delivered" else None,
                             provider_response="stored" if kind == "in_app" else None)
    try:
        with db.begin_nested():
            db.add(d)
    except IntegrityError:                               # concurrent planner won the race
        return None
    return d


def plan_notifications(db: Session, alert: Alert, event: str, now: datetime, settings,
                       only_channel_ids: list[str] | None = None, respect_quiet_hours: bool = True) -> list:
    """Create durable delivery rows for an alert event (in the caller's transaction). Returns created rows."""
    subj_t, body_t = TEMPLATES[event]
    extra = {}
    created = []
    scopes = [(alert.tenant_id, load_prefs(db, alert.tenant_id)), (PLATFORM_SCOPE, load_prefs(db, PLATFORM_SCOPE))]
    tenant_prefs = scopes[0][1]
    if event == "escalated":
        extra["escalate_minutes"] = (tenant_prefs.escalation or {}).get("after_minutes", "?")
    ctx = _context(alert, settings, extra)
    subject, body = subj_t.format(**ctx), body_t.format(**ctx)
    payload = _payload(alert, event, settings)
    if event in ("fired", "resolved") and only_channel_ids is None:      # in-app feed (stored = delivered)
        d = _add_delivery(db, tenant_id=alert.tenant_id, alert=alert, channel=None, kind="in_app", event=event,
                          subject=subject, body=body, payload=payload, severity=alert.severity, now=now,
                          settings=settings, status="delivered")
        if d:
            created.append(d)
    for scope, prefs in scopes:
        if SEVERITIES.index(alert.severity) < SEVERITIES.index(prefs.min_severity if prefs.min_severity in SEVERITIES else "warning"):
            continue
        if alert.category not in prefs.categories:
            continue
        ids = only_channel_ids if only_channel_ids is not None else prefs.channel_ids
        quiet = respect_quiet_hours and alert.severity != "critical" and in_quiet_hours(prefs, now)
        for cid in ids:
            ch = db.get(NotificationChannel, cid)
            owner_ok = (ch is not None and ch.deleted_at is None and ch.enabled and
                        ((scope == PLATFORM_SCOPE and ch.tenant_id is None) or ch.tenant_id == alert.tenant_id))
            if not owner_ok:
                continue
            d = _add_delivery(db, tenant_id=alert.tenant_id, alert=alert, channel=ch, kind=ch.kind, event=event,
                              subject=subject, body=body, payload=payload, severity=alert.severity, now=now,
                              settings=settings, status="skipped" if quiet else "pending",
                              reason="quiet hours (severity below critical)" if quiet else None)
            if d:
                created.append(d)
    return created


def plan_test(db: Session, ch: NotificationChannel, now: datetime, settings, actor: str) -> NotificationDelivery:
    subj_t, body_t = TEMPLATES["test"]
    payload = {"type": "channel.test", "channel_id": ch.id, "requested_by": actor, "at": to_iso(now)}
    return _add_delivery(db, tenant_id=ch.tenant_id or PLATFORM_SCOPE, alert=None, channel=ch, kind=ch.kind,
                         event="test", subject=subj_t, body=body_t.format(channel_name=ch.name), payload=payload,
                         severity="info", now=now, settings=settings)


# ------------------------------------------------------------------ dispatcher (background)
def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(300, 5 * 2 ** max(0, attempts - 1)))


def dispatch_pending(SessionLocal, now: datetime, settings, providers: dict[str, Provider], limit: int = 50) -> dict:
    """Claim and send due deliveries. Never holds a DB transaction open during network I/O."""
    stats = {"claimed": 0, "delivered": 0, "retrying": 0, "failed": 0}
    with SessionLocal() as db:
        ids = list(db.scalars(select(NotificationDelivery.id).where(or_(
            NotificationDelivery.status.in_(("pending", "retrying")) & (NotificationDelivery.next_attempt_at <= now),
            (NotificationDelivery.status == "sending") & (NotificationDelivery.claimed_at < now - STALE_CLAIM)))
            .order_by(NotificationDelivery.next_attempt_at).limit(limit)).all())
    for did in ids:
        with SessionLocal() as db:                                       # 1) atomic claim, committed
            res = db.execute(update(NotificationDelivery).where(
                NotificationDelivery.id == did,
                or_(NotificationDelivery.status.in_(("pending", "retrying")),
                    (NotificationDelivery.status == "sending") & (NotificationDelivery.claimed_at < now - STALE_CLAIM)))
                .values(status="sending", claimed_at=now, attempts=NotificationDelivery.attempts + 1, updated_at=now))
            db.commit()
            if res.rowcount != 1:
                continue                                                 # another worker owns it
            d = db.get(NotificationDelivery, did)
            ch = db.get(NotificationChannel, d.channel_id) if d.channel_id else None
            db.expunge_all()
        stats["claimed"] += 1
        provider = providers.get(d.channel_kind)
        secret = decrypt_secret(settings, ch.secret_encrypted) if ch else None
        if ch is None or ch.deleted_at is not None or not ch.enabled or provider is None:
            result = ProviderResult(False, "channel unavailable or no provider", retryable=False)
        else:
            try:                                                         # 2) send, outside any transaction
                result = provider.send(d, ch, settings)
            except Exception as e:  # noqa: BLE001 — recorded, retried
                result = ProviderResult(False, sanitize(f"{type(e).__name__}: {e}", [secret]), retryable=True)
        with SessionLocal() as db:                                       # 3) record the outcome
            row = db.get(NotificationDelivery, did)
            t = now
            if result.ok:
                row.status, row.delivered_at, row.provider_response, row.last_error = "delivered", t, result.response[:300], None
                stats["delivered"] += 1
            elif result.retryable and row.attempts < row.max_attempts:
                row.status, row.next_attempt_at = "retrying", t + _backoff(row.attempts)
                row.last_error = sanitize(result.response, [secret])
                stats["retrying"] += 1
            else:
                row.status, row.last_error = "failed", sanitize(result.response, [secret])
                stats["failed"] += 1
                log.warning("notification %s via %s failed permanently: %s", did, row.channel_kind, row.last_error)
            row.updated_at = t
            db.commit()
    return stats
