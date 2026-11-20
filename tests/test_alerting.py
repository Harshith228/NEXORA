"""Alerting & notification engine: rules, lifecycle, dedup, cooldown, suppression, channels, retries, secrets."""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from saas_backend.database.db import utcnow
from saas_backend.main import create_app
from saas_backend.models.models import (Alert, AlertRule, AuditLog, Incident, MetricPoint, NotificationChannel,
                                        NotificationDelivery)
from saas_backend.services.alerting import run_alert_engine
from saas_backend.services.notifications import EmailProvider, WebhookProvider, plan_notifications

from conftest import login

SECRET = "whsec-SYNTHETIC-0123456789abcdef"


class FakeSMTP:
    sent: list = []

    def __init__(self, host, port, timeout):
        self.host = host

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, u, p):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)
        return {}


@pytest.fixture
def ac(settings):
    """App with SMTP configured, private webhook hosts allowed (test transport), no default rules."""
    app = create_app(dataclasses.replace(settings, smtp_host="smtp.test", webhook_allow_private=True))
    FakeSMTP.sent = []
    email = EmailProvider()
    email.smtp_factory = FakeSMTP
    app.state.notification_providers["email"] = email
    app.state.webhook_calls = []
    app.state.webhook_status = [200]

    def handler(req: httpx.Request):
        app.state.webhook_calls.append(req)
        status = app.state.webhook_status.pop(0) if len(app.state.webhook_status) > 1 else app.state.webhook_status[0]
        return httpx.Response(status)
    app.state.notification_providers["webhook"] = WebhookProvider(transport=httpx.MockTransport(handler))
    with TestClient(app, base_url="https://testserver") as c:
        with app.state.SessionLocal() as db:
            db.query(AlertRule).delete()                         # deterministic: only rules created by the test
            db.commit()
        yield c


def _engine(c):
    with c.app.state.SessionLocal() as db:
        return run_alert_engine(db, utcnow(), c.app.state.settings)


def _points(c, tenant, source, metric, values, minutes_ago=1):
    with c.app.state.SessionLocal() as db:
        for v in values:
            db.add(MetricPoint(tenant_id=tenant, source_id=source, metric=metric, value=v,
                               event_time=utcnow() - timedelta(minutes=minutes_ago), is_anomalous=False))
        db.commit()


def _clear_points(c):
    with c.app.state.SessionLocal() as db:
        db.query(MetricPoint).delete()
        db.commit()


def _rule(c, h, **kw):
    body = {"name": "CPU high", "kind": "metric", "metric": "cpu_pct", "condition": "gt", "threshold": 80,
            "severity": "warning", "window_s": 300, "cooldown_s": 600, **kw}
    r = c.post("/api/v1/alerts/rules", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _alerts(c, **filters):
    with c.app.state.SessionLocal() as db:
        q = select(Alert)
        for k, v in filters.items():
            q = q.where(getattr(Alert, k) == v)
        return db.scalars(q).all()


def _deliveries(c, **filters):
    with c.app.state.SessionLocal() as db:
        q = select(NotificationDelivery)
        for k, v in filters.items():
            q = q.where(getattr(NotificationDelivery, k) == v)
        return db.scalars(q).all()


# =============================================================== rules, dedup, lifecycle
def test_threshold_breach_dedup_auto_resolve_and_cooldown(ac):
    admin = login(ac, "alpha.admin")
    rule = _rule(ac, admin)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [88, 92])       # avg 90 > 80
    _points(ac, "tenant-alpha", "src-bbbbbbbbbbbb", "cpu_pct", [40, 60])       # avg 50
    _points(ac, "tenant-alpha", "src-cccccccccccc", "cpu_pct", [99], minutes_ago=30)   # outside 5-min window
    assert _engine(ac)["fired"] == 1
    [a] = _alerts(ac)
    assert (a.status, a.source_id, a.observed_value, a.severity, a.category) == ("firing", "src-aaaaaaaaaaaa", 90.0, "warning", "metric")
    assert a.dedup_key == f"{rule['id']}:tenant-alpha:src-aaaaaaaaaaaa"
    assert len(_deliveries(ac, alert_id=a.id, channel_kind="in_app")) == 1
    # de-duplication: still breaching -> same alert, no new notifications
    assert _engine(ac)["deduplicated"] == 1
    [a] = _alerts(ac)
    assert a.fire_count == 2 and len(_deliveries(ac)) == 1
    # auto-resolve when the condition clears
    _clear_points(ac)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [30])
    assert _engine(ac)["resolved"] == 1
    assert _alerts(ac)[0].status == "resolved" and _alerts(ac)[0].resolution == "auto"
    # flapping inside the cooldown re-opens the SAME alert silently
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [99, 99, 99, 99])
    assert _engine(ac)["reopened"] == 1
    [a] = _alerts(ac)
    assert a.status == "firing" and a.reopened_count == 1 and len(_deliveries(ac)) == 1
    # after a MANUAL resolve the condition is held for the cooldown (no reopen, no new alert)
    assert ac.post(f"/api/v1/alerts/{a.id}/resolve", headers=admin).json()["status"] == "resolved"
    assert _engine(ac)["cooldown_hold"] == 1 and len(_alerts(ac)) == 1
    # once the cooldown has passed, a new alert (and notification) is created
    with ac.app.state.SessionLocal() as db:
        db.get(Alert, a.id).resolved_at = utcnow() - timedelta(seconds=601)
        db.commit()
    assert _engine(ac)["fired"] == 1
    assert len(_alerts(ac)) == 2 and len(_deliveries(ac, channel_kind="in_app")) == 2
    acts = {x.action for x in ac.app.state.SessionLocal().scalars(select(AuditLog)).all()}
    assert {"alert_fired", "alert_resolved", "alert_reopened", "alert_rule_created"} <= acts


def test_event_rules_reference_incidents_without_creating_them(ac):
    admin = login(ac, "alpha.admin")
    _rule(ac, admin, name="Critical incident", kind="event", event_type="critical_incident", severity="critical")
    with ac.app.state.SessionLocal() as db:
        db.add(Incident(id="INC-CRIT01", tenant_id="tenant-alpha", title="App down", severity="critical", status="open",
                        source_ids_json='["src-aaaaaaaaaaaa"]', opened_at=utcnow(), updated_at=utcnow()))
        db.commit()
    for _ in range(3):
        _engine(ac)
    [a] = _alerts(ac)
    assert a.incident_id == "INC-CRIT01" and a.category == "incident" and a.fire_count == 3
    with ac.app.state.SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(Incident)) == 1        # alerts never create incidents
        db.get(Incident, "INC-CRIT01").status = "resolved"
        db.commit()
    _engine(ac)
    assert _alerts(ac)[0].status == "resolved"


def test_maintenance_window_suppression(ac):
    admin = login(ac, "alpha.admin")
    _rule(ac, admin)
    now = utcnow()
    prefs = {"maintenance_windows": [{"start": (now - timedelta(minutes=5)).isoformat(), "end": (now + timedelta(hours=1)).isoformat(),
                                      "reason": "patching"}]}
    assert ac.put("/api/v1/notifications/preferences", headers=admin, json=prefs).status_code == 200
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    assert _engine(ac)["suppressed"] == 1
    [a] = _alerts(ac)
    assert a.status == "suppressed" and "patching" in a.suppressed_reason and _deliveries(ac) == []
    ac.put("/api/v1/notifications/preferences", headers=admin, json={"maintenance_windows": []})
    _engine(ac)
    assert _alerts(ac)[0].status == "firing" and len(_deliveries(ac, channel_kind="in_app")) == 1


def test_acknowledge_resolve_reopen_and_rbac(ac):
    admin, viewer, responder = login(ac, "alpha.admin"), login(ac, "alpha.viewer"), login(ac, "alpha.responder")
    _rule(ac, admin)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    aid = _alerts(ac)[0].id
    assert ac.get("/api/v1/alerts", headers=viewer).json()["alerts"][0]["id"] == aid       # viewers can read
    assert ac.post(f"/api/v1/alerts/{aid}/acknowledge", headers=viewer).status_code == 403
    assert ac.post("/api/v1/alerts/rules", headers=responder, json={"name": "x" * 5, "kind": "event",
                                                                      "event_type": "collector_offline"}).status_code == 403
    r = ac.post(f"/api/v1/alerts/{aid}/acknowledge", headers=responder).json()
    assert r["status"] == "acknowledged" and r["acknowledged_by"] == "alpha.responder"
    assert ac.post(f"/api/v1/alerts/{aid}/acknowledge", headers=responder).status_code == 409
    assert ac.post(f"/api/v1/alerts/{aid}/reopen", headers=responder).status_code == 409
    assert ac.post(f"/api/v1/alerts/{aid}/resolve", headers=responder).json()["resolution"] == "manual"
    assert ac.post(f"/api/v1/alerts/{aid}/reopen", headers=responder).json()["status"] == "firing"
    detail = ac.get(f"/api/v1/alerts/{aid}", headers=viewer).json()
    assert [h["action"] for h in detail["history"]][:4] == ["alert_fired", "alert_acknowledged", "alert_resolved", "alert_reopened"]
    assert detail["deliveries"][0]["channel_kind"] == "in_app"
    filtered = ac.get("/api/v1/alerts?status=all&severity=critical", headers=viewer).json()
    assert filtered["alerts"] == [] and ac.get(f"/api/v1/alerts?q={aid[:7]}", headers=viewer).json()["total"] == 1


def test_tenant_isolation_and_platform_scope(ac):
    alpha, beta, op = login(ac, "alpha.admin"), login(ac, "beta.admin"), login(ac, "platform.operator")
    rule = _rule(ac, alpha)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    aid = _alerts(ac)[0].id
    assert ac.get(f"/api/v1/alerts/{aid}", headers=beta).status_code == 404
    assert ac.post(f"/api/v1/alerts/{aid}/acknowledge", headers=beta).status_code == 404
    assert ac.get("/api/v1/alerts?status=all", headers=beta).json()["alerts"] == []
    assert ac.put(f"/api/v1/alerts/rules/{rule['id']}", headers=beta, json={**rule, "scope": "tenant", "name": "hacked",
                  **{k: rule[k] for k in ("kind", "metric", "threshold")}} | {k: None for k in ()}).status_code in (404, 422)
    assert ac.delete(f"/api/v1/alerts/rules/{rule['id']}", headers=beta).status_code == 404
    assert ac.get("/api/v1/alerts/rules", headers=beta).json() == []
    # platform-wide rules: only operators create/edit them; tenants see them read-only
    assert ac.post("/api/v1/alerts/rules", headers=alpha, json={"name": "plat", "kind": "event",
                                                                  "event_type": "collector_offline", "scope": "platform"}).status_code == 403
    pr = ac.post("/api/v1/alerts/rules", headers=op, json={"name": "Platform offline", "kind": "event",
                                                             "event_type": "collector_offline", "scope": "platform"}).json()
    seen = {r["id"]: r for r in ac.get("/api/v1/alerts/rules", headers=beta).json()}
    assert seen[pr["id"]]["editable"] is False
    assert ac.delete(f"/api/v1/alerts/rules/{pr['id']}", headers=beta).status_code == 403
    # preferences / channels are scoped too
    assert ac.get("/api/v1/notifications/preferences?scope=platform", headers=alpha).status_code == 403
    ch = ac.post("/api/v1/notifications/channels", headers=alpha, json={"kind": "email", "name": "Ops",
                                                                         "config": {"recipients": ["ops@alpha.example"]}}).json()
    assert ac.put("/api/v1/notifications/preferences", headers=beta, json={"channel_ids": [ch["id"]]}).status_code == 422
    assert ac.post(f"/api/v1/notifications/channels/{ch['id']}/test", headers=beta).status_code == 404
    assert ac.get("/api/v1/notifications/deliveries", headers=beta).json()["deliveries"] == []


# =============================================================== preferences & channels
def test_preferences_severity_category_quiet_hours(ac):
    admin = login(ac, "alpha.admin")
    ch = ac.post("/api/v1/notifications/channels", headers=admin, json={
        "kind": "email", "name": "On-call", "config": {"recipients": ["oncall@alpha.example"]}}).json()
    base = {"channel_ids": [ch["id"]], "min_severity": "critical"}
    assert ac.put("/api/v1/notifications/preferences", headers=admin, json=base).json()["min_severity"] == "critical"
    _rule(ac, admin, severity="warning")
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    assert _deliveries(ac, channel_kind="email") == [] and len(_deliveries(ac, channel_kind="in_app")) == 1
    # category filter + quiet hours (warning skipped, recorded)
    now = utcnow()
    quiet = {"start": (now - timedelta(minutes=30)).strftime("%H:%M"), "end": (now + timedelta(minutes=30)).strftime("%H:%M")}
    ac.put("/api/v1/notifications/preferences", headers=admin, json={**base, "min_severity": "warning", "quiet_hours": quiet})
    _points(ac, "tenant-alpha", "src-bbbbbbbbbbbb", "cpu_pct", [96])
    _engine(ac)
    [skipped] = _deliveries(ac, channel_kind="email")
    assert skipped.status == "skipped" and "quiet hours" in skipped.last_error
    ac.put("/api/v1/notifications/preferences", headers=admin, json={**base, "min_severity": "warning", "categories": ["security"]})
    _points(ac, "tenant-alpha", "src-cccccccccccc", "cpu_pct", [97])
    _engine(ac)
    assert len(_deliveries(ac, channel_kind="email")) == 1                     # metric category filtered out
    assert ac.put("/api/v1/notifications/preferences", headers=admin, json={"quiet_hours": {"start": "25:00", "end": "07:00"}}).status_code == 422


def test_email_dispatch_and_provider_not_configured(ac, settings):
    admin = login(ac, "alpha.admin")
    ch = ac.post("/api/v1/notifications/channels", headers=admin, json={
        "kind": "email", "name": "On-call", "config": {"recipients": ["oncall@alpha.example"]}}).json()
    ac.put("/api/v1/notifications/preferences", headers=admin, json={"channel_ids": [ch["id"]]})
    _rule(ac, admin)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    [d] = _deliveries(ac, channel_kind="email")
    assert d.status == "pending" and FakeSMTP.sent == []                      # durable record before any send
    stats = ac.app.state.dispatch_once()
    assert stats["delivered"] == 1
    msg = FakeSMTP.sent[0]
    assert msg["To"] == "oncall@alpha.example" and msg["Subject"].startswith("[WARNING]") and msg["X-Nexora-Delivery"] == d.id
    assert "metadata only" in msg.get_content()
    [d] = _deliveries(ac, channel_kind="email")
    assert d.status == "delivered" and d.provider_response.startswith("SMTP accepted") and d.delivered_at
    assert ac.app.state.dispatch_once()["claimed"] == 0                       # never sent twice
    # without SMTP configuration the delivery fails truthfully (never "delivered")
    app2 = create_app(dataclasses.replace(settings, db_path=settings.db_path.with_name("nosmtp.db")))
    with TestClient(app2, base_url="https://testserver") as c2:
        h = login(c2, "alpha.admin")
        ch2 = c2.post("/api/v1/notifications/channels", headers=h, json={"kind": "email", "name": "Ops",
                                                                           "config": {"recipients": ["a@b.example"]}}).json()
        c2.post(f"/api/v1/notifications/channels/{ch2['id']}/test", headers=h)
        c2.app.state.dispatch_once()
        d2 = c2.get("/api/v1/notifications/deliveries", headers=h).json()["deliveries"][0]
        assert d2["status"] == "failed" and "not configured" in d2["last_error"] and d2["delivered_at"] is None


def test_webhook_dispatch_signature_retry_failure_and_secret_protection(ac):
    admin = login(ac, "alpha.admin")
    r = ac.post("/api/v1/notifications/channels", headers=admin, json={
        "kind": "webhook", "name": "PagerHook", "config": {"url": "https://hooks.alpha.example/nexora"}, "secret": SECRET})
    ch = r.json()
    assert SECRET not in r.text and ch["has_secret"] is True and "secret" not in ch
    with ac.app.state.SessionLocal() as db:
        stored = db.get(NotificationChannel, ch["id"]).secret_encrypted
        assert stored and SECRET not in stored                                  # encrypted at rest
    ac.put("/api/v1/notifications/preferences", headers=admin, json={"channel_ids": [ch["id"]]})
    _rule(ac, admin)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    ac.app.state.webhook_status = [500, 200]                                     # first attempt fails
    assert ac.app.state.dispatch_once()["retrying"] == 1
    [d] = _deliveries(ac, channel_kind="webhook")
    assert d.status == "retrying" and d.attempts == 1 and d.last_error == "HTTP 500"
    with ac.app.state.SessionLocal() as db:
        db.get(NotificationDelivery, d.id).next_attempt_at = utcnow()            # skip the backoff wait
        db.commit()
    assert ac.app.state.dispatch_once()["delivered"] == 1
    first, second = ac.app.state.webhook_calls
    assert first.headers["X-Nexora-Delivery"] == second.headers["X-Nexora-Delivery"] == d.id   # stable id on retry
    body = second.content.decode()
    expected = hmac.new(SECRET.encode(), f"{second.headers['X-Nexora-Timestamp']}.{body}".encode(), hashlib.sha256).hexdigest()
    assert second.headers["X-Nexora-Signature"] == f"sha256={expected}"
    payload = json.loads(body)
    assert payload["type"] == "alert.fired" and payload["observed_value"] == 95.0
    assert set(payload) <= {"type", "alert_id", "tenant_id", "rule_id", "rule_name", "category", "severity", "status",
                            "title", "summary", "source_id", "collector_id", "incident_id", "metric", "observed_value",
                            "threshold", "first_fired_at", "fire_count", "links"}
    # permanent failure: 4xx is not retried; errors never contain the secret
    def boom(req):
        raise httpx.ConnectError(f"failed to reach https://hooks.alpha.example/x?token=abc secret={SECRET}")
    ac.app.state.notification_providers["webhook"] = WebhookProvider(transport=httpx.MockTransport(boom))
    t = ac.post(f"/api/v1/notifications/channels/{ch['id']}/test", headers=admin).json()
    ac.app.state.dispatch_once()
    with ac.app.state.SessionLocal() as db:
        row = db.get(NotificationDelivery, t["delivery_id"])
        assert row.status == "retrying" and SECRET not in row.last_error and "token=abc" not in row.last_error
        row.max_attempts = 1
        row.next_attempt_at = utcnow()
        db.commit()
    ac.app.state.dispatch_once()
    listing = ac.get("/api/v1/notifications/deliveries?channel_kind=webhook", headers=admin)
    assert SECRET not in listing.text and listing.json()["counts"]["failed"] == 1
    ac.app.state.notification_providers["webhook"] = WebhookProvider(transport=httpx.MockTransport(lambda r: httpx.Response(404)))
    t2 = ac.post(f"/api/v1/notifications/channels/{ch['id']}/test", headers=admin).json()
    ac.app.state.dispatch_once()
    with ac.app.state.SessionLocal() as db:
        assert db.get(NotificationDelivery, t2["delivery_id"]).status == "failed"     # 4xx -> no retry
        assert all(SECRET not in a.detail for a in db.scalars(select(AuditLog)).all())
    assert SECRET not in ac.get("/api/v1/notifications/channels", headers=admin).text


def test_idempotency_and_concurrent_claims(ac):
    admin = login(ac, "alpha.admin")
    ch = ac.post("/api/v1/notifications/channels", headers=admin, json={
        "kind": "webhook", "name": "Hook", "config": {"url": "https://hooks.alpha.example/x"}}).json()
    ac.put("/api/v1/notifications/preferences", headers=admin, json={"channel_ids": [ch["id"]]})
    _rule(ac, admin)
    _points(ac, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
    _engine(ac)
    with ac.app.state.SessionLocal() as db:
        alert = db.scalars(select(Alert)).one()
        assert plan_notifications(db, alert, "fired", utcnow(), ac.app.state.settings) == []   # re-plan: nothing new
        db.commit()
        d = db.scalars(select(NotificationDelivery).where(NotificationDelivery.channel_kind == "webhook")).one()
        d.status, d.claimed_at = "sending", utcnow()          # another worker holds the claim
        db.commit()
    assert ac.app.state.dispatch_once()["claimed"] == 0 and ac.app.state.webhook_calls == []
    with ac.app.state.SessionLocal() as db:                    # crashed worker: a stale claim is recovered once
        db.get(NotificationDelivery, d.id).claimed_at = utcnow() - timedelta(minutes=10)
        db.commit()
    assert ac.app.state.dispatch_once()["delivered"] == 1
    assert ac.app.state.dispatch_once()["claimed"] == 0 and len(ac.app.state.webhook_calls) == 1


def test_ssrf_guard_escalation_and_bell_feed(settings):
    app = create_app(settings)                                 # default: private webhook targets blocked
    with TestClient(app, base_url="https://testserver") as c:
        admin = login(c, "alpha.admin")
        for url in ("http://hooks.example.com/x", "https://127.0.0.1/x", "https://user:pw@hooks.example.com/x"):
            assert c.post("/api/v1/notifications/channels", headers=admin,
                          json={"kind": "webhook", "name": "bad", "config": {"url": url}}).status_code == 422, url
        assert c.post("/api/v1/notifications/channels", headers=admin, json={
            "kind": "email", "name": "bad", "config": {"recipients": ["not-an-email"]}}).status_code == 422
    # escalation + in-app feed
    app = create_app(dataclasses.replace(settings, db_path=settings.db_path.with_name("esc.db"), smtp_host="smtp.test"))
    email = EmailProvider()
    email.smtp_factory = FakeSMTP
    app.state.notification_providers["email"] = email
    with TestClient(app, base_url="https://testserver") as c:
        with app.state.SessionLocal() as db:
            db.query(AlertRule).delete()
            db.commit()
        admin, viewer = login(c, "alpha.admin"), login(c, "alpha.viewer")
        esc = c.post("/api/v1/notifications/channels", headers=admin, json={
            "kind": "email", "name": "Escalation", "config": {"recipients": ["boss@alpha.example"]}}).json()
        c.put("/api/v1/notifications/preferences", headers=admin, json={
            "escalation": {"enabled": True, "after_minutes": 5, "channel_ids": [esc["id"]]}})
        _rule(c, admin, severity="critical")
        _points(c, "tenant-alpha", "src-aaaaaaaaaaaa", "cpu_pct", [95])
        _engine(c)
        feed = c.get("/api/v1/notifications", headers=viewer).json()
        assert feed["unread_count"] == 1 and feed["items"][0]["severity"] == "critical" and feed["items"][0]["source_id"] == "src-aaaaaaaaaaaa"
        assert c.post("/api/v1/notifications/read", headers=viewer).status_code == 200
        assert c.get("/api/v1/notifications", headers=viewer).json()["unread_count"] == 0
        with app.state.SessionLocal() as db:
            db.scalars(select(Alert)).one().first_fired_at = utcnow() - timedelta(minutes=6)
            db.commit()
        assert _engine(c)["escalated"] == 1 and _engine(c)["escalated"] == 0       # escalates exactly once
        [d] = _deliveries(c, event="escalated")
        assert d.channel_id == esc["id"] and d.subject.startswith("[ESCALATED]")
