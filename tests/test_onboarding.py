"""Dynamic tenant authentication and device-based onboarding.

All identities, addresses and secrets below are synthetic (example.test is a reserved, non-routable domain).
"""
from __future__ import annotations

import dataclasses
import json
import re
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from saas_backend.database.db import utcnow
from saas_backend.main import create_app
from saas_backend.models.models import AuditLog, EnrollmentToken, Invitation, Tenant, User
from saas_backend.services.notifications import EmailProvider

from conftest import ENROLL, PASSWORD, login, payload, send

STRONG = "Correct-Horse-42-battery"
OP_PASSWORD = "Operator-SYNTHETIC-77x"
BASE = "https://testserver"


# ------------------------------------------------------------------ helpers
def _db(c):
    return c.app.state.SessionLocal()


def _actions(c):
    with _db(c) as db:
        return [a.action for a in db.scalars(select(AuditLog)).all()]


def _user_count(c):
    with _db(c) as db:
        return db.scalar(select(func.count()).select_from(User))


def _auth(token, tenant=None):
    h = {"Authorization": f"Bearer {token}"}
    if tenant:
        h["X-Tenant-Id"] = tenant
    return h


def _prod_app(settings, monkeypatch, operator="ops.root", **over):
    monkeypatch.setenv("SAAS_BOOTSTRAP_OPERATOR_USERNAME", operator)
    monkeypatch.setenv("SAAS_BOOTSTRAP_OPERATOR_PASSWORD", OP_PASSWORD)
    st = dataclasses.replace(settings, demo_mode=False, enrollment_tokens={}, **over)
    return create_app(st)


def _invite(c, h, email, role="tenant_admin", **extra):
    return c.post("/api/v1/admin/invitations", headers=h, json={"email": email, "role": role, **extra})


def _accept(c, token, username, pw=STRONG, display="Synthetic Person"):
    return c.post("/api/v1/auth/invitations/accept",
                  json={"token": token, "username": username, "display_name": display, "password": pw})


class FakeSMTP:
    """Captures messages instead of sending them (no network)."""
    sent: list = []

    def __init__(self, host, port, timeout=None):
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


def _link_token(msg) -> str:
    m = re.search(r"#token=([A-Za-z0-9_\-]+)", msg.get_content())
    assert m, "no link in message"
    return m.group(1)


# ================================================================== production bootstrap
def test_production_has_no_demo_accounts_and_operator_is_bootstrapped_once(settings, monkeypatch):
    app = _prod_app(settings, monkeypatch)
    with TestClient(app, base_url=BASE) as c:
        with _db(c) as db:
            users = db.scalars(select(User)).all()
            assert [(u.username, u.role, u.tenant_id) for u in users] == [("ops.root", "platform_operator", None)]
            assert db.scalar(select(func.count()).select_from(Tenant)) == 0       # no Alpha/Beta outside demo
        assert c.get("/api/v1/auth/demo-users").status_code == 404
        cfg = c.get("/api/v1/auth/config").json()
        assert cfg["demo_mode"] is False and "users" not in json.dumps(cfg)
        assert c.post("/api/v1/auth/login", json={"username": "alpha.admin", "password": PASSWORD}).status_code == 401
        assert c.post("/api/v1/auth/login", json={"username": "ops.root", "password": OP_PASSWORD}).status_code == 200
    # restart with a DIFFERENT bootstrap name: an operator exists, so nothing is created (never duplicated)
    app2 = _prod_app(settings, monkeypatch, operator="ops.second")
    with TestClient(app2, base_url=BASE) as c:
        with _db(c) as db:
            ops = db.scalars(select(User.username).where(User.role == "platform_operator")).all()
        assert ops == ["ops.root"]


# ================================================================== the 9-step onboarding flow
def test_end_to_end_customer_onboarding(settings, monkeypatch):
    app = _prod_app(settings, monkeypatch)
    with TestClient(app, base_url=BASE) as c:
        op_tok = c.post("/api/v1/auth/login", json={"username": "ops.root", "password": OP_PASSWORD}).json()["token"]
        op = _auth(op_tok)
        # 1. operator creates the organisation
        r = c.post("/api/v1/admin/tenants", headers=op, json={"name": "Customer Delta", "region": "eu-west-1"})
        assert r.status_code == 201, r.text
        tid = r.json()["tenant"]["id"]
        assert tid == "tenant-customer-delta" and r.json()["first_admin"] is None
        # 2. expiring, single-use enrollment token for that tenant, labelled with an environment
        r = c.post("/api/v1/admin/enrollment-tokens", headers=_auth(op_tok, tid),
                   json={"description": "delta site 1", "ttl_hours": 2, "environment": "production"})
        assert r.status_code == 201, r.text
        enr = r.json()
        assert enr["max_uses"] == 1 and enr["environment"] == "production" and enr["token"].startswith("enr_")
        users_before = _user_count(c)
        # 3+4. the collector connects and is registered under the tenant
        r = c.post("/api/v1/collectors/register", json={"tenant_id": tid, "collector_id": "col-delta-01",
                                                        "enrollment_token": enr["token"], "version": "1.0.0",
                                                        "environment": "staging"})
        assert r.status_code == 200, r.text
        col_token = r.json()["collector_token"]
        assert _user_count(c) == users_before                                # a device is NOT a human user
        assert send(c, col_token, [payload(tenant=tid, collector="col-delta-01")]).status_code == 200
        # token is single-use
        r = c.post("/api/v1/collectors/register", json={"tenant_id": tid, "collector_id": "col-delta-02",
                                                        "enrollment_token": enr["token"], "version": "1.0.0"})
        assert r.status_code == 401
        # 5. it appears in the operator views
        cols = c.get("/api/v1/admin/collectors", headers=_auth(op_tok, tid)).json()
        assert [x["id"] for x in cols] == ["col-delta-01"]
        assert cols[0]["environment"] == "production"                       # admin label wins over self-report
        assert cols[0]["kind"] == "device" and cols[0]["registered_at"] and cols[0]["health_state"]
        assert cols[0]["enrollment_token_id"] == enr["id"]
        t = next(x for x in c.get("/api/v1/admin/tenants", headers=op).json() if x["id"] == tid)
        assert t["collectors"] == 1 and t["users"] == 0 and t["admins"] == 0
        assert tid in c.get("/api/v1/analytics/fleet/tenants", headers=op).text
        # 6. operator invites the customer's tenant admin
        r = _invite(c, _auth(op_tok, tid), "Admin@Delta.example.test", display_name="Delta Admin")
        assert r.status_code == 201, r.text
        inv = r.json()
        assert inv["invitation"]["state"] == "pending" and inv["invitation"]["email"] == "admin@delta.example.test"
        assert "#token=" in inv["invite_url"] and inv["email_sent"] is False
        raw = inv["token"]
        with _db(c) as db:
            row = db.scalar(select(Invitation))
            assert row.token_hash != raw and raw not in row.token_hash
            assert all(raw not in (a.detail or "") for a in db.scalars(select(AuditLog)).all())
        # 7. invitee inspects and accepts, creating their own account
        info = c.post("/api/v1/auth/invitations/inspect", json={"token": raw}).json()
        assert info["tenant_name"] == "Customer Delta" and info["role"] == "tenant_admin"
        r = _accept(c, raw, "delta.admin")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["user"]["tenant_id"] == tid and body["user"]["role"] == "tenant_admin"
        assert "nexora_refresh" in r.headers.get("set-cookie", "")
        # single use
        assert _accept(c, raw, "delta.other").status_code == 400
        assert c.post("/api/v1/auth/invitations/inspect", json={"token": raw}).status_code == 400
        # 8. customer signs in — by username or email (case-insensitive)
        for ident in ("delta.admin", "admin@delta.example.test", "ADMIN@delta.example.test"):
            r = c.post("/api/v1/auth/login", json={"username": ident, "password": STRONG})
            assert r.status_code == 200, (ident, r.text)
        dh = _auth(r.json()["token"])
        # 9. ...and only ever sees their own tenant
        assert c.get("/api/v1/overview", headers=dh).json()["tenant"]["name"] == "Customer Delta"
        assert c.get("/api/v1/admin/tenants", headers=dh).status_code == 403
        c.post("/api/v1/admin/tenants", headers=op, json={"name": "Customer Echo", "region": "eu-west-1"})
        assert c.get("/api/v1/overview", headers={**dh, "X-Tenant-Id": "tenant-customer-echo"}).status_code == 403
        assert [x["id"] for x in c.get("/api/v1/admin/collectors", headers=dh).json()] == ["col-delta-01"]
        acts = _actions(c)
        for a in ("tenant_created", "enrollment_token_created", "collector_registered", "invitation_created",
                  "invitation_accepted", "user_created", "cross_tenant_denied"):
            assert a in acts, a


# ================================================================== invitation security
def test_invitation_rules_and_tenant_isolation(client):
    alpha, beta = login(client, "alpha.admin"), login(client, "beta.admin")
    responder, op = login(client, "alpha.responder"), login(client, "platform.operator")
    # a tenant admin cannot target another tenant, grant operator, or be bypassed by lower roles
    r = _invite(client, alpha, "x@beta.example.test", tenant_id="tenant-beta")
    assert r.status_code == 403 and "cross_tenant_denied" in _actions(client)
    assert _invite(client, alpha, "x@alpha.example.test", role="platform_operator").status_code == 403
    assert _invite(client, op, "x@alpha.example.test", role="platform_operator").status_code == 403
    assert _invite(client, responder, "x@alpha.example.test", role="tenant_viewer").status_code == 403
    assert _invite(client, alpha, "not-an-email").status_code == 422
    assert _invite(client, alpha, "a@alpha.example.test", ttl_hours=10_000).status_code == 422
    # header spoofing by a tenant admin is rejected
    assert client.post("/api/v1/admin/invitations", headers={**alpha, "X-Tenant-Id": "tenant-beta"},
                       json={"email": "s@alpha.example.test", "role": "tenant_viewer"}).status_code == 403

    r = _invite(client, alpha, "viewer@alpha.example.test", role="tenant_viewer")
    assert r.status_code == 201
    pid, raw = r.json()["invitation"]["id"], r.json()["token"]
    assert _invite(client, alpha, "VIEWER@alpha.example.test", role="tenant_viewer").status_code == 409   # pending
    # other tenants can't see or touch it
    assert pid not in json.dumps(client.get("/api/v1/admin/invitations", headers=beta).json())
    assert client.post(f"/api/v1/admin/invitations/{pid}/revoke", headers=beta).status_code == 404
    # weak password / taken username do not burn the invitation
    assert _accept(client, raw, "alpha.viewer2", pw="short").status_code == 422
    assert _accept(client, raw, "alpha.admin").status_code == 409
    # the accept request cannot choose the tenant or role
    r = client.post("/api/v1/auth/invitations/accept", json={"token": raw, "username": "v2", "password": STRONG,
                                                              "tenant_id": "tenant-beta", "role": "tenant_admin"})
    assert r.status_code == 422                                                   # extra fields forbidden
    # resend rotates the token: the old link dies
    r = client.post(f"/api/v1/admin/invitations/{pid}/resend", headers=alpha)
    assert r.status_code == 200 and r.json()["invitation"]["sent_count"] == 2
    new_raw = r.json()["token"]
    assert _accept(client, raw, "alpha.viewer2").status_code == 400
    r = _accept(client, new_raw, "alpha.viewer2")
    assert r.status_code == 200 and r.json()["user"]["role"] == "tenant_viewer"
    assert r.json()["user"]["tenant_id"] == "tenant-alpha"
    assert client.post(f"/api/v1/admin/invitations/{pid}/revoke", headers=alpha).status_code == 409   # accepted

    # revoked and expired invitations cannot be used
    r1 = _invite(client, alpha, "r1@alpha.example.test", role="tenant_viewer").json()
    assert client.post(f"/api/v1/admin/invitations/{r1['invitation']['id']}/revoke", headers=alpha).status_code == 200
    assert _accept(client, r1["token"], "alpha.r1").status_code == 400
    r2 = _invite(client, alpha, "r2@alpha.example.test", role="tenant_viewer").json()
    with _db(client) as db:
        db.scalar(select(Invitation).where(Invitation.public_id == r2["invitation"]["id"])).expires_at = \
            utcnow() - timedelta(minutes=1)
        db.commit()
    assert client.post("/api/v1/auth/invitations/inspect", json={"token": r2["token"]}).status_code == 400
    assert _accept(client, r2["token"], "alpha.r2").status_code == 400
    states = {i["email"]: i["state"] for i in client.get("/api/v1/admin/invitations", headers=alpha).json()}
    assert states == {"viewer@alpha.example.test": "accepted", "r1@alpha.example.test": "revoked",
                      "r2@alpha.example.test": "expired"}

    # invitations into a suspended tenant stop working
    r3 = _invite(client, beta, "r3@beta.example.test", role="tenant_viewer").json()
    assert client.post("/api/v1/admin/tenants/tenant-beta/deactivate", headers=op, json={}).status_code == 200
    assert _accept(client, r3["token"], "beta.r3").status_code == 400
    assert _invite(client, op | {"X-Tenant-Id": "tenant-beta"}, "r4@beta.example.test").status_code == 409


def test_invitation_guessing_is_rate_limited(settings):
    app = create_app(dataclasses.replace(settings, login_ip_max_failures=3))
    with TestClient(app, base_url=BASE) as c:
        codes = [c.post("/api/v1/auth/invitations/inspect", json={"token": f"inv_guess_{i:04d}xx"}).status_code
                 for i in range(5)]
        assert codes[:3] == [400, 400, 400] and codes[3:] == [429, 429]


# ================================================================== login & password recovery
def test_login_errors_are_generic_and_lockout_applies_to_email_login(client):
    with _db(client) as db:
        db.scalar(select(User).where(User.username == "alpha.viewer")).email = "viewer@alpha.example.test"
        db.commit()
    unknown = client.post("/api/v1/auth/login", json={"username": "nobody@example.test", "password": "x"})
    wrong = client.post("/api/v1/auth/login", json={"username": "viewer@alpha.example.test", "password": "x"})
    assert unknown.status_code == wrong.status_code == 401 and unknown.json() == wrong.json()
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username": "viewer@alpha.example.test", "password": "wrong"})
    r = client.post("/api/v1/auth/login", json={"username": "alpha.viewer", "password": PASSWORD})
    assert r.status_code == 429 and "Retry-After" in r.headers                  # same account, either identifier
    assert "account_locked" in _actions(client)


def test_forgot_password_and_invitation_email(settings, monkeypatch):
    FakeSMTP.sent = []
    monkeypatch.setattr(EmailProvider, "smtp_factory", FakeSMTP)
    app = create_app(dataclasses.replace(settings, smtp_host="smtp.example.test", login_ip_max_failures=6))
    with TestClient(app, base_url=BASE) as c:
        with _db(c) as db:
            db.scalar(select(User).where(User.username == "alpha.admin")).email = "admin@alpha.example.test"
            db.scalar(select(User).where(User.username == "alpha.viewer")).email = "viewer@alpha.example.test"
            db.scalar(select(User).where(User.username == "alpha.viewer")).is_active = False
            db.commit()
        assert c.get("/api/v1/auth/config").json()["password_reset"] == "email"
        req = lambda ident: c.post("/api/v1/auth/password-reset/request", json={"identifier": ident})  # noqa: E731
        same = req("nobody@example.test")
        assert same.status_code == 202
        assert req("viewer@alpha.example.test").json() == same.json()            # inactive: nothing sent
        assert FakeSMTP.sent == []
        r = req("admin@alpha.example.test")
        assert r.status_code == 202 and r.json() == same.json()
        assert len(FakeSMTP.sent) == 1 and FakeSMTP.sent[0]["To"] == "admin@alpha.example.test"
        tok = _link_token(FakeSMTP.sent[0])
        assert c.post("/api/v1/auth/password-reset/confirm", json={"token": tok, "new_password": STRONG}).status_code == 200
        assert c.post("/api/v1/auth/password-reset/confirm", json={"token": tok, "new_password": STRONG + "x"}).status_code == 400
        assert c.post("/api/v1/auth/login", json={"username": "alpha.admin", "password": PASSWORD}).status_code == 401
        h = _auth(c.post("/api/v1/auth/login", json={"username": "admin@alpha.example.test", "password": STRONG}).json()["token"])
        # rate limit: the window (6 requests) is exhausted -> still 202, but no further mail
        for _ in range(4):
            req("admin@alpha.example.test")
        assert len(FakeSMTP.sent) == 4                       # requests 4-6 sent mail, request 7 was dropped
        assert req("admin@alpha.example.test").status_code == 202 and len(FakeSMTP.sent) == 4
        # invitation email: delivered through SMTP, link works
        r = _invite(c, h, "new@alpha.example.test", role="incident_responder")
        assert r.status_code == 201 and r.json()["email_sent"] is True
        assert r.json()["invitation"]["delivery"] == "email_sent"
        msg = FakeSMTP.sent[-1]
        assert msg["To"] == "new@alpha.example.test" and "Customer Alpha" in msg["Subject"]
        assert _accept(c, _link_token(msg), "alpha.newresp").status_code == 200
        assert "password_reset_email_sent" in _actions(c)


# ================================================================== devices are not users
def test_enrollment_token_expiry_revocation_and_device_identity(client):
    alpha = login(client, "alpha.admin")
    before = _user_count(client)
    r = client.post("/api/v1/admin/enrollment-tokens", headers=alpha, json={"max_uses": 3})
    assert r.status_code == 201 and r.json()["environment"] is None
    tok, pid = r.json()["token"], r.json()["id"]
    reg = lambda cid, **kw: client.post("/api/v1/collectors/register", json={  # noqa: E731
        "tenant_id": "tenant-alpha", "collector_id": cid, "enrollment_token": tok, "version": "1.0.0", **kw})
    assert reg("col-alpha-dev", environment="Bad Value").status_code == 422
    r = reg("col-alpha-dev", environment="dev")
    assert r.status_code == 200
    ctoken = r.json()["collector_token"]
    cols = {x["id"]: x for x in client.get("/api/v1/admin/collectors", headers=alpha).json()}
    assert cols["col-alpha-dev"]["environment"] == "dev"                        # self-reported when unlabelled
    # collector credentials are not human credentials (and vice versa)
    assert client.get("/api/v1/overview", headers=_auth(ctoken)).status_code == 401
    assert send(client, alpha["Authorization"].split()[1], [payload(collector="col-alpha-dev")]).status_code == 401
    assert _user_count(client) == before
    # expiry
    with _db(client) as db:
        db.scalar(select(EnrollmentToken).where(EnrollmentToken.public_id == pid)).expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert reg("col-alpha-late").status_code == 401
    # revocation of the device credential takes effect immediately
    assert client.post("/api/v1/admin/collectors/col-alpha-dev/revoke", headers=alpha, json={"reason": "decommissioned"}).json()["status"] == "revoked"
    assert send(client, ctoken, [payload(collector="col-alpha-dev")]).status_code == 401
    assert client.post("/api/v1/collectors/register", json={"tenant_id": "tenant-alpha", "collector_id": "col-alpha-01",
                                                            "enrollment_token": ENROLL["tenant-alpha"],
                                                            "version": "1.0.0"}).status_code == 200   # existing path intact
