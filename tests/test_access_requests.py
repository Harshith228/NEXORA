"""Self-service accounts + access requests with administrator approval.

A person can create an account AND request access: in one step with an organisation access link, or separately
(sign up -> verify e-mail -> sign in -> request access to a listed organisation). Uses the synthetic demo tenants;
applicant addresses use the reserved .test TLD and all passwords are synthetic.
"""
from __future__ import annotations

import dataclasses
import re
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from saas_backend.database.db import utcnow
from saas_backend.main import create_app
from saas_backend.models.models import AccessRequest, AuditLog, EmailNotification, User
from saas_backend.services.notifications import EmailProvider

from conftest import login

BASE = "https://testserver"
PW = "Applicant-Secret-SYNTH-31"


def _db(c):
    return c.app.state.SessionLocal()


def _actions(c):
    with _db(c) as db:
        return [a.action for a in db.scalars(select(AuditLog)).all()]


def _link(c, h, **body):
    r = c.post("/api/v1/admin/registration-links", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["code"]


def _signup(c, email, name="Synthetic Applicant", pw=PW, **extra):
    return c.post("/api/v1/auth/registration", json={"full_name": name, "email": email, "password": pw, **extra})


def _token(url):
    return url.split("#token=", 1)[1]


def _verify(c, resp):
    return c.post("/api/v1/auth/registration/verify", json={"token": _token(resp.json()["dev_verification_url"])})


def _login(c, email, pw=PW):
    return c.post("/api/v1/auth/login", json={"username": email, "password": pw})


def _h(r):
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _user(c, email):
    with _db(c) as db:
        return db.scalar(select(User).where(User.email == email))


def _requests(c, email):
    with _db(c) as db:
        return db.scalars(select(AccessRequest).where(AccessRequest.email == email).order_by(AccessRequest.created_at)).all()


def _applicant(c, email):
    """Sign up, verify, sign in. Returns auth headers of the applicant account."""
    r = _signup(c, email)
    assert r.status_code == 202, r.text
    assert _verify(c, r).status_code == 200
    lr = _login(c, email)
    assert lr.status_code == 200, lr.text
    return _h(lr)


# ================================================================== path 1: create account, then request access
def test_create_account_then_request_access(client):
    r = _signup(client, "Fresh.Person@Example.test")
    assert r.status_code == 202 and r.json()["account_created"] is True and r.json()["request_submitted"] is False
    assert r.json()["verification_email"] == "pending" and "dev_verification_url" in r.json()     # demo mode only
    u = _user(client, "fresh.person@example.test")
    assert (u.role, u.tenant_id, u.email_verified_at) == ("applicant", None, None) and u.password_hash.startswith("pbkdf2$")
    assert _login(client, "fresh.person@example.test").status_code == 403                       # verify first
    assert client.post("/api/v1/auth/registration/verify", json={"token": "pr_not-a-real-token-123"}).status_code == 400
    v = _verify(client, r)
    assert v.status_code == 200 and v.json()["status"] == "verified"
    assert _verify(client, r).status_code == 400                                                   # single use
    lr = _login(client, "fresh.person@example.test")
    assert lr.status_code == 200 and lr.json()["user"]["role"] == "applicant" and lr.json()["user"]["permissions"] == []
    ah = _h(lr)
    # an account without an organisation sees no data at all
    assert client.get("/api/v1/overview", headers=ah).status_code == 403
    assert client.get("/api/v1/tenants", headers=ah).json() == []
    assert client.get("/api/v1/tenants/tenant-alpha/metrics", headers=ah).status_code == 404
    assert client.get("/api/v1/admin/users", headers=ah).status_code == 403
    assert client.get("/api/v1/admin/access-requests", headers=ah).status_code == 403

    orgs = client.get("/api/v1/me/organizations", headers=ah).json()
    assert {o["id"] for o in orgs["organizations"]} == {"tenant-alpha", "tenant-beta"}
    assert "platform_operator" not in str(orgs["roles"])
    r = client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "tenant_admin"})
    assert r.status_code == 201 and r.json()["status"] == "pending_approval"
    assert client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "tenant_viewer"}).status_code == 409
    assert client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-beta", "requested_role": "incident_responder"}).status_code == 201
    assert client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "platform_operator"}).status_code in (409, 422)
    assert client.get("/api/v1/overview", headers=ah).status_code == 403                          # still nothing while pending

    alpha = login(client, "alpha.admin")
    pid = next(x["id"] for x in client.get("/api/v1/admin/access-requests?status=open", headers=alpha).json()
               if x["email"] == "fresh.person@example.test")
    row = next(x for x in client.get("/api/v1/admin/access-requests", headers=alpha).json() if x["id"] == pid)
    assert row["email_verification"] == "verified" and row["requested_role"] == "tenant_admin"
    r = client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={"role": "tenant_viewer"})
    assert r.status_code == 200, r.text
    assert (r.json()["requested_role"], r.json()["approved_role"], r.json()["reviewed_by"]) == ("tenant_admin", "tenant_viewer", "alpha.admin")
    u = _user(client, "fresh.person@example.test")
    assert (u.role, u.tenant_id) == ("tenant_viewer", "tenant-alpha")                               # same account
    assert client.get("/api/v1/overview", headers=ah).json()["tenant"]["id"] == "tenant-alpha"      # role read from DB
    mine = {x["organization"]: x for x in client.get("/api/v1/me/access-requests", headers=ah).json()}
    assert mine["Customer Alpha"]["status"] == "approved" and mine["Customer Beta"]["status"] == "cancelled"
    assert "reviewed_by" not in mine["Customer Alpha"]                                              # reviewer not exposed
    assert client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-beta", "requested_role": "tenant_viewer"}).status_code == 403
    assert {"applicant_account_created", "email_verified", "access_request_submitted", "access_request_approved"} <= set(_actions(client))


# ================================================================== path 2: one step via an organisation access link
def test_link_signup_creates_account_and_request_together(client):
    alpha = login(client, "alpha.admin")
    code = _link(client, alpha, description="engineering", allowed_domains=["alpha.example.test"])
    org = client.post("/api/v1/auth/registration/organization", json={"code": code}).json()
    assert org["organization"] == "Customer Alpha" and org["allowed_domains"] == ["alpha.example.test"]
    assert [r["value"] for r in org["roles"]] == ["tenant_admin", "incident_responder", "tenant_viewer"]
    # validation: no operator role, no tenant ids, roles only with a link, domain lock, password policy, bad link
    assert _signup(client, "op@alpha.example.test", code=code, requested_role="platform_operator").status_code == 422
    assert _signup(client, "x@alpha.example.test", code=code, requested_role="tenant_viewer", tenant_id="tenant-beta").status_code == 422
    assert _signup(client, "x@alpha.example.test", requested_role="tenant_admin").status_code == 422
    assert _signup(client, "x@alpha.example.test", code=code).status_code == 422
    assert _signup(client, "x@other.example.test", code=code, requested_role="tenant_viewer").status_code == 422
    assert _signup(client, "x@alpha.example.test", code=code, requested_role="tenant_viewer", pw="short").status_code == 422
    assert _signup(client, "x@alpha.example.test", code="org_definitely-not-valid", requested_role="tenant_viewer").status_code == 400
    with _db(client) as db:
        assert db.scalar(select(User.id).where(User.email == "x@alpha.example.test")) is None

    r = _signup(client, "New.Person@Alpha.example.test", code=code, requested_role="incident_responder")
    assert r.status_code == 202 and r.json()["account_created"] and r.json()["request_submitted"]
    (ar,) = _requests(client, "new.person@alpha.example.test")
    assert ar.status == "pending_email_verification" and ar.requested_role == "incident_responder" and ar.tenant_id == "tenant-alpha"
    pid = ar.public_id
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={}).status_code == 409   # unverified
    v = _verify(client, r)
    assert v.status_code == 200 and v.json()["status"] == "pending_approval" and v.json()["organizations"] == ["Customer Alpha"]
    assert "administrator must approve" in v.json()["message"]
    assert client.get("/api/v1/admin/access-requests/summary", headers=alpha).json()["awaiting_review"] == 1
    assert client.get("/api/v1/overview", headers=_h(_login(client, "new.person@alpha.example.test"))).status_code == 403
    r = client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={})
    assert r.status_code == 200 and r.json()["approved_role"] == "incident_responder"
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={}).status_code == 409
    lr = _login(client, "new.person@alpha.example.test")
    assert (lr.json()["user"]["role"], lr.json()["user"]["tenant_id"]) == ("incident_responder", "tenant-alpha")


# ================================================================== duplicates
def test_duplicate_emails_and_duplicate_requests(client):
    first = _signup(client, "dup@example.test")
    second = _signup(client, "DUP@example.test")
    assert first.status_code == second.status_code == 202 and first.json()["message"] == second.json()["message"]
    with _db(client) as db:
        assert db.scalar(select(func.count()).select_from(User).where(User.email == "dup@example.test")) == 1
        n = db.scalar(select(func.count()).select_from(User))
    r = _signup(client, "admin@alpha.demo.test")                    # existing member account
    assert r.status_code == 202 and r.json()["message"] == first.json()["message"]
    with _db(client) as db:
        assert db.scalar(select(func.count()).select_from(User)) == n
    assert "registration_duplicate" in _actions(client)
    ah = _applicant(client, "twice@example.test")
    body = {"organization_id": "tenant-alpha", "requested_role": "tenant_viewer"}
    assert client.post("/api/v1/me/access-requests", headers=ah, json=body).status_code == 201
    assert client.post("/api/v1/me/access-requests", headers=ah, json=body).status_code == 409
    assert len(_requests(client, "twice@example.test")) == 1


# ================================================================== reject / request info / re-apply / cancel
def test_reject_request_info_cancel_and_reapply(client):
    alpha = login(client, "alpha.admin")
    ah = _applicant(client, "maybe@example.test")
    pid = client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "tenant_admin"}).json()["id"]
    r = client.post(f"/api/v1/admin/access-requests/{pid}/request-info", headers=alpha, json={"message": "Which team are you in?"})
    assert r.status_code == 200 and r.json()["status"] == "info_requested" and r.json()["applicant_notification"] == "pending"
    assert client.get("/api/v1/me/access-requests", headers=ah).json()[0]["info_message"] == "Which team are you in?"
    r = client.post(f"/api/v1/admin/access-requests/{pid}/reject", headers=alpha, json={"reason": "not on the team roster"})
    assert r.status_code == 200 and r.json()["status"] == "rejected" and r.json()["reviewed_by"] == "alpha.admin"
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={}).status_code == 409
    u = _user(client, "maybe@example.test")
    assert (u.role, u.tenant_id) == ("applicant", None)                                   # stays without access
    assert client.get("/api/v1/overview", headers=ah).status_code == 403
    mine = client.get("/api/v1/me/access-requests", headers=ah).json()[0]
    assert mine["status"] == "rejected" and mine["rejection_reason"] == "not on the team roster"
    r = client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "tenant_viewer"})
    assert r.status_code == 201                                                          # may re-apply
    assert client.post(f"/api/v1/me/access-requests/{r.json()['id']}/cancel", headers=ah).json()["status"] == "cancelled"
    assert client.post(f"/api/v1/admin/access-requests/{r.json()['id']}/approve", headers=alpha, json={}).status_code == 409
    assert "access_request_rejected" in _actions(client)


# ================================================================== isolation, self-approval, escalation, operator, discoverability
def test_isolation_self_approval_escalation_operator_and_discoverability(client):
    alpha, beta = login(client, "alpha.admin"), login(client, "beta.admin")
    viewer, responder, op = login(client, "alpha.viewer"), login(client, "alpha.responder"), login(client, "platform.operator")
    ah = _applicant(client, "cand@example.test")
    pid = client.post("/api/v1/me/access-requests", headers=ah, json={"organization_id": "tenant-alpha", "requested_role": "tenant_viewer"}).json()["id"]

    assert pid not in str(client.get("/api/v1/admin/access-requests", headers=beta).json())
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=beta, json={}).status_code == 404
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers={**alpha, "X-Tenant-Id": "tenant-beta"}, json={}).status_code == 403
    assert "cross_tenant_denied" in _actions(client)
    for h in (viewer, responder, ah):
        assert client.get("/api/v1/admin/access-requests", headers=h).status_code == 403
        assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=h, json={}).status_code == 403
        assert client.post("/api/v1/admin/registration-links", headers=h, json={}).status_code == 403
        assert client.put("/api/v1/admin/registration-settings", headers=h, json={"discoverable": False}).status_code == 403
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={"role": "platform_operator"}).status_code == 403
    assert client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={"role": "applicant"}).status_code == 403
    assert client.get("/api/v1/admin/access-requests?scope=all", headers=alpha).status_code == 403

    with _db(client) as db:     # self-approval: a reviewer can never decide a request for their own address
        db.add(AccessRequest(id=str(uuid.uuid4()), public_id="req-selftest01", tenant_id="tenant-alpha", full_name="Me",
                             email="admin@alpha.demo.test", requested_role="tenant_admin", status="pending_approval",
                             email_verified_at=utcnow(), created_at=utcnow()))
        db.commit()
    assert client.post("/api/v1/admin/access-requests/req-selftest01/approve", headers=alpha, json={}).status_code == 403
    assert client.post("/api/v1/admin/access-requests/req-selftest01/reject", headers=alpha, json={}).status_code == 403
    assert "self_approval_denied" in _actions(client)

    assert {pid, "req-selftest01"} <= {x["id"] for x in client.get("/api/v1/admin/access-requests?scope=all", headers=op).json()}
    r = client.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=op, json={})
    assert r.status_code == 200 and r.json()["reviewed_by"] == "platform.operator"
    uid = r.json()["user"]["id"]
    assert client.post(f"/api/v1/admin/users/{uid}/deactivate", headers={**op, "X-Tenant-Id": "tenant-alpha"}).status_code == 200
    assert _login(client, "cand@example.test").status_code == 403                      # account deactivated
    assert client.post(f"/api/v1/admin/users/{uid}/activate", headers=alpha).status_code == 200
    assert _login(client, "cand@example.test").status_code == 200

    # discoverability: an organisation can hide itself; hidden or admin-less organisations are never offered
    assert client.put("/api/v1/admin/registration-settings", headers=beta, json={"discoverable": False}).json()["discoverable"] is False
    ah2 = _applicant(client, "other@example.test")
    assert {o["id"] for o in client.get("/api/v1/me/organizations", headers=ah2).json()["organizations"]} == {"tenant-alpha"}
    assert client.post("/api/v1/me/access-requests", headers=ah2, json={"organization_id": "tenant-beta", "requested_role": "tenant_viewer"}).status_code == 404
    beta_code = _link(client, beta)                                                   # ...but a link still works
    assert client.post("/api/v1/me/access-requests", headers=ah2, json={"code": beta_code, "requested_role": "tenant_viewer"}).status_code == 201
    t = client.post("/api/v1/admin/tenants", headers=op, json={"name": "Customer Orphan", "region": "eu-west-1"}).json()["tenant"]["id"]
    assert client.post("/api/v1/admin/registration-links", headers={**op, "X-Tenant-Id": t}, json={}).status_code == 409
    assert client.put("/api/v1/admin/registration-settings", headers={**op, "X-Tenant-Id": t}, json={"discoverable": True}).status_code == 409
    with _db(client) as db:
        db.scalar(select(User).where(User.username == "beta.admin")).is_active = False
        db.commit()
    assert client.post("/api/v1/auth/registration/organization", json={"code": beta_code}).status_code == 400


# ================================================================== real e-mail path, verification token scope, rate limit
class FakeSMTP:
    sent: list = []

    def __init__(self, host, port, timeout=None):
        pass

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


def _mail_token(msg):
    return re.search(r"#token=([A-Za-z0-9_\-]+)", msg.get_content()).group(1)


def test_email_delivery_resend_token_scope_and_rate_limit(settings, monkeypatch):
    FakeSMTP.sent = []
    monkeypatch.setattr(EmailProvider, "smtp_factory", FakeSMTP)
    app = create_app(dataclasses.replace(settings, smtp_host="smtp.example.test", login_ip_max_failures=5))
    with TestClient(app, base_url=BASE) as c:
        alpha = login(c, "alpha.admin")
        code = _link(c, alpha)
        r = _signup(c, "mailed@example.test", code=code, requested_role="tenant_viewer")
        assert r.status_code == 202 and r.json()["verification_email"] == "sent" and "dev_verification_url" not in r.json()
        first = FakeSMTP.sent[-1]
        assert first["To"] == "mailed@example.test" and PW not in first.get_content()
        # resend issues a new link and invalidates the old one
        assert c.post("/api/v1/auth/registration/resend", json={"email": "mailed@example.test"}).status_code == 202
        second = FakeSMTP.sent[-1]
        assert _mail_token(first) != _mail_token(second)
        # a verification token can never be used to set a password
        assert c.post("/api/v1/auth/password-reset/confirm", json={"token": _mail_token(second), "new_password": "Hijack-Attempt-SYNTH-9"}).status_code == 400
        assert c.post("/api/v1/auth/registration/verify", json={"token": _mail_token(first)}).status_code == 400
        assert c.post("/api/v1/auth/registration/verify", json={"token": _mail_token(second)}).status_code == 200
        admin_mail = [m for m in FakeSMTP.sent if m["To"] == "admin@alpha.demo.test"]
        assert admin_mail and "New access request" in admin_mail[-1]["Subject"]
        pid = _requests(c, "mailed@example.test")[0].public_id
        r = c.post(f"/api/v1/admin/access-requests/{pid}/approve", headers=alpha, json={})
        assert r.json()["applicant_notification"] == "sent"
        assert "approved" in FakeSMTP.sent[-1]["Subject"] and "alpha.admin" not in FakeSMTP.sent[-1].get_content()
        with _db(c) as db:
            kinds = {(e.kind, e.status) for e in db.scalars(select(EmailNotification)).all()}
        assert {("email_verification", "sent"), ("access_request_new", "sent"), ("access_request_approved", "sent")} <= kinds
        # sign-ups are rate-limited per client (5 per window here; 1 used above)
        codes = [_signup(c, f"burst{i}@example.test").status_code for i in range(5)]
        assert codes == [202, 202, 202, 202, 429]


# ================================================================== shareable links: copy again, e-mail, per-link requests
def test_access_links_copy_send_and_per_link_requests(client):
    alpha, beta = login(client, "alpha.admin"), login(client, "beta.admin")
    created = client.post("/api/v1/admin/registration-links", headers=alpha,
                          json={"description": "sre team", "ttl_days": 7, "allowed_domains": ["alpha.example.test"]}).json()
    assert "/request-access/" in created["url"] and created["url"].endswith(created["code"])
    with _db(client) as db:
        from saas_backend.models.models import RegistrationLink
        row = db.scalar(select(RegistrationLink).where(RegistrationLink.public_id == created["id"]))
        assert created["code"] not in (row.token_encrypted or "") and row.token_hash != created["code"]   # never stored raw
    listed = next(x for x in client.get("/api/v1/admin/registration-links", headers=alpha).json() if x["id"] == created["id"])
    assert listed["url"] == created["url"] and listed["requests"] == {"total": 0, "open": 0, "approved": 0, "rejected": 0}
    # a request through the link is attributed to it and can be filtered
    r = _signup(client, "linked@alpha.example.test", code=created["code"], requested_role="tenant_viewer")
    assert r.status_code == 202
    listed = next(x for x in client.get("/api/v1/admin/registration-links", headers=alpha).json() if x["id"] == created["id"])
    assert listed["requests"]["total"] == 1 and listed["requests"]["open"] == 1
    via = client.get(f"/api/v1/admin/access-requests?link={created['id']}", headers=alpha).json()
    assert [x["email"] for x in via] == ["linked@alpha.example.test"]
    # e-mail it: honest per-recipient status (no provider configured here -> pending, never "sent")
    res = client.post(f"/api/v1/admin/registration-links/{created['id']}/send", headers=alpha,
                      json={"emails": ["a@alpha.example.test", "x@other.example.test", "not-an-email"]}).json()["results"]
    assert [x["status"] for x in res] == ["pending", "domain_not_allowed", "invalid"]
    # other tenants cannot see, send or revoke it; a revoked link can't be copied or sent
    assert created["id"] not in str(client.get("/api/v1/admin/registration-links", headers=beta).json())
    assert client.post(f"/api/v1/admin/registration-links/{created['id']}/send", headers=beta, json={"emails": ["a@b.test"]}).status_code == 404
    assert client.post(f"/api/v1/admin/registration-links/{created['id']}/revoke", headers=alpha).json()["state"] == "revoked"
    listed = next(x for x in client.get("/api/v1/admin/registration-links", headers=alpha).json() if x["id"] == created["id"])
    assert "url" not in listed
    assert client.post(f"/api/v1/admin/registration-links/{created['id']}/send", headers=alpha, json={"emails": ["a@alpha.example.test"]}).status_code == 409
    assert client.post("/api/v1/auth/registration/organization", json={"code": created["code"]}).status_code == 400
