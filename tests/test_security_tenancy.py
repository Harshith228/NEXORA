"""Dynamic multi-tenancy, RBAC and session security."""
from __future__ import annotations

import dataclasses
import json
from datetime import timedelta

import jwt
from fastapi.testclient import TestClient
from sqlalchemy import select

from saas_backend.database.db import utcnow
from saas_backend.main import create_app
from saas_backend.models.models import AuditLog, CollectorRegistration, EnrollmentToken, User

from conftest import ENROLL, PASSWORD, login, payload, register, send
from test_saas_api import _baseline

STRONG = "Correct-Horse-42-battery"
BASE = "https://testserver"


def _post(c, path, h, body=None):
    return c.post(f"/api/v1{path}", headers=h, json=body if body is not None else {})


def _register(c, tenant, cid, token):
    return c.post("/api/v1/collectors/register", json={"tenant_id": tenant, "collector_id": cid,
                                                       "enrollment_token": token, "version": "1.0.0"})


def _actions(c):
    with c.app.state.SessionLocal() as db:
        return [a.action for a in db.scalars(select(AuditLog)).all()]


def _set_password(c, setup_token, pw=STRONG):
    return c.post("/api/v1/auth/password-reset/confirm", json={"token": setup_token, "new_password": pw})


def _login(c, user, pw=PASSWORD):
    return c.post("/api/v1/auth/login", json={"username": user, "password": pw})


# =============================================================== tenants
def test_tenant_onboarding_isolation_and_suspension(client):
    op, alpha = login(client, "platform.operator"), login(client, "alpha.admin")
    r = _post(client, "/admin/tenants", op, {"name": "Customer Gamma", "region": "eu-central-1",
                                              "first_admin_username": "gamma.admin"})
    assert r.status_code == 201
    tid = r.json()["tenant"]["id"]
    assert tid == "tenant-customer-gamma" and r.json()["tenant"]["status"] == "active"
    setup = r.json()["first_admin"]["setup_token"]
    assert _login(client, "gamma.admin", STRONG).status_code == 401            # no password until setup
    assert _set_password(client, setup).status_code == 200
    gamma = login_ok = {"Authorization": "Bearer " + _login(client, "gamma.admin", STRONG).json()["token"]}
    assert client.get("/api/v1/overview", headers=login_ok).json()["tenant"]["name"] == "Customer Gamma"

    # tenant admins cannot manage tenants or reach the new tenant
    assert client.get("/api/v1/admin/tenants", headers=alpha).status_code == 403
    assert client.get("/api/v1/overview", headers={**alpha, "X-Tenant-Id": tid}).status_code == 403
    r = _post(client, "/admin/users", alpha, {"username": "sneaky", "role": "tenant_viewer", "tenant_id": tid})
    assert r.status_code == 403                                                  # client tenant id never trusted
    assert "gamma.admin" not in [u["username"] for u in client.get("/api/v1/admin/users", headers=alpha).json()]

    # the new tenant onboards a collector end-to-end
    enr = _post(client, "/admin/enrollment-tokens", gamma, {"description": "edge"}).json()
    reg = _register(client, tid, "col-gamma-01", enr["token"])
    assert reg.status_code == 200
    ctok = reg.json()["collector_token"]
    ok = send(client, ctok, [payload(tenant=tid, collector="col-gamma-01", source="src-cccccccccccc")])
    assert ok.json()["accepted"] == 1
    assert client.get("/api/v1/admin/collectors/col-gamma-01/registrations", headers=alpha).status_code == 404

    # suspension: users, collectors and enrollment are cut off; data is not lost (collector buffers)
    assert _post(client, f"/admin/tenants/{tid}/deactivate", op, {"reason": "contract paused"}).json()["status"] == "suspended"
    assert client.get("/api/v1/overview", headers=gamma).status_code == 403
    denied = _login(client, "gamma.admin", STRONG)                       # correct password, suspended organisation
    assert denied.status_code == 403 and denied.json()["detail"] == "organisation suspended"
    assert _login(client, "gamma.admin", "Wrong-Password-77x").status_code == 401   # wrong password: generic
    assert send(client, ctok, [payload(tenant=tid, collector="col-gamma-01")]).status_code == 403
    assert _post(client, f"/admin/tenants/{tid}/activate", op).json()["status"] == "active"
    assert send(client, ctok, [payload(tenant=tid, collector="col-gamma-01")]).json()["accepted"] == 1
    upd = client.patch(f"/api/v1/admin/tenants/{tid}", headers=op, json={"name": "Gamma Health", "settings": {"tier": "gold"}})
    assert upd.json()["name"] == "Gamma Health" and upd.json()["settings"] == {"tier": "gold"}
    acts = _actions(client)
    assert {"tenant_created", "tenant_deactivated", "tenant_activated", "tenant_updated", "cross_tenant_denied",
            "user_created", "password_reset_completed"} <= set(acts)


# =============================================================== enrollment tokens
def test_enrollment_tokens_expiry_usage_limits_revocation(client):
    alpha, beta, viewer = login(client, "alpha.admin"), login(client, "beta.admin"), login(client, "alpha.viewer")
    single = _post(client, "/admin/enrollment-tokens", alpha, {"description": "one-shot"}).json()
    assert single["max_uses"] == 1 and single["state"] == "active" and single["token"].startswith("enr_")
    listed = client.get("/api/v1/admin/enrollment-tokens", headers=alpha).json()
    assert all("token" not in t and "token_hash" not in t for t in listed)      # secret never listed again
    assert _register(client, "tenant-alpha", "col-a1", single["token"]).status_code == 200
    assert _register(client, "tenant-alpha", "col-a2", single["token"]).status_code == 401      # reused
    double = _post(client, "/admin/enrollment-tokens", alpha, {"max_uses": 2}).json()
    assert _register(client, "tenant-alpha", "col-b1", double["token"]).status_code == 200
    assert _register(client, "tenant-alpha", "col-b2", double["token"]).status_code == 200
    assert _register(client, "tenant-alpha", "col-b3", double["token"]).status_code == 401
    expiring = _post(client, "/admin/enrollment-tokens", alpha, {}).json()
    with client.app.state.SessionLocal() as db:
        e = db.scalar(select(EnrollmentToken).where(EnrollmentToken.public_id == expiring["id"]))
        e.expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    assert _register(client, "tenant-alpha", "col-c1", expiring["token"]).status_code == 401    # expired
    revoked = _post(client, "/admin/enrollment-tokens", alpha, {}).json()
    assert _post(client, f"/admin/enrollment-tokens/{revoked['id']}/revoke", beta).status_code == 404   # other tenant
    assert _post(client, f"/admin/enrollment-tokens/{revoked['id']}/revoke", alpha).json()["state"] == "revoked"
    assert _register(client, "tenant-alpha", "col-d1", revoked["token"]).status_code == 401
    assert _register(client, "tenant-beta", "col-d2", double["token"]).status_code == 401       # wrong tenant
    assert _post(client, "/admin/enrollment-tokens", alpha, {"ttl_hours": 10_000}).status_code == 422
    assert _post(client, "/admin/enrollment-tokens", alpha, {"max_uses": 1_000}).status_code == 422
    assert _post(client, "/admin/enrollment-tokens", viewer, {}).status_code == 403
    with client.app.state.SessionLocal() as db:
        reasons = [json.loads(r.detail)["reason"] for r in db.scalars(
            select(CollectorRegistration).where(CollectorRegistration.action == "rejected")).all()]
    assert {"token usage limit reached", "token expired", "token revoked", "token belongs to another tenant"} <= set(reasons)
    assert {"enrollment_token_created", "enrollment_token_revoked", "collector_registration_rejected"} <= set(_actions(client))


# =============================================================== collectors
def test_collector_revocation_and_safe_reenrollment(client):
    alpha, beta = login(client, "alpha.admin"), login(client, "beta.admin")
    tok = register(client, "tenant-alpha", "col-rev-01")
    assert send(client, tok, [payload(collector="col-rev-01")]).json()["accepted"] == 1
    assert _post(client, "/admin/collectors/col-rev-01/revoke", beta, {"reason": "x"}).status_code == 404
    rv = _post(client, "/admin/collectors/col-rev-01/revoke", alpha, {"reason": "host decommissioned"}).json()
    assert rv["status"] == "revoked" and rv["revoked_by"] == "alpha.admin"
    assert send(client, tok, [payload(collector="col-rev-01")]).status_code == 401
    assert client.post("/api/v1/collectors/auth", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
    # a token issued BEFORE the revocation cannot resurrect the collector
    assert _register(client, "tenant-alpha", "col-rev-01", ENROLL["tenant-alpha"]).status_code == 401
    fresh = _post(client, "/admin/enrollment-tokens", alpha, {"description": "re-enroll"}).json()
    re = _register(client, "tenant-alpha", "col-rev-01", fresh["token"])
    assert re.status_code == 200
    new_tok = re.json()["collector_token"]
    assert send(client, new_tok, [payload(collector="col-rev-01")]).json()["accepted"] == 1
    assert send(client, tok, [payload(collector="col-rev-01")]).status_code == 401           # old stays dead
    hist = client.get("/api/v1/admin/collectors/col-rev-01/registrations", headers=alpha).json()
    assert [h["action"] for h in hist] == ["registered", "revoked", "rejected", "re_enrolled"]
    assert hist[-1]["credential_version"] == 2
    lst = client.get("/api/v1/admin/collectors", headers=alpha).json()
    assert {c["id"] for c in lst} == {"col-rev-01"} and lst[0]["status"] != "revoked"
    assert client.get("/api/v1/admin/collectors", headers=beta).json() == []                  # tenant-scoped


# =============================================================== RBAC
def test_role_permissions(client):
    tok = register(client)
    t = _baseline(client, tok)
    send(client, tok, [payload(t=t, cpu_pct=95.0, mem_pct=92.0, app_response_ms=4000.0)])
    viewer, responder = login(client, "alpha.viewer"), login(client, "alpha.responder")
    admin, op = login(client, "alpha.admin"), login(client, "platform.operator")
    inc = client.get("/api/v1/aiops/incidents", headers=viewer).json()[0]
    rem = next(r for r in client.get(f"/api/v1/aiops/incidents/{inc['id']}", headers=viewer).json()["recommendations"]
               if r["requires_approval"])
    thr = {"metric": "cpu_pct", "excellent_below": 70, "good_below": 80, "fair_below": 90}
    # viewer: read-only
    assert client.get("/api/v1/overview", headers=viewer).status_code == 200
    assert _post(client, f"/aiops/incidents/{inc['id']}/acknowledge", viewer).status_code == 403
    assert _post(client, f"/aiops/recommendations/{rem['id']}/execute", viewer).status_code == 403
    assert client.put("/api/v1/settings/thresholds", headers=viewer, json=thr).status_code == 403
    assert client.get("/api/v1/audit", headers=viewer).status_code == 403
    assert client.get("/api/v1/admin/users", headers=viewer).status_code == 403
    # responder: incidents + remediation, no administration
    assert _post(client, f"/aiops/incidents/{inc['id']}/acknowledge", responder).status_code == 200
    assert _post(client, f"/aiops/recommendations/{rem['id']}/execute", responder).json()["simulated"] is True
    assert _post(client, f"/aiops/recommendations/{rem['id']}/revert", responder).status_code == 200
    assert client.put("/api/v1/settings/thresholds", headers=responder, json=thr).status_code == 403
    assert client.get("/api/v1/admin/enrollment-tokens", headers=responder).status_code == 403
    # platform operator: may work incidents, may NOT run remediation in a customer environment
    assert _post(client, f"/aiops/recommendations/{rem['id']}/execute", op).status_code == 403
    assert _post(client, f"/aiops/incidents/{inc['id']}/resolve", op).status_code == 200
    assert client.get("/api/v1/admin/tenants", headers=op).status_code == 200
    # tenant admin: settings + users in own tenant, cannot mint operators
    assert client.put("/api/v1/settings/thresholds", headers=admin, json=thr).status_code == 200
    assert _post(client, "/admin/users", admin, {"username": "evil.op", "role": "platform_operator"}).status_code == 403
    assert {u["tenant_id"] for u in client.get("/api/v1/admin/users", headers=admin).json()} == {"tenant-alpha"}
    me = client.get("/api/v1/auth/me", headers=viewer).json()
    assert me["role"] == "tenant_viewer" and "incident:write" not in me["permissions"]
    assert _actions(client).count("permission_denied") >= 8


# =============================================================== users
def test_user_lifecycle_role_change_and_password_reset(client):
    admin, beta = login(client, "alpha.admin"), login(client, "beta.admin")
    r = _post(client, "/admin/users", admin, {"username": "alpha.newbie", "display_name": "New", "role": "tenant_viewer"})
    assert r.status_code == 201 and r.json()["user"]["tenant_id"] == "tenant-alpha"
    uid, setup = r.json()["user"]["id"], r.json()["setup_token"]
    assert _set_password(client, setup, "short").status_code == 422                 # policy enforced
    assert _set_password(client, setup).status_code == 200
    assert _set_password(client, setup).status_code == 400                          # single use
    h = {"Authorization": "Bearer " + _login(client, "alpha.newbie", STRONG).json()["token"]}
    assert client.get("/api/v1/auth/me", headers=h).json()["must_change_password"] is False
    # role change revokes existing sessions
    assert client.patch(f"/api/v1/admin/users/{uid}", headers=admin, json={"role": "incident_responder"}).json()["role"] == "incident_responder"
    assert client.get("/api/v1/overview", headers=h).status_code == 401
    h = {"Authorization": "Bearer " + _login(client, "alpha.newbie", STRONG).json()["token"]}
    assert "incident:write" in client.get("/api/v1/auth/me", headers=h).json()["permissions"]
    # cross-tenant management is invisible
    assert client.patch(f"/api/v1/admin/users/{uid}", headers=beta, json={"display_name": "x"}).status_code == 404
    assert _post(client, f"/admin/users/{uid}/deactivate", beta).status_code == 404
    # deactivate / activate
    assert _post(client, f"/admin/users/{uid}/deactivate", admin).json()["is_active"] is False
    assert client.get("/api/v1/overview", headers=h).status_code == 401
    denied = _login(client, "alpha.newbie", STRONG)
    assert denied.status_code == 403 and denied.json()["detail"] == "account deactivated"
    assert _login(client, "alpha.newbie", "Wrong-Password-77x").status_code == 401  # no state leak without password
    assert _post(client, f"/admin/users/{uid}/activate", admin).json()["is_active"] is True
    # admin-issued reset: one-time, old password and sessions die
    h = {"Authorization": "Bearer " + _login(client, "alpha.newbie", STRONG).json()["token"]}
    reset = _post(client, f"/admin/users/{uid}/password-reset", admin).json()["reset_token"]
    assert _set_password(client, reset, "Brand-New-Secret-77").status_code == 200
    assert client.get("/api/v1/overview", headers=h).status_code == 401
    assert _login(client, "alpha.newbie", STRONG).status_code == 401
    assert _login(client, "alpha.newbie", "Brand-New-Secret-77").status_code == 200
    # the last tenant admin cannot be demoted or deactivated; nobody deactivates themselves
    with client.app.state.SessionLocal() as db:
        admin_id = db.scalar(select(User.id).where(User.username == "alpha.admin"))
    assert client.patch(f"/api/v1/admin/users/{admin_id}", headers=login(client, "platform.operator"),
                        json={"role": "tenant_viewer"}).status_code == 409
    assert _post(client, f"/admin/users/{admin_id}/deactivate", admin).status_code == 409
    assert {"user_created", "user_role_changed", "user_deactivated", "user_activated", "password_reset_issued",
            "password_reset_completed"} <= set(_actions(client))
    # self-service request never reveals whether a user exists
    for u in ("alpha.newbie", "no.such.user"):
        assert client.post("/api/v1/auth/password-reset/request", json={"username": u}).status_code == 202


# =============================================================== sessions
def test_refresh_rotation_reuse_detection_logout_and_expiry(client):
    r = _login(client, "alpha.admin")
    cookie = r.headers["set-cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "samesite=strict" in cookie.lower() and "Path=/api/v1/auth" in cookie
    first_refresh = client.cookies.get("nexora_refresh")
    assert client.post("/api/v1/auth/refresh").status_code == 403                    # CSRF header required
    csrf = {"X-Requested-With": "nexora"}
    r2 = client.post("/api/v1/auth/refresh", headers=csrf)
    assert r2.status_code == 200 and r2.json()["token"] != r.json()["token"]
    # replaying the rotated (stolen) refresh token revokes the whole family
    with TestClient(client.app, base_url=BASE) as thief:
        thief.cookies.set("nexora_refresh", first_refresh, domain="testserver.local", path="/api/v1/auth")
        assert thief.post("/api/v1/auth/refresh", headers=csrf).status_code == 401
    assert client.post("/api/v1/auth/refresh", headers=csrf).status_code == 401      # legit session killed too
    assert "refresh_token_reuse_detected" in _actions(client)
    # logout revokes the access token immediately and the refresh family
    r = _login(client, "alpha.admin")
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.post("/api/v1/auth/logout", headers=h).status_code == 200
    assert client.get("/api/v1/overview", headers=h).status_code == 401
    assert client.post("/api/v1/auth/refresh", headers=csrf).status_code == 401
    # logout-all kills every session of the user
    h1 = {"Authorization": "Bearer " + _login(client, "alpha.admin").json()["token"]}
    h2 = {"Authorization": "Bearer " + _login(client, "alpha.admin").json()["token"]}
    assert client.post("/api/v1/auth/logout-all", headers=h1).status_code == 200
    assert client.get("/api/v1/overview", headers=h2).status_code == 401
    # expired and forged tokens
    with client.app.state.SessionLocal() as db:
        u = db.scalar(select(User).where(User.username == "alpha.admin"))
        claims = {"sub": str(u.id), "jti": "x" * 36, "ver": u.token_version}
    secret = client.app.state.settings.jwt_secret
    expired = jwt.encode({**claims, "exp": int((utcnow() - timedelta(minutes=1)).timestamp()) - 7200}, secret)
    assert client.get("/api/v1/overview", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    forged = jwt.encode({**claims, "exp": 4_000_000_000}, "not-the-secret")
    assert client.get("/api/v1/overview", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
    legacy = jwt.encode({"sub": "alpha.admin", "role": "platform_operator", "tenant_id": None, "exp": 4_000_000_000}, secret)
    assert client.get("/api/v1/overview", headers={"Authorization": f"Bearer {legacy}"}).status_code == 401   # claims not trusted


def test_login_rate_limiting_and_lockout(settings):
    app = create_app(dataclasses.replace(settings, login_max_failures=3, login_lockout_minutes=10,
                                         login_ip_max_failures=6, login_ip_window_s=600))
    with TestClient(app, base_url=BASE) as c:
        for _ in range(3):
            assert _login(c, "alpha.admin", "wrong-password").status_code == 401
        locked = _login(c, "alpha.admin", PASSWORD)                               # even the right password
        assert locked.status_code == 429 and int(locked.headers["Retry-After"]) > 0
        assert _login(c, "no.such.user", "x").json()["detail"] == _login(c, "beta.admin", "x").json()["detail"]
        for _ in range(3):
            _login(c, f"spray{_}", "x")
        assert _login(c, "beta.admin", PASSWORD).status_code == 429               # per-client limiter
        assert {"account_locked", "login_throttled", "login_failed"} <= set(_actions(c))


def test_demo_users_hidden_outside_demo_mode(settings):
    app = create_app(dataclasses.replace(settings, demo_mode=False))
    with TestClient(app, base_url=BASE) as c:
        assert c.get("/api/v1/auth/demo-users").status_code == 404
        assert _login(c, "alpha.admin", PASSWORD).status_code == 401             # no demo accounts seeded
        tok = c.post("/api/v1/collectors/register", json={"tenant_id": "tenant-alpha", "collector_id": "col-x",
                                                          "enrollment_token": ENROLL["tenant-alpha"], "version": "1.0.0"})
        assert tok.status_code == 401                                             # no demo tenant either


def test_bootstrap_tokens_have_an_explicit_usage_policy(settings):
    app = create_app(dataclasses.replace(settings, bootstrap_token_max_uses=2))
    with TestClient(app, base_url=BASE) as c:
        for cid in ("col-1", "col-2"):
            assert _register(c, "tenant-alpha", cid, ENROLL["tenant-alpha"]).status_code == 200
        assert _register(c, "tenant-alpha", "col-3", ENROLL["tenant-alpha"]).status_code == 401
        with app.state.SessionLocal() as db:
            e = db.get(EnrollmentToken, __import__("hashlib").sha256(ENROLL["tenant-alpha"].encode()).hexdigest())
            assert e.max_uses == 2 and e.public_id.startswith("enr-boot-")
