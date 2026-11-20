"""Email-based authentication, operator bootstrap, sessions and dynamic tenant login.

Production mode throughout (no demo accounts). Every identity is created dynamically through the API; all
addresses use the reserved .test TLD and all secrets are synthetic.
"""
from __future__ import annotations

import dataclasses
from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from saas_backend.database.db import utcnow
from saas_backend.main import create_app
from saas_backend.models.models import AuditLog, Invitation, RefreshToken, User
from saas_backend.security.auth import hash_password
from saas_backend.security.sessions import issue_access_token

from conftest import payload, send

BASE = "https://testserver"
OP_EMAIL = "Ops.Lead@Nexora.Example.test"           # deliberately mixed case: must be normalised
OP_PW = "Platform-Operator-SYNTH-91"
PW = "Customer-Secret-SYNTH-42"
CSRF = {"X-Requested-With": "nexora"}


# ------------------------------------------------------------------ helpers
def _prod(settings, monkeypatch, email=OP_EMAIL, password=OP_PW, **over):
    for k in ("SAAS_BOOTSTRAP_OPERATOR_USERNAME", "SAAS_BOOTSTRAP_OPERATOR_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PLATFORM_OPERATOR_EMAIL", email)
    monkeypatch.setenv("PLATFORM_OPERATOR_PASSWORD", password)
    return create_app(dataclasses.replace(settings, demo_mode=False, enrollment_tokens={}, **over))


def _login(c, ident, pw=PW, remember=False):
    return c.post("/api/v1/auth/login", json={"username": ident, "password": pw, "remember": remember})


def _h(r, tenant=None):
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    if tenant:
        h["X-Tenant-Id"] = tenant
    return h


def _db(c):
    return c.app.state.SessionLocal()


def _actions(c):
    with _db(c) as db:
        return [a.action for a in db.scalars(select(AuditLog)).all()]


def _org(c, op, name):
    r = c.post("/api/v1/admin/tenants", headers=op, json={"name": name, "region": "eu-west-1"})
    assert r.status_code == 201, r.text
    return r.json()["tenant"]["id"]


def _onboard(c, inviter, email, role, username, tenant=None):
    h = {**inviter, **({"X-Tenant-Id": tenant} if tenant else {})}
    r = c.post("/api/v1/admin/invitations", headers=h, json={"email": email, "role": role})
    assert r.status_code == 201, r.text
    r = c.post("/api/v1/auth/invitations/accept", json={"token": r.json()["token"], "username": username, "password": PW})
    assert r.status_code == 200, r.text
    return r.json()["user"]


def _platform(c):
    """Operator + two dynamically created customers (no fixed accounts anywhere)."""
    op = _h(_login(c, OP_EMAIL.lower(), OP_PW))
    alpha, beta = _org(c, op, "Customer Alpha"), _org(c, op, "Customer Beta")
    _onboard(c, op, "admin@alpha.example.test", "tenant_admin", "alpha.admin", alpha)
    _onboard(c, op, "admin@beta.example.test", "tenant_admin", "beta.admin", beta)
    a_admin = _h(_login(c, "admin@alpha.example.test"))
    b_admin = _h(_login(c, "admin@beta.example.test"))
    _onboard(c, a_admin, "responder@alpha.example.test", "incident_responder", "alpha.responder")
    _onboard(c, a_admin, "viewer@alpha.example.test", "tenant_viewer", "alpha.viewer")
    _onboard(c, b_admin, "responder@beta.example.test", "incident_responder", "beta.responder")
    return op, alpha, beta, a_admin, b_admin


def _refresh(c, raw):
    c.cookies.clear()
    return c.post("/api/v1/auth/refresh", headers={**CSRF, "Cookie": f"nexora_refresh={raw}"})


# 1 ================================================================ operator bootstrap & login
def test_operator_bootstrap_from_email_env_is_single_and_hashed(settings, monkeypatch, tmp_path):
    app = _prod(settings, monkeypatch)
    with TestClient(app, base_url=BASE) as c:
        with _db(c) as db:
            ops = db.scalars(select(User).where(User.role == "platform_operator")).all()
            assert len(ops) == 1
            op = ops[0]
            assert op.email == OP_EMAIL.lower() and op.username == "ops.lead" and op.tenant_id is None
            assert op.password_hash.startswith("pbkdf2$") and OP_PW not in op.password_hash
        assert "operator_bootstrapped" in _actions(c)
        r = _login(c, "  OPS.LEAD@nexora.example.TEST ", OP_PW)      # normalised lookup
        assert r.status_code == 200 and r.json()["user"]["role"] == "platform_operator"
        assert OP_PW not in r.text
    # restart with DIFFERENT bootstrap credentials: nothing is created and the existing password is NOT overwritten
    app2 = _prod(settings, monkeypatch, email="second.ops@nexora.example.test", password="Another-Operator-SYNTH-7")
    with TestClient(app2, base_url=BASE) as c:
        with _db(c) as db:
            assert db.scalar(select(func.count()).select_from(User).where(User.role == "platform_operator")) == 1
        assert _login(c, OP_EMAIL, OP_PW).status_code == 200
        assert _login(c, "second.ops@nexora.example.test", "Another-Operator-SYNTH-7").status_code == 401
    # the shared demo password is refused as an operator password
    other = dataclasses.replace(settings, db_path=tmp_path / "other.db")
    app3 = _prod(other, monkeypatch, password=settings.demo_password)
    with TestClient(app3, base_url=BASE) as c:
        with _db(c) as db:
            assert db.scalar(select(func.count()).select_from(User)) == 0


# 2 ================================================================ operator platform-wide access
def test_operator_platform_features_and_tenant_switching(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, *_ = _platform(c)
        perms = c.get("/api/v1/auth/me", headers=op).json()["permissions"]
        assert {"tenants:manage", "fleet:analytics"} <= set(perms)
        assert c.get("/api/v1/admin/tenants", headers=op).status_code == 200
        assert c.get("/api/v1/analytics/fleet/summary", headers=op).status_code == 200
        names = {tid: c.get("/api/v1/overview", headers={**op, "X-Tenant-Id": tid}).json()["tenant"]["name"]
                 for tid in (alpha, beta)}
        assert names == {alpha: "Customer Alpha", beta: "Customer Beta"}
        assert c.get("/api/v1/overview", headers={**op, "X-Tenant-Id": "tenant-nope"}).status_code == 404


# 3-6, 11-12 ======================================================= customer logins, rejection, RBAC, isolation
def test_customer_email_logins_rbac_and_cross_tenant_isolation(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, a_admin, b_admin = _platform(c)
        expect = {"admin@alpha.example.test": ("tenant_admin", alpha), "responder@alpha.example.test": ("incident_responder", alpha),
                  "viewer@alpha.example.test": ("tenant_viewer", alpha), "admin@beta.example.test": ("tenant_admin", beta),
                  "responder@beta.example.test": ("incident_responder", beta)}
        for email, (role, tid) in expect.items():
            r = _login(c, email.upper())
            assert r.status_code == 200, email
            u = r.json()["user"]
            assert (u["role"], u["tenant_id"], u["email"]) == (role, tid, email)
            assert c.get("/api/v1/overview", headers=_h(r)).json()["tenant"]["id"] == tid    # from the user record

        # incorrect password / unregistered email: same generic 401, nothing provisioned
        with _db(c) as db:
            n_users = db.scalar(select(func.count()).select_from(User))
        wrong = _login(c, "admin@alpha.example.test", "Wrong-Password-SYNTH-1")
        unknown = _login(c, "stranger@alpha.example.test")
        assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
        assert "set-cookie" not in unknown.headers
        with _db(c) as db:
            assert db.scalar(select(func.count()).select_from(User)) == n_users       # an email alone grants nothing

        viewer = _h(_login(c, "viewer@alpha.example.test"))
        responder = _h(_login(c, "responder@alpha.example.test"))
        with _db(c) as db:
            viewer_id = db.scalar(select(User.id).where(User.username == "alpha.viewer"))
            beta_resp_id = db.scalar(select(User.id).where(User.username == "beta.responder"))
        # RBAC: read-only viewer; responder works incidents but cannot manage people; no self-escalation
        assert c.get("/api/v1/overview", headers=viewer).status_code == 200
        assert c.post("/api/v1/aiops/incidents/INC-000000/acknowledge", headers=viewer).status_code == 403
        assert c.post("/api/v1/admin/invitations", headers=viewer, json={"email": "x@alpha.example.test", "role": "tenant_admin"}).status_code == 403
        assert c.patch(f"/api/v1/admin/users/{viewer_id}", headers=viewer, json={"role": "tenant_admin"}).status_code == 403
        assert c.patch(f"/api/v1/admin/users/{viewer_id}", headers=viewer, json={"tenant_id": beta}).status_code == 403
        # not even an administrator can move a user to another tenant (the field does not exist: 422)
        assert c.patch(f"/api/v1/admin/users/{viewer_id}", headers=a_admin, json={"tenant_id": beta}).status_code == 422
        assert "incident:write" in c.get("/api/v1/auth/me", headers=responder).json()["permissions"]
        assert c.get("/api/v1/admin/users", headers=responder).status_code == 403
        # tenant admins: own tenant only; no platform features
        assert c.get("/api/v1/admin/tenants", headers=a_admin).status_code == 403
        assert c.get("/api/v1/analytics/fleet/summary", headers=a_admin).status_code == 403
        assert c.get(f"/api/v1/tenants/{beta}/metrics", headers=a_admin).status_code in (403, 404)
        assert c.get("/api/v1/overview", headers={**a_admin, "X-Tenant-Id": beta}).status_code == 403
        assert c.patch(f"/api/v1/admin/users/{beta_resp_id}", headers=a_admin, json={"role": "tenant_viewer"}).status_code == 404
        assert c.post(f"/api/v1/admin/users/{beta_resp_id}/deactivate", headers=a_admin).status_code == 404
        users_seen = {u["username"] for u in c.get("/api/v1/admin/users", headers=a_admin).json()}
        assert users_seen == {"alpha.admin", "alpha.responder", "alpha.viewer"}
        assert "cross_tenant_denied" in _actions(c)


# 7-10 ============================================================= duplicate email, invitation lifecycle
def test_duplicate_emails_and_invitation_expiry_single_use(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, a_admin, b_admin = _platform(c)
        # same tenant: existing user (any casing) -> 409 at invite time
        r = c.post("/api/v1/admin/invitations", headers=a_admin, json={"email": " VIEWER@alpha.example.test ", "role": "tenant_viewer"})
        assert r.status_code == 409
        # different tenant: invitation may be sent but the address cannot become a second account
        r = c.post("/api/v1/admin/invitations", headers=b_admin, json={"email": "admin@alpha.example.test", "role": "tenant_viewer"})
        assert r.status_code == 201
        r = c.post("/api/v1/auth/invitations/accept", json={"token": r.json()["token"], "username": "dup.person", "password": PW})
        assert r.status_code == 409
        r = c.post("/api/v1/admin/users", headers=a_admin, json={"username": "dup.direct", "role": "tenant_viewer",
                                                                 "email": "Admin@Beta.example.test"})
        assert r.status_code == 409
        with _db(c) as db:
            assert db.scalar(select(func.count()).select_from(User).where(User.email == "admin@alpha.example.test")) == 1
        # expiry
        r = c.post("/api/v1/admin/invitations", headers=a_admin, json={"email": "late@alpha.example.test", "role": "tenant_viewer"}).json()
        with _db(c) as db:
            db.scalar(select(Invitation).where(Invitation.public_id == r["invitation"]["id"])).expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
        assert c.post("/api/v1/auth/invitations/accept", json={"token": r["token"], "username": "late.user", "password": PW}).status_code == 400
        # single use
        r = c.post("/api/v1/admin/invitations", headers=a_admin, json={"email": "once@alpha.example.test", "role": "incident_responder"}).json()
        ok = c.post("/api/v1/auth/invitations/accept", json={"token": r["token"], "username": "once.user", "password": PW})
        assert ok.status_code == 200 and ok.json()["user"]["role"] == "incident_responder"
        assert c.post("/api/v1/auth/invitations/accept", json={"token": r["token"], "username": "twice.user", "password": PW}).status_code == 400
        assert _login(c, "late@alpha.example.test").status_code == 401


# 13-14 ============================================================ password reset, rotation, deactivation
def test_password_reset_rotation_and_deactivation(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, a_admin, b_admin = _platform(c)
        with _db(c) as db:
            resp_id = db.scalar(select(User.id).where(User.username == "alpha.responder"))
            viewer_id = db.scalar(select(User.id).where(User.username == "alpha.viewer"))
        old = _h(_login(c, "responder@alpha.example.test"))
        r = c.post(f"/api/v1/admin/users/{resp_id}/password-reset", headers=a_admin)
        assert r.status_code == 200 and "#token=" in r.json()["reset_url"]
        new_pw = "Rotated-Responder-SYNTH-5"
        assert c.post("/api/v1/auth/password-reset/confirm", json={"token": r.json()["reset_token"], "new_password": new_pw}).status_code == 200
        assert c.post("/api/v1/auth/password-reset/confirm", json={"token": r.json()["reset_token"], "new_password": new_pw + "x"}).status_code == 400
        assert c.get("/api/v1/overview", headers=old).status_code == 401              # sessions revoked
        assert _login(c, "responder@alpha.example.test").status_code == 401
        assert _login(c, "responder@alpha.example.test", new_pw).status_code == 200

        # operator self-service rotation (the "secure password rotation mechanism")
        op_h = _h(_login(c, OP_EMAIL, OP_PW))
        assert c.post("/api/v1/auth/password", headers=op_h, json={"current_password": "nope", "new_password": "Next-Operator-SYNTH-22"}).status_code == 400
        assert c.post("/api/v1/auth/password", headers=op_h, json={"current_password": OP_PW, "new_password": "short"}).status_code == 422
        assert c.post("/api/v1/auth/password", headers=op_h, json={"current_password": OP_PW, "new_password": "Next-Operator-SYNTH-22"}).status_code == 200
        assert c.get("/api/v1/admin/tenants", headers=op_h).status_code == 401
        new_op = _h(_login(c, OP_EMAIL, "Next-Operator-SYNTH-22"))
        acts = {a["action"] for a in c.get("/api/v1/auth/activity", headers=new_op).json()}
        assert {"login", "password_changed", "password_change_failed"} <= acts

        # deactivation: immediate, for access tokens, refresh tokens and new logins
        vr = _login(c, "viewer@alpha.example.test")
        v_h, v_cookie = _h(vr), vr.cookies.get("nexora_refresh")
        assert c.post(f"/api/v1/admin/users/{viewer_id}/deactivate", headers=a_admin).status_code == 200
        assert c.get("/api/v1/overview", headers=v_h).status_code == 401
        assert _refresh(c, v_cookie).status_code == 401
        assert _login(c, "viewer@alpha.example.test").status_code == 403                  # deactivated (password ok)
        assert _login(c, "viewer@alpha.example.test", "Wrong-Password-SYNTH-0").status_code == 401
        assert c.post(f"/api/v1/admin/users/{viewer_id}/activate", headers=a_admin).status_code == 200
        assert _login(c, "viewer@alpha.example.test").status_code == 200
        acts = _actions(c)
        assert {"user_deactivated", "user_activated", "password_reset_completed", "login_denied"} <= set(acts)


# 15 =============================================================== session expiry, revocation, remember me
def test_session_expiry_revocation_and_remember_me(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, a_admin, b_admin = _platform(c)
        with _db(c) as db:
            admin = db.scalar(select(User).where(User.username == "alpha.admin"))
            expired, _, _ = issue_access_token(admin, settings.jwt_secret, -1)
        assert c.get("/api/v1/overview", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

        # browser-session sign-in: cookie without Max-Age; remember me: persistent cookie (~14 days)
        plain = _login(c, "admin@alpha.example.test")
        sc = plain.headers["set-cookie"].lower()
        assert "httponly" in sc and "secure" in sc and "samesite=strict" in sc and "max-age" not in sc
        assert plain.json()["session"]["persistent"] is False
        rem = _login(c, "admin@alpha.example.test", remember=True)
        assert "max-age=" in rem.headers["set-cookie"].lower() and rem.json()["session"]["persistent"] is True
        rem_cookie = rem.cookies.get("nexora_refresh")
        rotated = _refresh(c, rem_cookie)
        assert rotated.status_code == 200 and "max-age=" in rotated.headers["set-cookie"].lower()   # stays persistent
        assert _refresh(c, rem_cookie).status_code == 401                                         # reuse detected
        assert _refresh(c, rotated.cookies.get("nexora_refresh")).status_code == 401              # family revoked
        assert "refresh_token_reuse_detected" in _actions(c)
        # refresh needs the CSRF header when the cookie is used
        c.cookies.clear()
        assert c.post("/api/v1/auth/refresh", headers={"Cookie": f"nexora_refresh={plain.cookies.get('nexora_refresh')}"}).status_code == 403

        # absolute cap: rotation can never extend a session past it
        s = _login(c, "admin@alpha.example.test")
        with _db(c) as db:
            for rt in db.scalars(select(RefreshToken).where(RefreshToken.revoked_at.is_(None))).all():
                rt.absolute_expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
        assert _refresh(c, s.cookies.get("nexora_refresh")).status_code == 401

        # own sessions: list, revoke one, cannot touch someone else's; logout revokes immediately
        assert c.post("/api/v1/auth/logout-all", headers=_h(_login(c, "admin@alpha.example.test"))).status_code == 200
        s1, s2 = _login(c, "admin@alpha.example.test"), _login(c, "admin@alpha.example.test", remember=True)
        h1 = _h(s1)
        sessions = c.get("/api/v1/auth/sessions", headers=h1).json()
        assert len(sessions) == 2 and {x["persistent"] for x in sessions} == {True, False}
        other = next(x for x in sessions if x["persistent"])
        assert c.post(f"/api/v1/auth/sessions/{other['id']}/revoke", headers=_h(_login(c, "admin@beta.example.test"))).status_code == 404
        assert c.post(f"/api/v1/auth/sessions/{other['id']}/revoke", headers=h1).status_code == 200
        assert _refresh(c, s2.cookies.get("nexora_refresh")).status_code == 401
        c.cookies.clear()
        assert c.post("/api/v1/auth/logout", headers={**h1, **CSRF, "Cookie": f"nexora_refresh={s1.cookies.get('nexora_refresh')}"}).status_code == 200
        assert c.get("/api/v1/overview", headers=h1).status_code == 401
        assert _refresh(c, s1.cookies.get("nexora_refresh")).status_code == 401


def test_outdated_password_hash_is_upgraded_on_login(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        _platform(c)
        with _db(c) as db:
            u = db.scalar(select(User).where(User.username == "alpha.viewer"))
            u.password_hash = hash_password(PW, iterations=100_000)
            db.commit()
        assert _login(c, "viewer@alpha.example.test").status_code == 200
        with _db(c) as db:
            h = db.scalar(select(User.password_hash).where(User.username == "alpha.viewer"))
        assert int(h.split("$")[1]) >= 200_000


# 16 =============================================================== collectors stay separate from humans
def test_collector_authentication_is_independent_of_human_login(settings, monkeypatch):
    with TestClient(_prod(settings, monkeypatch), base_url=BASE) as c:
        op, alpha, beta, a_admin, b_admin = _platform(c)
        with _db(c) as db:
            n_users = db.scalar(select(func.count()).select_from(User))
        tok = c.post("/api/v1/admin/enrollment-tokens", headers=a_admin, json={"environment": "production"}).json()["token"]
        r = c.post("/api/v1/collectors/register", json={"tenant_id": alpha, "collector_id": "col-alpha-site1",
                                                        "enrollment_token": tok, "version": "1.0.0"})
        assert r.status_code == 200
        ctok = r.json()["collector_token"]
        with _db(c) as db:
            assert db.scalar(select(func.count()).select_from(User)) == n_users          # no human account for a device
        assert send(c, ctok, [payload(tenant=alpha, collector="col-alpha-site1")]).status_code == 200
        # the two credential types are not interchangeable
        assert c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ctok}"}).status_code == 401
        assert c.get("/api/v1/overview", headers={"Authorization": f"Bearer {ctok}"}).status_code == 401
        assert send(c, a_admin["Authorization"].split()[1], [payload(tenant=alpha, collector="col-alpha-site1")]).status_code == 401
        assert _login(c, "col-alpha-site1", ctok).status_code == 401
        assert _login(c, "col-alpha-site1", tok).status_code == 401
        # a collector cannot claim another tenant with its enrollment token
        assert c.post("/api/v1/collectors/register", json={"tenant_id": beta, "collector_id": "col-x", "enrollment_token": tok,
                                                          "version": "1.0.0"}).status_code == 401
        # human session changes do not affect the device credential
        c.post("/api/v1/auth/logout-all", headers=a_admin)
        assert send(c, ctok, [payload(tenant=alpha, collector="col-alpha-site1")]).status_code == 200
