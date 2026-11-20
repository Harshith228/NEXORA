"""Unified onboarding identity: destinations from trusted records, single-use PKCE handoff codes, independent
per-application sessions and authorisation (SaaS Orchestrator vs NEXORA Collector vs onboarding)."""
from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import timedelta

from sqlalchemy import select

from saas_backend.database.db import utcnow
from saas_backend.models.models import AuditLog, AuthCode

from conftest import PASSWORD

APP_CB = "http://localhost:5173/auth/callback"
COL_CB = "http://localhost:5174/auth/callback"


def _pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _onboard_login(c, user):
    r = c.post("/api/v1/auth/login", json={"username": user, "password": PASSWORD}, headers={"X-Nexora-App": "onboard"})
    assert r.status_code == 200, r.text
    assert r.json()["app"] == "onboard" and "nexora_refresh_onboard" in r.headers["set-cookie"]
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _handoff(c, h, app, redirect, state="s1"):
    verifier, challenge = _pkce()
    r = c.post("/api/v1/identity/authorize", headers=h,
               json={"app": app, "redirect_uri": redirect, "code_challenge": challenge, "state": state})
    return r, verifier


def _code(r):
    return r.json()["redirect"].split("code=")[1].split("&")[0]


def test_destinations_come_from_role_and_permissions(client):
    expect = {"platform.operator": {"app", "collector"}, "alpha.admin": {"app", "collector"},
              "alpha.responder": {"app"}, "alpha.viewer": {"app"}}
    for user, apps in expect.items():
        d = client.get("/api/v1/identity/destinations", headers=_onboard_login(client, user)).json()
        assert {x["app"] for x in d["destinations"]} == apps, user
        assert all(x["url"].startswith("http://localhost:517") for x in d["destinations"])


def test_onboard_session_is_scoped_to_identity_endpoints(client):
    h = _onboard_login(client, "alpha.admin")
    assert client.get("/api/v1/auth/me", headers=h).status_code == 200
    assert client.get("/api/v1/overview", headers=h).status_code == 403
    assert client.get("/api/v1/admin/users", headers=h).status_code == 403
    # asking login for a collector session never yields one: collector sessions only come from the handoff
    r = client.post("/api/v1/auth/login", json={"username": "alpha.admin", "password": PASSWORD}, headers={"X-Nexora-App": "collector"})
    assert r.json()["app"] == "onboard"


def test_handoff_to_the_collector_application(client):
    h = _onboard_login(client, "alpha.admin")
    r, verifier = _handoff(client, h, "collector", COL_CB, state="xyz")
    assert r.status_code == 200 and r.json()["redirect"].startswith(COL_CB + "?code=ac_") and r.json()["redirect"].endswith("&state=xyz")
    code = _code(r)
    with client.app.state.SessionLocal() as db:
        assert db.scalar(select(AuthCode)).code_hash != code                     # only a hash is stored
    bad = client.post("/api/v1/identity/token", json={"app": "collector", "code": code, "code_verifier": "x" * 43, "redirect_uri": COL_CB})
    assert bad.status_code == 400                                                 # PKCE verifier mismatch
    ok = client.post("/api/v1/identity/token", json={"app": "collector", "code": code, "code_verifier": verifier, "redirect_uri": COL_CB})
    assert ok.status_code == 200 and ok.json()["app"] == "collector"
    assert "nexora_refresh_collector=" in ok.headers["set-cookie"] and "HttpOnly" in ok.headers["set-cookie"]
    again = client.post("/api/v1/identity/token", json={"app": "collector", "code": code, "code_verifier": verifier, "redirect_uri": COL_CB})
    assert again.status_code == 400                                               # single use
    with client.app.state.SessionLocal() as db:
        acts = [a.action for a in db.scalars(select(AuditLog)).all()]
    assert {"handoff_code_issued", "handoff_completed", "handoff_code_reuse"} <= set(acts)
    # the collector session is limited to collector management
    ch = {"Authorization": f"Bearer {ok.json()['token']}"}
    assert client.get("/api/v1/admin/enrollment-tokens", headers=ch).status_code == 200
    assert client.get("/api/v1/admin/collectors", headers=ch).status_code == 200
    for path in ("/api/v1/overview", "/api/v1/aiops/incidents", "/api/v1/admin/users", "/api/v1/alerts", "/api/v1/audit"):
        assert client.get(path, headers=ch).status_code == 403, path


def test_handoff_refusals(client):
    h = _onboard_login(client, "alpha.responder")
    r, _ = _handoff(client, h, "collector", COL_CB)
    assert r.status_code == 403                                                   # responder: no collector app
    h = _onboard_login(client, "alpha.admin")
    r, _ = _handoff(client, h, "app", "https://evil.example/auth/callback")
    assert r.status_code == 400                                                   # redirect not allow-listed
    r, _ = _handoff(client, h, "app", APP_CB.replace("callback", "callback/../x"))
    assert r.status_code == 400
    assert client.post("/api/v1/identity/authorize", headers=h, json={"app": "app", "redirect_uri": APP_CB,
                                                                      "code_challenge": "short"}).status_code == 422
    # expired code
    r, verifier = _handoff(client, h, "app", APP_CB)
    with client.app.state.SessionLocal() as db:
        for ac in db.scalars(select(AuthCode)).all():
            ac.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert client.post("/api/v1/identity/token", json={"app": "app", "code": _code(r), "code_verifier": verifier,
                                                       "redirect_uri": APP_CB}).status_code == 400
    # a code for one app cannot be redeemed by another
    r, verifier = _handoff(client, h, "app", APP_CB)
    assert client.post("/api/v1/identity/token", json={"app": "collector", "code": _code(r), "code_verifier": verifier,
                                                       "redirect_uri": COL_CB}).status_code == 400
    assert client.post("/api/v1/identity/authorize", json={"app": "app", "redirect_uri": APP_CB}).status_code in (401, 422)


def test_sessions_are_independent_per_application(client):
    h = _onboard_login(client, "alpha.admin")
    r, verifier = _handoff(client, h, "app", APP_CB)
    app_session = client.post("/api/v1/identity/token", json={"app": "app", "code": _code(r), "code_verifier": verifier,
                                                              "redirect_uri": APP_CB})
    assert app_session.status_code == 200 and app_session.json()["app"] == "app"
    ah = {"Authorization": f"Bearer {app_session.json()['token']}"}
    assert client.get("/api/v1/overview", headers=ah).status_code == 200
    r, verifier = _handoff(client, h, "collector", COL_CB)
    col_session = client.post("/api/v1/identity/token", json={"app": "collector", "code": _code(r), "code_verifier": verifier,
                                                              "redirect_uri": COL_CB})
    col_cookie = col_session.cookies.get("nexora_refresh_collector")
    # the collector refresh cookie cannot mint a SaaS Orchestrator session
    client.cookies.clear()
    hdr = {"X-Requested-With": "nexora", "Cookie": f"nexora_refresh={col_cookie}"}
    assert client.post("/api/v1/auth/refresh", headers=hdr).status_code == 401
    client.cookies.clear()
    hdr = {"X-Requested-With": "nexora", "X-Nexora-App": "collector", "Cookie": f"nexora_refresh_collector={col_cookie}"}
    rr = client.post("/api/v1/auth/refresh", headers=hdr)
    assert rr.status_code == 200 and rr.json()["app"] == "collector"
    # logging out of one application leaves the other signed in
    client.cookies.clear()
    assert client.post("/api/v1/auth/logout", headers={**ah, "X-Requested-With": "nexora"}).status_code == 200
    assert client.get("/api/v1/admin/enrollment-tokens", headers={"Authorization": f"Bearer {rr.json()['token']}"}).status_code == 200
    # tokens issued before this change (no app claim) still behave as SaaS Orchestrator tokens
    legacy = client.post("/api/v1/auth/login", json={"username": "alpha.viewer", "password": PASSWORD})
    assert legacy.json()["app"] == "app"
    assert client.get("/api/v1/overview", headers={"Authorization": f"Bearer {legacy.json()['token']}"}).status_code == 200


def test_collector_app_organizations_are_scoped(client):
    for user, expected in (("platform.operator", {"tenant-alpha", "tenant-beta"}), ("alpha.admin", {"tenant-alpha"})):
        h = _onboard_login(client, user)
        r, verifier = _handoff(client, h, "collector", COL_CB)
        tok = client.post("/api/v1/identity/token", json={"app": "collector", "code": _code(r), "code_verifier": verifier,
                                                          "redirect_uri": COL_CB}).json()["token"]
        orgs = client.get("/api/v1/collector-app/organizations", headers={"Authorization": f"Bearer {tok}"}).json()
        assert {o["id"] for o in orgs} == expected, user
