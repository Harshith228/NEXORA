"""Access matrix: collector management, raw telemetry and egress evidence are denied to unauthorized users and
across tenants; human and machine credentials are not interchangeable; registration / ingest are rate limited.
Synthetic data only."""
from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from conftest import ENROLL, login, payload, register, send
from saas_backend.main import create_app


def _alpha_with_data(client):
    tok = register(client)
    t0 = datetime.now(timezone.utc) - timedelta(minutes=3)
    import random
    rnd = random.Random(1)
    evs = [payload(t=t0 + timedelta(seconds=3 * i), cpu_pct=45 + rnd.uniform(-3, 3)) for i in range(30)]
    evs.append(payload(t=t0 + timedelta(seconds=93), cpu_pct=97.0, mem_pct=93.0, app_response_ms=4000.0))
    assert send(client, tok, evs).json()["accepted"] == 31
    return tok, evs


COLLECTOR_MGMT = [("get", "/api/v1/admin/collectors"), ("get", "/api/v1/admin/enrollment-tokens"),
                  ("post", "/api/v1/admin/enrollment-tokens"), ("post", "/api/v1/admin/collectors/col-alpha-01/revoke"),
                  ("get", "/api/v1/admin/collectors/col-alpha-01/registrations"),
                  ("get", "/api/v1/collector-app/organizations")]


def _call(client, method, path, headers=None, json=None):
    return getattr(client, method)(path, headers=headers or {}, **({"json": json} if method == "post" else {}))


def test_viewer_and_responder_cannot_manage_collectors(client):
    _alpha_with_data(client)
    for user in ("alpha.viewer", "alpha.responder"):
        h = login(client, user)
        for method, path in COLLECTOR_MGMT:
            r = _call(client, method, path, h, {"environment": "production", "ttl_hours": 1, "reason": "x"})
            assert r.status_code == 403, (user, path, r.status_code)
    # the collector is untouched and the admin still manages it
    adm = login(client, "alpha.admin")
    assert [c["id"] for c in client.get("/api/v1/admin/collectors", headers=adm).json()] == ["col-alpha-01"]


def test_unauthenticated_requests_are_401(client):
    for method, path in COLLECTOR_MGMT + [("get", "/api/v1/privacy/received"), ("get", "/api/v1/sources"),
                                          ("get", "/api/v1/aiops/incidents")]:
        assert _call(client, method, path).status_code == 401, path


def test_other_tenant_cannot_reach_egress_evidence_sources_collectors_or_incidents(client):
    _, evs = _alpha_with_data(client)
    alpha = login(client, "alpha.admin")
    inc = client.get("/api/v1/aiops/incidents", headers=alpha).json()[0]["id"]
    eid, src = evs[0]["event_id"], evs[0]["source_id"]
    assert client.get(f"/api/v1/privacy/received/{eid}", headers=alpha).status_code == 200   # owner sees it
    beta = login(client, "beta.admin")
    for path in (f"/api/v1/privacy/received/{eid}", f"/api/v1/sources/{src}", "/api/v1/collectors/col-alpha-01",
                 f"/api/v1/aiops/incidents/{inc}", "/api/v1/collectors/col-alpha-01/heartbeats",
                 "/api/v1/collectors/col-alpha-01/events"):
        r = client.get(path, headers=beta)
        assert r.status_code in (403, 404), (path, r.status_code)
        assert eid not in r.text and "tenant-alpha" not in r.text, path            # nothing leaks in the denial
    lst = client.get("/api/v1/privacy/received?collector_id=col-alpha-01", headers=beta).json()
    assert all(e.get("tenant_id") != "tenant-alpha" for e in (lst if isinstance(lst, list) else lst.get("events", [])))
    # changing the tenant in a header, query or body never widens scope
    assert client.get("/api/v1/privacy/received", headers={**beta, "X-Tenant-Id": "tenant-alpha"}).status_code == 403
    assert client.get("/api/v1/sources?tenant_id=tenant-alpha", headers=beta).json() == []
    r = client.post("/api/v1/admin/enrollment-tokens", headers=beta,
                    json={"environment": "production", "ttl_hours": 1, "tenant_id": "tenant-alpha"})
    assert r.status_code in (201, 422)
    if r.status_code == 201:                                                   # extra field ignored: token is BETA's
        toks = client.get("/api/v1/admin/enrollment-tokens", headers=login(client, "alpha.admin")).json()
        assert r.json().get("id") not in {t.get("id") for t in toks}


def test_no_api_route_exposes_raw_telemetry(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert not [p for p in paths if any(w in p.lower() for w in ("raw", "stream", "log_line", "redaction-audit", "outbox"))]
    _, evs = _alpha_with_data(client)
    got = client.get(f"/api/v1/privacy/received/{evs[0]['event_id']}", headers=login(client, "alpha.admin")).json()
    blob = str(got)
    for leak in ("hostname", "raw_log", "log_line", "password", ".internal"):
        assert leak not in blob


def test_human_and_machine_credentials_are_not_interchangeable(client):
    tok = register(client)
    human = login(client, "alpha.admin")
    assert client.post("/api/v1/ingest", content='{"events":[]}', headers=human).status_code == 401
    assert client.post("/api/v1/collectors/heartbeat", content="{}", headers=human).status_code == 401
    machine = {"Authorization": f"Bearer {tok}"}
    for path in ("/api/v1/overview", "/api/v1/privacy/received", "/api/v1/admin/collectors", "/api/v1/auth/me"):
        assert client.get(path, headers=machine).status_code == 401, path
    assert client.post("/api/v1/auth/login", json={"username": "col-alpha-01", "password": tok}).status_code in (401, 403)


def test_collector_registration_is_rate_limited_per_address(settings):
    app = create_app(dataclasses.replace(settings, register_ip_max=3, register_ip_window_s=600))
    with TestClient(app, base_url="https://testserver") as c:
        codes = [c.post("/api/v1/collectors/register", json={"tenant_id": "tenant-alpha", "collector_id": f"col-x-{i}",
                                                             "enrollment_token": "enr_wrong_SYNTHETIC", "version": "1.0.0"}
                        ).status_code for i in range(5)]
        assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]
        r = c.post("/api/v1/collectors/register", json={"tenant_id": "tenant-alpha", "collector_id": "col-alpha-01",
                                                        "enrollment_token": ENROLL["tenant-alpha"], "version": "1.0.0"})
        assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1   # even a valid token waits


def test_ingest_is_rate_limited_per_collector(settings):
    app = create_app(dataclasses.replace(settings, ingest_max_per_window=3, ingest_window_s=60))
    with TestClient(app, base_url="https://testserver") as c:
        a = register(c)
        b = register(c, tenant="tenant-beta", collector="col-beta-01")
        codes = [send(c, a, [payload()]).status_code for _ in range(5)]
        assert codes == [200, 200, 200, 429, 429]
        assert send(c, b, [payload(tenant="tenant-beta", collector="col-beta-01")]).status_code == 200  # per collector
        audit = c.get("/api/v1/privacy/ingest-audit", headers=login(c, "alpha.admin")).json()
        rows = audit if isinstance(audit, list) else audit.get("rows", audit.get("items", []))
        assert any("rate limited" in str(x) for x in rows)
