# NEXORA — architecture & integration report (Stage 1) and proposal (Stage 2)

Companion to `docs/DISCOVERY.md` (baselines, gap table, collector findings). Everything here is synthetic.

## 1. What exists today

| Component | Branch / path | State |
|---|---|---|
| **Collector A — Shreya** | `origin/main` → `collector/` | Customer-environment probes (banking-app / payment-service / Postgres, `PROBE_MODE=mock|real`), log-line redaction, deny-by-default allow-list, local detection, SQLite outbox, **hash-chained egress log**, Flask proof panel (:5000 `/`, `/api/counters|payloads|proof|chain`), `tools/dummy_ingest.py`. **Legacy wire protocol** (`X-API-Key`, own schema, `json=` re-serialisation, http default). Tests 58/1 (flaky 57/2). |
| **Collector B — simulator** | snapshot → `local_collector/` | Speaks the **real SaaS protocol** (enrollment → bearer, strict `EgressPayload`, TLS with CA pinning, heartbeat, reconcile). Synthetic `web-01 / app-01 / db-01`, scenarios (CPU, memory, disk, latency, loss, auth burst, offline, partition), local console API `/local/*`. Drives the alpha/beta demo. |
| Local Collector Console (UI) | `frontend/local.html`, `src/local/*` (:5174) | Raw vs redacted, egress proof + verify against SaaS, queue, scenarios — talks to B's `/local/*` |
| SaaS backend | snapshot → `saas_backend/` | FastAPI TLS-only; identity, tenancy, RBAC, invitations, self-registration, sessions, alerting, fleet analytics, chart history, Alembic 0001–0009 |
| SaaS UI | `frontend/` (:5173) | All SaaS pages incl. sign-in / registration (same app today) |
| Shared contract | `shared/contract.py` | Strict pydantic `EgressPayload`, `canonical_json` + SHA-256 |
| `customer-environment` branch | — | Only an early copy of collector files; **no environment code** (you provide the environment) |

Canonical choices (proposed): **one collector agent = Shreya's `collector/`** (per your earlier rule 5), upgraded to the
real protocol; `local_collector/` stays a **dev/demo fleet simulator** (not a product, not a third collector).

## 2. Target architecture

```mermaid
flowchart LR
  subgraph CUST["Customer environment (on-prem) — raw data never leaves"]
    INFRA["Infrastructure<br/>banking-app · payment-service · Postgres<br/>(or synthetic web-01/app-01/db-01)"]
    AGENT["NEXORA Collector agent (collector/)<br/>filter → redact → aggregate → local analysis<br/>→ privacy policy → egress audit (hash chain) → outbox"]
    LAPI["Agent local API 127.0.0.1<br/>raw vs redacted · egress proof · buffer · scenarios"]
    INFRA --> AGENT --> LAPI
  end
  subgraph EDGE["Three independent web apps (same backend, separate builds/origins)"]
    ONB["onboard.nexora.com<br/>sign-in · registration · invitations · reset"]
    COL["collector.nexora.com<br/>enrollment · install · registration · fleet of own collectors<br/>+ local panels (browser → agent local API)"]
    APP["app.nexora.com<br/>SaaS Orchestrator: fleet · AIOps · incidents · users · audit"]
  end
  subgraph SAAS["NEXORA SaaS backend (FastAPI, TLS) — one DB"]
    ID["/identity  authorize · token (one-time code + PKCE) · session"]
    MGMT["/admin /fleet /analytics  (aud=app)"]
    CMGMT["/collector-mgmt  enrollment tokens · registrations (aud=collector)"]
    ING["/collectors/*  register · ingest · heartbeat · reconcile (collector bearer)"]
    AI["AIOps: detector (median/MAD) → correlation → incidents → recommendations"]
    DB[("SQLite / metadata only")]
  end
  ONB -- "one-time code (60 s, single use, redirect allow-list)" --> APP
  ONB -- "one-time code" --> COL
  AGENT -- "HTTPS / TLS ≥1.2, CA-pinned, bearer<br/>approved metadata only" --> ING
  COL -. "browser on customer network only" .-> LAPI
  ID & MGMT & CMGMT & ING --> DB --> AI
```

Key design decisions:
1. **Unified entry** — new Vite app `onboard` (dev :5175). It hosts sign-in, create-account, request-access, invitation, verify, reset (the existing pages are reused by import; the SaaS app keeps its routes working and redirects `/login` → onboard).
2. **Handoff, not shared JWTs in URLs** — after sign-in the backend returns the user's **authorised destinations** (from roles, never email/domain). Choosing one calls `POST /identity/authorize {app, redirect_uri, code_challenge}` → a **60 s single-use code** bound to app + allow-listed redirect URI + PKCE. The target app exchanges it at `POST /identity/token` → its **own** refresh cookie (distinct name/path per app) and an access token with `aud` = `app` | `collector`.
3. **Independent authorisation** — routers check `aud` *and* permissions: the Orchestrator cannot call collector-management with a collector-audience token and vice versa; existing `/auth/login` tokens stay `aud=app` (backward compatible; all current tests keep passing).
4. **Collector app has two data planes** — *cloud plane* (enrollment tokens, install guidance, registrations, own collectors' status — tenant-scoped SaaS API) and *local plane* (raw vs redacted, egress proof, buffer, scenarios) served **only** by the agent's local API on `127.0.0.1` and reached directly by the admin's browser on the customer network. The SaaS never proxies or stores local-plane data.
5. **Collectors never authenticate as humans** — separate bearer credentials (already enforced and tested).

## 3. Stage plan (each stage: tests green → commit)

| Stage | Content | Main files | Migrations | Risks |
|---|---|---|---|---|
| 1 Branch assembly | `integration/demo` from snapshot, merge `origin/main` (prefer it for `collector/**`) | git only | — | merge conflicts in `collector/**` (old team copy) |
| 2 Collector fixes | two failing tests (root cause), no default secrets, 12-hex `source_id`, UUIDv4 ids, one canonical JSON | `collector/*` | — | changes Shreya's module (kept minimal, tested) |
| 3 Contract + adapter + rules | additive contract fields/codes (schema 1.0 & 1.1), `collector/contract_adapter.py`, event-driven correlation (R-DB-01/02, R-SVC-01), detector: abnormal decreases + slow drift | `shared/contract.py`, `collector/contract_adapter.py`, `saas_backend/correlation/engine.py`, `ai_engine/detector.py` | none (JSON/columns already generic) | false positives → thresholds tested |
| 4 Real protocol in the agent | enrollment, bearer, batch ingest, heartbeat, reconcile, TLS ≥1.2 pinned; agent local API (`/local/*` compatible with the console) | `collector/sender.py`, new `collector/local_api.py` | — | keep egress panel + dummy ingest working |
| 5 Identity & handoff | `/identity/*`, audience claims, per-app cookies, redirect allow-list | `saas_backend/api/identity_routes.py`, `security/sessions.py` | 0010: `auth_codes` table | session regressions → existing auth suites must stay green |
| 6 Three frontends | `onboard` (:5175), `collector` (:5174, extended from the Local Console), `app` (:5173); independent builds/configs | `frontend/onboard.html`, `src/onboard/*`, `src/local/*`, vite configs | — | shared components imported, no file moves |
| 7 Synthetic customer + AIOps proof | infra simulator feeding the **agent** (web-01/app-01/db-01, 12 scenarios incl. slow disk growth); incidents, recommendations with evidence | `collector/simulator.py` (infrastructure layer), tests | — | detector warm-up (~20 points) |
| 8 Security gaps + guards | headers, register/ingest rate limits, startup guards, credential ACLs, `api_check.py` | `saas_backend/main.py`, `collector/*`, `scripts/*` | — | demo lockouts → env-tunable |
| 9 Launch profiles, proofs, runbook | `scripts/demo.py --profile saas|onboarding|full`, `security_check.py`, `e2e_check.py`, Playwright for both apps, `docs/DEMO_RUNBOOK.md` | `scripts/*`, `frontend/e2e/*`, docs | — | runtime on Windows |
