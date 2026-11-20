# NEXORA — Secure AIOps Observability (CICADA 2026 MVD)

A privacy-first, two-tier observability platform. A **Local Collector** runs inside the customer environment, collects
raw telemetry, filters/redacts/aggregates/analyses it locally and sends **only allow-listed metadata** over
**authenticated TLS** to a **Central SaaS**, which provides tenant-isolated fleet analytics, health classification,
explainable anomaly detection, incident correlation and recommendations.

```
RAW TELEMETRY → FILTER → REDACT → AGGREGATE → LOCAL ANALYSIS → POLICY VALIDATION → EGRESS AUDIT (exact bytes + SHA-256)
   → SQLite OUTBOX → HTTPS (TLS, CA-verified) + collector token → SaaS INGEST (re-validate, tenant-bind, idempotent)
   → HEALTH (stale-aware) → ANOMALY DETECTION → CORRELATION → PROBABLE CAUSE (hypothesis) → RECOMMENDATIONS → DASHBOARD
```

## Quick start (Windows, PowerShell)

Prerequisites: Python 3.11+ (tested 3.13), Node 20+ (tested 24). Frontend: React 18, Vite 6, Tailwind 4, Recharts, Lucide, Framer Motion.

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python scripts\setup_dev.py          # local CA + TLS cert + synthetic secrets in config\*.env
cd frontend; npm install; cd ..
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1     # starts all 4 processes + opens the browser
```

Or start the five **separate processes** manually (each in its own terminal, from the repo root):

| Process | Command | Address |
|---|---|---|
| SaaS backend (TLS only) | `.venv\Scripts\python -m saas_backend.main --env config/saas.env` | https://localhost:8443 |
| Collector — Customer Alpha | `.venv\Scripts\python -m local_collector.collector --env config/col-alpha-01.env` | console API http://127.0.0.1:9101 |
| Collector — Customer Beta | `.venv\Scripts\python -m local_collector.collector --env config/col-beta-01.env` | console API http://127.0.0.1:9102 |
| SaaS dashboard (Tier 2 UI) | `cd frontend; npm run dev` | http://localhost:5173 |
| Local Collector Console (Tier 1 UI, separate app) | `cd frontend; npm run dev:local` | http://localhost:5174 |

The two UIs are separate apps with separate dev proxies: **5173 can only reach the SaaS API** (`/api`, TLS verified
against the dev CA); **5174 can only reach the collectors' loopback consoles**. The SaaS UI therefore cannot fetch raw
telemetry even by accident. Frontend settings: `frontend/.env.example` (`VITE_API_BASE`, `VITE_LOCAL_CONSOLE_URL`,
`NEXORA_SAAS_URL`, `NEXORA_CA_CERT`).

Log in at http://localhost:5173 with a synthetic user — `alpha.admin`, `beta.admin` or `platform.operator` —
password = `SAAS_DEMO_PASSWORD` in `config/saas.env` (default `Demo#2026`). Wait ~60 s after start before triggering
anomaly scenarios: the baselines need 20 points (3 s windows) to warm up.

## TLS (local development)

* `scripts/setup_dev.py` (→ `scripts/gen_certs.py`) creates `certificates/ca.pem` (local dev root CA) and
  `certificates/server.pem` (SAN `localhost`, `127.0.0.1`) signed by it (ECDSA P-256).
* The SaaS backend **refuses to start without a certificate**; collectors **refuse any `http://` SaaS URL** and verify
  the server certificate against `ca.pem` (TLS ≥ 1.2). There is no `verify=False` anywhere.
* The Vite dev proxy also verifies the SaaS certificate against `ca.pem`, so the browser talks to Vite on
  `localhost:5173` and never needs to trust the dev CA. To call the API directly from a browser or other tools,
  trust the CA (current user only): `certutil -user -addstore Root certificates\ca.pem` (remove it later with
  `certutil -user -delstore Root "NEXORA Dev Local CA"`).
* Regenerate everything: `python scripts/setup_dev.py --force` (then delete `data/` so collectors re-enroll).

## SaaS UI modules (http://localhost:5173)

| Module | Route | Highlights (all backed by real API data) |
|---|---|---|
| Command Center | `/` | KPI cards (animated, clickable), health distribution filter, source inventory, 6 live charts with threshold lines + anomaly markers, global time range, incidents, recommendations, recent events |
| Infrastructure | `/infrastructure`, `/infrastructure/:id` | inventory with filters, metric comparison chart, per-source detail: charts, anomalies, incidents, health history |
| Network | `/network` | latency / loss / bandwidth stats (avg, p95, max), degradation reasons, network anomalies & incidents |
| Security Centre | `/security` | failed-login trends & per-source counts, locally summarised bursts, security anomalies/incidents — no raw auth data |
| AIOps Intelligence | `/aiops` | anomaly detection by category, event correlation, root-cause assistance (hypotheses), recommendations, baselines, method |
| Incidents | `/incidents` | stats + MTTR, filters/search, detail drawer (signals, metrics at detection, timeline), acknowledge / resolve / reopen, simulated remediation |
| Collector Fleet | `/collectors` | online/degraded/offline, search/filters, drawer: identity, connection, buffer (as reported), processing counters, heartbeat timeline, history |
| Privacy & Egress | `/privacy` | processed/approved/blocked/redacted counts, local-vs-approved explainer, redaction activity by rule, egress record drawer (9-step audit), violations, transfer audit, allow-list |
| Tenants & Isolation | `/tenants` | tenant overview, live cross-tenant probe (all denied), audited denials |
| Performance | `/performance` | **NEXORA platform** (API latency/errors, ingestion volume, DB health) vs **customer telemetry SLOs** |
| Settings & Audit | `/settings` | per-tenant thresholds with 4-band preview, health transitions, audit log |

Global shell: collapsible grouped sidebar (tooltips when collapsed), mobile drawer, breadcrumbs, tenant selector
(platform operator), region, global health, telemetry age, collector connectivity, notifications, Ctrl/⌘+K search,
user menu with theme toggle (dark default, light available), toasts on new incidents. Framer Motion animations respect
`prefers-reduced-motion`.

## What to demo

The **Local Collector Console** (http://localhost:5174, linked from the SaaS sidebar) is the separate **Tier-1 app**:
process/connectivity status, raw logs with synthetic secrets highlighted next to their redacted form, allow-list
validation, approved payloads + SHA-256, blocked payloads, local buffer, the egress proof (raw → redacted → payload →
SaaS hash verification) and the scenario controls. Its scenario buttons change what the generator/collector pipeline
really does:

| Scenario | What happens (real pipeline) | Where to look |
|---|---|---|
| Normal operation | clears all scenarios | Command Center: all Excellent |
| CPU spike / Memory spike | metric driven to ~95 % / ~92 % on one host | AIOps: anomaly vs baseline (expected range, z, reason) |
| Multiple related events | CPU + memory + app response degrade together | AIOps: **one** incident, rule R-RES-01, hypothesis + recommendations |
| Network latency / Packet loss | latency ~300 ms / loss ~6 % on all hosts | network-wide incident R-NET-01/02 |
| Repeated failed logins | synthetic SSH failures in raw auth log | locally summarised counts only; R-SEC-01 incident; raw records stay local |
| Sensitive log injection | synthetic passwords/API keys/JWT/AWS keys in raw logs + a simulated misconfigured plugin trying to attach a raw log line | Local Console → Egress proof: raw (secret highlighted) → redacted → exact payload → SaaS hash match, 0 secrets in SaaS copy, blocked payload with reasons. SaaS Privacy page: redaction counts/rule ids only |
| Collector offline | **simulated** process hang: no sampling, sending or heartbeats | Collector Fleet: offline in ≤ ~35 s; sources Poor/stale; R-COL-01 incident; auto-recovers |
| SaaS connectivity failure | **simulated** network partition at the collector egress | Local Console queue “retrying”; after recovery: delivered, “Reconcile delivery” → missing 0 |
| Duplicate replay | re-sends 20 delivered payloads byte-for-byte | all reported as duplicates; Privacy → ingest audit |

Also: **Tenants & Isolation → “Attempt cross-tenant access”** fires real cross-tenant requests (all denied + audited);
**AIOps → Approve & run (simulated)** demonstrates safe, approval-gated, audited, reversible remediation;
**Settings** edits per-tenant health thresholds; **Performance** shows measured latencies.

`python scripts/demo_check.py` runs the outage / offline / duplicate scenarios against the running stack and prints
PASS/FAIL. `python scripts/api_check.py alpha.admin` prints a CLI summary.

## Architecture

```
local_collector/            Tier 1 — independent process (one per customer environment)
  telemetry_generator.py    synthetic hosts (AR noise + daily-ish cycles) + raw logs; optional real host via psutil
  scenarios.py              live demo scenarios (ramped, time-boxed)
  redaction.py              secret rules (remove) + identifier rules (HMAC pseudonymise)
  processor.py              filter → aggregate (3 s windows) → local EWMA analysis → candidate payloads
  policy_engine.py          strict schema + identity + secret scan + canary check → allow / block (+ reasons)
  egress_audit.py           append-only record of the exact bytes, SHA-256, decision, transmission status
  local_queue.py            SQLite outbox (approved metadata only), exponential backoff
  sender.py                 TLS transport, enrollment → per-collector token, no plaintext
  console_api.py            Tier-1 console API (127.0.0.1 only)
saas_backend/               Tier 2 — FastAPI over HTTPS
  api/                      collector, dashboard, aiops, privacy routes
  security/auth.py          collector tokens (SHA-256 stored), JWT users, server-side TenantContext
  services/                 ingest, health (stale-aware), maintenance (watchdog), performance, seed
  ai_engine/detector.py     rolling robust z-score anomaly detection
  correlation/engine.py     incident grouping, rule signatures, hypotheses, explainable recommendations
shared/contract.py          THE egress contract (allow-list) used by both tiers
frontend/                   React + Vite + Tailwind + Recharts + Lucide
tests/                      pytest (unit, API, real-TLS end-to-end)
```

### Egress contract (allow-list)
`schema_version, event_id, tenant_id, collector_id, source_id (HMAC pseudonym), source_role, category, window_start,
event_time, metrics{cpu_pct, mem_pct, disk_pct, net_mbps, latency_ms, packet_loss_pct, app_response_ms, app_up,
auth_failures, auth_distinct_accounts, auth_distinct_sources}, health_state, severity, context_code (enum),
context_params (numbers only)`. Pydantic `extra="forbid"`, strict types and bounds. No free text can leave.

### Egress proof
The collector serialises each payload once as canonical JSON, records those exact bytes + SHA-256, and sends the same
bytes. The SaaS hashes the canonical form of what it received and stores it. Equal hashes ⇒ the egress proof equals what
SaaS received. Verifiable in the UI (Privacy page), from the collector (`POST /local/verify/{event_id}`) and in tests.

### Tenant isolation
Tenant comes from the signed JWT (or, for collectors, from the token→collector→tenant binding) — never from the
client. Every query filters on it; cross-tenant ids return 404, spoofed `X-Tenant-Id` returns 403, both are audited.
A collector can only submit and read back events for its own tenant/collector id.

### AIOps (honest description)
* **Detection:** per (tenant, source, metric) rolling median/MAD over the last 60 non-anomalous points; robust
  z = (x − median)/max(1.4826·MAD, floor). Anomaly if z ≥ 4, or z ≥ 3 twice in a row, **and** deviation ≥ a per-metric
  minimum. Anomalous points are excluded from future baselines.
* **Correlation:** anomalies on the same source (or network signals on the same collector) within 120 s join one
  incident; ordered rule signatures (R-RES-01 CPU+memory+app response, R-NET-01 latency+loss, R-SEC-01 auth failures …)
  select the title, the **probable cause — always labelled a hypothesis** — and recommendations, each quoting its
  evidence. No ML model and no confidence score are used or claimed.
* Incidents auto-resolve after 90 s without anomalous signals; remediation actions are **simulated**.

### Health
Four states (Excellent/Good/Fair/Poor), worst metric wins, per-tenant configurable thresholds. Every transition stores
previous/new state, triggering metric, reason and UTC time. Data older than 15 s ⇒ marked stale and downgraded
(at least Fair); > 60 s or collector offline ⇒ Poor. A stale value is never shown as current.

### Reliability
Outbox statuses pending → delivered | retrying → delivered | failed. Global + per-item exponential backoff (1→16 s).
Idempotent ingestion on `(tenant_id, event_id)`; event time preserved; out-of-order events never overwrite newer
state. `POST /local/reconcile` compares the collector's delivered ids with the SaaS store (0 lost / 0 duplicates).

## Database lifecycle (migrations, retention, rollups)

**Migrations (Alembic).** The SaaS runs `saas_backend.database.migrate.run_migrations()` at start-up instead of
`create_all()`. Revisions live in `saas_backend/migrations/versions/`:
`0001_baseline` (the original 17 tables) and `0002_lifecycle` (rollups, retention audit, two-phase ingestion columns).
Databases created before migrations existed are **adopted**: every baseline table/column is verified, baseline
tables that older releases lacked are created, the DB is stamped `0001_baseline` and upgraded — existing rows are
untouched. An unexpected schema is refused (`SchemaMismatch`) rather than guessed. Manual use:

```powershell
.venv\Scripts\alembic -c saas_backend/alembic.ini current      # uses SAAS_DB_PATH from config/saas.env
.venv\Scripts\alembic -c saas_backend/alembic.ini upgrade head
```
Back up `data/saas/saas.db` before upgrading a production database (SQLite batch migrations rebuild tables).

**Retention** (`saas_backend/services/lifecycle.py`, every `SAAS_LIFECYCLE_INTERVAL_S`=60 s, ≤ `SAAS_RETENTION_BATCH_SIZE`
rows per table per pass, every deletion recorded in `retention_runs`):

| Data | Default | Env | Always protected |
|---|---|---|---|
| raw `metric_points` | 48 h | `SAAS_RETENTION_METRIC_POINTS_HOURS` | not yet rolled up; sources of open/acknowledged incidents (from `SAAS_RETENTION_INCIDENT_PROTECTION_HOURS` before opening) |
| `anomalies` | 30 d | `SAAS_RETENTION_ANOMALIES_DAYS` | active anomalies; anomalies of open incidents |
| `perf_samples` | 7 d | `SAAS_RETENTION_PERF_SAMPLES_DAYS` | — |
| `received_events` (payload + SHA-256 evidence) | **disabled** | `SAAS_RETENTION_RECEIVED_EVENTS_DAYS` | analytics pending; sources of open incidents |
| `audit_log` | **disabled** | `SAAS_RETENTION_AUDIT_LOG_DAYS` | — |
| `ingest_audit` (data-transfer audit) | **disabled** | `SAAS_RETENTION_INGEST_AUDIT_DAYS` | — |
| collector `outbox` | 24 h after delivery | `COLLECTOR_RETENTION_OUTBOX_DELIVERED_HOURS` | pending / retrying / failed rows |
| collector `egress_audit` | **disabled** | `COLLECTOR_RETENTION_EGRESS_AUDIT_DAYS` | records whose event is still queued/retrying |

Compliance evidence is never deleted without an explicit non-zero policy.

**Rollups** (`saas_backend/services/rollups.py`): hourly + daily `metric_rollups` (count, sum, min, max, anomalous
points) per tenant/source/metric, built from a point-id watermark so every raw point is merged exactly once — re-runs
never double count, late/out-of-order points land in the right historical bucket, and rollups survive raw retention.
Query: `GET /api/v1/metrics/rollups?metric=cpu_pct&granularity=hour|day&periods=48[&source_id=]` (tenant-scoped).
Status: `GET /api/v1/platform/data-lifecycle`.

**Ingestion reliability.** Limits: request body `SAAS_MAX_INGEST_BYTES` (1 MiB, enforced via Content-Length *and*
while streaming), event `SAAS_MAX_EVENT_BYTES` (8 KiB), heartbeat `SAAS_MAX_HEARTBEAT_BYTES` (16 KiB) → 413 + audit.
Two-phase: events are validated, de-duplicated and committed with their SHA-256 evidence **before** the response is
sent; analytics run after the commit. Analytics failures leave `processed_at` NULL and the recovery job retries them
(`SAAS_PROCESSING_MAX_ATTEMPTS`=5, then dead-lettered — kept and reported, never deleted). SQLite transactions use
`BEGIN IMMEDIATE` so concurrent writers queue instead of failing.

## Identity, tenancy & sessions

* **Tenants are dynamic** (`/api/v1/admin/tenants`, platform operator): create (seeds thresholds, optional first admin
  with a one-time setup token), update, activate / deactivate. A suspended tenant's users, collectors and enrollments
  are refused (collectors keep buffering locally).
* **Roles:** `platform_operator`, `tenant_admin`, `incident_responder`, `tenant_viewer` (`saas_backend/security/rbac.py`).
  Role, tenant and active state are loaded from the database on every request — never from token claims or client
  input. Tenant-bound users cannot address another tenant (403/404, audited).
* **Enrollment tokens** (`/api/v1/admin/enrollment-tokens`): single-use and 24 h by default, explicit usage limits,
  revocation, secret shown once. Env bootstrap tokens get an explicit policy (`SAAS_BOOTSTRAP_TOKEN_*`).
* **Collectors** (`/api/v1/admin/collectors`): revoke credentials; a revoked collector re-enrolls only with a token
  issued after the revocation; full registration history.
* **Users** (`/api/v1/admin/users`): create (one-time setup token), update, change role, (de)activate, admin-issued
  password reset; role change / deactivation / reset revoke all sessions; the last tenant admin is protected.
* **Sessions:** 15-min access JWT kept in browser memory; rotating refresh token in an HttpOnly, Secure,
  SameSite=Strict cookie scoped to `/api/v1/auth` (+ `X-Requested-With` CSRF header); refresh-token reuse revokes the
  family; logout / logout-all revoke immediately. Login: per-account lockout + per-client throttling (429).
* **Demo mode** (`SAAS_DEMO_MODE=true`, local dev only) seeds the synthetic tenants/users and exposes
  `/auth/demo-users`. Production bootstrap: `python scripts/create_operator.py <username>`.

### Customer onboarding (humans vs devices)

1. The platform operator (bootstrapped once — never duplicated) creates the organisation
   (**Administration → Organizations → Onboard organization**).
2. It issues an **expiring, single-use enrollment token** (optionally labelled with an environment).
3. The customer's collector presents it over HTTPS (`POST /collectors/register`) and receives its **own device
   credential**; it is registered under that tenant only. **No user account is created for a device.**
4. The collector appears in the operator's Organizations / Fleet Analytics views and in the tenant's
   **Devices & Enrollment** page (ID, status, health, environment, last heartbeat, registration date, revoke).
5. The operator **invites the tenant administrator** (`POST /admin/invitations`): single-use, expiring (72 h default),
   revocable, resendable (a resend invalidates the previous link). Only the token's SHA-256 is stored. The link is
   emailed when SMTP is configured, otherwise shown once to the inviter; the token is in the URL `#fragment`.
6. The invitee opens `/accept-invite`, sees the organisation and role, and chooses a username and password
   (`POST /auth/invitations/inspect|accept`). Tenant, role and email come from the invitation row — the request
   cannot choose them (extra fields are rejected). Accepting is atomic, so a link works exactly once.
7. The customer signs in with **email or username** and lands on a role-based home page (operator → Organizations,
   responder → Incidents, others → Command Center); every request remains tenant-scoped on the server.

### Self-registration with administrator approval

A person can **create an account and request access**, either separately or in one step:

* **Account first:** `/register` (name, work e-mail, password) → verify e-mail → sign in → `/request-access`: pick an
  organisation that opted in ("List this organisation for access requests" on the Access Requests page — shown only
  to signed-in, verified applicants, never to anonymous visitors) or paste an access link, choose a role, follow the
  status (pending / more information needed / approved / rejected), withdraw. The account has role `applicant`: no
  tenant, no permissions, every data API refuses it. Approval turns the same account into a member with the approved
  role; its other open requests are withdrawn automatically.
* **One step:** with an organisation access link, the sign-up form also files the request (organisation + role).
* Signing in before verifying the e-mail is refused (with a "send a new link" option); verification tokens cannot be
  used to reset passwords.

Details:

Organisations are never listed publicly. A tenant admin (or the operator) creates an **organisation access link**
(**Administration → Access Requests → Access links**: hashed, expiring, usage-limited, revocable, optionally limited to
e-mail domains; refused while the organisation has no active admin). The applicant opens `/register#org=…`, enters
name, work e-mail, password and the role they *request* (Tenant Admin / Incident Responder / Tenant Viewer — never
Platform Operator), then verifies the address with a single-use, expiring link. The request becomes **pending
approval** and the organisation's admins are e-mailed. The applicant account has **no tenant and no permissions**
until an administrator approves, so nothing grants access while pending. Admins approve (optionally with a different role — `requested_role` and `approved_role` are
stored separately), reject (with an optional reason) or request more information; reviewers cannot decide their own
request, tenant admins only see their own organisation, operators can review every organisation (`scope=all`).
Duplicate e-mails and duplicate open requests receive the identical public answer and create nothing. Registration
and verification are rate-limited; every decision is audited. Account e-mails go through `services/mailer.py`
(pluggable transports, delivery log in `email_notifications`: `sent` / `pending` when no provider is configured /
`failed`); in demo mode without SMTP the verification link is shown on screen.

### Sign-in, operator bootstrap and sessions

* Sign in with **e-mail** (normalised) and password; errors never reveal whether an account exists.
* First platform operator: `PLATFORM_OPERATOR_EMAIL` / `PLATFORM_OPERATOR_PASSWORD` — created only if no operator
  exists, never overwritten, the shared demo password is refused; rotate in **Account & security** or with
  `scripts/create_operator.py --email …` (which refuses to create a second operator).
* Passwords: PBKDF2-HMAC-SHA256, 600 000 iterations (older hashes upgraded at next sign-in).
* **Keep me signed in**: without it the refresh cookie is a browser-session cookie capped at 24 h; with it a persistent
  cookie capped at 14 days. Both rotate on use with reuse detection; the caps are absolute.
* **Account & security** page: change password (signs out everywhere), active sessions with revoke, sign out
  everywhere, recent sign-in activity (`/auth/sessions`, `/auth/sessions/{id}/revoke`, `/auth/activity`).
* Role-based landing: operator → Fleet Analytics, responder → Incidents, admin/viewer → Command Center.

Tenant admins invite and manage their own team in **Administration → Users & Access** (roles, deactivate, reset
links). Sign-in also offers show/hide password and **Forgot password** (always `202`, no account enumeration,
rate-limited; emails a single-use link when SMTP is configured, otherwise the request is audited for an admin).
Invitation inspection/acceptance failures are rate-limited per client. All of these actions are audited.

## Fleet analytics (platform operators)

`/api/v1/analytics/fleet/{summary,tenants,infrastructure,trends}` aggregate **across tenants** and are restricted to
`platform_operator` (permission `fleet:analytics`; tenant roles get 403, audited). They complement the tenant-scoped
`/fleet` and `/overview`. Filters on every endpoint: `tenant_id` (repeatable), `region`, `environment` (tenant setting
`environment`, default `production`), `minutes` (5 min – 90 days), `include_suspended`. All aggregation is SQL
(`AVG/MAX/COUNT … GROUP BY`): windows ≤ 2 h read raw points via `ix_mp_tenant_metric_time`, ≤ 14 days hourly
rollups, longer daily rollups — averages are weighted (`SUM(sum)/SUM(count)`). UI: **Platform → Fleet Analytics**
(operator-only navigation item).

## Alerting & notifications

* **Alerts ≠ incidents.** Incidents (correlation engine) are operational problems; alerts are notifications produced by
  **alert rules** (`/api/v1/alerts/rules`). The alert engine only reads incidents/collectors/metrics — it never creates
  or changes incidents. Rule types: metric thresholds (CPU, memory, disk, packet loss, latency, app response — SQL
  average over an evaluation window) and events (`collector_offline`, `critical_incident`, `security_incident`).
  Tenant rules or platform-wide rules (operator only). Eight platform defaults are seeded once.
* **Lifecycle:** one unresolved alert per rule+subject (database-enforced dedup), auto-resolve when the condition
  clears, cooldown (flapping re-opens the same alert silently; a manually resolved alert is held until the cooldown
  ends), maintenance-window suppression, acknowledge / resolve / reopen, escalation of unacknowledged alerts, full
  history in the audit log.
* **Delivery:** in-app (bell + `/notifications`), email (SMTP, optional: `SAAS_SMTP_*`) and HTTPS webhooks
  (HMAC-SHA256 signature `X-Nexora-Signature`, stable `X-Nexora-Delivery` id). Delivery rows are committed with the
  alert before any send; a background dispatcher claims each row atomically, retries with backoff and marks it
  `delivered` only on provider confirmation (2xx / SMTP accepted). Webhook secrets are Fernet-encrypted
  (`SAAS_SECRETS_KEY`), never returned or logged; webhook targets must be HTTPS and public unless
  `SAAS_WEBHOOK_ALLOW_PRIVATE=true`. Payloads are metadata-only.
* **Preferences** (`/api/v1/notifications/preferences`, tenant admins for their tenant; operators `scope=platform`):
  channels, minimum severity, categories, quiet hours (non-critical email/webhooks skipped), maintenance windows,
  escalation, notify-on-resolve. UI: **Alerting → Alerts / Alert Rules / Notifications / Delivery History**.

## API overview (all under `/api/v1`)

* **Collector (TLS + collector token):** `POST /collectors/register`, `POST /collectors/auth`, `POST /ingest`,
  `POST /collectors/heartbeat`, `GET /collectors/me/status`, `GET /collectors/me/received/{event_id}`,
  `POST /collectors/me/reconcile`
* **Auth (public):** `/auth/login` (e-mail; legacy username), `/auth/config`, `/auth/refresh`, `/auth/logout[-all]`,
  `/auth/password-reset/request|confirm`, `/auth/invitations/inspect|accept`,
  `/auth/registration/organization`, `/auth/registration`, `/auth/registration/verify`
* **Own account (JWT):** `/auth/me`, `/auth/password`, `/auth/sessions[/{id}/revoke]`, `/auth/activity`
* **Administration (JWT + RBAC):** `/admin/tenants[/{id}[/activate|/deactivate]]`, `/admin/enrollment-tokens[/{id}/revoke]`,
  `/admin/collectors[/{id}/revoke|/registrations]`, `/admin/users[/{id}[/activate|/deactivate|/password-reset]]`,
  `/admin/invitations[/{id}/revoke|/resend]`, `/admin/registration-links[/{id}/revoke]`,
  `/admin/access-requests[/summary|/{id}/approve|/{id}/reject|/{id}/request-info]`
* **Dashboard (JWT):** `/auth/login`, `/overview`, `/sources`, `/metrics/latest`, `/metrics/history`, `/health`,
  `/health/transitions`, `/network`, `/security/summaries`, `/collectors[/{id}]`, `/tenants[/{id}[/metrics|/incidents]]`,
  `/settings/thresholds`, `/audit`, `/performance`
* **AIOps:** `/aiops/anomalies`, `/aiops/baselines`, `/aiops/incidents[/{id}]`, `/aiops/root-causes`,
  `/aiops/recommendations`, `/aiops/method`, `POST /aiops/incidents/{id}/acknowledge|resolve`,
  `POST /aiops/recommendations/{id}/execute|revert`
* **Privacy:** `/privacy/received[/{event_id}]`, `/privacy/ingest-audit`, `/privacy/rejections`, `/privacy/policy`
* **Local console (127.0.0.1:910x):** `/local/status|raw|redactions|filter-example|aggregates|egress|proof|policy|queue|scenarios`,
  `POST /local/scenarios/{name}`, `POST /local/verify/{event_id}`, `POST /local/reconcile`

## Tests

```powershell
.venv\Scripts\python -m pytest tests -q
```
94 tests: secret redaction, pseudonymisation, filtering, strict allow-listing & schema validation, raw-data exclusion,
collector authentication, plaintext refusal, untrusted-certificate rejection, tenant isolation (header spoofing, path
ids, collector read-back), idempotency & out-of-order handling, health transitions & configurable thresholds,
stale-data & offline detection, anomaly detection, correlation + recommendations + safe remediation, buffering during
outage, retry after reconnection, zero lost / zero duplicate reconciliation, and the **end-to-end privacy test over a
real TLS socket** (synthetic passwords in raw logs → absent from the payload and from every byte of the SaaS database
→ received payload SHA-256 equals the egress audit), plus the enterprise endpoints (incident filters/reopen/metrics at
detection, source detail, fleet & heartbeat timeline, degraded state, privacy summary, platform health, security and
network overviews, search, events) each with tenant-isolation assertions, and database lifecycle tests
(migration of a populated legacy DB, model/migration sync, retention + protections, rollup accuracy/idempotence/late
data/tenant isolation, oversized payloads, duplicates, analytics-failure recovery, dead-lettering, storage failure),
and onboarding tests (production bootstrap without demo accounts and without operator duplication, the full
organisation → enrollment → collector → invitation → account → tenant-scoped sign-in flow, invitation single-use /
expiry / revocation / resend / cross-tenant and role-escalation denial, rate limiting, email/username login with
generic errors and lockout, forgot-password email flow, enrollment-token expiry, device ≠ user, credential revocation),
e-mail authentication (operator e-mail bootstrap once / never overwritten, customer logins, RBAC, cross-tenant denial,
duplicate e-mails, password reset and rotation, deactivation, session expiry / revocation / remember-me caps / reuse
detection, hash upgrade, collector credentials independent of human login) and self-registration (verification,
invalid tokens, duplicates, role selection, approval with a different role, rejection, request-info, self-approval,
cross-tenant, escalation, operator review, organisations without an admin, e-mail delivery, rate limiting).

### Frontend tests

```powershell
cd frontend
npm test                 # Vitest component/unit tests (jsdom): alert rendering, login messages, auth helpers, zoom maths
npm run test:e2e         # Playwright browser tests against the RUNNING stack (scripts/run_all.ps1), local Chrome
```
The end-to-end suite covers sign-in (no stale/empty alerts, generic errors, role landing pages, logout, expired
session, remember-me cookie), registration (create account → verify → request → approve/reject, unverified sign-in,
admin-issued password reset), access links (generate, open, attributed requests, revoke, public explainer, RBAC),
charts (real data, range presets/resolution, drag-zoom/zoom/pan/reset, server paging, tooltips, empty & error states)
and every route × role × desktop/mobile (no crashes, 5xx, empty alerts or horizontal scroll). It creates synthetic
`*@example.test` accounts in the live demo database.

## Simulated / limited (stated plainly)

* Telemetry is **synthetic** (optionally plus this machine's real CPU/mem/disk via `COLLECTOR_INCLUDE_LOCAL_HOST=true`).
  All secrets are synthetic and contain `SYNTH`.
* *Collector offline* and *SaaS connectivity failure* scenarios are **simulated inside the collector** (halt / egress
  partition). The real equivalents also work: stop the collector process, or stop the SaaS process.
* Remediation actions are **simulated** (approval + audit + revert; nothing touches infrastructure).
* Dev TLS uses a self-signed local CA; collector auth is bearer-token over TLS (mTLS would be the next step).
* SQLite for both tiers (SQLAlchemy + Alembic; PostgreSQL needs a separate plan — rollup exactly-once relies on
  SQLite's single writer). Single-region deployment;
  region is stored per tenant but no regional routing is implemented.
* Dashboard uses polling (2–10 s, paused when the tab is hidden), not WebSockets.
* Platform API metrics are measured in-process since the SaaS process started (not persisted).
* Not built: user management/RBAC administration UI, alert-preference/notification channels, billing, regional
  routing, ML models (the AIOps engine is explicitly statistical + rule-based).
