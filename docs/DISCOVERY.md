# NEXORA — Phase 0 discovery (integration/demo)

Snapshot: branch `wip/local-snapshot` @ `d3ccbb1` (local build incl. Gamma tenant; not pushed).
Upstream collector: `origin/main` @ `8b8d764` (Shreya, stages 1–6 + throughput fix). Merge base with `harshith`: `eb88007`.
All data referenced below is synthetic.

## 1. Baselines (measured, not assumed)

| Suite | Where | Result |
|---|---|---|
| Collector (`origin/main`, `pytest tests` from `collector/`) | detached worktree | **58 pass / 1 fail** most runs; **57 / 2** in 2 of 5 full runs |
| SaaS backend (`pytest tests` from root, snapshot) | `wip/local-snapshot` | **94 pass** (was 29 on `harshith`; +65 from the local build) |
| Collector (team copy in snapshot `collector/`) | snapshot | 17 pass (older copy; replaced by `origin/main` in Phase 1) |
| Frontend unit (Vitest) | snapshot | 13 pass |

### Failing collector tests — diagnosis (fix in Phase 2)
| Test | Observation | Root-cause hypothesis |
|---|---|---|
| `test_probes.py::test_mock_db_down_probe_produces_acked_db_event` | Deterministic. **Alone:** passes the `db_unavailable` assertion, then `KeyError: 'affected_services'`. **In the file/suite:** the `any(... == "db_unavailable")` assertion fails. Running the same scenario through `TelemetryCollector` by hand **does** produce `db_unavailable`. | Two defects: (1) the received copy has no `affected_services` — `allowlist._clean_affected_services` only keeps names in `_AFFECTED_SERVICES`, and/or the dummy-ingest receiver strips it; (2) order/time dependence: `inject_scenario` stamps records with wall-clock `now`, and the enterprise detector's event-time cooldown / consecutive counters interact with records already in the shared stream path or with same-second timestamps from the preceding test. |
| `test_collector_sender.py::test_end_to_end_normal_records_and_secret_are_acked_without_raw_leaks` | Flaky: passes 3/3 alone, fails in ~40 % of full runs (pending 40 vs ≥42). | Test-order / timing dependence (wall-clock timestamps + detector windows or global state shared with an earlier test). Not a sender defect until proven otherwise. |

## 2. Gap inventory (Phase 6 and related)

| Gap | Already present? | Where | Action |
|---|---|---|---|
| Login lockout / throttle | **Yes**, per account (5 fails → 15 min, persisted) **and** per client IP (20 / 10 min sliding); 429 + `Retry-After`; identical 401 for unknown user vs bad password; audit `login_failed`, `account_locked`, `login_throttled` | `saas_backend/api/auth_routes.py`, `security/sessions.py::LoginRateLimiter`, env `SAAS_LOGIN_*` | Add the combined **(username, IP)** key; reset the IP counter on success; keep env-configurable defaults |
| Rate limit `/collectors/register` | **No** (failures audited only) | `api/collector_routes.py` | Add per-IP limiter (enrollment brute force) |
| Rate limit per-collector `/ingest` | **No** (size limits only) | `api/collector_routes.py` | Add per-collector token bucket → 429 + `Retry-After` |
| Security headers (HSTS, nosniff, DENY, no-referrer, no-store, API CSP) | **No** | — | Middleware in `main.py`; equivalent headers in both Vite configs |
| RBAC roles | **Yes, superset**: `platform_operator`, `tenant_admin`, `incident_responder`, `tenant_viewer` (= viewer), `applicant` | `security/rbac.py`, `require_permission` | Keep roles; add an explicit role × endpoint test matrix |
| Server-side enforcement on mutating endpoints | **Yes**: thresholds `settings:write`; incident ack/resolve/reopen `incident:write`; execute/revert `remediation:execute`; tokens `enrollment:manage`; users `users:manage` | routers | Covered by the matrix test |
| Demo viewer users | **Yes** (`alpha.viewer`, demo mode only) | `config.DEMO_USERS` | — |
| Enrollment tokens: expiry 24 h, max_uses 1, revoke, tenant-bound, hashed, API + UI | **Yes** | `api/admin_routes.py`, **Devices & Enrollment** page | — |
| Schema migration for existing SQLite DBs | **Yes, stronger than requested**: Alembic 0001–0009 with legacy-DB adoption and backups | `saas_backend/database/migrate.py`, `migrations/` | Keep Alembic; no ad-hoc ALTERs |
| Users & Access / Access Requests / Organizations / Account | **Yes** | frontend `pages/`, `api/admin_routes.py`, `api/access_routes.py` | Reuse |
| Alert rules / notifications | **Yes** | `services/alerting.py`, `services/notifications.py` | Reuse |
| Collector credential file permissions | **No** (`local_collector` writes plain `write_text`; Shreya's collector has no enrollment yet) | `local_collector/sender.py` | Phase 4/6d: 0600 / current-user ACL via `icacls` |
| SaaS startup guard (weak JWT secret / demo password) | **No** (JWT secret required but length unchecked; demo password default used in demo mode) | `saas_backend/config.py` | Refuse outside dev unless `SAAS_ALLOW_DEV_DEFAULTS=1` |
| `scripts/api_check.py` connection refused | **Bug** | `BASE = https://localhost:…` — on Windows `localhost` resolves to `::1` first, SaaS binds `127.0.0.1` | Use `127.0.0.1` |
| TLS-only, tenant from JWT, 403 spoofed `X-Tenant-Id`, 404 cross-tenant, denial audit | **Yes**, tested | `security/auth.py`, tests | Keep |

## 3. Collector (Shreya, `origin/main`) — facts relevant to integration

| Topic | Finding | Phase |
|---|---|---|
| Payload id | Sequence: `f"{collector_id}-{seq:06d}"` from a `counters` table (`queue_store._next_payload_id`) | 2d → UUIDv4 persisted in the outbox row (restart-safe; retries reuse it) |
| Insecure defaults | `API_KEY=dev-key-change-me`, `SOURCE_SALT=change-me`, `TENANT_ID=city-hospital`, `INGEST_URL=http://…`, `VERIFY_TLS` can be switched off | 2b / 4 |
| `source_id` | `src-` + 8 hex | 2c → 12 hex |
| Canonical JSON | Egress log hashes with `ensure_ascii=False`; SaaS uses `shared.contract.canonical_json` (`ensure_ascii=True`); the sender posts `json=body`, so `requests` re-serialises with different key order/escaping. **Today the bytes sent ≠ the bytes hashed on either side.** | 2e / 4 |
| Transport | `requests.Session().post(INGEST_URL, json=body, headers={"X-API-Key": …}, verify=…)`, one payload per request, heartbeat thread | 4 |
| Detector rules | `db_unavailable` / `service_down` need 2 consecutive samples + 60 s event-time cooldown; `db_conn_saturation` ratio ≥ 0.8; `error_rate_spike` rate ≥ 0.05; failed logins via regex `FAILED\s+login` on `log_line` | 3 mapping |
| Postgres probe queries | `SELECT count(*) FROM pg_stat_activity`, `SHOW max_connections`, `SELECT pg_database_size(current_database())`; connects with `default_transaction_read_only=on` | 5 → minimal role: `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE`, `ALTER ROLE … SET default_transaction_read_only = on`, `GRANT CONNECT ON DATABASE <db>`; no table privileges needed |
| Synthetic PII-like value | `generator.py` secret scenario contains `user=rahul` | 2b → replace with a synthetic `demo.user` |
| **Where log lines come from** | Only `generator.py` writes `log_line` (synthetic FAILED-login / secret lines). `probes.py` emits **numeric metrics only**. A real customer environment's auth/app logs therefore **never reach `stream.jsonl`** — R-SEC-01 and secret redaction would only ever fire on generator data. | Needs a decision (see §5) |

## 4. SaaS AIOps — facts relevant to Phase 3

* Correlation rules (`saas_backend/correlation/engine.py`) are **metric-anomaly sets** (`Rule(id, frozenset({metrics}), …)`, e.g. R-SEC-01 = `{auth_failures}`). New R-DB-01 / R-DB-02 / R-SVC-01 need an **event trigger on `context_code`** (local_alert payloads) in addition to anomaly sets — an additive engine extension; existing rules unchanged.
* Detector (`ai_engine/detector.py`): robust median/MAD baseline per (tenant, source, metric), ~20 points before scoring ⇒ at `PROBE_INTERVAL_S=5` ≈ 100 s warm-up; demos should use 2–3 s.
* Contract (`shared/contract.py`): strict, `extra="forbid"`; additions must be Optional and accept schema `1.0` and `1.1`.

## 5. Open questions / proposals

1. **Customer-environment logs.** Proposed: implement the opt-in, read-only `LOG_TAIL_PATHS` file tailer (tails configured log files into `stream.jsonl` as `{"ts","host","log_line"}`; redaction + allow-list still apply). Alternative: the health JSON additionally exposes numeric `auth_failures` counts — simpler, but secret redaction would then never see real log lines. **Which does your environment provide?**
2. **Role names.** You listed `platform_operator / tenant_admin / viewer`; the build already has those plus `incident_responder` (and `applicant` for self-registered accounts). Proposed: keep all; "viewer" = `tenant_viewer`.
3. **Migrations.** Proposed: keep Alembic (already adopts legacy DBs with backups) instead of ad-hoc `ALTER TABLE … ADD COLUMN`.
4. **Gamma ↔ real collector.** In `full`, Shreya's collector enrolls into `tenant-customer-gamma` (production-style tenant created in the snapshot DB). OK, or a fresh tenant created by the launcher?
5. **`affected_services` naming.** Shreya's detector emits service names (`postgres`, `banking-app`, `payment-service`); the SaaS contract has no such field. Proposed: drop it on egress (recorded in `dropped_fields`) and carry the information as `source_role` + `context_code`.
