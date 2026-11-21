# NEXORA demo runbook (Windows / PowerShell)

All data in the demo tenants is synthetic **except** the real-telemetry collector, which reads this machine's own
CPU / memory / disk / network through psutil.

**Hosts:** open the three web apps on `http://localhost:5173 / 5174 / 5175` exactly as configured
(`SAAS_APP_URL`, `SAAS_COLLECTOR_APP_URL`, `SAAS_ONBOARD_URL`). The sign-in redirect allow-list is an exact match, so
opening an app on `127.0.0.1` instead makes the sign-in refuse the redirect ("That application link is not allowed").
Collectors and scripts talk to the API on `https://127.0.0.1:8443`.

## 1. Start everything

```powershell
cd C:\path\to\CICADA
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1          # SaaS + simulators + 3 web apps
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1 -Real    # ... plus the REAL collector on this machine
```

| Window | URL | What |
|---|---|---|
| SaaS API (TLS) | https://127.0.0.1:8443 | FastAPI, ingest, AIOps |
| NEXORA SaaS Orchestrator | http://localhost:5173 | monitoring, AIOps, incidents, alerts, users, audit |
| NEXORA Collector | http://localhost:5174 | onboarding, enrollment tokens, install guide, local panels |
| Sign-in / onboarding | http://localhost:5175 | the only login page; hands off with one-time codes (PKCE) |

## 2. Sign in

1. Open http://localhost:5173 → you are sent to the sign-in page (5175).
2. Username **or** e-mail + the demo password from `config/saas.env` (`SAAS_DEMO_PASSWORD`).

| Username | E-mail (reserved `.test` domain, never delivered) | Role |
|---|---|---|
| alpha.admin | admin@alpha.demo.test | Tenant admin – Customer Alpha |
| beta.admin | admin@beta.demo.test | Tenant admin – Customer Beta |
| alpha.responder | responder@alpha.demo.test | Incident responder |
| alpha.viewer | viewer@alpha.demo.test | Read-only |
| platform.operator | operator@nexora.demo.test | Platform operator (all tenants) |

3. The Collector app (5174) uses the same sign-in; only admins are admitted.

## 3. Real telemetry on this machine

1. NEXORA Collector app (5174) → Enrollment tokens → create a single-use token for the tenant.
2. `copy config\real-collector.env.example config\real-collector.env`, fill in `CA_CERT`, a random `SOURCE_SALT`
   and the token (`config/*.env` is gitignored).
3. `powershell -ExecutionPolicy Bypass -File scripts\run_real_collector.ps1`
4. SaaS (5173) → the tenant's fleet shows a new source `src-…` (role `host`) with the machine's live values.

`TELEMETRY_MODE=real|synthetic|hybrid` (default follows the old `PROBE_MODE`; `hybrid` only when set explicitly – this
machine labelled REAL plus mock services labelled SYNTHETIC). `real` never falls back to synthetic data:
without psutil it refuses to start, and a metric it cannot read is omitted rather than sent as 0.

### What is collected and what leaves the machine

| Leaves (after allow-list → contract → secret scan → egress audit → outbox → TLS) | Stays local (`collector/data/host_status.json`) |
|---|---|
| cpu_pct (interval-based), mem_pct, disk_pct (system drive), net_mbps (counter delta / time), latency_ms + packet_loss_pct (TCP connect to `NET_CHECK_TARGETS`, default the SaaS); schema 1.2: disk_read_mb_s, disk_write_mb_s, disk_iops, net_pkts_in_s, net_pkts_out_s, net_errors and net_drops (per-window deltas), host_uptime_h; `data_origin=real` on every record. Collector health (own CPU/RSS, queue, retries, last send, telemetry mode, last collection) goes in the heartbeat. | raw cumulative counters, RAM/disk byte totals, OS name/release, logical CPUs, load average |

The host name is pseudonymised (`src-` + 12 hex, salted) before egress; it is never sent.

### Verified on this machine (Windows 11, 12 logical CPUs)

| Check | Result |
|---|---|
| Registration (single-use token, TLS, CA-pinned) | collector `col-gamma-host-01` online in Customer Gamma |
| Real CPU / memory / disk / network / TCP latency reach the SaaS | yes – `sources.latest_metrics_json` matches psutil on the host |
| Host name in the SaaS database | **0 occurrences** (all tables scanned) |
| Network partition 30 s (`collector/data/FORCE_OFFLINE_FLAG`) | 6 payloads buffered in the outbox, 0 new SaaS points during the outage |
| Recovery | outbox drained (all acked), SaaS points 136 → 202, collector status `online` |
| Egress hash reconciliation | 34 / 34 acked wires = SaaS `payload_sha256` |
| Controlled CPU stress (all cores, 45 s) | anomaly `cpu_pct` 100 %, robust z = 29.6, critical → incident **R-CPU-01 CPU saturation** |
| Collector overhead | sender `collector.py` ≈ 6.4 % of one core (≈ 0.5 % of the machine), 45 MB RSS; sampler `probes.py` ≈ 0.1 % of one core, 30 MB RSS |

Schema 1.2 live run (2026-11-20 23:21–23:56 UTC) – see `docs/IMPLEMENTATION_AUDIT.md` §3 for every number.

## 4. Demo scenarios (simulated fleet, Alpha/Beta/Gamma)

Collector app (5174) → open a collector → Scenarios: normal, CPU spike, memory spike, **gradual disk growth**
(caught by the slow-drift check), **disk threshold breach**, latency, packet loss, **application response
degradation**, failed logins, collector offline, SaaS outage, duplicate replay, secret injection, correlated incident.
"Recovery" = switch back to normal; anomalies resolve and incidents auto-resolve.

## 5. Tests

```powershell
.venv\Scripts\python -m pytest tests -q                 # SaaS + integration
cd collector; ..\.venv\Scripts\python -m pytest -q      # collector (incl. real host probe tests)
cd ..\frontend; npm test                                # Vitest
npx playwright test --config e2e/playwright.config.js   # browser e2e against the running stack (localhost URLs)
```

## 6. Known limitations

* ICMP ping is not used (raw sockets need admin rights on Windows); latency/loss are TCP-connect based.
* RAM/disk byte totals, OS details and raw cumulative counters stay local by design (only rates/deltas leave).
* SQLite (dev database) reports "database is locked" under extreme load (all-core CPU stress, browser test bursts);
  collectors retry from their outbox, so no telemetry is lost, but affected API requests fail with 500 meanwhile.
* See `docs/IMPLEMENTATION_AUDIT.md` for the complete list.
