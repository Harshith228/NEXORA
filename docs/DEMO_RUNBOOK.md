# NEXORA demo runbook (Windows / PowerShell)

All data in the demo tenants is synthetic **except** the real-telemetry collector, which reads this machine's own
CPU / memory / disk / network through psutil. Use 127.0.0.1 (not localhost) everywhere.

## 1. Start everything

```powershell
cd C:\path\to\CICADA
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1          # SaaS + simulators + 3 web apps
powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1 -Real    # ... plus the REAL collector on this machine
```

| Window | URL | What |
|---|---|---|
| SaaS API (TLS) | https://127.0.0.1:8443 | FastAPI, ingest, AIOps |
| NEXORA SaaS Orchestrator | http://127.0.0.1:5173 | monitoring, AIOps, incidents, alerts, users, audit |
| NEXORA Collector | http://127.0.0.1:5174 | onboarding, enrollment tokens, install guide, local panels |
| Sign-in / onboarding | http://127.0.0.1:5175 | the only login page; hands off with one-time codes (PKCE) |

## 2. Sign in

1. Open http://127.0.0.1:5173 → you are sent to the sign-in page (5175).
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

`TELEMETRY_MODE=real|synthetic` (default follows the old `PROBE_MODE`). `real` never falls back to synthetic data:
without psutil it refuses to start, and a metric it cannot read is omitted rather than sent as 0.

### What is collected and what leaves the machine

| Leaves (after allow-list → contract → secret scan → egress audit → outbox → TLS) | Stays local (`collector/data/host_status.json`) |
|---|---|
| cpu_pct (interval-based), mem_pct, disk_pct (system drive), net_mbps (counter delta / time), latency_ms + packet_loss_pct (TCP connect to `NET_CHECK_TARGETS`, default the SaaS) | RAM/disk totals, disk I/O counters, network bytes/packets/errors/drops, uptime, OS, logical CPUs, load, collector self CPU/RSS |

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
```

## 6. Known limitations

* ICMP ping is not used (raw sockets need admin rights on Windows); latency/loss are TCP-connect based.
* Extended host facts (totals, counters, uptime) stay local – the egress contract has no fields for them yet.
* `hybrid` telemetry mode is not implemented (refused at start-up) – real and synthetic run as separate collectors.
* Playwright browser specs exist but were not re-run after the sign-in handoff change.
