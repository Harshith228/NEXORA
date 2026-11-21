# NEXORA – implementation audit (branch `integration/demo`)

Date: 2026-11-21 · Platform verified: Windows 11, 12 logical CPUs · All tenant data synthetic except the one real
collector (`col-gamma-host-01`), which reads this machine's own OS counters.

Status vocabulary used below:

* **Verified live** – exercised end to end on this machine against the running stack (TLS SaaS, real collector).
* **Verified by automated tests** – covered by pytest / Vitest / Playwright; not separately exercised live.
* **Partial** / **Not done** – stated with the reason.

## 1. Completed features

| Area | Feature | Status | Evidence |
|---|---|---|---|
| Telemetry contract | Schema 1.2 (additive): disk read/write MB/s, disk IOPS, packets in/out per s, network errors/drops per window, host uptime; `data_origin` per record; heartbeat `telemetry_mode`, `last_collection_at` | Verified live + tests | §3.1, `tests/test_contract_v12.py`, `collector/tests/test_host_probe.py` |
| Real host telemetry | psutil sampler (`collector/host_probe.py`): interval CPU, memory, system-drive disk, disk I/O rates, bandwidth + packet rates from counter deltas, errors/drops deltas, TCP latency/loss; per-group intervals 5–300 s | Verified live | §3.1–3.5 |
| Missing data | Unreadable metric omitted (never 0); counter going backwards → no value for that window; no synthetic fallback | Verified by tests | `test_counter_reset_yields_no_value_not_a_guess`, `test_unreadable_metric_is_omitted_not_zero`, `test_disk_io_unavailable_is_omitted` |
| Privacy pipeline | New fields pass allow-list (ranges) → contract adapter (strict `EgressPayload`) → secret scan → egress audit (sha-256 chain) → outbox → TLS; `data_origin` enum-checked, forged values dropped | Verified live + tests | §3.1 (hostname absent from SaaS DB), `test_forged_origin_value_is_dropped_by_allowlist` |
| Labels | REAL / SYNTHETIC / HYBRID / UNLABELLED on sources (SaaS inventory, source detail) and collector telemetry mode; simulator data always `synthetic`; mixed labels → `hybrid`; unlabelled never guessed | Verified live + tests | §3.1, `test_mixed_labels_become_hybrid_and_unlabelled_stays_unlabelled`, `origin.test.jsx` |
| SaaS storage / UI | Migration `0011_telemetry_origin`; new metrics stored as metric points; host tiles + charts rendered only for metrics a source actually reports | Verified live (DB) + tests | §3.1 |
| AIOps on real data | Robust z-score anomalies, correlation → incident (CPU), detector specs for net errors/drops, disk write bursts, slow drift (disk/mem), decreases (bandwidth/requests) | CPU verified live; others see §3 | §3.2–3.5, `tests/test_detector_drift.py` |
| Rate limits | Collector registration per client address (default 20 / 10 min); ingest per collector (default 600 requests / min); 429 + `Retry-After`; refusals audited | Verified by tests | `test_collector_registration_is_rate_limited_per_address`, `test_ingest_is_rate_limited_per_collector` |
| Access control | Viewer/responder denied all collector management; cross-tenant egress evidence, sources, collectors, incidents denied without leaking; tenant id in header/query/body ignored; no route exposes raw telemetry; human and collector credentials not interchangeable | Verified live + tests | §3.6, `tests/test_access_matrix.py` |
| Security headers | HSTS, nosniff, DENY, no-referrer, CSP `default-src 'none'`, `Cache-Control: no-store` on API | Verified by tests | `test_security_headers_on_api_responses` |
| Unified sign-in | One sign-in site (5175), PKCE one-time code handoff, per-application sessions, role landing page restored, single authorised app → automatic redirect, applicants → request access, "session expired" notice carried across sites | Verified by Playwright (§4) | `frontend/e2e/*.spec.js` |

## 2. Incomplete / not done

| Item | Status | Why |
|---|---|---|
| Live memory-pressure test | **Not done (skipped by the safety guard)** | Only 1.9 GB RAM was free; the test refuses to allocate below a 1.5 GB floor. Memory anomaly detection is covered by automated tests only. |
| Live slow disk-drift detection | **Not verified live** | The live 8 GB fill raised disk_pct by only 0.8 pts (drift threshold 10 pts over 10–30 min). Drift logic verified by `tests/test_detector_drift.py` only. |
| Incident for a disk-write burst | **Not done** | The live disk-write anomaly (470 MB/s, z = 93.7) is recorded and shown, but no correlation rule turns `disk_write_mb_s` alone into an incident. |
| Network increase anomaly | **By design: none** | `net_mbps` is scored for collapses only; the live 121 Mbps burst was received and charted but is not an anomaly. |
| Alert-rule UI for 1.2 metrics | **Not done** | AlertRules.jsx still lists the 1.0 metrics only. |
| Multi-instance rate limiting | **Not done** | Limiters are in-process. |
| Production database | **Not done** | SQLite is the dev database; PostgreSQL is the production target (only the URL changes). |
| Public hosting | **Not done** | The stack runs on this machine (localhost); no public deployment was made. |

## 3. Live test evidence (this machine)

Run 2026-11-20 23:21–23:56 UTC, real collector `col-gamma-host-01` (TELEMETRY_MODE=real) → SaaS over TLS.

### 3.1 Labels, new fields, SaaS vs OS

| Check | Observed |
|---|---|
| Real source label in SaaS | `real` (source `src-672340961a95`, role host); collector telemetry mode `real` |
| Simulator sources | all 7 labelled `synthetic` (alpha 3, beta 2, gamma 2) |
| Metrics received from the real host | cpu, mem, disk, disk_read/write_mb_s, disk_iops, net_mbps, net_pkts_in/out_s, net_errors, net_drops, host_uptime_h, latency, packet loss |
| Memory SaaS vs OS (same moment) | 85.7 % vs 85.8 % |
| Disk SaaS vs OS | 52.0 % vs 52.0 % |
| Uptime SaaS vs OS | 56.16 h vs 56.16 h |
| Host name in SaaS database | 0 occurrences (earlier run, all tables) |

### 3.2 CPU stress (all 12 logical CPUs, 45 s)

SaaS cpu series 81.4 → 100 (×7) → 94 → 23.4. Anomaly `cpu_pct` 94.0, robust z = 19.9, **critical** →
incident **R-CPU-01 "CPU saturation"** opened.

### 3.3 Memory pressure

**Skipped by the safety guard** – 1.9 GB available, allocation would go below the 1.5 GB floor.

### 3.4 Disk growth (8 GB temporary file in the scratchpad, written in 15.7 s, then deleted)

SaaS disk_pct 52.0 → 52.8 → 52.5 → 50.8 after deletion. disk_write_mb_s 1.8 → **389 / 470 MB/s** → 1.7.
Anomaly `disk_write_mb_s` 470.2 MB/s, robust z = 93.7, **critical**. No incident (no rule – see §2).

### 3.5 Network activity (151 MB public test-file download, 17.5 s, 68.9 Mbps average)

SaaS net_mbps 0.3 → 34.1 → 75.8 → **121.6** → 32.8 → 0.01; packets in/s 47 → **11 020** → 6; errors 0, drops 0.
No anomaly (bandwidth is scored for collapses only). First attempt against another host was refused (HTTP 403) and is
not counted.

### 3.6 Live access probes (running SaaS)

| Probe | HTTP |
|---|---|
| viewer GET /admin/collectors | 403 |
| responder POST /admin/enrollment-tokens | 403 |
| viewer GET /collector-app/organizations | 403 |
| beta.admin GET Alpha egress evidence | 404 |
| beta.admin with X-Tenant-Id: tenant-alpha | 403 |
| beta.admin GET Alpha collector | 404 |
| unauthenticated GET /privacy/received | 401 |
| alpha.admin GET own egress evidence | 200 |

### 3.7 Earlier live run (same machine): outage + reconciliation

30 s network partition: 6 payloads buffered, 0 SaaS points during; recovery drained the outbox (136 → 202 points),
34 / 34 egress hashes = SaaS `payload_sha256`. Collector overhead ≈ 6.4 % of one core / 45 MB (sender),
0.1 % / 30 MB (sampler).

## 4. Automated test evidence

| Suite | Result |
|---|---|
| Backend pytest (`tests/`) | **130 passed** (was 115 at the start of this round) |
| Collector pytest (`collector/tests`) | **113 passed** (was 101) |
| Vitest (`frontend`) | **20 passed** (was 13) |
| Playwright (`npx playwright test --config e2e/playwright.config.js`, against the running stack) | Last clean full run: 29 / 33; the 4 failures (3 chart, 1 password-reset selector) were fixed and re-run individually: 5 / 5 chart, 1 / 1 reset passed. A final full re-run overlapped with the pytest suite and had load-related timeouts; not claimed as passing. |

Bugs found and fixed by this round's regression run (all now covered by tests):

* `GET /api/v1/aiops/method` returned 500 for every user (event-signal rules crashed the label lookup).
* Charts with an anomaly marker collapsed the time axis onto the anomaly instant (lines squeezed into one sliver).
* The sign-in handoff lost the role landing page and the one-time "session expired" notice; a single authorised
  application now opens automatically; applicants are sent to Request access.
* Playwright 1.49 hung loading ES-module specs under Node 24 – the e2e folder now loads as CommonJS.
* The web apps must be opened on the configured `localhost` hosts (exact redirect allow-list).

## 5. Known limitations

* Latency / packet loss are TCP-connect based (raw ICMP needs administrator rights on Windows).
* RAM/disk byte totals, OS name/release and load average stay local (`collector/data/host_status.json`); the
  contract carries percentages, rates and per-window deltas only – never raw cumulative counters.
* Rate limiters are in-process (single SaaS instance); a multi-instance deployment needs a shared store.
* `hybrid` labelling is per source; a collector in `TELEMETRY_MODE=hybrid` sends real host data and synthetic mock
  services as separate, individually labelled sources.
* The SaaS trusts the collector's `data_origin` label after enrollment (it cannot independently prove a value was
  measured); the label is enum-validated and a forged value is dropped locally.
* Alert rules UI (AlertRules.jsx) does not yet list the 1.2 metrics as threshold targets.
* FIXED 2026-11-21 (performance audit): every request – including dashboard reads – took the SQLite write lock
  (BEGIN IMMEDIATE), so pages queued behind collector ingestion (1,432 "database is locked"/pool-timeout errors,
  collector retry queues of 69/16, page loads up to ~2 s). GET requests now use a read engine without the write lock;
  writes keep BEGIN IMMEDIATE. After the fix: 0 lock errors, retry queues 0, Fleet Analytics 1,884 -> 856 ms to idle,
  slowest API call 841 -> ~200-290 ms (`tests/test_db_concurrency.py`). Dashboard values re-verified against the DB and
  the OS (memory 88.7 vs 89.0 %, disk 51.0 = 51.0 %, chart 163 = 163 points, counts equal).
* The development servers (Vite) load ~33 modules per refresh and React StrictMode issues each request twice; a
  production build removes both.

## 6. Commits

| Commit | Content |
|---|---|
| `6c07696` | Contract 1.2, labels end to end, migration 0011, UI badges/tiles/charts |
| `66da6d6` | Registration / ingest rate limits, access-matrix tests |
| (this) | Sign-in handoff fixes, Playwright specs for the unified sign-in, this report |
