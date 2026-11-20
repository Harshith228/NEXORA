# NEXORA egress contract — collector mapping (schema 1.1)

The only data shape that may leave a customer environment is `shared.contract.EgressPayload` (strict pydantic,
`extra="forbid"`, no free text). Schema **1.1** is additive: every 1.0 payload stays valid and the SaaS accepts
both versions. Shreya's collector (`collector/`) produces 1.1 payloads through `collector/contract_adapter.py`.

## Gates (in order, all local)

1. **Deny-by-default allow-list** — `collector/allowlist.py` drops unknown or invalid fields.
2. **Contract adapter + strict validation** — `collector/contract_adapter.py` maps the allow-listed payload and
   validates it with `shared.contract.EgressPayload`. A payload that cannot be represented is **blocked locally**
   (egress log status `blocked`, reason = failing field names only) and never queued.
3. **Payload-wide secret scan** — `collector/collector.py::safety_scan` (structural fields validated against strict
   formats; everything else scanned with the redaction rules). Any hit blocks the payload.

The outbox stores the exact canonical bytes (`shared.contract.canonical_json`) that are sent; the egress log records
them as `wire` with `wire_sha256` inside the hash chain. The SaaS hashes `canonical_json` of what it receives — the
two hashes are equal for every delivered event.

## Field mapping

| Collector field | Contract field | Rule |
|---|---|---|
| `payload_id` (deterministic UUIDv4-shaped) | `event_id` | used as-is; a non-UUID legacy id is replaced by a stable content-derived UUID |
| `event_time_utc` `2026-11-20T21:03:45Z` | `event_time` `2026-11-20T21:03:45.000Z` | UTC, milliseconds |
| — | `window_start` | = `event_time` (one probe sample per record: the window is the sample instant) |
| `tenant_id`, `collector_id` | same | must match `^tenant-…$` / `^col-…$` (else blocked) |
| `source_id` `src-` + 12 hex | same | salted SHA-256 of the host name; the host name never leaves |
| host (not sent) | `source_role` | `banking-app`→`app`, `payment-service`→`api`, `postgres`→`db`, `router-*`→`network`, `srv-app-*`/`app-*`→`app`, `srv-db-*`/`db-*`→`db`, `web-*`/`srv-web-*`→`web`, otherwise `host` |
| `category` `infra` / `network` (no event) | `metrics` | |
| `category` `security` + `auth_failures` | `security_summary` | `metrics.auth_failures = count` |
| any event / `collector` | `local_alert` | |
| `health_state` `Excellent…Poor` | lower-case | invalid → `good` (metrics) / `fair` (events), recorded as dropped |
| `event.severity` | `severity` | `info`/`low`→`info`, `medium`/`warning`→`warning`, `high`/`critical`→`critical`; metrics → `info` |
| `event.type` | `context_code` | see below |
| `event.count` | `context_params.count` | numeric only |
| `alert_context` | — | **dropped** (`free_text_not_permitted`) |
| `affected_services` | — | **dropped** (`not_in_contract`); the information is carried by `source_role` + `context_code` |
| `source_tz`, `collector_version` | — | **dropped** (`not_in_contract`) |

### Metrics

| Collector | Contract | Type |
|---|---|---|
| `cpu_pct`, `mem_pct`, `disk_pct`, `latency_ms`, `packet_loss_pct` | same | float |
| `bandwidth_mbps` | `net_mbps` | float |
| `resp_ms` | `app_response_ms` | float |
| `up` | `app_up` | bool |
| `req_count`, `err_count` | same (1.1) | int |
| `db_up` | `db_up` (1.1) | bool |
| `db_conn_active`, `db_conn_max`, `db_conn_errors` | same (1.1) | int |
| `db_size_mb` | same (1.1) | float |
| anything else | — | dropped (`not_in_contract`) |

### Event types → context codes

| Collector event | `context_code` | SaaS behaviour |
|---|---|---|
| `cpu_anomaly` / `mem_anomaly` / `latency_anomaly` / `packet_loss_anomaly` | `HIGH_CPU` / `HIGH_MEMORY` / `HIGH_LATENCY` / `PACKET_LOSS` | stored; SaaS detector works on the metric points |
| `auth_failures` | `AUTH_FAILURE_BURST` | event signal `auth_failures` → **R-SEC-01** |
| `secret_redacted` | `SECRET_REDACTED` (1.1) | stored as a count only |
| `db_unavailable` | `DB_UNAVAILABLE` (1.1) | event signal → **R-DB-01** (with `SERVICE_DOWN` or `ERROR_RATE_SPIKE`) else **R-DB-03** |
| `db_recovered` | `DB_RECOVERED` (1.1) | stored |
| `service_down` | `SERVICE_DOWN` (1.1) | event signal → **R-SVC-01** (or part of R-DB-01) |
| `db_conn_saturation` | `DB_CONN_SATURATION` (1.1) | event signal → **R-DB-02** |
| `error_rate_spike` | `ERROR_RATE_SPIKE` (1.1) | event signal (anomaly evidence; part of R-DB-01) |

Event signals are created only from **schema 1.1** payloads, so the schema-1.0 fleet simulator behaves exactly as
before. Database/service event signals on the same collector join one incident (a database outage affects the
services that depend on it). Every hypothesis is labelled "Probable cause — hypothesis".
