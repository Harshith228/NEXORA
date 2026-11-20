# Customer environment interface (what the NEXORA collector needs)

The collector (`collector/`) runs inside the customer environment. It only **reads**. Everything below is consumed
through environment variables; with `PROBE_MODE=mock` none of it is needed (dev / CI / demos).

## 1. Application health endpoints

`BANKING_HEALTH_URL`, `PAYMENT_HEALTH_URL` — HTTP(S) GET, `2xx`, JSON object:

```json
{"status": "ok", "req_count": 120, "err_count": 2, "avg_resp_ms": 41.5}
```

| Field | Type | Meaning |
|---|---|---|
| `status` | string | `ok` / `healthy` / `up` = up; anything else = down |
| `req_count` | integer ≥ 0 | requests since the previous probe (or a window) |
| `err_count` | integer ≥ 0 | failed requests in the same window |
| `avg_resp_ms` | number ≥ 0 | mean response time in ms |

Unreachable, non-2xx or malformed responses are reported as `up = 0` (service down after 2 consecutive probes).

## 2. PostgreSQL (read-only)

`POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_SSLMODE`.
The probe runs exactly these statements (from `collector/probes.py`) with `default_transaction_read_only=on`:

```sql
SELECT count(*) FROM pg_stat_activity;
SHOW max_connections;
SELECT pg_database_size(current_database());
```

Minimal role (no table privileges are needed):

```sql
CREATE ROLE collector_readonly LOGIN PASSWORD '<set-a-strong-secret>'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
ALTER ROLE collector_readonly SET default_transaction_read_only = on;
GRANT CONNECT ON DATABASE <your_database> TO collector_readonly;
```

`python -m onboarding.onboard` proves the role is read-only: non-superuser, `default_transaction_read_only = on`,
and a `CREATE TABLE` inside a rolled-back transaction must fail.

## 3. Logs (failed logins, secrets) — opt-in tailer

Probes produce numbers only. To let the collector see authentication failures and redact secrets in real log lines,
point the read-only tailer at the log files:

```
LOG_TAIL_PATHS=banking-app=/var/log/banking/auth.log;payment-service=/var/log/payment/app.log
```

* Each new line becomes a local stream record; the file is never modified. Offsets survive restarts; rotation is handled.
* Lines matching `FAILED login` are counted per host (`AUTH_FAILURE_BURST`, counts only — no user names or IPs leave).
* Secrets in lines are redacted locally (`SECRET_REDACTED`, rule ids + counts only); the raw line stays in the local
  redaction audit and the collector's local panel.

## 4. Network

* Outbound HTTPS to the NEXORA SaaS (`SAAS_URL`, default port 8443), TLS 1.2+, server certificate signed by `CA_CERT`.
* No inbound connections. The local proof panel (`python egress_panel.py`) binds to `127.0.0.1:5000`.

## 5. What never leaves the environment

Raw log lines, passwords/tokens/API keys, host names, IP addresses, user names, request payloads — enforced by
local redaction, the deny-by-default allow-list, the strict contract (`docs/CONTRACT.md`) and a final secret scan.
