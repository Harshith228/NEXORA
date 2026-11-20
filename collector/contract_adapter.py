"""Convert an allow-listed collector payload into the shared egress contract (`shared.contract.EgressPayload`).

Gate order for every payload leaving the customer environment:
  1. deny-by-default allow-list (`allowlist.apply_allowlist`)       — drops unknown/invalid fields
  2. THIS adapter: map + strict contract validation (extra=forbid)  — drops anything the SaaS contract cannot carry
  3. payload-wide secret scan (`collector.safety_scan`)              — blocks the payload if a secret pattern remains

Nothing is invented: a field that cannot be mapped is DROPPED and reported in `dropped` (recorded in the egress log).
See docs/CONTRACT.md for the full mapping table.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from _shared import UUID4_RE, canonical_json, sha256_hex, stable_event_id

from shared.contract import EgressPayload  # noqa: E402  (path made importable by _shared)

SCHEMA_VERSION = "1.2"

# host name (as written by probes / generator / log tailer) -> contract source_role
_ROLE_BY_HOST = {"banking-app": "app", "payment-service": "api", "postgres": "db"}
_ROLE_BY_PREFIX = (("router-", "network"), ("srv-app-", "app"), ("srv-db-", "db"), ("srv-web-", "web"),
                   ("web-", "web"), ("app-", "app"), ("db-", "db"), ("api-", "api"))

# collector metric -> (contract metric, type)
_METRIC_MAP: dict[str, tuple[str, type]] = {
    "cpu_pct": ("cpu_pct", float), "mem_pct": ("mem_pct", float), "disk_pct": ("disk_pct", float),
    "latency_ms": ("latency_ms", float), "packet_loss_pct": ("packet_loss_pct", float),
    "bandwidth_mbps": ("net_mbps", float), "resp_ms": ("app_response_ms", float), "up": ("app_up", bool),
    "req_count": ("req_count", int), "err_count": ("err_count", int), "db_up": ("db_up", bool),
    "db_conn_active": ("db_conn_active", int), "db_conn_max": ("db_conn_max", int),
    "db_size_mb": ("db_size_mb", float), "db_conn_errors": ("db_conn_errors", int),
    # schema 1.2 (real host)
    "disk_read_mb_s": ("disk_read_mb_s", float), "disk_write_mb_s": ("disk_write_mb_s", float),
    "disk_iops": ("disk_iops", float), "net_pkts_in_s": ("net_pkts_in_s", float),
    "net_pkts_out_s": ("net_pkts_out_s", float), "net_errors": ("net_errors", int), "net_drops": ("net_drops", int),
    "host_uptime_h": ("host_uptime_h", float),
}

# collector event type -> contract context_code
_EVENT_CODES = {
    "cpu_anomaly": "HIGH_CPU", "mem_anomaly": "HIGH_MEMORY", "latency_anomaly": "HIGH_LATENCY",
    "packet_loss_anomaly": "PACKET_LOSS", "auth_failures": "AUTH_FAILURE_BURST", "secret_redacted": "SECRET_REDACTED",
    "db_unavailable": "DB_UNAVAILABLE", "db_recovered": "DB_RECOVERED", "service_down": "SERVICE_DOWN",
    "db_conn_saturation": "DB_CONN_SATURATION", "error_rate_spike": "ERROR_RATE_SPIKE",
}
_SEVERITY = {"info": "info", "low": "info", "medium": "warning", "warning": "warning", "high": "critical",
             "critical": "critical"}
_HEALTH = {"excellent", "good", "fair", "poor"}


class ContractError(ValueError):
    """The payload cannot be represented in the egress contract (it is blocked locally, never sent)."""


def source_role_for(host: str) -> str:
    if host in _ROLE_BY_HOST:
        return _ROLE_BY_HOST[host]
    for prefix, role in _ROLE_BY_PREFIX:
        if host.startswith(prefix):
            return role
    return "host"


def contract_time(value: str) -> str:
    """'2026-11-20T21:03:45Z' / '...45.5Z' / '+00:00' -> contract form '2026-11-20T21:03:45.000Z' (UTC, ms)."""
    text = value.strip()
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ContractError("event time has no timezone")
    parsed = parsed.astimezone(timezone.utc)
    return parsed.strftime("%Y-%m-%dT%H:%M:%S.") + f"{parsed.microsecond // 1000:03d}Z"


def _drop(dropped: list[dict[str, str]], field: str, reason: str) -> None:
    dropped.append({"field": field, "reason": reason})


def _metrics(raw: Any, dropped: list[dict[str, str]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(raw, dict):
        return out
    for key, value in raw.items():
        if key not in _METRIC_MAP:
            _drop(dropped, f"metrics.{key}", "not_in_contract")
            continue
        name, kind = _METRIC_MAP[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            _drop(dropped, f"metrics.{key}", "wrong_type")
            continue
        if kind is bool:
            if value not in (0, 1):
                _drop(dropped, f"metrics.{key}", "out_of_range")
                continue
            out[name] = bool(value)
        elif kind is int:
            out[name] = int(round(value))
        else:
            out[name] = float(value)
    return out


def to_contract(clean: dict[str, Any], host: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Map one allow-listed payload to a VALIDATED contract dict. Raises ContractError if it cannot be represented."""
    dropped: list[dict[str, str]] = []
    event = clean.get("event") if isinstance(clean.get("event"), dict) else None
    metrics = _metrics(clean.get("metrics"), dropped)
    category = clean.get("category")
    code, params, severity = None, {}, "info"
    if event is not None:
        etype = event.get("type")
        code = _EVENT_CODES.get(etype)
        if code is None:
            _drop(dropped, "event.type", "unknown_event_type")
        count = event.get("count")
        if isinstance(count, (int, float)) and not isinstance(count, bool):
            params["count"] = int(count)
        severity = _SEVERITY.get(str(event.get("severity", "info")).lower(), "info")
        if etype == "auth_failures" and "count" in params:
            metrics.setdefault("auth_failures", params["count"])     # counts only, never accounts or IPs
    if category == "security" and code == "AUTH_FAILURE_BURST":
        contract_category = "security_summary"
    elif event is not None or category == "collector":
        contract_category = "local_alert"
    else:
        contract_category = "metrics"                                 # infra / network samples
    health = str(clean.get("health_state", "")).lower()
    if health not in _HEALTH:
        _drop(dropped, "health_state", "invalid_value")
        health = "fair" if event is not None else "good"
    for field in ("alert_context", "affected_services", "source_tz", "collector_version"):
        if field in clean:
            _drop(dropped, field, "free_text_not_permitted" if field == "alert_context" else "not_in_contract")
    payload_id = str(clean.get("payload_id", ""))
    event_id = payload_id if UUID4_RE.match(payload_id) else stable_event_id(str(clean.get("collector_id", "")), clean)
    event_time = contract_time(str(clean.get("event_time_utc", "")))
    contract = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id,
        "tenant_id": clean.get("tenant_id"),
        "collector_id": clean.get("collector_id"),
        "source_id": clean.get("source_id"),
        "source_role": source_role_for(host),
        "category": contract_category,
        "window_start": event_time,                 # one sample per record: the window is the sample instant
        "event_time": event_time,
        "metrics": metrics,
        "health_state": health,
        "severity": severity,
        "context_params": params,
    }
    if code is not None:
        contract["context_code"] = code
    if clean.get("data_origin") in ("real", "synthetic"):
        contract["data_origin"] = clean["data_origin"]          # REAL / SYNTHETIC label (absent = unlabelled)
    try:
        validated = EgressPayload.model_validate(contract)
    except Exception as exc:  # pydantic ValidationError -> local block with a reason (no values echoed)
        raise ContractError(f"contract validation failed: {_error_fields(exc)}") from exc
    return validated.model_dump(mode="json", exclude_none=True), dropped


def _error_fields(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        return ", ".join(sorted({".".join(str(p) for p in e.get("loc", ())) for e in errors()})) or "unknown"
    return type(exc).__name__


def wire(contract: dict[str, Any]) -> tuple[str, str]:
    """The exact bytes sent to the SaaS (canonical JSON) and their SHA-256."""
    text = canonical_json(contract)
    return text, sha256_hex(text)
