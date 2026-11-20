"""Collector-facing API (TLS + collector bearer token)."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from saas_backend.database.db import to_iso, utcnow
from saas_backend.models.models import (AuditLog, Collector, CollectorHeartbeat, CollectorRegistration,
                                        EnrollmentToken, IngestAudit, ReceivedEvent, Tenant)
from saas_backend.security.auth import get_db, hash_token, new_collector_token, require_collector
from saas_backend.services.ingest import BadRequest, ingest_batch
from saas_backend.services.maintenance import mark_online
from shared.contract import HeartbeatPayload, parse_iso

router = APIRouter(prefix="/api/v1", tags=["collector"])


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: str = Field(pattern=r"^tenant-[a-z0-9-]{1,32}$")
    collector_id: str = Field(pattern=r"^col-[a-z0-9-]{1,40}$")
    enrollment_token: str = Field(min_length=10, max_length=200)
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    environment: str | None = Field(None, pattern=r"^[a-z0-9][a-z0-9-]{0,19}$")   # optional label (device metadata)


class ReconcileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_ids: list[str] = Field(max_length=10000)


def _rate_limited(db: Session, limiter, key: str, tenant_id: str | None, collector_id: str | None, endpoint: str):
    """429 + Retry-After when `key` exceeded its window; otherwise count this attempt. Refusals are audited."""
    wait = limiter.retry_after(key)
    if wait:
        db.add(IngestAudit(tenant_id=tenant_id, collector_id=collector_id, endpoint=endpoint, outcome="rejected",
                           detail="rate limited"))
        db.commit()
        raise HTTPException(429, "too many requests", headers={"Retry-After": str(int(wait) + 1)})
    limiter.failure(key)


@router.post("/collectors/register")
def register(req: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    """Exchange a tenant enrollment token for a per-collector credential (returned once).

    The token must belong to the requested tenant, be unrevoked, unexpired and within its usage limit, and the
    tenant must be active. A revoked collector can only re-enroll with a token created AFTER its revocation.
    The usage counter is incremented atomically (conditional UPDATE) so concurrent registrations cannot exceed
    max_uses. Every attempt is recorded in collector_registrations; rejections return one generic 401.
    """
    _rate_limited(db, request.app.state.register_limiter,
                  f"ip:{request.client.host if request.client else 'unknown'}", None, None, "/api/v1/collectors/register")
    now = utcnow()
    h = hash_token(req.enrollment_token)
    enr = db.get(EnrollmentToken, h)
    col = db.get(Collector, req.collector_id)
    tenant = db.get(Tenant, req.tenant_id)
    reason = None
    if enr is None:
        reason = "unknown enrollment token"
    elif enr.tenant_id != req.tenant_id:
        reason = "token belongs to another tenant"
    elif enr.revoked_at is not None:
        reason = "token revoked"
    elif enr.expires_at is not None and enr.expires_at <= now:
        reason = "token expired"
    elif enr.max_uses is not None and enr.uses >= enr.max_uses:
        reason = "token usage limit reached"
    elif tenant is None or tenant.status != "active":
        reason = "tenant not active"
    elif col is not None and col.tenant_id != req.tenant_id:
        reason = "collector id belongs to another tenant"
    elif col is not None and col.revoked_at is not None and enr.created_at <= col.revoked_at:
        reason = "collector was revoked; a token issued after the revocation is required"
    if reason is None:
        res = db.execute(update(EnrollmentToken)
                         .where(EnrollmentToken.token_hash == h,
                                or_(EnrollmentToken.max_uses.is_(None), EnrollmentToken.uses < EnrollmentToken.max_uses))
                         .values(uses=EnrollmentToken.uses + 1, last_used_at=now))
        if res.rowcount != 1:
            reason = "token usage limit reached"
    if reason is not None:
        tid = enr.tenant_id if enr is not None else None
        db.add(IngestAudit(tenant_id=tid, collector_id=req.collector_id, endpoint="/collectors/register",
                           outcome="auth_failed", detail=reason))
        db.add(CollectorRegistration(tenant_id=tid, collector_id=req.collector_id, at=now, action="rejected",
                                     enrollment_token_id=enr.public_id if enr else None,
                                     actor=f"collector:{req.collector_id}", detail=json.dumps({"reason": reason})))
        db.add(AuditLog(actor=f"collector:{req.collector_id}", tenant_id=tid, action="collector_registration_rejected",
                        target=req.collector_id, detail=json.dumps({"reason": reason})))
        db.commit()
        if reason == "collector id belongs to another tenant":
            raise HTTPException(409, "collector id belongs to another tenant")
        raise HTTPException(401, "invalid enrollment token")

    token = new_collector_token()
    if col is None:
        action = "registered"
        col = Collector(id=req.collector_id, tenant_id=req.tenant_id, token_hash=hash_token(token),
                        version=req.version, registered_at=now, status="registered", status_changed_at=now,
                        credential_version=1)
        db.add(col)
    else:   # re-enrollment rotates the credential: the previous one stops working immediately
        action = "re_enrolled"
        col.token_hash = hash_token(token)
        col.version = req.version
        col.credential_version = (col.credential_version or 1) + 1
        if col.revoked_at is not None:
            col.revoked_at = col.revoked_by = col.revocation_reason = None
            col.status, col.status_changed_at, col.status_reason = "registered", now, "re-enrolled"
    col.enrollment_token_id, col.credential_issued_at = enr.public_id, now
    # environment: the administrator's label on the token wins over the device's self-reported value
    col.environment = enr.environment or req.environment or col.environment
    # NOTE: a collector is a device, never a human user — no User row is created here.
    db.add(CollectorRegistration(tenant_id=req.tenant_id, collector_id=req.collector_id, at=now, action=action,
                                 enrollment_token_id=enr.public_id, actor=f"collector:{req.collector_id}",
                                 credential_version=col.credential_version,
                                 detail=json.dumps({"version": req.version})))
    db.add(AuditLog(actor=f"collector:{req.collector_id}", tenant_id=req.tenant_id,
                    action="collector_registered" if action == "registered" else "collector_re_enrolled",
                    target=req.collector_id, detail=json.dumps({"enrollment_token": enr.public_id})))
    db.commit()
    return {"collector_id": col.id, "tenant_id": col.tenant_id, "collector_token": token}


@router.post("/collectors/auth")
def authenticate(col: Collector = Depends(require_collector)):
    return {"authenticated": True, "collector_id": col.id, "tenant_id": col.tenant_id}


class PayloadTooLarge(Exception):
    pass


async def read_limited(request: Request, limit: int) -> bytes:
    """Read the body but refuse anything over `limit` bytes — via Content-Length up front, and while streaming
    (covers chunked uploads that send no Content-Length)."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise PayloadTooLarge(f"declared {declared} bytes > limit {limit}")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:
            raise PayloadTooLarge(f"body exceeded limit {limit} bytes while streaming")
    return bytes(buf)


def _too_large(db: Session, col: Collector, endpoint: str, err: PayloadTooLarge):
    db.add(IngestAudit(tenant_id=col.tenant_id, collector_id=col.id, endpoint=endpoint, outcome="rejected",
                       detail=f"payload too large: {err}"))
    db.commit()
    raise HTTPException(413, f"payload too large: {err}")


@router.post("/ingest")
async def ingest(request: Request, col: Collector = Depends(require_collector), db: Session = Depends(get_db)):
    st = request.app.state.settings
    _rate_limited(db, request.app.state.ingest_limiter, f"col:{col.id}", col.tenant_id, col.id, "/api/v1/ingest")
    try:
        body = await read_limited(request, st.max_ingest_bytes)
    except PayloadTooLarge as e:
        _too_large(db, col, "/api/v1/ingest", e)
    try:
        return ingest_batch(db, col, body, utcnow(), st.stale_after_s, max_event_bytes=st.max_event_bytes)
    except BadRequest as e:
        db.rollback()
        db.add(IngestAudit(tenant_id=col.tenant_id, collector_id=col.id, endpoint="/api/v1/ingest",
                           outcome="rejected", request_bytes=len(body), detail=str(e)))
        db.commit()
        raise HTTPException(400, str(e))


@router.post("/collectors/heartbeat")
async def heartbeat(request: Request, col: Collector = Depends(require_collector), db: Session = Depends(get_db)):
    try:
        raw_hb = await read_limited(request, request.app.state.settings.max_heartbeat_bytes)
    except PayloadTooLarge as e:
        _too_large(db, col, "/api/v1/collectors/heartbeat", e)
    try:
        hb = HeartbeatPayload.model_validate_json(raw_hb)
    except ValidationError as e:
        raise HTTPException(422, f"heartbeat schema violation: {e.errors()[0]['type']}")
    if hb.tenant_id != col.tenant_id or hb.collector_id != col.id:
        db.add(AuditLog(actor=f"collector:{col.id}", tenant_id=col.tenant_id, action="heartbeat_identity_mismatch",
                        target=hb.collector_id))
        db.commit()
        raise HTTPException(403, "identity mismatch")
    now = utcnow()
    col.last_heartbeat_at = now
    col.last_heartbeat_sent_at = parse_iso(hb.sent_at).replace(tzinfo=None)
    col.heartbeats += 1
    for f in ("version", "uptime_s", "agent_cpu_pct", "agent_mem_mb", "queue_pending", "queue_retrying",
              "queue_delivered", "queue_failed", "policy_blocked", "config_hash"):
        setattr(col, f, getattr(hb, f))
    sent = col.last_heartbeat_sent_at
    db.add(CollectorHeartbeat(
        tenant_id=col.tenant_id, collector_id=col.id, at=now, sent_at=sent, queue_pending=hb.queue_pending,
        queue_retrying=hb.queue_retrying, queue_delivered=hb.queue_delivered, queue_failed=hb.queue_failed,
        agent_cpu_pct=hb.agent_cpu_pct, agent_mem_mb=hb.agent_mem_mb, policy_blocked=hb.policy_blocked,
        counters_json=json.dumps({k: getattr(hb, k) for k in (
            "raw_records_total", "fields_dropped_total", "secrets_redacted_total", "identifiers_pseudonymised_total",
            "payloads_approved_total", "last_successful_send_at", "uptime_s")})))
    if hb.telemetry_mode is not None:
        col.telemetry_mode = hb.telemetry_mode
    if hb.last_collection_at is not None:
        col.last_collection_at = parse_iso(hb.last_collection_at).replace(tzinfo=None)
    if col.expected_config_hash is None:
        col.expected_config_hash = hb.config_hash
    if col.status != "online":
        mark_online(db, col, now)
    db.commit()
    return {"ok": True, "server_time": to_iso(now)}


@router.get("/collectors/me/status")
def my_status(col: Collector = Depends(require_collector)):
    return {"collector_id": col.id, "tenant_id": col.tenant_id, "status": col.status,
            "last_heartbeat_at": to_iso(col.last_heartbeat_at)}


@router.get("/collectors/me/received/{event_id}")
def my_received(event_id: str, col: Collector = Depends(require_collector), db: Session = Depends(get_db)):
    """Lets a collector verify what SaaS stored for one of ITS events (tenant + collector scoped)."""
    ev = db.get(ReceivedEvent, (col.tenant_id, event_id))
    if ev is None or ev.collector_id != col.id:
        raise HTTPException(404, "not found")
    return {"event_id": ev.event_id, "payload_sha256": ev.payload_sha256, "received_at": to_iso(ev.received_at),
            "payload": json.loads(ev.payload_json)}


@router.post("/collectors/me/reconcile")
def reconcile(req: ReconcileRequest, col: Collector = Depends(require_collector), db: Session = Depends(get_db)):
    """Post-outage delivery verification: which of the collector's 'delivered' ids are missing here?"""
    ids = set(req.event_ids)
    present: set[str] = set()
    id_list = list(ids)
    for i in range(0, len(id_list), 500):
        chunk = id_list[i:i + 500]
        present |= set(db.scalars(select(ReceivedEvent.event_id).where(
            ReceivedEvent.tenant_id == col.tenant_id, ReceivedEvent.collector_id == col.id,
            ReceivedEvent.event_id.in_(chunk))).all())
    missing = sorted(ids - present)
    result = {"checked": len(ids), "present": len(present), "missing": len(missing), "missing_ids": missing[:50],
              "duplicates_stored": 0, "note": "(tenant_id, event_id) is the primary key — duplicates cannot be stored"}
    db.add(AuditLog(actor=f"collector:{col.id}", tenant_id=col.tenant_id, action="reconcile", target=col.id,
                    detail=json.dumps({"collector_id": col.id, "checked": len(ids), "present": len(present),
                                       "missing": len(missing)})))
    db.commit()
    return result
