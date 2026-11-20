"""SaaS metadata schema. Every tenant-owned table carries tenant_id and every query filters on it."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from saas_backend.database.db import Base, utcnow


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    region: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    status: Mapped[str] = mapped_column(String(12), default="active", server_default="active")  # active|suspended
    settings_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    display_name: Mapped[str] = mapped_column(String(100))
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(30))   # platform_operator|tenant_admin|incident_responder|tenant_viewer
    tenant_id: Mapped[str | None] = mapped_column(ForeignKey("tenants.id"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, server_default="1")
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")   # bump = revoke all tokens
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    password_changed_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)
    notifications_seen_at: Mapped[datetime | None] = mapped_column(DateTime)   # in-app unread marker
    email: Mapped[str | None] = mapped_column(String(254))                      # lower-cased; unique when set
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime)        # required for self-registered accounts
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    __table_args__ = (Index("uq_users_email", "email", unique=True),)


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)   # only the hash is stored
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    public_id: Mapped[str | None] = mapped_column(String(32))                # handle for management APIs
    description: Mapped[str | None] = mapped_column(String(200))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime)            # None = no expiry (explicit)
    max_uses: Mapped[int | None] = mapped_column(Integer)                    # None = unlimited (explicit/legacy)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_by: Mapped[str | None] = mapped_column(String(80))
    created_by: Mapped[str | None] = mapped_column(String(80))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime)
    environment: Mapped[str | None] = mapped_column(String(20))              # label inherited by collectors
    __table_args__ = (UniqueConstraint("public_id", name="uq_enrollment_tokens_public_id"),)


class Collector(Base):
    __tablename__ = "collectors"
    id: Mapped[str] = mapped_column(String(50), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    version: Mapped[str | None] = mapped_column(String(20))
    registered_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_heartbeat_sent_at: Mapped[datetime | None] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(20), default="registered")   # registered|online|offline
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime)
    status_reason: Mapped[str | None] = mapped_column(String(200))
    uptime_s: Mapped[int | None] = mapped_column(Integer)
    agent_cpu_pct: Mapped[float | None] = mapped_column(Float)
    agent_mem_mb: Mapped[float | None] = mapped_column(Float)
    queue_pending: Mapped[int] = mapped_column(Integer, default=0)
    queue_retrying: Mapped[int] = mapped_column(Integer, default=0)
    queue_delivered: Mapped[int] = mapped_column(Integer, default=0)
    queue_failed: Mapped[int] = mapped_column(Integer, default=0)
    policy_blocked: Mapped[int] = mapped_column(Integer, default=0)
    config_hash: Mapped[str | None] = mapped_column(String(12))
    expected_config_hash: Mapped[str | None] = mapped_column(String(12))
    heartbeats: Mapped[int] = mapped_column(Integer, default=0)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_by: Mapped[str | None] = mapped_column(String(80))
    revocation_reason: Mapped[str | None] = mapped_column(String(200))
    enrollment_token_id: Mapped[str | None] = mapped_column(String(32))     # public id of the token used
    environment: Mapped[str | None] = mapped_column(String(20))             # production | staging | dev | ...
    credential_issued_at: Mapped[datetime | None] = mapped_column(DateTime)
    credential_version: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    telemetry_mode: Mapped[str | None] = mapped_column(String(12))          # real | synthetic | hybrid (heartbeat 1.2)
    last_collection_at: Mapped[datetime | None] = mapped_column(DateTime)   # collector-reported, heartbeat 1.2


class ReceivedEvent(Base):
    """Exactly what the collector sent (canonical JSON) + the SHA-256 computed on receipt."""
    __tablename__ = "received_events"
    tenant_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    collector_id: Mapped[str] = mapped_column(String(50), index=True)
    source_id: Mapped[str] = mapped_column(String(20))
    category: Mapped[str] = mapped_column(String(30))
    event_time: Mapped[datetime] = mapped_column(DateTime)
    window_start: Mapped[datetime] = mapped_column(DateTime)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    health_state: Mapped[str] = mapped_column(String(12))
    severity: Mapped[str] = mapped_column(String(12))
    context_code: Mapped[str | None] = mapped_column(String(40))
    payload_json: Mapped[str] = mapped_column(Text)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    # Two-phase ingestion: the row is durable (acknowledged) first; analytics set processed_at afterwards.
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    processing_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    processing_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    __table_args__ = (Index("ix_recv_tenant_time", "tenant_id", "event_time"),
                      Index("ix_recv_tenant_received", "tenant_id", "received_at"),
                      Index("ix_recv_unprocessed", "processed_at"))


class MetricPoint(Base):
    __tablename__ = "metric_points"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40))
    source_id: Mapped[str] = mapped_column(String(20))
    metric: Mapped[str] = mapped_column(String(30))
    value: Mapped[float] = mapped_column(Float)
    event_time: Mapped[datetime] = mapped_column(DateTime)
    z: Mapped[float | None] = mapped_column(Float)
    is_anomalous: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (Index("ix_mp_series", "tenant_id", "source_id", "metric", "event_time"),
                      Index("ix_mp_tenant_metric_time", "tenant_id", "metric", "event_time"),
                      Index("ix_mp_event_time", "event_time"))


class Source(Base):
    __tablename__ = "sources"
    tenant_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    source_id: Mapped[str] = mapped_column(String(20), primary_key=True)
    collector_id: Mapped[str] = mapped_column(String(50))
    role: Mapped[str] = mapped_column(String(20))
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_event_time: Mapped[datetime | None] = mapped_column(DateTime)
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime)
    latest_metrics_json: Mapped[str] = mapped_column(Text, default="{}")
    reported_health: Mapped[str | None] = mapped_column(String(12))
    health_state: Mapped[str] = mapped_column(String(12), default="excellent")
    health_trigger: Mapped[str | None] = mapped_column(String(40))
    health_reason: Mapped[str | None] = mapped_column(String(300))
    health_changed_at: Mapped[datetime | None] = mapped_column(DateTime)
    stale: Mapped[bool] = mapped_column(Boolean, default=False)
    # real | synthetic | hybrid (both labels seen for this source) | NULL = unlabelled (pre-1.2 payloads)
    data_origin: Mapped[str | None] = mapped_column(String(12))


class HealthTransition(Base):
    __tablename__ = "health_transitions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    entity_type: Mapped[str] = mapped_column(String(20))      # source | collector
    entity_id: Mapped[str] = mapped_column(String(50))
    prev_state: Mapped[str | None] = mapped_column(String(12))
    new_state: Mapped[str] = mapped_column(String(12))
    trigger_metric: Mapped[str | None] = mapped_column(String(40))
    reason: Mapped[str] = mapped_column(String(300))
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Anomaly(Base):
    __tablename__ = "anomalies"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    source_id: Mapped[str] = mapped_column(String(20))
    metric: Mapped[str] = mapped_column(String(30))
    observed: Mapped[float] = mapped_column(Float)
    peak: Mapped[float] = mapped_column(Float)
    baseline_median: Mapped[float] = mapped_column(Float)
    baseline_mad: Mapped[float] = mapped_column(Float)
    baseline_points: Mapped[int] = mapped_column(Integer)
    expected_low: Mapped[float] = mapped_column(Float)
    expected_high: Mapped[float] = mapped_column(Float)
    robust_z: Mapped[float] = mapped_column(Float)
    deviation_pct: Mapped[float] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(12))
    method: Mapped[str] = mapped_column(String(120))
    reason: Mapped[str] = mapped_column(String(500))
    breach_time: Mapped[datetime] = mapped_column(DateTime)
    event_time: Mapped[datetime] = mapped_column(DateTime)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    points: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(12), default="active")     # active | cleared
    incident_id: Mapped[str | None] = mapped_column(String(20), index=True)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    kind: Mapped[str] = mapped_column(String(20), default="anomaly")     # anomaly | collector
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default="open")      # open | acknowledged | resolved
    severity: Mapped[str] = mapped_column(String(12))
    rule_id: Mapped[str | None] = mapped_column(String(20))
    probable_cause: Mapped[str | None] = mapped_column(String(500))
    cause_label: Mapped[str] = mapped_column(String(40), default="hypothesis")
    explanation: Mapped[str | None] = mapped_column(Text)
    source_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    signals_json: Mapped[str] = mapped_column(Text, default="[]")
    collector_id: Mapped[str | None] = mapped_column(String(50))
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime)
    resolution_note: Mapped[str | None] = mapped_column(String(300))


class Recommendation(Base):
    __tablename__ = "recommendations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    incident_id: Mapped[str] = mapped_column(String(20), index=True)
    action_code: Mapped[str] = mapped_column(String(40))
    title: Mapped[str] = mapped_column(String(200))
    rationale: Mapped[str] = mapped_column(String(800))
    kind: Mapped[str] = mapped_column(String(20))              # investigate | remediate
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(20), default="proposed")  # proposed|executed|reverted|dismissed
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RemediationAction(Base):
    __tablename__ = "remediation_actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    recommendation_id: Mapped[int] = mapped_column(Integer)
    incident_id: Mapped[str] = mapped_column(String(20))
    action_code: Mapped[str] = mapped_column(String(40))
    approved_by: Mapped[str] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(30))            # executed_simulated | reverted
    detail: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    reverted_at: Mapped[datetime | None] = mapped_column(DateTime)


class IngestAudit(Base):
    __tablename__ = "ingest_audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)
    collector_id: Mapped[str | None] = mapped_column(String(50))
    endpoint: Mapped[str] = mapped_column(String(60))
    outcome: Mapped[str] = mapped_column(String(30))     # ok | auth_failed | rejected | partial
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    duplicates: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[int] = mapped_column(Integer, default=0)
    request_bytes: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[str] = mapped_column(Text, default="")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(80))
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str | None] = mapped_column(String(80))
    detail: Mapped[str] = mapped_column(Text, default="")


class Threshold(Base):
    __tablename__ = "thresholds"
    tenant_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    metric: Mapped[str] = mapped_column(String(30), primary_key=True)
    excellent_below: Mapped[float] = mapped_column(Float)
    good_below: Mapped[float] = mapped_column(Float)
    fair_below: Mapped[float] = mapped_column(Float)


class PerfSample(Base):
    __tablename__ = "perf_samples"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    tenant_id: Mapped[str | None] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(40))        # dashboard_latency | offline_detection | reconcile
    value: Mapped[float] = mapped_column(Float)
    detail: Mapped[str] = mapped_column(Text, default="")


class CollectorHeartbeat(Base):
    """Heartbeat history (allow-listed heartbeat fields only) — powers the heartbeat timeline."""
    __tablename__ = "collector_heartbeats"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40), index=True)
    collector_id: Mapped[str] = mapped_column(String(50))
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime)
    queue_pending: Mapped[int] = mapped_column(Integer, default=0)
    queue_retrying: Mapped[int] = mapped_column(Integer, default=0)
    queue_delivered: Mapped[int] = mapped_column(Integer, default=0)
    queue_failed: Mapped[int] = mapped_column(Integer, default=0)
    agent_cpu_pct: Mapped[float | None] = mapped_column(Float)
    agent_mem_mb: Mapped[float | None] = mapped_column(Float)
    policy_blocked: Mapped[int] = mapped_column(Integer, default=0)
    counters_json: Mapped[str] = mapped_column(Text, default="{}")
    __table_args__ = (Index("ix_hb_collector_at", "collector_id", "at"),)


# ---------------------------------------------------------------- data lifecycle (revision 0002)
class MetricRollup(Base):
    """Hourly / daily aggregates of metric_points (count, sum, min, max, anomalous points) per tenant/source/metric."""
    __tablename__ = "metric_rollups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40))
    source_id: Mapped[str] = mapped_column(String(20))
    metric: Mapped[str] = mapped_column(String(30))
    granularity: Mapped[str] = mapped_column(String(8))          # hour | day
    bucket_start: Mapped[datetime] = mapped_column(DateTime)      # UTC, aligned to the hour / day
    count: Mapped[int] = mapped_column(Integer)
    sum: Mapped[float] = mapped_column(Float)
    min: Mapped[float] = mapped_column(Float)
    max: Mapped[float] = mapped_column(Float)
    anomalous_count: Mapped[int] = mapped_column(Integer, default=0)
    computed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (UniqueConstraint("tenant_id", "source_id", "metric", "granularity", "bucket_start",
                                       name="uq_rollup_bucket"),
                      Index("ix_rollup_query", "tenant_id", "metric", "granularity", "bucket_start"))


class RollupState(Base):
    """Rollup watermark: every metric_points row with id <= last_point_id has been merged into metric_rollups
    exactly once. Each run merges only newer points (any event_time, so late/buffered data lands in the right
    bucket) and advances the watermark in the same transaction -> no double aggregation, no raw re-reads."""
    __tablename__ = "rollup_state"
    name: Mapped[str] = mapped_column(String(30), primary_key=True)
    last_point_id: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RetentionRun(Base):
    """Audit record of every retention pass (what policy deleted how many rows, and what was protected)."""
    __tablename__ = "retention_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    table_name: Mapped[str] = mapped_column(String(40))
    policy: Mapped[str] = mapped_column(String(120))
    cutoff: Mapped[datetime | None] = mapped_column(DateTime)
    deleted: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[str] = mapped_column(Text, default="")


# ---------------------------------------------------------------- tenancy & session security (revision 0003)
class CollectorRegistration(Base):
    """Append-only registration history: registered / re_enrolled / revoked / rejected."""
    __tablename__ = "collector_registrations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)
    collector_id: Mapped[str] = mapped_column(String(50), index=True)
    action: Mapped[str] = mapped_column(String(20))
    enrollment_token_id: Mapped[str | None] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(80))
    credential_version: Mapped[int | None] = mapped_column(Integer)
    detail: Mapped[str] = mapped_column(Text, default="")


class RefreshToken(Base):
    """Opaque refresh tokens (hash stored), rotated on every use. Re-use of a rotated token revokes its family."""
    __tablename__ = "refresh_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    family_id: Mapped[str] = mapped_column(String(36), index=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoke_reason: Mapped[str | None] = mapped_column(String(60))
    replaced_by: Mapped[str | None] = mapped_column(String(36))
    # revision 0006: "remember me" + absolute session lifetime + session metadata shown to the account owner
    persistent: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    audience: Mapped[str] = mapped_column(String(20), default="app", server_default="app")   # app|collector|onboard (0010)
    absolute_expires_at: Mapped[datetime | None] = mapped_column(DateTime)   # cap that rotation never extends
    session_started_at: Mapped[datetime | None] = mapped_column(DateTime)
    user_agent: Mapped[str | None] = mapped_column(String(160))
    client_ip: Mapped[str | None] = mapped_column(String(45))


class RevokedToken(Base):
    """Denylist of access-token ids (jti) revoked before expiry (logout). Rows can be pruned after expires_at."""
    __tablename__ = "revoked_tokens"
    jti: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    revoked_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    reason: Mapped[str] = mapped_column(String(60))


class PasswordResetToken(Base):
    """One-time password set/reset tokens (hash stored), short-lived."""
    __tablename__ = "password_reset_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    purpose: Mapped[str] = mapped_column(String(20))            # setup | reset
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)


class Invitation(Base):
    """Single-use, expiring invitation for a HUMAN user to join one tenant (revision 0005).

    Only the SHA-256 of the token is stored. The tenant and role are fixed when the invitation is created by an
    authorised administrator; the accepting browser can choose only its username, display name and password.
    """
    __tablename__ = "invitations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    email: Mapped[str] = mapped_column(String(254))
    display_name: Mapped[str | None] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(30))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    sent_count: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime)
    delivery: Mapped[str] = mapped_column(String(20), default="manual", server_default="manual")  # manual|email_sent|email_failed
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime)
    accepted_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_by: Mapped[str | None] = mapped_column(String(80))
    __table_args__ = (Index("ix_invitations_tenant_email", "tenant_id", "email"),)


class AuthCode(Base):
    """Single-use, 60 s authorization code for the onboard -> application handoff (PKCE S256; hash stored)."""
    __tablename__ = "auth_codes"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    app: Mapped[str] = mapped_column(String(20))
    redirect_uri: Mapped[str] = mapped_column(String(300))
    code_challenge: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)


# ---------------------------------------------------------------- self-registration (revision 0007)
OPEN_REQUEST_STATES = ("pending_email_verification", "pending_approval", "info_requested")


class RegistrationLink(Base):
    """Organisation access link: the ONLY way to address an organisation in public self-registration.

    Created by a tenant admin / platform operator; hashed token, expiring, usage-limited, revocable and optionally
    restricted to e-mail domains. Organisation names are never listed publicly."""
    __tablename__ = "registration_links"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    token_encrypted: Mapped[str | None] = mapped_column(String(400))         # Fernet; lets admins copy it again (0009)
    description: Mapped[str | None] = mapped_column(String(200))
    allowed_domains: Mapped[str | None] = mapped_column(String(500))          # comma separated, lower-case
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    max_uses: Mapped[int | None] = mapped_column(Integer)
    uses: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime)
    revoked_by: Mapped[str | None] = mapped_column(String(80))


class AccessRequest(Base):
    """A person's request to join a tenant with a role. The requester is an "applicant" account (user_id) with no
    tenant and no permissions until an administrator approves; approval makes that same account a member with
    approved_role. requested_role (applicant) and approved_role (reviewer) are kept apart. Rows from revision 0007
    without user_id carry the applicant's password hash instead and create the account on approval."""
    __tablename__ = "access_requests"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)                  # request_id
    public_id: Mapped[str] = mapped_column(String(32), unique=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id"), index=True)
    registration_link_id: Mapped[str | None] = mapped_column(String(32))
    full_name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(254), index=True)
    password_hash: Mapped[str | None] = mapped_column(String(200))                 # cleared once decided
    requested_role: Mapped[str] = mapped_column(String(30))
    approved_role: Mapped[str | None] = mapped_column(String(30))
    status: Mapped[str] = mapped_column(String(30))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime)
    verification_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    verification_expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    info_message: Mapped[str | None] = mapped_column(String(500))
    reviewed_by: Mapped[str | None] = mapped_column(String(80))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime)
    rejection_reason: Mapped[str | None] = mapped_column(String(500))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)
    __table_args__ = (Index("ix_access_requests_tenant_status", "tenant_id", "status"),
                      # at most ONE open request per person and organisation
                      Index("uq_access_requests_open", "tenant_id", "email", unique=True,
                            sqlite_where=text("status IN ('pending_email_verification','pending_approval','info_requested')")))


class EmailNotification(Base):
    """Delivery log of account e-mails (verification, invitations, decisions). Bodies are never stored (they may
    hold single-use links). status: sent (SMTP accepted) | pending (no provider configured) | failed."""
    __tablename__ = "email_notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)
    kind: Mapped[str] = mapped_column(String(40))
    recipient: Mapped[str] = mapped_column(String(254))
    subject: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20))
    detail: Mapped[str | None] = mapped_column(String(200))
    related_id: Mapped[str | None] = mapped_column(String(40))


# ---------------------------------------------------------------- alerting & notifications (revision 0004)
class AlertRule(Base):
    """Configurable alert condition. tenant_id NULL = platform-wide rule (operator-managed) applied to every tenant.
    Rules are soft-deleted so existing alerts keep a valid reference."""
    __tablename__ = "alert_rules"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(500), default="")
    kind: Mapped[str] = mapped_column(String(10))                 # metric | event
    metric: Mapped[str | None] = mapped_column(String(30))        # metric rules
    event_type: Mapped[str | None] = mapped_column(String(30))    # collector_offline|critical_incident|security_incident
    condition: Mapped[str] = mapped_column(String(4), default="gt")   # gt | gte | lt | lte
    threshold: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str] = mapped_column(String(12))
    window_s: Mapped[int] = mapped_column(Integer, default=300)
    cooldown_s: Mapped[int] = mapped_column(Integer, default=600)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime)


class Alert(Base):
    """A notification-worthy occurrence produced by a rule. Separate from incidents (the operational problem):
    an alert may reference an incident, but never creates or changes one."""
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40))
    rule_id: Mapped[str] = mapped_column(String(20), index=True)
    rule_name: Mapped[str] = mapped_column(String(120))
    category: Mapped[str] = mapped_column(String(20))            # metric | collector | security | incident
    dedup_key: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(14))              # firing | acknowledged | resolved | suppressed
    severity: Mapped[str] = mapped_column(String(12))
    title: Mapped[str] = mapped_column(String(200))
    summary: Mapped[str] = mapped_column(String(500))
    source_id: Mapped[str | None] = mapped_column(String(20))
    collector_id: Mapped[str | None] = mapped_column(String(50))
    incident_id: Mapped[str | None] = mapped_column(String(20))
    metric: Mapped[str | None] = mapped_column(String(30))
    observed_value: Mapped[float | None] = mapped_column(Float)
    threshold: Mapped[float | None] = mapped_column(Float)
    first_fired_at: Mapped[datetime] = mapped_column(DateTime)
    last_fired_at: Mapped[datetime] = mapped_column(DateTime)
    fire_count: Mapped[int] = mapped_column(Integer, default=1)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime)
    acknowledged_by: Mapped[str | None] = mapped_column(String(80))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime)
    resolved_by: Mapped[str | None] = mapped_column(String(80))
    resolution: Mapped[str | None] = mapped_column(String(20))   # auto | manual
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    suppressed_reason: Mapped[str | None] = mapped_column(String(200))
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (Index("ix_alerts_tenant_status", "tenant_id", "status"),
                      Index("ix_alerts_tenant_severity", "tenant_id", "severity"),
                      Index("ix_alerts_tenant_created", "tenant_id", "created_at"),
                      # at most ONE unresolved alert per rule+subject: deduplication enforced by the database
                      Index("uq_alerts_open_dedup", "dedup_key", unique=True, sqlite_where=text("status != 'resolved'")))


class NotificationChannel(Base):
    """Delivery target. Secrets (webhook signing key) are stored encrypted and never returned."""
    __tablename__ = "notification_channels"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    tenant_id: Mapped[str | None] = mapped_column(String(40), index=True)       # NULL = platform channel
    kind: Mapped[str] = mapped_column(String(12))                               # email | webhook (slack/teams later)
    name: Mapped[str] = mapped_column(String(100))
    config_json: Mapped[str] = mapped_column(Text, default="{}")               # non-secret config only
    secret_encrypted: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime)


class NotificationPreference(Base):
    """Per-tenant notification policy ('__platform__' = platform-wide operator policy)."""
    __tablename__ = "notification_preferences"
    scope: Mapped[str] = mapped_column(String(40), primary_key=True)            # tenant id or '__platform__'
    min_severity: Mapped[str] = mapped_column(String(12), default="warning")
    categories_json: Mapped[str] = mapped_column(Text, default='["metric","collector","security","incident"]')
    channel_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    quiet_hours_json: Mapped[str] = mapped_column(Text, default="{}")
    maintenance_windows_json: Mapped[str] = mapped_column(Text, default="[]")
    escalation_json: Mapped[str] = mapped_column(Text, default="{}")
    notify_on_resolve: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_by: Mapped[str | None] = mapped_column(String(80))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime)


class NotificationDelivery(Base):
    """Durable delivery record — written in the same transaction as the alert BEFORE any send is attempted.
    idempotency_key is unique: retries or repeated evaluations can never create a second delivery."""
    __tablename__ = "notification_deliveries"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(40))
    alert_id: Mapped[str | None] = mapped_column(String(20), index=True)
    channel_id: Mapped[str | None] = mapped_column(String(20))
    channel_kind: Mapped[str] = mapped_column(String(12))                       # in_app | email | webhook
    event: Mapped[str] = mapped_column(String(20))                              # fired | escalated | resolved | test
    idempotency_key: Mapped[str] = mapped_column(String(160), unique=True)
    status: Mapped[str] = mapped_column(String(12))        # pending|sending|retrying|delivered|failed|skipped
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=5)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_error: Mapped[str | None] = mapped_column(String(300))
    provider_response: Mapped[str | None] = mapped_column(String(300))
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    payload_json: Mapped[str] = mapped_column(Text)        # rendered metadata-only payload
    severity: Mapped[str] = mapped_column(String(12))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (Index("ix_deliv_tenant_created", "tenant_id", "created_at"),
                      Index("ix_deliv_status_next", "status", "next_attempt_at"),
                      Index("ix_deliv_tenant_status", "tenant_id", "status"))
