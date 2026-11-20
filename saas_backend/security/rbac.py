"""Role-based access control.

Roles
  platform_operator   NEXORA staff. Not bound to a tenant; selects a tenant per request (validated server-side).
  tenant_admin        Customer administrator of exactly one tenant.
  incident_responder  Customer on-call engineer of one tenant: works incidents and approves remediation.
  tenant_viewer       Read-only member of one tenant.

Tenant-bound roles are ALWAYS scoped to the tenant stored on the user row; a tenant id supplied by the client is
never trusted for them.
"""
from __future__ import annotations

PLATFORM_OPERATOR = "platform_operator"
# A self-registered person who is not (yet) a member of any organisation. Holds NO permissions and no tenant:
# it can only manage its own account and request access. Never assignable, never part of ALL_ROLES.
APPLICANT = "applicant"
TENANT_ADMIN = "tenant_admin"
INCIDENT_RESPONDER = "incident_responder"
TENANT_VIEWER = "tenant_viewer"

TENANT_ROLES = (TENANT_ADMIN, INCIDENT_RESPONDER, TENANT_VIEWER)
ALL_ROLES = (PLATFORM_OPERATOR, *TENANT_ROLES)

# permission -> roles that hold it
PERMISSIONS: dict[str, frozenset[str]] = {
    "telemetry:read":      frozenset(ALL_ROLES),                               # dashboards, AIOps, privacy reads
    "incident:write":      frozenset({PLATFORM_OPERATOR, TENANT_ADMIN, INCIDENT_RESPONDER}),
    # remediation acts inside the customer environment -> customer roles only
    "remediation:execute": frozenset({TENANT_ADMIN, INCIDENT_RESPONDER}),
    "settings:write":      frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "audit:read":          frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "users:manage":        frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "access_requests:review": frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),        # approve / reject self-registrations
    "collectors:manage":   frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "enrollment:manage":   frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "tenants:manage":      frozenset({PLATFORM_OPERATOR}),
    "fleet:analytics":     frozenset({PLATFORM_OPERATOR}),                     # cross-tenant aggregates
    "alerts:write":        frozenset({PLATFORM_OPERATOR, TENANT_ADMIN, INCIDENT_RESPONDER}),   # ack/resolve/reopen
    "alert_rules:manage":  frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),
    "notifications:manage": frozenset({PLATFORM_OPERATOR, TENANT_ADMIN}),       # channels + preferences
}


def has_permission(role: str, permission: str) -> bool:
    return role in PERMISSIONS.get(permission, frozenset())


def permissions_for(role: str) -> list[str]:
    return sorted(p for p, roles in PERMISSIONS.items() if role in roles)


def assignable_roles(actor_role: str) -> tuple[str, ...]:
    """Roles an actor may grant. Tenant admins can never create platform operators."""
    if actor_role == PLATFORM_OPERATOR:
        return ALL_ROLES
    if actor_role == TENANT_ADMIN:
        return TENANT_ROLES
    return ()
