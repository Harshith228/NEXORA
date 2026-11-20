"""Fleet analytics API — cross-tenant aggregates for platform operators only.

These endpoints complement (not duplicate) the tenant-scoped /fleet and /overview: they aggregate ACROSS tenants,
with tenant / region / environment / time-window filters. Tenant-bound roles receive 403 (audited) — their
existing tenant-scoped endpoints are unchanged.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from saas_backend.database.db import utcnow
from saas_backend.security.auth import Principal, get_db, require_global_permission
from saas_backend.services import fleet_analytics as fa
from shared.contract import METRIC_LABELS

router = APIRouter(prefix="/api/v1/analytics/fleet", tags=["fleet-analytics"])
operator_only = require_global_permission("fleet:analytics")


def fleet_filter(tenant_id: list[str] | None = Query(None, description="repeatable"),
                 region: str | None = Query(None, max_length=40),
                 environment: str | None = Query(None, max_length=40),
                 minutes: int = Query(60, ge=5, le=fa.MAX_WINDOW_MINUTES),
                 include_suspended: bool = False) -> fa.FleetFilter:
    return fa.FleetFilter(tenant_ids=[t for t in (tenant_id or []) if t][:200], region=region or None,
                          environment=environment or None, minutes=minutes, include_suspended=include_suspended)


@router.get("/summary")
def fleet_summary(f: fa.FleetFilter = Depends(fleet_filter), _: Principal = Depends(operator_only),
                  db: Session = Depends(get_db)):
    return fa.summary(db, f, utcnow())


@router.get("/tenants")
def fleet_tenants(f: fa.FleetFilter = Depends(fleet_filter), _: Principal = Depends(operator_only),
                  db: Session = Depends(get_db)):
    return fa.tenant_comparison(db, f, utcnow())


@router.get("/infrastructure")
def fleet_infrastructure(f: fa.FleetFilter = Depends(fleet_filter), _: Principal = Depends(operator_only),
                         db: Session = Depends(get_db)):
    return fa.infrastructure(db, f, utcnow())


@router.get("/trends")
def fleet_trends(metric: str = "cpu_pct", f: fa.FleetFilter = Depends(fleet_filter),
                 _: Principal = Depends(operator_only), db: Session = Depends(get_db)):
    if metric not in METRIC_LABELS:
        raise HTTPException(400, "unknown metric")
    return fa.trends(db, f, metric, utcnow())
