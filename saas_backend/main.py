"""NEXORA central SaaS backend.

    python -m saas_backend.main --env config/saas.env

Serves HTTPS only. Starting without a TLS certificate/key is refused (no plaintext fallback).
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from saas_backend.api import (access_routes, admin_routes, identity_routes, aiops_routes, alert_routes, auth_routes, collector_routes,  # noqa: E402
                              dashboard_routes, fleet_analytics_routes, insights_routes, notification_routes,
                              privacy_routes)
from saas_backend.services.alerting import run_alert_engine, seed_default_rules  # noqa: E402
from saas_backend.services.notifications import PROVIDERS, dispatch_pending  # noqa: E402
from saas_backend.security.sessions import LoginRateLimiter  # noqa: E402
from saas_backend.config import Settings  # noqa: E402
from saas_backend.database.db import make_engine, make_session_factory, utcnow  # noqa: E402
from saas_backend.database.migrate import run_migrations  # noqa: E402
from saas_backend.services.ingest import reprocess_pending  # noqa: E402
from saas_backend.services.lifecycle import run_lifecycle  # noqa: E402
from saas_backend.services.maintenance import run_maintenance  # noqa: E402
from saas_backend.services.seed import seed  # noqa: E402
from shared.envfile import load_env_file  # noqa: E402

log = logging.getLogger("saas")


def create_app(settings: Settings) -> FastAPI:
    engine = make_engine(settings.db_path)
    SessionLocal = make_session_factory(engine)
    migration = run_migrations(engine)          # Alembic (adopts pre-migration databases); replaces create_all()
    with SessionLocal() as db:
        seed(db, settings)
        seed_default_rules(db, utcnow())
        db.commit()

    def maintenance_once(force_lifecycle: bool = False) -> dict:
        t0 = time.perf_counter()
        now = utcnow()
        with SessionLocal() as db:
            res = run_maintenance(db, now, settings.heartbeat_timeout_s, settings.stale_after_s)
        with SessionLocal() as db:   # recovery: analytics for durably stored events that were not processed
            res["reprocess"] = reprocess_pending(db, now, settings.stale_after_s, settings.processing_max_attempts)
        with SessionLocal() as db:   # alert rules -> alerts + durable notification deliveries
            res["alerts"] = run_alert_engine(db, now, settings)
        last = app.state.lifecycle_last_at
        if force_lifecycle or last is None or (now - last).total_seconds() >= settings.lifecycle_interval_s:
            with SessionLocal() as db:
                app.state.lifecycle_last = run_lifecycle(db, now, settings.retention)
            app.state.lifecycle_last_at = now
            res["lifecycle"] = app.state.lifecycle_last
        app.state.maintenance_last_run = utcnow()
        app.state.maintenance_last_ms = round((time.perf_counter() - t0) * 1000, 1)
        return res

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = None
        if settings.run_background:
            async def loop():
                while True:
                    try:
                        await asyncio.to_thread(maintenance_once)
                    except Exception:
                        log.exception("maintenance loop error")
                    await asyncio.sleep(settings.maintenance_interval_s)
            async def dispatcher():
                # separate loop: network I/O for notifications never delays the maintenance tick
                while True:
                    try:
                        await asyncio.to_thread(app.state.dispatch_once)
                    except Exception:
                        log.exception("notification dispatcher error")
                    await asyncio.sleep(2)
            task = asyncio.create_task(loop())
            dtask = asyncio.create_task(dispatcher())
        yield
        if task:
            task.cancel()
            dtask.cancel()

    app = FastAPI(title="NEXORA SaaS API", version="1.0.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = SessionLocal
    # GET/HEAD requests read through their own pool without taking the SQLite write lock (see database/db.py)
    app.state.read_engine = make_engine(settings.db_path, immediate=False)
    app.state.ReadSessionLocal = make_session_factory(app.state.read_engine)
    app.state.migration = migration
    app.state.lifecycle_last = None
    app.state.login_limiter = LoginRateLimiter(settings.login_ip_max_failures, settings.login_ip_window_s)
    # same sliding-window limiter, counting EVERY attempt: registration per client address, ingest per collector
    app.state.register_limiter = LoginRateLimiter(settings.register_ip_max, settings.register_ip_window_s)
    app.state.ingest_limiter = LoginRateLimiter(settings.ingest_max_per_window, settings.ingest_window_s)
    app.state.notification_providers = dict(PROVIDERS)          # replaceable (tests, future Slack/Teams)
    app.state.dispatch_once = lambda: dispatch_pending(SessionLocal, utcnow(), settings,
                                                       app.state.notification_providers)
    app.state.lifecycle_last_at = None
    app.state.maintenance_once = maintenance_once
    app.state.started_at = utcnow()
    app.state.api_stats = deque(maxlen=20000)
    app.state.api_total = 0
    app.state.maintenance_last_run = None
    app.state.maintenance_last_ms = None

    @app.middleware("http")
    async def measure(request, call_next):
        """Records API latency/status for the platform-health page (no payloads, no identities)."""
        t0 = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            # security headers on every API response (the SPA is served by its own host; the API returns JSON only)
            h = response.headers
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            h.setdefault("X-Content-Type-Options", "nosniff")
            h.setdefault("X-Frame-Options", "DENY")
            h.setdefault("Referrer-Policy", "no-referrer")
            h.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            if request.url.path.startswith("/api/"):
                h.setdefault("Cache-Control", "no-store")
            return response
        finally:
            route = request.scope.get("route")
            path = getattr(route, "path", request.url.path)
            parts = path.split("/")
            group = parts[3] if len(parts) > 3 and path.startswith("/api/v1") else "other"
            app.state.api_total += 1
            app.state.api_stats.append({"ts": time.time(), "group": group, "path": path, "status": status,
                                        "ms": (time.perf_counter() - t0) * 1000})
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["*"],
                       allow_headers=["*"], allow_credentials=True)
    for r in (auth_routes.router, admin_routes.router, collector_routes.router, dashboard_routes.router,
              aiops_routes.router, privacy_routes.router, insights_routes.router, fleet_analytics_routes.router,
              alert_routes.router, notification_routes.router, access_routes.public, access_routes.me, access_routes.admin,
              identity_routes.router, identity_routes.collector_app):
        app.include_router(r)

    @app.get("/api/v1/status")
    def status():
        return {"service": "nexora-saas", "tls": True, "time": utcnow().isoformat() + "Z"}

    return app


def main() -> None:
    ap = argparse.ArgumentParser(description="NEXORA SaaS backend")
    ap.add_argument("--env", default="config/saas.env")
    args = ap.parse_args()
    load_env_file(ROOT / args.env if not Path(args.env).is_absolute() else args.env)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = Settings.from_env()
    if not (settings.tls_cert and settings.tls_key and settings.tls_cert.exists() and settings.tls_key.exists()):
        raise SystemExit("TLS certificate/key missing — refusing to start in plaintext. Run: python scripts/setup_dev.py")
    import uvicorn
    log.info("NEXORA SaaS listening on https://%s:%d", settings.host, settings.port)
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, ssl_certfile=str(settings.tls_cert),
                ssl_keyfile=str(settings.tls_key), log_level="warning")


if __name__ == "__main__":
    main()
