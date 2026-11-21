"""Database layer. SQLite for the MVP; only the URL changes for PostgreSQL."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    """Naive UTC datetime (stored as such in SQLite)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def make_engine(db_path: Path | str, immediate: bool = True):
    """immediate=True (default): every transaction takes the write lock up front (BEGIN IMMEDIATE) - all writers.
    immediate=False: the READ engine used for GET requests. No explicit BEGIN: each statement runs on its own
    (autocommit), so dashboard reads never queue behind the single SQLite write lock (WAL lets readers run while a
    writer commits). The rare write from a GET (e.g. an access-denied audit row) is a single statement and still
    waits on busy_timeout. Regression: reads used to take the write lock too, so every dashboard request queued
    behind collector ingestion -> multi-second page loads, pool exhaustion and "database is locked"."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False, "timeout": 15})

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _):
        # pysqlite does not emit BEGIN before SAVEPOINT, so a RELEASE of `begin_nested()` would COMMIT on its
        # own and break all-or-nothing transactions (documented SQLAlchemy/pysqlite pitfall). Disable the
        # driver's implicit transaction handling and emit BEGIN IMMEDIATE ourselves (see _begin below).
        dbapi_conn.isolation_level = None
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

    if not immediate:
        return engine

    @event.listens_for(engine, "begin")
    def _begin(conn):
        # IMMEDIATE takes the write lock up front: concurrent writers (ingest requests, maintenance, lifecycle)
        # queue on busy_timeout instead of failing with SQLITE_BUSY when a read snapshot cannot be upgraded.
        # Cost: transactions are serialised — acceptable for the SQLite MVP; revisit with PostgreSQL.
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    return engine


def make_session_factory(engine):
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
