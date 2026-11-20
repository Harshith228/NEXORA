"""Alembic environment for the NEXORA SaaS database (SQLite now; SQLAlchemy keeps PostgreSQL possible later).

`render_as_batch=True` makes ALTER operations work on SQLite (copy-and-move table strategy).
The application passes an open connection through `config.attributes["connection"]`; the CLI builds one
from SAAS_DB_PATH.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from alembic import context
from sqlalchemy import create_engine

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from saas_backend.database.db import Base  # noqa: E402
import saas_backend.models.models  # noqa: E402,F401  (register all tables on Base.metadata)

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    url = config.get_main_option("sqlalchemy.url")
    if url:
        return url
    from shared.envfile import load_env_file
    env = ROOT / "config" / "saas.env"
    if env.exists():
        load_env_file(env)
    db = Path(os.environ.get("SAAS_DB_PATH", "data/saas/saas.db"))
    return f"sqlite:///{db if db.is_absolute() else ROOT / db}"


def _run(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True,
                      compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    conn = config.attributes.get("connection")
    if conn is not None:
        _run(conn)
        return
    engine = create_engine(_url())
    with engine.begin() as connection:
        _run(connection)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
