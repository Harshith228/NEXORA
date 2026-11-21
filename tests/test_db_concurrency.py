"""Dashboard reads must not queue behind the SQLite write lock (regression: every GET took BEGIN IMMEDIATE, so
pages waited for collector ingestion -> multi-second loads, pool exhaustion, "database is locked")."""
from __future__ import annotations

import sqlite3
import time

from conftest import login, payload, register, send


def test_dashboard_reads_do_not_wait_for_the_write_lock(client, settings):
    tok = register(client)
    assert send(client, tok, [payload()]).json()["accepted"] == 1
    h = login(client)
    writer = sqlite3.connect(str(settings.db_path), timeout=1, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")                      # another writer (e.g. ingestion) holds the write lock
    try:
        for path in ("/api/v1/sources", "/api/v1/overview", "/api/v1/collectors", "/api/v1/aiops/incidents",
                     "/api/v1/metrics/history?metric=cpu_pct&minutes=15", "/api/v1/auth/me"):
            t0 = time.monotonic()
            r = client.get(path, headers=h)
            assert r.status_code == 200, (path, r.text)
            assert time.monotonic() - t0 < 3, f"{path} waited for the write lock"
    finally:
        writer.execute("ROLLBACK")
        writer.close()


def test_writes_still_take_the_write_lock(client, settings):
    """POST stays all-or-nothing under BEGIN IMMEDIATE: while another writer holds the lock it waits, then succeeds."""
    tok = register(client)
    writer = sqlite3.connect(str(settings.db_path), timeout=1, isolation_level=None, check_same_thread=False)
    writer.execute("BEGIN IMMEDIATE")
    import threading
    threading.Timer(1.0, lambda: (writer.execute("ROLLBACK"), writer.close())).start()
    t0 = time.monotonic()
    r = send(client, tok, [payload()])
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert time.monotonic() - t0 >= 0.8                   # it queued behind the other writer instead of racing it
