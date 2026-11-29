"""Work one process of a deployment does at a time: the start's database work, and the background loops.

A deployment may run more than one web process on one database (one per surface, and later more than one for the
user surface). The start's database work (the schema, its migrations, the backfills and the seeds) and every
background loop would then run in each of them, at the same time. Here:

- ``turn(lock)``: whether this process holds ``lock`` for the work in the ``with`` block. On PostgreSQL a
  session-level advisory lock on a connection of its own, across processes and hosts; elsewhere this process's lock
  alone. ``wait=True`` waits its turn (the start's work); without it a process whose turn it is not is told so at
  once, and a loop skips that pass (``run_alone``).
- The schema-ready mark: a process that finishes the start's work records it for its version, with a number that
  goes up at every such start (``mark_ready``). A process that waited for the lock while another did that work for
  the same version finds the number higher than when it began waiting, and skips the work (``done_since``). A process
  that is not to do the work at all waits for the mark of its version instead (``wait_until_ready``), so it never
  runs the schema's DDL while the deployment serves: a no-op ALTER TABLE still takes the table's lock.

The pruner (app/core/retention.py), the notice sender (app/core/owner_notices.py) and the database maintenance
(app/core/background_maintenance.py) take locks of their own the same way.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Optional

from sqlalchemy import text

# Advisory locks, (class, key). The classes other modules use: 0x6170, 0x6372, 0x6978, 0x6f62, 0x7265, 0x5349,
# 0x5350, 0x5354, 0x6976 (the places an invitation from the host counts, app/core/host_accounts.py).
LOCK_CLASS = 0x6273
BOOT = (LOCK_CLASS, 1)               # the start's database work
SESSION_CLEANUP = (LOCK_CLASS, 2)    # the session cleanup loop (app/api/api_server.py)
FILE_EXPIRY = (LOCK_CLASS, 3)        # app/core/file_expiry.py
EXPIRY_REMINDERS = (LOCK_CLASS, 4)   # app/core/expiry_reminders.py

MARK_KEY = "schema_ready"            # the row of system_settings that holds the mark

_local_locks: dict = {}
_local_guard = threading.Lock()


def _local(lock) -> threading.Lock:
    with _local_guard:
        return _local_locks.setdefault(lock, threading.Lock())


def _engine(engine):
    if engine is not None:
        return engine
    from app.core.database import _require_engine
    return _require_engine()


@contextmanager
def turn(lock, *, engine=None, wait: bool = False):
    """True when this process holds ``lock`` for the ``with`` block, False when another holds it (never False with
    ``wait``, which waits its turn)."""
    local = _local(lock)
    if not local.acquire(blocking=wait):
        yield False
        return
    try:
        engine = _engine(engine)
        if engine.dialect.name != "postgresql":
            yield True
            return
        conn = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
        params = {"c": lock[0], "k": lock[1]}
        try:
            if wait:
                conn.execute(text("SELECT pg_advisory_lock(:c, :k)"), params)
                got = True
            else:
                got = bool(conn.execute(text("SELECT pg_try_advisory_lock(:c, :k)"), params).scalar())
            try:
                yield got
            finally:
                if got:
                    try:
                        conn.execute(text("SELECT pg_advisory_unlock(:c, :k)"), params)
                    except Exception:  # noqa: BLE001 -- the connection is dropped below, which ends the lock
                        pass
        finally:
            conn.invalidate()     # never back to the pool: a session lock must not outlive the work
            conn.close()
    finally:
        local.release()


def run_alone(lock, fn, *args, engine=None, **kwargs):
    """``fn(*args, **kwargs)`` when this process holds ``lock`` now; None when another runner is at it."""
    with turn(lock, engine=engine) as mine:
        return fn(*args, **kwargs) if mine else None


def current_mark(*, engine=None) -> Optional[dict]:
    """The schema-ready mark ({"version", "seq"}), or None: none yet, or the database cannot say (a new one has no
    table for it)."""
    try:
        with _engine(engine).connect() as conn:
            row = conn.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": MARK_KEY}).first()
    except Exception:  # noqa: BLE001
        return None
    value = row[0] if row is not None else None
    if isinstance(value, str):
        import json
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return value if isinstance(value, dict) else None


def _seq(mark) -> int:
    try:
        return int((mark or {}).get("seq") or 0)
    except (TypeError, ValueError):
        return 0


def done_since(before: Optional[dict], version: str, *, engine=None) -> bool:
    """Whether another process finished the start's work for ``version`` after ``before`` was read."""
    now = current_mark(engine=engine)
    return bool(now) and now.get("version") == version and _seq(now) > _seq(before)


def mark_ready(version: str, *, engine=None) -> dict:
    """Record that the start's work is done for ``version``. Call it holding the BOOT turn."""
    from sqlalchemy.orm import Session
    from app.core.models import SystemSetting
    mark = {"version": version, "seq": _seq(current_mark(engine=engine)) + 1}
    with Session(bind=_engine(engine)) as db:
        row = db.get(SystemSetting, MARK_KEY)
        if row is None:
            db.add(SystemSetting(key=MARK_KEY, value=mark))
        else:
            row.value = mark
        db.commit()
    return mark


def wait_until_ready(version: str, *, timeout: float, poll: float = 1.0, engine=None) -> bool:
    """Wait until the schema is marked ready for ``version``, at most ``timeout`` seconds. For a process that does
    not do the start's work itself."""
    deadline = time.monotonic() + timeout
    while True:
        mark = current_mark(engine=engine)
        if mark and mark.get("version") == version:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)
