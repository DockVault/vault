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
  the same version finds the number higher than when it began waiting, and skips the work (``done_since``); one that
  could not read the mark before it waited (``read_mark``: UNKNOWN) does the work in its turn. A process
  that is not to do the work at all waits for the mark of its version instead (``wait_until_ready``), so it never
  runs the schema's DDL while the deployment serves: a no-op ALTER TABLE still takes the table's lock.

One thing is not ready for a second web process: in a vault that keeps no addresses (KEEP_NO_ADDRESSES) each would
make the keys of the counts by place for itself, so that every limit by place gives a second set of guesses and a lock
by place holds in one of them only (app/core/addresses.py, "One web process", says what a second one must do first).

The pruner (app/core/retention.py), the notice sender (app/core/owner_notices.py) and the database maintenance
(app/core/background_maintenance.py) take locks of their own the same way.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Optional

from sqlalchemy import text

# Advisory locks, (class, key). Every class the app takes, each in one module; a new lock takes a class not listed
# here, and is added to the list (tests/test_one_at_a_time.py finds every class in app/ and fails on one missing
# here, or on two the same):
#   0x5349  app/core/sign_in_lockout.py       an account's turn at signing in
#   0x5350  app/core/sign_in_lockout.py       a name's turn when it is no account and the cache cannot be reached
#   0x5354  app/core/sign_in_lockout.py       an account's turn at its sessions
#   0x6163  app/core/audit_integrity.py       the writers of the audit log's seals
#   0x6170  app/core/audit_privacy.py         the writer of a version of the recording levels
#   0x6273  app/core/one_at_a_time.py         the start's work and the background loops (below)
#   0x636c  app/core/calls.py                 a person's turn at starting or answering a call
#   0x6372  app/core/compliance_marker.py     the compliance records' marker
#   0x6374  app/core/contacts.py              a pair's turn at their contact and their contact requests
#   0x6476  app/core/default_vault.py         a person's turn at making their default vault
#   0x6762  app/core/rollback_markers.py      a row that stops an earlier release (one key per row)
#   0x6976  app/core/host_accounts.py         the deployment's places (PLAN_MAX_USERS): accounts and invitations
#   0x6978  app/core/background_maintenance.py  the database maintenance
#   0x6b64  app/core/account_limits.py        a person's turn at the devices they registered
#   0x6b63  app/core/kept_chats.py            who is in which conversation, and what a case covers of them (key 1)
#   0x6b63  app/core/kept_calendar.py         who is in which calendar event, and what a case covers of them (key 2)
#   0x6b6c  app/services/key_loss.py          the places for a look at what giving up a key would lose
#   0x6c68  app/core/legal_holds.py           a hold or a case, and the deletions they hold back
#   0x6d76  app/core/upload_link_move.py      an upload link's turn at moving its files into the main vault
#   0x6f62  app/core/owner_notices.py         the notice sender's pass
#   0x6f73  app/core/account_limits.py        a person's turn at what the vaults they own store
#   0x6f75  app/core/account_limits.py        a person's, or an upload link's, turn at the uploads open for them
#   0x706c  app/core/account_limits.py        a person's turn at their public links (note and file links)
#   0x7265  app/core/retention.py             the pruner's pass
#   0x726d  app/core/rooms.py                 the rooms and their guests (PLAN_MAX_ROOMS, the guest maximums), and a room
#   0x7361  app/services/security_monitor.py  a name's turn at its failed sign-ins, in a vault that keeps no addresses
#   0x7362  app/services/vault_service.py     the deployment's stored total of storage
#   0x7443  app/services/auth_service.py      an account's cap on temporary credentials
#   0x7663  app/core/account_limits.py        a person's turn at the vaults they own
#   0x7667  app/core/vault_groups.py          a person's turn at their own groups of vaults
#   0x7a6b  app/core/account_limits.py        the deployment's zero-knowledge vaults (PLAN_MAX_ZK_VAULTS)
LOCK_CLASS = 0x6273
BOOT = (LOCK_CLASS, 1)               # the start's database work
SESSION_CLEANUP = (LOCK_CLASS, 2)    # the session cleanup loop (app/api/api_server.py)
FILE_EXPIRY = (LOCK_CLASS, 3)        # app/core/file_expiry.py
EXPIRY_REMINDERS = (LOCK_CLASS, 4)   # app/core/expiry_reminders.py
DEPARTMENTS = (LOCK_CLASS, 5)        # what lies under what among the departments, and which are there (the same)
ADMIN_ADDRESSES = (LOCK_CLASS, 6)    # the administrators' addresses, and whether people sign in by them (the same)
SHORT_LISTS = (LOCK_CLASS, 7)        # one more in a list that administrators keep and that holds so many: the images
                                     # for mails, the sign-in providers, the detections marked expected (the same)
CALENDAR_REMINDERS = (LOCK_CLASS, 8)  # app/core/calendar_reminders.py

MARK_KEY = "schema_ready"            # the row of system_settings that holds the mark


def take_until_the_end(db, lock) -> None:
    """The turn at ``lock`` in ``db``'s transaction, held until that ends. For a request that looks before it writes:
    whoever does the same meanwhile waits here, and then looks at what this one wrote. PostgreSQL only; elsewhere one
    writer works at a time already."""
    get_bind = getattr(db, "get_bind", None)
    if get_bind is not None and get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": lock[0], "k": lock[1]})
        from app.core import settings_store
        settings_store.forget(db)


def as_it_stands(db, row, *, to_delete=False):
    """``row`` read once more, under the lock that the change of it which follows would take anyway (``to_delete``: its
    deletion); None where another request deleted it since. For a route that looked before it wrote: another request
    may come between the two (app/core/lock_wait.py), and of two that delete or end the same thing at once the second
    would do it, say so and record it once more. Asked right before the change, so no lock comes earlier than it did,
    but before those of what the session holds unsaved: that is written at the commit, after this. What it holds of the
    row itself unsaved is lost."""
    from sqlalchemy import inspect
    there, kind = inspect(row), type(row)
    of_it = [column == value for column, value in zip(there.mapper.primary_key, there.identity)]
    return (db.query(kind).filter(*of_it).populate_existing()
            .with_for_update(of=kind, key_share=not to_delete).first())


def before_a_settings_save(db) -> None:
    """The turns of a save of the general settings, before it is checked and before the row is held: it may name
    departments, one of which is being removed, or let people sign in by address only, while the last administrator
    who has one gives it up. Always both, in this order."""
    take_until_the_end(db, DEPARTMENTS)
    take_until_the_end(db, ADMIN_ADDRESSES)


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
                # Every app connection carries a lock_timeout (app/core/database.py), and it bounds an advisory
                # lock's wait too: a process whose turn came later than that would stop its start. The wait for a
                # turn has none. The setting stays on this connection, which never goes back to the pool (below).
                conn.execute(text("SET lock_timeout = 0"))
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


class _Unknown:
    def __repr__(self):
        return "UNKNOWN"


# What read_mark answers when the mark could not be read, which is not the same as no mark.
UNKNOWN = _Unknown()


def read_mark(*, engine=None):
    """The schema-ready mark ({"version", "seq"}), None when there is none, or UNKNOWN when it could not be read: the
    database did not answer, it has no table for it yet (a new one), or what it holds is no mark."""
    try:
        with _engine(engine).connect() as conn:
            row = conn.execute(text("SELECT value FROM system_settings WHERE key = :k"), {"k": MARK_KEY}).first()
    except Exception:  # noqa: BLE001
        return UNKNOWN
    if row is None:
        return None
    value = row[0]
    if isinstance(value, str):
        import json
        try:
            value = json.loads(value)
        except ValueError:
            return UNKNOWN
    return value if isinstance(value, dict) else UNKNOWN


def current_mark(*, engine=None) -> Optional[dict]:
    """The schema-ready mark ({"version", "seq"}), or None: none yet, or it could not be read (read_mark tells the
    two apart)."""
    mark = read_mark(engine=engine)
    return None if mark is UNKNOWN else mark


def _seq(mark) -> int:
    try:
        return int((mark or {}).get("seq") or 0)
    except (TypeError, ValueError):
        return 0


def done_since(before, version: str, *, engine=None) -> bool:
    """Whether another process finished the start's work for ``version`` after ``before`` (read_mark) was read.
    Never when ``before`` is UNKNOWN: what was there then cannot be told, so the work is done again, not skipped."""
    if before is UNKNOWN:
        return False
    now = current_mark(engine=engine)
    return bool(now) and now.get("version") == version and _seq(now) > _seq(before)


def ready_for(version: str, *, engine=None) -> bool:
    """Whether the schema is marked ready for ``version`` now."""
    mark = current_mark(engine=engine)
    return bool(mark) and mark.get("version") == version


def mark_ready(version: str, *, engine=None) -> dict:
    """Record that the start's work is done for ``version``. Call it holding the BOOT turn."""
    from sqlalchemy.orm import Session
    from app.core import settings_store
    mark = {"version": version, "seq": _seq(current_mark(engine=engine)) + 1}
    with Session(bind=_engine(engine)) as db:
        settings_store.write(db, MARK_KEY, mark)
        db.commit()
    return mark


def wait_until_ready(version: str, *, timeout: float, poll: float = 1.0, engine=None) -> bool:
    """Wait until the schema is marked ready for ``version``, at most ``timeout`` seconds. For a process that does
    not do the start's work itself."""
    deadline = time.monotonic() + timeout
    while True:
        if ready_for(version, engine=engine):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(poll)
