"""The settings store: every write of a row of system_settings, and every read of the general settings (the row
'global').

What holds:

- Every row of system_settings is written here, by ``write`` or ``remove``, in the caller's transaction (it flushes,
  never commits). A write moves the row's ``version`` on by one, in the database's own UPDATE (so two writers under
  the row's lock each count), and sets ``updated_at``.
- The general settings are read here: ``global_settings`` for an ordinary read, ``fresh_global_settings`` for a read
  that must see the row as it is now (under a turn, or holding the row's lock). Each call gives a fresh copy, which
  the caller may change freely.
- A transaction reads the general settings at most once: what it read (or wrote) is kept in the session, for that
  transaction only. After a commit or a rollback (a savepoint's too), the next read asks the database again, and so
  does the first read after a turn is taken (every advisory-lock turn calls ``forget``).
- What a transaction reads after it wrote the row is its own write, not yet committed: it never goes into the
  process's copy.
- The process keeps one copy of the general settings with their stamp (the row's version and ``updated_at``, and the
  database they came from). A transaction that has not read them yet asks the database for the stamp alone; when it
  is the copy's, the copy is used, otherwise the row is read and replaces the copy. So a save in any process is seen
  by the next transaction of every process, with no time window. The stamp is compared for equality, never order: a
  restore that moves the version back still reloads. An earlier release writes the row without the version, but its
  write still changes ``updated_at``, which the stamp compares too. A row with neither is read every time.
- Nothing else is kept: no other row of system_settings, and nothing of any other table.
- Three readers keep what they read for five seconds instead, on purpose: the general API request limits
  (rate_limiter.ApiRateLimitPolicyCache), the login, vault and SFTP throttles (rate_limit_settings), and the
  largest file a request's body may carry before the route reads it (body_limit.LARGEST_FILE_CACHE_SECONDS).
  A save in the same process replaces or drops their copy at once; one in another process is in force
  there within five seconds. A few seconds of the old limits is harmless, and a stamp read would add a
  statement to every rate-limited request and every upload; the upload route holds each file to the limit in
  force at once. Nothing else may keep a window: what people are told of what is recorded
  (app/core/recording_notice.py) is read for each request.
- An object that is not a SQLAlchemy session (a stand-in some callers are given) is asked and written the old way:
  the row by a query of its own, every time, and a new row added or the one found changed.
"""
from __future__ import annotations

import copy
import itertools
import threading
import weakref
from datetime import datetime, timezone

from sqlalchemy import bindparam, delete, event, func, select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

GLOBAL = "global"

_MEMO = "settings_store.global"       # in Session.info: (the root transaction it was read in, the settings)
_WROTE = "settings_store.wrote"       # in Session.info: the root transaction that wrote the row 'global'
_copy_lock = threading.Lock()
_copy = (None, None)                  # the process's copy: (stamp, settings), replaced whole under _copy_lock
_engines = weakref.WeakKeyDictionary()  # each engine's number in this process, never reused
_numbers = itertools.count(1)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_dict(value) -> dict:
    return copy.deepcopy(value) if isinstance(value, dict) else {}


def _model():
    from app.core.models import SystemSetting
    return SystemSetting


# --------------------------------------------------------------------------- the transaction's memo

def _held(db):
    """What this transaction read or wrote of the general settings, or None when it has not."""
    held = db.info.get(_MEMO)
    if held is None:
        return None
    transaction = db.get_transaction()
    return held[1] if transaction is not None and held[0] is transaction else None


def _hold(db, value: dict) -> None:
    transaction = db.get_transaction()
    if transaction is None:
        db.info.pop(_MEMO, None)
    else:
        db.info[_MEMO] = (transaction, value)


def forget(db) -> None:
    """Drop what this transaction holds of the general settings, so its next read asks the database. Called by every
    turn as soon as it is taken: a read under a turn sees the row as it is after the turn's lock, not as it was
    before the wait."""
    info = getattr(db, "info", None)
    if isinstance(info, dict):
        info.pop(_MEMO, None)


def _wrote_here(db) -> bool:
    """Whether this transaction wrote the row 'global': what it reads of it then is its own, not yet committed, and
    never goes into the process's copy."""
    wrote = db.info.get(_WROTE)
    return wrote is not None and wrote is db.get_transaction()


@event.listens_for(Session, "after_soft_rollback")
def _forget_on_rollback(session, previous_transaction):
    """A rollback, a savepoint's too, takes back what the transaction wrote: the next read asks again."""
    session.info.pop(_MEMO, None)


# --------------------------------------------------------------------------- the process's copy

def _database(db):
    """The database a session reads: its engine (two engines may name the same URL, as two in-memory SQLite
    databases do) and its URL."""
    try:
        engine = db.get_bind(_model()).engine
        with _copy_lock:
            number = _engines.get(engine)
            if number is None:
                number = _engines[engine] = next(_numbers)
        return (number, str(engine.url))
    except Exception:  # noqa: BLE001 -- a session with no single database still reads, it only cannot be told apart
        return None


def _stamp_of(database, version, updated_at):
    return (database, version, updated_at)


def _usable(stamp) -> bool:
    return stamp is not None and (stamp[1] is not None or stamp[2] is not None)


def _replace_copy(stamp, value: dict) -> None:
    global _copy
    with _copy_lock:
        _copy = (stamp, value)


def _read_row(db, *, lock: bool = False):
    """(settings, stamp) of the row as it is now; ({}, None) when there is none."""
    model = _model()
    query = (select(model.value, model.version, model.updated_at).where(model.key == GLOBAL)
             .execution_options(populate_existing=True))
    if lock:
        query = query.with_for_update()
    row = db.execute(query).first()
    if row is None:
        return {}, None
    return _as_dict(row[0]), _stamp_of(_database(db), row[1], row[2])


def _through_the_copy(db) -> dict:
    if _wrote_here(db):
        return _read_row(db)[0]
    model = _model()
    found = db.execute(select(model.version, model.updated_at).where(model.key == GLOBAL)).first()
    if found is None:
        return {}
    stamp = _stamp_of(_database(db), found[0], found[1])
    with _copy_lock:
        held_stamp, held_value = _copy
    if _usable(stamp) and held_stamp == stamp:
        return held_value
    value, stamp = _read_row(db)
    if _usable(stamp):
        _replace_copy(stamp, value)
    return value


# --------------------------------------------------------------------------- reads

def _stand_in(db) -> dict:
    """The old way, for an object that is not a session: the row by a query of its own."""
    model = _model()
    row = db.query(model).filter(model.key == GLOBAL).first()
    value = getattr(row, "value", None) if row is not None else None
    return dict(value) if isinstance(value, dict) and value else {}


def global_settings(db) -> dict:
    """The general settings as a plain dict, ``{}`` when there is no row or it holds no dict. A fresh copy on every
    call. Raises what the database raises."""
    if not isinstance(db, Session):
        return _stand_in(db)
    held = _held(db)
    if held is None:
        held = _through_the_copy(db)
        _hold(db, held)
    return copy.deepcopy(held)


def fresh_global_settings(db, *, lock: bool = False) -> dict:
    """The general settings as the row holds them now, past this transaction's memo and the process's copy (which
    both take what is read). For a read under a turn, and, with ``lock``, a read that takes the row's lock until the
    transaction ends (FOR UPDATE)."""
    if not isinstance(db, Session):
        return _stand_in(db)
    value, stamp = _read_row(db, lock=lock)
    if _usable(stamp) and not _wrote_here(db):
        _replace_copy(stamp, value)
    _hold(db, value)
    return copy.deepcopy(value)


def held_for_a_change(db, key: str) -> dict:
    """The row ``key``'s value as it stands now ({} when there is none), the row held until the transaction ends: for a
    save that changes some of what it holds and writes all of it back. Two such saves at once would each write back
    what the other changed."""
    model = _model()
    query = db.query(model).filter(model.key == key)
    if isinstance(db, Session):
        query = query.populate_existing().with_for_update()
    row = query.first()
    return dict(row.value) if row is not None and row.value else {}


# --------------------------------------------------------------------------- writes

def write(db, key: str, value) -> None:
    """Insert or update the row ``key`` in ``db``'s transaction, with ``value`` (a copy is stored); its version moves
    on by one (1 for a new row) and ``updated_at`` is now. Flushes, never commits. A row the session already holds
    (read with its lock, say) is the one updated."""
    model = _model()
    stored = copy.deepcopy(value)
    now = _now()
    if not isinstance(db, Session):
        _stand_in_write(db, model, key, stored, now)
        return
    row = db.get(model, key)
    if row is None:
        db.add(model(key=key, value=stored, version=1, updated_at=now))
    else:
        row.value = stored
        flag_modified(row, "value")
        row.version = func.coalesce(model.version, 0) + 1
        row.updated_at = now
    db.flush()
    if key == GLOBAL:
        db.info[_WROTE] = db.get_transaction()
        _hold(db, _as_dict(value))


def _stand_in_write(db, model, key, stored, now) -> None:
    row = db.query(model).filter(model.key == key).first()
    if row is None:
        db.add(model(key=key, value=stored, version=1, updated_at=now))
    else:
        row.value = stored
        row.version = (getattr(row, "version", None) or 0) + 1
        row.updated_at = now


def remove(db, key: str) -> None:
    """Delete the row ``key`` in ``db``'s transaction, when there is one. Never commits."""
    model = _model()
    db.execute(delete(model).where(model.key == bindparam("k")).execution_options(synchronize_session="fetch"),
               {"k": key})
    if key == GLOBAL and isinstance(db, Session):
        db.info[_WROTE] = db.get_transaction()
        _hold(db, {})
