"""A request that ends holds no lock when the event loop goes on to the next one.

The web server answers every request on one event loop, and most routes work on a synchronous database session there.
A route that takes a lock (a row FOR UPDATE, a turn, a row it wrote) keeps it until its transaction ends. Many routes
refuse after that, by raising, and the session's own end came too late: the framework closes it in a worker thread
(get_db), after it has given the loop back, and for an answer after it has sent it. The next request that wanted the
same lock began on the loop in between, and waited for it there, up to the connection's lock_timeout (5 s). While it
waited the loop did nothing else: the thread that would have let the lock go was not even started, and nobody was
answered. Eight equal requests of one person that were refused held everybody up for half a minute.

So the transaction ends where the route ends. app/api/route.py calls ``let_go`` as the first thing after a route,
however it ended: an answer (made by then, whatever rows it was made of), any error, a cancellation. What a route wants
kept it has committed: nothing committed it after this before either, since closing a session rolls it back.

``of_the_request`` notes the session get_db makes for the request that is being answered. A session that a route opens
for itself is not noted: it closes that where it uses it, and a task it started may still be using one of its own.

The connections go back there too (``give_back``). The framework closes a request's session after its answer was sent,
and an answer waits for its reader, while everybody shares the connections of the pool. An answer that is made while it
is sent (a file, an export) may still need its session and keeps it. A refusal that is raised is sent after the
framework has closed the session.

``let_go`` ends only a transaction that may hold a lock.
``may_lock`` says which statements may: everything but a plain read. Some that it takes for one can lock too (SELECT ...
INTO, lo_unlink, a second statement after a semicolon, SET CONSTRAINTS); the vault sends none of them."""
import re
import weakref
from contextvars import ContextVar
from functools import lru_cache

from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

_sessions: ContextVar = ContextVar("sessions_of_the_request", default=None)
# A write committed while the request is answered (rows inserted, changed or deleted; not a lock taken), by any session
# of its own (get_db's, one a route opens for itself), on the loop or in the route's thread, which shares the
# request's context: a list that is appended to.
_writes: ContextVar = ContextVar("writes_of_the_request", default=None)
_ON = "transaction_on"          # in Session.info: the connection of the session's transaction
_LOCKS = "may_hold_a_lock"      # in Connection.info: a statement that may lock ran in the open transaction
_WHOSE = "session"              # there too: a weak reference to the session of the transaction
_KEPT = "committed_a_write"     # in Session.info
_WROTE = "wrote"                # in Connection.info: a statement that changes rows ran in the open transaction

_READS = re.compile(r"\s*(SELECT|SHOW|SET|SAVEPOINT|RELEASE|ROLLBACK)\b", re.IGNORECASE)
_LOCKING_READ = re.compile(r"\bFOR\s+(NO\s+KEY\s+)?(UPDATE|(KEY\s+)?SHARE)\b|\bpg_(try_)?advisory", re.IGNORECASE)


@lru_cache(maxsize=4096)
def may_lock(statement: str) -> bool:
    return not _READS.match(statement) or _LOCKING_READ.search(statement) is not None


@event.listens_for(Engine, "before_cursor_execute")
def _note_a_lock(conn, cursor, statement, parameters, context, executemany):
    if may_lock(statement):
        conn.info[_LOCKS] = True
        if not _READS.match(statement):
            conn.info[_WROTE] = True


@event.listens_for(Engine, "rollback")
def _forget_the_locks(conn):
    if not conn.invalidated:            # a lost connection took its notes with it, and asking for them raises
        conn.info.pop(_LOCKS, None)
        conn.info.pop(_WROTE, None)


@event.listens_for(Engine, "commit")
def _note_what_is_kept(conn):
    if conn.invalidated:
        return
    if conn.info.pop(_WROTE, None):
        writes = _writes.get()
        if writes is not None:
            writes.append(True)
    if conn.info.pop(_LOCKS, None):
        session = conn.info.get(_WHOSE, lambda: None)()
        if session is not None:
            session.info[_KEPT] = True


@event.listens_for(Session, "after_begin")
def _note_the_connection(session, transaction, connection):
    session.info[_ON] = connection
    connection.info[_WHOSE] = weakref.ref(session)


def begin():
    """Begin to note the sessions of the request being answered."""
    _sessions.set([])
    _writes.set([])


def of_the_request(db) -> None:
    """Note ``db`` as the request's own session, where a request is being answered."""
    noted = _sessions.get()
    if noted is not None:
        noted.append(db)


def holds_a_lock(db) -> bool:
    """Whether ``db`` has an open transaction that may hold a lock."""
    on = db.info.get(_ON)
    return on is not None and not (on.closed or on.invalidated) and on.in_transaction() and _LOCKS in on.info


def noted() -> list:
    """The sessions of the request being answered, and those it still opens."""
    return _sessions.get() or []


def has_kept_something() -> bool:
    """Whether the request being answered has committed something, on the loop or in a thread."""
    return any(_KEPT in db.info for db in noted())


def wrote_something() -> bool:
    """Whether the request being answered has committed a change of rows, by any session it opened (or sent the COMMIT
    of one: the note is made as the COMMIT is sent, before the database has answered it). A lock it took and let go
    is not one."""
    return bool(_writes.get())


def give_back() -> None:
    """Close the sessions of the request being answered: nothing asks the database for it any more. Never raises: a
    connection that cannot roll back is gone from the pool."""
    for db in noted():
        try:
            db.close()
        except Exception:  # noqa: BLE001 -- the answer is made, and it does not depend on this
            pass


def let_go(sessions=None) -> None:
    """End the transactions of the request's sessions (``sessions``, or those of the request being answered) that may
    hold a lock. Never raises: a connection that cannot roll back is gone, and its locks with it."""
    for db in noted() if sessions is None else sessions:
        try:
            if holds_a_lock(db):
                db.rollback()
        except Exception:  # noqa: BLE001 -- the route's own answer or error is what the request ends with
            pass
