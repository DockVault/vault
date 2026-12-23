"""A request that waits for a database lock on the event loop waits alone.

The routes work on synchronous database sessions on the one event loop. A statement that has to wait for a row or a
turn another transaction holds used to hold the loop as well, up to the connection's lock_timeout (5 s), and nobody
was answered meanwhile; and where the holder itself needed the loop to go on (a route that locks a row and then has a
password hashed in a worker thread), nothing could end the wait before the timeout.

``alone(coroutine)`` runs a route so that such a wait pauses only that route. The route runs in a greenlet of its own.
A statement that may take a lock (request_end.may_lock) is sent from a worker thread; the loop stands still for it for
PATIENCE_SECONDS, which is longer than a statement that finds its lock free takes; one that takes longer gives the loop
back until the database answers, and the route goes on from the same place, with the same result or the same error. The
order in which locks are taken, how long a wait may last and what a wait that ran out is answered with do not change.

What this asks of the code: a route may be overtaken by another request at a statement that takes a lock, not only at
an ``await``. So no statement that may lock runs on the loop while the process holds a threading lock another request
on the loop waits for (tests/test_lock_wait.py holds the code to it).

A request that is cancelled while its statement waits is told at its next ``await``, as before: a cancellation raised
out of the statement would have SQLAlchemy throw the connection away, and a ``finally`` that still writes would fail.

Each request that waits holds a connection, and the others need theirs. So at most ``paused_at_most()`` wait at once, a
third of the connections the pool may open, and none that would leave fewer than KEPT_FREE of them: with every transfer
and sign-in running, LOOP_RESERVE connections are left for everything else (app/core/database.py), and the waits take
at most the other half of those. One more has LAST_PATIENCE_SECONDS and is then given up: its statement fails as one
does whose wait ran out (LockWaitGivenUp), and the request is answered busy.

A request that has committed something is never given up, however many wait: it would end half done, with the password
changed and no record of it, say, and its person told that it failed. It holds a connection already, and waits as long
as it did before.

One route can be left out (holds_the_loop). PAUSE_ON_LOCK_WAIT=false turns it off: a route then runs, and waits, as it
did before."""
import asyncio
import functools
from concurrent.futures import ThreadPoolExecutor, wait

import greenlet
import psycopg2.errors
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.core import request_end
from app.core.config import settings
from app.core.database import LOOP_RESERVE, LoopSafeQueuePool, pool_capacity
from app.core.off_loop import its_end as _its_end

PATIENCE_SECONDS = 0.01
LAST_PATIENCE_SECONDS = 0.04    # more, before a statement is refused: it may only be slow
KEPT_FREE = LOOP_RESERVE // 2
GIVEN_UP_AT_ONCE = 8            # so many wait out their last patience at a time without the loop
_paused = 0                     # both changed on the loop only
_given_up = 0


class LockWaitGivenUp(psycopg2.errors.LockNotAvailable):
    """What a statement raises that waited while too many others did: to its route the lock was held for longer than a
    request waits (SQLAlchemy hands it on as an OperationalError, as it does the database's own)."""
    pgcode = "55P03"            # PostgreSQL's lock_not_available


@functools.cache
def paused_at_most() -> int:
    return pool_capacity(settings.max_concurrent_transfers) // 3


@functools.cache
def _threads() -> ThreadPoolExecutor:
    """A thread for every connection, each of which may have a statement that waits, and one for each request that is
    given up: a statement never waits for a thread. They are started as they are needed."""
    return ThreadPoolExecutor(max_workers=pool_capacity(settings.max_concurrent_transfers) + GIVEN_UP_AT_ONCE,
                              thread_name_prefix="lock-wait")


class _Route(greenlet.greenlet):
    """The greenlet one route runs in."""


def _steps(coroutine):
    """What drives ``coroutine`` inside its greenlet: hands out what it awaits, and gives it back what came of it."""
    driver = greenlet.getcurrent().parent
    value = error = None
    while True:
        try:
            awaited = coroutine.send(value) if error is None else coroutine.throw(error)
        except StopIteration as done:
            return done.value
        value, error = driver.switch((None, awaited))


class _Alone:
    def __init__(self, coroutine):
        self.coroutine = coroutine

    def __await__(self):
        route = _Route(_steps, greenlet.getcurrent())
        route.gr_context = greenlet.getcurrent().gr_context
        cancelled = None        # while a statement ran: the route hears of it at its next await, or its end does
        try:
            out = route.switch(self.coroutine)
            while not route.dead:
                sent, awaited = out
                value = error = None
                try:
                    if sent is not None:
                        yield from _its_end(sent).__await__()
                    elif cancelled is None:
                        value = yield awaited
                    else:
                        said, cancelled = cancelled, None
                        if awaited is None or not awaited.cancel(*said.args[:1]):
                            raise said
                        value = yield awaited       # as a task does it: what the route waits for is cancelled too
                except BaseException as failed:  # noqa: BLE001 -- the route gets it, where it waits
                    if sent is None:
                        error = failed
                    elif isinstance(failed, asyncio.CancelledError):
                        cancelled = failed          # the statement's own error is read from ``sent``
                    elif isinstance(failed, GeneratorExit):
                        return route.throw(failed)  # nobody drives this request any more: its route ends here
                out = route.switch((value, error))
            return out
        finally:
            if cancelled is not None:
                raise cancelled


async def alone(coroutine):
    """What ``coroutine``, a route, returns or raises, with its waits for a lock its own."""
    return await (_Alone(coroutine) if settings.pause_on_lock_wait else coroutine)


def holds_the_loop(endpoint):
    """Mark ``endpoint``, a route that is ``async``: it waits for its locks with the loop standing still, as every
    route does with PAUSE_ON_LOCK_WAIT=false. For a route that looks and then writes, whose other requests must not
    come between the two, until it takes a turn for that. It holds everybody up for as long as it waits, and what it
    waits for may itself wait for the loop: take a turn instead wherever one can be taken."""
    endpoint.holds_the_loop = True
    return endpoint


def _in_time(sent, seconds=PATIENCE_SECONDS) -> bool:
    """Whether the statement ended while the loop stood still for it."""
    return bool(wait((sent,), seconds).done)


def _short(pool) -> bool:
    """Whether one more waiting request would take a connection the others need."""
    return isinstance(pool, LoopSafeQueuePool) and pool.left() < KEPT_FREE


def _cancel(cursor) -> None:
    """End the statement the database still works on for ``cursor``."""
    cursor.connection.cancel()


def _last_patience(sent, cursor) -> None:
    """Wait for the statement ``sent`` a little longer, then end it. In a thread, or with the loop standing still."""
    if not _in_time(sent, LAST_PATIENCE_SECONDS):
        _cancel(cursor)
        wait((sent,))


def _pause(route, running, sent, cursor) -> None:
    """Let the loop go on while ``running`` works. Where nobody drives the request any more (the server stops), its
    route ends here, and what that does next closes the connection: the statement ``sent`` is ended first, because a
    connection closed under a thread that still uses it takes the whole process down on some databases."""
    try:
        route.parent.switch((running, None))
    except BaseException:
        try:
            _cancel(cursor)
        except Exception:  # noqa: BLE001 -- the connection is lost, and the statement ends with it
            pass
        wait((sent, running))
        raise


def _was_ended(error) -> bool:
    return getattr(error, "pgcode", None) == "57014"        # PostgreSQL's query_canceled


def _send(run, statement, parameters, pool) -> bool:
    """Whether ``run(statement, parameters)`` was run here, off the loop: in a route on the loop, for a statement that
    may lock. Raises what it raised, or LockWaitGivenUp."""
    global _paused, _given_up
    route = greenlet.getcurrent()
    if not isinstance(route, _Route) or not request_end.may_lock(statement):
        return False
    sent = _threads().submit(run, statement, parameters)
    if _in_time(sent):
        sent.result()
    elif request_end.has_kept_something() or _paused < paused_at_most() and not _short(pool):
        _paused += 1
        try:
            _pause(route, sent, sent, run.__self__)
        finally:
            _paused -= 1
        sent.result()
    else:
        if _given_up < GIVEN_UP_AT_ONCE and not _short(pool):
            _given_up += 1
            try:
                _pause(route, _threads().submit(_last_patience, sent, run.__self__), sent, run.__self__)
            finally:
                _given_up -= 1
        else:
            _last_patience(sent, run.__self__)
        if _was_ended(sent.exception()):
            raise LockWaitGivenUp("too many requests wait for a lock already")
        sent.result()               # it got its lock just before it was to end, or failed by itself
    return True


# SQLAlchemy runs the statement itself unless a listener says it did.
@event.listens_for(Engine, "do_execute")
def _execute(cursor, statement, parameters, context):
    return _send(cursor.execute, statement, parameters, context.engine.pool) or None


@event.listens_for(Engine, "do_executemany")
def _execute_many(cursor, statement, parameters, context):
    return _send(cursor.executemany, statement, parameters, context.engine.pool) or None
