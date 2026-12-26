"""A request that finds the database gone is answered 503, never 500.

The database can be away for a few seconds while the vault runs: it is stopped or started again (an update recreates
it before the vault itself, and the vault answers in between), it restarts after a crash, or it refuses connections
for a moment. A request that met it then was answered 500, "An internal error occurred", which reads as a fault of the
vault and asks for no second try, though the next one would have done.

``what_it_means`` tells such an error from any other, by what the driver says: the server closed the connection or
ended it (PostgreSQL's 57P01-57P03, and class 08), it refused one or could not be found, or it is shutting down or
starting up. A statement the database answered with an error of its own is not this.

Two answers, both 503:

* ``AWAY``: nothing was written, so the request may be sent again. It carries the busy reason and the wait
  (Retry-After), which the web app and the link pages read as "nothing was done, ask again after the wait": they send
  a read, a part of an upload or a link's opening again by themselves.
* ``UNSURE``: the request had committed a write before (request_end.wrote_something: also one whose commit was
  itself lost, since the commit is noted as it is sent), or the connection was lost during a COMMIT. Nobody knows then
  what was kept. It says so, and carries neither the busy reason nor a wait, so nothing sends it again by itself.

The log has one line when the database is first found away, with the reason and the first route, and one when it
answers again (``answers_again``, from the pool's checkout), with how many requests were answered 503 meanwhile:
not a line a request. A request that began while it was away can fail only after it answers again (a connection or
a name lookup still waiting); for LATE_SECONDS after, such a failure is the outage that ended, not another. Never the
statement or the driver's own words, which can carry an address."""
import threading
import time

from sqlalchemy import event
from sqlalchemy.pool import Pool

AWAY = "away"
UNSURE = "unsure"

AWAY_SAID = "The vault cannot reach its database right now, so nothing was done. Try again in a moment."
UNSURE_SAID = ("The vault lost its database while it was saving this, and cannot tell whether it was saved. "
               "Look before you try again.")
# The reason of the unsure answer: not busy, so no page sends the request again by itself.
UNSURE_REASON = "database-unsure"
# The wait the away answer asks for: a database that is started again answers within seconds, and the pages ask at
# most a few times (static/js/app.js _fetchWhenFree, upload-link.js, public-link.js).
WAIT_SECONDS = 5

# What PostgreSQL says when it ends a connection or will not take one (SQLSTATE): admin_shutdown, crash_shutdown,
# cannot_connect_now, and the connection_exception class.
_CODES = frozenset({"57P01", "57P02", "57P03", "08000", "08001", "08003", "08004", "08006", "08007"})

# The driver's first line for a connection that was lost or could not be made, which carries no SQLSTATE: what each
# says, and the reason the log line gives for it. psycopg2 and libpq, as seen while a database stopped and started.
_SAID = (
    ("server closed the connection unexpectedly", "the database closed the connection"),
    ("terminating connection due to administrator command", "the database is shutting down"),
    ("the database system is shutting down", "the database is shutting down"),
    ("the database system is starting up", "the database is starting up"),
    ("the database system is in recovery mode", "the database is starting up"),
    ("the database system is not yet accepting connections", "the database is starting up"),
    ("connection refused", "the database refused the connection"),
    ("could not translate host name", "the database's host name is not known"),
    ("name or service not known", "the database's host name is not known"),
    ("no route to host", "the database's host cannot be reached"),
    ("network is unreachable", "the database's host cannot be reached"),
    ("connection timed out", "the connection to the database timed out"),
    ("timeout expired", "the connection to the database timed out"),
    ("could not connect to server", "the database refused the connection"),
    ("connection already closed", "the database closed the connection"),
    ("no connection to the server", "the database closed the connection"),
    ("ssl connection has been closed unexpectedly", "the database closed the connection"),
    ("ssl syscall error", "the database closed the connection"),
    ("could not receive data from server", "the database closed the connection"),
    ("could not send data to server", "the database closed the connection"),
    ("sorry, too many clients already", "the database refused the connection"),
)


def _why(exc):
    """The reason ``exc`` says the database is away, or None. ``exc`` is one error, not its causes."""
    from sqlalchemy import exc as sa
    if isinstance(exc, sa.DisconnectionError):
        return "the database closed the connection"
    if not isinstance(exc, (sa.OperationalError, sa.InterfaceError)):
        return None
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "pgcode", None)
    if code in _CODES:
        return "the database is shutting down" if code.startswith("57P") else "the database closed the connection"
    if code:                    # an answer of the database's own, to a statement it was running
        return None
    first = str(orig if orig is not None else exc).strip().splitlines()
    first = first[0].lower() if first else ""
    for words, reason in _SAID:
        if words in first:
            return reason
    if getattr(exc, "connection_invalidated", False):
        return "the database closed the connection"
    return None


def _during_a_commit(exc) -> bool:
    """Whether ``exc`` was raised while a COMMIT was sent: a lost connection then leaves the outcome unknown."""
    tb = exc.__traceback__
    while tb is not None:
        if tb.tb_frame.f_code.co_name in ("do_commit", "_commit_impl", "do_commit_twophase", "_commit_twophase_impl"):
            return True
        tb = tb.tb_next
    # No statement and a connection that was lost: a commit (or the rollback after one), not a connection refused.
    return getattr(exc, "statement", "") is None and bool(getattr(exc, "connection_invalidated", False))


def errors_of(exc):
    """``exc`` and the errors under it: its cause or its context, theirs, ten deep."""
    seen = 0
    while exc is not None and seen <= 10:
        yield exc
        exc = exc.__cause__ or exc.__context__
        seen += 1


def what_it_means(exc, *, kept_something=False):
    """``(AWAY or UNSURE, reason)`` where ``exc``, or an error under it, says the database is away; None otherwise.
    ``kept_something``: the request has committed a write (request_end.wrote_something)."""
    for error in errors_of(exc):
        reason = _why(error)
        if reason is not None:
            return (UNSURE if kept_something or _during_a_commit(error) else AWAY), reason
    return None


# Longer than a request can still wait on a database that went away: a connection waits 5 s (connect_timeout), and a
# name lookup of the database's host was seen to take up to 15 s while it was gone.
LATE_SECONDS = 20

_lock = threading.Lock()
_away = None        # while away: [when it was found away (monotonic), requests answered 503 since]
_back_at = None     # when it last answered again (monotonic)
_clock = time.monotonic


def note(reason: str, where: str) -> None:
    """A request was answered 503 for the database being away: one line for the first, a count for the rest."""
    global _away
    with _lock:
        if _away is not None:
            _away[1] += 1
            return
        if _back_at is not None and _clock() - _back_at < LATE_SECONDS:
            return                  # late, from the outage that ended: its line was written
        _away = [_clock(), 0]
    print(f"⚠ the database cannot be reached: {reason} (first {where}); requests are answered 503 until it answers "
          "again", flush=True)


@event.listens_for(Pool, "checkout")
def answers_again(*_args) -> None:
    """A connection was taken from the pool, after its ping (pool_pre_ping): the database answers. Ends the outage's
    count. Every pool's: the vault has one."""
    global _away, _back_at
    if _away is None:
        return
    with _lock:
        if _away is None:
            return
        since, more = _away
        _away = None
        _back_at = _clock()
    print(f"✓ the database answers again after {_clock() - since:.1f} s; {more} more requests were answered 503 "
          "meanwhile", flush=True)


def is_away() -> bool:
    return _away is not None
