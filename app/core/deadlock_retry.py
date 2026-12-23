"""A route's whole transaction, run again when PostgreSQL ends it as the victim of a deadlock (40P01).

Two transactions that take the same rows in opposite orders wait for each other; PostgreSQL ends one of them
(deadlock_detected) and the other goes on. The house order of locks (app/services/sign_in.py, "The order of the
locks") keeps the vault's own writes from meeting so, but a route cannot rule out every other writer. The one
ended wrote nothing: its transaction is rolled back whole. So the route runs it again from the start, after a short
random wait, so the two do not meet the same way again, and answers busy (503 with Retry-After, which the page tries
again later) only once it has been ended ``TRIES`` times in a row.

``work()`` is the whole transaction, reads included: everything it read before the deadlock is gone with the
rollback, and a rerun reads again. It commits itself. What must happen once the change is in the database (a
mail, a notice, a push, an audit row) is queued with app/core/after_commit.py inside it: a rollback drops what it
queued, so a rerun repeats none of it, and only the commit that lands hands it on.

Any other error, a lock wait that ran out (55P03) included, is not this module's: it is raised as it was.
"""

from __future__ import annotations

import random
import time
from typing import Callable, TypeVar

DEADLOCK_DETECTED = "40P01"
# How many times a transaction runs before the route answers busy: the first run and two reruns.
TRIES = 3
# The random wait before a rerun, in seconds: between these, times the number of the rerun.
WAIT_LOW, WAIT_HIGH = 0.02, 0.1

T = TypeVar("T")


class DeadlockedTooOften(Exception):
    """The transaction was ended as a deadlock's victim ``TRIES`` times in a row: the route answers busy."""


def is_deadlock(exc: BaseException) -> bool:
    return getattr(getattr(exc, "orig", None), "pgcode", None) == DEADLOCK_DETECTED


def run(db, work: Callable[[], T], *, tries: int = TRIES, sleep: Callable[[float], None] = time.sleep) -> T:
    """``work()``, run again on ``db`` after each deadlock that ended it, at most ``tries`` times in all."""
    from sqlalchemy.exc import DBAPIError
    for attempt in range(1, tries + 1):
        try:
            return work()
        except DBAPIError as exc:
            if not is_deadlock(exc):
                raise
            db.rollback()
            if attempt == tries:
                raise DeadlockedTooOften() from exc
            sleep(random.uniform(WAIT_LOW, WAIT_HIGH) * attempt)
    raise AssertionError("unreachable")  # pragma: no cover
