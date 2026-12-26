"""A list that makes nobody else wait.

The one form of a list that a person can make long and that is answered whole, read in one go: a short one is answered
where it is asked for, as it always was. A longer one is read, put together and written in a thread
(``InOneGo``), on a database session of its own that first asks again who asks and what they may see and then reads
all of it as of one moment, while the event loop answers everybody else. A few such lists at once
are made in a process, one at a time for an account, their rows read a handful at a time under a place in memory that
does not grow with the list, their text counted until the client has taken it, and who gets no turn or no room in time
is told "busy" (``Lists``, app/core/long_lists.py). One that is more than this vault could ever hold is not made
(``TooLong``, the same file).

The files of a folder and the shares are made part by part instead (``WholeList``, the same file), each part in a turn
of its own, so that other long lists come between two parts. A list here keeps its turn until it is made, and in return
needs neither versions of its rows nor a last look.

What a route owes: whatever it reads of its session, its user and its request it reads before it gives the answer back,
inside its own ``try`` where it has one; the functions it gives run in the thread, with the session and the person they
are called with and nothing else of the request's. The answer is the short one's to the letter: both are made of the
same items, and app/core/response_hash_utils.py writes them as they are written at once.
"""
import contextlib
import functools
import itertools
from typing import Callable, Optional

from app.core import forms_in_memory, long_lists, paging

KiB = 1024
MiB = 1024 * KiB
HANDFUL = 200
# What a list read in one statement and kept until it is written takes beside its text: ``long_lists.ROW_TEXT`` a row,
# about, since its rows are no objects. Never more than the smallest vault gives while it is quiet.
KEPT_ALWAYS, KEPT_MOST = 2 * MiB, 24 * MiB


def few(query, page: Optional[paging.Page] = None):
    """(the rows of ``query``, or of its ``page``, where the list is short, else None; how many there are in all, asked
    for a page only). It costs a short list nothing: no more rows are read than it takes to know."""
    most = long_lists.AT_ONCE_ROWS + 1
    if page is None:
        rows, total = query.limit(most).all(), None
    else:
        rows, total = paging.take(query, paging.Page(page.skip, min(page.limit, most)))
    return (rows if len(rows) < most else None), total


def at_most(query, most: int) -> bool:
    """Whether ``query`` gives at most ``most`` rows, counting no more than it takes to know."""
    from sqlalchemy import func
    rows = query.order_by(None).limit(max(most + 1, 0)).subquery()
    return query.session.query(func.count()).select_from(rows).scalar() <= most


def handfuls(query, page: Optional[paging.Page] = None):
    """The rows of ``query``, or of its ``page``, HANDFUL at a time: one statement, whose rows the database keeps until
    they are asked for."""
    if page is not None:
        query = query.offset(page.skip).limit(page.limit)
    return itertools.batched(query.yield_per(HANDFUL), HANDFUL)


def text_of(query, *texts, page: Optional[paging.Page] = None, row: int = long_lists.ROW_TEXT) -> int:
    """The bytes the answer for the rows of ``query`` takes until it is sent, about: ``row`` bytes a row, and ``texts``,
    the columns of it that may be long, as they are stored."""
    from sqlalchemy import func
    if page is not None:
        return page.limit * row
    query = query.order_by(None)
    long = query.with_entities(func.sum(long_lists.bytes_of(*texts))).scalar() if texts else None
    return query.count() * row + int(long or 0)


class InOneGo(long_lists.WholeList):
    """The answer of a list that is too long for the event loop.

    ``let_in(session)``: asks again what let the request in, and gives who asks. It may commit, the others may not.
    ``size(session, who)``: the bytes of the answer, about (``text_of``).
    ``make(session, who)``: (what writes the answer, app/core/response_hash_utils.py; its items, in lists, each let go
    once it is written).
    ``kept``: where all its rows are kept until the last is written, as where only the whole statement gives them in
    their order, how many times the bytes of the answer they take meanwhile; they are rows of columns, no objects.
    ``refusals()``: around each step, what the route makes of an error.
    All raise what the route would. The route closes its own session."""

    def __init__(self, account, let_in: Callable, size: Callable, make: Callable, *, kept: int = 0,
                 refusals: Callable = contextlib.nullcontext, lists: Optional[long_lists.Lists] = None):
        # All of it is read in one moment, so no text can have been made while somebody saw more: there is no view.
        super().__init__(account, let_in, None, None, None, lists=lists, view=long_lists.its_own)
        self._text, self._put, self._kept, self._refusals = size, make, kept, refusals
        self._about = 0

    def _size(self, session) -> int:
        with self._refusals():
            self._about = self._text(session, self._let_in(session))
        if self._most is not None and self._about * max(1, self._kept) > self._most:
            raise long_lists.TooLong(self._too_long)
        return self._about

    async def _make_all(self, out, gone) -> None:
        body, kind = long_lists.PART_BYTES, long_lists.PART_OF_ROWS
        if self._kept:
            body, kind = 0, forms_in_memory.Kind(min(KEPT_ALWAYS + self._about * self._kept, KEPT_MOST), 0)
        make = functools.partial(long_lists._on_its_own_session, self._in_one_go, gone)
        await self._lists.made(make, self._account, body, kind, gone)
        long_lists._go_on(gone)

    def _in_one_go(self, session, gone) -> None:
        with self._refusals():
            who = self._let_in(session)
            with long_lists._one_moment(session):
                self._written, parts = self._put(session, who)
                for items in parts:
                    if long_lists._is_gone(gone):          # nobody waits for the rest
                        break
                    self._written.add(items)
