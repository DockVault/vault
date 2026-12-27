"""Lists of long texts (a person's notes, the notes sent to them, their note links), answered a part at a time.

The memory such a list takes is that of a part of it, however long it is. Its rows are asked for first, each only with
the length of its texts, which the database knows without reading them:

- a **short** list (SHORT_BYTES of text, SHORT_ROWS rows) is answered as it always was;
- a longer one goes out in parts of PART_BYTES (one text that is longer is a part of its own). Each part is read,
  decrypted and written as JSON in a thread, on a database session of its own that is closed before the part is sent,
  and the next one is read when the client has taken this one.

The answer is the same, whole and to the letter, whichever way it goes: a client sees no difference, and no note is
left out of a list that says nothing of it. Only a row that left the list while it is on its way may be missing. A part
is sent before the next one is read and cannot be made again, so this holds for rows that keep their id for as long as
they exist: one that is replaced by another with a new id would be in no part, though it was there all the time. Lists
of such rows are sent whole (``WholeList``). Where a part cannot be read, the answer breaks off and is no whole JSON, so
it can never be taken for the whole list.

What it takes, and what keeps anybody from taking it all:

- a part is made under a place in the memory that everything held whole shares (app/core/forms_in_memory.py), one part
  at a time in a process, and the place is given back once the part is written: a moment, however slowly the client
  reads. So nobody who reads slowly keeps the places from others, nor from a note or a file that comes in. A part is
  mostly work, and the threads of a process share one interpreter: several at once would bring no more lists and keep
  the event loop from everybody else. The next ones stand ready in their threads (``ready_for``), each with its place,
  one for an account, and one of them is begun when the event loop has come round once since the last was made: all that
  waited for the loop has had its turn then, and the next list does not wait for the many rounds a request takes;
- how long a list is is asked in a line of its own (``counted_together``), as that is short and makes no text: nobody
  waits for all the lists that are made to have theirs counted;
- what was made and waits for its client is counted apart (``Lists.going_out``): all together TOGETHER bytes, one
  account ONE_ACCOUNT of them and at most OPEN_OF_ONE answers. One answer that is larger than ONE_ACCOUNT goes beside
  the others, counted as that much, one such at a time: so nobody's keeps everybody else's out. Of those that fit, the
  next is the one whose account has fewest on their way, then the one whose last turn is longest ago. For one that has
  waited KEPT_AFTER_SECONDS the room that comes free is kept, so that small ones do not pass a longer one for ever;
- it is counted as it is written: a part whose text is longer in the answer than it is stored is let
  go, waits for the room it really takes, and is made again;
- a client that takes nothing for STILL_SECONDS loses the connection, as one that is gone. It is handed TAKEN_BYTES at
  a time, so that a slow line is not taken for one that stands still. One that takes too little loses it when somebody
  else waits for room: after SLOW_AFTER_SECONDS, less than SLOW_BYTES_A_SECOND over the last SLOW_WINDOW_SECONDS, or
  than the whole of a large one needs to be through in LARGE_THROUGH_SECONDS. All of these are seconds in which the
  server waited for the client. As many of them go as the one who waits needs, the slowest first. The log says that
  in a line, and then in one a minute (``_PutOut``): it is no failure, and nobody can fill the log with it;
- whoever is signed out or switched off meanwhile gets no further part: the answer breaks off. So it does when what
  decides who sees what of the rows became another (``view``).

A list that waits WAIT_SECONDS for its room, for its turn or for a place in memory is answered busy (hash_slots.Busy:
503 with Retry-After and the reason "busy") before its first byte, and the page asks again. While it waits it holds no
database connection, no thread and no list of rows. One whose client has left waits no longer. One that stands ready
has a thread and its place, but no connection either, and waits as long at most for the part that is made.
"""
import asyncio
import collections
import contextlib
import functools
import json
import logging
import threading
import time
from typing import Callable, List, Optional, Sequence, Tuple

from fastapi import HTTPException
from sqlalchemy import String, literal_column
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.sql.functions import FunctionElement
from starlette.responses import Response

from app.core import forms_in_memory, hash_slots, off_loop

logger = logging.getLogger("uvicorn.error")
KiB = 1024
SHORT_BYTES = 256 * KiB
SHORT_ROWS = 1000
PART_BYTES = 512 * KiB
PART_ROWS = 500
# What making a part takes beside its texts, as they are stored.
LISTED = forms_in_memory.Kind(1024 * KiB, 5)
MAKING_TRIES = 3                                         # waits for a place in the middle of an answer
PIECE_BYTES = 256 * KiB
TAKEN_BYTES = 32 * KiB
HANDED_AT_ONCE = 512 * KiB
TOGETHER = 16 * 1024 * KiB
ONE_ACCOUNT = 4 * 1024 * KiB
OPEN_OF_ONE = 3                                          # a page asks for its three lists at once
NOT_SIGNED_IN = TOGETHER // 2                            # of TOGETHER, for all lists of links' visitors (Visitor)
MOST_WAITING_OF_ONE = 16
MOST_VISITORS_WAITING = 32                               # in the line for room: of all links, from however many places
WAIT_SECONDS = 20.0
KEPT_AFTER_SECONDS = 5.0                                 # so long small ones may pass a longer one (Lists._next)
# How many parts have their turn at once in a vault that may use so much memory, the one that is made among them; in a
# smaller one it is one. And how long the next one waits at most for the event loop to come round.
READY = ((1024 * 1024 * KiB, 4), (512 * 1024 * KiB, 2))
ROUND_SECONDS = 3.0
# How many lists are asked at once how long they are, in a vault that may use COUNTED_TOGETHER_FROM bytes; in a smaller
# one it is one. Such a question is one short statement, on a connection of its own.
COUNTED_TOGETHER = 2
COUNTED_TOGETHER_FROM = 512 * 1024 * KiB
STILL_SECONDS = 60.0
SLOW_BYTES_A_SECOND = 64 * KiB
SLOW_AFTER_SECONDS = 30.0
SLOW_WINDOW_SECONDS = 10.0
LARGE_THROUGH_SECONDS = 60.0
_REMEMBERED = 256                                        # accounts of which the last turn is known, the latest
# Of one look at a client that is waited for at most this much counts: one that took longer was held up by the server.
COUNTED_AT_ONCE = 2.0
_LOOK_SECONDS = 1.0
_LOOK_AGAIN_SECONDS = 0.25
SAY_AGAIN_SECONDS = 60.0
_clock = time.monotonic

Sized = Sequence[Tuple[object, Optional[int]]]          # (a row's id, the bytes of its texts as they are stored)


def is_short(rows: Sized) -> bool:
    return len(rows) <= SHORT_ROWS and sum(size or 0 for _, size in rows) <= SHORT_BYTES


def parts_of(rows: Sized) -> List[Tuple[list, int]]:
    """The rows in parts, in their order: (the ids, the bytes) of each."""
    parts, ids, size = [], [], 0
    for one, its in rows:
        its = its or 0
        if ids and (size + its > PART_BYTES or len(ids) >= PART_ROWS):
            parts.append((ids, size))
            ids, size = [], 0
        ids.append(one)
        size += its
    if ids:
        parts.append((ids, size))
    return parts


def _json(value) -> bytes:
    """As the server's other answers are written (starlette's JSONResponse)."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def ready_for(limit: Optional[int]) -> int:
    """How many parts have their turn at once with ``limit`` bytes for the vault (None: unknown, the most)."""
    if limit is None:
        return READY[0][1]
    return next((many for least, many in READY if limit >= least), 1)


def counted_together(limit: Optional[int]) -> int:
    """How many lists are counted at once with ``limit`` bytes for the vault (None: unknown, the most)."""
    return COUNTED_TOGETHER if limit is None or limit >= COUNTED_TOGETHER_FROM else 1


class Visitor(str):
    """The account of somebody who is not signed in: a link, and the address it is opened from. All of them together
    stand in the lines as one account does and have a part of the room, so those who are signed in keep the rest."""


def _whose(account: str) -> str:
    return "visitors" if isinstance(account, Visitor) else account


class Never(hash_slots.Busy):
    """No place in memory, nor would one come with nothing else here."""


class TooSlow(ConnectionError):
    """The client took too little of its answer for too long and loses its connection. Raised, for that is how the
    server learns that an answer broke off."""


class _PutOut:
    """What the log says of them: a line of the first one, and then each minute how many more there were."""

    def __init__(self):
        self._more, self._loop = 0, None                 # the loop on which the minute runs, if one does

    def one(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is loop:
            self._more += 1
            return
        self._more = 0
        logger.info("A client took a long answer too slowly and lost its connection. If there are more, the next line "
                    "about them comes in a minute.")
        self._a_minute(loop)

    def _a_minute(self, loop) -> None:
        self._loop = loop
        loop.call_later(SAY_AGAIN_SECONDS, self._over, loop)

    def _over(self, loop) -> None:
        more, self._more, self._loop = self._more, 0, None
        if more:
            logger.info("Clients that took a long answer too slowly and lost their connection in the last minute: %d.",
                        more)
            self._a_minute(loop)


_put_out = _PutOut()


class NotForTheSlow(logging.Filter):
    """On the web server's error log, which writes every exception that ends an answer as a failure of the application,
    with its whole traceback: TooSlow is none (``_PutOut`` says it). Everything else is written as ever."""

    def filter(self, record):  # noqa: A003
        return not (isinstance(record.exc_info, tuple) and isinstance(record.exc_info[1], TooSlow))


class GoingOut:
    """An answer of ``account`` on its way, which holds ``size`` bytes until its client has taken them."""

    def __init__(self, owner: "Lists", account: str, size: int):
        self._owner, self.account, self.size = owner, account, size
        self._least = max(SLOW_BYTES_A_SECOND, size / LARGE_THROUGH_SECONDS if size > ONE_ACCOUNT else 0)
        self._waited, self._sent = 0.0, 0
        self._marks = collections.deque([(0.0, 0)])      # after how many seconds, how much was taken: the last window

    def holds(self, size: int) -> None:
        """It holds ``size`` now: less as pieces are taken and let go, or another part's."""
        self.size = size
        self._owner._wake()

    async def taken(self, send, message: dict) -> None:
        """Send ``message``, TAKEN_BYTES at a time, and wait until the client takes it, however long it does while it
        goes on taking. One task hands out all of it: one for each bit is a turn of the event loop more for each."""
        starts = collections.deque(range(0, len(message.get("body", b"")), TAKEN_BYTES) or (0,))
        going, still, had = asyncio.ensure_future(self._hand_out(send, message, starts)), 0.0, self._sent
        try:
            while not going.done():
                since = _clock()
                await asyncio.wait({going}, timeout=_LOOK_SECONDS)
                seconds = min(_clock() - since, COUNTED_AT_ONCE)
                self._waited += seconds
                still, had = still + seconds if self._sent == had else 0.0, self._sent
                self._mark()
                if not going.done() and (still >= STILL_SECONDS or self._gives_way()):
                    _put_out.one()
                    raise TooSlow("a long answer was taken too slowly")
        finally:
            starts.clear()                                 # no further bit, whatever becomes of the one under way
            if not going.done():
                going.cancel()
                await asyncio.wait({going}, timeout=_LOOK_SECONDS)
            if going.done() and not going.cancelled():
                going.exception()                          # looked at, also where something else ended the wait
        going.result()

    async def _hand_out(self, send, message: dict, starts) -> None:
        body, at_once = message.get("body", b""), 0
        while starts:
            at = starts.popleft()
            bit = body[at:at + TAKEN_BYTES]
            await send({**message, "body": bit, "more_body": bool(starts) or message.get("more_body", False)} if body
                       else message)
            self._sent += len(bit)
            at_once += len(bit)
            if at_once >= HANDED_AT_ONCE:                  # a fast line takes all of it: the others get their turn
                at_once = 0
                await asyncio.sleep(0)

    def _mark(self) -> None:
        while len(self._marks) > 1 and self._marks[1][0] <= self._waited - SLOW_WINDOW_SECONDS:
            self._marks.popleft()
        if self._waited - self._marks[-1][0] >= 1.0:
            self._marks.append((self._waited, self._sent))

    def pace(self) -> float:
        """The bytes a second its client took lately."""
        at, had = self._marks[0]
        return (self._sent - had) / max(self._waited - at, 0.001)

    def is_slow(self) -> bool:
        return self._waited >= SLOW_AFTER_SECONDS and self.pace() < self._least

    def _gives_way(self) -> bool:
        """Whether it keeps somebody else waiting for a client that hardly takes anything."""
        return self.is_slow() and self._owner.others_wait_for(self)

    async def grows_to(self, size: int, gone=None) -> None:
        """Waits for room for ``size`` instead of what it has, and keeps nothing meanwhile. Busy as at the start."""
        self._owner._out.remove(self)
        self._owner._wake()
        await self._owner._room(self.account, size, gone, it_had=True)
        self.size = size
        self._owner._out.append(self)


class Lists:
    """The long answers of one server process that are on their way. Used on its event loop alone."""

    def __init__(self, places: Optional[Callable[[], forms_in_memory.FormsInMemory]] = None):
        self._places = places or forms_in_memory.forms
        limit = hash_slots.turns().limit
        self._making = asyncio.Semaphore(ready_for(limit))
        self._counting = asyncio.Semaphore(counted_together(limit))
        self._at_work = threading.Lock()                 # held in the thread that makes a part, and nowhere else
        self._came_round = threading.Event()             # the event loop, since the last part was made
        self._came_round.set()
        self._visitors = asyncio.Lock()                  # one of them alone stands in the line for it
        self._makers = {}                                # account -> [its own turn, how many wait for it or have it]
        self._out: List[GoingOut] = []
        self._line: List[tuple] = []                     # (account, size, its event, since when), in the order they came
        self._served = collections.OrderedDict()         # account -> the count of its last turn
        self._turns = 0

    def _of(self, account: str) -> List[GoingOut]:
        return [out for out in self._out if account in (out.account, _whose(out.account))]

    def _its_account_lets(self, account: str, size: int) -> bool:
        mine = self._of(account)
        return not mine or (len(mine) < OPEN_OF_ONE and sum(out.size for out in mine) + size <= ONE_ACCOUNT)

    def _fits(self, account: str, size: int, without: Sequence[GoingOut] = (), beside: Sequence[tuple] = ()) -> bool:
        """Whether there is room for ``size`` more of ``account``, ``without`` some of those that are on their way, and
        ``beside`` others that are not yet ((whether of a visitor, the size) of each). Of
        the large ones there is one at a time, and beside it one of a visitor where this vault can hold both."""
        out = [*beside, *((isinstance(one.account, Visitor), one.size) for one in self._out if one not in without)]
        visitor = isinstance(account, Visitor)
        if size > ONE_ACCOUNT:
            large = [(theirs, one) for theirs, one in out if one > ONE_ACCOUNT]
            if any(theirs == visitor for theirs, _ in large):
                return False
            if large and (most := most_at_once()) is not None and size + sum(one for _, one in large) > most:
                return False
        if visitor and sum(min(one, ONE_ACCOUNT) for theirs, one in [*out, (True, size)] if theirs) > NOT_SIGNED_IN:
            return False
        return sum(min(one, ONE_ACCOUNT) for _, one in [*out, (visitor, size)]) <= TOGETHER

    def _next(self) -> Optional[tuple]:
        """Whose turn it is, of those there is room for: ``min`` keeps the first to come among equals. The first of those
        that have waited KEPT_AFTER_SECONDS has the room kept that comes free: of the others only who fits beside it goes.
        Otherwise the small ones would take it each time, and a longer one would never have enough."""
        may, now = [me for me in self._line if self._its_account_lets(me[0], me[1])], _clock()
        kept = next((me for me in may if now - me[3] >= KEPT_AFTER_SECONDS and self._small_ones_keep_out(me)), None)
        beside = [] if kept is None else [(isinstance(kept[0], Visitor), kept[1])]
        return min((me for me in may if self._fits(me[0], me[1], beside=[] if me is kept else beside)),
                   default=None, key=lambda me: [at for one in (_whose(me[0]), me[0])
                                                 for at in (len(self._of(one)), self._served.get(one, 0))])

    def _small_ones_keep_out(self, me: tuple) -> bool:
        """Whether ``me`` waits only for room that small ones have. Not where another large one is in its way, nor where
        visitors have all that is for them: no room of those who are signed in is kept for one more of these."""
        visitor = isinstance(me[0], Visitor)
        return self._fits(me[0], me[1], [one for one in self._out if one.size <= ONE_ACCOUNT
                                         and not (visitor and isinstance(one.account, Visitor))])

    def others_wait_for(self, out: GoingOut) -> bool:
        """Whether somebody else waits for whom ``out`` has to go."""
        return any(out in self._to_go_for(account, size) for account, size, *_ in self._line
                   if self._its_account_lets(account, size))

    def _to_go_for(self, account: str, size: int) -> List[GoingOut]:
        """Those that have to go for ``account`` to have room for ``size``: of the others' that are taken too slowly
        the slowest, and no more than it needs. None where all of them would not do, and for a visitor none of somebody
        who is signed in."""
        slow, go = sorted((one for one in self._out if one.account != account and one.is_slow()
                           and (isinstance(one.account, Visitor) or not isinstance(account, Visitor))),
                          key=GoingOut.pace), []
        while slow and not self._fits(account, size, go):
            go.append(slow.pop(0))
        if not self._fits(account, size, go):
            return []
        for one in go[::-1]:                             # a larger one that came after it may do alone
            without_it = [other for other in go if other is not one]
            if self._fits(account, size, without_it):
                go = without_it
        return go

    def _served_now(self, account: str) -> None:
        self._turns += 1
        for one in (account, _whose(account)):
            self._served[one] = self._turns
            self._served.move_to_end(one)
        while len(self._served) > _REMEMBERED:
            self._served.popitem(last=False)

    def _wake(self) -> None:
        turn = self._next()
        if turn is not None:
            turn[2].set()

    @contextlib.asynccontextmanager
    async def going_out(self, account: str, size: int, gone=None):
        """Around one long answer of ``account``, of which ``size`` bytes at most wait for its client at once: its
        ``GoingOut``. Busy where it gets no room within the wait, _Gone where the client has left (``gone``: _left)."""
        await self._room(account, size, gone)
        out = GoingOut(self, account, size)
        self._out.append(out)
        try:
            yield out
        finally:
            if out in self._out:                         # not where it asked for more and got none
                self._out.remove(out)
            self._wake()

    def _keep_the_line_short(self, me: tuple) -> None:
        """Where too many visitors wait and ``me``, the last to come, cannot go at once, one of them is told "busy": the
        last of who has the most, waiting and on their way together, or ``me`` where that is no more than its own."""
        waiting = [one for one in self._line if isinstance(one[0], Visitor)]
        if len(waiting) <= MOST_VISITORS_WAITING or self._next() is me:
            return
        many = collections.Counter(one[0] for one in waiting)
        many.update(out.account for out in self._out if out.account in many)
        most = max(many.values())
        out = me if most <= many[me[0]] else [one for one in waiting if many[one[0]] == most][-1]
        self._line.remove(out)
        out[2].set()

    async def _room(self, account: str, size: int, gone, it_had=False) -> None:
        """Returns once there is room for ``size`` bytes of ``account``, which are to be counted at once. ``it_had``:
        it had room and needs more, so the line may be long."""
        if sum(me[0] == account for me in self._line) >= MOST_WAITING_OF_ONE:
            raise hash_slots.Busy("too many long answers of one account waited")
        me, until = (account, size, asyncio.Event(), _clock()), _clock() + WAIT_SECONDS
        self._line.append(me)
        if isinstance(account, Visitor) and not it_had:
            self._keep_the_line_short(me)
        try:
            while True:
                if me not in self._line:
                    raise hash_slots.Busy("too many visitors of links waited for a long answer")
                me[2].clear()
                if gone is not None and _is_gone(gone):
                    raise _Gone()
                if self._next() is me:
                    break
                if _clock() >= until:
                    raise hash_slots.Busy("no room was free for one more long answer")
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(me[2].wait(), _LOOK_AGAIN_SECONDS)
            self._served_now(account)
        finally:
            if me in self._line:
                self._line.remove(me)
            asyncio.get_running_loop().call_soon(self._wake)       # once this one is counted

    @contextlib.asynccontextmanager
    async def _turn(self, account: str, counts: bool = False):
        """Around the making of one part. A few have their turn at once (``ready_for``). Of one account one alone stands
        in the line for it, so many lists of one person come between two of another as one would. So do those of all
        visitors. ``counts``: it only asks how long a list is, in the line for that."""
        its = self._makers.setdefault(account, [asyncio.Lock(), 0])
        if its[1] > MOST_WAITING_OF_ONE:
            raise hash_slots.Busy("too many long lists of one account waited to be made")
        its[1] += 1
        try:
            async with contextlib.AsyncExitStack() as has:
                try:
                    async with asyncio.timeout(WAIT_SECONDS):
                        await has.enter_async_context(its[0])
                        if isinstance(account, Visitor):
                            await has.enter_async_context(self._visitors)
                        await has.enter_async_context(self._counting if counts else self._making)
                except TimeoutError:
                    raise hash_slots.Busy("no turn came to make a part of a long list") from None
                yield
        finally:
            its[1] -= 1
            if not its[1]:
                del self._makers[account]

    async def made(self, make: Callable, account: str, body: int, kind: forms_in_memory.Kind = LISTED, gone=None,
                   counts: bool = False):
        """What ``make`` returns, run in a thread under a place for ``body`` bytes of ``kind``, in its turn. The place
        is asked for when its turn has come: who waits for that keeps none. Busy where no turn or no place came (Never
        where none that large ever comes), and _Gone, with nothing made, where the client had left (``gone``: _left)
        when its turn came. ``counts``: as _turn."""
        async with self._turn(account, counts):
            if gone is not None:
                _go_on(gone)
            try:
                place = await self._places().take(body, f"lists:{account}", kind)
            except forms_in_memory.NoRoom as none:
                its = Never if isinstance(none, forms_in_memory.TooMuch) else hash_slots.Busy
                raise its("no memory was free for a long list") from None
            place.whole()
            try:
                if counts:
                    return await off_loop.run_to_end(make)
                return await off_loop.run_to_end(self._after_the_other, make, gone, asyncio.get_running_loop())
            finally:
                place.let_go()

    def _after_the_other(self, make: Callable, gone, loop):
        """What ``make`` returns, once the part before it is made and ``loop`` has come round since. Both waits are in a
        thread of off_loop's pool, in no more of them than READY says, and before ``make`` opens its session: they hold
        no connection. The part before it is waited for no longer than a turn is, and then it is busy; a loop that does
        not come round no longer than ROUND_SECONDS, and then it is made."""
        if not self._at_work.acquire(timeout=WAIT_SECONDS):
            raise hash_slots.Busy("the long list before this one took too long")
        try:
            self._came_round.wait(ROUND_SECONDS)
            if gone is not None:
                _go_on(gone)
            # Its own: what the loop is told late of the part before is not taken for a round since this one.
            came_round = self._came_round = threading.Event()
            try:
                return make()
            finally:
                loop.call_soon_threadsafe(came_round.set)
        finally:
            self._at_work.release()


_lists: Optional[Lists] = None


def _of_this_process() -> Lists:
    global _lists
    if _lists is None:
        _lists = Lists()
    return _lists


class LongList(Response):
    """``{name: [the rows], **rest}``. ``read(ids)`` gives the rows of a part as they are answered, on a session of its
    own; it runs in a thread."""

    media_type = "application/json"

    def __init__(self, name: str, rows: Sized, read: Callable[[list], list], rest: dict, account, lists=None,
                 ended: Optional[Callable[[], bool]] = None):
        super().__init__()
        del self.headers["content-length"]                 # not known before the last part is made
        self._name, self._read, self._rest, self._account = name, read, rest, str(account)
        self._parts = parts_of(rows)
        self._lists = lists or _of_this_process()
        self._ended = ended

    def _make(self, ids: list, begun: bool) -> Tuple[bytes, bool]:
        if self._ended and self._ended():
            raise ConnectionError("the session a long list was asked with has ended")
        rows = self._read(ids) if ids else []
        out = bytearray()
        while rows:                                        # each let go once it is written
            out += b"," if begun else b""
            out += _json(rows.pop(0))
            begun = True
        return bytes(out), begun

    async def __call__(self, scope, receive, send) -> None:
        largest = max((size + len(ids) * ROW_TEXT for ids, size in self._parts), default=0)
        gone, started = asyncio.ensure_future(_left(receive)), []
        try:
            async with self._lists.going_out(self._account, largest, gone) as out:
                await self._send_parts(out, send, gone, started)
        except _Gone:
            if not started:
                await _to_nobody(scope, receive, send)
        finally:
            gone.cancel()

    async def _send_parts(self, out: GoingOut, send, gone, started: list) -> None:
        begun, room = False, out.size
        for ids, size in self._parts or [([], 0)]:
            _go_on(gone)
            piece, now_begun = await self._made(ids, size, begun, started, gone)
            while len(piece) > room:                       # longer than its texts are as they are stored
                room, piece = len(piece) + PIECE_BYTES, b""        # and a little more for a next one like it
                try:
                    await out.grows_to(room, gone)
                except hash_slots.Busy:
                    if not started:
                        raise
                    raise ConnectionError("no room was free for the rest of a long list") from None
                piece, now_begun = await self._made(ids, size, begun, started, gone)
            begun = now_begun
            if not started:                                # a first part that cannot be read is an error of its own
                started.append(True)
                await out.taken(send, {"type": "http.response.start", "status": self.status_code,
                                       "headers": self.raw_headers})
                piece = b"{" + _json(self._name) + b":[" + piece
            for at in range(0, len(piece), PIECE_BYTES):
                _go_on(gone)
                await out.taken(send, {"type": "http.response.body", "body": piece[at:at + PIECE_BYTES],
                                       "more_body": True})
            piece = b""                                    # not kept while the next one is made
        rest = _json(self._rest)[1:]
        await out.taken(send, {"type": "http.response.body", "more_body": False,
                               "body": b"]" + (b"," if self._rest else b"") + rest})

    async def _made(self, ids: list, size: int, begun: bool, started: list, gone) -> Tuple[bytes, bool]:
        for left in range(MAKING_TRIES if started else 1, 0, -1):
            try:
                return await self._lists.made(lambda: self._make(ids, begun), self._account, size, gone=gone)
            except hash_slots.Busy:
                if not started:
                    raise
                if left == 1:
                    raise ConnectionError("no memory was free for the rest of a long list") from None


async def _left(receive) -> None:
    """Ends once the client is gone."""
    while (await receive()).get("type") != "http.disconnect":
        pass


def _is_gone(left) -> bool:
    """Whether the client is known to be gone. Not where only the listening failed: it is there, and gets the rest."""
    return left.done() and not left.cancelled() and left.exception() is None


class _Gone(Exception):
    """The client has left: nothing more is made or sent."""


def _go_on(left) -> None:
    if _is_gone(left):
        raise _Gone()


async def _to_nobody(scope, receive, send) -> None:
    """Ends a request nobody waits for any more and of which nothing was sent. Without any answer, or raised, it would
    stand in the log as a failure of the server."""
    await Response(status_code=499)(scope, receive, send)


def its_own(session, who=None):
    """The ``view`` of a list of a person's own rows: nothing but whose they are decides what is shown of them."""
    return None


def answer(db, name: str, rows: Sized, read: Callable, rest: dict, account, ended=None, *, view: Callable):
    """The answer of a route with ``rows``, the whole list or the page asked for. ``read(session, ids)``: the rows with
    those ids that are still there and still in the list, as they are answered, in the order of ``ids``. ``db``, the
    request's own session, is closed where the list is long: nothing may be asked of it afterwards. ``ended()``:
    whether the session of who asked has ended, asked in a thread before each part. ``view(session)``: what decides who
    sees what of the rows, but the rows (WholeList). Where that is another when a part is made, the list is asked for
    again: it is busy before its first byte, and breaks off after."""
    if is_short(rows):
        return {name: read(db, [one for one, _ in rows]), **rest}
    seen = view(db)
    db.close()

    def part(session, ids):
        with _one_moment(session):
            if view(session) != seen:
                raise hash_slots.Busy("who sees what of a long list changed while it was made")
            return read(session, ids)
    return LongList(name, rows, lambda ids: _on_its_own_session(part, ids), rest, account, ended=ended)


def _new_session():
    from app.core.database import SessionLocal
    return SessionLocal()


def _on_its_own_session(work, *args):
    with contextlib.closing(_new_session()) as session:
        return work(session, *args)


# ---- An answer that is sent whole ---------------------------------------------------------------------------------
#
# The files of a folder and the shares somebody gave or was given: often many rows, each short. Their answer says by
# its ETag whether it is the one the client has, which is known only once the last row is written, so it cannot go out
# as its parts are made. It is made in the same parts all the same, each in a thread under a place in memory, on a
# session that is closed after it, and only the text of the parts is kept until the last one is there. So everybody
# else is answered between two parts, other lists get theirs in between, and the memory is that of the text, not of the
# rows and what was read for them. ``Lists.going_out`` counts that text from the start, with the ids and versions that
# are kept with it: of the long ones one at a time is made and sent. Who waits for that room keeps no ids: how many
# rows there are is asked first, and the rows once there is room.
#
# It is the list of one moment, though its parts are read one after the other: the last step looks at all its rows once
# more, in one transaction that sees the database as it stood when it began (REPEATABLE READ), and makes there what was
# added, changed or replaced since its part was read, by the rows' versions. That transaction is one step in a thread:
# no connection is held in a wait. Only where more changed than fits a part are more parts made first, and after LOOKS
# such looks the last one makes all that is missing, so a list in which something changes all the time gets done too.
# So which rows there are, their order and what is their own is of that moment. So is who sees what of them: what
# decides that is no row of the list, so every list says what it is (``view``), it is asked in every step, and texts
# made under another view are not kept. What else stands beside a row, as a name somebody changed or how many have
# claimed a share, is of the moment its part was read. An upload that ends just then may be in one answer as a file
# and as under way. One from the web app is never in neither; one over SFTP may be, until the page asks again: it
# stops being under way as its client closes it, before the file is finished and becomes a row.
#
# What let the request in is asked again in every part, on its session: the list may have waited, and nothing that
# was read on the event loop is touched in the thread. Nothing is sent before the last part, so a refusal is an
# answer of its own. One that is more than this vault could ever hold (most_at_once) is not made at all, and is told
# so (TooLong) while its rows are counted. A list of at most AT_ONCE_ROWS rows and SHORT_BYTES of names is answered
# on the event loop, as it always was.
#
# The folder a link is of is such a list for whoever has the link, without an account (Visitor). Counted are the link
# and the address together: many may sit behind one address, and one of them must not keep a link's other visitors out.
# All visitors together have half of the room, one large list at a time and in the lines the place of one account, and
# their longest list is half as long. So however many addresses ask, somebody who is signed in waits for one of them.

AT_ONCE_ROWS = 100
LOOKS = 4
# What a row takes until its answer is sent, beside its texts, about; and in the making of a part, as it is read.
ROW_TEXT = 1 * KiB
ROW_MADE = 4 * KiB
PART_OF_ROWS = forms_in_memory.Kind(LISTED.always + PART_ROWS * ROW_MADE, LISTED.times)
# What stays free beside the longest list: for the passwords that are checked just then, of so many at once, and for
# all else that goes on. And what a list may take in the smallest vault.
SIGN_INS_BESIDE = 2
FREE_BESIDE = 8 * 1024 * KiB
LEAST_AT_ONCE = 32 * 1024 * KiB
TOO_LONG_REASON = "too_long"
TOO_LONG = "This list is longer than this vault can make at once. Give the vault more memory."


class TooLong(HTTPException):
    """A list that this vault can never hold whole: 413 with a reason of its own, and without Retry-After, for waiting
    does not help. ``more`` goes beside the sentence, as that of RefusedWithMore (app/api/api_server.py)."""

    def __init__(self, words: str = TOO_LONG):
        self.more = {"reason": TOO_LONG_REASON}
        super().__init__(status_code=413, detail=words)


def most_at_once() -> Optional[int]:
    """What the longest list may take, counted as _text_of does: the memory of this vault without what its processes
    use at rest and some sign-ins. None where the memory is not known."""
    counted = hash_slots.turns()
    if counted.limit is None:
        return None
    beside = min(counted.count, SIGN_INS_BESIDE) * hash_slots.PER_HASH_BYTES + FREE_BESIDE
    return max(LEAST_AT_ONCE, counted.limit - hash_slots.at_rest(administration=False) - beside)


def bytes_of(*texts):
    """The bytes of a row's ``texts`` as they are stored, which the database knows without reading them."""
    from sqlalchemy import func, literal
    return functools.reduce(lambda a, b: a + b, (func.coalesce(func.octet_length(t), 0) for t in texts), literal(0))


class _Version(FunctionElement):
    """See ``version_of``."""
    type, inherit_cache, name = String(), True, "version_of"


def version_of(*tables) -> _Version:
    """What is another value once a row of one of ``tables`` was written again: the transaction that wrote it."""
    return _Version(*(literal_column(f"{table.__tablename__}.xmin") for table in tables))


@compiles(_Version)
def _no_version(_element, _compiler, **_kw):
    return "''"                                            # a database only tests use


@compiles(_Version, "postgresql")
def _the_version(element, compiler, **kw):
    return " || '/' || ".join(f"{compiler.process(one, **kw)}::text" for one in element.clauses)


@contextlib.contextmanager
def _one_moment(session):
    """All that ``session`` reads within is as the database stood at the first statement."""
    session.rollback()
    if session.get_bind().dialect.name == "postgresql":
        session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
    transaction = session.get_transaction()
    yield
    if transaction is not None and session.get_transaction() is not transaction:
        raise RuntimeError("something ended the transaction in which a list is read as of one moment")


def goes_at_once(db, *queries) -> bool:
    """Whether a list of the rows of ``queries``, each (a query, the texts of its rows that may be long), is answered
    on the event loop. One statement, which looks at no more rows than it takes to know."""
    from sqlalchemy import func, select
    asked = []
    for query, texts in queries:
        rows = query.order_by(None).with_entities(bytes_of(*texts).label("size")).limit(AT_ONCE_ROWS + 1).subquery()
        asked += [select(func.count()).select_from(rows).scalar_subquery(),
                  select(func.coalesce(func.sum(rows.c.size), 0)).scalar_subquery()]
    found = db.execute(select(*asked)).one()
    return sum(found[0::2]) <= AT_ONCE_ROWS and sum(found[1::2]) <= SHORT_BYTES


class InPieces(Response):
    """A JSON answer that is whole, in pieces of about PIECE_BYTES, so that a long one is not held twice."""

    media_type = "application/json"

    def __init__(self, pieces: List[bytes], headers=None):
        self.pieces = []
        super().__init__(headers=headers)
        self.pieces = pieces
        self.headers["content-length"] = str(sum(map(len, pieces)))

    @property
    def body(self) -> bytes:
        return b"".join(self.pieces)

    @body.setter
    def body(self, _none):
        pass

    async def __call__(self, scope, receive, send, out: Optional[GoingOut] = None) -> None:
        async def taken(message):
            await (out.taken(send, message) if out else send(message))
        await taken({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
        left = int(self.headers["content-length"])
        self.pieces.reverse()
        while self.pieces:                                 # each let go once the client has it
            if out:
                out.holds(left)
            piece = self.pieces.pop()
            left -= len(piece)
            await taken({"type": "http.response.body", "body": piece, "more_body": bool(self.pieces)})


def _text_of(rows) -> int:
    """What the answer for ``rows`` takes until it is sent, about. They are looked at one at a time."""
    return sum((size or 0) + ROW_TEXT for _, _, size in rows)


class WholeList(Response):
    """The answer of a route whose list does not go at once.

    ``let_in(session)``: asks again what let the request in, and gives what the others need of it (``who``). It may
    commit, the others may not.
    ``rows(session, who)``: its rows in their order, each (a key, its ``version_of``, the bytes of its texts). One after
    the other where there may be very many: they are counted first, and nothing of that is kept.
    ``read(session, who, keys)``: what is answered for those of them that are still there, {key: item}.
    ``view(session, who)``: all that decides which of the rows are shown to ``who``, and what of them and beside them,
    but the rows themselves: as plain values that can be compared, cheap to ask, for it is asked in every step. A list
    has to say it, also where it is nothing (``its_own``): the texts are made at different moments, and one that was
    made while somebody might see more must not be sent once they may see less.
    ``stands(session, who)``: for a list each of whose rows is shown or not by something of its own that its version
    does not tell and that is not cheap to ask: how each of them stands, {key: a plain value}. It is no part of the view
    then and is asked in the last look alone. ``read`` says how each row stood when it was read, {key: (how it stood,
    the item or None)}: the text of one that stands otherwise by the last look is not sent, but made again.
    ``beside(session, who)``: items after those of the rows, which are not in the database; asked before the last look,
    so that what becomes a row meanwhile is not missing from both.
    ``last(session, who)``: what is done once the whole list is made and before its first byte, and may commit: where
    the list costs somebody something, it costs them nothing until it is there.
    All raise what the route would. ``too_long``: what somebody is told whose list this vault can never hold (TooLong).
    ``written`` puts the items together and gives the answer
    (app/core/response_hash_utils.py). The route closes its own session: nothing of it may be used in any of them, which
    run in a thread."""

    def __init__(self, account, let_in: Callable, rows: Callable, read: Callable, written,
                 beside: Optional[Callable] = None, lists: Optional[Lists] = None, *, view: Callable,
                 stands: Optional[Callable] = None, too_long: str = TOO_LONG, last: Optional[Callable] = None):
        super().__init__()
        self._account = account if isinstance(account, Visitor) else str(account)
        self._let_in, self._rows, self._read, self._last = let_in, rows, read, last
        self._written, self._beside = written, beside or (lambda session, who: [])
        self._lists = lists or _of_this_process()
        self._view, self._seen = view, None                # what every text that is kept was made under
        self._stands = stands
        self._made = {}                                    # key -> (the version its text is of, the text or None, how
        #                                                    the row stood when it was made)
        self._bytes = 0                                    # of those texts
        self._too_long, self._most = too_long, most_at_once()
        if self._most is not None and isinstance(account, Visitor):
            self._most //= 2                               # the other half is for those who are signed in

    async def __call__(self, scope, receive, send) -> None:
        gone = asyncio.ensure_future(_left(receive))
        try:
            text = await self._how_much(gone)
            async with self._lists.going_out(self._account, text, gone) as out:
                await self._make_all(out, gone)
                if self._last is not None:
                    _go_on(gone)
                    await off_loop.run_to_end(functools.partial(_on_its_own_session, self._at_the_end))
                answer = self._written.answer()
                if isinstance(answer, InPieces):
                    await answer(scope, receive, send, out)
                else:
                    await answer(scope, receive, send)
        except _Gone:
            await _to_nobody(scope, receive, send)
        finally:
            gone.cancel()

    async def _make_all(self, out: GoingOut, gone) -> None:
        rows = await self._step(functools.partial(_on_its_own_session, self._first), 0, gone)
        for look in range(1, LOOKS + 1):
            parts, text, rows = self._missing(rows), _text_of(rows), None      # not kept beside those of the look
            while parts:
                _go_on(gone)
                part, size = parts.pop(0)
                await self._step(functools.partial(_on_its_own_session, self._part, part), size, gone)
                if self._most is not None and self._bytes > self._most:    # more than its rows let expect
                    raise TooLong(self._too_long)
                out.holds(max(text, self._bytes))
            _go_on(gone)
            rows = await self._step(functools.partial(self._look, look == LOOKS), PART_BYTES, gone)
            if rows is None:
                return

    async def _how_much(self, gone) -> int:
        """The bytes of the answer, about."""
        return await self._step(functools.partial(_on_its_own_session, self._size), 0, gone, counts=True)

    async def _step(self, make: Callable, size: int, gone, counts: bool = False):
        return await self._lists.made(make, self._account, size, PART_OF_ROWS, gone, counts)

    def _missing(self, rows) -> List[Tuple[list, int]]:
        """The parts of what is not made yet, or was made of another version."""
        return parts_of([((key, version), size) for key, version, size in rows
                         if self._made.get(key, (None,))[0] != version])

    def _counted(self, session, who):
        """The rows one after the other, until they are more than this vault can hold."""
        text = 0
        for row in self._rows(session, who):
            text += _text_of((row,))
            if self._most is not None and text > self._most:
                raise TooLong(self._too_long)
            yield row

    def _first(self, session) -> list:
        return list(self._counted(session, self._let_in(session)))

    def _size(self, session) -> int:
        return _text_of(self._counted(session, self._let_in(session)))

    def _part(self, session, part: list) -> None:
        who = self._let_in(session)
        with _one_moment(session):                         # the view and what is read under it
            self._seen_now(session, who)
            self._make(session, who, part)

    def _seen_now(self, session, who) -> bool:
        """Lets go of the texts that were made under another view than the one of now. Whether there were any."""
        now, had = self._view(session, who), bool(self._made)
        if now == self._seen:
            return False
        self._seen, self._bytes = now, 0
        self._made.clear()
        return had

    def _stood_so(self, session, who) -> bool:
        """Lets go of the texts of rows that stand otherwise now than when they were made. Whether there were any."""
        if self._stands is None:
            return False
        now = self._stands(session, who)
        other = [key for key, (_version, _text, stood) in self._made.items() if stood != now.get(key)]
        for key in other:
            self._bytes -= len(self._made.pop(key)[1] or "")
        return bool(other)

    def _make(self, session, who, part: list) -> None:
        # The version is the one the rows were asked for with, before they are read here. One that is written between
        # the two has another at the next look, and is made again.
        items = self._read(session, who, [key for key, _ in part])
        for key, version in part:
            item, stood = items.pop(key, None), None
            if self._stands is not None and item is not None:
                stood, item = item
            text = None if item is None else self._written.text(item)
            self._bytes += len(text or "") - len(self._made.get(key, (None, None))[1] or "")
            self._made[key] = (version, text, stood)

    def _at_the_end(self, session) -> None:
        self._last(session, self._let_in(session))

    def _look(self, last: bool) -> Optional[list]:
        """The rows as they stand now, where too much of them is missing still; None once all is put together."""
        with contextlib.closing(_new_session()) as session:
            who = self._let_in(session)
            beside = self._beside(session, who)
            with _one_moment(session):
                rows, another = list(self._counted(session, who)), self._seen_now(session, who)
                another = self._stood_so(session, who) or another
                missing = self._missing(rows)
                if len(missing) > 1 and not last:
                    return rows
                if len(missing) > 1 and another:           # not all of it in one step, while others wait
                    raise hash_slots.Busy("who sees what of a long list changed again and again")
                for part, _ in missing:
                    self._make(session, who, part)
        for key, _, _ in rows:
            text = self._made.pop(key)[1]                  # let go once it is in the answer
            if text is not None:
                self._written.add_text(text)
        self._made.clear()
        self._written.add(beside)
        return None
