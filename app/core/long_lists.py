"""Lists of long texts (a person's notes, the notes sent to them, their note links), answered a part at a time.

The memory such a list takes is that of a part of it, however long it is. Its rows are asked for first, each only with
the length of its texts, which the database knows without reading them:

- a **short** list (SHORT_BYTES of text, SHORT_ROWS rows) is answered as it always was;
- a longer one goes out in parts of PART_BYTES (one text that is longer is a part of its own). Each part is read,
  decrypted and written as JSON in a thread, on a database session of its own that is closed before the part is sent,
  and the next one is read when the client has taken this one.

The answer is the same, whole and to the letter, whichever way it goes: a client sees no difference, and no note is
left out of a list that says nothing of it. Only a row deleted while its list is on its way is missing, as if the
list had been asked for a moment later. Where a part cannot be read, the answer breaks off and is no whole JSON, so
it can never be taken for the whole list.

What it takes, and what keeps anybody from taking it all:

- a part is made under a place in the memory that everything held whole shares (app/core/forms_in_memory.py), one part
  at a time in a process, and the place is given back once the part is written: a moment, however slowly the client
  reads. So nobody who reads slowly keeps the places from others, nor from a note or a file that comes in;
- what was made and waits for its client is counted apart (``Lists.going_out``): all together TOGETHER bytes, one
  account ONE_ACCOUNT of them and at most OPEN_OF_ONE answers. One answer that is larger than ONE_ACCOUNT goes beside
  the others, counted as that much, one such at a time: so nobody's keeps everybody else's out. Of those that fit, the
  next is the one whose account has fewest on their way, then the one whose last turn is longest ago;
- a client that takes nothing of a piece of PIECE_BYTES for STILL_SECONDS loses the connection, as one that is gone.
  One that takes too little does when somebody else waits for its room: after SLOW_AFTER_SECONDS, less than
  SLOW_BYTES_A_SECOND over the last SLOW_WINDOW_SECONDS, or than the whole of a large one needs to be through in
  LARGE_THROUGH_SECONDS. All of these are seconds in which the server waited for the client;
- whoever is signed out or switched off meanwhile gets no further part: the answer breaks off.

A list that gets no room and no place in memory in time is answered busy (hash_slots.Busy: 503 with Retry-After and
the reason "busy") before its first byte, and the page asks again. While it waits it holds no database connection and
no thread.
"""
import asyncio
import collections
import contextlib
import json
import time
from typing import Callable, List, Optional, Sequence, Tuple

from starlette.responses import Response

from app.core import forms_in_memory, hash_slots, off_loop

KiB = 1024
SHORT_BYTES = 256 * KiB
SHORT_ROWS = 1000
PART_BYTES = 512 * KiB
PART_ROWS = 500
# What making a part takes beside its texts, as they are stored.
LISTED = forms_in_memory.Kind(1024 * KiB, 5)
MAKING_TRIES = 3                                         # waits for a place in the middle of an answer
PIECE_BYTES = 256 * KiB
TOGETHER = 16 * 1024 * KiB
ONE_ACCOUNT = 4 * 1024 * KiB
OPEN_OF_ONE = 3                                          # a page asks for its three lists at once
MOST_WAITING_OF_ONE = 16
WAIT_SECONDS = 20.0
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
        """Send ``message`` and wait until the client takes it, however long it does while it goes on taking."""
        going, still = asyncio.ensure_future(send(message)), 0.0
        try:
            while not going.done():
                since = _clock()
                await asyncio.wait({going}, timeout=_LOOK_SECONDS)
                seconds = min(_clock() - since, COUNTED_AT_ONCE)
                self._waited += seconds
                still += seconds
                self._mark()
                if not going.done() and (still >= STILL_SECONDS or self._gives_way()):
                    raise ConnectionError("a long answer was taken too slowly")
        finally:
            if not going.done():
                going.cancel()
                await asyncio.wait({going}, timeout=_LOOK_SECONDS)
        going.result()
        self._sent += len(message.get("body", b""))

    def _mark(self) -> None:
        while len(self._marks) > 1 and self._marks[1][0] <= self._waited - SLOW_WINDOW_SECONDS:
            self._marks.popleft()
        if self._waited - self._marks[-1][0] >= 1.0:
            self._marks.append((self._waited, self._sent))

    def _gives_way(self) -> bool:
        """Whether it keeps somebody else waiting for a client that hardly takes anything."""
        if self._waited < SLOW_AFTER_SECONDS or not self._owner.others_wait_for(self):
            return False
        at, had = self._marks[0]
        return self._sent - had < (self._waited - at) * self._least


class Lists:
    """The long answers of one server process that are on their way. Used on its event loop alone."""

    def __init__(self, places: Optional[Callable[[], forms_in_memory.FormsInMemory]] = None):
        self._places = places or forms_in_memory.forms
        self._making = asyncio.Lock()
        self._out: List[GoingOut] = []
        self._line: List[tuple] = []                     # (account, size, its event), the first to come first
        self._served = collections.OrderedDict()         # account -> the count of its last turn
        self._turns = 0

    def _of(self, account: str) -> List[GoingOut]:
        return [out for out in self._out if out.account == account]

    def _its_account_lets(self, account: str, size: int) -> bool:
        mine = self._of(account)
        return not mine or (len(mine) < OPEN_OF_ONE and sum(out.size for out in mine) + size <= ONE_ACCOUNT)

    def _fits(self, size: int, without: Optional[GoingOut] = None) -> bool:
        """Whether there is room for ``size`` more, ``without`` one that is on its way."""
        out = [min(one.size, ONE_ACCOUNT) for one in self._out if one is not without]
        if size > ONE_ACCOUNT and any(one.size > ONE_ACCOUNT for one in self._out if one is not without):
            return False
        return sum(out) + min(size, ONE_ACCOUNT) <= TOGETHER

    def _next(self) -> Optional[tuple]:
        """Whose turn it is, of those there is room for: ``min`` keeps the first to come among equals."""
        return min((me for me in self._line if self._its_account_lets(me[0], me[1]) and self._fits(me[1])),
                   default=None, key=lambda me: (len(self._of(me[0])), self._served.get(me[0], 0)))

    def others_wait_for(self, out: GoingOut) -> bool:
        """Whether somebody else waits who would have room without ``out``."""
        return any(me[0] != out.account and self._its_account_lets(me[0], me[1]) and not self._fits(me[1])
                   and self._fits(me[1], without=out) for me in self._line)

    def _served_now(self, account: str) -> None:
        self._turns += 1
        self._served[account] = self._turns
        self._served.move_to_end(account)
        if len(self._served) > _REMEMBERED:
            self._served.popitem(last=False)

    def _wake(self) -> None:
        turn = self._next()
        if turn is not None:
            turn[2].set()

    @contextlib.asynccontextmanager
    async def going_out(self, account: str, size: int):
        """Around one long answer of ``account``, of which ``size`` bytes at most wait for its client at once: its
        ``GoingOut``. Busy where it gets no room within the wait."""
        if sum(me[0] == account for me in self._line) >= MOST_WAITING_OF_ONE:
            raise hash_slots.Busy("too many long answers of one account waited")
        me, until = (account, size, asyncio.Event()), _clock() + WAIT_SECONDS
        self._line.append(me)
        try:
            while True:
                me[2].clear()
                if self._next() is me:
                    break
                if _clock() >= until:
                    raise hash_slots.Busy("no room was free for one more long answer")
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(me[2].wait(), _LOOK_AGAIN_SECONDS)
            out = GoingOut(self, account, size)
            self._out.append(out)
            self._served_now(account)
        finally:
            self._line.remove(me)
            self._wake()
        try:
            yield out
        finally:
            self._out.remove(out)
            self._wake()

    async def made(self, make: Callable, account: str, body: int, kind: forms_in_memory.Kind = LISTED):
        """What ``make`` returns, run in a thread under a place for ``body`` bytes of ``kind``, one at a time. Busy
        where no place came."""
        try:
            place = await self._places().take(body, f"lists:{account}", kind)
        except forms_in_memory.NoRoom:
            raise hash_slots.Busy("no memory was free for a long list") from None
        place.whole()
        try:
            async with self._making:
                return await off_loop.run_to_end(make)
        finally:
            place.let_go()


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
        largest = max((size for _, size in self._parts), default=0)
        async with self._lists.going_out(self._account, largest) as out:
            gone = asyncio.ensure_future(_left(receive))
            try:
                await self._send_parts(out, send, gone, largest)
            finally:
                gone.cancel()

    async def _send_parts(self, out: GoingOut, send, gone, largest: int) -> None:
        begun, started = False, False
        for ids, size in self._parts or [([], 0)]:
            if _is_gone(gone):
                return
            piece, begun = await self._made(ids, size, begun, started)
            if not started:                                # a first part that cannot be read is an error of its own
                started = True
                await out.taken(send, {"type": "http.response.start", "status": self.status_code,
                                       "headers": self.raw_headers})
                piece = b"{" + _json(self._name) + b":[" + piece
            out.holds(max(largest, len(piece)))
            for at in range(0, len(piece), PIECE_BYTES):
                if _is_gone(gone):
                    return
                await out.taken(send, {"type": "http.response.body", "body": piece[at:at + PIECE_BYTES],
                                       "more_body": True})
            piece = b""                                    # not kept while the next one is made
        rest = _json(self._rest)[1:]
        await out.taken(send, {"type": "http.response.body", "more_body": False,
                               "body": b"]" + (b"," if self._rest else b"") + rest})

    async def _made(self, ids: list, size: int, begun: bool, started: bool) -> Tuple[bytes, bool]:
        for left in range(MAKING_TRIES if started else 1, 0, -1):
            try:
                return await self._lists.made(lambda: self._make(ids, begun), self._account, size)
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


def answer(db, name: str, rows: Sized, read: Callable, rest: dict, account, ended=None):
    """The answer of a route with ``rows``, the whole list or the page asked for. ``read(session, ids)``: the rows with
    those ids that are still there and still in the list, as they are answered, in the order of ``ids``. ``db``, the
    request's own session, is closed where the list is long: nothing may be asked of it afterwards. ``ended()``:
    whether the session of who asked has ended, asked in a thread before each part."""
    if is_short(rows):
        return {name: read(db, [one for one, _ in rows]), **rest}
    db.close()

    def on_its_own(ids):
        from app.core.database import SessionLocal
        with contextlib.closing(SessionLocal()) as session:
            return read(session, ids)
    return LongList(name, rows, on_its_own, rest, account, ended=ended)
