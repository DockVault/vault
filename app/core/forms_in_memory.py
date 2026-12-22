"""How much memory the requests that are held whole may take together, and the line they wait in.

A multipart form is written whole to the temporary directory before its route runs (app/core/body_limit.py). In the
shipped compose files that is a tmpfs, so memory, and so it stays: what a person sends is never written to the
server's disk as it came. One such request is held to a cap of its own (MAX_SINGLE_REQUEST_UPLOAD_MB). Together they
were held to nothing: four files of 60 MB sent at the same moment to a vault of 512 MiB got its web server ended by
the system again and again, and none was stored. A long note or email template is read whole too, and takes several
times its own size while it is stored: 24 of 7.4 MB at once did the same.

So each of them takes a place here before its body is read. It counts as its body and what its kind takes beside it
(``Kind``, each measured).

  * a **large** one (a body over SMALLEST_CAP): together they take at most what the vault has beyond itself at rest and
    its password hashes (``budget_for``), and a place is given only while that much is free now
    (app/core/memory_limit.py, free_now) with one hash's worth to spare, so files that arrive do not cost somebody
    their sign-in. One that would be alone is let in at the end of its wait without a hash's worth, where SPARE_ALONE is
    left: a vault that has grown for good would refuse everybody for ever. Where even that is not free it is told what
    would fit (``TooMuch``);
  * a **small** one (an email image, a note) stands in a line of its own and is let in beside the large ones, since it
    is through in a moment. One that is the only small one needs no hash's worth while no password is being checked: a
    vault at its least memory never has one to spare, and it would wait for nothing;
  * a **tiny** one (a logo: TINY with what it takes beside its body) needs no more than its own room, and stands behind
    nobody but others like it;
  * what does not fit yet waits, its body unread, at most WAIT_SECONDS. Then it is answered 503 with Retry-After:
    nothing was stored;
  * the next is the one whose account holds no place, or held one the longest ago; among equals, the first to come.
    So nobody keeps the others out by sending one file after the other, and one account has at most
    MOST_WAITING_OF_ONE in a line;
  * a body of which nothing comes for STILL_SECONDS gives its place up (408), whoever waits, also nobody: its sender may
    be gone without a word (a laptop put to sleep, a line cut), and its own account could send nothing any more;
  * a body that comes slower than SLOW_BYTES_A_SECOND over the last SLOW_WINDOW_SECONDS, after SLOW_AFTER_SECONDS,
    gives its place up when somebody else waits for one, but only to one whose last turn was not after the sender's own:
    two on slow lines would end each other in turn, and neither would ever store anything. And no body takes longer than
    its length needs at that speed while anybody waits, its own account too;
  * what can never fit is told so at once: ``largest`` is the limit its body is held to. A body up to SMALLEST_CAP is
    never refused for its size here.

Where the memory cannot be read, or the temporary directory is not in memory, nothing is held back. What the vault may
use is read once, as it starts: one that starts on a host short of memory at that moment keeps the small budget until
it starts again. And each server process counts its own: the administration on demand (app/api/admin_server.py) has a
budget beside the web server's, and only what is free now is common to both.
"""
import asyncio
import collections
import json
import tempfile
import time
from typing import Callable, NamedTuple, Optional

from app.core import hash_slots, memory_limit

MiB = 1024 * 1024


class Kind(NamedTuple):
    """What a request takes beside its body while it is stored: ``always``, and ``times`` its body, up to ``most``.
    Measured in a vault with its SFTP server, six of each size one after the other."""
    always: int
    times: float
    most: Optional[int] = None

    def with_its_body(self, body: int) -> int:
        beside = self.always + int(self.times * body)
        return body + (beside if self.most is None else min(beside, self.most))


# A file, a logo: 1.5 MiB beside 100 KiB, 1.8 beside 1 MiB, 13.5 beside 5, 16 beside 8, and no more beside larger ones.
FILE = Kind(2 * MiB, 2.5, 16 * MiB)
# An image for the emails goes into the database in one piece: 9.6 MiB beside 1 MiB, 49 beside 5.
IMAGE = Kind(2 * MiB, 10)
# A body that is read whole and parsed: 9 MiB beside 1 MiB, 27 beside 5.7, 16 beside 7.4 that are refused.
TEXT = Kind(4 * MiB, 5)
BESIDE_THE_BODY = FILE.most
# A text up to this is not counted: every route takes that much.
UNCOUNTED_TEXT = 1 * MiB
# What stays free beside a large body that is let in without a hash's worth: measured with the administration open,
# one of 52 MiB ended the web server where 84 were free.
SPARE_ALONE = 32 * MiB
# Of small ones that need no more than their own room: each at most, and all of them together.
TINY = 8 * MiB
TINY_TOGETHER = 16 * MiB
LARGE_ONES, SMALL_ONES, TINY_ONES = "large", "small", "tiny"
# How much more than right after its start a vault takes once it has worked for a while: measured, up to 25 MiB.
GROWN_SINCE_THE_START = 28 * MiB
SMALLEST_CAP = 8 * MiB
WAIT_SECONDS = 20.0
MOST_WAITING = 64
MOST_WAITING_OF_ONE = 16
RETRY_AFTER_SECONDS = 5
SLOW_BYTES_A_SECOND = 64 * 1024
SLOW_AFTER_SECONDS = 30.0
SLOW_WINDOW_SECONDS = 10.0
STILL_SECONDS = 60.0
# How many accounts are remembered as served, the latest: more than can wait at once.
_REMEMBERED = 256
_LOOK_AGAIN_SECONDS = 0.25
_clock = time.monotonic

# Said with the limit where the memory is what sets it, and not the route's own cap.
WHY_LESS = "This server's memory has room for no more in one request."
BUSY_BODY = json.dumps({"detail": "The server has no room for another file sent this way right now. Nothing was "
                                  "stored. Try again in a few seconds."}).encode()
BUSY_WORDS = json.dumps({"detail": "The server has no memory for this right now. Nothing was stored. Try again in a "
                                   "few seconds."}).encode()
BUSY_HEADERS = [(b"retry-after", str(RETRY_AFTER_SECONDS).encode())]
TOO_SLOW = "What you sent came too slowly, or stopped coming, and the server needs the room. Nothing was stored."
IN_PARTS = "Send it in parts, with the resumable uploader (POST /vaults/{vault_id}/uploads)."
TRY_AGAIN = "Try again."


class NoRoom(Exception):
    """No place came within the wait, or too many wait already."""


class TooMuch(NoRoom):
    """Nor would one come: with nothing else there, bodies up to ``limit`` fit."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit


class _Waiting:
    """One request that waits, in the ``line`` of its size."""

    def __init__(self, account: str, line: str = LARGE_ONES):
        self.account = account
        self.line = line
        self.woken = asyncio.Event()


class Place:
    """The memory one request of ``account`` may take, until it is let go. ``before``: the count of its account's last
    turn before this one (0: none remembered)."""

    def __init__(self, owner: "FormsInMemory", size: int, account: str = "", body: int = 0, line: str = LARGE_ONES,
                 before: int = 0):
        self._owner = owner
        self.size = size
        self.account = account
        self.line = line
        self.before = before
        self.arrived = 0
        self._longest = SLOW_AFTER_SECONDS + body / SLOW_BYTES_A_SECOND
        self._since = _clock()
        self._marks = collections.deque([(self._since, 0)])   # when, and how much had come: the last window

    def came(self, count: int) -> None:
        self.arrived += count
        self._mark()

    def _mark(self) -> None:
        now = _clock()
        while len(self._marks) > 1 and self._marks[1][0] <= now - SLOW_WINDOW_SECONDS:
            self._marks.popleft()
        if now - self._marks[-1][0] >= 1.0:
            self._marks.append((now, self.arrived))

    def to_come(self) -> int:
        """What of it does not show in the memory in use yet."""
        return max(0, self.size - self.arrived)

    def too_slow(self) -> bool:
        """Whether it keeps somebody waiting with a body that hardly comes."""
        self._mark()
        now = _clock()
        if now - self._since < SLOW_AFTER_SECONDS or not self._owner.anyone_waits():
            return False
        if now - self._since > self._longest:
            return True
        if not self._owner.others_wait(self):
            return False
        at, had = self._marks[0]
        return self.arrived - had < (now - at) * SLOW_BYTES_A_SECOND

    def gives_up(self, silent: float) -> bool:
        """Whether its body is waited for no longer. ``silent``: the seconds since something of it came."""
        return silent >= STILL_SECONDS or self.too_slow()

    def let_go(self) -> None:
        self._owner._let_go(self)


class FormsInMemory:
    """The places of one server process. Used on its event loop alone. ``budget``: the bytes they may take together,
    None for no bound; ``free``: what is free now, None when it cannot be read; ``hashing``: whether this process
    checks a password now."""

    def __init__(self, budget: Optional[int], free: Callable[[], Optional[int]] = memory_limit.free_now,
                 hashing: Callable[[], bool] = lambda: False):
        self.budget = budget
        self._free = free
        self._hashing = hashing
        self._held = set()
        self._line = []
        self._served = collections.OrderedDict()              # account -> the count at its last place
        self._given = 0

    def largest(self, cap: int) -> int:
        """The largest body a request may carry here, its route allowing ``cap``."""
        if self.budget is None:
            return cap
        return min(cap, max(SMALLEST_CAP, self.budget - BESIDE_THE_BODY))

    def anyone_waits(self) -> bool:
        return bool(self._line)

    def others_wait(self, place: Place) -> bool:
        """Whether somebody else waits who had no turn since ``place``'s account had its last one before this."""
        return any(w.account != place.account and self._served.get(w.account, 0) <= place.before for w in self._line)

    def _left(self) -> Optional[int]:
        """What is free now beside all that is still on its way; None when it cannot be read."""
        free = self._free()
        return None if free is None else free - sum(p.to_come() for p in self._held)

    def _large(self) -> list:
        return [p for p in self._held if p.line == LARGE_ONES]

    def _fits(self, size: int, line: str) -> bool:
        if line == LARGE_ONES:
            large = self._large()
            if large and sum(p.size for p in large) + size > self.budget:
                return False
        left = self._left()
        if left is None or size + hash_slots.PER_HASH_BYTES <= left:
            return True
        if line == LARGE_ONES or size > left:
            return False
        alike = sum(p.size for p in self._held if p.line == line)
        if line == TINY_ONES:
            return size + alike <= TINY_TOGETHER
        return not alike and not self._hashing()

    def _next(self, line: str) -> _Waiting:
        """Whose turn it is in this line: ``min`` keeps the first to come among equals."""
        holding = {p.account for p in self._held}
        return min((w for w in self._line if w.line == line),
                   key=lambda w: (w.account in holding, self._served.get(w.account, 0)))

    async def take(self, body: int, account: str = "", kind: Kind = FILE) -> Place:
        """A place for a request of ``account`` with a body of ``body`` bytes, waiting for it at most WAIT_SECONDS;
        else NoRoom, or TooMuch where it could not have come."""
        size = kind.with_its_body(body)
        line = LARGE_ONES if body > SMALLEST_CAP else SMALL_ONES if size > TINY else TINY_ONES
        if self.budget is None and kind is not TEXT:
            return self._give(size, account, body, line)
        waiting = [w.account for w in self._line if w.line == line]
        if len(waiting) >= MOST_WAITING or waiting.count(account) >= MOST_WAITING_OF_ONE:
            raise NoRoom()
        me = _Waiting(account, line)
        self._line.append(me)
        deadline = _clock() + WAIT_SECONDS
        try:
            while True:
                me.woken.clear()
                mine = self._next(line) is me
                if mine and self._fits(size, line):
                    return self._give(size, account, body, line)
                left = deadline - _clock()
                if left <= 0:
                    if mine and line == LARGE_ONES and not self._large():
                        return self._alone(size, account, body)
                    raise NoRoom()
                await _wait_for(me.woken, min(_LOOK_AGAIN_SECONDS, left))
        finally:
            self._line.remove(me)
            self._wake_the_next()

    def _alone(self, size: int, account: str, body: int) -> Place:
        """The last look of a large one that would be the only one."""
        left = self._left()
        if left is None or size + SPARE_ALONE <= left:
            return self._give(size, account, body)
        raise TooMuch(max(SMALLEST_CAP, (left - SPARE_ALONE - BESIDE_THE_BODY) // MiB * MiB))

    def _give(self, size: int, account: str, body: int = 0, line: str = LARGE_ONES) -> Place:
        place = Place(self, size, account, body, line, self._served.get(account, 0))
        self._held.add(place)
        self._given += 1
        self._served[account] = self._given
        self._served.move_to_end(account)
        if len(self._served) > _REMEMBERED:
            self._served.popitem(last=False)
        return place

    def _let_go(self, place: Place) -> None:
        self._held.discard(place)
        self._wake_the_next()

    def _wake_the_next(self) -> None:
        for line in {w.line for w in self._line}:
            self._next(line).woken.set()


async def _wait_for(woken: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(woken.wait(), seconds)
    except asyncio.TimeoutError:
        pass


def budget_for(limit: Optional[int], used_at_rest: int, hashes: int, in_memory: bool) -> Optional[int]:
    """What the forms may take together with ``limit`` bytes; None for no bound."""
    if limit is None or not in_memory:
        return None
    return max(0, limit - used_at_rest - GROWN_SINCE_THE_START - hashes * hash_slots.PER_HASH_BYTES)


_forms: Optional[FormsInMemory] = None


def forms() -> FormsInMemory:
    """This process's places, counted at the first request that needs one."""
    global _forms
    if _forms is None:
        counted = hash_slots.turns()
        # Without the administration's own process: it runs for a while at a time, and what it takes then shows in
        # what is free.
        _forms = FormsInMemory(budget_for(counted.limit, hash_slots.at_rest(administration=False), counted.count,
                                          memory_limit.is_memory(tempfile.gettempdir())), hashing=counted.in_use)
    return _forms
