"""How much memory the files of requests that carry them whole may take together, and the line they wait in.

A multipart form is written whole to the temporary directory before its route runs (app/core/body_limit.py). In the
shipped compose files that is a tmpfs, so memory, and so it stays: what a person sends is never written to the
server's disk as it came. One such request is held to a cap of its own (MAX_SINGLE_REQUEST_UPLOAD_MB). Together they
were held to nothing: four files of 60 MB sent at the same moment to a vault of 512 MiB got its web server ended by
the system again and again, and none was stored.

So each of them takes a place here before its body is read:

  * together they take at most what the vault has beyond itself at rest and its password hashes (``budget_for``), and
    a place is given only while that much is free now (app/core/memory_limit.py, free_now) with one hash's worth to
    spare, so files that arrive do not cost somebody their sign-in;
  * what does not fit yet waits, its body unread, at most WAIT_SECONDS. Then it is answered 503 with Retry-After:
    nothing was stored. One that would be alone is let in then without the spare, where it fits: a vault that has
    grown for good would refuse everybody for ever;
  * the next is the one whose account holds no place, or held one the longest ago; among equals, the first to come.
    So nobody keeps the others out by sending one file after the other, and one account has at most
    MOST_WAITING_OF_ONE in the line;
  * a body that comes slower than SLOW_BYTES_A_SECOND over the last SLOW_WINDOW_SECONDS, after SLOW_AFTER_SECONDS,
    gives its place up when somebody else waits for one (408): one that stands still would keep the line from ever
    moving;
  * what can never fit is told so at once: ``largest`` is the limit its body is held to. A body up to SMALLEST_CAP is
    never refused for its size here.

Where the memory cannot be read, or the temporary directory is not in memory, nothing is held back.
"""
import asyncio
import collections
import json
import tempfile
import time
from typing import Callable, Optional

from app.core import hash_slots, memory_limit

MiB = 1024 * 1024
# What a request takes beside its body while it is stored: measured, 10 to 14 MiB.
BESIDE_THE_BODY = 16 * MiB
# How much more than right after its start a vault takes once it has worked for a while: measured, up to 25 MiB.
GROWN_SINCE_THE_START = 28 * MiB
SMALLEST_CAP = 8 * MiB
WAIT_SECONDS = 20.0
MOST_WAITING = 64
MOST_WAITING_OF_ONE = 16
RETRY_AFTER_SECONDS = 5
SLOW_BYTES_A_SECOND = 256 * 1024
SLOW_AFTER_SECONDS = 30.0
SLOW_WINDOW_SECONDS = 10.0
# How many accounts are remembered as served, the latest: more than can wait at once.
_REMEMBERED = 256
_LOOK_AGAIN_SECONDS = 0.25
_clock = time.monotonic

# Said with the limit where the memory is what sets it, and not the route's own cap.
WHY_LESS = "This server's memory has room for no more in one request."
BUSY_BODY = json.dumps({"detail": "The server has no room for another file sent this way right now. Nothing was "
                                  "stored. Try again in a few seconds."}).encode()
BUSY_HEADERS = [(b"retry-after", str(RETRY_AFTER_SECONDS).encode())]
SLOW_BODY = json.dumps({"detail": "The file came too slowly while others waited to send theirs. Nothing was stored. "
                                  "Send it in parts, with the resumable uploader "
                                  "(POST /vaults/{vault_id}/uploads)."}).encode()


class NoRoom(Exception):
    """No place came within the wait, or too many wait already."""


class _Waiting:
    """One request in the line."""

    def __init__(self, account: str):
        self.account = account
        self.woken = asyncio.Event()


class Place:
    """The memory one request of ``account`` may take, until it is let go."""

    def __init__(self, owner: "FormsInMemory", size: int, account: str = ""):
        self._owner = owner
        self.size = size
        self.account = account
        self.arrived = 0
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
        """Whether it keeps somebody else waiting with a body that hardly comes."""
        self._mark()
        now = _clock()
        if now - self._since < SLOW_AFTER_SECONDS or not self._owner.others_wait(self.account):
            return False
        at, had = self._marks[0]
        return self.arrived - had < (now - at) * SLOW_BYTES_A_SECOND

    def let_go(self) -> None:
        self._owner._let_go(self)


class FormsInMemory:
    """The places of one server process. Used on its event loop alone. ``budget``: the bytes they may take together,
    None for no bound; ``free``: what is free now, None when it cannot be read."""

    def __init__(self, budget: Optional[int], free: Callable[[], Optional[int]] = memory_limit.free_now):
        self.budget = budget
        self._free = free
        self._held = set()
        self._line = []
        self._served = collections.OrderedDict()              # account -> the count at its last place
        self._given = 0

    def largest(self, cap: int) -> int:
        """The largest body a request may carry here, its route allowing ``cap``."""
        if self.budget is None:
            return cap
        return min(cap, max(SMALLEST_CAP, self.budget - BESIDE_THE_BODY))

    def others_wait(self, account: str) -> bool:
        return any(w.account != account for w in self._line)

    def _fits(self, size: int, spare: int = hash_slots.PER_HASH_BYTES) -> bool:
        if self.budget is None:
            return True
        if self._held and sum(p.size for p in self._held) + size > self.budget:
            return False
        free = self._free()
        return free is None or size + spare <= free - sum(p.to_come() for p in self._held)

    def _next(self) -> _Waiting:
        """Whose turn it is: ``min`` keeps the first to come among equals."""
        holding = {p.account for p in self._held}
        return min(self._line, key=lambda w: (w.account in holding, self._served.get(w.account, 0)))

    async def take(self, body: int, account: str = "") -> Place:
        """A place for a request of ``account`` with a body of ``body`` bytes, waiting for it at most WAIT_SECONDS;
        else NoRoom."""
        size = body + BESIDE_THE_BODY
        if (len(self._line) >= MOST_WAITING
                or sum(w.account == account for w in self._line) >= MOST_WAITING_OF_ONE):
            raise NoRoom()
        me = _Waiting(account)
        self._line.append(me)
        deadline = _clock() + WAIT_SECONDS
        try:
            while True:
                me.woken.clear()
                mine = self._next() is me
                if mine and self._fits(size):
                    return self._give(size, account)
                left = deadline - _clock()
                if left <= 0:
                    if mine and not self._held and self._fits(size, spare=0):
                        return self._give(size, account)
                    raise NoRoom()
                await _wait_for(me.woken, min(_LOOK_AGAIN_SECONDS, left))
        finally:
            self._line.remove(me)
            self._wake_the_next()

    def _give(self, size: int, account: str) -> Place:
        place = Place(self, size, account)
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
        if self._line:
            self._next().woken.set()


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
                                          memory_limit.is_memory(tempfile.gettempdir())))
    return _forms
