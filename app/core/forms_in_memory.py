"""How much memory the requests that are held whole may take together, and the line they wait in.

A multipart form is written whole to the temporary directory before its route runs (app/core/body_limit.py). In the
shipped compose files that is a tmpfs, so memory, and so it stays: what a person sends is never written to the
server's disk as it came. One such request is held to a cap of its own (MAX_SINGLE_REQUEST_UPLOAD_MB). Together they
were held to nothing: four files of 60 MB sent at the same moment to a vault of 512 MiB got its web server ended by
the system again and again, and none was stored. A long note or email template is read whole too, and takes several
times its own size while it is stored: 24 of 7.4 MB at once did the same.

So each of them takes a place here before its body is read. It counts as its body and what its kind takes beside it
(``Kind``, each measured).

  * a **large** one (a body over SMALLEST_CAP): together they take at most what the vault has beyond itself at rest
    and its password hashes (``budget_for``), and a place is given only while that much is free now
    (app/core/memory_limit.py, free_now) with one hash's worth and some more to spare (BESIDE_LARGE): a file takes
    seconds or minutes to come, and somebody may sign in at any of them;
  * a **small** one (an email image, a note) stands in a line of its own and is let in beside the large ones, since it
    is through in a moment. One that is the only small one needs no hash's worth once it saw for QUIET_SECONDS that no
    password is being checked: a vault at its least memory never has one to spare, and it would wait for nothing. It
    looks that long since a file and a sign-in often come at the same moment, and both together do not fit there;
  * a **tiny** one (a logo up to 1.7 MiB: TINY with what it takes beside its body) needs no more than its own room, and
    waits for nobody but others like it, and for a larger one as said below;
  * what does not fit yet waits, its body unread, at most WAIT_SECONDS. Then it is answered 503 with Retry-After:
    nothing was stored. One that would not fit with everything here given back is told what would (``TooMuch``, 413),
    unless a password is being checked just then or it would have fitted a moment before: waiting again would not
    help it;
  * the next is the one whose account holds no place, or held one the longest ago; among equals, the first to come.
    So nobody keeps the others out by sending one file after the other, and one account has at most
    MOST_WAITING_OF_ONE in a line. Into a full line comes one more in the stead of the last of the account that has
    the most in it, which is answered 503: a few accounts would keep it full otherwise. One that would not fit with
    every place given back stands behind the others: it is never served, so it would stand first for good;
  * smaller ones go in beside larger ones, but not for ever before them: once a larger one has waited
    LARGER_FIRST_SECONDS, an account whose last turn was after that one's holds its next smaller ones back, until the
    end of their own wait, which is 503 then. Not for one that waits for others of its own line, or for its own
    account's;
  * a body of which nothing comes for STILL_SECONDS gives its place up (408), whoever waits, also nobody: its sender may
    be gone without a word (a laptop put to sleep, a line cut), and its own account could send nothing any more;
  * a body that comes slower than SLOW_BYTES_A_SECOND over the last SLOW_WINDOW_SECONDS, after SLOW_AFTER_SECONDS,
    gives its place up when somebody else waits for one, but only to one whose last turn was not after the sender's own:
    two on slow lines would end each other in turn, and neither would ever store anything. And no body takes longer than
    its length needs at that speed while anybody waits, its own account too. All these seconds are those in which its
    sender is waited for (``Place.waited``): a server that is held up itself ends nobody;
  * a file that is larger than the budget lets any be is told so at once: ``largest`` is the limit its body is held to,
    never less than SMALLEST_CAP;
  * a file that declares no length counts as the largest it may be, and at the end of its wait gets the room there is,
    its body held to that. One that is longer is answered 413, or 503 if others were here then (Place.for_now).

Where the memory cannot be read nothing is held back, and where the temporary directory is not in memory no file is;
email images and texts are.
What the vault may use is read once, as it starts: one that starts on a host short of memory at that moment keeps the
small budget until it starts again. And each server process counts its own (also the passwords it is asked to check):
the administration on demand (app/api/admin_server.py) has a budget beside the web server's, and only what is free now
is common to both.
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

    def body_in(self, room: int) -> int:
        """The largest body that takes no more than ``room`` with what it takes beside itself."""
        body = int((room - self.always) / (1 + self.times))
        return max(0, body if self.most is None else max(body, room - self.most))


# A file, a logo: 1.5 MiB beside 100 KiB, 1.8 beside 1 MiB, 13.5 beside 5, 16 beside 8, and no more beside larger ones.
FILE = Kind(2 * MiB, 2.5, 16 * MiB)
# An image for the emails goes into the database in one piece: 9.6 MiB beside 1 MiB, 49 beside 5.
IMAGE = Kind(2 * MiB, 10)
# A body that is read whole and parsed: 9 MiB beside 1 MiB, 27 beside 5.7, 16 beside 7.4 that are refused.
TEXT = Kind(4 * MiB, 5)
BESIDE_THE_BODY = FILE.most
# A text up to this takes no place: what anyone may send (app/core/body_limit.py bounds those that are not whole yet).
UNCOUNTED_TEXT = 64 * 1024
# What stays free beside a large body: one hash, and 16 MiB for what asks nobody. With the hash alone, 4 files of 20 MB
# and 25 people who signed in at once restarted a vault of 448 MiB that had grown to 344.
BESIDE_LARGE = hash_slots.PER_HASH_BYTES + 16 * MiB
# Of small ones that need no more than their own room: each at most, and all of them together.
TINY = 8 * MiB
TINY_TOGETHER = 16 * MiB
QUIET_SECONDS = 1.0
LARGE_ONES, SMALL_ONES, TINY_ONES = "large", "small", "tiny"
LARGER_THAN = {LARGE_ONES: (), SMALL_ONES: (LARGE_ONES,), TINY_ONES: (LARGE_ONES, SMALL_ONES)}
# How much more than right after its start a vault takes once it has worked for a while: measured, up to 25 MiB. Long
# notes added 50 to 75 more, until the connections that carried them were closed (app/core/database.py).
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
# Of one wait for the sender at most this much counts: the body is looked at more often, so one that took longer was
# held up by the server.
COUNTED_AT_ONCE = 2.0
LARGER_FIRST_SECONDS = 5.0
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
TOO_SLOW = "What you sent came too slowly, or stopped coming. Nothing was stored."
IN_PARTS = "Send it in parts, with the resumable uploader (POST /vaults/{vault_id}/uploads)."
TRY_AGAIN = "Try again."


class NoRoom(Exception):
    """No place came within the wait, or too many wait."""


class TooMuch(NoRoom):
    """Nor would one come: with nothing else here, bodies up to ``limit`` fit."""

    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit


class _Waiting:
    """One request that waits, in the ``line`` of its size. ``could``: whether it would fit with every place given back,
    as it was when it last looked; ``could_once``: at any of its looks, since a password check or a preview takes memory
    for a moment only. ``put_out``: another account's took its stead in a full line."""

    def __init__(self, account: str, line: str = LARGE_ONES, size: int = 0):
        self.account = account
        self.line = line
        self.size = size
        self.since = _clock()
        self.could = True
        self.could_once = False
        self.put_out = False
        self.woken = asyncio.Event()


class Place:
    """The memory one request of ``account`` may take, until it is let go. ``before``: the count of its account's last
    turn before this one (0: none remembered). ``limit``: what its body is held to, where it got less room than it asked
    for; ``for_now``: others were here then, and it might get more another time."""

    def __init__(self, owner: "FormsInMemory", size: int, account: str = "", body: int = 0, line: str = LARGE_ONES,
                 before: int = 0, limit: Optional[int] = None, for_now: bool = False):
        self._owner = owner
        self.size = size
        self.account = account
        self.line = line
        self.before = before
        self.limit = limit
        self.for_now = for_now
        self.arrived = 0
        self._whole = False
        self._longest = SLOW_AFTER_SECONDS + body / SLOW_BYTES_A_SECOND
        self._waited = 0.0                                    # the seconds its sender was waited for,
        self._silent = 0.0                                    # and those since something of it came
        self._marks = collections.deque([(0.0, 0)])           # after how many, and how much had come: the last window

    def waited(self, seconds: float) -> None:
        """Its sender was waited for once more, ``seconds`` long. What the application takes with what came is not
        counted, nor a wait that the server was too busy to end."""
        seconds = min(seconds, COUNTED_AT_ONCE)
        self._waited += seconds
        self._silent += seconds
        self._mark()

    def came(self, count: int) -> None:
        if count:
            self._silent = 0.0
        self.arrived += count
        self._mark()

    def whole(self) -> None:
        """Its body has come: from now on it may take all of its place."""
        self._whole = True

    def _mark(self) -> None:
        now = self._waited
        while len(self._marks) > 1 and self._marks[1][0] <= now - SLOW_WINDOW_SECONDS:
            self._marks.popleft()
        if now - self._marks[-1][0] >= 1.0:
            self._marks.append((now, self.arrived))

    def to_come(self) -> int:
        """What of it does not show in the memory in use yet."""
        return max(0, self.size - self.arrived)

    def given_back(self) -> int:
        """What is free again once it is let go, at most."""
        return self.size if self._whole else min(self.arrived, self.size)

    def too_slow(self) -> bool:
        """Whether it keeps somebody waiting with a body that hardly comes."""
        now = self._waited
        if now < SLOW_AFTER_SECONDS or not self._owner.anyone_waits():
            return False
        if now > self._longest:
            return True
        if not self._owner.others_wait(self):
            return False
        at, had = self._marks[0]
        return self.arrived - had < (now - at) * SLOW_BYTES_A_SECOND

    def gives_up(self) -> bool:
        """Whether its body is waited for no longer."""
        return self._silent >= STILL_SECONDS or self.too_slow()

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
        return any(w.could for w in self._line)

    def others_wait(self, place: Place) -> bool:
        """Whether somebody else waits who had no turn since ``place``'s account had its last one before this."""
        return any(w.could and w.account != place.account and self._served.get(w.account, 0) <= place.before
                   for w in self._line)

    def _left(self) -> Optional[int]:
        """What is free now beside all that is still on its way; None when it cannot be read."""
        free = self._free()
        return None if free is None else free - sum(p.to_come() for p in self._held)

    def _given_back(self) -> int:
        return sum(p.given_back() for p in self._held)

    def _could(self, me: _Waiting) -> bool:
        """Whether it would fit with every place here given back."""
        free = self._free()
        spare = BESIDE_LARGE if me.line == LARGE_ONES else 0
        return free is None or me.size + spare <= free + self._given_back()

    def _large(self) -> list:
        return [p for p in self._held if p.line == LARGE_ONES]

    def _lets_a_larger_one_go_first(self, me: _Waiting) -> bool:
        """Smaller ones, one after the other, would keep it out for ever. Not where it waits for others of its own
        line: those keep it out."""
        for line in LARGER_THAN[me.line]:
            other = self._next(line)
            if (other is not None and other.could_once and _clock() - other.since >= LARGER_FIRST_SECONDS
                    and self._served.get(me.account, 0) > self._served.get(other.account, 0)
                    and not any(p.line == line for p in self._held)
                    and not any(p.account == other.account for p in self._held)):
                return True
        return False

    def _look(self, me: _Waiting) -> None:
        me.could = self._could(me)
        me.could_once = me.could_once or me.could

    def _fits(self, me: _Waiting) -> bool:
        size, line = me.size, me.line
        if line == LARGE_ONES:
            large = self._large()
            if large and self.budget is not None and sum(p.size for p in large) + size > self.budget:
                return False
        left = self._left()
        beside = BESIDE_LARGE if line == LARGE_ONES else hash_slots.PER_HASH_BYTES
        if left is None or size + beside <= left:
            return True
        if line == LARGE_ONES or size > left:
            return False
        alike = sum(p.size for p in self._held if p.line == line)
        if line == TINY_ONES:
            return size + alike <= TINY_TOGETHER
        return not alike and _clock() - me.since >= QUIET_SECONDS and not self._hashing()

    def _next(self, line: str) -> Optional[_Waiting]:
        """Whose turn it is in this line: ``min`` keeps the first to come among equals."""
        holding = {p.account for p in self._held}
        return min((w for w in self._line if w.line == line), default=None,
                   key=lambda w: (not w.could, w.account in holding, self._served.get(w.account, 0)))

    async def take(self, body: int, account: str = "", kind: Kind = FILE, declared: bool = True) -> Place:
        """A place for a request of ``account`` with a body of ``body`` bytes, waiting for it at most WAIT_SECONDS;
        else NoRoom, or TooMuch where it could not have come. One that is not ``declared`` has up to ``body``: rather
        than TooMuch it gets the room there is (Place.limit)."""
        size = kind.with_its_body(body)
        line = LARGE_ONES if body > SMALLEST_CAP else SMALL_ONES if size > TINY else TINY_ONES
        if self.budget is None and kind is FILE:
            return self._give(size - body, account, body, line)       # its body goes to the disk
        self._make_room_in_the_line(line, account)
        me = _Waiting(account, line, size)
        self._look(me)
        self._line.append(me)
        try:
            while True:
                me.woken.clear()
                if me.put_out:
                    raise NoRoom()
                mine = self._next(line) is me
                mine = mine and not self._lets_a_larger_one_go_first(me)
                if mine and self._fits(me):
                    return self._give(size, account, body, line)
                self._look(me)
                left = me.since + WAIT_SECONDS - _clock()
                if left <= 0:
                    if not mine:
                        raise NoRoom()
                    return self._at_the_end(me, body, kind, declared)
                await _wait_for(me.woken, min(_LOOK_AGAIN_SECONDS, left))
        finally:
            if not me.put_out:
                self._line.remove(me)
            self._wake_the_next()

    def _make_room_in_the_line(self, line: str, account: str) -> None:
        """Room for one more of ``account`` in ``line``; NoRoom where there is none for it."""
        waiting = [w for w in self._line if w.line == line]
        many = collections.Counter(w.account for w in waiting)
        if many[account] >= MOST_WAITING_OF_ONE:
            raise NoRoom()
        if len(waiting) >= MOST_WAITING:
            account_with_most, most = many.most_common(1)[0]
            if most <= many[account] + 1:
                raise NoRoom()
            last = [w for w in waiting if w.account == account_with_most][-1]
            last.put_out = True
            self._line.remove(last)
            last.woken.set()

    def _at_the_end(self, me: _Waiting, body: int, kind: Kind, declared: bool) -> Place:
        """What the next in its line gets that does not fit at the end of its wait."""
        left = self._left()
        if left is None or self._hashing() or (not declared and self._large()):
            raise NoRoom()
        if declared and me.could_once:
            raise NoRoom()                                    # it may fit once these are done
        # What there is with everything here given back; one that declared no length takes what there is beside it.
        room = left + sum(p.to_come() + p.given_back() for p in self._held) if declared else left
        fits = kind.body_in(room - BESIDE_LARGE)
        if declared or not self._held:
            fits = max(fits, min(SMALLEST_CAP, kind.body_in(room)))
        fits = min(fits // MiB * MiB, body)
        if not fits:
            raise NoRoom()
        if declared:
            raise TooMuch(fits)
        return self._give(kind.with_its_body(fits), me.account, fits,
                          LARGE_ONES if fits > SMALLEST_CAP else SMALL_ONES, limit=fits)

    def _give(self, size: int, account: str, body: int = 0, line: str = LARGE_ONES,
              limit: Optional[int] = None) -> Place:
        place = Place(self, size, account, body, line, self._served.get(account, 0), limit,
                      for_now=limit is not None and bool(self._held))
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
