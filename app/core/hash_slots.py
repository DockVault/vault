"""How many password hashes run at once in this container, and the turn each one takes.

A password hash (Argon2id, app/core/security.py) takes 64 MiB of memory while it runs: a sign-in, a password set or
changed, a vault's password or passcode checked, an SFTP sign-in, a temporary credential made or checked, a
recovery code. Every one of them takes a turn here first, and the container runs as many at once as the memory it
may use leaves room for:

    turns = (memory limit - at_rest() - ROOM_BYTES) // PER_HASH_BYTES, at least LEAST and at most MOST

The memory limit is the container's (cgroup v2 ``memory.max``, cgroup v1 ``memory.limit_in_bytes``) or, where it has
none or one above the host's memory, what the host had free as the vault started plus what the vault used then
(app/core/memory_limit.py). It is read once, at the first hash of the process (the start: the sign-in stand-ins are
made then; the web server, the SFTP server and the administration each read their own), and the log says it with the
count.

What the vault uses at rest depends on what runs in its container: the web server alone, or the SFTP server and the
administration's own process beside it (at_rest). ROOM_BYTES more is left to everything that is not a hash. Measured
on a vault limited to 512 MiB, its SFTP server beside it, at rest at 318 MiB: with four hashes at once, four people
signing in at the same moment got the web server ended by the system; with two, 25 people were all in, but files
sent and previewed at the same time got it ended; with one, four transfers and eight previews beside them peaked at
469 MiB, and 25 people alone were in within 2.5 to 3.7 seconds, about as fast as with two. So such a vault hashes one
at a time in 512 MiB, and eight from 958 MiB. A container with less than the vault at rest, one hash and what comes
with it (least_to_sign_in) may lose its web server as people sign in: one is let in all the same, as nobody could sign
in otherwise, and the start's line and the busy line say so. They also say it when the administration on demand would
not fit beside the vault.

The web server, the SFTP server and the administration's own process run in one container and share its memory, so
they share the turns: each turn is an exclusive lock (flock) on a file of its own in a directory in the temporary
directory, which a process holds while its hash runs and the system lets go of if the process ends. Where those
files cannot be used (no fcntl, a directory another user owns), each process counts its own.

Turns are given in the order they were asked for within a process, threads and requests in one line (_Turns), so a
stream of vault passwords never keeps a sign-in waiting behind those that came after it. Between the processes there
is no such line: a process that has taken the same turn IN_A_ROW times running leaves it free for a moment
(LEFT_FREE_SECONDS), in which another one that waits finds it.

Waiting is short and holds nothing:

  * a route that always hashes takes its turn before anything else (a dependency declared before the database
    session), waiting at most REQUEST_WAIT_SECONDS without a thread or a connection: take_for_request gives it back
    when the first hash run on it ends (a sign-in: what follows its check is database work), keep_for_request when
    the request ends (a request that hashes again after it has spent something, a step-up's code, so that a later
    hash of it is never refused);
  * a signed-in person's request that sets a password for something they make or manage (an account, a vault, a link)
    takes it the same way, one such request at a time in the line (take_to_set_for_request);
  * a route that hashes only sometimes (the check of a vault's or a link's password, signing up) hands its hash to a
    thread of its own (off_the_loop), where it waits at most THREAD_WAIT_SECONDS. So many run or wait there at once
    at most (HAND_OFFS_AT_MOST), as such a request holds a database connection; one more waits in line for a place at
    most PLACE_WAIT_SECONDS, without a thread, and the check of a vault's password without a connection;
  * a hash run on the server's event loop never waits for a turn once the server serves requests (the loop answers
    every one of them): with none free it is refused at once. No route hashes there now; a hash that ever does is
    refused, not waited for. Before then (a web server's start, which makes the first administrator on the loop) it
    waits as a thread's does: no request is waiting on the loop yet. Any other loop (a thread's own asyncio.run)
    waits as a thread does;
  * a hash run in another thread waits at most THREAD_WAIT_SECONDS;

nothing waits for a turn while it holds a lock of the database: a route makes its hash before it takes one, and the
password nobody knows of an account that has none is made without hashing (app/core/security.hash_nobody_knows);

a turn is taken only while a hash's memory is free, and some to spare (_Turns._room): the turns are counted for a
vault with ROOM_BYTES of other work, and one may have more just then. So a hash waits for room as it waits for a turn,
both together no longer than for a turn alone. This is asked only where the container has a limit of its own that leaves
room for a hash beside that work: in a smaller one there might never be any, and nobody could sign in. For the same
reason a container that stays full does not keep people out for good: once KEPT_OUT_SECONDS have passed in which none
began, one begins all the same (_Turns._kept_out). The hashes a server's start makes for itself never wait for it;

and a hash that gets no turn raises Busy: a 503 with Retry-After, in the vault's words (the sign-in's on a sign-in).
"""
import asyncio
import collections
import contextvars
import os
import stat
import tempfile
import threading
import time
from typing import Optional

from fastapi import HTTPException

from app.core import admin_on_demand, memory_limit
from app.core.sftp_versions import COMBINED_SFTP_ENV

PER_HASH_BYTES = 64 * 1024 * 1024       # the hasher's memory_cost (65536 KiB); pinned against it by the tests
# What the vault's processes use at rest, each of them measured in its container without the file cache, after it had
# served for some minutes: the launcher and the web server 203 MiB, the SFTP server 107 to 114 MiB more, the
# administration's own process 140 MiB more. Measure them again when much is added to what they import.
WEB_AT_REST_BYTES = 204 * 1024 * 1024
SFTP_AT_REST_BYTES = 114 * 1024 * 1024
ADMIN_AT_REST_BYTES = admin_on_demand.AT_REST_BYTES
# What a sign-in takes beside its hash: the page that opens and what it asks for. Of twenty vaults of 384 MiB with their
# SFTP server four lost their web server to 25 people who signed in at once and did nothing else.
BESIDE_A_HASH_BYTES = 16 * 1024 * 1024
# And what is left to the rest of its work: files on their way, previews, the pages people load.
ROOM_BYTES = 128 * 1024 * 1024
LEAST = 1
MOST = 8
# What has to be free beside a hash's own memory as it begins: what the others take while it runs. More of it keeps more
# people waiting on a busy vault.
SPARE_BYTES = 12 * 1024 * 1024
FULL_FOR_SECONDS = 0.1                  # how long the answer that there is no room is kept
FULL_NOTICED_SECONDS = 1.0              # the log says it once somebody has waited so long for room,
FULL_SAID_EVERY_SECONDS = 600.0         # and not again for so long
# Where the container stays full, one hash begins without room after so long without any: otherwise nobody could sign in
# until somebody restarts the vault. The one that begins found no room itself for some seconds, so that a wait of long
# ago lets nobody into a container that is full for a moment.
KEPT_OUT_SECONDS = 300.0
KEPT_OUT_ITSELF_SECONDS = 5.0

REQUEST_WAIT_SECONDS = 10.0
THREAD_WAIT_SECONDS = 10.0
PLACE_WAIT_SECONDS = 5.0
RETRY_AFTER_SECONDS = 5
_POLL_SECONDS = 0.02
# A process that took the same turn this many times running, others of its own waiting behind each, leaves it free for
# this long: longer than the pause between two looks of another process that waits for it.
IN_A_ROW = 4
LEFT_FREE_SECONDS = _POLL_SECONDS * 1.25
# How long after a hash another is expected (_Turns.in_use): people sign in one after the other, and a page that opens
# asks for more than one.
JUST_NOW_SECONDS = 1.0

BUSY_WORDS = "The vault is busy with this right now. Try again in a moment."


class Busy(HTTPException):
    """No turn came within the wait: 503 with Retry-After. A sign-in route says it in the sign-in's words (the
    handler in app/api/api_server.py). ``short_of`` says for the log what else it was that did not come, where it was
    not a turn."""

    def __init__(self, short_of: Optional[str] = None):
        self.short_of = short_of
        super().__init__(status_code=503, detail=BUSY_WORDS, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})


NO_ROOM = "the vault's container had too little memory free for a password hash within the wait"
# Called on the server's event loop, again and again, while a hash waits for room and has done so for a moment: has
# memory given back that nobody makes use of (app/api/api_server.py sets it).
make_room = None


# ---- how many ----------------------------------------------------------------------------------------------------

def at_rest(environ=None, *, administration: bool = True) -> int:
    """What the processes of this container use at rest. Whether the SFTP server is one of them the launcher says
    (run_combined.py); a server that runs alone in its container is counted as the web server, the larger of the two.
    ``administration``: with the administration's own process, where the deployment runs one on demand."""
    env = os.environ if environ is None else environ
    used = WEB_AT_REST_BYTES
    if str(env.get(COMBINED_SFTP_ENV) or "").strip().lower() == "on":
        used += SFTP_AT_REST_BYTES
    if administration and admin_on_demand.on_demand(env):
        used += ADMIN_AT_REST_BYTES
    return used


def least_to_sign_in(*, administration: bool = False) -> int:
    """The least this vault needs to sign people in: itself at rest, one hash and what comes with it.
    ``administration``: to have the administration on demand open beside it as well, somebody signed in there."""
    return at_rest(administration=False) + (admin_on_demand.OPENING_BYTES if administration
                                            else PER_HASH_BYTES + BESIDE_A_HASH_BYTES)


def turns_for(limit: Optional[int], used_at_rest: Optional[int] = None) -> int:
    """How many hashes run at once with ``limit`` bytes (None: unknown, the most)."""
    if limit is None:
        return MOST
    used = at_rest() if used_at_rest is None else used_at_rest
    return max(LEAST, min(MOST, (limit - used - ROOM_BYTES) // PER_HASH_BYTES))


# ---- the turns ---------------------------------------------------------------------------------------------------

def _shared_directory() -> Optional[str]:
    """The directory of the turns' lock files, made for this user only; None when it cannot be used safely."""
    try:
        import fcntl  # noqa: F401 -- not on every system
    except ImportError:
        return None
    path = os.path.join(tempfile.gettempdir(), f"dockvault-hash-turns-{os.getuid()}")
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        return None
    return path


class _Waiter:
    """One that waits for a turn: a thread, or a request on an event loop. ``wake`` tells it to look again."""

    __slots__ = ("wake",)

    def __init__(self, wake):
        self.wake = wake


class _Turns:
    """The container's turns as this process takes them: an index is held by at most one thread of this process,
    and, through its lock file, by at most one process of the container. Those of this process that wait stand in one
    line: only the first of it looks for a free turn, and is woken as this process gives one back; another process's
    is seen at its next look."""

    def __init__(self, count: int, directory: Optional[str], limit: Optional[int] = None, own: bool = False,
                 how: str = "nothing that could be read"):
        self.count = count
        self.directory = directory
        self.limit = limit                         # the memory the count was made for (None: not read)
        self.own = own                             # whether that is its container's own limit
        self.how = how                             # what the memory was read from, for the log
        self._lock = threading.Lock()
        self._line = collections.deque()           # the _Waiters, the one that came first at its head
        self._held = set()
        self._files = {}
        self._running = {}                         # index -> (times taken running, when last given back)
        self._pid = os.getpid()
        self._last_ended = float("-inf")
        self._full_until = float("-inf")           # until when the answer that there is no room holds
        self._full_since = None                    # since when hashes wait for room, None: they do not
        self._full_said = float("-inf")
        self._none_since = None                    # since when hashes found no room and none began, None: one began

    def _file(self, index: int) -> Optional[int]:
        fd = self._files.get(index)
        if fd is None:
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                fd = os.open(os.path.join(self.directory, f"turn-{index}"), flags, 0o600)
            except OSError:
                return None
            self._files[index] = fd
        return fd

    def _this_process(self) -> None:
        """A forked child: the parent's turns are not its own, nor those that wait in it. Under self._lock."""
        if os.getpid() != self._pid:
            self._held, self._files, self._running, self._pid = set(), {}, {}, os.getpid()
            self._line.clear()

    def _others_run(self, mine: int) -> int:
        """How many of the other turns are taken, in this process or another. Under self._lock."""
        others = 0
        for index in range(self.count):
            if index == mine:
                continue
            fd = None if index in self._held or self.directory is None else self._file(index)
            if fd is None:
                others += index in self._held
                continue
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                others += 1
        return others

    def _room(self, mine: int) -> bool:
        """Whether a hash fits into what is free now: it takes its memory at once. The others that run are counted as
        if they had not taken theirs yet, as one that has just begun has not. Under self._lock."""
        if not self.own or self.limit is None \
                or self.limit < at_rest(administration=False) + ROOM_BYTES + PER_HASH_BYTES:
            return True                            # no limit of its own, or one that may never leave room
        free = memory_limit.left_at_once()
        if free is None or free >= self.count * PER_HASH_BYTES + SPARE_BYTES:
            return True
        return free >= (1 + self._others_run(mine)) * PER_HASH_BYTES + SPARE_BYTES

    def _kept_out(self, now: float) -> bool:
        """Whether one begins although there is no room: none has for KEPT_OUT_SECONDS, and somebody has waited for it
        until now. Each process of the container counts its own: what begins in the other one resets nothing here.
        Under self._lock."""
        if now - self._none_since < KEPT_OUT_SECONDS or now - self._full_since < KEPT_OUT_ITSELF_SECONDS:
            return False
        print(f"No password check has begun for {(now - self._none_since) / 60:.0f} minutes, as the vault's container "
              "stayed full, so one begins without the memory it needs. If the vault restarts now, this is why. "
              f"Give the container more memory than its {memory_limit.describe(self.limit)}", flush=True)
        return True

    def _is_full(self, now: float) -> None:
        """There is no room for a hash. Under self._lock."""
        if self._none_since is None:
            self._none_since = now
        if self._full_since is None or now - self._full_until > FULL_NOTICED_SECONDS:
            self._full_since = now                 # none has asked for a while: a new wait
        self._full_until = now + FULL_FOR_SECONDS
        if now - self._full_since < FULL_NOTICED_SECONDS:
            return
        if now - self._full_said >= FULL_SAID_EVERY_SECONDS:
            self._full_said = now
            print(f"Sign-ins wait: the vault's container is full. Less than {(PER_HASH_BYTES + SPARE_BYTES) >> 20} MiB "
                  f"of its {memory_limit.describe(self.limit)} are free, and a password check needs that much. If you "
                  "see this often, give the container more memory", flush=True)
        if make_room is not None and _server_loop is not None:
            try:
                _server_loop.call_soon_threadsafe(make_room)
            except RuntimeError:                   # the server has ended
                pass

    def short_of(self) -> Optional[str]:
        """What a wait that ends now was for, where it was not a turn (Busy.short_of)."""
        full = self._full_since is not None and time.monotonic() - self._full_until < FULL_NOTICED_SECONDS
        return NO_ROOM if full else None

    def _try(self, needs_room: bool = True) -> Optional[int]:
        """A free index, held from now on, or None: also where the hash would not fit into the memory that is free,
        with ``needs_room``. Under self._lock."""
        now = time.monotonic()
        if needs_room and now < self._full_until:
            return None
        index = self._try_one()
        if index is None or not needs_room:
            return index
        room = self._room(index)
        if not room:
            self._is_full(now)
        if room or self._kept_out(now):
            self._full_since = self._none_since = None
            return index
        self._unlock(index)
        self._held.discard(index)
        return None

    def _try_one(self) -> Optional[int]:
        """A free index, held from now on, or None. Under self._lock. The first turn is looked at last: it is the only
        one the SFTP server takes beside a web server that has several (at_most_one_unless_its_own_limit)."""
        self._this_process()
        now = time.monotonic()
        for index in reversed(range(self.count)):
            if index in self._held:
                continue
            times, given = self._running.get(index, (0, 0.0))
            if now - given >= LEFT_FREE_SECONDS:
                times = 0                          # it stood free for a moment: anyone could take it
            if self.directory is not None:
                if times >= IN_A_ROW:
                    continue                       # left to another process for a moment
                import fcntl
                fd = self._file(index)
                if fd is None:
                    continue
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue                       # another process holds it
            self._held.add(index)
            self._running[index] = (times + 1, now)
            return index
        return None

    def in_use(self) -> bool:
        """Whether this process runs a hash now, or ran one in the last JUST_NOW_SECONDS, or one waits for a turn:
        people who sign in at the same time have a moment between them."""
        with self._lock:
            self._this_process()
            return bool(self._held or self._line) or time.monotonic() - self._last_ended < JUST_NOW_SECONDS

    def running(self) -> int:
        """How many hashes this process runs now."""
        return len(self._held)

    def _wake_the_first(self) -> None:
        """Under self._lock."""
        if self._line:
            try:
                self._line[0].wake()
            except RuntimeError:                   # its event loop has ended, and nothing waits there any more
                pass

    def try_take(self) -> Optional[int]:
        """One free at once, or None: also while others wait, whose turn it then is."""
        with self._lock:
            self._this_process()
            return None if self._line else self._try()

    def join(self, wake) -> _Waiter:
        """Stand at the end of the line. Leave it (``leave``) whatever happens."""
        waiter = _Waiter(wake)
        with self._lock:
            self._this_process()
            self._line.append(waiter)
        return waiter

    def look(self, waiter: _Waiter, needs_room: bool = True) -> Optional[int]:
        """A free index for the first in the line, who then leaves it; None for everyone else, with none free, or
        without room for its hash."""
        with self._lock:
            if not self._line or self._line[0] is not waiter:
                return None
            index = self._try(needs_room)
            if index is not None:
                self._line.popleft()
                self._wake_the_first()
            return index

    def leave(self, waiter: _Waiter) -> None:
        with self._lock:
            if waiter in self._line:
                first = self._line[0] is waiter
                self._line.remove(waiter)
                if first:
                    self._wake_the_first()

    def take(self, wait: Optional[float]) -> int:
        """An index for a thread, waiting at most ``wait`` seconds; Busy when none came. None: as long
        as it takes for a turn, and whether there is room is not asked."""
        deadline = None if wait is None else time.monotonic() + wait
        woken = threading.Event()
        waiter = self.join(woken.set)
        try:
            while True:
                woken.clear()
                index = self.look(waiter, needs_room=wait is not None)
                if index is not None:
                    return index
                left = _POLL_SECONDS if deadline is None else min(_POLL_SECONDS, deadline - time.monotonic())
                if left <= 0:
                    raise Busy(self.short_of())
                woken.wait(left)
        finally:
            self.leave(waiter)

    async def take_on_the_loop(self, wait: float) -> int:
        """``take`` for a request on its event loop: it holds no thread while it waits."""
        deadline = time.monotonic() + wait
        loop = asyncio.get_running_loop()
        woken = asyncio.Event()
        waiter = self.join(lambda: loop.call_soon_threadsafe(woken.set))
        try:
            while True:
                woken.clear()
                index = self.look(waiter)
                if index is not None:
                    return index
                left = min(_POLL_SECONDS, deadline - time.monotonic())
                if left <= 0:
                    raise Busy(self.short_of())
                try:
                    await asyncio.wait_for(woken.wait(), left)
                except asyncio.TimeoutError:
                    pass
        finally:
            self.leave(waiter)

    def _unlock(self, index: int) -> None:
        """Under self._lock."""
        if self.directory is not None and index in self._files and os.getpid() == self._pid:
            import fcntl
            try:
                fcntl.flock(self._files[index], fcntl.LOCK_UN)
            except OSError:
                pass

    def give_back(self, index: int) -> None:
        with self._lock:
            if index not in self._held:
                return
            self._unlock(index)
            self._held.discard(index)
            self._last_ended = time.monotonic()
            self._running[index] = (self._running.get(index, (0, 0.0))[0], time.monotonic())
            self._wake_the_first()


_turns: Optional[_Turns] = None
_turns_lock = threading.Lock()


def turns() -> _Turns:
    global _turns
    if _turns is None:
        with _turns_lock:
            if _turns is None:
                reading = memory_limit.for_the_vault()
                _turns = _Turns(turns_for(reading.limit), _shared_directory(), reading.limit, reading.own,
                                reading.how)
    return _turns


def say_the_count() -> None:
    """The line each server's log gets as it starts: how many hashes run at once, for how much memory, and what that
    was counted from. Said by the servers and not as the turns are counted, which importing the application does (its
    stand-in hash is made then): a command that only imports it prints nothing of its own."""
    counted = turns()
    too_little = counted.limit is not None and counted.limit < least_to_sign_in()
    print(f"Password hashes: {as_said(counted)}, counted from {counted.how}"
          f"{'. A sign-in may get the web server ended by the system' if too_little else ''}", flush=True)


def as_said(counted: Optional[_Turns] = None) -> str:
    """How many hashes run at once, and for how much memory: "1 at once for the 336 MiB this vault may use", with
    the least a vault needs to sign people in where it has less (the busy line says it)."""
    counted = counted or turns()
    if counted.limit is None:
        return f"{counted.count} at once"
    said = f"{counted.count} at once for the {memory_limit.describe(counted.limit)} this vault may use"
    if counted.limit < least_to_sign_in():
        said += (f", less than the about {memory_limit.describe(least_to_sign_in())} a vault needs to sign "
                 f"people in")
    elif admin_on_demand.on_demand(os.environ) and counted.limit < least_to_sign_in(administration=True):
        said += (f", less than the about {memory_limit.describe(least_to_sign_in(administration=True))} it needs with "
                 f"the administration on demand open")
    return said


# ---- a turn held for a request -----------------------------------------------------------------------------------

class Turn:
    """One turn, held for a request or for a hash. A hash run while its context holds a live turn runs on it; the
    turn is given back when its holder lets it go and no hash still runs on it (a request ended while the thread
    it handed its hash to still runs it). With ``once``, it is let go as the first hash run on it ends: a later
    hash of the request takes a turn of its own. Hashes run on it at the same time (threads that copied one
    request's context) share it: nothing in the vault does that."""

    def __init__(self, owner: _Turns, index: int, once: bool = False):
        self._owner = owner
        self._index = index
        self._lock = threading.Lock()
        self._riders = 0
        self._closing = False
        self._done = False
        self._once = once

    def live(self) -> bool:
        """Whether a hash that begins now would run on it."""
        with self._lock:
            return not self._closing

    def ride(self) -> bool:
        with self._lock:
            if self._closing:
                return False
            self._riders += 1
            return True

    def _settle(self) -> None:
        give = False
        with self._lock:
            if self._closing and self._riders == 0 and not self._done:
                self._done = give = True
        if give:
            self._owner.give_back(self._index)

    def alight(self) -> None:
        with self._lock:
            self._riders -= 1
            if self._once and self._riders == 0:
                self._closing = True
        self._settle()

    def release(self) -> None:
        with self._lock:
            self._closing = True
        self._settle()


_held: contextvars.ContextVar = contextvars.ContextVar("dockvault_hash_turn", default=None)


_THREAD_WAIT = object()

# The event loop of this process's server once it answers requests: a server says so (serving()) once its start is
# done, as it begins to answer. Until then a hash on the event loop waits for its turn as a thread's does, so a start
# that makes the first administrator while another process of the container hashes is not refused.
_server_loop = None


def serving() -> None:
    """Called by a server on its event loop as its start ends: from now on a hash on that loop never waits for a
    turn, and neither does a database checkout there (app/core/database.py)."""
    global _server_loop
    try:
        _server_loop = asyncio.get_running_loop()
    except RuntimeError:
        _server_loop = None


def servers_loop():
    """The event loop of this process's server once it serves requests, or None."""
    return _server_loop


def on_the_servers_loop() -> bool:
    """Whether this runs on the event loop of a server that serves requests: the loop every request needs, which
    must never wait. Any other loop (a thread's own asyncio.run) and every thread wait as before."""
    if _server_loop is None:
        return False
    try:
        return asyncio.get_running_loop() is _server_loop
    except RuntimeError:
        return False


class turn:
    """``with hash_slots.turn():`` around a memory-hard hash. Rides the turn its context holds; else takes one: on
    the event loop of a server that serves only if one is free now, elsewhere waiting at most ``wait`` seconds
    (THREAD_WAIT_SECONDS; None: as long as it takes, for the stand-ins made at the start; 0: only one free at once).
    Raises Busy when none came. A hash nested in it runs on the same turn."""

    def __init__(self, wait=_THREAD_WAIT):
        self._wait = THREAD_WAIT_SECONDS if wait is _THREAD_WAIT else wait
        self._rode = None
        self._mine = None
        self._token = None

    def __enter__(self):
        held = _held.get()
        if held is not None and held.ride():
            self._rode = held
            return self
        owner = turns()
        if on_the_servers_loop():
            index = owner.try_take()
            if index is None:
                raise Busy(owner.short_of())
        else:
            index = owner.take(self._wait)
        self._mine = Turn(owner, index)
        self._token = _held.set(self._mine)
        return self

    def __exit__(self, *exc):
        if self._rode is not None:
            self._rode.alight()
            return False
        try:
            _held.reset(self._token)
        except ValueError:
            pass
        self._mine.release()
        return False


async def _a_turn_for_the_request(once: bool) -> Turn:
    owner = turns()
    held = Turn(owner, await owner.take_on_the_loop(REQUEST_WAIT_SECONDS), once=once)
    _held.set(held)
    return held


async def take_for_request():
    """FastAPI dependency for a route that hashes a password: its turn, taken before the database session, waiting
    at most REQUEST_WAIT_SECONDS with no thread and no connection, and given back when the first hash run on it
    ends (or the request ends, if it never hashes). Declare it before ``get_db``. The work the route hands to a
    thread (off_the_loop, app/core/auth_offload.run_offloaded: both carry the context) runs its hash on this turn;
    a later hash of the request takes a turn of its own."""
    held = await _a_turn_for_the_request(once=True)
    try:
        yield
    finally:
        held.release()


async def keep_for_request():
    """As take_for_request, but the turn is kept until the request ends: for a route that hashes again after it has
    spent something (a step-up's recovery or authenticator code, a password change's step-up receipt), so that a
    later hash of it never waits or is refused once the first is done."""
    held = await _a_turn_for_the_request(once=False)
    try:
        yield
    finally:
        held.release()


# Requests of signed-in people that set a password for something they make or manage (an account, a vault, a link)
# enter the line of the turns one at a time; the others wait in a line of their own, as long as a sign-in waits for its
# place (app/core/auth_offload.py). An administrator's program that makes thirty accounts at once so stands before a
# sign-in with one of them, not with thirty, which would take longer than the sign-in waits.
SETTING_WAIT_SECONDS = 15.0
_setting = asyncio.Semaphore(1)


async def take_to_set_for_request():
    """As take_for_request, for a signed-in person's request that sets a password for something they make or manage:
    it waits, with no thread and no connection, first for the one before it to have its turn (at most
    SETTING_WAIT_SECONDS), then for its own. Declare it before ``get_db`` and after the check of the request's
    token."""
    try:
        await asyncio.wait_for(_setting.acquire(), SETTING_WAIT_SECONDS)
    except asyncio.TimeoutError:
        raise Busy("others that set a password waited for a turn before it") from None
    try:
        held = await _a_turn_for_the_request(once=True)
    finally:
        _setting.release()
    try:
        yield
    finally:
        held.release()


def let_go() -> None:
    """For a route that took its turn first and finds that it has nothing to hash: the turn is given back now, not at
    the request's end. A hash that runs after all takes a turn of its own."""
    held = _held.get()
    if held is not None:
        held.release()


# ---- a hash handed to a thread -------------------------------------------------------------------------------------

# Threads of their own, so that a hash handed off never waits behind the event loop's shared threads, where a
# synchronous route may wait up to the pool's timeout for a database connection the handing request holds. A thread
# here waits only for a turn (THREAD_WAIT_SECONDS), or for a connection as any thread does, and runs the hash, with the
# request's session where it reads. A request that holds its turn already has threads of its own, one for each turn
# there can be: behind threads that wait for the very turn it holds it would wait for them, and they for it.
HAND_OFF_THREADS = MOST
# How many hand-offs without a turn of their own run at once: as many as there can be turns, as more would only wait for
# one. Each holds a database connection (its request read the account first), out of the LOOP_RESERVE the pool keeps
# for everything but transfers and sign-ins (app/core/database.py), so these and those in line that keep theirs are
# together no more than that. One more waits in line for a place, first come first served, on the event loop and
# with no thread, at most PLACE_WAIT_SECONDS; then it is refused as busy, before it checks anything. Every request into
# a vault with a password checks it (a listing, a preview, each chunk of an upload), so a few people uploading into
# such vaults meet this, and they give their database connection back before they wait (``off_the_loop_letting_go``).
# The others in line hold theirs, so at most HOLDING_IN_LINE_AT_MOST of them wait and one more is refused at once.
# Many of these others are not asked again when refused (a stranger giving an upload link's password, say), so the
# checks into vaults, of which one person's uploads send several at once, never take the last PLACES_KEPT places.
HAND_OFFS_AT_MOST = HAND_OFF_THREADS
HOLDING_IN_LINE_AT_MOST = 2
PLACES_KEPT = 2
_hand_offs = None
_hand_offs_with_a_turn = None
_handed = 0                             # the places taken
_handed_letting_go = 0                  # and by requests that give their connection back before they wait
_hand_offs_lock = threading.Lock()
_place_line = collections.deque()       # the requests that wait for a place, first come first (_InLine)


class _InLine:
    """A request that waits for a place among the hand-offs."""
    __slots__ = ("loop", "woken", "given", "holds")

    def __init__(self, holds: bool):
        self.loop = asyncio.get_running_loop()
        self.woken = asyncio.Event()
        self.given = False              # a place is its own, whether or not it has seen it yet
        self.holds = holds              # it keeps its database connection meanwhile


def _take_one(holds: bool) -> bool:
    """Takes a place if one is free for such a request (_hand_offs_lock held)."""
    global _handed, _handed_letting_go
    if _handed >= HAND_OFFS_AT_MOST:
        return False
    if not holds:
        if _handed_letting_go >= max(1, HAND_OFFS_AT_MOST - PLACES_KEPT):
            return False
        _handed_letting_go += 1
    _handed += 1
    return True


def _hand_off_pools():
    global _hand_offs, _hand_offs_with_a_turn
    if _hand_offs_with_a_turn is None:
        with _hand_offs_lock:
            if _hand_offs_with_a_turn is None:
                from concurrent.futures import ThreadPoolExecutor
                _hand_offs = ThreadPoolExecutor(max_workers=HAND_OFF_THREADS, thread_name_prefix="hash-hand-off")
                _hand_offs_with_a_turn = ThreadPoolExecutor(max_workers=MOST, thread_name_prefix="hash-hand-off-turn")
    return _hand_offs, _hand_offs_with_a_turn


def _one_fewer(holds: bool, _done=None) -> None:
    """The place such a request took is free: the first in line that may have it has it, or it is nobody's."""
    global _handed, _handed_letting_go
    with _hand_offs_lock:
        _handed -= 1
        if not holds:
            _handed_letting_go -= 1
        for waiting in list(_place_line):
            if not _take_one(waiting.holds):
                continue                # a place kept for the others, perhaps for one further back
            _place_line.remove(waiting)
            try:
                waiting.loop.call_soon_threadsafe(waiting.woken.set)
            except RuntimeError:        # its event loop has ended
                _handed -= 1
                if not waiting.holds:
                    _handed_letting_go -= 1
                continue
            waiting.given = True
            return


def _busy_for_a_place() -> Busy:
    return Busy(f"{HAND_OFFS_AT_MOST} checks handed to the password hashes' threads already ran or waited for one")


async def _take_a_place(let_go) -> None:
    """A place among the hand-offs, at once or after a wait in line (HAND_OFFS_AT_MOST, above), else Busy.
    ``let_go``: called before a wait, gives the request's database connection back; None: the request keeps it."""
    holds = let_go is None
    with _hand_offs_lock:
        if _take_one(holds):            # none in line could have had it: a place given back goes to the line first
            return
        if holds and sum(w.holds for w in _place_line) >= HOLDING_IN_LINE_AT_MOST:
            raise _busy_for_a_place()
        mine = _InLine(holds=holds)
        _place_line.append(mine)
    try:
        if let_go is not None:
            let_go()
        try:
            await asyncio.wait_for(mine.woken.wait(), PLACE_WAIT_SECONDS)
        except asyncio.TimeoutError:
            pass
    except BaseException:
        with _hand_offs_lock:
            given = mine.given
            if not given:
                _place_line.remove(mine)
        if given:
            _one_fewer(holds)
        raise
    with _hand_offs_lock:
        if mine.given:
            return
        _place_line.remove(mine)
    raise _busy_for_a_place()


async def off_the_loop(fn, /, *args, **kwargs):
    """``fn(*args, **kwargs)`` in a thread of the hand-off pools with the caller's context variables (the request's
    turn, a vault's passcode): a hash in it waits for its turn there, at most THREAD_WAIT_SECONDS, never on the
    event loop. Its errors are raised here. A request cancelled meanwhile waits for its end (app/core/off_loop.py),
    as it uses the request's database session; one no thread took yet is not run.

    While HAND_OFFS_AT_MOST others run or wait for a thread, it waits in line for a place, at most PLACE_WAIT_SECONDS,
    and raises Busy, ``fn`` not run, when none came or too many wait already (HOLDING_IN_LINE_AT_MOST); never for a
    request that holds its turn."""
    return await _handed_off(None, fn, *args, **kwargs)


async def off_the_loop_letting_go(let_go, fn, /, *args, **kwargs):
    """``off_the_loop`` for a request that can give its database connection back (``let_go()``, called on the event
    loop) before it waits for a place: any number of these may wait in line. Not called when a place is free.
    They never take the last PLACES_KEPT places."""
    return await _handed_off(let_go, fn, *args, **kwargs)


async def _handed_off(let_go, fn, /, *args, **kwargs):
    import functools
    from app.core.off_loop import its_end
    context = contextvars.copy_context()
    work = functools.partial(context.run, fn, *args, **kwargs)
    without, with_a_turn = _hand_off_pools()
    holds = let_go is None
    held = _held.get()
    if held is not None and held.live():
        return await its_end(with_a_turn.submit(work), drop_if_not_begun=True)
    await _take_a_place(let_go)
    try:
        running = without.submit(work)
    except BaseException:
        _one_fewer(holds)
        raise
    # Also for one whose request ended before a thread took it.
    running.add_done_callback(functools.partial(_one_fewer, holds))
    return await its_end(running, drop_if_not_begun=True)


# ---- a second server in the container ------------------------------------------------------------------------------

def at_most_one_unless_its_own_limit() -> None:
    """For the SFTP server, which runs beside the web server: at most one hash at once unless the memory was counted
    from its container's own limit. Counted from what the host had free, the web container's turns and the SFTP
    container's (the split layout) would each count the same free memory; in one container the SFTP server then
    takes only the first turn, which the web server shares and looks at last."""
    say_the_count()
    counted = turns()
    if not counted.own and counted.count > 1:
        counted.count = 1
        print("Password hashes of this server: 1 at once, as the memory was counted from the host's and not from a "
              "limit of its container's own", flush=True)
