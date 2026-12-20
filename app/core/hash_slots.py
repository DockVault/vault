"""How many password hashes run at once in this container, and the turn each one takes.

A password hash (Argon2id, app/core/security.py) takes 64 MiB of memory while it runs: a sign-in, a password set or
changed, a vault's password or passcode checked, an SFTP sign-in, a temporary credential made or checked, a
recovery code. Every one of them takes a turn here first, and the container runs as many at once as the memory it
may use leaves room for:

    turns = (memory limit - RESTING_BYTES) // PER_HASH_BYTES, at least LEAST and at most MOST

The memory limit is the container's (cgroup v2 ``memory.max``, cgroup v1 ``memory.limit_in_bytes``) or, where it has
none or one above the host's memory, what the host had free as the vault started plus what the vault used then
(app/core/memory_limit.py). It is read once, at the first hash of the process (the start: the sign-in stand-ins are
made then), and the log says it with the count. Measured on a vault limited to 336 MiB: two sign-ins at once took it
to 331-335 MiB, and four got the web server ended by the system three times in three minutes; it rests at about 203
MB with the SFTP server beside it. So a 336 MiB container hashes one at a time, 512 MiB four at once, 768 MiB and
more eight. Below about LEAST_TO_SIGN_IN_BYTES (the vault at rest and one hash) even one hash may get the web server
ended; the start's line and the busy line say so.

The web server, the SFTP server and the administration's own process run in one container and share its memory, so
they share the turns: each turn is an exclusive lock (flock) on a file of its own in a directory in the temporary
directory, which a process holds while its hash runs and the system lets go of if the process ends. Where those
files cannot be used (no fcntl, a directory another user owns), each process counts its own.

Waiting is short and holds nothing:

  * the sign-in routes take their turn before anything else (take_for_request, a dependency declared before the
    database session), waiting at most REQUEST_WAIT_SECONDS without a thread or a connection; the hash in the
    thread the route hands its work to then runs on that turn;
  * a hash run on the event loop never waits for a turn once the process serves requests (the loop answers every
    one of them): with none free it is refused at once. Before then (a web server's start, which makes the first
    administrator on the loop) it waits as a thread's does: no request is waiting on the loop yet;
  * a hash run in another thread waits at most THREAD_WAIT_SECONDS;

and a hash that gets no turn raises Busy: a 503 with Retry-After, in the vault's words (the sign-in's on a sign-in).
"""
import asyncio
import contextvars
import os
import stat
import tempfile
import threading
import time
from typing import Optional

from fastapi import HTTPException

from app.core import memory_limit

PER_HASH_BYTES = 64 * 1024 * 1024       # the hasher's memory_cost (65536 KiB); pinned against it by the tests
RESTING_BYTES = 256 * 1024 * 1024       # the vault at rest, the SFTP server beside it, with room to spare
LEAST = 1
MOST = 8
# The least a vault needs to sign anyone in: about 200 MiB at rest (measured: 198-202 MiB, the web and SFTP servers)
# and one hash. At 240 MiB every sign-in got the web server ended.
LEAST_TO_SIGN_IN_BYTES = 270 * 1024 * 1024

REQUEST_WAIT_SECONDS = 10.0
THREAD_WAIT_SECONDS = 10.0
RETRY_AFTER_SECONDS = 5
_POLL_SECONDS = 0.02

BUSY_WORDS = "The vault is busy with this right now. Try again in a moment."


class Busy(HTTPException):
    """No turn came within the wait: 503 with Retry-After. A sign-in route says it in the sign-in's words (the
    handler in app/api/api_server.py)."""

    def __init__(self):
        super().__init__(status_code=503, detail=BUSY_WORDS, headers={"Retry-After": str(RETRY_AFTER_SECONDS)})


# ---- how many ----------------------------------------------------------------------------------------------------

def turns_for(limit: Optional[int]) -> int:
    """How many hashes run at once with ``limit`` bytes (None: unknown, the most)."""
    if limit is None:
        return MOST
    return max(LEAST, min(MOST, (limit - RESTING_BYTES) // PER_HASH_BYTES))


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


class _Turns:
    """The container's turns as this process takes them: an index is held by at most one thread of this process,
    and, through its lock file, by at most one process of the container."""

    def __init__(self, count: int, directory: Optional[str], limit: Optional[int] = None):
        self.count = count
        self.directory = directory
        self.limit = limit                         # the memory the count was made for (None: not read)
        self._lock = threading.Lock()
        self._given_back = threading.Condition(self._lock)
        self._held = set()
        self._files = {}
        self._pid = os.getpid()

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

    def _try(self) -> Optional[int]:
        """A free index, held from now on, or None. Under self._lock."""
        if os.getpid() != self._pid:               # a forked child: the parent's turns are not its own
            self._held, self._files, self._pid = set(), {}, os.getpid()
        for index in range(self.count):
            if index in self._held:
                continue
            if self.directory is not None:
                import fcntl
                fd = self._file(index)
                if fd is None:
                    continue
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    continue                       # another process holds it
            self._held.add(index)
            return index
        return None

    def try_take(self) -> Optional[int]:
        with self._lock:
            return self._try()

    def take(self, wait: Optional[float]) -> int:
        """An index, waiting at most ``wait`` seconds (None: as long as it takes); Busy when none came."""
        deadline = None if wait is None else time.monotonic() + wait
        with self._lock:
            while True:
                index = self._try()
                if index is not None:
                    return index
                left = _POLL_SECONDS if deadline is None else min(_POLL_SECONDS, deadline - time.monotonic())
                if left <= 0:
                    raise Busy()
                # Woken at once when this process gives one back; another process's is seen at the next look.
                self._given_back.wait(left)

    def give_back(self, index: int) -> None:
        with self._lock:
            if index not in self._held:
                return
            if self.directory is not None and index in self._files and os.getpid() == self._pid:
                import fcntl
                try:
                    fcntl.flock(self._files[index], fcntl.LOCK_UN)
                except OSError:
                    pass
            self._held.discard(index)
            self._given_back.notify()


_turns: Optional[_Turns] = None
_turns_lock = threading.Lock()


def turns() -> _Turns:
    global _turns
    if _turns is None:
        with _turns_lock:
            if _turns is None:
                reading = memory_limit.for_the_vault()
                _turns = _Turns(turns_for(reading.limit), _shared_directory(), reading.limit)
                too_little = reading.limit is not None and reading.limit < LEAST_TO_SIGN_IN_BYTES
                print(f"Password hashes: {as_said(_turns)}, counted from {reading.how}"
                      f"{'. A sign-in may get the web server ended by the system' if too_little else ''}", flush=True)
    return _turns


def as_said(counted: Optional[_Turns] = None) -> str:
    """How many hashes run at once, and for how much memory: "1 at once for the 336 MiB this vault may use", with
    the least a vault needs to sign anyone in where it has less (the busy line says it)."""
    counted = counted or turns()
    if counted.limit is None:
        return f"{counted.count} at once"
    said = f"{counted.count} at once for the {memory_limit.describe(counted.limit)} this vault may use"
    if counted.limit < LEAST_TO_SIGN_IN_BYTES:
        said += (f", less than the about {memory_limit.describe(LEAST_TO_SIGN_IN_BYTES)} a vault needs to sign "
                 f"anyone in")
    return said


# ---- a turn held for a request -----------------------------------------------------------------------------------

class Turn:
    """One turn, held for a request or for a hash. A hash run while its context holds a live turn runs on it; the
    turn is given back when its holder lets it go and no hash still runs on it (a request ended while the thread
    it handed its hash to still runs it)."""

    def __init__(self, owner: _Turns, index: int):
        self._owner = owner
        self._index = index
        self._lock = threading.Lock()
        self._riders = 0
        self._closing = False
        self._done = False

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
        self._settle()

    def release(self) -> None:
        with self._lock:
            self._closing = True
        self._settle()


_held: contextvars.ContextVar = contextvars.ContextVar("dockvault_hash_turn", default=None)


def _on_event_loop() -> bool:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


_THREAD_WAIT = object()

# Whether this process answers requests yet: a server says so (serving()) once its start is done, as it begins to
# answer. Until then a hash on the event loop waits for its turn as a thread's does, so a start that makes the first
# administrator while another process of the container hashes is not refused.
_serving = False


def serving() -> None:
    """Called by a server as its start ends: from now on a hash on its event loop never waits for a turn."""
    global _serving
    _serving = True


class turn:
    """``with hash_slots.turn():`` around a memory-hard hash. Rides the turn its context holds; else takes one: on
    the event loop of a server that serves only if one is free now, elsewhere waiting at most ``wait`` seconds (THREAD_WAIT_SECONDS; None:
    as long as it takes, for the stand-ins made at the start). Raises Busy when none came. A hash nested in it runs
    on the same turn."""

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
        if _serving and _on_event_loop():
            index = owner.try_take()
            if index is None:
                raise Busy()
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


async def take_for_request():
    """FastAPI dependency for a route that hashes a password: its turn, taken before the database session and held
    for the whole request, waiting at most REQUEST_WAIT_SECONDS with no thread and no connection. Declare it before
    ``get_db``. The work the route hands to a thread (app/core/auth_offload.run_offloaded carries the context) runs
    its hash on this turn."""
    owner = turns()
    deadline = time.monotonic() + REQUEST_WAIT_SECONDS
    while True:
        index = owner.try_take()
        if index is not None:
            break
        if time.monotonic() >= deadline:
            raise Busy()
        await asyncio.sleep(_POLL_SECONDS)
    held = Turn(owner, index)
    _held.set(held)
    try:
        yield
    finally:
        held.release()
