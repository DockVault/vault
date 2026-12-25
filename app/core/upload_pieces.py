"""The pieces of an unfinished upload, read and removed off the event loop.

Whatever goes through all the pieces of an upload (the count at the first one that arrives, what a client that goes on
with its upload is told, their removal) runs here, in a few threads of its own, so uploads in very many pieces hold
nobody else up:

- **one reading at a time for an upload** (``turn``), and it is done before the upload's row is locked: nobody waits
  for that row because the pieces are counted;
- **few together** (``run``), each with a place. Uploads of up to SHORT_PIECES pieces have their places apart from the
  larger ones, and nobody holds two of a kind: however many large uploads one person has, everybody else's go on. The
  larger ones of all upload links together have one place;
- **with rests** (``unhurried``): such a thread stops for a moment again and again, and the event loop goes on.

Waiting for a turn or a place takes no thread, and callers hold no lock of the database meanwhile, and no connection but
where a transfer slot covers it. Who waits longer than WAIT_SECONDS is answered busy (503 with Retry-After), and the
client sends the piece again. What is running in a thread runs to its end, also when nobody waits for it any more
(app/core/off_loop.py); its place is given back after that.

**Counted once, and then kept in the upload's row** (``counted``). Going through them for every piece that arrives made
an upload slower with each one it had. The first piece this process stores of an upload counts what is on the disk;
each one after it takes the row's count, less the piece it replaces. A piece is on the disk a moment before the row
counts it. Whatever ends in between (an error, a client that left, a server that stopped) leaves the two apart, so the
upload is taken as not counted from before that moment until the row is written, and its next piece goes through them
all again. So does the next one after a count that met a piece it could not read, and no piece is refused as too much
by the row alone: they are gone through first. What a client is told of its pieces, and whether a file is whole, still
comes from the disk.

The turn holds within one process, and only one process takes uploads. If a second web process ever does, the turn has
to become the row's: the row is let go between the count and the entry, and the entry of a piece the other process took
meanwhile would be written over.

The folder of an upload that has ended is the last thing to go, after the record is written and whoever is told of the
upload is told, and no answer waits for it (``leave``).

Nothing here decides who may see or end an upload; that is asked before.
"""
import asyncio
import concurrent.futures
import contextlib
import os
import shutil
import threading
import time

from app.core import off_loop
from app.core.hash_slots import Busy

SHORT_PIECES = 2000
SHORT_PLACES = 3
LONG_PLACES = 2
WAIT_SECONDS = 15.0
WORK_SECONDS = 0.004
REST_SECONDS = 0.002
_LINKS = "upload links"
# Of how many uploads it is remembered that their row counts them right. One that is forgotten is counted once more.
REMEMBERED = 5000

_pool = None
_pool_lock = threading.Lock()


def _threads():
    """A thread for each place, made at the first use."""
    global _pool
    if _pool is None:
        with _pool_lock:
            if _pool is None:
                _pool = concurrent.futures.ThreadPoolExecutor(max_workers=SHORT_PLACES + LONG_PLACES,
                                                              thread_name_prefix="upload-pieces")
    return _pool


def unhurried(items):
    """``items``, with a rest after each short while of work on them. For a thread, never for the event loop."""
    until = time.monotonic() + WORK_SECONDS
    for item in items:
        yield item
        if time.monotonic() >= until:
            time.sleep(REST_SECONDS)
            until = time.monotonic() + WORK_SECONDS


def remove_now(folder) -> None:
    """Remove an upload's folder with its pieces. For a thread; what cannot be removed is left to the clean-up."""
    with contextlib.suppress(OSError):
        if not os.path.islink(folder):
            with os.scandir(folder) as there:
                names = [one.path for one in there]
            for name in unhurried(names):
                with contextlib.suppress(OSError):
                    os.unlink(name)
    shutil.rmtree(folder, ignore_errors=True)


class _Places:
    """A few places, of which nobody has two. Used on the event loop alone."""

    def __init__(self, places: int):
        self._free = places
        self._have = set()
        self._line = []                 # (whose, a future), the first to come first

    @contextlib.asynccontextmanager
    async def one(self, whose: str):
        if self._free and whose not in self._have:
            self._give(whose)
        else:
            await self._wait(whose)
        try:
            yield
        finally:
            self._back(whose)

    async def _wait(self, whose: str) -> None:
        came = asyncio.get_running_loop().create_future()
        self._line.append((whose, came))
        try:
            await asyncio.wait({came}, timeout=WAIT_SECONDS)
        except BaseException:
            if came.done():             # it had just got one, and nobody is there to use it
                self._back(whose)
            raise
        finally:
            self._line.remove((whose, came))
        if not came.done():
            raise Busy("a place to read an upload's pieces")

    def _give(self, whose: str) -> None:
        self._free -= 1
        self._have.add(whose)

    def _back(self, whose: str) -> None:
        self._free += 1
        self._have.discard(whose)
        for other, came in self._line:
            if self._free and other not in self._have and not came.done():
                self._give(other)
                came.set_result(None)


class Readings:
    """What one server process reads of unfinished uploads."""

    def __init__(self):
        self._short, self._long = _Places(SHORT_PLACES), _Places(LONG_PLACES)
        self._uploads = {}              # an upload's id -> [its turn, how many have it or wait for it]
        self._counted = {}              # the uploads whose row counts what is on the disk, the latest last
        self._left = set()              # the removals nobody waits for: a task nobody holds may be collected

    @contextlib.asynccontextmanager
    async def turn(self, upload_id):
        """The upload's own turn: one piece of it is counted and entered at a time, in the order they arrived."""
        turn = self._uploads.setdefault(str(upload_id), [asyncio.Lock(), 0])
        turn[1] += 1
        try:
            try:
                async with asyncio.timeout(WAIT_SECONDS):
                    await turn[0].acquire()
            except TimeoutError:
                raise Busy("an upload's turn") from None
            try:
                yield
            finally:
                turn[0].release()
        finally:
            turn[1] -= 1
            if not turn[1]:
                del self._uploads[str(upload_id)]

    def counted(self, upload_id) -> bool:
        """Whether the upload's row counts its pieces as they are on the disk. Asked, and changed, in its turn."""
        return str(upload_id) in self._counted

    def changing(self, upload_id) -> None:
        """A piece is about to be put in its place: until ``agreed`` the row may be behind the disk."""
        self._counted.pop(str(upload_id), None)

    def agreed(self, upload_id) -> None:
        """The row counts it now."""
        self._counted[str(upload_id)] = True
        if len(self._counted) > REMEMBERED:
            del self._counted[next(iter(self._counted))]

    async def run(self, whose, pieces, fn, /, *args, link: bool = False):
        """``fn(*args)``, which goes through about ``pieces`` pieces, in a thread. ``whose``: the account's id, or with
        ``link`` the upload link's."""
        large = (pieces or 0) > SHORT_PIECES
        async with (self._long if large else self._short).one(_LINKS if link and large else str(whose)):
            return await off_loop.its_end(_threads().submit(fn, *args))

    async def remove(self, whose, pieces, folder, *, link: bool = False) -> None:
        """Remove the folder of an upload that has ended. Where no place comes free in time it stays for the clean-up,
        which takes the folder of every upload that has ended."""
        with contextlib.suppress(Busy):
            await self.run(whose, pieces, remove_now, folder, link=link)

    def leave(self, whose, pieces, folder, *, link: bool = False) -> None:
        """``remove``, let run on by itself: the caller goes on at once, and a client that leaves stops nothing. What a
        stopping server leaves of it is the clean-up's."""
        task = asyncio.get_running_loop().create_task(self.remove(whose, pieces, folder, link=link))
        self._left.add(task)
        task.add_done_callback(self._left.discard)


readings = Readings()
