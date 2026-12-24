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

What it takes:

- one part is made at a time in a process (``_making``), whoever asks;
- each list on its way holds a place for its largest part (app/core/forms_in_memory.py, where everything that is held
  whole takes one), waited for before the first byte, at most forms_in_memory.WAIT_SECONDS;
- one account has at most OPEN_OF_ONE lists on their way; another waits as long for one to end;
- whoever is signed out or switched off meanwhile gets no further part: the answer breaks off;
- a client that takes longer than STILL_SECONDS for a piece of PIECE_BYTES loses the connection, as one that is gone.

A list that gets no place in time is answered busy (hash_slots.Busy: 503 with Retry-After and the reason "busy"), and
the page asks again. While it waits it holds no database connection and no thread.
"""
import asyncio
import contextlib
import json
from typing import Callable, List, Optional, Sequence, Tuple

from starlette.responses import Response

from app.core import forms_in_memory, hash_slots, off_loop

KiB = 1024
SHORT_BYTES = 256 * KiB
SHORT_ROWS = 1000
PART_BYTES = 512 * KiB
PART_ROWS = 500
# What a list on its way takes beside the texts of its largest part, as they are stored.
LISTED = forms_in_memory.Kind(1024 * KiB, 5)
OPEN_OF_ONE = 3                                          # a page asks for its three lists at once
PIECE_BYTES = 256 * KiB
STILL_SECONDS = 60.0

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


class Lists:
    """The long lists of one server process that are on their way. Used on its event loop alone."""

    def __init__(self, places: Optional[Callable[[], forms_in_memory.FormsInMemory]] = None):
        self._places = places or forms_in_memory.forms
        self._making = asyncio.Lock()
        self._open = {}                                  # account -> [its semaphore, who holds or waits for it]

    @contextlib.asynccontextmanager
    async def _one_of(self, account: str):
        turn = self._open.setdefault(account, [asyncio.Semaphore(OPEN_OF_ONE), 0])
        turn[1] += 1
        try:
            try:
                await asyncio.wait_for(turn[0].acquire(), forms_in_memory.WAIT_SECONDS)
            except asyncio.TimeoutError:
                raise hash_slots.Busy("an account's other long lists were still on their way") from None
            try:
                yield
            finally:
                turn[0].release()
        finally:
            turn[1] -= 1
            if not turn[1]:
                self._open.pop(account, None)

    @contextlib.asynccontextmanager
    async def on_its_way(self, account: str, largest: int):
        """Around one long list of ``account`` whose largest part has ``largest`` bytes."""
        async with self._one_of(account):
            try:
                place = await self._places().take(largest, f"lists:{account}", LISTED)
            except forms_in_memory.NoRoom:
                raise hash_slots.Busy("no memory was free for a long list") from None
            place.whole()
            try:
                yield
            finally:
                place.let_go()

    async def made(self, make: Callable[[], bytes]) -> bytes:
        async with self._making:
            return await off_loop.run_to_end(make)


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
        async with self._lists.on_its_way(self._account, largest):
            gone = asyncio.ensure_future(_left(receive))
            try:
                await self._send_parts(send, gone)
            finally:
                gone.cancel()

    async def _send_parts(self, send, gone) -> None:
        begun, started = False, False
        for ids, _size in self._parts or [([], 0)]:
            if _is_gone(gone):
                return
            piece, begun = await self._lists.made(lambda ids=ids, begun=begun: self._make(ids, begun))
            if not started:                                # a first part that cannot be read is an error of its own
                started = True
                await send({"type": "http.response.start", "status": self.status_code, "headers": self.raw_headers})
                piece = b"{" + _json(self._name) + b":[" + piece
            for at in range(0, len(piece), PIECE_BYTES):
                if _is_gone(gone):
                    return
                await _taken(send, {"type": "http.response.body", "body": piece[at:at + PIECE_BYTES],
                                    "more_body": True})
        rest = _json(self._rest)[1:]
        await _taken(send, {"type": "http.response.body", "more_body": False,
                            "body": b"]" + (b"," if self._rest else b"") + rest})


async def _left(receive) -> None:
    """Ends once the client is gone."""
    while (await receive()).get("type") != "http.disconnect":
        pass


def _is_gone(left) -> bool:
    """Whether the client is known to be gone. Not where only the listening failed: it is there, and gets the rest."""
    return left.done() and not left.cancelled() and left.exception() is None


async def _taken(send, message) -> None:
    try:
        await asyncio.wait_for(send(message), STILL_SECONDS)
    except asyncio.TimeoutError:
        raise ConnectionError("a long list was not taken") from None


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
