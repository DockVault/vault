"""The calendar's long answers (the events of two months, fifty events whole), made beside the event loop.

An answer is made, down to its JSON, in a thread and under a place in the memory that everything held whole shares
(app/core/forms_in_memory.py). One is made at a time in a process, and of one account one alone stands in the line for
it: somebody who asks for many at once comes between two others as anybody does. How much one answer may be is the
calendar's to say (app/core/calendar.py, READ_BYTES, MOST_EVENTS); the page asks for the rest.

Who waits holds no database connection and no thread. After WAIT_SECONDS it is answered busy (hash_slots.Busy: 503 with
Retry-After), and the page asks again.
"""
import asyncio
import contextlib
import json
from typing import Callable

from starlette.responses import Response

from app.core import forms_in_memory, hash_slots, off_loop

WAIT_SECONDS = 20.0
MOST_WAITING_OF_ONE = 16
MiB = 1024 * 1024
# What making an answer takes beside its size: its rows, its values and its text, each for a moment.
ANSWER = forms_in_memory.Kind(1 * MiB, 5)

_making = asyncio.Lock()
_of_account = {}                                         # account -> [its own turn, how many wait for it or have it]


@contextlib.asynccontextmanager
async def _turn(account: str):
    its = _of_account.setdefault(account, [asyncio.Lock(), 0])
    if its[1] >= MOST_WAITING_OF_ONE:
        raise hash_slots.Busy("too many calendar answers of one account waited to be made")
    its[1] += 1
    try:
        async with contextlib.AsyncExitStack() as has:
            try:
                async with asyncio.timeout(WAIT_SECONDS):
                    await has.enter_async_context(its[0])
                    await has.enter_async_context(_making)
            except TimeoutError:
                raise hash_slots.Busy("no turn came to make a calendar answer") from None
            yield
    finally:
        its[1] -= 1
        if not its[1]:
            del _of_account[account]


async def answer(db, account, size: int, make: Callable[[], dict]) -> Response:
    """What ``make`` gives, as JSON. ``make`` runs in a thread; ``size``: about the most bytes of its text. ``db``, the
    request's own session, gives its connection back for as long as this waits: what was read on it is read again."""
    account = str(account)
    db.rollback()
    async with _turn(account):
        try:
            place = await forms_in_memory.forms().take(size, f"calendar:{account}", ANSWER)
        except forms_in_memory.NoRoom:
            raise hash_slots.Busy("no memory was free for a calendar answer") from None
        place.whole()
        try:
            return Response(await off_loop.run_to_end(lambda: _json(make())), media_type="application/json")
        finally:
            place.let_go()


def _json(value) -> bytes:
    """As the server's other answers are written (starlette's JSONResponse)."""
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
