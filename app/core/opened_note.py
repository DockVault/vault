"""The text of a note link, answered to whoever opens it without an account.

Any number of strangers may open one at the same moment and take as long as they like over it, and each answer stood in
memory whole until its reader had it. So a longer text goes the way of the long lists (app/core/long_lists.py): it is
made one at a time, in a thread and under a place in memory, it is counted as what it really takes until its reader has
it, together with all that visitors are waiting for, and a reader who hardly takes anything loses the connection when
somebody else waits. Who gets no room in time is told "busy" and asks again. A text that this vault can never hold is
refused as too long.

A view of the link is spent last, once the whole text is there: "busy" costs the link nothing. What let the visitor in
is asked again before the text is read and again before the view is spent."""
import functools
from typing import Callable

from app.core import forms_in_memory, long_lists
from app.core.response_hash_utils import JsonList

KiB = 1024
# Up to so many bytes of text, as it is stored, are answered where they are asked for.
AT_ONCE_BYTES = 16 * KiB
# What the making takes beside the text as it is stored: opened, as characters of up to four bytes, and as JSON, in
# which a character may be six.
MAKING = forms_in_memory.Kind(1024 * KiB, 9)
SLICE = 32 * KiB                                         # characters written at once
TOO_LONG = "This note is too long to be opened here. Ask the person who sent you the link."


class _Written:
    """``{first: its text, second: its text, **rest}``, byte for byte as the framework writes it, in pieces."""

    def __init__(self, texts: dict, rest: dict):
        self._pieces, piece = [], bytearray(b"{")
        for name, text in texts.items():
            piece += JsonList().text(name) + b':"'
            for at in range(0, len(text), SLICE):
                piece += long_lists._json(text[at:at + SLICE])[1:-1]
                if len(piece) >= long_lists.PIECE_BYTES:
                    self._pieces.append(bytes(piece))
                    piece.clear()
            piece += b'",'
        self._pieces.append(bytes(piece + JsonList().text(rest)[1:]))
        self.size = sum(map(len, self._pieces))

    def answer(self) -> long_lists.InPieces:
        return long_lists.InPieces(self._pieces)


class OpenedNote(long_lists.WholeList):
    """``stored``: the bytes of the texts as they are stored. ``let_in(session)``: asks again whether the link may be
    used, and gives it. ``read(session, link)``: (its texts by name, what stands beside them). ``spend(session, link)``
    spends the view. They run in a thread, and raise what the route would. The route closes its own session."""

    def __init__(self, visitor: long_lists.Visitor, stored: int, let_in: Callable, read: Callable, spend: Callable,
                 lists=None):
        super().__init__(visitor, let_in, None, None, None, lists=lists, view=long_lists.its_own, last=spend)
        self._stored, self._texts = stored, read

    async def _how_much(self, _gone) -> int:
        return self._stored

    async def _make_all(self, out, gone) -> None:
        make = functools.partial(long_lists._on_its_own_session, self._write)
        while True:
            try:
                await self._lists.made(make, self._account, self._stored, MAKING, gone)
            except long_lists.Never:
                raise long_lists.TooLong(TOO_LONG) from None
            if self._written.size <= out.size:
                break
            # Longer in the answer than it is stored: let go, and made again once there is the room it really takes.
            room, self._written = self._written.size, None
            await out.grows_to(room, gone)
        long_lists._go_on(gone)

    def _write(self, session) -> None:
        self._written = _Written(*self._texts(session, self._let_in(session)))
