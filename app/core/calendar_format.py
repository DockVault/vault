"""What the server looks at in a text a browser sealed for the calendar.

Two looks, and no third:

- from outside (``check_text``, ``check_wrap``), for every one: that it is a text or a wrapped key of the calendar at
  all, of a size there is;
- from inside (``open_event``, ``open_note``), only where the vault may read it too (app/core/readers.py): that the key
  the server was given opens it, and that it says the same as what was sent beside it.

The bytes of the calendar's texts are not settled in this build, so ``READY`` is False and every write of one is refused
(``NotReady``) before anything is stored. Reading and all that carries no sealed text work.
"""
from __future__ import annotations

import base64
import binascii

READY = False

EVENT = "event"
NOTE = "answer"
BOOK = "book"
# What each may take, sealed, in bytes.
MOST = {EVENT: 40 * 1024, NOTE: 4 * 1024, BOOK: 256 * 1024}
# The longest wrap of a key there is (the hybrid one), in bytes.
MOST_WRAP = 1721
WRAP_MAGIC = b"DVZ2"


class NotReady(Exception):
    """This build cannot tell a sealed text of the calendar from another one, so it stores none."""


class ShapeError(ValueError):
    """What no page of the calendar writes."""


def text_of(kind: str, encoded: str) -> bytes:
    """The sealed text ``encoded`` (base64, in its one spelling) holds. ShapeError for one that is none of ``kind``."""
    if not READY:
        raise NotReady(kind)
    raw = _strict(encoded, MOST[kind])
    check_text(kind, raw)
    return raw


def wrap_of(encoded: str) -> str:
    """``encoded`` itself, when it is a wrapped key in the one spelling of base64. The server never opens it."""
    raw = _strict(encoded, MOST_WRAP)
    if not raw.startswith(WRAP_MAGIC) or len(raw) < 64:
        raise ShapeError("not a wrapped key")
    return encoded


def _strict(encoded: str, most: int) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise ShapeError("empty")
    try:
        raw = base64.b64decode(encoded)
    except (binascii.Error, ValueError):
        raise ShapeError("not base64") from None
    if base64.b64encode(raw).decode("ascii") != encoded or len(raw) > most:
        raise ShapeError("another spelling, or too long")
    return raw


def check_text(kind: str, raw: bytes) -> None:
    raise NotReady(kind)


def open_event(key: bytes, text: bytes, beside: dict) -> None:
    raise NotReady(EVENT)


def open_note(key: bytes, text: bytes, beside: dict) -> None:
    raise NotReady(NOTE)
