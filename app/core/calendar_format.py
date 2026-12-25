"""What the server looks at in a text a browser sealed for the calendar (docs/design/vault-calendar-encryption-v1.md).

Two looks, and no third:

- from outside (``check_text``, ``wrap_of``), for every one: that it is a text or a wrapped key of the calendar at
  all, of a size there is;
- from inside (``open_event``, ``open_note``), only where the vault may read it too (app/core/readers.py): that the key
  the server was given opens it, and that it says the same as what was sent beside it.

Nothing in the browser writes these texts in this build, so ``READY`` is False and every write of one is refused
(``NotReady``) before anything is stored. Reading and all that carries no sealed text work.
"""
from __future__ import annotations

import base64
import binascii
import json
import struct
import uuid
from datetime import datetime

from app.core.readers import MARKS

READY = False

EVENT = "event"
NOTE = "answer"
BOOK = "book"

# The largest block of each, in bytes, before it is sealed.
MOST = {EVENT: 40 * 1024, NOTE: 4 * 1024, BOOK: 256 * 1024}
MAGIC = {EVENT: b"DVC1", NOTE: b"DVA1", BOOK: b"DVB1"}
FIXED = 32
BEFORE_THE_WORDS = FIXED + 1 + 8 + 4
MOST_SAVED_AT = 8_640_000_000_000_000
MOST_NUMBER = 2 ** 53 - 1
EVENT_FIELDS = ("title", "text", "place", "when", "times", "months", "all_day", "people_visible", "may_propose",
                "state", "people", "series", "replaces")
NOTE_FIELDS = ("answer", "time", "revision", "text", "proposes")

# The content format, version 2, with one chunk: its header, then a nonce, the block and a tag.
CHUNK = 1024 * 1024
CONTENT = b"DVZ2" + bytes((2, 4, 0, 0)) + struct.pack(">I", CHUNK)
HEADER_BYTES, NONCE_BYTES, TAG_BYTES = 28, 12, 16
AROUND = HEADER_BYTES + NONCE_BYTES + TAG_BYTES
SALT = b"dockvault-zk-envelope-v2-salt-01"
INFO = b"dockvault-zk-content-v2"

# A wrap of version 4, P-384: its header, a one-time public key, a nonce and the sealed key.
WRAP = {kind: b"DVZ2" + bytes((4, purpose)) for kind, purpose in ((EVENT, 0x0A), (NOTE, 0x0B), (BOOK, 0x0C))}
WRAP_BYTES = 8 + 97 + 12 + 48


class NotReady(Exception):
    """This build stores no sealed text of the calendar."""


class ShapeError(ValueError):
    """What no page of the calendar writes."""


class DoesNotFit(ValueError):
    """The key does not open the text, or the text says something else than what was sent beside it."""


# --------------------------------------------------------------------------- from outside

def text_of(kind: str, encoded: str) -> bytes:
    """The sealed text ``encoded`` (base64, in its one spelling) holds. ShapeError for one that is none of ``kind``."""
    if not READY:
        raise NotReady(kind)
    raw = _strict(encoded)
    check_text(kind, raw)
    return raw


def wrap_of(kind: str, encoded: str) -> str:
    """``encoded`` itself, when it is a wrapped key of a text of ``kind`` in the one spelling of base64. The server
    never opens it."""
    raw = _strict(encoded)
    if len(raw) != WRAP_BYTES or not raw.startswith(WRAP[kind]) or raw[8] != 4:
        raise ShapeError("not a wrapped key")
    return encoded


def _strict(encoded: str) -> bytes:
    if not isinstance(encoded, str) or not encoded:
        raise ShapeError("empty")
    try:
        raw = base64.b64decode(encoded)
    except (binascii.Error, ValueError):
        raise ShapeError("not base64") from None
    if base64.b64encode(raw).decode("ascii") != encoded:
        raise ShapeError("another spelling")
    return raw


def _is_a_size(size: int, most: int) -> bool:
    return size in (512, 1024, 2048) or (0 < size <= most and size % 4096 == 0)


def check_text(kind: str, raw: bytes) -> None:
    """ShapeError for bytes that are not a sealed text of ``kind``, as far as it can be seen without its key."""
    if not raw.startswith(CONTENT) or not _is_a_size(len(raw) - AROUND, MOST[kind]):
        raise ShapeError("not a sealed text")


# --------------------------------------------------------------------------- from inside

def open_event(key: bytes, text: bytes, beside: dict) -> None:
    """DoesNotFit unless ``key`` opens the event and it says what stands ``beside`` it (app/core/calendar.py,
    _beside)."""
    words = _words(EVENT, _unseal(key, text, beside["organiser"], beside["id"], beside["revision"]),
                   beside["readers"], EVENT_FIELDS)
    _same(words, {
        "times": [[_seconds(start), _seconds(end), left_out] for start, end, left_out in beside["times"]],
        "months": list(beside["months"]) if beside["months"] else None,
        "all_day": beside["all_day"], "people_visible": beside["people_visible"], "state": beside["state"],
        # Everybody invited opens this text: the list is in it only where all may see who is invited.
        "people": sorted(str(person) for person in beside["people"]) if beside["people_visible"] else None,
        "series": str(beside["series"]) if beside["series"] else None, "replaces": beside["replaces"]})


def open_note(key: bytes, text: bytes, beside: dict) -> None:
    """As ``open_event``, for the note to an answer."""
    words = _words(NOTE, _unseal(key, text, beside["person"], beside["event"], beside["number"]),
                   beside["readers"], NOTE_FIELDS)
    _same(words, {"answer": beside["answer"], "time": beside["time_number"], "revision": beside["revision"]})


def _seconds(moment: datetime) -> int:
    return int((moment - datetime(1970, 1, 1)).total_seconds())


def _same(words: dict, beside: dict) -> None:
    for name, value in beside.items():
        # As JSON, where true and 1 are two things.
        if json.dumps(words[name]) != json.dumps(value):
            raise DoesNotFit(name)


def _unseal(key: bytes, text: bytes, vault_id, object_id, epoch: int) -> bytes:
    """The block: content format version 2 (docs/design/vault-zk-envelope-v2.md, section 7.4), one chunk."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    header, nonce, sealed = text[:HEADER_BYTES], text[HEADER_BYTES:HEADER_BYTES + NONCE_BYTES], text[
        HEADER_BYTES + NONCE_BYTES:]
    context = b"\x00".join((str(uuid.UUID(str(vault_id))).encode("ascii"), str(uuid.UUID(str(object_id))).encode(
        "ascii"), struct.pack(">I", epoch)))
    its = HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT,
               info=b"\x00".join((INFO, context, header[12:]))).derive(key)
    aad = header + context + struct.pack(">Q?QQ", 0, True, 1, len(sealed) - TAG_BYTES)
    try:
        return AESGCM(its).decrypt(nonce, sealed, aad)
    except InvalidTag:
        raise DoesNotFit("key") from None


def _words(kind: str, block: bytes, readers: str, fields) -> dict:
    """What the block says, in its one spelling."""
    if not _is_a_size(len(block), MOST[kind]) or block[:FIXED] != MAGIC[kind].ljust(FIXED, b"\0"):
        raise DoesNotFit("block")
    copies, saved_at, length = struct.unpack(">BQI", block[FIXED:BEFORE_THE_WORDS])
    if copies != MARKS[readers]:
        raise DoesNotFit("copies")
    end = BEFORE_THE_WORDS + length
    if saved_at > MOST_SAVED_AT or end > len(block) or block[end:].strip(b"\0"):
        raise DoesNotFit("block")
    raw = block[BEFORE_THE_WORDS:end]
    try:
        words = json.loads(raw.decode("utf-8"), parse_float=_no_number, parse_constant=_no_number, parse_int=_whole)
        spelt = json.dumps(words, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, RecursionError):
        raise DoesNotFit("words") from None
    if spelt != raw or not isinstance(words, dict) or tuple(words) != fields:
        raise DoesNotFit("words")
    return words


def _no_number(_text):
    raise ValueError("not a whole number")


def _whole(text: str) -> int:
    if abs(int(text)) > MOST_NUMBER:
        raise ValueError("too large a number")
    return int(text)
