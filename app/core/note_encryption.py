"""What the server knows of a note encrypted in the browser: the shape of the two values it keeps, the words that stand
in the note's place, and nothing of what is in them. The format is docs/design/vault-note-encryption-v1.md.

Every size and byte of the format that the server checks is a constant here and nowhere else. The checks refuse what the
note's own page could not have written, so that a mistake is told while the readable text is still there. They say
nothing about whether it opens: only the owner's browser can tell.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
from typing import NamedTuple, Optional

from app.core.upload_attempt_header import V2_CONTENT_PREFIX

# The key of a note, wrapped for its owner (section 4): the header with the P-384 suite, and the whole wrap. The suite
# to a hybrid key is not taken: no page writes it.
WRAP_HEADER = b"DVZ2" + bytes([0x04, 0x08, 0x02, 0x61])
# The same of a link's key, wrapped for whoever made the link.
LINK_WRAP_HEADER = b"DVZ2" + bytes([0x04, 0x09, 0x02, 0x71])
# The same of a copy's key, wrapped by whoever sends the copy for the person who gets it (section 4.4).
COPY_WRAP_HEADER = b"DVZ2" + bytes([0x04, 0x0f, 0x02, 0xc1])
# How every such wrap begins as it is kept: its version and purpose, in base64.
COPY_KEY_START = base64.b64encode(COPY_WRAP_HEADER[:6]).decode("ascii")
WRAP_BYTES = 165

# The block that is encrypted (section 3): what it holds beside its fields, and the sizes it has.
BLOCK_FIXED_BYTES = 53
SMALL_BLOCKS = (512, 1024, 2048, 4096)
BLOCK_STEP = 4096
MAX_BLOCK = 8_388_608

# The sealed text (section 5): the header of the content format with the chunk size a page writes, the attempt token
# after it, and what sealing adds to each chunk.
CHUNK_BYTES = 1_048_576
TEXT_HEADER = V2_CONTENT_PREFIX + bytes(2) + CHUNK_BYTES.to_bytes(4, "big")
ATTEMPT_TOKEN_BYTES = 16
CHUNK_OVERHEAD = 28

# A character of a title or a text is at most this many bytes of UTF-8.
BYTES_PER_CHARACTER = 4

# What stands in title and body of an encrypted note. A release that knows nothing of encrypted notes shows them; this
# one tells an encrypted note by notes.sealed_at, never by the words.
PLACEHOLDER_TITLE = "Encrypted note"
PLACEHOLDER_BODY = "This note was encrypted in the browser with a newer version of DockVault."
# The second one, for an encrypted link: also what a page shows that does not know what to do with one.
PLACEHOLDER_LINK_BODY = "This note is encrypted. Reload the page and open the whole link again."


class Sealed(NamedTuple):
    """What is kept of one revision: the wrapped key as it came, and the bytes of the sealed text."""
    key: str
    text: bytes


class ShapeError(ValueError):
    """The values are not of the format. The text says which of the two and why, for the server's own reader."""


class TooLong(ShapeError):
    """The sealed text is longer than the longest note this deployment allows can make it."""


def block_for(length: int) -> int:
    """The size of the smallest block that holds ``length`` bytes, the largest one at most."""
    for size in SMALL_BLOCKS:
        if length <= size:
            return size
    return min(-(-length // BLOCK_STEP) * BLOCK_STEP, MAX_BLOCK)


def is_block(size: int) -> bool:
    return size in SMALL_BLOCKS or (size > BLOCK_STEP and size % BLOCK_STEP == 0 and size <= MAX_BLOCK)


def sealed_bytes(block: int) -> int:
    """How long the sealed text of a block of ``block`` bytes is."""
    chunks = -(-block // CHUNK_BYTES)
    return len(TEXT_HEADER) + ATTEMPT_TOKEN_BYTES + chunks * CHUNK_OVERHEAD + block


def block_of(length: int) -> Optional[int]:
    """The size of the block in a sealed text of ``length`` bytes, or None when no block makes one so long."""
    body = length - len(TEXT_HEADER) - ATTEMPT_TOKEN_BYTES
    if body <= CHUNK_OVERHEAD:
        return None
    block = body - -(-body // (CHUNK_BYTES + CHUNK_OVERHEAD)) * CHUNK_OVERHEAD
    return block if is_block(block) and sealed_bytes(block) == length else None


def most_sealed_bytes(characters: int) -> int:
    """How long the sealed text of a note of ``characters`` characters, title and text together, can be."""
    return sealed_bytes(block_for(BYTES_PER_CHARACTER * characters + BLOCK_FIXED_BYTES))


def _decoded(value, what: str) -> bytes:
    """``value`` out of base64 in its one spelling: the standard alphabet, padded, no spare bits set."""
    try:
        raw = base64.b64decode(value, validate=True) if isinstance(value, str) else None
    except (ValueError, binascii.Error):
        raw = None
    if raw is None or base64.b64encode(raw).decode("ascii") != value:
        raise ShapeError(f"the {what} is not base64")
    return raw


def checked(key, text, characters: int, header: bytes = WRAP_HEADER) -> Sealed:
    """``key`` and ``text`` as a page sent them, both base64, as they are kept; ShapeError when they are not what a page
    writes, TooLong when a note of ``characters`` characters could not be that long. ``header``: of the wrapped key,
    LINK_WRAP_HEADER for a link's, COPY_WRAP_HEADER for a copy's."""
    wrap = _decoded(key, "key")
    if len(wrap) != WRAP_BYTES or not wrap.startswith(header):
        raise ShapeError("the key is not a note's key, wrapped as it is to be")
    raw = _decoded(text, "text")
    if not raw.startswith(TEXT_HEADER) or block_of(len(raw)) is None:
        raise ShapeError("the text is not a note's sealed text")
    if len(raw) > most_sealed_bytes(characters):
        raise TooLong("the text is longer than a note may be")
    return Sealed(key, raw)


def is_copy(key) -> bool:
    """Whether a note's kept ``key`` is a copy's: somebody sent the note, and its owner has not added it to theirs."""
    return isinstance(key, str) and key.startswith(COPY_KEY_START)


def digest(text: bytes) -> str:
    """The SHA-256 of a sealed text, in hex: how a page names the bytes it read back."""
    return hashlib.sha256(text).hexdigest()


def is_placeholder(title, body) -> bool:
    """Whether title and body are the two words that stand in an encrypted note's place."""
    return title == PLACEHOLDER_TITLE and body == PLACEHOLDER_BODY


def keep_its_time(note) -> None:
    """The change about to be written is not one its owner made: ``updated_at`` stays as it is."""
    from sqlalchemy.orm.attributes import flag_modified
    flag_modified(note, "updated_at")
