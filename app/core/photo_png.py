"""The PNG of a profile photo: checked strictly, then written anew, with nothing but Python's own ``zlib``.

A person's browser crops a picture to a square and sends it as one small PNG (static/js/profile-photo.js). What the
vault then hands to everyone who may see that person must be a well-formed picture, whatever was sent, so
``rewrite()`` takes only the one shape the browser produces and writes a fresh file from its pixel rows. Of the file
sent, only those rows are kept: a comment, a colour profile, a location, or anything hidden between the pieces of the
file never reaches the vault's storage or another person's browser.

The pixels stay the sender's, and pixels can spell anything: a picture made for it still holds a text, or an archive,
that a program looking for one would find in the file. What keeps a browser from reading a photo as anything but a
picture is its answer's headers (PICTURE_HEADERS, app/api/profile_photos_router.py).

Taken: exactly SIZE by SIZE pixels, 8 bits a channel, RGB or RGBA, not interlaced; the checksum of every piece
right; the image data in one run; the end of the file at its end mark. Refused: every other colour type (a palette
among them), any piece a decoder would have to understand beyond those (a palette in an RGB file too), a second
header, anything after the end, image data that opens to one byte more or less than the picture needs, and a row that
names a filter PNG does not have. The size is read from the header before anything is opened, and the image data is
opened only up to the length that size needs, so a small file can never grow large in memory.

Standard library only, and no import of the application, so that it is tested on its own.
"""
from __future__ import annotations

import struct
import zlib

# The side of a photo, in pixels. The browser makes it; nothing else is taken.
SIZE = 256
# The largest file read, and the largest one kept (the rewritten one, which is what is stored and served).
MAX_UPLOAD_BYTES = 256 * 1024
MAX_STORED_BYTES = 100 * 1024

SIGNATURE = b"\x89PNG\r\n\x1a\n"
RGB, RGBA = 2, 6
_CHANNELS = {RGB: 3, RGBA: 4}
_LAST_FILTER = 4

NOT_A_PHOTO = "This is not a picture the vault can use. Choose another one."
TOO_LARGE = "This picture is too large. Choose another one."


class PhotoRefused(ValueError):
    """The bytes are not a photo this vault takes. ``str()`` is for the person; ``reason`` is for a test or a log
    (never the bytes themselves)."""

    def __init__(self, reason: str, message: str = NOT_A_PHOTO):
        super().__init__(message)
        self.reason = reason


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _chunks(raw: bytes):
    """Each piece of the file as (kind, data), its length and checksum checked, up to the end of the bytes."""
    at = len(SIGNATURE)
    while at < len(raw):
        if len(raw) - at < 12:
            raise PhotoRefused("cut short")
        length = int.from_bytes(raw[at:at + 4], "big")
        if length > len(raw) - at - 12:
            raise PhotoRefused("cut short")
        kind = raw[at + 4:at + 8]
        data = raw[at + 8:at + 8 + length]
        if int.from_bytes(raw[at + 8 + length:at + 12 + length], "big") != zlib.crc32(kind + data):
            raise PhotoRefused("checksum")
        if not kind.isalpha():
            raise PhotoRefused("chunk name")
        yield kind, data
        at += 12 + length


def _header(data: bytes) -> int:
    """The colour type, once the header says exactly the picture that is taken."""
    if len(data) != 13:
        raise PhotoRefused("header")
    width, height, depth, colour, compression, filtering, interlace = struct.unpack(">IIBBBBB", data)
    if (width, height) != (SIZE, SIZE):
        raise PhotoRefused("dimensions")
    if depth != 8 or colour not in _CHANNELS:
        raise PhotoRefused("colour type")
    if compression or filtering or interlace:
        raise PhotoRefused("encoding")
    return colour


def _rows(packed: bytes, colour: int) -> bytes:
    """The picture's rows, each with its filter byte, opened no further than the header's size needs."""
    stride = 1 + SIZE * _CHANNELS[colour]
    expected = stride * SIZE
    opener = zlib.decompressobj()
    try:
        rows = opener.decompress(packed, expected + 1)
    except zlib.error:
        raise PhotoRefused("image data") from None
    if len(rows) != expected or not opener.eof or opener.unused_data or opener.unconsumed_tail:
        raise PhotoRefused("image data length")
    if any(filter_ > _LAST_FILTER for filter_ in rows[::stride]):
        raise PhotoRefused("row filter")
    return rows


def rewrite(raw: bytes) -> bytes:
    """A fresh PNG of the same pixels, or PhotoRefused. The file returned holds a header, one run of image data and
    the end mark, all written here."""
    if len(raw) > MAX_UPLOAD_BYTES:
        raise PhotoRefused("upload size", TOO_LARGE)
    if not raw.startswith(SIGNATURE):
        raise PhotoRefused("signature")
    colour = None
    packed: list = []
    data_ended = ended = False
    for kind, data in _chunks(raw):
        if ended:
            raise PhotoRefused("after the end")
        if colour is None:
            if kind != b"IHDR":
                raise PhotoRefused("no header first")
            colour = _header(data)
            continue
        if kind == b"IDAT":
            if data_ended:
                raise PhotoRefused("split image data")
            packed.append(data)
            continue
        data_ended = data_ended or bool(packed)
        if kind == b"IEND":
            if data:
                raise PhotoRefused("end mark")
            ended = True
        elif kind[:1].isupper():
            # A piece a decoder must understand (its first letter is a capital): a palette, a second header, or one
            # nobody knows. The optional ones (small first letter) are left behind.
            raise PhotoRefused("chunk")
    if colour is None or not packed or not ended:
        raise PhotoRefused("cut short")
    rows = _rows(b"".join(packed), colour)
    out = (SIGNATURE + _chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, colour, 0, 0, 0))
           + _chunk(b"IDAT", zlib.compress(rows, 9)) + _chunk(b"IEND", b""))
    if len(out) > MAX_STORED_BYTES:
        raise PhotoRefused("stored size", TOO_LARGE)
    return out
