"""The PNG of a profile photo: only the one shape a browser's crop produces is taken, and what is kept is written anew
from its pixels (app/core/photo_png.py).

Every refusal below is a file a decoder somewhere would open, or that hides something a decoder skips. Each is made
from a photo that is taken, by one change, so that the change alone is what is refused.
"""
import struct
import zlib

import pytest

from app.core import photo_png as pp

pytestmark = pytest.mark.unit

SIDE = pp.SIZE


def _rows(channels=3, filter_=0, shade=lambda x, y: (x & 240, y & 240, 90, 255)):
    out = bytearray()
    for y in range(SIDE):
        out.append(filter_)
        for x in range(SIDE):
            out += bytes(shade(x, y)[:channels])
    return bytes(out)


def _header(width=SIDE, height=SIDE, depth=8, colour=2, compression=0, filtering=0, interlace=0):
    return pp._chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, colour, compression, filtering, interlace))


END = pp._chunk(b"IEND", b"")


def _png(*, header=None, before=b"", rows=None, packed=None, after=b"", end=END, tail=b""):
    packed = zlib.compress(_rows() if rows is None else rows) if packed is None else packed
    return (pp.SIGNATURE + (header or _header()) + before + pp._chunk(b"IDAT", packed) + after + end + tail)


def _refused(raw):
    with pytest.raises(pp.PhotoRefused) as refused:
        pp.rewrite(raw)
    # What the person reads says nothing of the file's insides.
    assert str(refused.value) in (pp.NOT_A_PHOTO, pp.TOO_LARGE)
    return refused.value.reason


def _open(png):
    """The kinds of a file's pieces, and its rows."""
    kinds, packed = [], b""
    for kind, data in pp._chunks(png):
        kinds.append(kind)
        if kind == b"IDAT":
            packed += data
    return kinds, zlib.decompress(packed)


@pytest.mark.parametrize("channels,colour", [(3, 2), (4, 6)])
@pytest.mark.parametrize("filter_", [0, 1, 2, 3, 4])
def test_a_browsers_crop_is_taken_and_written_anew_with_the_same_pixels(channels, colour, filter_):
    rows = _rows(channels, filter_)
    raw = _png(header=_header(colour=colour), rows=rows)
    out = pp.rewrite(raw)
    kinds, kept = _open(out)
    assert kinds == [b"IHDR", b"IDAT", b"IEND"]
    assert kept == rows
    assert out.startswith(pp.SIGNATURE + _header(colour=colour)) and out.endswith(END)


def test_image_data_sent_in_several_pieces_becomes_one():
    packed = zlib.compress(_rows())
    raw = (pp.SIGNATURE + _header() + pp._chunk(b"IDAT", packed[:100]) + pp._chunk(b"IDAT", b"")
           + pp._chunk(b"IDAT", packed[100:]) + END)
    kinds, rows = _open(pp.rewrite(raw))
    assert kinds == [b"IHDR", b"IDAT", b"IEND"] and rows == _rows()


def test_what_a_file_carries_beside_its_pixels_is_left_behind():
    """A comment, a location, a colour profile, the time: none of it reaches what is kept."""
    secret = b"51.5007N 0.1246W"
    raw = _png(before=pp._chunk(b"tEXt", b"Comment\0" + secret) + pp._chunk(b"eXIf", secret)
               + pp._chunk(b"iCCP", b"x\0\0" + zlib.compress(secret)),
               after=pp._chunk(b"tIME", b"\x07\xea\x0c\x16\0\0\0"))
    out = pp.rewrite(raw)
    assert secret not in out
    assert _open(out)[0] == [b"IHDR", b"IDAT", b"IEND"]
    assert out == pp.rewrite(_png())


@pytest.mark.parametrize("header,reason", [
    (dict(width=SIDE - 1), "dimensions"), (dict(height=SIDE + 1), "dimensions"), (dict(width=0), "dimensions"),
    (dict(width=2 ** 31 - 1, height=2 ** 31 - 1), "dimensions"), (dict(width=100_000, height=100_000), "dimensions"),
    (dict(colour=3), "colour type"), (dict(colour=0), "colour type"), (dict(colour=4), "colour type"),
    (dict(colour=7), "colour type"), (dict(depth=16), "colour type"), (dict(depth=4), "colour type"),
    (dict(interlace=1), "encoding"), (dict(compression=1), "encoding"), (dict(filtering=1), "encoding"),
])
def test_any_other_header_is_refused(header, reason):
    assert _refused(_png(header=_header(**header))) == reason


def test_the_size_is_read_before_any_image_data_is_opened(monkeypatch):
    def never(*_a, **_k):
        raise AssertionError("opened")
    monkeypatch.setattr(pp.zlib, "decompressobj", never)
    assert _refused(_png(header=_header(width=60_000, height=60_000))) == "dimensions"


def test_image_data_that_grows_large_is_opened_no_further_than_a_photo_needs(monkeypatch):
    """A small file whose image data would open to 200 MB: at most one byte over a photo's rows is ever made."""
    opener = zlib.compressobj(9)
    packed = b"".join(opener.compress(b"\0" * 1_000_000) for _ in range(200)) + opener.flush()
    assert len(packed) < pp.MAX_UPLOAD_BYTES
    asked = []
    real = zlib.decompressobj

    class Watched:
        def __init__(self):
            self._it = real()

        def decompress(self, data, most=0):
            out = self._it.decompress(data, most)
            asked.append((most, len(out)))
            return out

        def __getattr__(self, name):
            return getattr(self._it, name)

    monkeypatch.setattr(pp.zlib, "decompressobj", Watched)
    assert _refused(_png(packed=packed)) == "image data length"
    expected = (1 + SIDE * 3) * SIDE
    assert asked == [(expected + 1, expected + 1)]


@pytest.mark.parametrize("rows", [_rows()[:-1], _rows() + b"\0", _rows(4), b""],
                         ids=["a byte short", "a byte more", "four channels under an RGB header", "none"])
def test_image_data_of_another_length_is_refused(rows):
    assert _refused(_png(rows=rows)) == "image data length"


def test_bytes_hidden_after_the_compressed_rows_are_refused():
    assert _refused(_png(packed=zlib.compress(_rows()) + b"hidden")) == "image data length"


def test_rows_cut_short_or_with_a_wrong_checksum_are_refused():
    packed = zlib.compress(_rows())
    assert _refused(_png(packed=packed[:-4])) == "image data length"
    assert _refused(_png(packed=packed[:-1] + bytes([packed[-1] ^ 1]))) == "image data"
    assert _refused(_png(packed=b"not compressed")) == "image data"


def test_a_row_that_names_no_png_filter_is_refused():
    stride = 1 + SIDE * 3
    rows = bytearray(_rows())
    rows[200 * stride] = 5
    assert _refused(_png(rows=bytes(rows))) == "row filter"


@pytest.mark.parametrize("raw,reason", [
    # A palette, which an RGB file may carry as a suggestion: a piece nothing needs, so nothing takes it.
    (_png(before=pp._chunk(b"PLTE", bytes(768))), "chunk"),
    (_png(before=pp._chunk(b"ABCD", b"x")), "chunk"),
    (_png(before=_header()), "chunk"),
    (_png(after=_header(width=1)), "chunk"),
    (_png(after=pp._chunk(b"tIME", bytes(7)) + pp._chunk(b"IDAT", b"")), "split image data"),
    (_png(before=pp._chunk(b"a\0cd", b"x")), "chunk name"),
    (_png(end=pp._chunk(b"IEND", b"x")), "end mark"),
    (_png(end=b""), "cut short"),
    (pp.SIGNATURE, "cut short"),
    (pp.SIGNATURE + _header() + END, "cut short"),
    (pp.SIGNATURE + pp._chunk(b"tEXt", b"x") + _png()[8:], "no header first"),
    (pp.SIGNATURE + pp._chunk(b"IHDR", b"short"), "header"),
    (b"", "signature"),
    (b"GIF89a" + bytes(40), "signature"),
    (b"\xff\xd8\xff\xe0" + bytes(40), "signature"),
    (b"<svg xmlns='http://www.w3.org/2000/svg'/>", "signature"),
    (_png()[:-5], "cut short"),
    (_png()[:60], "cut short"),
], ids=["a palette", "an unknown piece", "a second header", "a header after the rows", "rows in two runs",
        "a piece with no name", "an end mark with bytes", "no end", "nothing after the signature", "no rows",
        "a comment first", "a short header", "empty", "a GIF", "a JPEG", "an SVG", "cut in the end mark",
        "cut in the rows"])
def test_a_file_of_another_make_is_refused(raw, reason):
    assert _refused(raw) == reason


@pytest.mark.parametrize("tail,reason", [
    (b"x", "cut short"),                                          # a stray byte
    (b"PK\x03\x04" + bytes(40), "cut short"),                     # an archive behind a picture: two files in one
    (b"<script>alert(1)</script>", "cut short"),
    (pp._chunk(b"tEXt", b"well formed"), "after the end"),
    (END, "after the end"),
], ids=["a byte", "an archive", "a script", "a comment", "a second end"])
def test_anything_after_the_end_is_refused(tail, reason):
    assert _refused(_png(tail=tail)) == reason


def test_the_rows_are_packed_anew_and_the_senders_own_compressed_bytes_are_not_kept():
    """Text placed in the rows so that the compressed bytes spell it (stored, not packed): the rows are packed again."""
    text = b"<script>alert(document.domain)</script>"
    rows = bytearray(_rows(shade=lambda x, y: (0, 0, 0, 255)))
    rows[1:1 + len(text)] = text
    opener = zlib.compressobj(0)
    raw = _png(packed=opener.compress(bytes(rows)) + opener.flush())
    assert text in raw
    assert len(raw) < pp.MAX_UPLOAD_BYTES
    out = pp.rewrite(raw)
    assert out[41:] != raw[41:] and _open(out)[1] == bytes(rows)


def test_pixels_can_still_spell_anything_so_the_answers_headers_are_what_protects():
    """Pixels that do not compress are stored as they are, text and all. No writer of a lossless picture can prevent
    it: a photo is read as nothing but a picture because its answer says so (PICTURE_HEADERS)."""
    import random
    text = b"<script>alert(document.domain)</script>"
    rows = bytearray(_rows(shade=lambda x, y: (0, 0, 0, 255)))
    row = len(rows) // pp.SIZE
    noise = random.Random(3)
    for y in range(96 * 1024 // row):
        rows[y * row + 1:(y + 1) * row] = noise.randbytes(row - 1)
    at = 7 * row + 40
    rows[at:at + len(text)] = text
    out = pp.rewrite(_png(rows=bytes(rows)))
    assert text in out and _open(out)[1] == bytes(rows)


@pytest.mark.parametrize("at", [16, 60, -20])
def test_a_changed_byte_fails_its_pieces_checksum(at):
    raw = bytearray(_png())
    raw[at] ^= 0x10
    assert _refused(bytes(raw)) == "checksum"


def test_a_file_over_the_limit_is_refused_unread_and_so_is_one_that_stays_too_large():
    import random
    assert _refused(b"x" * (pp.MAX_UPLOAD_BYTES + 1)) == "upload size"
    noise = random.Random(1)
    rows = _rows(shade=lambda x, y: (noise.randrange(256), noise.randrange(256), noise.randrange(256), 255))
    raw = _png(rows=rows)
    assert len(raw) < pp.MAX_UPLOAD_BYTES
    assert _refused(raw) == "stored size"
