"""What a PDF may do is found before the browser's own viewer gets it (``static/js/pdf_check.worker.js``).

Chrome and Edge run their PDF viewer in no sandbox, so the preview shows no PDF there that acts by itself or on a press,
and none that cannot be looked into. The files are made in ``_pdf_shapes.py``; that the bad ones do open a box in the
real viewer, and that the ordinary ones are seen there, is the page's lane (``test_ui_pdf_preview.py``). Here the
shipped file runs under Node.
"""
from __future__ import annotations

import base64
import functools
import json
import random
import shutil
import subprocess
import zlib
from pathlib import Path

import pytest

import _pdf_shapes as shapes

pytestmark = pytest.mark.unit

HARNESS = Path(__file__).resolve().parent / "js" / "pdf_check.js"
ACTING = shapes.acting()
ORDINARY = shapes.ordinary()
SCRIPT = b"<< %s >>" % shapes.BOX


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def run(*steps: dict) -> list:
    node = shutil.which("node")
    assert node, "these tests need Node"
    done = subprocess.run([node, str(HARNESS)], input=json.dumps({"steps": steps}), capture_output=True, text=True,
                          encoding="utf-8", timeout=120, check=False)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)["results"]


def said(*files: bytes, **limits) -> list:
    return [r["said"] for r in run(*({"do": "look", "file": b64(f), "limits": limits} for f in files))]


@functools.lru_cache(maxsize=None)
def answers() -> dict:
    """What is said of every shape, asked in one go."""
    files = {**{("acting", n): f for n, (f, _) in ACTING.items()}, **{("ordinary", n): f for n, f in ORDINARY.items()}}
    return dict(zip(files, said(*files.values())))


# ---- The two answers ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ACTING)
def test_a_pdf_that_acts_or_cannot_be_looked_into_is_not_shown(name):
    assert answers()["acting", name] == ACTING[name][1]


@pytest.mark.parametrize("name", ORDINARY)
def test_an_ordinary_pdf_is_shown(name):
    assert answers()["ordinary", name] == ""


@pytest.mark.parametrize("name", ORDINARY)
def test_the_same_ordinary_pdf_with_a_script_in_it_is_not_shown(name):
    """So each maker's shape above is one that is looked into, not one that is passed over: the script stands in a later
    version of the file, as itself and in an object stream."""
    data = zlib.compress(b"900 0 " + SCRIPT)
    hidden = b"901 0 obj\n%s\nendobj\n" % shapes.stream(b"/Type /ObjStm /N 1 /First 6 " + shapes.FLATE, data)
    assert said(ORDINARY[name] + b"900 0 obj " + SCRIPT + b" endobj", ORDINARY[name] + hidden) == ["acts", "acts"]


def test_there_are_many_of_both():
    assert len(ACTING) >= 60 and len(ORDINARY) >= 20
    assert {word for _, word in ACTING.values()} == {"acts", "locked", "unsure"}


# ---- Every rule alone -----------------------------------------------------------------------------------------------

# In the shapes above two rules often say no together. Here nothing opens by itself, so each line stands on one rule.
ALONE = {
    "#xx": (b"<< /S /J#61vaScri#70t >>", "acts"),
    "a wrong #xx": (b"<< /S /J#5HvaScript >>", "acts"),
    "a comment": (b"<< /S % so\n%% it is\r\n /JavaScript >>", "acts"),
    "octal text": (b"<< /S (\\112ava\\\nScript) >>", "acts"),
    "hex text": (b"<< /S <4A61 7661 5363 7269 7074> >>", "acts"),
    "the kind alone": (b"/JavaScript", "acts"),
    "the kind alone, as text": (b"(SubmitForm)", "acts"),
    "a kind of note alone": (b"/RichMedia", "acts"),
    "scripts by name": (b"<< /JavaScript 9 0 R >>", "acts"),
    "scripts by name, here": (b"<< /JavaScript << /Names [] >> >>", "acts"),
    "goes to a page": (b"<< /OpenAction << /S /GoTo /D [3 0 R /Fit] >> >>", ""),
    "goes to a page and then": (b"<< /OpenAction << /S /GoTo /D [3 0 R /Fit] /Next 9 0 R >> >>", "acts"),
    "goes to a page, said twice": (b"<< /OpenAction << /S /URI /S /GoTo /D [3 0 R /Fit] >> >>", "acts"),
    "a link": (b"<< /S /URI /URI (https://example.org/) >>", ""),
    "a word that only looks like one": (b"<< /S /JavaScripts /Subtype /Screens /T (/S JavaScript) >>", ""),
}


@pytest.mark.parametrize("name", ALONE)
def test_an_object_that_acts_is_seen_alone_and_in_an_object_stream(name):
    body, word = ALONE[name]
    assert said(shapes.written(shapes.page(more={5: body})), shapes.packed(shapes.page(), {5: body})) == [word, word]


PACKINGS = {
    "flate": {}, "not at all": {"pack": bytes, "how": b""},
    "hex": {"pack": shapes.ascii_hex, "how": b"/Filter /ASCIIHexDecode"},
    "85": {"pack": shapes.ascii85, "how": b"/Filter [/ASCII85Decode]"},
    "LZW": {"pack": shapes.lzw, "how": b"/Filter /LZWDecode"},
    "LZW, late": {"pack": lambda d: shapes.lzw(d, 0), "how": b"/Filter /LZWDecode /DecodeParms << /EarlyChange 0 >>"},
    "run length": {"pack": shapes.run_length, "how": b"/Filter /RunLengthDecode"},
    "a predictor": {"pack": lambda d: zlib.compress(shapes.png_rows(d, 9, b"\0\1\2\3\4")),
                    "how": shapes.FLATE + b" /DecodeParms << /Predictor 15 /Columns 9 >>"},
}


@pytest.mark.parametrize("name", PACKINGS)
def test_an_object_stream_is_read_through_its_packing(name):
    how = PACKINGS[name]
    many = {n: b"<< /Title (%d) >>" % n for n in range(10, 400)}
    assert said(shapes.packed(shapes.page(), {5: SCRIPT, **many}, **how),
                shapes.packed(shapes.page(), many, **how)) == ["acts", ""]


def test_an_object_stream_that_viewers_may_read_differently_is_a_doubt():
    fine = {5: b"<< /Title (x) >>"}

    def holds(said_: bytes = b"/Type /ObjStm /N %d /First %d", more: dict | None = None) -> bytes:
        return shapes.packed(shapes.page(more=more), fine, said=said_)

    nameless = holds(b"/N %d /First %d")
    assert said(
        holds(),
        holds(b"/Type /ObjStm /N 9 /N %d /First %d"),                       # which of the two counts
        holds(b"/Type /ObjStm /N 1%d /First %d"),                           # more objects than there are
        holds() + b"<< /Type /ObjStm /N 1 /First 4 >> stream",              # one that is no object
        nameless.replace(b"6 0 obj", b"6 0 % 1\nobj"), nameless.replace(b"6 0 obj", b"+6 0 obj"),
        holds(more={7: b"<< /Title (x) ] >>"}),                             # an object with a mark too many
        shapes.written(shapes.page(more={7: b"<< /Title (x) ] >>"})),       # which matters to an object stream alone
    ) == ["", *["unsure"] * 6, ""]


def test_a_long_stream_is_read_in_its_middle_too():
    body = b" " * 3_000_000
    assert said(*(shapes.written(shapes.page(more={5: shapes.stream(shapes.FLATE, zlib.compress(d))}))
                  for d in (body + SCRIPT + body, body + body))) == ["acts", ""]


# ---- Where a word lies in the file ----------------------------------------------------------------------------------

@pytest.mark.parametrize("piece", [1 << 20, 2 << 20])
def test_no_place_in_a_large_file_is_passed_over(piece):
    """The file is read a megabyte at a time: the script, the same in an object stream, and the word that says a stream
    is one, are moved over the place where two readings meet."""
    data = zlib.compress(b"5 0 " + SCRIPT)
    hidden = b"6 0 obj\n%s\nendobj\n" % shapes.stream(b"/Type /ObjStm /N 1 /First 4 " + shapes.FLATE, data)
    unknown = b"6 0 obj\n%s\nendobj\n" % shapes.stream(b"/Type /ObjStm /N 1 /First 4 /Filter /Foo", data)
    files, wanted = [], []
    for what, word in ((b"5 0 obj " + SCRIPT, "acts"), (hidden, "acts"), (unknown, "unsure")):
        for back in (0, 1, 2, 5, 6, 7, 12, 14, 20, 25, 33, len(what)):
            files.append(b"%PDF-1.7\n" + b"0\n" * ((piece - back) // 2 - 4) + b"\n" * ((piece - back) % 2) + what)
            wanted.append(word)
    assert said(*files) == wanted


def test_what_lies_far_behind_a_name_is_still_found():
    """An object longer than one reading, and one with its stream's own description far down in it."""
    start = b"%PDF-1.7\n6 0 obj << /Info [" + b"(x) " * 700000
    long = start + b"] /Type /ObjStm /N 1 /First 4 >> stream\n5 0 1\nendstream endobj"
    assert said(long, start + b"] >> endobj") == ["unsure", ""]


def test_the_file_is_read_a_piece_at_a_time():
    """A preview may hold a file of 150 MB: the check never asks for more than about a megabyte of it at once."""
    file = shapes.written(shapes.page(more={5: shapes.stream(shapes.FLATE, random.Random(1).randbytes(5_000_000))}))
    [got] = run({"do": "look", "file": b64(file)})
    assert got["said"] == "" and got["most"] < 1_300_000, got


# ---- Doubts ---------------------------------------------------------------------------------------------------------

def test_a_file_that_takes_too_much_is_not_shown():
    big = shapes.written(shapes.page(more={5: shapes.stream(shapes.FLATE, zlib.compress(bytes(3_000_000)))}))
    packed = shapes.packed(shapes.page(), {5: b"(" + b"x" * 300000 + b")"})
    assert said(big, packed) == ["", ""]
    assert said(big, unpacked=1_000_000) == ["unsure"]
    assert said(packed, held=100_000) == ["unsure"]
    assert said(big, ms=-1) == ["unsure"]
    # An object too long to be read to its end, where that matters.
    long = shapes.packed(shapes.page(more={7: b"(" + b"x" * 3_000_000 + b")"}), {5: b"<< >>"})
    assert said(long) == [""] and said(long, held=1_000_000) == ["unsure"]


def test_a_file_made_to_take_long_is_given_up_in_time():
    [got] = run({"do": "look", "file": b64(b"%PDF-1.7\n" + b"1 0 obj [" * 300000), "limits": {"ms": 500}})
    assert got["said"] == "unsure" and got["ms"] < 5000, got


def test_a_damaged_file_gets_an_answer_and_never_breaks_the_check():
    """Cut short, or with some bytes changed: one of the four words, and still no script of a file is let through that
    stands whole in it."""
    rnd = random.Random(7)
    whole = [*ORDINARY.values(), *(f for f, _ in ACTING.values() if len(f) < 100000)]
    hurt = []
    for file in whole:
        hurt.append(file[:rnd.randrange(len(file))])
        broken = bytearray(file)
        for _ in range(6):
            broken[rnd.randrange(len(broken))] = rnd.randrange(256)
        hurt.append(bytes(broken))
    assert set(said(*hurt)) <= {"", "acts", "locked", "unsure"}
    assert set(said(*(f + b"\n900 0 obj " + SCRIPT for f in hurt))) <= {"acts", "locked", "unsure"}


def test_an_empty_one_is_fine():
    assert said(b"", b"%PDF-1.7") == ["", ""]


# ---- Unpacking ------------------------------------------------------------------------------------------------------

def samples() -> list:
    rnd = random.Random(3)
    return [b"", b"a", b"a" * 300000, bytes(range(256)) * 300, rnd.randbytes(100000),
            b"".join(rnd.choice([b"BT ", b"ET\n", b"/F1 12 Tf ", b"(word) Tj "]) for _ in range(30000))]


def deflated(data: bytes, level: int, strategy: int, window: int = 15) -> bytes:
    made = zlib.compressobj(level, zlib.DEFLATED, window, 9, strategy)
    return made.compress(data) + made.flush()


@pytest.mark.parametrize("pieces", [1, 977, 0])
@pytest.mark.parametrize("level, strategy", [(0, 0), (1, 0), (6, 0), (9, 0), (6, zlib.Z_FIXED),
                                             (6, zlib.Z_HUFFMAN_ONLY), (6, zlib.Z_RLE)])
def test_flate_gives_what_was_packed(level, strategy, pieces):
    given = [deflated(s, level, strategy) for s in samples()]
    got = run(*({"do": "unpack", "how": "inflate", "data": b64(g), "pieces": pieces} for g in given))
    assert [(r["well"], base64.b64decode(r["data"]) == s) for r, s in zip(got, samples())] == [(True, True)] * len(got)


def test_flate_with_bytes_behind_it_is_whole_and_cut_short_is_not():
    data = samples()[5]
    packed = zlib.compress(data)
    more, cut, no_sum, wrong = run(*({"do": "unpack", "how": "inflate", "data": b64(d)} for d in (
        packed + b"\r\nendstream", packed[:len(packed) // 2], packed[:-4], b"\x79" + packed[1:])))
    assert more["well"] and base64.b64decode(more["data"]) == data
    assert no_sum["well"] and base64.b64decode(no_sum["data"]) == data
    # What came out before the end is still looked at.
    begun = base64.b64decode(cut["data"])
    assert not cut["well"] and len(begun) > len(data) // 3 and data.startswith(begun)
    assert (wrong["well"], wrong["data"]) == (False, "")


@pytest.mark.parametrize("bits", ["111", "0110000000001111111111111111"])
def test_flate_that_is_not_flate_is_refused(bits):
    """A block of no known kind, and one that copies from before its beginning."""
    bits += "0" * (-len(bits) % 8)
    data = b"\x78\x9c" + bytes(int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8)) + bytes(8)
    [got] = run({"do": "unpack", "how": "inflate", "data": b64(data)})
    assert not got["well"]


@pytest.mark.parametrize("how, pack, more", [
    ("lzw", shapes.lzw, {}), ("lzw", lambda d: shapes.lzw(d, 0), {"early": 0}), ("ascii85", shapes.ascii85, {}),
    ("asciiHex", shapes.ascii_hex, {}), ("runLength", shapes.run_length, {})],
    ids=["lzw", "lzw, late", "85", "hex", "run"])
def test_the_other_kinds_of_packing(how, pack, more):
    """(mutation: change where LZW's codes grow -> the long samples come out wrong.)"""
    given = [s[:60000] for s in samples()]
    got = run(*({"do": "unpack", "how": how, "data": b64(pack(s)), "with": more} for s in given))
    assert [(r["well"], base64.b64decode(r["data"]) == s) for r, s in zip(got, given)] == [(True, True)] * len(given)
    cut = run(*({"do": "unpack", "how": how, "data": b64(pack(s)[:-1]), "with": more} for s in given[2:]))
    assert not any(r["well"] for r in cut)


@pytest.mark.parametrize("columns", [1, 5, 300])
def test_a_predictor_is_taken_back(columns):
    data = samples()[5][:30000]
    data += b" " * (-len(data) % columns)
    said_ = {"colours": 1, "depth": 8, "columns": columns}
    png, tiff, wrong = run(
        {"do": "unpack", "how": "unpredict", "data": b64(shapes.png_rows(data, columns, b"\0\1\2\3\4")),
         "with": {"predictor": 15, **said_}},
        {"do": "unpack", "how": "unpredict", "with": {"predictor": 2, **said_},
         "data": b64(bytes((v - (data[i - 1] if i % columns else 0)) & 255 for i, v in enumerate(data)))},
        {"do": "unpack", "how": "unpredict", "data": b64(b"\5" + bytes(columns)), "with": {"predictor": 12, **said_}})
    assert png["well"] and base64.b64decode(png["data"]) == data
    assert tiff["well"] and base64.b64decode(tiff["data"]) == data
    assert not wrong["well"]


# ---- The worker -----------------------------------------------------------------------------------------------------

def test_the_worker_answers_each_file_with_one_word():
    fine, bad = run({"do": "work", "file": b64(ORDINARY["Word"])}, {"do": "work", "file": b64(ACTING["packed"][0])})
    assert (fine["said"], bad["said"]) == ([""], ["acts"])


# ---- Shapes no existing test pinned (found by a second reader) ------------------------------------------------------

def test_a_screen_annotation_is_not_shown():
    """A /Subtype /Screen annotation can carry media or an action. PLAYS lists it, but no test held it there.
    (mutation: drop 'Screen' from PLAYS -> this file is shown.)"""
    screen = shapes.written(shapes.page(notes=b"<< /Type /Annot /Subtype /Screen /Rect [0 0 9 9] >>"))
    assert said(screen) == ["acts"]


def test_odd_white_space_in_an_object_stream_file_is_a_doubt():
    """0x80 read as white space in a parsed object is a byte two viewers may take differently; with an object stream
    in the file that is a doubt. (mutation: drop 0x80 from `oddly` -> this file is shown.)"""
    odd = shapes.packed(shapes.page(), {5: b"<< /Title (x) >>"}).replace(b"/Type /Catalog", b"/Type\x80/Catalog", 1)
    assert said(odd) == ["unsure"]
