"""What the server checks of a note encrypted in the browser (app/core/note_encryption.py), against the format's own
vectors and the second implementation of it (tests/note_reference.py). Every size here is taken from those two."""
import base64
import json
from pathlib import Path

import pytest

import note_reference as ref
from app.core import note_encryption as ne
from app.core.crypto_suites import REGISTRY

pytestmark = pytest.mark.unit

VECTORS = Path(__file__).resolve().parent / "fixtures" / "crypto" / "note-v1"
ALLOWED = 1_000_000 + 255                 # the longest note any deployment allows, with its title
LARGEST = (ne.MAX_BLOCK - ne.BLOCK_FIXED_BYTES) // ne.BYTES_PER_CHARACTER      # as long as the largest block holds


def _joined(value):
    return "".join(value) if isinstance(value, list) else value


def _cases():
    return json.loads((VECTORS / "note-v1.json").read_text(encoding="utf-8"))["cases"]


def _refusals():
    return json.loads((VECTORS / "note-v1-refusals.json").read_text(encoding="utf-8"))["cases"]


def _b64(raw):
    return base64.b64encode(raw).decode()


def _text(block, header=ne.TEXT_HEADER):
    """Bytes in the shape of the sealed text of a block of ``block`` bytes."""
    return header + bytes(ne.sealed_bytes(block) - len(header))


KEY = _b64(ne.WRAP_HEADER + bytes(ne.WRAP_BYTES - len(ne.WRAP_HEADER)))
SMALLEST = ne.SMALL_BLOCKS[0]


def test_the_constants_are_the_formats():
    part = ref.PARTS["note"]
    assert ne.WRAP_HEADER == ref.header(part.p384_suite, part.purpose)
    assert ne.COPY_WRAP_HEADER == ref.header(ref.COPY.p384_suite, ref.COPY.purpose)
    assert ne.WRAP_BYTES == ref.P384_WRAP_BYTES == REGISTRY.by_name(part.p384_name).params["length"]
    # The fixed bytes, who has a copy, when it was saved, and the lengths of title, text and message (section 3).
    assert ne.BLOCK_FIXED_BYTES == 32 + 1 + 8 + 3 * 4
    assert (ne.SMALL_BLOCKS, ne.BLOCK_STEP, ne.MAX_BLOCK) == (ref.SMALL_SIZES, ref.SIZE_STEP, ref.MAX_BLOCK)
    for length in (0, 1, *(size + step for size in (*ref.SMALL_SIZES, 5 * ref.SIZE_STEP) for step in (-1, 0, 1)),
                   ref.MAX_BLOCK):
        assert ne.block_for(length) == ref.smallest_size(length), length


def test_what_a_page_writes_is_taken_as_it_came():
    taken = 0
    for case in _cases():
        inputs = case["inputs"]
        if case["part"] != "note" or case["reader_only"] or inputs["suite"] != "0x0261":
            continue
        key, sealed = _joined(inputs["wrap"]), inputs["sealed"]
        if isinstance(sealed, dict):                       # a long one is written as its length and digest
            assert ne.block_of(sealed["length"]) == case["block_size"], case["name"]
            sealed = _text(case["block_size"]).hex()
        raw = bytes.fromhex(_joined(sealed))
        assert ne.checked(key, _b64(raw), LARGEST) == (key, raw), case["name"]
        assert ne.block_of(len(raw)) == case["block_size"]
        taken += 1
    assert taken >= 5


def test_what_is_wrong_in_its_shape_is_refused():
    """Every refusal of the format that the bytes alone tell: the header, the suite, the length, the spelling and the
    framing. Mutations: the header, the length, the spelling or the framing not checked: each caught."""
    told_by_bytes = {"version", "purpose", "suite", "length and spelling", "text framing", "text size"}
    whole = {case["name"]: case["inputs"] for case in _cases()}
    refused, passed = 0, []
    for case in _refusals():
        changed = case["inputs"]
        if case["call"] != "note" or case["step"] not in told_by_bytes or not {"wrap", "sealed"} & set(changed):
            continue
        inputs = {**whole[case["case"]], **changed}
        try:
            ne.checked(_joined(inputs["wrap"]), _b64(bytes.fromhex(_joined(inputs["sealed"]))), ALLOWED)
            passed.append(case["name"])
        except ne.ShapeError:
            refused += 1
    assert refused >= 30 and not passed, passed


def test_a_key_wrapped_to_a_hybrid_key_is_refused_because_no_page_writes_one():
    part = ref.PARTS["note"]
    for raw in (ref.header(part.hybrid_suite, part.purpose) + bytes(ref.HYBRID_WRAP_BYTES - ref.HEADER_BYTES),
                ref.header(part.hybrid_suite, part.purpose) + bytes(ne.WRAP_BYTES - ref.HEADER_BYTES)):
        with pytest.raises(ne.ShapeError):
            ne.checked(_b64(raw), _b64(_text(SMALLEST)), ALLOWED)


@pytest.mark.parametrize("value", [None, 1, b"", "", KEY + "\n", " " + KEY, KEY.replace("A", "-", 1), KEY[:-4]])
def test_a_key_in_any_other_spelling_is_refused(value):
    with pytest.raises(ne.ShapeError):
        ne.checked(value, _b64(_text(SMALLEST)), ALLOWED)


def test_a_text_has_the_length_of_a_block_and_no_other():
    blocks = [*ne.SMALL_BLOCKS, 2 * ne.BLOCK_STEP, ne.CHUNK_BYTES, ne.CHUNK_BYTES + ne.BLOCK_STEP,
              3 * ne.CHUNK_BYTES]
    for block in blocks:
        length = ne.sealed_bytes(block)
        assert ne.block_of(length) == block
        for step in (-ne.CHUNK_OVERHEAD, -1, 1, ne.CHUNK_OVERHEAD):
            assert ne.block_of(length + step) is None, (block, step)
    assert ne.block_of(ne.sealed_bytes(ne.MAX_BLOCK)) == ne.MAX_BLOCK
    assert ne.block_of(ne.sealed_bytes(ne.MAX_BLOCK) + ne.BLOCK_STEP) is None
    for length in range(ne.sealed_bytes(SMALLEST)):
        assert ne.block_of(length) is None


def test_a_text_in_another_spelling_of_the_same_bytes_is_refused():
    """Base64 leaves spare bits before the padding: a decoder reads them away, so two texts would name one value."""
    padded = next(text for text in (_b64(_text(size)) for size in ne.SMALL_BLOCKS) if text.endswith("="))
    kept = padded.rstrip("=")
    other = kept[:-1] + "B" + padded[len(kept):]
    assert kept[-1] == "A" and base64.b64decode(other) == base64.b64decode(padded)
    ne.checked(KEY, padded, ALLOWED)
    for value in (other, kept, padded + "\n", padded + "===="):
        with pytest.raises(ne.ShapeError):
            ne.checked(KEY, value, ALLOWED)


def test_the_longest_text_is_the_one_the_longest_note_makes():
    """Title and text at their limits in the widest characters just fit; one block more does not. Mutation: the bound
    left out, or counted in characters: caught."""
    characters = 100_000 + 255
    block = ref.build_block(0, "\U0001f600" * 255, "\U0001f600" * 100_000)
    assert ne.checked(KEY, _b64(_text(len(block))), characters).text == _text(len(block))
    with pytest.raises(ne.TooLong):
        ne.checked(KEY, _b64(_text(len(block) + ne.BLOCK_STEP)), characters)


def test_the_digest_is_of_the_bytes_and_the_words_are_told_whole():
    import hashlib
    assert ne.digest(b"abc") == hashlib.sha256(b"abc").hexdigest()
    assert ne.is_placeholder(ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY)
    assert not ne.is_placeholder(ne.PLACEHOLDER_TITLE, "mine") and not ne.is_placeholder("mine", ne.PLACEHOLDER_BODY)
