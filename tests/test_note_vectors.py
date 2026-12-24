"""Notes encrypted in the browser: the reference, the frozen vectors and the document agree.

Specified by ``docs/design/vault-note-encryption-v1.md``. The reference (``tests/note_reference.py``) was written from
that document and imports no application code; ``tests/fixtures/crypto/tools/gen_note.py`` made the vectors in
``tests/fixtures/crypto/note-v1/`` with it, and they are pinned by hash. The browser's code is held to the same files.

Offline: the reference runs on the standard library and pyca's ``cryptography``.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as v3
import note_reference as ref


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "note-v1"
SPEC = "docs/design/vault-note-encryption-v1.md"
VECTORS = "note-v1.json"
REFUSALS = "note-v1-refusals.json"
FORMAT = "notes encrypted in the browser v1"

NOTE, OWNER, LINK = (f"{n}{n}{n}{n}{n}{n}{n}{n}-0000-4000-8000-000000000000" for n in "123")


@functools.cache
def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _cases() -> list:
    return _load(VECTORS)["cases"]


def _refusals() -> list:
    return _load(REFUSALS)["cases"]


@functools.cache
def _keys() -> dict:
    return ref.file_keys(_load(VECTORS)["keys"])


@functools.cache
def _case(name: str) -> dict:
    (case,) = [c for c in _cases() if c["name"] == name]
    return case


@functools.cache
def _steps(name: str) -> dict:
    return ref.case_steps(_case(name), _load(VECTORS)["keys"])


def _given(case: dict, **changes) -> dict:
    """The inputs of a reader's call: the case's own, a refusal's in their place, the sealed text as bytes."""
    given = {**case["inputs"], **changes}
    sealed = given["sealed"]
    given["sealed"] = _steps(case["name"])["text"]["sealed"] if isinstance(sealed, dict) else ref.unhex(sealed)
    if "sealed_zeros_to" in given:
        given["sealed"] = given["sealed"].ljust(given["sealed_zeros_to"], b"\x00")
    return given


def _content(case: dict) -> dict:
    return {k: v if k == "saved_at" else ref.joined(v) for k, v in case["content"].items()}


def _is(stored, value: bytes) -> bool:
    if isinstance(stored, dict):
        return stored == {"length": len(value), "sha256": hashlib.sha256(value).hexdigest()}
    return ref.unhex(stored) == value


def _by_name(entries):
    return pytest.mark.parametrize("entry", entries, ids=lambda e: e["name"])


# ----------------------------------------------------------------------------------------------------------------
# The pinned files
# ----------------------------------------------------------------------------------------------------------------


def test_the_manifest_pins_the_exact_fixture_set():
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == {
        "schema": "dockvault-crypto-manifest-v1",
        "test_only": True,
        "notice": vectors.NOTICE,
        "format": FORMAT,
        "vectors": manifest["vectors"],
    }
    listed = [entry["path"] for entry in manifest["vectors"]]
    assert listed == [VECTORS, REFUSALS]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", *listed}
    for entry in manifest["vectors"]:
        assert set(entry) == {"path", "sha256"}
        assert vectors.sha256_file(FIXTURE_DIR / entry["path"]) == entry["sha256"]


@pytest.mark.parametrize("name", (VECTORS, REFUSALS))
def test_every_vector_file_is_public_test_material_and_names_its_specification(name):
    value = _load(name)
    assert value["format"] == FORMAT
    assert value["spec"] == SPEC
    assert value["source_paths"] == ["tests/note_reference.py"]
    assert value["fixture_id"] == name[:-len(".json")]
    names = [c["name"] for c in value["cases"]]
    assert len(names) == len(set(names))
    raw = (FIXTURE_DIR / name).read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    assert max(len(line) for line in raw.splitlines()) <= 120


def test_every_key_comes_from_its_name():
    """The keys are public test values made from their names, so no other key can have been put in a vector."""
    kinds = []
    for key in _load(VECTORS)["keys"]:
        kinds.append(key["type"])
        if key["type"] == "hybrid":
            seed = v3.named_hybrid_seed("note-v1 " + key["name"])
            made = v3.HybridKey.from_seed(seed)
            assert (ref.unhex(key["seed"]), ref.unhex(key["mlkem1024_seed"]), ref.unhex(key["p384_scalar"])) == (
                seed, made.mlkem_seed, made.p384_scalar)
            public = made.public_key
            assert ref.unhex(key["public_key_sha384"]) == hashlib.sha384(public).digest()
        else:
            scalar = v3.named_p384_scalar("note-v1 " + key["name"])
            assert ref.unhex(key["scalar"]) == scalar and ref.unhex(key["pkcs8"]) == v3.p384_pkcs8(scalar)
            public = v3.p384_point(v3.p384_private(scalar).public_key())
        assert ref.unhex(key["public_key"]) == public
    assert kinds == ["p384", "p384", "hybrid", "hybrid"]


# ----------------------------------------------------------------------------------------------------------------
# The document
# ----------------------------------------------------------------------------------------------------------------


def test_the_reference_uses_the_values_the_document_gives():
    text = (ROOT / SPEC).read_text(encoding="utf-8")
    for part in ref.PARTS.values():
        (row,) = [line for line in text.splitlines() if line.startswith(f"| `{part.kind}`:")]
        assert re.findall(r"`([^`]+)`", row) == [
            part.kind, f"0x{part.purpose:02x}", f"0x{part.p384_suite:04x}", part.p384_name,
            f"0x{part.hybrid_suite:04x}", part.hybrid_name]
        assert f'"{part.info_label.decode("ascii")}" 00 context' in text
        assert f'"{part.hybrid_label}"' in text
    assert f'salt "{ref.SALT.decode("ascii")}"' in text and ref.SALT == vectors.V2_SALT
    for number in (ref.MAX_TIME, ref.MAX_BLOCK, ref.MAX_SEALED, ref.CHUNK_SIZE, ref.MAX_REVISION):
        assert f"{number:,}" in text, number
    assert re.search(rf"\b{ref.P384_WRAP_BYTES} bytes", text) and f"{ref.HYBRID_WRAP_BYTES:,} bytes" in text
    assert f"{ref.ADDRESS_KEY_CHARS} characters" in text
    assert (ref.P384_WRAP_BYTES, ref.HYBRID_WRAP_BYTES) == (165, 1721)
    assert "44 56 4e 31" in text and ref.BLOCK_MAGIC.hex(" ") == "44 56 4e 31"


def test_the_largest_block_holds_the_largest_note_the_server_takes():
    """The ceilings are the server's own; raised above what a block holds, a note could not be saved encrypted."""
    server = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    limits = [int(re.search(rf"^{name} = ([0-9_]+)", server, re.M).group(1)) for name in (
        "_NOTE_TITLE_MAX", "_NOTE_BODY_MAX_CEILING", "_LINK_MESSAGE_MAX")]
    assert limits == [255, 1_000_000, 500]
    title, text, message = ("\U0001f512" * n for n in limits)
    assert len(ref.build_block(0, title, text, message)) < ref.MAX_BLOCK / 2
    assert ref.BLOCK_FIXED + 4 * (255 + 2_000_000 + 500) <= ref.MAX_BLOCK
    said = (ROOT / SPEC).read_text(encoding="utf-8")
    assert "1,000,000\ncharacters" in said and "2,000,000 characters" in said


# ----------------------------------------------------------------------------------------------------------------
# The cases
# ----------------------------------------------------------------------------------------------------------------


@_by_name(_cases())
def test_the_reference_makes_every_value_of_a_case(entry):
    steps, given = _steps(entry["name"]), entry["inputs"]
    assert _is(entry["block"], steps["block"]) and len(steps["block"]) == entry["block_size"]
    wrap = steps["wrap"]
    assert {k: ref.unhex(v) for k, v in entry["wrap_steps"].items()} == {
        k: v for k, v in wrap.items() if k != "wrap"}
    assert ref.joined(given["wrap"]) == ref.b64(wrap["wrap"])
    assert len(wrap["wrap"]) == entry["wrap_length"]
    text = steps["text"]
    stored = entry["text_steps"]
    assert {k: ref.unhex(stored[k]) for k in ("header", "context", "info", "text_key")} == {
        k: text[k] for k in ("header", "context", "info", "text_key")}
    assert [ref.unhex(a) for a in stored["aads"]] == text["aads"]
    assert _is(given["sealed"], text["sealed"]) and len(text["sealed"]) == entry["sealed_length"]
    if entry["part"] == "link":
        assert given["address_key"] == ref.address_key(ref.unhex(entry["drawn"]["K"]))


@_by_name(_cases())
def test_every_case_opens(entry):
    given, expected = _given(entry), _content(entry)
    if entry["part"] == "note":
        assert ref.call("note", given, _keys()) == expected
        assert expected["message"] == ""
    else:
        assert ref.call("link-key", given, _keys()) == given["address_key"]
        assert ref.call("link", given, _keys()) == expected


def test_the_cases_cover_what_the_document_promises():
    cases = _cases()
    assert {c["inputs"]["suite"] for c in cases} == {"0x0261", "0x0262", "0x0271", "0x0272"}
    assert {c["block_size"] for c in cases} >= {512, 1024, 2048, 4096, 8192, 12288}
    smallest = {}
    for c in cases:
        content = _content(c)
        used = ref.BLOCK_FIXED + sum(len(content[k].encode("utf-8")) for k in ("title", "text", "message"))
        smallest.setdefault(ref.smallest_size(used) == c["block_size"], []).append(used)
        # Only a page's own writer takes the smallest block and 1 MiB chunks, in the P-384 suite.
        if not c["reader_only"]:
            assert ref.smallest_size(used) == c["block_size"] and c["chunk_size"] == ref.CHUNK_SIZE
            assert c["inputs"]["suite"] in ("0x0261", "0x0271")
    assert {512, 513, 1025, 4096, 4097, 8192, 8193} <= set(smallest[True]) and smallest[False]
    long = _case("a long note of two chunks")
    assert len(long["drawn"]["chunk_nonces"]) == 2 and long["block_size"] > ref.CHUNK_SIZE
    assert set(long["block"]) == {"length", "sha256"}
    upper = _case("ids given in uppercase")["inputs"]
    assert upper["subject_id"] == upper["subject_id"].upper() != upper["subject_id"].lower()
    assert _content(_case("a byte order mark"))["text"].startswith("\ufeff")


def test_the_other_y_of_the_one_time_point_gives_the_same_key():
    """Section 4.1 says so of the point outside the associated data: the two wraps differ in y alone."""
    one, other = (_steps(n)["wrap"] for n in ("a short note", "the one-time point with the other y"))
    assert one["one_time_point"][:49] == other["one_time_point"][:49]
    assert one["one_time_point"][49:] != other["one_time_point"][49:]
    assert (one["z"], one["wrap_key"], one["sealed_key"]) == (other["z"], other["wrap_key"], other["sealed_key"])


@_by_name([c for c in _cases() if c["inputs"]["suite"] in ("0x0262", "0x0272")])
def test_the_library_opens_every_hybrid_wrap(entry):
    """pyca's HPKE, which shares no code with the key schedule of the reference."""
    key = _keys()[entry["inputs"]["recipient_key"]]
    blob = base64.b64decode(ref.joined(entry["inputs"]["wrap"]))
    opened = v3._suite().decrypt(blob[8:], key.library_key(), info=ref.unhex(entry["wrap_steps"]["info"]))
    assert opened == ref.unhex(entry["drawn"]["K"])


# ----------------------------------------------------------------------------------------------------------------
# The refusals
# ----------------------------------------------------------------------------------------------------------------


@_by_name(_refusals())
def test_every_refusal_gets_its_answer_at_its_step(entry):
    case = _case(entry["case"])
    changes = {k: v for k, v in entry["inputs"].items() if k != "block"}
    assert changes and all(case["inputs"].get(k) != v for k, v in changes.items())
    assert entry["call"] in (("note",) if case["part"] == "note" else ("link", "link-key"))
    with pytest.raises(ref.Refused) as refused:
        ref.call(entry["call"], _given(case, **changes), _keys())
    assert (refused.value.answer, refused.value.step) == (entry["answer"], entry["step"])
    if "block" in entry["inputs"]:
        with pytest.raises(ValueError):
            ref.parse_block(ref.unhex(entry["inputs"]["block"]), message_allowed=case["part"] == "link")


def test_the_refusals_reach_every_answer_every_step_and_every_rule_of_the_block():
    entries = _refusals()
    assert {e["answer"] for e in entries} == set(ref.ANSWERS)
    assert {e["step"] for e in entries} == set(ref.STEPS)
    said = set()
    for e in entries:
        if "block" in e["inputs"]:
            with pytest.raises(ValueError) as broken:
                ref.parse_block(ref.unhex(e["inputs"]["block"]), message_allowed=e["call"] == "link")
            said.add("not UTF-8" if isinstance(broken.value, UnicodeDecodeError) else str(broken.value))
    assert said == {
        "not a size of a block", "it does not begin with DVN1", "the time is above the bound",
        "the title reaches past the end", "the text reaches past the end", "the message reaches past the end",
        "the length of the text reaches past the end", "the length of the message reaches past the end",
        "a byte after the last field is not zero", "a note has no message", "not UTF-8"}


@_by_name(_load(REFUSALS)["writer_refusals"])
def test_a_writer_refuses(entry):
    case = _case(entry["case"])
    changed = {**case, "content": {**case["content"], **entry.get("content", {})},
               "inputs": {**case["inputs"], **entry.get("inputs", {})}}
    # The largest text would need another block than the case's; the writer takes the smallest that holds it.
    with pytest.raises(ValueError):
        ref.case_steps({**changed, "block_size": None}, _load(VECTORS)["keys"])
    assert ref.case_steps({**case, "block_size": None}, _load(VECTORS)["keys"])["block"] == ref.unhex(case["block"])
    assert entry["answer"] == ref.INVALID_INPUT


# ----------------------------------------------------------------------------------------------------------------
# The reference by itself
# ----------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("hybrid", (False, True), ids=("p384", "hybrid"))
@pytest.mark.parametrize("part", ("note", "link"))
def test_what_a_writer_draws_fresh_opens_and_never_repeats(part, hybrid):
    scalar = ec.generate_private_key(ec.SECP384R1()).private_numbers().private_value.to_bytes(48, "big")
    own = v3.HybridKey.from_seed(os.urandom(32)) if hybrid else scalar
    public = own.public_key if hybrid else v3.p384_point(v3.p384_private(own).public_key())
    row, more = ref.PARTS[part], {"generation": 2} if hybrid else {}
    suite = row.hybrid_suite if hybrid else row.p384_suite
    subject, revision = (NOTE, 9) if part == "note" else (LINK, 1)
    key = os.urandom(32)
    block = ref.build_block(1, "t", "x" * 600, "" if part == "note" else "m")
    wraps = [ref.fresh_wrap(part, key, public, subject, OWNER, revision, **more) for _ in range(2)]
    texts = [ref.fresh_text(part, key, block, subject, OWNER, revision) for _ in range(2)]
    assert wraps[0] != wraps[1] and texts[0] != texts[1]
    for wrap, sealed in zip(wraps, texts, strict=True):
        if part == "note":
            opened = ref.open_note(suite, wrap, sealed, subject, OWNER, revision, own, **more)
        else:
            address = ref.open_link_key(suite, wrap, subject, OWNER, revision, own, **more)
            assert ref.read_address_key(address) == key and len(address) == ref.ADDRESS_KEY_CHARS
            opened = ref.open_link(address, sealed, subject)
        assert opened == {"saved_at": 1, "title": "t", "text": "x" * 600, "message": "" if part == "note" else "m"}


def test_every_byte_of_a_wrap_matters():
    """Each byte of the P-384 wrap changed alone is refused, with the answer of the part it stands in."""
    case = _case("a short note")
    blob, given = base64.b64decode(ref.joined(case["inputs"]["wrap"])), _given(case)
    for at in range(len(blob)):
        bad = bytearray(blob)
        bad[at] ^= 0x01
        with pytest.raises(ref.Refused) as refused:
            ref.call("note", {**given, "wrap": ref.b64(bytes(bad))}, _keys())
        expected = ref.WRAP_UNSUPPORTED if at == 4 else ref.WRAP_INVALID if at < 105 else ref.WRAP_FAILED
        assert refused.value.answer == expected, at


def test_the_sizes_of_a_block():
    sizes = [n for n in range(3 * 4096 + 1) if ref.is_block_size(n)]
    assert sizes == [512, 1024, 2048, 4096, 8192, 12288]
    assert ref.is_block_size(ref.MAX_BLOCK) and not ref.is_block_size(ref.MAX_BLOCK + 4096)
    for size, below in zip(sizes[1:], sizes, strict=False):
        assert ref.smallest_size(below) == below and ref.smallest_size(below + 1) == size
    assert ref.smallest_size(ref.MAX_BLOCK) == ref.MAX_BLOCK
    with pytest.raises(ValueError):
        ref.smallest_size(ref.MAX_BLOCK + 1)
    # A block may be larger than it needs to be, never smaller.
    with pytest.raises(ValueError):
        ref.build_block(0, "", "x" * 600, size=512)


def test_the_largest_note_opens_and_the_sealed_text_is_as_long_as_the_document_says():
    key = bytes(range(32))
    text = "n" * (ref.MAX_BLOCK - ref.BLOCK_FIXED)
    for block in (ref.build_block(0, "", ""), ref.build_block(0, "", "n" * (ref.CHUNK_SIZE - ref.BLOCK_FIXED)),
                  ref.build_block(0, "", "n" * ref.CHUNK_SIZE), ref.build_block(0, "", text)):
        sealed = ref.fresh_text("note", key, block, NOTE, OWNER, 1)
        assert len(sealed) == len(block) + 28 + 28 * ref.chunk_count(len(block)) <= ref.MAX_SEALED
    assert (len(block), len(sealed)) == (ref.MAX_BLOCK, 8_388_860)
    assert ref.open_text("note", key, sealed, NOTE, OWNER, 1)["text"] == text


def test_an_address_key_has_one_spelling():
    """Of the 64 characters that may end it, 16 leave no spare bit set, and each of those gives other bytes."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    first, taken = "A" * 42, []
    for last in alphabet:
        try:
            taken.append(ref.read_address_key(first + last))
        except ref.Refused:
            continue
        assert ref.address_key(taken[-1]) == first + last
    assert len(taken) == len(set(taken)) == 16
