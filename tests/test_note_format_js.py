"""Notes encrypted in the browser: the page's code against the frozen vectors and against another implementation.

The format is ``docs/design/vault-note-encryption-v1.md``. ``tests/note_reference.py`` was written from it without the
page's code, and made the vectors. Here the page's code (``static/js/ecc_crypto.js``, run by
``tests/js/note_format.js``) reads every case, refuses every refusal with its answer at its step, and each of the two
opens what the other seals now.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import crypto_reference_vectors as vectors
import note_reference as ref

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

HARNESS = Path(__file__).parent / "js" / "note_format.js"
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "crypto" / "note-v1"
CASES = vectors.load_unreleased_vector(FIXTURE_DIR / "note-v1.json")
REFUSALS = vectors.load_unreleased_vector(FIXTURE_DIR / "note-v1-refusals.json")
KEYS = ref.file_keys(CASES["keys"])
P384, HYBRID = (next(k["name"] for k in CASES["keys"] if k["type"] == kind) for kind in ("p384", "hybrid"))
WORDS = {"title": "\u0394\u03bf\u03ba\u03b9\u03bc\u03ae", "text": "line\n\U0001f512 " * 90, "message": ""}

# The step of a refusal, as the page's operation names it after the function's own name.
STEP = {
    "version": r"version", "purpose": r"purpose", "suite": r"suite", "length and spelling": r"header-and-length",
    "point": r"(point|kem-output)", "context": r"context", "seal": r"open", "address": r"key", "input": r"context",
    "own key": r"own-key", "text version": r"text-version", "text size": r"length", "text hash": r"text-hash",
    "block": r"block",
}
FOREIGN = ("the server's public half", "the point with the other y", "a public half that cannot be read out",
           "the private key again as its public half", "a private key from elsewhere", "a private key of another curve",
           "a private key that may be read out")
CALLED = {"note": "openNote", "link": "openNoteLink", "link-key": "openNoteLinkKey"}


def _sealed_elsewhere() -> list:
    """A note and a link, each to a P-384 and to a hybrid key, sealed here with fresh randomness."""
    out = []
    for part, row in ref.PARTS.items():
        for hybrid in (False, True):
            name, more = (HYBRID, {"generation": 7}) if hybrid else (P384, {})
            subject, owner = (f"{os.urandom(4).hex()}-0000-4000-8000-000000000000" for _ in range(2))
            revision = 1 if part == "link" else 2_147_483_647
            fields = {**WORDS, "message": "for you" if part == "link" else ""}
            key = os.urandom(32)
            block = ref.build_block(1_800_000_000_123, **fields)
            sealed = ref.fresh_text(part, key, block, subject, owner, revision)
            out.append({
                "name": f"{part}, {name}", "part": part, "recipient_key": name, "recipient_generation": 7,
                "suite": f"0x{row.hybrid_suite if hybrid else row.p384_suite:04x}",
                "subject_id": subject, "recipient_id": owner, "revision": revision, "fields": fields,
                "wrap": ref.fresh_wrap(part, key, KEYS[name], subject, owner, revision, sealed, **more),
                "sealed": ref.b64(sealed),
            })
    return out


WAITING = _sealed_elsewhere()


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    rebuilt = {}
    for case in CASES["cases"]:
        if isinstance(case["inputs"]["sealed"], dict):
            sealed = ref.case_steps(case, CASES["keys"])["text"]["sealed"]
            assert hashlib.sha256(sealed).hexdigest() == case["inputs"]["sealed"]["sha256"]
            rebuilt[case["name"]] = ref.b64(sealed)
    assert rebuilt
    done = subprocess.run([node, str(HARNESS)], input=json.dumps({"rebuilt": rebuilt, "waiting": WAITING}),
                          capture_output=True, text=True, timeout=300, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def _read(case: dict) -> dict:
    fields = {k: ref.joined(case["content"][k]) for k in ("title", "text", "message")}
    return {**fields, "savedAt": case["content"]["saved_at"]}


def test_the_page_reads_every_case(seen):
    differ = {}
    for case in CASES["cases"]:
        want = _read(case)
        if case["part"] == "note":
            assert want.pop("message") == ""
            want = {"note": want}
        else:
            want = {"link": want, "key": case["inputs"]["address_key"]}
        if seen["opened"][case["name"]] != want:
            differ[case["name"]] = seen["opened"][case["name"]]
    assert differ == {} and set(seen["opened"]) == {c["name"] for c in CASES["cases"]}


def test_the_page_refuses_every_refusal_with_its_answer_at_its_step(seen):
    """Mutations: a check left out or put after the next, a code exchanged, or the caller's value taken from the wrap."""
    differ, looked = {}, set()
    for r in REFUSALS["cases"]:
        got = seen["refused"][r["name"]]
        if r["call"] == "link-key" and set(r["inputs"]) == {"revision"}:
            assert got == "nothing refused"     # the page's reader takes no revision for a link: it reads it at 1
            continue
        looked.add(r["step"])
        code, operation = got.split(" @ ")
        if r["step"] in ("text framing", "text seal"):
            right = re.fullmatch(r"decryptFileV2(\..+)?", operation)
        else:
            right = re.fullmatch(rf"{CALLED[r['call']]}\.{STEP[r['step']]}", operation)
        if code != r["answer"] or not right:
            differ[r["name"]] = (got, r["answer"], r["step"])
    assert differ == {} and looked == set(ref.STEPS)


def test_the_page_writes_nothing_it_could_not_read_back(seen):
    names = {r["name"] for r in REFUSALS["writer_refusals"]}
    assert names <= set(seen["writer"]) and len(names) >= 12
    writer = dict(seen["writer"])
    assert writer.pop("nothing wrong with it") == "nothing refused"
    assert (writer.pop("a wrap for a hash and no text"), writer.pop("a suite of another kind")) == (
        "INVALID_INPUT @ sealNote.sealedText", "INVALID_INPUT @ sealNote.suite")
    whose = {"no key", "the public half alone", "a hybrid key", *FOREIGN}
    assert {writer.pop(name) for name in whose} == {"INVALID_INPUT @ sealNote.own-key"}
    assert {writer.pop(name + ", for a link") for name in whose} == {"INVALID_INPUT @ sealNoteLink.own-key"}
    assert {name: got for name, got in writer.items() if not got.startswith("INVALID_INPUT @ sealNote")} == {}


def test_the_public_half_is_the_private_keys_own_and_no_other_is_taken(seen):
    """Mutations: the public half taken from the caller, or not compared with the one worked out. The server can work
    out what the owner's key agrees on with a point of the server's: a wrap made so opens for whoever takes that point
    for the owner's (the control), and for nobody else."""
    whose = dict(seen["whose"])
    assert whose.pop("control") == "nothing refused"
    assert whose.pop("forged") == ["WRAP_FAILED @ openNote.open", "KEY_UNUSABLE @ openNote.own-key"]
    assert whose.pop("worked") is True and whose.pop("named") == 220
    assert whose == {name: ["KEY_UNUSABLE @ openNote.own-key", "KEY_UNUSABLE @ openNoteLinkKey.own-key"]
                     for name in FOREIGN}


def test_a_browser_that_cannot_says_nothing_of_the_note(seen):
    """Mutations: any of the three places that let an unavailable step through turned into a verdict on the wrap."""
    cannot = dict(seen["cannot"])
    assert cannot.pop("after that") == "nothing refused" and len(cannot) == 3
    assert {got.split(" @ ")[0] for got in cannot.values()} == {"CRYPTO_UNAVAILABLE"}, cannot


def test_the_page_opens_what_another_implementation_seals_now(seen):
    for w in WAITING:
        want = {**w["fields"], "savedAt": 1_800_000_000_123}
        if w["part"] == "note":
            want.pop("message")
        assert seen["waited"][w["name"]] == want, w["name"]
    assert len(seen["waited"]) == 4


def test_another_implementation_opens_what_the_page_seals_now(seen):
    """Mutations: a field left out of the context, another label, or the header out of the associated data, in the
    page's reader and writer alike: red here, where the page still reads itself."""
    written = [c for c in CASES["cases"] if not c["reader_only"]]
    assert set(seen["sealed"]) == {c["name"] for c in written} and len(written) > 10
    for case in written:
        one, given, part = seen["sealed"][case["name"]], case["inputs"], case["part"]
        ids = (given["subject_id"], given["recipient_id"], given["revision"])
        row = ref.PARTS[part]
        sealed = base64.b64decode(one["sealed"])
        key = ref.open_wrap(part, row.p384_suite, one["wrap"], *ids, KEYS[one["recipient_key"]],
                            lambda: ref.text_hash(sealed))
        opened = ref.open_text(part, key, sealed, *ids)
        assert opened == {"saved_at": case["content"]["saved_at"],
                          **{k: ref.joined(case["content"][k]) for k in ("title", "text", "message")}}, case["name"]
        # The smallest block, in chunks of 1 MiB.
        assert len(sealed) == case["sealed_length"] and sealed[8:12] == (1 << 20).to_bytes(4, "big")
        assert one.get("key") == (ref.address_key(key, ref.text_hash(sealed)) if part == "link" else None)
        hybrid = one["hybrid"]
        assert ref.open_wrap(part, row.hybrid_suite, hybrid["wrap"], *ids, KEYS[hybrid["recipient_key"]],
                             lambda: ref.text_hash(sealed),
                             generation=hybrid["recipient_generation"]) == bytes.fromhex(hybrid["K"])


def test_every_save_has_a_key_of_its_own(seen):
    assert seen["fresh"] == {"keys": 2, "drawn": 2, "wraps": 2, "texts": 2, "points": 2, "nonces": 2}


def test_no_key_and_no_text_stays_in_memory(seen):
    """Mutation: any of the overwrites taken out, or moved out of its finally. What the words themselves were made
    from, and a platform's own copies, no page can overwrite."""
    left = seen["left"]
    assert {name: one["still"] for name, one in left.items() if one["still"]} == {}
    ended = {name: one["ended"].split(" @ ")[0] for name, one in left.items() if one["ended"] != "well"}
    assert ended == {"a note whose wrap does not open": "WRAP_FAILED",
                     "a note whose text does not open": "CONTENT_AUTH_FAILED",
                     "a note whose block is none": "CONTENT_INVALID",
                     "a link whose address names another text": "CONTENT_AUTH_FAILED"}
    looked = {name: set(one["looked"]) for name, one in left.items()}
    wrap = {"kem.decapsulate", "kdf.deriveKey"}
    opened = wrap | {"aead.open", "aead.exportRaw"}
    made = {"the key drawn", "the block made", "kem.encapsulate"}
    assert looked["a note sealed"] == opened | made | {"the block read"}
    assert looked["a note opened"] == looked["a note whose block is none"] == opened | {"the block read"}
    assert looked["a note whose wrap does not open"] == wrap
    assert looked["a note whose text does not open"] == opened
    assert looked["a hybrid wrap sealed"] == {"hybridKem.pskOf", "hybridKem.encapsulate", "kdf.derive",
                                              "kdf.deriveKey", "the key drawn", "the seed of a pre-shared key"}
    assert looked["a hybrid note opened"] >= {"hybridKem.pskOf", "hybridKem.decapsulate", "aead.open", "kdf.derive",
                                              "the seed of a pre-shared key"}
    assert looked["a link sealed"] >= looked["a note sealed"] | {"the key spelled", "the key of an address"}
    assert looked["a link opened"] >= {"the key of an address", "aead.open", "the block read"}
    assert looked["a link whose address names another text"] == {"the key of an address", "the key out of an address"}
    assert looked["the key of a link"] == wrap | {"aead.open", "the key spelled"}


def test_a_links_key_and_a_wraps_suite_are_told_from_their_text(seen):
    assert seen["spelled"] == {"keys": [True] + [False] * 8,
                               "suites": [CASES["cases"][0]["inputs"]["suite"]] * 2 + [None] * 9}


def test_the_readers_take_bytes_and_a_writer_fills_in_the_time_and_an_empty_message(seen):
    """Mutations: a text turned into an empty array in silence, savedAt with another default, a message required."""
    given = seen["given"]
    assert given["refusals"] and all(
        got == ["INVALID_INPUT @ openNote.sealedText", "INVALID_INPUT @ openNoteLink.sealedText",
                "INVALID_INPUT @ noteTextHash.sealedText"] for got in given["refusals"].values()), given["refusals"]
    assert given["view"] is True and given["above"] == "CONTENT_INVALID @ noteTextHash.length"
    assert given["buffer"] is True and given["now"] == [True, True] and given["message"] == ""
    assert given["hash"] == "INVALID_INPUT @ openNoteLinkKey.textHash"


def test_nothing_is_handed_over_that_does_not_read_as_what_was_given(seen):
    """Mutations: the reading back left out, or one of title, text, message, time or address not compared."""
    assert len(seen["readBack"]) == 10
    wrong = {name: got for name, got in seen["readBack"].items()
             if not re.fullmatch(r"CRYPTO_OPERATION_FAILED @ sealNote(Link)?\.read-back", got)}
    assert wrong == {}


def test_the_other_spellings_of_a_point_are_refused_where_the_engine_would_take_them(seen):
    """Mutation: the point's first byte not looked at, and left to the engine."""
    assert seen["lenient"] == {"answer": "WRAP_INVALID @ openNote.point", "asked": 0}


def test_a_private_key_is_one_of_the_curve_and_gives_its_own_label_alone(seen):
    """Mutations: a key of another curve taken from an engine that hands it over, a browser that cannot work out the
    public half refusing the key altogether, the hybrid seed serving any label: each caught."""
    got = seen["privateKeys"]
    assert [one.split(" @ ")[0] for one in got["otherCurve"]] == ["KEY_UNUSABLE"] * 2
    assert got["withoutHalf"] == ["private", "P-384", None], "its vaults still open"
    assert got["labels"] == [48] + ["refused"] * 4
