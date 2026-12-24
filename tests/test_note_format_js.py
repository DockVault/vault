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
    "point": r"(point|kem-output)", "context": r"context", "seal": r"open", "address": r"key", "text size": r"length",
    "block": r"block",
}
CALLED = {"note": "openNote", "link": "openNoteLink", "link-key": "openNoteLinkKey"}


def _public(name: str) -> bytes:
    (key,) = [k for k in CASES["keys"] if k["name"] == name]
    return ref.unhex(key["public_key"])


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
            out.append({
                "name": f"{part}, {name}", "part": part, "recipient_key": name, "recipient_generation": 7,
                "suite": f"0x{row.hybrid_suite if hybrid else row.p384_suite:04x}",
                "subject_id": subject, "recipient_id": owner, "revision": revision, "fields": fields,
                "wrap": ref.fresh_wrap(part, key, _public(name), subject, owner, revision, **more),
                "sealed": ref.b64(ref.fresh_text(part, key, block, subject, owner, revision)),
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
            right = re.fullmatch(r"(decryptFileV2(\..+)?|refuseNewerContent)", operation)
        else:
            right = re.fullmatch(rf"{CALLED[r['call']]}\.{STEP[r['step']]}", operation)
        if code != r["answer"] or not right:
            differ[r["name"]] = (got, r["answer"], r["step"])
    assert differ == {} and looked == set(ref.STEPS)


def test_the_page_writes_nothing_it_could_not_read_back(seen):
    names = {r["name"] for r in REFUSALS["writer_refusals"]}
    assert names <= set(seen["writer"]) and len(names) >= 11
    assert {name: got for name, got in seen["writer"].items() if not got.startswith("INVALID_INPUT @ sealNote")} == {}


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
        key = ref.open_wrap(part, row.p384_suite, one["wrap"], *ids, KEYS[one["recipient_key"]])
        sealed = base64.b64decode(one["sealed"])
        opened = ref.open_text(part, key, sealed, *ids)
        assert opened == {"saved_at": case["content"]["saved_at"],
                          **{k: ref.joined(case["content"][k]) for k in ("title", "text", "message")}}, case["name"]
        # The smallest block, in chunks of 1 MiB.
        assert len(sealed) == case["sealed_length"] and sealed[8:12] == (1 << 20).to_bytes(4, "big")
        assert one.get("key") == (ref.address_key(key) if part == "link" else None)
        hybrid = one["hybrid"]
        assert ref.open_wrap(part, row.hybrid_suite, hybrid["wrap"], *ids, KEYS[hybrid["recipient_key"]],
                             generation=hybrid["recipient_generation"]) == bytes.fromhex(hybrid["K"])


def test_every_save_has_a_key_of_its_own(seen):
    assert seen["fresh"] == {"keys": 2, "drawn": 2, "wraps": 2, "texts": 2}


def test_no_key_and_no_text_stays_in_memory(seen):
    """Mutation: any of the overwrites taken out, or moved out of its finally."""
    assert {name: one["still"] for name, one in seen["left"].items() if one["still"]} == {}
    looked = {name: set(one["looked"]) for name, one in seen["left"].items()}
    assert looked == {
        "a note sealed": {"_randomBytes", "_noteBlock"},
        "a note that could not be wrapped": {"_randomBytes", "_noteBlock"},
        "a note opened": {"_openWrapV4", "_readNoteBlock"},
        "a note whose text does not open": {"_openWrapV4"},
        "a link sealed": {"_randomBytes", "_noteBlock"},
        "the key of a link": {"_openWrapV4"},
    }


def test_a_links_key_and_a_wraps_suite_are_told_from_their_text(seen):
    assert seen["spelled"] == {"keys": [True] + [False] * 7,
                               "suites": [CASES["cases"][0]["inputs"]["suite"]] * 2 + [None] * 4}
