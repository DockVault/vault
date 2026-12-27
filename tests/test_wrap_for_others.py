"""The key of an encrypted text, wrapped by one person for another (docs/design/vault-note-encryption-v1.md, 4.4).

``tests/note_reference.py`` is that document written as code; it made the vectors in
``tests/fixtures/crypto/note-copy-v1/``. The browser's library (``static/js/ecc_crypto.js``, run by
``tests/js/wrap_for_others.js``) reads every case and gives every refusal its answer at its step, and each of the two
opens what the other wraps now. No page wraps for somebody else yet and the server takes no such wrap: a test says so.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as v3
import note_reference as ref

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "note-copy-v1"
FILE = vectors.load_unreleased_vector(FIXTURE_DIR / "note-copy-v1.json")
SCALARS = {k["name"]: ref.unhex(k["scalar"]) for k in FILE["keys"]}
POINTS = {k["name"]: ref.unhex(k["public_key"]) for k in FILE["keys"]}
FIRST = FILE["cases"][0]
SUITE = ref.COPY.p384_suite

STEP = {"own key": "own-key", "version": "version", "purpose": "purpose", "suite": "suite",
        "length and spelling": "header-and-length", "text version": "text-version", "point": "point",
        "context": "context", "sender": "sender", "seal": "open"}


def _open(given: dict) -> bytes:
    sender = given["sender_key"]
    sender = POINTS[sender] if isinstance(sender, str) and sender in POINTS else sender and ref.unhex(sender)
    own = given["recipient_key"]
    return ref.open_copy_key(int(given["suite"], 16), ref.joined(given["wrap"]), ref.unhex(given["sealed"]),
                             given["subject_id"], given["recipient_id"], given["revision"],
                             None if own is None else SCALARS[own], sender)


def _fresh(sender: str, recipient: str) -> dict:
    """A copy of a note as another implementation makes one now."""
    key, copy, person = os.urandom(32), *(f"{os.urandom(4).hex()}-0000-4000-8000-000000000000" for _ in range(2))
    sealed = ref.fresh_text("copy", key, ref.build_block(1_800_000_000_123, "Title", "\u03bb " * 300), copy, person, 1)
    made = ref.seal_p384("copy", key, SCALARS[sender], copy, person, 1, ref.text_hash(sealed),
                         one_time_scalar=v3.named_p384_scalar(os.urandom(8).hex()), nonce=os.urandom(12),
                         recipient_key=POINTS[recipient])
    return {"K": key.hex(), "inputs": {
        "suite": f"0x{SUITE:04x}", "subject_id": copy, "recipient_id": person, "revision": 1,
        "recipient_key": recipient, "sender_key": sender, "wrap": ref.b64(made["wrap"]), "sealed": sealed.hex()}}


NAMES = list(SCALARS)
WAITING = [_fresh(NAMES[0], NAMES[1]), _fresh(NAMES[1], NAMES[0]), _fresh(NAMES[2], NAMES[2])]


@pytest.fixture(scope="module")
def seen() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    done = subprocess.run([node, str(ROOT / "tests" / "js" / "wrap_for_others.js")],
                          input=json.dumps({"waiting": [w["inputs"] for w in WAITING]}), capture_output=True, text=True,
                          timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_manifest_pins_the_file():
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    (entry,) = manifest["vectors"]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", entry["path"]}
    assert vectors.sha256_file(FIXTURE_DIR / entry["path"]) == entry["sha256"]
    assert manifest["notice"] == vectors.NOTICE


@pytest.mark.parametrize("case", FILE["cases"], ids=lambda c: c["name"])
def test_the_reference_makes_and_opens_every_case(case):
    given, drawn = case["inputs"], case["drawn"]
    sealed = ref.unhex(given["sealed"])
    made = ref.seal_p384("copy", bytes.fromhex(case["K"]), SCALARS[case["sender"]], given["subject_id"],
                         given["recipient_id"], given["revision"], ref.text_hash(sealed),
                         one_time_scalar=ref.unhex(drawn["one_time_scalar"]), nonce=ref.unhex(drawn["wrap_nonce"]),
                         recipient_key=POINTS[given["recipient_key"]])
    assert ref.b64(made.pop("wrap")) == ref.joined(given["wrap"])
    assert {k: ref.unhex(v) for k, v in case["wrap_steps"].items()} == made
    assert _open(given) == bytes.fromhex(case["K"])
    assert ref.open_text("copy", bytes.fromhex(case["K"]), sealed, given["subject_id"], given["recipient_id"],
                         given["revision"])["text"] == case["about"]


@pytest.mark.parametrize("entry", FILE["refusals"], ids=lambda e: e["name"])
def test_the_reference_refuses(entry):
    with pytest.raises(ref.Refused) as refused:
        _open({**FIRST["inputs"], **entry["inputs"]})
    assert (refused.value.answer, refused.value.step) == (entry["answer"], entry["step"])


def test_what_the_document_says_of_the_two_secrets():
    """Both people work out S, and nobody else; the two directions between them give one S and two keys."""
    there, back = FILE["cases"][0]["wrap_steps"], FILE["cases"][1]["wrap_steps"]
    assert there["s"] == back["s"] and there["z"] != back["z"] and there["wrap_key"] != back["wrap_key"]
    assert {c["sender"] == c["inputs"]["recipient_key"] for c in FILE["cases"]} == {True, False}
    # Either can therefore make a wrap that looks as if the other had sent it: it is no proof to a third person.
    given = FIRST["inputs"]
    sealed = ref.unhex(given["sealed"])
    s = ref.unhex(there["s"])
    forged = ref.seal_p384("copy", bytes(32), SCALARS[given["recipient_key"]], given["subject_id"],
                           given["recipient_id"], 1, ref.text_hash(sealed), one_time_scalar=v3.named_p384_scalar("x"),
                           nonce=bytes(12), recipient_key=POINTS[given["recipient_key"]], agreed=s,
                           named_sender=POINTS[FIRST["sender"]])["wrap"]
    assert _open({**given, "wrap": ref.b64(forged)}) == bytes(32)


def test_the_library_reads_every_case(seen):
    assert seen["opened"] == {c["name"]: c["K"] for c in FILE["cases"]}


def test_the_library_refuses_every_refusal_with_its_answer_at_its_step(seen):
    """Mutations: the sender left out of the key's derivation or taken for the recipient, its point not looked at."""
    want = {r["name"]: f"{r['answer']} @ unwrapKeyFrom.{STEP[r['step']]}" for r in FILE["refusals"]}
    assert seen["refused"] == want
    assert {r["step"] for r in FILE["refusals"]} == set(STEP)


def test_each_opens_what_the_other_wraps_now(seen):
    assert seen["waited"] == [w["K"] for w in WAITING]
    for case in FILE["cases"]:
        wrap = seen["wrapped"][case["name"]]
        assert _open({**case["inputs"], "wrap": wrap}) == bytes.fromhex(case["K"])
        assert len(base64.b64decode(wrap)) == ref.P384_WRAP_BYTES and wrap != ref.joined(case["inputs"]["wrap"])


def test_a_writer_wraps_for_nobody_it_was_not_told_of(seen):
    """A recipient's key that is missing is never one's own instead: the wrap would open for nobody."""
    where = {"nothing wrong with it": None, "the longest text a reader takes": None, "an empty text": "sealedText",
             "three bytes for the text": "sealedText", "a header cut short": "sealedText",
             "a text of another format": "sealedText",
             "a later version of the text": "sealedText", "an earlier version of the text": "sealedText",
             "a text of one byte more than a reader takes": "sealedText",
             "a note, whose key is never wrapped by itself": "kind", "a link": "kind",
             "a kind there is not": "kind", "a key of 31 bytes": "key", "a key in base64": "key",
             "a hash in base64 for the text": "sealedText", "no private key": "own-key",
             "the public half as one's own key": "own-key", "an id that is none": "context",
             "no recipient id": "context", "revision 0": "context", "no context": "context"}
    got = dict(seen["writer"])
    assert got.pop("a kind there is not, for the reader") == "INVALID_INPUT @ unwrapKeyFrom.kind"
    assert got.pop("a text that is no bytes, for the reader") == "INVALID_INPUT @ unwrapKeyFrom.sealedText"
    assert len(got) == 28
    for name, answer in got.items():
        step = where.get(name, "recipient")
        assert answer == ("nothing refused" if step is None else f"INVALID_INPUT @ wrapKeyFor.{step}"), name


def test_a_kind_for_oneself_takes_nobody_else(seen):
    assert seen["oneself"] == {"opened": True, "written": "INVALID_INPUT @ wrapKeyFor.recipient",
                               "read": "WRAP_INVALID @ unwrapKeyFrom.sender"}


def test_a_wrap_of_a_later_page_is_told_as_one_and_never_as_damaged(seen):
    """No caller states a suite here: what the header names decides. Mutation: the kind's own suite where none is
    stated, which calls the first hybrid wrap damaged."""
    got = dict(seen["later"])
    assert got.pop("good") == FIRST["K"]
    newer = {"version 5": "version", "version 5 at the length of a hybrid wrap": "version",
             "suite 0x0282, a hybrid wrap": "suite", "suite 0x0282 at the length of today": "suite",
             "the kind's own next suite": "suite", "a suite this build only lists": "suite"}
    wrong = {"version 3": "version", "a suite this build has for a note": "suite",
             "today's suite at another length": "header-and-length", "another purpose": "purpose"}
    assert got == {**{name: f"WRAP_UNSUPPORTED @ unwrapKeyFrom.{step}" for name, step in newer.items()},
                   **{name: f"WRAP_INVALID @ unwrapKeyFrom.{step}" for name, step in wrong.items()}}


def test_a_point_has_one_spelling_whatever_the_engine_takes(seen):
    got = seen["lenient"]
    assert got["wrote"] == ["INVALID_INPUT @ wrapKeyFor.recipient"] * 2
    assert got["read"] == ["WRAP_INVALID @ unwrapKeyFrom.sender"] * 2
    # The engine was asked: for the one-time point of the two refused reads, and for both points of the good one.
    assert got["good"] and got["asked"] == 4


def test_the_callers_bytes_stay_the_callers(seen):
    """What the caller does with its bytes while a wrap is made changes nothing in it, and the library's own copy of the
    key is overwritten."""
    assert seen["kept"] == {"untouched": [True, True], "twice": [True, True], "wiped": True, "opened": True}


def test_no_page_wraps_a_note_for_somebody_else_and_the_server_takes_none():
    """The calendar's file is the one page that wraps for other people, and it has no word for a note's copy."""
    pages = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "static" / "js").glob("*.js")
             if p.name != "ecc_crypto.js"}
    calls = {name for name, text in pages.items() if re.search(r"\b(?:un)?wrapKey(?:For|From)\(", text)}
    assert calls == {"calendar_keys.js"} and "notecopy" not in pages["calendar_keys.js"]
    from app.core import crypto_stores
    assert not [s for s in crypto_stores.STORES if ref.COPY.kind in s.kinds]
