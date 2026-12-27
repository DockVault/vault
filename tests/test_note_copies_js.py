"""A copy of an encrypted note for the person it is sent to, as the browser's library makes and opens it
(docs/design/vault-note-encryption-v1.md, section 4.4), against the second implementation of the format
(tests/note_reference.py): each opens what the other made just now."""
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser

import hybrid_wrap_v3_reference as v3
import note_reference as ref

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parent.parent
SAVED = 1_800_000_000_123
WORDS = {"title": "Title", "text": "λ " * 300}


@pytest.fixture(scope="module")
def people() -> dict:
    return {name: v3.named_p384_scalar(os.urandom(8).hex()) for name in ("from", "to")}


def _point(scalar) -> bytes:
    return v3.p384_point(v3.p384_private(scalar).public_key())


@pytest.fixture(scope="module")
def seen(people) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser module cannot be skipped into passing"
    key, copy, person = os.urandom(32), str(uuid.uuid4()), str(uuid.uuid4())
    sealed = ref.fresh_text("copy", key, ref.build_block(SAVED, WORDS["title"], WORDS["text"]), copy, person, 1)
    wrap = ref.seal_p384("copy", key, people["from"], copy, person, 1, ref.text_hash(sealed),
                         one_time_scalar=v3.named_p384_scalar(os.urandom(8).hex()), nonce=os.urandom(12),
                         recipient_key=_point(people["to"]))["wrap"]
    given = {"keys": {name: {"point": _point(scalar).hex(), "pkcs8": v3.p384_private(scalar).private_bytes(
                          ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()).hex()}
                      for name, scalar in people.items()},
             "waiting": {"context": {"noteId": copy, "ownerId": person, "revision": 1}, "sealedKey": ref.b64(wrap),
                         "sealedText": sealed.hex()}}
    done = subprocess.run([node, str(ROOT / "tests" / "js" / "note_copies.js")], input=json.dumps(given),
                          capture_output=True, text=True, timeout=120, encoding="utf-8")
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


def test_the_library_opens_what_another_implementation_made(seen):
    assert seen["waited"] == {**WORDS, "savedAt": SAVED}


def test_another_implementation_opens_what_the_library_made_as_a_note_of_the_recipient(seen, people):
    made = seen["made"]
    copy, person = made["context"]["noteId"], made["context"]["recipientId"]
    sealed = bytes.fromhex(made["sealedText"])
    key = ref.open_copy_key(ref.COPY.p384_suite, made["sealedKey"], sealed, copy, person, 1, people["to"],
                            _point(people["from"]))
    words = ref.open_text("copy", key, sealed, copy, person, 1)
    assert (words["title"], words["text"]) == (made["note"]["title"], made["note"]["text"])
    # Whoever made it cannot open it: the wrap is for the other person's key alone.
    with pytest.raises(ref.Refused):
        ref.open_copy_key(ref.COPY.p384_suite, made["sealedKey"], sealed, copy, person, 1, people["from"],
                          _point(people["from"]))


def test_a_copy_opens_only_as_what_it_was_made(seen):
    """Mutations: the sender's key left out, or one's own in its place; another purpose taken: caught."""
    failed, W = "WRAP_FAILED @ unwrapKeyFrom.open", "unwrapKeyFrom"
    assert seen["refused"] == {
        "the key of somebody else as the sender": failed, "no key of a sender": f"WRAP_INVALID @ {W}.sender",
        "another person opens it": failed, "another note": failed, "another owner": failed,
        "another revision": failed, "another text": failed, "a note of one's own": f"WRAP_INVALID @ {W}.purpose",
        "a later suite": f"WRAP_UNSUPPORTED @ {W}.suite",
        "a text that is no bytes": "INVALID_INPUT @ openNoteCopy.sealedText"}


def test_a_copy_is_made_for_nobody_the_writer_was_not_told_of(seen):
    """Mutation: a recipient's key that is missing taken for one's own: caught."""
    bad = "INVALID_INPUT @ sealNoteCopy."
    assert seen["writer"] == {
        "nothing wrong with it": "nothing refused", "no key of the recipient": bad + "recipient",
        "the recipient's point compressed": bad + "recipient", "no key of one's own": bad + "own-key",
        "no id": bad + "context", "no recipient": bad + "context", "no text": bad + "text"}


def test_the_writer_reads_its_text_back_and_keeps_no_key(seen):
    """Mutations: the reading back left out for a copy, which its writer cannot open; the key not overwritten: caught."""
    assert seen["readBack"] == "CRYPTO_OPERATION_FAILED @ sealNoteCopy.read-back"
    assert seen["left"] == [1, False]
