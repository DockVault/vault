"""Make the note-copy-v1 vectors: the key of a copy of a note, wrapped by one person for another.

From the repository root:

    python tests/fixtures/crypto/tools/gen_note_copy.py [--out DIR]

``docs/design/vault-note-encryption-v1.md``, sections 4.1 and 4.4, defines the format; ``tests/note_reference.py`` is
that document written as code. Keys, ids and every other value come from names, as in ``gen_note.py``, so a second run
gives the same bytes.
"""

from __future__ import annotations

import hashlib
import struct

import fixture_io as io
import gen_note as notes
from gen_note import OTHER_KEY, OWNER_KEY, an_id, b64_parts, changed, drawn, hexval, ref, scalar, v3

FIXTURE = "note-copy-v1"
VECTORS = "note-copy-v1.json"
FORMAT = "a copy of a note encrypted for somebody else v1"
STRANGER_KEY = "a stranger P-384"
PEOPLE = {OWNER_KEY: an_id("owner"), OTHER_KEY: an_id("another owner"), STRANGER_KEY: an_id("a stranger")}
COPY, OTHER_COPY = an_id("a copy"), an_id("another copy")

ABOUT = [
    "Keys of copies of notes, each wrapped by a sender for a recipient. inputs holds what the recipient's caller",
    "states and is served: suite, the copy's id, the recipient's id, the revision, the recipient's key by its name in",
    "keys, the sender's public key by its name, or as the bytes themselves, the wrap in base64 and the sealed text in",
    "hex. drawn holds what the sender drew; a real one draws it fresh. K is what the wrap gives. refusals are what the",
    "reader answers when the inputs named there take the place of the first case's own, and the step that answers.",
]


def keys() -> list:
    def one(name):
        private = scalar(name)
        return {"name": name, "type": "p384", "scalar": hexval(private), "pkcs8": hexval(v3.p384_pkcs8(private)),
                "public_key": hexval(point(name))}
    return [one(name) for name in PEOPLE]


def point(name: str) -> bytes:
    return v3.p384_point(v3.p384_private(scalar(name)).public_key())


def wrapped(name: str, key: bytes, sealed: bytes, sender: str, recipient: str, *, copy: str = COPY,
            recipient_id: str | None = None, revision: int = 1, **more) -> dict:
    return ref.seal_p384("copy", key, scalar(sender), copy, recipient_id or PEOPLE[recipient], revision,
                         ref.text_hash(sealed), one_time_scalar=scalar(f"{name} one-time"),
                         nonce=drawn(f"{name} wrap nonce", 12), recipient_key=point(recipient), **more)


def text(name: str, key: bytes, recipient: str, words: str, *, copy: str = COPY, revision: int = 1) -> bytes:
    block = ref.build_block(notes.SAVED, "A note for you", words)
    return ref.seal_text("copy", key, block, copy, PEOPLE[recipient], revision,
                         token=drawn(f"{name} attempt token", 16), nonces=[drawn(f"{name} chunk nonce", 12)])["sealed"]


def case(name: str, about: str, sender: str, recipient: str, *, upper: bool = False, revision: int = 1) -> dict:
    key = drawn(f"{name} K", 32)
    sealed = text(name, key, recipient, about, revision=revision)
    copy, person = ((i.upper() if upper else i) for i in (COPY, PEOPLE[recipient]))
    steps = wrapped(name, key, sealed, sender, recipient, copy=copy, recipient_id=person, revision=revision)
    return {"name": name, "about": about, "sender": sender, "K": key.hex(),
            "drawn": {"one_time_scalar": hexval(scalar(f"{name} one-time")),
                      "wrap_nonce": drawn(f"{name} wrap nonce", 12).hex()},
            "inputs": {"suite": f"0x{ref.COPY.p384_suite:04x}", "subject_id": copy, "recipient_id": person,
                       "revision": revision, "recipient_key": recipient, "sender_key": sender,
                       "wrap": b64_parts(ref.b64(steps["wrap"])), "sealed": hexval(sealed)},
            "wrap_steps": {k: hexval(v) for k, v in steps.items() if k != "wrap"}}


def refusals(base: dict) -> list:
    given, key, out = base["inputs"], bytes.fromhex(base["K"]), []
    wrap, sealed = ref.decode_wrap(ref.joined(given["wrap"])), io.hexjoin(given["sealed"])
    head = ref.header(ref.COPY.p384_suite, ref.COPY.purpose)
    sender, recipient = given["sender_key"], given["recipient_key"]

    def bad(name, wrong, answer, step, **inputs):
        inputs = {k: b64_parts(ref.b64(v)) if k == "wrap" and isinstance(v, bytes)
                  else hexval(v) if isinstance(v, bytes) else v for k, v in inputs.items()}
        out.append({"name": name, "wrong": wrong, "answer": answer, "step": step, "inputs": inputs})

    def forged(name, by, whom, **more):
        return wrapped(f"refusal {name}", key, sealed, by, whom, **more)["wrap"]

    failed = (ref.WRAP_FAILED, "seal")
    bad("another sender stated", "a stranger's key", *failed, sender_key=STRANGER_KEY)
    bad("the reader stated as the sender", "as for a wrap to oneself", *failed, sender_key=recipient)
    bad("the two in each other's place", "the sender reads it, and states the recipient", *failed,
        recipient_key=sender, sender_key=recipient)
    bad("a stranger's wrap in the sender's name", "S from the stranger's key, the sender's key named", *failed,
        wrap=forged("in the sender's name", STRANGER_KEY, recipient, named_sender=point(sender)))
    bad("a stranger's wrap as it is", "the sender is stated, a stranger made it", *failed,
        wrap=forged("a stranger's", STRANGER_KEY, recipient))
    bad("a wrap with no secret of the sender", "48 zero bytes in the place of S", *failed,
        wrap=forged("no secret", sender, recipient, agreed=bytes(48)))
    bad("another copy", "another id", *failed, subject_id=OTHER_COPY)
    bad("another recipient", "the sender's id", *failed, recipient_id=PEOPLE[sender])
    bad("another revision", "2 where it was 1", *failed, revision=2)
    bad("a text that was changed", "its last bit", *failed, sealed=changed(sealed, len(sealed) - 1))
    bad("another text under the same key", "sealed by whoever has K", *failed,
        sealed=text("refusal another text", key, recipient, "Another text."))
    bad("a wrap that was changed", "the last bit of its tag", *failed, wrap=changed(wrap, len(wrap) - 1))
    own = ref.seal_p384("note", key, scalar(recipient), COPY, PEOPLE[recipient], 1, ref.text_hash(sealed),
                        one_time_scalar=scalar("refusal own one-time"), nonce=drawn("refusal own nonce", 12))["wrap"]
    bad("a note's own wrap", "purpose 08", ref.WRAP_INVALID, "purpose", wrap=own, sender_key=recipient)
    bad("a note's own wrap, relabelled", "the header of a copy", *failed, wrap=head + own[8:], sender_key=recipient)

    bad("version 5", "a later version", ref.WRAP_UNSUPPORTED, "version", wrap=changed(wrap, 4))
    bad("version 3", "an earlier version", ref.WRAP_INVALID, "version", wrap=changed(wrap, 4, b"\x03"))
    bad("no wrap", "an empty text", ref.WRAP_INVALID, "version", wrap="")
    bad("a suite of no kind in both", "02c2, as a hybrid form would have", ref.WRAP_UNSUPPORTED, "suite",
        wrap=changed(wrap, 6, b"\x02\xc2"), suite="0x02c2")
    for suite in (0x0261, 0x0262, 0x0272, 0x0204):
        bad(f"the suite {suite:04x} in both", "this build has it, for another kind", ref.WRAP_INVALID, "suite",
            wrap=changed(wrap, 6, struct.pack(">H", suite)), suite=f"0x{suite:04x}")
    bad("another suite in the header alone", "0261", ref.WRAP_INVALID, "suite", wrap=changed(wrap, 6, b"\x02\x61"))
    bad("one byte short", "164 bytes", ref.WRAP_INVALID, "length and spelling", wrap=wrap[:-1])
    bad("a line end after it", "a second spelling", ref.WRAP_INVALID, "length and spelling",
        wrap=ref.b64(wrap) + "\n")
    bad("the point begins 02", "97 bytes that name a compressed point", ref.WRAP_INVALID, "point",
        wrap=changed(wrap, 8, b"\x02"))
    bad("the point off the curve", "the last bit of y", ref.WRAP_INVALID, "point", wrap=changed(wrap, 104))
    bad("an id that is none", "no UUID", ref.WRAP_INVALID, "context", subject_id="copy-1")
    bad("revision 0", "below the least", ref.WRAP_INVALID, "context", revision=0)

    at = (ref.WRAP_INVALID, "sender")
    whose = point(sender)
    parity = whose[-1] & 1
    bad("no sender stated", "left out", *at, sender_key=None)
    bad("the sender's point compressed", "49 bytes", *at, sender_key=bytes([2 + parity]) + whose[1:49])
    bad("the sender's point in its hybrid form", "06 or 07 first", *at, sender_key=bytes([6 + parity]) + whose[1:])
    bad("the sender's point off the curve", "the last bit of y", *at, sender_key=changed(whose, 96))
    bad("the sender's point one byte long", "98 bytes", *at, sender_key=whose + b"\x00")
    minus = v3.p384_point(v3.p384_private((v3.P384_ORDER - int.from_bytes(scalar(sender), "big")).to_bytes(48, "big"))
                          .public_key())
    assert minus[:49] == whose[:49] and minus != whose
    bad("the sender's point with the other y", "it gives the same S", *failed, sender_key=minus)

    bad("no key", "the reader has none, as after a lock", ref.KEY_UNUSABLE, "own key", recipient_key=None)
    bad("a later version of the text", "03", ref.CONTENT_UNSUPPORTED, "text version",
        sealed=changed(sealed, 4, b"\x03"))
    return out


def generate(target):
    made = [case("a copy for another person", "From one person to another.", OWNER_KEY, OTHER_KEY),
            case("the same two, the other way", "The recipient writes back.", OTHER_KEY, OWNER_KEY),
            case("a copy for oneself", "The sender is the recipient.", OWNER_KEY, OWNER_KEY),
            case("the last revision, ids in uppercase", "They are put into lowercase.", OWNER_KEY, STRANGER_KEY,
                 upper=True, revision=ref.MAX_REVISION)]
    io.dump(target / VECTORS, {
        "schema": notes.SCHEMA, "test_only": True, "notice": notes.NOTICE, "format": FORMAT, "spec": notes.SPEC,
        "fixture_id": FIXTURE, "source_paths": [notes.SOURCE], "description": ABOUT, "keys": keys(), "cases": made,
        "refusals": refusals(made[0])})
    io.dump(target / "manifest.json", {
        "schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": notes.NOTICE, "format": FORMAT,
        "vectors": [{"path": VECTORS, "sha256": hashlib.sha256((target / VECTORS).read_bytes()).hexdigest()}]})
    return len(made)


if __name__ == "__main__":
    print(generate(io.out_dir(FIXTURE)), "cases")
