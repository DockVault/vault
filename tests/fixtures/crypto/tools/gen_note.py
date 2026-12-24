"""Make the note-v1 vectors with the test-only reference ``tests/note_reference.py``.

From the repository root:

    python tests/fixtures/crypto/tools/gen_note.py [--out DIR]

``docs/design/vault-note-encryption-v1.md`` defines the format; the reference is that document written as code. This
makes the two vector files of ``tests/fixtures/crypto/note-v1/`` and their manifest from fixed public inputs alone,
through the reference. Every key, id, nonce and token comes from a name, so every byte is fixed: run again it gives
the same bytes. The one committed file it reads is a version-2 data-key wrap, which a refusal hands to the reader.

Regenerate only for a change that is meant to change the vectors, and change the document first.
"""

from __future__ import annotations

import base64
import hashlib
import struct
import uuid

import fixture_io as io

FIXTURE = "note-v1"
VECTORS = "note-v1.json"
REFUSALS = "note-v1-refusals.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
FORMAT = "notes encrypted in the browser v1"
SPEC = "docs/design/vault-note-encryption-v1.md"
SOURCE = "tests/note_reference.py"

SAVED = 1_798_156_800_000                # 2026-12-25T00:00:00Z
# A sealed text above this many bytes stands in the file as its length and SHA-256.
STORED_WHOLE = 8_400
LINE = 92                                # characters of hex or base64 on one line of the file


def _refs():
    # fixture_io has put tests/ on the path, where the references live.
    import hybrid_wrap_v3_reference
    import note_reference
    import pq_registration_reference
    return note_reference, hybrid_wrap_v3_reference, pq_registration_reference


ref, v3, fixed_kem = _refs()


# ----------------------------------------------------------------------------------------------------------------
# Fixed values, each from a name
# ----------------------------------------------------------------------------------------------------------------

def drawn(name: str, count: int) -> bytes:
    return hashlib.shake_256(b"dockvault test-only note-v1 " + name.encode("ascii")).digest(count)


def an_id(name: str) -> str:
    return str(uuid.UUID(bytes=drawn("id " + name, 16), version=4))


def scalar(name: str) -> bytes:
    return v3.named_p384_scalar("note-v1 " + name)


OWNER, OTHER_OWNER = an_id("owner"), an_id("another owner")
NOTE, OTHER_NOTE = an_id("note"), an_id("another note")
LINK, OTHER_LINK = an_id("link"), an_id("another link")
OWNER_KEY, OTHER_KEY = "owner P-384", "another person P-384"
OWNER_HYBRID, OTHER_HYBRID = "owner hybrid", "another person hybrid"


def text_parts(value: str):
    """A text in the file: whole when it is short, else in parts, so that no line is long. A character is never
    cut, only its place in the list is."""
    if len(ascii(value)) <= 80:
        return value
    parts, part = [], ""
    for character in value:
        if len(ascii(part + character)) > 80:
            parts, part = [*parts, part], ""
        part += character
    return [*parts, part]


def hexval(data: bytes):
    text = data.hex()
    return text if len(text) <= LINE else [text[i:i + LINE] for i in range(0, len(text), LINE)]


def b64_parts(value: str):
    return value if len(value) <= LINE else [value[i:i + LINE] for i in range(0, len(value), LINE)]


def keys() -> list:
    out = []
    for name in (OWNER_KEY, OTHER_KEY):
        private = scalar(name)
        out.append({"name": name, "type": "p384", "scalar": hexval(private),
                    "pkcs8": hexval(v3.p384_pkcs8(private)),
                    "public_key": hexval(v3.p384_point(v3.p384_private(private).public_key()))})
    for name in (OWNER_HYBRID, OTHER_HYBRID):
        seed = v3.named_hybrid_seed("note-v1 " + name)
        key = v3.HybridKey.from_seed(seed)
        out.append({"name": name, "type": "hybrid", "seed": hexval(seed),
                    "mlkem1024_seed": hexval(key.mlkem_seed), "p384_scalar": hexval(key.p384_scalar),
                    "public_key": hexval(key.public_key),
                    "public_key_sha384": hexval(hashlib.sha384(key.public_key).digest())})
    return out


KEYS = keys()


# ----------------------------------------------------------------------------------------------------------------
# The cases
# ----------------------------------------------------------------------------------------------------------------

def case(name: str, about: str, *, part: str = "note", hybrid: bool = False, saved_at: int = SAVED, title="",
         text="", message="", subject: str | None = None, owner: str = OWNER, revision: int = 1,
         size: int | None = None, chunk_size: int | None = None, reader_only: bool = False,
         one_time: bytes | None = None, seed: str | None = None) -> dict:
    """One case: its content and drawn values, then every value the reference computes from them. ``seed`` names
    the drawn values, the case's own name when it is not given."""
    seed = seed or name
    row = ref.PARTS[part]
    fields = {k: ref.joined(v) for k, v in (("title", title), ("text", text), ("message", message))}
    block = ref.build_block(saved_at, **fields, size=size)
    chunk_size = chunk_size or ref.CHUNK_SIZE
    count = ref.chunk_count(len(block), chunk_size)
    given = {"suite": f"0x{row.hybrid_suite if hybrid else row.p384_suite:04x}",
             "subject_id": subject or (LINK if part == "link" else NOTE), "recipient_id": owner, "revision": revision,
             "recipient_key": OWNER_HYBRID if hybrid else OWNER_KEY}
    values = {"K": drawn(seed + " K", 32).hex(),
              "one_time_scalar": hexval(one_time or scalar(seed + " one-time"))}
    if hybrid:
        given["recipient_generation"] = 3
        values["mlkem_message"] = drawn(seed + " ML-KEM message", 32).hex()
    else:
        values["wrap_nonce"] = drawn(seed + " wrap nonce", 12).hex()
    values["attempt_token"] = drawn(seed + " attempt token", 16).hex()
    values["chunk_nonces"] = [drawn(f"{seed} chunk nonce {i}", 12).hex() for i in range(count)]
    out = {"name": name, "about": about, "part": part, "reader_only": reader_only or hybrid,
           "content": {"saved_at": saved_at,
                       **{k: v if isinstance(v, dict) else text_parts(v)
                          for k, v in (("title", title), ("text", text), ("message", message))}},
           "block_size": len(block), "chunk_size": chunk_size, "drawn": values, "inputs": given}
    steps = ref.case_steps(out, KEYS)
    wrap, sealed = steps["wrap"], steps["text"]["sealed"]
    assert steps["block"] == block
    given["wrap"] = b64_parts(ref.b64(wrap["wrap"]))
    if part == "link":
        given["address_key"] = ref.address_key(bytes.fromhex(values["K"]))
    whole = len(sealed) <= STORED_WHOLE
    given["sealed"] = hexval(sealed) if whole else _digest(sealed)
    out["block"] = hexval(block) if whole else _digest(block)
    out["wrap_steps"] = {k: hexval(v) for k, v in wrap.items() if k != "wrap"}
    out["wrap_length"] = len(wrap["wrap"])
    text_steps = steps["text"]
    out["text_steps"] = {**{k: hexval(text_steps[k]) for k in ("header", "context", "info", "text_key")},
                         "aads": [hexval(a) for a in text_steps["aads"]]}
    out["sealed_length"] = len(sealed)
    return out


def _digest(data: bytes) -> dict:
    return {"length": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _filling(size: int, title: str, extra: int = 0) -> dict:
    """A text of one letter that fills a block of ``size`` to its last byte, or passes it by ``extra``."""
    return {"unit": "n", "count": size - ref.BLOCK_FIXED - len(title.encode("utf-8")) + extra}


OTHER_SCRIPTS = ("Καλημέρα. Доброе утро. 日本語のメモ。 صباح الخير. שלום. "
                 "e\u0301 is not \u00e9. \U0001f510\U0001f469\u200d\U0001f4bb \U00020bb7\ufffd\uffff")
LINK_MESSAGE = "For the Friday call.\nΤα λέμε \U0001f44b"


def cases() -> list:
    n = "Size"
    order = v3.P384_ORDER
    other_y = (order - int.from_bytes(scalar("a short note one-time"), "big")).to_bytes(48, "big")
    short = {"title": "Shopping", "text": "Bread, olives, two lemons.\nAsk about the door."}
    return [
        case("a short note", "the smallest block, revision 1", **short),
        case("an empty note", "title and text are empty; so is the time", saved_at=0),
        case("fills 512 bytes", "no zero after the last field", title=n, text=_filling(512, n)),
        case("one byte more than 512", "the next size, 1,024", title=n, text=_filling(512, n, 1)),
        case("one byte more than 1,024", "the next size, 2,048", title=n, text=_filling(1024, n, 1)),
        case("fills 4,096 bytes", "no zero after the last field", title=n, text=_filling(4096, n)),
        case("one byte more than 4,096", "the next size, 8,192", title=n, text=_filling(4096, n, 1)),
        case("fills 8,192 bytes", "no zero after the last field", title=n, text=_filling(8192, n)),
        case("one byte more than 8,192", "the next size, 12,288", title=n, text=_filling(8192, n, 1)),
        case("other scripts and emoji", "lengths count bytes; nothing is normalised", title="Σημείωση \U0001f4dd",
             text=OTHER_SCRIPTS),
        case("a byte order mark", "it begins the title and the text, and is kept", title="\ufeffTitle",
             text="\ufeffText that begins with a mark"),
        case("control characters", "NUL, a tab and both line ends are kept", title="a\tb",
             text="\x00first\r\nsecond\nthird\r\x7f\x00"),
        case("the largest revision", "2,147,483,647, and the latest time", saved_at=ref.MAX_TIME,
             revision=ref.MAX_REVISION, **short),
        case("ids given in uppercase", "they are bound in lowercase", subject=NOTE.upper(), owner=OWNER.upper(),
             revision=7, **short),
        case("a larger block than needed", "a reader takes any size of section 3", size=2048, reader_only=True,
             **short),
        case("two chunks of 4,096", "a reader takes the chunk size from the sealed text's header", size=8192,
             chunk_size=4096, reader_only=True, **short),
        case("the one-time point with the other y", "all but the point as in a short note, and the same K",
             one_time=other_y, seed="a short note", reader_only=True, **short),
        case("a long note of two chunks", "about 1.2 MiB; its block and sealed text by length and SHA-256",
             title="A long note", text={"unit": "Sealed in the browser: κρυφό, 秘密, \U0001f510.\n", "count": 23_000}),
        case("a hybrid note", "wrapped to a hybrid key", hybrid=True, revision=5, **short),
        case("a link", "without a message", part="link", **short),
        case("a link with a message", "what its owner writes to whoever opens it", part="link", message=LINK_MESSAGE,
             **short),
        case("a hybrid link", "its owner's copy is wrapped to a hybrid key", part="link", hybrid=True,
             message=LINK_MESSAGE, **short),
    ]


# ----------------------------------------------------------------------------------------------------------------
# The refusals
# ----------------------------------------------------------------------------------------------------------------


class Base:
    """A case of the vector file, with its parts as bytes and the calls that make a changed one."""

    def __init__(self, made: dict):
        self.case, self.name, self.part = made, made["name"], made["part"]
        self.row = ref.PARTS[self.part]
        self.given = made["inputs"]
        self.steps = ref.case_steps(made, KEYS)
        self.wrap = self.steps["wrap"]["wrap"]
        self.sealed = self.steps["text"]["sealed"]
        self.block = self.steps["block"]
        self.K = bytes.fromhex(made["drawn"]["K"])

    def wrapped(self, name: str, *, key: bytes | None = None, part: str | None = None, **ids) -> list:
        """K, or another key, wrapped to the same recipient for other ids, with nonce and one-time key of its own."""
        given = {**{k: self.given[k] for k in ("subject_id", "recipient_id", "revision")}, **ids}
        (public,) = [io.hexjoin(k["public_key"]) for k in KEYS if k["name"] == self.given["recipient_key"]]
        made = ref.seal_p384(part or self.part, key or self.K, public, given["subject_id"], given["recipient_id"],
                             given["revision"], one_time_scalar=scalar(f"refusal {name} one-time"),
                             nonce=drawn(f"refusal {name} wrap nonce", 12))
        return b64_parts(ref.b64(made["wrap"]))

    def text(self, name: str, block: bytes, *, key: bytes | None = None, chunk_size: int | None = None,
             part: str | None = None, **ids) -> bytes:
        given = {**{k: self.given[k] for k in ("subject_id", "recipient_id", "revision")}, **ids}
        chunk_size = chunk_size or ref.CHUNK_SIZE
        count = ref.chunk_count(len(block), chunk_size)
        return ref.seal_text(part or self.part, key or self.K, block, given["subject_id"], given["recipient_id"],
                             given["revision"], token=drawn(f"refusal {name} attempt token", 16),
                             nonces=[drawn(f"refusal {name} chunk nonce {i}", 12) for i in range(count)],
                             chunk_size=chunk_size)["sealed"]


def changed(data: bytes, at: int, new: bytes | None = None) -> bytes:
    """``data`` with other bytes at ``at``, or with that one byte's last bit turned."""
    at %= len(data)
    new = bytes([data[at] ^ 1]) if new is None else new
    return data[:at] + new + data[at + len(new):]


def refusal(name: str, base: Base, call: str, wrong: str, answer: str, step: str, **inputs) -> dict:
    """One refusal: the call of its case with the inputs named here in the place of the case's own."""
    shown = {k: hexval(v) if k in ("sealed", "block") else b64_parts(v) if k == "wrap" and isinstance(v, str)
             else v for k, v in inputs.items()}
    return {"name": name, "case": base.name, "call": call, "wrong": wrong, "inputs": shown, "answer": answer,
            "step": step}


def _hostile_block(title: bytes, text: bytes, message: bytes = b"", *, magic: bytes = b"DVN1", saved_at: int = SAVED,
                   lengths=(None, None, None), size: int = 512) -> bytes:
    """A block as written, rule or no rule."""
    out = magic + struct.pack(">Q", saved_at)
    for raw, length in zip((title, text, message), lengths, strict=True):
        out += struct.pack(">I", len(raw) if length is None else length) + raw
    return out + bytes(max(0, size - len(out)))


def wrap_refusals(note: Base, link: Base) -> list:
    """The wrap of a note, and of a link's key: every step of a reader up to the seal, P-384."""
    b64, wrap = ref.b64, note.wrap
    good = b64(wrap)
    first = {0: "the magic", 1: "the magic", 2: "the magic", 3: "the magic", 5: "the purpose", 6: "the suite",
             7: "the suite"}
    out = []

    def bad(name, wrong, answer, step, base=note, call="note", **inputs):
        out.append(refusal(name, base, call, wrong, answer, step, **inputs))

    bad("no wrap", "an empty text", ref.WRAP_INVALID, "version", wrap="")
    bad("not base64", "no character of it is of the alphabet", ref.WRAP_INVALID, "version", wrap="****" * 55)
    for at in range(8):
        if at == 4:
            bad("header byte 4 is 05", "version 5", ref.WRAP_UNSUPPORTED, "version", wrap=b64(changed(wrap, 4)))
            continue
        step = "version" if at < 4 else first[at][4:]
        bad(f"header byte {at} changed", f"{first[at]}, its last bit", ref.WRAP_INVALID, step,
            wrap=b64(changed(wrap, at)))
    for version in (0, 1, 2, 3):
        bad(f"version {version}", "an earlier version in the header", ref.WRAP_INVALID, "version",
            wrap=b64(changed(wrap, 4, bytes([version]))))
    bad("version 255", "the latest version there can be", ref.WRAP_UNSUPPORTED, "version",
        wrap=b64(changed(wrap, 4, b"\xff")))
    bad("version 5, the header alone", "a later version is told at any length", ref.WRAP_UNSUPPORTED, "version",
        wrap=b64(changed(wrap, 4)[:8]))
    bad("version 5, all else wrong too", "purpose, suite and length are not looked at", ref.WRAP_UNSUPPORTED,
        "version", wrap=b64(b"DVZ2\x05\xff\xff\xff" + bytes(300)))
    bad("version 5, then no base64", "what follows the header is not looked at", ref.WRAP_UNSUPPORTED, "version",
        wrap=b64(changed(wrap, 4))[:12] + "****")
    bad("version 5, seven bytes", "shorter than a header, so of no version", ref.WRAP_INVALID, "version",
        wrap=b64(changed(wrap, 4)[:7]))
    v2 = io.load(io.CRYPTO / "direct-wrap-v2" / "direct-wrap-v2-baseline.json")["expected"]["wrapped_dek_b64"]
    bad("a version-2 data-key wrap", "purpose 01 of version 2, 68 bytes, from direct-wrap-v2", ref.WRAP_INVALID,
        "version", wrap=v2)

    bad("a note's wrap as a link's", "purpose 08 where 09 is stated", ref.WRAP_INVALID, "purpose", base=link,
        call="link-key", wrap=good)
    bad("a link's wrap as a note's", "purpose 09 where 08 is stated", ref.WRAP_INVALID, "purpose",
        wrap=b64(link.wrap))
    as_link = note.wrapped("a note's wrap, relabelled", subject_id=LINK)
    bad("a note's wrap relabelled as a link's", "same ids, revision 1 and header of a link", ref.WRAP_FAILED, "seal",
        base=link, call="link-key",
        wrap=b64(ref.header(0x0271, 0x09) + base64.b64decode(ref.joined(as_link))[8:]))
    as_note = link.wrapped("a link's wrap, relabelled", subject_id=NOTE)
    bad("a link's wrap relabelled as a note's", "same ids, revision 1 and header of a note", ref.WRAP_FAILED, "seal",
        wrap=b64(ref.header(0x0261, 0x08) + base64.b64decode(ref.joined(as_note))[8:]))

    bad("the hybrid suite in the header", "0262 where 0261 is stated", ref.WRAP_INVALID, "suite",
        wrap=b64(changed(wrap, 6, b"\x02\x62")))
    bad("the hybrid suite stated", "0261 where 0262 is stated", ref.WRAP_INVALID, "suite", suite="0x0262",
        recipient_key=OWNER_HYBRID, recipient_generation=3)
    bad("the hybrid suite in both", "165 bytes, stated and labelled 0262", ref.WRAP_INVALID, "length and spelling",
        wrap=b64(changed(wrap, 6, b"\x02\x62")), suite="0x0262", recipient_key=OWNER_HYBRID, recipient_generation=3)
    bad("a link's suite in both", "0271 is no suite of a note's wrap", ref.WRAP_INVALID, "suite",
        wrap=b64(changed(wrap, 6, b"\x02\x71")), suite="0x0271")
    bad("a suite of no kind in both", "0263 is in no table of the document", ref.WRAP_UNSUPPORTED, "suite",
        wrap=b64(changed(wrap, 6, b"\x02\x63")), suite="0x0263")

    bad("one byte short", "164 bytes", ref.WRAP_INVALID, "length and spelling", wrap=b64(wrap[:-1]))
    bad("one byte long", "166 bytes", ref.WRAP_INVALID, "length and spelling", wrap=b64(wrap + b"\x00"))
    bad("the header alone", "8 bytes", ref.WRAP_INVALID, "length and spelling", wrap=b64(wrap[:8]))
    # 165 bytes leave the last character no spare bit, so the other spellings of a P-384 wrap are these.
    bad("a line end after it", "a second spelling", ref.WRAP_INVALID, "length and spelling", wrap=good + "\n")
    bad("a space inside", "a second spelling", ref.WRAP_INVALID, "length and spelling",
        wrap=good[:100] + " " + good[100:])
    bad("padding where none belongs", "a second spelling", ref.WRAP_INVALID, "length and spelling", wrap=good + "====")
    url = base64.urlsafe_b64encode(wrap).decode("ascii")
    assert url != good
    bad("the alphabet of addresses", "a second spelling, with - and _", ref.WRAP_INVALID, "length and spelling",
        wrap=url)

    point = wrap[8:105]
    parity = 2 + (point[-1] & 1)
    body = wrap[105:]
    bad("the point begins 02", "97 bytes that name a compressed point", ref.WRAP_INVALID, "point",
        wrap=b64(changed(wrap, 8, b"\x02")))
    bad("the point in its hybrid form", "06 or 07 first, which some libraries take", ref.WRAP_INVALID, "point",
        wrap=b64(changed(wrap, 8, bytes([parity + 4]))))
    bad("a compressed point", "49 bytes, so the wrap is 117", ref.WRAP_INVALID, "length and spelling",
        wrap=b64(wrap[:8] + bytes([parity]) + point[1:49] + body))
    bad("a point off the curve", "the last bit of y", ref.WRAP_INVALID, "point", wrap=b64(changed(wrap, 104)))
    bad("the point 0, 0", "both coordinates zero", ref.WRAP_INVALID, "point",
        wrap=b64(wrap[:8] + b"\x04" + bytes(96) + body))
    bad("coordinates above the field", "every bit of x and y set", ref.WRAP_INVALID, "point",
        wrap=b64(wrap[:8] + b"\x04" + b"\xff" * 96 + body))

    for name, value, wrong in (("a note id that is none", {"subject_id": "note-1"}, "the stated note id is no UUID"),
                               ("an owner id in braces", {"recipient_id": "{" + OWNER + "}"},
                                "a UUID in another form than the one"),
                               ("revision 0", {"revision": 0}, "stated below the least"),
                               ("revision 2,147,483,648", {"revision": 2 ** 31}, "stated above the largest")):
        bad(name, wrong, ref.WRAP_INVALID, "context", **value)
    bad("a link at revision 2", "a link's revision is 1, always", ref.WRAP_INVALID, "context", base=link,
        call="link-key", revision=2)

    bad("the nonce changed", "its first byte", ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, 105)))
    bad("the sealed key changed", "its first byte", ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, 117)))
    bad("the wrap's tag changed", "its last byte", ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, -1)))
    other_note = {"subject_id": OTHER_NOTE}
    bad("another note's place", "the wrap is of the case's note, another is stated", ref.WRAP_FAILED, "seal",
        **other_note)
    bad("another owner's place", "the wrap is for the case's owner, another is stated", ref.WRAP_FAILED, "seal",
        recipient_id=OTHER_OWNER)
    bad("the two ids exchanged", "note and owner each in the other's place", ref.WRAP_FAILED, "seal",
        subject_id=OWNER, recipient_id=NOTE)
    bad("another person's key", "read with a key it was not made for", ref.WRAP_FAILED, "seal",
        recipient_key=OTHER_KEY)
    bad("another link's place", "the wrap is of the case's link, another is stated", ref.WRAP_FAILED, "seal",
        base=link, call="link-key", subject_id=OTHER_LINK)
    bad("another owner's link", "the wrap is for the case's owner, another is stated", ref.WRAP_FAILED, "seal",
        base=link, call="link-key", recipient_id=OTHER_OWNER)
    bad("a link read with another person's key", "a key it was not made for", ref.WRAP_FAILED, "seal", base=link,
        call="link-key", recipient_key=OTHER_KEY)
    bad("the wrap and the text both wrong", "the wrap answers first", ref.WRAP_FAILED, "seal",
        wrap=b64(changed(wrap, -1)), sealed=b"")
    return out


def revision_refusals(base: Base) -> list:
    """A note at revision 7, beside the revisions before and after it."""
    out = []
    for revision, word in ((6, "one below"), (8, "one above")):
        out.append(refusal(f"the wrap's revision {word}", base, "note", f"{revision} is stated, the wrap is of 7",
                           ref.WRAP_FAILED, "seal", revision=revision))
        name = f"the text's revision {word}"
        out.append(refusal(name, base, "note", f"{revision} is stated, its wrap is right, the text is of 7",
                           ref.CONTENT_AUTH_FAILED, "text seal", revision=revision,
                           wrap=base.wrapped(name, revision=revision)))
    return out


def hybrid_refusals(note: Base, link: Base) -> list:
    b64, wrap = ref.b64, note.wrap
    good = b64(wrap)
    out = []

    def bad(name, wrong, answer, step, base=note, call="note", **inputs):
        out.append(refusal("hybrid: " + name, base, call, wrong, answer, step, **inputs))

    bad("version 3", "the version whose body it has", ref.WRAP_INVALID, "version",
        wrap=b64(changed(wrap, 4, b"\x03")))
    bad("version 5", "a later version", ref.WRAP_UNSUPPORTED, "version", wrap=b64(changed(wrap, 4)))
    bad("a note's wrap as a link's", "purpose 08 where 09 is stated", ref.WRAP_INVALID, "purpose", base=link,
        call="link-key", wrap=good)
    bad("the P-384 suite in the header", "0261 where 0262 is stated", ref.WRAP_INVALID, "suite",
        wrap=b64(changed(wrap, 6, b"\x02\x61")))
    bad("the P-384 suite in both", "1,721 bytes, stated and labelled 0261", ref.WRAP_INVALID, "length and spelling",
        wrap=b64(changed(wrap, 6, b"\x02\x61")), suite="0x0261", recipient_key=OWNER_KEY)
    bad("one byte short", "1,720 bytes", ref.WRAP_INVALID, "length and spelling", wrap=b64(wrap[:-1]))
    bad("one byte long", "1,722 bytes", ref.WRAP_INVALID, "length and spelling", wrap=b64(wrap + b"\x00"))
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    spare = good[:-2] + alphabet[alphabet.index(good[-2]) + 1] + "="
    assert base64.b64decode(spare) == wrap
    bad("a spare bit set", "a second spelling of the same bytes", ref.WRAP_INVALID, "length and spelling", wrap=spare)
    bad("no padding", "a second spelling of the same bytes", ref.WRAP_INVALID, "length and spelling",
        wrap=good.rstrip("="))
    at = 8 + v3.MLKEM1024_CT_BYTES
    bad("the point begins 02", "97 bytes that name a compressed point", ref.WRAP_INVALID, "point",
        wrap=b64(changed(wrap, at, b"\x02")))
    bad("a point off the curve", "the last bit of y", ref.WRAP_INVALID, "point",
        wrap=b64(changed(wrap, at + v3.P384_POINT_BYTES - 1)))
    bad("the ML-KEM ciphertext changed", "its first byte", ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, 8)))
    bad("the wrap's tag changed", "its last byte", ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, -1)))
    bad("another note's place", "another note is stated", ref.WRAP_FAILED, "seal", subject_id=OTHER_NOTE)
    bad("another owner's place", "another owner is stated", ref.WRAP_FAILED, "seal", recipient_id=OTHER_OWNER)
    bad("a revision below", "4 is stated, the wrap is of 5", ref.WRAP_FAILED, "seal", revision=4)
    bad("a revision above", "6 is stated, the wrap is of 5", ref.WRAP_FAILED, "seal", revision=6)
    bad("another generation of the key", "4 is stated, the wrap is to generation 3", ref.WRAP_FAILED, "seal",
        recipient_generation=4)
    bad("another person's key", "read with a key it was not made for", ref.WRAP_FAILED, "seal",
        recipient_key=OTHER_HYBRID)
    bad("another link's place", "another link is stated", ref.WRAP_FAILED, "seal", base=link, call="link-key",
        subject_id=OTHER_LINK)
    relabelled = ref.header(0x0272, 0x09) + wrap[8:]
    bad("a note's wrap relabelled as a link's", "the header of a link, the rest a note's", ref.WRAP_FAILED, "seal",
        base=link, call="link-key", wrap=b64(relabelled))
    return out


def text_refusals(note: Base, chunks: Base, link: Base) -> list:
    """The sealed text, its wrap being right each time."""
    invalid, failed = ref.CONTENT_INVALID, ref.CONTENT_AUTH_FAILED
    sealed = note.sealed
    out = []

    def bad(name, wrong, answer, step, base=note, **inputs):
        out.append(refusal(name, base, "note", wrong, answer, step, **inputs))

    bad("no text", "nothing at all", invalid, "text framing", sealed=b"")
    bad("55 bytes of text", "one less than the least", invalid, "text framing", sealed=sealed[:55])
    names = ("magic", "magic", "magic", "magic", "version", "purpose", "reserved bytes", "reserved bytes")
    for at, what in enumerate(names):
        bad(f"text header byte {at} changed", f"the {what}, the last bit",
            ref.CONTENT_UNSUPPORTED if what == "version" else invalid, "text framing", sealed=changed(sealed, at))
    bad("chunks of 4,095", "below the least chunk size", invalid, "text framing",
        sealed=changed(sealed, 8, struct.pack(">I", 4095)))
    bad("chunks above 8 MiB", "above the largest chunk size", invalid, "text framing",
        sealed=changed(sealed, 8, struct.pack(">I", 8 * 1024 * 1024 + 1)))
    bad("another chunk size", "2 MiB written over 1 MiB", failed, "text seal",
        sealed=changed(sealed, 8, struct.pack(">I", 2 * 1024 * 1024)))
    bad("the attempt token changed", "its first byte", failed, "text seal", sealed=changed(sealed, 12))
    bad("the text's nonce changed", "its first byte", failed, "text seal", sealed=changed(sealed, 28))
    bad("the text changed", "the first encrypted byte", failed, "text seal", sealed=changed(sealed, 40))
    bad("the text's tag changed", "its last byte", failed, "text seal", sealed=changed(sealed, -1))
    bad("the text one byte short", "its last byte is gone", failed, "text seal", sealed=sealed[:-1])
    bad("the text one byte long", "a zero after it", failed, "text seal", sealed=sealed + b"\x00")
    span = 4096 + 28
    two = chunks.sealed
    bad("the last chunk gone", "the first of two chunks alone", failed, "text seal", base=chunks,
        sealed=two[:28 + span])
    bad("the chunks exchanged", "the second before the first", failed, "text seal", base=chunks,
        sealed=two[:28] + two[28 + span:] + two[28:28 + span])
    bad("a length between two counts", "ten bytes of the second chunk are left", invalid, "text framing", base=chunks,
        sealed=two[:28 + span + 10])
    bad("a text of the longest length", "zeros to 8,389,000 bytes: it is read, and does not open", failed, "text seal",
        sealed_zeros_to=ref.MAX_SEALED)
    bad("a text above the bound", "zeros to 8,389,001 bytes: refused before it is decrypted", invalid, "text size",
        sealed_zeros_to=ref.MAX_SEALED + 1)

    name = "a text of another note"
    bad(name, "another note is stated, its wrap is right, the text is of the case's", failed, "text seal",
        subject_id=OTHER_NOTE, wrap=note.wrapped(name, subject_id=OTHER_NOTE))
    name = "a text of another owner"
    bad(name, "another owner is stated, the wrap is right, the text is of the case's", failed, "text seal",
        recipient_id=OTHER_OWNER, wrap=note.wrapped(name, recipient_id=OTHER_OWNER))
    name = "the new wrap with the old text"
    new = drawn("the key of the next save", 32)
    bad(name, "revision 2 is stated and wrapped with a new K, the text is of revision 1", failed, "text seal",
        revision=2, wrap=note.wrapped(name, key=new, revision=2))
    name = "another K for the same place"
    bad(name, "ids and revision are right, the wrap holds another K", failed, "text seal",
        wrap=note.wrapped(name, key=new))
    name = "the old wrap with the new text"
    bad(name, "the text of revision 2 under its own K beside the wrap of revision 1", failed, "text seal",
        sealed=note.text(name, note.block, key=new, revision=2))
    name = "a link's text as a note's"
    bad(name, "the wrap holds the link's K for this note, the text is the link's", failed, "text seal",
        wrap=note.wrapped(name, key=link.K), sealed=link.sealed)
    return out


def block_refusals(note: Base, link: Base) -> list:
    """Every rule of section 3 broken once, in a block sealed as it should be."""
    out = []

    def bad(name, wrong, block, base=note, call="note", **more):
        out.append(refusal(name, base, call, wrong, ref.CONTENT_INVALID, "block",
                           sealed=base.text(name, block), **({"block": block} if len(block) <= 512 else {}), **more))

    title, text = b"Shopping", b"Bread"
    fine = _hostile_block(title, text)
    bad("an empty block", "no byte at all", b"")
    bad("a block of 256", "half of the least size", fine[:256])
    bad("a block of 511", "one byte below a size", fine[:-1])
    bad("a block of 513", "one byte above a size", fine + b"\x00")
    bad("a block of 1,536", "between two sizes", fine + bytes(1024))
    bad("a block of 6,144", "above 4,096 and no multiple of it", fine + bytes(6144 - 512))
    bad("a block that begins DVN2", "the magic", _hostile_block(title, text, magic=b"DVN2"))
    bad("a time above the bound", "8,640,000,000,000,001", _hostile_block(title, text, saved_at=ref.MAX_TIME + 1))
    bad("a time with every bit set", "2^64 - 1", _hostile_block(title, text, saved_at=2 ** 64 - 1))
    left = 512 - 16
    bad("a title past the end", "its length is one more than what is left",
        _hostile_block(title, text, lengths=(left + 1, None, None)))
    bad("a title of 2^32 - 1 bytes", "its length has every bit set",
        _hostile_block(title, text, lengths=(2 ** 32 - 1, None, None)))
    bad("no room for the text's length", "the title takes all that is left",
        _hostile_block(b"n" * left, b"", b"")[:512])
    bad("half a length of the text", "the title leaves two bytes",
        _hostile_block(b"n" * (left - 2), b"", b"")[:512])
    bad("a text past the end", "its length is one more than what is left",
        _hostile_block(title, text, lengths=(None, left - len(title) - 4 + 1, None)))
    bad("no room for the message's length", "the text takes all that is left",
        _hostile_block(title, b"n" * (left - len(title) - 4), b"")[:512])
    after = left - len(title) - 4 - len(text) - 4
    bad("a message past the end", "its length is one more than what is left",
        _hostile_block(title, text, lengths=(None, None, after + 1)))
    for name, wrong, raw in (("a byte that is no UTF-8", "ff in the text", b"a\xffb"),
                             ("an overlong form", "c0 80 in the text", b"a\xc0\x80b"),
                             ("half of a surrogate pair", "ed a0 80 in the text", b"a\xed\xa0\x80b"),
                             ("a character above the last", "f4 90 80 80 in the text", b"a\xf4\x90\x80\x80b"),
                             ("a character cut at the end", "e2 82 ends the text", b"a\xe2\x82")):
        bad(name, wrong, _hostile_block(title, raw))
    bad("a title that is no UTF-8", "ff in the title", _hostile_block(b"a\xffb", text))
    bad("a character over two fields", "the title ends with e2, the text begins with 82 ac",
        _hostile_block(b"5 \xe2", b"\x82\xac"))
    used = len(_hostile_block(title, text, size=0))
    bad("a byte right after the fields", "01 where the zeros begin", changed(fine, used))
    bad("a byte at the end", "01 as the last byte", changed(fine, 511))
    bad("a note with a message", "one byte of message", _hostile_block(title, text, b"m"))

    bad("a link's message that is no UTF-8", "ff in the message", _hostile_block(title, text, b"a\xffb"), base=link,
        call="link")
    bad("a link's message past the end", "its length is one more than what is left",
        _hostile_block(title, text, lengths=(None, None, after + 1)), base=link, call="link")
    bad("a byte after a link's message", "01 where the zeros begin",
        changed(_hostile_block(title, text, b"m"), used + 1), base=link, call="link")
    return out


def link_refusals(link: Base, note: Base) -> list:
    """What whoever has the address reads, and the address key itself."""
    good = link.given["address_key"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    out = []

    def bad(name, wrong, answer=ref.INVALID_INPUT, step="address", **inputs):
        out.append(refusal(name, link, "link", wrong, answer, step, **inputs))

    bad("no address key", "nothing after the #", address_key="")
    bad("42 characters", "the last one is gone", address_key=good[:-1])
    bad("44 characters", "one more", address_key=good + "A")
    bad("an address key with padding", "44 characters, the last one =", address_key=good + "=")
    for bit in (1, 2, 3):
        bad(f"spare bits {bit:02b}", "another spelling of the same 32 bytes",
            address_key=good[:-1] + alphabet[alphabet.index(good[-1]) + bit])
    for word, character in (("a plus sign", "+"), ("a slash", "/"), ("a full stop", "."), ("a space", " "),
                            ("a letter of another script", "\u0410")):
        bad(f"{word} in the address key", "a character outside the alphabet", address_key=good[:20] + character
            + good[21:])
    bad("a line end after the address key", "44 characters", address_key=good + "\n")
    bad("a line end for the last character", "43 characters", address_key=good[:-1] + "\n")
    bad("a % sequence in the address key", "%2D, as a program may write a hyphen",
        address_key=good[:20] + "%2D" + good[23:])

    failed, seal = ref.CONTENT_AUTH_FAILED, "text seal"
    other = bytearray(link.K)
    other[0] ^= 1
    bad("another key in the address", "the first byte of K changed", failed, seal,
        address_key=ref.address_key(bytes(other)))
    bad("another link's text", "another link is stated, the text is of the case's", failed, seal,
        subject_id=OTHER_LINK)
    bad("a note's text as a link's", "the address holds the note's K, the text is the note's", failed, seal,
        address_key=ref.address_key(note.K), sealed=note.sealed)
    bad("a link's text above the bound", "zeros to 8,389,001 bytes", ref.CONTENT_INVALID, "text size",
        sealed_zeros_to=ref.MAX_SEALED + 1)
    return out


def writer_refusals(note: Base, link: Base) -> list:
    """What a writer refuses to make: the case with the content or the inputs named here."""
    out = []

    def bad(name, base, wrong, *, inputs=None, **fields):
        entry = {"name": name, "case": base.name, "wrong": wrong, "answer": ref.INVALID_INPUT}
        if fields:
            entry["content"] = fields
        if inputs:
            entry["inputs"] = inputs
        out.append(entry)

    bad("the first half of a pair in the title", note, "not well-formed Unicode", title="a\ud83d")
    bad("the second half of a pair in the text", note, "not well-formed Unicode", text="\udd12a")
    bad("the halves of a pair exchanged", note, "not well-formed Unicode", text="a\udd12\ud83db")
    bad("the first half of a pair in a message", link, "not well-formed Unicode", message="\ud83d")
    bad("a time above the bound", note, "8,640,000,000,000,001", saved_at=ref.MAX_TIME + 1)
    bad("a time before 1970", note, "minus one", saved_at=-1)
    bad("a time with a fraction", note, "half a millisecond", saved_at=0.5)
    bad("one byte too many", note, "the fields pass the largest block by one byte", title="",
        text={"unit": "n", "count": ref.MAX_BLOCK - ref.BLOCK_FIXED + 1})
    bad("a note at revision 0", note, "below the least", inputs={"revision": 0})
    bad("a note at revision 2,147,483,648", note, "above the largest", inputs={"revision": 2 ** 31})
    bad("a note id that is none", note, "no UUID", inputs={"subject_id": "note-1"})
    return out


# ----------------------------------------------------------------------------------------------------------------
# The files
# ----------------------------------------------------------------------------------------------------------------

ABOUT_CASES = [
    "Notes and links, each with what its writer was given (content, inputs), what it drew (drawn) and every",
    "value from those to the stored bytes. inputs holds what a reader's caller states and is served: suite,",
    "ids, revision, the reader's key by its name in keys, the wrap in base64, the sealed text in hex and, for",
    "a link, the key in its address. K, the one-time key, nonces and tokens come from the case's name; a real",
    "writer draws each of them fresh. A list of texts is one text in parts, read in order. A text given as",
    "unit and count is the unit so many times. A block or sealed text given as length and sha256 is made again",
    "from the case by case_steps of the reference. A case with reader_only is read, and no page writes it yet.",
]
ABOUT_REFUSALS = [
    "What a reader answers for a changed case. Each names a case of note-v1.json, the call, and the inputs that",
    "take the place of the case's own; the rest stays as it is there. The calls: note (wrap, sealed text,",
    "block), link (address key, sealed text, block) and link-key (the owner's copy of a link's key).",
    "sealed_zeros_to is the case's sealed text with zeros after it up to that length. block, where it is given,",
    "is what the sealed text holds. step is the step of the reading order that answers. writer_refusals are",
    "cases a writer refuses to make, with the content or the inputs that take the place of the case's own.",
]


def _head(fixture_id: str, about: list) -> dict:
    return {"schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": SPEC,
            "fixture_id": fixture_id, "source_paths": [SOURCE], "description": about}


def documents() -> dict:
    """The two vector files, by file name."""
    made = cases()

    def base(name):
        (one,) = [c for c in made if c["name"] == name]
        return Base(one)

    note, link = base("a short note"), base("a link with a message")
    chunks = base("two chunks of 4,096")
    refusals = [*wrap_refusals(note, link), *revision_refusals(base("ids given in uppercase")),
                *hybrid_refusals(base("a hybrid note"), base("a hybrid link")), *text_refusals(note, chunks, link),
                *block_refusals(note, link), *link_refusals(link, note)]
    return {
        VECTORS: {**_head(VECTORS[:-len(".json")], ABOUT_CASES), "keys": KEYS, "cases": made},
        REFUSALS: {**_head(REFUSALS[:-len(".json")], ABOUT_REFUSALS), "cases": refusals,
                   "writer_refusals": writer_refusals(note, link)},
    }


def generate(target):
    docs = documents()
    for name, doc in docs.items():
        io.dump(target / name, doc)
    io.dump(target / "manifest.json", {
        "schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": NOTICE, "format": FORMAT,
        "vectors": [{"path": name, "sha256": hashlib.sha256((target / name).read_bytes()).hexdigest()}
                    for name in docs]})
    return len(docs[VECTORS]["cases"]), len(docs[REFUSALS]["cases"])


if __name__ == "__main__":
    count, refused = generate(io.out_dir(FIXTURE))
    print(count, "cases,", refused, "refusals")
