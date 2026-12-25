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

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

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
         size: int | None = None, chunk_size: int | None = None, reader_only: bool = False) -> dict:
    """One case: its content and drawn values, then every value the reference computes from them."""
    row = ref.PARTS[part]
    fields = {k: ref.joined(v) for k, v in (("title", title), ("text", text), ("message", message))}
    block = ref.build_block(saved_at, **fields, size=size)
    chunk_size = chunk_size or ref.CHUNK_SIZE
    count = ref.chunk_count(len(block), chunk_size)
    given = {"suite": f"0x{row.hybrid_suite if hybrid else row.p384_suite:04x}",
             "subject_id": subject or (LINK if part == "link" else NOTE), "recipient_id": owner, "revision": revision,
             "recipient_key": OWNER_HYBRID if hybrid else OWNER_KEY}
    values = {"K": drawn(name + " K", 32).hex(),
              "one_time_scalar": hexval(scalar(name + " one-time"))}
    if hybrid:
        given["recipient_generation"] = 3
        values["mlkem_message"] = drawn(name + " ML-KEM message", 32).hex()
    else:
        values["wrap_nonce"] = drawn(name + " wrap nonce", 12).hex()
    values["attempt_token"] = drawn(name + " attempt token", 16).hex()
    values["chunk_nonces"] = [drawn(f"{name} chunk nonce {i}", 12).hex() for i in range(count)]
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
        given["address_key"] = ref.address_key(bytes.fromhex(values["K"]), ref.text_hash(sealed))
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


# ----------------------------------------------------------------------------------------------------------------
# One sealed text that authenticates under two keys
# ----------------------------------------------------------------------------------------------------------------

# AES-GCM does not commit to its key: whoever draws two of them can choose a text whose tag is right under both. The
# block's first 32 bytes are what keeps the second key from showing anything. The tag's equation is linear in the
# bits of the text, so it is solved over GF(2) with the low seven bits of so many characters of a link's message.
FREE_CHARACTERS = 24
SECOND_KEY = "a text that two keys open, the second key"


def _times(x: int, y: int) -> int:
    """GCM's product of two blocks (NIST SP 800-38D, section 6.3)."""
    z = 0
    for i in range(127, -1, -1):
        if y >> i & 1:
            z ^= x
        x = x >> 1 ^ (0xE1 << 120 if x & 1 else 0)
    return z


def _power(x: int, exponent: int) -> int:
    out = 1 << 127
    for _ in range(exponent):
        out = _times(out, x)
    return out


def _aes(key: bytes, block: bytes) -> bytes:
    made = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return made.update(block) + made.finalize()


def _blocks(data: bytes) -> list:
    data += bytes(-len(data) % 16)
    return [int.from_bytes(data[i:i + 16], "big") for i in range(0, len(data), 16)]


def _tag(key: bytes, nonce: bytes, aad: bytes, sealed: bytes) -> int:
    h, x = int.from_bytes(_aes(key, bytes(16)), "big"), 0
    for one in [*_blocks(aad), *_blocks(sealed), len(aad) * 8 << 64 | len(sealed) * 8]:
        x = _times(x ^ one, h)
    return x ^ int.from_bytes(_aes(key, nonce + b"\x00\x00\x00\x01"), "big")


def two_faced_message(name: str, title: str, text: str) -> str:
    """The message with which the link of this name authenticates under a second key as well."""
    keys = [drawn(name + " K", 32), drawn(SECOND_KEY, 32)]
    token, nonce = drawn(name + " attempt token", 16), drawn(name + " chunk nonce 0", 12)
    block = ref.build_block(SAVED, title, text, "@" * FREE_CHARACTERS)
    steps = [ref.seal_text("link", key, block, LINK, OWNER, 1, token=token, nonces=[nonce]) for key in keys]
    (aad,), sealed = steps[0]["aads"], steps[0]["sealed"][40:-16]
    text_keys = [one["text_key"] for one in steps]
    first = ref.BLOCK_FIXED + len(title.encode("utf-8")) + len(text.encode("utf-8"))
    count = len(_blocks(sealed))
    hashes = [int.from_bytes(_aes(key, bytes(16)), "big") for key in text_keys]
    rows = {}
    for number in range(7 * FREE_CHARACTERS):
        at, bit = first + number // 7, number % 7
        weight = _power(hashes[0], count + 1 - at // 16) ^ _power(hashes[1], count + 1 - at // 16)
        value, used = _times(weight, 1 << (120 - at % 16 * 8 + bit)), 1 << number
        while value and value.bit_length() in rows:
            other = rows[value.bit_length()]
            value, used = value ^ other[0], used ^ other[1]
        if value:
            rows[value.bit_length()] = (value, used)
    left, chosen = _tag(text_keys[0], nonce, aad, sealed) ^ _tag(text_keys[1], nonce, aad, sealed), 0
    while left:
        value, used = rows[left.bit_length()]
        left, chosen = left ^ value, chosen ^ used
    return "".join(chr(ord("@") ^ (chosen >> 7 * i & 0x7f)) for i in range(FREE_CHARACTERS))


OTHER_SCRIPTS = ("Καλημέρα. Доброе утро. 日本語のメモ。 صباح الخير. שלום. "
                 "e\u0301 is not \u00e9. \U0001f510\U0001f469\u200d\U0001f4bb \U00020bb7\ufffd\uffff")
LINK_MESSAGE = "For the Friday call.\nΤα λέμε \U0001f44b"


def cases() -> list:
    n = "Size"
    two = "a text that two keys open"
    invoice = {"title": "Invoice", "text": "Pay 100 euros to Alice"}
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
        case("a long note of two chunks", "about 1.2 MiB; its block and sealed text by length and SHA-256",
             title="A long note", text={"unit": "Sealed in the browser: κρυφό, 秘密, \U0001f510.\n", "count": 23_000}),
        case("the largest block", "8,388,608 bytes, filled to the last", title=n, text=_filling(ref.MAX_BLOCK, n)),
        case("a hybrid note", "wrapped to a hybrid key", hybrid=True, revision=5, **short),
        case("a link", "without a message", part="link", **short),
        case("a link with a message", "what its owner writes to whoever opens it", part="link", message=LINK_MESSAGE,
             **short),
        case("a hybrid link", "its owner's copy is wrapped to a hybrid key", part="link", hybrid=True,
             message=LINK_MESSAGE, **short),
        case(two, "its message was chosen so that the text authenticates under a second key too; see the refusal",
             part="link", message=two_faced_message(two, **invoice), reader_only=True, **invoice),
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

    def wrapped(self, name: str, *, key: bytes | None = None, part: str | None = None, sealed: bytes | None = None,
                by: str | None = None, agreed: bytes | None = None, named: str | None = None, **ids) -> list:
        """K, or another key, wrapped to the same recipient for other ids or another text, with nonce and one-time
        key of its own. ``by``, ``agreed`` and ``named`` make a wrap its owner did not: by somebody else's key, with
        another S, or with another sender named in it."""
        given = {**{k: self.given[k] for k in ("subject_id", "recipient_id", "revision")}, **ids}
        points = {k["name"]: io.hexjoin(k["public_key"]) for k in KEYS}
        reader = self.given["recipient_key"]
        made = ref.seal_p384(part or self.part, key or self.K, scalar(by or reader), given["subject_id"],
                             given["recipient_id"], given["revision"],
                             ref.text_hash(self.sealed if sealed is None else sealed),
                             one_time_scalar=scalar(f"refusal {name} one-time"),
                             nonce=drawn(f"refusal {name} wrap nonce", 12),
                             recipient_key=points[reader], agreed=agreed,
                             named_sender=points[named] if named else None)
        return b64_parts(ref.b64(made["wrap"]))

    def hybrid_wrapped(self, name: str, *, psk: bytes | None) -> list:
        """The same wrap made again for a hybrid key, with another PSK or with none: HPKE's base mode."""
        (public,) = [io.hexjoin(k["public_key"]) for k in KEYS if k["name"] == self.given["recipient_key"]]
        kem = fixed_kem.kem_output(public, drawn(f"refusal {name} ML-KEM message", 32),
                                   scalar(f"refusal {name} one-time"))
        made = ref.seal_hybrid(self.part, self.K, public, self.given["subject_id"], self.given["recipient_id"],
                               self.given["revision"], ref.text_hash(self.sealed),
                               generation=self.given["recipient_generation"], kem=kem, psk=psk)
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


def _hostile_block(title: bytes, text: bytes, message: bytes = b"", *, saved_at: int = SAVED,
                   lengths=(None, None, None), size: int = 512) -> bytes:
    """A block as written, rule or no rule."""
    out = ref.BLOCK_START + b"\x00" + struct.pack(">Q", saved_at)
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
    later = b64(changed(wrap, 4))
    bad("version 5, 11 characters", "they hold the header, and no more is looked at", ref.WRAP_UNSUPPORTED, "version",
        wrap=later[:11])
    bad("version 5, 10 characters", "not a whole header", ref.WRAP_INVALID, "version", wrap=later[:10])
    for word, character in (("a full stop", "."), ("a space", " "), ("a hyphen", "-")):
        bad(f"version 5, then {word}", "the 12th character is not looked at", ref.WRAP_UNSUPPORTED, "version",
            wrap=later[:11] + character + later[12:])
    for word, at, character in (("a space before it", 0, " "), ("a line end inside", 4, "\n"),
                                ("a tab inside", 9, "\t")):
        bad(f"version 5, {word}", "among the first 11 characters nothing is passed over", ref.WRAP_INVALID,
            "version", wrap=later[:at] + character + later[at:])
    bad("version 5 and a later text", "the wrap answers first", ref.WRAP_UNSUPPORTED, "version", wrap=later,
        sealed=changed(note.sealed, 4, b"\x03"))
    v2 = io.load(io.CRYPTO / "direct-wrap-v2" / "direct-wrap-v2-baseline.json")["expected"]["wrapped_dek_b64"]
    bad("a version-2 data-key wrap", "purpose 01 of version 2, 68 bytes, from direct-wrap-v2", ref.WRAP_INVALID,
        "version", wrap=v2)

    bad("a note's wrap as a link's", "purpose 08 where 09 is stated", ref.WRAP_INVALID, "purpose", base=link,
        call="link-key", wrap=good)
    bad("a link's wrap as a note's", "purpose 09 where 08 is stated", ref.WRAP_INVALID, "purpose",
        wrap=b64(link.wrap))
    as_link = note.wrapped("a note's wrap, relabelled", subject_id=LINK, sealed=link.sealed)
    bad("a note's wrap relabelled as a link's", "same ids, revision 1 and header of a link", ref.WRAP_FAILED, "seal",
        base=link, call="link-key",
        wrap=b64(ref.header(0x0271, 0x09) + base64.b64decode(ref.joined(as_link))[8:]))
    as_note = link.wrapped("a link's wrap, relabelled", subject_id=NOTE, sealed=note.sealed)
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
    for suite in (0x0204, 0x0213, 0x0223, 0x0232, 0x0242):
        bad(f"version 3's suite {suite:04x} in both", "this build has it, for another kind", ref.WRAP_INVALID, "suite",
            wrap=b64(changed(wrap, 6, struct.pack(">H", suite))), suite=f"0x{suite:04x}")

    bad("no key", "the reader has none, as after a lock", ref.KEY_UNUSABLE, "own key", recipient_key=None)
    bad("no key and a later version", "one's own key comes before the wrap", ref.KEY_UNUSABLE, "own key",
        recipient_key=None, wrap=later)
    bad("a hybrid key for a P-384 suite", "0261 is stated", ref.KEY_UNUSABLE, "own key", recipient_key=OWNER_HYBRID)
    bad("a P-384 key and the hybrid suite stated alone", "the header says 0261", ref.WRAP_INVALID, "suite",
        suite="0x0262", recipient_generation=3)
    bad("a P-384 key and the hybrid suite in both", "a later page wrote it, for a key this reader does not have",
        ref.WRAP_UNSUPPORTED, "suite", wrap=b64(changed(wrap, 6, b"\x02\x62")), suite="0x0262",
        recipient_generation=3)
    bad("a P-384 key and a link's hybrid suite in both", "the same for the owner's copy", ref.WRAP_UNSUPPORTED,
        "suite", base=link, call="link-key", wrap=b64(changed(link.wrap, 6, b"\x02\x72")), suite="0x0272",
        recipient_generation=3)
    for name, key in (("a hybrid key", OWNER_HYBRID), ("no key", None)):
        bad(f"{name} and a suite of no kind", "0263 asks for no type of key", ref.WRAP_UNSUPPORTED, "suite",
            wrap=b64(changed(wrap, 6, b"\x02\x63")), suite="0x0263", recipient_key=key)
    bad("a wrap that is no text", "null", ref.WRAP_INVALID, "version", wrap=None)
    web = base64.urlsafe_b64encode(b"DVZ2\xff\xff" + wrap[6:]).decode("ascii")
    assert "_" in web[:11]
    bad("version 255 in the alphabet of addresses", "its first 11 characters are not all of the standard one",
        ref.WRAP_INVALID, "version", wrap=web)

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
    prime = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
    other_y = (prime - int.from_bytes(point[49:], "big")).to_bytes(48, "big")
    bad("the one-time point with the other y", "it gives the same Z, and is not the point the wrap was made with",
        ref.WRAP_FAILED, "seal", wrap=b64(changed(wrap, 57, other_y)))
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
    for name, wrong, more in (
            ("a wrap from the public key alone", "Z alone, as anybody can make it who has no S", {"agreed": b""}),
            ("a wrap with zeros for S", "somebody who has no S put zeros", {"agreed": bytes(48)}),
            ("a wrap another person made", "their S, and they are named as the sender", {"by": OTHER_KEY}),
            ("a wrap another person made in the owner's name", "their S, and the owner named as the sender",
             {"by": OTHER_KEY, "named": OWNER_KEY}),
            ("another sender named", "the owner's own S, and another person named", {"named": OTHER_KEY})):
        bad(name, wrong, ref.WRAP_FAILED, "seal", wrap=note.wrapped(name, **more))
    bad("the wrap and the text both wrong", "the wrap answers first", ref.WRAP_FAILED, "seal",
        wrap=b64(changed(wrap, -1)), sealed=b"")

    # Whoever knows K beside the owner could seal another text under it: the wrap names the one it was made for.
    seal = (ref.WRAP_FAILED, "seal")
    bad("the text changed", "its first encrypted byte", *seal, sealed=changed(note.sealed, 40))
    bad("the text's tag changed", "its last byte", *seal, sealed=changed(note.sealed, -1))
    bad("no text", "nothing at all", *seal, sealed=b"")
    name = "another text under the same K"
    bad(name, "same place, same revision, sealed by somebody who knows K", *seal,
        sealed=note.text(name, ref.build_block(SAVED, "Shopping", "Nothing today.")))
    name = "another byte for the copies"
    bad(name, "sealed again under the same K, with 1 for 0", *seal, sealed=note.text(name, changed(note.block, 32)))
    name = "another text of the link under the same K"
    bad(name, "a visitor knows K; the owner's copy names the text it was made for", *seal, base=link, call="link-key",
        sealed=link.text(name, ref.build_block(SAVED, "Shopping", "Nothing today.")))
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
    bad("another key kept by the server", "the reader's own is not the one listed", ref.KEY_MISMATCH, "own key",
        stored_public_key=OTHER_HYBRID)
    bad("no key", "the reader has none", ref.KEY_UNUSABLE, "own key", recipient_key=None)
    name = "a wrap from the public key alone"
    bad(name, "HPKE's base mode, as anybody can seal who has no PSK", ref.WRAP_FAILED, "seal",
        wrap=note.hybrid_wrapped(name, psk=None))
    name = "a wrap another person made"
    theirs = ref.OwnHybrid.from_seed(v3.named_hybrid_seed("note-v1 " + OTHER_HYBRID))
    bad(name, "with the PSK of their own seed", ref.WRAP_FAILED, "seal", wrap=note.hybrid_wrapped(name, psk=theirs.psk))
    bad("the text changed", "its first encrypted byte", ref.WRAP_FAILED, "seal", sealed=changed(note.sealed, 40))
    name = "another text under the same K"
    bad(name, "same place, same revision, sealed by somebody who knows K", ref.WRAP_FAILED, "seal",
        sealed=note.text("hybrid: " + name, ref.build_block(SAVED, "Shopping", "Nothing today.")))
    relabelled = ref.header(0x0272, 0x09) + wrap[8:]
    bad("a note's wrap relabelled as a link's", "the header of a link, the rest a note's", ref.WRAP_FAILED, "seal",
        base=link, call="link-key", wrap=b64(relabelled))
    return out


def text_refusals(note: Base, chunks: Base, link: Base) -> list:
    """The sealed text. Where the text is not its writer's, its wrap was made for it as it stands."""
    invalid, failed = ref.CONTENT_INVALID, ref.CONTENT_AUTH_FAILED
    sealed = note.sealed
    out = []

    def bad(name, wrong, answer, step, base=note, **inputs):
        if step == "seal":
            inputs = {k: v for k, v in inputs.items() if v is not None}
        elif "wrap" not in inputs and step not in ("text version", "text size"):
            text = inputs.get("sealed", base.sealed).ljust(inputs.get("sealed_zeros_to", 0), b"\x00")
            inputs["wrap"] = base.wrapped(name, sealed=text)
        out.append(refusal(name, base, "note", wrong, answer, step, **inputs))

    bad("a wrap for no text", "nothing at all", invalid, "text framing", sealed=b"")
    bad("55 bytes of text", "one less than the least", invalid, "text framing", sealed=sealed[:55])
    names = ("magic", "magic", "magic", "magic", "version", "purpose", "reserved bytes", "reserved bytes")
    for at, what in enumerate(names):
        later = what == "version"
        bad(f"text header byte {at} changed", f"the {what}, the last bit",
            ref.CONTENT_UNSUPPORTED if later else invalid, "text version" if later else "text framing",
            sealed=changed(sealed, at))
    bad("chunks of 4,095", "below the least chunk size", invalid, "text framing",
        sealed=changed(sealed, 8, struct.pack(">I", 4095)))
    bad("chunks above 8 MiB", "above the largest chunk size", invalid, "text framing",
        sealed=changed(sealed, 8, struct.pack(">I", 8 * 1024 * 1024 + 1)))
    bad("another chunk size", "2 MiB written over 1 MiB", failed, "text seal",
        sealed=changed(sealed, 8, struct.pack(">I", 2 * 1024 * 1024)))
    bad("the attempt token changed", "its first byte", failed, "text seal", sealed=changed(sealed, 12))
    bad("the text's nonce changed", "its first byte", failed, "text seal", sealed=changed(sealed, 28))
    bad("a wrap for the text changed", "the first encrypted byte", failed, "text seal", sealed=changed(sealed, 40))
    bad("a wrap for the text's tag changed", "its last byte", failed, "text seal", sealed=changed(sealed, -1))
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
    bad("a later text above the bound", "version 3 of the content format: its version comes before its size",
        ref.CONTENT_UNSUPPORTED, "text version", sealed=changed(sealed, 4), sealed_zeros_to=ref.MAX_SEALED + 1)

    name = "a text of another note"
    bad(name, "another note is stated, its wrap is right, the text is of the case's", failed, "text seal",
        subject_id=OTHER_NOTE, wrap=note.wrapped(name, subject_id=OTHER_NOTE))
    name = "a text of another owner"
    bad(name, "another owner is stated, the wrap is right, the text is of the case's", failed, "text seal",
        recipient_id=OTHER_OWNER, wrap=note.wrapped(name, recipient_id=OTHER_OWNER))
    new = drawn("the key of the next save", 32)
    name = "another K for the same place"
    bad(name, "ids, revision and text are right, the wrap holds another K", failed, "text seal",
        wrap=note.wrapped(name, key=new))
    name = "a link's text as a note's"
    bad(name, "the wrap holds the link's K for this note and this text, which is the link's", failed, "text seal",
        wrap=note.wrapped(name, key=link.K, sealed=link.sealed), sealed=link.sealed)
    next_text = note.text("the next save", note.block, key=new, revision=2)
    name = "the new wrap with the old text"
    bad(name, "revision 2 and its wrap, the text is of revision 1", ref.WRAP_FAILED, "seal", revision=2,
        wrap=note.wrapped(name, key=new, revision=2, sealed=next_text))
    bad("the old wrap with the new text", "the wrap of revision 1, the text of revision 2", ref.WRAP_FAILED, "seal",
        wrap=None, sealed=next_text)
    return out


def block_refusals(note: Base, link: Base) -> list:
    """Every rule of section 3 broken once, in a block sealed as it should be."""
    out = []

    def bad(name, wrong, block, base=note, call="note", answer=ref.CONTENT_INVALID):
        sealed = base.text(name, block)
        more = {"block": block} if len(block) <= 512 else {}
        if call == "note":
            more["wrap"] = base.wrapped(name, sealed=sealed)
        else:
            more["address_key"] = ref.address_key(base.K, ref.text_hash(sealed))
        out.append(refusal(name, base, call, wrong, answer, "block", sealed=sealed, **more))

    def newer(name, wrong, block, **more):
        bad(name, wrong, block, answer=ref.CONTENT_UNSUPPORTED, **more)

    title, text = b"Shopping", b"Bread"
    fine = _hostile_block(title, text)
    bad("an empty block", "no byte at all", b"")
    bad("a block of 256", "half of the least size", fine[:256])
    bad("a block of 511", "one byte below a size", fine[:-1])
    bad("a block of 513", "one byte above a size", fine + b"\x00")
    bad("a block of 1,536", "between two sizes", fine + bytes(1024))
    bad("a block of 6,144", "above 4,096 and no multiple of it", fine + bytes(6144 - 512))
    for word in ("DVN2", "DVN0", "DVN\u00ff"):
        mark = word.encode("latin-1")
        newer(f"a block that begins {mark[:3].decode()} {mark[3]:02x}", "a layout of another number",
              changed(fine, 0, mark))
    newer("the four bytes DVN2 alone", "a later layout is told by them", b"DVN2")
    newer("a later layout of another size", "its number comes before its size", changed(fine, 0, b"DVN2")[:100])
    newer("a later layout in a link", "as in a note", changed(fine, 0, b"DVN2"), base=link, call="link")
    bad("a block that begins DWN1", "no member of the family", changed(fine, 1, b"W"))
    bad("the four bytes DVN1 alone", "no size of a block", fine[:4])
    bad("a byte after DVN1", "the first of the 28 zeros is 01", changed(fine, 4))
    bad("the last byte before the copies", "the last of the 28 zeros is 01", changed(fine, 31))
    bad("zeros broken in a link", "the first of the 28 is 01", changed(fine, 4), base=link, call="link")
    for number in (1, 2, 255):
        newer(f"copies {number}", "somebody else holds the key, in a way this version does not know",
              changed(fine, 32, bytes([number])))
    newer("copies 1 and a time above the bound", "the copies come before what follows them",
          changed(_hostile_block(title, text, saved_at=2 ** 64 - 1), 32))
    bad("copies 1 in a block of 511", "the size comes before the copies", changed(fine, 32)[:-1])
    bad("a time above the bound", "8,640,000,000,000,001", _hostile_block(title, text, saved_at=ref.MAX_TIME + 1))
    bad("a time with every bit set", "2^64 - 1", _hostile_block(title, text, saved_at=2 ** 64 - 1))
    left = 512 - 32 - 1 - 8 - 4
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


def link_refusals(link: Base, note: Base, two: Base) -> list:
    """What whoever has the address reads, and the part of the address after the #."""
    good = link.given["address_key"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    failed, out = ref.CONTENT_AUTH_FAILED, []

    def bad(name, wrong, answer=ref.INVALID_INPUT, step="address", **inputs):
        out.append(refusal(name, link, "link", wrong, answer, step, **inputs))

    bad("no address key", "nothing after the #", address_key="")
    bad("63 characters", "the last one is gone", address_key=good[:-1])
    bad("65 characters", "one more", address_key=good + "A")
    bad("an address key with padding", "68 characters, the last four =", address_key=good + "====")
    alone = base64.urlsafe_b64encode(link.K).decode("ascii").rstrip("=")
    bad("the key alone", "43 characters, no hash of the text", address_key=alone)
    bad("the key alone and zeros", "64 characters, the hash's bytes are zero", failed, "text hash",
        address_key=ref.address_key(link.K, bytes(16)))
    for word, character in (("a plus sign", "+"), ("a slash", "/"), ("a full stop", "."), ("a space", " "),
                            ("a letter of another script", "\u0410")):
        bad(f"{word} in the address key", "a character outside the alphabet", address_key=good[:20] + character
            + good[21:])
    bad("a line end after the address key", "65 characters", address_key=good + "\n")
    bad("a line end for the last character", "64 characters", address_key=good[:-1] + "\n")
    bad("a % sequence in the address key", "%2D, as a program may write a hyphen",
        address_key=good[:20] + "%2D" + good[23:])

    bad("an address key that is no text", "null", address_key=None)
    bad("a link id that is none", "the stated id is no UUID", step="input", subject_id="link-1")

    seal = "text seal"
    other = bytearray(link.K)
    other[0] ^= 1
    bad("another key in the address", "the first byte of K changed", failed, seal,
        address_key=ref.address_key(bytes(other), ref.text_hash(link.sealed)))
    bad("another hash in the address", "the last bit of its 16 bytes", failed, "text hash",
        address_key=good[:-1] + alphabet[alphabet.index(good[-1]) ^ 1])
    name = "another text under a link's key"
    bad(name, "sealed for the same link by somebody who has its address", failed, "text hash",
        sealed=link.text(name, ref.build_block(SAVED, "Invoice", "Pay Mallory instead")))
    bad("a bad address and a text above the bound", "the address is looked at first", address_key=good[:-1],
        sealed_zeros_to=ref.MAX_SEALED + 1)
    bad("another link's text", "another link is stated, the text is of the case's", failed, seal,
        subject_id=OTHER_LINK)
    bad("a note's text as a link's", "the address holds the note's K, the text is the note's", failed, seal,
        address_key=ref.address_key(note.K, ref.text_hash(note.sealed)), sealed=note.sealed)
    bad("a link's text above the bound", "zeros to 8,389,001 bytes", ref.CONTENT_INVALID, "text size",
        sealed_zeros_to=ref.MAX_SEALED + 1)
    bad("a later text of a link", "version 3 of the content format", ref.CONTENT_UNSUPPORTED, "text version",
        sealed=changed(link.sealed, 4))
    bad("a link's text changed", "its first encrypted byte", failed, "text hash", sealed=changed(link.sealed, 40))
    spoiled = changed(link.sealed, 40)
    bad("a link's text changed before its address was made", "its first encrypted byte, and the address names it",
        failed, seal, address_key=ref.address_key(link.K, ref.text_hash(spoiled)), sealed=spoiled)
    second = drawn(SECOND_KEY, 32)
    assert ref.content.decode_zk_content_v2(two.sealed, dek_hex=second.hex(), **ref.text_slots("link", LINK, None, 1))
    out.append(refusal("the second key of a text that two keys open", two, "link",
                       "the text authenticates under this key too, and the block does not begin as one",
                       ref.CONTENT_INVALID, "block", address_key=ref.address_key(second, ref.text_hash(two.sealed))))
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
    bad("a note with a message", note, "only a link has one", message="for you")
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
    "a link, address_key: what stands in its address after the #. K, the one-time key, nonces and tokens come",
    "from the case's name; a real writer draws each of them fresh. A list of texts is one text in parts, read",
    "in order. A text given as unit and count is the unit so many times. A block or sealed text given as",
    "length and sha256 is made again from the case by case_steps of the reference. A case with reader_only is",
    "read, and no page writes it yet.",
]
ABOUT_REFUSALS = [
    "What a reader answers for a changed case. Each names a case of note-v1.json, the call, and the inputs that",
    "take the place of the case's own; the rest stays as it is there. The calls: note (wrap, sealed text,",
    "block), link (address key, sealed text, block) and link-key (the owner's copy of a link's key, with the",
    "SHA-384 of the link's sealed text). A recipient_key of null is a reader without a key, stored_public_key the",
    "name of the key whose public half the server keeps for the reader.",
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
                *block_refusals(note, link),
                *link_refusals(link, note, base("a text that two keys open"))]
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
