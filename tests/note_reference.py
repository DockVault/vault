"""A test-only reference for notes encrypted in the browser.

``docs/design/vault-note-encryption-v1.md`` defines the format. This module is that document written as code, from
the document and the two it names (``vault-zk-envelope-v2.md`` for the sealed text and the P-384 wrap's
conventions, ``vault-zk-hybrid-wrap-v3.md`` for the hybrid wrap) and not from the browser's code, so the vectors in
``tests/fixtures/crypto/note-v1/`` are a second opinion on it. It imports no DockVault code, and nothing in ``app/``
imports it.

What an earlier reference already holds is used from there: the content format of version 2 and HKDF-SHA256
(``tests/crypto_reference_vectors.py``), and P-384 points, the hybrid key type, the context's fields and the HPKE key
schedule (``tests/hybrid_wrap_v3_reference.py``). What is new is here: the block (section 3), the wraps of version 4
(section 4), a whole note, a whole link, and the key in a link's address (section 6).

Every value a writer draws is an argument, so a vector can be made again byte for byte. A real writer draws each of
them fresh; ``fresh_wrap`` and ``fresh_text`` do.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_reference_vectors as content
import hybrid_wrap_v3_reference as v3


# ----------------------------------------------------------------------------------------------------------------
# 7. The answers, and the steps of a reader in their order
# ----------------------------------------------------------------------------------------------------------------

WRAP_UNSUPPORTED = "WRAP_UNSUPPORTED"
WRAP_INVALID = "WRAP_INVALID"
WRAP_FAILED = "WRAP_FAILED"
CONTENT_INVALID = "CONTENT_INVALID"
CONTENT_UNSUPPORTED = "CONTENT_UNSUPPORTED"
CONTENT_AUTH_FAILED = "CONTENT_AUTH_FAILED"
INVALID_INPUT = "INVALID_INPUT"
ANSWERS = (WRAP_UNSUPPORTED, WRAP_INVALID, WRAP_FAILED, CONTENT_INVALID, CONTENT_UNSUPPORTED,
           CONTENT_AUTH_FAILED, INVALID_INPUT)

WRAP_STEPS = ("version", "purpose", "suite", "length and spelling", "point", "context", "seal")
STEPS = ("address", *WRAP_STEPS, "text size", "text framing", "text seal", "block")

Refused = v3.Refused


# ----------------------------------------------------------------------------------------------------------------
# 3. The block
# ----------------------------------------------------------------------------------------------------------------

BLOCK_MAGIC = b"DVN1"
MAX_TIME = 8_640_000_000_000_000
SMALL_SIZES = (512, 1024, 2048, 4096)
SIZE_STEP = 4096
MAX_BLOCK = 8_388_608
BLOCK_FIXED = 4 + 8 + 3 * 4         # the bytes a block has with three empty fields


def is_block_size(size: int) -> bool:
    return size in SMALL_SIZES or (size > SIZE_STEP and size % SIZE_STEP == 0 and size <= MAX_BLOCK)


def smallest_size(length: int) -> int:
    """The smallest block that holds ``length`` bytes, or a refusal: a writer has no larger one to take."""
    for size in SMALL_SIZES:
        if length <= size:
            return size
    size = -(-length // SIZE_STEP) * SIZE_STEP
    if size > MAX_BLOCK:
        raise ValueError("the fields do not fit the largest block")
    return size


def build_block(saved_at: int, title: str, text: str, message: str = "", *, size: int | None = None) -> bytes:
    """The block a writer makes. Text with half of a surrogate pair is refused by the strict UTF-8 encoder.

    ``size`` makes a block larger than the smallest that holds the fields, as a later writer may."""
    if isinstance(saved_at, bool) or not isinstance(saved_at, int) or not 0 <= saved_at <= MAX_TIME:
        raise ValueError("a time is a whole number of milliseconds from 0 to the bound")
    out = BLOCK_MAGIC + struct.pack(">Q", saved_at)
    for value in (title, text, message):
        raw = value.encode("utf-8")
        out += struct.pack(">I", len(raw)) + raw
    smallest = smallest_size(len(out))
    if size is None:
        size = smallest
    if not is_block_size(size) or size < smallest:
        raise ValueError("not a size of a block that holds these fields")
    return out + bytes(size - len(out))


def parse_block(block: bytes, *, message_allowed: bool) -> dict:
    """The fields of a block, held to every rule of section 3; ValueError names the rule a block breaks."""
    if not is_block_size(len(block)):
        raise ValueError("not a size of a block")
    if block[:4] != BLOCK_MAGIC:
        raise ValueError("it does not begin with DVN1")
    saved_at, at = struct.unpack(">Q", block[4:12])[0], 12
    if saved_at > MAX_TIME:
        raise ValueError("the time is above the bound")
    fields = []
    for name in ("title", "text", "message"):
        if len(block) - at < 4:
            raise ValueError(f"the length of the {name} reaches past the end")
        length = struct.unpack(">I", block[at:at + 4])[0]
        at += 4
        if len(block) - at < length:
            raise ValueError(f"the {name} reaches past the end")
        fields.append(block[at:at + length])
        at += length
    if any(block[at:]):
        raise ValueError("a byte after the last field is not zero")
    # Python's strict decoder takes and refuses what a browser's fatal one does, and keeps a byte order mark.
    title, text, message = (raw.decode("utf-8", "strict") for raw in fields)
    if message and not message_allowed:
        raise ValueError("a note has no message")
    return {"saved_at": saved_at, "title": title, "text": text, "message": message}


# ----------------------------------------------------------------------------------------------------------------
# 4. The wraps
# ----------------------------------------------------------------------------------------------------------------

MAGIC = b"DVZ2"
VERSION = 4
HEADER_BYTES = 8
KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
SEALED_KEY_BYTES = KEY_BYTES + TAG_BYTES
P384_WRAP_BYTES = HEADER_BYTES + v3.P384_POINT_BYTES + NONCE_BYTES + SEALED_KEY_BYTES
HYBRID_WRAP_BYTES = HEADER_BYTES + v3.ENC_BYTES + SEALED_KEY_BYTES
MIN_REVISION = 1
MAX_REVISION = 2 ** 31 - 1
SALT = b"dockvault-zk-envelope-v2-salt-01"
RECIPIENT_USER = 0x01


@dataclass(frozen=True)
class Part:
    """One row of the tables of section 4, with the subject type and names that go with it."""

    kind: str
    purpose: int
    p384_suite: int
    p384_name: str
    hybrid_suite: int
    hybrid_name: str
    info_label: bytes
    hybrid_label: str
    subject_type: int
    max_revision: int


PARTS = {
    "note": Part("wrap-note", 0x08, 0x0261, "dv-wrap-note-p384-gcm-v4", 0x0262, "dv-wrap-note-mlkem1024-p384-v4",
                 b"dockvault-zk-note-key-v4", "dv-w4-note", 0x06, MAX_REVISION),
    "link": Part("wrap-notelink", 0x09, 0x0271, "dv-wrap-notelink-p384-gcm-v4", 0x0272,
                 "dv-wrap-notelink-mlkem1024-p384-v4", b"dockvault-zk-note-link-key-v4", "dv-w4-link", 0x02, 1),
}


def header(suite: int, purpose: int) -> bytes:
    return MAGIC + bytes([VERSION, purpose]) + struct.pack(">H", suite)


def revision_bytes(part: Part, revision: int) -> bytes:
    """A revision as the wraps and the sealed text bind it; a link's is 1, always."""
    if isinstance(revision, bool) or not isinstance(revision, int) or not MIN_REVISION <= revision <= part.max_revision:
        raise ValueError("a revision is a whole number from 1 to its bound")
    return struct.pack(">I", revision)


def p384_context(part: Part, subject_id: str, recipient_id: str, revision: int) -> bytes:
    """Section 4.1: an id given in another case is lowered first, as versions 2 and 3 do."""
    return (v3.uuid_text(subject_id) + b"\x00" + v3.uuid_text(recipient_id) + b"\x00"
            + revision_bytes(part, revision))


def hybrid_context(part: Part, subject_id: str, recipient_id: str, revision: int, public_key: bytes,
                   generation: int) -> bytes:
    """Section 4.2: version 3's ten fields, each after its two-byte length."""
    whole = v3._whole(generation, v3.MIN_GENERATION, v3.MAX_GENERATION, "a generation")
    return b"".join(v3.field(value) for value in (
        v3.check_label(part.hybrid_label),
        header(part.hybrid_suite, part.purpose),
        bytes([part.subject_type]),
        v3.uuid_text(subject_id),
        bytes([RECIPIENT_USER]),
        v3.uuid_text(recipient_id),
        struct.pack(">H", v3.KEY_SUITE_HYBRID),
        struct.pack(">I", whole),
        hashlib.sha384(public_key).digest(),
        revision_bytes(part, revision),
    ))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _check_key(key: bytes) -> bytes:
    if len(key) != KEY_BYTES:
        raise ValueError("K is 32 bytes")
    return key


def seal_p384(part_name: str, key: bytes, public_key: bytes, subject_id: str, recipient_id: str, revision: int, *,
              one_time_scalar: bytes, nonce: bytes) -> dict:
    """The P-384 wrap of section 4.1 and every value on the way to it."""
    part = PARTS[part_name]
    if len(nonce) != NONCE_BYTES:
        raise ValueError("a nonce is 12 bytes")
    head = header(part.p384_suite, part.purpose)
    context = p384_context(part, subject_id, recipient_id, revision)
    one_time = v3.p384_private(one_time_scalar)
    point = v3.p384_point(one_time.public_key())
    z = one_time.exchange(ec.ECDH(), v3.check_point(public_key))
    info = part.info_label + b"\x00" + context
    wrap_key = content._hkdf(z, salt=SALT, info=info)
    aad = head + context
    sealed = AESGCM(wrap_key).encrypt(nonce, _check_key(key), aad)
    return {"header": head, "context": context, "info": info, "aad": aad, "one_time_point": point, "z": z,
            "wrap_key": wrap_key, "sealed_key": sealed, "wrap": head + point + nonce + sealed}


def seal_hybrid(part_name: str, key: bytes, public_key: bytes, subject_id: str, recipient_id: str, revision: int, *,
                generation: int, kem: dict) -> dict:
    """The hybrid wrap of section 4.2 and every value on the way to it. ``kem`` is an encapsulation to the
    recipient's key: its output ``enc`` and its ``shared_secret``. Version 3's body has no associated data."""
    part = PARTS[part_name]
    v3.check_public_key(public_key)
    head = header(part.hybrid_suite, part.purpose)
    context = hybrid_context(part, subject_id, recipient_id, revision, public_key, generation)
    info = v3.info_for(part.hybrid_label, context)
    schedule = v3.key_schedule(kem["shared_secret"], info)
    sealed = AESGCM(schedule["key"]).encrypt(schedule["base_nonce"], _check_key(key), b"")
    return {"header": head, "context": context, "context_sha384": hashlib.sha384(context).digest(), "info": info,
            "aad": b"", "kem_output": kem["enc"], "shared_secret": kem["shared_secret"],
            "wrap_key": schedule["key"], "base_nonce": schedule["base_nonce"], "sealed_key": sealed,
            "wrap": head + kem["enc"] + sealed}


def fresh_wrap(part_name: str, key: bytes, public_key: bytes, subject_id: str, recipient_id: str, revision: int, *,
               generation: int | None = None) -> str:
    """A wrap as a writer makes one, everything drawn fresh, in its stored spelling: P-384 for a 97-byte key,
    hybrid for one with a generation."""
    if generation is None:
        one_time = ec.generate_private_key(ec.SECP384R1()).private_numbers().private_value
        made = seal_p384(part_name, key, public_key, subject_id, recipient_id, revision,
                         one_time_scalar=one_time.to_bytes(v3.P384_SCALAR_BYTES, "big"),
                         nonce=os.urandom(NONCE_BYTES))
    else:
        made = seal_hybrid(part_name, key, public_key, subject_id, recipient_id, revision, generation=generation,
                           kem=v3.encapsulate(public_key))
    return b64(made["wrap"])


_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def _first_bytes(text: str) -> bytes:
    """The bytes the first 12 characters give, decoded alone: the version is judged before the rest is read."""
    first = text[:12]
    if not _BASE64.fullmatch(first):
        return b""
    return base64.b64decode(first)


def decode_wrap(text: str) -> bytes:
    """Base64 with padding in its one spelling, or ValueError."""
    if not _BASE64.fullmatch(text):
        raise ValueError("not base64 with padding")
    raw = base64.b64decode(text)
    if b64(raw) != text:
        raise ValueError("a spare bit is set")
    return raw


def open_wrap(part_name: str, suite: int, text: str, subject_id: str, recipient_id: str, revision: int, own_key, *,
              generation: int | None = None) -> bytes:
    """K, from a wrap in its stored spelling, in the order of section 7.

    ``part_name``, ``suite`` and the three bound values are the caller's own. ``own_key`` is the reader's private
    key: the 48-byte P-384 scalar for the P-384 suites, a ``HybridKey`` with its ``generation`` for the hybrid ones."""
    part = PARTS[part_name]
    head = _first_bytes(text)
    # A payload shorter than the header is no member of the family, so it has no version to be later.
    if len(head) < HEADER_BYTES or head[:4] != MAGIC:
        raise Refused(WRAP_INVALID, "version", "not a wrap of this family")
    if head[4] > VERSION:
        raise Refused(WRAP_UNSUPPORTED, "version", "a later version")
    if head[4] != VERSION:
        raise Refused(WRAP_INVALID, "version", "an earlier version")
    if head[5] != part.purpose:
        raise Refused(WRAP_INVALID, "purpose", "not the purpose the caller stated")
    if struct.unpack(">H", head[6:8])[0] != suite:
        raise Refused(WRAP_INVALID, "suite", "not the suite the caller stated")
    if suite not in (part.p384_suite, part.hybrid_suite):
        if v3.implemented_elsewhere(suite):
            raise Refused(WRAP_INVALID, "suite", "not a suite of this kind")
        raise Refused(WRAP_UNSUPPORTED, "suite", "a suite this build does not have")
    hybrid = suite == part.hybrid_suite
    try:
        blob = decode_wrap(text)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "length and spelling", str(exc)) from exc
    if len(blob) != (HYBRID_WRAP_BYTES if hybrid else P384_WRAP_BYTES):
        raise Refused(WRAP_INVALID, "length and spelling", "not the length of this suite")
    body = blob[HEADER_BYTES:]
    point = body[v3.MLKEM1024_CT_BYTES:v3.ENC_BYTES] if hybrid else body[:v3.P384_POINT_BYTES]
    try:
        one_time = v3.check_point(point)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "point", "not an uncompressed point on P-384") from exc
    try:
        if hybrid:
            context = hybrid_context(part, subject_id, recipient_id, revision, own_key.public_key, generation)
        else:
            context = p384_context(part, subject_id, recipient_id, revision)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "context", str(exc)) from exc
    try:
        if hybrid:
            kem = v3.decapsulate(own_key, body[:v3.ENC_BYTES])
            schedule = v3.key_schedule(kem["shared_secret"], v3.info_for(part.hybrid_label, context))
            return AESGCM(schedule["key"]).decrypt(schedule["base_nonce"], body[v3.ENC_BYTES:], b"")
        z = v3.p384_private(own_key).exchange(ec.ECDH(), one_time)
        wrap_key = content._hkdf(z, salt=SALT, info=part.info_label + b"\x00" + context)
        nonce, sealed = body[len(point):len(point) + NONCE_BYTES], body[len(point) + NONCE_BYTES:]
        return AESGCM(wrap_key).decrypt(nonce, sealed, header(suite, part.purpose) + context)
    except InvalidTag as exc:
        raise Refused(WRAP_FAILED, "seal", "it does not open") from exc


# ----------------------------------------------------------------------------------------------------------------
# 5. The sealed text
# ----------------------------------------------------------------------------------------------------------------

CHUNK_SIZE = 1_048_576
MAX_SEALED = 8_389_000


def text_slots(part_name: str, subject_id: str, recipient_id: str | None, revision: int) -> dict:
    """What stands in the content format's three slots: a link's own id is in two of them."""
    revision_bytes(PARTS[part_name], revision)
    first = subject_id if part_name == "link" else recipient_id
    return {"vault_id": v3.uuid_text(first).decode("ascii"), "object_id": v3.uuid_text(subject_id).decode("ascii"),
            "dek_epoch": revision}


def chunk_count(length: int, chunk_size: int = CHUNK_SIZE) -> int:
    return max(1, -(-length // chunk_size))


def seal_text(part_name: str, key: bytes, block: bytes, subject_id: str, recipient_id: str | None, revision: int, *,
              token: bytes, nonces: list, chunk_size: int = CHUNK_SIZE) -> dict:
    """The sealed text and every value on the way to it. ``token`` is the format's attempt token, ``nonces`` one
    for each chunk. The writer's chunk size is 1 MiB; another one is for a vector of what a reader takes."""
    slots = text_slots(part_name, subject_id, recipient_id, revision)
    sealed = content.encode_zk_content_v2({"inputs": {
        "dek_hex": _check_key(key).hex(), "blob_id_hex": token.hex(), "chunk_size": chunk_size, **slots,
        "plaintext_b64": b64(block), "nonces_hex": [n.hex() for n in nonces]}})
    head = sealed[:content.V2_CONTENT_HEADER]
    context = content._v2_content_context(slots["vault_id"], slots["object_id"], revision)
    info = content.V2_INFO_CONTENT + b"\x00" + context + b"\x00" + token
    count = chunk_count(len(block), chunk_size)
    return {"header": head, "context": context, "info": info, "text_key": content._hkdf(key, salt=SALT, info=info),
            "aads": [content._v2_content_aad(head, context, i, i == count - 1, count, len(block))
                     for i in range(count)],
            "sealed": sealed}


def fresh_text(part_name: str, key: bytes, block: bytes, subject_id: str, recipient_id: str | None,
               revision: int) -> bytes:
    """A sealed text as a writer makes one, its token and nonces drawn fresh."""
    nonces = [os.urandom(NONCE_BYTES) for _ in range(chunk_count(len(block)))]
    return seal_text(part_name, key, block, subject_id, recipient_id, revision, token=os.urandom(16),
                     nonces=nonces)["sealed"]


def open_text(part_name: str, key: bytes, sealed: bytes, subject_id: str, recipient_id: str | None,
              revision: int) -> dict:
    """The fields of a sealed text: its size, its framing, its seal, then its block."""
    if len(sealed) > MAX_SEALED:
        raise Refused(CONTENT_INVALID, "text size", "above the bound")
    if len(sealed) >= HEADER_BYTES and sealed[:4] == MAGIC and sealed[4] > content.V2_VERSION:
        raise Refused(CONTENT_UNSUPPORTED, "text framing", "a later version of the content format")
    slots = text_slots(part_name, subject_id, recipient_id, revision)
    try:
        block = content.decode_zk_content_v2(sealed, dek_hex=_check_key(key).hex(), **slots)
    except InvalidTag as exc:
        raise Refused(CONTENT_AUTH_FAILED, "text seal", "it does not open") from exc
    except ValueError as exc:
        raise Refused(CONTENT_INVALID, "text framing", str(exc)) from exc
    try:
        return parse_block(block, message_allowed=part_name == "link")
    except ValueError as exc:
        raise Refused(CONTENT_INVALID, "block", str(exc)) from exc


# ----------------------------------------------------------------------------------------------------------------
# 6. The key in a link's address
# ----------------------------------------------------------------------------------------------------------------

ADDRESS_KEY_CHARS = 43
_ADDRESS_KEY = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


def address_key(key: bytes) -> str:
    return base64.urlsafe_b64encode(_check_key(key)).decode("ascii").rstrip("=")


def read_address_key(text: str) -> bytes:
    """K, from the part of a link's address after the ``#``, in its one spelling."""
    if not _ADDRESS_KEY.fullmatch(text):
        raise Refused(INVALID_INPUT, "address", "not 43 characters in the one spelling")
    return base64.urlsafe_b64decode(text + "=")


# ----------------------------------------------------------------------------------------------------------------
# A whole note, a whole link
# ----------------------------------------------------------------------------------------------------------------

def open_note(suite: int, wrap: str, sealed: bytes, note_id: str, owner_id: str, revision: int, own_key, *,
              generation: int | None = None) -> dict:
    """A note's fields: the wrap, then the sealed text, then the block. All of it, or a refusal."""
    key = open_wrap("note", suite, wrap, note_id, owner_id, revision, own_key, generation=generation)
    return open_text("note", key, sealed, note_id, owner_id, revision)


def open_link(address: str, sealed: bytes, link_id: str) -> dict:
    """What whoever has a link's address reads."""
    return open_text("link", read_address_key(address), sealed, link_id, None, 1)


def open_link_key(suite: int, wrap: str, link_id: str, owner_id: str, revision: int, own_key, *,
                  generation: int | None = None) -> str:
    """The address key of a link, from the copy its owner keeps."""
    return address_key(open_wrap("link", suite, wrap, link_id, owner_id, revision, own_key, generation=generation))


# ----------------------------------------------------------------------------------------------------------------
# The vector files, read as calls
# ----------------------------------------------------------------------------------------------------------------

def joined(value) -> str:
    """A text of a vector file: as it stands, in parts read in order, or one unit so many times."""
    if isinstance(value, dict):
        return value["unit"] * value["count"]
    return "".join(value) if isinstance(value, list) else value


def unhex(value) -> bytes:
    return bytes.fromhex(joined(value))


def file_keys(keys: list) -> dict:
    """The private keys of the vector file, by name, as ``open_wrap`` takes them."""
    return {k["name"]: v3.HybridKey.from_seed(unhex(k["seed"])) if k["type"] == "hybrid" else unhex(k["scalar"])
            for k in keys}


def case_steps(case: dict, keys: list) -> dict:
    """A case made again from its content and its drawn values: the block, the wrap's steps, the text's steps. It
    is how the bytes of a case that is stored by its SHA-256 alone are had."""
    import pq_registration_reference as fixed_kem

    given, drawn, part = case["inputs"], case["drawn"], case["part"]
    fields = {name: joined(case["content"][name]) for name in ("title", "text", "message")}
    block = build_block(case["content"]["saved_at"], **fields, size=case["block_size"])
    (public,) = [unhex(k["public_key"]) for k in keys if k["name"] == given["recipient_key"]]
    ids = (given["subject_id"], given["recipient_id"], given["revision"])
    key = unhex(drawn["K"])
    if "recipient_generation" in given:
        kem = fixed_kem.kem_output(public, unhex(drawn["mlkem_message"]), unhex(drawn["one_time_scalar"]))
        wrap = seal_hybrid(part, key, public, *ids, generation=given["recipient_generation"], kem=kem)
        wrap.update(ss_pq=kem["ss_pq"], ss_t=kem["ss_t"])
    else:
        wrap = seal_p384(part, key, public, *ids, one_time_scalar=unhex(drawn["one_time_scalar"]),
                         nonce=unhex(drawn["wrap_nonce"]))
    text = seal_text(part, key, block, *ids, token=unhex(drawn["attempt_token"]),
                     nonces=[unhex(n) for n in drawn["chunk_nonces"]], chunk_size=case["chunk_size"])
    return {"block": block, "wrap": wrap, "text": text}


def call(name: str, given: dict, keys: dict):
    """One call of a reader with the inputs of a vector: ``note``, ``link`` or ``link-key``. ``given`` holds the
    sealed text as bytes under ``sealed`` where the call reads one."""
    if name == "link":
        return open_link(joined(given["address_key"]), given["sealed"], given["subject_id"])
    wrap_args = (int(given["suite"], 16), joined(given["wrap"]))
    ids = (given["subject_id"], given["recipient_id"], given["revision"], keys[given["recipient_key"]])
    generation = given.get("recipient_generation")
    if name == "link-key":
        return open_link_key(*wrap_args, *ids, generation=generation)
    return open_note(*wrap_args, given["sealed"], *ids, generation=generation)
