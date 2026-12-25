"""A test-only reference for notes encrypted in the browser.

``docs/design/vault-note-encryption-v1.md`` defines the format. This module is that document written as code, from
the document and the two it names (``vault-zk-envelope-v2.md`` for the sealed text and the P-384 wrap's
conventions, ``vault-zk-hybrid-wrap-v3.md`` for the hybrid wrap) and not from the browser's code, so the vectors in
``tests/fixtures/crypto/note-v1/`` are a second opinion on it. It imports no DockVault code, and nothing in ``app/``
imports it.

What an earlier reference already holds is used from there: the content format of version 2 and HKDF-SHA256
(``tests/crypto_reference_vectors.py``), and P-384 points, the hybrid key type, the context's fields and HKDF-SHA384
with HPKE's labels (``tests/hybrid_wrap_v3_reference.py``). What is new is here: the block (section 3), the wraps of
version 4 with HPKE's key schedule in PSK mode (section 4), a whole note, a whole link, and the key in a link's address
(section 6).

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
KEY_UNUSABLE = "KEY_UNUSABLE"
KEY_MISMATCH = "KEY_MISMATCH"
ANSWERS = (WRAP_UNSUPPORTED, WRAP_INVALID, WRAP_FAILED, CONTENT_INVALID, CONTENT_UNSUPPORTED,
           CONTENT_AUTH_FAILED, INVALID_INPUT, KEY_UNUSABLE, KEY_MISMATCH)

STEPS = ("address", "input", "own key", "version", "purpose", "suite", "length and spelling", "text version",
         "text size", "text hash", "point", "context", "seal", "text framing", "text seal", "block")

Refused = v3.Refused


# ----------------------------------------------------------------------------------------------------------------
# 3. The block
# ----------------------------------------------------------------------------------------------------------------

BLOCK_START = b"DVN1" + bytes(28)
NO_COPIES = 0
MAX_TIME = 8_640_000_000_000_000
SMALL_SIZES = (512, 1024, 2048, 4096)
SIZE_STEP = 4096
MAX_BLOCK = 8_388_608
BLOCK_FIXED = 32 + 1 + 8 + 3 * 4    # the bytes a block has with three empty fields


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
    out = BLOCK_START + bytes([NO_COPIES]) + struct.pack(">Q", saved_at)
    for value in (title, text, message):
        raw = value.encode("utf-8")
        out += struct.pack(">I", len(raw)) + raw
    smallest = smallest_size(len(out))
    if size is None:
        size = smallest
    if not is_block_size(size) or size < smallest:
        raise ValueError("not a size of a block that holds these fields")
    return out + bytes(size - len(out))


class NewerBlock(Exception):
    """A block of a layout this version does not know: intact as far as anybody here can tell."""


def parse_block(block: bytes, *, message_allowed: bool) -> dict:
    """The fields of a block, held to every rule of section 3; ValueError names the rule a block breaks."""
    if block[:3] == BLOCK_START[:3] and block[3:4] not in (b"", BLOCK_START[3:4]):
        raise NewerBlock("a later layout")
    if not is_block_size(len(block)):
        raise ValueError("not a size of a block")
    if block[:4] != BLOCK_START[:4]:
        raise ValueError("it does not begin with DVN1")
    if block[4:32] != BLOCK_START[4:]:
        raise ValueError("a byte after DVN1 is not zero")
    if block[32] != NO_COPIES:
        raise NewerBlock("a copy of the key is held in a way this version does not know")
    saved_at, at = struct.unpack(">Q", block[33:41])[0], 41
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
TEXT_HASH_BYTES = 48
PSK_INFO = b"dockvault-zk-self-psk-v4"
PSK_ID = b"dv-w4-self"
PSK_BYTES = 48
MODE_PSK = 0x01
RECIPIENT_USER = 0x01


@dataclass(frozen=True)
class Part:
    """One row of the tables of section 4, with the subject type and names that go with it."""

    kind: str
    purpose: int
    p384_suite: int
    p384_name: str
    hybrid_suite: int | None
    hybrid_name: str | None
    info_label: bytes
    hybrid_label: str | None
    subject_type: int
    max_revision: int


PARTS = {
    "note": Part("wrap-note", 0x08, 0x0261, "dv-wrap-note-p384-gcm-v4", 0x0262, "dv-wrap-note-mlkem1024-p384-v4",
                 b"dockvault-zk-note-key-v4", "dv-w4-note", 0x06, MAX_REVISION),
    "link": Part("wrap-notelink", 0x09, 0x0271, "dv-wrap-notelink-p384-gcm-v4", 0x0272,
                 "dv-wrap-notelink-mlkem1024-p384-v4", b"dockvault-zk-note-link-key-v4", "dv-w4-link", 0x02, 1),
}
# Section 4.4: a copy sent to a person. Its text is a note's, with the recipient as the owner. It has no hybrid form.
COPY = Part("wrap-notecopy", 0x0F, 0x02C1, "dv-wrap-notecopy-p384-gcm-v4", None, None,
            b"dockvault-zk-note-copy-key-v4", None, 0x06, MAX_REVISION)


def _part(name: str) -> Part:
    return COPY if name == "copy" else PARTS[name]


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


def text_hash(sealed: bytes) -> bytes:
    """The SHA-384 of the whole sealed text, which every wrap of its key is bound to."""
    return hashlib.sha384(sealed).digest()


def _check_text_hash(value: bytes) -> bytes:
    if len(value) != TEXT_HASH_BYTES:
        raise ValueError("a SHA-384 is 48 bytes")
    return value


def hybrid_context(part: Part, subject_id: str, recipient_id: str, revision: int, public_key: bytes,
                   generation: int, sealed_hash: bytes) -> bytes:
    """Section 4.2: version 3's ten fields and the hash of the sealed text, each after its two-byte length."""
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
        _check_text_hash(sealed_hash),
    ))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _check_key(key: bytes) -> bytes:
    if len(key) != KEY_BYTES:
        raise ValueError("K is 32 bytes")
    return key


def own_agreement(own_key) -> bytes:
    """What only the holder of a P-384 key can work out: the ECDH of the key with itself, for a wrap to oneself."""
    private = v3.p384_private(own_key)
    return private.exchange(ec.ECDH(), private.public_key())


def own_psk(own_key: v3.HybridKey, seed: bytes) -> bytes:
    """The same for a hybrid key: HKDF-SHA384 of its 32-byte seed."""
    if v3.HybridKey.from_seed(seed).public_key != own_key.public_key:
        raise ValueError("not the seed of this key")
    return v3.hkdf_expand(v3.hkdf_extract(b"", seed), PSK_INFO, PSK_BYTES)


def p384_info(part: Part, context: bytes, point: bytes, recipient: bytes, sender: bytes, sealed_hash: bytes) -> bytes:
    """Section 4.1: the label and its zero, then parts of one length each."""
    return part.info_label + b"\x00" + context + point + recipient + sender + _check_text_hash(sealed_hash)


def p384_wrap_key(z: bytes, s: bytes, info: bytes) -> bytes:
    return v3.hkdf_expand(v3.hkdf_extract(SALT, z + s), info, KEY_BYTES)


def seal_p384(part_name: str, key: bytes, own_key: bytes, subject_id: str, recipient_id: str, revision: int,
              sealed_hash: bytes, *, one_time_scalar: bytes, nonce: bytes, recipient_key: bytes | None = None,
              agreed: bytes | None = None, named_sender: bytes | None = None) -> dict:
    """The P-384 wrap of section 4.1 and every value on the way to it. The sender is the recipient, but for a copy: that
    one is for the holder of ``recipient_key``.

    The last three arguments make for a note or a link what no honest writer does, for the refusals: a wrap to
    ``recipient_key`` by somebody else, one with another ``agreed`` in the place of S, or one that names another
    sender. The last two do so for a copy too."""
    part = _part(part_name)
    if len(nonce) != NONCE_BYTES:
        raise ValueError("a nonce is 12 bytes")
    head = header(part.p384_suite, part.purpose)
    context = p384_context(part, subject_id, recipient_id, revision)
    sender = v3.p384_point(v3.p384_private(own_key).public_key())
    recipient = sender if recipient_key is None else recipient_key
    one_time = v3.p384_private(one_time_scalar)
    point = v3.p384_point(one_time.public_key())
    z = one_time.exchange(ec.ECDH(), v3.check_point(recipient))
    s = v3.p384_private(own_key).exchange(ec.ECDH(), v3.check_point(recipient)) if agreed is None else agreed
    info = p384_info(part, context, point, recipient, sender if named_sender is None else named_sender, sealed_hash)
    wrap_key = p384_wrap_key(z, s, info)
    aad = head + context
    sealed = AESGCM(wrap_key).encrypt(nonce, _check_key(key), aad)
    return {"header": head, "context": context, "one_time_point": point, "recipient": recipient,
            "text_sha384": sealed_hash, "info": info, "aad": aad, "z": z, "s": s, "wrap_key": wrap_key,
            "sealed_key": sealed, "wrap": head + point + nonce + sealed}


def key_schedule_psk(shared_secret: bytes, info_bytes: bytes, psk: bytes) -> dict:
    """RFC 9180 section 5.1, PSK mode: the AEAD key and nonce of the one message a wrap seals."""
    context = (bytes([MODE_PSK]) + v3.labeled_extract(b"", v3.LABEL_PSK_ID_HASH, PSK_ID)
               + v3.labeled_extract(b"", v3.LABEL_INFO_HASH, info_bytes))
    secret = v3.labeled_extract(shared_secret, v3.LABEL_SECRET, psk)
    return {"key": v3.labeled_expand(secret, v3.LABEL_KEY, context, v3.NK),
            "base_nonce": v3.labeled_expand(secret, v3.LABEL_BASE_NONCE, context, v3.NN)}


def seal_hybrid(part_name: str, key: bytes, public_key: bytes, subject_id: str, recipient_id: str, revision: int,
                sealed_hash: bytes, *, generation: int, kem: dict, psk: bytes | None) -> dict:
    """The hybrid wrap of section 4.2 and every value on the way to it. ``kem`` is an encapsulation to the
    recipient's key: its output ``enc`` and its ``shared_secret``. No ``psk`` makes what somebody without the seed
    can: a wrap in HPKE's base mode, for the refusals. Version 3's body has no associated data."""
    part = PARTS[part_name]
    v3.check_public_key(public_key)
    head = header(part.hybrid_suite, part.purpose)
    context = hybrid_context(part, subject_id, recipient_id, revision, public_key, generation, sealed_hash)
    info = v3.info_for(part.hybrid_label, context)
    schedule = (v3.key_schedule(kem["shared_secret"], info) if psk is None
                else key_schedule_psk(kem["shared_secret"], info, psk))
    sealed = AESGCM(schedule["key"]).encrypt(schedule["base_nonce"], _check_key(key), b"")
    return {"header": head, "context": context, "context_sha384": hashlib.sha384(context).digest(),
            "text_sha384": sealed_hash, "info": info, "aad": b"", "kem_output": kem["enc"],
            "shared_secret": kem["shared_secret"], "psk": psk or b"", "wrap_key": schedule["key"],
            "base_nonce": schedule["base_nonce"], "sealed_key": sealed, "wrap": head + kem["enc"] + sealed}


@dataclass(frozen=True)
class OwnHybrid:
    """A reader's hybrid key: its two halves, and the seed they come from, which the PSK is made of."""

    key: v3.HybridKey
    seed: bytes

    @classmethod
    def from_seed(cls, seed: bytes) -> OwnHybrid:
        return cls(v3.HybridKey.from_seed(seed), seed)

    @property
    def public_key(self) -> bytes:
        return self.key.public_key

    @property
    def psk(self) -> bytes:
        return own_psk(self.key, self.seed)


def fresh_wrap(part_name: str, key: bytes, own_key, subject_id: str, recipient_id: str, revision: int,
               sealed: bytes, *, generation: int | None = None) -> str:
    """A wrap as a writer makes one for its own key, everything drawn fresh, in its stored spelling. It takes the
    sealed text and not a hash of it: a hash somebody else gives may be another text's."""
    if isinstance(own_key, OwnHybrid):
        made = seal_hybrid(part_name, key, own_key.public_key, subject_id, recipient_id, revision, text_hash(sealed),
                           generation=generation, kem=v3.encapsulate(own_key.public_key), psk=own_key.psk)
    else:
        one_time = ec.generate_private_key(ec.SECP384R1()).private_numbers().private_value
        made = seal_p384(part_name, key, own_key, subject_id, recipient_id, revision, text_hash(sealed),
                         one_time_scalar=one_time.to_bytes(v3.P384_SCALAR_BYTES, "big"),
                         nonce=os.urandom(NONCE_BYTES))
    return b64(made["wrap"])


_BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_FIRST_CHARACTERS = re.compile(r"[A-Za-z0-9+/]{11}")


def _first_bytes(text: str) -> bytes:
    """The header, from the first 11 characters alone: the version is judged before the rest is read. Each of them is
    of the alphabet, or there is no header; none is passed over."""
    first = text[:11] if isinstance(text, str) else ""
    if not _FIRST_CHARACTERS.fullmatch(first):
        return b""
    return base64.b64decode(first + "A")[:HEADER_BYTES]


def decode_wrap(text: str) -> bytes:
    """Base64 with padding in its one spelling, or ValueError."""
    if not _BASE64.fullmatch(text):
        raise ValueError("not base64 with padding")
    raw = base64.b64decode(text)
    if b64(raw) != text:
        raise ValueError("a spare bit is set")
    return raw


def _check_own_key(part: Part, suite: int, own_key, stored_public_key: bytes | None) -> None:
    """A key of the stated suite's type, and the one the server keeps for the person, where the caller knows that. A
    suite the kind does not have asks for no type, and neither does the hybrid one of a reader with a P-384 key: the
    step of the suite answers both."""
    if suite not in (part.p384_suite, part.hybrid_suite) or _of_a_later_page(part, suite, own_key):
        return
    if not isinstance(own_key, OwnHybrid if suite == part.hybrid_suite else bytes):
        raise Refused(KEY_UNUSABLE, "own key", "no key of the type the suite is for")
    if stored_public_key is not None and suite == part.hybrid_suite and own_key.public_key != stored_public_key:
        raise Refused(KEY_MISMATCH, "own key", "not the key the server keeps")


def _of_a_later_page(part: Part, suite: int, own_key) -> bool:
    return suite == part.hybrid_suite and isinstance(own_key, bytes)


def open_wrap(part_name: str, suite: int, text: str, subject_id: str, recipient_id: str, revision: int, own_key,
              hash_of_text, *, generation: int | None = None, stored_public_key: bytes | None = None,
              sender_key: bytes | None = None) -> bytes:
    """K, from a wrap in its stored spelling, in the order of section 7.

    ``part_name``, ``suite`` and the three bound values are the caller's own. ``own_key`` is the reader's private
    key: the 48-byte P-384 scalar for the P-384 suites, an ``OwnHybrid`` with its ``generation`` for the hybrid ones.
    ``hash_of_text`` gives the SHA-384 of the sealed text; it is called once the wrap's header and length are right,
    and may refuse the text itself. ``sender_key`` is the public key of who made a copy's wrap, and is stated for a
    copy alone."""
    part = _part(part_name)
    _check_own_key(part, suite, own_key, stored_public_key)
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
        listed = v3.registry_suites().get(suite)
        if listed is not None and listed[1] != "reserved":
            raise Refused(WRAP_INVALID, "suite", "not a suite of this kind")
        raise Refused(WRAP_UNSUPPORTED, "suite", "a suite this build does not have")
    if _of_a_later_page(part, suite, own_key):
        raise Refused(WRAP_UNSUPPORTED, "suite", "a wrap for a kind of key this reader does not have")
    hybrid = suite == part.hybrid_suite
    try:
        blob = decode_wrap(text)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "length and spelling", str(exc)) from exc
    if len(blob) != (HYBRID_WRAP_BYTES if hybrid else P384_WRAP_BYTES):
        raise Refused(WRAP_INVALID, "length and spelling", "not the length of this suite")
    sealed_hash = hash_of_text()
    body = blob[HEADER_BYTES:]
    point = body[v3.MLKEM1024_CT_BYTES:v3.ENC_BYTES] if hybrid else body[:v3.P384_POINT_BYTES]
    try:
        one_time = v3.check_point(point)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "point", "not an uncompressed point on P-384") from exc
    try:
        if hybrid:
            context = hybrid_context(part, subject_id, recipient_id, revision, own_key.public_key, generation,
                                     sealed_hash)
        else:
            context = p384_context(part, subject_id, recipient_id, revision)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "context", str(exc)) from exc
    if part is COPY:
        try:
            sender = v3.check_point(sender_key)
        except (TypeError, ValueError) as exc:
            raise Refused(WRAP_INVALID, "sender", "not an uncompressed point on P-384") from exc
    try:
        if hybrid:
            kem = v3.decapsulate(own_key.key, body[:v3.ENC_BYTES])
            schedule = key_schedule_psk(kem["shared_secret"], v3.info_for(part.hybrid_label, context), own_key.psk)
            return AESGCM(schedule["key"]).decrypt(schedule["base_nonce"], body[v3.ENC_BYTES:], b"")
        private = v3.p384_private(own_key)
        own = v3.p384_point(private.public_key())
        agreed = private.exchange(ec.ECDH(), sender) if part is COPY else own_agreement(own_key)
        wrap_key = p384_wrap_key(private.exchange(ec.ECDH(), one_time), agreed,
                                 p384_info(part, context, point, own, sender_key if part is COPY else own,
                                           sealed_hash))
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
    revision_bytes(_part(part_name), revision)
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


def check_sealed(sealed: bytes) -> bytes:
    """What is judged of a sealed text before anything is opened: its version, then its size. Gives it back."""
    if len(sealed) >= HEADER_BYTES and sealed[:4] == MAGIC and sealed[4] > content.V2_VERSION:
        raise Refused(CONTENT_UNSUPPORTED, "text version", "a later version of the content format")
    if len(sealed) > MAX_SEALED:
        raise Refused(CONTENT_INVALID, "text size", "above the bound")
    return sealed


def open_text(part_name: str, key: bytes, sealed: bytes, subject_id: str, recipient_id: str | None,
              revision: int) -> dict:
    """The fields of a sealed text: its version and size, its framing, its seal, then its block."""
    check_sealed(sealed)
    slots = text_slots(part_name, subject_id, recipient_id, revision)
    try:
        block = content.decode_zk_content_v2(sealed, dek_hex=_check_key(key).hex(), **slots)
    except InvalidTag as exc:
        raise Refused(CONTENT_AUTH_FAILED, "text seal", "it does not open") from exc
    except ValueError as exc:
        raise Refused(CONTENT_INVALID, "text framing", str(exc)) from exc
    try:
        return parse_block(block, message_allowed=part_name == "link")
    except NewerBlock as exc:
        raise Refused(CONTENT_UNSUPPORTED, "block", str(exc)) from exc
    except ValueError as exc:
        raise Refused(CONTENT_INVALID, "block", str(exc)) from exc


# ----------------------------------------------------------------------------------------------------------------
# 6. A link's address
# ----------------------------------------------------------------------------------------------------------------

ADDRESS_KEY_CHARS = 64
ADDRESS_HASH_BYTES = 16
_ADDRESS_KEY = re.compile(r"[A-Za-z0-9_-]{64}")


def address_key(key: bytes, sealed_hash: bytes) -> str:
    """The part of a link's address after the ``#``: K, then the first bytes of the hash of the text it opens."""
    return base64.urlsafe_b64encode(_check_key(key) + sealed_hash[:ADDRESS_HASH_BYTES]).decode("ascii")


def read_address_key(text: str) -> tuple[bytes, bytes]:
    """K and the 16 bytes of the text's hash, from the part of a link's address after the ``#``."""
    if not isinstance(text, str) or not _ADDRESS_KEY.fullmatch(text):
        raise Refused(INVALID_INPUT, "address", "not 64 characters of the alphabet of addresses")
    raw = base64.urlsafe_b64decode(text)
    return raw[:32], raw[32:]


# ----------------------------------------------------------------------------------------------------------------
# A whole note, a whole link
# ----------------------------------------------------------------------------------------------------------------

def _check_bytes(sealed) -> None:
    if not isinstance(sealed, bytes):
        raise Refused(INVALID_INPUT, "input", "a sealed text is bytes")


def open_note(suite: int, wrap: str, sealed: bytes, note_id: str, owner_id: str, revision: int, own_key, *,
              generation: int | None = None, stored_public_key: bytes | None = None) -> dict:
    """A note's fields: the wrap, over the hash of the bytes that came, then the sealed text, then the block. All of
    it, or a refusal."""
    _check_bytes(sealed)
    key = open_wrap("note", suite, wrap, note_id, owner_id, revision, own_key,
                    lambda: text_hash(check_sealed(sealed)), generation=generation,
                    stored_public_key=stored_public_key)
    return open_text("note", key, sealed, note_id, owner_id, revision)


def open_copy_key(suite: int, wrap: str, sealed: bytes, copy_id: str, recipient_id: str, revision: int, own_key,
                  sender_key: bytes) -> bytes:
    """K of a copy that somebody sent (section 4.4): the wrap, over the hash of the bytes that came."""
    _check_bytes(sealed)
    return open_wrap("copy", suite, wrap, copy_id, recipient_id, revision, own_key,
                     lambda: text_hash(check_sealed(sealed)), sender_key=sender_key)


def open_link(address: str, sealed: bytes, link_id: str) -> dict:
    """What whoever has a link's address reads: the text the address was made for, or nothing."""
    _check_bytes(sealed)
    key, hash_start = read_address_key(address)
    try:
        v3.uuid_text(link_id)
    except ValueError as exc:
        raise Refused(INVALID_INPUT, "input", "the stated link id is no UUID") from exc
    if text_hash(check_sealed(sealed))[:ADDRESS_HASH_BYTES] != hash_start:
        raise Refused(CONTENT_AUTH_FAILED, "text hash", "another text than the address names")
    return open_text("link", key, sealed, link_id, None, 1)


def open_link_key(suite: int, wrap: str, sealed_hash: bytes, link_id: str, owner_id: str, revision: int, own_key, *,
                  generation: int | None = None, stored_public_key: bytes | None = None) -> str:
    """What stands after the ``#`` of a link's address, from the copy its owner keeps and the hash of its text."""
    if len(sealed_hash) != TEXT_HASH_BYTES:
        raise Refused(INVALID_INPUT, "input", "a SHA-384 is 48 bytes")
    key = open_wrap("link", suite, wrap, link_id, owner_id, revision, own_key, lambda: sealed_hash,
                    generation=generation, stored_public_key=stored_public_key)
    return address_key(key, sealed_hash)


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
    return {k["name"]: OwnHybrid.from_seed(unhex(k["seed"])) if k["type"] == "hybrid" else unhex(k["scalar"])
            for k in keys}


def case_steps(case: dict, keys: list) -> dict:
    """A case made again from its content and its drawn values: the block, the text's steps, the wrap's steps. It
    is how the bytes of a case that is stored by its SHA-256 alone are had."""
    import pq_registration_reference as fixed_kem

    given, drawn, part = case["inputs"], case["drawn"], case["part"]
    fields = {name: joined(case["content"][name]) for name in ("title", "text", "message")}
    if part == "note" and fields["message"]:
        raise ValueError("a note has no message")
    block = build_block(case["content"]["saved_at"], **fields, size=case["block_size"])
    own = file_keys([k for k in keys if k["name"] == given["recipient_key"]])[given["recipient_key"]]
    ids = (given["subject_id"], given["recipient_id"], given["revision"])
    key = unhex(drawn["K"])
    text = seal_text(part, key, block, *ids, token=unhex(drawn["attempt_token"]),
                     nonces=[unhex(n) for n in drawn["chunk_nonces"]], chunk_size=case["chunk_size"])
    sealed_hash = text_hash(text["sealed"])
    if "recipient_generation" in given:
        kem = fixed_kem.kem_output(own.public_key, unhex(drawn["mlkem_message"]), unhex(drawn["one_time_scalar"]))
        wrap = seal_hybrid(part, key, own.public_key, *ids, sealed_hash, generation=given["recipient_generation"],
                           kem=kem, psk=own.psk)
        wrap.update(ss_pq=kem["ss_pq"], ss_t=kem["ss_t"])
    else:
        wrap = seal_p384(part, key, own, *ids, sealed_hash, one_time_scalar=unhex(drawn["one_time_scalar"]),
                         nonce=unhex(drawn["wrap_nonce"]))
    return {"block": block, "wrap": wrap, "text": text}


def call(name: str, given: dict, keys: dict):
    """One call of a reader with the inputs of a vector: ``note``, ``link`` or ``link-key``. ``given`` holds the
    sealed text as bytes under ``sealed``; a link's owner gives its hash alone. A key named null is no key."""
    if name == "link":
        return open_link(joined(given["address_key"]), given["sealed"], given["subject_id"])
    wrap_args = (int(given["suite"], 16), joined(given["wrap"]))
    own = given["recipient_key"]
    ids = (given["subject_id"], given["recipient_id"], given["revision"], None if own is None else keys[own])
    stored = given.get("stored_public_key")
    more = {"generation": given.get("recipient_generation"),
            "stored_public_key": None if stored is None else keys[stored].public_key}
    if name == "link-key":
        return open_link_key(*wrap_args, text_hash(given["sealed"]), *ids, **more)
    return open_note(*wrap_args, given["sealed"], *ids, **more)
