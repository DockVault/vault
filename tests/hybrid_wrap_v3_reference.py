"""A test-only reference for the hybrid key wraps of version 3.

``docs/design/vault-zk-hybrid-wrap-v3.md`` defines the format. This module is that document written as code, so
the vectors in ``tests/fixtures/crypto/hybrid-wrap-v3/`` can be made and checked without the application. It
imports no DockVault code, and nothing in ``app/`` imports it: every suite it writes is reserved in the suite
registry, no build reads or writes the format yet, and the reader a release ships is held to the same vectors.

Body A (section 6) is here twice, and the tests hold the two to each other:

* the library's: pyca's HPKE ``Suite`` (KEM MLKEM1024-P384, HKDF-SHA384, AES-256-GCM), which seals with fresh
  randomness of its own and opens;
* a second one, written from RFC 9180 and the hybrid KEM drafts: the KEM output is split and its two halves are
  decapsulated apart (ML-KEM-1024 and P-384 ECDH, pyca's raw primitives), the shared secret is combined with the
  standard library's SHA3-256, the key schedule runs on the standard library's HMAC, and AES-256-GCM comes from
  pyca. Given the recipient's secret and a fixed KEM output it computes every other byte of a wrap, so a frozen
  wrap is reproduced byte for byte although the library takes no randomness from its caller. It also seals
  (``seal_second``), encapsulating with the primitives' own randomness, so each side opens what the other seals.

A key here is held as its two halves, the 64-byte ML-KEM-1024 seed ``d || z`` and the P-384 scalar. The 32-byte
seed of the hybrid key type (section 2) gives them by the expansion of draft-irtf-cfrg-concrete-hybrid-kems
(``expand_seed``), which ``tests/test_mlkem1024_p384_published.py`` holds to that draft's published vectors. The
vault's hybrid team key of the vectors is made from such a seed, and the reader checks that the seed record of a
team private-key list expands to the hybrid team public key of the wrap's generation (section 8), as it checks the
classical record against the classical team key.

What "this build implements" means in the reading order (section 11, step 3) and which ids a skipped record of a
team private-key list may carry (section 8) are read from the suite registry's file, ``docs/crypto-suites.json``:
data, not application code.

The names follow the document's sections: the key (2), the fingerprint (3.4), the header (4), the info (5), body
A (6), the plaintexts (8), the sizes (9), the writer (10) and the reading order (11).
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ----------------------------------------------------------------------------------------------------------------
# 2. The key type, and the sizes the drafts and FIPS 203 fix
# ----------------------------------------------------------------------------------------------------------------

KEY_SUITE_P384 = 0x0101
KEY_SUITE_HYBRID = 0x0102

MLKEM1024_SEED_BYTES = 64           # d || z, FIPS 203 ML-KEM.KeyGen_internal(d, z)
MLKEM1024_EK_BYTES = 1568           # FIPS 203, ML-KEM-1024 encapsulation key
MLKEM1024_CT_BYTES = 1568           # FIPS 203, ML-KEM-1024 ciphertext
MLKEM1024_SS_BYTES = 32
P384_POINT_BYTES = 97               # SEC 1 uncompressed point: 0x04 || X || Y
P384_SCALAR_BYTES = 48
P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
PUBLIC_KEY_BYTES = MLKEM1024_EK_BYTES + P384_POINT_BYTES    # 1,665: the ML-KEM key first, then the point
ENC_BYTES = MLKEM1024_CT_BYTES + P384_POINT_BYTES           # 1,665: the ML-KEM ciphertext first, then the point
HYBRID_SEED_BYTES = 32

# draft-ietf-hpke-pq registers the hybrid KEM for HPKE as KEM 0x0051; RFC 9180 numbers HKDF-SHA384 and
# AES-256-GCM 0x0002 each.
KEM_ID = 0x0051
KDF_ID = 0x0002
AEAD_ID = 0x0002
# The hybrid KEM's own label, the last input of its combiner (draft-irtf-cfrg-concrete-hybrid-kems).
COMBINER_LABEL = b"MLKEM1024-P384"


# ----------------------------------------------------------------------------------------------------------------
# 4. The header; 5. the info; 9. the sizes
# ----------------------------------------------------------------------------------------------------------------

MAGIC = b"DVZ2"
VERSION = 3
HEADER_BYTES = 8
TAG_BYTES = 16
WRAP_CEILING = 8192

BINDING_HASH = "sha384"
HASH_BYTES = 48
MAX_INFO = 64
MAX_LABEL = MAX_INFO - 1 - HASH_BYTES
LABEL_GRAMMAR = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
POP_LABEL = "dv-w3-pop"

SUBJECT_TYPES = {"vault": 0x01, "note-link": 0x02, "file-link": 0x03, "upload-link": 0x04}
LINK_SUBJECTS = ("note-link", "file-link", "upload-link")
RECIPIENT_TYPES = {"user": 0x01, "team": 0x02}
MIN_GENERATION = 1
MAX_GENERATION = 2 ** 31 - 1

# The context fields of section 5.2, in order.
CONTEXT_FIELDS = (
    "label", "header", "subject type", "subject id", "recipient type", "recipient id", "recipient key suite",
    "recipient generation", "recipient key hash", "epoch",
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


@dataclass(frozen=True)
class WrapSuite:
    """One wrap of sections 4, 5.1, 8, 9 and 12."""

    kind: str
    suite_id: int
    name: str
    purpose: int
    label: str
    epoch: str
    min_plaintext: int
    max_plaintext: int

    @property
    def min_wrap(self) -> int:
        return HEADER_BYTES + ENC_BYTES + self.min_plaintext + TAG_BYTES

    @property
    def max_wrap(self) -> int:
        return HEADER_BYTES + ENC_BYTES + self.max_plaintext + TAG_BYTES


# 8. The plaintexts: a 32-byte key; a token of 1 to 6,503 bytes; a team key list of the classical and the hybrid
# record at least, and as many bytes as the ceiling leaves.
MAX_VARIABLE_PLAINTEXT = WRAP_CEILING - HEADER_BYTES - ENC_BYTES - TAG_BYTES
RECORD_HEAD_BYTES = 2 + 4 + 4
CLASSICAL_PKCS8_BYTES = 185         # the one PKCS#8 form of section 8, with the public key and no curve parameters
MIN_KEY_LIST = 2 * RECORD_HEAD_BYTES + CLASSICAL_PKCS8_BYTES + HYBRID_SEED_BYTES
UTF8_BOM = b"\xef\xbb\xbf"

WRAPS = {
    "direct": WrapSuite("direct", 0x0204, "dv-wrap-direct-mlkem1024-p384-v3", 0x01, "dv-w3-direct",
                        "data-key epoch", 32, 32),
    "team": WrapSuite("team", 0x0213, "dv-wrap-team-mlkem1024-p384-v3", 0x02, "dv-w3-teamdek",
                      "data-key epoch", 32, 32),
    "teampriv": WrapSuite("teampriv", 0x0223, "dv-wrap-teampriv-mlkem1024-p384-v3", 0x03, "dv-w3-teampriv",
                          "team generation", MIN_KEY_LIST, MAX_VARIABLE_PLAINTEXT),
    "index": WrapSuite("index", 0x0232, "dv-wrap-index-mlkem1024-p384-v3", 0x05, "dv-w3-index",
                       "name-index key version", 32, 32),
    "linktoken": WrapSuite("linktoken", 0x0242, "dv-wrap-linktoken-mlkem1024-p384-v3", 0x06, "dv-w3-link",
                           "0", 1, MAX_VARIABLE_PLAINTEXT),
}
BY_SUITE = {w.suite_id: w for w in WRAPS.values()}

# 8. The team private-key list.
MAX_RECORDS = 8
MAX_SECRET = 4096


# Every value above that comes from a document outside this repository. The vector file names the source of each,
# and a test holds the two to each other.
EXTERNAL_VALUES = (
    "MLKEM1024_SEED_BYTES", "MLKEM1024_EK_BYTES", "MLKEM1024_CT_BYTES", "MLKEM1024_SS_BYTES",
    "P384_POINT_BYTES", "P384_SCALAR_BYTES", "P384_ORDER",
    "PUBLIC_KEY_BYTES", "ENC_BYTES", "HYBRID_SEED_BYTES", "KEM_ID",
    "COMBINER_LABEL",
    "KDF_ID", "AEAD_ID", "TAG_BYTES", "MAX_INFO",
    "HPKE_VERSION_LABEL", "MODE_BASE", "NH", "NK", "NN",
    "LABEL_PSK_ID_HASH", "LABEL_INFO_HASH", "LABEL_SECRET", "LABEL_KEY", "LABEL_BASE_NONCE",
    "BINDING_HASH", "HASH_BYTES",
)


# ----------------------------------------------------------------------------------------------------------------
# 11. The answers
# ----------------------------------------------------------------------------------------------------------------

WRAP_UNSUPPORTED = "WRAP_UNSUPPORTED"
WRAP_INVALID = "WRAP_INVALID"
WRAP_FAILED = "WRAP_FAILED"
KEY_MISMATCH = "KEY_MISMATCH"
ANSWERS = (WRAP_UNSUPPORTED, WRAP_INVALID, WRAP_FAILED, KEY_MISMATCH)

# The steps of section 11, in order, with the check on one's own key before them.
STEPS = ("own-key", "version", "purpose", "suite", "header-and-length", "kem-output", "context", "open",
         "plaintext")


class Refused(ValueError):
    """The reader's answer to a version-3 wrap that does not give its plaintext, and the step that gave it."""

    def __init__(self, answer: str, step: str, message: str):
        super().__init__(f"{answer} at {step}: {message}")
        self.answer = answer
        self.step = step


# ----------------------------------------------------------------------------------------------------------------
# The suite registry's file, read as data
# ----------------------------------------------------------------------------------------------------------------

REGISTRY_FILE = Path(__file__).resolve().parents[1] / "docs" / "crypto-suites.json"


@functools.cache
def registry_suites() -> dict:
    """Every suite the registry lists, by its numeric id: (kind, status)."""
    suites = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))["suites"]
    return {int(s["id"], 16): (s["kind"], s["status"]) for s in suites}


def implemented_elsewhere(suite_id: int) -> bool:
    """A suite this build implements that is none of the five of this document: listed, and not reserved."""
    listed = registry_suites().get(suite_id)
    return suite_id not in BY_SUITE and listed is not None and listed[1] != "reserved"


def skippable_key_type(suite_id: int) -> bool:
    """An id a skipped record of a team private-key list may carry: never 0x0000 or 0xffff, and never the id of
    a suite the registry lists under another kind than ``key``."""
    if suite_id in (0x0000, 0xFFFF):
        return False
    listed = registry_suites().get(suite_id)
    return listed is None or listed[0] == "key"


# ----------------------------------------------------------------------------------------------------------------
# Keys
# ----------------------------------------------------------------------------------------------------------------

def named_key_material(name: str) -> tuple:
    """The two halves of a named test key, from its name alone: (the ML-KEM-1024 seed, the P-384 scalar).

    Public test values that protect nothing; deriving them from a name shows that no other key was put in a
    vector."""
    base = b"dockvault test-only hybrid-wrap-v3 key " + name.encode("ascii")
    seed = hashlib.shake_256(base + b" ml-kem-1024 seed").digest(MLKEM1024_SEED_BYTES)
    wide = int.from_bytes(hashlib.shake_256(base + b" p-384 scalar").digest(P384_SCALAR_BYTES + 16), "big")
    scalar = wide % (P384_ORDER - 1) + 1
    return seed, scalar.to_bytes(P384_SCALAR_BYTES, "big")


def named_p384_scalar(name: str) -> bytes:
    """A named test P-384 scalar, for the classical team key a team private-key list carries."""
    base = b"dockvault test-only hybrid-wrap-v3 classical key " + name.encode("ascii")
    wide = int.from_bytes(hashlib.shake_256(base).digest(P384_SCALAR_BYTES + 16), "big")
    return (wide % (P384_ORDER - 1) + 1).to_bytes(P384_SCALAR_BYTES, "big")


def named_hybrid_seed(name: str) -> bytes:
    """A named test seed of the hybrid key type, 32 bytes, for a key made the way a team key is (section 2)."""
    base = b"dockvault test-only hybrid-wrap-v3 key " + name.encode("ascii")
    return hashlib.shake_256(base + b" hybrid seed").digest(HYBRID_SEED_BYTES)


def expand_seed(seed: bytes) -> tuple:
    """The draft's expansion of a 32-byte hybrid seed into its two halves (draft-irtf-cfrg-concrete-hybrid-kems,
    MLKEM1024-P384: PRG SHAKE-256, P-384 Nseed 48): (the ML-KEM-1024 seed d || z, the P-384 scalar).

    SHAKE-256 gives 64 + 48 bytes. The last 48 are the scalar as a big-endian integer; P-384's Nseed equals its
    Nscalar, so RandomScalar has no second try: a scalar of 0 or of the order or above is a failure (a chance below
    2^-192), and the seed is refused rather than used."""
    if len(seed) != HYBRID_SEED_BYTES:
        raise ValueError("a hybrid seed is 32 bytes")
    out = hashlib.shake_256(seed).digest(MLKEM1024_SEED_BYTES + P384_SCALAR_BYTES)
    scalar = out[MLKEM1024_SEED_BYTES:]
    if not 0 < int.from_bytes(scalar, "big") < P384_ORDER:
        raise ValueError("this seed gives no P-384 scalar (rejection sampling failed); draw another")
    return out[:MLKEM1024_SEED_BYTES], scalar


def p384_private(scalar: bytes) -> ec.EllipticCurvePrivateKey:
    if len(scalar) != P384_SCALAR_BYTES or not 0 < int.from_bytes(scalar, "big") < P384_ORDER:
        raise ValueError("a P-384 scalar is 48 bytes, from 1 to the order less one")
    return ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP384R1())


def p384_point(public: ec.EllipticCurvePublicKey) -> bytes:
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def p384_pkcs8(scalar: bytes) -> bytes:
    """A P-384 private key as PKCS#8 DER, as a team private-key list carries it."""
    return p384_private(scalar).private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())


class HybridKey:
    """A hybrid private key held as its two halves, with the 1,665-byte public key they give."""

    def __init__(self, mlkem_seed: bytes, p384_scalar: bytes):
        if len(mlkem_seed) != MLKEM1024_SEED_BYTES:
            raise ValueError("the ML-KEM-1024 half is its 64-byte seed d || z")
        self.mlkem_seed = mlkem_seed
        self.p384_scalar = p384_scalar
        self.mlkem = mlkem.MLKEM1024PrivateKey.from_seed_bytes(mlkem_seed)
        self.p384 = p384_private(p384_scalar)
        self.ek_pq = self.mlkem.public_key().public_bytes_raw()
        self.ek_t = p384_point(self.p384.public_key())
        self.public_key = self.ek_pq + self.ek_t

    @classmethod
    def named(cls, name: str) -> HybridKey:
        return cls(*named_key_material(name))

    @classmethod
    def from_seed(cls, seed: bytes) -> HybridKey:
        """The key a 32-byte hybrid seed gives, by the draft's expansion (``expand_seed``)."""
        return cls(*expand_seed(seed))

    def library_key(self) -> hpke.MLKEM1024P384PrivateKey:
        return hpke.MLKEM1024P384PrivateKey(self.mlkem, self.p384)


def check_point(point: bytes) -> ec.EllipticCurvePublicKey:
    """A P-384 point as this format takes one: 97 bytes, 0x04 first, on the curve and not the point at infinity.

    The libraries also take a 49-byte compressed point, so the length and the first byte are checked here."""
    if len(point) != P384_POINT_BYTES or point[0] != 0x04:
        raise ValueError("a P-384 point here is 97 bytes, uncompressed")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)


def check_public_key(public_key: bytes) -> hpke.MLKEM1024P384PublicKey:
    """Section 2's checks on a hybrid public key, then the library's key for it."""
    if len(public_key) != PUBLIC_KEY_BYTES:
        raise ValueError("a hybrid public key is 1,665 bytes")
    # The library refuses an encapsulation key with a coefficient of q or above (the FIPS 203 modulus check).
    ek_pq = mlkem.MLKEM1024PublicKey.from_public_bytes(public_key[:MLKEM1024_EK_BYTES])
    ek_t = check_point(public_key[MLKEM1024_EK_BYTES:])
    return hpke.MLKEM1024P384PublicKey(ek_pq, ek_t)


# ----------------------------------------------------------------------------------------------------------------
# 3.4. The fingerprint: dv-fingerprint-sha384 (0x0723)
# ----------------------------------------------------------------------------------------------------------------

FINGERPRINT_SUITE = 0x0723
# The component's label and the person's differ, and neither is the other's prefix: the length byte before each
# differs (21 and 28), so a component's input and a person's never begin alike.
COMPONENT_FINGERPRINT_LABEL = b"dv-fingerprint-sha384"
PERSON_FINGERPRINT_LABEL = b"dv-fingerprint-sha384-person"
FINGERPRINT_BYTES = 48
SHOWN_FINGERPRINT_BYTES = 20
FINGERPRINT_KEY_TYPES = (KEY_SUITE_P384, KEY_SUITE_HYBRID)


def _fingerprint_public_key(key_suite_id: int, public_key: bytes) -> bytes:
    """A component's public key in the encoding its key type stores, checked as that type is: the 97-byte
    uncompressed P-384 point for 0x0101, the 1,665 bytes of section 2 for 0x0102. Another key type has no
    fingerprint here."""
    if key_suite_id == KEY_SUITE_P384:
        check_point(public_key)
    elif key_suite_id == KEY_SUITE_HYBRID:
        check_public_key(public_key)
    else:
        raise ValueError("a fingerprint is of a component of dv-key-p384 or of the hybrid key type")
    return public_key


def component_fingerprint_input(key_suite_id: int, public_key: bytes) -> bytes:
    """What a component's fingerprint hashes: 0x15 || "dv-fingerprint-sha384" || key_suite_id (2, big-endian)
    || length of the public key (4, big-endian) || public key."""
    key = _fingerprint_public_key(key_suite_id, public_key)
    return (bytes([len(COMPONENT_FINGERPRINT_LABEL)]) + COMPONENT_FINGERPRINT_LABEL
            + struct.pack(">HI", key_suite_id, len(key)) + key)


def component_fingerprint(key_suite_id: int, public_key: bytes) -> bytes:
    """A component's fingerprint, 48 bytes; the column of 3.1 holds it as 96 lowercase hex digits."""
    return hashlib.sha384(component_fingerprint_input(key_suite_id, public_key)).digest()


def person_fingerprint_input(components) -> bytes:
    """What a person's fingerprint hashes: 0x1c || "dv-fingerprint-sha384-person" || count (1) || each component
    fingerprint, in ascending order of key_suite_id.

    ``components`` are (key_suite_id, public_key) of the person's active components, in any order. One component
    per key type, and both the classical key and the hybrid key: a person without a hybrid key keeps the earlier
    fingerprint, so a list without either is refused rather than given a fingerprint of a shape no page shows."""
    ordered = sorted(components, key=lambda component: component[0])
    suites = [suite for suite, _key in ordered]
    if len(set(suites)) != len(suites):
        raise ValueError("a person has one active component of each key type")
    if not set(FINGERPRINT_KEY_TYPES) <= set(suites):
        raise ValueError("a person's fingerprint covers the classical key and the hybrid key together")
    fingerprints = [component_fingerprint(suite, key) for suite, key in ordered]
    return (bytes([len(PERSON_FINGERPRINT_LABEL)]) + PERSON_FINGERPRINT_LABEL + bytes([len(fingerprints)])
            + b"".join(fingerprints))


def person_fingerprint(components) -> bytes:
    """A person's fingerprint, 48 bytes, over every active component (``person_fingerprint_input``)."""
    return hashlib.sha384(person_fingerprint_input(components)).digest()


def shown_fingerprint(fingerprint: bytes) -> str:
    """What people compare: the first 20 bytes as 40 lowercase hex digits in groups of four, one space between."""
    if len(fingerprint) != FINGERPRINT_BYTES:
        raise ValueError("a fingerprint is 48 bytes")
    text = fingerprint[:SHOWN_FINGERPRINT_BYTES].hex()
    return " ".join(text[at:at + 4] for at in range(0, len(text), 4))


# ----------------------------------------------------------------------------------------------------------------
# 4. The header; 5. the info and the context
# ----------------------------------------------------------------------------------------------------------------

def header(suite_id: int, purpose: int) -> bytes:
    return MAGIC + bytes([VERSION, purpose]) + struct.pack(">H", suite_id)


def check_label(label: str) -> bytes:
    if not isinstance(label, str) or not label.isascii() or not LABEL_GRAMMAR.fullmatch(label):
        raise ValueError("a label is lowercase ASCII letters, digits and hyphens")
    raw = label.encode("ascii")
    if not 1 <= len(raw) <= MAX_LABEL:
        raise ValueError(f"a label is 1 to {MAX_LABEL} bytes")
    return raw


def uuid_text(value) -> bytes:
    """A UUID as its 36 lowercase hyphenated ASCII bytes; another case is lowered first, anything else refused."""
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("an id is a UUID")
    text = value.lower()
    if not _UUID.fullmatch(text):
        raise ValueError("an id is a UUID")
    return text.encode("ascii")


def _whole(value, low: int, high: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{what} is a whole number from {low} to {high}")
    return value


@dataclass(frozen=True)
class Context:
    """What a wrap binds besides its label and header (section 5.2), as the call site holds it."""

    subject_type: str
    subject_id: str
    recipient_type: str
    recipient_id: str
    recipient_key_suite: int
    recipient_generation: int
    epoch: int


def field(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def context_fields(wrap: WrapSuite, ctx: Context, recipient_public_key: bytes) -> list:
    """The ten fields of section 5.2, in order, each as its bytes; refuses a value before it is encoded."""
    if ctx.subject_type not in SUBJECT_TYPES or ctx.recipient_type not in RECIPIENT_TYPES:
        raise ValueError("an unknown subject or recipient type")
    epoch_low, epoch_high = (0, 0) if wrap.kind == "linktoken" else (MIN_GENERATION, MAX_GENERATION)
    return [
        check_label(wrap.label),
        header(wrap.suite_id, wrap.purpose),
        bytes([SUBJECT_TYPES[ctx.subject_type]]),
        uuid_text(ctx.subject_id),
        bytes([RECIPIENT_TYPES[ctx.recipient_type]]),
        uuid_text(ctx.recipient_id),
        struct.pack(">H", _whole(ctx.recipient_key_suite, 0, 0xFFFF, "a key suite")),
        struct.pack(">I", _whole(ctx.recipient_generation, MIN_GENERATION, MAX_GENERATION, "a generation")),
        hashlib.new(BINDING_HASH, recipient_public_key).digest(),
        struct.pack(">I", _whole(ctx.epoch, epoch_low, epoch_high, "the epoch")),
    ]


def context_bytes(wrap: WrapSuite, ctx: Context, recipient_public_key: bytes) -> bytes:
    return b"".join(field(value) for value in context_fields(wrap, ctx, recipient_public_key))


def info_for(label: str, context: bytes) -> bytes:
    """info = len(label) || label || SHA-384(context), at most 64 bytes."""
    raw = check_label(label)
    info = bytes([len(raw)]) + raw + hashlib.new(BINDING_HASH, context).digest()
    if len(info) > MAX_INFO:
        raise ValueError("an info is at most 64 bytes")
    return info


def info(wrap: WrapSuite, ctx: Context, recipient_public_key: bytes) -> bytes:
    return info_for(wrap.label, context_bytes(wrap, ctx, recipient_public_key))


# ----------------------------------------------------------------------------------------------------------------
# 8. The plaintexts
# ----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyRecord:
    key_suite_id: int
    generation: int
    secret: bytes


def encode_records(records) -> bytes:
    """A team private-key list as written, rule or no rule: hostile vectors are made with it."""
    return b"".join(struct.pack(">HII", r.key_suite_id, r.generation, len(r.secret)) + r.secret for r in records)


def parse_records(plaintext: bytes, epoch: int) -> list:
    """A team private-key list, held to every rule of section 8 that needs no other key; ValueError names the
    rule a list breaks."""
    records, at = [], 0
    while at < len(plaintext):
        if len(records) == MAX_RECORDS:
            raise ValueError("more than 8 records")
        if len(plaintext) - at < RECORD_HEAD_BYTES:
            raise ValueError("a record's head runs past the end")
        suite, generation, length = struct.unpack(">HII", plaintext[at:at + RECORD_HEAD_BYTES])
        at += RECORD_HEAD_BYTES
        if not 1 <= length <= MAX_SECRET:
            raise ValueError("a record's secret is 1 to 4,096 bytes")
        if len(plaintext) - at < length:
            raise ValueError("a record's secret runs past the end")
        if records and suite <= records[-1].key_suite_id:
            raise ValueError("the records are not in strictly ascending order of key type")
        if generation != epoch:
            raise ValueError("a record's generation is not the wrap's epoch")
        if suite not in (KEY_SUITE_P384, KEY_SUITE_HYBRID) and not skippable_key_type(suite):
            raise ValueError("a record names an id that is no key type")
        records.append(KeyRecord(suite, generation, plaintext[at:at + length]))
        at += length
    hybrid = [r for r in records if r.key_suite_id == KEY_SUITE_HYBRID]
    if len(hybrid) != 1:
        raise ValueError("not exactly one hybrid record")
    if len(hybrid[0].secret) != HYBRID_SEED_BYTES:
        raise ValueError("the hybrid record is not a 32-byte seed")
    if not any(r.key_suite_id == KEY_SUITE_P384 for r in records):
        raise ValueError("not exactly one classical record")
    return records


def check_plaintext(wrap: WrapSuite, plaintext: bytes, epoch: int) -> None:
    """The rules of section 8 a writer holds itself to, and a reader checks after opening."""
    if not wrap.min_plaintext <= len(plaintext) <= wrap.max_plaintext:
        raise ValueError("the plaintext is not of this wrap's size")
    if wrap.kind == "linktoken":
        if plaintext.startswith(UTF8_BOM):
            raise ValueError("a token begins with the byte-order mark")
        plaintext.decode("utf-8")
    elif wrap.kind == "teampriv":
        for record in parse_records(plaintext, epoch):
            if record.key_suite_id == KEY_SUITE_P384:
                classical_key(record.secret)


def classical_key(secret: bytes) -> ec.EllipticCurvePrivateKey:
    """The classical record's key, in the one PKCS#8 form of section 8 and no other: the library also loads a SEC1
    key and PKCS#8 without the public key or with explicit parameters, so the key is encoded again and compared."""
    try:
        key = serialization.load_der_private_key(secret, password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError("the classical record is not a PKCS#8 key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        raise ValueError("the classical record is not a P-384 key")
    canonical = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    if secret != canonical:
        raise ValueError("the classical record is not in the one PKCS#8 form")
    return key


def classical_point(key: ec.EllipticCurvePrivateKey) -> bytes:
    """The public point of a classical key computed from its scalar, never taken from an embedded public key."""
    scalar = key.private_numbers().private_value
    return p384_point(ec.derive_private_key(scalar, ec.SECP384R1()).public_key())


# ----------------------------------------------------------------------------------------------------------------
# 6. Body A: the library's seal and open
# ----------------------------------------------------------------------------------------------------------------

def _suite() -> hpke.Suite:
    return hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)


def _writer_checks(wrap: WrapSuite, ctx: Context) -> None:
    """The shape of each wrap's context (section 5.2's table), which a writer never gets wrong."""
    if ctx.recipient_key_suite != KEY_SUITE_HYBRID:
        raise ValueError("these wraps seal to the hybrid key type")
    if wrap.kind == "linktoken":
        if ctx.subject_type not in LINK_SUBJECTS or ctx.recipient_type != "user":
            raise ValueError("a link-token wrap is a link's, sealed to its owner")
    elif ctx.subject_type != "vault":
        raise ValueError("this wrap is a vault's")
    elif wrap.kind == "team":
        if ctx.recipient_type != "team" or uuid_text(ctx.recipient_id) != uuid_text(ctx.subject_id):
            raise ValueError("a team data-key wrap is sealed to the vault's team key")
    elif ctx.recipient_type != "user":
        raise ValueError("this wrap is sealed to a member")


def seal(kind: str, recipient_public_key: bytes, ctx: Context, plaintext: bytes) -> bytes:
    """Write a wrap as section 10 says, with the library's seal and its fresh randomness."""
    wrap = WRAPS[kind]
    _writer_checks(wrap, ctx)
    check_plaintext(wrap, plaintext, ctx.epoch)
    return seal_unchecked(kind, recipient_public_key, ctx, plaintext)


def seal_unchecked(kind: str, recipient_public_key: bytes, ctx: Context, plaintext: bytes) -> bytes:
    """Seal any plaintext under a wrap's header and info, with no check of the plaintext: only a hostile vector
    is made this way, so that a reader can be asked about what no writer would send."""
    wrap = WRAPS[kind]
    public = check_public_key(recipient_public_key)
    sealed = _suite().encrypt(plaintext, public, info=info(wrap, ctx, recipient_public_key))
    return header(wrap.suite_id, wrap.purpose) + sealed


# ----------------------------------------------------------------------------------------------------------------
# 6. Body A, the second time: RFC 9180 base mode, written out
# ----------------------------------------------------------------------------------------------------------------

HPKE_VERSION_LABEL = b"HPKE-v1"
HPKE_SUITE_ID = b"HPKE" + struct.pack(">HHH", KEM_ID, KDF_ID, AEAD_ID)
MODE_BASE = 0x00
NH = 48     # HKDF-SHA384
NK = 32     # AES-256-GCM
NN = 12
LABEL_PSK_ID_HASH = b"psk_id_hash"
LABEL_INFO_HASH = b"info_hash"
LABEL_SECRET = b"secret"
LABEL_KEY = b"key"
LABEL_BASE_NONCE = b"base_nonce"


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(NH), ikm, "sha384").digest()


def hkdf_expand(prk: bytes, info_bytes: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info_bytes + bytes([counter]), "sha384").digest()
        out += block
        counter += 1
    return out[:length]


def labeled_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hkdf_extract(salt, HPKE_VERSION_LABEL + HPKE_SUITE_ID + label + ikm)


def labeled_expand(prk: bytes, label: bytes, info_bytes: bytes, length: int) -> bytes:
    return hkdf_expand(prk, struct.pack(">H", length) + HPKE_VERSION_LABEL + HPKE_SUITE_ID + label + info_bytes,
                       length)


def key_schedule(shared_secret: bytes, info_bytes: bytes) -> dict:
    """RFC 9180 section 5.1, base mode: the AEAD key and nonce of the one message a wrap seals."""
    psk_id_hash = labeled_extract(b"", LABEL_PSK_ID_HASH, b"")
    info_hash = labeled_extract(b"", LABEL_INFO_HASH, info_bytes)
    schedule_context = bytes([MODE_BASE]) + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, LABEL_SECRET, b"")
    return {
        "key": labeled_expand(secret, LABEL_KEY, schedule_context, NK),
        "base_nonce": labeled_expand(secret, LABEL_BASE_NONCE, schedule_context, NN),
    }


def combine(ss_pq: bytes, ss_t: bytes, ct_t: bytes, ek_t: bytes) -> bytes:
    """The hybrid KEM's combiner: SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)."""
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + COMBINER_LABEL).digest()


def encapsulate(recipient_public_key: bytes) -> dict:
    """The hybrid KEM's encapsulation, its halves apart, with the libraries' own randomness."""
    check_public_key(recipient_public_key)
    ek_t = recipient_public_key[MLKEM1024_EK_BYTES:]
    ss_pq, ct_pq = mlkem.MLKEM1024PublicKey.from_public_bytes(recipient_public_key[:MLKEM1024_EK_BYTES]).encapsulate()
    one_time = ec.generate_private_key(ec.SECP384R1())
    ss_t = one_time.exchange(ec.ECDH(), check_point(ek_t))
    ct_t = p384_point(one_time.public_key())
    return {"enc": ct_pq + ct_t, "shared_secret": combine(ss_pq, ss_t, ct_t, ek_t)}


def seal_second(kind: str, recipient_public_key: bytes, ctx: Context, plaintext: bytes) -> bytes:
    """Write a wrap as ``seal`` does, with the second implementation in place of the library."""
    wrap = WRAPS[kind]
    _writer_checks(wrap, ctx)
    check_plaintext(wrap, plaintext, ctx.epoch)
    kem = encapsulate(recipient_public_key)
    schedule = key_schedule(kem["shared_secret"], info(wrap, ctx, recipient_public_key))
    sealed = AESGCM(schedule["key"]).encrypt(schedule["base_nonce"], plaintext, b"")
    return header(wrap.suite_id, wrap.purpose) + kem["enc"] + sealed


def decapsulate(key: HybridKey, enc: bytes) -> dict:
    """The hybrid KEM's decapsulation, its halves apart: ML-KEM-1024 on the first 1,568 bytes, P-384 ECDH on the
    point, then the draft's combiner SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)."""
    if len(enc) != ENC_BYTES:
        raise ValueError("a KEM output is 1,665 bytes")
    ct_pq, ct_t = enc[:MLKEM1024_CT_BYTES], enc[MLKEM1024_CT_BYTES:]
    ss_pq = key.mlkem.decapsulate(ct_pq)
    ss_t = key.p384.exchange(ec.ECDH(), check_point(ct_t))
    return {"ss_pq": ss_pq, "ss_t": ss_t, "shared_secret": combine(ss_pq, ss_t, ct_t, key.ek_t)}


def derive(kind: str, key: HybridKey, ctx: Context, plaintext: bytes, enc: bytes) -> dict:
    """Every byte of the wrap a writer makes when its encapsulation gives ``enc``, and the values between."""
    wrap = WRAPS[kind]
    kem = decapsulate(key, enc)
    info_bytes = info(wrap, ctx, key.public_key)
    schedule = key_schedule(kem["shared_secret"], info_bytes)
    sealed = AESGCM(schedule["key"]).encrypt(schedule["base_nonce"], plaintext, b"")
    return {**kem, **schedule, "info": info_bytes, "wrap": header(wrap.suite_id, wrap.purpose) + enc + sealed}


# ----------------------------------------------------------------------------------------------------------------
# 11. Reading, and the answer for each failure
# ----------------------------------------------------------------------------------------------------------------

def open_wrap(kind: str, expected_suite: int, blob: bytes, ctx: Context, key: HybridKey, *,
              stored_public_key: bytes | None = None, classical_public_key: bytes | None = None,
              team_public_key: bytes | None = None, second: bool = False) -> bytes:
    """Read a wrap in the order of section 11 and give its plaintext, or refuse.

    ``kind`` is the call site's wrap, ``expected_suite`` the suite the stored row names, ``ctx`` the values the
    call site expects, ``key`` the reader's own hybrid key (or the team's), ``stored_public_key`` the public key
    the server holds for it, and ``classical_public_key`` and ``team_public_key`` the vault's classical and hybrid
    team keys of the wrap's generation, which a team private-key list is checked against. ``second`` opens with
    the second implementation in place of the library."""
    wrap = WRAPS[kind]
    if stored_public_key is not None and stored_public_key != key.public_key:
        raise Refused(KEY_MISMATCH, "own-key", "this key does not give the stored public key")
    # 1. The family and the version. A version-3 call site hands nothing to an older reader: bytes without the
    # magic, or of version 2, in a row of a version-3 suite are refused here.
    if len(blob) < HEADER_BYTES or blob[:4] != MAGIC:
        raise Refused(WRAP_INVALID, "version", "not a version-3 wrap")
    if blob[4] > VERSION:
        raise Refused(WRAP_UNSUPPORTED, "version", "a later version")
    if blob[4] != VERSION:
        raise Refused(WRAP_INVALID, "version", "not version 3")
    # 2. The purpose.
    if blob[5] != wrap.purpose:
        raise Refused(WRAP_INVALID, "purpose", "not the purpose of this call site")
    # 3. The suite: the wire's against the row's, then the row's against what this reference implements (the
    # five suites of the document, which the registry still holds reserved).
    if struct.unpack(">H", blob[6:8])[0] != expected_suite:
        raise Refused(WRAP_INVALID, "suite", "not the suite the row names")
    row = BY_SUITE.get(expected_suite)
    if row is not None and row.kind != kind:
        raise Refused(WRAP_INVALID, "suite", "a suite of another kind")
    if row is None and implemented_elsewhere(expected_suite):
        raise Refused(WRAP_INVALID, "suite", "a suite this build implements, not a version-3 one of this kind")
    if row is None:
        raise Refused(WRAP_UNSUPPORTED, "suite", "a suite this reference does not implement")
    # 4. The rest of the header, and the length.
    if blob[:HEADER_BYTES] != header(row.suite_id, row.purpose):
        raise Refused(WRAP_INVALID, "header-and-length", "not the rebuilt header")
    if not row.min_wrap <= len(blob) <= row.max_wrap:
        raise Refused(WRAP_INVALID, "header-and-length", "outside the suite's bounds")
    # 5. The KEM output.
    enc = blob[HEADER_BYTES:HEADER_BYTES + ENC_BYTES]
    try:
        check_point(enc[MLKEM1024_CT_BYTES:])
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "kem-output", "the one-time point") from exc
    # 6. The context: each value, the shape this wrap binds, and the classical and hybrid team components a team
    # private-key list is checked against.
    try:
        info_bytes = info(row, ctx, key.public_key)
        _writer_checks(row, ctx)
    except (ValueError, TypeError, AttributeError) as exc:
        raise Refused(WRAP_INVALID, "context", "a context value") from exc
    if kind == "teampriv" and classical_public_key is None:
        raise Refused(WRAP_INVALID, "context", "no classical team component of this generation")
    if kind == "teampriv" and team_public_key is None:
        raise Refused(WRAP_INVALID, "context", "no hybrid team component of this generation")
    # 7. Opening.
    try:
        if second:
            schedule = key_schedule(decapsulate(key, enc)["shared_secret"], info_bytes)
            plaintext = AESGCM(schedule["key"]).decrypt(schedule["base_nonce"], blob[HEADER_BYTES + ENC_BYTES:],
                                                        b"")
        else:
            plaintext = _suite().decrypt(blob[HEADER_BYTES:], key.library_key(), info=info_bytes)
    except InvalidTag as exc:
        raise Refused(WRAP_FAILED, "open", "it does not open") from exc
    # 8. The plaintext.
    try:
        check_plaintext(row, plaintext, ctx.epoch)
    except ValueError as exc:
        raise Refused(WRAP_INVALID, "plaintext", str(exc)) from exc
    if kind == "teampriv":
        _check_pairs(parse_records(plaintext, ctx.epoch), classical_public_key, team_public_key)
    return plaintext


def _check_pairs(records: list, classical_public_key: bytes, team_public_key: bytes) -> None:
    """Section 11, step 8: each key of the list is the pair of the listed component of its generation. The team
    seed is expanded (section 2) and the public key it gives compared; a seed that gives no key fails the same."""
    (classical,) = [r for r in records if r.key_suite_id == KEY_SUITE_P384]
    if classical_point(classical_key(classical.secret)) != classical_public_key:
        raise Refused(WRAP_FAILED, "plaintext", "the classical key is not the listed component's pair")
    (hybrid,) = [r for r in records if r.key_suite_id == KEY_SUITE_HYBRID]
    try:
        expanded = HybridKey.from_seed(hybrid.secret).public_key
    except ValueError as exc:
        raise Refused(WRAP_FAILED, "plaintext", "the team seed gives no key") from exc
    if expanded != team_public_key:
        raise Refused(WRAP_FAILED, "plaintext", "the team seed is not the listed component's pair")
