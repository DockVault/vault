"""A test-only reference for the account private-key envelope of version 2.

``docs/design/vault-private-key-envelope-v2.md`` defines the format. This module is that document written as code,
so the vectors in ``tests/fixtures/crypto/private-key-envelope-v2/`` can be made and checked without the
application. It imports no DockVault code, and nothing in ``app/`` or ``static/`` imports it: the browser's reader
in ``static/js/ecc_crypto.js`` is written apart from it and held to the same vectors
(``tests/test_private_key_envelope_v2_reader.py``), and no build writes the format yet.
``tests/js/private_key_envelope_v2.js`` opens the same vectors a second time, on the browser's own platform
(WebCrypto under Node).

What is here, by the document's sections: the bytes (3), the key derivation and its bounds (4), what each seal
binds (5), the reading order and its answers (7), writing and rewriting (8), the read-back (9) and the recovery
kit (10). The registry is read as data from ``docs/crypto-suites.json``; which suites a build implements is a
parameter (``Build``), so one envelope can be read as a build that implements a suite and as one that does not.

The secret of a key record of a type the reference does not implement is kept as bytes and never interpreted.
That holds for the hybrid key's 32-byte seed too: nothing here expands it, so a seed in the vectors is not the
seed of any public key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ROOT = Path(__file__).resolve().parents[1]
REGISTRY_FILE = ROOT / "docs" / "crypto-suites.json"

# ----------------------------------------------------------------------------------------------------------------
# 2. Where the envelope sits; 3. the bytes
# ----------------------------------------------------------------------------------------------------------------

VERSION = 2
MAGIC = b"DVPK"
HEADER_BYTES = 6                    # magic (4), version (1), outer record count (1)
MAX_SERIALIZED = 16_384             # UTF-8 bytes of the JSON text, the bound every envelope version keeps
MAX_BINARY = 12_000                 # the decoded env member
MIN_OUTER_RECORDS = 1
MAX_OUTER_RECORDS = 16
OUTER_HEAD_BYTES = 4                # type (2), length (2)
MAX_OUTER_VALUE = 2_048
MAX_PRF_SLOTS = 8
INNER_HEAD_BYTES = 10               # key suite (2), generation (4), secret length (4)
MIN_INNER_RECORDS = 1
MAX_INNER_RECORDS = 16
MAX_SECRET = 4_096
MAX_PLAINTEXT = 8_192
MIN_GENERATION = 1
MAX_GENERATION = 2 ** 31 - 1

SALT_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
ENVELOPE_KEY_BYTES = 32
WRAPPED_BYTES = ENVELOPE_KEY_BYTES + TAG_BYTES
MAX_CREDENTIAL_ID = 1_023
PRF_INPUT_BYTES = 32

MIN_BODY = NONCE_BYTES + INNER_HEAD_BYTES + 1 + TAG_BYTES
MAX_BODY = NONCE_BYTES + MAX_PLAINTEXT + TAG_BYTES

# Outer record types. 0x0000 is never a type; every other value is a type a later version may define.
TYPE_PASSPHRASE = 0x0001
TYPE_PRF = 0x0002
KNOWN_TYPES = (TYPE_PASSPHRASE, TYPE_PRF)

# Registry ids this document names. 0x0000 and 0xffff are never registry ids.
NEVER_IDS = (0x0000, 0xFFFF)
ENVELOPE_V2 = 0x0503
KDF_PBKDF2_SHA256 = 0x0511
KDF_PBKDF2_SHA512 = 0x0512
KDF_ARGON2ID = 0x0513
KEY_P384 = 0x0101
KEY_HYBRID = 0x0102
RECORD_KINDS = ("key", "signature")
PBKDF2_HASHES = {KDF_PBKDF2_SHA256: "sha256", KDF_PBKDF2_SHA512: "sha512"}
PBKDF2_COST_BYTES = 4

# ----------------------------------------------------------------------------------------------------------------
# 4. The key derivation and its bounds
# ----------------------------------------------------------------------------------------------------------------

READER_FLOOR = 600_000              # frozen with this version: never raised, never lowered
READER_CEILING = 10_000_000         # frozen with this version: a writer never writes above it
WRITER_FLOOR = 600_000              # its first value; a later release may raise it, never lower it

# ----------------------------------------------------------------------------------------------------------------
# 10. The recovery kit
# ----------------------------------------------------------------------------------------------------------------

KIT_TYPE = "dockvault-zk-recovery-key"
KIT_VERSION = 2
KIT_VERSIONS_READ = (1, 2)
KIT_MAX_FILE = 65_536
KIT_MAX_FIELD = 4_096
KIT_FIELDS = ("user_id", "fingerprint", "public_key")

# ----------------------------------------------------------------------------------------------------------------
# The answers, from docs/design/vault-client-crypto-errors-v1.md
# ----------------------------------------------------------------------------------------------------------------

ENVELOPE_INVALID = "ENVELOPE_INVALID"
ENVELOPE_UNSUPPORTED = "ENVELOPE_UNSUPPORTED"
WORK_FACTOR_REJECTED = "WORK_FACTOR_REJECTED"
AUTH_FAILED = "AUTH_FAILED"
KEY_UNUSABLE = "KEY_UNUSABLE"
KEY_MISMATCH = "KEY_MISMATCH"
RECOVERY_KIT_INVALID = "RECOVERY_KIT_INVALID"
RECOVERY_KIT_UNSUPPORTED = "RECOVERY_KIT_UNSUPPORTED"

# The reading steps of section 7, by number.
STEP_SIZE, STEP_JSON, STEP_VERSION, STEP_MEMBERS, STEP_ENCODING, STEP_HEADER, STEP_RECORDS = 1, 2, 3, 4, 5, 6, 7
STEP_KDF, STEP_COST, STEP_SLOT, STEP_BODY, STEP_KEY_RECORDS, STEP_ACCOUNT_KEY = 8, 9, 10, 11, 12, 13
# The steps of a recovery kit, section 10.
KIT_STEP_SIZE, KIT_STEP_JSON, KIT_STEP_TYPE, KIT_STEP_VERSION, KIT_STEP_FIELDS, KIT_STEP_ENVELOPE = 1, 2, 3, 4, 5, 6


class Refused(Exception):
    """The reader's answer: a code of the client crypto-error contract and the step that gave it."""

    def __init__(self, answer: str, step: int, why: str):
        super().__init__(f"{answer} at step {step}: {why}")
        self.answer = answer
        self.step = step
        self.why = why


class NotVersion2(Exception):
    """Not this version: the envelope goes to the reader its ``v`` member names, unchanged (``v1`` or ``legacy``)."""

    def __init__(self, route: str):
        super().__init__(route)
        self.route = route


class ReadBackFailed(Exception):
    """What the writer is about to send does not read back as what it meant to write (section 9)."""


def _refuse(answer: str, step: int, why: str):
    raise Refused(answer, step, why)


# ----------------------------------------------------------------------------------------------------------------
# The registry, as data
# ----------------------------------------------------------------------------------------------------------------


def load_registry(path: Path = REGISTRY_FILE) -> dict:
    """Every registry id as an int, with its kind and status. Read as JSON; no application code is imported."""
    data = json.loads(path.read_text(encoding="utf-8"))
    return {int(s["id"], 16): (s["kind"], s["status"]) for s in data["suites"]}


@dataclass(frozen=True)
class Build:
    """What a build implements: the envelope-kdf suites it derives with and the key types it uses."""

    kdfs: frozenset
    key_types: frozenset


REFERENCE_BUILD = Build(frozenset({KDF_PBKDF2_SHA256, KDF_PBKDF2_SHA512}), frozenset({KEY_P384}))
SHA256_ONLY_BUILD = Build(frozenset({KDF_PBKDF2_SHA256}), frozenset({KEY_P384}))


# ----------------------------------------------------------------------------------------------------------------
# 3. The records
# ----------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Outer:
    """An outer record: type (2), length (2), value. Outside the encryption, bound by the body's seal."""

    type: int
    value: bytes

    def encode(self) -> bytes:
        return struct.pack(">HH", self.type, len(self.value)) + self.value


@dataclass(frozen=True)
class Record:
    """A key record of the body: key suite (2), generation (4), secret length (4), secret."""

    suite: int
    generation: int
    secret: bytes

    def encode(self) -> bytes:
        return struct.pack(">HII", self.suite, self.generation, len(self.secret)) + self.secret

    @property
    def order(self) -> tuple:
        return (self.suite, self.generation)


@dataclass(frozen=True)
class PassphraseSlot:
    kdf_suite: int
    cost: bytes
    salt: bytes
    nonce: bytes
    wrapped: bytes

    def prefix(self) -> bytes:
        """The value's bytes before the nonce: what the slot's seal binds besides the header and the record head."""
        return struct.pack(">HB", self.kdf_suite, len(self.cost)) + self.cost + self.salt

    def value(self) -> bytes:
        return self.prefix() + self.nonce + self.wrapped


@dataclass(frozen=True)
class PrfSlot:
    unlock_suite: int
    credential_id: bytes
    prf_input: bytes
    nonce: bytes
    wrapped: bytes

    def value(self) -> bytes:
        return (struct.pack(">HH", self.unlock_suite, len(self.credential_id)) + self.credential_id
                + self.prf_input + self.nonce + self.wrapped)


def passphrase_slot_length(cost_bytes: int) -> int:
    return 2 + 1 + cost_bytes + SALT_BYTES + NONCE_BYTES + WRAPPED_BYTES


def prf_slot_length(credential_id_bytes: int) -> int:
    return 2 + 2 + credential_id_bytes + PRF_INPUT_BYTES + NONCE_BYTES + WRAPPED_BYTES


def parse_passphrase_slot(value: bytes) -> PassphraseSlot:
    """The framing of section 3.3; the cost's own layout is the KDF suite's (section 4) and is read later."""
    if len(value) < 3:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "passphrase slot too short")
    kdf_suite, cost_len = struct.unpack(">HB", value[:3])
    if cost_len < 1 or len(value) != passphrase_slot_length(cost_len):
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "passphrase slot length")
    pos = 3
    cost = value[pos:pos + cost_len]
    pos += cost_len
    salt = value[pos:pos + SALT_BYTES]
    pos += SALT_BYTES
    nonce = value[pos:pos + NONCE_BYTES]
    pos += NONCE_BYTES
    return PassphraseSlot(kdf_suite, cost, salt, nonce, value[pos:])


def parse_prf_slot(value: bytes) -> PrfSlot:
    """The framing of section 3.4. A PRF slot is read, checked and kept; this version never unlocks with one."""
    if len(value) < 4:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "PRF slot too short")
    unlock_suite, id_len = struct.unpack(">HH", value[:4])
    if unlock_suite in NEVER_IDS:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "PRF slot names no suite")
    if not 1 <= id_len <= MAX_CREDENTIAL_ID or len(value) != prf_slot_length(id_len):
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "PRF slot length")
    pos = 4
    cred = value[pos:pos + id_len]
    pos += id_len
    prf_input = value[pos:pos + PRF_INPUT_BYTES]
    pos += PRF_INPUT_BYTES
    nonce = value[pos:pos + NONCE_BYTES]
    pos += NONCE_BYTES
    return PrfSlot(unlock_suite, cred, prf_input, nonce, value[pos:])


def encode_records(records: Iterable[Record]) -> bytes:
    return b"".join(r.encode() for r in records)


def parse_records(plaintext: bytes) -> list:
    """The body's key records (section 3.6): framing, bounds and order, before any record is used."""
    out, pos = [], 0
    while pos < len(plaintext):
        if pos + INNER_HEAD_BYTES > len(plaintext):
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "record head cut short")
        suite, generation, slen = struct.unpack(">HII", plaintext[pos:pos + INNER_HEAD_BYTES])
        if suite in NEVER_IDS:
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "record names no suite")
        if not MIN_GENERATION <= generation <= MAX_GENERATION:
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "generation out of range")
        if not 1 <= slen <= MAX_SECRET:
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "secret length out of range")
        pos += INNER_HEAD_BYTES
        if pos + slen > len(plaintext):
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "secret cut short")
        out.append(Record(suite, generation, plaintext[pos:pos + slen]))
        pos += slen
    if not MIN_INNER_RECORDS <= len(out) <= MAX_INNER_RECORDS:
        _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "record count")
    orders = [r.order for r in out]
    if any(a >= b for a, b in zip(orders, orders[1:])):
        _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "records not in strictly ascending order")
    return out


# ----------------------------------------------------------------------------------------------------------------
# 4. The key derivation; 5. what each seal binds
# ----------------------------------------------------------------------------------------------------------------


def derive(kdf_suite: int, passphrase: str, salt: bytes, iterations: int) -> bytes:
    """The slot key: PBKDF2 over the passphrase's UTF-8 bytes as typed, with no normalisation, 32 bytes."""
    return hashlib.pbkdf2_hmac(PBKDF2_HASHES[kdf_suite], passphrase.encode("utf-8"), salt, iterations, 32)


def pbkdf2_cost(iterations: int) -> bytes:
    return struct.pack(">I", iterations)


def slot_aad(outer_type: int, value_length: int, prefix: bytes) -> bytes:
    """A slot's seal binds the magic and version, its own record head, and its value up to its nonce."""
    return MAGIC + bytes([VERSION]) + struct.pack(">HH", outer_type, value_length) + prefix


def seal_passphrase_slot(envelope_key: bytes, *, passphrase: str, kdf_suite: int, iterations: int, salt: bytes,
                         nonce: bytes, derive_fn: Callable = derive) -> Outer:
    cost = pbkdf2_cost(iterations)
    prefix = struct.pack(">HB", kdf_suite, len(cost)) + cost + salt
    length = passphrase_slot_length(len(cost))
    k_slot = derive_fn(kdf_suite, passphrase, salt, iterations)
    wrapped = AESGCM(k_slot).encrypt(nonce, envelope_key, slot_aad(TYPE_PASSPHRASE, length, prefix))
    return Outer(TYPE_PASSPHRASE, prefix + nonce + wrapped)


def order_outer(records: Iterable[Outer]) -> list:
    """Ascending by type; records of one type keep the order they were given (a stable sort)."""
    return sorted(records, key=lambda o: o.type)


def assemble(outer: Iterable[Outer], plaintext: bytes, *, envelope_key: bytes, body_nonce: bytes) -> bytes:
    """header || outer records || body nonce || AES-256-GCM(envelope key, plaintext, every byte before the nonce)."""
    outer = list(outer)
    pre = MAGIC + bytes([VERSION, len(outer)]) + b"".join(o.encode() for o in outer)
    return pre + body_nonce + AESGCM(envelope_key).encrypt(body_nonce, plaintext, pre)


def serialize(binary: bytes) -> str:
    """The text a writer stores and sends: exactly this, no whitespace, v first."""
    return json.dumps({"v": VERSION, "env": base64.b64encode(binary).decode("ascii")}, separators=(",", ":"))


# ----------------------------------------------------------------------------------------------------------------
# 8. Writing
# ----------------------------------------------------------------------------------------------------------------


def check_writer_cost(kdf_suite: int, iterations: int) -> None:
    """A writer writes only a PBKDF2 suite, at no less than the writer's floor and no more than the reader's ceiling."""
    if kdf_suite not in PBKDF2_HASHES:
        raise ValueError("the writer of this version derives only with a PBKDF2 suite")
    if not WRITER_FLOOR <= iterations <= READER_CEILING:
        raise ValueError("a writer never writes below its floor or above the reader's ceiling")


def seal(records: Iterable[Record], *, passphrase: str, kdf_suite: int, iterations: int, salt: bytes,
         slot_nonce: bytes, body_nonce: bytes, envelope_key: bytes, others: Iterable[Outer] = (),
         derive_fn: Callable = derive) -> str:
    """A whole envelope: one passphrase slot, the other outer records given (kept byte for byte), and the body."""
    check_writer_cost(kdf_suite, iterations)
    records = list(records)
    orders = [r.order for r in records]
    if any(a >= b for a, b in zip(orders, orders[1:])):
        raise ValueError("records must be given in strictly ascending (suite, generation) order")
    others = list(others)
    if any(o.type == TYPE_PASSPHRASE for o in others):
        raise ValueError("an envelope has exactly one passphrase slot")
    slot = seal_passphrase_slot(envelope_key, passphrase=passphrase, kdf_suite=kdf_suite, iterations=iterations,
                                salt=salt, nonce=slot_nonce, derive_fn=derive_fn)
    binary = assemble(order_outer([slot, *others]), encode_records(records), envelope_key=envelope_key,
                      body_nonce=body_nonce)
    return serialize(binary)


# ----------------------------------------------------------------------------------------------------------------
# 7. Reading
# ----------------------------------------------------------------------------------------------------------------


@dataclass
class Opened:
    """What a reader holds after a successful read: everything it must keep for a later rewrite."""

    binary: bytes
    outer: list
    slot: PassphraseSlot
    prf_slots: list
    envelope_key: bytes
    records: list
    account_key_der: bytes
    account_generation: int
    kdf_suite: int
    iterations: int

    @property
    def kept_outer(self) -> list:
        """Every outer record but the passphrase slot, in place: what a rewrite copies byte for byte."""
        return [o for o in self.outer if o.type != TYPE_PASSPHRASE]


def _is_integer(value) -> bool:
    """As a browser reads a JSON number: 2 and 2.0 are the same integer; true is not a number."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def _utf8_len(text: str) -> int:
    return len(text.encode("utf-8"))


def _refuse_constant(name: str):
    """Python's JSON reader takes NaN, Infinity and -Infinity, which a browser's JSON.parse refuses: so does this."""
    raise ValueError(f"{name} is not JSON")


def _canonical_b64(value) -> bytes:
    if not isinstance(value, str):
        _refuse(ENVELOPE_INVALID, STEP_ENCODING, "env is not a string")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        _refuse(ENVELOPE_INVALID, STEP_ENCODING, "env is not base64")
    if base64.b64encode(raw).decode("ascii") != value:
        _refuse(ENVELOPE_INVALID, STEP_ENCODING, "env is not canonical base64")
    return raw


def parse(raw, *, registry: Optional[dict] = None, build: Build = REFERENCE_BUILD):
    """Steps 1 to 9: everything a reader checks before it derives a key. Costs no key derivation."""
    registry = load_registry() if registry is None else registry
    obj = raw
    if isinstance(raw, str):
        if _utf8_len(raw) > MAX_SERIALIZED:
            _refuse(ENVELOPE_INVALID, STEP_SIZE, "serialized envelope too large")
        try:
            obj = json.loads(raw, parse_constant=_refuse_constant)
        except ValueError:
            _refuse(ENVELOPE_INVALID, STEP_JSON, "not JSON")
    if not isinstance(obj, dict):
        _refuse(ENVELOPE_INVALID, STEP_JSON, "not a JSON object")
    if not isinstance(raw, str) and _utf8_len(json.dumps(obj, separators=(",", ":"))) > MAX_SERIALIZED:
        _refuse(ENVELOPE_INVALID, STEP_SIZE, "serialized envelope too large")

    if "v" not in obj:
        raise NotVersion2("legacy")
    v = obj["v"]
    if _is_integer(v) and v > VERSION:
        _refuse(ENVELOPE_UNSUPPORTED, STEP_VERSION, "a later version")
    if not (_is_integer(v) and v == VERSION):
        raise NotVersion2("v1")

    if set(obj) != {"v", "env"}:
        _refuse(ENVELOPE_INVALID, STEP_MEMBERS, "members")
    binary = _canonical_b64(obj["env"])
    if len(binary) > MAX_BINARY:
        _refuse(ENVELOPE_INVALID, STEP_ENCODING, "decoded envelope too large")

    if len(binary) < HEADER_BYTES or binary[:4] != MAGIC or binary[4] != VERSION:
        _refuse(ENVELOPE_INVALID, STEP_HEADER, "header")
    count = binary[5]
    if not MIN_OUTER_RECORDS <= count <= MAX_OUTER_RECORDS:
        _refuse(ENVELOPE_INVALID, STEP_HEADER, "outer record count")

    pos, outer = HEADER_BYTES, []
    for _ in range(count):
        if pos + OUTER_HEAD_BYTES > len(binary):
            _refuse(ENVELOPE_INVALID, STEP_RECORDS, "outer record head cut short")
        rtype, length = struct.unpack(">HH", binary[pos:pos + OUTER_HEAD_BYTES])
        if rtype == 0x0000:
            _refuse(ENVELOPE_INVALID, STEP_RECORDS, "outer record type 0")
        if not 1 <= length <= MAX_OUTER_VALUE:
            _refuse(ENVELOPE_INVALID, STEP_RECORDS, "outer record length")
        pos += OUTER_HEAD_BYTES
        if pos + length > len(binary):
            _refuse(ENVELOPE_INVALID, STEP_RECORDS, "outer record cut short")
        outer.append(Outer(rtype, binary[pos:pos + length]))
        pos += length
    types = [o.type for o in outer]
    if types != sorted(types):
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "outer records not in ascending type order")
    slots = [o for o in outer if o.type == TYPE_PASSPHRASE]
    if len(slots) != 1:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "not exactly one passphrase slot")
    prf = [o for o in outer if o.type == TYPE_PRF]
    if len(prf) > MAX_PRF_SLOTS:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "too many PRF slots")
    slot = parse_passphrase_slot(slots[0].value)
    prf_slots = [parse_prf_slot(o.value) for o in prf]
    body = binary[pos:]
    if not MIN_BODY <= len(body) <= MAX_BODY:
        _refuse(ENVELOPE_INVALID, STEP_RECORDS, "body length")

    if slot.kdf_suite in NEVER_IDS:
        _refuse(ENVELOPE_INVALID, STEP_KDF, "the slot names no suite")
    entry = registry.get(slot.kdf_suite)
    if entry is None:
        _refuse(ENVELOPE_UNSUPPORTED, STEP_KDF, "a key derivation this build does not know")
    if entry[0] != "envelope-kdf":
        _refuse(ENVELOPE_INVALID, STEP_KDF, "a suite of another kind")
    if slot.kdf_suite not in build.kdfs:
        _refuse(ENVELOPE_UNSUPPORTED, STEP_KDF, "a key derivation this build does not implement")

    if len(slot.cost) != PBKDF2_COST_BYTES:
        _refuse(ENVELOPE_INVALID, STEP_COST, "cost layout")
    (iterations,) = struct.unpack(">I", slot.cost)
    if not READER_FLOOR <= iterations <= READER_CEILING:
        _refuse(WORK_FACTOR_REJECTED, STEP_COST, "iterations outside the frozen bounds")

    return {"binary": binary, "outer": outer, "slot": slot, "prf_slots": prf_slots, "body_at": pos,
            "iterations": iterations}


def _p384_point(der: bytes) -> bytes:
    try:
        key = serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError):
        _refuse(KEY_UNUSABLE, STEP_ACCOUNT_KEY, "not a PKCS#8 private key")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        _refuse(KEY_UNUSABLE, STEP_ACCOUNT_KEY, "not a P-384 key")
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def open_envelope(raw, passphrase: str, *, registered_point: bytes, registry: Optional[dict] = None,
                  build: Build = REFERENCE_BUILD, derive_fn: Callable = derive) -> Opened:
    """Steps 1 to 13. The registered point is the account's P-384 public key the server returned, 97 bytes."""
    if not isinstance(registered_point, bytes) or len(registered_point) != 97 or registered_point[0] != 0x04:
        raise TypeError("a reader cannot check the key without the account's registered point; it fails closed")
    registry = load_registry() if registry is None else registry
    p = parse(raw, registry=registry, build=build)
    slot, binary, pos = p["slot"], p["binary"], p["body_at"]

    k_slot = derive_fn(slot.kdf_suite, passphrase, slot.salt, p["iterations"])
    aad = slot_aad(TYPE_PASSPHRASE, len(slot.value()), slot.prefix())
    try:
        envelope_key = AESGCM(k_slot).decrypt(slot.nonce, slot.wrapped, aad)
    except InvalidTag:
        _refuse(AUTH_FAILED, STEP_SLOT, "the passphrase slot does not open")

    body = binary[pos:]
    try:
        plaintext = AESGCM(envelope_key).decrypt(body[:NONCE_BYTES], body[NONCE_BYTES:], binary[:pos])
    except InvalidTag:
        _refuse(ENVELOPE_INVALID, STEP_BODY, "the body does not open although the passphrase did")

    records = parse_records(plaintext)
    for r in records:
        entry = registry.get(r.suite)
        if entry is not None and entry[0] not in RECORD_KINDS:
            _refuse(ENVELOPE_INVALID, STEP_KEY_RECORDS, "a record names a suite of another kind")

    accounts = [r for r in records if r.suite == KEY_P384]
    if not accounts:
        _refuse(ENVELOPE_INVALID, STEP_ACCOUNT_KEY, "no P-384 account key")
    matching = [r for r in accounts if _p384_point(r.secret) == registered_point]
    if not matching:
        _refuse(KEY_MISMATCH, STEP_ACCOUNT_KEY, "no P-384 record is the registered key")
    account = matching[0]
    return Opened(binary=binary, outer=p["outer"], slot=slot, prf_slots=p["prf_slots"], envelope_key=envelope_key,
                  records=records, account_key_der=account.secret, account_generation=account.generation,
                  kdf_suite=slot.kdf_suite, iterations=p["iterations"])


# ----------------------------------------------------------------------------------------------------------------
# 8. Rewriting: what is kept
# ----------------------------------------------------------------------------------------------------------------


def _merge(records: Iterable[Record], add: Iterable[Record]) -> list:
    merged = list(records)
    for new in add:
        if any(r.order == new.order for r in merged):
            raise ValueError("a record of this suite and generation is already there")
        merged.append(new)
    return sorted(merged, key=lambda r: r.order)


def opens_the_slot(opened: Opened, passphrase: str, derive_fn: Callable = derive) -> bool:
    """Whether ``passphrase`` is the one that opened this envelope: it opens its passphrase slot to its envelope key."""
    slot = opened.slot
    k_slot = derive_fn(slot.kdf_suite, passphrase, slot.salt, opened.iterations)
    try:
        key = AESGCM(k_slot).decrypt(slot.nonce, slot.wrapped, slot_aad(TYPE_PASSPHRASE, len(slot.value()),
                                                                          slot.prefix()))
    except InvalidTag:
        return False
    return key == opened.envelope_key


def rewrite(opened: Opened, *, passphrase: str, kdf_suite: int, iterations: int, salt: bytes, slot_nonce: bytes,
            body_nonce: bytes, add: Iterable[Record] = (), derive_fn: Callable = derive) -> str:
    """A rewrite by a writer that holds the passphrase, the same one, typed again: the same envelope key, a new
    passphrase slot (fresh salt and nonce), every other outer record byte for byte in place, every key record kept
    and the new ones added. Another passphrase is a passphrase change (``change_passphrase``), never a rewrite."""
    if not opens_the_slot(opened, passphrase, derive_fn):
        raise ValueError("another passphrase is a passphrase change, which draws a new envelope key")
    return seal(_merge(opened.records, add), passphrase=passphrase, kdf_suite=kdf_suite, iterations=iterations,
                salt=salt, slot_nonce=slot_nonce, body_nonce=body_nonce, envelope_key=opened.envelope_key,
                others=opened.kept_outer, derive_fn=derive_fn)


def change_passphrase(opened: Opened, *, new_passphrase: str, kdf_suite: int, iterations: int, salt: bytes,
                      slot_nonce: bytes, body_nonce: bytes, envelope_key: bytes, add: Iterable[Record] = (),
                      derive_fn: Callable = derive) -> str:
    """A passphrase change (section 8): a new envelope key, a new passphrase slot under the new passphrase, no PRF
    slot and no outer record of another type (each may hold the earlier envelope key), every key record kept and
    the new ones added, the body sealed under the new key."""
    if envelope_key == opened.envelope_key:
        raise ValueError("a passphrase change draws a new envelope key")
    if opens_the_slot(opened, new_passphrase, derive_fn):
        raise ValueError("the same passphrase is a rewrite, not a change")
    return seal(_merge(opened.records, add), passphrase=new_passphrase, kdf_suite=kdf_suite, iterations=iterations,
                salt=salt, slot_nonce=slot_nonce, body_nonce=body_nonce, envelope_key=envelope_key, others=(),
                derive_fn=derive_fn)


def rewrite_keeping_slot(opened: Opened, *, body_nonce: bytes, add: Iterable[Record] = ()) -> str:
    """A rewrite by a writer that does not hold the passphrase: every outer record, the passphrase slot too, is
    copied byte for byte; only the body is sealed again, under a fresh nonce."""
    return serialize(assemble(opened.outer, encode_records(_merge(opened.records, add)),
                              envelope_key=opened.envelope_key, body_nonce=body_nonce))


# ----------------------------------------------------------------------------------------------------------------
# 9. The read-back
# ----------------------------------------------------------------------------------------------------------------


def read_back(text: str, passphrase: str, *, expected_records: list, expected_kept: list, registered_point: bytes,
              registry: Optional[dict] = None, build: Build = REFERENCE_BUILD, derive_fn: Callable = derive) -> Opened:
    """Read what is about to be sent, as a reader would, deriving the key again from the passphrase as typed, and
    hold it to what the writer meant to write. Any difference refuses the write; the old envelope stays."""
    try:
        opened = open_envelope(text, passphrase, registered_point=registered_point, registry=registry, build=build,
                               derive_fn=derive_fn)
    except (Refused, NotVersion2) as failure:
        raise ReadBackFailed(f"does not read back: {failure}") from failure
    if [r.encode() for r in opened.records] != [r.encode() for r in expected_records]:
        raise ReadBackFailed("the key records read back are not the ones written")
    if [o.encode() for o in opened.kept_outer] != [o.encode() for o in expected_kept]:
        raise ReadBackFailed("a kept outer record did not survive")
    return opened


# ----------------------------------------------------------------------------------------------------------------
# 10. The recovery kit
# ----------------------------------------------------------------------------------------------------------------


def write_kit(records: Iterable[Record], *, recovery_passphrase: str, user_id: str, fingerprint: str,
              public_key_pem: str, iterations: int, salt: bytes, slot_nonce: bytes, body_nonce: bytes,
              envelope_key: bytes, kdf_suite: int = KDF_PBKDF2_SHA256, derive_fn: Callable = derive) -> str:
    """A kit of version 2: the wrapper of version 1 with ``version`` 2, around an envelope of its own (its own
    envelope key, its one passphrase slot, no other outer record) holding every key record."""
    envelope = seal(records, passphrase=recovery_passphrase, kdf_suite=kdf_suite, iterations=iterations, salt=salt,
                    slot_nonce=slot_nonce, body_nonce=body_nonce, envelope_key=envelope_key, derive_fn=derive_fn)
    kit = {"type": KIT_TYPE, "version": KIT_VERSION, "user_id": user_id, "fingerprint": fingerprint,
           "public_key": public_key_pem, "recovery": json.loads(envelope)}
    return json.dumps(kit, separators=(",", ":"))


def read_kit(text) -> tuple:
    """The wrapper of section 10. Returns the kit and the envelope it carries, which is read by its own ``v``."""
    if not isinstance(text, str):
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_SIZE, "not text")
    if _utf8_len(text) > KIT_MAX_FILE:
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_SIZE, "file too large")
    try:
        kit = json.loads(text, parse_constant=_refuse_constant)
    except ValueError:
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_JSON, "not JSON")
    if not isinstance(kit, dict):
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_JSON, "not a JSON object")
    if kit.get("type") != KIT_TYPE:
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_TYPE, "not a recovery kit")
    version = kit.get("version")
    if not (_is_integer(version) and version in KIT_VERSIONS_READ):
        _refuse(RECOVERY_KIT_UNSUPPORTED, KIT_STEP_VERSION, "a kit version this build does not read")
    for name in KIT_FIELDS:
        value = kit.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or _utf8_len(value) > KIT_MAX_FIELD:
            _refuse(RECOVERY_KIT_INVALID, KIT_STEP_FIELDS, f"field {name}")
    if not isinstance(kit.get("recovery"), dict):
        _refuse(RECOVERY_KIT_INVALID, KIT_STEP_ENVELOPE, "no envelope")
    return kit, kit["recovery"]


def restore(kit_text: str, recovery_passphrase: str, *, new_passphrase: str, registered_point: bytes,
            iterations: int, salt: bytes, slot_nonce: bytes, body_nonce: bytes, envelope_key: bytes,
            registry: Optional[dict] = None, build: Build = REFERENCE_BUILD, derive_fn: Callable = derive) -> str:
    """A new stored envelope from a kit: a new envelope key, a new passphrase slot, every key record of the kit.
    No outer record of the kit is carried: each belongs to the kit's own envelope key."""
    _kit, envelope = read_kit(kit_text)
    opened = open_envelope(envelope, recovery_passphrase, registered_point=registered_point, registry=registry,
                           build=build, derive_fn=derive_fn)
    return seal(opened.records, passphrase=new_passphrase, kdf_suite=KDF_PBKDF2_SHA256, iterations=iterations,
                salt=salt, slot_nonce=slot_nonce, body_nonce=body_nonce, envelope_key=envelope_key,
                derive_fn=derive_fn)


# ----------------------------------------------------------------------------------------------------------------
# Fixed test inputs: every value is derived from its name, so the vectors carry nothing secret
# ----------------------------------------------------------------------------------------------------------------

LABEL = b"dockvault test-only private-key-envelope-v2 "
P384_ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)


def fixed(name: str, length: int) -> bytes:
    """``length`` bytes derived from ``name``: SHAKE-256 over a test-only label and the name."""
    return hashlib.shake_256(LABEL + name.encode("ascii")).digest(length)


def p384_test_key(name: str) -> ec.EllipticCurvePrivateKey:
    scalar = int.from_bytes(hashlib.sha384(LABEL + b"p384 " + name.encode("ascii")).digest(), "big")
    return ec.derive_private_key(scalar % (P384_ORDER - 1) + 1, ec.SECP384R1())


def pkcs8_der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def public_point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def public_pem(key: ec.EllipticCurvePrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii").rstrip("\n")


# ----------------------------------------------------------------------------------------------------------------
# The edits the refusal vectors are made with: each is applied to a well-formed envelope or kit
# ----------------------------------------------------------------------------------------------------------------


def split(binary: bytes) -> tuple:
    """header, outer records, body, read by the header's count. Only for editing a well-formed envelope."""
    count, pos, outer = binary[5], HEADER_BYTES, []
    for _ in range(count):
        rtype, length = struct.unpack(">HH", binary[pos:pos + OUTER_HEAD_BYTES])
        outer.append(Outer(rtype, binary[pos + OUTER_HEAD_BYTES:pos + OUTER_HEAD_BYTES + length]))
        pos += OUTER_HEAD_BYTES + length
    return binary[:HEADER_BYTES], outer, binary[pos:]


def join(header: bytes, outer: list, body: bytes) -> bytes:
    return header[:5] + bytes([len(outer) & 0xFF]) + b"".join(o.encode() for o in outer) + body


def _env_of(text: str) -> bytes:
    return base64.b64decode(json.loads(text)["env"])


def _text_of_size(v: int, size: int) -> str:
    head, tail = '{"v":%d,"env":"' % v, '"}'
    return head + "A" * (size - len(head) - len(tail)) + tail


def _transform_env(env: str, how: str) -> str:
    if how == "strip-padding":
        assert env.endswith("=")
        return env.rstrip("=")
    if how == "append-newline":
        return env + "\n"
    if how == "extra-pad-bits":
        # The last character before one '=' carries two unused bits; setting one gives the same bytes.
        assert env.endswith("=") and not env.endswith("==")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last = alphabet.index(env[-2])
        assert last & 0b11 == 0
        return env[:-2] + alphabet[last | 0b01] + "="
    raise ValueError(how)


def apply_edit(text: str, ops: list, *, envelope_key: bytes) -> str:
    """Apply a refusal vector's edits, in order, to the text of an envelope."""
    for op in ops:
        kind = op["op"]
        if kind == "text":
            value = op["value"]
            text = "".join(value) if isinstance(value, list) else value
            continue
        if kind == "text_of_size":
            text = _text_of_size(op["v"], op["bytes"])
            continue
        if kind == "members":
            obj = json.loads(text)
            for name in op.get("drop", ()):
                del obj[name]
            obj.update(op.get("set", {}))
            text = json.dumps(obj, separators=(",", ":"))
            continue
        if kind == "env":
            obj = json.loads(text)
            obj["env"] = _transform_env(obj["env"], op["transform"])
            text = json.dumps(obj, separators=(",", ":"))
            continue
        binary = _env_of(text)
        if kind == "set":
            at, value = op["at"], bytes.fromhex(op["hex"])
            binary = binary[:at] + value + binary[at + len(value):]
        elif kind == "flip":
            binary = binary[:op["at"]] + bytes([binary[op["at"]] ^ 0x01]) + binary[op["at"] + 1:]
        elif kind == "truncate":
            binary = binary[:op["to"]]
        elif kind == "append_zeros":
            binary = binary + bytes(op["count"])
        elif kind in ("drop_outer", "insert_outer", "swap_outer", "slot_cost", "reseal_body"):
            header, outer, body = split(binary)
            if kind == "drop_outer":
                del outer[op["index"]]
            elif kind == "insert_outer":
                outer.insert(op["index"], Outer(op["type"], bytes.fromhex("".join(op["value"]))))
            elif kind == "swap_outer":
                outer[op["a"]], outer[op["b"]] = outer[op["b"]], outer[op["a"]]
            elif kind == "slot_cost":
                i = [o.type for o in outer].index(TYPE_PASSPHRASE)
                slot = parse_passphrase_slot(outer[i].value)
                cost = bytes.fromhex(op["hex"])
                outer[i] = Outer(TYPE_PASSPHRASE, struct.pack(">HB", slot.kdf_suite, len(cost)) + cost + slot.salt
                                 + slot.nonce + slot.wrapped)
            else:
                plaintext = bytes.fromhex("".join(op["plaintext"]))
                pre = join(header, outer, b"")
                # A vector may name the key it seals under: an envelope key the case does not hold.
                key = bytes.fromhex(op["envelope_key"]) if "envelope_key" in op else envelope_key
                body = body[:NONCE_BYTES] + AESGCM(key).encrypt(body[:NONCE_BYTES], plaintext, pre)
            binary = join(header, outer, body)
        else:
            raise ValueError(f"unknown edit {kind}")
        text = json.dumps({"v": VERSION, "env": base64.b64encode(binary).decode("ascii")}, separators=(",", ":"))
    return text


def apply_kit_edit(text: str, ops: list) -> str:
    """Apply a kit refusal's edits, in order, to the text of a recovery kit."""
    for op in ops:
        kind = op["op"]
        if kind == "text":
            value = op["value"]
            text = "".join(value) if isinstance(value, list) else value
        elif kind == "kit_of_size":
            head, tail = '{"type":"%s","version":2,"pad":"' % KIT_TYPE, '"}'
            text = head + "A" * (op["bytes"] - len(head) - len(tail)) + tail
        elif kind == "members":
            kit = json.loads(text)
            for name in op.get("drop", ()):
                del kit[name]
            kit.update(op.get("set", {}))
            text = json.dumps(kit, separators=(",", ":"))
        elif kind == "field_of_size":
            kit = json.loads(text)
            kit[op["field"]] = "A" * op["bytes"]
            text = json.dumps(kit, separators=(",", ":"))
        else:
            raise ValueError(f"unknown kit edit {kind}")
    return text
