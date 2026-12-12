"""A test-only reference for the signed statements of version 1.

``docs/design/vault-signed-statements-v1.md`` defines the format. This module is that document written as code, so
the vectors in ``tests/fixtures/crypto/signed-statements-v1/`` can be made and checked without the application. It
imports no DockVault code, and nothing in ``app/`` imports it: the signature suite it uses is reserved in the suite
registry, and no build signs or verifies a statement yet.

The signature is here twice, and the tests hold the two to each other:

* the library's: pyca's ECDSA on P-384 with SHA-384, which signs and verifies DER signatures, converted here to and
  from the format's fixed-length ``r || s``;
* a second verifier, written from FIPS 186-5 (section 6.4.2) on the standard library's integers and SHA-384, with
  its own P-384 arithmetic. It verifies only; it shares nothing with the library.

ECDSA draws a fresh nonce for each signature, so a writer's signature cannot be predicted. The vectors are signed
with the library's deterministic nonces (``deterministic_signing``) so that they can be signed again to the same
bytes; a verifier cannot tell the two apart, and nothing in the format depends on how the nonce was drawn.

The names follow the document's sections: the signing key (2), the bytes (3), the message and its prefixes (4), the
statement types (5), the sizes (6), reading (8) and writing (9).
"""

from __future__ import annotations

import hashlib
import itertools
import re
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature


# ----------------------------------------------------------------------------------------------------------------
# 2. The signing key: ECDSA on P-384 with SHA-384
# ----------------------------------------------------------------------------------------------------------------

SIG_ECDSA_P384_SHA384 = 0x0C01
KEY_P384 = 0x0101
NEVER_IDS = (0x0000, 0xFFFF)

# FIPS 186-5 and SP 800-186: the curve P-384.
P384_P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
P384_B = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
P384_GX = int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7", 16)
P384_GY = int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
P384_SCALAR_BYTES = 48
P384_POINT_BYTES = 97               # SEC 1 uncompressed point: 0x04 || X || Y
# A signature is r || s, each 48 bytes, big-endian; s is at most half the order (section 3.4).
SIGNATURE_BYTES = {SIG_ECDSA_P384_SHA384: 2 * P384_SCALAR_BYTES}
HALF_ORDER = P384_N // 2
HASH_BYTES = 48                     # SHA-384
KEY_CHECK_BYTES = 32

# The values taken from documents outside this repository; the vectors name each one's source.
EXTERNAL_VALUES = ("P384_P", "P384_B", "P384_N", "P384_GX", "P384_GY", "P384_POINT_BYTES", "HASH_BYTES")

# The signature suites this reference implements. Every other one is unsupported here.
IMPLEMENTED = frozenset({SIG_ECDSA_P384_SHA384})
# Section 10: every signature suite of this version but 0x0c01 is post-quantum and counts as stronger; their order
# among themselves is the design of the second's to set.
CLASSICAL_STRENGTH, POST_QUANTUM_STRENGTH = 1, 2
HYBRID_PUBLIC_KEY_BYTES = 1665      # docs/design/vault-zk-hybrid-wrap-v3.md, section 2
KEY_HYBRID = 0x0102

# The kinds of the registry ids the vectors use, and of every other signature the registry lists, frozen with them:
# an id the reference knows is judged by its kind, and an id it does not know is kept and never interpreted. The tests
# hold this table to the registry.
KINDS = {
    0x0101: "key", 0x0102: "key", 0x0103: "key", 0x0104: "key", 0x0105: "key", 0x0106: "key",
    0x0203: "wrap-direct", 0x0204: "wrap-direct", 0x0212: "wrap-team", 0x0213: "wrap-team",
    0x0222: "wrap-teampriv", 0x0223: "wrap-teampriv", 0x0231: "wrap-index", 0x0232: "wrap-index",
    0x0241: "wrap-linktoken", 0x0242: "wrap-linktoken", 0x0251: "wrap-proofkey",
    0x0711: "key-check",
    0x0C01: "signature", 0x0C02: "signature", 0x0C03: "signature", 0x0C04: "signature", 0x0C05: "signature",
    0x0C06: "signature", 0x0C11: "passkey-signature", 0x0C12: "passkey-signature", 0x0C13: "passkey-signature",
    0x0C21: "oidc-signature", 0x0C22: "oidc-signature", 0x0C23: "oidc-signature",
}


def named_scalar(name: str) -> int:
    """A public test key's scalar, derived from its name. Never a deployment's key."""
    digest = hashlib.sha384(b"dockvault-public-test-signing-key\x00" + name.encode("utf-8")).digest()
    return int.from_bytes(digest, "big") % (P384_N - 1) + 1


@dataclass(frozen=True)
class SigningKey:
    """An account signing key of section 2: the private scalar, its PKCS#8 record secret and its public point."""

    scalar: int

    @classmethod
    def named(cls, name: str) -> SigningKey:
        return cls(named_scalar(name))

    def private(self) -> ec.EllipticCurvePrivateKey:
        return ec.derive_private_key(self.scalar, ec.SECP384R1())

    @property
    def pkcs8(self) -> bytes:
        """The secret of the key record ``0x0c01`` in a version-2 private-key envelope."""
        return self.private().private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())

    @property
    def point(self) -> bytes:
        return self.private().public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)

    @property
    def key_hash(self) -> bytes:
        return key_hash(self.point)


def key_hash(public_key: bytes) -> bytes:
    """Section 2: a key is named by the SHA-384 of its public key bytes, never by a column the server fills."""
    return hashlib.sha384(public_key).digest()


def check_point(point) -> tuple:
    """A P-384 public key: 97 bytes, ``0x04``, both coordinates below p, on the curve. Returns (x, y)."""
    if not isinstance(point, (bytes, bytearray)) or len(point) != P384_POINT_BYTES or point[0] != 0x04:
        raise ValueError("not an uncompressed P-384 point")
    x = int.from_bytes(point[1:49], "big")
    y = int.from_bytes(point[49:], "big")
    if x >= P384_P or y >= P384_P or (y * y - (x * x * x - 3 * x + P384_B)) % P384_P:
        raise ValueError("not a point of P-384")
    return x, y


def served_key_hash(key_suite: int, served: bytes) -> bytes:
    """Section 2: the hash a caller compares with a statement, of a key it was served. The key is checked in its one
    form first (a P-384 point of 97 bytes, uncompressed, on the curve; a hybrid key of 1,665 bytes whose point keeps
    the same rule) and refused otherwise: a compressed point is never decompressed and hashed."""
    served = bytes(served)
    if key_suite in (KEY_P384, SIG_ECDSA_P384_SHA384):
        check_point(served)
    elif key_suite == KEY_HYBRID:
        if len(served) != HYBRID_PUBLIC_KEY_BYTES:
            raise ValueError("not a hybrid public key")
        check_point(served[-P384_POINT_BYTES:])
    else:
        raise ValueError("a key type this reference does not check")
    return key_hash(served)


def point_of_pkcs8(secret: bytes) -> bytes:
    """What a reader of the envelope's signing key record checks: the key it holds, and the point it gives."""
    key = serialization.load_der_private_key(secret, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp384r1":
        raise ValueError("not a P-384 private key")
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


# ----------------------------------------------------------------------------------------------------------------
# 3. The bytes: the header, the fields, the signature
# ----------------------------------------------------------------------------------------------------------------

MAGIC = b"DVST"
VERSION = 1
HEADER_BYTES = 8
CEILING = 65_536
MAX_U31 = 2 ** 31 - 1

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# ----------------------------------------------------------------------------------------------------------------
# 4. The message and the prefixes; 5. the statement types
# ----------------------------------------------------------------------------------------------------------------

KEY_EPOCH, RESET, KEY_BUNDLE, VAULT_SUITE = 0x01, 0x02, 0x03, 0x04
TYPES = {KEY_EPOCH: "key epoch", RESET: "reset", KEY_BUNDLE: "key bundle", VAULT_SUITE: "vault suite"}
TYPE_BY_NAME = {name: byte for byte, name in TYPES.items()}
PREFIXES = {
    KEY_EPOCH: b"dockvault-key-epoch v1",
    RESET: b"dockvault-key-reset v1",
    KEY_BUNDLE: b"dockvault-key-bundle v1",
    VAULT_SUITE: b"dockvault-vault-suite v1",
}
PREFIX_END = b"\x00"

MODE_DIRECT, MODE_HIERARCHICAL = 0x01, 0x02
ROLE_WRAP, ROLE_PROOF = 0x01, 0x02
MAX_TEAM_COMPONENTS = 8
MAX_WRAP_SUITES = 16
MIN_BUNDLE_COMPONENTS, MAX_BUNDLE_COMPONENTS = 2, 16
MAX_VAULT_KEY_SUITES = 16
NO_STATEMENT = bytes(HASH_BYTES)     # 5.2: a reset of an epoch that has no key epoch statement

# Each field's codec: its fixed size, or (entry size, fewest, most) for a list.
CODECS = {
    "uuid": 36, "u8": 1, "u16": 2, "u32": 4, "hash": HASH_BYTES, "check": KEY_CHECK_BYTES,
    "team-components": (1 + 2 + HASH_BYTES, 1, MAX_TEAM_COMPONENTS),
    "wrap-suites": (2, 1, MAX_WRAP_SUITES),
    "bundle-components": (2 + 4 + HASH_BYTES, MIN_BUNDLE_COMPONENTS, MAX_BUNDLE_COMPONENTS),
    "key-suites": (2, 0, MAX_VAULT_KEY_SUITES),
}

# 3.3: the signer block opens every statement.
SIGNER_FIELDS = (("signer_id", "uuid"), ("signer_generation", "u32"), ("signer_key_hash", "hash"))
FIELDS = {
    KEY_EPOCH: (("vault_id", "uuid"), ("mode", "u8"), ("epoch", "u32"), ("team_generation", "u32"),
                ("key_check", "check"), ("components", "team-components"), ("wrap_suites", "wrap-suites")),
    RESET: (("vault_id", "uuid"), ("previous_epoch", "u32"), ("new_epoch", "u32"),
            ("previous_epoch_statement", "hash"), ("new_epoch_statement", "hash")),
    KEY_BUNDLE: (("sequence", "u32"), ("components", "bundle-components")),
    VAULT_SUITE: (("vault_id", "uuid"), ("key_suites", "key-suites"), ("sequence", "u32")),
}

# ----------------------------------------------------------------------------------------------------------------
# 8. Reading: the steps, in order, and the answers
# ----------------------------------------------------------------------------------------------------------------

STEPS = ("family", "version", "size", "type", "suite", "fields", "signature encoding", "signer", "signature",
         "subject")
UNSUPPORTED = "unsupported"
REASONS = ("malformed", "wrong-type", "wrong-signer", "bad-signature", "wrong-subject", "stale")
ANSWERS = (UNSUPPORTED,) + REASONS


def result_of(answer: str) -> str:
    """What a verifier answers its caller: ``unsupported``, or ``unverified`` with the reason as a diagnostic."""
    return UNSUPPORTED if answer == UNSUPPORTED else "unverified"


class Refused(ValueError):
    """A statement a verifier does not accept: the answer, and the step of section 8 that gave it."""

    def __init__(self, answer: str, step: str):
        assert answer in ANSWERS and step in STEPS, (answer, step)
        super().__init__(f"{answer} at {step}")
        self.answer = answer
        self.step = step


class CallerError(ValueError):
    """A caller passed something no statement could be checked against; the contract's ``INVALID_INPUT``."""


class WriterRefused(ValueError):
    """A writer was asked to sign fields that break a rule of section 5; the contract's ``INVALID_INPUT``."""


@dataclass(frozen=True)
class Statement:
    type: int
    suite: int
    signer: dict
    fields: dict
    unsigned: bytes
    signature: bytes

    @property
    def message(self) -> bytes:
        return message(self.type, self.unsigned)

    @property
    def digest(self) -> bytes:
        return digest(self.type, self.unsigned)

    @property
    def wire(self) -> bytes:
        return self.unsigned + self.signature


def header(statement_type: int, suite: int) -> bytes:
    return MAGIC + bytes([VERSION, statement_type]) + struct.pack(">H", suite)


def message(statement_type: int, unsigned: bytes) -> bytes:
    """Section 4: what is signed is the type's prefix, one zero byte, and every byte of the statement but its
    signature."""
    return PREFIXES[statement_type] + PREFIX_END + unsigned


def digest(statement_type: int, unsigned: bytes) -> bytes:
    """Section 4: a statement is named by the SHA-384 of its message. Its signature is not part of its name."""
    return hashlib.sha384(message(statement_type, unsigned)).digest()


# --- encoding ---------------------------------------------------------------------------------------------------


def field(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def _encode_value(codec: str, value) -> bytes:
    if codec == "uuid":
        return value.encode("ascii")
    if codec in ("u8", "u16", "u32"):
        return value.to_bytes(CODECS[codec], "big")
    if codec in ("hash", "check"):
        return bytes(value)
    if codec == "team-components":
        return b"".join(bytes([c["role"]]) + struct.pack(">H", c["key_suite"]) + bytes(c["key_hash"])
                        for c in value)
    if codec in ("wrap-suites", "key-suites"):
        return b"".join(struct.pack(">H", s) for s in value)
    if codec == "bundle-components":
        return b"".join(struct.pack(">HI", c["key_suite"], c["generation"]) + bytes(c["key_hash"]) for c in value)
    raise AssertionError(codec)


def encode_unsigned(statement_type: int, suite: int, signer: dict, fields: dict) -> bytes:
    """The header and the fields, with no check of any rule: the writer checks first (``sign_statement``), and the
    vectors use this to make statements a reader must refuse."""
    out = [header(statement_type, suite)]
    for name, codec in SIGNER_FIELDS:
        out.append(field(_encode_value(codec, signer[name])))
    for name, codec in FIELDS[statement_type]:
        out.append(field(_encode_value(codec, fields[name])))
    return b"".join(out)


# --- parsing and the rules of section 5 -------------------------------------------------------------------------


def _malformed():
    return Refused("malformed", "fields")


def _decode_value(codec: str, raw: bytes):
    spec = CODECS[codec]
    if isinstance(spec, int):
        if len(raw) != spec:
            raise _malformed()
        if codec == "uuid":
            text = raw.decode("ascii", "replace")
            if not _UUID.fullmatch(text):
                raise _malformed()
            return text
        if codec in ("u8", "u16", "u32"):
            return int.from_bytes(raw, "big")
        return bytes(raw)
    size, fewest, most = spec
    if len(raw) % size or not fewest <= len(raw) // size <= most:
        raise _malformed()
    entries = [raw[i:i + size] for i in range(0, len(raw), size)]
    if codec == "team-components":
        return [{"role": e[0], "key_suite": struct.unpack(">H", e[1:3])[0], "key_hash": bytes(e[3:])}
                for e in entries]
    if codec in ("wrap-suites", "key-suites"):
        return [struct.unpack(">H", e)[0] for e in entries]
    return [{"key_suite": struct.unpack(">H", e[0:2])[0], "generation": struct.unpack(">I", e[2:6])[0],
             "key_hash": bytes(e[6:])} for e in entries]


def _counted(value: int, low: int = 1, high: int = MAX_U31) -> bool:
    return low <= value <= high


def _suite_of_kind(suite: int, kinds: dict, allowed) -> bool:
    """A suite id in a field: never ``0x0000`` or ``0xffff``; an id this build knows must be of an allowed kind; an
    id it does not know is kept and never interpreted."""
    if suite in NEVER_IDS:
        return False
    kind = kinds.get(suite)
    return kind is None or allowed(kind)


def _ascending(keys: list) -> bool:
    return all(a < b for a, b in itertools.pairwise(keys))


def check_fields(statement_type: int, suite: int, signer: dict, fields: dict, kinds: dict = KINDS) -> None:
    """Every rule of sections 3.3 and 5 that a field must keep. A break is ``malformed`` at step ``fields``."""
    if not _counted(signer["signer_generation"]):
        raise _malformed()
    if statement_type == KEY_EPOCH:
        _check_key_epoch(fields, kinds)
    elif statement_type == RESET:
        if not _counted(fields["previous_epoch"], high=MAX_U31 - 1) or \
                fields["new_epoch"] != fields["previous_epoch"] + 1:
            raise _malformed()
    elif statement_type == KEY_BUNDLE:
        _check_key_bundle(suite, signer, fields, kinds)
    else:
        suites = fields["key_suites"]
        if not _counted(fields["sequence"]) or not _ascending(suites) or KEY_P384 in suites or \
                not all(_suite_of_kind(s, kinds, lambda kind: kind == "key") for s in suites):
            raise _malformed()


def _check_key_epoch(fields: dict, kinds: dict) -> None:
    components = fields["components"]
    if not _counted(fields["epoch"]):
        raise _malformed()
    if fields["mode"] == MODE_DIRECT:
        if fields["team_generation"] != 0 or len(components) != 1 or \
                (components[0]["role"], components[0]["key_suite"]) != (ROLE_PROOF, KEY_P384):
            raise _malformed()
    elif fields["mode"] == MODE_HIERARCHICAL:
        if not _counted(fields["team_generation"]) or not any(c["role"] == ROLE_WRAP for c in components):
            raise _malformed()
    else:
        raise _malformed()
    for c in components:
        if c["role"] not in (ROLE_WRAP, ROLE_PROOF) or not _suite_of_kind(c["key_suite"], kinds,
                                                                          lambda kind: kind == "key"):
            raise _malformed()
    if not _ascending([(c["role"], c["key_suite"]) for c in components]):
        raise _malformed()
    suites = fields["wrap_suites"]
    if not _ascending(suites) or not all(_suite_of_kind(s, kinds, lambda kind: kind.startswith("wrap-"))
                                         for s in suites):
        raise _malformed()


def _check_key_bundle(suite: int, signer: dict, fields: dict, kinds: dict) -> None:
    components = fields["components"]
    if not _counted(fields["sequence"]):
        raise _malformed()
    for c in components:
        if not _counted(c["generation"]) or not _suite_of_kind(c["key_suite"], kinds,
                                                               lambda kind: kind in ("key", "signature")):
            raise _malformed()
    if not _ascending([(c["key_suite"], c["generation"]) for c in components]):
        raise _malformed()
    if not any(c["key_suite"] == KEY_P384 for c in components):
        raise _malformed()
    own = {"key_suite": suite, "generation": signer["signer_generation"], "key_hash": signer["signer_key_hash"]}
    if own not in components:
        raise _malformed()
    # 5.3: besides its own key, a bundle names at most one signing key, the next generation it hands over to.
    others = [c for c in components if c != own and kinds.get(c["key_suite"]) == "signature"]
    if len(others) > 1 or any(c["generation"] != signer["signer_generation"] + 1 for c in others):
        raise _malformed()


def parse(blob: bytes, *, expected_type: int | None = None, implemented=IMPLEMENTED,
          kinds: dict = KINDS) -> Statement:
    """Steps 1 to 7 of section 8: everything a reader checks before it knows who signed. Raises ``Refused``.

    With ``expected_type``, a statement of another type is refused at step 4, before its fields are read."""
    blob = bytes(blob)
    if len(blob) < HEADER_BYTES or blob[:4] != MAGIC:
        raise Refused("malformed", "family")
    if blob[4] > VERSION:
        raise Refused(UNSUPPORTED, "version")
    if blob[4] < VERSION:
        raise Refused("malformed", "version")
    if len(blob) > CEILING:
        raise Refused("malformed", "size")
    statement_type = blob[5]
    if statement_type not in TYPES:
        raise Refused("malformed", "type")
    if expected_type is not None and statement_type != expected_type:
        raise Refused("wrong-type", "type")
    suite = struct.unpack(">H", blob[6:8])[0]
    if suite in NEVER_IDS or kinds.get(suite, "signature") != "signature":
        raise Refused("malformed", "suite")
    if suite not in implemented:
        raise Refused(UNSUPPORTED, "suite")
    pos = HEADER_BYTES
    values = {}
    for name, codec in SIGNER_FIELDS + FIELDS[statement_type]:
        if pos + 2 > len(blob):
            raise _malformed()
        (length,) = struct.unpack(">H", blob[pos:pos + 2])
        pos += 2
        if pos + length > len(blob):
            raise _malformed()
        values[name] = _decode_value(codec, blob[pos:pos + length])
        pos += length
    if len(blob) - pos != SIGNATURE_BYTES[suite]:
        raise _malformed()
    signer = {name: values.pop(name) for name, _ in SIGNER_FIELDS}
    check_fields(statement_type, suite, signer, values, kinds)
    signature = blob[pos:]
    r = int.from_bytes(signature[:P384_SCALAR_BYTES], "big")
    s = int.from_bytes(signature[P384_SCALAR_BYTES:], "big")
    if not (1 <= r < P384_N and 1 <= s <= HALF_ORDER):
        raise Refused("malformed", "signature encoding")
    return Statement(statement_type, suite, signer, values, blob[:pos], signature)


@dataclass(frozen=True)
class SignerKey:
    """Who the caller expects to have signed: an account, its signing key's generation and public key, as the caller
    resolved them (from a pin, or from the account's verified bundle)."""

    user_id: str
    generation: int
    public_key: bytes
    suite: int = SIG_ECDSA_P384_SHA384


def strength(suite: int, kinds: dict = KINDS) -> int:
    """Section 10: 0x0c01 is the classical suite; every other signature suite of this version is post-quantum."""
    if kinds.get(suite) != "signature":
        raise CallerError("not a signature suite")
    return CLASSICAL_STRENGTH if suite == SIG_ECDSA_P384_SHA384 else POST_QUANTUM_STRENGTH


def verify(blob: bytes, *, expected_type: int, signer: SignerKey, expect: dict | None = None,
           after_sequence: int | None = None, after_epoch: int | None = None, accepted_digest: bytes | None = None,
           served_keys: list | None = None, strongest_suite: int | None = None, pinned_generation: int | None = None,
           second: bool = False, implemented=IMPLEMENTED, kinds: dict = KINDS) -> Statement:
    """Section 8, every step in order. Returns the statement, or raises ``Refused`` with the answer and the step.

    ``expect`` names fields whose values the caller holds itself; ``after_sequence`` is the highest sequence the caller
    has applied; ``after_epoch`` the highest epoch it has applied for the vault (a key epoch statement or a reset);
    ``accepted_digest`` the digest of the key epoch statement it accepted for that vault and epoch; ``served_keys``
    the (key suite, public key) pairs it was served for the components; ``strongest_suite`` the strongest signature
    suite it has seen in a verified bundle of the signer's account, and ``pinned_generation`` the generation it holds
    pinned for it. ``second`` verifies the signature with the second verifier instead of the library."""
    if expected_type not in TYPES:
        raise CallerError("not a statement type")
    if not isinstance(signer.user_id, str) or not _UUID.fullmatch(signer.user_id) or \
            not _counted(signer.generation):
        raise CallerError("not a signer")
    allowed = {name for name, _ in FIELDS[expected_type]}
    if expect and not set(expect) <= allowed:
        raise CallerError("not a field of this type")
    if after_sequence is not None and "sequence" not in allowed:
        raise CallerError("this type has no sequence")
    if after_epoch is not None and (expected_type not in (KEY_EPOCH, RESET) or not _counted(after_epoch)):
        raise CallerError("this type has no epoch to be stale by")
    if accepted_digest is not None and (expected_type != KEY_EPOCH or not isinstance(accepted_digest, bytes)
                                        or len(accepted_digest) != HASH_BYTES):
        raise CallerError("only a key epoch statement is held to an accepted digest")
    if served_keys is not None and "components" not in allowed:
        raise CallerError("this type has no components")
    if strongest_suite is not None:
        strength(strongest_suite, kinds)
    if pinned_generation is not None and not _counted(pinned_generation):
        raise CallerError("not a generation")
    if not isinstance(blob, (bytes, bytearray)):
        raise CallerError("not bytes")
    statement = parse(blob, expected_type=expected_type, implemented=implemented, kinds=kinds)
    try:
        check_point(signer.public_key)
    except ValueError:
        raise Refused("wrong-signer", "signer") from None
    named = {"signer_id": signer.user_id, "signer_generation": signer.generation,
             "signer_key_hash": key_hash(signer.public_key)}
    if signer.suite != statement.suite or statement.signer != named:
        raise Refused("wrong-signer", "signer")
    # 10 and 5.3: no suite weaker than the strongest seen for the account, no generation before a handover.
    if strongest_suite is not None and strength(statement.suite, kinds) < strength(strongest_suite, kinds):
        raise Refused("wrong-signer", "signer")
    if pinned_generation is not None and signer.generation < pinned_generation:
        raise Refused("wrong-signer", "signer")
    good = (verify_second if second else verify_library)(signer.public_key, message(expected_type,
                                                                                    statement.unsigned),
                                                         statement.signature)
    if not good:
        raise Refused("bad-signature", "signature")
    for name, value in (expect or {}).items():
        if statement.fields[name] != value:
            raise Refused("wrong-subject", "subject")
    if served_keys is not None:
        try:
            served = sorted((suite, served_key_hash(suite, key)) for suite, key in served_keys)
        except ValueError:
            raise Refused("wrong-subject", "subject") from None
        if served != sorted((c["key_suite"], c["key_hash"]) for c in statement.fields["components"]):
            raise Refused("wrong-subject", "subject")
    if accepted_digest is not None and statement.digest != accepted_digest:
        raise Refused("wrong-subject", "subject")
    if after_sequence is not None and statement.fields["sequence"] <= after_sequence:
        raise Refused("stale", "subject")
    if after_epoch is not None:
        epoch = statement.fields["epoch" if expected_type == KEY_EPOCH else "new_epoch"]
        if epoch < after_epoch:
            raise Refused("stale", "subject")
    return statement


WRAP = "wrap"


def wrap_decision(statement: Statement, implemented) -> str:
    """Section 8.1: whether a build that implements ``implemented`` (key types and wrap suites) may wrap with what a
    verified statement says. A suite it does not implement means no wraps, ``unsupported``, and never a fallback."""
    if statement.type == VAULT_SUITE:
        named = statement.fields["key_suites"]
    elif statement.type == KEY_EPOCH:
        named = list(statement.fields["wrap_suites"]) + [c["key_suite"] for c in statement.fields["components"]
                                                         if c["role"] == ROLE_WRAP]
    else:
        raise CallerError("only a vault suite or a key epoch statement decides wraps")
    return WRAP if all(suite in implemented for suite in named) else UNSUPPORTED


# ----------------------------------------------------------------------------------------------------------------
# The signature, twice
# ----------------------------------------------------------------------------------------------------------------

HASHES = {"sha384": hashes.SHA384, "sha256": hashes.SHA256}


def sign_message(key: SigningKey, msg: bytes, *, hash_name: str = "sha384", low_s: bool = True) -> bytes:
    """``r || s`` over ``msg``, with deterministic nonces; ``s`` folded into the lower half, as section 3.4 says."""
    der = key.private().sign(msg, ec.ECDSA(HASHES[hash_name](), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    if low_s and s > HALF_ORDER:
        s = P384_N - s
    return r.to_bytes(P384_SCALAR_BYTES, "big") + s.to_bytes(P384_SCALAR_BYTES, "big")


def verify_library(public_key: bytes, msg: bytes, signature: bytes, *, hash_name: str = "sha384") -> bool:
    r = int.from_bytes(signature[:P384_SCALAR_BYTES], "big")
    s = int.from_bytes(signature[P384_SCALAR_BYTES:], "big")
    public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key)
    try:
        public.verify(encode_dss_signature(r, s), msg, ec.ECDSA(HASHES[hash_name]()))
    except InvalidSignature:
        return False
    return True


_INFINITY = (1, 1, 0)


def _double(p: tuple) -> tuple:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return _INFINITY
    delta = z1 * z1 % P384_P
    gamma = y1 * y1 % P384_P
    beta = x1 * gamma % P384_P
    alpha = 3 * (x1 - delta) * (x1 + delta) % P384_P
    x3 = (alpha * alpha - 8 * beta) % P384_P
    z3 = ((y1 + z1) ** 2 - gamma - delta) % P384_P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P384_P
    return x3, y3, z3


def _add(p: tuple, q: tuple) -> tuple:
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1 = z1 * z1 % P384_P
    z2z2 = z2 * z2 % P384_P
    u1 = x1 * z2z2 % P384_P
    u2 = x2 * z1z1 % P384_P
    s1 = y1 * z2 * z2z2 % P384_P
    s2 = y2 * z1 * z1z1 % P384_P
    if u1 == u2:
        return _double(p) if s1 == s2 else _INFINITY
    h = (u2 - u1) % P384_P
    r = (s2 - s1) % P384_P
    hh = h * h % P384_P
    hhh = h * hh % P384_P
    v = u1 * hh % P384_P
    x3 = (r * r - hhh - 2 * v) % P384_P
    y3 = (r * (v - x3) - s1 * hhh) % P384_P
    return x3, y3, z1 * z2 * h % P384_P


def _multiply(k: int, p: tuple) -> tuple:
    out = _INFINITY
    for bit in bin(k)[2:]:
        out = _double(out)
        if bit == "1":
            out = _add(out, p)
    return out


def verify_second(public_key: bytes, msg: bytes, signature: bytes, *, hash_name: str = "sha384") -> bool:
    """FIPS 186-5, section 6.4.2, on the standard library alone. P-384's order is 384 bits, as long as SHA-384's
    output, so the whole hash is the integer e."""
    x, y = check_point(public_key)
    r = int.from_bytes(signature[:P384_SCALAR_BYTES], "big")
    s = int.from_bytes(signature[P384_SCALAR_BYTES:], "big")
    if not (1 <= r < P384_N and 1 <= s < P384_N):
        return False
    e = int.from_bytes(hashlib.new(hash_name, msg).digest(), "big")
    w = pow(s, -1, P384_N)
    point = _add(_multiply(e * w % P384_N, (P384_GX, P384_GY, 1)), _multiply(r * w % P384_N, (x, y, 1)))
    if point[2] == 0:
        return False
    affine_x = point[0] * pow(point[2] * point[2], -1, P384_P) % P384_P
    return affine_x % P384_N == r


def on_curve_second(x: int, y: int) -> bool:
    return (y * y - (x * x * x - 3 * x + P384_B)) % P384_P == 0


def order_times_generator_is_infinity() -> bool:
    return _multiply(P384_N, (P384_GX, P384_GY, 1))[2] == 0


# ----------------------------------------------------------------------------------------------------------------
# 9. Writing
# ----------------------------------------------------------------------------------------------------------------


def sign_statement(statement_type: int, key: SigningKey, *, user_id: str, generation: int, fields: dict,
                   suite: int = SIG_ECDSA_P384_SHA384, registered: bytes | None = None) -> bytes:
    """Section 9: the writer checks every rule before it signs, signs, and reads its own statement back."""
    if registered is not None and registered != key.point:
        raise WriterRefused("the signing key is not the account's registered signing key")
    signer = {"signer_id": user_id, "signer_generation": generation, "signer_key_hash": key.key_hash}
    try:
        if not _UUID.fullmatch(user_id):
            raise _malformed()
        unsigned = encode_unsigned(statement_type, suite, signer, fields)
        if len(unsigned) + SIGNATURE_BYTES[suite] > CEILING:
            raise _malformed()
        placeholder = (1).to_bytes(P384_SCALAR_BYTES, "big") * 2
        reparsed = parse(unsigned + placeholder)
        if reparsed.fields != fields:
            raise _malformed()
    except (Refused, KeyError, ValueError, OverflowError, TypeError, AttributeError, struct.error) as broken:
        raise WriterRefused(f"{TYPES.get(statement_type)}: a field breaks a rule") from broken
    wire = unsigned + sign_message(key, message(statement_type, unsigned))
    verify(wire, expected_type=statement_type, signer=SignerKey(user_id, generation, key.point, suite))
    return wire
