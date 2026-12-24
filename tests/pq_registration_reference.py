"""A test-only reference for registering a hybrid key, and for the rules around it that the amendment adds.

``docs/design/vault-zk-hybrid-wrap-v3.md`` and ``docs/design/vault-zk-key-proof-v1.md`` define what is here; this
module is those sections written as code, so the vectors in ``tests/fixtures/crypto/pq-registration-v1/`` can be
made and checked without the application. It imports no DockVault code, and nothing in ``app/`` imports it: no
build reads or writes any of it yet, and the code a release ships is held to the same vectors.

What it defines, by the section of the document that defines it:

* the proof of possession of a hybrid key (v3, section 5.4): the context of ten fields, the ``info``, the sealed
  challenge (body A of section 6 with no header: ``enc || ct``), the answer, and the server's check of step 4,
  which gives one answer name for each way a request is refused;
* the identity proof of operation ``0x07`` (key proof, section 14.1): its transcript and identity MAC, and the
  body it binds, which names the SHA-256 of the stored envelope that holds the seed;
* the header rule of the version-2 store paths (v3, section 10): a version-2 column never takes a header whose
  version is not 2, so a version-3 wrap is never written into one;
* the lineage tag over an epoch wrapped only in version 3 (key proof, section 14.2): which team data-key wrap the
  tag binds is decided by the epoch, never by the request; after a version-3-only rotation it is the base64-decoded
  ``0x0213`` row of the new epoch at the new generation;
* the generation back-fill of a hierarchical vault (v3, sections 3.2, 10 and 10.1): the server's decision to store
  a team data-key or team private-key wrap, and which stored rows count;
* operations ``0x08`` and ``0x09`` (key proof, sections 14.3 and 14.4): their transcripts, the bodies of the
  vectors, and the server's check of an account statement and of a wrap write, each with one answer name for each
  way a request is refused; a generation's two team components, hybrid and classical, written together; and the
  earlier-files grant of a direct vault (``docs/design/vault-pq-rewrap.md``, section 7.2) with its later re-grant;
  name-index rows in both vault modes; failure reports, bounded, lapsing with the reporter's hold of the row's key,
  and settled by a manager's new write or, for a team data-key row, closed by a manager's own check; a link
  token's wrap and its report; and which stored row a write may replace;
* the second-holder rule of v3 section 10.1, as a function that says which stored rows count as verified and
  whether a generation's two components are confirmed, and retirement's refusal while a row has an open failure
  report (v3, section 16.1);
* the row of a key given up (v3, section 3.3): kept where no version-2 form stands in for it, whoever else holds
  a row, until its person states that they opened their new row there; the vaults a person would lose by giving
  up their key in use (envelope design, section 10); what nobody who stays has opened once a person leaves, and
  what nobody who stays and may manage the vault has opened once a person is demoted (v3, section 16.1); and
  whom a rotation passes over (v3, section 10.1).

Each rule is a pure function of the state it is given, with no I/O, so that every order of events can be walked
by calling the same functions: the decisions (``statement_decision``, ``write_decision``, ``replacement_decision``,
``retirement_decision``) and the changes a decision makes to a row (``record_verification``, ``record_failure``,
``close_failure``, ``rewrite_row``).

The library's HPKE takes no randomness from its caller, so a vector cannot be sealed again to the same bytes. A KEM
output here is made from fixed values instead: ML-KEM-1024's encapsulation is written out from FIPS 203
(``mlkem1024_encapsulate``, held to the published ACVP vectors) and given a fixed 32-byte message, and the one-time
P-384 key is a fixed scalar. Every other byte is computed by the second implementation of
``tests/hybrid_wrap_v3_reference.py`` from that output and the recipient's key, and the library opens the result.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
from dataclasses import dataclass, field, replace
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import hybrid_wrap_v3_reference as v3
import zk_key_proof_reference as kp


# ----------------------------------------------------------------------------------------------------------------
# Fixed test values
# ----------------------------------------------------------------------------------------------------------------

def named_bytes(name: str, length: int) -> bytes:
    """Fixed public test bytes, derived from a name alone so that no other value can be put in a vector."""
    return hashlib.shake_256(b"dockvault test-only pq-registration-v1 " + name.encode("ascii")).digest(length)


def named_scalar(name: str) -> bytes:
    """A fixed P-384 scalar from a name, from 1 to the order less one."""
    wide = int.from_bytes(named_bytes(name + " p-384 scalar", v3.P384_SCALAR_BYTES + 16), "big")
    return (wide % (v3.P384_ORDER - 1) + 1).to_bytes(v3.P384_SCALAR_BYTES, "big")


# ----------------------------------------------------------------------------------------------------------------
# ML-KEM-1024 encapsulation from a fixed message (FIPS 203, ML-KEM.Encaps_internal)
# ----------------------------------------------------------------------------------------------------------------

Q = 3329
N = 256
K = 4                   # ML-KEM-1024
ETA1 = 2
ETA2 = 2
DU = 11
DV = 5


def _bitrev7(value: int) -> int:
    return int(f"{value:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _ntt(poly: list) -> list:
    f, i, length = list(poly), 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta, i = ZETAS[i], i + 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _ntt_inverse(poly: list) -> list:
    f, i, length = list(poly), 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta, i = ZETAS[i], i - 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _multiply_ntts(f: list, g: list) -> list:
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: list, g: list) -> list:
    return [(a + b) % Q for a, b in zip(f, g)]


def _sample_ntt(seed: bytes) -> list:
    size = 840
    while True:
        stream, out = hashlib.shake_128(seed).digest(size), []
        for at in range(0, size - 2, 3):
            c0, c1, c2 = stream[at], stream[at + 1], stream[at + 2]
            for d in (c0 + 256 * (c1 % 16), c1 // 16 + 16 * c2):
                if d < Q and len(out) < N:
                    out.append(d)
            if len(out) == N:
                return out
        size *= 2


def _bits(data: bytes) -> list:
    return [(byte >> j) & 1 for byte in data for j in range(8)]


def _cbd(eta: int, data: bytes) -> list:
    bits = _bits(data)
    out = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        out.append((x - y) % Q)
    return out


def _prf(eta: int, seed: bytes, counter: int) -> bytes:
    return hashlib.shake_256(seed + bytes([counter])).digest(64 * eta)


def _byte_encode(d: int, poly: list) -> bytes:
    value = sum(coefficient << (d * i) for i, coefficient in enumerate(poly))
    return value.to_bytes(32 * d, "little")


def _byte_decode(d: int, data: bytes) -> list:
    value, mask = int.from_bytes(data, "little"), (1 << d) - 1
    modulus = Q if d == 12 else 1 << d
    return [((value >> (d * i)) & mask) % modulus for i in range(N)]


def _compress(d: int, x: int) -> int:
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def _decompress(d: int, y: int) -> int:
    return (2 * y * Q + (1 << d)) >> (d + 1)


def mlkem1024_encapsulate(ek: bytes, m: bytes) -> tuple:
    """ML-KEM-1024's encapsulation with a given 32-byte message (FIPS 203, ML-KEM.Encaps_internal and
    K-PKE.Encrypt): (the shared secret K, the 1,568-byte ciphertext). Only a vector uses a given message; a writer
    draws it fresh."""
    if len(ek) != v3.MLKEM1024_EK_BYTES or len(m) != 32:
        raise ValueError("an ML-KEM-1024 encapsulation key is 1,568 bytes and the message 32")
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    shared, r = g[:32], g[32:]
    t_hat = [_byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    rho = ek[384 * K:]
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    counter = 0
    y = []
    for _ in range(K):
        y.append(_cbd(ETA1, _prf(ETA1, r, counter)))
        counter += 1
    e1 = []
    for _ in range(K):
        e1.append(_cbd(ETA2, _prf(ETA2, r, counter)))
        counter += 1
    e2 = _cbd(ETA2, _prf(ETA2, r, counter))
    y_hat = [_ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _multiply_ntts(a_hat[j][i], y_hat[j]))
        u.append(_add(_ntt_inverse(acc), e1[i]))
    acc = [0] * N
    for j in range(K):
        acc = _add(acc, _multiply_ntts(t_hat[j], y_hat[j]))
    mu = [_decompress(1, bit) for bit in _byte_decode(1, m)]
    v = _add(_add(_ntt_inverse(acc), e2), mu)
    c1 = b"".join(_byte_encode(DU, [_compress(DU, x) for x in p]) for p in u)
    c2 = _byte_encode(DV, [_compress(DV, x) for x in v])
    return shared, c1 + c2


def kem_output(recipient_public_key: bytes, message: bytes, one_time_scalar: bytes) -> dict:
    """The hybrid KEM's encapsulation from fixed values: the ML-KEM-1024 ciphertext of ``message``, then the point
    of the one-time P-384 key ``one_time_scalar``. Gives the 1,665-byte ``enc`` and the shared secret the writer
    holds, which the recipient's decapsulation must reach."""
    v3.check_public_key(recipient_public_key)
    ek_pq, ek_t = recipient_public_key[:v3.MLKEM1024_EK_BYTES], recipient_public_key[v3.MLKEM1024_EK_BYTES:]
    ss_pq, ct_pq = mlkem1024_encapsulate(ek_pq, message)
    one_time = v3.p384_private(one_time_scalar)
    ss_t = one_time.exchange(ec.ECDH(), v3.check_point(ek_t))
    ct_t = v3.p384_point(one_time.public_key())
    return {"enc": ct_pq + ct_t, "ss_pq": ss_pq, "ss_t": ss_t, "shared_secret": v3.combine(ss_pq, ss_t, ct_t, ek_t)}


# ----------------------------------------------------------------------------------------------------------------
# v3, 5.4. The proof of possession: dv-proof-registration-hybrid-v1 (0x0705)
# ----------------------------------------------------------------------------------------------------------------

POP_LABEL = v3.POP_LABEL
PROOF_SUITE = 0x0705
SUBJECT_ACCOUNT = 0x05
CHALLENGE_BYTES = 32
CHALLENGE_LIFETIME = 300
ANSWER_BYTES = 48
POP_INFO_BYTES = 1 + len(POP_LABEL) + v3.HASH_BYTES
SEALED_CHALLENGE_BYTES = v3.ENC_BYTES + CHALLENGE_BYTES + v3.TAG_BYTES
MAX_EXPIRY = 2 ** 64 - 1

# The context fields of 5.4, in order, with their widths.
POP_CONTEXT_FIELDS = (
    ("label", 9), ("proof suite", 2), ("subject type", 1), ("person id", 36), ("component id", 36),
    ("key suite", 2), ("generation", 4), ("key hash", 48), ("challenge id", 36), ("expiry", 8),
)


@dataclass(frozen=True)
class PopContext:
    """What the proof binds besides its label: the person, their component and the challenge (5.4, step 2)."""

    person_id: str
    component_id: str
    generation: int
    public_key: bytes
    challenge_id: str
    expiry: int


def pop_context_fields(ctx: PopContext) -> list:
    """The ten fields of 5.4, in order, each as its bytes; refuses a value before it is encoded."""
    if len(ctx.public_key) != v3.PUBLIC_KEY_BYTES:
        raise ValueError("a hybrid public key is 1,665 bytes")
    return [
        v3.check_label(POP_LABEL),
        struct.pack(">H", PROOF_SUITE),
        bytes([SUBJECT_ACCOUNT]),
        v3.uuid_text(ctx.person_id),
        v3.uuid_text(ctx.component_id),
        struct.pack(">H", v3.KEY_SUITE_HYBRID),
        struct.pack(">I", v3._whole(ctx.generation, v3.MIN_GENERATION, v3.MAX_GENERATION, "a generation")),
        hashlib.sha384(ctx.public_key).digest(),
        v3.uuid_text(ctx.challenge_id),
        struct.pack(">Q", v3._whole(ctx.expiry, 0, MAX_EXPIRY, "the expiry")),
    ]


def pop_context(ctx: PopContext) -> bytes:
    return b"".join(v3.field(value) for value in pop_context_fields(ctx))


def pop_info(ctx: PopContext) -> bytes:
    """info = len(label) || label || SHA-384(context), 58 bytes."""
    return v3.info_for(POP_LABEL, pop_context(ctx))


def pop_answer(challenge: bytes, ctx: PopContext) -> bytes:
    """answer = HMAC-SHA384(key = c, message = context), 48 bytes."""
    if len(challenge) != CHALLENGE_BYTES:
        raise ValueError("a challenge is 32 bytes")
    return hmac.new(challenge, pop_context(ctx), hashlib.sha384).digest()


def derive_challenge_seal(key: v3.HybridKey, ctx: PopContext, challenge: bytes, enc: bytes) -> dict:
    """Every byte of the sealed challenge a server makes when its encapsulation gives ``enc``, and the values
    between: body A of section 6 with no header, ``enc || ct``. The second implementation decapsulates ``enc``
    with the component's key, so the vector is reproduced although the library takes no randomness."""
    if len(challenge) != CHALLENGE_BYTES:
        raise ValueError("a challenge is 32 bytes")
    kem = v3.decapsulate(key, enc)
    info_bytes = pop_info(ctx)
    schedule = v3.key_schedule(kem["shared_secret"], info_bytes)
    ct = AESGCM(schedule["key"]).encrypt(schedule["base_nonce"], challenge, b"")
    return {**kem, **schedule, "info": info_bytes, "sealed": enc + ct}


def seal_challenge(ctx: PopContext, challenge: bytes) -> bytes:
    """The server's seal of a challenge with the library and its fresh randomness."""
    public = v3.check_public_key(ctx.public_key)
    return v3._suite().encrypt(challenge, public, info=pop_info(ctx))


class NotOpened(ValueError):
    """A sealed challenge that does not open: a wrong key, a wrong info or a changed byte, alike."""


def open_challenge(key: v3.HybridKey, sealed: bytes, ctx: PopContext, *, second: bool = False) -> bytes:
    """The browser's opening of the sealed challenge with its own key, under the info it builds itself."""
    if len(sealed) != SEALED_CHALLENGE_BYTES:
        raise NotOpened("a sealed challenge is 1,713 bytes")
    info_bytes = pop_info(ctx)
    try:
        if second:
            schedule = v3.key_schedule(v3.decapsulate(key, sealed[:v3.ENC_BYTES])["shared_secret"], info_bytes)
            return AESGCM(schedule["key"]).decrypt(schedule["base_nonce"], sealed[v3.ENC_BYTES:], b"")
        return v3._suite().decrypt(sealed, key.library_key(), info=info_bytes)
    except (InvalidTag, ValueError) as exc:
        raise NotOpened("the sealed challenge does not open") from exc


# The server's check of 5.4, step 4: one answer per way a request ends.
ACCEPTED = "accepted"
NOT_FOUND = "not-found"
NOT_YOURS = "not-yours"
OTHER_COMPONENT = "other-component"
NOT_PENDING = "not-pending"
USED = "used"
EXPIRED = "expired"
MAC_MISMATCH = "mac-mismatch"
ANSWER_MALFORMED = "malformed"
CHECK_ANSWERS = (ACCEPTED, NOT_FOUND, NOT_YOURS, OTHER_COMPONENT, NOT_PENDING, USED, EXPIRED, MAC_MISMATCH,
                 ANSWER_MALFORMED)


@dataclass(frozen=True)
class Component:
    """A row of ``user_key_components`` as the check reads it."""

    component_id: str
    person_id: str
    generation: int
    public_key: bytes
    status: str = "pending-pop"


@dataclass(frozen=True)
class ChallengeRow:
    """A stored challenge: the person, the component, the expiry, the used flag, and ``c`` (opened by the server
    from its seal under the deployment key)."""

    challenge_id: str
    person_id: str
    component_id: str
    expiry: int
    used: bool
    challenge: bytes


@dataclass(frozen=True)
class PopRequest:
    """What a request carries: the caller (from the session), the component and challenge it names, the answer,
    and the context values the browser says it answered over, which the server never uses."""

    caller: str
    component_id: str
    challenge_id: str
    answer: bytes
    claimed: PopContext


def check_pop(rows: dict, components: dict, request: PopRequest, now: int) -> tuple:
    """The server's check of 5.4, step 4, in its order: the row exists, is the caller's, names this component, and
    the component is still ``pending-pop`` (a refusal here leaves the row as it was); the row is not used and has
    not expired (an expiry at or before ``now`` has passed); then it is marked used whatever follows, and the
    expected answer is computed from the stored row's values, never the request's, and compared in constant time.
    The identity proof the same request carries is checked before the answer; it is the key proof's, not here.

    An answer that is not ``ANSWER_BYTES`` long is malformed, judged before anything else, so the row is left as
    it was and the challenge can still be answered.

    ``rows`` holds the challenge rows by id and ``components`` the component rows by id. Gives (the answer, the
    row as it is after the check, or None when there is none)."""
    row = rows.get(request.challenge_id)
    if len(request.answer) != ANSWER_BYTES:
        return ANSWER_MALFORMED, row
    if row is None:
        return NOT_FOUND, None
    if row.person_id != request.caller:
        return NOT_YOURS, row
    if row.component_id != request.component_id:
        return OTHER_COMPONENT, row
    component = components[row.component_id]
    if component.status != "pending-pop":
        return NOT_PENDING, row
    if row.used:
        return USED, row
    if now >= row.expiry:
        return EXPIRED, row
    row = replace(row, used=True)
    expected = pop_answer(row.challenge, PopContext(
        person_id=row.person_id, component_id=row.component_id, generation=component.generation,
        public_key=component.public_key, challenge_id=row.challenge_id, expiry=row.expiry))
    if not hmac.compare_digest(expected, request.answer):
        return MAC_MISMATCH, row
    return ACCEPTED, row


# ----------------------------------------------------------------------------------------------------------------
# Key proof, 14.1. Operation 0x07: registering a hybrid key
# ----------------------------------------------------------------------------------------------------------------

OP_HYBRID_KEY = 0x07

# The transcript's fields of 14.1, in order, with their widths (the label's is its own).
HYBRID_KEY_TRANSCRIPT_FIELDS = (
    ("L", len(kp.PROOF_LABEL)), ("op", 1), ("cid", 36), ("nonce", 32), ("uid", 36), ("cmp", 36), ("ks", 2),
    ("gen", 4), ("h_id", 32), ("h_new", 48), ("h_body", 32),
)


def hybrid_key_transcript_fields(*, challenge_id: str, nonce_b64: str, user_id: str, component_id: str,
                                 key_suite: int, generation: int, identity_pem: str, public_key: bytes,
                                 body: bytes) -> list:
    """The fields of operation 0x07's transcript, in order, each as its bytes."""
    nonce = base64.b64decode(nonce_b64, validate=True)
    if len(nonce) != 32:
        raise ValueError("the nonce is not 32 bytes")
    if len(public_key) != v3.PUBLIC_KEY_BYTES:
        raise ValueError("a hybrid public key is 1,665 bytes")
    return [
        kp.PROOF_LABEL,
        bytes([OP_HYBRID_KEY]),
        kp.uuid_bytes(challenge_id),
        nonce,
        kp.uuid_bytes(user_id),
        kp.uuid_bytes(component_id),
        struct.pack(">H", v3._whole(key_suite, 0, 0xFFFF, "a key suite")),
        struct.pack(">I", v3._whole(generation, v3.MIN_GENERATION, v3.MAX_GENERATION, "a generation")),
        kp.point_hash(identity_pem),
        hashlib.sha384(public_key).digest(),
        hashlib.sha256(body).digest(),
    ]


def hybrid_key_transcript(**values) -> bytes:
    """T of 14.1: SHA-256 over the fields joined by 0x00 bytes, as section 5.2's transcript is."""
    return hashlib.sha256(b"\x00".join(hybrid_key_transcript_fields(**values))).digest()


def hybrid_key_proof_header(challenge_id: str, identity_mac: bytes) -> str:
    """The proof header of operation 0x07: the identity MAC only; the current-key and new-key MACs are ``-``."""
    return kp.proof_header(challenge_id, identity_mac, None, None)


REGISTRATION_BODY_KEYS = ("component_id", "challenge_id", "answer", "envelope_sha256")
REGISTRATION_ACCEPTED = "accepted"
REGISTRATION_MALFORMED = "malformed"
ENVELOPE_DIFFERS = "envelope-differs"
REGISTRATION_ANSWERS = (REGISTRATION_ACCEPTED, REGISTRATION_MALFORMED, ENVELOPE_DIFFERS)


def registration_body(component_id: str, challenge_id: str, answer: bytes, envelope_sha256: bytes) -> bytes:
    """The body of the proof of possession (14.1) as the browser serializes it once: compact JSON with the keys of
    ``REGISTRATION_BODY_KEYS`` in that order, the answer in base64 and the SHA-256 of the stored envelope that holds
    the seed in lowercase hex. ``h_body`` binds it, so the identity MAC covers the envelope hash."""
    if len(answer) != ANSWER_BYTES or len(envelope_sha256) != 32:
        raise ValueError("an answer is 48 bytes and an envelope hash 32")
    return json.dumps({"component_id": component_id, "challenge_id": challenge_id,
                       "answer": base64.b64encode(answer).decode("ascii"),
                       "envelope_sha256": envelope_sha256.hex()}, separators=(",", ":")).encode("ascii")


def registration_body_decision(body: bytes, stored_envelope_sha256: bytes) -> str:
    """The server's reading of that body, once the identity MAC has passed: these four keys in this order and no
    others, ids that are UUIDs in lower case, an answer of 48 bytes in canonical base64, a hash of 64 lowercase hex
    digits, and the bytes exactly the compact JSON of that value (the signed-body check of key proof, 14: any
    other spelling is malformed); then the hash must equal the SHA-256 of the envelope the server stores (v3, 5.4,
    step 4). Any other hash leaves the component ``pending-pop``."""
    try:
        value = _strict_json(body)
    except ValueError:
        return REGISTRATION_MALFORMED
    if not isinstance(value, dict) or list(value) != list(REGISTRATION_BODY_KEYS) or \
            not _is_uuid(value["component_id"]) or not _is_uuid(value["challenge_id"]) or \
            not isinstance(value["answer"], str) or not isinstance(value["envelope_sha256"], str) or \
            not re.fullmatch(r"[0-9a-f]{64}", value["envelope_sha256"]):
        return REGISTRATION_MALFORMED
    try:
        answer = _b64(value["answer"])
    except ValueError:
        return REGISTRATION_MALFORMED
    if len(answer) != ANSWER_BYTES or _compact(value) != body:
        return REGISTRATION_MALFORMED
    if not hmac.compare_digest(bytes.fromhex(value["envelope_sha256"]), stored_envelope_sha256):
        return ENVELOPE_DIFFERS
    return REGISTRATION_ACCEPTED


# ----------------------------------------------------------------------------------------------------------------
# v3, section 10. The version-2 store paths refuse a header whose version is not 2
# ----------------------------------------------------------------------------------------------------------------

# A version-2 store path, by the kind of wrap it stores, and the version-2 purpose its header carries.
V2_STORE_PATHS = {"direct": 0x01, "team": 0x02, "teampriv": 0x03, "index": 0x05, "linktoken": 0x06}
V2_VERSION = 2

STORED = "accepted"
NOT_A_V2_HEADER = "not-a-version-2-header"
NOT_VERSION_2 = "not-version-2"
OTHER_PURPOSE = "other-purpose"
RESERVED_NOT_ZERO = "reserved-not-zero"
STORE_ANSWERS = (STORED, NOT_A_V2_HEADER, NOT_VERSION_2, OTHER_PURPOSE, RESERVED_NOT_ZERO)


def v2_store_decision(path: str, blob: bytes) -> str:
    """Whether a version-2 store path takes ``blob`` by its header: the magic, version 2 (a version-3 wrap, or any
    other version, is refused, so none is written into a version-2 column), the path's purpose and the two zero
    bytes version 3 fills with its suite. Only the header is decided here; each path keeps its own other checks,
    and what a path does with bytes that carry no header (a legacy wrap) is that path's, not this rule's."""
    purpose = V2_STORE_PATHS[path]
    if len(blob) < v3.HEADER_BYTES or blob[:4] != v3.MAGIC:
        return NOT_A_V2_HEADER
    if blob[4] != V2_VERSION:
        return NOT_VERSION_2
    if blob[5] != purpose:
        return OTHER_PURPOSE
    if blob[6:8] != b"\x00\x00":
        return RESERVED_NOT_ZERO
    return STORED


# ----------------------------------------------------------------------------------------------------------------
# Key proof, 14.2. The lineage tag over an epoch wrapped only in version 3
# ----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class TeamEpoch:
    """What the vault holds for a data-key epoch of a hierarchical vault: its version-2 team data-key wrap (the
    decoded bytes of ``vaults.team_key`` for that epoch), or None when it has none, and its ``0x0213`` row's blob,
    header first, or None."""

    v2_team_wrap: Optional[bytes]
    v3_team_wrap: Optional[bytes]


def lineage_bound_wrap(epoch: TeamEpoch) -> bytes:
    """The team data-key wrap the tag of a rotation into ``epoch`` binds: the version-2 wrap when the epoch has
    one, else the whole ``0x0213`` blob. Decided by the epoch alone."""
    if epoch.v2_team_wrap:
        return epoch.v2_team_wrap
    if epoch.v3_team_wrap:
        return epoch.v3_team_wrap
    raise ValueError("a team vault rotation's tag covers the next epoch's team data-key wrap")


def hierarchical_lineage_tag(prev_dek: bytes, *, vault_id: str, prev_epoch: int, next_team_epoch: int,
                             next_verifier_pem: str, bound_wrap: bytes) -> bytes:
    """The tag of section 3.6 in hierarchical mode whose last field is SHA-256 of ``bound_wrap``."""
    return kp.lineage_tag(prev_dek, vault_id=vault_id, prev_epoch=prev_epoch, mode="hierarchical",
                          next_team_epoch=next_team_epoch, next_verifier_pem=next_verifier_pem, next_dek_check=None,
                          next_team_wrap_b64=base64.b64encode(bound_wrap).decode("ascii"))


def verify_hierarchical_lineage_tag(tag: bytes, prev_dek: bytes, *, vault_id: str, prev_epoch: int,
                                    next_team_epoch: int, next_verifier_pem: str, next_epoch: TeamEpoch,
                                    request_team_wrap: Optional[bytes] = None) -> bool:
    """A member's check of a hierarchical rotation's tag. The wrap it binds comes from what the vault holds for
    epoch p + 1 (``lineage_bound_wrap``); ``request_team_wrap``, a team data-key wrap a request offers beside the
    tag, is never used. A tag that cannot be computed does not verify."""
    try:
        bound = lineage_bound_wrap(next_epoch)
    except ValueError:
        return False
    expected = hierarchical_lineage_tag(prev_dek, vault_id=vault_id, prev_epoch=prev_epoch,
                                        next_team_epoch=next_team_epoch, next_verifier_pem=next_verifier_pem,
                                        bound_wrap=bound)
    return hmac.compare_digest(expected, tag)


@dataclass(frozen=True)
class TeamWrapRow:
    """A team data-key row of ``key_wraps`` as the server serves it: its data-key epoch, the team generation of the
    hybrid component it is sealed to, its suite, and its blob in base64."""

    epoch: int
    generation: int
    suite_id: int
    blob_b64: str


def rotation_team_wrap(rows, *, next_epoch: int, next_generation: int) -> bytes:
    """The team data-key wrap a version-3-only rotation into ``next_epoch`` installs: the one ``0x0213`` row of
    that epoch at the generation the tag names as the team epoch of p + 1, base64-decoded, header first. Any other
    row (another epoch, another generation, another suite) is not it, and no row or two rows give no wrap."""
    team = v3.WRAPS["team"]
    found = [r for r in rows if r.suite_id == team.suite_id and r.epoch == next_epoch
             and r.generation == next_generation]
    if len(found) != 1:
        raise ValueError("no single 0x0213 row of the new epoch at the new generation")
    blob = base64.b64decode(found[0].blob_b64, validate=True)
    if blob[:v3.HEADER_BYTES] != v3.header(team.suite_id, team.purpose):
        raise ValueError("the row does not hold a 0x0213 wrap")
    return blob


def verify_rotation_lineage_tag(tag: bytes, prev_dek: bytes, *, vault_id: str, prev_epoch: int,
                                next_team_epoch: int, next_verifier_pem: str, v2_team_wraps: dict,
                                rows) -> bool:
    """A member's check of the tag of a hierarchical rotation from ``prev_epoch`` (key proof, 14.2). The epoch
    decides the wrap: the version-2 team data-key wrap of p + 1 when ``v2_team_wraps`` (the decoded entries of
    ``vaults.team_key``, by epoch) has one, else the ``0x0213`` row of p + 1 at the generation ``next_team_epoch``
    (``rotation_team_wrap``). A tag that cannot be computed does not verify."""
    next_epoch = prev_epoch + 1
    try:
        v3_wrap = rotation_team_wrap(rows, next_epoch=next_epoch, next_generation=next_team_epoch)
    except ValueError:
        v3_wrap = None
    return verify_hierarchical_lineage_tag(tag, prev_dek, vault_id=vault_id, prev_epoch=prev_epoch,
                                           next_team_epoch=next_team_epoch, next_verifier_pem=next_verifier_pem,
                                           next_epoch=TeamEpoch(v2_team_wraps.get(next_epoch), v3_wrap))


# ----------------------------------------------------------------------------------------------------------------
# v3, 10 and 10.1, with the generation back-fill: storing a team or team private-key wrap, and which rows count
# ----------------------------------------------------------------------------------------------------------------

# The two kinds the generation back-fill writes, by the kind; each is stored into ``key_wraps``.
V3_STORE_PATHS = ("team", "teampriv")

BACKFILL_STORED = "accepted"
NOT_THE_SUITES_HEADER = "not-the-suites-header"
WRITER_NOT_HOLDER = "writer-not-holder"
NO_SUCH_EPOCH = "no-such-epoch"
NOT_RECIPIENTS_COMPONENT = "not-recipients-component"
COMPONENT_NOT_ACTIVE = "component-not-active"
OTHER_GENERATION = "other-generation"
NOT_HELD = "recipient-does-not-hold"
VERIFIED_ROW_KEPT = "verified-row-kept"
NO_ACTIVE_COMPONENTS = "generation-components-not-active"
BACKFILL_ANSWERS = (BACKFILL_STORED, NOT_THE_SUITES_HEADER, WRITER_NOT_HOLDER, NO_SUCH_EPOCH,
                    NOT_RECIPIENTS_COMPONENT, COMPONENT_NOT_ACTIVE, OTHER_GENERATION, NOT_HELD, VERIFIED_ROW_KEPT,
                    NO_ACTIVE_COMPONENTS)


@dataclass(frozen=True)
class GenerationVault:
    """What the server reads of a hierarchical vault, under its row lock, to store or count a team data-key or team
    private-key wrap.

    ``epoch_generations`` gives each data-key epoch the vault had its team generation, an epoch born version-3
    only included; ``holders`` gives a person the generations at which they hold an active team-private row;
    ``managers`` are the people who may manage the vault's keys; ``team_components`` gives a team generation the
    status of its hybrid ``wrap`` component; ``person_components`` gives a component id (its person, its status);
    ``verified`` holds (kind, epoch, recipient id, component) of each row whose verification counts now (v3, 10.1,
    read under the vault row lock), which no write replaces."""

    vault_id: str
    epoch_generations: dict
    holders: dict
    managers: frozenset
    team_components: dict
    person_components: dict
    verified: frozenset = frozenset()


@dataclass(frozen=True)
class GenerationWrite:
    """A version-3 wrap a writer asks the server to store: ``kind`` ``team`` (``epoch`` a data-key epoch, the
    recipient the vault's team, ``component`` the team generation of the hybrid component it is sealed to) or
    ``teampriv`` (``epoch`` a team generation, the recipient a person, ``component`` their component id)."""

    kind: str
    writer: str
    epoch: int
    recipient_id: str
    component: object
    blob: bytes


def _generation_of(vault: GenerationVault, kind: str, epoch: int):
    """The team generation a wrap of ``kind`` at ``epoch`` belongs to, or None when the vault never had it."""
    if kind == "team":
        return vault.epoch_generations.get(epoch)
    return epoch if epoch in set(vault.epoch_generations.values()) else None


def generation_store_decision(vault: GenerationVault, write: GenerationWrite) -> str:
    """Whether the server stores a team data-key or team private-key wrap, with the generation back-fill: a
    generation's components may be added later by its holder, a ``0x0213`` of epoch e is sealed to the hybrid
    component of e's own generation, and a ``0x0223`` at generation T goes only to a member who holds an active
    team-private row at T. In this order: the header and length of the kind's suite; the epoch or generation is one
    the vault had; the writer may manage the vault's keys and holds the generation; the component it is sealed to
    is the recipient's, ``active``, and (team data key) of the epoch's own generation; the recipient holds the
    generation (team private key); the generation's hybrid team component is ``active`` (team private key; a team
    data-key row already needs it as the component it is sealed to), stored or added by the same write
    (``rows_store_decision`` reads the generations a write adds as ``active``), else
    ``generation-components-not-active``: such a row would seal a seed of components that do not exist, and a
    first write of the components would then have to name it and could not replace it; no row whose verification
    counts is replaced. Only the header of the blob is read. Which other stored row a write may replace is
    ``replacement_decision``'s."""
    wrap = v3.WRAPS[write.kind]
    blob = write.blob
    if blob[:v3.HEADER_BYTES] != v3.header(wrap.suite_id, wrap.purpose) or \
            not wrap.min_wrap <= len(blob) <= wrap.max_wrap:
        return NOT_THE_SUITES_HEADER
    generation = _generation_of(vault, write.kind, write.epoch)
    if generation is None:
        return NO_SUCH_EPOCH
    if write.writer not in vault.managers or generation not in vault.holders.get(write.writer, ()):
        return WRITER_NOT_HOLDER
    if write.kind == "team":
        if write.recipient_id != vault.vault_id or write.component not in vault.team_components:
            return NOT_RECIPIENTS_COMPONENT
        if vault.team_components[write.component] != "active":
            return COMPONENT_NOT_ACTIVE
        if write.component != generation:
            return OTHER_GENERATION
    else:
        owner = vault.person_components.get(write.component)
        if owner is None or owner[0] != write.recipient_id:
            return NOT_RECIPIENTS_COMPONENT
        if owner[1] != "active":
            return COMPONENT_NOT_ACTIVE
        if generation not in vault.holders.get(write.recipient_id, ()):
            return NOT_HELD
        if vault.team_components.get(generation) != "active":
            return NO_ACTIVE_COMPONENTS
    if (write.kind, write.epoch, write.recipient_id, write.component) in vault.verified:
        return VERIFIED_ROW_KEPT
    return BACKFILL_STORED


def generation_row_counts(vault: GenerationVault, kind: str, epoch: int, recipient_id: str, component) -> bool:
    """Whether a stored row is served as usable (v3, 3.3): a team private-key row only while it is sealed to its
    recipient's ``active`` component at a generation they still hold; a team data-key row only while it is sealed to
    the ``active`` hybrid component of its epoch's own generation. A row sealed to a retired component is never
    served (the retiring transaction deletes it; this is the rule if one is found). A served row counts toward a
    check only while no failure report on it is open (``open_reporters``); one with an open report stays served."""
    generation = _generation_of(vault, kind, epoch)
    if generation is None:
        return False
    if kind == "team":
        return recipient_id == vault.vault_id and component == generation and \
            vault.team_components.get(component) == "active"
    owner = vault.person_components.get(component)
    return owner == (recipient_id, "active") and generation in vault.holders.get(recipient_id, ())


# ----------------------------------------------------------------------------------------------------------------
# Key proof, 14.3 and 14.4. Operation 0x08 (an account statement) and 0x09 (a wrap write)
# ----------------------------------------------------------------------------------------------------------------

OP_SHARE = kp.OPS["share"]
OP_ACCOUNT_STATEMENT = 0x08
OP_WRAP_WRITE = 0x09
OP_ENVELOPE_RETIRE = 0x0A

# The transcript's fields of 14.3, in order, with their widths: section 5.2's without a vault, mode, epoch or key.
ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS = (
    ("L", len(kp.PROOF_LABEL)), ("op", 1), ("cid", 36), ("nonce", 32), ("uid", 36), ("h_id", 32), ("h_body", 32),
)
# Section 5.2's transcript, which operation 0x09 uses field for field (14.4).
VAULT_TRANSCRIPT_FIELDS = (
    ("L", len(kp.PROOF_LABEL)), ("op", 1), ("cid", 36), ("nonce", 32), ("uid", 36), ("vid", 36), ("mode", 1),
    ("de", 4), ("te", 4), ("h_id", 32), ("h_cur", 32), ("h_new", 32), ("h_body", 32),
)


def _proof_nonce(nonce_b64: str) -> bytes:
    nonce = base64.b64decode(nonce_b64, validate=True)
    if len(nonce) != 32:
        raise ValueError("the nonce is not 32 bytes")
    return nonce


def account_statement_transcript_fields(*, challenge_id: str, nonce_b64: str, user_id: str, identity_pem: str,
                                        body: bytes, op: int = OP_ACCOUNT_STATEMENT) -> list:
    """The fields of operation 0x08's transcript, in order, each as its bytes. ``op`` is a parameter only so that a
    vector can show a proof made with another operation's byte."""
    return [kp.PROOF_LABEL, bytes([op]), kp.uuid_bytes(challenge_id), _proof_nonce(nonce_b64),
            kp.uuid_bytes(user_id), kp.point_hash(identity_pem), hashlib.sha256(body).digest()]


def account_statement_transcript(**values) -> bytes:
    return hashlib.sha256(b"\x00".join(account_statement_transcript_fields(**values))).digest()


def vault_transcript_fields(*, op: int, challenge_id: str, nonce_b64: str, user_id: str, vault_id: str, mode: str,
                            dek_epoch: int, team_epoch: int, identity_pem: str, current_pem: str,
                            body: bytes) -> list:
    """Section 5.2's fields under the operation byte ``op``. A wrap write installs no P-384 key, so ``h_new`` is 32
    zero bytes: a hybrid component it writes is in the body, which ``h_body`` binds."""
    return [kp.PROOF_LABEL, bytes([op]), kp.uuid_bytes(challenge_id), _proof_nonce(nonce_b64),
            kp.uuid_bytes(user_id), kp.uuid_bytes(vault_id), bytes([kp.MODES[mode]]), kp.u32(dek_epoch),
            kp.u32(team_epoch), kp.point_hash(identity_pem), kp.point_hash(current_pem), kp.point_hash(None),
            hashlib.sha256(body).digest()]


def vault_transcript(**values) -> bytes:
    return hashlib.sha256(b"\x00".join(vault_transcript_fields(**values))).digest()


def _compact(value) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def statement_body(statement: str, **values) -> bytes:
    """An account statement's body as the browser serializes it once, in this key order: ``kit-acknowledged``
    names ``component_ids``; ``web-only`` names nothing more; ``verified`` and ``failed`` name ``vault_id`` and
    ``rows``, each ``{row_id, epoch, wrap_sha256}`` (64 lowercase hex digits); ``failure-closed`` names
    ``vault_id``, ``reporter_id`` and ``rows``; ``link-wrap`` names ``link_id``, ``link_kind`` and ``blob``
    (base64); ``verified-link`` names ``link_id`` and ``wrap_sha256``."""
    if statement == "kit-acknowledged":
        return _compact({"statement": statement, "component_ids": list(values["component_ids"])})
    if statement == "web-only":
        return _compact({"statement": statement})
    if statement == "link-wrap":
        return _compact({"statement": statement, "link_id": values["link_id"], "link_kind": values["link_kind"],
                         "blob": base64.b64encode(values["blob"]).decode("ascii")})
    if statement == "verified-link":
        return _compact({"statement": statement, "link_id": values["link_id"],
                         "wrap_sha256": values["wrap_sha256"]})
    rows = [{"row_id": r["row_id"], "epoch": r["epoch"], "wrap_sha256": r["wrap_sha256"]}
            for r in values.get("rows", ())]
    if statement in REPORT_STATEMENTS:
        return _compact({"statement": statement, "vault_id": values["vault_id"], "rows": rows})
    if statement == CLOSE_STATEMENT:
        return _compact({"statement": statement, "vault_id": values["vault_id"], "reporter_id": values["reporter_id"],
                         "rows": rows})
    raise ValueError("no such statement")


COMPONENT_KINDS = ("hybrid", "classical")


def _write_rows(rows: list) -> list:
    return [{"row_id": r["row_id"], "kind": r["kind"], "epoch": r["epoch"], "recipient_id": r["recipient_id"],
             "component": r["component"], "blob": base64.b64encode(r["blob"]).decode()} for r in rows]


def wrap_write_body(vault_id: str, rows: list, components: list = ()) -> bytes:
    """A wrap write's body: the team components it adds and the rows it writes, keys and blobs in base64. A
    component is ``{generation, kind, public_key}``: ``hybrid`` (the hybrid public key) or ``classical`` (the
    97-byte uncompressed P-384 point the browser derives from the generation's team private key). A row is
    ``{row_id, kind, epoch, recipient_id, component, blob}``."""
    return _compact({
        "vault_id": vault_id,
        "components": [{"generation": c["generation"], "kind": c["kind"],
                        "public_key": base64.b64encode(c["public_key"]).decode()} for c in components],
        "rows": _write_rows(rows),
    })


def earlier_files_grant_body(vault_id: str, recipient_id: str, epochs: list, rows: list) -> bytes:
    """The earlier-files grant of a direct vault (rewrap design, section 7.2): the person and the earlier epochs
    they are given, and the ``direct`` wraps sealed to their ``active`` component, one for each epoch, or none for a
    pending person. The server writes their key rows at those epochs from ``grant``."""
    return _compact({"vault_id": vault_id, "grant": {"recipient_id": recipient_id, "epochs": list(epochs)},
                     "rows": _write_rows(rows)})


PROOF_ACCEPTED = "accepted"
PROOF_MALFORMED = "malformed"
NO_CHALLENGE = "no-challenge"
OTHER_OPERATION = "other-operation"
PROOF_STALE = "stale"
NOT_A_MANAGER = "not-a-manager"
PROOF_FAILED = "proof-failed"
NOT_OWN_COMPONENT = "not-own-component"
NO_SUCH_ROW = "no-such-row"
ROW_CHANGED = "row-changed"
NOT_REPORTABLE = "not-reportable"
COMPONENT_REFUSED = "component-refused"
REPORT_NOT_A_WRITE = "report-is-an-account-statement"
COMPONENTS_NOT_PAIRED = "components-not-paired"
CLASSICAL_NOT_TEAM_KEY = "classical-key-not-team-public-key"
CLASSICAL_NOT_CONFIRMED = "classical-key-not-confirmed"
GRANT_NOT_OFFERED = "grant-not-offered"
NOT_V3_ONLY = "current-epoch-not-version-3-only"
OUTSIDE_GRANT = "outside-recorded-grant"
GRANT_ROWS_DIFFER = "grant-rows-differ"
ROWS_NOT_NAMED = "generation-rows-not-named"
LOST_EPOCH_ROW = "epoch-lost-its-version-2-wrap"
REPORTER_MANAGES = "reporter-manages"
FAILURE_RECORDED = "failure-recorded-no-effect"
ROW_VERIFIED = "row-verified"
FAILURE_REPORT_OPEN = "failure-report-open"
FAILURE_REPORT_LIMIT = "failure-report-limit"
NOT_LINK_OWNER = "not-link-owner"
VERIFY_FAILURE_OPEN = "failure-report-open-on-row"
FAILURE_REPORT_CLOSED = "failure-report-closed"
RECIPIENT_DECIDES = "recipient-decides"
NO_OPEN_REPORT = "no-open-failure-report"
ROW_KEPT = "another-recipients-row-kept"
ROW_ID_IN_USE = "row-id-in-use"
ROW_ID_NOT_STORED_ROWS = "row-id-not-the-stored-rows"
NO_VERSION_2_LEFT = "no-version-2-form-left"
PROOF_ANSWERS = (PROOF_ACCEPTED, PROOF_MALFORMED, NO_CHALLENGE, OTHER_OPERATION, PROOF_STALE, NOT_A_MANAGER,
                 PROOF_FAILED, NOT_OWN_COMPONENT, NO_SUCH_ROW, ROW_CHANGED, NOT_REPORTABLE, COMPONENT_REFUSED,
                 REPORT_NOT_A_WRITE, COMPONENTS_NOT_PAIRED, CLASSICAL_NOT_TEAM_KEY, CLASSICAL_NOT_CONFIRMED,
                 GRANT_NOT_OFFERED, NOT_V3_ONLY, OUTSIDE_GRANT, GRANT_ROWS_DIFFER, FAILURE_RECORDED, ROW_VERIFIED,
                 FAILURE_REPORT_OPEN, FAILURE_REPORT_LIMIT, NOT_LINK_OWNER, VERIFY_FAILURE_OPEN,
                 FAILURE_REPORT_CLOSED, RECIPIENT_DECIDES, NO_OPEN_REPORT, ROW_KEPT, ROWS_NOT_NAMED,
                 REPORTER_MANAGES, LOST_EPOCH_ROW, ROW_ID_IN_USE, ROW_ID_NOT_STORED_ROWS, NO_VERSION_2_LEFT)
# The answers of a verification report, a failure report and a close (key proof, 14.3), besides ``accepted``.
REPORT_ANSWERS = (PROOF_MALFORMED, NO_SUCH_ROW, ROW_CHANGED, NOT_REPORTABLE, CLASSICAL_NOT_CONFIRMED,
                  VERIFY_FAILURE_OPEN, FAILURE_REPORT_OPEN, FAILURE_REPORT_CLOSED, FAILURE_REPORT_LIMIT, ROW_VERIFIED,
                  FAILURE_RECORDED, NOT_A_MANAGER, RECIPIENT_DECIDES, NO_OPEN_REPORT, REPORTER_MANAGES)

# The limit of open failure reports per person, per vault and overall (v3, 10.1). A parameter of the check; the
# value here is the one the vectors use.
OPEN_FAILURE_REPORTS = 50
# The kinds a link token's wrap statement names: the three links with a token, in the words of field 3 of the
# wrap's context (v3, 5.2), as key_wraps.subject_type stores them.
LINK_KINDS = ("note-link", "file-link", "upload-link")
REPORT_STATEMENTS = ("verified", "failed")
CLOSE_STATEMENT = "failure-closed"
# The row kinds whose every holder opens the same key, so a manager may close a failure report on them (v3, 10.1).
CLOSABLE_KINDS = ("team",)
# The row kinds a wrap write takes (14.4), by the vault's mode.
HIERARCHICAL_ROW_KINDS = ("team", "teampriv", "index")
DIRECT_ROW_KINDS = ("direct", "index")


@dataclass(frozen=True)
class ProofChallenge:
    """A challenge row: the operation it was issued for, its nonce and the server's one-time scalar. An account
    challenge (0x07, 0x08) has no vault; a vault challenge (share, 0x09) names the vault and the epochs it pins."""

    challenge_id: str
    person_id: str
    op: int
    nonce_b64: str
    server_scalar: bytes
    expiry: int
    vault_id: Optional[str] = None
    dek_epoch: int = 0
    team_epoch: int = 0


@dataclass(frozen=True)
class ProofAccount:
    """The caller: their registered identity key and their components by id, with each one's status, and the
    number of failure reports, open or recorded, they have across every vault, counted as ``_report_count`` counts
    them in each (a lapsed or closed report is not counted)."""

    person_id: str
    identity_pem: str
    components: dict
    open_failure_reports: int = 0


@dataclass(frozen=True)
class StoredRow:
    """A stored version-3 row as a report names it: ``component`` is a component id, or a team generation for a
    team data-key row; ``wrap_sha256`` is SHA-256 of its blob, as the server stored it.

    ``created_by`` is the person whose browser sealed it (None once that account is deleted); ``verified`` says
    that ``verified_at`` is set, and ``verified_by`` who reported it (None once that account is deleted, and the
    report then no longer counts). Its failure reports, one per reporter: ``failed_by`` holds each person whose
    report took effect (open while they still hold the row's key, ``open_reporters``: the row's ``failed_at`` is
    set while one is open); ``recorded_by`` each person whose report was recorded with no effect; ``closed`` holds
    (person, the SHA-256 of the wrap their report named) for each report a manager closed. ``holdings`` holds
    (person, holding) for each report in ``failed_by`` or ``recorded_by``: the holding through which its reporter
    held the row's key when they made it (``report_holding``); the report is open or counted only while that same
    holding is active. ``kept`` marks a direct or team private-key row kept when its person gave up the component it
    is sealed to (``retire_component``, v3 3.1; ``kept_at`` in ``key_wraps``): it is served to nobody, counts toward
    nothing, is offered to its own recipient alone (``offered``) and goes once they state that they opened their new
    row there (``kept_rows_opened``), when a manager retires its epoch, when they leave and with their account."""

    row_id: str
    vault_id: str
    kind: str
    epoch: int
    recipient_id: str
    component: object
    wrap_sha256: bytes
    created_by: Optional[str] = None
    verified: bool = False
    verified_by: Optional[str] = None
    failed_by: frozenset = frozenset()
    recorded_by: frozenset = frozenset()
    closed: frozenset = frozenset()
    holdings: frozenset = frozenset()
    kept: bool = False


@dataclass(frozen=True)
class LinkRow:
    """A link as the server holds it: its owner, its kind, and the SHA-256 of its version-3 token wrap, or None
    while it has none."""

    link_id: str
    owner: str
    kind: str
    wrap_sha256: Optional[bytes] = None


@dataclass(frozen=True)
class ProofVault:
    """A hierarchical vault under its row lock: its mode and current epochs, its verifier (the classical team key of
    the current generation, ``vaults.team_public_key``), its key holders and components, and its stored rows by id.

    ``classical_components`` gives a team generation the P-384 point of its classical ``wrap`` component.
    ``version_2_team_keys`` gives a generation the point of the team private key its version-2 team private-key
    rows open to: what a holder's browser derives from their own version-2 row before it reports (v3, 3.2). The
    server never sees it. While a generation has one (its version-2 value is kept), a report of its rows is
    refused when the two differ or the component is missing; once it has none, after retirement, no such value is
    left and the browser checks the rows against the stored components by rules 2 to 4 of 10.1. A generation in
    ``version_2_team_keys`` is one whose team private-key rows still keep a version-2 form.

    ``version_2_team_epochs`` holds the data-key epochs that still have a version-2 team data-key wrap (an entry of
    ``vaults.team_key``): an epoch born version-3 only (v3, 16.2) never has one, though its generation may keep
    version-2 team private-key rows. ``index_holders`` gives a person the versions of the name-index key at which
    they hold an active name-index row; ``version_2_index`` holds the versions that still keep a version-2 form;
    ``component_writers`` gives a team generation the person who wrote its two components (None once that account
    is deleted). ``key_rows`` gives (person, ``member`` or ``index``, generation or name-index version) the id of
    the person's key row there, a team private-key or name-index row, kept while it is switched off (whether it is
    active is ``keys.holders`` or ``index_holders``); one it does not name has no id (None), as in a vector that
    never removes and adds the person again. ``activations`` gives the same key the row's ``activation_count``,
    which grows by one each time the row is switched on (1 when it does not name it). ``retirement_epoch`` and
    ``v3_only_epoch`` are the columns of v3 section 16.2 (None when unset): the epoch retirement's first
    transaction made, and the epoch the latest version-3-only rotation, creation or owner reset made."""

    mode: str
    dek_epoch: int
    team_epoch: int
    verifier_pem: str
    keys: GenerationVault
    rows: dict
    classical_components: dict = field(default_factory=dict)
    version_2_team_keys: dict = field(default_factory=dict)
    index_holders: dict = field(default_factory=dict)
    version_2_index: frozenset = frozenset()
    component_writers: dict = field(default_factory=dict)
    version_2_team_epochs: frozenset = frozenset()
    key_rows: dict = field(default_factory=dict)
    retirement_epoch: Optional[int] = None
    v3_only_epoch: Optional[int] = None
    activations: dict = field(default_factory=dict)

    @property
    def vault_id(self) -> str:
        return self.keys.vault_id


@dataclass(frozen=True)
class DirectVault:
    """A direct vault under its row lock, for the earlier-files grant (rewrap design, 7.2) and its re-grant.

    ``verifier_pem`` is the current epoch's proof public key; ``retirement_epoch`` and ``v3_only_epoch`` are the
    columns of v3 section 16.2 (None when unset); ``members`` gives a person the epochs of their active
    ``vault_member_keys`` rows; ``person_components`` gives a component id (its person, its status); ``grants`` gives
    a person their recorded earlier-files grant, read from its audit event: (the epochs it named, the vault's
    current epoch when it was made). ``verified`` holds (kind, epoch, recipient id, component) of each row whose
    verification counts now, which no write replaces; ``version_2_epochs`` and ``version_2_index`` hold the epochs
    and name-index versions that still keep a version-2 form (none, once the vault is protected);
    ``index_holders`` is as in ProofVault, and ``key_rows`` and ``activations`` too, a ``member`` row being a
    ``vault_member_keys`` row at an epoch."""

    vault_id: str
    dek_epoch: int
    team_epoch: int
    verifier_pem: str
    retirement_epoch: Optional[int]
    v3_only_epoch: Optional[int]
    managers: frozenset
    members: dict
    person_components: dict
    grants: dict
    rows: dict
    mode: str = "direct"
    verified: frozenset = frozenset()
    version_2_epochs: frozenset = frozenset()
    version_2_index: frozenset = frozenset()
    index_holders: dict = field(default_factory=dict)
    key_rows: dict = field(default_factory=dict)
    activations: dict = field(default_factory=dict)


def parse_proof_header(header: str) -> tuple:
    """``v1.<challenge id>.<identity>.<current or ->.<new or ->`` as (id, identity, current, new); a MAC is 32 bytes
    of unpadded base64url in its one canonical spelling (43 characters whose last one carries no unused bit), or
    None for ``-``. Anything else is malformed. Which MACs an operation carries is its own check's: a MAC in a place
    its operation leaves empty is malformed too (14)."""
    parts = header.split(".")
    if len(parts) != 5 or parts[0] != kp.HEADER_VERSION:
        raise ValueError("not a proof header")
    kp.uuid_bytes(parts[1])
    macs = []
    for text in parts[2:]:
        if text == "-":
            macs.append(None)
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", text):
            raise ValueError("a MAC is 32 bytes of unpadded base64url")
        mac = kp.b64url_decode(text)
        if kp.b64url(mac) != text:
            raise ValueError("a MAC spelled other than its canonical base64url")
        macs.append(mac)
    return (parts[1], *macs)


def _expected_mac(role: str, server_scalar: bytes, role_pem: str, transcript: bytes) -> bytes:
    """The server's side of a role's MAC: ECDH(its one-time private key, the role's public key) -> HKDF -> HMAC."""
    server = ec.derive_private_key(int.from_bytes(server_scalar, "big"), ec.SECP384R1())
    shared = server.exchange(ec.ECDH(), serialization.load_pem_public_key(role_pem.encode()))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=kp.PROOF_SALT, info=role.encode("ascii")).derive(shared)
    return hmac.new(key, transcript, hashlib.sha256).digest()


def _live_challenge(challenges: dict, challenge_id: str, caller: str, now: int, vault_id) -> Optional[ProofChallenge]:
    row = challenges.get(challenge_id)
    if row is None or row.person_id != caller or now >= row.expiry or row.vault_id != vault_id:
        return None
    return row


def _strict_json(body: bytes):
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("a key twice")
        return dict(items)
    return json.loads(body.decode("utf-8"), object_pairs_hook=pairs)


def _is_uuid(value) -> bool:
    """A UUID in its canonical form: 36 characters, lower case. An upper-case UUID in a signed body is malformed."""
    try:
        kp.uuid_bytes(value)
    except (TypeError, ValueError, AttributeError):
        return False
    return isinstance(value, str) and value == value.lower()


def _b64(text) -> bytes:
    """Base64 checked strictly: the standard alphabet with its padding, and canonical, so that the bytes give the
    text back (a non-zero padding bit is refused). Raises ValueError otherwise."""
    if not isinstance(text, str):
        raise ValueError("not a string")
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("base64 that is not canonical")
    return raw


# Every key a signed body of 0x08, 0x09 or 0x0A may hold, in the one order the browser writes them in: an
# account statement's ``statement, component_ids | vault_id, reporter_id, rows | link_id, link_kind, blob |
# link_id, wrap_sha256`` and a row's ``row_id, epoch, wrap_sha256``; a wrap write's ``vault_id, components | grant,
# rows``, a component's ``generation, kind, public_key``, a row's ``row_id, kind, epoch, recipient_id, component,
# blob`` and a grant's ``recipient_id, epochs``; an envelope retirement's ``encrypted_private_key, replaces, keeps,
# retires, lost_vaults, gives_up`` and a vault lost's ``vault_id, epochs | generations``. One order serves them all,
# since no two keys stand in opposite orders in two bodies.
SIGNED_KEY_ORDER = ("statement", "component_ids", "encrypted_private_key", "replaces", "keeps", "retires",
                    "lost_vaults", "gives_up", "vault_id", "grant", "reporter_id", "components", "rows", "link_id",
                    "link_kind", "generation", "row_id", "kind", "epoch", "recipient_id", "epochs", "generations",
                    "component", "public_key", "blob", "wrap_sha256")
_UUID_KEYS = ("vault_id", "reporter_id", "row_id", "recipient_id", "link_id")
_UUID_LIST_KEYS = ("component_ids", "keeps", "retires")
# What a vault lost names beside its id: the epochs of a direct vault, the team generations of a hierarchical one.
LOST_NUMBER_KEYS = ("epochs", "generations")
_HEX_KEYS = ("wrap_sha256", "replaces")
_B64_KEYS = ("blob", "public_key")
_STRING_KEYS = ("statement", "link_kind", "kind", "encrypted_private_key")


def _field_form(key: str, value) -> bool:
    """The type and form of one member of a signed body, by its key."""
    if key in _UUID_KEYS:
        return _is_uuid(value)
    if key in _UUID_LIST_KEYS:
        return isinstance(value, list) and all(_is_uuid(v) for v in value)
    if key == "lost_vaults":
        return lost_vaults_form(value)
    if key == "replaces" and value is None:
        # Null, written out, names no stored envelope (14.5).
        return True
    if key in _HEX_KEYS:
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None
    if key in _B64_KEYS:
        try:
            _b64(value)
        except ValueError:
            return False
        return True
    if key in _STRING_KEYS:
        return isinstance(value, str)
    if key in ("epoch", "generation"):
        return _whole_number(value)
    if key == "component":
        return _whole_number(value) or _is_uuid(value)
    if key == "epochs":
        return isinstance(value, list) and all(_whole_number(v) for v in value)
    if key in ("rows", "components"):
        return isinstance(value, list) and all(isinstance(v, dict) and _signed_form(v) for v in value)
    if key == "grant":
        return isinstance(value, dict) and _signed_form(value)
    if key == "gives_up":
        return value is None or _is_uuid(value)
    return False


def _ascending(values: list) -> bool:
    """Each value above the one before it: in order, and none twice."""
    return all(a < b for a, b in zip(values, values[1:]))


def lost_vaults_form(value) -> bool:
    """The one form of ``lost_vaults`` (key proof, 14.5): a list of objects, each with exactly two keys, ``vault_id``
    first, then ``epochs`` (a direct vault) or ``generations`` (a hierarchical vault), never both and never neither;
    the numbers whole, ascending, none twice, never none; the vaults ascending by id, none twice. Ids are lowercase,
    so their order as text is the order of their bytes. An empty list is the form of no vault lost. A list of bare
    vault ids, the form before this one, is not this form."""
    if not isinstance(value, list):
        return False
    for entry in value:
        keys = list(entry) if isinstance(entry, dict) else []
        if len(keys) != 2 or keys[0] != "vault_id" or keys[1] not in LOST_NUMBER_KEYS or \
                not _is_uuid(entry["vault_id"]):
            return False
        numbers = entry[keys[1]]
        if not isinstance(numbers, list) or not numbers or not all(_whole_number(n) for n in numbers) or \
                not _ascending(numbers):
            return False
    return _ascending([entry["vault_id"] for entry in value])


def _signed_form(value: dict) -> bool:
    """Whether every member of a JSON object has the type and form of its key, in ``SIGNED_KEY_ORDER``."""
    ranks = [SIGNED_KEY_ORDER.index(k) if k in SIGNED_KEY_ORDER else -1 for k in value]
    return -1 not in ranks and ranks == sorted(ranks) and all(_field_form(k, v) for k, v in value.items())


def signed_body_value(body: bytes) -> Optional[dict]:
    """The server's check of a signed body of 0x08, 0x09 or 0x0A, by writing it again (key proof, 14): parse the
    bytes, check every member's type and form and that the keys stand in the stated order, serialize the result as
    compact JSON and compare that with the bytes received. Any difference is ``malformed``: another key order,
    spaces, a character escaped that need not be, a repeated key, a byte-order mark, an upper-case UUID or hex digit,
    1.0 or true where a whole number is due, base64 that is not canonical. The server makes this check before it
    looks the challenge up, so a malformed body consumes nothing. Returns the value, or None."""
    try:
        value = _strict_json(body)
    except ValueError:
        return None
    if not isinstance(value, dict) or not _signed_form(value) or _compact(value) != body:
        return None
    return value


def _whole_number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def check_account_statement(*, challenges: dict, account: ProofAccount, vaults: dict, header: str, body: bytes,
                            now: int, links: Optional[dict] = None) -> str:
    """The server's check of an account statement (14.3), in its order: the header, which carries the identity MAC
    and no other; the signed body, written again (``signed_body_value``); a live challenge of the caller's, from
    the account table; issued for operation 0x08; the identity MAC over the transcript of the body exactly as it
    arrived; then what the statement may name. ``vaults`` holds the vaults by id, ``links`` the links by id."""
    try:
        challenge_id, mac_identity, mac_current, mac_new = parse_proof_header(header)
    except ValueError:
        return PROOF_MALFORMED
    if mac_identity is None or mac_current is not None or mac_new is not None:
        return PROOF_MALFORMED
    if signed_body_value(body) is None:
        return PROOF_MALFORMED
    row = _live_challenge(challenges, challenge_id, account.person_id, now, None)
    if row is None:
        return NO_CHALLENGE
    if row.op != OP_ACCOUNT_STATEMENT:
        return OTHER_OPERATION
    bound = body
    transcript = account_statement_transcript(challenge_id=row.challenge_id, nonce_b64=row.nonce_b64,
                                              user_id=account.person_id, identity_pem=account.identity_pem,
                                              body=bound)
    if not hmac.compare_digest(mac_identity, _expected_mac("identity", row.server_scalar, account.identity_pem,
                                                           transcript)):
        return PROOF_FAILED
    return statement_decision(account, vaults, body, links)


ENVELOPE_RETIRE_BODY_KEYS = ("encrypted_private_key", "replaces", "keeps", "retires", "lost_vaults", "gives_up")
ENVELOPE_CHANGED = "envelope-changed"
GIVES_UP_NOT_IN_USE = "gives-up-not-in-use"
KEY_IN_USE = "key-in-use"
COMPONENTS_NOT_KEPT = "components-not-kept"
LOSS_CONFIRMATION_REQUIRED = "loss-confirmation-required"
LOSS_LIST_DIFFERS = "loss-list-differs"
# The answers of 0x0A after its identity MAC, in the order the server gives them (key proof, 14.5).
ENVELOPE_RETIRE_LOCKED_ORDER = (ENVELOPE_CHANGED, GIVES_UP_NOT_IN_USE, KEY_IN_USE, COMPONENTS_NOT_KEPT,
                                LOSS_CONFIRMATION_REQUIRED, LOSS_LIST_DIFFERS)
ENVELOPE_RETIRE_ANSWERS = (PROOF_ACCEPTED, PROOF_MALFORMED, NO_CHALLENGE, OTHER_OPERATION, PROOF_FAILED,
                           *ENVELOPE_RETIRE_LOCKED_ORDER)


def envelope_retire_body(encrypted_private_key: str, replaces: Optional[bytes], keeps: list, retires: list,
                         lost_vaults: list, gives_up: Optional[str]) -> bytes:
    """The body of operation 0x0A (key proof, 14.5): an envelope replacement that retires components by name, as the
    browser serializes it once, in the order of ``ENVELOPE_RETIRE_BODY_KEYS``: the new envelope as the string it
    stores, the SHA-256 of the stored envelope it replaces in lowercase hex (null, written out, when none is stored:
    a restore from an older kit by an account with a key in use and no envelope), the ids of the components whose
    seeds the new envelope keeps, of those it retires (never none), the vaults the person confirmed losing with the
    epochs or generations of each, in the one form of ``lost_vaults_form`` (as the loss read names them), and the id
    of the key in use that the person agreed to give up, one of those it retires, or null, written out, when it
    gives up none. All six keys are always there."""
    if (replaces is not None and len(replaces) != 32) or not retires or \
            (gives_up is not None and gives_up not in retires) or not lost_vaults_form(list(lost_vaults)):
        raise ValueError("an envelope hash is 32 bytes, a retirement names a component, the key given up is one it "
                         "retires, and the vaults lost are in their one form")
    return _compact({"encrypted_private_key": encrypted_private_key,
                     "replaces": None if replaces is None else replaces.hex(), "keeps": list(keeps),
                     "retires": list(retires), "lost_vaults": list(lost_vaults), "gives_up": gives_up})


def envelope_retire_transcript(**values) -> bytes:
    """T of 14.5: 14.3's transcript under the operation byte 0x0A. The body hash covers the envelope it replaces,
    the new one, the components kept and retired, the vaults lost with the epochs or generations of each, and the
    key given up; the transcript adds the account and its identity key."""
    return account_statement_transcript(op=OP_ENVELOPE_RETIRE, **values)


def check_envelope_retire(*, challenges: dict, account: ProofAccount, header: str, body: bytes, now: int,
                          stored_envelope_sha256: Optional[bytes], loss: list) -> str:
    """The server's check of operation 0x0A (14.5), in its order: the header, with the identity MAC alone; the signed
    body, written again, with exactly the six keys, a component to retire, none both kept and retired, and
    ``gives_up`` null or one of those it retires; a live challenge of the caller's from the account table, issued
    for 0x0A; the identity MAC. It is the one proof of such a write: the envelope proof is absent. Then, under the
    account row lock (``envelope_retire_decision``): ``replaces``, the key given up, the keys retired, the keys kept
    and the vaults lost. The caller's key components are ``account.components``, by id with their status as read
    under that lock; ``loss`` holds what the server finds that giving up the caller's key in use would lose, in the
    form of ``lost_vaults`` (``lost_vaults``, the function, read under the locks)."""
    try:
        challenge_id, mac_identity, mac_current, mac_new = parse_proof_header(header)
    except ValueError:
        return PROOF_MALFORMED
    if mac_identity is None or mac_current is not None or mac_new is not None:
        return PROOF_MALFORMED
    value = signed_body_value(body)
    if value is None or tuple(value) != ENVELOPE_RETIRE_BODY_KEYS or not value["retires"] or \
            set(value["keeps"]) & set(value["retires"]) or \
            (value["gives_up"] is not None and value["gives_up"] not in value["retires"]):
        return PROOF_MALFORMED
    row = _live_challenge(challenges, challenge_id, account.person_id, now, None)
    if row is None:
        return NO_CHALLENGE
    if row.op != OP_ENVELOPE_RETIRE:
        return OTHER_OPERATION
    transcript = envelope_retire_transcript(challenge_id=row.challenge_id, nonce_b64=row.nonce_b64,
                                            user_id=account.person_id, identity_pem=account.identity_pem, body=body)
    if not hmac.compare_digest(mac_identity, _expected_mac("identity", row.server_scalar, account.identity_pem,
                                                           transcript)):
        return PROOF_FAILED
    return envelope_retire_decision(value, stored_envelope_sha256, account.components, loss)


def envelope_retire_decision(value: dict, stored_envelope_sha256: Optional[bytes], components: dict,
                             loss: list) -> str:
    """What an envelope replacement that retires components may do (key proof, 14.5; envelope design, sections 9
    and 10), decided under the account row lock once its identity MAC has passed, the first that fails giving the
    answer and nothing changing:

    * ``replaces`` is the SHA-256 of the envelope stored now, or null while none is (``envelope-changed``): a
      request taken once is refused the same way when sent again, since its envelope is then the stored one, and
      null while one is stored, or a hash while none is, names what is not there;
    * ``gives_up``, when not null, is the caller's key in use now (``gives-up-not-in-use``): not a retired key, a
      waiting one or another person's;
    * every other component it retires is the caller's waiting key now (``key-in-use``): the key in use is retired
      only as the key given up, and a retired key or another person's is never named;
    * every component of the caller's in use or waiting is kept or retired (``components-not-kept``);
    * the vaults lost: giving up the key in use loses what ``loss`` names, a waiting key nothing, since nothing is
      sealed to it. Both are compared as sets of (vault, kind, number): which vaults, whether each is named by its
      epochs or its generations, and which. Where the server's set is not empty, an empty ``lost_vaults`` asks for
      the confirmation (``loss-confirmation-required``); otherwise ``lost_vaults`` is that set exactly
      (``loss-list-differs``): a vault, an epoch or a generation more or less than confirmed, or a vault whose kind
      changed, is a difference. Whether a vault is lost in whole, its files and the saved link addresses lost are
      named by the loss read, not bound."""
    replaces = value["replaces"]
    if (replaces is None) != (stored_envelope_sha256 is None) or (
            replaces is not None and not hmac.compare_digest(bytes.fromhex(replaces), stored_envelope_sha256)):
        return ENVELOPE_CHANGED
    gives_up = value["gives_up"]
    if gives_up is not None and components.get(gives_up) != "active":
        return GIVES_UP_NOT_IN_USE
    if any(c != gives_up and components.get(c) != "pending-pop" for c in value["retires"]):
        return KEY_IN_USE
    named = set(value["keeps"]) | set(value["retires"])
    if any(status in ("active", "pending-pop") and c not in named for c, status in components.items()):
        return COMPONENTS_NOT_KEPT
    lost = loss_set(loss) if gives_up is not None else set()
    confirmed = loss_set(value["lost_vaults"])
    if lost and not confirmed:
        return LOSS_CONFIRMATION_REQUIRED
    if confirmed != lost:
        return LOSS_LIST_DIFFERS
    return PROOF_ACCEPTED


def loss_set(entries: list) -> set:
    """A list in the form of ``lost_vaults`` as the server compares it: a set of (vault id, kind, number), the kind
    ``epochs`` or ``generations``."""
    return {(entry["vault_id"], kind, number) for entry in entries for kind in LOST_NUMBER_KEYS if kind in entry
            for number in entry[kind]}


def _person_components(vault) -> dict:
    return vault.person_components if isinstance(vault, DirectVault) else vault.keys.person_components


def _has_active_component(vault, person: str) -> bool:
    return (person, "active") in _person_components(vault).values()


def holds_row_key(vault, person: str, stored: StoredRow) -> bool:
    """Whether ``person`` actively holds the key that opens ``stored``, read now under the vault row lock (v3, 10.1):
    a team data-key row's while they hold an active team private-key row at its generation and have an ``active``
    component of their own (the generation's hybrid seed reaches them only through a ``0x0223`` sealed to it); any
    other row's while it is sealed to their own ``active`` component at an epoch (direct), generation (team private
    key) or name-index version they hold actively. Removing them, switching their key row off or retiring their
    component ends it. A row of a kind the vault's mode does not hold has no holder, and a kept row (``kept``) has
    none either: its component is retired."""
    if stored.kept:
        return False
    if stored.kind == "index":
        return stored.recipient_id == person and \
            _person_components(vault).get(stored.component) == (person, "active") and \
            stored.epoch in vault.index_holders.get(person, ())
    if isinstance(vault, DirectVault):
        return stored.kind == "direct" and stored.recipient_id == person and \
            vault.person_components.get(stored.component) == (person, "active") and \
            stored.epoch in vault.members.get(person, ())
    keys = vault.keys
    if stored.kind == "team":
        generation = _generation_of(keys, "team", stored.epoch)
        return generation is not None and generation in keys.holders.get(person, ()) and \
            _has_active_component(vault, person)
    if stored.kind == "teampriv":
        return stored.recipient_id == person and \
            generation_row_counts(keys, "teampriv", stored.epoch, person, stored.component)
    return False


def served(vault, stored: StoredRow) -> bool:
    """Whether a row is served as usable (v3, 3.3): a team data-key row while it is sealed to the ``active`` hybrid
    component of its epoch's own generation; any other row while its recipient holds its key (``holds_row_key``).
    A failure report never stops a row being served; an open one only stops it counting. A kept row (``kept``) is
    never served."""
    if stored.kept:
        return False
    if isinstance(vault, ProofVault) and stored.kind == "team":
        return generation_row_counts(vault.keys, "team", stored.epoch, stored.recipient_id, stored.component)
    return holds_row_key(vault, stored.recipient_id, stored)


def offered(vault, person: str, stored: StoredRow) -> bool:
    """Whether the server gives ``person`` the row ``stored`` to open (v3, 3.3): a served row whose key they hold
    (``holds_row_key``); or a kept row (``kept``) sealed to them while they still hold its epoch (direct) or
    generation (team private key), which only the private key of their retired component opens, as a newer recovery
    kit found later gives back. A kept row is given to nobody else, and is never served as usable."""
    if stored.kept:
        number = stored.epoch
        held = vault.members.get(person, ()) if isinstance(vault, DirectVault) else vault.keys.holders.get(person, ())
        return stored.recipient_id == person and number in held
    return served(vault, stored) and holds_row_key(vault, person, stored)


def holds_a_key(vault, person: str) -> bool:
    """Whether ``person`` holds any key of the vault now: an active key row at some epoch (direct) or generation
    (hierarchical), or an active name-index row. The first check of a report or a close (key proof, 14.3)."""
    if vault.index_holders.get(person):
        return True
    if isinstance(vault, DirectVault):
        return bool(vault.members.get(person))
    return bool(vault.keys.holders.get(person))


def _reportable(vault, caller: str, account: ProofAccount, stored: StoredRow) -> bool:
    """A row a report may name (v3, 10.1; key proof, 14.3): a served row whose key the caller holds actively
    (``holds_row_key``): a team data-key row of a generation they hold, or any other row sealed to their own active
    component, which their account also shows as ``active``. A row of a kind the vault's mode does not hold is not
    reported. A row with an open failure report is still served, so a second reporter may name it."""
    if not served(vault, stored) or not holds_row_key(vault, caller, stored):
        return False
    return stored.kind == "team" or account.components.get(stored.component) == "active"


def _keeps_version_2(vault, stored: StoredRow) -> bool:
    """Whether a row still keeps a version-2 form, judged by its own kind (v3, 10.1): a direct row by its epoch, a
    team data-key row by its epoch (an entry of ``vaults.team_key``, ``version_2_team_epochs``), a team private-key
    row by its generation (``version_2_team_keys``), a name-index row by its version. An epoch born version-3 only
    keeps none, though its generation may still keep version-2 team private-key rows."""
    if stored.kind == "index":
        return stored.epoch in vault.version_2_index
    if isinstance(vault, DirectVault):
        return stored.epoch in vault.version_2_epochs
    if stored.kind == "team":
        return stored.epoch in vault.version_2_team_epochs
    return _generation_of(vault.keys, stored.kind, stored.epoch) in vault.version_2_team_keys


def _active_component(vault, person: str) -> Optional[str]:
    """The id of the person's one ``active`` component, or None."""
    found = [c for c, owner in _person_components(vault).items() if owner == (person, "active")]
    return found[0] if found else None


def report_holding(vault, person: str, stored: StoredRow) -> Optional[tuple]:
    """The holding through which ``person`` holds the key of ``stored`` now (v3, 10.1), or None when they do not hold
    it actively (``holds_row_key``): the id of their key row (``key_rows``) at the row's epoch (direct), generation
    (team data-key row: its epoch's generation; team private-key row) or name-index version, that row's
    ``activation_count`` now (``activations``), and the id of the component it reaches them through (the row's own,
    or for a team data-key row their ``active`` one). A person removed and added again holds the key through another
    holding, whether the share writes a new key row or switches the same one on again, which raises its count; so
    does a person given a new component."""
    if not holds_row_key(vault, person, stored):
        return None
    if stored.kind == "index":
        scope, number = "index", stored.epoch
    elif stored.kind == "team":
        scope, number = "member", _generation_of(vault.keys, "team", stored.epoch)
    else:
        scope, number = "member", stored.epoch
    component = _active_component(vault, person) if stored.kind == "team" else stored.component
    key = (person, scope, number)
    return vault.key_rows.get(key), vault.activations.get(key, 1), component


def report_held(vault, person: str, stored: StoredRow) -> bool:
    """Whether ``person``'s failure report on ``stored``, open or recorded, still stands: its reporter holds the row's
    key now through the same holding they held it through when they made it (``holdings``): the same key row, active
    with the same ``activation_count``, and the same component. Otherwise it has lapsed, for good: removing them,
    switching their key row off or retiring their component ends the holding, and adding them again (a new key row,
    or the same one switched on again) or giving them a new component makes another."""
    holding = report_holding(vault, person, stored)
    return holding is not None and (person, holding) in stored.holdings


def open_reporters(vault, stored: StoredRow) -> frozenset:
    """The people whose failure report on ``stored`` is open now: it took effect, was not closed, and it has not
    lapsed (``report_held``). This is read under the vault row lock when it is needed, never remembered."""
    return frozenset(person for person in stored.failed_by if report_held(vault, person, stored))


def report_count(vault, person: str) -> int:
    """The failure reports, open or recorded, ``person`` has on the vault's rows; a lapsed or closed one is not
    counted."""
    return sum(1 for row in vault.rows.values()
               if person in row.failed_by | row.recorded_by and report_held(vault, person, row))


def with_report_holdings(vault):
    """A vault given with its failure reports as made in it: each report records the holding its reporter has there
    (``report_holding``); a report whose reporter holds no key of the row has lapsed already. A vector's starting
    vault is read this way."""
    rows = {}
    for row_id, row in vault.rows.items():
        held = {(p, report_holding(vault, p, row)) for p in row.failed_by | row.recorded_by}
        rows[row_id] = replace(row, holdings=frozenset(h for h in held if h[1] is not None))
    return replace(vault, rows=rows)


def failure_effect(vault, stored: StoredRow) -> str:
    """What an accepted failure report on ``stored`` does (v3, 10.1): nothing but its record and the alert, which
    names the reporter, when the row keeps no version-2 form (``failure-recorded-no-effect``) or counts now
    (``row-verified``, ``counts_as_verified``); else it is open (``accepted``): the row stays served and loses its
    count."""
    if not _keeps_version_2(vault, stored):
        return FAILURE_RECORDED
    if counts_as_verified(vault, stored):
        return ROW_VERIFIED
    return PROOF_ACCEPTED


def find_row(vaults: dict, row_id: str) -> Optional[StoredRow]:
    """A stored row by its id alone, as the server's one table holds the rows of every vault. Which vault the row
    belongs to is its own ``vault_id``, compared by the caller with the vault a statement names."""
    for vault in vaults.values():
        if row_id in vault.rows:
            return vault.rows[row_id]
    return None


def report_row_decision(statement: str, account: ProofAccount, vault, stored: StoredRow) -> str:
    """One row of a verification or failure report, found in the vault the report names (v3, 10.1): the caller may
    report it; a verification also needs the classical component confirmed and no open failure report on the row
    (it is written again, or its report closed, first); a failure report is refused when the same person already
    has one on the row, open or recorded, that has not lapsed (``report_held``), or had one closed on the same
    bytes. A lapsed report of theirs is replaced by the new one."""
    person = account.person_id
    if not _reportable(vault, person, account, stored):
        return NOT_REPORTABLE
    if statement == "verified":
        if not _classical_confirmed(vault, stored):
            return CLASSICAL_NOT_CONFIRMED
        if open_reporters(vault, stored):
            return VERIFY_FAILURE_OPEN
        return PROOF_ACCEPTED
    if person in stored.failed_by | stored.recorded_by and report_held(vault, person, stored):
        return FAILURE_REPORT_OPEN
    if (person, stored.wrap_sha256) in stored.closed:
        return FAILURE_REPORT_CLOSED
    return PROOF_ACCEPTED


def close_row_decision(caller: str, reporter: str, vault, stored: StoredRow) -> str:
    """One row of a close (v3, 10.1): only a team data-key row, which every holder opens with the same key, may have
    a report closed by a manager; a team private-key, direct or name-index row is its recipient's alone. The caller
    manages the vault's keys and holds the row's key, and their own check of the bytes they read back passed (the
    row's SHA-256 was compared before this, and the classical component is confirmed as for a verification). The
    named reporter has a report on the row, open or recorded, that has not lapsed, and does not manage the vault's
    keys: such a reporter settles their report by writing the row again, and a close of it would only keep bytes
    they found bad, beyond their reach. Whether the reporter manages the keys is read now, when the close is asked
    for, never from the time of the report: one who no longer does (``stop_managing``) is closed like any other."""
    if isinstance(vault, DirectVault) or stored.kind not in CLOSABLE_KINDS:
        return RECIPIENT_DECIDES
    if caller not in vault.keys.managers:
        return NOT_A_MANAGER
    if not served(vault, stored) or not holds_row_key(vault, caller, stored):
        return NOT_REPORTABLE
    if not _classical_confirmed(vault, stored):
        return CLASSICAL_NOT_CONFIRMED
    if reporter not in stored.failed_by | stored.recorded_by or not report_held(vault, reporter, stored):
        return NO_OPEN_REPORT
    if reporter in vault.keys.managers:
        return REPORTER_MANAGES
    return PROOF_ACCEPTED


def statement_decision(account: ProofAccount, vaults: dict, body: bytes, links: Optional[dict] = None, *,
                       limit: int = OPEN_FAILURE_REPORTS) -> str:
    """What an account statement may name, once its proof has passed.

    The body is first written again (``signed_body_value``). A verification report, a failure report and a close
    name rows of one vault. The caller is checked first, before any row is looked up or compared: a person who holds
    no key of the vault the statement names (or names a vault that does not exist) is ``not-reportable``, whatever
    the rows, so a former member learns nothing of rows written since. Each row is then found by its id among the
    rows of every vault, and must be a row of the vault the statement names (its own ``vault_id`` is compared), of
    the epoch and SHA-256 the statement gives; any other row refuses the whole statement. Then each row is decided
    by ``report_row_decision`` or ``close_row_decision``. A failure report is refused when it would take the
    reporter past ``limit`` reports, open or recorded, in this vault or overall, every row it names counted; it is
    ``accepted`` when it takes effect on a row (``failure_effect``), and otherwise answers why it was only
    recorded."""
    value = signed_body_value(body)
    if value is None:
        return PROOF_MALFORMED
    statement = value.get("statement")
    if statement == "web-only":
        return PROOF_ACCEPTED if set(value) == {"statement"} else PROOF_MALFORMED
    if statement == "kit-acknowledged":
        ids = value.get("component_ids")
        if set(value) != {"statement", "component_ids"} or not isinstance(ids, list) or not ids or \
                not all(_is_uuid(i) for i in ids) or len(set(ids)) != len(ids):
            return PROOF_MALFORMED
        if any(account.components.get(i) != "active" for i in ids):
            return NOT_OWN_COMPONENT
        return PROOF_ACCEPTED
    if statement in ("link-wrap", "verified-link"):
        return link_statement_decision(account, links or {}, value)
    if statement == CLOSE_STATEMENT:
        if set(value) != {"statement", "vault_id", "reporter_id", "rows"} or not _is_uuid(value["reporter_id"]):
            return PROOF_MALFORMED
    elif statement not in REPORT_STATEMENTS or set(value) != {"statement", "vault_id", "rows"}:
        return PROOF_MALFORMED
    rows = value["rows"]
    if not _is_uuid(value["vault_id"]) or not isinstance(rows, list) or not rows:
        return PROOF_MALFORMED
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"row_id", "epoch", "wrap_sha256"} or \
                not _is_uuid(row["row_id"]) or not _whole_number(row["epoch"]) or \
                not isinstance(row["wrap_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", row["wrap_sha256"]):
            return PROOF_MALFORMED
    if len({r["row_id"] for r in rows}) != len(rows):
        return PROOF_MALFORMED
    vault = vaults.get(value["vault_id"])
    if vault is None or not holds_a_key(vault, account.person_id):
        return NOT_REPORTABLE
    found = []
    for row in rows:
        stored = find_row(vaults, row["row_id"])
        if stored is None or stored.vault_id != value["vault_id"]:
            return NO_SUCH_ROW
        if stored.epoch != row["epoch"]:
            return ROW_CHANGED
        if not hmac.compare_digest(stored.wrap_sha256, bytes.fromhex(row["wrap_sha256"])):
            return ROW_CHANGED
        if statement == CLOSE_STATEMENT:
            answer = close_row_decision(account.person_id, value["reporter_id"], vault, stored)
        else:
            answer = report_row_decision(statement, account, vault, stored)
        if answer != PROOF_ACCEPTED:
            return answer
        found.append(stored)
    if statement != "failed":
        return PROOF_ACCEPTED
    if report_count(vault, account.person_id) + len(found) > limit or \
            account.open_failure_reports + len(found) > limit:
        return FAILURE_REPORT_LIMIT
    effects = [failure_effect(vault, stored) for stored in found]
    if PROOF_ACCEPTED in effects:
        return PROOF_ACCEPTED
    return ROW_VERIFIED if ROW_VERIFIED in effects else FAILURE_RECORDED


def record_verification(vault, stored: StoredRow, person: str) -> StoredRow:
    """The change an accepted verification report makes to a row (v3, 10.1): it is recorded unless the row already
    counts, so a later verification by a holder whose verification counts takes the place of one that does not, or
    no longer does."""
    if counts_as_verified(vault, stored):
        return stored
    return replace(stored, verified=True, verified_by=person)


def record_failure(vault, stored: StoredRow, person: str) -> StoredRow:
    """The change an accepted failure report makes to a row: an open report when it takes effect
    (``failure_effect``), else a recorded one, with the holding through which the reporter holds the row's key now
    (``report_holding``); it takes the place of a lapsed report of theirs. Lapsing is read, never stored: a lapsed
    report keeps its state, so the new one is that report written again (in key_wrap_reports, an update of the row
    the unique index on reporter and wrap holds), never a second report beside it. Either way the alert names the
    reporter."""
    holding = report_holding(vault, person, stored)
    kept = replace(stored, failed_by=stored.failed_by - {person}, recorded_by=stored.recorded_by - {person},
                   holdings=frozenset(h for h in stored.holdings if h[0] != person) | {(person, holding)})
    if failure_effect(vault, stored) == PROOF_ACCEPTED:
        return replace(kept, failed_by=kept.failed_by | {person})
    return replace(kept, recorded_by=kept.recorded_by | {person})


def close_failure(stored: StoredRow, reporter: str) -> StoredRow:
    """The change a manager's accepted close makes to a team data-key row (v3, 10.1): ``reporter``'s report is no
    longer open nor counted, and it stays closed for the bytes it named, so the same reporter may report the row
    again only once its wrap has changed. The audit log records the manager and the reporter."""
    return replace(stored, failed_by=stored.failed_by - {reporter}, recorded_by=stored.recorded_by - {reporter},
                   closed=stored.closed | {(reporter, stored.wrap_sha256)},
                   holdings=frozenset(h for h in stored.holdings if h[0] != reporter))


def _classical_confirmed(vault, stored: StoredRow) -> bool:
    """For a team or team private-key row of a hierarchical vault, while its generation keeps its version-2 value:
    the generation's stored classical component is the key the reporter's own version-2 team private-key row at
    that generation opens to (v3, 3.2). A holder compares the two before reporting; a stored component that is
    missing is not confirmed. Once no version-2 value is left (after retirement) there is nothing to compare: the
    rows are checked against the stored components by rules 2 to 4 of 10.1, in the browser."""
    if isinstance(vault, DirectVault) or stored.kind not in V3_STORE_PATHS:
        return True
    generation = _generation_of(vault.keys, stored.kind, stored.epoch)
    derived_point = vault.version_2_team_keys.get(generation)
    if derived_point is None:
        return True
    stored_point = vault.classical_components.get(generation)
    return stored_point is not None and hmac.compare_digest(stored_point, derived_point)


def link_statement_decision(account: ProofAccount, links: dict, value: dict) -> str:
    """A link token's version-3 wrap (``link-wrap``) and its report (``verified-link``), account statements (14.3).
    The wrap is accepted only from the link's owner, for a link of the kind it names, and only while the owner has
    an ``active`` component, the one the server records the row as sealed to; its blob carries the header of
    ``0x0242`` and a length in the suite's bounds. The server cannot see which key a blob is sealed to: that it is
    the owner's own is the owner's read-back check, which must open it before a ``verified-link`` is sent. The
    report is accepted only from the owner, naming the SHA-256 of the wrap the server stores. Who asks is checked
    first: a person who does not own the link, or names a link that does not exist, is ``not-link-owner`` before
    anything of the link is read."""
    statement = value["statement"]
    if statement == "link-wrap":
        if set(value) != {"statement", "link_id", "link_kind", "blob"} or not _is_uuid(value["link_id"]) or \
                value["link_kind"] not in LINK_KINDS or not isinstance(value["blob"], str):
            return PROOF_MALFORMED
        try:
            blob = _b64(value["blob"])
        except ValueError:
            return PROOF_MALFORMED
    elif set(value) != {"statement", "link_id", "wrap_sha256"} or not _is_uuid(value["link_id"]) or \
            not isinstance(value["wrap_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["wrap_sha256"]):
        return PROOF_MALFORMED
    link = links.get(value["link_id"])
    if link is None or link.owner != account.person_id:
        return NOT_LINK_OWNER
    if statement == "verified-link":
        if link.wrap_sha256 is None:
            return NO_SUCH_ROW
        if not hmac.compare_digest(link.wrap_sha256, bytes.fromhex(value["wrap_sha256"])):
            return ROW_CHANGED
        return PROOF_ACCEPTED
    if link.kind != value["link_kind"]:
        return NO_SUCH_ROW
    if "active" not in account.components.values():
        return COMPONENT_NOT_ACTIVE
    wrap = v3.WRAPS["linktoken"]
    if blob[:v3.HEADER_BYTES] != v3.header(wrap.suite_id, wrap.purpose) or \
            not wrap.min_wrap <= len(blob) <= wrap.max_wrap:
        return NOT_THE_SUITES_HEADER
    return PROOF_ACCEPTED


def _manages_with_current_key(vault, person: str) -> bool:
    """The challenge route's check: the person may manage the vault's keys and holds its current key, the team
    private key of the current generation, or in a direct vault an active row at the current epoch."""
    if isinstance(vault, DirectVault):
        return person in vault.managers and vault.dek_epoch in vault.members.get(person, ())
    return person in vault.keys.managers and vault.team_epoch in vault.keys.holders.get(person, ())


def check_vault_proof(*, route_op: int, challenges: dict, account: ProofAccount, vault, header: str,
                      body: bytes, now: int, vaults: Optional[dict] = None) -> str:
    """The server's check of a vault proof with the roles of ``share``, identity and current-key (14.4), on the
    route of ``route_op`` (0x09, or share for the reverse case), in its order: the header with both MACs (and, for
    0x09, no new-key MAC); for 0x09 the signed body, written again (``signed_body_value``); a live challenge of the
    caller's for this vault; issued for this route's operation; the state pin of section 6.1; the caller manages
    the vault and holds its current key; both MACs over section 5.2's transcript under this route's operation byte
    and the body as it arrived. Then, for a wrap write, what it writes. ``vault`` is a ProofVault (hierarchical) or
    a DirectVault; ``vaults`` holds every vault by id, this one among them, for the row ids a write may use."""
    try:
        challenge_id, mac_identity, mac_current, mac_new = parse_proof_header(header)
    except ValueError:
        return PROOF_MALFORMED
    if mac_identity is None or mac_current is None:
        return PROOF_MALFORMED
    if route_op == OP_WRAP_WRITE and (mac_new is not None or signed_body_value(body) is None):
        return PROOF_MALFORMED
    row = _live_challenge(challenges, challenge_id, account.person_id, now, vault.vault_id)
    if row is None:
        return NO_CHALLENGE
    if row.op != route_op:
        return OTHER_OPERATION
    if (row.dek_epoch, row.team_epoch) != (vault.dek_epoch, vault.team_epoch):
        return PROOF_STALE
    if not _manages_with_current_key(vault, account.person_id):
        return NOT_A_MANAGER
    bound = body
    transcript = vault_transcript(op=route_op, challenge_id=row.challenge_id, nonce_b64=row.nonce_b64,
                                  user_id=account.person_id, vault_id=vault.vault_id, mode=vault.mode,
                                  dek_epoch=row.dek_epoch, team_epoch=row.team_epoch,
                                  identity_pem=account.identity_pem, current_pem=vault.verifier_pem, body=bound)
    expected_identity = _expected_mac("identity", row.server_scalar, account.identity_pem, transcript)
    expected_current = _expected_mac("current-key", row.server_scalar, vault.verifier_pem, transcript)
    identity_ok = hmac.compare_digest(mac_identity, expected_identity)
    current_ok = hmac.compare_digest(mac_current, expected_current)
    if not (identity_ok and current_ok):
        return PROOF_FAILED
    if route_op != OP_WRAP_WRITE:
        return PROOF_ACCEPTED
    return write_decision(vault, account.person_id, body, vaults)


def write_decision(vault, writer: str, body: bytes, vaults: Optional[dict] = None) -> str:
    """What a wrap write may write, once its proof has passed. The body is first written again
    (``signed_body_value``). A verification report is never a wrap write (14.4): a body that is an account statement
    is refused, whoever sends it. A body with ``grant`` is the earlier-files grant; any other is a back-fill or
    re-grant, decided by the vault's mode. ``vaults`` holds every vault by id (by default this one alone): a row id
    is unique across all of them (``row_ids_decision``)."""
    value = signed_body_value(body)
    if value is None:
        return PROOF_MALFORMED
    if "statement" in value:
        return REPORT_NOT_A_WRITE
    vaults = {vault.vault_id: vault} if vaults is None else vaults
    if "grant" in value:
        return earlier_files_grant_decision(vault, writer, value, vaults)
    if isinstance(vault, DirectVault):
        return direct_regrant_decision(vault, writer, value, vaults)
    return wrap_write_decision(vault, writer, value, vaults)


def _row_values(rows, kinds) -> Optional[list]:
    """The rows of a write as (row, blob), or None when one is malformed, two share an id, or two share a unique key
    (kind, epoch, recipient, component): one write names a row once."""
    out = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"row_id", "kind", "epoch", "recipient_id", "component", "blob"} \
                or not _is_uuid(row["row_id"]) or row["kind"] not in kinds or \
                not _whole_number(row["epoch"]) or not _is_uuid(row["recipient_id"]) or \
                not (_whole_number(row["component"]) if row["kind"] == "team" else _is_uuid(row["component"])):
            return None
        try:
            blob = _b64(row["blob"])
        except ValueError:
            return None
        out.append((row, blob))
    if len({r["row_id"] for r, _ in out}) != len(out):
        return None
    if len({(r["kind"], r["epoch"], r["recipient_id"], r["component"]) for r, _ in out}) != len(out):
        return None
    return out


def row_ids_decision(vaults: dict, vault, rows: list) -> str:
    """The ids of a write's rows (v3, 10), each (row, blob). The page draws each new row's id; the server never draws
    one, and checks it: an id that a stored row of any vault holds under another unique key is ``row-id-in-use``;
    a row whose unique key is stored already names that stored row's own id, or the write is
    ``row-id-not-the-stored-rows``. So the id a page sent is the id the row has once it is written, and a page
    reports on that id after a replacement too (the stored row keeps its id)."""
    for row, _ in rows:
        stored = stored_at(vault, row["kind"], row["epoch"], row["recipient_id"], row["component"])
        if stored is not None:
            if stored.row_id != row["row_id"]:
                return ROW_ID_NOT_STORED_ROWS
            continue
        if row["row_id"] in vault.rows or find_row(vaults, row["row_id"]) is not None:
            return ROW_ID_IN_USE
    return PROOF_ACCEPTED


def _p384_point(raw: bytes) -> None:
    """A classical component: a 97-byte uncompressed point on P-384."""
    if len(raw) != 97 or raw[0] != 0x04:
        raise ValueError("not an uncompressed P-384 point")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)


def wrap_write_decision(vault: ProofVault, writer: str, value: dict, vaults: Optional[dict] = None) -> str:
    """A back-fill, generation back-fill or re-grant of a hierarchical vault (v3, 3.2 and 10.1). Each component is
    for a generation the vault had and that the writer holds, and is a usable key of its kind; a generation that
    has components already takes new ones only by the replacement of ``generation_replaceable``
    (``generation_components_decision``). A generation's two components come in the same write or not at all: one
    hybrid and one classical. The classical key of the current generation must be the vault's team public key
    (``classical_key_decision``); an older generation's is checked by its other holders when they report
    (``_classical_confirmed``). Then the rows' ids (``row_ids_decision``), and every row by ``rows_store_decision``.
    The first refusal refuses the write."""
    keys = vault.keys
    if set(value) != {"vault_id", "components", "rows"} or value["vault_id"] != keys.vault_id or \
            not isinstance(value["components"], list) or not isinstance(value["rows"], list) or not value["rows"]:
        return PROOF_MALFORMED
    added = {}
    for comp in value["components"]:
        if not isinstance(comp, dict) or set(comp) != {"generation", "kind", "public_key"} or \
                not _whole_number(comp["generation"]) or comp["kind"] not in COMPONENT_KINDS or \
                not isinstance(comp["public_key"], str):
            return PROOF_MALFORMED
        try:
            public_key = _b64(comp["public_key"])
        except ValueError:
            return PROOF_MALFORMED
        generation, kind = comp["generation"], comp["kind"]
        if kind in added.get(generation, {}):
            return COMPONENT_REFUSED
        answer = generation_components_decision(vault, writer, generation)
        if answer != PROOF_ACCEPTED:
            return answer
        try:
            if kind == "hybrid":
                v3.check_public_key(public_key)
            else:
                _p384_point(public_key)
        except ValueError:
            return COMPONENT_REFUSED
        added.setdefault(generation, {})[kind] = public_key
    for generation, pair in added.items():
        if set(pair) != set(COMPONENT_KINDS):
            return COMPONENTS_NOT_PAIRED
        answer = classical_key_decision(vault, generation, pair["classical"])
        if answer != PROOF_ACCEPTED:
            return answer
    rows = _row_values(value["rows"], HIERARCHICAL_ROW_KINDS)
    if rows is None:
        return PROOF_MALFORMED
    answer = row_ids_decision({vault.vault_id: vault} if vaults is None else vaults, vault, rows)
    if answer != PROOF_ACCEPTED:
        return answer
    return rows_store_decision(vault, writer, rows, frozenset(added))


def generation_components_decision(vault: ProofVault, writer: str, generation: int) -> str:
    """Whether a write may add ``generation``'s two components (v3, 3.2): a generation the vault had, held by the
    writer, and, when it has components stored already, only by the replacement of ``generation_replaceable``. Once
    the vault keeps no version-2 form, an earlier generation's components are refused (``no-version-2-form-left``):
    the re-grant after protection writes no component. The current generation, which a team rotation or an owner
    reset made after protection, takes its components as before, version 3 only (v3, 16.2)."""
    keys = vault.keys
    stored_component = generation in keys.team_components or generation in vault.classical_components
    if generation not in set(keys.epoch_generations.values()) or generation not in keys.holders.get(writer, ()) or \
            (stored_component and not generation_replaceable(vault, generation, writer)):
        return COMPONENT_REFUSED
    if not keeps_a_version_2_form(vault) and generation < vault.team_epoch:
        return NO_VERSION_2_LEFT
    return PROOF_ACCEPTED


def classical_key_decision(vault: ProofVault, generation: int, classical_point: bytes) -> str:
    """The classical component of the current generation must be the vault's team public key (v3, 3.2)."""
    if generation == vault.team_epoch and not hmac.compare_digest(classical_point, kp.point(vault.verifier_pem)):
        return CLASSICAL_NOT_TEAM_KEY
    return PROOF_ACCEPTED


def leaves_a_row_unnamed(vault: ProofVault, rows: list, added: frozenset) -> bool:
    """Whether a write of the components of the generations in ``added`` leaves a team data-key or team private-key
    row of one of them that the vault holds out of its ``rows`` (each a row of the body), sealed to components that
    are gone (v3, 3.2). A kept row is not asked for: it is sealed to a retired component, so no write may name it,
    and the write takes it with it (``store_write``), since the seed it holds belongs to components that are gone."""
    named = {(r["kind"], r["epoch"], r["recipient_id"], r["component"]) for r in rows}
    return any(not row.kept and row.kind in V3_STORE_PATHS and
               _generation_of(vault.keys, row.kind, row.epoch) in added and
               (row.kind, row.epoch, row.recipient_id, row.component) not in named for row in vault.rows.values())


def rows_store_decision(vault: ProofVault, writer: str, rows: list, added: frozenset = frozenset()) -> str:
    """The rows of a hierarchical vault's wrap write, each (row, blob), against the vault with the components of the
    generations in ``added`` stored. A write of a generation's components names again every team data-key and team
    private-key row of that generation the vault holds, so none is left sealed to components that are gone (v3,
    3.2: the components together with their rows); else ``generation-rows-not-named``. Then each row by the store
    rule of the generation back-fill (or of a name-index row), which takes a team private-key row only at a
    generation whose components are ``active``, stored or added here, a team data-key row by ``lost_epoch_decision``
    too, and a row that is stored already by ``replacement_decision``. The first refusal refuses the write."""
    if leaves_a_row_unnamed(vault, [r for r, _ in rows], added):
        return ROWS_NOT_NAMED
    keys = vault.keys
    replaced = frozenset(g for g in added if g in keys.team_components or g in vault.classical_components)
    keys = replace(keys, team_components={**keys.team_components, **{g: "active" for g in added}})
    for row, blob in rows:
        if row["kind"] == "index":
            answer = index_store_decision(writer, keys.managers, vault.index_holders, keys.person_components,
                                          keys.verified, row, blob)
        else:
            write = GenerationWrite(row["kind"], writer, row["epoch"], row["recipient_id"], row["component"], blob)
            answer = generation_store_decision(keys, write)
        if answer == BACKFILL_STORED and row["kind"] == "team":
            answer = lost_epoch_decision(vault, row["epoch"])
        if answer == BACKFILL_STORED:
            answer = _replacement_of(vault, writer, row, replaced)
        if answer != BACKFILL_STORED:
            return answer
    return PROOF_ACCEPTED


def index_store_decision(writer: str, managers, index_holders: dict, person_components: dict, verified,
                         row: dict, blob: bytes) -> str:
    """Whether the server stores a ``0x0232`` name-index row (14.4), in either vault mode: the suite's header and
    length; the writer may manage the vault and holds the name-index key (an active name-index row of their own at
    the row's version); the component is the recipient's and ``active``; the recipient has an active name-index row
    at that version; no verified row is replaced."""
    wrap = v3.WRAPS["index"]
    if blob[:v3.HEADER_BYTES] != v3.header(wrap.suite_id, wrap.purpose) or \
            not wrap.min_wrap <= len(blob) <= wrap.max_wrap:
        return NOT_THE_SUITES_HEADER
    version, recipient = row["epoch"], row["recipient_id"]
    if writer not in managers or version not in index_holders.get(writer, ()):
        return WRITER_NOT_HOLDER
    owner = person_components.get(row["component"])
    if owner is None or owner[0] != recipient:
        return NOT_RECIPIENTS_COMPONENT
    if owner[1] != "active":
        return COMPONENT_NOT_ACTIVE
    if version not in index_holders.get(recipient, ()):
        return NOT_HELD
    if ("index", version, recipient, row["component"]) in verified:
        return VERIFIED_ROW_KEPT
    return BACKFILL_STORED


def _direct_row_decision(vault: DirectVault, recipient: str, row: dict, blob: bytes) -> str:
    """One ``direct`` row to ``recipient``: sealed to their own ``active`` component, with the suite's header."""
    owner = vault.person_components.get(row["component"])
    if row["recipient_id"] != recipient or owner is None or owner[0] != recipient:
        return NOT_RECIPIENTS_COMPONENT
    if owner[1] != "active":
        return COMPONENT_NOT_ACTIVE
    wrap = v3.WRAPS["direct"]
    if blob[:v3.HEADER_BYTES] != v3.header(wrap.suite_id, wrap.purpose) or \
            not wrap.min_wrap <= len(blob) <= wrap.max_wrap:
        return NOT_THE_SUITES_HEADER
    return BACKFILL_STORED


def earlier_files_grant_decision(vault, writer: str, value: dict, vaults: Optional[dict] = None) -> str:
    """The earlier-files grant (rewrap design, 7.2), made with a share of a direct vault whose current epoch is
    version-3 only. The share has already given the person a key row at the current epoch; the grant names earlier
    epochs only, each one the manager holds. The server writes the person's active key rows at those epochs and
    records the epochs in the audit event. A person with an ``active`` component gets one ``direct`` wrap per
    epoch, sealed to it; a pending person (no ``active`` component) gets the rows only."""
    grant, rows = value.get("grant"), value.get("rows")
    if set(value) != {"vault_id", "grant", "rows"} or value["vault_id"] != vault.vault_id or \
            not isinstance(grant, dict) or set(grant) != {"recipient_id", "epochs"} or \
            not _is_uuid(grant["recipient_id"]) or not isinstance(grant["epochs"], list) or not grant["epochs"] or \
            not all(_whole_number(e) for e in grant["epochs"]) or \
            len(set(grant["epochs"])) != len(grant["epochs"]) or not isinstance(rows, list):
        return PROOF_MALFORMED
    rows = _row_values(rows, ("direct",))
    if rows is None:
        return PROOF_MALFORMED
    if not isinstance(vault, DirectVault):
        return GRANT_NOT_OFFERED
    answer = row_ids_decision({vault.vault_id: vault} if vaults is None else vaults, vault, rows)
    if answer != PROOF_ACCEPTED:
        return answer
    if vault.v3_only_epoch is None or vault.v3_only_epoch != vault.dek_epoch:
        return NOT_V3_ONLY
    recipient, epochs = grant["recipient_id"], grant["epochs"]
    if vault.dek_epoch not in vault.members.get(recipient, ()):
        return NOT_HELD
    for epoch in epochs:
        if not 1 <= epoch < vault.dek_epoch:
            return NO_SUCH_EPOCH
        if epoch not in vault.members.get(writer, ()):
            return WRITER_NOT_HOLDER
    for row, blob in rows:
        answer = _direct_row_decision(vault, recipient, row, blob)
        if answer == BACKFILL_STORED:
            answer = _replacement_of(vault, writer, row)
        if answer != BACKFILL_STORED:
            return answer
    active = any(c == (recipient, "active") for c in vault.person_components.values())
    if sorted(row["epoch"] for row, _ in rows) != (sorted(epochs) if active else []):
        return GRANT_ROWS_DIFFER
    return PROOF_ACCEPTED


def direct_regrant_decision(vault: DirectVault, writer: str, value: dict, vaults: Optional[dict] = None) -> str:
    """A re-grant of a direct vault after protection (v3, 10.1): ``direct`` rows to a member's new ``active``
    component at epochs they hold. A person whose rows came from an earlier-files grant gets exactly the epochs its
    audit event named, and those of the share it was made with and after; a person removed since holds no row and
    gets nothing. A direct vault has no team components. A row stored already is replaced only as
    ``replacement_decision`` allows: after protection, never another member's. A name-index row is decided by
    ``index_store_decision``."""
    if set(value) != {"vault_id", "components", "rows"} or value["vault_id"] != vault.vault_id or \
            not isinstance(value["components"], list) or not isinstance(value["rows"], list) or not value["rows"]:
        return PROOF_MALFORMED
    if value["components"]:
        return COMPONENT_REFUSED
    rows = _row_values(value["rows"], DIRECT_ROW_KINDS)
    if rows is None:
        return PROOF_MALFORMED
    answer = row_ids_decision({vault.vault_id: vault} if vaults is None else vaults, vault, rows)
    if answer != PROOF_ACCEPTED:
        return answer
    for row, blob in rows:
        if row["kind"] == "index":
            answer = index_store_decision(writer, vault.managers, vault.index_holders, vault.person_components,
                                          vault.verified, row, blob)
            if answer == BACKFILL_STORED:
                answer = _replacement_of(vault, writer, row)
            if answer != BACKFILL_STORED:
                return answer
            continue
        epoch, recipient = row["epoch"], row["recipient_id"]
        if not 1 <= epoch <= vault.dek_epoch:
            return NO_SUCH_EPOCH
        if epoch not in vault.members.get(writer, ()):
            return WRITER_NOT_HOLDER
        recorded = vault.grants.get(recipient)
        if recorded is not None and epoch not in recorded[0] and epoch < recorded[1]:
            return OUTSIDE_GRANT
        if epoch not in vault.members.get(recipient, ()):
            return NOT_HELD
        answer = _direct_row_decision(vault, recipient, row, blob)
        if answer != BACKFILL_STORED:
            return answer
        if ("direct", epoch, recipient, row["component"]) in vault.verified:
            return VERIFIED_ROW_KEPT
        answer = _replacement_of(vault, writer, row)
        if answer != BACKFILL_STORED:
            return answer
    return PROOF_ACCEPTED


# ----------------------------------------------------------------------------------------------------------------
# v3, 10.1 and 16.1. Which rows count as verified (the second-holder rule), and retirement's open failure reports
# ----------------------------------------------------------------------------------------------------------------

RETIREMENT_ALLOWED = "allowed"
OPEN_FAILURE = "open-failure-report"
ROW_NOT_VERIFIED = "row-not-verified"
COMPONENTS_NOT_CONFIRMED = "components-not-confirmed"
HOLDER_WITHOUT_COMPONENT = "holder-without-active-component"
DIRECT_ROW_MISSING = "direct-row-missing"
TEAM_ROW_MISSING = "team-data-key-row-missing"
TEAM_PRIVATE_ROW_MISSING = "team-private-key-row-missing"
INDEX_ROW_MISSING = "name-index-row-missing"
# Retirement's answers, in the order it asks: what is open, what counts, then what must exist.
RETIREMENT_ANSWERS = (RETIREMENT_ALLOWED, OPEN_FAILURE, ROW_NOT_VERIFIED, COMPONENTS_NOT_CONFIRMED,
                      HOLDER_WITHOUT_COMPONENT, DIRECT_ROW_MISSING, TEAM_ROW_MISSING, TEAM_PRIVATE_ROW_MISSING,
                      INDEX_ROW_MISSING)


def _holders_of(keys: GenerationVault, generation: int) -> frozenset:
    return frozenset(person for person, held in keys.holders.items() if generation in held)


def components_confirmed(vault: ProofVault, generation: int) -> bool:
    """Whether a generation's two components count as confirmed (v3, 3.2 and 10.1), read from the rows now, under the
    vault row lock: both are stored and the hybrid one is ``active``, and a holder of the generation other than the
    back-fill's writer verified their own ``0x0223`` of it (by rule 4: its seed gives the hybrid component and its
    P-384 key the classical one), or the writer, the generation's only holder, verified their own. A ``0x0223``
    that is not served (its recipient no longer holds the generation, or its component is retired) or that has an
    open failure report confirms nothing."""
    keys = vault.keys
    if keys.team_components.get(generation) != "active" or generation not in vault.classical_components:
        return False
    writer = vault.component_writers.get(generation)
    holders = _holders_of(keys, generation)
    for row in vault.rows.values():
        if row.kind != "teampriv" or row.epoch != generation or not row.verified or open_reporters(vault, row) or \
                row.verified_by != row.recipient_id or \
                not generation_row_counts(keys, "teampriv", row.epoch, row.recipient_id, row.component):
            continue
        if row.recipient_id != writer or holders == {writer}:
            return True
    return False


def verification_counts(vault, stored: StoredRow) -> bool:
    """Whether a stored row's verification counts now (v3, 10.1), read from the rows under the vault row lock: the row
    is served (3.3), and it is verified by someone whose account still exists and who holds the row's key actively
    now (``holds_row_key``). Then:

    * a ``0x0213`` row: its verifier is not its writer, unless the writer is the generation's only holder now;
    * a ``0x0223`` row: its recipient verified it (the writer included, when the row is their own), and its
      generation's components are confirmed;
    * a ``direct`` or name-index row: its recipient verified it.

    An open failure report does not change it; it only stops the row counting (``counts_as_verified``)."""
    if not stored.verified or stored.verified_by is None or not served(vault, stored) or \
            not holds_row_key(vault, stored.verified_by, stored):
        return False
    if stored.kind in ("direct", "index"):
        return True
    keys = vault.keys
    generation = _generation_of(keys, stored.kind, stored.epoch)
    if stored.kind == "teampriv":
        return components_confirmed(vault, generation)
    return stored.verified_by != stored.created_by or _holders_of(keys, generation) == {stored.created_by}


def counts_as_verified(vault, stored: StoredRow) -> bool:
    """Whether a stored row counts now (v3, 3.3 and 10.1): its verification counts and no failure report on it is
    open (a lapsed, closed or recorded one is not open). This is what "verified" means wherever a verification stops
    a failure report, a replacement or retirement."""
    return verification_counts(vault, stored) and not open_reporters(vault, stored)


def retirement_decision(vault) -> str:
    """Retirement's check of the vault's rows (v3, 16.1), under the vault row lock, in this order, the first that
    fails giving the answer: no row has an open failure report (``open-failure-report``); every row that still
    keeps a version-2 form, judged by its own kind (``_keeps_version_2``), counts as verified
    (``row-not-verified``), a kept row, which counts toward nothing, aside; in a hierarchical vault every generation
    that has an epoch among the version-2 entries of ``vaults.team_key`` and an active holder has its two components,
    confirmed, whether or not they were ever written (``components-not-confirmed``); and every row retirement needs
    exists (``retirement_rows_missing``). The kit rule, the legal hold and the other preconditions are not decided
    here: an ``allowed`` answer says only that the rows allow it."""
    rows = list(vault.rows.values())
    if any(open_reporters(vault, row) for row in rows):
        return OPEN_FAILURE
    for row in rows:
        if not row.kept and _keeps_version_2(vault, row) and not counts_as_verified(vault, row):
            return ROW_NOT_VERIFIED
    if isinstance(vault, ProofVault):
        keys = vault.keys
        kept = {keys.epoch_generations.get(e) for e in vault.version_2_team_epochs} - {None}
        for generation in sorted(kept):
            if _holders_of(keys, generation) and not components_confirmed(vault, generation):
                return COMPONENTS_NOT_CONFIRMED
    return retirement_rows_missing(vault) or RETIREMENT_ALLOWED


def retirement_rows_missing(vault) -> Optional[str]:
    """The rows retirement needs to exist (v3, 16.1), or None when every one does: in a direct vault, for each
    member and each epoch of theirs that keeps a version-2 form, a ``0x0204`` row sealed to their ``active``
    component (``direct-row-missing``); in a hierarchical vault, for each epoch among the version-2 entries of
    ``vaults.team_key`` whose generation has an active holder, the epoch's ``0x0213`` row
    (``team-data-key-row-missing``) and a ``0x0223`` row of the generation for each of its holders, sealed to their
    ``active`` component (``team-private-key-row-missing``); and for each member who holds a name-index key at a
    version that keeps a version-2 form, a ``0x0232`` row (``name-index-row-missing``). A member who holds such a
    key but has no ``active`` component holds retirement back before any of these
    (``holder-without-active-component``): no row can be sealed to them. The generation's hybrid component is asked
    for by the components' confirmation before this."""
    needed = [(person, "index", n) for person, versions in sorted(vault.index_holders.items())
              for n in sorted(versions) if n in vault.version_2_index]
    team_rows = []
    if isinstance(vault, DirectVault):
        needed += [(person, "direct", e) for person, epochs in sorted(vault.members.items()) for e in sorted(epochs)
                   if e in vault.version_2_epochs]
    else:
        keys = vault.keys
        for epoch in sorted(vault.version_2_team_epochs):
            generation = keys.epoch_generations.get(epoch)
            holders = _holders_of(keys, generation)
            if holders:
                team_rows.append((epoch, generation))
                needed += [(person, "teampriv", generation) for person in sorted(holders)]
    if any(_active_component(vault, person) is None for person, _, _ in needed):
        return HOLDER_WITHOUT_COMPONENT

    def missing(kind):
        return any(k == kind and stored_at(vault, kind, n, person, _active_component(vault, person)) is None
                   for person, k, n in needed)
    if missing("direct"):
        return DIRECT_ROW_MISSING
    if any(stored_at(vault, "team", epoch, vault.vault_id, generation) is None for epoch, generation in team_rows):
        return TEAM_ROW_MISSING
    if missing("teampriv"):
        return TEAM_PRIVATE_ROW_MISSING
    if missing("index"):
        return INDEX_ROW_MISSING
    return None


def retirement_rows_present(vault) -> bool:
    """Whether every row retirement needs exists (``retirement_rows_missing``)."""
    return retirement_rows_missing(vault) is None


def stored_at(vault, kind: str, epoch: int, recipient_id: str, component) -> Optional[StoredRow]:
    """The stored row with the unique key a write names (one suite per kind here), or None."""
    for row in vault.rows.values():
        if (row.kind, row.epoch, row.recipient_id, row.component) == (kind, epoch, recipient_id, component):
            return row
    return None


def born_version_3_only(vault: ProofVault, epoch: int) -> bool:
    """Whether team data-key epoch ``epoch`` was made with no version-2 wrap by design (v3, 16.2): it is at or after
    the lower of ``retirement_epoch`` and ``v3_only_epoch`` that is set. Only a version-3-only rotation, creation or
    owner reset writes those columns, and every epoch from the first of them on is made by such a change, or by an
    older image's rotation, which writes a version-2 wrap. A vault created version-3 only, or one whose version-2
    values were retired, keeps no version-2 value of any generation, so ``epoch_lost_its_wrap`` never asks."""
    marks = [e for e in (vault.retirement_epoch, vault.v3_only_epoch) if e is not None]
    return bool(marks) and epoch >= min(marks)


def epoch_lost_its_wrap(vault: ProofVault, epoch: int) -> bool:
    """Whether team data-key epoch ``epoch`` has lost its version-2 wrap (v3, 10.1), as after a restore from an old
    backup: it keeps no entry of ``vaults.team_key`` while its generation still keeps its version-2 value, and it was
    not born version-3 only (``born_version_3_only``)."""
    generation = vault.keys.epoch_generations.get(epoch)
    return generation is not None and generation in vault.version_2_team_keys and \
        epoch not in vault.version_2_team_epochs and not born_version_3_only(vault, epoch)


def keeps_a_version_2_form(vault) -> bool:
    """Whether the vault still keeps a version-2 form of one of the four kinds of v3 section 16: a team private key
    of some generation, a team data-key wrap of some epoch (a direct vault: a data key of some epoch), or a
    name-index key. Once it keeps none, the vault is protected."""
    if vault.version_2_index:
        return True
    if isinstance(vault, DirectVault):
        return bool(vault.version_2_epochs)
    return bool(vault.version_2_team_keys) or bool(vault.version_2_team_epochs)


def lost_epoch_decision(vault: ProofVault, epoch: int) -> str:
    """Whether the store takes a ``0x0213`` row of epoch ``epoch`` in a wrap write (v3, 10.1): not of an earlier
    epoch once the vault keeps no version-2 form of the four kinds (``no-version-2-form-left``): after protection
    the back-fill is over, and of the writes of an earlier epoch only the re-grant is taken, which writes no
    ``0x0213`` row; the current epoch, which a team rotation or an owner reset made after protection, takes its
    row, version 3 only (v3, 16.2). And not for an epoch that lost its version-2 wrap
    (``epoch-lost-its-version-2-wrap``). No version-2 form of it is left to check the row against, so a failure
    report on the row would only be recorded and the row could never be written again; once stored it would be the
    epoch's only copy, which holds back every replacement of its generation's components."""
    if not keeps_a_version_2_form(vault) and epoch < vault.dek_epoch:
        return NO_VERSION_2_LEFT
    return LOST_EPOCH_ROW if epoch_lost_its_wrap(vault, epoch) else BACKFILL_STORED


def epoch_holds_replacement_back(vault: ProofVault, epoch: int) -> bool:
    """Whether team data-key epoch ``epoch`` stops a replacement of its generation's components (v3, 3.2): it keeps
    no version-2 team data-key wrap and has a ``0x0213`` row, which would then be its only copy and is left sealed to
    components that are gone. An epoch whose version-2 wrap was lost and that has no such row (after a restore from
    an old backup) holds nothing the components could strand."""
    generation = vault.keys.epoch_generations[epoch]
    return epoch not in vault.version_2_team_epochs and \
        stored_at(vault, "team", epoch, vault.vault_id, generation) is not None


def seed_reaches_nobody(vault: ProofVault, generation: int) -> bool:
    """Whether generation ``generation``'s seed reaches no holder (v3, 3.2 and 10.1): no ``0x0223`` row of it is
    served (3.3) without an open failure report on it. Then no holder can open the generation's team private key
    through the vault, so none can check its ``0x0213`` rows either, and its components can be replaced whoever
    wrote them."""
    return not any(row.kind == "teampriv" and row.epoch == generation and served(vault, row) and
                   not open_reporters(vault, row) for row in vault.rows.values())


def generation_replaceable(vault: ProofVault, generation: int, writer: str) -> bool:
    """Whether a generation back-fill may replace generation ``generation``'s stored components, together with its
    rows (v3, 3.2): the writer manages the vault's keys and holds the generation; the generation keeps its version-2
    value, and every epoch of it keeps its version-2 team data-key wrap or has no team data-key row, so an epoch
    born version-3 only is never left sealed to a component that is gone (an epoch whose version-2 wrap was lost and
    that has no such row holds nothing the components could strand). Then: when the generation's seed reaches
    nobody (``seed_reaches_nobody``), any such manager may, the components' own writer included, and a ``0x0213``
    row that counts does not stop it; otherwise only a manager who did not write them, while no row of the
    generation counts as verified yet."""
    keys = vault.keys
    if writer not in keys.managers or generation not in keys.holders.get(writer, ()) or \
            generation not in vault.version_2_team_keys:
        return False
    if any(g == generation and epoch_holds_replacement_back(vault, e) for e, g in keys.epoch_generations.items()):
        return False
    if seed_reaches_nobody(vault, generation):
        return True
    if vault.component_writers.get(generation) == writer:
        return False
    return not any(counts_as_verified(vault, row) for row in vault.rows.values()
                   if row.kind in V3_STORE_PATHS and _generation_of(keys, row.kind, row.epoch) == generation)


def replacement_decision(vault, stored: StoredRow, writer: str, *, replaces_components: bool = False) -> str:
    """Whether a write by ``writer`` may replace ``stored``, the row it would write over (v3, 10 and 10.1), read now
    under the vault row lock. A row that counts as verified is never replaced, by anyone, but a ``0x0213`` row of a
    generation whose seed reaches nobody (``seed_reaches_nobody``), written again with the generation's components
    by the same write. A recipient replaces their own row. Another recipient's row is kept, with two exceptions,
    both only while the row keeps a version-2 form (``_keeps_version_2``): it has an open failure report, which a
    manager settles by writing it again; or it is a team or team private-key row of a generation whose components
    the same write replaces (``generation_replaceable``). After protection neither applies, and one narrower
    exception does: a row that was never verified, not a ``0x0213`` row, whose own recipient has a failure report
    on it that still stands (``report_held``) is written again by a manager, the re-grant of 10.1."""
    if counts_as_verified(vault, stored) and not (
            replaces_components and stored.kind == "team" and
            seed_reaches_nobody(vault, _generation_of(vault.keys, stored.kind, stored.epoch))):
        return VERIFIED_ROW_KEPT
    if stored.recipient_id == writer:
        return BACKFILL_STORED
    if not _keeps_version_2(vault, stored):
        if stored.kind != "team" and not stored.verified and \
                stored.recipient_id in stored.failed_by | stored.recorded_by and \
                report_held(vault, stored.recipient_id, stored):
            return BACKFILL_STORED
        return ROW_KEPT
    if open_reporters(vault, stored) or (replaces_components and stored.kind in V3_STORE_PATHS):
        return BACKFILL_STORED
    return ROW_KEPT


def _replacement_of(vault, writer: str, row: dict, replaced: frozenset = frozenset()) -> str:
    """The replacement rule for a row a write names: nothing to decide when no row is stored with its unique key."""
    stored = stored_at(vault, row["kind"], row["epoch"], row["recipient_id"], row["component"])
    if stored is None:
        return BACKFILL_STORED
    generation = _generation_of(vault.keys, row["kind"], row["epoch"]) \
        if isinstance(vault, ProofVault) and row["kind"] in V3_STORE_PATHS else None
    return replacement_decision(vault, stored, writer, replaces_components=generation in replaced)


def rewrite_row(vault, stored: StoredRow, writer: str, wrap_sha256: bytes, *,
                replaces_components: bool = False) -> StoredRow:
    """A manager's new write of a stored row, which settles its failure reports (v3, 10.1), when
    ``replacement_decision`` allows it (a refusal raises ValueError with its answer): the new row is the writer's,
    its ``verified_at``, ``verified_by`` and ``failed_at`` are clear, and it needs its own verification. A closed
    report stays closed for the bytes it named."""
    answer = replacement_decision(vault, stored, writer, replaces_components=replaces_components)
    if answer != BACKFILL_STORED:
        raise ValueError(answer)
    return replace(stored, wrap_sha256=wrap_sha256, created_by=writer, verified=False, verified_by=None,
                   failed_by=frozenset(), recorded_by=frozenset(), holdings=frozenset())


def apply_statement(account: ProofAccount, vaults: dict, body: bytes, *, limit: int = OPEN_FAILURE_REPORTS) -> tuple:
    """A verification report, a failure report or a close, decided by ``statement_decision`` and, when it is taken,
    applied to the rows it names (``record_verification``, ``record_failure``, ``close_failure``). A verification
    of a person's own direct or team private-key row also deletes their kept rows there (``kept_rows_opened``). A
    failure report recorded with no effect is taken too. Returns the answer and the vaults after it; nothing changes
    on a refusal."""
    answer = statement_decision(account, vaults, body, limit=limit)
    value = json.loads(body)
    statement = value["statement"]
    taken = (PROOF_ACCEPTED, ROW_VERIFIED, FAILURE_RECORDED) if statement == "failed" else (PROOF_ACCEPTED,)
    if answer not in taken:
        return answer, vaults
    vault = vaults[value["vault_id"]]
    rows, opened = dict(vault.rows), set()
    for named in value["rows"]:
        stored = rows[named["row_id"]]
        if statement == "verified":
            rows[stored.row_id] = record_verification(vault, stored, account.person_id)
            opened |= kept_rows_opened(vault, account.person_id, stored)
        elif statement == "failed":
            rows[stored.row_id] = record_failure(vault, stored, account.person_id)
        else:
            rows[stored.row_id] = close_failure(stored, value["reporter_id"])
    rows = {i: r for i, r in rows.items() if i not in opened}
    return answer, {**vaults, vault.vault_id: replace(vault, rows=rows)}


def kept_rows_opened(vault, person: str, stored: StoredRow) -> frozenset:
    """The ids of the kept rows that go when ``person`` states, by a verification report (operation ``0x08``), that
    they opened ``stored`` (v3, 3.3, "The kept row of a key given up"): where ``stored`` is their own served direct or
    team private-key row, their kept rows of the same kind at its epoch (direct) or generation (team private key).
    Not when that row is written: once the vault keeps no version-2 form a row counts from its write, and a row
    written badly opens nothing, so the kept row would go while nothing opens in its place."""
    if stored.kind not in ("direct", "teampriv") or stored.recipient_id != person or stored.kept:
        return frozenset()
    return frozenset(r.row_id for r in vault.rows.values()
                     if r.kept and r.recipient_id == person and r.kind == stored.kind and r.epoch == stored.epoch)


def _without_rows(vault, keep) -> dict:
    return {i: r for i, r in vault.rows.items() if keep(r)}


def remove_member(vault, person: str):
    """A person removed from the vault: they hold none of its keys and no longer manage it, their key rows are
    switched off, and their version-3 rows of the vault are deleted in the same transaction (v3, 3.3). Their
    failure reports on other rows lapse, and stay lapsed if they are added again (``add_member``). Their key rows
    stay, switched off (``key_rows`` keeps their ids), as the server keeps them."""
    index = {p: v for p, v in vault.index_holders.items() if p != person}
    rows = _without_rows(vault, lambda r: r.kind == "team" or r.recipient_id != person)
    if isinstance(vault, DirectVault):
        return replace(vault, managers=vault.managers - {person}, index_holders=index, rows=rows,
                       members={p: e for p, e in vault.members.items() if p != person})
    keys = replace(vault.keys, managers=vault.keys.managers - {person},
                   holders={p: g for p, g in vault.keys.holders.items() if p != person})
    return replace(vault, keys=keys, index_holders=index, rows=rows)


def make_manager(vault, person: str):
    """A holder of the vault's keys made one who manages them (v3, 10.1): they may then write any row whose key they
    hold, and replace another recipient's row under the rules of ``replacement_decision``."""
    if isinstance(vault, DirectVault):
        return replace(vault, managers=vault.managers | {person})
    return replace(vault, keys=replace(vault.keys, managers=vault.keys.managers | {person}))


def add_member(vault, person: str, held: dict, *, manages: bool = False, index: Optional[dict] = None):
    """A person added to the vault, or added again after a removal: ``held`` gives each epoch (direct) or team
    generation they now hold the id of their key row there, and ``index`` each name-index version the id of their
    name-index row. A new key row starts at ``activation_count`` 1; a share that switches the person's own key row
    on again keeps its id and raises its count by one. Either way a report they made before a removal stays lapsed
    (``report_held``)."""
    named = {**{(person, "member", n): i for n, i in held.items()},
             **{(person, "index", n): i for n, i in (index or {}).items()}}
    key_rows = {**vault.key_rows, **named}
    activations = {**vault.activations, **{k: (vault.activations.get(k, 1) + 1 if vault.key_rows.get(k) == i else 1)
                                           for k, i in named.items()}}
    index_holders = {**vault.index_holders, person: frozenset(index)} if index else dict(vault.index_holders)
    if isinstance(vault, DirectVault):
        return replace(vault, members={**vault.members, person: frozenset(held)}, key_rows=key_rows,
                       activations=activations, index_holders=index_holders,
                       managers=vault.managers | {person} if manages else vault.managers)
    keys = replace(vault.keys, holders={**vault.keys.holders, person: frozenset(held)},
                   managers=vault.keys.managers | {person} if manages else vault.keys.managers)
    return replace(vault, keys=keys, key_rows=key_rows, activations=activations, index_holders=index_holders)


def delete_account(vault, person: str):
    """A person's account deleted: they leave the vault (``remove_member``), their components and every row sealed
    to them go, and so do their failure reports, which reference the account (``ON DELETE CASCADE``, v3, 3.3); the
    rows they wrote or verified keep ``verified_at``, with ``created_by`` and ``verified_by`` set to NULL."""
    vault = remove_member(vault, person)
    people = {c: owner for c, owner in _person_components(vault).items() if owner[0] != person}
    rows = {}
    for row_id, row in vault.rows.items():
        if row.kind != "team" and row.component not in people:
            continue
        rows[row_id] = replace(
            row, created_by=None if row.created_by == person else row.created_by,
            verified_by=None if row.verified_by == person else row.verified_by,
            failed_by=row.failed_by - {person}, recorded_by=row.recorded_by - {person},
            closed=frozenset(c for c in row.closed if c[0] != person),
            holdings=frozenset(h for h in row.holdings if h[0] != person))
    if isinstance(vault, DirectVault):
        return replace(vault, person_components=people, rows=rows)
    writers = {g: (None if w == person else w) for g, w in vault.component_writers.items()}
    return replace(vault, keys=replace(vault.keys, person_components=people), rows=rows, component_writers=writers)


def switch_off_generation(vault: ProofVault, person: str, generation: int) -> ProofVault:
    """A person's key row of one team generation switched off: they no longer hold it, and their team private-key
    row of it is deleted (v3, 3.3). Their failure reports on rows of that generation lapse. The key row stays,
    switched off; switching it on again (``add_member`` with its id) raises its ``activation_count``."""
    keys = vault.keys
    held = {p: (g - {generation} if p == person else g) for p, g in keys.holders.items()}
    rows = _without_rows(vault, lambda r: not (r.kind == "teampriv" and r.recipient_id == person and
                                               r.epoch == generation))
    return replace(vault, keys=replace(keys, holders=held), rows=rows)


def switch_on_generation(vault: ProofVault, person: str, generation: int) -> ProofVault:
    """A person's key row of one team generation, switched off before (by a removal or on its own), switched on
    again, as a share does for a person who had one: the same row, its ``activation_count`` raised by one. They hold
    the generation again, but through another holding, so a report they made before stays lapsed. Their team
    private-key row of it was deleted when the row was switched off and is written again by a re-grant."""
    keys = vault.keys
    key = (person, "member", generation)
    held = {**keys.holders, person: keys.holders.get(person, frozenset()) | {generation}}
    return replace(vault, keys=replace(keys, holders=held),
                   activations={**vault.activations, key: vault.activations.get(key, 1) + 1})


def add_component(vault, person: str, component_id: str):
    """A new ``active`` component of a person (v3, 3.1), after their earlier one was retired: a restore from an
    older recovery kit or a reset of the key. Rows are sealed to it only by later writes; a failure report made
    through the earlier one stays lapsed (``report_held``)."""
    people = {**_person_components(vault), component_id: (person, "active")}
    if isinstance(vault, DirectVault):
        return replace(vault, person_components=people)
    return replace(vault, keys=replace(vault.keys, person_components=people))


def kept_when_given_up(vault, stored: StoredRow) -> bool:
    """Whether ``stored``, a row sealed to the component its person gives up, is kept rather than deleted (v3, 3.3,
    "The kept row of a key given up"): a direct row whose epoch keeps no version-2 form, or a team private-key row
    whose generation keeps none or has an epoch that keeps none (``keeps_version_2_at``), whoever else holds a row
    of it: another holder may leave, or their row may turn out not to open. Every other row sealed to the component
    is deleted: a row whose version-2 form still opens what it opens, a team data-key row, and a name-index or
    link-token row, whose version is neither an epoch nor a generation. A key given up as stolen keeps its rows the
    same way (v3, 3.3): what shuts a thief out is a rotation, not the row's deletion."""
    return stored.kind in ("direct", "teampriv") and not keeps_version_2_at(vault, stored.epoch)


def _holding_kind(vault) -> str:
    """The kind of a person's own row at what they hold: ``direct`` at an epoch, ``teampriv`` at a generation."""
    return "direct" if isinstance(vault, DirectVault) else "teampriv"


def _held_by(vault, person: str) -> frozenset:
    """The epochs (direct) or team generations (hierarchical) at which ``person`` holds an active key row."""
    if isinstance(vault, DirectVault):
        return frozenset(vault.members.get(person, ()))
    return frozenset(vault.keys.holders.get(person, ()))


def _holders_now(vault) -> frozenset:
    return frozenset(vault.members) if isinstance(vault, DirectVault) else frozenset(vault.keys.holders)


def keeps_version_2_at(vault, number: int) -> bool:
    """Whether epoch ``number`` (direct) or generation ``number`` (hierarchical) still opens through a version-2 form
    for whoever holds it: a direct epoch while it keeps its version-2 data key; a generation while it keeps its
    version-2 team private key and every epoch of it keeps its version-2 team data-key wrap. A generation one of whose
    epochs keeps none (an epoch born version-3 only, or one whose version-2 wrap a restore lost) opens that epoch only
    through the hybrid seed, which no version-2 form gives."""
    if isinstance(vault, DirectVault):
        return number in vault.version_2_epochs
    return number in vault.version_2_team_keys and all(
        e in vault.version_2_team_epochs for e, g in vault.keys.epoch_generations.items() if g == number)


def opened_by(vault, person: str, number: int) -> bool:
    """Whether ``person`` has themselves opened a wrap of epoch ``number`` (direct) or generation ``number`` (team
    private key) sealed to their key in use now, and said so by a verification report (operation ``0x08``): their
    own row there is served, not kept, verified by them, and has no open failure report (v3, 3.3). Their key row
    alone does not count, nor does a row written to them that nobody has opened: it may be written badly."""
    kind = _holding_kind(vault)
    return any(r.kind == kind and r.epoch == number and r.recipient_id == person and not r.kept and r.verified and
               r.verified_by == person and served(vault, r) and not open_reporters(vault, r)
               for r in vault.rows.values())


def lost_in_vault(vault, person: str) -> list:
    """The epochs (direct) or generations (hierarchical) of one vault that ``person`` would lose by giving up their
    key in use (envelope design, section 10, step 3; v3, 13; key proof, 14.5): each they hold that no version-2 form
    still opens (``keeps_version_2_at``), and that no other holder who may manage the vault has opened
    (``opened_by``). The vault is lost in whole or in part when this is not empty."""
    others = (_managers_of(vault) & _holders_now(vault)) - {person}
    return sorted(n for n in _held_by(vault, person)
                  if not keeps_version_2_at(vault, n) and not any(opened_by(vault, q, n) for q in others))


def lost_kind(vault) -> str:
    """What a vault lost names beside its id: ``epochs`` for a direct vault, ``generations`` for a hierarchical one."""
    return "epochs" if isinstance(vault, DirectVault) else "generations"


def lost_vaults(vaults: dict, person: str) -> list:
    """What ``person`` would lose by giving up their key in use, in the one form of the body's ``lost_vaults``
    (``lost_vaults_form``): each vault lost in whole or in part, by id in ascending order, with the epochs (direct)
    or generations (hierarchical) of it that are lost (``lost_in_vault``). It is what the loss read names beside
    ``whole`` and ``files``, what the page sends back, and what the write's ``lost_vaults`` must equal under the
    write's locks (``envelope_retire_decision``). Retiring a waiting key loses none: nothing is sealed to it."""
    out = []
    for vault in sorted(vaults.values(), key=lambda v: v.vault_id):
        numbers = lost_in_vault(vault, person)
        if numbers:
            out.append({"vault_id": vault.vault_id, lost_kind(vault): numbers})
    return out


def unopened_after_leaving(vault, person: str) -> list:
    """The epochs (direct) or generations (hierarchical) that nobody who stays would have opened once ``person``
    leaves the vault: their removal, their key rows switched off, their account deleted (v3, 16.1). Each the vault
    has, held by anyone now, that no version-2 form still opens and that no holder other than ``person`` has opened
    (``opened_by``), manager or not. Where it is not empty, the page says so and asks for a confirmation, and the
    server never refuses the leaving; where nobody is asked, the vault is marked."""
    stay = _holders_now(vault) - {person}
    numbers = frozenset().union(*(_held_by(vault, p) for p in _holders_now(vault)))
    return sorted(n for n in numbers
                  if not keeps_version_2_at(vault, n) and not any(opened_by(vault, q, n) for q in stay))


def unopened_after_demotion(vault, person: str) -> list:
    """The epochs (direct) or generations (hierarchical) that nobody who may manage the vault's keys would have
    opened once ``person`` no longer may (v3, 16.1): a demotion takes nobody's key, but the right to re-grant what
    they opened. Each the vault has, held by anyone now, that no version-2 form still opens and that no other holder
    who may manage the vault has opened (``opened_by``). Where it is not empty, the page says so and asks for a
    confirmation, and the server never refuses the demotion."""
    stay = (_managers_of(vault) & _holders_now(vault)) - {person}
    numbers = frozenset().union(*(_held_by(vault, p) for p in _holders_now(vault)))
    return sorted(n for n in numbers
                  if not keeps_version_2_at(vault, n) and not any(opened_by(vault, q, n) for q in stay))


def passed_over(vault) -> list:
    """The holders a rotation passes over, the ``passed_over`` of its answer (v3, 10.1, "Rotations and holders
    without a key in use"): each who holds the current epoch (direct) or generation (hierarchical) through an
    active key row and has no ``active`` component, read under the vault's lock. Nothing of the new epoch or
    generation is sealed to them: a waiting key has not shown who holds it, and a retired one may be a thief's. The
    rotation is never refused for them; where it passes somebody over, the vault is marked until somebody besides
    its maker has opened the new epoch, and their row is written once they have a key in use."""
    number = vault.dek_epoch if isinstance(vault, DirectVault) else vault.team_epoch
    return sorted(p for p in _holders_now(vault)
                  if number in _held_by(vault, p) and not _has_active_component(vault, p))


def _managers_of(vault) -> frozenset:
    return vault.managers if isinstance(vault, DirectVault) else vault.keys.managers


def retire_component(vault, component_id: str):
    """A person's component retired: the rows sealed to it are deleted in the same transaction (v3, 3.1), but a
    direct or team private-key row that no version-2 form stands in for (``kept_when_given_up``), which is kept,
    marked (``kept``): served to nobody, counting toward nothing, offered to its own recipient alone (``offered``),
    and deleted once they state that they opened their new row there (``kept_rows_opened``), when a write replaces
    its generation's components (``store_write``), when a manager retires its epoch (``retire_old_epochs``), when
    its recipient leaves the vault, their key row there is switched off or their account is deleted. Their failure
    reports lapse, and stay lapsed once they have another ``active`` component. The rows go or are kept before the
    component's status changes: the table refuses to retire a component while a row that is not kept is sealed to
    it."""
    people = dict(_person_components(vault))
    person, _ = people[component_id]
    people[component_id] = (person, "retired")
    sealed = [r for r in vault.rows.values() if r.kind != "team" and r.component == component_id]
    kept = {r.row_id for r in sealed if r.kept or kept_when_given_up(vault, r)}
    rows = {i: (replace(r, kept=True) if i in kept else r) for i, r in vault.rows.items()
            if r.kind == "team" or r.component != component_id or i in kept}
    if isinstance(vault, DirectVault):
        return replace(vault, person_components=people, rows=rows)
    return replace(vault, keys=replace(vault.keys, person_components=people), rows=rows)


def store_write(vault, writer: str, components: dict, written: list):
    """The change a wrap write that ``write_decision`` (or ``rows_store_decision``) accepted makes, in one
    transaction: each generation in ``components`` gets its two components, the classical one with the P-384 point
    given, written by ``writer``; each row of ``written`` ((row, SHA-256 of its blob), a row as a write names it) is
    stored, a new row when none has its unique key, else that row written again (``rewrite_row``). A write that
    replaces a generation's components deletes that generation's kept team private-key rows, which it neither names
    nor waits for (v3, 3.3): the seed they hold belongs to the components that are gone."""
    replaced = frozenset(components) & (frozenset(getattr(vault, "classical_components", {})) |
                                        frozenset(vault.keys.team_components if isinstance(vault, ProofVault) else ()))
    rows = {i: r for i, r in vault.rows.items() if not (r.kept and r.kind == "teampriv" and r.epoch in replaced)}
    for row, sha in written:
        stored = stored_at(vault, row["kind"], row["epoch"], row["recipient_id"], row["component"])
        if stored is None:
            rows[row["row_id"]] = StoredRow(row["row_id"], vault.vault_id, row["kind"], row["epoch"],
                                            row["recipient_id"], row["component"], sha, writer)
            continue
        generation = _generation_of(vault.keys, row["kind"], row["epoch"]) \
            if isinstance(vault, ProofVault) and row["kind"] in V3_STORE_PATHS else None
        rows[stored.row_id] = rewrite_row(vault, stored, writer, sha, replaces_components=generation in replaced)
    if not components:
        return replace(vault, rows=rows)
    keys = replace(vault.keys, team_components={**vault.keys.team_components, **{g: "active" for g in components}})
    return replace(vault, keys=keys, rows=rows, classical_components={**vault.classical_components, **components},
                   component_writers={**vault.component_writers, **{g: writer for g in components}})


def rotate_version_3_only(vault, writer: str, written: dict):
    """Retirement's first transaction (v3, 16.2, step 1): the data key rotates into a new epoch, wrapped only in
    version 3 by ``writer``. A hierarchical vault's new epoch is of the current generation and gets the one
    ``0x0213`` row ``written`` names ({row_id: SHA-256}); a direct vault's new epoch is held by every member and
    gets one ``direct`` row per member with an ``active`` component (``written``: {person: (row_id, SHA-256)}). The
    new epoch has no version-2 form; ``retirement_epoch`` and ``v3_only_epoch`` are set to it. Whether it may run is
    ``retirement_decision``'s, read in the same
    transaction."""
    epoch = vault.dek_epoch + 1
    rows = dict(vault.rows)
    if isinstance(vault, DirectVault):
        for person, (row_id, sha) in written.items():
            rows[row_id] = StoredRow(row_id, vault.vault_id, "direct", epoch, person,
                                     _active_component(vault, person), sha, writer)
        members = {p: e | {epoch} for p, e in vault.members.items()}
        return replace(vault, dek_epoch=epoch, v3_only_epoch=epoch, retirement_epoch=epoch, members=members,
                       rows=rows)
    ((row_id, sha),) = written.items()
    rows[row_id] = StoredRow(row_id, vault.vault_id, "team", epoch, vault.vault_id, vault.team_epoch, sha, writer)
    keys = replace(vault.keys, epoch_generations={**vault.keys.epoch_generations, epoch: vault.team_epoch})
    return replace(vault, dek_epoch=epoch, keys=keys, rows=rows, retirement_epoch=epoch, v3_only_epoch=epoch)


def team_rotation_keys(vault: ProofVault, team_public_pem: str, key_rows: dict) -> ProofVault:
    """The key rows of a version-3-only team rotation of a hierarchical vault, or of an owner reset, which in such a
    vault always replaces the team key (v3, 3.2 and 16.2; key proof, 4.4): a new data-key epoch of a new team
    generation, whose team public key is ``team_public_pem``. Every holder of the current generation, a pending one
    included, holds the new generation through a new key row (``key_rows`` gives each person its id); nobody else
    does. Nothing of it is wrapped in version 2, and ``v3_only_epoch`` is set to the new epoch in the same
    transaction (3.3); ``retirement_epoch`` is left as it is. The new generation's components and rows are a wrap
    write decided against the vault this returns (its components by ``generation_components_decision`` and
    ``classical_key_decision``, its rows by ``rows_store_decision``) and stored by ``store_write`` in the same
    transaction: the rotation writes only what the store accepts. A holder who has given up their key and has none
    in use yet gets no row of the new generation, and no kept row can stand for one: the rotation passes them over
    (``passed_over``), says so in its answer, and their row is written once they have a key in use (v3, 10.1,
    "Rotations and holders without a key in use")."""
    keys = vault.keys
    epoch, generation = vault.dek_epoch + 1, vault.team_epoch + 1
    holders = _holders_of(keys, vault.team_epoch)
    keys = replace(keys, epoch_generations={**keys.epoch_generations, epoch: generation},
                   holders={p: (g | {generation} if p in holders else g) for p, g in keys.holders.items()})
    rows = {(p, "member", generation): key_rows[p] for p in holders}
    return replace(vault, dek_epoch=epoch, team_epoch=generation, verifier_pem=team_public_pem, keys=keys,
                   key_rows={**vault.key_rows, **rows}, v3_only_epoch=epoch)


def retire_version_2(vault):
    """Retirement's second transaction (v3, 16.2, step 2): every version-2 value of the four kinds is set to NULL,
    and nothing else. Whether it may run is ``retirement_decision``'s, read in the same transaction."""
    if isinstance(vault, DirectVault):
        return replace(vault, version_2_epochs=frozenset(), version_2_index=frozenset())
    return replace(vault, version_2_team_keys={}, version_2_team_epochs=frozenset(), version_2_index=frozenset())


def stop_managing(vault, person: str):
    """A person who managed the vault's keys no longer does, and keeps what they hold (v3, 10.1). Their failure
    reports stand as they were, and a close of one is then judged as for any reporter: whether a reporter manages
    the keys is read when the close is asked for (``close_row_decision``), never remembered from the report."""
    if isinstance(vault, DirectVault):
        return replace(vault, managers=vault.managers - {person})
    return replace(vault, keys=replace(vault.keys, managers=vault.keys.managers - {person}))


# ----------------------------------------------------------------------------------------------------------------
# v3, 3.3: a manager's retirement of old epochs (``POST /ecc/vaults/{id}/retire-version``) and its two floors
# ----------------------------------------------------------------------------------------------------------------

def epoch_floors(vault, lowest_in_use: Optional[int]) -> tuple:
    """The two floors of a vault (v3, 3.3), read under the vault row lock: (data floor, team floor).

    The data floor is the lowest data-key epoch the vault's records still use (files, folder and vault names, what
    a hold kept; ``lowest_in_use``, None when nothing uses one), capped at the current epoch. The team floor, in a
    hierarchical vault, is the lowest generation that a ``0x0213`` row or a version-2 team data-key wrap at or above
    the data floor belongs to: what survives the data floor. It is never the current generation merely because no
    version-2 wrap is left, and is None where it cannot be computed (no such row or wrap), and then nothing on that
    axis is deleted; a direct vault has none."""
    data = vault.dek_epoch if lowest_in_use is None else min(lowest_in_use, vault.dek_epoch)
    if isinstance(vault, DirectVault):
        return data, None
    keys = vault.keys
    surviving = {g for e, g in keys.epoch_generations.items()
                 if e >= data and (e in vault.version_2_team_epochs or
                                   stored_at(vault, "team", e, vault.vault_id, g) is not None)}
    return data, (min(surviving) if surviving else None)


def retired_by_floors(vault, lowest_in_use: Optional[int]) -> frozenset:
    """The ids of the version-3 rows a retirement of old epochs deletes (v3, 3.3), each kind on its own floor:
    ``direct`` and ``0x0213`` rows below the data floor; ``0x0223`` rows below the team floor. A name-index row has
    no floor. A row is deleted for its epoch alone, whether or not its key can still be opened: one below the data
    floor seals a key that nothing uses."""
    data, team = epoch_floors(vault, lowest_in_use)
    return frozenset(row.row_id for row in vault.rows.values()
                     if (row.kind in ("direct", "team") and row.epoch < data) or
                     (row.kind == "teampriv" and team is not None and row.epoch < team))


def retire_old_epochs(vault, lowest_in_use: Optional[int]):
    """A manager's retirement of old epochs (``POST /ecc/vaults/{id}/retire-version``), once the records of the
    epochs below ``lowest_in_use`` were uploaded again or deleted, in one transaction (v3, 3.3): the rows of
    ``retired_by_floors`` go, with their failure reports; the epochs below the data floor and their version-2 forms
    go, and so does every key row below them; in a hierarchical vault the generations below the team floor go too,
    with their components, their version-2 values and their holders' key rows. A vault under a legal hold is
    skipped before this is asked (not modelled)."""
    data, team = epoch_floors(vault, lowest_in_use)
    gone = retired_by_floors(vault, lowest_in_use)
    rows = _without_rows(vault, lambda r: r.row_id not in gone)
    if isinstance(vault, DirectVault):
        return replace(vault, rows=rows, members={p: frozenset(e for e in es if e >= data)
                                                  for p, es in vault.members.items()},
                       version_2_epochs=frozenset(e for e in vault.version_2_epochs if e >= data),
                       key_rows={k: v for k, v in vault.key_rows.items() if k[1] != "member" or k[2] >= data},
                       activations={k: v for k, v in vault.activations.items() if k[1] != "member" or k[2] >= data})
    keys = vault.keys
    below = (lambda g: False) if team is None else (lambda g: g < team)
    keys = replace(keys, epoch_generations={e: g for e, g in keys.epoch_generations.items() if e >= data},
                   holders={p: frozenset(g for g in gs if not below(g)) for p, gs in keys.holders.items()},
                   team_components={g: s for g, s in keys.team_components.items() if not below(g)})
    return replace(vault, keys=keys, rows=rows,
                   version_2_team_epochs=frozenset(e for e in vault.version_2_team_epochs if e >= data),
                   classical_components={g: p for g, p in vault.classical_components.items() if not below(g)},
                   version_2_team_keys={g: p for g, p in vault.version_2_team_keys.items() if not below(g)},
                   component_writers={g: w for g, w in vault.component_writers.items() if not below(g)},
                   key_rows={k: v for k, v in vault.key_rows.items() if k[1] != "member" or not below(k[2])},
                   activations={k: v for k, v in vault.activations.items() if k[1] != "member" or not below(k[2])})
