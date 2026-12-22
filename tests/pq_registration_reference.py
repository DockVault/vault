"""A test-only reference for registering a hybrid key, and for the rules around it that the amendment adds.

``docs/design/vault-zk-hybrid-wrap-v3.md`` and ``docs/design/vault-zk-key-proof-v1.md`` define what is here; this
module is those sections written as code, so the vectors in ``tests/fixtures/crypto/pq-registration-v1/`` can be
made and checked without the application. It imports no DockVault code, and nothing in ``app/`` imports it: no
build reads or writes any of it yet, and the code a release ships is held to the same vectors.

What it defines, by the section of the document that defines it:

* the proof of possession of a hybrid key (v3, section 5.4): the context of ten fields, the ``info``, the sealed
  challenge (body A of section 6 with no header: ``enc || ct``), the answer, and the server's check of step 4,
  which gives one answer name for each way a request is refused;
* the identity proof of operation ``0x07`` (key proof, section 14.1): its transcript and identity MAC;
* the header rule of the version-2 store paths (v3, section 10): a version-2 column never takes a header whose
  version is not 2, so a version-3 wrap is never written into one;
* the lineage tag over an epoch wrapped only in version 3 (key proof, section 14.2): which team data-key wrap the
  tag binds is decided by the epoch, never by the request.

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
import struct
from dataclasses import dataclass, replace
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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
CHECK_ANSWERS = (ACCEPTED, NOT_FOUND, NOT_YOURS, OTHER_COMPONENT, NOT_PENDING, USED, EXPIRED, MAC_MISMATCH)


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

    ``rows`` holds the challenge rows by id and ``components`` the component rows by id. Gives (the answer, the
    row as it is after the check, or None when there is none)."""
    row = rows.get(request.challenge_id)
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


def registration_body(component_id: str, challenge_id: str, answer: bytes) -> bytes:
    """A registration request's body as the browser serializes it once, for the vectors; ``h_body`` binds it."""
    return json.dumps({"component_id": component_id, "challenge_id": challenge_id,
                       "answer": kp.b64url(answer)}, separators=(",", ":")).encode("utf-8")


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
