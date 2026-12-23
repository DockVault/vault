"""The hybrid key type (0x0102, ML-KEM-1024 with P-384) as the server needs it: the check of a public key (design
section 2 of docs/design/vault-zk-hybrid-wrap-v3.md) and the seal of a possession challenge to such a key (HPKE with
KEM 0x0051, HKDF-SHA384 and AES-256-GCM), over pyca's ``cryptography``.

The server never makes or opens a key of this type: a person's browser makes it from a seed and opens what is
sealed to it. The server refuses a public key that is not one, and seals 32 bytes to a key it accepted.

The library either has both halves and passes the self-test below, the first time this module is asked, or every
use raises ``Unavailable``: the routes then answer that the server cannot do this encryption step (503,
crypto-unavailable), never busy and never a 500. A key that is not one raises ``NotAKey``.
"""

from __future__ import annotations

import hashlib
import struct
import threading
from typing import Optional

from app.core.crypto_providers.interfaces import NotAKey, ProviderError
from app.core.crypto_suites import REGISTRY

KEY_SUITE = REGISTRY.by_name("dv-key-mlkem1024-p384-cg")
SUITE_ID = KEY_SUITE.number
# The proof of possession of a new key of this type (v3 design, section 5.4).
PROOF_SUITE_ID = REGISTRY.by_name("dv-proof-registration-hybrid-v1").number
_FINGERPRINT_LABEL = REGISTRY.by_name("dv-fingerprint-sha384").name.encode("ascii")
MLKEM1024_PUBLIC_BYTES = 1568
P384_POINT_BYTES = 97
PUBLIC_KEY_BYTES = MLKEM1024_PUBLIC_BYTES + P384_POINT_BYTES      # 1,665: the ML-KEM key first, then the point
ENC_BYTES = 1568 + P384_POINT_BYTES                               # the ML-KEM ciphertext, then the sender's point
TAG_BYTES = 16


class Unavailable(ProviderError):
    """The library cannot do this step here: it lacks ML-KEM-1024, the hybrid HPKE KEM, or failed the self-test."""


_lock = threading.Lock()
_state: dict = {}


def _library():
    """(hpke, mlkem, ec) of the library, or Unavailable."""
    try:
        from cryptography.hazmat.primitives import hpke
        from cryptography.hazmat.primitives.asymmetric import ec, mlkem
        getattr(hpke.KEM, "MLKEM1024_P384"), getattr(hpke, "MLKEM1024P384PublicKey")  # present in this build
    except (ImportError, AttributeError) as exc:
        raise Unavailable("the crypto library has no ML-KEM-1024 with P-384") from exc
    return hpke, mlkem, ec


def _suite(hpke):
    return hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)


def _self_test() -> None:
    """A fresh key: its public half passes the check, 32 bytes sealed to it open again to the same bytes and not
    under another info, and a public key whose first coefficient is the modulus is refused."""
    hpke, mlkem, ec = _library()
    from cryptography.hazmat.primitives import serialization
    pq, classic = mlkem.MLKEM1024PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1())
    public = (pq.public_key().public_bytes_raw()
              + classic.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint))
    key = _public_key(hpke, mlkem, ec, public)
    message, info = bytes(range(32)), b"self-test"
    sealed = _suite(hpke).encrypt(message, key, info=info)
    if len(sealed) != ENC_BYTES + len(message) + TAG_BYTES:
        raise Unavailable("the sealed bytes have the wrong length")
    private = hpke.MLKEM1024P384PrivateKey(pq, classic)
    if _suite(hpke).decrypt(sealed, private, info=info) != message:
        raise Unavailable("the seal does not open to what was sealed")
    try:
        _suite(hpke).decrypt(sealed, private, info=b"other")
    except Exception:  # noqa: BLE001 -- the library's refusal, whatever its class
        pass
    else:
        raise Unavailable("a seal opened under another info")
    # The first coefficient set to 3329 (the modulus): the FIPS 203 modulus check refuses it.
    over = bytes([0x01, 0x0D]) + public[2:]
    try:
        _public_key(hpke, mlkem, ec, over)
    except NotAKey:
        return
    raise Unavailable("a key over the modulus was taken")


def ready():
    """(hpke, mlkem, ec) once the self-test passed; Unavailable when it did not (asked once, then remembered)."""
    with _lock:
        if "error" not in _state:
            try:
                _self_test()
                _state["error"] = None
            except Exception as exc:  # noqa: BLE001 -- any failure makes the type unavailable
                _state["error"] = exc if isinstance(exc, Unavailable) else Unavailable(type(exc).__name__)
        if _state["error"] is not None:
            raise _state["error"]
    return _library()


def _public_key(hpke, mlkem, ec, public: bytes):
    if not isinstance(public, (bytes, bytearray)) or len(public) != PUBLIC_KEY_BYTES:
        raise NotAKey("a hybrid public key is 1,665 bytes")
    public = bytes(public)
    point = public[MLKEM1024_PUBLIC_BYTES:]
    if point[0] != 0x04:
        raise NotAKey("the P-384 part is not an uncompressed point")
    try:
        pq = mlkem.MLKEM1024PublicKey.from_public_bytes(public[:MLKEM1024_PUBLIC_BYTES])
    except ValueError as exc:
        raise NotAKey("the ML-KEM-1024 part fails the key check") from exc
    try:
        classic = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    except ValueError as exc:
        raise NotAKey("the P-384 part is not a point on the curve") from exc
    return hpke.MLKEM1024P384PublicKey(pq, classic)


def check_public(public: bytes) -> None:
    """Refuse (NotAKey) what is not a hybrid public key: 1,665 bytes, an ML-KEM-1024 key that passes the modulus
    check, then a P-384 point, uncompressed and on the curve."""
    hpke, mlkem, ec = ready()
    _public_key(hpke, mlkem, ec, public)


def seal(public: bytes, info: bytes, message: bytes) -> bytes:
    """``enc || ct``: ``message`` sealed to the key ``public`` under ``info``, with fresh randomness."""
    hpke, mlkem, ec = ready()
    key = _public_key(hpke, mlkem, ec, public)
    try:
        return _suite(hpke).encrypt(bytes(message), key, info=bytes(info))
    except Exception as exc:  # noqa: BLE001 -- a library failure here is the type being unavailable
        raise Unavailable(type(exc).__name__) from exc


def reset(error: Optional[Exception] = None) -> None:
    """Forget the self-test's outcome, or set it (``error``): for tests."""
    with _lock:
        _state.clear()
        if error is not None:
            _state["error"] = error


def fingerprint(public_key: bytes, suite_id: int = SUITE_ID) -> str:
    """A key's fingerprint (v3 design, section 3.4): SHA-384 over 0x15, the label, the key type and the key's length
    and bytes, as 96 lowercase hex digits."""
    return hashlib.sha384(bytes([0x15]) + _FINGERPRINT_LABEL + struct.pack(">H", suite_id)
                          + struct.pack(">I", len(public_key)) + public_key).hexdigest()
