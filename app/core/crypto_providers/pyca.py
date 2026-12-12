"""The providers over pyca's ``cryptography``: today's algorithms, exactly as the code called them.

P-384 ECDH, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM. Each call is the one the code made before it
went through a provider, so every byte written and every key accepted or refused stays as it was;
``tests/test_server_proof_outputs.py`` holds the proof modules to that.
"""

from __future__ import annotations

from typing import FrozenSet, Optional, Tuple

import cryptography
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.crypto_providers import known_answers as kat
from app.core.crypto_providers.interfaces import (
    AeadProvider, KdfProvider, KemProvider, KeyAlgorithmUnsupported, MacProvider, NotAKey, OpenFailed,
    OtherKeyType, SelfTestFailed, UnsupportedSuite,
)

_LIBRARY = ("pyca/cryptography", cryptography.__version__)

# Key suite -> its curve.
_CURVES = {"dv-key-p384": ec.SECP384R1}
# Each curve's scalar and uncompressed point in bytes.
_SCALAR_BYTES = {ec.SECP384R1: 48}
_POINT_BYTES = {ec.SECP384R1: 97}


def _name(suite) -> str:
    return getattr(suite, "name", suite)


def _check(ok: bool, what: str) -> None:
    if not ok:
        raise SelfTestFailed(f"{what} gave a wrong answer to its known answer")


class PycaKem(KemProvider):
    """P-384 ECDH. The KEM output is the sender's public point; the shared secret is the x-coordinate."""

    name = "pyca-ecdh"

    def library(self) -> Tuple[str, str]:
        return _LIBRARY

    def suites(self) -> FrozenSet[str]:
        return frozenset(_CURVES)

    def _curve(self, suite):
        curve = _CURVES.get(_name(suite))
        if curve is None:
            raise UnsupportedSuite(f"{self.name} does not implement {_name(suite)}")
        return curve

    def _public_key(self, suite, public: bytes):
        curve = self._curve(suite)
        if not isinstance(public, (bytes, bytearray)):
            raise NotAKey("a public key is bytes")
        # The interface's public encoding is the uncompressed point alone. The library would also
        # take the compressed form, which no runtime of the vault writes.
        if len(public) != _POINT_BYTES[curve] or public[:1] != b"\x04":
            raise NotAKey("not the suite's uncompressed point")
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(curve(), bytes(public))
        except ValueError as exc:
            raise NotAKey("not a point on the suite's curve") from exc

    def _secret_key(self, suite, secret: bytes):
        curve = self._curve(suite)
        try:
            key = serialization.load_der_private_key(bytes(secret), password=None)
        except UnsupportedAlgorithm as exc:
            raise KeyAlgorithmUnsupported("the library does not know this key's algorithm") from exc
        except ValueError as exc:
            raise NotAKey("not a PKCS#8 private key") from exc
        self._same_type(key, ec.EllipticCurvePrivateKey, curve)
        return key

    @staticmethod
    def _same_type(key, ec_class, curve) -> None:
        if not isinstance(key, ec_class):
            raise OtherKeyType("not an elliptic-curve key", elliptic_curve=False)
        if not isinstance(key.curve, curve):
            raise OtherKeyType("an elliptic-curve key on another curve", elliptic_curve=True)

    @staticmethod
    def _point(key) -> bytes:
        return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def keygen(self, suite, *, seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        curve = self._curve(suite)
        if seed is None:
            key = ec.generate_private_key(curve())
        else:
            if len(seed) != _SCALAR_BYTES[curve]:
                raise ValueError("a seed is one scalar of the curve's size")
            key = ec.derive_private_key(int.from_bytes(seed, "big"), curve())
        secret = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
        return self._point(key.public_key()), secret

    def encapsulate(self, suite, public: bytes, *, entropy: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        peer = self._public_key(suite, public)
        output, secret = self.keygen(suite, seed=entropy)
        return output, self._secret_key(suite, secret).exchange(ec.ECDH(), peer)

    def decapsulate(self, suite, secret: bytes, kem_output: bytes) -> bytes:
        key = self._secret_key(suite, secret)
        return key.exchange(ec.ECDH(), self._public_key(suite, kem_output))

    def kem_output_length(self, suite) -> int:
        return _POINT_BYTES[self._curve(suite)]

    def check_public(self, suite, public: bytes) -> None:
        self._public_key(suite, public)

    def public_from_pem(self, suite, pem: bytes) -> bytes:
        curve = self._curve(suite)
        try:
            key = serialization.load_pem_public_key(pem)
        except UnsupportedAlgorithm as exc:
            raise KeyAlgorithmUnsupported("the library does not know this key's algorithm") from exc
        except ValueError as exc:
            raise NotAKey("not a PEM public key") from exc
        self._same_type(key, ec.EllipticCurvePublicKey, curve)
        return self._point(key)

    def public_to_pem(self, suite, public: bytes) -> bytes:
        return self._public_key(suite, public).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def secret_from_pem(self, suite, pem: bytes) -> bytes:
        curve = self._curve(suite)
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except UnsupportedAlgorithm as exc:
            raise KeyAlgorithmUnsupported("the library does not know this key's algorithm") from exc
        except ValueError as exc:
            raise NotAKey("not a PEM private key") from exc
        self._same_type(key, ec.EllipticCurvePrivateKey, curve)
        return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())

    def secret_to_pem(self, suite, secret: bytes) -> bytes:
        return self._secret_key(suite, secret).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

    def self_test(self) -> None:
        suite = "dv-key-p384"
        public, secret = self.keygen(suite, seed=kat.P384_SCALAR)
        _check(public == kat.P384_POINT, "P-384 key derivation")
        _check(self.decapsulate(suite, secret, kat.P384_PEER_POINT) == kat.P384_SHARED, "P-384 ECDH")
        _check(self.public_from_pem(suite, self.public_to_pem(suite, public)) == public, "P-384 public PEM")
        _check(self.secret_from_pem(suite, self.secret_to_pem(suite, secret)) == secret, "P-384 private PEM")
        # A fresh pair agrees with itself, and a point off the curve is refused.
        output, shared = self.encapsulate(suite, public)
        _check(self.decapsulate(suite, secret, output) == shared, "P-384 encapsulation")
        off_curve = kat.P384_POINT[:-1] + bytes([kat.P384_POINT[-1] ^ 1])
        try:
            self.check_public(suite, off_curve)
        except NotAKey:
            pass
        else:
            raise SelfTestFailed("P-384 accepted a point off the curve")


class PycaKdf(KdfProvider):
    name = "pyca-hkdf"
    _HASHES = {"HKDF-SHA256": hashes.SHA256}

    def library(self) -> Tuple[str, str]:
        return _LIBRARY

    def algorithms(self) -> FrozenSet[str]:
        return frozenset(self._HASHES)

    def derive(self, alg: str, ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
        digest = self._HASHES.get(alg)
        if digest is None:
            raise UnsupportedSuite(f"{self.name} does not implement {alg}")
        return HKDF(algorithm=digest(), length=length, salt=salt, info=info).derive(ikm)

    def self_test(self) -> None:
        okm = self.derive("HKDF-SHA256", kat.HKDF_SHA256_IKM, salt=kat.HKDF_SHA256_SALT,
                          info=kat.HKDF_SHA256_INFO, length=len(kat.HKDF_SHA256_OKM))
        _check(okm == kat.HKDF_SHA256_OKM, "HKDF-SHA256")


class PycaMac(MacProvider):
    name = "pyca-hmac"
    _HASHES = {"HMAC-SHA256": hashes.SHA256}

    def library(self) -> Tuple[str, str]:
        return _LIBRARY

    def algorithms(self) -> FrozenSet[str]:
        return frozenset(self._HASHES)

    def compute(self, alg: str, key: bytes, message: bytes) -> bytes:
        digest = self._HASHES.get(alg)
        if digest is None:
            raise UnsupportedSuite(f"{self.name} does not implement {alg}")
        mac = hmac.HMAC(key, digest())
        mac.update(message)
        return mac.finalize()

    def self_test(self) -> None:
        tag = self.compute("HMAC-SHA256", kat.HMAC_SHA256_KEY, kat.HMAC_SHA256_MESSAGE)
        _check(tag == kat.HMAC_SHA256_TAG, "HMAC-SHA256")


class PycaAead(AeadProvider):
    name = "pyca-aesgcm"
    _KEY_BYTES = {"AES-256-GCM": 32}

    def library(self) -> Tuple[str, str]:
        return _LIBRARY

    def algorithms(self) -> FrozenSet[str]:
        return frozenset(self._KEY_BYTES)

    def _cipher(self, alg: str, key: bytes, nonce: bytes) -> AESGCM:
        size = self._KEY_BYTES.get(alg)
        if size is None:
            raise UnsupportedSuite(f"{self.name} does not implement {alg}")
        if len(key) != size or len(nonce) != 12:
            raise ValueError(f"{alg} takes a {size}-byte key and a 12-byte nonce")
        return AESGCM(key)

    def seal(self, alg: str, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        return self._cipher(alg, key, nonce).encrypt(nonce, plaintext, aad)

    def open(self, alg: str, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        cipher = self._cipher(alg, key, nonce)
        try:
            return cipher.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise OpenFailed("the ciphertext did not authenticate") from None

    def self_test(self) -> None:
        alg = "AES-256-GCM"
        sealed = self.seal(alg, kat.AES_256_GCM_KEY, kat.AES_256_GCM_NONCE, kat.AES_256_GCM_PLAINTEXT, b"")
        _check(sealed == kat.AES_256_GCM_SEALED, "AES-256-GCM")
        _check(self.open(alg, kat.AES_256_GCM_KEY, kat.AES_256_GCM_NONCE, sealed, b"")
               == kat.AES_256_GCM_PLAINTEXT, "AES-256-GCM open")
        try:
            self.open(alg, kat.AES_256_GCM_KEY, kat.AES_256_GCM_NONCE, sealed[:-1] + bytes([sealed[-1] ^ 1]), b"")
        except OpenFailed:
            pass
        else:
            raise SelfTestFailed("AES-256-GCM opened a ciphertext with a wrong tag")
        # With associated data: sealed and opened under it, and refused under associated data changed by a bit.
        key, nonce, aad = kat.AES_256_GCM_AAD_KEY, kat.AES_256_GCM_AAD_NONCE, kat.AES_256_GCM_AAD_AAD
        sealed = self.seal(alg, key, nonce, kat.AES_256_GCM_AAD_PLAINTEXT, aad)
        _check(sealed == kat.AES_256_GCM_AAD_SEALED, "AES-256-GCM with associated data")
        _check(self.open(alg, key, nonce, sealed, aad) == kat.AES_256_GCM_AAD_PLAINTEXT,
               "AES-256-GCM open with associated data")
        try:
            self.open(alg, key, nonce, sealed, aad[:-1] + bytes([aad[-1] ^ 1]))
        except OpenFailed:
            pass
        else:
            raise SelfTestFailed("AES-256-GCM opened a ciphertext under other associated data")
