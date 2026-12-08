"""The "kem-dem" wrap body: a KEM, then HKDF and an AEAD, built on other providers and no library.

What the version-2 wraps do (``docs/design/vault-zk-envelope-v2.md``): the KEM gives a shared secret
for the recipient's key, HKDF turns it into a 32-byte key under the suite's ``hkdf_salt`` and the
caller's ``info``, and the AEAD seals the plaintext under that key with the caller's associated data.
The body this provider returns is the KEM output, then the 12-byte nonce, then ciphertext and tag;
the version-2 formats store the KEM output (the ephemeral point) apart from a header, the nonce and
the ciphertext, and the code that writes them lays the body out that way.

It implements a registry wrap suite whose ``body`` is "kem-dem", whose components are exactly a KEM,
a KDF and an AEAD its providers implement, and whose params name an ``hkdf_salt``. The first-generation
wraps (AES key wrap, or no salt and no associated data) are not that construction and are refused.
"""

from __future__ import annotations

import os
from typing import FrozenSet, Optional, Tuple

from app.core import crypto_suites
from app.core.crypto_providers import known_answers as kat
from app.core.crypto_providers.interfaces import (
    AeadProvider, KdfProvider, KemProvider, OpenFailed, SelfTestFailed, UnsupportedSuite, WrapProvider,
)

NONCE_BYTES = 12
KEY_BYTES = 32


class KemDemWrap(WrapProvider):
    body = "kem-dem"

    def __init__(self, kem: KemProvider, kdf: KdfProvider, aead: AeadProvider, registry=None):
        self.kem, self.kdf, self.aead = kem, kdf, aead
        self.registry = registry if registry is not None else crypto_suites.REGISTRY
        self.name = f"kem-dem({kem.name}, {kdf.name}, {aead.name})"

    def library(self) -> Tuple[str, str]:
        return self.kem.library()

    def _parts(self, suite) -> Optional[Tuple[object, str, str, bytes]]:
        """(key suite, kdf alg, aead alg, salt) when this provider implements ``suite``, else None."""
        if suite.body != self.body or not suite.usable or suite.key_suite is None:
            return None
        roles = [c.role for c in suite.components]
        salt = suite.params.get("hkdf_salt")
        if roles != ["kem", "kdf", "aead"] or not isinstance(salt, str):
            return None
        kdf_alg, aead_alg = suite.components[1].alg, suite.components[2].alg
        key_suite = self.registry.by_name(suite.key_suite)
        if (key_suite.name not in self.kem.suites() or kdf_alg not in self.kdf.algorithms()
                or aead_alg not in self.aead.algorithms()):
            return None
        return key_suite, kdf_alg, aead_alg, salt.encode("utf-8")

    def _require(self, suite):
        parts = self._parts(suite)
        if parts is None:
            raise UnsupportedSuite(f"{self.name} does not implement {getattr(suite, 'name', suite)}")
        return parts

    def suites(self) -> FrozenSet[str]:
        return frozenset(s.name for s in self.registry.suites if self._parts(s) is not None)

    def _key(self, kdf_alg: str, salt: bytes, shared: bytes, info: bytes) -> bytes:
        return self.kdf.derive(kdf_alg, shared, salt=salt, info=info, length=KEY_BYTES)

    def seal(self, suite, recipient_public: bytes, info: bytes, aad: bytes, plaintext: bytes, *,
             entropy: Optional[bytes] = None) -> bytes:
        """``entropy``, for known-answer tests only, is the KEM's entropy followed by the nonce."""
        key_suite, kdf_alg, aead_alg, salt = self._require(suite)
        nonce = os.urandom(NONCE_BYTES) if entropy is None else entropy[-NONCE_BYTES:]
        output, shared = self.kem.encapsulate(key_suite, recipient_public,
                                              entropy=None if entropy is None else entropy[:-NONCE_BYTES])
        sealed = self.aead.seal(aead_alg, self._key(kdf_alg, salt, shared, info), nonce, plaintext, aad)
        return output + nonce + sealed

    def open(self, suite, recipient_secret: bytes, info: bytes, aad: bytes, body: bytes) -> bytes:
        key_suite, kdf_alg, aead_alg, salt = self._require(suite)
        size = self.kem.kem_output_length(key_suite)
        if len(body) < size + NONCE_BYTES + 16:
            raise OpenFailed("the wrap is shorter than its parts")
        output, nonce, sealed = body[:size], body[size:size + NONCE_BYTES], body[size + NONCE_BYTES:]
        shared = self.kem.decapsulate(key_suite, recipient_secret, output)
        return self.aead.open(aead_alg, self._key(kdf_alg, salt, shared, info), nonce, sealed, aad)

    def self_test(self) -> None:
        for part in (self.kem, self.kdf, self.aead):
            part.self_test()
        suite = self.registry.by_name(kat.KEM_DEM_SUITE)
        key_suite = self.registry.by_name(suite.key_suite)
        public, secret = self.kem.keygen(key_suite, seed=kat.KEM_DEM_RECIPIENT_SCALAR)
        opened = self.open(suite, secret, kat.KEM_DEM_INFO, kat.KEM_DEM_AAD, kat.KEM_DEM_BODY)
        if opened != kat.KEM_DEM_PLAINTEXT:
            raise SelfTestFailed("the kem-dem wrap gave a wrong answer to its known answer")
        body = self.seal(suite, public, kat.KEM_DEM_INFO, kat.KEM_DEM_AAD, kat.KEM_DEM_PLAINTEXT)
        if self.open(suite, secret, kat.KEM_DEM_INFO, kat.KEM_DEM_AAD, body) != kat.KEM_DEM_PLAINTEXT:
            raise SelfTestFailed("the kem-dem wrap did not open what it sealed")
        # A flipped tag, and the right wrap under other info, must both be refused.
        tampered = body[:-1] + bytes([body[-1] ^ 1])
        for info, wrap in ((kat.KEM_DEM_INFO, tampered), (kat.KEM_DEM_INFO + b"x", body)):
            try:
                self.open(suite, secret, info, kat.KEM_DEM_AAD, wrap)
            except OpenFailed:
                continue
            raise SelfTestFailed("the kem-dem wrap opened a wrap that should not open")
