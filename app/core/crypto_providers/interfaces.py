"""What a crypto provider offers, and the errors every provider raises, with no library behind it.

A provider implements registry suites (``docs/crypto-suites.json``) over one library. The code that
uses a suite asks ``PROVIDERS`` (``app/core/crypto_providers/provider_set.py``) for the provider of
that suite and calls the methods below; it never imports a library itself. Which provider answers,
and whether a second one checks it, is decided there.

Keys cross this interface as bytes, in the forms both runtimes export: a public key as the suite's
public encoding (for P-384 the 97-byte uncompressed point), a secret key as PKCS#8 DER. PEM is only
what the protocol carries, and the ``*_pem`` methods convert it.

``seed`` and ``entropy`` are for known-answer tests: they fix what would otherwise be random. They are
keyword-only, and a test fails if any code outside the providers passes them.
"""

from __future__ import annotations

import abc
from typing import FrozenSet, Optional, Tuple


# ------------------------------------------------------------------------------------------ errors

class ProviderError(Exception):
    """A provider cannot do what was asked. Not a ValueError: it is not about the caller's input."""


class UnsupportedSuite(ProviderError):
    """No provider that passed its self-test implements this suite or algorithm. Refused, never guessed."""


class SelfTestFailed(ProviderError):
    """A provider gave a wrong answer to one of its own known answers."""


class ProviderMismatch(ProviderError):
    """Two providers gave different answers to the same operation. Neither answer is used."""


class KeyAlgorithmUnsupported(ProviderError):
    """The library does not know the key's algorithm or curve at all."""


class OpenFailed(ProviderError):
    """A ciphertext or wrap did not authenticate. Nothing of its plaintext is returned."""


class KeyRefused(ValueError):
    """Key material the caller passed is refused. A ValueError, as the library's own refusals are."""


class NotAKey(KeyRefused):
    """The bytes are not a key in the expected encoding."""


class OtherKeyType(KeyRefused):
    """A key, but of another type than the suite's.

    ``elliptic_curve`` is True for an elliptic-curve key on another curve, False for a key that is not
    an elliptic-curve key at all; callers that word the two refusals differently read it.
    """

    def __init__(self, message: str, *, elliptic_curve: bool):
        super().__init__(message)
        self.elliptic_curve = elliptic_curve


# -------------------------------------------------------------------------------------- providers

class Provider(abc.ABC):
    """What every provider has: a name, the library behind it, and its own known answers."""

    #: A short name for logs and the inventory.
    name: str = "unnamed"

    @abc.abstractmethod
    def library(self) -> Tuple[str, str]:
        """The library this provider calls, and its version."""

    @abc.abstractmethod
    def self_test(self) -> None:
        """Check the provider's own known answers. Raises SelfTestFailed on a wrong answer."""


class KemProvider(Provider):
    """A key-encapsulation mechanism, for ``key`` suites. P-384 ECDH is one: the KEM output is the
    other side's public point, and the shared secret is the x-coordinate ECDH yields."""

    @abc.abstractmethod
    def suites(self) -> FrozenSet[str]:
        """The names of the ``key`` suites this provider implements."""

    @abc.abstractmethod
    def keygen(self, suite, *, seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """A new key pair: (public, secret)."""

    @abc.abstractmethod
    def encapsulate(self, suite, public: bytes, *, entropy: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """(kem_output, shared_secret) for the holder of ``public``. The order is this interface's, for
        every library, whatever order the library returns them in."""

    @abc.abstractmethod
    def decapsulate(self, suite, secret: bytes, kem_output: bytes) -> bytes:
        """The shared secret ``kem_output`` carries to the holder of ``secret``."""

    @abc.abstractmethod
    def kem_output_length(self, suite) -> int:
        """How many bytes a KEM output of this suite is."""

    @abc.abstractmethod
    def check_public(self, suite, public: bytes) -> None:
        """Raise NotAKey unless ``public`` is a valid public key of the suite."""

    @abc.abstractmethod
    def public_from_pem(self, suite, pem: bytes) -> bytes:
        """The public key in a SubjectPublicKeyInfo PEM. Raises NotAKey, OtherKeyType or
        KeyAlgorithmUnsupported."""

    @abc.abstractmethod
    def public_to_pem(self, suite, public: bytes) -> bytes:
        """``public`` as a SubjectPublicKeyInfo PEM."""

    @abc.abstractmethod
    def secret_from_pem(self, suite, pem: bytes) -> bytes:
        """The secret key in an unencrypted private-key PEM."""

    @abc.abstractmethod
    def secret_to_pem(self, suite, secret: bytes) -> bytes:
        """``secret`` as an unencrypted PKCS#8 PEM."""


class WrapProvider(Provider):
    """Seals and opens wraps to a recipient's key, for wrap suites of one registry ``body``.

    ``body`` is "hpke" (one HPKE base-mode seal, where ``aad`` must be empty) or "kem-dem" (a KEM, then
    a key derivation and a cipher). What ``seal`` returns is the provider's whole output for one wrap;
    the code that stores wraps lays it out as its format says.
    """

    #: The registry ``body`` this provider implements.
    body: str = ""

    @abc.abstractmethod
    def suites(self) -> FrozenSet[str]:
        """The names of the wrap suites this provider implements."""

    @abc.abstractmethod
    def seal(self, suite, recipient_public: bytes, info: bytes, aad: bytes, plaintext: bytes, *,
             entropy: Optional[bytes] = None) -> bytes:
        """Seal ``plaintext`` to the holder of ``recipient_public``."""

    @abc.abstractmethod
    def open(self, suite, recipient_secret: bytes, info: bytes, aad: bytes, body: bytes) -> bytes:
        """The plaintext of ``body``. Raises OpenFailed on a failed tag; returns nothing partial."""


class KdfProvider(Provider):
    """Key derivation, by the algorithm a suite's ``kdf`` component names."""

    @abc.abstractmethod
    def algorithms(self) -> FrozenSet[str]:
        """The registry ``alg`` names this provider implements."""

    @abc.abstractmethod
    def derive(self, alg: str, ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
        """``length`` bytes derived from ``ikm``."""


class MacProvider(Provider):
    """Message authentication, by the algorithm a suite's ``mac`` component names."""

    @abc.abstractmethod
    def algorithms(self) -> FrozenSet[str]:
        """The registry ``alg`` names this provider implements."""

    @abc.abstractmethod
    def compute(self, alg: str, key: bytes, message: bytes) -> bytes:
        """The tag of ``message`` under ``key``."""


class AeadProvider(Provider):
    """Authenticated encryption, by the algorithm a suite's ``aead`` component names."""

    @abc.abstractmethod
    def algorithms(self) -> FrozenSet[str]:
        """The registry ``alg`` names this provider implements."""

    @abc.abstractmethod
    def seal(self, alg: str, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        """Ciphertext and tag."""

    @abc.abstractmethod
    def open(self, alg: str, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        """The plaintext. Raises OpenFailed on a failed tag."""


class SignatureProvider(Provider):
    """Signatures. The interface is fixed now; no server code signs or verifies through it yet."""

    @abc.abstractmethod
    def suites(self) -> FrozenSet[str]:
        """The names of the signature suites this provider implements."""

    @abc.abstractmethod
    def keygen(self, suite, *, seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """A new key pair: (public, secret)."""

    @abc.abstractmethod
    def sign(self, suite, secret: bytes, message: bytes) -> bytes:
        """A signature of ``message``."""

    @abc.abstractmethod
    def verify(self, suite, public: bytes, message: bytes, signature: bytes) -> bool:
        """True only for a valid signature of ``message`` by the holder of ``public``."""


class PasswordHashProvider(Provider):
    """Password hashing. The interface is fixed now; no server code hashes through it yet."""

    @abc.abstractmethod
    def suites(self) -> FrozenSet[str]:
        """The names of the password-hash suites this provider implements."""

    @abc.abstractmethod
    def hash(self, suite, password: bytes) -> str:
        """The stored form of ``password``."""

    @abc.abstractmethod
    def verify(self, suite, stored: str, password: bytes) -> bool:
        """True only when ``password`` is the one ``stored`` was made from."""
