"""Which provider answers for a suite, and the second provider that checks it.

Each family (KEM, wrap, KDF, MAC, AEAD) holds an ordered list of providers. Every provider runs its
own known answers when the set is built; one that fails is dropped, and a suite or algorithm only it
implemented is refused from then on (``UnsupportedSuite``): it fails closed, it never falls back to
something else. For each suite the first provider left that implements it is the primary; the next
one, if there is one, is the shadow.

With a shadow, ``cross_check`` decides how often it checks the primary: "always", "sample" (each
operation with a chance of one in ``sample_every``, drawn at random) or "off". A check runs the same
operation on both and needs the same answer, or the same kind of refusal from both:

  * decapsulating, opening a wrap or a ciphertext, deriving a key, computing a MAC, reading or
    writing a key: both run, and the answers must be equal;
  * encapsulating to a public key: both providers must accept the key; the encapsulation itself runs
    on the primary alone, so an encapsulation to someone else is not checked by the other provider;
  * sealing a wrap to one's own key (``own_secret``): the shadow must open what the primary sealed.

A disagreement raises ``ProviderMismatch``, counts it, and tells ``on_mismatch`` the operation, the
suite and the two providers, never a key, a secret or a plaintext. Neither answer is used.

The bound objects ``kem_for``, ``wrap_for``, ``kdf_for``, ``mac_for`` and ``aead_for`` return take the
same arguments as the provider methods in ``interfaces.py``, less the suite or algorithm they are bound
to.

Every operation either writes or reads. The writes (a KEM's ``keygen`` and ``encapsulate``, a wrap's and an
AEAD's ``seal``) are refused with ``UnsupportedSuite`` when the suite asked for, or the key suite a KEM resolves
it to, has a status under which this build writes nothing (``READ_ONLY_STATUSES``); reading under it goes on.
"""

from __future__ import annotations

import collections
import logging
import secrets
from typing import Callable, Optional

from app.core.crypto_providers.interfaces import ProviderMismatch, UnsupportedSuite

CROSS_CHECK_MODES = ("always", "sample", "off")
# The registry statuses under which this build reads a suite and writes nothing under it
# (docs/design/vault-crypto-suite-registry.md, section 5).
READ_ONLY_STATUSES = frozenset({"legacy-read-only", "disabled"})
FAMILIES = ("kem", "wrap", "kdf", "mac", "aead")

_log = logging.getLogger(__name__)


def _log_mismatch(event: dict) -> None:
    _log.error("crypto providers disagree: %s", event)


class ProviderSet:
    def __init__(self, registry, *, kem=(), wrap=(), kdf=(), mac=(), aead=(), cross_check: str = "always",
                 sample_every: int = 100, on_mismatch: Optional[Callable[[dict], None]] = None):
        if cross_check not in CROSS_CHECK_MODES:
            raise ValueError(f"cross_check is one of {', '.join(CROSS_CHECK_MODES)}")
        if isinstance(sample_every, bool) or not isinstance(sample_every, int) or sample_every < 1:
            raise ValueError("sample_every is a whole number of at least 1")
        self.registry = registry
        self.cross_check = cross_check
        self.sample_every = sample_every
        self.on_mismatch = on_mismatch or _log_mismatch
        self.mismatches = collections.Counter()
        # Which sampled operation is checked is drawn from the operating system's random source, so a caller
        # that counts operations cannot place one between two checks. A test may replace it.
        self._draw = secrets.randbelow
        dropped, self._families = [], {}
        for family, providers in zip(FAMILIES, (kem, wrap, kdf, mac, aead)):
            kept = []
            for provider in providers:
                try:
                    provider.self_test()
                except Exception as exc:  # noqa: BLE001 -- any failure drops the provider
                    dropped.append({"family": family, "name": provider.name, "error": type(exc).__name__})
                    continue
                kept.append(provider)
            self._families[family] = tuple(kept)
        self.dropped = tuple(dropped)

    # ----------------------------------------------------------------------------------- choosing

    def _pick(self, family: str, what: str, implements):
        found = [p for p in self._families[family] if implements(p)]
        if not found:
            raise UnsupportedSuite(f"no {family} provider that passed its self-test implements {what}")
        return found[0], (found[1] if len(found) > 1 else None)

    @staticmethod
    def _usable(suite) -> None:
        if not suite.usable:
            raise UnsupportedSuite(f"{suite.name} is reserved: nothing implements it")

    def kem_for(self, suite) -> "CheckedKem":
        """The KEM of a ``key`` suite, or of the key type a wrap or proof suite names."""
        self._usable(suite)
        asked = suite
        if suite.kind != "key":
            if suite.key_suite is None:
                raise UnsupportedSuite(f"{suite.name} names no key type")
            suite = self.registry.by_name(suite.key_suite)
            self._usable(suite)
        primary, shadow = self._pick("kem", suite.name, lambda p: suite.name in p.suites())
        return CheckedKem(self, suite, primary, shadow, written=(asked, suite))

    def wrap_for(self, suite) -> "CheckedWrap":
        """The seal and open of a wrap suite, by the registry ``body`` it names."""
        self._usable(suite)
        if suite.body is None:
            raise UnsupportedSuite(f"{suite.name} names no body")
        primary, shadow = self._pick(
            "wrap", f"{suite.name} ({suite.body})", lambda p: p.body == suite.body and suite.name in p.suites())
        return CheckedWrap(self, suite, primary, shadow, written=(suite,))

    def _component(self, family: str, role: str, suite):
        self._usable(suite)
        algs = [c.alg for c in suite.components if c.role == role]
        if len(algs) != 1:
            raise UnsupportedSuite(f"{suite.name} has no single {role} component")
        alg = algs[0]
        primary, shadow = self._pick(family, alg, lambda p: alg in p.algorithms())
        return alg, primary, shadow

    def kdf_for(self, suite) -> "CheckedKdf":
        return CheckedKdf(self, *self._component("kdf", "kdf", suite), written=(suite,))

    def mac_for(self, suite) -> "CheckedMac":
        return CheckedMac(self, *self._component("mac", "mac", suite), written=(suite,))

    def aead_for(self, suite) -> "CheckedAead":
        return CheckedAead(self, *self._component("aead", "aead", suite), written=(suite,))

    # ---------------------------------------------------------------------------------- checking

    def _checking(self) -> bool:
        if self.cross_check == "always":
            return True
        if self.cross_check == "off":
            return False
        return self._draw(self.sample_every) == 0

    def _mismatch(self, operation: str, name: str, primary, shadow):
        self.mismatches[(operation, name)] += 1
        event = {"operation": operation, "suite": name, "primary": primary.name, "shadow": shadow.name,
                 "count": self.mismatches[(operation, name)]}
        try:
            self.on_mismatch(event)
        except Exception:  # noqa: BLE001 -- a failed report must not hide the mismatch
            _log.exception("reporting a crypto provider mismatch failed")
        raise ProviderMismatch(f"the crypto providers {primary.name} and {shadow.name} disagree on "
                               f"{operation} for {name}")

    def _agree(self, operation: str, name: str, primary, shadow, run):
        """``run`` on the primary; when checking, on the shadow too, and the two must agree."""
        if shadow is None or not self._checking():
            return run(primary)
        first = second = first_error = second_error = None
        try:
            first = run(primary)
        except Exception as exc:  # noqa: BLE001 -- compared with the shadow's outcome below
            first_error = exc
        try:
            second = run(shadow)
        except Exception as exc:  # noqa: BLE001
            second_error = exc
        if first_error is not None and second_error is not None and type(first_error) is type(second_error):
            raise first_error
        if first_error is None and second_error is None and first == second:
            return first
        self._mismatch(operation, name, primary, shadow)

    # ---------------------------------------------------------------------------------- reporting

    def report(self) -> dict:
        """The providers in use and their libraries, those dropped at load, and the mismatches seen."""
        providers = []
        for family in FAMILIES:
            for p in self._families[family]:
                library, version = p.library()
                providers.append({"family": family, "name": p.name, "library": library, "version": version})
        return {
            "cross_check": self.cross_check,
            "providers": providers,
            "dropped": [dict(d) for d in self.dropped],
            "mismatches": {f"{op} {name}": n for (op, name), n in sorted(self.mismatches.items())},
        }


class _Bound:
    def __init__(self, owner: ProviderSet, bound, primary, shadow, *, written=()):
        self.owner, self.bound, self.primary, self.shadow = owner, bound, primary, shadow
        # The suites whose status decides whether this build may write through this object.
        self.written = tuple(written)

    def _write(self, operation: str) -> None:
        """Refuse a write under a suite this build only reads, before any provider runs."""
        for suite in self.written:
            if suite.status in READ_ONLY_STATUSES:
                raise UnsupportedSuite(f"{suite.name} is {suite.status}: this build reads it and writes nothing "
                                       f"under it ({operation})")

    @property
    def _name(self) -> str:
        return getattr(self.bound, "name", self.bound)

    def _agree(self, operation: str, run):
        return self.owner._agree(operation, self._name, self.primary, self.shadow, run)


class CheckedKem(_Bound):
    def keygen(self, *, seed=None):
        self._write("keygen")
        public, secret = self.primary.keygen(self.bound, seed=seed)
        if self.shadow is not None:
            self._agree("keygen", lambda p: p.check_public(self.bound, public))
        return public, secret

    def encapsulate(self, public: bytes, *, entropy=None):
        self._write("encapsulate")
        if self.shadow is not None:
            self._agree("encapsulate", lambda p: p.check_public(self.bound, public))
        return self.primary.encapsulate(self.bound, public, entropy=entropy)

    def decapsulate(self, secret: bytes, kem_output: bytes) -> bytes:
        return self._agree("decapsulate", lambda p: p.decapsulate(self.bound, secret, kem_output))

    def kem_output_length(self) -> int:
        return self.primary.kem_output_length(self.bound)

    def check_public(self, public: bytes) -> None:
        return self._agree("check_public", lambda p: p.check_public(self.bound, public))

    def public_from_pem(self, pem: bytes) -> bytes:
        return self._agree("public_from_pem", lambda p: p.public_from_pem(self.bound, pem))

    def public_to_pem(self, public: bytes) -> bytes:
        return self._agree("public_to_pem", lambda p: p.public_to_pem(self.bound, public))

    def secret_from_pem(self, pem: bytes) -> bytes:
        return self._agree("secret_from_pem", lambda p: p.secret_from_pem(self.bound, pem))

    def secret_to_pem(self, secret: bytes) -> bytes:
        return self._agree("secret_to_pem", lambda p: p.secret_to_pem(self.bound, secret))


class CheckedWrap(_Bound):
    def seal(self, recipient_public: bytes, info: bytes, aad: bytes, plaintext: bytes, *, entropy=None,
             own_secret: Optional[bytes] = None) -> bytes:
        """``own_secret``: the recipient's secret key, when the sealer holds it (a wrap to oneself)."""
        self._write("seal")
        body = self.primary.seal(self.bound, recipient_public, info, aad, plaintext, entropy=entropy)
        if own_secret is not None and self.shadow is not None:
            self._agree("seal", lambda p: plaintext if p is self.primary
                        else p.open(self.bound, own_secret, info, aad, body))
        return body

    def open(self, recipient_secret: bytes, info: bytes, aad: bytes, body: bytes) -> bytes:
        return self._agree("open", lambda p: p.open(self.bound, recipient_secret, info, aad, body))


class CheckedKdf(_Bound):
    def derive(self, ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
        return self._agree("derive", lambda p: p.derive(self.bound, ikm, salt=salt, info=info, length=length))


class CheckedMac(_Bound):
    def compute(self, key: bytes, message: bytes) -> bytes:
        return self._agree("compute", lambda p: p.compute(self.bound, key, message))


class CheckedAead(_Bound):
    def seal(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        self._write("seal")
        return self._agree("seal", lambda p: p.seal(self.bound, key, nonce, plaintext, aad))

    def open(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        return self._agree("open", lambda p: p.open(self.bound, key, nonce, ciphertext, aad))
