"""The crypto providers: the one place the server's suite code reaches a crypto library.

Code that uses a registry suite (``app/core/crypto_suites.py``) asks ``PROVIDERS`` for it and calls what
comes back; it does not import a library. ``interfaces.py`` fixes what a provider offers, ``pyca.py``
implements today's algorithms over pyca's ``cryptography``, ``kem_dem.py`` builds the "kem-dem" wrap
body from those, and ``provider_set.py`` chooses the provider for a suite, drops a provider that fails
its known answers, and lets a second provider check the first. ``uses.py`` names the suite of each
place the server uses a provider.

``PROVIDERS`` is built when this package is imported, so every provider's self-test runs when the
application starts. ``report_at_startup`` says what passed.
"""

from __future__ import annotations

from app.core import crypto_suites
from app.core.crypto_providers.interfaces import (  # noqa: F401 -- the package's public names
    AeadProvider, KdfProvider, KemProvider, KeyAlgorithmUnsupported, KeyRefused, MacProvider, NotAKey,
    OpenFailed, OtherKeyType, PasswordHashProvider, ProviderError, ProviderMismatch, SelfTestFailed,
    SignatureProvider, UnsupportedSuite, WrapProvider,
)
from app.core.crypto_providers.kem_dem import KemDemWrap
from app.core.crypto_providers.provider_set import ProviderSet
from app.core.crypto_providers.pyca import PycaAead, PycaKdf, PycaKem, PycaMac


def default_set(registry=None) -> ProviderSet:
    """The providers this build uses: pyca's, with no shadow."""
    registry = registry if registry is not None else crypto_suites.REGISTRY
    kem, kdf, aead = PycaKem(), PycaKdf(), PycaAead()
    return ProviderSet(registry, kem=[kem], kdf=[kdf], mac=[PycaMac()], aead=[aead],
                       wrap=[KemDemWrap(kem, kdf, aead, registry)])


PROVIDERS = default_set()


def report_at_startup(log=print) -> None:
    """Say at start which providers passed their self-tests, and which failed and are not used. Never raises."""
    try:
        report = PROVIDERS.report()
        libraries = sorted({f"{p['library']} {p['version']}" for p in report["providers"]})
        if libraries:
            log("[OK] Crypto providers passed their known-answer self-tests: " + ", ".join(libraries))
        for d in report["dropped"]:
            log(f"⚠ The crypto provider {d['name']} failed its self-test ({d['error']}) and is not used; "
                "what only it implements is refused")
    except Exception:  # noqa: BLE001 -- a report must never stop the server starting
        pass
