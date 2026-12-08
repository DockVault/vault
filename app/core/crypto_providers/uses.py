"""The registry suite of each place the server uses a provider.

A use names its suite here, once, and asks ``PROVIDERS`` for that suite's providers when it runs; suite
names stay in the registry and in this package.
"""

from __future__ import annotations

from app.core.crypto_suites import REGISTRY

# The proof a client gives that it holds the private key of the public key it registers (ecc_pop).
REGISTRATION_PROOF = REGISTRY.by_name("dv-proof-registration-v1")
