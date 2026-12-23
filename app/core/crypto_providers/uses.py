"""The registry suite of each place the server uses a provider.

A use names its suite here, once, and asks ``PROVIDERS`` for that suite's providers when it runs; suite
names stay in the registry and in this package.
"""

from __future__ import annotations

from app.core.crypto_suites import REGISTRY

# The proof a client gives that it holds the private key of the public key it registers (ecc_pop).
REGISTRATION_PROOF = REGISTRY.by_name("dv-proof-registration-v1")
# The proof that the holder of the registered key replaces the stored private-key envelope (ecc_update_pop).
KEY_UPDATE_PROOF = REGISTRY.by_name("dv-proof-key-update-v1")
# The proof of holding the keys a change to a zero-knowledge vault's keys names (zk_key_proof).
KEY_CHANGE_PROOF = REGISTRY.by_name("dv-proof-key-change-v1")
# A short reversible secret the server seals at rest under AES-256-GCM (security.decrypt_secret reads it).
SEALED_SECRET = REGISTRY.by_name("dv-sealed-secret-aes256gcm-v1")

# Suites the registry allows, because this build reads them or can work them out, and no writer of it uses yet, in the
# browser or here. The change that ships a writer takes its suite out of here (crypto_policy offers none of them).
NOT_WRITTEN = (REGISTRY.by_name("dv-envelope-v1"), SEALED_SECRET, REGISTRY.by_name("dv-fingerprint-sha384"),
               # The labels of a member row with no version-2 wrap: no writer of this build makes such a row.
               REGISTRY.by_name("dv-wrap-direct-none-label"), REGISTRY.by_name("dv-wrap-teampriv-none-label"),
               REGISTRY.by_name("dv-wrap-index-none-label"))
