"""A second implementation of the hash-based algorithms the crypto providers run, for tests only.

``tests/test_crypto_provider_conformance.py`` checks the answers of the server's and the browser's
providers on random inputs against this module. It takes the hashes from the standard library,
``hashlib``'s SHA-256 and SHA-384, and builds the rest on them in its own code, from the specifications:

* HMAC as RFC 2104 writes it (the key hashed when longer than a block, padded, the inner and
  the outer hash), not through the ``hmac`` module;
* HKDF as RFC 5869 writes it (extract, then expand block by block);
* PBKDF2-HMAC-SHA256 as RFC 8018 writes it (each block the XOR of its iterated MACs), not through
  ``hashlib.pbkdf2_hmac``.

So it is a second code path for each construction, not a second hash: on most builds ``hashlib`` and the
providers reach the same library's SHA-2, which the published answers check.

``answer(alg, inputs)`` computes an answer; ``agrees(alg, inputs, output)`` says whether ``output`` is
that answer, comparing in constant time. Algorithms are named as the suite registry
(``docs/crypto-suites.json``) names them, and ``inputs`` holds bytes by name, with whole numbers for
an iteration count and an output length:

* ``SHA-256``, ``SHA-384``: ``message``;
* ``HMAC-SHA256``, ``HMAC-SHA384``: ``key``, ``message``;
* ``HKDF-SHA256``, ``HKDF-SHA384``: ``ikm``, ``salt``, ``info``, ``length``;
* ``PBKDF2-HMAC-SHA256``: ``password``, ``salt``, ``iterations``, ``length``.

This module imports no DockVault code.
"""

from __future__ import annotations

import hashlib
import hmac

#: Each hash's block and digest, in bytes.
SIZES = {"sha256": (64, 32), "sha384": (128, 48)}


def sha256(message: bytes) -> bytes:
    return hashlib.sha256(message).digest()


def sha384(message: bytes) -> bytes:
    return hashlib.sha384(message).digest()


def _hmac(name: str, key: bytes, message: bytes) -> bytes:
    """RFC 2104."""
    digest = {"sha256": sha256, "sha384": sha384}[name]
    block, _ = SIZES[name]
    if len(key) > block:
        key = digest(key)
    key = key.ljust(block, b"\x00")
    inner = digest(bytes(b ^ 0x36 for b in key) + message)
    return digest(bytes(b ^ 0x5C for b in key) + inner)


def _hkdf(name: str, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869. An empty salt is a salt of zeros, as section 2.2 says."""
    _, size = SIZES[name]
    if not 0 < length <= 255 * size:
        raise ValueError(f"HKDF with {name} gives 1 to {255 * size} bytes")
    prk = _hmac(name, salt or bytes(size), ikm)
    out, block = b"", b""
    for counter in range(1, -(-length // size) + 1):
        block = _hmac(name, prk, block + info + bytes([counter]))
        out += block
    return out[:length]


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return _hmac("sha256", key, message)


def pbkdf2_hmac_sha256(password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    """RFC 8018, section 5.2."""
    if iterations < 1 or length < 1:
        raise ValueError("PBKDF2 needs at least one iteration and one byte")
    size = SIZES["sha256"][1]
    out = b""
    for index in range(1, -(-length // size) + 1):
        mac = hmac_sha256(password, salt + index.to_bytes(4, "big"))
        block = int.from_bytes(mac, "big")
        for _ in range(iterations - 1):
            mac = hmac_sha256(password, mac)
            block ^= int.from_bytes(mac, "big")
        out += block.to_bytes(size, "big")
    return out[:length]


_ANSWERS = {
    "SHA-256": lambda i: sha256(i["message"]),
    "HMAC-SHA256": lambda i: hmac_sha256(i["key"], i["message"]),
    "HKDF-SHA256": lambda i: _hkdf("sha256", i["ikm"], i["salt"], i["info"], i["length"]),
    "PBKDF2-HMAC-SHA256": lambda i: pbkdf2_hmac_sha256(i["password"], i["salt"], i["iterations"], i["length"]),
    "SHA-384": lambda i: sha384(i["message"]),
    "HMAC-SHA384": lambda i: _hmac("sha384", i["key"], i["message"]),
    "HKDF-SHA384": lambda i: _hkdf("sha384", i["ikm"], i["salt"], i["info"], i["length"]),
}
_INPUTS = {
    "SHA-256": ("message",),
    "HMAC-SHA256": ("key", "message"),
    "HKDF-SHA256": ("ikm", "salt", "info", "length"),
    "PBKDF2-HMAC-SHA256": ("password", "salt", "iterations", "length"),
    "SHA-384": ("message",),
    "HMAC-SHA384": ("key", "message"),
    "HKDF-SHA384": ("ikm", "salt", "info", "length"),
}

#: The registry algorithms this lane computes.
ALGORITHMS = tuple(_ANSWERS)


def answer(alg: str, inputs: dict) -> bytes:
    """The answer to ``inputs`` under ``alg``. Raises KeyError for an algorithm this lane does not have,
    and ValueError for inputs that are not exactly the ones ``alg`` takes."""
    if set(inputs) != set(_INPUTS[alg]):
        raise ValueError(f"{alg} takes {', '.join(_INPUTS[alg])}, not {', '.join(sorted(inputs))}")
    return _ANSWERS[alg](inputs)


def agrees(alg: str, inputs: dict, output) -> bool:
    """True only when ``output`` is, byte for byte, this lane's answer to ``inputs`` under ``alg``."""
    if not isinstance(output, (bytes, bytearray)):
        return False
    return hmac.compare_digest(answer(alg, inputs), bytes(output))
