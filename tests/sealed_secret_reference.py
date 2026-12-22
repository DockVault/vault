"""A test-only reference for the sealed secret under AES-256-GCM, version 1.

``docs/design/vault-sealed-secret-v1.md`` defines the format. This module is that document written as code, so the
vectors in ``tests/fixtures/crypto/sealed-secret-v1/`` can be made and checked without the application. It imports
no DockVault code, and nothing in ``app/`` imports it: no build writes this format yet, and the reader the server
will carry is held to the same vectors.

The key derivation runs on the standard library's ``hmac`` (RFC 5869 written out), so it is a second implementation
beside the HKDF the server uses; AES-256-GCM comes from pyca's ``cryptography``.

Every name here follows the document's sections: the purposes and their rows (2), the text layout (3), the key
(4), the associated data (5), the nonce (6), the sizes (7) and the reading order (8).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


SUITE_ID = "0x0812"
SUITE_NAME = "dv-sealed-secret-aes256gcm-v1"

# 3. The text layout.
FAMILY = "dvss"
FORMAT_VERSION = 1
LABEL = "dvss1:"
KEY_VERSION_MARK = "k"
MIN_KEY_VERSION = 1
MAX_KEY_VERSION = 65535

# 4. The key.
HKDF_SALT = b"dockvault-sealed-secret-v1"
HKDF_INFO_PREFIX = b"dockvault-sealed-secret-key:"
KEY_BYTES = 32

# 6 and 7. The nonce, the tag and the sizes.
NONCE_BYTES = 12
TAG_BYTES = 16
MIN_PLAINTEXT_BYTES = 1
MAX_PLAINTEXT_BYTES = 65536

# 5. One purpose for each kind of secret, in the order of the document's table.
PURPOSES = (
    "mail-relay-password",
    "second-factor-seed",
    "key-canary",
    "sso-client-secret",
    "sso-id-token",
    "registration-challenge-key",
    "key-update-challenge-key",
    "key-proof-challenge-key",
    "account-challenge-key",
    "account-challenge",
    "call-media-secret",
)
# 2 and 5. The purposes that bind no row: the ID token moves verbatim between rows. Every other purpose binds the
# row identifier of its place.
UNBOUND_PURPOSES = ("sso-id-token",)

# 8. What a stored value is to the reader, before it is opened; then the steps that read a value of this family,
# in order, and the two refusals.
THIS_FORMAT = "this-format"
OTHER = "other"
STEPS = (
    "format-version",
    "too-long",
    "key-version-field",
    "key-version",
    "body-encoding",
    "body-length",
    "authentication",
    "text",
)
UNSUPPORTED_STEPS = ("format-version", "key-version")
# 8, step 3 and 11.1: a value that is not of this family, for a purpose whose older readings are retired.
RETIRED_STEP = "retired"

# Only ASCII digits: Python's \d would also match the digits of other scripts.
_FAMILY = re.compile(r"dvss([0-9]+):")
_KEY_VERSION = re.compile(r"k([1-9][0-9]{0,4}):")
PURPOSE_GRAMMAR = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
ROW_GRAMMAR = re.compile(r"[a-z0-9_-]{1,64}")
_BODY = re.compile(r"[A-Za-z0-9_-]+")


class Unsupported(ValueError):
    """The value is of this family, but names a format version or a key version the reader does not hold.

    The answer is "update DockVault, or restore the key that version names"; never the stored text."""

    def __init__(self, step: str, message: str):
        super().__init__(message)
        self.step = step


class Invalid(ValueError):
    """The value is of format version 1 under a key version the reader holds, and it does not open: malformed,
    too long, tampered, sealed for another purpose, or sealed under another key. Never the stored text."""

    def __init__(self, step: str, message: str):
        super().__init__(message)
        self.step = step


def b64url(data: bytes) -> str:
    """Base64url (RFC 4648 section 5) without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    if not _BODY.fullmatch(text) or len(text) % 4 == 1:
        raise Invalid("body-encoding", "the body is not base64url without padding")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url(raw) != text:
        raise Invalid("body-encoding", "the body is not written in its one canonical form")
    return raw


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF with SHA-256 (RFC 5869): extract, then expand."""
    if not 0 < length <= 255 * hashlib.sha256().digest_size:
        raise ValueError("HKDF-SHA256 gives 1 to 8160 bytes")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _key_version(key_version: int) -> int:
    if isinstance(key_version, bool) or not isinstance(key_version, int):
        raise TypeError("a key version is a whole number")
    if not MIN_KEY_VERSION <= key_version <= MAX_KEY_VERSION:
        raise ValueError(f"a key version is {MIN_KEY_VERSION} to {MAX_KEY_VERSION}")
    return key_version


def _purpose(purpose: str) -> str:
    if purpose not in PURPOSES:
        raise ValueError(f"{purpose!r} is not a purpose of this format")
    return purpose


def binds_row(purpose: str) -> bool:
    """Whether the associated data of ``purpose`` carries the row identifier of the place (section 5)."""
    return _purpose(purpose) not in UNBOUND_PURPOSES


def _row(purpose: str, row) -> Optional[str]:
    """The row a value of ``purpose`` is bound to: a row identifier written as section 5 says for a purpose that
    binds one, and None for one that does not. Anything else is the caller's mistake, refused before any reading."""
    if not binds_row(purpose):
        if row is not None:
            raise TypeError(f"{purpose!r} binds no row")
        return None
    if not isinstance(row, str) or not ROW_GRAMMAR.fullmatch(row):
        raise TypeError(f"{purpose!r} is bound to a row: 1 to 64 lowercase letters, digits, hyphens or underscores")
    return row


def header(key_version: int) -> str:
    """The text before the body: the label, the key-version field and its colon."""
    return f"{LABEL}{KEY_VERSION_MARK}{_key_version(key_version)}:"


def hkdf_info(key_version: int) -> bytes:
    return HKDF_INFO_PREFIX + str(_key_version(key_version)).encode("ascii")


def derive_key(deployment_key: str, key_version: int) -> bytes:
    """The AES-256-GCM key of one key version: HKDF-SHA256 over the deployment key's text, as UTF-8 bytes."""
    if not isinstance(deployment_key, str) or not deployment_key:
        raise ValueError("a deployment key is non-empty text")
    return hkdf_sha256(deployment_key.encode("utf-8"), salt=HKDF_SALT, info=hkdf_info(key_version),
                       length=KEY_BYTES)


def associated_data(key_version: int, purpose: str, row: Optional[str] = None) -> bytes:
    """The header exactly as written, then the purpose, then a colon and the row for a purpose that binds one, as
    ASCII."""
    row = _row(purpose, row)
    tail = "" if row is None else ":" + row
    return (header(key_version) + purpose + tail).encode("ascii")


def body_bytes(plaintext_bytes: int) -> int:
    """How many bytes the body of a plaintext of this many bytes holds: the nonce, the ciphertext and the tag."""
    return NONCE_BYTES + plaintext_bytes + TAG_BYTES


def body_chars(plaintext_bytes: int) -> int:
    """How many base64url characters the body of a plaintext of this many bytes takes."""
    return -(-4 * body_bytes(plaintext_bytes) // 3)


def max_sealed_chars() -> int:
    """The longest text the format allows: the longest header, then the body of the largest plaintext."""
    return len(header(MAX_KEY_VERSION)) + body_chars(MAX_PLAINTEXT_BYTES)


def seal(deployment_key: str, key_version: int, purpose: str, plaintext: str, nonce: bytes,
         row: Optional[str] = None) -> str:
    """Seal ``plaintext`` (text, sealed as its UTF-8 bytes) for ``purpose`` and, where it binds one, ``row``,
    under the given nonce. Test-only: a writer draws the nonce at random for every seal."""
    _row(purpose, row)
    if not isinstance(plaintext, str):
        raise TypeError("a sealed secret is text")
    data = plaintext.encode("utf-8")
    if not MIN_PLAINTEXT_BYTES <= len(data) <= MAX_PLAINTEXT_BYTES:
        raise ValueError(f"a sealed secret is {MIN_PLAINTEXT_BYTES} to {MAX_PLAINTEXT_BYTES} bytes")
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_BYTES:
        raise ValueError(f"the nonce is {NONCE_BYTES} bytes")
    sealed = AESGCM(derive_key(deployment_key, key_version)).encrypt(
        nonce, data, associated_data(key_version, purpose, row))
    return header(key_version) + b64url(nonce + sealed)


def classify(value) -> str:
    """Whether a stored value is of this family (so the reader reads it as this format, whatever happens) or
    something else (a Fernet token, or a legacy plaintext value, which the reader leaves to the older steps)."""
    return THIS_FORMAT if isinstance(value, str) and _FAMILY.match(value) else OTHER


def older_reading(purpose: str, value, retired=()) -> None:
    """Step 3 of the reading order, for a value that is not of this family: raises Invalid at the step
    ``retired`` when ``purpose`` is among the ``retired`` purposes of the deployment's marker (section 11.1), and
    otherwise returns, leaving the value to the older steps (a Fernet token, then legacy plaintext). ``retired``
    is the marker as the reader takes it: the file on the keys volume, with any purpose its database copy adds
    (where the two disagree, the retired side). An empty value is answered by step 1 and never reaches this step;
    a value of this family is read by ``open_sealed``."""
    _purpose(purpose)
    for name in retired:
        _purpose(name)
    if not isinstance(value, str) or not value or classify(value) != OTHER:
        raise ValueError("step 3 reads only a non-empty value that is not of this format")
    if purpose in retired:
        raise Invalid(RETIRED_STEP, "the older readings of this purpose are retired")


def open_sealed(keys: dict, purpose: str, value: str, row: Optional[str] = None) -> str:
    """Open a value of this family for ``purpose`` and, where it binds one, the ``row`` of the place it is read
    from, with ``keys`` the deployment key of each key version held.

    Raises Unsupported or Invalid, each with the step of the document's section 8 that refused. A value that is
    not of this family raises ValueError: the caller asks ``classify`` first."""
    _row(purpose, row)
    family: Optional[re.Match] = _FAMILY.match(value) if isinstance(value, str) else None
    if family is None:
        raise ValueError("not a value of this format")
    if family.group(1) != str(FORMAT_VERSION):
        raise Unsupported("format-version", "sealed in a format version this reader does not know")
    if len(value) > max_sealed_chars():
        raise Invalid("too-long", "longer than the format allows")
    rest = value[family.end():]
    field = _KEY_VERSION.match(rest)
    if field is None or int(field.group(1)) > MAX_KEY_VERSION:
        raise Invalid("key-version-field", "the key-version field is not written as the format writes it")
    key_version = int(field.group(1))
    if key_version not in keys:
        raise Unsupported("key-version", "sealed under a key version this reader does not hold")
    raw = _b64url_decode(rest[field.end():])
    if not body_bytes(MIN_PLAINTEXT_BYTES) <= len(raw) <= body_bytes(MAX_PLAINTEXT_BYTES):
        raise Invalid("body-length", "the body is shorter or longer than the format allows")
    try:
        data = AESGCM(derive_key(keys[key_version], key_version)).decrypt(
            raw[:NONCE_BYTES], raw[NONCE_BYTES:], associated_data(key_version, purpose, row))
    except InvalidTag:
        raise Invalid("authentication", "does not open under this key version for this purpose") from None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("text", "opens to bytes that are not UTF-8 text") from None
