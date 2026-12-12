"""Write the frozen vectors of the sealed secret under AES-256-GCM, version 1.

``docs/design/vault-sealed-secret-v1.md`` defines the format; ``tests/sealed_secret_reference.py`` is that document
written as code. This script makes the two vector files of ``tests/fixtures/crypto/sealed-secret-v1/`` and their
manifest from fixed public inputs, through the reference only, so a vector is never written by hand.

Regenerate only for a change that is meant to change the vectors, and change the document first:
``python tests/sealed_secret_vectors.py --write``. ``tests/test_sealed_secret_v1.py`` checks that the files are
what this script writes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "sealed-secret-v1"
VECTORS = "sealed-secret-v1.json"
REFUSALS = "sealed-secret-v1-refusals.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
FORMAT = "sealed secret, AES-256-GCM, version 1"
SPEC = "docs/design/vault-sealed-secret-v1.md"
SOURCE = "tests/sealed_secret_reference.py"

# Public test material: no deployment holds either key.
KEY = base64.b64encode(bytes(range(32))).decode("ascii")
OTHER_KEY = base64.b64encode(bytes(range(32, 64))).decode("ascii")
FERNET_TIME = 1767225600                 # 2026-01-01T00:00:00Z
FERNET_IV = bytes(range(16))


def _ref():
    sys.path.insert(0, str(ROOT / "tests"))
    import sealed_secret_reference
    return sealed_secret_reference


def _nonce(byte: int) -> bytes:
    return bytes([byte]) * 12


# The values that open: (name, deployment key, key version, purpose, nonce, plaintext). The plaintext of the last
# is written as a repeat.
OPENING = (
    ("example", KEY, 1, "mail-relay-password", bytes(range(12)), "DOCKVAULT-TEST-ONLY-SMTP"),
    ("second-factor seed", KEY, 1, "second-factor-seed", _nonce(0x10), "JBSWY3DPEHPK3PXP"),
    ("key canary", KEY, 1, "key-canary", _nonce(0x20), "dockvault-encryption-key-canary-v1"),
    ("provider client secret", KEY, 1, "sso-client-secret", _nonce(0x30), "DOCKVAULT-TEST-ONLY-CLIENT-SECRET"),
    ("provider ID token", KEY, 1, "sso-id-token", _nonce(0x40), "DOCKVAULT-TEST-ONLY-ID-TOKEN"),
    ("registration challenge key", KEY, 1, "registration-challenge-key", _nonce(0x50),
     "DOCKVAULT-TEST-ONLY-ONE-TIME-KEY-1"),
    ("key-update challenge key", KEY, 1, "key-update-challenge-key", _nonce(0x60),
     "DOCKVAULT-TEST-ONLY-ONE-TIME-KEY-2"),
    ("key-proof challenge key", KEY, 1, "key-proof-challenge-key", _nonce(0x70),
     "DOCKVAULT-TEST-ONLY-ONE-TIME-KEY-3"),
    ("text beyond ASCII", KEY, 1, "mail-relay-password", _nonce(0x80), "pässwörd-日本-\U0001f511"),
    ("the shortest secret", KEY, 1, "mail-relay-password", _nonce(0x90), "x"),
    ("key version 2", OTHER_KEY, 2, "mail-relay-password", _nonce(0xa0), "DOCKVAULT-TEST-ONLY-SMTP"),
    ("key version 2, same key text", KEY, 2, "mail-relay-password", _nonce(0xb0), "DOCKVAULT-TEST-ONLY-SMTP"),
    ("the highest key version", KEY, 65535, "mail-relay-password", _nonce(0xc0), "DOCKVAULT-TEST-ONLY-SMTP"),
)
LONGEST = ("the longest secret", KEY, 1, "sso-id-token", _nonce(0xee), ("x", 65536))


def _opening_case(ref, name, key, version, purpose, nonce, plaintext) -> dict:
    case = {"name": name, "deployment_key": key, "key_version": version, "purpose": purpose,
            "nonce_hex": nonce.hex()}
    if isinstance(plaintext, tuple):
        case["plaintext_repeat"] = {"text": plaintext[0], "count": plaintext[1]}
        text = plaintext[0] * plaintext[1]
    else:
        case["plaintext"] = text = plaintext
    case["derived_key_hex"] = ref.derive_key(key, version).hex()
    case["aad"] = ref.associated_data(version, purpose).decode("ascii")
    sealed = ref.seal(key, version, purpose, text, nonce)
    if isinstance(plaintext, tuple):
        case["sealed_length"] = len(sealed)
        case["sealed_sha256"] = hashlib.sha256(sealed.encode("ascii")).hexdigest()
    else:
        case["sealed"] = sealed
    return case


def opening_cases(ref) -> list:
    return [_opening_case(ref, *row) for row in (*OPENING, LONGEST)]


def _raw_seal(ref, key, version, purpose, nonce, data: bytes) -> str:
    """A seal of bytes the reference's writer refuses to seal (nothing, or bytes that are not UTF-8)."""
    sealed = AESGCM(ref.derive_key(key, version)).encrypt(nonce, data, ref.associated_data(version, purpose))
    return ref.header(version) + ref.b64url(nonce + sealed)


def _body_bytes(ref, sealed: str) -> bytes:
    body = sealed.split(":", 2)[2]
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def _changed(raw: bytes, index: int) -> bytes:
    out = bytearray(raw)
    out[index] ^= 0x01
    return bytes(out)


def refusal_cases(ref, opening: list) -> list:
    by_name = {c["name"]: c for c in opening}
    example = by_name["example"]["sealed"]
    purpose = by_name["example"]["purpose"]
    header = ref.header(1)
    body = example[len(header):]
    raw = _body_bytes(ref, example)

    def case(name, text, outcome, step=None, case_purpose=purpose, **extra):
        out = {"name": name, "purpose": case_purpose, "text": text, "outcome": outcome}
        if step is not None:
            out["step"] = step
        out.update(extra)
        return out

    def relabelled(sealed: str) -> str:
        return header + sealed.split(":", 2)[2]

    fernet = Fernet(KEY.encode("ascii"))._encrypt_from_parts(b"DV-TEST-FERNET", FERNET_TIME, FERNET_IV)
    cases = [
        case("format version 2", "dvss2:" + example[len("dvss1:"):], "unsupported", "format-version"),
        case("format version 10", "dvss10:" + example[len("dvss1:"):], "unsupported", "format-version"),
        case("format version 1 written as 01", "dvss01:" + example[len("dvss1:"):], "unsupported",
             "format-version"),
        case("a key version this reader does not hold", by_name["key version 2"]["sealed"], "unsupported",
             "key-version"),
        case("the highest key version, not held", by_name["the highest key version"]["sealed"], "unsupported",
             "key-version"),
        case("a changed nonce byte", header + ref.b64url(_changed(raw, 0)), "invalid", "authentication"),
        case("a changed ciphertext byte", header + ref.b64url(_changed(raw, ref.NONCE_BYTES)), "invalid",
             "authentication"),
        case("a changed tag byte", header + ref.b64url(_changed(raw, len(raw) - 1)), "invalid", "authentication"),
        case("sealed for another purpose", example, "invalid", "authentication", case_purpose="sso-client-secret"),
        case("sealed for the ID token, read as the client secret", by_name["provider ID token"]["sealed"],
             "invalid", "authentication", case_purpose="sso-client-secret"),
        case("a key version 2 body relabelled as key version 1", relabelled(by_name["key version 2"]["sealed"]),
             "invalid", "authentication"),
        case("the same key text under key version 2, relabelled as 1",
             relabelled(by_name["key version 2, same key text"]["sealed"]), "invalid", "authentication"),
        case("a seal of nothing", _raw_seal(ref, KEY, 1, purpose, bytes(12), b""), "invalid", "body-length"),
        case("the body cut by one byte", header + ref.b64url(raw[:-1]), "invalid", "authentication"),
        case("the body cut to nonce and tag length less one",
             header + ref.b64url(raw[:ref.NONCE_BYTES + ref.TAG_BYTES - 1]), "invalid", "body-length"),
        case("opens to bytes that are not UTF-8", _raw_seal(ref, KEY, 1, purpose, _nonce(0x5a), b"\xff\xfe"),
             "invalid", "text"),
        case("the body cut by one character", example[:-1], "invalid", "body-encoding"),
        case("padding written", example + "==", "invalid", "body-encoding"),
        case("the standard base64 alphabet", example.replace("-", "+").replace("_", "/"), "invalid",
             "body-encoding"),
        case("a body not in its canonical form", example[:-1] + "v", "invalid", "body-encoding"),
        case("a line break after the body", example + "\n", "invalid", "body-encoding"),
        case("a space in the body", example[:len(header) + 10] + " " + example[len(header) + 10:], "invalid",
             "body-encoding"),
        case("no body", header, "invalid", "body-encoding"),
        case("key version 0", "dvss1:k0:" + body, "invalid", "key-version-field"),
        case("key version 1 written as 01", "dvss1:k01:" + body, "invalid", "key-version-field"),
        case("key version 65536", "dvss1:k65536:" + body, "invalid", "key-version-field"),
        case("key version 100000", "dvss1:k100000:" + body, "invalid", "key-version-field"),
        case("the key-version mark in capitals", "dvss1:K1:" + body, "invalid", "key-version-field"),
        case("no key-version mark", "dvss1:1:" + body, "invalid", "key-version-field"),
        case("no colon after the key version", "dvss1:k1", "invalid", "key-version-field"),
        case("legacy plaintext that begins like this format", "dvss1:my-old-password", "invalid",
             "key-version-field"),
        case("a Fernet token under the same deployment key", fernet.decode("ascii"), "other",
             fernet_plaintext="DV-TEST-FERNET"),
        case("legacy plaintext", "DOCKVAULT-TEST-ONLY-LEGACY", "other"),
        case("a Fernet token for a purpose whose older readings are retired", fernet.decode("ascii"), "invalid",
             ref.RETIRED_STEP, case_purpose="sso-client-secret", retired=["sso-client-secret"]),
        case("legacy plaintext for a purpose whose older readings are retired", "DOCKVAULT-TEST-ONLY-LEGACY",
             "invalid", ref.RETIRED_STEP, retired=["mail-relay-password"]),
        case("a Fernet token where only another purpose is retired", fernet.decode("ascii"), "other",
             case_purpose="sso-client-secret", retired=["mail-relay-password", "second-factor-seed"]),
        case("the family name alone", "dvss", "other"),
        case("no colon after the format version", "dvss1", "other"),
        case("no format version", "dvss:k1:" + body, "other"),
        case("the family name in capitals", "DVSS1:k1:" + body, "other"),
        case("a space before the family name", " " + example, "other"),
        case("a digit of another script", "dvss١:k1:" + body, "other"),
    ]
    longest_header = len(ref.header(1))
    cases.append({"name": "one character longer than the format allows", "purpose": purpose,
                  "text_repeat": {"prefix": header, "text": "A", "count": ref.max_sealed_chars() - longest_header + 1},
                  "outcome": "invalid", "step": "too-long"})
    cases.append({"name": "the longest body the format allows, not a seal", "purpose": purpose,
                  "text_repeat": {"prefix": header, "text": "A", "count": ref.body_chars(ref.MAX_PLAINTEXT_BYTES)},
                  "outcome": "invalid", "step": "authentication"})
    return cases


def _head(fixture_id: str) -> dict:
    return {"schema": SCHEMA, "test_only": True, "notice": NOTICE, "format": FORMAT, "spec": SPEC,
            "fixture_id": fixture_id, "source_paths": [SOURCE]}


def documents() -> dict:
    """The two vector files, by file name, as the text each holds."""
    ref = _ref()
    opening = opening_cases(ref)
    files = {
        VECTORS: {**_head(VECTORS[:-len(".json")]), "cases": opening},
        REFUSALS: {**_head(REFUSALS[:-len(".json")]), "held_key_versions": {"1": KEY},
                   "cases": refusal_cases(ref, opening)},
    }
    return {name: json.dumps(doc, indent=2, ensure_ascii=True) + "\n" for name, doc in files.items()}


def manifest(texts: dict) -> str:
    doc = {"schema": "dockvault-crypto-manifest-v1", "test_only": True, "notice": NOTICE, "format": FORMAT,
           "vectors": [{"path": name, "sha256": hashlib.sha256(texts[name].encode("ascii")).hexdigest()}
                       for name in (VECTORS, REFUSALS)]}
    return json.dumps(doc, indent=2) + "\n"


def _write() -> None:
    texts = documents()
    for name, text in texts.items():
        (FIXTURE_DIR / name).write_bytes(text.encode("ascii"))
    (FIXTURE_DIR / "manifest.json").write_bytes(manifest(texts).encode("ascii"))


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: python tests/sealed_secret_vectors.py --write")
    _write()
