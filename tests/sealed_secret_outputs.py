"""What the server's sealed-secret functions write and answer, as data, so that a later reader can be held to it.

``app/core/security.py`` seals a short reversible secret (a mail relay password, an authenticator seed, a sign-in
provider's client secret, an ID token, the one-time key of a challenge) with ``encrypt_secret``, and reads it back
with ``decrypt_secret`` (which answers a value that is not a Fernet token as the secret itself: a credential stored
before at-rest sealing) or ``decrypt_secret_strict`` (which refuses such a value).

``capture()`` runs those three functions over fixed public inputs under a fixed deployment key:

* the writer, with the time and IV of each Fernet token it writes held to fixed values (``HeldFernet``), so each
  token it writes is fixed byte for byte;
* both readers, over Fernet tokens (good, changed, truncated, under another key, with text around them) and
  over values that are not Fernet tokens (empty, legacy plaintext, and texts that come close to the
  AES-256-GCM sealed-secret format of ``docs/design/vault-sealed-secret-v1.md`` without being of it).

The file ``tests/fixtures/crypto/sealed-secret-outputs/sealed-secret-outputs.json`` holds what the functions
answered when it was captured; ``tests/test_sealed_secret_outputs.py`` runs ``capture()`` again and requires the
same answers, except for the values in ``LIBRARY_DECIDES``, which must be answered as the installed cryptography
reads them. A reader that is given the purpose of the place it reads must give each of these values the same
answer for every purpose.

Values that are of the AES-256-GCM format are captured apart (``this_format``): today they are answered as legacy
plaintext or refused like any other text, and the format's reader answers them as the format says instead.

A text is written as a list of pieces, each at most 76 characters as the file writes it, joined with nothing.

Regenerate the file only for a change that is meant to change what these functions write or answer:
``python tests/sealed_secret_outputs.py --write``.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import inspect
import json
import sys
import types
from pathlib import Path
from unittest import mock

from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "sealed-secret-outputs"
FIXTURE = FIXTURE_DIR / "sealed-secret-outputs.json"

SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
MODULE = "app/core/security.py"
FUNCTIONS = ("encrypt_secret", "decrypt_secret", "decrypt_secret_strict")
PIECE = 76

# Public test material. KEY is also key version 1's deployment key in the AES-256-GCM vectors, so one key reads
# both formats here. None of these is a key any deployment holds.
KEY = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii")
OTHER_KEY = base64.urlsafe_b64encode(bytes(range(32, 64))).decode("ascii")
TIME = 1767225600            # 2026-01-01T00:00:00Z
ROW = "00000000-0000-4000-8000-000000000001"   # the row a reader that binds one is given, the same for every value
IV = bytes(range(0x40, 0x50))

# What the writer is asked to seal.
WRITER_INPUTS = {
    "empty": "",
    "none": None,
    "one-character": "x",
    "ascii": "DOCKVAULT-TEST-ONLY-SMTP",
    "one-block": "0123456789abcdef",
    "beyond-ascii": "pässwört 日本 \U0001f511",
    "spaces-around": "  spaced  ",
    "line-break": "line one\nline two",
    "looks-like-the-new-format": "dvss1:k1:AAAA",
}


def pieces(text):
    """A text as the list of its pieces, each at most PIECE characters as the file writes it, or None."""
    if text is None:
        return None
    out, piece, width = [], "", 0
    for ch in text:
        size = len(json.dumps(ch, ensure_ascii=True)) - 2
        if piece and width + size > PIECE:
            out.append(piece)
            piece, width = "", 0
        piece, width = piece + ch, width + size
    return out + [piece]


def joined(value):
    """The text a list of pieces holds, or None."""
    return None if value is None else "".join(value)


def _fernet_token(key: str, plaintext: bytes, when: int = TIME, iv: bytes = IV) -> str:
    """A Fernet token with its time and IV fixed (the specification's own layout, through pyca)."""
    return Fernet(key.encode("ascii"))._encrypt_from_parts(plaintext, when, iv).decode("ascii")


def _flip(token: str, index: int) -> str:
    raw = bytearray(base64.urlsafe_b64decode(token))
    raw[index] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).decode("ascii")


def fernet_values() -> dict:
    """Fernet tokens and texts made from them, by a name that says what each is."""
    good = _fernet_token(KEY, b"DOCKVAULT-TEST-ONLY-SMTP")
    return {
        "fernet": good,
        "fernet-time-zero": _fernet_token(KEY, b"x", when=0),
        "fernet-time-last": _fernet_token(KEY, b"x", when=2 ** 64 - 1),
        "fernet-empty-plaintext": _fernet_token(KEY, b""),
        "fernet-plaintext-not-utf8": _fernet_token(KEY, b"\xff\xfe\xfd"),
        "fernet-two-blocks": _fernet_token(KEY, ("é" * 20).encode("utf-8")),
        "fernet-other-key": _fernet_token(OTHER_KEY, b"DOCKVAULT-TEST-ONLY-SMTP"),
        "fernet-flipped-version": _flip(good, 0),
        "fernet-flipped-time": _flip(good, 4),
        "fernet-flipped-iv": _flip(good, 12),
        "fernet-flipped-ciphertext": _flip(good, 30),
        "fernet-flipped-tag": _flip(good, -1),
        "fernet-truncated": good[:-4],
        "fernet-cut-to-header": good[:12],
        "fernet-padding-removed": good.rstrip("="),
        "fernet-trailing-newline": good + "\n",
        "fernet-leading-space": " " + good,
        "fernet-space-inside": good[:20] + " " + good[20:],
        "fernet-standard-alphabet": good.replace("-", "+").replace("_", "/"),
        "fernet-non-ascii-appended": good + "é",
    }


# Two values whose reading the library decides, and decides differently from one release to the next: a token in
# the standard base64 alphabet opens under cryptography 50 and is refused under 51, and a token whose padding is gone
# is refused under 50 and opens under 51. Both readers hand them to Fernet unchanged, so each is expected to answer as
# the installed library reads it (expected_reader); every other value is held to the answer the file records.
LIBRARY_DECIDES = ("fernet-padding-removed", "fernet-standard-alphabet")
REFUSED = {"raises": "ValueError", "message": "not a value sealed by this deployment"}


def library_answers(value: str) -> dict:
    """Both readers' answers for ``value`` when they hand it unchanged to the installed library's Fernet under KEY."""
    try:
        text = Fernet(KEY.encode("ascii")).decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, UnicodeDecodeError):
        return {"lenient": {"returns_input": True}, "strict": dict(REFUSED)}
    return {"lenient": {"returns": pieces(text)}, "strict": {"returns": pieces(text)}}


def expected_reader(frozen_reader: dict, answers=library_answers) -> dict:
    """The reader answers the file records, with each value in LIBRARY_DECIDES answered as ``answers`` gives it."""
    out = copy.deepcopy(frozen_reader)
    for name in LIBRARY_DECIDES:
        out[name].update(answers(joined(out[name]["value"])))
    return out


def plaintext_values() -> dict:
    """Values that are not Fernet tokens and not of the AES-256-GCM format."""
    return {
        "empty": "",
        "none": None,
        "legacy-plaintext": "hunter2",
        "legacy-plaintext-spaces": "correct horse battery staple",
        "legacy-plaintext-beyond-ascii": "pässwört",
        "legacy-plaintext-starts-like-fernet": "gAAAAAnot-a-token",
        "legacy-plaintext-colon": "user:pass",
        "legacy-plaintext-long": "L" * 300,
        # Close to the AES-256-GCM format, and not of it: its family is "dvss", ASCII digits and a colon, at the
        # very start and in this case.
        "near-uppercase-family": "DVSS1:k1:AAAA",
        "near-leading-space": " dvss1:k1:AAAA",
        "near-no-digits": "dvss:k1:AAAA",
        "near-letter-for-digit": "dvssx:k1:AAAA",
        "near-no-colon": "dvss1",
        "near-semicolon": "dvss1;k1:AAAA",
        "near-arabic-indic-digit": "dvss١:k1:AAAA",
        "near-text-before": "xdvss1:k1:AAAA",
        "near-short-family": "dvs1:k1:AAAA",
    }


def this_format_values() -> dict:
    """Values of the AES-256-GCM format: answered as legacy plaintext or refused today, read as the format later."""
    vectors = json.loads((ROOT / "tests" / "fixtures" / "crypto" / "sealed-secret-v1" / "sealed-secret-v1.json")
                         .read_text(encoding="utf-8"))
    first = vectors["cases"][0]
    assert first["deployment_key"] == KEY and first["key_version"] == 1
    return {
        "a-sealed-value-under-this-key": first["sealed"],
        "a-later-format-version": "dvss2:k1:AAAA",
        "a-key-version-not-held": "dvss1:k2:" + first["sealed"][len("dvss1:k1:"):],
        "malformed-body": "dvss1:k1:hunter2",
        "no-key-version": "dvss1:AAAA",
    }


def _outcome(call, value) -> dict:
    """``{"returns": text}``, ``{"returns_input": true}`` when the answer is the value itself, or the refusal."""
    try:
        answer = call()
    except Exception as exc:  # noqa: BLE001 -- recording how a call refuses is the point
        return {"raises": type(exc).__name__, "message": str(exc)}
    if answer is not None and answer == value:
        return {"returns_input": True}
    return {"returns": pieces(answer)}


def _purposes(security):
    """The purposes a reader takes, when it takes one: its own table, in order."""
    table = getattr(security, "SecretPurpose", None)
    return list(table) if table is not None else []


def _answer(security, function, value) -> dict:
    """What ``function`` answers for ``value``; for a reader that takes the purpose of the place it reads, the one
    answer it gives for every purpose, or each purpose's answer when they differ."""
    fn = getattr(security, function)
    parameters = inspect.signature(fn).parameters
    if "purpose" not in parameters:
        return _outcome(lambda: fn(value), value)

    def read(p):
        # A reader that also takes the row of the place is given one for every purpose that binds it.
        if "row" in parameters and security.purpose_binds_row(p):
            return fn(value, p, row=ROW)
        return fn(value, p)

    answers = {p.value: _outcome(lambda p=p: read(p), value) for p in _purposes(security)}
    distinct = {json.dumps(a, sort_keys=True) for a in answers.values()}
    return json.loads(distinct.pop()) if len(distinct) == 1 else {"by_purpose": answers}


class HeldFernet:
    """The library's Fernet, with the time and IV of each token it writes held to TIME and IV.

    The library's ``encrypt`` is ``_encrypt_from_parts`` at the clock's time with 16 random bytes as the IV. From
    cryptography 51 both are read inside its compiled code, where nothing can hold them, so ``encrypt`` here calls
    ``_encrypt_from_parts`` with the fixed two. Every other call is the library's own."""

    def __init__(self, key):
        self._fernet = Fernet(key)

    def encrypt(self, data: bytes) -> bytes:
        return self._fernet._encrypt_from_parts(data, TIME, IV)

    def __getattr__(self, name):
        return getattr(self._fernet, name)


@contextlib.contextmanager
def _deployment(key: str):
    """The security module, with ``key`` as the deployment key and the time and IV of each Fernet token fixed."""
    from app.core import security
    settings = types.SimpleNamespace(encryption_key=key)
    with mock.patch.object(security, "_runtime_settings", lambda: settings), \
            mock.patch.object(security, "Fernet", HeldFernet):
        yield security


def _readers(security, values: dict) -> dict:
    return {name: {"value": pieces(value),
                   "lenient": _answer(security, "decrypt_secret", value),
                   "strict": _answer(security, "decrypt_secret_strict", value)}
            for name, value in values.items()}


def capture() -> dict:
    """Every answer of the three functions over the fixed inputs, as plain data."""
    with _deployment(KEY) as security:
        writer = {name: _outcome(lambda v=v: security.encrypt_secret(v), v) for name, v in WRITER_INPUTS.items()}
        written = {"writer-" + name: joined(o["returns"]) for name, o in writer.items()
                   if o.get("returns") and o["returns"] != [""]}
        return {
            "writer": writer,
            "reader": _readers(security, {**fernet_values(), **written, **plaintext_values()}),
            "this_format": _readers(security, this_format_values()),
        }


def document(commit: str) -> dict:
    return {
        "schema": SCHEMA,
        "test_only": True,
        "notice": NOTICE,
        "format": "sealed-secret outputs",
        "description": [
            "What encrypt_secret, decrypt_secret and decrypt_secret_strict wrote and answered when this file was",
            "captured, over fixed public test inputs, under the deployment key, time and IV given here.",
            "Captured by tests/sealed_secret_outputs.py from the commit named here, before a second format was",
            "read; tests/test_sealed_secret_outputs.py holds the code to it.",
        ],
        "captured_from": {"commit": commit, "module": MODULE, "functions": list(FUNCTIONS),
                          "script": "tests/sealed_secret_outputs.py"},
        "inputs": {"deployment_key": KEY, "other_key": OTHER_KEY, "time": TIME, "iv_hex": IV.hex()},
        "outputs": capture(),
    }


def _write() -> None:
    import subprocess
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True,
                            check=True).stdout.strip()
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document(commit), indent=1, sort_keys=True, ensure_ascii=True) + "\n"
    FIXTURE.write_bytes(text.encode("ascii"))
    manifest = {
        "schema": "dockvault-crypto-manifest-v1",
        "test_only": True,
        "notice": NOTICE,
        "format": "sealed-secret outputs",
        "vectors": [{"path": FIXTURE.name, "sha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest()}],
    }
    (FIXTURE_DIR / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: python tests/sealed_secret_outputs.py --write")
    _write()
