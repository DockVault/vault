"""Write the page that asks a browser engine about the page's key files, as a folder of static files.

    python tests/crypto_engine_page.py <folder>

Serve the folder from any static server on localhost (an engine offers its crypto to secure pages only), open it, and
call window.check(): a promise of one plain object, which must equal expected.json beside it in everything but its
member `engine`: how this engine goes about it, and how long it takes. The three crypto files are loaded by the very
tags of static/index.html, integrity values included, so a file that is not the served one does not load; the library
with ML-KEM waits in an inert tag until the page asks for it.
"""
import base64
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from hybrid_wrap_v3_answers import FINGERPRINTS, REFUSALS, WRAPS, answers, read

ROOT = Path(__file__).resolve().parent.parent
LIBRARY = "static/js/vendor/noble/noble-pq.js"
FILES = ("crypto_suites", "crypto_providers", "ecc_crypto")
HARNESSES = ("hybrid_wrap_v3.js", "crypto_engines.js")
PROVIDERS = ("webcrypto-ecdh", "webcrypto-kdf", "webcrypto-hmac", "webcrypto-aead", "webcrypto-aes-kw",
             "webcrypto-sha", "webcrypto-hkdf-sha384", "webcrypto-hmac-sha384", "webcrypto-sha384",
             "noble-webcrypto-hybrid")
# A P-384 private key as PKCS#8: up to the scalar without a public point, and around the scalar with one.
PKCS8_BARE = "304e020100301006072a8648ce3d020106052b81040022043730350201010430"
PKCS8_WHOLE = ("3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430", "a164036200")
ORDER = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973


def _point(scalar: int) -> str:
    key = ec.derive_private_key(scalar, ec.SECP384R1()).public_key()
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()


def _scalars() -> dict:
    """The private scalars whose points the page works out: the vectors' keys, and the ends of the range."""
    vectors = read(WRAPS)
    out = {k["name"]: "".join(k["p384_scalar"]) if isinstance(k["p384_scalar"], list) else k["p384_scalar"]
           for k in vectors["keys"] + vectors["classical_keys"]}
    for name, scalar in (("one", 1), ("two", 2), ("the order less two", ORDER - 2), ("the order less one", ORDER - 1)):
        out[name] = scalar.to_bytes(48, "big").hex()
    return out


def _odd_keys() -> dict:
    """P-384 private keys written oddly, as three parts of their PKCS#8 text (before the scalar, the scalar, and what
    stands between it and the public point) and the answers: is it the team's key, by itself and in a wrap. The first
    two are read as the number they are, which is a stranger's."""
    def tlv(tag: int, length: int) -> bytes:
        return bytes([tag, length] if length < 128 else [tag, 0x81, length])

    scalar = int(next(iter(_scalars().values())), 16)
    out = {}
    for name, body, said in (("a zero in front", scalar.to_bytes(49, "big"), [False, False]),
                             ("47 bytes", (scalar >> 8).to_bytes(47, "big"), [False, False]),
                             ("a one in front", b"\x01" + scalar.to_bytes(48, "big"), [False, "WRAP_FAILED"]),
                             ("above the order", (ORDER + 5).to_bytes(48, "big"), [False, "WRAP_FAILED"])):
        key = bytes.fromhex("020101") + tlv(0x04, len(body))
        after = bytes.fromhex("a164036200")
        inner = len(key) + len(body) + len(after) + 97
        fixed = bytes.fromhex("020100301006072a8648ce3d020106052b81040022")
        octets = tlv(0x30, inner)
        wrapped = tlv(0x04, len(octets) + inner) + octets
        before = tlv(0x30, len(fixed) + len(wrapped) + inner) + fixed + wrapped + key
        out[name] = {"form": [before.hex(), body.hex(), after.hex()], "said": said}
    return out


def _short_key() -> list:
    """A key whose scalar begins with a zero byte, written by an engine that drops it, and its public point."""
    scalar = int(next(iter(_scalars().values())), 16) >> 8
    before, _, after = _odd_keys()["47 bytes"]["form"]
    return [before + scalar.to_bytes(47, "big").hex() + after + _point(scalar), _point(scalar)]


# The answer every engine gives.
EXPECTED = {
    "library_waits": True,
    "report": {name: "passed" for name in PROVIDERS},
    "unlocked": [True, True],
    "anothers_key": False,
    "owner_opens": True,
    "member_opens": True,
    "owner_opens_the_members": "WRAP_FAILED",
    "recipient_off_the_curve": "KEY_UNUSABLE",
    "one_time_point_off_the_curve": "WRAP_INVALID",
    "team_key_is_the_teams": True,
    "member_opens_by_team": True,
    "mixed_team_key": False,
    "mixed_account_key": False,
    "odd_team_keys": {name: key["said"] for name, key in _odd_keys().items()},
    "short_team_key": [True, True],
    "points": {name: _point(int(scalar, 16)) for name, scalar in _scalars().items()},
    "hybrid": {"lengths": [1665, 1665, 32], "opened": True, "by_another": False, "key_from_its_seed": True},
    "version_3": answers(),
}


def _flat(value, path="") -> dict:
    if not isinstance(value, dict):
        return {path: value}
    return {at: v for name, member in value.items() for at, v in _flat(member, f"{path} / {name}").items()}


def differences(answer: dict) -> dict:
    """Where an engine's answer is not the expected one: the place, and what was given and wanted there."""
    got, want = _flat({name: v for name, v in answer.items() if name != "engine"}), _flat(EXPECTED)
    return {at: (got.get(at, "(nothing)"), want.get(at, "(nothing)")) for at in {**want, **got}
            if at not in got or at not in want or got[at] != want[at]}


def _vectors() -> str:
    """The public test vectors the page needs, as a script: a page of static files fetches nothing."""
    generator = _point(1)
    off_curve = generator[:-2] + f"{int(generator[-2:], 16) ^ 1:02x}"
    data = {"wraps": read(WRAPS), "refusals": read(REFUSALS), "fingerprints": read(FINGERPRINTS),
            "scalars": {"points": _scalars(), "odd": {name: key["form"] for name, key in _odd_keys().items()},
                        "short": _short_key(), "bare": PKCS8_BARE, "with_point": PKCS8_WHOLE,
                        "generator": generator, "off_curve": off_curve}}
    return "const VECTORS = " + json.dumps(data) + ";\n"


def _library_tag() -> str:
    digest = base64.b64encode(hashlib.sha384((ROOT / LIBRARY).read_bytes()).digest()).decode()
    return f'<template id="pq-library"><script src="/{LIBRARY}" integrity="sha384-{digest}"></script></template>'


def write(folder) -> None:
    folder = Path(folder)
    served = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    tags = re.findall(rf'<script src="/static/js/(?:{"|".join(FILES)})\.js[^>]*></script>', served)
    if len(tags) != len(FILES):
        raise SystemExit(f"static/index.html loads {len(tags)} of the {len(FILES)} crypto files")
    (folder / "static" / "js").mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copyfile(ROOT / "static" / "js" / f"{name}.js", folder / "static" / "js" / f"{name}.js")
    (folder / LIBRARY).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / LIBRARY, folder / LIBRARY)
    for name in HARNESSES:
        shutil.copyfile(ROOT / "tests" / "js" / name, folder / name)
    (folder / "vectors.js").write_text(_vectors(), encoding="utf-8", newline="\n")
    lines = ["<!doctype html>", '<html lang="en">', '<head><meta charset="utf-8"><title>keys</title></head>', "<body>",
             *tags, _library_tag(), '<script src="/vectors.js"></script>',
             *(f'<script src="/{name}"></script>' for name in HARNESSES), "</body>", "</html>", ""]
    (folder / "index.html").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    (folder / "expected.json").write_text(json.dumps(EXPECTED, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    write(sys.argv[1])
