#!/usr/bin/env python3
"""Sign a release's list of web files (web_manifest.py), for the browser extension that checks a vault's web code.

    sign_web_manifest.py <list.json> --output <list.json.sig> [--key-env NAME] [--trusted security/web-files-keys.json]

The private key is read from the environment variable ``--key-env`` (WEB_FILES_SIGNING_KEY by default), a PEM ECDSA
P-384 key, which the release workflow fills from a secret of that name; it is written only to a private temporary
directory for openssl and removed. The signature is ECDSA P-384 with SHA-384 over the list's exact bytes, written as
the extension reads it: ``{"alg": "ES384", "keyid": "<hex SHA-256 of the public key's SPKI>", "sig": "<base64 of
r||s, 96 bytes>"}``.

It refuses, and the release stops before anything is published, when the key is not set, is not a P-384 key, is not
one of the keys the extension trusts (``--trusted``, the same JSON as the extension's build takes: ``[{"keyid",
"spki", "note"}]``), or when the signature it made does not verify. A release never publishes an unsigned list, nor
one signed by a key no extension would accept.

Only the standard library and the ``openssl`` command are used, as on any release runner.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ALG = "ES384"
KEY_ENV = "WEB_FILES_SIGNING_KEY"
TRUSTED = Path(__file__).resolve().parents[2] / "security" / "web-files-keys.json"
# The SPKI of an EC key on P-384: id-ecPublicKey (1.2.840.10045.2.1) and secp384r1 (1.3.132.0.34).
_EC_PUBLIC_KEY = bytes.fromhex("06072a8648ce3d0201")
_P384 = bytes.fromhex("06052b81040022")
_COORDINATE = 48


class Refused(Exception):
    pass


def _openssl(*args: str, data: bytes | None = None) -> bytes:
    done = subprocess.run(["openssl", *args], input=data, capture_output=True, check=False)
    if done.returncode != 0:
        raise Refused(f"openssl {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return done.stdout


def _der_length(data: bytes, at: int) -> tuple[int, int]:
    first = data[at]
    if first < 0x80:
        return first, at + 1
    count = first & 0x7F
    return int.from_bytes(data[at + 1:at + 1 + count], "big"), at + 1 + count


def der_to_p1363(der: bytes) -> bytes:
    """An ECDSA signature as openssl writes it (DER SEQUENCE of two INTEGERs) as r||s, each 48 bytes."""
    if not der or der[0] != 0x30:
        raise Refused("the signature is not a DER sequence")
    _, at = _der_length(der, 1)
    out = b""
    for _ in range(2):
        if der[at] != 0x02:
            raise Refused("the signature is not two integers")
        length, at = _der_length(der, at + 1)
        value = der[at:at + length].lstrip(b"\x00")
        if len(value) > _COORDINATE:
            raise Refused("a signature integer is longer than P-384's")
        out += value.rjust(_COORDINATE, b"\x00")
        at += length
    return out


def trusted_ids(path: Path) -> set[str]:
    """The ids of the keys the extension trusts, each checked against its SPKI."""
    try:
        keys = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Refused(f"cannot read the trusted keys in {path}: {exc}") from None
    if not isinstance(keys, list):
        raise Refused(f"{path} is not a list of keys")
    ids = set()
    for key in keys:
        spki = base64.b64decode(key["spki"])
        if hashlib.sha256(spki).hexdigest() != key["keyid"]:
            raise Refused(f"{path}: the key {key['keyid']} does not match its SPKI")
        ids.add(key["keyid"])
    return ids


def sign(list_path: Path, key_pem: str, trusted: set[str]) -> dict:
    """The signature entry for the list's exact bytes."""
    if not key_pem.strip():
        raise Refused(f"the signing key ({KEY_ENV}) is not set: a release never publishes an unsigned list")
    data = list_path.read_bytes()
    with tempfile.TemporaryDirectory(prefix="web-files-sign-") as work:
        os.chmod(work, 0o700)
        key = Path(work) / "key.pem"
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(key_pem if key_pem.endswith("\n") else key_pem + "\n")
        spki = _openssl("pkey", "-in", str(key), "-pubout", "-outform", "DER")
        if _EC_PUBLIC_KEY not in spki[:32] or _P384 not in spki[:32]:
            raise Refused("the signing key is not an ECDSA P-384 key")
        keyid = hashlib.sha256(spki).hexdigest()
        if keyid not in trusted:
            raise Refused(f"the signing key {keyid} is not one the extension trusts (security/web-files-keys.json)")
        listed = Path(work) / "list.json"
        listed.write_bytes(data)
        der = _openssl("dgst", "-sha384", "-sign", str(key), str(listed))
        public = Path(work) / "public.pem"
        public.write_bytes(_openssl("pkey", "-in", str(key), "-pubout"))
        signature = Path(work) / "sig.der"
        signature.write_bytes(der)
        verified = _openssl("dgst", "-sha384", "-verify", str(public), "-signature", str(signature), str(listed))
        if b"Verified OK" not in verified:
            raise Refused("the signature made does not verify")
    return {"alg": ALG, "keyid": keyid, "sig": base64.b64encode(der_to_p1363(der)).decode("ascii")}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("list", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--key-env", default=KEY_ENV)
    parser.add_argument("--trusted", type=Path, default=TRUSTED)
    args = parser.parse_args(argv)
    try:
        entry = sign(args.list, os.environ.get(args.key_env, ""), trusted_ids(args.trusted))
    except Refused as refused:
        print(f"::error::{refused}")
        return 1
    args.output.write_bytes((json.dumps(entry, sort_keys=True) + "\n").encode("ascii"))
    print(f"signed {args.list.name} with key {entry['keyid']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
