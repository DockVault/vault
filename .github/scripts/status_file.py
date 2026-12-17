#!/usr/bin/env python3
"""Write the status file a release attaches: which releases are not secure, for the browser extension that checks a
vault's web code.

    status_file.py <docs/upgrade-matrix.json> --version X.Y.Z --issued-at YYYY-MM-DDTHH:MM:SSZ --output <status.json>
                   [--revoke <key id>]

    {"format": "dockvault-verify-status/1", "sequence": 39000, "issued_at": "2026-12-16T10:00:00Z",
     "revoked_keys": [], "not_secure": ["0.33.0"]}

``not_secure`` holds every release the upgrade matrix marks ``"secure": false``, this one included where it says so:
a release may fix one problem while another is open. ``sequence`` is the release's version as a number. The extension
takes no file with a lower number than the one it has, nor another file with the same number, so the same release must
always give the same bytes: ``--issued-at`` is the tagged commit's time, not the clock's.

``revoked_keys`` is empty in a release's own file: the release key signs it, and it may not revoke a key. ``--revoke``
writes the other kind, which the maintainer signs offline with the backup key and which revokes the release key. It is
for that alone: no workflow passes it, and it takes the first key of security/web-files-keys.json only.

sign_web_manifest.py signs the file. It refuses, and the release stops before anything is published, when the matrix
does not name the release or does not say of every release whether it is secure.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

FORMAT = "dockvault-verify-status/1"
_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_PART = 1000
_KEYS = Path(__file__).resolve().parents[2] / "security" / "web-files-keys.json"


class StatusError(Exception):
    pass


def sequence(version: str) -> int:
    """The version as a number that grows with it: X.Y.Z is X * 1000000 + Y * 1000 + Z."""
    match = _VERSION.fullmatch(version)
    if not match:
        raise StatusError(f"{version!r} is not a version X.Y.Z")
    major, minor, patch = map(int, match.groups())
    if minor >= _PART or patch >= _PART:
        raise StatusError(f"{version}: a minor or patch number of {_PART} or more gives another version's number")
    number = (major * _PART + minor) * _PART + patch
    if number < 1:
        raise StatusError(f"{version} gives no number above 0")
    return number


def build(matrix, *, version: str, issued_at: str, revoke: str | None = None) -> dict:
    """The status file of the release `version`, from the upgrade matrix it ships."""
    number = sequence(version)
    try:
        datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise StatusError(f"issued at {issued_at!r}: not a UTC time YYYY-MM-DDTHH:MM:SSZ") from None
    versions = matrix.get("versions") if isinstance(matrix, dict) else None
    if not isinstance(versions, dict):
        raise StatusError("the upgrade matrix has no versions")
    if version not in versions:
        raise StatusError(f"the upgrade matrix does not name {version}")
    not_secure = []
    for name, entry in versions.items():
        secure = entry.get("support", {}).get("secure")
        if not isinstance(secure, bool):
            raise StatusError(f"the upgrade matrix does not say whether {name} is secure")
        if not secure:
            not_secure.append(name)
    return {"format": FORMAT, "sequence": number, "issued_at": issued_at, "revoked_keys": [revoke] if revoke else [],
            "not_secure": sorted(not_secure, key=sequence)}


def release_key(path: Path = _KEYS) -> str:
    return json.loads(path.read_text(encoding="utf-8"))[0]["keyid"]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("matrix", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--issued-at", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revoke", metavar="KEY_ID", help="the release key's id, for a file the backup key signs")
    args = parser.parse_args(argv)
    try:
        if args.revoke is not None and args.revoke != release_key():
            raise StatusError("only the release key can be revoked, by its id in security/web-files-keys.json")
        doc = build(json.loads(args.matrix.read_text(encoding="utf-8")), version=args.version, issued_at=args.issued_at,
                    revoke=args.revoke)
    except (StatusError, OSError, ValueError, LookupError, TypeError) as refused:
        print(f"::error::the status file: {refused}")
        return 1
    args.output.write_bytes((json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("ascii"))
    print(f"{args.output.name}: number {doc['sequence']}, {len(doc['not_secure'])} releases not secure")
    return 0


if __name__ == "__main__":
    sys.exit(main())
