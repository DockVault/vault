#!/usr/bin/env python3
"""Build the browser's ML-KEM and SHA-3 library from pinned npm releases of noble, and write it into the tree.

    python scripts/vendor_noble.py            # fetch the pinned tarballs from the npm registry
    python scripts/vendor_noble.py --from D   # use tarballs already downloaded into D (npm pack names)

WebCrypto has neither ML-KEM nor SHA-3, so the web app takes them from noble (``@noble/post-quantum`` and
``@noble/hashes``, MIT licence, pure JavaScript). Each tarball is pinned to the SHA-512 integrity value the
registry publishes for that version; a tarball that differs is refused and nothing is written. The files are
bundled by esbuild (pinned) into one classic script, since every page script is a classic script under
``script-src 'self'``:

- ``static/js/vendor/noble/noble-pq.js`` defines ``DockVaultNoble`` with ``ml_kem1024``, ``shake256`` and
  ``sha3_256``, and nothing else. P-384, HKDF and AES-GCM stay on WebCrypto.
- ``tests/js/vendor/noble-hybrid-test.js`` (test only, never served) adds noble's own ``ml_kem1024_p384``, a
  second implementation of the whole hybrid KEM, with P-384 in JavaScript, to check the page's composition.

Each bundle starts with a comment that names what it was built from and carries the packages' licence texts, so
the served file carries its own licence. ``docs/third-party/noble/`` keeps the licence files and ``vendor.json``,
which records the versions, the integrity values, the bundler's version and the SHA-384 of each bundle; nothing
under ``static/`` but the bundle is added, since every file there is served and listed in the signed list of web
files. ``tests/test_noble_vendor_js.py`` checks the committed bundles against the record. The same pinned inputs
give the same bytes, so anyone can run this and compare.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB_OUT = ROOT / "static" / "js" / "vendor" / "noble"
RECORD_OUT = ROOT / "docs" / "third-party" / "noble"
TEST_OUT = ROOT / "tests" / "js" / "vendor"
ESBUILD = "0.28.2"
FLAGS = "--bundle --format=iife --target=es2020 --legal-comments=inline --charset=utf8"
PACKAGES = {
    "@noble/post-quantum": {
        "version": "0.8.0", "tag_commit": "1cafc45fca17e25d922cac777fac18157e5e9000",
        "integrity": "sha512-9ce7fJde2iItyW7zUS4GH3d3xhOshmLs9+a7Lv1nKyNELuLs0ylq9+wT6ASuERGjac0wH0MqaNlMcCAJRDYAtw==",
    },
    "@noble/hashes": {
        "version": "2.5.0", "tag_commit": "c8d739c12a1cde9b4431b3f3115a3fa2282479dc",
        "integrity": "sha512-SJV8dKyHXdSX3YveupF9LGoP5fzCZVsB0uC9m30zc0b3/K6yElQq4VKAaCnw06yr2/sznoE7FrBBFRVtiUi7nA==",
    },
    "@noble/curves": {
        "version": "2.5.0", "tag_commit": "1c5358ee0ed9191bac080475bbb47d8973ad149a",
        "integrity": "sha512-5PmvPl+TYtKIANX9oGbLxmwjRI2LDwO4jtu5KdHZxm+jVKpRcs8BGlBj3kZjIPkYnVMyEzEzdSXHtsuhcMuidQ==",
    },
}
BUNDLES = {
    "web": {"out": WEB_OUT / "noble-pq.js", "global": "DockVaultNoble", "entry": (
        "export { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';\n"
        "export { shake256, sha3_256 } from '@noble/hashes/sha3.js';\n")},
    "test": {"out": TEST_OUT / "noble-hybrid-test.js", "global": "DockVaultNobleTest", "entry": (
        "export { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';\n"
        "export { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';\n"
        "export { shake256, sha3_256 } from '@noble/hashes/sha3.js';\n")},
}
LICENCES = {"@noble/post-quantum": "LICENSE-noble-post-quantum", "@noble/hashes": "LICENSE-noble-hashes",
            "@noble/curves": "LICENSE-noble-curves"}


def tarball_name(name: str, version: str) -> str:
    return f"{name.lstrip('@').replace('/', '-')}-{version}.tgz"


def fetch(name: str, local: Path | None) -> bytes:
    pin = PACKAGES[name]
    file = tarball_name(name, pin["version"])
    if local is not None:
        data = (local / file).read_bytes()
    else:
        url = f"https://registry.npmjs.org/{name}/-/{file.split('-', 1)[1]}"
        with urllib.request.urlopen(url, timeout=60) as reply:
            data = reply.read()
    got = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
    if got != pin["integrity"]:
        raise SystemExit(f"refused: {file} has integrity {got}, pinned {pin['integrity']}")
    return data


def notice(licences: dict[str, str]) -> str:
    """The comment each bundle starts with: what it was built from, how, and each package's licence text."""
    names = ", ".join(f"{n} {p['version']}" for n, p in PACKAGES.items())
    lines = [f"/*! Built by scripts/vendor_noble.py with esbuild {ESBUILD} from {names}.", ""]
    texts: dict[str, list[str]] = {}
    for name, text in licences.items():
        texts.setdefault(text.strip(), []).append(name)
    for text, owners in texts.items():
        lines += [f"{', '.join(owners)}:", "", *text.splitlines(), ""]
    body = "\n".join(line.replace("*/", "* /") for line in lines).rstrip()
    return body + "\n*/\n"


def sha384(path: Path) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(path.read_bytes()).digest()).decode("ascii")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from", dest="local", type=Path, help="a folder of tarballs already downloaded")
    args = ap.parse_args(argv)
    npx = shutil.which("npx")
    if not npx:
        raise SystemExit("npx is needed to run the pinned esbuild")
    tarballs = {name: fetch(name, args.local) for name in PACKAGES}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name, data in tarballs.items():
            dest = work / "node_modules" / name
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
                for member in tar.getmembers():
                    if not member.name.startswith("package/") or not member.isfile():
                        continue
                    target = dest / member.name[len("package/"):]
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(tar.extractfile(member).read())
        licences = {name: (work / "node_modules" / name / "LICENSE").read_text(encoding="utf-8")
                    for name in PACKAGES}
        for path in (WEB_OUT, TEST_OUT, RECORD_OUT):
            path.mkdir(parents=True, exist_ok=True)
        for name, file in LICENCES.items():
            (RECORD_OUT / file).write_text(licences[name], encoding="utf-8", newline="\n")
        for key, bundle in BUNDLES.items():
            entry = work / f"entry-{key}.mjs"
            entry.write_text(bundle["entry"], encoding="utf-8", newline="\n")
            subprocess.run([npx, "--yes", f"esbuild@{ESBUILD}", entry.name, *FLAGS.split(),
                            f"--global-name={bundle['global']}", f"--outfile={bundle['out']}"],
                           cwd=work, check=True)
            built = bundle["out"].read_text(encoding="utf-8")
            bundle["out"].write_text(notice(licences) + built, encoding="utf-8", newline="\n")
    record = {
        "schema": "dockvault-vendored-v1",
        "purpose": "ML-KEM-1024 and SHA-3 for the browser, which WebCrypto does not offer",
        "made_by": "scripts/vendor_noble.py",
        "bundler": {"name": "esbuild", "version": ESBUILD,
                    "flags": FLAGS,
                    "then": "the notice comment with the licence texts, put before the built file"},
        "packages": [{"name": n, "version": p["version"], "integrity": p["integrity"], "licence": "MIT",
                      "licence_file": LICENCES[n], "upstream_tag_commit": p["tag_commit"]}
                     for n, p in PACKAGES.items()],
        "bundles": [{"path": str(b["out"].relative_to(ROOT)).replace("\\", "/"), "global": b["global"],
                     "entry": b["entry"].splitlines(), "sha384": sha384(b["out"])} for b in BUNDLES.values()],
    }
    (RECORD_OUT / "vendor.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("wrote", ", ".join(str(b["out"].relative_to(ROOT)) for b in BUNDLES.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
