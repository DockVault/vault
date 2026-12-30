#!/usr/bin/env python3
"""Build the browser's ML-KEM and SHA-3 library from pinned npm releases of noble, and write it into the tree.

    python scripts/vendor_noble.py            # fetch the pinned tarballs from the npm registry
    python scripts/vendor_noble.py --from D   # use tarballs already downloaded into D (npm pack names)
    python scripts/vendor_noble.py --check    # build, compare with the tree, write nothing; 1 when they differ

Not every supported browser's WebCrypto has ML-KEM and SHA-3, so the web app takes them from noble
(``@noble/post-quantum`` and ``@noble/hashes``, MIT licence, pure JavaScript). ``@noble/curves`` is in the test bundle
only. Each tarball is pinned to the SHA-512 integrity value the registry publishes for that version; a tarball that
differs is refused and nothing is written. The files are
bundled by esbuild into one classic script, since every page script is a classic script under
``script-src 'self'``. esbuild is one program for each platform, taken from the registry and pinned the same way,
so nothing is run that was not checked:

- ``static/js/vendor/noble/noble-pq.js`` defines ``DockVaultNoble`` with ``ml_kem1024``, ``shake256`` and
  ``sha3_256``, and nothing else. P-384, HKDF and AES-GCM stay on WebCrypto.
- ``tests/js/vendor/noble-hybrid-test.js`` (test only, never served) adds noble's own ``ml_kem1024_p384``, a
  second implementation of the whole hybrid KEM, with P-384 in JavaScript, to check the page's composition.

Each bundle starts with a comment that names the packages it holds code of and carries their licence texts, so the
served file carries its own licence. ``docs/third-party/noble/`` keeps the licence files and ``vendor.json``, which
records the versions, the integrity values, the bundler's version, and of each bundle its SHA-384 and the packages'
files it was made from; nothing under ``static/`` but the bundle is added, since every file there is served and listed
in the signed list of web files. The ``package.json`` of each package in the served bundle is kept there too, in a
folder of its own and without its lists of dependencies and scripts: a bill of materials made from the image finds a
JavaScript package by that file.
``tests/test_noble_vendor_js.py`` checks the committed bundles against the record. The same pinned inputs give the
same bytes, so anyone can run this and compare.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import platform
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
# The registry's integrity value of @esbuild/<platform> at that version, for each platform this can be run on.
ESBUILD_INTEGRITY = {
    "linux-x64": "sha512-4xTZr1FUmSoQW4XIWmit3tzQrUTZM+N3P0XV8xROKYF50XfI7xeO90+1bZvNwxIufQ9hDQVRJH5YhgPVF8A/HQ==",
    "linux-arm64": "sha512-pW4AC0P3it8c7do9MVM4p51FzHzdM/TZrerurgRcHJ2WTa1VQ1CIq18xncfpBJw4ojkiZZrKW2yIBWBP92j6Ug==",
    "darwin-x64": "sha512-uq6suIWYP37qzGddBKPw5QEQPi6HiLGsO7UmkpfyaYNQ3D+rN6w6WfwH+nuqcGXWvawGwxOEroO4YGnFh95azw==",
    "darwin-arm64": "sha512-n4KqkOQrraxHJcgjM1RvwbigfQKIKJVpM7xp+KsxiyUSrRdIXnt73VhrPAx0fV44hgfmIVKjxMN9J1t5jySVkw==",
    "win32-x64": "sha512-5ebpxr3nWMzrL/rnUI755Jkuee0bHL/Gq0WTF9lvcpv73wAp5eu8MfBUgWK9bhWvZjj7yX8etf/8tI8Ney695g==",
}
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


def fetch(name: str, version: str, integrity: str, local: Path | None) -> bytes:
    file = tarball_name(name, version)
    if local is not None:
        data = (local / file).read_bytes()
    else:
        url = f"https://registry.npmjs.org/{name}/-/{file.split('-', 1)[1]}"
        with urllib.request.urlopen(url, timeout=60) as reply:
            data = reply.read()
    got = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
    if got != integrity:
        raise SystemExit(f"refused: {file} has integrity {got}, pinned {integrity}")
    return data


def this_platform() -> str:
    system = {"Linux": "linux", "Darwin": "darwin", "Windows": "win32"}.get(platform.system(), platform.system())
    machine = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64"}.get(
        platform.machine().lower(), platform.machine().lower())
    return f"{system}-{machine}"


def unpack(data: bytes, dest: Path) -> None:
    """The files of an npm tarball, all of which sit under package/. A name that leads out of dest is refused."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.name.startswith("package/") or not member.isfile():
                continue
            target = (dest / member.name[len("package/"):]).resolve()
            if dest.resolve() not in target.parents:
                raise SystemExit(f"refused: {member.name} is outside its package")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read())


def packages_of(files: list[str]) -> list[str]:
    """The packages whose files these are, in the order of PACKAGES."""
    return [name for name in PACKAGES if any(file.startswith(name + "/") for file in files)]


def notice(licences: dict[str, str]) -> str:
    """The comment a bundle starts with: the packages it holds code of, how it was built, and their licence texts."""
    names = ", ".join(f"{n} {PACKAGES[n]['version']}" for n in licences)
    lines = [f"/*! Built by scripts/vendor_noble.py with esbuild {ESBUILD} from {names}.", ""]
    texts: dict[str, list[str]] = {}
    for name, text in licences.items():
        texts.setdefault(text.strip(), []).append(name)
    for text, owners in texts.items():
        lines += [f"{', '.join(owners)}:", "", *text.splitlines(), ""]
    body = "\n".join(line.replace("*/", "* /") for line in lines).rstrip()
    return body + "\n*/\n"


# What is kept of a package's own package.json: what a bill of materials says of it.
MANIFEST_KEEPS = ("name", "version", "description", "author", "authors", "license", "homepage", "repository")


def manifest_of(released: bytes) -> bytes:
    """A package's package.json without its lists of dependencies and scripts. They name the tools its authors build
    and test it with; none of them is here, and whoever reads such a list reports their advisories as this vault's."""
    whole = json.loads(released)
    kept = {key: whole[key] for key in MANIFEST_KEEPS if key in whole}
    return (json.dumps(kept, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha384(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def build(local: Path | None) -> dict[Path, bytes]:
    """Every file this script makes, by its place in the tree."""
    here = this_platform()
    if here not in ESBUILD_INTEGRITY:
        raise SystemExit(f"no pinned esbuild for {here}: run this on one of {', '.join(ESBUILD_INTEGRITY)}")
    esbuild = fetch(f"@esbuild/{here}", ESBUILD, ESBUILD_INTEGRITY[here], local)
    tarballs = {name: fetch(name, p["version"], p["integrity"], local) for name, p in PACKAGES.items()}
    out: dict[Path, bytes] = {}
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        unpack(esbuild, work / "esbuild")
        program = work / "esbuild" / ("esbuild.exe" if here.startswith("win32") else "bin/esbuild")
        program.chmod(0o755)
        for name, data in tarballs.items():
            unpack(data, work / "node_modules" / name)
        licences = {name: (work / "node_modules" / name / "LICENSE").read_text(encoding="utf-8")
                    for name in PACKAGES}
        for name, file in LICENCES.items():
            out[RECORD_OUT / file] = licences[name].encode("utf-8")
        used = {}
        for key, bundle in BUNDLES.items():
            entry = work / f"entry-{key}.mjs"
            entry.write_text(bundle["entry"], encoding="utf-8", newline="\n")
            subprocess.run([str(program), entry.name, *FLAGS.split(), f"--global-name={bundle['global']}",
                            f"--outfile=out-{key}.js", f"--metafile=out-{key}.json", "--log-level=warning"],
                           cwd=work, check=True)
            made = json.loads((work / f"out-{key}.json").read_text(encoding="utf-8"))["outputs"][f"out-{key}.js"]
            used[key] = sorted(name.removeprefix("node_modules/") for name, part in made["inputs"].items()
                               if name != entry.name and part["bytesInOutput"])
            built = (work / f"out-{key}.js").read_text(encoding="utf-8")
            held = packages_of(used[key])
            out[bundle["out"]] = (notice({name: licences[name] for name in held}) + built).encode("utf-8")
        for name in packages_of(used["web"]):
            # Below the top level, where the image's build leaves package.json out.
            out[RECORD_OUT / name.removeprefix("@noble/") / "package.json"] = manifest_of(
                (work / "node_modules" / name / "package.json").read_bytes())
    record = {
        "schema": "dockvault-vendored-v1",
        "purpose": "ML-KEM-1024 and SHA-3 for the browser, which not every browser's WebCrypto offers",
        "made_by": "scripts/vendor_noble.py",
        "bundler": {"name": "esbuild", "version": ESBUILD, "integrity": ESBUILD_INTEGRITY,
                    "flags": FLAGS,
                    "then": "the notice comment with the licence texts, put before the built file"},
        "packages": [{"name": n, "version": p["version"], "integrity": p["integrity"], "licence": "MIT",
                      "licence_file": LICENCES[n], "upstream_tag_commit": p["tag_commit"]}
                     for n, p in PACKAGES.items()],
        "bundles": [{"path": b["out"].relative_to(ROOT).as_posix(), "global": b["global"],
                     "entry": b["entry"].splitlines(), "made_from": used[key], "sha384": sha384(out[b["out"]])}
                    for key, b in BUNDLES.items()],
    }
    out[RECORD_OUT / "vendor.json"] = (json.dumps(record, indent=2) + "\n").encode("utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from", dest="local", type=Path, help="a folder of tarballs already downloaded")
    ap.add_argument("--check", action="store_true", help="compare with the tree and write nothing")
    args = ap.parse_args(argv)
    files = build(args.local)
    if args.check:
        differ = [p for p, data in files.items() if not p.is_file() or p.read_bytes() != data]
        for path in differ:
            print(f"{path.relative_to(ROOT).as_posix()} is not what the pinned releases build")
        print(f"{len(files) - len(differ)} of {len(files)} files are what the pinned releases build")
        return 1 if differ else 0
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print("wrote", ", ".join(p.relative_to(ROOT).as_posix() for p in files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
