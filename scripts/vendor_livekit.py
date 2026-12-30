#!/usr/bin/env python3
"""Take the browser's part of LiveKit from its pinned npm release and write it into the tree.

    python scripts/vendor_livekit.py            # fetch the pinned tarballs from the npm registry
    python scripts/vendor_livekit.py --from D   # use tarballs already downloaded into D (npm pack names)
    python scripts/vendor_livekit.py --check    # make the files, compare with the tree, write nothing

A group call through a media server uses LiveKit's own client in the page (``livekit-client``, Apache-2.0). Its release
holds one classic script with everything in it, ``dist/livekit-client.umd.js``, which defines ``LivekitClient``: that
file is served as it is, with a comment before it that names the packages it holds code of and carries their licence
texts. Two things are left out: the pointer to a source map that is not served, and LiveKit's workers, since the
vault's own worker encrypts the frames.

Each tarball is pinned to the SHA-512 integrity value the registry publishes for that version; one that differs is
refused and nothing is written. The packages inside are read from the release's own source map, so a release that holds
another one, or another version, is refused until its pin and licence are added here.

``docs/third-party/livekit/`` keeps the licence files and ``vendor.json``, which records the versions, the integrity
values, the file's SHA-384 before and after, and what was left out; ``tests/test_livekit_vendor_js.py`` checks the
committed file against the record. The ``package.json`` of each package is kept there too, in a folder of its own and
without its lists of dependencies and scripts: a bill of materials made from the image finds a JavaScript package by
that file. The media server's image and this client are pinned together and change only in a release of the vault
(app/core/media_passage.py reads their messages).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "static" / "js" / "vendor" / "livekit" / "livekit-client.js"
RECORD_OUT = ROOT / "docs" / "third-party" / "livekit"
CLIENT = "livekit-client"
TAKEN = "dist/livekit-client.umd.js"
SOURCE_MAP = re.compile(r"\n?//# sourceMappingURL=\S+\s*\Z")

# The client, and the packages its release holds code of. ``licence_from``: the file of the package that has the licence
# text; where it is a source file, the comment it begins with.
PACKAGES = {
    "livekit-client": {
        "version": "2.26.3", "licence": "Apache-2.0", "licence_from": "LICENSE",
        "integrity": "sha512-KCSbg8+TLPjTMmGRs2orkpnqigpRheJO6l/gBmhjYDfUj6owe2uRi8T9eRUdKpen4uQ5u/Qb+9sZ8ckEvtJ39g=="},
    "@livekit/protocol": {
        "version": "1.56.0", "licence": "Apache-2.0", "licence_from": "LICENSE",
        "integrity": "sha512-HpC/MAyqfKLXZvQFjrtnQAOl809RUfAARxyThyrgACOvo4hh3oONOidHcwSqCT1MlyHtfWGqK7OnxnFVm93QAg=="},
    "@livekit/mutex": {
        "version": "1.1.1", "licence": "Apache-2.0", "licence_from": "LICENSE",
        "integrity": "sha512-EsshAucklmpuUAfkABPxJNhzj9v2sG7JuzFDL4ML1oJQSV14sqrpTYnsaOudMAw9yOaW53NU3QQTlUQoRs4czw=="},
    "@bufbuild/protobuf": {
        "version": "1.10.1", "licence": "(Apache-2.0 AND BSD-3-Clause)", "licence_from": "dist/esm/google/varint.js",
        "integrity": "sha512-wJ8ReQbHxsAfXhrf9ixl0aYbZorRuOWpBNzm8pL8ftmSxQx/wnJD5Eg861NwJU/czy2VXFIebCeZnZrI9rktIQ=="},
    "webrtc-adapter": {
        "version": "9.0.6", "licence": "BSD-3-Clause", "licence_from": "LICENSE.md",
        "integrity": "sha512-CHbl2ZQbxx164IgWRgzJno4hWtM4tFbRam1QfI3Yxhs3w/DvqluVxVWeXs3oL5/fbGkSNLKo0Ty5MgUWceNhog=="},
    "sdp": {
        "version": "3.2.2", "licence": "MIT", "licence_from": "LICENSE",
        "integrity": "sha512-xZocWwfyp4hkbN4hLWxMjmv2Q8aNa9MhmOZ7L9aCZPT+dZsgRr6wZRrSYE3HTdyk/2pZKPSgqI7ns7Een1xMSA=="},
    "sdp-transform": {
        "version": "2.15.0", "licence": "MIT", "licence_from": "LICENSE",
        "integrity": "sha512-KrOH82c/W+GYQ0LHqtr3caRpM3ITglq3ljGUIb8LTki7ByacJZ9z+piSGiwZDsRyhQbYBOBJgr2k6X4BZXi3Kw=="},
    "events": {
        "version": "3.3.0", "licence": "MIT", "licence_from": "LICENSE",
        "integrity": "sha512-mQw+2fkQbALzQ7V0MY0IqdnXNOeTtP4r0lN9z7AAawCXgqea7bDii20AYrIBrFd/Hx0M2Ocz6S111CaFkUcb0Q=="},
    "loglevel": {
        "version": "1.9.2", "licence": "MIT", "licence_from": "LICENSE-MIT",
        "integrity": "sha512-HgMmCqIJSAKqo68l0rS2AanEWfkxaZ5wNiEFb5ggm08lDs9Xl2KxBlX3PTcaD2chBM1gXAYf491/M2Rv8Jwayg=="},
    "jose": {
        "version": "6.2.17", "licence": "MIT", "licence_from": "LICENSE.md",
        "integrity": "sha512-wOuK9V1yujQFH5S0ZWmLcDZN7+IKh9bUCC2ZPCf2HDlol3WWHy+PPyNjEI75FXRLMp3vDKQcupP59xhVU95hcg=="},
    "machina": {
        "version": "7.0.1", "licence": "MIT", "licence_from": "LICENSE",
        "integrity": "sha512-0Xkgs8NeBvO2hW6bjJT8ewLWrMfh1haMPstaghpASWjXkLjRhtDiaJG1Kb7mslaOHxZYxpH7PIjpmirRVYbMMA=="},
}


def short(name: str) -> str:
    return name.lstrip("@").replace("/", "-")


def fetch(name: str, version: str, integrity: str, local: Path | None) -> bytes:
    file = f"{short(name)}-{version}.tgz"
    if local is not None:
        data = (local / file).read_bytes()
    else:
        url = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
        with urllib.request.urlopen(url, timeout=60) as reply:
            data = reply.read()
    got = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
    if got != integrity:
        raise SystemExit(f"refused: {file} has integrity {got}, pinned {integrity}")
    return data


def member(tarball: bytes, path: str) -> bytes:
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        return tar.extractfile(f"package/{path}").read()


def held(source_map: bytes) -> dict[str, str]:
    """The packages (and their versions) whose files the release was built from, as its source map names them."""
    found = {}
    for source in json.loads(source_map)["sources"]:
        for name, version in re.findall(r"\.pnpm/([^/_(]+)@([^/_(@]+)", source):
            found[name.replace("+", "/")] = version
    return found


def licence_text(tarball: bytes, path: str) -> str:
    text = member(tarball, path).decode("utf-8").replace("\r\n", "\n")
    if path.endswith(".js"):
        lines = []
        for line in text.splitlines():
            if not line.startswith("//"):
                break
            lines.append(line[2:].strip())
        text = "\n".join(lines)
    return text.strip() + "\n"


def notice(texts: dict[str, str]) -> str:
    """The comment the file starts with: the packages it holds code of, and their licence texts, each once."""
    lines = [f"/*! {CLIENT} {PACKAGES[CLIENT]['version']} as released, put here by scripts/vendor_livekit.py. It holds "
             "code of", ", ".join(f"{n} {PACKAGES[n]['version']} ({PACKAGES[n]['licence']})" for n in texts) + ".", ""]
    owners: dict[str, list[str]] = {}
    for name, text in texts.items():
        # LiveKit's packages carry the same Apache text.
        owners.setdefault("\n".join(line.rstrip() for line in text.splitlines()).strip(), []).append(name)
    for text, names in owners.items():
        lines += [f"{', '.join(names)}:", "", *text.splitlines(), ""]
    return "\n".join(line.replace("*/", "* /") for line in lines).rstrip() + "\n*/\n"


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


def make(local: Path | None) -> dict[Path, bytes]:
    """Every file this script makes, by its place in the tree."""
    tarballs = {name: fetch(name, p["version"], p["integrity"], local) for name, p in PACKAGES.items()}
    inside = held(member(tarballs[CLIENT], TAKEN + ".map"))
    pinned = {n: p["version"] for n, p in PACKAGES.items() if n not in (CLIENT, "@livekit/protocol")}
    if inside != pinned:
        raise SystemExit(f"refused: the release holds {inside}, pinned are {pinned}")
    # The messages between client and server are LiveKit's own second package, built into the release from elsewhere.
    asked = json.loads(member(tarballs[CLIENT], "package.json"))["dependencies"]["@livekit/protocol"]
    if asked != PACKAGES["@livekit/protocol"]["version"]:
        raise SystemExit(f"refused: the release asks for @livekit/protocol {asked}")
    texts = {name: licence_text(tarballs[name], p["licence_from"]) for name, p in PACKAGES.items()}
    out: dict[Path, bytes] = {}
    for name, text in texts.items():
        out[RECORD_OUT / f"LICENSE-{short(name)}"] = text.encode("utf-8")
        out[RECORD_OUT / short(name) / "package.json"] = manifest_of(member(tarballs[name], "package.json"))
    released = member(tarballs[CLIENT], TAKEN)
    body = SOURCE_MAP.sub("", released.decode("utf-8")) + "\n"
    out[OUT] = (notice(texts) + body).encode("utf-8")
    record = {
        "schema": "dockvault-vendored-v1",
        "purpose": "The browser's part of a group call through a media server; loaded only for such a call",
        "made_by": "scripts/vendor_livekit.py",
        "taken": {"package": CLIENT, "file": TAKEN, "sha384": sha384(released),
                  "left_out": "the pointer to its source map; LiveKit's workers",
                  "then": "the notice comment with the licence texts, put before the released file"},
        "packages": [{"name": n, "version": p["version"], "integrity": p["integrity"], "licence": p["licence"],
                      "licence_file": f"LICENSE-{short(n)}"} for n, p in PACKAGES.items()],
        "file": {"path": OUT.relative_to(ROOT).as_posix(), "global": "LivekitClient", "sha384": sha384(out[OUT])},
    }
    out[RECORD_OUT / "vendor.json"] = (json.dumps(record, indent=2) + "\n").encode("utf-8")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from", dest="local", type=Path, help="a folder of tarballs already downloaded")
    ap.add_argument("--check", action="store_true", help="compare with the tree and write nothing")
    args = ap.parse_args(argv)
    files = make(args.local)
    if args.check:
        differ = [p for p, data in files.items() if not p.is_file() or p.read_bytes() != data]
        for path in differ:
            print(f"{path.relative_to(ROOT).as_posix()} is not what the pinned releases make")
        # 1 when they differ.
        print(f"{len(files) - len(differ)} of {len(files)} files are what the pinned releases make")
        return 1 if differ else 0
    for path, data in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print("wrote", ", ".join(p.relative_to(ROOT).as_posix() for p in files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
