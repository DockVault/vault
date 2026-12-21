#!/usr/bin/env python3
"""Fetch the published test vectors for the hybrid key wraps, check them, and write the files the tests read.

    python scripts/pq_vectors.py            # fetch from the pinned upstream commits
    python scripts/pq_vectors.py --from D   # use files already downloaded into D, each named by its key in SOURCES

Every source is pinned to an upstream commit and to the SHA-256 of the file at that commit; a file whose hash
differs is refused and nothing is written. The output goes to ``tests/fixtures/crypto/published-mlkem1024-p384/``:
each source as an extract (the entries for MLKEM1024-P384 or ML-KEM-1024 only), the larger ones compressed with
gzip, and ``manifest.json``, which records for each file its source, the rule that made the extract, and the
SHA-256 of the extract's uncompressed bytes. The tests check those hashes; they never reach the network.

Only the standard library is used.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "crypto" / "published-mlkem1024-p384"
RAW = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"

SOURCES = {
    "hpke-pq": {
        "repo": "hpkewg/hpke-pq", "commit": "6433c8fce0b8b749dfc86c1095081a88698ccfab",
        "tag": "draft-ietf-hpke-pq-05", "path": "test-vectors.json",
        "sha256": "35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c",
        "licence": "IETF Trust Legal Provisions (code components: Revised BSD License)",
    },
    "concrete": {
        "repo": "cfrg/draft-irtf-cfrg-concrete-hybrid-kems", "commit": "e76e1939fb5bec71d3d6c206de20ca2c008f1f80",
        "tag": "draft-irtf-cfrg-concrete-hybrid-kems-04", "path": "test-vectors.json",
        "sha256": "08b47d9fe5c827f7ceb20dd10a59bc853a949d6eaf0ad835405e86d833f92bad",
        "licence": "IETF Trust Legal Provisions (code components: Revised BSD License)",
    },
    "acvp-keygen": {
        "repo": "usnistgov/ACVP-Server", "commit": "3adf0837732eab0f801b387692b2db2166687208", "tag": None,
        "path": "gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json",
        "sha256": "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
        "licence": "NIST software: not subject to copyright in the United States",
    },
    "acvp-encapdecap": {
        "repo": "usnistgov/ACVP-Server", "commit": "3adf0837732eab0f801b387692b2db2166687208", "tag": None,
        "path": "gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json",
        "sha256": "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
        "licence": "NIST software: not subject to copyright in the United States",
    },
    "wycheproof-decaps": {
        "repo": "C2SP/wycheproof", "commit": "cb2308fa39a7451e03405ef4796d62dc9924d82d", "tag": None,
        "path": "testvectors_v1/mlkem_1024_test.json",
        "sha256": "17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a",
        "licence": "Apache License 2.0 (LICENSE-wycheproof)",
    },
    "wycheproof-keygen": {
        "repo": "C2SP/wycheproof", "commit": "cb2308fa39a7451e03405ef4796d62dc9924d82d", "tag": None,
        "path": "testvectors_v1/mlkem_1024_keygen_seed_test.json",
        "sha256": "cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5",
        "licence": "Apache License 2.0 (LICENSE-wycheproof)",
    },
    "wycheproof-encaps": {
        "repo": "C2SP/wycheproof", "commit": "cb2308fa39a7451e03405ef4796d62dc9924d82d", "tag": None,
        "path": "testvectors_v1/mlkem_1024_encaps_test.json",
        "sha256": "da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e",
        "licence": "Apache License 2.0 (LICENSE-wycheproof)",
    },
    "wycheproof-licence": {
        "repo": "C2SP/wycheproof", "commit": "cb2308fa39a7451e03405ef4796d62dc9924d82d", "tag": None,
        "path": "LICENSE", "sha256": "58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
        "licence": "Apache License 2.0",
    },
}

HPKE_KEM_MLKEM1024_P384 = 0x0051


def _hpke(raw: bytes) -> object:
    return [v for v in json.loads(raw) if v["kem_id"] == HPKE_KEM_MLKEM1024_P384]


def _concrete(raw: bytes) -> object:
    return json.loads(raw)["mlkem1024_p384"]


def _acvp(raw: bytes) -> object:
    doc = json.loads(raw)
    return {**{k: v for k, v in doc.items() if k != "testGroups"},
            "testGroups": [g for g in doc["testGroups"] if g["parameterSet"] == "ML-KEM-1024"]}


# name: (source, extract rule in words, extract function or None for the bytes as published, compress)
OUTPUTS = {
    "hpke-pq-mlkem1024-p384.json": ("hpke-pq", "the entries whose kem_id is 81 (0x0051, MLKEM1024-P384)", _hpke,
                                    False),
    "concrete-mlkem1024-p384.json": ("concrete", "the list under the key mlkem1024_p384", _concrete, False),
    "acvp-mlkem1024-keygen.json.gz": ("acvp-keygen", "the test groups whose parameterSet is ML-KEM-1024", _acvp,
                                      True),
    "acvp-mlkem1024-encapdecap.json.gz": ("acvp-encapdecap", "the test groups whose parameterSet is ML-KEM-1024",
                                          _acvp, True),
    "wycheproof-mlkem_1024_test.json.gz": ("wycheproof-decaps", "the file as published", None, True),
    "wycheproof-mlkem_1024_keygen_seed_test.json.gz": ("wycheproof-keygen", "the file as published", None, True),
    "wycheproof-mlkem_1024_encaps_test.json.gz": ("wycheproof-encaps", "the file as published", None, True),
    "LICENSE-wycheproof": ("wycheproof-licence", "the file as published", None, False),
}


def fetch(name: str, local: Path | None) -> bytes:
    src = SOURCES[name]
    if local is not None:
        data = (local / name).read_bytes()
    else:
        url = RAW.format(**src)
        with urllib.request.urlopen(url, timeout=60) as reply:
            data = reply.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != src["sha256"]:
        raise SystemExit(f"refused: {name} has SHA-256 {digest}, pinned {src['sha256']}")
    return data


def extract_bytes(fn, raw: bytes) -> bytes:
    if fn is None:
        return raw
    return (json.dumps(fn(raw), indent=1, sort_keys=True) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--from", dest="local", type=Path, help="a folder of files already downloaded")
    args = ap.parse_args(argv)
    raw = {name: fetch(name, args.local) for name in SOURCES}
    files, written = [], {}
    for out_name, (source, rule, fn, compress) in OUTPUTS.items():
        body = extract_bytes(fn, raw[source])
        written[out_name] = gzip.compress(body, compresslevel=9, mtime=0) if compress else body
        src = SOURCES[source]
        files.append({"path": out_name, "source": {k: src[k] for k in ("repo", "commit", "tag", "path", "sha256")},
                      "licence": src["licence"], "extract": rule, "gzip": compress,
                      "sha256": hashlib.sha256(body).hexdigest()})
    manifest = {"schema": "dockvault-published-vectors-v1", "test_only": True,
                "notice": "PUBLIC TEST VECTORS - NOT SECRETS - NEVER USED BY A DEPLOYMENT",
                "made_by": "scripts/pq_vectors.py", "files": files}
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in written.items():
        (OUT / name).write_bytes(data)
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(written)} files and manifest.json to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
