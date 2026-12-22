"""The browser's vendored ML-KEM and SHA-3: what is committed, the published vectors, and the server's library.

``static/js/vendor/noble/noble-pq.js`` is built by ``scripts/vendor_noble.py`` from pinned npm releases of noble;
``docs/third-party/noble/vendor.json`` records the pins and the bundle's hash, beside the licence files.
``tests/js/noble_vectors.js`` loads the bundle as a page does (a classic script, read through its one global) and
puts the hybrid KEM MLKEM1024-P384 together as a page will: ML-KEM-1024 and SHA-3 from the bundle, P-384 from the
platform. Here:

- the committed bundles are the ones ``vendor.json`` names, each package is pinned to its registry integrity value
  and ships its licence, and the served bundle defines what it should and no more;
- every published vector passes on the page's composition and on noble's own whole hybrid KEM;
- the page's composition and the server's library (pyca) agree in both directions: each decapsulates what the
  other encapsulated to keys from fresh seeds, and the composition opens what the library sealed with HPKE;
- the page's composition reproduces this repository's own frozen vectors: every version-3 wrap opens under an info
  it builds itself from the case's context, each team private-key list's seed gives the team key the case names,
  and the proof of possession opens, answers as the vector says, and does not open where it must not.

Node is required: the browser's library cannot be skipped into passing.
"""
from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import hybrid_wrap_v3_reference as ref
import pytest
import test_mlkem1024_p384_published as published
from cryptography.hazmat.primitives import hpke

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "static" / "js" / "vendor" / "noble"
RECORD = ROOT / "docs" / "third-party" / "noble"
HARNESS = ROOT / "tests" / "js" / "noble_vectors.js"
WEB_BUNDLE = "static/js/vendor/noble/noble-pq.js"
TEST_BUNDLE = "tests/js/vendor/noble-hybrid-test.js"
OWN = ROOT / "tests" / "fixtures" / "crypto"
OWN_SETS = ("hybrid_wrap_v3_keys", "hybrid_wrap_v3", "pq_registration_keys", "pq_registration_pop",
            "pq_registration_pop_open_refusals", "hybrid_wrap_v3_refusals", "fingerprint_components",
            "fingerprint_persons", "fingerprint_refusals")
ROUNDS = 6
# What the served bundle must not contain: code built from text, code loaded at run time, or the page's own state.
# Written in parts so that this file itself holds none of them.
NOT_IN_THE_BUNDLE = ("ev" + "al(", "new " + "Function", "imp" + "ort(", "importScripts", "XMLHttpRequest",
                     "fetch(", "WebAssembly", "document.", "localStorage")


def _node(*args: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser's library cannot be skipped into passing"
    done = subprocess.run([node, str(HARNESS), *args], capture_output=True, text=True, encoding="utf-8",
                          timeout=600, cwd=ROOT, check=False)
    assert done.returncode == 0, done.stderr[-4000:]
    return json.loads(done.stdout)


@functools.cache
def _record() -> dict:
    return json.loads((RECORD / "vendor.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def seen() -> dict:
    return _node()


def test_the_committed_bundles_are_the_ones_the_record_names():
    record = _record()
    assert [b["path"] for b in record["bundles"]] == [WEB_BUNDLE, TEST_BUNDLE]
    for bundle in record["bundles"]:
        digest = base64.b64encode(hashlib.sha384((ROOT / bundle["path"]).read_bytes()).digest()).decode("ascii")
        assert bundle["sha384"] == "sha384-" + digest, bundle["path"]
    assert record["bundler"]["name"] == "esbuild" and record["bundler"]["version"] == "0.28.2"
    assert record["bundler"]["flags"] == "--bundle --format=iife --target=es2020 --legal-comments=inline --charset=utf8"
    # Only the bundle is served: every file under static/ is listed in the signed list of web files.
    assert sorted(p.name for p in VENDOR.iterdir()) == ["noble-pq.js"]
    assert sorted(p.name for p in RECORD.iterdir()) == sorted(["vendor.json", *(
        p["licence_file"] for p in record["packages"])])


def test_each_package_is_pinned_and_ships_its_licence():
    script = (ROOT / "scripts" / "vendor_noble.py").read_text(encoding="utf-8")
    served = (ROOT / WEB_BUNDLE).read_text(encoding="utf-8")
    notice = served[:served.index("*/") + 2]
    for package in _record()["packages"]:
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package["integrity"]), package["name"]
        assert package["integrity"] in script and package["version"] in script
        assert re.fullmatch(r"[0-9a-f]{40}", package["upstream_tag_commit"])
        assert package["licence"] == "MIT"
        text = (RECORD / package["licence_file"]).read_text(encoding="utf-8")
        assert text.startswith("The MIT License (MIT)") and "Paul Miller" in text
        # The served file carries the licence text itself, as the licence asks of every copy.
        assert f"{package['name']} {package['version']}" in notice.splitlines()[0]
        assert text.strip() in notice, package["name"]


def test_the_served_bundle_defines_one_global_and_loads_nothing_more():
    """A classic script under ``script-src 'self'``: one global, and nothing that makes code from text or loads
    more code."""
    source = (ROOT / WEB_BUNDLE).read_text(encoding="utf-8")
    code = source[source.index("*/\n") + 3:]
    assert code.startswith("var DockVaultNoble = (() => {")
    assert len(re.findall(r"^var \w+", source, flags=re.MULTILINE)) == 1
    for banned in NOT_IN_THE_BUNDLE:
        assert banned not in source, banned


def test_the_served_bundle_exports_only_what_the_page_needs(seen):
    assert seen["exports"] == ["ml_kem1024", "sha3_256", "shake256"]


def test_every_published_vector_passes_in_the_browsers_library(seen):
    """Each set ran every vector of its file, and none failed. The counts are the files' own."""
    encapdecap = "acvp-mlkem1024-encapdecap.json.gz"
    expected = {
        "concrete_page": 10, "concrete_second": 10, "hpke": 1,
        "acvp_keygen": len(published._cases("acvp-mlkem1024-keygen.json.gz")),
        "acvp_encapsulation": len(published._cases(encapdecap, "function", "encapsulation")),
        "acvp_decapsulation": len(published._cases(encapdecap, "function", "decapsulation")),
        "acvp_encapsulation_key_check": len(published._cases(encapdecap, "function", "encapsulationKeyCheck")),
        "acvp_decapsulation_key_check": len(published._cases(encapdecap, "function", "decapsulationKeyCheck")),
        "wycheproof_keygen": len(published._cases("wycheproof-mlkem_1024_keygen_seed_test.json.gz")),
        "wycheproof_decaps": len(published._cases("wycheproof-mlkem_1024_test.json.gz")),
        "wycheproof_encaps": len(published._cases("wycheproof-mlkem_1024_encaps_test.json.gz")),
    }
    sets = {k: v for k, v in seen["sets"].items() if k not in OWN_SETS}
    assert {k: v["count"] for k, v in sets.items()} == expected
    assert all(n > 0 for n in expected.values())
    assert {k: v["failures"] for k, v in sets.items() if v["failures"]} == {}


def _own(name: str) -> dict:
    return json.loads((OWN / name).read_text(encoding="utf-8"))


def test_the_browsers_composition_reproduces_this_repositorys_own_vectors(seen):
    """Each set ran every case of its file, and none failed. The counts are the files' own."""
    wraps = _own("hybrid-wrap-v3/hybrid-wrap-v3.json")
    registration = _own("pq-registration-v1/pq-registration-v1.json")
    refusals = _own("pq-registration-v1/pq-registration-v1-refusals.json")
    wrap_refusals = _own("hybrid-wrap-v3/hybrid-wrap-v3-refusals.json")
    fingerprints = _own("fingerprint-sha384-v1/fingerprint-sha384-v1.json")
    back_filled = [r for r in wrap_refusals["cases"] if r["case"].endswith("back-filled")]
    # The refusals made from the back-filled cases: read with another key, another context, other bytes, or checked
    # against another team key.
    assert len(back_filled) == 5 and {r["answer"] for r in back_filled} == {"WRAP_FAILED"}
    assert {k for r in back_filled for k in r["edit"]} == {"key", "context", "wire", "team_key"}
    expected = {
        "hybrid_wrap_v3_keys": len(wraps["keys"]),
        "hybrid_wrap_v3": len(wraps["cases"]),
        "pq_registration_keys": len(registration["keys"]),
        "pq_registration_pop": len([c for c in registration["cases"] if c["kind"] == "pop"]),
        "pq_registration_pop_open_refusals": len([r for r in refusals["cases"] if r["kind"] == "pop-open"]),
        "hybrid_wrap_v3_refusals": len(back_filled),
        "fingerprint_components": len(fingerprints["components"]),
        "fingerprint_persons": len(fingerprints["persons"]),
        "fingerprint_refusals": len(fingerprints["refusals"]),
    }
    assert set(expected) == set(OWN_SETS)
    sets = seen["sets"]
    assert {k: sets[k]["count"] for k in OWN_SETS} == expected
    assert all(n > 0 for n in expected.values())
    assert {k: sets[k]["failures"] for k in OWN_SETS if sets[k]["failures"]} == {}
    # Every team private-key list was read, and the seed of each, expanded in the browser, gave its team key.
    team_lists = [c["name"] for c in wraps["cases"] if c["kind"] == "teampriv"]
    assert team_lists
    assert sets["hybrid_wrap_v3"]["team_keys_from_seeds"] == team_lists


def test_the_browsers_composition_and_the_servers_library_agree_both_ways(tmp_path):
    seeds = [os.urandom(32) for _ in range(ROUNDS)]
    keys = [ref.HybridKey.from_seed(s) for s in seeds]
    to_browser = [ref.encapsulate(k.public_key) for k in keys]
    suite = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    plaintexts = [os.urandom(32 + i) for i in range(ROUNDS)]
    infos = [os.urandom(16 + i) for i in range(ROUNDS)]
    sealed = [suite.encrypt(p, k.library_key().public_key(), info=i) for p, k, i in zip(plaintexts, keys, infos)]
    ops = {
        "decapsulate": [{"seed": s.hex(), "enc": e["enc"].hex()} for s, e in zip(seeds, to_browser)],
        "encapsulate": [{"public_key": k.public_key.hex()} for k in keys],
        "open": [{"seed": s.hex(), "wrap": w.hex(), "info": i.hex()} for s, w, i in zip(seeds, sealed, infos)],
    }
    file = tmp_path / "ops.json"
    file.write_text(json.dumps(ops), encoding="utf-8")
    out = _node(str(file))
    assert [bytes.fromhex(r["shared_secret"]) for r in out["decapsulate"]] == [e["shared_secret"]
                                                                               for e in to_browser]
    for key, result in zip(keys, out["encapsulate"]):
        assert ref.decapsulate(key, bytes.fromhex(result["enc"]))["shared_secret"] == bytes.fromhex(
            result["shared_secret"])
    assert [bytes.fromhex(r["plaintext"]) for r in out["open"]] == plaintexts
