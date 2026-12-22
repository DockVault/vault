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
import importlib.util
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
    # The bundler is a program that runs here, so each platform's copy is pinned like the packages it bundles.
    script = (ROOT / "scripts" / "vendor_noble.py").read_text(encoding="utf-8")
    pins = record["bundler"]["integrity"]
    assert set(pins) == {"linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64", "win32-x64"}
    for platform, pin in pins.items():
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", pin) and pin in script, platform
    assert "npx" not in script
    # Only the bundle is served: every file under static/ is listed in the signed list of web files.
    assert sorted(p.name for p in VENDOR.iterdir()) == ["noble-pq.js"]
    served = _packages_of(record["bundles"][0])
    assert served == ["@noble/post-quantum", "@noble/hashes"]
    assert sorted(p.relative_to(RECORD).as_posix() for p in RECORD.rglob("*") if p.is_file()) == sorted([
        "vendor.json", *(p["licence_file"] for p in record["packages"]),
        *(name.removeprefix("@noble/") + "/package.json" for name in served)])


def _packages_of(bundle: dict) -> list:
    """The packages whose files a bundle was made from."""
    return [p["name"] for p in _record()["packages"]
            if any(file.startswith(p["name"] + "/") for file in bundle["made_from"])]


def test_a_bill_of_materials_made_from_the_image_can_name_the_served_packages():
    """It finds a JavaScript package by its package.json. The image's build leaves out tests/ and the package.json at
    the top level, so these sit in docs/, each in a folder of its own."""
    record = {p["name"]: p["version"] for p in _record()["packages"]}
    for name in _packages_of(_record()["bundles"][0]):
        manifest = json.loads((RECORD / name.removeprefix("@noble/") / "package.json").read_text(encoding="utf-8"))
        assert (manifest["name"], manifest["version"], manifest["license"]) == (name, record[name], "MIT")
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "package.json" in ignored
    assert not [line for line in ignored if line.startswith(("docs", "**/package", "*.json", "**/*.json"))]


def test_each_package_is_pinned_and_ships_its_licence():
    script = (ROOT / "scripts" / "vendor_noble.py").read_text(encoding="utf-8")
    notices = {}
    for bundle in _record()["bundles"]:
        source = (ROOT / bundle["path"]).read_text(encoding="utf-8")
        notices[bundle["path"]] = source[:source.index("*/") + 2], _packages_of(bundle)
    for package in _record()["packages"]:
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", package["integrity"]), package["name"]
        assert package["integrity"] in script and package["version"] in script
        assert re.fullmatch(r"[0-9a-f]{40}", package["upstream_tag_commit"])
        assert package["licence"] == "MIT"
        text = (RECORD / package["licence_file"]).read_text(encoding="utf-8")
        assert text.startswith("The MIT License (MIT)") and "Paul Miller" in text
        # A bundle carries the licence text itself, as the licence asks of every copy, and names what it holds.
        for path, (notice, held) in notices.items():
            named = f"{package['name']} {package['version']}" in notice.splitlines()[0]
            assert named == (package["name"] in held), (path, package["name"])
            assert text.strip() in notice or package["name"] not in held, (path, package["name"])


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


# --------------------------------------------------------------------------- the scripts that made the files


def _script(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_record_and_the_vectors_manifest_are_what_the_scripts_own_tables_say():
    """The record is read by people and by the release's audit; the tables are what is fetched."""
    made, record = _script("vendor_noble"), _record()
    assert {p["name"]: (p["version"], p["integrity"], p["upstream_tag_commit"], p["licence_file"])
            for p in record["packages"]} == {
        name: (p["version"], p["integrity"], p["tag_commit"], made.LICENCES[name]) for name, p in made.PACKAGES.items()}
    assert record["bundler"]["version"] == made.ESBUILD and record["bundler"]["flags"] == made.FLAGS
    assert record["bundler"]["integrity"] == made.ESBUILD_INTEGRITY
    assert [(b["path"], b["global"], b["entry"]) for b in record["bundles"]] == [
        (b["out"].relative_to(ROOT).as_posix(), b["global"], b["entry"].splitlines()) for b in made.BUNDLES.values()]
    vectors = _script("pq_vectors")
    manifest = json.loads((vectors.OUT / "manifest.json").read_text(encoding="utf-8"))
    assert [(f["path"], f["source"], f["licence"], f["extract"], f["gzip"]) for f in manifest["files"]] == [
        (path, {k: vectors.SOURCES[source][k] for k in ("repo", "commit", "tag", "path", "sha256")},
         vectors.SOURCES[source]["licence"], rule, packed)
        for path, (source, rule, _extract, packed) in vectors.OUTPUTS.items()]


def test_each_script_refuses_a_file_that_is_not_the_pinned_one(tmp_path, monkeypatch):
    """One byte more than the pinned file, and nothing is written."""
    made, vectors = _script("vendor_noble"), _script("pq_vectors")
    name = "@noble/hashes"
    file = tmp_path / made.tarball_name(name, made.PACKAGES[name]["version"])
    good = b"a package"
    pin = "sha512-" + base64.b64encode(hashlib.sha512(good).digest()).decode("ascii")
    file.write_bytes(good)
    assert made.fetch(name, made.PACKAGES[name]["version"], pin, tmp_path) == good
    file.write_bytes(good + b"!")
    with pytest.raises(SystemExit, match="refused: noble-hashes-.* has integrity"):
        made.fetch(name, made.PACKAGES[name]["version"], pin, tmp_path)
    monkeypatch.setattr(vectors, "OUT", tmp_path / "out")
    for source in vectors.SOURCES:
        (tmp_path / source).write_bytes(b"[]")
    with pytest.raises(SystemExit, match="refused: hpke-pq has SHA-256"):
        vectors.main(["--from", str(tmp_path)])
    assert not (tmp_path / "out").exists()


RANDOM = r"""
const vm = require('vm');
const text = require('fs').readFileSync(process.argv[1], 'utf8');
const load = crypto => {
    const page = vm.createContext(crypto === undefined ? { TextEncoder } : { TextEncoder, crypto });
    vm.runInContext(text, page);
    return page.DockVaultNoble.ml_kem1024;
};
const hex = bytes => Buffer.from(bytes).toString('hex');
const kem = load(require('crypto').webcrypto);
const { publicKey } = kem.keygen();
const refused = crypto => ['keygen', 'encapsulate'].map(step => {
    try { load(crypto)[step](...(step === 'keygen' ? [] : [publicKey])); } catch (e) { return 'refused'; }
    return 'answered';
});
console.log(JSON.stringify({
    keys: [hex(kem.keygen().publicKey), hex(kem.keygen().publicKey)],
    secrets: [hex(kem.encapsulate(publicKey).sharedSecret), hex(kem.encapsulate(publicKey).sharedSecret)],
    none: refused(undefined),
    throws: refused({ getRandomValues() { throw new Error('no source'); } }),
}));
"""


def test_the_librarys_own_random_source_is_the_platforms_or_none():
    """The page never uses it: it hands in the seed and the message from its own source. Should a call ever leave
    them out, the library must draw from the platform's, and fail where there is none."""
    done = subprocess.run([shutil.which("node"), "-e", RANDOM, str(ROOT / WEB_BUNDLE)], capture_output=True, text=True,
                          encoding="utf-8", timeout=120, cwd=ROOT, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert len(set(out["keys"])) == 2 and len(set(out["secrets"])) == 2
    assert out["none"] == out["throws"] == ["refused", "refused"]


def test_the_app_fetches_the_library_only_when_it_is_asked_for():
    """The one tag that names it stands in a <template>, which a browser parses and does not run; no other page and no
    script names the file. tests/test_ui_pq_library.py runs it in a browser. (mutation: take the tag out of the
    <template>, or leave its integrity value out -> red.)"""
    pages = sorted((ROOT / "static").rglob("*.html"))
    named = {p.name: p.read_text(encoding="utf-8").count("vendor/noble") for p in pages}
    assert len(pages) > 3 and {name: n for name, n in named.items() if n} == {"index.html": 1}
    index = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    digest = base64.b64encode(hashlib.sha384((ROOT / WEB_BUNDLE).read_bytes()).digest()).decode()
    waiting = re.findall(r'<template id="pq-library"><script src="([^"?]*)[^"]*" integrity="([^"]*)"></script>'
                         r"</template>", index)
    assert waiting == [("/static/js/vendor/noble/noble-pq.js", f"sha384-{digest}")]
    scripts = [p for p in (ROOT / "static" / "js").glob("*.js") if "noble-pq" in p.read_text(encoding="utf-8")]
    assert scripts == []
