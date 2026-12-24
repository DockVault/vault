"""The published known answers of the crypto providers, held to vector files pinned by source and hash.

``tests/crypto_kat_vectors.py`` loads ``tests/fixtures/crypto/kat/``. These tests hold:

* the manifest pins every file's bytes, and the directory holds exactly the files it names;
* each file names its source and the date it was read, and its case list hashes to its pin; a set whose
  source document was not hashed, or has no URL, is listed here;
* each file is for an algorithm a suite in use names;
* a byte string written in parts is read, and hashed, as one value; a stated output length is the
  output's;
* every answer the server's providers embed (``app/core/crypto_providers/known_answers.py``) and every
  answer the browser's providers embed (``KNOWN_ANSWERS`` of ``static/js/crypto_providers.js``) is the
  value of a file's case, every case is embedded by at least one of them, and an answer added to either
  side fails until it is listed here;
* the loader refuses each kind of broken file, and says which rule it broke.

The vault's own answer, the frozen version-2 direct wrap the kem-dem wrap checks itself against, is not
a published one: ``tests/test_crypto_providers.py`` holds it to its file.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as HKDF_

import crypto_kat_vectors as vectors
from app.core import crypto_suites
from app.core.crypto_providers import known_answers as server

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
BROWSER_MODULE = ROOT / "static" / "js" / "crypto_providers.js"

ECDH = "ecdh-p384-nist-cavp.json"
HKDF = "hkdf-sha256-rfc5869.json"
HMAC = "hmac-sha256-rfc4231.json"
GCM = "aes-256-gcm-mcgrew-viega.json"
KEY_WRAP = "aes-256-key-wrap-rfc3394.json"
PBKDF2 = "pbkdf2-hmac-sha256-rfc7914.json"
SHA256 = "sha-256-fips-180-2.json"
HKDF384 = "hkdf-sha384-wycheproof.json"
HMAC384 = "hmac-sha384-rfc4231.json"
SHA384 = "sha-384-nist-examples.json"
HYBRID = "mlkem1024-p384-cfrg-hybrid-kems.json"

# Each file, with what it is for and its cases, in order; the providers embed every one.
GCM_AAD = "Test Case 16"
PBKDF2_ITERATED = "section 11, the second PBKDF2-HMAC-SHA256 vector"
FILES = {
    ECDH: ("kem", "ECDH P-384", ("[P-384] COUNT = 0",)),
    HKDF: ("kdf", "HKDF-SHA256", ("A.1, Test Case 1",)),
    HMAC: ("mac", "HMAC-SHA256", ("4.3, Test Case 2",)),
    GCM: ("aead", "AES-256-GCM", ("Test Case 14", GCM_AAD)),
    KEY_WRAP: ("key-wrap", "AES-256 key wrap", ("4.6, wrap 256 bits of key data with a 256-bit key",)),
    PBKDF2: ("kdf", "PBKDF2-HMAC-SHA256", ("section 11, the first PBKDF2-HMAC-SHA256 vector", PBKDF2_ITERATED)),
    SHA256: ("hash", "SHA-256", ("B.1",)),
    HKDF384: ("kdf", "HKDF-SHA384", ("tcId 58",)),
    HMAC384: ("mac", "HMAC-SHA384", ("4.3, Test Case 2",)),
    SHA384: ("hash", "SHA-384", ("one block message sample",)),
    HYBRID: ("kem", "MLKEM1024-P384", ("mlkem1024_p384, the first vector",)),
}

# Sets read without the hash of their source document, or without a URL for it. Their answers were
# taken into the providers' code from the source each names; no copy of the document was kept, so there
# is nothing to hash. Reading a set again from its source fills these in and takes it off this list.
UNHASHED = {ECDH, HKDF, HMAC, GCM, KEY_WRAP, PBKDF2, SHA256}
NO_URL = {ECDH, GCM, SHA256}


def _b(case: dict, *names: str) -> bytes:
    return b"".join(bytes.fromhex(case[name]) for name in names)


def _text(case: dict, name: str) -> str:
    return bytes.fromhex(case[name]).decode("ascii")


def _sha384(case: dict, name: str) -> str:
    """What the browser's module keeps of a value of 1,665 bytes: its SHA-384."""
    return hashlib.sha384(_b(case, name)).hexdigest()


PSK_LABEL = b"dockvault-zk-self-psk-v4"


def _psk(c) -> bytes:
    """The pre-shared key a note's hybrid wrap is made with, from the draft's seed: HKDF-SHA384 by the server's library,
    held to RFC 5869's construction by its own file. No draft has an answer for it."""
    return HKDF_(hashes.SHA384(), 48, None, PSK_LABEL).derive(bytes.fromhex(c["seed"]))


def _rejected(case: dict) -> str:
    """The hybrid secret of the case's KEM output with bit 0 of its first byte changed. ML-KEM answers a changed
    ciphertext with a secret of its own, SHAKE256 of the key's z and the ciphertext (FIPS 203, algorithm 18), and the
    draft's combiner takes that one as it takes the right one."""
    changed = bytearray(_b(case, "kem_output"))
    changed[0] ^= 0x01
    ciphertext, one_time_point = bytes(changed[:-97]), bytes(changed[-97:])
    z = hashlib.shake_256(_b(case, "seed")).digest(64)[32:]
    kem_secret = hashlib.shake_256(z + ciphertext).digest(32)
    scalar = ec.derive_private_key(int(case["expanded_scalar"], 16), ec.SECP384R1())
    agreed = scalar.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), one_time_point))
    own_point = _b(case, "public_key")[-97:]
    return hashlib.sha3_256(kem_secret + agreed + one_time_point + own_point + b"MLKEM1024-P384").hexdigest()


# Each answer the server's providers embed, and the value of its file's case it must equal.
SERVER = {
    "P384_PEER_POINT": (ECDH, lambda c: b"\x04" + _b(c, "qcavs_x", "qcavs_y")),
    "P384_SCALAR": (ECDH, lambda c: _b(c, "d_iut")),
    "P384_POINT": (ECDH, lambda c: b"\x04" + _b(c, "qiut_x", "qiut_y")),
    "P384_SHARED": (ECDH, lambda c: _b(c, "ziut")),
    "HKDF_SHA256_IKM": (HKDF, lambda c: _b(c, "ikm")),
    "HKDF_SHA256_SALT": (HKDF, lambda c: _b(c, "salt")),
    "HKDF_SHA256_INFO": (HKDF, lambda c: _b(c, "info")),
    "HKDF_SHA256_OKM": (HKDF, lambda c: _b(c, "okm")),
    "HMAC_SHA256_KEY": (HMAC, lambda c: _b(c, "key")),
    "HMAC_SHA256_MESSAGE": (HMAC, lambda c: _b(c, "data")),
    "HMAC_SHA256_TAG": (HMAC, lambda c: _b(c, "tag")),
    "AES_256_GCM_KEY": (GCM, lambda c: _b(c, "key")),
    "AES_256_GCM_NONCE": (GCM, lambda c: _b(c, "iv")),
    "AES_256_GCM_PLAINTEXT": (GCM, lambda c: _b(c, "plaintext")),
    "AES_256_GCM_SEALED": (GCM, lambda c: _b(c, "ciphertext", "tag")),
    "AES_256_GCM_AAD_KEY": (GCM, GCM_AAD, lambda c: _b(c, "key")),
    "AES_256_GCM_AAD_NONCE": (GCM, GCM_AAD, lambda c: _b(c, "iv")),
    "AES_256_GCM_AAD_AAD": (GCM, GCM_AAD, lambda c: _b(c, "aad")),
    "AES_256_GCM_AAD_PLAINTEXT": (GCM, GCM_AAD, lambda c: _b(c, "plaintext")),
    "AES_256_GCM_AAD_SEALED": (GCM, GCM_AAD, lambda c: _b(c, "ciphertext", "tag")),
}

# The server's own answer, held to the frozen direct wrap by tests/test_crypto_providers.py.
SERVER_OWN = {"KEM_DEM_SUITE", "KEM_DEM_RECIPIENT_SCALAR", "KEM_DEM_INFO", "KEM_DEM_AAD", "KEM_DEM_BODY",
              "KEM_DEM_PLAINTEXT"}

# Each answer the browser's providers embed, as the module writes it, and the value it must equal.
BROWSER = {
    ("p384", "peerPoint"): (ECDH, lambda c: "04" + c["qcavs_x"] + c["qcavs_y"]),
    ("p384", "scalar"): (ECDH, lambda c: c["d_iut"]),
    ("p384", "point"): (ECDH, lambda c: "04" + c["qiut_x"] + c["qiut_y"]),
    ("p384", "shared"): (ECDH, lambda c: c["ziut"]),
    ("hkdfSha256", "ikm"): (HKDF, lambda c: c["ikm"]),
    ("hkdfSha256", "salt"): (HKDF, lambda c: c["salt"]),
    ("hkdfSha256", "info"): (HKDF, lambda c: c["info"]),
    ("hkdfSha256", "okm"): (HKDF, lambda c: c["okm"]),
    ("pbkdf2Sha256", "password"): (PBKDF2, lambda c: _text(c, "password")),
    ("pbkdf2Sha256", "salt"): (PBKDF2, lambda c: _text(c, "salt")),
    ("pbkdf2Sha256", "iterations"): (PBKDF2, lambda c: c["iterations"]),
    ("pbkdf2Sha256", "dk"): (PBKDF2, lambda c: c["dk"]),
    ("pbkdf2Sha256Iterated", "password"): (PBKDF2, PBKDF2_ITERATED, lambda c: _text(c, "password")),
    ("pbkdf2Sha256Iterated", "salt"): (PBKDF2, PBKDF2_ITERATED, lambda c: _text(c, "salt")),
    ("pbkdf2Sha256Iterated", "iterations"): (PBKDF2, PBKDF2_ITERATED, lambda c: c["iterations"]),
    ("pbkdf2Sha256Iterated", "dk"): (PBKDF2, PBKDF2_ITERATED, lambda c: c["dk"]),
    ("hmacSha256", "key"): (HMAC, lambda c: _text(c, "key")),
    ("hmacSha256", "message"): (HMAC, lambda c: _text(c, "data")),
    ("hmacSha256", "tag"): (HMAC, lambda c: c["tag"]),
    ("aes256Gcm", "key"): (GCM, lambda c: c["key"]),
    ("aes256Gcm", "nonce"): (GCM, lambda c: c["iv"]),
    ("aes256Gcm", "plaintext"): (GCM, lambda c: c["plaintext"]),
    ("aes256Gcm", "sealed"): (GCM, lambda c: c["ciphertext"] + c["tag"]),
    ("aes256GcmAad", "key"): (GCM, GCM_AAD, lambda c: c["key"]),
    ("aes256GcmAad", "nonce"): (GCM, GCM_AAD, lambda c: c["iv"]),
    ("aes256GcmAad", "aad"): (GCM, GCM_AAD, lambda c: c["aad"]),
    ("aes256GcmAad", "plaintext"): (GCM, GCM_AAD, lambda c: c["plaintext"]),
    ("aes256GcmAad", "sealed"): (GCM, GCM_AAD, lambda c: c["ciphertext"] + c["tag"]),
    ("aes256KeyWrap", "kek"): (KEY_WRAP, lambda c: c["kek"]),
    ("aes256KeyWrap", "keyData"): (KEY_WRAP, lambda c: c["key_data"]),
    ("aes256KeyWrap", "wrapped"): (KEY_WRAP, lambda c: c["ciphertext"]),
    ("sha256", "message"): (SHA256, lambda c: _text(c, "message")),
    ("sha256", "digest"): (SHA256, lambda c: c["digest"]),
    ("hkdfSha384", "ikm"): (HKDF384, lambda c: c["ikm"]),
    ("hkdfSha384", "salt"): (HKDF384, lambda c: c["salt"]),
    ("hkdfSha384", "info"): (HKDF384, lambda c: c["info"]),
    ("hkdfSha384", "okm"): (HKDF384, lambda c: c["okm"]),
    ("hmacSha384", "key"): (HMAC384, lambda c: _text(c, "key")),
    ("hmacSha384", "message"): (HMAC384, lambda c: _text(c, "data")),
    ("hmacSha384", "tag"): (HMAC384, lambda c: c["tag"]),
    ("sha384", "message"): (SHA384, lambda c: _text(c, "message")),
    ("sha384", "digest"): (SHA384, lambda c: c["digest"]),
    ("mlkem1024P384", "seed"): (HYBRID, lambda c: c["seed"]),
    ("mlkem1024P384", "scalar"): (HYBRID, lambda c: c["expanded_scalar"]),
    ("mlkem1024P384", "publicKeySha384"): (HYBRID, lambda c: _sha384(c, "public_key")),
    # The draft's randomness is ML-KEM's 32-byte message, then the one-time P-384 scalar.
    ("mlkem1024P384", "message"): (HYBRID, lambda c: c["randomness"][:64]),
    ("mlkem1024P384", "oneTimeScalar"): (HYBRID, lambda c: c["randomness"][64:]),
    ("mlkem1024P384", "kemOutputSha384"): (HYBRID, lambda c: _sha384(c, "kem_output")),
    ("mlkem1024P384", "shared"): (HYBRID, lambda c: c["shared_secret"]),
    ("mlkem1024P384", "rejected"): (HYBRID, _rejected),
    ("mlkem1024P384", "pskLabel"): (HYBRID, lambda c: PSK_LABEL.decode("ascii")),
    ("mlkem1024P384", "psk"): (HYBRID, lambda c: _psk(c).hex()),
}


@pytest.fixture(scope="module")
def files() -> dict:
    return vectors.load_all()


@pytest.fixture(scope="module")
def browser_answers() -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the browser's known answers cannot be skipped into passing"
    script = "process.stdout.write(JSON.stringify(require(process.argv[1]).KNOWN_ANSWERS))"
    completed = subprocess.run([node, "-e", script, str(BROWSER_MODULE)], capture_output=True, text=True,
                               encoding="utf-8", timeout=60, cwd=ROOT)
    assert completed.returncode == 0, completed.stderr[-4000:]
    return json.loads(completed.stdout)


def _case(files: dict, name: str, wanted: str = None) -> dict:
    wanted = FILES[name][2][0] if wanted is None else wanted
    found = [c for c in files[name]["cases"] if c["id"] == wanted]
    assert len(found) == 1, f"{name} has no single case {wanted!r}"
    return found[0]


def _entry(entry) -> tuple:
    """(file, case id, value) of an entry: an entry without a case id is for its file's first case."""
    if len(entry) == 2:
        return entry[0], FILES[entry[0]][2][0], entry[1]
    return entry


def test_the_manifest_pins_every_file_and_the_directory_holds_no_other():
    manifest = json.loads((vectors.KAT_DIR / vectors.MANIFEST).read_text(encoding="utf-8"))
    pinned = {entry["path"]: entry["sha256"] for entry in manifest["vectors"]}
    on_disk = {p.name for p in vectors.KAT_DIR.iterdir()} - {vectors.MANIFEST, "README.md"}
    assert set(pinned) == on_disk == set(FILES)
    for name, sha256 in pinned.items():
        assert hashlib.sha256((vectors.KAT_DIR / name).read_bytes()).hexdigest() == sha256, name


def test_every_file_loads_and_its_case_list_hashes_to_its_pin(files):
    assert set(files) == set(FILES)
    for name, value in files.items():
        assert value["cases_sha256"] == hashlib.sha256(vectors.canonical_cases(value["cases"])).hexdigest()
        assert (value["role"], value["alg"]) == FILES[name][:2], name


def test_the_canonical_case_list_is_sorted_compact_ascii_json():
    cases = [{"id": "é", "b": "00", "a": 1}]
    assert vectors.canonical_cases(cases) == b'[{"a":1,"b":"00","id":"\\u00e9"}]'
    assert vectors.cases_sha256(cases) == hashlib.sha256(b'[{"a":1,"b":"00","id":"\\u00e9"}]').hexdigest()


def test_a_byte_string_written_in_parts_is_one_value_and_hashes_as_one():
    in_parts = [{"id": "x", "v": ["00", "0102"]}]
    whole = [{"id": "x", "v": "000102"}]
    assert vectors.joined_cases(in_parts) == whole
    assert vectors.canonical_cases(in_parts) == vectors.canonical_cases(whole) == b'[{"id":"x","v":"000102"}]'
    raw = json.loads((vectors.KAT_DIR / PBKDF2).read_text(encoding="utf-8"))
    assert isinstance(raw["cases"][0]["dk"], list), "the one value written in parts is read as one"
    assert vectors.load_file(vectors.KAT_DIR / PBKDF2)["cases"][0]["dk"] == "".join(raw["cases"][0]["dk"])


def test_each_file_names_its_source_and_the_date_it_was_read(files):
    for name, value in files.items():
        source = value["source"]
        assert source["reference"] and source["date_read"], name
    assert {n for n, v in files.items() if v["source"]["revision_sha256"] is None} == UNHASHED
    assert {n for n, v in files.items() if v["source"]["url"] is None} == NO_URL


def test_each_file_is_for_an_algorithm_a_suite_in_use_names(files):
    in_use = {(c.role, c.alg) for s in crypto_suites.REGISTRY.suites if s.usable for c in s.components}
    for name, value in files.items():
        assert (value["role"], value["alg"]) in in_use, name


def _server_answers() -> dict:
    return {name: value for name, value in vars(server).items()
            if name.isupper() and isinstance(value, (bytes, str))}


def test_every_answer_the_server_providers_embed_is_listed():
    assert set(_server_answers()) == set(SERVER) | SERVER_OWN
    assert not set(SERVER) & SERVER_OWN


def test_the_server_providers_embed_the_files_answers(files):
    embedded = _server_answers()
    for name, entry in SERVER.items():
        file_name, case_id, value = _entry(entry)
        assert embedded[name] == value(_case(files, file_name, case_id)), f"{name} is not the case of {file_name}"


def test_every_answer_the_browser_providers_embed_is_listed(browser_answers):
    embedded = {(group, field) for group, fields in browser_answers.items() for field in fields}
    assert embedded == set(BROWSER)


def test_the_browser_providers_embed_the_files_answers(browser_answers, files):
    for (group, field), entry in BROWSER.items():
        file_name, case_id, value = _entry(entry)
        expected = value(_case(files, file_name, case_id))
        assert browser_answers[group][field] == expected, f"{group}.{field} is not the case of {file_name}"
        assert type(browser_answers[group][field]) is type(expected), f"{group}.{field}"


def test_a_stated_output_length_is_the_length_of_the_output(files):
    """The lengths the self-tests pass as arguments, not as values, are held to the files this way."""
    assert _case(files, HKDF)["length"] == len(server.HKDF_SHA256_OKM) == len(_b(_case(files, HKDF), "okm"))
    for case_id in FILES[PBKDF2][2]:
        assert _case(files, PBKDF2, case_id)["length"] == len(_b(_case(files, PBKDF2, case_id), "dk")) == 64
    assert _case(files, HKDF384)["length"] == len(_b(_case(files, HKDF384), "okm")) == 64


def test_every_case_is_embedded_by_a_provider(files):
    embedded = {_entry(entry)[:2] for entry in (*SERVER.values(), *BROWSER.values())}
    assert embedded == {(name, case_id) for name, (_, _, ids) in FILES.items() for case_id in ids}
    for name, value in files.items():
        assert [c["id"] for c in value["cases"]] == list(FILES[name][2]), name


# --- The loader refuses a broken file -------------------------------------------------------------------


@pytest.fixture
def kat_copy(tmp_path) -> Path:
    target = tmp_path / "kat"
    shutil.copytree(vectors.KAT_DIR, target)
    assert set(vectors.load_all(target)) == set(FILES)
    return target


def _write(directory: Path, name: str, data: bytes, *, repin: bool = True) -> None:
    (directory / name).write_bytes(data)
    if repin:
        manifest_path = directory / vectors.MANIFEST
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in manifest["vectors"]:
            if entry["path"] == name:
                entry["sha256"] = hashlib.sha256(data).hexdigest()
        manifest_path.write_bytes((json.dumps(manifest, indent=2) + "\n").encode("ascii"))


def _edit(directory: Path, name: str, change, *, rehash_cases: bool = True) -> None:
    """Rewrite a file after ``change``, with its case hash and its pin made right, unless told not to."""
    value = json.loads((directory / name).read_text(encoding="utf-8"))
    change(value)
    if rehash_cases and "cases_sha256" in value and isinstance(value.get("cases"), list):
        value["cases_sha256"] = vectors.cases_sha256(value["cases"])
    _write(directory, name, (json.dumps(value, indent=2) + "\n").encode("ascii"))


def _refused(directory: Path, *words: str) -> str:
    with pytest.raises(vectors.KatError) as caught:
        vectors.load_all(directory)
    message = str(caught.value)
    for word in words:
        assert word in message, message
    return message


def test_a_changed_byte_is_refused_by_the_pin_of_the_file(kat_copy):
    data = (kat_copy / HMAC).read_bytes()
    changed = data.replace(b'"date_read": "2026-12-08"', b'"date_read": "2026-12-09"')
    assert changed != data and len(changed) == len(data)
    _write(kat_copy, HMAC, changed, repin=False)
    _refused(kat_copy, HMAC, "its bytes hash to", "manifest.json pins")


def test_a_changed_answer_is_refused_by_its_case_hash_even_when_the_file_is_pinned_again(kat_copy):
    def change(value):
        value["cases"][0]["tag"] = "00" + value["cases"][0]["tag"][2:]
    _edit(kat_copy, HMAC, change, rehash_cases=False)
    _refused(kat_copy, HMAC, "the case list hashes to", "but cases_sha256 is")


def test_a_removed_file_is_refused(kat_copy):
    (kat_copy / GCM).unlink()
    _refused(kat_copy, GCM, "in manifest.json and missing")


def test_a_file_the_manifest_does_not_name_is_refused(kat_copy):
    shutil.copyfile(kat_copy / GCM, kat_copy / "aes-256-gcm-other.json")
    _refused(kat_copy, "aes-256-gcm-other.json", "not in manifest.json")


def test_a_key_given_twice_is_refused(kat_copy):
    data = (kat_copy / SHA256).read_bytes().replace(b'"role": "hash",', b'"role": "hash",\n  "role": "hash",')
    _write(kat_copy, SHA256, data)
    _refused(kat_copy, SHA256, '"role" is given twice')


@pytest.mark.parametrize("change, words", [
    (lambda v: v.update(kat=[]), ("unknown ['kat']",)),
    (lambda v: v.pop("cases_sha256"), ("missing ['cases_sha256']",)),
    (lambda v: v["source"].pop("date_read"), ("source has the fields", "missing ['date_read']")),
    (lambda v: v.update(schema="dockvault-crypto-vector-v1"), ("the schema is not",)),
    (lambda v: v.update(notice="a secret"), ("public-test warning",)),
    (lambda v: v["source"].update(date_read="2026-02-30"), ("not a date that exists",)),
    (lambda v: v["source"].update(url="http://example.org"), ("neither null nor an https URL",)),
    (lambda v: v["source"].update(revision_sha256="AB" * 32), ("neither null nor a lowercase SHA-256",)),
    (lambda v: v.update(cases=[]), ("not a non-empty list",)),
    (lambda v: v["cases"][0].update(digest=v["cases"][0]["digest"].upper()), ("not lowercase hex",)),
    (lambda v: v["cases"][0].update(message="616"), ("not lowercase hex",)),
    (lambda v: v["cases"][0].update(length=1.0), ("neither lowercase hex nor a whole number",)),
    (lambda v: v["cases"][0].update(length=True), ("neither lowercase hex nor a whole number",)),
    (lambda v: v["cases"][0].update(Message="616263"), ("is not lowercase",)),
    (lambda v: v["cases"][0].update(digest=["ba", "7816BF"]), ("a list but not of parts",)),
    (lambda v: v["cases"][0].update(message=["61", "6"]), ("a list but not of parts",)),
    (lambda v: v["cases"][0].update(message=["61", ""]), ("a list but not of parts",)),
    (lambda v: v["cases"][0].update(message=["61", 62]), ("a list but not of parts",)),
    (lambda v: v["cases"][0].update(message=[]), ("a list but not of parts",)),
    (lambda v: v["cases"][0].pop("id"), ("has no id",)),
    (lambda v: v["cases"].append(dict(v["cases"][0])), ("is given twice",)),
])
def test_a_file_that_breaks_a_rule_is_refused_with_the_rule(kat_copy, change, words):
    _edit(kat_copy, SHA256, change)
    _refused(kat_copy, SHA256, *words)


def test_a_manifest_that_breaks_a_rule_is_refused(kat_copy):
    manifest_path = kat_copy / vectors.MANIFEST
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["vectors"].append(dict(manifest["vectors"][0]))
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _refused(kat_copy, "manifest.json names", "twice")
