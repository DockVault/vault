"""The hybrid KEM MLKEM1024-P384 and ML-KEM-1024 against the published test vectors, on the server's library.

The vectors are in ``tests/fixtures/crypto/published-mlkem1024-p384/``, written by ``scripts/pq_vectors.py`` from
pinned upstream commits: ``draft-ietf-hpke-pq`` (HPKE with KEM 0x0051, HKDF-SHA384 and AES-256-GCM, the suite the
hybrid key wraps use), ``draft-irtf-cfrg-concrete-hybrid-kems`` (the KEM itself: seed, encapsulation, combiner),
NIST's ACVP sample vectors for ML-KEM-1024, and Wycheproof's ML-KEM-1024 files. Each is checked here on pyca's
``cryptography`` (the server's library) and on the reference's second implementation of the combiner and the HPKE
key schedule (``tests/hybrid_wrap_v3_reference.py``). ``tests/test_noble_vendor_js.py`` checks the same files on
the browser's library.

pyca takes no randomness from its caller, so the vectors that fix an encapsulation's randomness are checked on
pyca by decapsulation, and on the browser's library by both.

Offline: the vectors are committed, and their hashes are pinned in the folder's manifest.
"""
from __future__ import annotations

import functools
import gzip
import hashlib
import json
import struct
from pathlib import Path

import hybrid_wrap_v3_reference as ref
import pytest
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "tests" / "fixtures" / "crypto" / "published-mlkem1024-p384"
SUITE_ID = b"KEM" + struct.pack(">H", ref.KEM_ID)
FILES = ("hpke-pq-mlkem1024-p384.json", "concrete-mlkem1024-p384.json", "acvp-mlkem1024-keygen.json.gz",
         "acvp-mlkem1024-encapdecap.json.gz", "wycheproof-mlkem_1024_test.json.gz",
         "wycheproof-mlkem_1024_keygen_seed_test.json.gz", "wycheproof-mlkem_1024_encaps_test.json.gz",
         "LICENSE-wycheproof")


@functools.cache
def _manifest() -> dict:
    return json.loads((PUBLISHED / "manifest.json").read_text(encoding="utf-8"))


@functools.cache
def _raw(name: str) -> bytes:
    data = (PUBLISHED / name).read_bytes()
    return gzip.decompress(data) if name.endswith(".gz") else data


@functools.cache
def _load(name: str):
    return json.loads(_raw(name))


def _h(value: str) -> bytes:
    return bytes.fromhex(value)


def _cases(name: str, group_key: str | None = None, group_value: str | None = None) -> list:
    doc = _load(name)
    out = []
    for group in doc["testGroups"]:
        if group_key is None or group.get(group_key) == group_value:
            out.extend({**t, "_group": group} for t in group["tests"])
    return out


def labeled_derive(ikm: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """``SHAKE256.LabeledDerive`` of draft-ietf-hpke-pq, for the hybrid KEM's DeriveKeyPair."""
    labeled = (ikm + b"HPKE-v1" + SUITE_ID + struct.pack(">H", len(label)) + label + struct.pack(">H", length)
               + context)
    return hashlib.shake_256(labeled).digest(length)


# ------------------------------------------------------------------------------------------------ the files


def test_the_manifest_pins_every_file_and_its_source():
    """A published vector cannot be added, dropped or edited without changing its pin, and each names the upstream
    commit, path and hash it came from."""
    manifest = _manifest()
    assert manifest["test_only"] is True
    assert [f["path"] for f in manifest["files"]] == list(FILES)
    assert {p.name for p in PUBLISHED.iterdir()} == {"manifest.json", *FILES}
    for entry in manifest["files"]:
        assert hashlib.sha256(_raw(entry["path"])).hexdigest() == entry["sha256"], entry["path"]
        assert entry["gzip"] is entry["path"].endswith(".gz")
        source = entry["source"]
        assert len(source["commit"]) == 40 and len(source["sha256"]) == 64
        assert source["repo"] in {"hpkewg/hpke-pq", "cfrg/draft-irtf-cfrg-concrete-hybrid-kems",
                                  "usnistgov/ACVP-Server", "C2SP/wycheproof"}
        if entry["extract"] == "the file as published":
            assert entry["sha256"] == source["sha256"], entry["path"]


def test_each_file_holds_what_it_is_named_for():
    assert [v["kem_id"] for v in _load("hpke-pq-mlkem1024-p384.json")] == [ref.KEM_ID]
    assert len(_load("concrete-mlkem1024-p384.json")) == 10
    for name in FILES[2:7]:
        groups = _load(name)["testGroups"]
        assert groups and {g["parameterSet"] for g in groups} == {"ML-KEM-1024"}, name


# ------------------------------------------------------------------------------------------------ the hybrid KEM


@pytest.mark.parametrize("vector", _load("concrete-mlkem1024-p384.json"), ids=lambda v: v["seed"][:12])
def test_the_concrete_kem_vectors(vector):
    """draft-irtf-cfrg-concrete-hybrid-kems: the seed's expansion gives both halves and the public key; pyca's
    ML-KEM-1024 and P-384 decapsulate the ciphertext; and the reference's combiner gives the shared secret."""
    seed = _h(vector["seed"])
    mlkem_seed, scalar = ref.expand_seed(seed)
    assert mlkem_seed == _h(vector["decapsulation_key_pq"])
    assert scalar == _h(vector["decapsulation_key_t"])
    key = ref.HybridKey.from_seed(seed)
    assert key.public_key == _h(vector["encapsulation_key"])
    ref.check_public_key(key.public_key)
    kem = ref.decapsulate(key, _h(vector["ciphertext"]))
    assert kem["shared_secret"] == _h(vector["shared_secret"])
    # The draft's encapsulation randomness: 32 bytes for ML-KEM, then the one-time P-384 scalar. pyca cannot take
    # the ML-KEM part, but the P-384 half of the ciphertext follows from the scalar alone.
    randomness = _h(vector["randomness"])
    one_time = ref.p384_private(randomness[32:])
    assert ref.p384_point(one_time.public_key()) == _h(vector["ciphertext"])[ref.MLKEM1024_CT_BYTES:]


@pytest.mark.parametrize("scalar", (bytes(48), ref.P384_ORDER.to_bytes(48, "big"), b"\xff" * 48),
                         ids=("zero", "order", "above"))
def test_a_seed_whose_scalar_is_out_of_range_is_refused(monkeypatch, scalar):
    """P-384's seed share is one scalar long, so RandomScalar has no second try and the seed is refused. No real
    seed giving such a scalar is known (the chance is below 2^-192), so the XOF's output is replaced here."""

    class _Xof:
        def __init__(self, data):
            pass

        def digest(self, length):
            return bytes(range(64)) + scalar

    class _Hashlib:
        shake_256 = _Xof

    monkeypatch.setattr(ref, "hashlib", _Hashlib)
    with pytest.raises(ValueError, match="no P-384 scalar"):
        ref.expand_seed(bytes(32))
    with pytest.raises(ValueError, match="32 bytes"):
        ref.expand_seed(bytes(31))


def test_the_hpke_vector_opens_on_the_library_and_on_the_second_implementation():
    """draft-ietf-hpke-pq, MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM: the key pair from ikmR, the shared
    secret, the key schedule, every encryption at its sequence number, and the library's own decryption."""
    (vector,) = _load("hpke-pq-mlkem1024-p384.json")
    assert (vector["mode"], vector["kdf_id"], vector["aead_id"]) == (0, ref.KDF_ID, ref.AEAD_ID)
    seed = labeled_derive(_h(vector["ikmR"]), b"DeriveKeyPair", b"", ref.HYBRID_SEED_BYTES)
    assert seed == _h(vector["skRm"])
    key = ref.HybridKey.from_seed(seed)
    assert key.public_key == _h(vector["pkRm"])
    kem = ref.decapsulate(key, _h(vector["enc"]))
    assert kem["shared_secret"] == _h(vector["shared_secret"])
    schedule = ref.key_schedule(kem["shared_secret"], _h(vector["info"]))
    assert (schedule["key"], schedule["base_nonce"]) == (_h(vector["key"]), _h(vector["base_nonce"]))
    aead = AESGCM(schedule["key"])
    base = int.from_bytes(schedule["base_nonce"], "big")
    for seq, enc in enumerate(vector["encryptions"]):
        nonce = (base ^ seq).to_bytes(ref.NN, "big")
        assert aead.decrypt(nonce, _h(enc["ct"]), _h(enc["aad"])) == _h(enc["pt"])
    # The library's own path, at sequence 0, through its private-with-associated-data call (the public one takes
    # no associated data, and these vectors carry some).
    from cryptography.hazmat.bindings._rust import openssl as rust_openssl

    suite = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    first = vector["encryptions"][0]
    opened = rust_openssl.hpke._decrypt_with_aad(suite, _h(vector["enc"]) + _h(first["ct"]), key.library_key(),
                                                 info=_h(vector["info"]), aad=_h(first["aad"]))
    assert opened == _h(first["pt"])


def test_the_library_builds_a_hybrid_public_key_through_its_public_api_only():
    """The server checks a submitted hybrid key with names pyca exports: each half parsed from its bytes, then
    the hybrid key built from the two. No private module and no underscore name is needed."""
    assert {"MLKEM1024P384PublicKey", "MLKEM1024P384PrivateKey", "Suite", "KEM"} <= set(hpke.__all__)
    assert {"MLKEM1024PublicKey", "MLKEM1024PrivateKey"} <= {n for n in dir(mlkem) if not n.startswith("_")}
    (vector,) = _load("hpke-pq-mlkem1024-p384.json")
    public = _h(vector["pkRm"])
    ek_pq = mlkem.MLKEM1024PublicKey.from_public_bytes(public[:ref.MLKEM1024_EK_BYTES])
    ek_t = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public[ref.MLKEM1024_EK_BYTES:])
    hybrid = hpke.MLKEM1024P384PublicKey(ek_pq, ek_t)
    sealed = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM).encrypt(
        b"challenge", hybrid, info=b"x")
    key = ref.HybridKey.from_seed(_h(vector["skRm"]))
    opened = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM).decrypt(
        sealed, key.library_key(), info=b"x")
    assert opened == b"challenge"
    assert ek_t.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint) == \
        public[ref.MLKEM1024_EK_BYTES:]


# ------------------------------------------------------------------------------------------------ ML-KEM-1024


@pytest.mark.parametrize("case", _cases("acvp-mlkem1024-keygen.json.gz"), ids=lambda c: f"tc{c['tcId']}")
def test_acvp_key_generation(case):
    key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(_h(case["d"]) + _h(case["z"]))
    assert key.public_key().public_bytes_raw() == _h(case["ek"])


@pytest.mark.parametrize("case", _cases("acvp-mlkem1024-encapdecap.json.gz", "function", "encapsulationKeyCheck"),
                         ids=lambda c: f"tc{c['tcId']}")
def test_acvp_encapsulation_key_check(case):
    """FIPS 203's modulus check on an encapsulation key, which the server and every writer run on a hybrid key."""
    if case["testPassed"]:
        mlkem.MLKEM1024PublicKey.from_public_bytes(_h(case["ek"]))
    else:
        with pytest.raises(ValueError):
            mlkem.MLKEM1024PublicKey.from_public_bytes(_h(case["ek"]))


@pytest.mark.parametrize("case", _cases("wycheproof-mlkem_1024_keygen_seed_test.json.gz"),
                         ids=lambda c: f"tc{c['tcId']}")
def test_wycheproof_key_generation_from_a_seed(case):
    assert case["result"] == "valid"
    key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(_h(case["seed"]))
    assert key.public_key().public_bytes_raw() == _h(case["ek"])


@pytest.mark.parametrize("case", _cases("wycheproof-mlkem_1024_test.json.gz"), ids=lambda c: f"tc{c['tcId']}")
def test_wycheproof_decapsulation(case):
    """A seed and a ciphertext: the shared secret, or a refusal of a ciphertext of the wrong length. ML-KEM's
    implicit rejection answers a changed ciphertext with another secret, which the vectors give too."""
    seed, c = _h(case["seed"]), _h(case["c"])
    if case["result"] == "invalid":
        with pytest.raises(ValueError):
            key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
            key.decapsulate(c)
        return
    key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
    if case.get("ek"):
        assert key.public_key().public_bytes_raw() == _h(case["ek"])
    assert key.decapsulate(c) == _h(case["K"])


@pytest.mark.parametrize("case", _cases("wycheproof-mlkem_1024_encaps_test.json.gz"), ids=lambda c: f"tc{c['tcId']}")
def test_wycheproof_encapsulation_keys(case):
    """pyca takes no encapsulation randomness: here only whether it takes each key. A key it refuses must be one
    the vectors call invalid, and every valid key it takes; the browser's library checks the outputs."""
    if case["result"] == "valid":
        mlkem.MLKEM1024PublicKey.from_public_bytes(_h(case["ek"]))
    else:
        with pytest.raises(ValueError):
            mlkem.MLKEM1024PublicKey.from_public_bytes(_h(case["ek"]))
