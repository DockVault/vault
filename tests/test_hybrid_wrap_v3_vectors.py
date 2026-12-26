"""The hybrid key wraps of version 3: the reference, the frozen vectors and the document agree.

Specified by ``docs/design/vault-zk-hybrid-wrap-v3.md``; ``tests/test_zk_hybrid_wrap_v3_doc.py`` holds the document
to the suite registry, and its readers of the document's tables are used here. The web app reads the format, and
``tests/test_hybrid_wrap_v3_js.py`` holds its reader to the same vectors; nothing writes it yet. The reference
(``tests/hybrid_wrap_v3_reference.py``) imports no application code; the vectors in
``tests/fixtures/crypto/hybrid-wrap-v3/`` were made by it once and are pinned by hash.

pyca's HPKE takes no randomness from its caller, so no wrap can be sealed again to the same bytes. Each frozen wrap
is reproduced instead from its KEM output: the reference's second implementation decapsulates that fixed output with
the recipient's key and computes every other byte, and the library opens the wrap. Encapsulation itself is checked
by round trips between the library and the second implementation, both ways.

Offline: the reference runs on the standard library and pyca's ``cryptography``.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import struct
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as ref
import test_zk_hybrid_wrap_v3_doc as design
from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "hybrid-wrap-v3"
SPEC = "docs/design/vault-zk-hybrid-wrap-v3.md"
VECTORS = "hybrid-wrap-v3.json"
REFUSALS = "hybrid-wrap-v3-refusals.json"
FORMAT = "zero-knowledge hybrid key wrap v3"

CASE_FIELDS = {"name", "kind", "suite", "purpose", "label", "recipient_key", "context", "plaintext", "header",
               "context_bytes", "context_sha384", "info", "ss_pq", "ss_t", "shared_secret", "key", "base_nonce",
               "wrap_length", "wrap"}
SOURCE_FIELDS = {"reference", "url", "revision_sha256", "taken", "checked", "values"}
# The vault's hybrid team keys, each made from its 32-byte seed: the current generation's, and an older one's that
# the generation back-fill adds later.
TEAM_KEYS = ("team", "team generation 2")
BACKFILL_LIST = "team private key of an older generation, back-filled"
BACKFILL_TEAM = "team data key of an older generation, back-filled"


@functools.cache
def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _bytes(value) -> bytes:
    """A byte string of a vector file: lowercase hex, whole or as a list of parts read in order."""
    text = "".join(value) if isinstance(value, list) else value
    assert re.fullmatch(r"(?:[0-9a-f]{2})*", text), "lowercase hex"
    return bytes.fromhex(text)


def _prose(value) -> str:
    return " ".join(value)


def _cases() -> list:
    return _load(VECTORS)["cases"]


def _case(name: str) -> dict:
    (case,) = [c for c in _cases() if c["name"] == name]
    return case


def _refusals() -> list:
    return _load(REFUSALS)["cases"]


@functools.cache
def _keys() -> dict:
    return {k["name"]: ref.HybridKey(_bytes(k["mlkem1024_seed"]), _bytes(k["p384_scalar"]))
            for k in _load(VECTORS)["keys"]}


def _classical(name: str) -> bytes:
    (key,) = [k for k in _load(VECTORS)["classical_keys"] if k["name"] == name]
    return _bytes(key["public_key"])


def _team(case: dict) -> bytes | None:
    """The hybrid team public key a team private-key case names, as the server serves it."""
    return _keys()[case["team_key"]].public_key if "team_key" in case else None


def _ctx(case: dict, **changes) -> ref.Context:
    fields = {**case["context"], **changes}
    suite = fields["recipient_key_suite"]
    fields["recipient_key_suite"] = int(suite, 16) if isinstance(suite, str) else suite
    return ref.Context(**fields)


def _open(case: dict, blob: bytes | None = None, *, second: bool = False, **kw) -> bytes:
    key = _keys()[case["recipient_key"]]
    classical = _classical(case["classical_key"]) if "classical_key" in case else None
    kw.setdefault("classical_public_key", classical)
    kw.setdefault("team_public_key", _team(case))
    return ref.open_wrap(case["kind"], int(case["suite"], 16), _bytes(case["wrap"]) if blob is None else blob,
                         _ctx(case), key, second=second, **kw)


def _outcome(call, *, second: bool) -> tuple:
    kind, expected, blob, ctx, key, kw = call
    try:
        ref.open_wrap(kind, expected, blob, ctx, key, second=second, **kw)
    except ref.Refused as refused:
        return refused.answer, refused.step
    return ("opened",)


def _library_opens(blob: bytes, key: ref.HybridKey, info: bytes) -> bytes:
    return hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM).decrypt(
        blob[ref.HEADER_BYTES:], key.library_key(), info=info)


# --------------------------------------------------------------------------------------------------------------
# The pinned files
# --------------------------------------------------------------------------------------------------------------


def test_the_manifest_pins_the_exact_fixture_set():
    """A vector cannot be added, nor an existing one edited, without changing its pin."""
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == {
        "schema": "dockvault-crypto-manifest-v1",
        "test_only": True,
        "notice": vectors.NOTICE,
        "format": FORMAT,
        "vectors": manifest["vectors"],
    }
    listed = [entry["path"] for entry in manifest["vectors"]]
    assert listed == [VECTORS, REFUSALS]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", *listed}
    for entry in manifest["vectors"]:
        assert set(entry) == {"path", "sha256"}
        assert vectors.sha256_file(FIXTURE_DIR / entry["path"]) == entry["sha256"]


@pytest.mark.parametrize("name", (VECTORS, REFUSALS))
def test_every_vector_file_is_public_test_material_and_names_its_specification(name):
    value = _load(name)
    assert value["format"] == FORMAT
    assert value["spec"] == SPEC
    assert value["source_paths"] == ["tests/hybrid_wrap_v3_reference.py"]
    assert value["fixture_id"] == name[:-len(".json")]
    raw = (FIXTURE_DIR / name).read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    assert max(len(line) for line in raw.splitlines()) <= 120


def test_every_external_value_names_its_source_and_is_the_references():
    """Each value the reference takes from a document outside this repository is listed under that document, with
    where it was read and how far it was checked; and each listed value is the one the reference uses."""
    sources = _load(VECTORS)["sources"]
    seen = []
    for source in sources:
        assert set(source) == SOURCE_FIELDS
        assert _prose(source["reference"]) and _prose(source["checked"])
        assert source["url"].startswith("https://")
        assert source["revision_sha256"] is None or re.fullmatch(r"[0-9a-f]{64}", source["revision_sha256"])
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", source["taken"])
        for name, value in source["values"].items():
            held = getattr(ref, name)
            if isinstance(held, bytes):
                assert value == held.decode("ascii"), name
            elif name == "P384_ORDER":
                assert int.from_bytes(_bytes(value), "big") == held, name
            else:
                assert value == held, name
            seen.append(name)
    assert sorted(seen) == sorted(ref.EXTERNAL_VALUES) and len(seen) == len(set(seen))
    # No document was kept, so no source can claim the published vectors were checked.
    assert all(s["revision_sha256"] is None for s in sources)
    assert sum("Not yet checked against the draft's published test vectors." in _prose(s["checked"])
               for s in sources) == 3


def test_what_the_sources_say_was_checked_holds_here():
    """The checks a source names that need no download, run on the library and the standard library."""
    key = ref.HybridKey.named("member")
    assert len(key.mlkem.private_bytes_raw()) == ref.MLKEM1024_SEED_BYTES and key.mlkem_seed == \
        key.mlkem.private_bytes_raw()
    assert len(key.ek_pq) == ref.MLKEM1024_EK_BYTES
    secret, ciphertext = key.mlkem.public_key().encapsulate()
    assert (len(secret), len(ciphertext)) == (ref.MLKEM1024_SS_BYTES, ref.MLKEM1024_CT_BYTES)
    assert len(key.ek_t) == ref.P384_POINT_BYTES and len(key.p384_scalar) == ref.P384_SCALAR_BYTES
    assert ec.derive_private_key(ref.P384_ORDER - 1, ec.SECP384R1())
    with pytest.raises(ValueError):
        ec.derive_private_key(ref.P384_ORDER, ec.SECP384R1())
    assert hpke.KEM.MLKEM1024_P384.enc_length() == ref.ENC_BYTES
    assert hashlib.sha384(b"abc").hexdigest() == (
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
        "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
    assert hashlib.new(ref.BINDING_HASH).digest_size == ref.HASH_BYTES


def test_every_key_comes_from_its_name():
    """The keys are public test values made from their names, so no other key can have been put in a vector. The
    team key is a 32-byte seed of the hybrid key type, and its halves are that seed's expansion (section 2)."""
    for key in _load(VECTORS)["keys"]:
        assert ("seed" in key) == (key["name"] in TEAM_KEYS), key["name"]
        if "seed" in key:
            assert _bytes(key["seed"]) == ref.named_hybrid_seed(key["name"])
            assert len(_bytes(key["seed"])) == ref.HYBRID_SEED_BYTES
            seed, scalar = ref.expand_seed(_bytes(key["seed"]))
            assert ref.HybridKey.from_seed(_bytes(key["seed"])).public_key == _bytes(key["public_key"])
        else:
            seed, scalar = ref.named_key_material(key["name"])
        assert (_bytes(key["mlkem1024_seed"]), _bytes(key["p384_scalar"])) == (seed, scalar)
        public = ref.HybridKey(seed, scalar).public_key
        assert _bytes(key["public_key"]) == public and len(public) == ref.PUBLIC_KEY_BYTES
        assert _bytes(key["public_key_sha384"]) == hashlib.sha384(public).digest()
        assert ref.check_public_key(public)
    for key in _load(VECTORS)["classical_keys"]:
        scalar = ref.named_p384_scalar(key["name"])
        assert _bytes(key["p384_scalar"]) == scalar
        assert _bytes(key["public_key"]) == ref.p384_point(ref.p384_private(scalar).public_key())
    assert len({k["name"] for k in _load(VECTORS)["keys"]}) == len(_keys()) == 5


# --------------------------------------------------------------------------------------------------------------
# The reference reproduces the vectors
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_every_case_names_its_wrap_as_the_reference_does(case):
    assert set(case) - {"records", "classical_key", "team_key"} == CASE_FIELDS
    # The seed record of a team private-key list is expanded and checked (section 8): no case is marked otherwise.
    assert "seed_expansion" not in case
    assert ("classical_key" in case) == (case["kind"] == "teampriv")
    assert ("team_key" in case) == (case["kind"] == "teampriv")
    assert case.get("team_key", "team") in TEAM_KEYS
    wrap = ref.WRAPS[case["kind"]]
    assert (int(case["suite"], 16), case["purpose"], case["label"]) == (wrap.suite_id, wrap.purpose, wrap.label)
    assert case["recipient_key"] in _keys()
    if "records" in case:
        records = [ref.KeyRecord(int(r["key_suite_id"], 16), r["generation"], _bytes(r["secret"]))
                   for r in case["records"]]
        assert ref.encode_records(records) == _bytes(case["plaintext"])
        assert ref.parse_records(_bytes(case["plaintext"]), case["context"]["epoch"]) == records


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_reference_reproduces_every_vector_byte_for_byte(case):
    """Header, context, info, the KEM's two secrets and its shared secret, the key schedule and the whole wrap, from
    the wrap's fixed KEM output and the recipient's key."""
    wrap, key, ctx = ref.WRAPS[case["kind"]], _keys()[case["recipient_key"]], _ctx(case)
    blob = _bytes(case["wrap"])
    assert len(blob) == case["wrap_length"]
    assert wrap.min_wrap <= len(blob) <= wrap.max_wrap
    assert ref.header(wrap.suite_id, wrap.purpose) == _bytes(case["header"]) == blob[:ref.HEADER_BYTES]
    context = ref.context_bytes(wrap, ctx, key.public_key)
    assert context == _bytes(case["context_bytes"])
    assert hashlib.sha384(context).digest() == _bytes(case["context_sha384"])
    assert ref.info(wrap, ctx, key.public_key) == _bytes(case["info"])
    enc = blob[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.ENC_BYTES]
    derived = ref.derive(case["kind"], key, ctx, _bytes(case["plaintext"]), enc)
    for name in ("ss_pq", "ss_t", "shared_secret", "key", "base_nonce", "info"):
        assert derived[name] == _bytes(case[name]), name
    assert derived["wrap"] == blob


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_library_and_the_second_implementation_open_every_vector(case):
    key = _keys()[case["recipient_key"]]
    plaintext = _bytes(case["plaintext"])
    assert _open(case, stored_public_key=key.public_key) == plaintext
    assert _open(case, second=True, stored_public_key=key.public_key) == plaintext
    assert _library_opens(_bytes(case["wrap"]), key, _bytes(case["info"])) == plaintext


@pytest.mark.parametrize("kind", sorted(ref.WRAPS))
def test_encapsulation_round_trips_between_the_library_and_the_second_implementation(kind):
    """Neither side takes randomness from a caller, so encapsulation is checked by each opening the other's seal,
    and by the second implementation computing the library's whole wrap from the library's KEM output."""
    (case, *_rest) = [c for c in _cases() if c["kind"] == kind]
    key, ctx, plaintext = _keys()[case["recipient_key"]], _ctx(case), _bytes(case["plaintext"])
    for _ in range(3):
        by_library = ref.seal(kind, key.public_key, ctx, plaintext)
        by_second = ref.seal_second(kind, key.public_key, ctx, plaintext)
        assert by_library != by_second and len(by_library) == len(by_second) == len(_bytes(case["wrap"]))
        for blob in (by_library, by_second):
            assert _open(case, blob) == plaintext
            assert _open(case, blob, second=True) == plaintext
        enc = by_library[ref.HEADER_BYTES:ref.HEADER_BYTES + ref.ENC_BYTES]
        assert ref.derive(kind, key, ctx, plaintext, enc)["wrap"] == by_library


def test_the_second_implementations_hkdf_is_the_librarys():
    """The key schedule's HKDF-SHA384 is the standard library's HMAC written out (RFC 5869); it gives what the
    library's HKDF gives, with an empty salt and with a long one, and for lengths across block boundaries."""
    for salt in (b"", bytes(range(48)), bytes(200)):
        for ikm in (b"", b"\x0b" * 22, bytes(range(80))):
            prk = ref.hkdf_extract(salt, ikm)
            for length in (12, 32, 48, 49, 97):
                library = HKDF(algorithm=hashes.SHA384(), length=length, salt=salt or None, info=b"dv").derive(ikm)
                assert ref.hkdf_expand(prk, b"dv", length) == library
                assert ref.hkdf_expand(prk, b"dv", length) == HKDFExpand(
                    algorithm=hashes.SHA384(), length=length, info=b"dv").derive(prk)


def test_the_vectors_cover_what_the_document_promises():
    cases = _cases()
    assert {c["kind"] for c in cases} == set(ref.WRAPS)
    assert {c["context"]["subject_type"] for c in cases} == set(ref.SUBJECT_TYPES)
    assert {c["context"]["recipient_type"] for c in cases} == set(ref.RECIPIENT_TYPES)
    epochs = {c["context"]["epoch"] for c in cases}
    assert {0, 1, ref.MAX_GENERATION} <= epochs
    assert ref.MAX_GENERATION in {c["context"]["recipient_generation"] for c in cases}
    links = [_bytes(c["plaintext"]) for c in cases if c["kind"] == "linktoken"]
    assert any(not t.isascii() for t in links) and min(len(t) for t in links) == 1
    lists = {tuple(r["key_suite_id"] for r in c["records"]) for c in cases if c["kind"] == "teampriv"}
    assert lists == {("0x0101", "0x0102"), ("0x0101", "0x0102", "0x0106")}
    for case in cases:
        for record in case.get("records", ()):
            if record["key_suite_id"] == "0x0101":
                secret = _bytes(record["secret"])
                assert len(secret) == ref.CLASSICAL_PKCS8_BYTES and ref.classical_key(secret)
    assert min(len(_bytes(c["plaintext"])) for c in cases if c["kind"] == "teampriv") == ref.MIN_KEY_LIST
    # A team data-key wrap binds both axes: its epoch, and the team generation as its recipient's generation.
    teams = [c for c in cases if c["kind"] == "team"]
    assert [c["name"] for c in teams] == ["team data key", BACKFILL_TEAM]
    for team in teams:
        assert team["context"]["epoch"] != team["context"]["recipient_generation"]
        assert team["context"]["recipient_id"] == team["context"]["subject_id"]


def test_ids_in_another_case_are_lowered_before_they_are_encoded():
    case = _case("direct")
    upper = _ctx(case, subject_id=case["context"]["subject_id"].upper(),
                 recipient_id=case["context"]["recipient_id"].upper())
    key = _keys()[case["recipient_key"]]
    assert ref.info(ref.WRAPS["direct"], upper, key.public_key) == _bytes(case["info"])
    assert ref.open_wrap("direct", 0x0204, _bytes(case["wrap"]), upper, key) == _bytes(case["plaintext"])


def test_a_team_private_key_list_is_always_checked_against_the_classical_component():
    """Every generation with a hybrid team key has its classical key (section 3.2): a call site served no classical
    component refuses before opening, and a list is always held to that component's pair."""
    for name in ("team private key, with the classical key",
                 "team private key, with a key type this reader does not implement"):
        case = _case(name)
        for second in (False, True):
            with pytest.raises(ref.Refused) as refused:
                _open(case, classical_public_key=None, second=second)
            assert (refused.value.answer, refused.value.step) == (ref.WRAP_INVALID, "context")
            with pytest.raises(ref.Refused) as refused:
                _open(case, classical_public_key=_classical("not the team"), second=second)
            assert (refused.value.answer, refused.value.step) == (ref.WRAP_FAILED, "plaintext")
    later = _case("team private key, with a key type this reader does not implement")
    records = ref.parse_records(_open(later), later["context"]["epoch"])
    assert [r.key_suite_id for r in records] == [0x0101, 0x0102, 0x0106]


def _team_cases() -> list:
    return [c for c in _cases() if c["kind"] == "teampriv"]


def test_every_team_private_key_case_holds_the_seed_of_its_hybrid_team_key():
    """Section 8: exactly one record of 0x0102, a 32-byte seed; expanded, it gives the public key of the vault's
    hybrid wrap component of that generation, the key the case names."""
    assert len(_team_cases()) == 3
    for case in _team_cases():
        records = ref.parse_records(_bytes(case["plaintext"]), case["context"]["epoch"])
        (hybrid,) = [r for r in records if r.key_suite_id == ref.KEY_SUITE_HYBRID]
        assert len(hybrid.secret) == ref.HYBRID_SEED_BYTES
        (team,) = [k for k in _load(VECTORS)["keys"] if k["name"] == case["team_key"]]
        assert hybrid.secret == _bytes(team["seed"])
        expanded = ref.HybridKey.from_seed(hybrid.secret)
        assert expanded.public_key == _bytes(team["public_key"]) == _keys()[case["team_key"]].public_key
        assert (expanded.mlkem_seed, expanded.p384_scalar) == ref.expand_seed(hybrid.secret)
        # The seed is the team's, not the recipient's: the list is sealed to a member.
        assert case["recipient_key"] != case["team_key"]


def test_a_team_private_key_list_is_always_checked_against_the_hybrid_component(monkeypatch):
    """A call site served no hybrid team component refuses before opening (section 11, step 6), and a list whose
    seed gives another key, or no key, fails (step 8), in the library and in the second implementation."""
    other = ref.HybridKey.from_seed(ref.named_hybrid_seed("not the team")).public_key
    for case in _team_cases():
        for second in (False, True):
            with pytest.raises(ref.Refused) as refused:
                _open(case, team_public_key=None, second=second)
            assert (refused.value.answer, refused.value.step) == (ref.WRAP_INVALID, "context")
            for another in (other, _keys()["member"].public_key, _keys()["team"].public_key[:-1]):
                with pytest.raises(ref.Refused) as refused:
                    _open(case, team_public_key=another, second=second)
                assert (refused.value.answer, refused.value.step) == (ref.WRAP_FAILED, "plaintext")
            assert _open(case, second=second) == _bytes(case["plaintext"])

    def no_scalar(seed):
        raise ValueError("this seed gives no P-384 scalar (rejection sampling failed); draw another")

    # No real seed is known whose expansion fails (the chance is below 2^-192), so the expansion is replaced.
    monkeypatch.setattr(ref, "expand_seed", no_scalar)
    for case in _team_cases():
        with pytest.raises(ref.Refused) as refused:
            _open(case)
        assert (refused.value.answer, refused.value.step) == (ref.WRAP_FAILED, "plaintext")
        assert "gives no key" in str(refused.value)


def test_the_classical_record_has_one_encoding_and_its_pair_comes_from_the_scalar():
    scalar = ref.named_p384_scalar("team classical")
    key = ref.p384_private(scalar)
    canonical = ref.p384_pkcs8(scalar)
    assert len(canonical) == ref.CLASSICAL_PKCS8_BYTES and ref.classical_key(canonical)
    sec1 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())
    # The library loads the SEC1 form; the reference does not take it.
    assert serialization.load_der_private_key(sec1, None)
    with pytest.raises(ValueError, match="one PKCS#8 form"):
        ref.classical_key(sec1)
    assert ref.classical_point(key) == ref.p384_point(key.public_key()) == _classical("team classical")

    class EmbeddedPointOfAnother:
        """A key whose public point is not its scalar's, as a library that trusted an embedded point would load."""

        def private_numbers(self):
            return key.private_numbers()

        def public_key(self):
            return ref.p384_private(ref.named_p384_scalar("not the team")).public_key()

    assert ref.classical_point(EmbeddedPointOfAnother()) == _classical("team classical")


def test_the_reference_reads_what_this_build_implements_from_the_registry():
    """Step 3: a suite this build implements that is no version-3 suite of the kind is never WRAP_UNSUPPORTED;
    section 8: a skipped record's id is unlisted or a key's."""
    implemented = {int(s.id, 16) for s in REGISTRY.suites if s.status != "reserved"}
    for suite_id, (kind, status) in ref.registry_suites().items():
        assert ref.implemented_elsewhere(suite_id) == (suite_id in implemented and suite_id not in ref.BY_SUITE)
        assert ref.skippable_key_type(suite_id) == (kind == "key"), f"0x{suite_id:04x}"
    assert len(ref.registry_suites()) == len(REGISTRY.suites)
    assert ref.implemented_elsewhere(0x0203) and not ref.implemented_elsewhere(0x0204)
    assert not ref.implemented_elsewhere(0x0205) and ref.skippable_key_type(0x01f0)
    assert not ref.skippable_key_type(0x0000) and not ref.skippable_key_type(0xFFFF)


# --------------------------------------------------------------------------------------------------------------
# The generation back-fill of a hierarchical vault
# --------------------------------------------------------------------------------------------------------------


def test_the_back_fill_cases_are_of_an_older_generation_of_the_same_vault():
    """Generation 2 is older than the current generation 3 of the cases' vault: its team private-key list and the
    data key of one of its epochs, each bound to generation 2, with generation 2's own classical and hybrid keys."""
    current_list, current_team = _case("team private key, with the classical key"), _case("team data key")
    older_list, older_team = _case(BACKFILL_LIST), _case(BACKFILL_TEAM)
    assert older_list["context"]["epoch"] == older_team["context"]["recipient_generation"] == 2
    assert current_list["context"]["epoch"] == current_team["context"]["recipient_generation"] == 3
    assert older_team["context"]["epoch"] < current_team["context"]["epoch"]
    assert {c["context"]["subject_id"] for c in (current_list, current_team, older_list, older_team)} == \
        {older_team["context"]["recipient_id"]}
    assert older_list["context"]["recipient_id"] == current_list["context"]["recipient_id"]
    assert (older_list["team_key"], older_list["classical_key"]) == ("team generation 2", "team classical generation 2")
    assert older_team["recipient_key"] == "team generation 2"
    assert {r["generation"] for r in older_list["records"]} == {2}
    assert _classical("team classical generation 2") != _classical("team classical")
    assert _keys()["team generation 2"].public_key != _keys()["team"].public_key


@pytest.mark.parametrize("second", [False, True], ids=["library", "second implementation"])
def test_an_older_epoch_opens_through_the_seed_of_its_own_generation_only(second):
    """A member who holds generation 2 opens its list, expands the seed in it, and opens the epoch of generation 2
    with the key it gives; the current generation's team key does not open that epoch, and generation 2's key does
    not open an epoch of the current generation. Neither generation reaches the other's epochs."""
    older_list, older_team = _case(BACKFILL_LIST), _case(BACKFILL_TEAM)
    plaintext = _open(older_list, second=second, stored_public_key=_keys()["member"].public_key)
    records = ref.parse_records(plaintext, older_list["context"]["epoch"])
    (seed,) = [r.secret for r in records if r.key_suite_id == ref.KEY_SUITE_HYBRID]
    from_seed = ref.HybridKey.from_seed(seed)
    served = _keys()["team generation 2"].public_key
    assert from_seed.public_key == served
    assert ref.open_wrap("team", 0x0213, _bytes(older_team["wrap"]), _ctx(older_team), from_seed,
                         stored_public_key=served, second=second) == _bytes(older_team["plaintext"])
    current = _keys()["team"]
    for key, case in ((current, older_team), (from_seed, _case("team data key"))):
        for ctx in (_ctx(case), _ctx(case, recipient_generation={2: 3, 3: 2}[case["context"]["recipient_generation"]])):
            with pytest.raises(ref.Refused) as refused:
                ref.open_wrap("team", 0x0213, _bytes(case["wrap"]), ctx, key, second=second)
            assert (refused.value.answer, refused.value.step) == (ref.WRAP_FAILED, "open")


def test_the_wrap_sealed_to_the_current_generation_is_a_seal_of_the_older_epochs_key():
    """The refusal's wrap is the back-filled epoch's own data key, sealed to the current generation's team key
    under the context that key's writer binds: refused only because it is sealed to the wrong generation."""
    (refusal,) = [r for r in _refusals()
                  if r["name"] == "an older epoch sealed to the current team key"]
    case = _case(refusal["case"])
    assert case["name"] == BACKFILL_TEAM and (refusal["answer"], refusal["step"]) == (ref.WRAP_FAILED, "open")
    blob = _refusal_call(refusal)[2]
    as_current = _ctx(case, recipient_generation=3)
    for second in (False, True):
        assert ref.open_wrap("team", 0x0213, blob, as_current, _keys()["team"], second=second) == \
            _bytes(case["plaintext"])
    assert blob[:ref.HEADER_BYTES] == _bytes(case["header"]) and len(blob) == case["wrap_length"]
    assert blob != _bytes(case["wrap"])


def test_the_back_fill_refusals_read_across_generations():
    names = {r["name"]: r for r in _refusals() if r["case"] in (BACKFILL_LIST, BACKFILL_TEAM)}
    assert len(names) == 5
    assert {(r["answer"], r["step"]) for r in names.values()} == {(ref.WRAP_FAILED, "open"),
                                                                    (ref.WRAP_FAILED, "plaintext")}
    for refusal in names.values():
        edit = refusal["edit"]
        assert edit.get("key", "team") == "team" and edit.get("team_key", "team") == "team"
        assert edit.get("context", {}) in ({}, {"recipient_generation": 3}, {"epoch": 3})


# --------------------------------------------------------------------------------------------------------------
# The info and the context, pinned
# --------------------------------------------------------------------------------------------------------------

_WIDTHS = {"header": 8, "subject type": 1, "subject id": 36, "recipient type": 1, "recipient id": 36,
           "recipient key suite": 2, "recipient generation": 4, "recipient key hash": 48, "epoch": 4}


def _split(context: bytes) -> list:
    fields, at = [], 0
    while at < len(context):
        (length,) = struct.unpack(">H", context[at:at + 2])
        fields.append(context[at + 2:at + 2 + length])
        at += 2 + length
    assert at == len(context)
    return fields


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_context_layout_is_pinned(case):
    """Ten fields, each a two-byte big-endian length and its bytes, in the document's order, each its value."""
    fields = _split(_bytes(case["context_bytes"]))
    assert len(fields) == len(ref.CONTEXT_FIELDS) == 10
    named = dict(zip(ref.CONTEXT_FIELDS, fields))
    ctx, key = case["context"], _keys()[case["recipient_key"]]
    assert named["label"] == case["label"].encode("ascii")
    for name, width in _WIDTHS.items():
        assert len(named[name]) == width, name
    assert named["header"] == _bytes(case["header"])
    assert named["subject type"] == bytes([ref.SUBJECT_TYPES[ctx["subject_type"]]])
    assert named["subject id"] == ctx["subject_id"].encode("ascii")
    assert named["recipient type"] == bytes([ref.RECIPIENT_TYPES[ctx["recipient_type"]]])
    assert named["recipient id"] == ctx["recipient_id"].encode("ascii")
    assert named["recipient key suite"] == bytes.fromhex(ctx["recipient_key_suite"][2:])
    assert named["recipient generation"] == struct.pack(">I", ctx["recipient_generation"])
    assert named["recipient key hash"] == hashlib.sha384(key.public_key).digest()
    assert named["epoch"] == struct.pack(">I", ctx["epoch"])


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_info_layout_is_pinned(case):
    """info = len(label) || label || SHA-384(context): 1 + label + 48 bytes, never above 64."""
    info, label = _bytes(case["info"]), case["label"].encode("ascii")
    assert len(info) == 1 + len(label) + ref.HASH_BYTES <= ref.MAX_INFO
    assert info[0] == len(label) and info[1:1 + len(label)] == label
    assert info[1 + len(label):] == hashlib.sha384(_bytes(case["context_bytes"])).digest()
    assert info[1 + len(label):] == _bytes(case["context_sha384"])


def test_the_label_limit_is_pinned():
    assert (ref.MAX_LABEL, ref.MAX_INFO, ref.HASH_BYTES) == (15, 64, 48)
    for wrap in ref.WRAPS.values():
        assert 1 + len(wrap.label) + ref.HASH_BYTES <= ref.MAX_INFO
    assert ref.check_label("a" * 15) == b"a" * 15
    for bad in ("a" * 16, "", "Dv-w3-direct", "dv_w3", "-dv", "dv-", "dv--w3", "dv w3", "dv-w3-\u00e9", None, b"dv"):
        with pytest.raises(ValueError):
            ref.check_label(bad)
    with pytest.raises(ValueError):
        ref.info_for("dv-w3-sixteen-xx", b"")
    assert len(ref.info_for("a" * 15, b"")) == ref.MAX_INFO


def test_the_writer_refuses_what_the_format_does_not_allow():
    member = _keys()["member"]
    direct = _ctx(_case("direct"))
    good = _bytes(_case("direct")["plaintext"])
    for kind, ctx, plaintext in (
        ("direct", direct, good[:31]),
        ("direct", direct, good + b"\x00"),
        ("linktoken", _ctx(_case("note link token")), b""),
        ("linktoken", _ctx(_case("note link token")), b"x" * (ref.MAX_VARIABLE_PLAINTEXT + 1)),
        ("linktoken", _ctx(_case("note link token")), b"\xff"),
        ("teampriv", _ctx(_case("team private key, with the classical key")), b"\x00" * 42),
        ("teampriv", _ctx(_case("team private key, with the classical key")),
         ref.encode_records([ref.KeyRecord(0x0102, 3, b"s" * 32)])),
        ("linktoken", _ctx(_case("note link token")), ref.UTF8_BOM + b"x"),
        ("direct", _ctx(_case("direct"), recipient_key_suite=ref.KEY_SUITE_P384), good),
        ("direct", _ctx(_case("direct"), recipient_type="team"), good),
        ("direct", _ctx(_case("direct"), subject_type="note-link"), good),
        ("team", _ctx(_case("team data key"), recipient_id=_case("direct")["context"]["recipient_id"]), good),
        ("linktoken", _ctx(_case("note link token"), subject_type="vault"), b"x"),
        ("linktoken", _ctx(_case("note link token"), epoch=1), b"x"),
        ("direct", _ctx(_case("direct"), epoch=0), good),
        ("direct", _ctx(_case("direct"), recipient_generation=ref.MAX_GENERATION + 1), good),
        ("direct", _ctx(_case("direct"), epoch=True), good),
        ("direct", _ctx(_case("direct"), subject_id="{" + direct.subject_id + "}"), good),
        ("direct", _ctx(_case("direct"), recipient_id=direct.recipient_id.replace("-", "")), good),
    ):
        with pytest.raises(ValueError):
            ref.seal(kind, member.public_key, ctx, plaintext)
        with pytest.raises(ValueError):
            ref.seal_second(kind, member.public_key, ctx, plaintext)


def test_the_writer_refuses_a_public_key_section_2_refuses():
    member = _keys()["member"]
    ctx, dek = _ctx(_case("direct")), _bytes(_case("direct")["plaintext"])
    point = member.ek_t
    compressed = bytes([2 + (point[-1] & 1)]) + point[1:49]
    off_curve = point[:-1] + bytes([point[-1] ^ 1])
    high = b"\xff\xff" + member.ek_pq[2:]       # a coefficient of 4095, above q
    for bad in (member.public_key[:-1], member.public_key + b"\x00", member.ek_pq + compressed,
                member.ek_pq + compressed + bytes(48), member.ek_pq + off_curve, high + point, bytes(1665)):
        with pytest.raises(ValueError):
            ref.check_public_key(bad)
        with pytest.raises(ValueError):
            ref.seal("direct", bad, ctx, dek)
    # The library alone would take the compressed point: the check of its length and first byte is the reference's.
    assert ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), compressed)


def test_the_size_bounds_hold_at_both_ends():
    owner = _keys()["owner"]
    link = _ctx(_case("note link token"))
    top = ref.seal("linktoken", owner.public_key, link, b"t" * ref.MAX_VARIABLE_PLAINTEXT)
    assert len(top) == ref.WRAP_CEILING == ref.WRAPS["linktoken"].max_wrap
    assert ref.open_wrap("linktoken", 0x0242, top, link, owner) == b"t" * ref.MAX_VARIABLE_PLAINTEXT
    refused = _outcome(("linktoken", 0x0242, top + b"\x00", link, owner, {}), second=False)
    assert refused == (ref.WRAP_INVALID, "header-and-length")
    case = _case("team private key, with the classical key")
    member, team_priv = _keys()["member"], _ctx(case)
    held = {int(r["key_suite_id"], 16): _bytes(r["secret"]) for r in case["records"]}
    rest = ref.MAX_VARIABLE_PLAINTEXT - ref.MIN_KEY_LIST - 2 * ref.RECORD_HEAD_BYTES - ref.MAX_SECRET
    largest = ref.encode_records([ref.KeyRecord(0x0101, 3, held[0x0101]), ref.KeyRecord(0x0102, 3, held[0x0102]),
                                  ref.KeyRecord(0x0105, 3, b"a" * rest),
                                  ref.KeyRecord(0x0106, 3, b"b" * ref.MAX_SECRET)])
    assert len(largest) == ref.MAX_VARIABLE_PLAINTEXT == 6503 and ref.MIN_KEY_LIST == 237
    blob = ref.seal("teampriv", member.public_key, team_priv, largest)
    assert len(blob) == ref.WRAP_CEILING
    assert ref.open_wrap("teampriv", 0x0223, blob, team_priv, member, classical_public_key=_classical("team classical"),
                         team_public_key=_team(case)) == largest
    with pytest.raises(ValueError):
        ref.seal("teampriv", member.public_key, team_priv, largest + b"\x00")
    for case in _cases():
        assert len(_bytes(case["wrap"])) != 40, "the contract reads a 40-byte data-key wrap as the legacy wrap"


# --------------------------------------------------------------------------------------------------------------
# A flipped byte in each field is refused
# --------------------------------------------------------------------------------------------------------------

def _fields_of(blob: bytes) -> dict:
    """Where each field of a wrap lies, and the answer a flip of its lowest bit gets."""
    one = ref.HEADER_BYTES + ref.MLKEM1024_CT_BYTES
    sealed = ref.HEADER_BYTES + ref.ENC_BYTES
    return {
        "magic": (range(4), (ref.WRAP_INVALID, "version")),
        "version": (range(4, 5), (ref.WRAP_INVALID, "version")),
        "purpose": (range(5, 6), (ref.WRAP_INVALID, "purpose")),
        "suite": (range(6, 8), (ref.WRAP_INVALID, "suite")),
        "ML-KEM ciphertext": (range(8, one), (ref.WRAP_FAILED, "open")),
        "one-time point": (range(one, sealed), (ref.WRAP_INVALID, "kem-output")),
        "sealed plaintext": (range(sealed, len(blob) - ref.TAG_BYTES), (ref.WRAP_FAILED, "open")),
        "tag": (range(len(blob) - ref.TAG_BYTES, len(blob)), (ref.WRAP_FAILED, "open")),
    }


def _flipped(blob: bytes, at: int) -> bytes:
    changed = bytearray(blob)
    changed[at] ^= 0x01
    return bytes(changed)


def _call(case: dict, blob: bytes) -> tuple:
    classical = _classical(case["classical_key"]) if "classical_key" in case else None
    return (case["kind"], int(case["suite"], 16), blob, _ctx(case), _keys()[case["recipient_key"]],
            {"classical_public_key": classical, "team_public_key": _team(case)})


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_a_flipped_byte_in_each_field_of_a_wrap_is_refused(case):
    blob = _bytes(case["wrap"])
    fields = _fields_of(blob)
    assert sum(len(where) for where, _ in fields.values()) == len(blob)
    for name, (where, answer) in fields.items():
        for at in sorted({where[0], where[len(where) // 2], where[-1]}):
            for second in (False, True):
                assert _outcome(_call(case, _flipped(blob, at)), second=second) == answer, (name, at, second)


def test_every_byte_of_a_wrap_is_bound():
    case = _case("direct")
    blob = _bytes(case["wrap"])
    for name, (where, answer) in _fields_of(blob).items():
        for at in where:
            assert _outcome(_call(case, _flipped(blob, at)), second=False) == answer, (name, at)


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_a_changed_byte_in_each_context_field_does_not_open(case):
    """Each field of the context is bound: a change to any byte of its value, or of its length, gives another info,
    and the wrap does not open under it, in the library or in the second implementation."""
    blob, key = _bytes(case["wrap"]), _keys()[case["recipient_key"]]
    context, label = _bytes(case["context_bytes"]), case["label"]
    assert _library_opens(blob, key, ref.info_for(label, context)) == _bytes(case["plaintext"])
    at = 0
    for name, value in zip(ref.CONTEXT_FIELDS, _split(context)):
        for offset in sorted({at + 1, at + 2, at + 2 + len(value) - 1}):
            changed = bytearray(context)
            changed[offset] ^= 0x01
            info = ref.info_for(label, bytes(changed))
            with pytest.raises(InvalidTag):
                _library_opens(blob, key, info)
            schedule = ref.key_schedule(ref.decapsulate(key, blob[8:8 + ref.ENC_BYTES])["shared_secret"], info)
            with pytest.raises(InvalidTag):
                AESGCM(schedule["key"]).decrypt(schedule["base_nonce"], blob[8 + ref.ENC_BYTES:], b"")
        at += 2 + len(value)
    info = _bytes(case["info"])
    for offset in range(1 + len(label)):
        changed = bytearray(info)
        changed[offset] ^= 0x01
        with pytest.raises(InvalidTag):
            _library_opens(blob, key, bytes(changed))


# --------------------------------------------------------------------------------------------------------------
# The refusals
# --------------------------------------------------------------------------------------------------------------

def _refusal_call(refusal: dict) -> tuple:
    case = _case(refusal["case"])
    if "wrap" in refusal:
        blob = bytearray(_bytes(refusal["wrap"]))
        edit = {}
    else:
        blob = bytearray(_bytes(case["wrap"]))
        edit = refusal["edit"]
    for op in edit.get("wire", ()):
        assert set(op) <= {"op", "at", "hex", "to"}
        if op["op"] == "set":
            data = bytes.fromhex(op["hex"])
            blob[op["at"]:op["at"] + len(data)] = data
        elif op["op"] == "flip":
            blob[op["at"]] ^= 0x01
        elif op["op"] == "truncate":
            del blob[op["to"]:]
        else:
            assert op["op"] == "append"
            blob += bytes.fromhex(op["hex"])
    assert set(edit) <= {"wire", "read_as", "expected_suite", "context", "key", "stored_public_key",
                         "classical_key", "team_key"}
    kind = edit.get("read_as", case["kind"])
    expected = int(edit.get("expected_suite", case["suite"]), 16)
    key = _keys()[edit.get("key", case["recipient_key"])]
    stored = _keys()[edit["stored_public_key"]].public_key if "stored_public_key" in edit else None
    classical_name = edit.get("classical_key", case.get("classical_key"))
    classical = _classical(classical_name) if classical_name else None
    team_name = edit.get("team_key", case.get("team_key"))
    team = _keys()[team_name].public_key if team_name else None
    return (kind, expected, bytes(blob), _ctx(case, **edit.get("context", {})), key,
            {"stored_public_key": stored, "classical_public_key": classical, "team_public_key": team})


@pytest.mark.parametrize("refusal", _refusals(), ids=lambda r: r["name"])
def test_every_refusal_vector_answers_as_given(refusal):
    want = (refusal["answer"], refusal["step"])
    call = _refusal_call(refusal)
    assert _outcome(call, second=False) == want
    assert _outcome(call, second=True) == want


@pytest.mark.parametrize("refusal", [r for r in _refusals() if "wrap" in r], ids=lambda r: r["name"])
def test_every_wrap_of_a_refusal_is_a_seal_of_its_plaintext(refusal):
    """A refusal that carries its own wrap is refused for what it holds, not for its bytes: the library opens it to
    the plaintext it names, and the second implementation computes it from its KEM output."""
    case = _case(refusal["case"])
    blob, plaintext = _bytes(refusal["wrap"]), _bytes(refusal["plaintext"])
    key, ctx = _keys()[case["recipient_key"]], _ctx(case)
    assert blob[:ref.HEADER_BYTES] == _bytes(case["header"])
    assert _library_opens(blob, key, _bytes(case["info"])) == plaintext
    assert ref.derive(case["kind"], key, ctx, plaintext, blob[8:8 + ref.ENC_BYTES])["wrap"] == blob
    assert refusal["step"] == "plaintext"


def test_a_team_private_key_refusal_breaks_only_its_own_rule():
    """Each sealed refusal of a team private-key list holds the team's own seed, so it is refused for the rule it
    names and not for the seed; the one that holds another seed pairs its classical key with the team's."""
    team_seed = _bytes([k for k in _load(VECTORS)["keys"] if k["name"] == "team"][0]["seed"])
    other_seed = ref.named_hybrid_seed("not the team")
    without = {"no hybrid record", "a 31-byte hybrid seed", "a team seed that gives another key"}
    sealed = [r for r in _refusals() if "wrap" in r and _case(r["case"])["kind"] == "teampriv"]
    assert without <= {r["name"] for r in sealed}
    for refusal in sealed:
        plaintext = _bytes(refusal["plaintext"])
        assert (team_seed in plaintext) == (refusal["name"] not in without), refusal["name"]
    (other,) = [r for r in sealed if r["name"] == "a team seed that gives another key"]
    case = _case(other["case"])
    records = ref.parse_records(_bytes(other["plaintext"]), case["context"]["epoch"])
    assert [(r.key_suite_id, r.secret) for r in records] == [
        (ref.KEY_SUITE_P384, ref.p384_pkcs8(ref.named_p384_scalar(case["classical_key"]))),
        (ref.KEY_SUITE_HYBRID, other_seed)]
    assert (other["answer"], other["step"]) == (ref.WRAP_FAILED, "plaintext")
    (unserved,) = [r for r in _refusals() if r["name"] == "no hybrid team component is served"]
    assert unserved["edit"] == {"team_key": None} and (unserved["answer"], unserved["step"]) == (
        ref.WRAP_INVALID, "context")
    assert _bytes([r for r in sealed if r["name"] == "a 31-byte hybrid seed"][0]["plaintext"]).count(team_seed[:31])


def test_the_refusal_vectors_reach_every_step_and_every_answer():
    refusals = _refusals()
    assert all("route" not in r and {"answer", "step"} <= set(r) for r in refusals)
    assert {r["step"] for r in refusals} == set(ref.STEPS)
    assert {r["answer"] for r in refusals} == set(ref.ANSWERS)
    assert len({r["name"] for r in refusals}) == len(refusals)
    assert {r["case"] for r in refusals} <= {c["name"] for c in _cases()}


# --------------------------------------------------------------------------------------------------------------
# The reference is the document
# --------------------------------------------------------------------------------------------------------------


def test_the_references_wraps_are_the_documents_and_the_registrys():
    rows = design._wrap_rows()
    assert len(rows) == len(ref.WRAPS)
    for suite_id, name, kind, purpose, label, epoch in rows:
        wrap = ref.BY_SUITE[int(suite_id, 16)]
        assert (wrap.name, "wrap-" + wrap.kind, wrap.purpose, wrap.label, wrap.epoch) == \
            (name, kind, purpose, label, epoch.strip()), suite_id
        suite = REGISTRY.by_id(suite_id)
        assert (suite.name, suite.kind, suite.status) == (name, kind, "allowed")
    assert REGISTRY.by_id(f"0x{ref.KEY_SUITE_HYBRID:04x}").name == design.HYBRID_KEY
    assert REGISTRY.by_id(f"0x{ref.KEY_SUITE_P384:04x}").name == "dv-key-p384"
    labels = {row[0] for row in design._label_rows()}
    # The last is that of the calls (tests/call_keys_reference.py): listed so that no wrap takes it.
    assert labels == {w.label for w in ref.WRAPS.values()} | {ref.POP_LABEL, "dv-call-half"}


def test_the_references_sizes_are_the_documents():
    sizes = design._size_rows()
    for wrap in ref.WRAPS.values():
        plain, whole = sizes[f"0x{wrap.suite_id:04x}"]
        assert plain == (wrap.min_plaintext, wrap.max_plaintext), wrap.kind
        assert whole == (wrap.min_wrap, wrap.max_wrap), wrap.kind
    assert (ref.ENC_BYTES, ref.PUBLIC_KEY_BYTES, ref.TAG_BYTES, ref.WRAP_CEILING, ref.HEADER_BYTES) == \
        (design.ENC_BYTES, design.ENC_BYTES, design.TAG_BYTES, design.WRAP_CEILING, design.HEADER_BYTES)
    assert (ref.MAX_LABEL, ref.MAX_INFO, ref.HASH_BYTES) == (design.MAX_LABEL, design.MAX_INFO, design.HASH_BYTES)
    flat = design._flat(design._section("## 8. Plaintexts"))
    assert f"at most {ref.MAX_RECORDS} records, each `secret_length` 1 to {ref.MAX_SECRET:,}" in flat
    assert f"a {ref.HYBRID_SEED_BYTES}-byte seed" in flat


def test_the_references_context_is_the_documents():
    assert list(ref.CONTEXT_FIELDS) == [name for name, _width in design.CONTEXT_FIELDS]
    for name, width in design.CONTEXT_FIELDS:
        if name in _WIDTHS:
            assert str(_WIDTHS[name]) == width, name
    section = design._section("### 5.2 The context")
    subjects = ", ".join(f"`0x{v:02x}` {k.replace('-', ' ')}" for k, v in ref.SUBJECT_TYPES.items())
    recipients = ", ".join(f"`0x{v:02x}` {k}" for k, v in ref.RECIPIENT_TYPES.items())
    assert f"| {subjects} |" in section and f"| {recipients} |" in section
    assert "is 1 to 2^31 - 1; the link token's epoch is 0" in design._flat(section)
    assert ref.MAX_GENERATION == 2 ** 31 - 1


def test_the_documents_example_is_the_references():
    ex = design._example()
    wrap = ref.BY_SUITE[int(ex["suite"], 16)]
    ctx = ref.Context("vault", ex["vault id"], "user", ex["member id"], int(ex["key suite"], 16),
                      int(ex["generation"]), int(ex["data-key epoch"]))
    zero = bytes(ref.PUBLIC_KEY_BYTES)
    assert ex["public key"] == f"{ref.PUBLIC_KEY_BYTES} zero bytes" and ex["label"] == wrap.label
    context = ref.context_bytes(wrap, ctx, zero)
    assert ref.header(wrap.suite_id, wrap.purpose).hex() == ex["header (hex)"]
    assert len(context) == int(ex["context bytes"])
    assert hashlib.sha384(context).hexdigest() == ex["SHA-384(context)"]
    assert ref.info(wrap, ctx, zero).hex() == ex["info (hex)"]


def test_the_references_reading_order_is_the_documents():
    titles = re.findall(r"^\d\. \*\*(.+?)\.\*\*", design._section("## 11. Reading, and the answer for each failure"),
                        re.M)
    assert titles == ["The family and the version", "The purpose", "The suite", "The rest of the header and the length",
                      "The KEM output", "The context", "Opening", "The plaintext"]
    assert ref.STEPS == ("own-key", "version", "purpose", "suite", "header-and-length", "kem-output", "context",
                         "open", "plaintext")
    table = design._section("## 11. Reading, and the answer for each failure")
    assert set(re.findall(r"^\| `([A-Z_]+)` \|", table, re.M)) == set(ref.ANSWERS)


def test_the_reference_imports_no_application_code_and_nothing_imports_it():
    source = (ROOT / "tests" / "hybrid_wrap_v3_reference.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(?:from|import)\s+app\b", source, re.M)
    for path in sorted((ROOT / "app").rglob("*.py")):
        assert "hybrid_wrap_v3_reference" not in path.read_text(encoding="utf-8"), path
    assert isinstance(mlkem.MLKEM1024PrivateKey.from_seed_bytes(bytes(64)), mlkem.MLKEM1024PrivateKey)
    assert serialization.Encoding.X962
