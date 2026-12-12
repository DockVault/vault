"""The signed statements of version 1: the reference, the frozen vectors and the document agree.

Specified by ``docs/design/vault-signed-statements-v1.md``; ``tests/test_signed_statements_v1_doc.py`` holds the
document to the suite registry and the client crypto-error contract, and its copy of the format is used here. No
build signs or verifies a statement yet, and the signature suite stays reserved: these fix the bytes before one does.
The reference (``tests/signed_statements_reference.py``) imports no application code; the vectors in
``tests/fixtures/crypto/signed-statements-v1/`` were made by it once and are pinned by hash.

ECDSA draws a fresh nonce for each signature, so a writer's signature cannot be made again. The vectors were signed
with deterministic nonces: each is signed again here to the same bytes, and verified three times, by pyca, by the
reference's second verifier written from FIPS 186-5, and by Node's WebCrypto.

Offline: the standard library, pyca's ``cryptography`` and Node.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as hybrid
import signed_statements_reference as ref
import test_signed_statements_v1_doc as design
import zk_key_proof_reference as zk
from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "signed-statements-v1"
NODE_HARNESS = ROOT / "tests" / "js" / "signed_statements_v1.js"
SPEC = "docs/design/vault-signed-statements-v1.md"
VECTORS = "signed-statements-v1.json"
REFUSALS = "signed-statements-v1-refusals.json"
FORMAT = "signed statements v1"
SOURCE_PATHS = ["tests/signed_statements_reference.py"]

CASE_FIELDS = {"name", "purpose", "type", "suite", "signer", "fields", "header", "unsigned", "message_length",
               "digest", "signature", "length"}
CASE_EXTRA = {"data_key", "new_epoch_statement_of", "previous_epoch_statement_of"}
SOURCE_FIELDS = {"reference", "url", "revision_sha256", "taken", "checked", "values"}
REFUSAL_FIELDS = {"name", "case", "made", "answer", "step"}
REFUSAL_EXTRA = {"wire", "unsigned", "fields", "signer_fields", "prefix", "hash", "signed_by", "statement", "verify"}
SHA384_ABC = ("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
              "8086072ba1e7cc2358baeca134c825a7")
CODEC_ENCODING = {"team-components": "list", "wrap-suites": "list", "bundle-components": "list", "key-suites": "list"}


@functools.cache
def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _bytes(value) -> bytes:
    """A byte string of a vector file: lowercase hex, whole or as a list of parts read in order."""
    text = "".join(value) if isinstance(value, list) else value
    assert re.fullmatch(r"(?:[0-9a-f]{2})*", text), "lowercase hex"
    return bytes.fromhex(text)


def _cases() -> list:
    return _load(VECTORS)["cases"]


def _case(name: str) -> dict:
    (case,) = [c for c in _cases() if c["name"] == name]
    return case


def _refusals() -> list:
    return _load(REFUSALS)["cases"]


def _suite(text: str) -> int:
    assert re.fullmatch(r"0x[0-9a-f]{4}", text), text
    return int(text, 16)


@functools.cache
def _signing_keys() -> dict:
    return {k["name"]: ref.SigningKey(int.from_bytes(_bytes(k["scalar"]), "big"))
            for k in _load(VECTORS)["signing_keys"]}


@functools.cache
def _public_keys() -> dict:
    return {k["name"]: (_suite(k["key_suite"]), _bytes(k["public_key"]), k["made"])
            for k in _load(VECTORS)["public_keys"]}


def _key_hash(name: str) -> bytes:
    return ref.key_hash(_public_keys()[name][1])


def _fields(statement_type: int, values: dict) -> dict:
    """A case's fields as the reference holds them: public keys named in the vectors become their key hashes."""
    out = {}
    codecs = dict(ref.FIELDS[statement_type])
    for name, value in values.items():
        codec = codecs[name]
        if codec in ("hash", "check"):
            out[name] = _bytes(value)
        elif codec == "u16":
            out[name] = _suite(value)
        elif codec == "team-components":
            out[name] = [{"role": e["role"], "key_suite": _suite(e["key_suite"]),
                          "key_hash": _key_hash(e["public_key"])} for e in value]
        elif codec in ("wrap-suites", "key-suites"):
            out[name] = [_suite(s) for s in value]
        elif codec == "bundle-components":
            out[name] = [{"key_suite": _suite(e["key_suite"]), "generation": e["generation"],
                          "key_hash": _key_hash(e["public_key"])} for e in value]
        else:
            out[name] = value
    return out


def _type(case: dict) -> int:
    return ref.TYPE_BY_NAME[case["type"]]


def _signer_block(case: dict) -> dict:
    key = _signing_keys()[case["signer"]["key"]]
    return {"signer_id": case["signer"]["user_id"], "signer_generation": case["signer"]["generation"],
            "signer_key_hash": key.key_hash}


def _signer(case: dict) -> ref.SignerKey:
    return ref.SignerKey(case["signer"]["user_id"], case["signer"]["generation"],
                         _signing_keys()[case["signer"]["key"]].point)


def _statement(case: dict) -> bytes:
    return _bytes(case["unsigned"]) + _bytes(case["signature"])


def _answer(blob: bytes, statement_type: int, signer: ref.SignerKey, **kw) -> tuple:
    try:
        ref.verify(blob, expected_type=statement_type, signer=signer, **kw)
    except ref.Refused as refused:
        return refused.answer, refused.step
    return ("verified",)


def _node(items: list) -> dict:
    node = shutil.which("node")
    assert node, "Node is required"
    done = subprocess.run([node, str(NODE_HARNESS)], input=json.dumps({"items": items}), capture_output=True,
                          text=True, timeout=600, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)["results"]


# --------------------------------------------------------------------------------------------------------------
# The pinned files
# --------------------------------------------------------------------------------------------------------------


def test_the_manifest_pins_the_exact_fixture_set():
    """A vector cannot be added, nor an existing one edited, without changing its pin."""
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "dockvault-crypto-manifest-v1" and manifest["test_only"] is True
    assert manifest["notice"] == vectors.NOTICE and manifest["format"] == FORMAT
    pinned = {v["path"]: v["sha256"] for v in manifest["vectors"]}
    assert set(pinned) == {VECTORS, REFUSALS}
    assert {p.name for p in FIXTURE_DIR.iterdir()} == set(pinned) | {"manifest.json"}
    for name, sha in pinned.items():
        assert vectors.sha256_file(FIXTURE_DIR / name) == sha, name


@pytest.mark.parametrize("name", [VECTORS, REFUSALS, "manifest.json"])
def test_each_file_is_ascii_with_short_lines(name):
    raw = (FIXTURE_DIR / name).read_bytes()
    raw.decode("ascii")
    assert raw.endswith(b"\n") and b"\r" not in raw
    assert max(len(line) for line in raw.splitlines()) <= 120


@pytest.mark.parametrize("name", [VECTORS, REFUSALS])
def test_each_file_carries_its_metadata(name):
    vector = _load(name)
    assert vector["format"] == FORMAT and vector["spec"] == SPEC and vector["source_paths"] == SOURCE_PATHS
    assert vector["fixture_id"] == name.removesuffix(".json")
    assert isinstance(vector["description"], list) and all(vector["description"])
    assert (ROOT / SPEC).is_file() and all((ROOT / p).is_file() for p in SOURCE_PATHS)


def test_each_case_and_refusal_has_exactly_its_fields():
    names = [c["name"] for c in _cases()]
    assert len(names) == len(set(names)) == 17
    for case in _cases():
        assert CASE_FIELDS <= set(case) <= CASE_FIELDS | CASE_EXTRA, case["name"]
    names = [r["name"] for r in _refusals()]
    assert len(names) == len(set(names))
    for refusal in _refusals():
        assert REFUSAL_FIELDS <= set(refusal) <= REFUSAL_FIELDS | REFUSAL_EXTRA, refusal["name"]
        assert refusal["case"] in {c["name"] for c in _cases()}


# --------------------------------------------------------------------------------------------------------------
# The sources and the keys
# --------------------------------------------------------------------------------------------------------------


def test_the_sources_name_every_external_value_and_agree_with_the_reference():
    sources = _load(VECTORS)["sources"]
    named = {}
    for source in sources:
        assert set(source) == SOURCE_FIELDS
        assert source["url"].startswith("https://") and source["checked"] and source["reference"]
        named.update(source["values"])
    assert set(named) == set(ref.EXTERNAL_VALUES)
    for name, value in named.items():
        expected = getattr(ref, name)
        assert (int.from_bytes(_bytes(value), "big") if isinstance(value, (str, list)) else value) == expected, name


def test_the_curve_and_the_hash_are_the_ones_the_library_uses():
    generator = ec.derive_private_key(1, ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    assert generator == b"\x04" + ref.P384_GX.to_bytes(48, "big") + ref.P384_GY.to_bytes(48, "big")
    assert ref.on_curve_second(ref.P384_GX, ref.P384_GY) and ref.order_times_generator_is_infinity()
    assert ref.P384_N == design.P384_N and ref.HALF_ORDER == (ref.P384_N - 1) // 2
    with pytest.raises(ValueError):
        ec.derive_private_key(ref.P384_N, ec.SECP384R1())
    assert len(generator) == ref.P384_POINT_BYTES
    assert hashlib.sha384(b"abc").hexdigest() == SHA384_ABC and ref.HASH_BYTES == 48


def test_every_signing_key_is_derived_from_its_name():
    keys = _load(VECTORS)["signing_keys"]
    assert [k["name"] for k in keys] == ["owner", "owner second", "member", "administrator", "not the signer"]
    for k in keys:
        key = ref.SigningKey.named(k["name"])
        assert int.from_bytes(_bytes(k["scalar"]), "big") == key.scalar and 0 < key.scalar < ref.P384_N
        assert _bytes(k["pkcs8"]) == key.pkcs8 and _bytes(k["public_point"]) == key.point
        assert ref.point_of_pkcs8(key.pkcs8) == key.point and ref.check_point(key.point)


def test_every_public_key_is_derived_from_its_name():
    for name, (suite, raw, made) in _public_keys().items():
        if made == "a P-384 point from its name":
            assert suite == ref.KEY_P384 and raw == ref.SigningKey(ref.named_scalar("component " + name)).point
            ref.check_point(raw)
        elif made.startswith("a hybrid public key"):
            key = hybrid.HybridKey(*hybrid.named_key_material("signed statements " + name))
            assert suite == 0x0102 and raw == key.public_key and len(raw) == 1665
        elif made.startswith("a stand-in"):
            assert raw == hashlib.shake_256(b"dockvault-public-test-stand-in-key\x00" + name.encode()).digest(64)
        else:
            assert made == "the signing key's public point" and name.startswith("signing key ")
            assert suite == ref.SIG_ECDSA_P384_SHA384 and raw == _signing_keys()[name[len("signing key "):]].point
    for item in _load(VECTORS)["data_keys"]:
        assert _bytes(item["key"]) == hashlib.shake_256(
            b"dockvault-public-test-data-key\x00" + item["name"].encode()).digest(32)


# --------------------------------------------------------------------------------------------------------------
# The cases: encoded exactly, and the frozen signatures verify
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_each_case_is_encoded_exactly(case):
    statement_type = _type(case)
    fields = _fields(statement_type, case["fields"])
    suite = _suite(case["suite"])
    unsigned = ref.encode_unsigned(statement_type, suite, _signer_block(case), fields)
    assert unsigned == _bytes(case["unsigned"])
    assert _bytes(case["header"]) == unsigned[:8] == b"DVST" + bytes([1, statement_type]) + struct.pack(">H", suite)
    message = ref.PREFIXES[statement_type] + b"\x00" + unsigned
    assert ref.message(statement_type, unsigned) == message and case["message_length"] == len(message)
    assert _bytes(case["digest"]) == hashlib.sha384(message).digest() == ref.digest(statement_type, unsigned)
    assert case["length"] == len(unsigned) + 96 == len(_statement(case))
    counts = {f: len(fields[f]) for f, e in design.TYPES[statement_type][3] if e == "list"}
    assert case["length"] == design._bytes_of(statement_type, counts)
    parsed = ref.parse(_statement(case))
    assert (parsed.type, parsed.suite, parsed.signer, parsed.fields) == (statement_type, suite, _signer_block(case),
                                                                         fields)


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_each_frozen_signature_is_signed_again_to_the_same_bytes(case):
    key = _signing_keys()[case["signer"]["key"]]
    signature = ref.sign_message(key, ref.message(_type(case), _bytes(case["unsigned"])))
    assert signature == _bytes(case["signature"])
    s = int.from_bytes(signature[48:], "big")
    assert 1 <= s <= ref.HALF_ORDER


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_frozen_signatures_verify(case):
    blob, statement_type, signer = _statement(case), _type(case), _signer(case)
    unsigned, signature = _bytes(case["unsigned"]), _bytes(case["signature"])
    assert ref.verify(blob, expected_type=statement_type, signer=signer).wire == blob
    assert ref.verify(blob, expected_type=statement_type, signer=signer, second=True).wire == blob
    message = ref.message(statement_type, unsigned)
    assert ref.verify_library(signer.public_key, message, signature)
    assert ref.verify_second(signer.public_key, message, signature)


def test_the_frozen_signatures_verify_under_webcrypto():
    items = []
    for case in _cases():
        base = {"type": case["type"], "unsigned": _bytes(case["unsigned"]).hex(),
                "signature": _bytes(case["signature"]).hex(), "point": _signer(case).public_key.hex()}
        items.append(dict(base, name=case["name"]))
        items.append(dict(base, name=case["name"] + " / SHA-256", hash="SHA-256"))
        items.append(dict(base, name=case["name"] + " / no prefix", prefix="none"))
        other = [t for t in ref.TYPES.values() if t != case["type"]][0]
        items.append(dict(base, name=case["name"] + " / as " + other, prefix=other))
    results = _node(items)
    for case in _cases():
        assert results[case["name"]] is True, case["name"]
        for suffix in (" / SHA-256", " / no prefix"):
            assert results[case["name"] + suffix] is False, case["name"] + suffix
        assert [v for k, v in results.items() if k.startswith(case["name"] + " / as ")] == [False]


def test_each_key_epoch_carries_its_epochs_key_check():
    data_keys = {d["name"]: _bytes(d["key"]) for d in _load(VECTORS)["data_keys"]}
    epochs = [c for c in _cases() if c["type"] == "key epoch"]
    assert len(epochs) == 6
    for case in epochs:
        f = case["fields"]
        assert _bytes(f["key_check"]) == zk.dek_check(data_keys[case["data_key"]], f["vault_id"], f["epoch"])


def test_each_reset_names_the_key_epoch_statement_it_installs():
    resets = [c for c in _cases() if c["type"] == "reset"]
    assert len(resets) == 2
    for case in resets:
        named = _case(case["new_epoch_statement_of"])
        assert named["type"] == "key epoch"
        assert _bytes(case["fields"]["new_epoch_statement"]) == _bytes(named["digest"])
        assert (named["fields"]["vault_id"], named["fields"]["epoch"]) == (case["fields"]["vault_id"],
                                                                           case["fields"]["new_epoch"])
        previous = _bytes(case["fields"]["previous_epoch_statement"])
        if "previous_epoch_statement_of" in case:
            reset_from = _case(case["previous_epoch_statement_of"])
            assert previous == _bytes(reset_from["digest"]) and reset_from["type"] == "key epoch"
            assert (reset_from["fields"]["vault_id"], reset_from["fields"]["epoch"]) == (
                case["fields"]["vault_id"], case["fields"]["previous_epoch"])
        else:
            assert previous == ref.NO_STATEMENT
    assert sum("previous_epoch_statement_of" in c for c in resets) == 1


def test_a_new_signing_key_is_handed_over_by_the_old_one():
    """Section 5.3: generation 1 signs a bundle listing generation 2; then generation 2 signs alone."""
    handover, after = _case("key bundle handing over to a new signing key"), _case(
        "key bundle after the signing key is replaced")
    old, new = _signing_keys()["owner"], _signing_keys()["owner second"]
    listed = _fields(ref.KEY_BUNDLE, handover["fields"])["components"]
    assert {"key_suite": 0x0C01, "generation": 2, "key_hash": new.key_hash} in listed
    assert {"key_suite": 0x0C01, "generation": 1, "key_hash": old.key_hash} in listed
    assert handover["signer"]["generation"] == 1 and after["signer"]["generation"] == 2
    assert after["fields"]["sequence"] == handover["fields"]["sequence"] + 1


def test_a_handover_to_two_signing_keys_breaks_only_the_count():
    """Section 5.3: a bundle names at most one signing key besides its own. The refusal names two, both at the
    signer's generation + 1, so the generation rule passes each of them: without either one, the bundle verifies."""
    refusal = next(r for r in _refusals() if r["name"] == "a bundle handing over to two signing keys")
    case = _case(refusal["case"])
    components = _fields(ref.KEY_BUNDLE, refusal["fields"])["components"]
    own = {"key_suite": 0x0C01, "generation": 1, "key_hash": _signing_keys()["owner"].key_hash}
    others = [c for c in components if c != own and ref.KINDS.get(c["key_suite"]) == "signature"]
    assert len(others) == 2 and {c["key_suite"] for c in others} == {0x0C01, 0x0C04}
    assert all(c["generation"] == case["signer"]["generation"] + 1 for c in others)
    assert _answer(_refused_statement(refusal), ref.KEY_BUNDLE, _signer(case)) == ("malformed", "fields")
    for dropped in others:
        fields = _fields(ref.KEY_BUNDLE, case["fields"])
        fields["components"] = [c for c in components if c != dropped]
        wire = ref.sign_statement(ref.KEY_BUNDLE, _signing_keys()["owner"], user_id=case["signer"]["user_id"],
                                  generation=case["signer"]["generation"], fields=fields)
        assert ref.verify(wire, expected_type=ref.KEY_BUNDLE, signer=_signer(case), second=True).fields == fields


# --------------------------------------------------------------------------------------------------------------
# Refused as another type; refused when not canonical
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_a_statement_of_one_type_is_refused_as_another(case):
    blob, own, signer = _statement(case), _type(case), _signer(case)
    unsigned = _bytes(case["unsigned"])
    key = _signing_keys()[case["signer"]["key"]]
    for other in ref.TYPES:
        if other == own:
            continue
        assert _answer(blob, other, signer) == ("wrong-type", "type")
        relabelled = blob[:5] + bytes([other]) + blob[6:]
        for expected in (own, other):
            assert _answer(relabelled, expected, signer)[0] != "verified"
        assert _answer(relabelled, other, signer) in {("malformed", "fields"), ("bad-signature", "signature")}
        signed_as_other = unsigned + ref.sign_message(key, ref.message(other, unsigned))
        assert _answer(signed_as_other, own, signer) == ("bad-signature", "signature")


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_a_non_canonical_encoding_is_refused(case):
    blob, statement_type, signer = _statement(case), _type(case), _signer(case)
    for length in range(len(blob)):
        assert _answer(blob[:length], statement_type, signer)[0] == "malformed", length
    for extra in (b"\x00", b"\x01", b"\x00" * 96):
        assert _answer(blob + extra, statement_type, signer) == ("malformed", "fields")
    r, s = int.from_bytes(blob[-96:-48], "big"), int.from_bytes(blob[-48:], "big")
    high = blob[:-48] + (ref.P384_N - s).to_bytes(48, "big")
    message = ref.message(statement_type, blob[:-96])
    assert ref.verify_library(signer.public_key, message, high[-96:]), "the upper half is valid ECDSA"
    assert _answer(high, statement_type, signer) == ("malformed", "signature encoding")
    der = blob[:-96] + ref.encode_dss_signature(r, s)
    assert _answer(der, statement_type, signer) == ("malformed", "fields")
    pos = ref.HEADER_BYTES
    for _name, _codec in ref.SIGNER_FIELDS + ref.FIELDS[statement_type]:
        (n,) = struct.unpack(">H", blob[pos:pos + 2])
        longer = blob[:pos] + struct.pack(">H", n + 1) + blob[pos + 2:pos + 2 + n] + b"\x00" + blob[pos + 2 + n:]
        assert _answer(longer, statement_type, signer)[0] == "malformed", _name
        if n:
            shorter = blob[:pos] + struct.pack(">H", n - 1) + blob[pos + 2:pos + 1 + n] + blob[pos + 2 + n:]
            assert _answer(shorter, statement_type, signer)[0] == "malformed", _name
        pos += 2 + n


# --------------------------------------------------------------------------------------------------------------
# The refusal vectors
# --------------------------------------------------------------------------------------------------------------


def _apply(raw: bytes, ops: list) -> bytes:
    b = bytearray(raw)
    for op in ops:
        at = op.get("at")
        if at is not None and at < 0:
            at += len(b)
        value = _bytes(op["hex"]) if "hex" in op else None
        if op["op"] == "set":
            b[at:at + len(value)] = value
        elif op["op"] == "truncate":
            del b[op["to"] if op["to"] >= 0 else len(b) + op["to"]:]
        elif op["op"] == "append":
            b += value
        elif op["op"] == "insert":
            b[at:at] = value
        elif op["op"] == "delete":
            del b[at:at + op["count"]]
        elif op["op"] == "pad":
            b += bytes(op["to"] - len(b))
        else:
            raise AssertionError(op)
    return bytes(b)


def _refused_statement(refusal: dict) -> bytes:
    """The bytes of a refusal: edited from its case, or rebuilt and signed again to the bytes it pins."""
    case = _case(refusal["case"])
    if refusal["made"] == "edited":
        assert "statement" not in refusal
        return _apply(_statement(case), refusal["wire"])
    statement_type = _type(case)
    fields = _fields(statement_type, case["fields"])
    fields.update(_fields(statement_type, refusal.get("fields", {})))
    signer = _signer_block(case)
    for name, value in refusal.get("signer_fields", {}).items():
        signer[name] = _key_hash(value) if name == "signer_key_hash" else value
    unsigned = ref.encode_unsigned(statement_type, ref.SIG_ECDSA_P384_SHA384, signer, fields)
    unsigned = _apply(unsigned, refusal.get("unsigned", []))
    prefix = refusal.get("prefix", case["type"])
    if prefix == "none":
        message = unsigned
    elif prefix == "no zero byte":
        message = ref.PREFIXES[statement_type] + unsigned
    else:
        message = ref.PREFIXES[ref.TYPE_BY_NAME[prefix]] + b"\x00" + unsigned
    key = _signing_keys()[refusal.get("signed_by", case["signer"]["key"])]
    blob = unsigned + ref.sign_message(key, message, hash_name=refusal.get("hash", "sha384"))
    assert blob == _bytes(refusal["statement"]), refusal["name"]
    return blob


def _verify_arguments(refusal: dict) -> tuple:
    case = _case(refusal["case"])
    verify = refusal.get("verify", {})
    statement_type = ref.TYPE_BY_NAME[verify.get("expected_type", case["type"])]
    key = _signing_keys()[verify.get("signer", case["signer"]["key"])]
    point = _bytes(verify["signer_public_key"]) if "signer_public_key" in verify else key.point
    signer = ref.SignerKey(verify.get("signer_id", case["signer"]["user_id"]),
                           verify.get("signer_generation", case["signer"]["generation"]), point,
                           _suite(verify.get("signer_suite", "0x0c01")))
    kw = {}
    if "expect" in verify:
        kw["expect"] = _fields(statement_type, verify["expect"])
    for name in ("after_sequence", "after_epoch", "pinned_generation"):
        if name in verify:
            kw[name] = verify[name]
    if "accepted_digest" in verify:
        kw["accepted_digest"] = _bytes(verify["accepted_digest"])
    if "strongest_suite" in verify:
        kw["strongest_suite"] = _suite(verify["strongest_suite"])
    if "served_keys" in verify:
        kw["served_keys"] = [(_suite(k["key_suite"]), _served(k)) for k in verify["served_keys"]]
    return statement_type, signer, kw


def _served(entry: dict) -> bytes:
    """A key as a server served it: its public key as registered, or, where the entry says so, a P-384 point in its
    compressed form (SEC 1, section 2.3.3), which section 2 refuses to hash."""
    raw = _public_keys()[entry["public_key"]][1]
    if entry.get("form") == "compressed":
        assert len(raw) == ref.P384_POINT_BYTES
        return bytes([2 + (raw[-1] & 1)]) + raw[1:49]
    assert set(entry) == {"key_suite", "public_key"}
    return raw


@pytest.mark.parametrize("refusal", _refusals(), ids=lambda r: r["name"])
def test_each_refusal_gives_its_answer_at_its_step(refusal):
    blob = _refused_statement(refusal)
    statement_type, signer, kw = _verify_arguments(refusal)
    assert _answer(blob, statement_type, signer, **kw) == (refusal["answer"], refusal["step"])
    if refusal["step"] in ("signature", "subject"):
        try:
            ref.verify(blob, expected_type=statement_type, signer=signer, second=True, **kw)
        except ref.Refused as refused:
            assert (refused.answer, refused.step) == (refusal["answer"], refusal["step"])
        else:
            raise AssertionError("the second verifier accepted " + refusal["name"])
    expected = "unsupported" if refusal["answer"] == "unsupported" else "unverified"
    assert ref.result_of(refusal["answer"]) == expected


def test_each_wrap_decision_is_the_references():
    """Section 8.1: a verified statement naming a suite this build does not implement means no wraps, unsupported;
    the controls, with every suite implemented, wrap."""
    decisions = _load(REFUSALS)["wrap_decisions"]
    assert {d["decision"] for d in decisions} == {ref.WRAP, ref.UNSUPPORTED}
    for d in decisions:
        assert set(d) == {"name", "case", "implemented", "decision"}, d["name"]
        case = _case(d["case"])
        statement = ref.verify(_statement(case), expected_type=_type(case), signer=_signer(case))
        assert ref.wrap_decision(statement, {_suite(s) for s in d["implemented"]}) == d["decision"], d["name"]
    with pytest.raises(ref.CallerError):
        ref.wrap_decision(ref.parse(_statement(_case("key bundle"))), set())


def test_the_inputs_a_verifier_keeps_pass_what_they_should():
    """The controls for the refusals of the inputs a verifier keeps: each at the value that is still current."""
    bundle, epoch, pinned = _case("key bundle"), _case("key epoch after a reset"), _case("vault suite on")
    served = [(0x0101, _public_keys()["owner identity"][1]), (0x0C01, _public_keys()["signing key owner"][1])]
    assert ref.verify(_statement(bundle), expected_type=ref.KEY_BUNDLE, signer=_signer(bundle), served_keys=served)
    assert ref.verify(_statement(epoch), expected_type=ref.KEY_EPOCH, signer=_signer(epoch), after_epoch=5,
                      accepted_digest=_bytes(epoch["digest"]))
    assert ref.verify(_statement(pinned), expected_type=ref.VAULT_SUITE, signer=_signer(pinned), pinned_generation=1,
                      strongest_suite=0x0C01)
    reset = _case("reset")
    assert ref.verify(_statement(reset), expected_type=ref.RESET, signer=_signer(reset), after_epoch=5)
    assert ref.served_key_hash(0x0102, _public_keys()["owner hybrid key"][1]) == _key_hash("owner hybrid key")
    for bad in (served[0][1][:49], served[0][1] + b"\x00"):
        with pytest.raises(ValueError):
            ref.served_key_hash(0x0101, bad)


def test_a_served_key_is_hashed_in_its_one_form_by_the_reference_and_under_node():
    """Section 2's caller rule, written twice: every P-384 and hybrid key of the vectors hashes to its key hash, and
    its compressed form, a point off the curve and a key of the wrong length are refused by both."""
    entries, want = [], {}
    for name, (suite, raw, made) in _public_keys().items():
        if suite not in (0x0101, 0x0102, 0x0C01) or made.startswith("a stand-in"):
            continue
        point = raw[-ref.P384_POINT_BYTES:]
        variants = {"": raw, " / short": raw[:-1],
                    " / off the curve": raw[:-1] + bytes([raw[-1] ^ 1])}
        if suite != 0x0102:
            variants[" / compressed"] = bytes([2 + (point[-1] & 1)]) + point[1:49]
        for suffix, key in variants.items():
            entries.append({"name": name + suffix, "key_suite": f"0x{suite:04x}", "key": key.hex()})
            try:
                want[name + suffix] = ref.served_key_hash(suite, key).hex()
            except ValueError:
                want[name + suffix] = None
    # A coordinate written as itself + p is the same field element: the curve equation still holds, and only the
    # rule that each coordinate is below p refuses it. That needs a point whose x is below 2^384 - p, so take the
    # smallest x on the curve and its y.
    x = next(x for x in range(64) if pow(x ** 3 - 3 * x + ref.P384_B, (ref.P384_P - 1) // 2, ref.P384_P) == 1)
    y = pow(x ** 3 - 3 * x + ref.P384_B, (ref.P384_P + 1) // 4, ref.P384_P)
    small = b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")
    for suffix, key in {"": small, " / x written as x + p": b"\x04" + (x + ref.P384_P).to_bytes(48, "big")
                        + y.to_bytes(48, "big")}.items():
        entries.append({"name": "the point of the smallest x" + suffix, "key_suite": "0x0101", "key": key.hex()})
        try:
            want["the point of the smallest x" + suffix] = ref.served_key_hash(0x0101, key).hex()
        except ValueError:
            want["the point of the smallest x" + suffix] = None
    assert want["the point of the smallest x"] is not None
    assert want["the point of the smallest x / x written as x + p"] is None
    node = shutil.which("node")
    done = subprocess.run([node, str(NODE_HARNESS)], input=json.dumps({"items": [], "served": entries}),
                          capture_output=True, text=True, timeout=600, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["served"] == want
    assert all(want[k] is None for k in want if " / " in k) and len(want) > 40
    assert all(want[k] == _key_hash(k).hex() for k in want if " / " not in k and "smallest x" not in k)


def test_the_refusals_cover_every_step_and_every_answer():
    pairs = {(r["answer"], r["step"]) for r in _refusals()}
    assert {step for _a, step in pairs} == set(ref.STEPS)
    assert {answer for answer, _s in pairs} == set(ref.ANSWERS)
    assert {step for answer, step in pairs if answer == "unsupported"} == {"version", "suite"}


def test_a_refusal_at_the_signature_does_not_verify_under_webcrypto_either():
    items = []
    for refusal in _refusals():
        if refusal["step"] != "signature":
            continue
        blob = _refused_statement(refusal)
        statement_type, signer, _kw = _verify_arguments(refusal)
        items.append({"name": refusal["name"], "type": ref.TYPES[statement_type], "unsigned": blob[:-96].hex(),
                      "signature": blob[-96:].hex(), "point": signer.public_key.hex()})
    assert len(items) >= 15
    assert set(_node(items).values()) == {False}


def test_the_writer_refuses_the_fields_a_reader_refuses():
    refused = 0
    for refusal in _refusals():
        if refusal["made"] != "signed" or refusal["step"] != "fields" or "unsigned" in refusal:
            continue
        case = _case(refusal["case"])
        statement_type = _type(case)
        fields = _fields(statement_type, case["fields"])
        fields.update(_fields(statement_type, refusal.get("fields", {})))
        signer = dict(_signer_block(case), **refusal.get("signer_fields", {}))
        with pytest.raises(ref.WriterRefused):
            ref.sign_statement(statement_type, _signing_keys()[case["signer"]["key"]], user_id=signer["signer_id"],
                               generation=signer["signer_generation"], fields=fields)
        refused += 1
    assert refused >= 50


def test_the_writer_refuses_a_key_that_is_not_the_registered_one_and_signs_what_reads_back():
    case = _case("vault suite on")
    fields = _fields(ref.VAULT_SUITE, case["fields"])
    owner, other = _signing_keys()["owner"], _signing_keys()["not the signer"]
    with pytest.raises(ref.WriterRefused):
        ref.sign_statement(ref.VAULT_SUITE, other, user_id=case["signer"]["user_id"], generation=1, fields=fields,
                           registered=owner.point)
    wire = ref.sign_statement(ref.VAULT_SUITE, owner, user_id=case["signer"]["user_id"], generation=1, fields=fields,
                              registered=owner.point)
    assert ref.verify(wire, expected_type=ref.VAULT_SUITE, signer=_signer(case), second=True).fields == fields


def test_the_caller_errors_are_not_answers():
    case = _case("vault suite on")
    blob, signer = _statement(case), _signer(case)
    for kw in ({"expected_type": 5, "signer": signer},
               {"expected_type": ref.VAULT_SUITE, "signer": ref.SignerKey(case["signer"]["user_id"].upper(), 1,
                                                                            signer.public_key)},
               {"expected_type": ref.VAULT_SUITE, "signer": ref.SignerKey(case["signer"]["user_id"], 0,
                                                                            signer.public_key)},
               {"expected_type": ref.VAULT_SUITE, "signer": signer, "expect": {"epoch": 1}},
               {"expected_type": ref.RESET, "signer": signer, "after_sequence": 1},
               {"expected_type": ref.VAULT_SUITE, "signer": signer, "after_epoch": 1},
               {"expected_type": ref.RESET, "signer": signer, "accepted_digest": bytes(48)},
               {"expected_type": ref.VAULT_SUITE, "signer": signer, "served_keys": []},
               {"expected_type": ref.VAULT_SUITE, "signer": signer, "strongest_suite": 0x0101},
               {"expected_type": ref.VAULT_SUITE, "signer": signer, "pinned_generation": 0}):
        with pytest.raises(ref.CallerError):
            ref.verify(blob, **kw)
    with pytest.raises(ref.CallerError):
        ref.verify(blob.hex(), expected_type=ref.VAULT_SUITE, signer=signer)
    assert ref.verify(blob, expected_type=ref.VAULT_SUITE, signer=signer, after_sequence=0).fields["sequence"] == 1


# --------------------------------------------------------------------------------------------------------------
# The reference, the document and the registry
# --------------------------------------------------------------------------------------------------------------


def test_the_reference_is_the_format_the_document_gives():
    assert ref.MAGIC == design.MAGIC and ref.HEADER_BYTES == design.HEADER_BYTES and ref.CEILING == design.CEILING
    assert ref.SIGNATURE_BYTES == {ref.SIG_ECDSA_P384_SHA384: design.SIGNATURE_BYTES}
    assert list(ref.STEPS) == design.STEPS and set(ref.REASONS) == design.REASONS
    assert [(f, c) for f, c in ref.SIGNER_FIELDS] == design.SIGNER
    for type_byte, (name, prefix, _heading, fields) in design.TYPES.items():
        assert ref.TYPES[type_byte] == name and ref.PREFIXES[type_byte] == prefix.encode("ascii")
        assert [(f, CODEC_ENCODING.get(c, c)) for f, c in ref.FIELDS[type_byte]] == fields
        for field, codec in ref.FIELDS[type_byte]:
            if codec in CODEC_ENCODING:
                size, fewest, most = ref.CODECS[codec]
                assert design.LISTS[(type_byte, field)][:3] == (fewest, most, size)
            else:
                assert ref.CODECS[codec] == design.ENCODINGS[codec]


def test_the_kinds_the_reference_knows_are_the_registry_kinds():
    for suite_id, kind in ref.KINDS.items():
        assert REGISTRY.by_id(f"0x{suite_id:04x}").kind == kind
    for suite in REGISTRY.suites:
        if suite.kind in ("signature", "passkey-signature", "oidc-signature"):
            assert int(suite.id, 16) in ref.KINDS, suite.id
    assert ref.IMPLEMENTED == {ref.SIG_ECDSA_P384_SHA384}
    assert REGISTRY.by_id("0x0c01").status == "reserved"


def test_every_suite_the_vectors_use_is_known_or_absent_from_the_registry():
    """A suite the reference knows is judged by its kind; one no registry lists is kept and never interpreted."""
    used = set()
    for case in _cases():
        used.add(_suite(case["suite"]))
        fields = case["fields"]
        for entry in fields.get("components", []):
            used.add(_suite(entry["key_suite"]))
        used.update(_suite(s) for s in fields.get("wrap_suites", []))
        if "key_suite" in fields:
            used.add(_suite(fields["key_suite"]))
    unknown = set()
    for suite_id in used:
        try:
            REGISTRY.by_id(f"0x{suite_id:04x}")
        except KeyError:
            unknown.add(suite_id)
            assert suite_id not in ref.KINDS
        else:
            assert suite_id in ref.KINDS
    assert unknown == {0x01F0, 0x02F0, 0x02F1, 0x02F2, 0x02F3, 0x02F4, 0x0CF0}
