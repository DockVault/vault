"""The fingerprint ``dv-fingerprint-sha384`` (``0x0723``): the reference, the frozen vectors and the document agree.

Specified by ``docs/design/vault-zk-hybrid-wrap-v3.md`` (section 3.4). A component's fingerprint is SHA-384 over its
key type and its public key; a person's is SHA-384 over every active component's fingerprint, in ascending order of
key type, under a label of its own (``dv-fingerprint-sha384-person``), so that no person input ever begins as a
component input does. The web app computes it (``tests/test_hybrid_wrap_v3_js.py``); these hold the reference
``tests/hybrid_wrap_v3_reference.py`` to the vectors in ``tests/fixtures/crypto/fingerprint-sha384-v1/``, and every
byte is computed here a second time from the layout, without the reference.

Offline: the standard library, pyca's ``cryptography`` and the committed vectors.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as ref

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CRYPTO = ROOT / "tests" / "fixtures" / "crypto"
FIXTURE_DIR = CRYPTO / "fingerprint-sha384-v1"
VECTORS = "fingerprint-sha384-v1.json"
FORMAT = "key fingerprint sha384 v1"
DOC = ROOT / "docs" / "design" / "vault-zk-hybrid-wrap-v3.md"
KEYS = CRYPTO / "pq-registration-v1" / "pq-registration-v1.json"

COMPONENT_LABEL = b"dv-fingerprint-sha384"
PERSON_LABEL = b"dv-fingerprint-sha384-person"


@functools.cache
def _doc() -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / VECTORS)


@functools.cache
def _keys() -> dict:
    return vectors.load_unreleased_vector(KEYS)


def _bytes(value) -> bytes:
    """A byte string of a vector file: lowercase hex, whole or as a list of parts read in order."""
    text = "".join(value) if isinstance(value, list) else value
    assert re.fullmatch(r"(?:[0-9a-f]{2})*", text), "lowercase hex"
    return bytes.fromhex(text)


def _component(name: str) -> dict:
    (entry,) = [c for c in _doc()["components"] if c["name"] == name]
    return entry


def _components(names) -> list:
    return [(int(_component(n)["key_suite_id"], 16), _bytes(_component(n)["public_key"])) for n in names]


def _component_input(suite: int, public_key: bytes) -> bytes:
    return bytes([len(COMPONENT_LABEL)]) + COMPONENT_LABEL + struct.pack(">HI", suite, len(public_key)) + public_key


def _person_input(fingerprints_by_suite: dict) -> bytes:
    ordered = [fingerprints_by_suite[s] for s in sorted(fingerprints_by_suite)]
    return bytes([len(PERSON_LABEL)]) + PERSON_LABEL + bytes([len(ordered)]) + b"".join(ordered)


def _shown(fingerprint: bytes) -> str:
    digits = fingerprint[:20].hex()
    return " ".join(digits[at:at + 4] for at in range(0, 40, 4))


# --------------------------------------------------------------------------------------------------------------
# The files
# --------------------------------------------------------------------------------------------------------------


def test_the_manifest_pins_the_exact_fixture_set():
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == {
        "schema": "dockvault-crypto-manifest-v1", "test_only": True,
        "notice": "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT", "format": FORMAT,
        "vectors": manifest["vectors"],
    }
    assert [entry["path"] for entry in manifest["vectors"]] == [VECTORS]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", VECTORS}
    for entry in manifest["vectors"]:
        assert hashlib.sha256((FIXTURE_DIR / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]


def test_the_file_names_its_format_document_source_suite_and_labels():
    doc = _doc()
    assert (doc["format"], doc["fixture_id"], doc["suite"]) == (FORMAT, "fingerprint-sha384-v1", "0x0723")
    assert doc["spec"] == ["docs/design/vault-zk-hybrid-wrap-v3.md"]
    assert doc["source_paths"] == ["tests/hybrid_wrap_v3_reference.py"]
    for path in [*doc["spec"], *doc["source_paths"]]:
        assert (ROOT / path).is_file(), path
    assert doc["labels"] == {"component": "dv-fingerprint-sha384", "person": "dv-fingerprint-sha384-person"}
    assert (ref.FINGERPRINT_SUITE, ref.COMPONENT_FINGERPRINT_LABEL, ref.PERSON_FINGERPRINT_LABEL) == (
        0x0723, COMPONENT_LABEL, PERSON_LABEL)
    assert (len(COMPONENT_LABEL), len(PERSON_LABEL)) == (0x15, 0x1C)


def test_the_document_defines_the_fingerprints_the_vectors_hold():
    text = DOC.read_text(encoding="utf-8")
    section = text[text.index("### 3.4 The fingerprint: `dv-fingerprint-sha384` (`0x0723`)"):text.index("## 4. ")]
    flat = " ".join(section.split())
    assert ('component fingerprint = SHA-384( 0x15 || "dv-fingerprint-sha384" || key_suite_id (2, big-endian) '
            '|| length of the public key (4, big-endian) || public key )') in flat
    assert "the 1,665 bytes of section 2 for `0x0102`, the 97-byte uncompressed point for `0x0101`" in flat
    assert "as 96 lowercase hex digits" in flat
    assert ('person fingerprint = SHA-384( 0x1c || "dv-fingerprint-sha384-person" || count (1) '
            '|| each component fingerprint, in ascending order of key_suite_id )') in flat
    assert "`0x1c` is the length of the person label, 28 bytes." in flat
    assert ("takes exactly one active `0x0101` component and one active `0x0102` component, so the count is 2; "
            "a missing type, a second component of one type or an unknown type is refused") in flat
    assert ("the first 20 bytes of the person fingerprint, shown as 40 lowercase hex digits in groups of four "
            "separated by single spaces") in flat


# --------------------------------------------------------------------------------------------------------------
# The component fingerprints
# --------------------------------------------------------------------------------------------------------------


def test_the_components_are_the_committed_keys():
    keys = {k["name"]: _bytes(k["public_key"]) for k in _keys()["keys"]}
    (proof,) = [c for c in _keys()["cases"] if c["kind"] == "key-proof"]
    names = [c["name"] for c in _doc()["components"]]
    assert names == ["pq person", "pq other", "pq team", "the identity key of pq person"]
    for name in names[:3]:
        assert _component(name)["key_suite_id"] == "0x0102"
        assert _bytes(_component(name)["public_key"]) == keys[name]
    identity = _component("the identity key of pq person")
    assert identity["key_suite_id"] == "0x0101"
    assert _bytes(identity["public_key"]) == _bytes(proof["identity_public_point"])
    scalar = int(proof["identity_scalar_hex"], 16)
    point = ec.derive_private_key(scalar, ec.SECP384R1()).public_key().public_numbers()
    assert _bytes(identity["public_key"]) == b"\x04" + point.x.to_bytes(48, "big") + point.y.to_bytes(48, "big")


@pytest.mark.parametrize("name", [c["name"] for c in json.loads((FIXTURE_DIR / VECTORS).read_text(
    encoding="utf-8"))["components"]])
def test_a_component_fingerprint_is_sha384_over_its_key_type_and_public_key(name):
    entry = _component(name)
    suite, key = int(entry["key_suite_id"], 16), _bytes(entry["public_key"])
    assert entry["public_key_length"] == len(key) == {0x0101: 97, 0x0102: 1665}[suite]
    data = _component_input(suite, key)
    assert _bytes(entry["input_head"]) == data[:-len(key)]
    assert len(data) - len(key) == 1 + 21 + 2 + 4
    fingerprint = hashlib.sha384(data).digest()
    assert _bytes(entry["fingerprint"]) == fingerprint and entry["column"] == fingerprint.hex()
    assert len(entry["column"]) == 96
    assert ref.component_fingerprint_input(suite, key) == data
    assert ref.component_fingerprint(suite, key) == fingerprint


def test_the_component_fingerprint_binds_the_key_type():
    """The same bytes under the other key type give no fingerprint; the length is the key's, so a key with a byte
    more is not a key with a byte less."""
    hybrid = _bytes(_component("pq person")["public_key"])
    with pytest.raises(ValueError):
        ref.component_fingerprint(0x0101, hybrid)
    point = _bytes(_component("the identity key of pq person")["public_key"])
    with pytest.raises(ValueError):
        ref.component_fingerprint(0x0102, point)
    heads = {_component(n)["input_head"] for n in ("pq person", "pq other", "pq team")}
    assert len(heads) == 1


# --------------------------------------------------------------------------------------------------------------
# The person fingerprint and its shown form
# --------------------------------------------------------------------------------------------------------------


def test_a_person_fingerprint_is_sha384_over_the_component_fingerprints_in_order_of_key_type():
    (person,) = _doc()["persons"]
    names = person["components"]
    assert names == ["pq person", "the identity key of pq person"] and person["count"] == 2
    by_suite = {int(_component(n)["key_suite_id"], 16): _bytes(_component(n)["fingerprint"]) for n in names}
    data = _person_input(by_suite)
    assert _bytes(person["input"]) == data
    assert data[:1 + 28 + 1] == b"\x1c" + PERSON_LABEL + b"\x02"
    # The classical key's fingerprint comes first though the file lists the hybrid key first.
    assert data[30:78] == by_suite[0x0101] and data[78:] == by_suite[0x0102]
    fingerprint = hashlib.sha384(data).digest()
    assert _bytes(person["fingerprint"]) == fingerprint and person["column"] == fingerprint.hex()
    components = _components(names)
    assert ref.person_fingerprint_input(components) == data
    assert ref.person_fingerprint(components) == ref.person_fingerprint(components[::-1]) == fingerprint


def test_the_shown_form_is_the_first_20_bytes_as_40_lowercase_hex_digits_in_groups_of_four():
    (person,) = _doc()["persons"]
    shown = person["shown"]
    assert re.fullmatch(r"[0-9a-f]{4}(?: [0-9a-f]{4}){9}", shown)
    assert shown == _shown(_bytes(person["fingerprint"]))
    assert shown.replace(" ", "") == person["column"][:40]
    assert ref.shown_fingerprint(_bytes(person["fingerprint"])) == shown
    for wrong in (b"", _bytes(person["fingerprint"])[:20], _bytes(person["fingerprint"]) + b"\x00"):
        with pytest.raises(ValueError):
            ref.shown_fingerprint(wrong)


def test_no_person_input_begins_as_a_component_input():
    """A component input starts 0x15 and the component label; a person input starts 0x1c and its own label, so the
    two never share a first byte, and the person's count cannot be read as the first byte of a key type."""
    (person,) = _doc()["persons"]
    data = _bytes(person["input"])
    for entry in _doc()["components"]:
        head = _bytes(entry["input_head"])
        assert data[0] != head[0] and not data.startswith(head[:22])
    assert data[1:22] == COMPONENT_LABEL and data[22:29] == b"-person"


def test_the_person_fingerprint_moves_with_every_component():
    base = ref.person_fingerprint(_components(["pq person", "the identity key of pq person"]))
    other = ref.person_fingerprint(_components(["pq other", "the identity key of pq person"]))
    assert base != other


# --------------------------------------------------------------------------------------------------------------
# The refusals
# --------------------------------------------------------------------------------------------------------------


def _refusal_call(refusal: dict):
    if refusal["kind"] == "component":
        suite = int(refusal["key_suite_id"], 16)
        if "public_key" in refusal:
            key = _bytes(refusal["public_key"])
        else:
            key = _bytes(_component(refusal["key"])["public_key"])
        key = key[:len(key) - refusal.get("drop_last", 0)]
        return lambda: ref.component_fingerprint(suite, key)
    components = _components(refusal["components"])
    return lambda: ref.person_fingerprint(components)


@pytest.mark.parametrize("refusal", json.loads((FIXTURE_DIR / VECTORS).read_text(encoding="utf-8"))["refusals"],
                         ids=lambda r: r["name"])
def test_a_refused_fingerprint_is_refused(refusal):
    assert refusal["answer"] == "refused"
    with pytest.raises(ValueError):
        _refusal_call(refusal)()


def test_the_refusals_cover_each_rule():
    refusals = _doc()["refusals"]
    assert len(refusals) == 8
    assert [r["kind"] for r in refusals].count("component") == 4
    persons = [r["components"] for r in refusals if r["kind"] == "person"]
    assert [] in persons and ["pq person"] in persons and ["the identity key of pq person"] in persons
    assert any(len(c) == 3 for c in persons)
    compressed = [r for r in refusals if "public_key" in r]
    assert len(compressed) == 1 and len(_bytes(compressed[0]["public_key"])) == 49
