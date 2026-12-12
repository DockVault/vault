"""The private-key envelope of version 2: the reference, the frozen vectors and the document agree.

Specified by ``docs/design/vault-private-key-envelope-v2.md``; ``tests/test_private_key_envelope_v2_doc.py`` holds
the document to the suite registry, and its readers of the document's tables are used here. These fix the bytes
of the format: the reference (``tests/private_key_envelope_v2_reference.py``) imports no application code; the
vectors in ``tests/fixtures/crypto/private-key-envelope-v2/`` were made by it once and are pinned by hash. A second
opener on WebCrypto (``tests/js/private_key_envelope_v2.js``) opens them again. The browser's shipped reader is held
to the same vectors in ``tests/test_private_key_envelope_v2_reader.py``; no build writes the format yet.

Offline: the reference runs on the standard library and pyca's ``cryptography``; two tests run Node.
"""

from __future__ import annotations

import base64
import functools
import json
import re
import shutil
import struct
import subprocess
import unicodedata
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_reference_vectors as vectors
import private_key_envelope_v2_reference as ref
import test_private_key_envelope_v2_doc as design
from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "private-key-envelope-v2"
NODE_HARNESS = ROOT / "tests" / "js" / "private_key_envelope_v2.js"
SPEC = "docs/design/vault-private-key-envelope-v2.md"
VECTORS = "private-key-envelope-v2.json"
REFUSALS = "private-key-envelope-v2-refusals.json"
FORMAT = "account private-key envelope v2"
BUILDS = {"reference": ref.REFERENCE_BUILD, "sha256-only": ref.SHA256_ONLY_BUILD}

# Ids the vectors use because no registry lists them: a reader must keep what they name and never interpret it.
UNLISTED = {"PRF slot unlock suite": 0xFE01, "key record": 0x7F02, "key derivation": 0x05FF}
UNKNOWN_OUTER_TYPE = 0x7F01


def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _bytes(value) -> bytes:
    """A byte string of a vector file: lowercase hex, whole or as a list of parts read in order."""
    text = "".join(value) if isinstance(value, list) else value
    assert re.fullmatch(r"(?:[0-9a-f]{2})*", text), "lowercase hex"
    return bytes.fromhex(text)


def _text(value) -> str:
    return "".join(value) if isinstance(value, list) else value


def _cases() -> list:
    return _load(VECTORS)["cases"]


def _case(name: str) -> dict:
    (case,) = [c for c in _cases() if c["name"] == name]
    return case


def _kit() -> dict:
    (kit,) = _load(VECTORS)["kits"]
    return kit


def _refusals() -> list:
    return _load(REFUSALS)["cases"]


def _kit_refusals() -> list:
    return _load(REFUSALS)["kit_cases"]


def _point(name: str) -> bytes:
    (key,) = [k for k in _load(VECTORS)["keys"] if k["name"] == name]
    return _bytes(key["public_point"])


def _records(items: list) -> list:
    return [ref.Record(int(x["suite"], 16), x["generation"], _bytes(x["secret"])) for x in items]


def _outer(items: list) -> list:
    return [ref.Outer(int(x["type"], 16), _bytes(x["value"])) for x in items]


@functools.cache
def _derive(kdf_suite: int, passphrase: str, salt: bytes, iterations: int) -> bytes:
    """The reference's derivation, kept: the same slot is opened many times here."""
    return ref.derive(kdf_suite, passphrase, salt, iterations)


def _open(text, passphrase: str, *, point: bytes | None = None, build: str = "reference", derive_fn=_derive):
    return ref.open_envelope(text, passphrase, registered_point=_point("account") if point is None else point,
                             build=BUILDS[build], derive_fn=derive_fn)


def _opened(name: str) -> ref.Opened:
    case = _case(name)
    return _open(_text(case["text"]), case["passphrase"])


def _refusal_text(refusal: dict) -> str:
    case = _case(refusal["base"])
    return ref.apply_edit(_text(case["text"]), refusal["edit"], envelope_key=_bytes(case["envelope_key"]))


def _outcome(refusal: dict) -> tuple:
    """What the reference answers for a refusal vector, and how many key derivations it ran first."""
    calls = []

    def counting(*args):
        calls.append(args)
        return _derive(*args)

    text = _refusal_text(refusal)
    if refusal["expect"] == {"parses": True}:
        ref.parse(text, build=BUILDS[refusal["build"]])
        return {"parses": True}, 0
    passphrase = refusal.get("passphrase", _case(refusal["base"])["passphrase"])
    try:
        opened = _open(text, passphrase, point=_point(refusal["registered_key"]), build=refusal["build"],
                       derive_fn=counting)
    except ref.Refused as refused:
        return {"answer": refused.answer, "step": refused.step}, len(calls)
    except ref.NotVersion2 as other:
        return {"route": other.route}, len(calls)
    return {"opens": True, "generation": opened.account_generation}, len(calls)


def _node(request: dict) -> dict:
    node = shutil.which("node")
    assert node, "Node is required"
    done = subprocess.run([node, str(NODE_HARNESS)], input=json.dumps(request), capture_output=True, text=True,
                          timeout=600, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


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
    assert value["source_paths"] == ["tests/private_key_envelope_v2_reference.py"]
    assert value["fixture_id"] == name[:-len(".json")]
    raw = (FIXTURE_DIR / name).read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    assert max(len(line) for line in raw.splitlines()) <= 120


def test_every_external_value_names_its_source_and_is_the_references():
    sources = _load(VECTORS)["sources"]
    assert [s["url"] for s in sources] == ["https://doi.org/10.6028/NIST.SP.800-38D",
                                           "https://www.rfc-editor.org/rfc/rfc8018", "https://www.secg.org/sec1-v2.pdf"]
    for source in sources:
        assert set(source) == {"reference", "url", "revision_sha256", "taken", "checked", "values"}
        assert source["reference"] and source["checked"] and source["taken"] == "2026-12-11"
    values = {k: v for s in sources for k, v in s["values"].items()}
    assert values == {"NONCE_BYTES": ref.NONCE_BYTES, "TAG_BYTES": ref.TAG_BYTES,
                      "PBKDF2_HASHES": ["SHA-256", "SHA-512"], "P384_POINT_BYTES": 97}
    assert sorted(ref.PBKDF2_HASHES.values()) == ["sha256", "sha512"]
    assert len(_point("account")) == 97


def test_every_key_comes_from_its_name():
    for key in _load(VECTORS)["keys"]:
        private = ref.p384_test_key(key["name"])
        assert _bytes(key["pkcs8"]) == ref.pkcs8_der(private)
        assert _bytes(key["public_point"]) == ref.public_point(private)
    assert len(ref.pkcs8_der(ref.p384_test_key("account"))) == design.P384_PKCS8


def test_the_ids_the_vectors_use_for_unknown_things_are_in_no_registry():
    for what, number in UNLISTED.items():
        assert f"0x{number:04x}" not in {s.id for s in REGISTRY.suites}, what
        assert number not in ref.load_registry(), what
    assert UNKNOWN_OUTER_TYPE not in ref.KNOWN_TYPES


# --------------------------------------------------------------------------------------------------------------
# The reference reproduces every vector
# --------------------------------------------------------------------------------------------------------------


def _reproduce(case: dict) -> str:
    made = case["made"]
    if made == "seal":
        return ref.seal(_records(case["sealed_records"]), passphrase=case["passphrase"],
                        kdf_suite=int(case["kdf_suite"], 16), iterations=case["iterations"],
                        salt=_bytes(case["salt"]), slot_nonce=_bytes(case["slot_nonce"]),
                        body_nonce=_bytes(case["body_nonce"]), envelope_key=_bytes(case["envelope_key"]),
                        others=_outer(case["sealed_outer"]), derive_fn=_derive)
    if made == "rewrite":
        return ref.rewrite(_opened(case["base"]), passphrase=case["passphrase"], kdf_suite=int(case["kdf_suite"], 16),
                           iterations=case["iterations"], salt=_bytes(case["salt"]),
                           slot_nonce=_bytes(case["slot_nonce"]), body_nonce=_bytes(case["body_nonce"]),
                           add=_records(case["added"]), derive_fn=_derive)
    if made == "rewrite-keeping-the-slot":
        return ref.rewrite_keeping_slot(_opened(case["base"]), body_nonce=_bytes(case["body_nonce"]),
                                        add=_records(case["added"]))
    if made == "change-passphrase":
        return ref.change_passphrase(_opened(case["base"]), new_passphrase=case["passphrase"],
                                     kdf_suite=int(case["kdf_suite"], 16), iterations=case["iterations"],
                                     salt=_bytes(case["salt"]), slot_nonce=_bytes(case["slot_nonce"]),
                                     body_nonce=_bytes(case["body_nonce"]), envelope_key=_bytes(case["envelope_key"]),
                                     add=_records(case["added"]), derive_fn=_derive)
    assert made == "restore"
    kit = _kit()
    return ref.restore(_text(kit["text"]), case["recovery_passphrase"], new_passphrase=case["passphrase"],
                       registered_point=_point("account"), iterations=case["iterations"], salt=_bytes(case["salt"]),
                       slot_nonce=_bytes(case["slot_nonce"]), body_nonce=_bytes(case["body_nonce"]),
                       envelope_key=_bytes(case["envelope_key"]), derive_fn=_derive)


@pytest.mark.parametrize("name", [c["name"] for c in _cases()])
def test_the_reference_reproduces_every_vector_byte_for_byte(name):
    case = _case(name)
    text = _reproduce(case)
    assert text == _text(case["text"])
    assert ref.serialize(_bytes(case["binary"])) == text
    assert (len(_bytes(case["binary"])), len(text)) == (case["binary_length"], case["text_length"])


def test_the_reference_reproduces_the_kit_byte_for_byte():
    kit = _kit()
    assert kit["made"] == "kit" and kit["base"] == "full"
    text = ref.write_kit(_opened("full").records, recovery_passphrase=kit["recovery_passphrase"],
                         user_id=kit["user_id"], fingerprint=kit["fingerprint"],
                         public_key_pem="\n".join(kit["public_key"]), iterations=kit["iterations"],
                         salt=_bytes(kit["salt"]), slot_nonce=_bytes(kit["slot_nonce"]),
                         body_nonce=_bytes(kit["body_nonce"]), envelope_key=_bytes(kit["envelope_key"]),
                         kdf_suite=int(kit["kdf_suite"], 16), derive_fn=_derive)
    assert text == _text(kit["text"])


@pytest.mark.parametrize("name", [c["name"] for c in _cases()])
def test_every_vector_opens_to_what_it_records(name):
    case = _case(name)
    opened = _opened(name)
    assert opened.binary == _bytes(case["binary"])
    assert opened.envelope_key == _bytes(case["envelope_key"])
    assert [r.encode() for r in opened.records] == [r.encode() for r in _records(case["records"])]
    assert [o.encode() for o in opened.kept_outer] == [o.encode() for o in _outer(case["kept_outer"])]
    assert (opened.kdf_suite, opened.iterations) == (int(case["kdf_suite"], 16), case["iterations"])
    assert opened.account_generation == case["account_generation"]
    assert opened.account_key_der == ref.pkcs8_der(ref.p384_test_key(case["account_key"]))


def test_the_vectors_cover_what_the_document_promises():
    full = _opened("full")
    assert [o.type for o in full.outer] == [ref.TYPE_PASSPHRASE, ref.TYPE_PRF, ref.TYPE_PRF, UNKNOWN_OUTER_TYPE]
    assert [p.unlock_suite for p in full.prf_slots] == [UNLISTED["PRF slot unlock suite"]] * 2
    assert {r.suite for r in full.records} == {ref.KEY_P384, ref.KEY_HYBRID, UNLISTED["key record"]}
    assert _opened("sha512").kdf_suite == ref.KDF_PBKDF2_SHA512
    assert not _case("sha512")["passphrase"].isascii()
    assert {c["made"] for c in _cases()} == {"seal", "rewrite", "rewrite-keeping-the-slot", "change-passphrase",
                                             "restore"}
    minimal = _case("minimal")
    assert (minimal["binary_length"], minimal["text_length"]) == (design._example()[1], 460)
    assert minimal["iterations"] == ref.READER_FLOOR


# --------------------------------------------------------------------------------------------------------------
# What a rewrite keeps, and what it does not
# --------------------------------------------------------------------------------------------------------------


def test_an_unknown_record_survives_parse_and_re_encode():
    """Every outer record a reader does not use, and every key record it does not implement, comes out of a parse
    and a re-encode byte for byte and in place."""
    full = _opened("full")
    header, outer, body = ref.split(full.binary)
    assert ref.join(header, outer, body) == full.binary
    assert ref.encode_records(ref.parse_records(ref.encode_records(full.records))) == ref.encode_records(full.records)
    unknown = [o for o in full.outer if o.type == UNKNOWN_OUTER_TYPE]
    assert len(unknown) == 1 and unknown[0] in full.kept_outer
    assert any(r.suite == UNLISTED["key record"] for r in full.records)


@pytest.mark.parametrize("name", ["rewritten", "rewritten-keeping-the-slot"])
def test_a_rewrite_keeps_every_record_it_does_not_know_in_place(name):
    full, rewritten = _opened("full"), _opened(name)
    assert rewritten.envelope_key == full.envelope_key
    assert [o.encode() for o in rewritten.kept_outer] == [o.encode() for o in full.kept_outer]
    assert [o.type for o in rewritten.outer] == [o.type for o in full.outer]
    kept = {r.encode() for r in full.records}
    assert kept <= {r.encode() for r in rewritten.records}
    added = [r for r in rewritten.records if r.encode() not in kept]
    assert [r.order for r in added] == [(ref.KEY_HYBRID, 2)]
    assert [r.order for r in rewritten.records] == sorted(r.order for r in rewritten.records)
    if name == "rewritten":
        assert rewritten.outer[0] != full.outer[0] and rewritten.slot.salt != full.slot.salt
        assert rewritten.iterations == 650_000
    else:
        assert rewritten.outer[0] == full.outer[0]
    assert rewritten.binary[-ref.TAG_BYTES:] != full.binary[-ref.TAG_BYTES:]


def test_a_passphrase_change_draws_a_new_envelope_key_and_drops_every_other_slot():
    """Section 8: whoever kept the envelope key an earlier passphrase unlocked holds nothing of the new envelope."""
    full, changed = _opened("full"), _opened("passphrase-changed")
    assert _case("passphrase-changed")["passphrase"] != _case("full")["passphrase"]
    assert changed.envelope_key != full.envelope_key
    assert [o.type for o in changed.outer] == [ref.TYPE_PASSPHRASE] and changed.kept_outer == []
    assert full.prf_slots and not changed.prf_slots
    kept = {r.encode() for r in full.records}
    assert kept <= {r.encode() for r in changed.records}
    assert [r.order for r in changed.records if r.encode() not in kept] == [(ref.KEY_HYBRID, 2)]
    # The earlier passphrase opens none of it.
    with pytest.raises(ref.Refused) as refused:
        _open(_text(_case("passphrase-changed")["text"]), _case("full")["passphrase"])
    assert (refused.value.answer, refused.value.step) == (ref.AUTH_FAILED, ref.STEP_SLOT)


def test_the_forged_body_fails_only_for_its_envelope_key():
    """The control for the refusal of a body sealed under the earlier key: the same plaintext sealed under the
    changed envelope's own key opens, record of the forger's choosing and all."""
    (refusal,) = [r for r in _refusals() if r["name"].startswith("a body sealed under the envelope key from before")]
    op = dict(refusal["edit"][0])
    assert bytes.fromhex(op.pop("envelope_key")) == _opened("full").envelope_key
    case = _case(refusal["base"])
    text = ref.apply_edit(_text(case["text"]), [op], envelope_key=_bytes(case["envelope_key"]))
    assert any(r.suite == 0x0103 for r in _open(text, case["passphrase"]).records)


def test_a_rewrite_never_takes_another_passphrase_and_a_change_never_keeps_the_key():
    full, case = _opened("full"), _case("passphrase-changed")
    args = dict(kdf_suite=0x0511, iterations=case["iterations"], salt=_bytes(case["salt"]),
                slot_nonce=_bytes(case["slot_nonce"]), body_nonce=_bytes(case["body_nonce"]), derive_fn=_derive)
    with pytest.raises(ValueError, match="passphrase change"):
        ref.rewrite(full, passphrase=case["passphrase"], **args)
    with pytest.raises(ValueError, match="draws a new envelope key"):
        ref.change_passphrase(full, new_passphrase=case["passphrase"], envelope_key=full.envelope_key, **args)
    with pytest.raises(ValueError, match="is a rewrite"):
        ref.change_passphrase(full, new_passphrase=_case("full")["passphrase"],
                              envelope_key=_bytes(case["envelope_key"]), **args)


def test_the_reference_reads_json_as_a_browser_does():
    """NaN, Infinity and -Infinity are not JSON to JSON.parse; Python's reader takes them unless told not to."""
    for constant in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ref.Refused) as refused:
            ref.parse('{"v":%s,"env":"RFZQSw=="}' % constant)
        assert (refused.value.answer, refused.value.step) == (ref.ENVELOPE_INVALID, ref.STEP_JSON)
        with pytest.raises(ref.Refused) as refused:
            ref.read_kit('{"type":"%s","version":%s}' % (ref.KIT_TYPE, constant))
        assert (refused.value.answer, refused.value.step) == (ref.RECOVERY_KIT_INVALID, ref.KIT_STEP_JSON)


def test_a_build_that_does_not_implement_the_hybrid_key_keeps_its_record():
    """The reference implements the P-384 key only: the hybrid seed is a key record it never interprets."""
    assert ref.KEY_HYBRID not in ref.REFERENCE_BUILD.key_types
    seeds = [r for r in _opened("rewritten").records if r.suite == ref.KEY_HYBRID]
    assert [(r.generation, len(r.secret)) for r in seeds] == [(1, 32), (2, 32)]


def test_a_restore_carries_the_kits_key_records_and_nothing_else():
    full, restored, kit = _opened("full"), _opened("restored"), _kit()
    _wrapper, envelope = ref.read_kit(_text(kit["text"]))
    in_kit = _open(envelope, kit["recovery_passphrase"])
    assert [o.type for o in in_kit.outer] == [ref.TYPE_PASSPHRASE]
    assert in_kit.envelope_key not in (full.envelope_key, restored.envelope_key)
    assert restored.envelope_key != full.envelope_key
    assert [o.type for o in restored.outer] == [ref.TYPE_PASSPHRASE] and not restored.prf_slots
    assert [r.encode() for r in restored.records] == [r.encode() for r in in_kit.records]
    assert [r.encode() for r in in_kit.records] == [r.encode() for r in full.records]
    assert [r.encode() for r in in_kit.records] == [r.encode() for r in _records(kit["records"])]


def test_the_kit_opens_only_with_the_recovery_passphrase():
    _wrapper, envelope = ref.read_kit(_text(_kit()["text"]))
    with pytest.raises(ref.Refused) as refused:
        _open(envelope, _case("full")["passphrase"])
    assert (refused.value.answer, refused.value.step) == (ref.AUTH_FAILED, ref.STEP_SLOT)


# --------------------------------------------------------------------------------------------------------------
# The floor, the ceiling, and the writer
# --------------------------------------------------------------------------------------------------------------


def _at_cost(iterations: int, kdf_suite: int = ref.KDF_PBKDF2_SHA256) -> str:
    """The minimal envelope sealed correctly at any cost, as a faulty writer would: the writer's checks skipped."""
    case = _case("minimal")
    key = _bytes(case["envelope_key"])
    slot = ref.seal_passphrase_slot(key, passphrase=case["passphrase"], kdf_suite=kdf_suite, iterations=iterations,
                                    salt=_bytes(case["salt"]), nonce=_bytes(case["slot_nonce"]), derive_fn=_derive)
    return ref.serialize(ref.assemble([slot], ref.encode_records(_records(case["records"])), envelope_key=key,
                                      body_nonce=_bytes(case["body_nonce"])))


@pytest.mark.parametrize("kdf_suite", [ref.KDF_PBKDF2_SHA256, ref.KDF_PBKDF2_SHA512])
def test_the_reader_floor_is_pinned_at_600000_before_any_derivation(kdf_suite):
    """A well-sealed envelope one iteration below the floor is refused with the right passphrase, and no key is
    derived for it: the floor is a rule of the format, not a cost estimate."""
    assert ref.READER_FLOOR == design.READER_FLOOR == 600_000
    calls = []

    def counting(*args):
        calls.append(args)
        return _derive(*args)

    text = _at_cost(599_999, kdf_suite)
    with pytest.raises(ref.Refused) as refused:
        _open(text, _case("minimal")["passphrase"], derive_fn=counting)
    assert (refused.value.answer, refused.value.step, calls) == (ref.WORK_FACTOR_REJECTED, ref.STEP_COST, [])
    assert ref.parse(_at_cost(600_000, kdf_suite))["iterations"] == 600_000


def test_the_floor_is_inclusive_and_the_floor_envelope_opens():
    assert _open(_at_cost(600_000), _case("minimal")["passphrase"]).iterations == 600_000
    assert _at_cost(600_000) == _text(_case("minimal")["text"])


def test_the_reader_ceiling_is_pinned_at_10000000():
    assert ref.READER_CEILING == design.READER_CEILING == 10_000_000
    minimal = _text(_case("minimal")["text"])
    at = ref.apply_edit(minimal, [{"op": "set", "at": 13, "hex": struct.pack(">I", 10_000_000).hex()}],
                        envelope_key=b"")
    above = ref.apply_edit(minimal, [{"op": "set", "at": 13, "hex": struct.pack(">I", 10_000_001).hex()}],
                           envelope_key=b"")
    assert ref.parse(at)["iterations"] == 10_000_000
    with pytest.raises(ref.Refused) as refused:
        ref.parse(above)
    assert (refused.value.answer, refused.value.step) == (ref.WORK_FACTOR_REJECTED, ref.STEP_COST)


def test_the_writer_writes_only_from_its_floor_to_the_readers_ceiling():
    assert ref.WRITER_FLOOR >= ref.READER_FLOOR
    case = _case("minimal")
    common = dict(passphrase=case["passphrase"], kdf_suite=ref.KDF_PBKDF2_SHA256, salt=_bytes(case["salt"]),
                  slot_nonce=_bytes(case["slot_nonce"]), body_nonce=_bytes(case["body_nonce"]),
                  envelope_key=_bytes(case["envelope_key"]), derive_fn=_derive)
    for iterations in (ref.WRITER_FLOOR - 1, ref.READER_CEILING + 1):
        with pytest.raises(ValueError):
            ref.seal(_records(case["records"]), iterations=iterations, **common)
    with pytest.raises(ValueError):
        ref.seal(_records(case["records"]), iterations=600_000, **{**common, "kdf_suite": ref.KDF_ARGON2ID})


# --------------------------------------------------------------------------------------------------------------
# The read-back rule
# --------------------------------------------------------------------------------------------------------------


def _read_back(text: str, passphrase: str, opened: ref.Opened, *, records=None):
    return ref.read_back(text, passphrase, expected_records=opened.records if records is None else records,
                         expected_kept=opened.kept_outer, registered_point=_point("account"), derive_fn=_derive)


def test_the_read_back_passes_what_was_meant():
    for name in ("rewritten", "rewritten-keeping-the-slot", "restored"):
        case = _case(name)
        _read_back(_text(case["text"]), case["passphrase"], _opened(name))


def test_the_read_back_refuses_an_envelope_below_the_floor():
    """A writer whose cost check fails open still cannot give up the old envelope: its successor does not read
    back."""
    with pytest.raises(ref.ReadBackFailed, match="WORK_FACTOR_REJECTED"):
        _read_back(_at_cost(599_999), _case("minimal")["passphrase"], _opened("minimal"))


def test_the_read_back_refuses_a_rewrite_that_dropped_an_unknown_record():
    full = _opened("full")
    case = _case("rewritten")
    dropped = ref.seal(full.records, passphrase=case["passphrase"], kdf_suite=ref.KDF_PBKDF2_SHA256,
                       iterations=650_000, salt=_bytes(case["salt"]), slot_nonce=_bytes(case["slot_nonce"]),
                       body_nonce=_bytes(case["body_nonce"]), envelope_key=full.envelope_key,
                       others=[o for o in full.kept_outer if o.type == ref.TYPE_PRF], derive_fn=_derive)
    with pytest.raises(ref.ReadBackFailed, match="kept outer record"):
        _read_back(dropped, case["passphrase"], full)
    lost = ref.seal([r for r in full.records if r.suite != UNLISTED["key record"]], passphrase=case["passphrase"],
                    kdf_suite=ref.KDF_PBKDF2_SHA256, iterations=650_000, salt=_bytes(case["salt"]),
                    slot_nonce=_bytes(case["slot_nonce"]), body_nonce=_bytes(case["body_nonce"]),
                    envelope_key=full.envelope_key, others=full.kept_outer, derive_fn=_derive)
    with pytest.raises(ref.ReadBackFailed, match="key records"):
        _read_back(lost, case["passphrase"], full)


def test_the_read_back_derives_again_from_the_passphrase_as_typed():
    """A writer that normalised the passphrase it derived with writes an envelope the typed one does not open."""
    case = _case("sha512")
    typed = case["passphrase"]
    composed_differently = unicodedata.normalize("NFD", typed)
    assert composed_differently != typed
    written = ref.seal(_records(case["records"]), passphrase=composed_differently, kdf_suite=ref.KDF_PBKDF2_SHA512,
                       iterations=600_000, salt=_bytes(case["salt"]), slot_nonce=_bytes(case["slot_nonce"]),
                       body_nonce=_bytes(case["body_nonce"]), envelope_key=_bytes(case["envelope_key"]),
                       derive_fn=_derive)
    with pytest.raises(ref.ReadBackFailed, match="AUTH_FAILED"):
        _read_back(written, typed, _opened("sha512"))


# --------------------------------------------------------------------------------------------------------------
# What each seal binds
# --------------------------------------------------------------------------------------------------------------


def test_every_byte_of_the_minimal_envelope_is_bound():
    case = _case("minimal")
    binary = _bytes(case["binary"])
    for at in range(len(binary)):
        flipped = binary[:at] + bytes([binary[at] ^ 0x01]) + binary[at + 1:]
        with pytest.raises(ref.Refused):
            _open(ref.serialize(flipped), case["passphrase"])


def test_a_slot_repackaged_as_another_version_does_not_open():
    """The slot's salt, cost, nonce and sealed key, with the right passphrase, opened as version 1 or legacy."""
    opened = _opened("minimal")
    slot, passphrase = opened.slot, _case("minimal")["passphrase"]
    key = _derive(ref.KDF_PBKDF2_SHA256, passphrase, slot.salt, 600_000)
    salt64 = base64.b64encode(slot.salt).decode("ascii")
    v1_aad = f"dockvault-private-key-envelope-v1|PBKDF2-SHA256|600000|AES-256-GCM|{salt64}".encode("ascii")
    for aad in (v1_aad, None):
        with pytest.raises(InvalidTag):
            AESGCM(key).decrypt(slot.nonce, slot.wrapped, aad)
    sealed_as_v1 = AESGCM(key).encrypt(slot.nonce, opened.envelope_key, v1_aad)
    forged = ref.PassphraseSlot(slot.kdf_suite, slot.cost, slot.salt, slot.nonce, sealed_as_v1)
    header, outer, body = ref.split(opened.binary)
    text = ref.serialize(ref.join(header, [ref.Outer(ref.TYPE_PASSPHRASE, forged.value())], body))
    with pytest.raises(ref.Refused) as refused:
        _open(text, passphrase)
    assert (refused.value.answer, refused.value.step) == (ref.AUTH_FAILED, ref.STEP_SLOT)


# --------------------------------------------------------------------------------------------------------------
# The refusal vectors
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", [r["name"] for r in _refusals()])
def test_every_refusal_vector_answers_as_given(name):
    (refusal,) = [r for r in _refusals() if r["name"] == name]
    got, derivations = _outcome(refusal)
    assert got == refusal["expect"]
    assert derivations == (1 if refusal["derives"] else 0)
    if "step" in got:
        assert refusal["derives"] == (got["step"] >= ref.STEP_SLOT)


def test_no_structural_refusal_costs_a_key_derivation():
    for refusal in _refusals():
        step = refusal["expect"].get("step")
        if "route" in refusal["expect"] or (step is not None and step <= ref.STEP_COST):
            assert not refusal["derives"], refusal["name"]


def test_the_refusal_vectors_reach_every_step_every_answer_and_every_route():
    expected = [r["expect"] for r in _refusals()]
    steps = {(e["step"], e["answer"]) for e in expected if "step" in e}
    assert steps == set(design._steps("## 7. Reading, and the answer for each failure"))
    assert {e["route"] for e in expected if "route" in e} == {"v1", "legacy"}
    assert any(e.get("opens") for e in expected) and {"parses": True} in expected
    kit = {(e["step"], e["answer"]) for e in (k["expect"] for k in _kit_refusals()) if "step" in e}
    assert kit == set(design._steps("## 10. Recovery kit, version 2"))


def test_the_references_reading_order_is_the_documents():
    numbers = [ref.STEP_SIZE, ref.STEP_JSON, ref.STEP_VERSION, ref.STEP_MEMBERS, ref.STEP_ENCODING, ref.STEP_HEADER,
               ref.STEP_RECORDS, ref.STEP_KDF, ref.STEP_COST, ref.STEP_SLOT, ref.STEP_BODY, ref.STEP_KEY_RECORDS,
               ref.STEP_ACCOUNT_KEY]
    assert numbers == list(range(1, 14))
    assert [ref.KIT_STEP_SIZE, ref.KIT_STEP_JSON, ref.KIT_STEP_TYPE, ref.KIT_STEP_VERSION, ref.KIT_STEP_FIELDS,
            ref.KIT_STEP_ENVELOPE] == list(range(1, 7))


def test_the_references_sizes_are_the_documents():
    assert (ref.MAX_SERIALIZED, ref.MAX_BINARY) == (design.MAX_TEXT, design.MAX_BINARY)
    assert ref.passphrase_slot_length(4) == design.PASSPHRASE_SLOT
    assert ref.prf_slot_length(0) == design.PRF_SLOT_FIXED
    assert (ref.HEADER_BYTES, ref.OUTER_HEAD_BYTES, ref.INNER_HEAD_BYTES) == (design.HEADER, design.OUTER_HEAD,
                                                                              design.RECORD_HEAD)
    assert ref.MAX_PLAINTEXT == design.MAX_PLAINTEXT and ref.MIN_BODY == 39 and ref.MAX_BODY == 8_220
    assert (ref.KIT_MAX_FILE, ref.KIT_MAX_FIELD) == (65_536, 4_096)


@pytest.mark.parametrize("name", [r["name"] for r in _kit_refusals()])
def test_every_kit_refusal_answers_as_given(name):
    (refusal,) = [r for r in _kit_refusals() if r["name"] == name]
    text = ref.apply_kit_edit(_text(_kit()["text"]), refusal["edit"])
    try:
        _wrapper, envelope = ref.read_kit(text)
    except ref.Refused as refused:
        got = {"answer": refused.answer, "step": refused.step}
    else:
        try:
            _open(envelope, refusal["passphrase"])
            got = {"opens": True}
        except ref.Refused as refused:
            got = {"envelope": {"answer": refused.answer, "step": refused.step}}
    assert got == refusal["expect"]


# --------------------------------------------------------------------------------------------------------------
# The browser's platform
# --------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def second_opener() -> dict:
    items = [{"name": c["name"], "text": _text(c["text"]), "passphrase": c["passphrase"]} for c in _cases()]
    kit = _kit()
    _wrapper, envelope = ref.read_kit(_text(kit["text"]))
    items.append({"name": "kit", "text": json.dumps(envelope), "passphrase": kit["recovery_passphrase"]})
    for refusal in _refusals():
        step = refusal["expect"].get("step")
        if step in (ref.STEP_SLOT, ref.STEP_BODY) or refusal["expect"].get("opens"):
            items.append({"name": "refusal: " + refusal["name"], "text": _refusal_text(refusal),
                          "passphrase": refusal.get("passphrase", _case(refusal["base"])["passphrase"])})
    return _node({"mode": "open", "items": items})


def test_webcrypto_opens_every_vector_to_the_same_records(second_opener):
    for case in _cases():
        got = second_opener[case["name"]]
        assert got == {"ok": True, "plaintext": ref.encode_records(_records(case["records"])).hex()}, case["name"]
    assert second_opener["kit"] == {"ok": True, "plaintext": ref.encode_records(_records(_kit()["records"])).hex()}


def test_webcrypto_fails_where_the_reference_does(second_opener):
    """A wrong passphrase or a changed slot fails at the slot; a changed body or outer record fails at the body."""
    checked = 0
    for refusal in _refusals():
        got = second_opener.get("refusal: " + refusal["name"])
        if got is None:
            continue
        step = refusal["expect"].get("step")
        if refusal["expect"].get("opens"):
            assert got["ok"], refusal["name"]
        else:
            assert got == {"ok": False, "at": "slot" if step == ref.STEP_SLOT else "body"}, refusal["name"]
        checked += 1
    assert checked >= 20


# --------------------------------------------------------------------------------------------------------------
# The reference stays a test
# --------------------------------------------------------------------------------------------------------------


def test_the_reference_imports_no_application_code_and_nothing_imports_it():
    source = (ROOT / "tests" / "private_key_envelope_v2_reference.py").read_text(encoding="utf-8")
    imports = re.findall(r"^(?:from|import) ([\w.]+)", source, re.M)
    assert imports and not any(i.split(".")[0] in ("app", "static", "tests") for i in imports), imports
    for tree in ("app", "static"):
        for path in (ROOT / tree).rglob("*"):
            if path.suffix in (".py", ".js", ".html") and path.is_file():
                assert "private_key_envelope_v2" not in path.read_text(encoding="utf-8", errors="ignore"), path
