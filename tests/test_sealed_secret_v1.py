"""The sealed secret under AES-256-GCM, version 1: the document, the reference and the frozen vectors agree.

Specified by ``docs/design/vault-sealed-secret-v1.md``. No build reads or writes the format yet: these fix it
before one does. The reference (``tests/sealed_secret_reference.py``) imports no application code; the vectors
in ``tests/fixtures/crypto/sealed-secret-v1/`` were made by it and are pinned by hash. Where a test here and the
document disagree, the document is the contract: fix the code, or change the document first and say why.

Offline: the reference runs on the standard library and pyca's ``cryptography``; the application is only read,
as source and through the registry and the list of stores, both of which import only the standard library.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import re
import string
from pathlib import Path

import pytest
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import crypto_kat_vectors as kat
import crypto_reference_vectors as vectors
import sealed_secret_reference as ref
from app.core.crypto_stores import NOT_STORES
from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "sealed-secret-v1"
DOC = ROOT / "docs" / "design" / "vault-sealed-secret-v1.md"
VECTORS = "sealed-secret-v1.json"
REFUSALS = "sealed-secret-v1-refusals.json"

# The functions that seal or open a sealed secret today. The key canary calls Fernet itself through the
# deployment key's one accessor.
SEAL_FUNCTIONS = {"encrypt_secret", "decrypt_secret", "decrypt_secret_strict", "_fernet"}
SECURITY_MODULE = "app/core/security.py"


def _load(name: str) -> dict:
    # Through the loader, so the public-test-material guards run: a bare json.loads would skip them.
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _cases() -> list:
    return _load(VECTORS)["cases"]


def _refusals() -> dict:
    return _load(REFUSALS)


def _plaintext(case: dict) -> str:
    if "plaintext" in case:
        return case["plaintext"]
    repeat = case["plaintext_repeat"]
    return repeat["text"] * repeat["count"]


def _text(case: dict) -> str:
    if "text" in case:
        return case["text"]
    repeat = case["text_repeat"]
    return repeat["prefix"] + repeat["text"] * repeat["count"]


def _sealed(case: dict) -> str:
    return ref.seal(case["deployment_key"], case["key_version"], case["purpose"], _plaintext(case),
                    bytes.fromhex(case["nonce_hex"]), case.get("row"))


def _row_for(purpose: str, row: str):
    """``row`` for a purpose that binds one, and None for the ID token."""
    return row if ref.binds_row(purpose) else None


def _held(refusals: dict) -> dict:
    return {int(version): key for version, key in refusals["held_key_versions"].items()}


def _doc() -> str:
    return DOC.read_text(encoding="utf-8")


def _section(heading: str) -> str:
    """One section, from its heading to the next heading of the same or a higher level."""
    text = _doc()
    start = text.index(heading + "\n")
    level = len(heading) - len(heading.lstrip("#"))
    rest = text[start + len(heading):]
    m = re.search(r"\n#{1,%d} " % level, rest)
    return text[start:start + len(heading) + (m.start() if m else len(rest))]


def _bullets(text: str) -> list:
    """The bullets of a Markdown text, each with its continuation lines joined."""
    out = []
    for line in text.splitlines():
        if line.startswith("- "):
            out.append(line[2:])
        elif out and out[-1] is not None and line.startswith("  ") and line.strip():
            out[-1] += " " + line.strip()
        elif not line.strip():
            continue
        else:
            out.append(None)
    return [b for b in out if b is not None]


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
        "format": "sealed secret, AES-256-GCM, version 1",
        "vectors": manifest["vectors"],
    }
    listed = [entry["path"] for entry in manifest["vectors"]]
    assert listed == [VECTORS, REFUSALS]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", *listed}
    for entry in manifest["vectors"]:
        assert set(entry) == {"path", "sha256"}
        assert vectors.sha256_file(FIXTURE_DIR / entry["path"]) == entry["sha256"]


# The vectors and their manifest come from tests/fixtures/crypto/tools/gen_sealed_secret.py, through the reference:
# none is written by hand. tests/test_crypto_vector_generators.py runs it and compares every byte.


@pytest.mark.parametrize("name", (VECTORS, REFUSALS))
def test_every_vector_file_is_public_test_material_and_names_its_specification(name):
    value = _load(name)
    assert value["spec"] == "docs/design/vault-sealed-secret-v1.md"
    assert value["source_paths"] == ["tests/sealed_secret_reference.py"]
    assert value["fixture_id"] == name[:-len(".json")]
    raw = (FIXTURE_DIR / name).read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    assert max(len(line) for line in raw.splitlines()) <= 120


# --------------------------------------------------------------------------------------------------------------
# The reference reproduces the vectors
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_reference_reproduces_every_vector_byte_for_byte(case):
    kv, purpose = case["key_version"], case["purpose"]
    assert ref.derive_key(case["deployment_key"], kv).hex() == case["derived_key_hex"]
    assert ref.associated_data(kv, purpose, case.get("row")).decode("ascii") == case["aad"]
    assert ("row" in case) == ref.binds_row(purpose)
    expected_aad = ref.header(kv) + purpose + (":" + case["row"] if "row" in case else "")
    assert case["aad"] == expected_aad
    sealed = _sealed(case)
    if "sealed" in case:
        assert sealed == case["sealed"]
    else:
        assert len(sealed) == case["sealed_length"]
        assert hashlib.sha256(sealed.encode("ascii")).hexdigest() == case["sealed_sha256"]
    assert sealed.startswith(ref.header(kv))
    assert sealed[len(ref.header(kv)):len(ref.header(kv)) + 16] == ref.b64url(bytes.fromhex(case["nonce_hex"]))


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_the_reference_opens_every_vector(case):
    sealed = case.get("sealed") or _sealed(case)
    keys = {case["key_version"]: case["deployment_key"]}
    assert ref.classify(sealed) == ref.THIS_FORMAT
    assert ref.open_sealed(keys, case["purpose"], sealed, case.get("row")) == _plaintext(case)


def test_the_vectors_cover_what_the_document_promises():
    cases = _cases()
    assert [c["purpose"] for c in cases[:len(ref.PURPOSES)]] == list(ref.PURPOSES)
    assert {c["key_version"] for c in cases} == {1, 2, ref.MAX_KEY_VERSION}
    sizes = {len(_plaintext(c).encode("utf-8")) for c in cases}
    assert {ref.MIN_PLAINTEXT_BYTES, ref.MAX_PLAINTEXT_BYTES} <= sizes
    assert any(not _plaintext(c).isascii() for c in cases)
    bodies = "".join(c["sealed"].split(":", 2)[2] for c in cases if "sealed" in c)
    assert "-" in bodies and "_" in bodies, "the base64url alphabet's two own characters must both be exercised"
    # The same key text under two key versions gives two keys: the info names the version.
    same = [c for c in cases if c["deployment_key"] == cases[0]["deployment_key"]]
    assert len({c["derived_key_hex"] for c in same}) == len({c["key_version"] for c in same}) == 3
    # Every row the document names in section 2 has a vector: a UUID, each settings row's key, and no row for the
    # ID token.
    rows = {c["purpose"]: set() for c in cases}
    for c in cases:
        rows[c["purpose"]].add(c.get("row"))
    assert rows["sso-id-token"] == {None}
    assert {"global", re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}").fullmatch(
        cases[0]["row"]).group(0)} <= rows["mail-relay-password"]
    assert rows["key-canary"] == {"encryption_key_canary"}
    assert all(None not in r for p, r in rows.items() if p != "sso-id-token")


def test_the_reference_derivation_is_rfc_5869_and_the_librarys():
    """The reference's HKDF is the standard library's HMAC written out; it gives the published answer and the
    answer of the HKDF the server uses."""
    (case,) = kat.load_all()["hkdf-sha256-rfc5869.json"]["cases"]
    okm = ref.hkdf_sha256(bytes.fromhex(case["ikm"]), salt=bytes.fromhex(case["salt"]),
                          info=bytes.fromhex(case["info"]), length=case["length"])
    assert okm.hex() == case["okm"]
    for c in _cases():
        library = HKDF(algorithm=hashes.SHA256(), length=32, salt=ref.HKDF_SALT,
                       info=ref.hkdf_info(c["key_version"])).derive(c["deployment_key"].encode("utf-8"))
        assert library.hex() == c["derived_key_hex"]


def test_the_cipher_is_aes_256_gcm_by_its_published_answer():
    cases = kat.load_all()["aes-256-gcm-mcgrew-viega.json"]["cases"]
    assert any(case["aad"] for case in cases), "a published case with associated data"
    for case in cases:
        sealed = AESGCM(bytes.fromhex(case["key"])).encrypt(
            bytes.fromhex(case["iv"]), bytes.fromhex(case["plaintext"]), bytes.fromhex(case["aad"]) or None)
        assert sealed.hex() == case["ciphertext"] + case["tag"]


def test_the_reference_refuses_to_write_what_the_format_does_not_allow():
    key, row = _cases()[0]["deployment_key"], _cases()[0]["row"]
    nonce = bytes(ref.NONCE_BYTES)
    for bad in ("", "x" * (ref.MAX_PLAINTEXT_BYTES + 1)):
        with pytest.raises(ValueError):
            ref.seal(key, 1, "mail-relay-password", bad, nonce, row)
    for bad_nonce in (bytes(11), bytes(13)):
        with pytest.raises(ValueError):
            ref.seal(key, 1, "mail-relay-password", "x", bad_nonce, row)
    for bad_version in (0, ref.MAX_KEY_VERSION + 1, -1):
        with pytest.raises(ValueError):
            ref.seal(key, bad_version, "mail-relay-password", "x", nonce, row)
    with pytest.raises(TypeError):
        ref.seal(key, True, "mail-relay-password", "x", nonce, row)
    with pytest.raises(ValueError):
        ref.seal(key, 1, "smtp-password", "x", nonce, row)


@pytest.mark.parametrize("row", [None, "", "x" * 65, "Global", "row:1", "row 1", "r\u00f6w", b"global", 1])
def test_a_purpose_that_binds_a_row_is_sealed_and_read_only_with_one_written_as_the_document_says(row):
    case = _cases()[0]
    keys = {1: case["deployment_key"]}
    with pytest.raises(TypeError):
        ref.seal(case["deployment_key"], 1, case["purpose"], "x", bytes(12), row)
    with pytest.raises(TypeError):
        ref.open_sealed(keys, case["purpose"], case["sealed"], row)
    with pytest.raises(TypeError):
        ref.associated_data(1, case["purpose"], row)


def test_the_id_token_binds_no_row():
    (case,) = [c for c in _cases() if c["name"] == "provider ID token"]
    keys = {1: case["deployment_key"]}
    for row in ("global", _cases()[0]["row"]):
        with pytest.raises(TypeError):
            ref.seal(case["deployment_key"], 1, case["purpose"], "x", bytes(12), row)
        with pytest.raises(TypeError):
            ref.open_sealed(keys, case["purpose"], case["sealed"], row)
    assert ref.open_sealed(keys, case["purpose"], case["sealed"]) == case["plaintext"]
    assert ref.UNBOUND_PURPOSES == ("sso-id-token",)
    assert [p for p in ref.PURPOSES if not ref.binds_row(p)] == list(ref.UNBOUND_PURPOSES)


def test_the_longest_row_is_bound_and_one_character_more_is_refused():
    case = _cases()[0]
    keys = {1: case["deployment_key"]}
    longest = "a" * 64
    sealed = ref.seal(case["deployment_key"], 1, case["purpose"], "x", bytes(12), longest)
    assert ref.open_sealed(keys, case["purpose"], sealed, longest) == "x"
    with pytest.raises(ref.Invalid):
        ref.open_sealed(keys, case["purpose"], sealed, longest[:-1])


# --------------------------------------------------------------------------------------------------------------
# Reading: every refusal, and nothing that is not this format taken for it
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", _refusals()["cases"], ids=lambda c: c["name"])
def test_every_refusal_vector_answers_as_given(case):
    held = _held(_refusals())
    text = _text(case)
    if "retired" in case:
        # Read by a reader whose retirement marker holds these purposes (section 11.1).
        assert ref.classify(text) == ref.OTHER and case["retired"] == sorted(set(case["retired"]))
        if case["outcome"] == "other":
            assert "step" not in case and case["purpose"] not in case["retired"]
            assert ref.older_reading(case["purpose"], text, case["retired"]) is None
            return
        with pytest.raises(ref.Invalid) as refused:
            ref.older_reading(case["purpose"], text, case["retired"])
        assert case["outcome"] == "invalid" and refused.value.step == case["step"] == ref.RETIRED_STEP
        # The same value is left to the older steps when no purpose is retired.
        assert ref.older_reading(case["purpose"], text) is None
        return
    if case["outcome"] == "other":
        assert ref.classify(text) == ref.OTHER
        assert "step" not in case
        assert text and ref.older_reading(case["purpose"], text) is None
        return
    assert ref.classify(text) == ref.THIS_FORMAT
    expected = ref.Unsupported if case["outcome"] == "unsupported" else ref.Invalid
    with pytest.raises((ref.Unsupported, ref.Invalid)) as refused:
        ref.open_sealed(held, case["purpose"], text, case.get("row"))
    assert type(refused.value) is expected
    assert refused.value.step == case["step"]
    assert (case["step"] in ref.UNSUPPORTED_STEPS) == (case["outcome"] == "unsupported")


def test_the_refusal_vectors_reach_every_step_and_every_answer():
    cases = _refusals()["cases"]
    assert {c["step"] for c in cases if "step" in c} == {*ref.STEPS, ref.RETIRED_STEP}
    retired = [c for c in cases if "retired" in c]
    assert {(c["outcome"], ref.classify(_text(c))) for c in retired} == {("invalid", ref.OTHER), ("other", ref.OTHER)}
    by_name = {c["name"]: _text(c) for c in cases}
    refused = {_text(c) for c in retired if c["outcome"] == "invalid"}
    assert refused == {by_name["a Fernet token under the same deployment key"], by_name["legacy plaintext"]}
    assert {c["outcome"] for c in cases} == {"unsupported", "invalid", "other"}
    assert [int(v) for v in _refusals()["held_key_versions"]] == [1]


def test_a_value_held_under_another_key_version_opens_once_that_key_is_held():
    """Unsupported is a missing key, not a broken value: the same text opens when the reader holds its key."""
    refused = {c["name"]: c for c in _refusals()["cases"]}["a key version this reader does not hold"]
    (case,) = [c for c in _cases() if c.get("sealed") == refused["text"]]
    keys = {**_held(_refusals()), case["key_version"]: case["deployment_key"]}
    assert refused["row"] == case["row"]
    assert ref.open_sealed(keys, case["purpose"], refused["text"], refused["row"]) == case["plaintext"]


def test_a_value_opens_in_its_own_row_and_no_other():
    """For every purpose that binds a row, the vector opens with its row and with no other row, the same purpose
    and the same key: the row is in the associated data."""
    checked = 0
    for case in (c for c in _cases() if "sealed" in c and "row" in c):
        keys = {case["key_version"]: case["deployment_key"]}
        assert ref.open_sealed(keys, case["purpose"], case["sealed"], case["row"]) == case["plaintext"]
        for other in {c["row"] for c in _cases() if "row" in c} - {case["row"]}:
            with pytest.raises(ref.Invalid) as refused:
                ref.open_sealed(keys, case["purpose"], case["sealed"], other)
            assert refused.value.step == "authentication"
        checked += 1
    assert checked >= len(ref.PURPOSES) - len(ref.UNBOUND_PURPOSES)


def test_a_retired_purpose_still_opens_its_values_of_this_format():
    """Retiring a purpose's older readings touches only values that are not of this family: step 3 is never asked
    for a value of this format, and that value opens as before."""
    case = _cases()[0]
    keys = {case["key_version"]: case["deployment_key"]}
    with pytest.raises(ValueError):
        ref.older_reading(case["purpose"], case["sealed"], [case["purpose"]])
    with pytest.raises(ValueError):
        ref.older_reading(case["purpose"], "", [case["purpose"]])
    with pytest.raises(ValueError):
        ref.older_reading(case["purpose"], "legacy", ["smtp-password"])
    assert ref.open_sealed(keys, case["purpose"], case["sealed"], case["row"]) == case["plaintext"]


def test_a_changed_byte_anywhere_in_the_body_does_not_open():
    case = _cases()[0]
    header = ref.header(case["key_version"])
    body = case["sealed"][len(header):]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    keys = {case["key_version"]: case["deployment_key"]}
    for i in range(len(raw)):
        for bit in (0x01, 0x80):
            changed = bytearray(raw)
            changed[i] ^= bit
            with pytest.raises(ref.Invalid) as refused:
                ref.open_sealed(keys, case["purpose"], header + ref.b64url(bytes(changed)), case["row"])
            assert refused.value.step == "authentication", i


@pytest.mark.parametrize("case", [c for c in _cases() if "sealed" in c], ids=lambda c: c["name"])
def test_a_value_opens_for_its_own_purpose_and_no_other(case):
    keys = {case["key_version"]: case["deployment_key"]}
    row = case.get("row") or _cases()[0]["row"]
    for purpose in ref.PURPOSES:
        if purpose == case["purpose"]:
            assert ref.open_sealed(keys, purpose, case["sealed"], case.get("row")) == case["plaintext"]
            continue
        with pytest.raises(ref.Invalid) as refused:
            ref.open_sealed(keys, purpose, case["sealed"], _row_for(purpose, row))
        assert refused.value.step == "authentication"


_FERNET_ALPHABET = set(string.ascii_letters + string.digits + "-_=")


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["name"])
def test_no_vector_is_a_fernet_token(case):
    sealed = case.get("sealed") or _sealed(case)
    assert not sealed.startswith("g")
    assert ":" in sealed and ":" not in _FERNET_ALPHABET
    for key in {c["deployment_key"] for c in _cases()}:
        with pytest.raises(InvalidToken):
            Fernet(key.encode("ascii")).decrypt(sealed.encode("ascii"))


def test_no_fernet_token_is_of_this_family():
    # The frozen one is a real token: it opens under Fernet with the deployment key of key version 1.
    refusals = _refusals()
    (frozen,) = [c for c in refusals["cases"] if "fernet_plaintext" in c]
    held_key = refusals["held_key_versions"]["1"]
    assert Fernet(held_key.encode("ascii")).decrypt(frozen["text"].encode("ascii")).decode() == \
        frozen["fernet_plaintext"]
    tokens = [frozen["text"]]
    for key in sorted({c["deployment_key"] for c in _cases()}):
        fernet = Fernet(key.encode("ascii"))
        for when in (0, 1767225600, 2 ** 32 - 1):
            for plaintext in (b"", b"x", bytes(range(256)), b"dvss1:k1:" + b"A" * 60):
                tokens.append(fernet.encrypt_at_time(plaintext, when).decode("ascii"))
    for token in tokens:
        assert set(token) <= _FERNET_ALPHABET and token.startswith("gAAAAA")
        assert ref.classify(token) == ref.OTHER, token


# --------------------------------------------------------------------------------------------------------------
# The document
# --------------------------------------------------------------------------------------------------------------


def test_the_documents_example_is_the_first_vector():
    case = _cases()[0]
    block = re.search(r"```text\n(.*?)```", _section("## 13. Example"), re.S).group(1)
    example = dict(re.fullmatch(r"(\S.*?\S) {2,}(\S+)", line).groups() for line in block.splitlines())
    assert example == {
        "deployment key": case["deployment_key"],
        "key version": str(case["key_version"]),
        "purpose": case["purpose"],
        "row": case["row"],
        "nonce (hex)": case["nonce_hex"],
        "plaintext": case["plaintext"],
        "HKDF salt": ref.HKDF_SALT.decode("ascii"),
        "HKDF info": ref.hkdf_info(case["key_version"]).decode("ascii"),
        "key (hex)": case["derived_key_hex"],
        "associated data": case["aad"],
        "sealed": case["sealed"],
    }
    assert f"The first vector of `tests/fixtures/crypto/sealed-secret-v1/{VECTORS}`" in _section("## 13. Example")


def test_the_documents_layout_and_key_derivation_are_the_references():
    layout, key, aad = _section("## 3. The text layout"), _section("## 4. The key"), _section("## 5. Associated data")
    assert f'label          = "{ref.LABEL}"' in layout
    assert ref.LABEL == f"{ref.FAMILY}{ref.FORMAT_VERSION}:"
    assert f'key-version    = "{ref.KEY_VERSION_MARK}" number ":"' in layout
    assert f"`{ref.header(1)}`. It is {len(ref.header(1))} to {len(ref.header(ref.MAX_KEY_VERSION))} characters" \
        in " ".join(layout.split())
    assert f'salt    "{ref.HKDF_SALT.decode()}"' in key
    assert f'info    "{ref.HKDF_INFO_PREFIX.decode()}" followed by the key version in decimal, e.g. ' \
           f'"{ref.hkdf_info(1).decode()}"' in key
    assert f"length  {ref.KEY_BYTES} bytes" in key
    first = _cases()[0]
    assert first["row"] in " ".join(aad.split())
    assert f"For example `{ref.associated_data(1, 'mail-relay-password', first['row']).decode()}`, and for the " \
           f"ID token `{ref.associated_data(1, 'sso-id-token').decode()}`." in " ".join(aad.split())
    assert f'row             = 1*{ref.ROW_GRAMMAR.pattern.split("{1,")[1].rstrip("}")}(' in aad


def test_the_documents_sizes_are_the_references():
    table = _section("## 7. Sizes")
    most = ref.MAX_PLAINTEXT_BYTES
    rows = dict(re.findall(r"^\| ([A-Z][^|]+?) \| ([^|]+?) \|$", table, re.M))
    assert rows == {
        "Item": "Size",
        "Plaintext": f"{ref.MIN_PLAINTEXT_BYTES} to {most:,} bytes of UTF-8 text",
        "Body": f"{ref.body_bytes(1)} to {ref.body_bytes(most):,} bytes: {ref.NONCE_BYTES} of nonce, the ciphertext, "
                f"{ref.TAG_BYTES} of tag",
        "Body as written": f"{ref.body_chars(1)} to {ref.body_chars(most):,} characters",
        "Header": f"{len(ref.header(1))} to {len(ref.header(ref.MAX_KEY_VERSION))} characters",
        "A whole value": f"at most {ref.max_sealed_chars():,} characters",
        "Key version": f"{ref.MIN_KEY_VERSION} to {ref.MAX_KEY_VERSION:,}",
    }
    reading = " ".join(_section("## 8. Reading").split())
    assert f"at most {ref.max_sealed_chars():,} characters" in reading
    assert f"a number from {ref.MIN_KEY_VERSION} to {ref.MAX_KEY_VERSION:,} with no zero in front" in reading
    assert f"the body is {ref.body_bytes(1)} to {ref.body_bytes(most):,} bytes" in reading
    assert f"the first {ref.NONCE_BYTES} bytes as the nonce" in reading
    nonce = " ".join(_section("## 6. The nonce").split())
    assert f"fresh {ref.NONCE_BYTES}-byte ({8 * ref.NONCE_BYTES}-bit) nonce" in nonce


def test_the_documents_reading_steps_are_the_references_in_order():
    reading = _section("## 8. Reading")
    steps = re.findall(r"^ {3}\d\. `([a-z-]+)`: .*?Otherwise \*\*(unsupported|invalid)\*\*", reading, re.M | re.S)
    assert [s for s, _ in steps] == list(ref.STEPS)
    assert [s for s, answer in steps if answer == "unsupported"] == list(ref.UNSUPPORTED_STEPS)
    assert "begins with the four characters `dvss`, then one or more ASCII digits, then a colon" in \
        " ".join(reading.split())
    third = re.search(r"^3\. \*\*Retired older readings\.\*\* (.*?)^4\. ", reading, re.M | re.S).group(1)
    assert f"**invalid**, with the step `{ref.RETIRED_STEP}`" in " ".join(third.split())
    assert re.search(r"^4\. \*\*A Fernet token\*\*", reading, re.M)


def test_the_retirement_marker_is_kept_with_the_key_not_only_in_the_database():
    # Purpose binding guards against a writer to the database without the key: a marker that lived only in the
    # database could be deleted by that writer to bring the Fernet reading back.
    marker = " ".join(_section("### 11.1 Retiring the older readings of a purpose").split())
    assert "`sealed_secret_retired`, with one entry per purpose" in marker
    assert "never only in the database: a file on the keys volume" in marker
    assert "written by the re-seal job and read by the server at start" in marker
    assert "may hold a copy of the list, for display only" in marker
    assert "If the two disagree, the reader takes the retired side" in marker
    assert "settings table" not in marker and "settings row" not in marker
    assert ("The marker must sit where someone who can write to the database but has no access to the host cannot "
            "reach it: the keys volume, beside the audit chain's head record.") in marker
    assert ("A marker file that is missing after one was written (the keys volume restored from an older backup, "
            "for example) is reported at start, and never read as \"nothing retired\".") in marker
    assert "the rule is that a missing file is never taken for an empty list" in marker
    vectors_text = " ".join(_section("## 14. Vectors").split())
    assert "the file on the keys volume, with any purpose its database copy adds" in vectors_text


def test_the_documents_purposes_are_the_references():
    purposes = re.findall(r"^### 2\.\d+ `([^`]+)`$", _section("## 2. Purposes and callers"), re.M)
    assert purposes == list(ref.PURPOSES)
    for purpose in purposes:
        assert ref.PURPOSE_GRAMMAR.fullmatch(purpose) and len(purpose) <= 64


def _calls_in(node, where: str):
    """(function, name) for every call below ``node``, with the function it is made in."""
    for child in ast.iter_child_nodes(node):
        inner = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
        if isinstance(child, ast.Call):
            f = child.func
            yield where, f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
        yield from _calls_in(child, inner)


def _seal_callers() -> set:
    """(file, function) for every call in ``app/`` that seals or opens a sealed secret today."""
    found = set()
    for path in sorted((ROOT / "app").rglob("*.py")):
        rel = path.relative_to(ROOT).as_posix()
        if rel == SECURITY_MODULE:
            continue
        for where, name in _calls_in(ast.parse(path.read_text(encoding="utf-8")), "<module>"):
            if name in SEAL_FUNCTIONS:
                found.add((rel, where))
    return found


def test_every_caller_in_the_application_is_named_beside_its_file():
    callers = _seal_callers()
    assert len(callers) >= 20, "the scan found too few callers to be looking at the right functions"
    bullets = [b for b in _bullets(_section("## 2. Purposes and callers"))
               if b.startswith(("Sealed by", "Opened by", "Sealed and opened by"))]
    for path, function in sorted(callers):
        assert any(f"`{path}`" in b and f"`{function}`" in b for b in bullets), \
            f"{function} in {path} seals or opens a sealed secret and is not named in section 2"


def test_every_function_the_document_names_is_in_the_file_named_beside_it():
    named_files = set()
    for bullet in _bullets(_section("## 2. Purposes and callers")):
        if not bullet.startswith(("Sealed by", "Opened by", "Sealed and opened by")):
            continue
        for part in re.split(r"(?<=\.py`)(?:,? and |, )", bullet):
            files = re.findall(r"`(app/[a-z_/]+\.py)`", part)
            functions = [n for n in re.findall(r"`([A-Za-z_][A-Za-z0-9_]*)`", part)]
            assert len(files) == 1 and functions, part
            source = (ROOT / files[0]).read_text(encoding="utf-8")
            defined = {n.name for n in ast.walk(ast.parse(source))
                       if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
            assert set(functions) <= defined, (files[0], set(functions) - defined)
            named_files.add(files[0])
    assert named_files == {path for path, _ in _seal_callers()}


def test_every_sealed_secret_column_of_the_list_of_stores_is_named():
    section = _section("## 2. Purposes and callers")
    columns = [f"{n.table}.{n.column}" for n in NOT_STORES if n.kind == "sealed-secret"]
    assert len(columns) >= 6
    for column in columns:
        assert f"`{column}`" in section, column


# --------------------------------------------------------------------------------------------------------------
# The registry
# --------------------------------------------------------------------------------------------------------------


def test_the_registry_entry_is_the_documents_and_its_label_is_free():
    suite = REGISTRY.by_id(ref.SUITE_ID)
    assert suite.name == ref.SUITE_NAME and suite.kind == "sealed-secret"
    assert ("aead", "AES-256-GCM") in [(c.role, c.alg) for c in suite.components]
    assert f"registry suite `{ref.SUITE_ID}`, `{ref.SUITE_NAME}`" in " ".join(_doc().split())
    assert f'"label": "{ref.LABEL}"' in _section("## 12. Registry entry")
    # The label is the registry's once a build reads the format; until then no suite may hold it or its family.
    assert suite.label in (None, ref.LABEL)
    for other in REGISTRY.suites:
        if other.id == ref.SUITE_ID or other.label is None:
            continue
        assert ref.classify(other.label) == ref.OTHER, other.name
        assert not other.label.startswith(ref.LABEL) and not ref.LABEL.startswith(other.label), other.name


def test_the_reader_moved_the_suite_to_allowed_and_alone_names_the_format():
    """The reader landed in app/core/security.py and moved the suite to allowed in the same change. No other
    shipped file names the format's family or its key's salt, apart from the browser's copy of the registry."""
    suite = REGISTRY.by_id(ref.SUITE_ID)
    assert suite.status == "allowed" and suite.label == ref.LABEL and suite.source == (SECURITY_MODULE,)
    assert "The suite is `allowed` in `docs/crypto-suites.json`" in " ".join(_doc().split())
    named = re.compile(r"dvss[0-9]|" + re.escape(ref.HKDF_SALT.decode("ascii")))
    shipped = [*(ROOT / "app").rglob("*.py"), *(ROOT / "static").rglob("*.js"), ROOT / "dockvault.py"]
    assert len(shipped) > 100
    naming = {path.relative_to(ROOT).as_posix() for path in shipped
              if named.search(path.read_text(encoding="utf-8", errors="replace"))}
    assert naming == {SECURITY_MODULE, "static/js/crypto_suites.js"}
