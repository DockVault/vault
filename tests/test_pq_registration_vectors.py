"""Registering a hybrid key, and the store and lineage rules around it: the documents, the reference and the vectors.

Specified by ``docs/design/vault-zk-hybrid-wrap-v3.md`` (the proof of possession of section 5.4, the store rules of
section 10 and 10.1, the reading order of section 11) and ``docs/design/vault-zk-key-proof-v1.md`` (the lineage tag
of section 3.6, operation 0x07, the lineage tag over a version-3-only epoch, and operations 0x08 and 0x09 of
section 14). No build reads or
writes any of it yet: these hold the reference ``tests/pq_registration_reference.py`` to the frozen vectors in
``tests/fixtures/crypto/pq-registration-v1/`` and to the tables of the documents, so the code a release ships can be
held to the same vectors.

Every positive vector is reproduced byte for byte from its fixed inputs, and the library opens what the reference
sealed. Every refusal is asked of the reference's check, which gives the answer the vector names. The context of the
proof of possession is read from the table in section 5.4 and the transcript of operation 0x07 from section 14.1.

Offline: the standard library, pyca's ``cryptography`` and the committed vectors.
"""

from __future__ import annotations

import base64
import functools
import gzip
import hashlib
import hmac
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import crypto_reference_vectors as vectors
import hybrid_wrap_v3_reference as v3
import pq_registration_reference as pr
import zk_key_proof_reference as kp


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CRYPTO = ROOT / "tests" / "fixtures" / "crypto"
FIXTURE_DIR = CRYPTO / "pq-registration-v1"
V3_DOC = ROOT / "docs" / "design" / "vault-zk-hybrid-wrap-v3.md"
KEY_PROOF_DOC = ROOT / "docs" / "design" / "vault-zk-key-proof-v1.md"
ENVELOPE_DOC = ROOT / "docs" / "design" / "vault-private-key-envelope-v2.md"
VECTORS = "pq-registration-v1.json"
REFUSALS = "pq-registration-v1-refusals.json"
FORMAT = "hybrid key registration and its store rules v1"
SPEC = ["docs/design/vault-zk-hybrid-wrap-v3.md", "docs/design/vault-zk-key-proof-v1.md"]
ACVP = CRYPTO / "published-mlkem1024-p384" / "acvp-mlkem1024-encapdecap.json.gz"


@functools.cache
def _load(name: str) -> dict:
    return vectors.load_unreleased_vector(FIXTURE_DIR / name)


def _bytes(value) -> bytes:
    """A byte string of a vector file: lowercase hex, whole or as a list of parts read in order."""
    text = "".join(value) if isinstance(value, list) else value
    assert re.fullmatch(r"(?:[0-9a-f]{2})*", text), "lowercase hex"
    return bytes.fromhex(text)


def _case(name: str) -> dict:
    (case,) = [c for c in _load(VECTORS)["cases"] if c["name"] == name]
    return case


def _refusals(kind: str) -> list:
    return [r for r in _load(REFUSALS)["cases"] if r["kind"] == kind]


def _ids(kind: str) -> list:
    return [r["name"] for r in _refusals(kind)]


def _v2_stores() -> list:
    """The store-path rows of a version-2 path, decided by the header alone."""
    return [r for r in _refusals("store-path") if "version" not in r]


def _v3_stores() -> list:
    """The store-path rows of version 3: a team data-key or team private-key wrap stored with the generation
    back-fill."""
    return [r for r in _refusals("store-path") if r.get("version") == 3]


@functools.cache
def _keys() -> dict:
    return {k["name"]: v3.HybridKey.from_seed(_bytes(k["seed"])) for k in _load(VECTORS)["keys"]}


def _pop_context(values: dict) -> pr.PopContext:
    return pr.PopContext(person_id=values["person_id"], component_id=values["component_id"],
                         generation=values["generation"], public_key=_keys()[values["key"]].public_key,
                         challenge_id=values["challenge_id"], expiry=values["expiry"])


def _wrap_context(case: dict, **changes) -> v3.Context:
    values = dict(case["context"], recipient_key_suite=int(case["context"]["recipient_key_suite"], 16))
    values.update(changes)
    return v3.Context(**values)


def _doc_section(path: Path, prefix: str) -> str:
    """One section of a document, from the heading that begins with ``prefix`` to the next heading of the same or a
    higher level."""
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^" + re.escape(prefix) + r".*$", text, re.M)
    assert m, prefix
    level = len(prefix) - len(prefix.lstrip("#"))
    rest = text[m.end():]
    end = re.search(r"\n#{1,%d} " % level, rest)
    return text[m.start():m.end() + (end.start() if end else len(rest))]


def _flat(text: str) -> str:
    return " ".join(text.split())


def _pem(point) -> str:
    """The PEM of a P-384 point of a vector file, as the key-proof reference takes a key."""
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), _bytes(point))
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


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
    listed = [entry["path"] for entry in manifest["vectors"]]
    assert listed == [VECTORS, REFUSALS]
    assert {p.name for p in FIXTURE_DIR.iterdir()} == {"manifest.json", *listed}
    for entry in manifest["vectors"]:
        assert hashlib.sha256((FIXTURE_DIR / entry["path"]).read_bytes()).hexdigest() == entry["sha256"]


@pytest.mark.parametrize("name", [VECTORS, REFUSALS])
def test_each_file_names_its_format_documents_and_sources(name):
    doc = _load(name)
    assert (doc["format"], doc["spec"], doc["fixture_id"]) == (FORMAT, SPEC, name[:-len(".json")])
    for path in [*doc["spec"], *doc["source_paths"]]:
        assert (ROOT / path).is_file(), path
    assert "tests/pq_registration_reference.py" in doc["source_paths"]


def test_the_reference_imports_no_application_code_and_nothing_imports_it():
    source = (ROOT / "tests" / "pq_registration_reference.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(?:from|import)\s+app\b", source, re.M)
    for path in (ROOT / "app").rglob("*.py"):
        assert "pq_registration_reference" not in path.read_text(encoding="utf-8"), path


def test_the_cases_and_refusals_are_the_ones_made():
    # The third envelope retirement is the restore with nothing stored, whose body names it with replaces null.
    assert [c["kind"] for c in _load(VECTORS)["cases"]] == ["pop", "key-proof", "direct", "lineage", "lineage",
                                                            "lineage-rotation", *["account-statement"] * 4,
                                                            *["wrap-write"] * 2, "account-statement",
                                                            *["wrap-write"] * 3, *["account-statement"] * 2,
                                                            "wrap-write", *["account-statement"] * 3,
                                                            "account-statement", "wrap-write", "wrap-write",
                                                            "wrap-write", "wrap-write", "envelope-retire",
                                                            "envelope-retire", "envelope-retire"]
    names = [r["name"] for r in _load(REFUSALS)["cases"]]
    assert len(names) == len(set(names)) == 344
    kinds = ("pop-check", "pop-open", "store-path", "wrap-epoch", "lineage", "lineage-rotation", "count",
             "account-statement", "wrap-write", "link-open", "second-holder", "components", "retirement",
             "registration-body", "report-step", "replacement", "lost-epoch", "envelope-retire", "protected-write",
             "loss-list", "leaving", "demotion", "passed-over")
    assert {r["kind"] for r in _load(REFUSALS)["cases"]} == set(kinds)
    counts = {k: len(_refusals(k)) for k in kinds}
    assert counts == {"pop-check": 19, "pop-open": 3, "store-path": 17, "wrap-epoch": 1, "lineage": 3,
                      "lineage-rotation": 3, "count": 5, "account-statement": 58, "wrap-write": 56, "link-open": 1,
                      "second-holder": 11, "components": 8, "retirement": 15, "registration-body": 5,
                      "report-step": 31, "replacement": 25, "lost-epoch": 7, "envelope-retire": 46,
                      "protected-write": 7, "loss-list": 11, "leaving": 5,
                      "demotion": 3, "passed-over": 4}
    assert len(_v2_stores()) == 7 and len(_v3_stores()) == 10


# --------------------------------------------------------------------------------------------------------------
# The keys and the KEM outputs
# --------------------------------------------------------------------------------------------------------------


def test_every_key_is_the_expansion_of_its_named_seed():
    for entry in _load(VECTORS)["keys"]:
        seed = v3.named_hybrid_seed(entry["name"])
        key = v3.HybridKey.from_seed(seed)
        assert _bytes(entry["seed"]) == seed
        assert (_bytes(entry["mlkem1024_seed"]), _bytes(entry["p384_scalar"])) == v3.expand_seed(seed)
        assert _bytes(entry["public_key"]) == key.public_key
        assert _bytes(entry["public_key_sha384"]) == hashlib.sha384(key.public_key).digest()
        v3.check_public_key(key.public_key)
    classical_keys = _load(VECTORS)["classical_keys"]
    assert [k["name"] for k in classical_keys] == ["pq team classical", "pq team classical generation 3"]
    for classical in classical_keys:
        assert _bytes(classical["p384_scalar"]) == v3.named_p384_scalar(classical["name"])
    assert [k["name"] for k in _load(VECTORS)["keys"]] == ["pq person", "pq other", "pq team",
                                                           "pq team generation 3", "pq pending person"]


def test_the_encapsulation_of_the_reference_agrees_with_the_published_vectors():
    """ML-KEM-1024's encapsulation from a given message, which makes every KEM output here, against every ACVP
    encapsulation case of ML-KEM-1024."""
    doc = json.loads(gzip.decompress(ACVP.read_bytes()))
    cases = [t for g in doc["testGroups"] if g["function"] == "encapsulation" and g["parameterSet"] == "ML-KEM-1024"
             for t in g["tests"]]
    assert len(cases) >= 20
    for case in cases:
        shared, ciphertext = pr.mlkem1024_encapsulate(bytes.fromhex(case["ek"]), bytes.fromhex(case["m"]))
        assert (shared.hex(), ciphertext.hex()) == (case["k"].lower(), case["c"].lower()), case["tcId"]


def _sealed_cases() -> list:
    """(the case, its recipient key name, its KEM inputs, its enc) for every case sealed from a fixed KEM output."""
    out = []
    for case in _load(VECTORS)["cases"]:
        if case["kind"] == "pop":
            out.append((case["name"], case["recipient_key"], case["kem"], _bytes(case["enc"])))
        elif case["kind"] == "direct":
            out.append((case["name"], case["recipient_key"], case["kem"],
                        _bytes(case["wrap"])[v3.HEADER_BYTES:v3.HEADER_BYTES + v3.ENC_BYTES]))
        elif case["kind"] in ("lineage", "lineage-rotation"):
            team = case["next_epoch_holds"]["version_3_team_wrap"] if case["kind"] == "lineage" else \
                case["new_epoch_wrap"]
            out.append((case["name"], team["recipient_key"], team["kem"],
                        _bytes(team["wrap"])[v3.HEADER_BYTES:v3.HEADER_BYTES + v3.ENC_BYTES]))
        for wrap in case.get("wraps", []):
            out.append((wrap["name"], wrap["recipient_key"], wrap["kem"],
                        _bytes(wrap["wrap"])[v3.HEADER_BYTES:v3.HEADER_BYTES + v3.ENC_BYTES]))
    return out


@pytest.mark.parametrize("name, key_name, inputs, enc", _sealed_cases(), ids=[c[0] for c in _sealed_cases()])
def test_each_kem_output_is_made_from_its_fixed_values_and_is_a_real_encapsulation(name, key_name, inputs, enc):
    """The output is the ML-KEM ciphertext of the fixed message and the fixed one-time point; the shared secret the
    writer holds is the one the recipient's key decapsulates to, so the ciphertext is no implicit rejection."""
    key = _keys()[key_name]
    message, scalar = _bytes(inputs["message"]), _bytes(inputs["one_time_scalar"])
    made = pr.kem_output(key.public_key, message, scalar)
    assert made["enc"] == enc
    assert key.mlkem.decapsulate(enc[:v3.MLKEM1024_CT_BYTES]) == made["ss_pq"]
    assert v3.decapsulate(key, enc)["shared_secret"] == made["shared_secret"]
    point = v3.p384_point(v3.p384_private(scalar).public_key())
    assert enc[v3.MLKEM1024_CT_BYTES:] == point


# --------------------------------------------------------------------------------------------------------------
# v3, 5.4: the proof of possession
# --------------------------------------------------------------------------------------------------------------


def _pop_table() -> list:
    """(number, field, bytes, encoding) of each row of the context table of section 5.4; its rows are indented by
    three spaces, inside the numbered list."""
    rows = re.findall(r"^   \| (\d+) \| ([a-z ]+) \| (\d+) \| (.+?) \|$", _doc_section(V3_DOC, "### 5.4 "), re.M)
    return [(int(n), name, int(width), encoding) for n, name, width, encoding in rows]


def test_the_pop_context_layout_is_the_table_of_section_5_4():
    table = _pop_table()
    assert [(n, name, width) for n, name, width, _ in table] == \
        [(i + 1, name, width) for i, (name, width) in enumerate(pr.POP_CONTEXT_FIELDS)]
    encoding = {name: text for _, name, _, text in table}
    assert f"`{pr.POP_LABEL}`" in encoding["label"]
    assert "`0x0705`" in encoding["proof suite"] and "`0x05`" in encoding["subject type"]
    assert "`0x0102`" in encoding["key suite"] and "SHA-384" in encoding["key hash"]
    assert "big-endian" in encoding["expiry"] and "1970-01-01 UTC" in encoding["expiry"]
    assert int(re.search(r"(\d+) bytes", _flat(_doc_section(V3_DOC, "### 5.4 ")).split("`info = ")[1]).group(1)) \
        == pr.POP_INFO_BYTES == 58


def test_the_pop_label_row_of_section_5_1_gives_the_info_length():
    rows = re.findall(r"^\| `([^`]+)` \| (\d+) \| (\d+) \| (.+?) \|$", _doc_section(V3_DOC, "### 5.1 "), re.M)
    (row,) = [r for r in rows if r[0] == pr.POP_LABEL]
    assert (int(row[1]), int(row[2])) == (len(pr.POP_LABEL), pr.POP_INFO_BYTES)
    assert "`0x0705`" in row[3]


def test_the_pop_case_is_reproduced_byte_for_byte():
    case = _case("proof of possession")
    key = _keys()[case["recipient_key"]]
    ctx = pr.PopContext(case["person_id"], case["component_id"], case["generation"], key.public_key,
                        case["challenge_id"], case["expiry"])
    fields = pr.pop_context_fields(ctx)
    assert [f["field"] for f in case["context_fields"]] == [name for name, _ in pr.POP_CONTEXT_FIELDS]
    assert [_bytes(f["hex"]) for f in case["context_fields"]] == fields
    assert [len(f) for f in fields] == [width for _, width in pr.POP_CONTEXT_FIELDS]
    context = pr.pop_context(ctx)
    assert context == b"".join(len(f).to_bytes(2, "big") + f for f in fields) == _bytes(case["context_bytes"])
    assert len(context) == sum(2 + width for _, width in pr.POP_CONTEXT_FIELDS)
    assert _bytes(case["context_sha384"]) == hashlib.sha384(context).digest()
    info_bytes = _bytes(case["info"])
    assert info_bytes == pr.pop_info(ctx) == bytes([9]) + b"dv-w3-pop" + hashlib.sha384(context).digest()
    assert len(info_bytes) == 58
    challenge = _bytes(case["challenge"])
    derived = pr.derive_challenge_seal(key, ctx, challenge, _bytes(case["enc"]))
    for name, value in (("ss_pq", "ss_pq"), ("ss_t", "ss_t"), ("shared_secret", "shared_secret"),
                        ("aead_key", "key"), ("base_nonce", "base_nonce"), ("sealed_challenge", "sealed")):
        assert _bytes(case[name]) == derived[value], name
    assert case["sealed_challenge_length"] == len(derived["sealed"]) == pr.SEALED_CHALLENGE_BYTES == 1713
    assert _bytes(case["sealed_challenge"])[:v3.ENC_BYTES] == _bytes(case["enc"])
    assert _bytes(case["answer"]) == pr.pop_answer(challenge, ctx)
    assert len(_bytes(case["answer"])) == pr.ANSWER_BYTES


@pytest.mark.parametrize("second", [False, True], ids=["library", "second implementation"])
def test_the_sealed_challenge_opens_to_the_challenge(second):
    case = _case("proof of possession")
    key = _keys()[case["recipient_key"]]
    ctx = pr.PopContext(case["person_id"], case["component_id"], case["generation"], key.public_key,
                        case["challenge_id"], case["expiry"])
    assert pr.open_challenge(key, _bytes(case["sealed_challenge"]), ctx, second=second) == _bytes(case["challenge"])


def test_a_seal_of_the_library_opens_with_the_second_implementation():
    case = _case("proof of possession")
    key = _keys()[case["recipient_key"]]
    ctx = pr.PopContext(case["person_id"], case["component_id"], case["generation"], key.public_key,
                        case["challenge_id"], case["expiry"])
    sealed = pr.seal_challenge(ctx, _bytes(case["challenge"]))
    assert len(sealed) == pr.SEALED_CHALLENGE_BYTES
    assert pr.open_challenge(key, sealed, ctx, second=True) == _bytes(case["challenge"])


def test_a_context_value_out_of_range_is_refused_before_it_is_encoded():
    case = _case("proof of possession")
    good = dict(person_id=case["person_id"], component_id=case["component_id"], generation=1,
                public_key=_keys()[case["recipient_key"]].public_key, challenge_id=case["challenge_id"],
                expiry=case["expiry"])
    for change in ({"generation": 0}, {"generation": 2 ** 31}, {"expiry": -1}, {"expiry": 2 ** 64},
                   {"person_id": "not-a-uuid"}, {"challenge_id": case["challenge_id"] + "x"},
                   {"public_key": bytes(v3.PUBLIC_KEY_BYTES - 1)}, {"generation": True}):
        with pytest.raises(ValueError):
            pr.pop_context(pr.PopContext(**{**good, **change}))
    upper = pr.PopContext(**{**good, "person_id": case["person_id"].upper()})
    assert pr.pop_context(upper) == _bytes(case["context_bytes"])


def _check(refusal: dict) -> tuple:
    doc = _load(REFUSALS)
    status = refusal["component_status"]
    assert status in ("pending-pop", "active", "retired")
    # The status is that of the challenge's own component; every other component is pending.
    own = refusal["row"]["component_id"] if refusal["row"] is not None else None
    components = {c["component_id"]: pr.Component(c["component_id"], c["person_id"], c["generation"],
                                                   _keys()[c["key"]].public_key,
                                                   status if c["component_id"] == own else "pending-pop")
                  for c in doc["components"]}
    rows = {}
    if refusal["row"] is not None:
        row = refusal["row"]
        rows[row["challenge_id"]] = pr.ChallengeRow(row["challenge_id"], row["person_id"], row["component_id"],
                                                    row["expiry"], row["used"], _bytes(row["challenge"]))
    request = refusal["request"]
    made = pr.PopRequest(request["caller"], request["component_id"], request["challenge_id"],
                         _bytes(request["answer"]), _pop_context(request["answered_over"]))
    return pr.check_pop(rows, components, made, refusal["now"])


@pytest.mark.parametrize("refusal", _refusals("pop-check"), ids=_ids("pop-check"))
def test_each_check_of_a_proof_of_possession_gives_its_answer(refusal):
    answer, after = _check(refusal)
    assert answer == refusal["answer"]
    assert (None if after is None else after.used) == refusal["used_after"]
    request = refusal["request"]
    made_over = pr.pop_answer(_bytes(_case("proof of possession")["challenge"]),
                              _pop_context(request["answered_over"]))
    if request.get("answer_changed"):
        assert _bytes(request["answer"]) != made_over
    else:
        assert _bytes(request["answer"]) == made_over


def test_the_checks_cover_every_answer_and_the_row_values_are_the_case():
    assert {r["answer"] for r in _refusals("pop-check")} == set(pr.CHECK_ANSWERS)
    case = _case("proof of possession")
    for refusal in _refusals("pop-check"):
        if refusal["row"] is not None:
            row = refusal["row"]
            assert (row["challenge_id"], row["person_id"], row["component_id"], row["expiry"], row["challenge"]) == \
                (case["challenge_id"], case["person_id"], case["component_id"], case["expiry"], case["challenge"])
    accepted = [r for r in _refusals("pop-check") if r["answer"] == "accepted"]
    assert [r["now"] for r in accepted] == [case["expiry"] - 1]
    assert _bytes(accepted[0]["request"]["answer"]) == _bytes(case["answer"])


def test_each_refused_context_differs_from_the_row_in_one_value():
    """Each answer made over another context changes one value of the row's, so the refusal is that value's."""
    base = _pop_context({**{k: _case("proof of possession")[k] for k in
                            ("person_id", "component_id", "generation", "challenge_id", "expiry")},
                         "key": "pq person"})
    for refusal in _refusals("pop-check"):
        over = _pop_context(refusal["request"]["answered_over"])
        diff = [name for name in ("person_id", "component_id", "generation", "public_key", "challenge_id", "expiry")
                if getattr(over, name) != getattr(base, name)]
        if refusal["name"].startswith("an answer over the context"):
            assert len(diff) == 1, refusal["name"]
            assert refusal["answer"] == "mac-mismatch"
        elif refusal["name"] == "expired, while the answer claims a later expiry":
            assert diff == ["expiry"] and refusal["answer"] == "expired"
        else:
            assert diff == [], refusal["name"]


def test_the_expiry_is_read_from_the_row_and_the_answer_must_be_48_bytes():
    """The row's expiry has passed while the answer claims a later one: expired, and the row is not marked used,
    because the check reads the row and refuses before it marks the row. An answer of 49 bytes whose first 48 are
    the right answer is malformed, judged before the challenge is used, so the row stays unused."""
    (late,) = [r for r in _refusals("pop-check") if r["name"] == "expired, while the answer claims a later expiry"]
    claimed = late["request"]["answered_over"]["expiry"]
    assert late["row"]["expiry"] <= late["now"] < claimed
    assert (late["answer"], late["used_after"]) == ("expired", False)
    (longer,) = [r for r in _refusals("pop-check")
                 if r["name"] == "an answer one byte longer, its first 48 bytes the right answer"]
    answer = _bytes(longer["request"]["answer"])
    assert len(answer) == pr.ANSWER_BYTES + 1
    assert answer[:pr.ANSWER_BYTES] == _bytes(_case("proof of possession")["answer"])
    assert (longer["answer"], longer["used_after"]) == ("malformed", False)
    (shorter,) = [r for r in _refusals("pop-check") if r["name"] == "an answer one byte short"]
    assert len(_bytes(shorter["request"]["answer"])) == pr.ANSWER_BYTES - 1
    assert (shorter["answer"], shorter["used_after"]) == ("malformed", False)
    # Judged before the challenge is looked up: a wrong length is malformed even where no challenge is found.
    nowhere = pr.PopRequest(caller="someone", component_id="a key", challenge_id="no challenge",
                            answer=bytes(pr.ANSWER_BYTES - 1), claimed=None)
    assert pr.check_pop({}, {}, nowhere, 0) == (pr.ANSWER_MALFORMED, None)


@pytest.mark.parametrize("refusal", _refusals("pop-open"), ids=_ids("pop-open"))
def test_a_sealed_challenge_does_not_open_with_another_key_or_context(refusal):
    case = _case(refusal["case"])
    sealed = bytearray(_bytes(case["sealed_challenge"]))
    if "flip_byte_at" in refusal:
        sealed[refusal["flip_byte_at"]] ^= 0x01
    ctx = _pop_context(refusal["context"])
    for second in (False, True):
        with pytest.raises(pr.NotOpened):
            pr.open_challenge(_keys()[refusal["opened_with"]], bytes(sealed), ctx, second=second)
    assert refusal["answer"] == "does-not-open"


# --------------------------------------------------------------------------------------------------------------
# Key proof, 14.1: operation 0x07
# --------------------------------------------------------------------------------------------------------------


def test_the_transcript_of_operation_0x07_follows_section_14_1():
    section = _doc_section(KEY_PROOF_DOC, "### 14.1 ")
    line = re.search(r"T = SHA-256\( (.+?) \)", section).group(1)
    assert line.split(" 0x00 ") == [name for name, _ in pr.HYBRID_KEY_TRANSCRIPT_FIELDS]
    assert re.search(r"^op\s+0x07 hybrid_key$", section, re.M)
    widths = {name: int(n) for name, n in re.findall(r"^(cmp|ks|gen|h_new)\s.*?(\d+) bytes", section, re.M)}
    assert widths == {name: width for name, width in pr.HYBRID_KEY_TRANSCRIPT_FIELDS if name in widths} and \
        set(widths) == {"cmp", "ks", "gen", "h_new"}
    assert pr.OP_HYBRID_KEY not in kp.OPS.values()


def test_the_identity_proof_of_operation_0x07_is_reproduced_byte_for_byte():
    case = _case("the identity proof of operation 0x07")
    pop = _case("proof of possession")
    identity = kp.private_from_scalar(case["identity_scalar_hex"])
    server = kp.private_from_scalar(case["server_scalar_hex"])
    assert (_bytes(case["identity_public_point"]), _bytes(case["server_public_point"])) == \
        (kp.point(kp.public_pem(identity)), kp.point(kp.public_pem(server)))
    body = _bytes(case["body"])
    envelope = hashlib.sha256(pr.named_bytes(case["stored_envelope"], 512)).digest()
    assert _bytes(case["stored_envelope_sha256"]) == envelope
    assert body == pr.registration_body(pop["component_id"], pop["challenge_id"], _bytes(pop["answer"]), envelope)
    # 14.1's body, written out here: these four keys in this order, the answer in base64, the hash in lowercase hex.
    assert body == json.dumps({"component_id": pop["component_id"], "challenge_id": pop["challenge_id"],
                               "answer": base64.b64encode(_bytes(pop["answer"])).decode("ascii"),
                               "envelope_sha256": envelope.hex()}, separators=(",", ":")).encode("ascii")
    assert pr.registration_body_decision(body, envelope) == "accepted"
    values = dict(challenge_id=case["challenge_id"], nonce_b64=case["nonce_b64"], user_id=case["user_id"],
                  component_id=case["component_id"], key_suite=int(case["key_suite"], 16),
                  generation=case["generation"], identity_pem=_pem(case["identity_public_point"]),
                  public_key=_keys()[case["recipient_key"]].public_key, body=body)
    fields = pr.hybrid_key_transcript_fields(**values)
    assert [f["field"] for f in case["transcript_fields"]] == [name for name, _ in pr.HYBRID_KEY_TRANSCRIPT_FIELDS]
    assert [_bytes(f["hex"]) for f in case["transcript_fields"]] == fields
    assert [len(f) for f in fields] == [width for _, width in pr.HYBRID_KEY_TRANSCRIPT_FIELDS]
    assert fields[1] == b"\x07" and fields[6] == b"\x01\x02"
    assert fields[9] == _bytes(_load(VECTORS)["keys"][0]["public_key_sha384"])
    transcript = pr.hybrid_key_transcript(**values)
    assert transcript == hashlib.sha256(b"\x00".join(fields)).digest() == _bytes(case["transcript_sha256"])
    mac = kp.b64url_decode(case["mac_identity_b64url"])
    assert mac == kp.role_mac("identity", identity, _pem(case["server_public_point"]), transcript)
    # The server's side: its one-time private key and the account's registered public key give the same MAC.
    shared = server.exchange(ec.ECDH(), identity.public_key())
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=kp.PROOF_SALT, info=b"identity").derive(shared)
    assert mac == hmac.new(key, transcript, hashlib.sha256).digest()
    assert case["header"] == pr.hybrid_key_proof_header(case["challenge_id"], mac)
    assert case["header"].endswith(".-.-") and case["header"].startswith("v1." + case["challenge_id"] + ".")
    assert (case["challenge_id"], case["user_id"], case["component_id"]) == \
        (pop["challenge_id"], pop["person_id"], pop["component_id"])


def test_another_body_or_component_gives_another_transcript():
    case = _case("the identity proof of operation 0x07")
    values = dict(challenge_id=case["challenge_id"], nonce_b64=case["nonce_b64"], user_id=case["user_id"],
                  component_id=case["component_id"], key_suite=0x0102, generation=case["generation"],
                  identity_pem=_pem(case["identity_public_point"]),
                  public_key=_keys()[case["recipient_key"]].public_key, body=_bytes(case["body"]))
    frozen = _bytes(case["transcript_sha256"])
    for change in ({"body": values["body"] + b" "}, {"generation": 2},
                   {"component_id": "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"},
                   {"public_key": _keys()["pq other"].public_key}):
        assert pr.hybrid_key_transcript(**{**values, **change}) != frozen, change


# --------------------------------------------------------------------------------------------------------------
# Key proof, 14.3 and 14.4: operation 0x08 (account statements) and 0x09 (wrap writes)
# --------------------------------------------------------------------------------------------------------------

STATEMENT_NAMES = [c["name"] for c in _load(VECTORS)["cases"] if c["kind"] == "account-statement"]
WRAP_WRITE_NAMES = [c["name"] for c in _load(VECTORS)["cases"] if c["kind"] == "wrap-write"]
PROOF_REFUSALS = [r for r in _load(REFUSALS)["cases"] if r["kind"] in ("account-statement", "wrap-write")]


@functools.cache
def _wraps_v3_doc() -> dict:
    return vectors.load_unreleased_vector(CRYPTO / "hybrid-wrap-v3" / "hybrid-wrap-v3.json")


def _wraps_v3_wrap(name: str) -> bytes:
    (case,) = [c for c in _wraps_v3_doc()["cases"] if c["name"] == name]
    return _bytes(case["wrap"])


def _classical(name: str) -> ec.EllipticCurvePrivateKey:
    (key,) = [k for k in _wraps_v3_doc()["classical_keys"] if k["name"] == name]
    return v3.p384_private(_bytes(key["p384_scalar"]))


def _verifier(entry: dict) -> ec.EllipticCurvePrivateKey:
    """The vault's current key: the classical team key of the current generation, or a direct vault's proof key of
    the current epoch."""
    if entry["mode"] == "direct":
        return v3.p384_private(_bytes(entry["verifier_scalar"]))
    return _classical(entry["verifier_key"])


def _classical_points(entries: list) -> dict:
    return {e["generation"]: kp.point(kp.public_pem(_classical(e["classical_key"]))) for e in entries}


def _identity(entry: dict) -> ec.EllipticCurvePrivateKey:
    return kp.private_from_scalar(_bytes(entry["identity_scalar"]).hex())


def _server(entry: dict) -> ec.EllipticCurvePrivateKey:
    return v3.p384_private(_bytes(entry["server_scalar"]))


def _proof_challenge(entry: dict) -> pr.ProofChallenge:
    return pr.ProofChallenge(entry["challenge_id"], entry["person_id"], int(entry["op"], 16), entry["nonce_b64"],
                             _bytes(entry["server_scalar"]), entry["expiry"], entry.get("vault_id"),
                             entry.get("dek_epoch", 0), entry.get("team_epoch", 0))


def _proof_account(entry: dict) -> pr.ProofAccount:
    return pr.ProofAccount(entry["person_id"], kp.public_pem(_identity(entry)),
                           {c["component_id"]: c["status"] for c in entry["components"]},
                           entry.get("open_failure_reports", 0))


def _stored_row(r: dict) -> pr.StoredRow:
    """A stored row and its state: verified when ``verified_by`` is present (null once that account is deleted);
    its failure reports that took effect, those recorded with no effect, and those a manager closed."""
    assert set(r) <= {"row_id", "vault_id", "kind", "epoch", "recipient_id", "component", "wrap_case", "wrap_sha256",
                      "created_by", "verified_by", "failed_by", "recorded_by", "closed"}, sorted(r)
    return pr.StoredRow(r["row_id"], r["vault_id"], r["kind"], r["epoch"], r["recipient_id"], r["component"],
                        _bytes(r["wrap_sha256"]), r.get("created_by"), "verified_by" in r, r.get("verified_by"),
                        frozenset(r.get("failed_by", ())), frozenset(r.get("recorded_by", ())),
                        frozenset((c["person_id"], _bytes(c["wrap_sha256"])) for c in r.get("closed", ())))


def _proof_vault(entry: dict):
    """A vector's vault, its failure reports as made in it (``pr.with_report_holdings``)."""
    return pr.with_report_holdings(_vault_as_given(entry))


def _vault_as_given(entry: dict):
    rows = {r["row_id"]: _stored_row(r) for r in entry["rows"]}
    index = {h["person_id"]: frozenset(h["versions"]) for h in entry.get("index_holders", [])}
    if entry["mode"] == "direct":
        return pr.DirectVault(
            vault_id=entry["vault_id"], dek_epoch=entry["dek_epoch"], team_epoch=entry["team_epoch"],
            verifier_pem=kp.public_pem(_verifier(entry)), retirement_epoch=entry["retirement_epoch"],
            v3_only_epoch=entry["v3_only_epoch"], managers=frozenset(entry["managers"]),
            members={m["person_id"]: frozenset(m["epochs"]) for m in entry["members"]},
            person_components={c["component_id"]: (c["person_id"], c["status"]) for c in entry["person_components"]},
            grants={g["recipient_id"]: (frozenset(g["epochs"]), g["at_epoch"]) for g in entry["grants"]}, rows=rows,
            verified=frozenset((v["kind"], v["epoch"], v["recipient_id"], v["component"])
                               for v in entry.get("verified", [])),
            index_holders=index, version_2_epochs=frozenset(entry.get("version_2_epochs", [])),
            version_2_index=frozenset(entry.get("version_2_index", [])))
    return pr.ProofVault(entry["mode"], entry["dek_epoch"], entry["team_epoch"], kp.public_pem(_verifier(entry)),
                         _generation_vault(entry), rows, _classical_points(entry.get("classical_components", [])),
                         _classical_points(entry.get("version_2_team_keys", [])), index_holders=index,
                         version_2_index=frozenset(entry.get("version_2_index", [])),
                         component_writers={w["generation"]: w["person_id"]
                                            for w in entry.get("component_writers", [])},
                         version_2_team_epochs=frozenset(entry.get("version_2_team_epochs", [])),
                         retirement_epoch=entry.get("retirement_epoch"), v3_only_epoch=entry.get("v3_only_epoch"))


def _links(entries) -> dict:
    return {e["link_id"]: pr.LinkRow(e["link_id"], e["owner"], e["link_kind"],
                                     _bytes(e["wrap_sha256"]) if "wrap_sha256" in e else None)
            for e in entries or []}


def _named_wrap(name: str) -> bytes:
    """A wrap a stored row names: a case of hybrid-wrap-v3/, or a wrap a direct-vault case here gives whole."""
    found = [c for c in _wraps_v3_doc()["cases"] if c["name"] == name]
    found += [w for c in _load(VECTORS)["cases"] for w in c.get("wraps", []) if w["name"] == name]
    (entry,) = found
    return _bytes(entry["wrap"])


def _proof_state(entry: dict, base: dict | None = None) -> dict:
    """The request and the server's state of a case, or of a refusal with its changes applied to its case's."""
    base = base or entry
    return {"route": int(entry["route"], 16), "challenge": entry.get("challenge", base["challenge"]),
            "account": entry.get("account", base["account"]), "vault": entry.get("vault", base["vault"]),
            "other_vaults": entry.get("other_vaults", base.get("other_vaults", [])),
            "links": entry.get("links", base.get("links")), "body": _bytes(entry.get("body", base["body"])),
            "now": entry.get("now", base["now"]), "header": ".".join(entry["header"])}


def _run_proof_check(state: dict) -> str:
    challenge = _proof_challenge(state["challenge"])
    challenges, account = {challenge.challenge_id: challenge}, _proof_account(state["account"])
    entries = ([state["vault"]] if state["vault"] is not None else []) + list(state.get("other_vaults", []))
    vaults = {e["vault_id"]: _proof_vault(e) for e in entries}
    if state["route"] == pr.OP_ACCOUNT_STATEMENT:
        return pr.check_account_statement(challenges=challenges, account=account, vaults=vaults,
                                          header=state["header"], body=state["body"], now=state["now"],
                                          links=_links(state.get("links")))
    return pr.check_vault_proof(route_op=state["route"], challenges=challenges, account=account,
                                vault=_proof_vault(state["vault"]), header=state["header"], body=state["body"],
                                now=state["now"], vaults=vaults)


def _role_mac(role: str, key: ec.EllipticCurvePrivateKey, server: ec.EllipticCurvePrivateKey,
              transcript: bytes) -> bytes:
    """A role's MAC from the server's side: ECDH(its one-time key, the role's public key) -> HKDF -> HMAC."""
    shared = server.exchange(ec.ECDH(), key.public_key())
    mac_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"dv-zk-key-proof-v1",
                   info=role.encode("ascii")).derive(shared)
    return hmac.new(mac_key, transcript, hashlib.sha256).digest()


def _sha256_point(key: ec.EllipticCurvePrivateKey) -> bytes:
    return hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)).digest()


def _statement_fields(challenge: dict, account: dict, body: bytes, op: int = 0x08) -> list:
    """Section 14.3's transcript fields, written out here without the reference."""
    return [b"dockvault-zk-key-proof-v1", bytes([op]), challenge["challenge_id"].encode("ascii"),
            base64.b64decode(challenge["nonce_b64"]), account["person_id"].encode("ascii"),
            _sha256_point(_identity(account)), hashlib.sha256(body).digest()]


def _wrap_write_fields(challenge: dict, account: dict, vault: dict, body: bytes, op: int = 0x09) -> list:
    """Section 5.2's transcript fields under ``op``, written out here without the reference."""
    return [b"dockvault-zk-key-proof-v1", bytes([op]), challenge["challenge_id"].encode("ascii"),
            base64.b64decode(challenge["nonce_b64"]), account["person_id"].encode("ascii"),
            challenge["vault_id"].encode("ascii"), {"direct": b"\x01", "hierarchical": b"\x02"}[vault["mode"]],
            challenge["dek_epoch"].to_bytes(4, "big"), challenge["team_epoch"].to_bytes(4, "big"),
            _sha256_point(_identity(account)), _sha256_point(_verifier(vault)), bytes(32),
            hashlib.sha256(body).digest()]


def _digest(fields: list) -> bytes:
    return hashlib.sha256(b"\x00".join(fields)).digest()


def test_operations_0x08_and_0x09_follow_sections_14_3_and_14_4():
    statement = _doc_section(KEY_PROOF_DOC, "### 14.3 ")
    line = re.search(r"T = SHA-256\( (.+?) \)", statement).group(1)
    assert line.split(" 0x00 ") == [name for name, _ in pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS]
    assert re.search(r"^op\s+0x08 account_statement$", statement, re.M)
    write = _doc_section(KEY_PROOF_DOC, "### 14.4 ")
    assert re.search(r"^op\s+0x09 wrap_write$", write, re.M)
    assert "The transcript is §5.2's, field for field, with this operation byte." in _flat(write)
    flat = _flat(_doc_section(KEY_PROOF_DOC, "### 5.2 "))
    line = re.search(r"T = SHA-256\( (.+?) \)", flat).group(1)
    assert line.split(" 0x00 ") == [name for name, _ in pr.VAULT_TRANSCRIPT_FIELDS]
    widths = dict(pr.VAULT_TRANSCRIPT_FIELDS)
    assert (widths["cid"], widths["uid"], widths["vid"], widths["de"], widths["h_body"]) == (36, 36, 36, 4, 32)
    assert {pr.OP_ACCOUNT_STATEMENT, pr.OP_WRAP_WRITE}.isdisjoint(kp.OPS.values())
    assert (pr.OP_SHARE, pr.OP_HYBRID_KEY) == (0x02, 0x07)


@pytest.mark.parametrize("name", STATEMENT_NAMES)
def test_an_account_statement_is_reproduced_byte_for_byte(name):
    case = _case(name)
    challenge, account, body = case["challenge"], case["account"], _bytes(case["body"])
    assert (case["op"], case["route"], challenge["op"]) == ("0x08", "0x08", "0x08")
    assert "vault_id" not in challenge
    assert _bytes(challenge["server_public_point"]) == kp.point(kp.public_pem(_server(challenge)))
    assert _bytes(account["identity_public_point"]) == kp.point(kp.public_pem(_identity(account)))
    value = json.loads(body)
    assert body == json.dumps(value, separators=(",", ":")).encode("ascii")
    assert value["statement"] == case["statement"]
    values = {k: v for k, v in value.items() if k != "statement"}
    if "blob" in values:
        values["blob"] = base64.b64decode(values["blob"])
    assert body == pr.statement_body(case["statement"], **values)
    fields = _statement_fields(challenge, account, body)
    assert [f["field"] for f in case["transcript_fields"]] == [n for n, _ in pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS]
    assert [_bytes(f["hex"]) for f in case["transcript_fields"]] == fields
    assert [len(f) for f in fields] == [w for _, w in pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS]
    assert fields == pr.account_statement_transcript_fields(
        challenge_id=challenge["challenge_id"], nonce_b64=challenge["nonce_b64"], user_id=account["person_id"],
        identity_pem=kp.public_pem(_identity(account)), body=body)
    transcript = _digest(fields)
    assert _bytes(case["transcript_sha256"]) == transcript
    mac = kp.b64url_decode(case["mac_identity_b64url"])
    assert mac == kp.role_mac("identity", _identity(account), kp.public_pem(_server(challenge)), transcript)
    assert mac == _role_mac("identity", _identity(account), _server(challenge), transcript)
    assert case["header"] == ["v1", challenge["challenge_id"], case["mac_identity_b64url"], "-", "-"]
    assert _run_proof_check(_proof_state(case)) == case["answer"] == "accepted"


def test_the_statements_name_what_section_14_3_says():
    """The kit acknowledgement names the person's own component; the web-only choice names only itself; each report
    names the vault, and for each row its id, its epoch and the SHA-256 of the wrap stored there, of rows the
    reporter may report: their own, and a team data-key row of a generation they hold though they manage nothing."""
    kit, web = (json.loads(_bytes(_case(n)["body"])) for n in STATEMENT_NAMES[:2])
    assert kit == {"statement": "kit-acknowledged", "component_ids": [_case(STATEMENT_NAMES[0])["account"][
        "components"][0]["component_id"]]}
    assert web == {"statement": "web-only"}
    for name, kinds in zip(STATEMENT_NAMES[2:], (["teampriv", "teampriv"], ["team"])):
        case = _case(name)
        report, vault = json.loads(_bytes(case["body"])), case["vault"]
        assert report["vault_id"] == vault["vault_id"] == _case(WRAP_WRITE_NAMES[0])["challenge"]["vault_id"]
        stored = {r["row_id"]: r for r in vault["rows"]}
        assert [stored[r["row_id"]]["kind"] for r in report["rows"]] == kinds
        for row in report["rows"]:
            entry = stored[row["row_id"]]
            assert row["epoch"] == entry["epoch"]
            assert row["wrap_sha256"] == "".join(entry["wrap_sha256"]) == \
                hashlib.sha256(_wraps_v3_wrap(entry["wrap_case"])).hexdigest()
        reporter = case["account"]["person_id"]
        assert reporter not in vault["managers"]
        if kinds == ["team"]:
            assert all(stored[r["row_id"]]["recipient_id"] != reporter for r in report["rows"])


@pytest.mark.parametrize("name", WRAP_WRITE_NAMES)
def test_a_wrap_write_is_reproduced_byte_for_byte(name):
    case = _case(name)
    challenge, account, vault, body = case["challenge"], case["account"], case["vault"], _bytes(case["body"])
    assert (case["op"], case["route"], challenge["op"]) == ("0x09", "0x09", "0x09")
    assert (challenge["vault_id"], challenge["dek_epoch"], challenge["team_epoch"]) == \
        (vault["vault_id"], vault["dek_epoch"], vault["team_epoch"])
    assert _bytes(vault["verifier_point"]) == kp.point(kp.public_pem(_verifier(vault)))
    assert account["person_id"] in vault["managers"]
    value = json.loads(body)
    assert body == json.dumps(value, separators=(",", ":")).encode("ascii")
    written = [_wraps_v3_wrap(n) for n in case["writes_cases"]] if "writes_cases" in case else \
        [_bytes(w["wrap"]) for w in case["wraps"]]
    assert [base64.b64decode(r["blob"]) for r in value["rows"]] == written
    assert value["vault_id"] == vault["vault_id"]
    fields = _wrap_write_fields(challenge, account, vault, body)
    assert [f["field"] for f in case["transcript_fields"]] == [n for n, _ in pr.VAULT_TRANSCRIPT_FIELDS]
    assert [_bytes(f["hex"]) for f in case["transcript_fields"]] == fields
    assert [len(f) for f in fields] == [w for _, w in pr.VAULT_TRANSCRIPT_FIELDS]
    transcript = _digest(fields)
    assert _bytes(case["transcript_sha256"]) == transcript
    macs = {role: kp.b64url_decode(text) for role, text in case["macs_b64url"].items()}
    assert macs["identity"] == _role_mac("identity", _identity(account), _server(challenge), transcript)
    assert macs["current-key"] == _role_mac("current-key", _verifier(vault), _server(challenge), transcript)
    assert macs["current-key"] == kp.role_mac("current-key", _verifier(vault), kp.public_pem(_server(challenge)),
                                              transcript)
    assert case["header"] == ["v1", challenge["challenge_id"], case["macs_b64url"]["identity"],
                              case["macs_b64url"]["current-key"], "-"]
    assert _run_proof_check(_proof_state(case)) == case["answer"] == "accepted"


def test_the_writes_are_a_generation_back_fill_and_a_re_grant():
    """The back-fill writes generation 2's two team components together: its hybrid key, and the uncompressed
    point of its classical key, the one the browser derives from generation 2's team private key."""
    backfill = json.loads(_bytes(_case(WRAP_WRITE_NAMES[0])["body"]))
    assert [(c["generation"], c["kind"]) for c in backfill["components"]] == [(2, "hybrid"), (2, "classical")]
    assert [list(c) for c in backfill["components"]] == [["generation", "kind", "public_key"]] * 2
    team2 = [k for k in _wraps_v3_doc()["keys"] if k["name"] == "team generation 2"][0]
    assert base64.b64decode(backfill["components"][0]["public_key"]) == _bytes(team2["public_key"])
    classical = base64.b64decode(backfill["components"][1]["public_key"])
    assert classical == kp.point(kp.public_pem(_classical("team classical generation 2")))
    assert (len(classical), classical[0]) == (97, 0x04)
    assert [(r["kind"], r["epoch"], r["component"]) for r in backfill["rows"]] == \
        [("teampriv", 2, backfill["rows"][0]["component"]), ("team", 5, 2)]
    assert {t["generation"] for t in _case(WRAP_WRITE_NAMES[0])["vault"]["team_components"]} == {3}
    regrant = json.loads(_bytes(_case(WRAP_WRITE_NAMES[1])["body"]))
    assert regrant["components"] == [] and [(r["kind"], r["epoch"]) for r in regrant["rows"]] == [("teampriv", 3)]


def test_operation_0x09_is_the_share_transcript_with_another_operation_byte():
    """Field for field the transcript of section 5.2: with the byte of share it is the key-proof reference's share
    transcript, and the two differ only in that byte."""
    case = _case(WRAP_WRITE_NAMES[0])
    challenge, account, vault, body = case["challenge"], case["account"], case["vault"], _bytes(case["body"])
    share = kp.transcript(op="share", challenge_id=challenge["challenge_id"], nonce_b64=challenge["nonce_b64"],
                          user_id=account["person_id"], vault_id=challenge["vault_id"], mode=vault["mode"],
                          dek_epoch=challenge["dek_epoch"], team_epoch=challenge["team_epoch"],
                          identity_pem=kp.public_pem(_identity(account)), current_pem=kp.public_pem(_verifier(vault)),
                          new_pem=None, body=body)
    as_share = _wrap_write_fields(challenge, account, vault, body, op=0x02)
    assert _digest(as_share) == share
    as_write = _wrap_write_fields(challenge, account, vault, body)
    assert [i for i, (a, b) in enumerate(zip(as_share, as_write)) if a != b] == [1]


@pytest.mark.parametrize("refusal", PROOF_REFUSALS, ids=[r["name"] for r in PROOF_REFUSALS])
def test_each_refused_proof_gives_its_answer(refusal):
    base = _case(refusal["case"])
    assert refusal["kind"] == base["kind"]
    state = _proof_state(refusal, base)
    assert refusal["answer"] in pr.PROOF_ANSWERS + pr.BACKFILL_ANSWERS and refusal["answer"] != "accepted"
    assert _run_proof_check(state) == refusal["answer"]


def _proof_refusal(name: str) -> dict:
    (refusal,) = [r for r in PROOF_REFUSALS if r["name"] == name]
    return refusal


def test_the_proof_refusals_are_each_refused_for_the_one_thing_they_change():
    """Each refusal's MACs are genuine for what it was made over: another operation's byte, another body, the
    current key's role, a challenge of another operation. So the one thing changed is what is refused."""
    # The operation byte: a share proof under a wrap-write challenge, and the reverse, each with genuine MACs.
    for name, op, route in (("a share proof offered as a wrap write", 0x02, 0x09),
                            ("a wrap-write proof offered as a share", 0x09, 0x02)):
        refusal = _proof_refusal(name)
        state = _proof_state(refusal, _case(refusal["case"]))
        assert int(state["challenge"]["op"], 16) == state["route"] == route
        transcript = _digest(_wrap_write_fields(state["challenge"], state["account"], state["vault"],
                                                state["body"], op=op))
        assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(state["account"]),
                                                                   _server(state["challenge"]), transcript)
        assert refusal["answer"] == "proof-failed"
    refusal = _proof_refusal("a statement whose MAC was made with the operation byte of 0x07")
    state = _proof_state(refusal, _case(refusal["case"]))
    transcript = _digest(_statement_fields(state["challenge"], state["account"], state["body"], op=0x07))
    assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(state["account"]),
                                                               _server(state["challenge"]), transcript)
    # A challenge of another operation, with MACs genuine for the route's operation.
    for name, issued in (("a statement over a challenge issued for operation 0x07", "0x07"),
                         ("a wrap write over a challenge issued for share", "0x02")):
        refusal = _proof_refusal(name)
        state = _proof_state(refusal, _case(refusal["case"]))
        assert state["challenge"]["op"] == issued != refusal["route"]
        fields = _statement_fields(state["challenge"], state["account"], state["body"]) \
            if refusal["kind"] == "account-statement" else \
            _wrap_write_fields(state["challenge"], state["account"], state["vault"], state["body"])
        assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(state["account"]),
                                                                   _server(state["challenge"]), _digest(fields))
        assert refusal["answer"] == "other-operation"
    # The body: the same JSON value with other bytes, and another body, each under the case's own header.
    for name in ("a kit acknowledgement serialized again with spaces after its MAC was made",
                 "a re-grant serialized again with spaces after its MACs were made"):
        refusal = _proof_refusal(name)
        base = _case(refusal["case"])
        assert refusal["header"] == base["header"]
        assert json.loads(_bytes(refusal["body"])) == json.loads(_bytes(base["body"]))
        assert _bytes(refusal["body"]) != _bytes(base["body"])
    # The identity role answered with the current key's MAC, or under the current key's role label.
    refusal = _proof_refusal("a back-fill whose identity MAC is the current key's MAC")
    assert refusal["header"][2] == refusal["header"][3] == _case(refusal["case"])["macs_b64url"]["current-key"]
    refusal = _proof_refusal("a back-fill whose identity MAC was made under the current key's role label")
    base = _case(refusal["case"])
    state = _proof_state(refusal, base)
    transcript = _bytes(base["transcript_sha256"])
    assert kp.b64url_decode(refusal["header"][2]) == _role_mac("current-key", _identity(state["account"]),
                                                               _server(state["challenge"]), transcript)
    assert refusal["header"][3] == base["macs_b64url"]["current-key"]


def test_a_report_sent_again_after_a_row_was_replaced_is_refused():
    """The same body, under a fresh challenge with a genuine MAC: the row it names has the same id and epoch, but
    another wrap is stored there now, so the SHA-256 it names is not that row's."""
    refusal = _proof_refusal("a report sent again after one of its rows was replaced")
    base = _case(refusal["case"])
    assert "body" not in refusal and refusal["challenge"]["challenge_id"] != base["challenge"]["challenge_id"]
    before = {r["row_id"]: r for r in base["vault"]["rows"]}
    after = {r["row_id"]: r for r in refusal["vault"]["rows"]}
    changed = [i for i in before if before[i] != after[i]]
    assert len(changed) == 1 and set(before) == set(after)
    (row_id,) = changed
    assert (before[row_id]["epoch"], before[row_id]["kind"]) == (after[row_id]["epoch"], after[row_id]["kind"])
    assert before[row_id]["wrap_sha256"] != after[row_id]["wrap_sha256"]
    report = json.loads(_bytes(base["body"]))
    assert row_id in [r["row_id"] for r in report["rows"]]
    assert refusal["answer"] == "row-changed"
    # The same request against the vault as it was is accepted: the replacement alone refuses it.
    assert _run_proof_check({**_proof_state(refusal, base), "vault": base["vault"]}) == "accepted"


VAULT_ONLY = [r for r in PROOF_REFUSALS if set(r) == {"name", "kind", "case", "route", "vault", "header", "answer"}]


@pytest.mark.parametrize("refusal", VAULT_ONLY, ids=[r["name"] for r in VAULT_ONLY])
def test_a_refusal_that_changes_only_the_vault_is_the_case_against_another_vault(refusal):
    """Same route, challenge, caller, body and header as its case: against the case's vault it is accepted, so the
    vault it names is what refuses it."""
    base = _case(refusal["case"])
    assert refusal["route"] == base["route"] and refusal["header"] == base["header"]
    assert refusal["vault"] != base["vault"]
    assert _run_proof_check({**_proof_state(refusal, base), "vault": base["vault"]}) == "accepted"


# --------------------------------------------------------------------------------------------------------------
# Key proof, 14.5: operation 0x0A, an envelope replacement that retires a component
# --------------------------------------------------------------------------------------------------------------

ENVELOPE_CASES = [c for c in _load(VECTORS)["cases"] if c["kind"] == "envelope-retire"]
ENVELOPE_RETIRE = ENVELOPE_CASES[0]
ENVELOPE_REFUSALS = _refusals("envelope-retire")


def _stored(value) -> bytes:
    """The SHA-256 of the stored envelope as a vector gives it; null where none is stored."""
    return None if value is None else _bytes(value)


def _envelope_check(entry: dict, base: dict) -> str:
    challenge = _proof_challenge(entry.get("challenge", base["challenge"]))
    return pr.check_envelope_retire(
        challenges={challenge.challenge_id: challenge}, account=_proof_account(entry.get("account", base["account"])),
        header=".".join(entry["header"]), body=_bytes(entry.get("body", base["body"])), now=base["now"],
        stored_envelope_sha256=_stored(entry.get("stored_envelope_sha256", base["stored_envelope_sha256"])),
        loss=entry.get("loss", base["loss"]))


def test_operation_0x0a_follows_section_14_5():
    section = _doc_section(KEY_PROOF_DOC, "### 14.5 ")
    assert re.search(r"^op\s+0x0A envelope_retire$", section, re.M)
    line = re.search(r"T = SHA-256\( (.+?) \)", section).group(1)
    assert line.split(" 0x00 ") == [name for name, _ in pr.ACCOUNT_STATEMENT_TRANSCRIPT_FIELDS]
    body = re.search(r"```\n(\{\"encrypted_private_key\".+?)```", section, re.S).group(1)
    assert re.findall(r'"([a-z_]+)":', body) == list(pr.ENVELOPE_RETIRE_BODY_KEYS)
    flat = _flat(section)
    assert "Roles: identity only; both other places of the header hold `-`." in flat
    order = re.search(r"The server checks, in this order: (.+?) The first that fails is the answer", flat).group(1)
    named = re.findall(r"(?:\(|, then )`([a-z-]+)`", order)
    assert named == ["malformed", "malformed", "no-challenge", "other-operation", "proof-failed",
                     *pr.ENVELOPE_RETIRE_LOCKED_ORDER]
    assert pr.ENVELOPE_RETIRE_LOCKED_ORDER == ("envelope-changed", "gives-up-not-in-use", "key-in-use",
                                               "components-not-kept", "loss-confirmation-required",
                                               "loss-list-differs")
    assert set(named) | {"accepted"} == set(pr.ENVELOPE_RETIRE_ANSWERS)
    assert "with exactly these six keys, in this order, each always present:" in flat
    assert pr.OP_ENVELOPE_RETIRE == 0x0A
    assert pr.OP_ENVELOPE_RETIRE not in kp.OPS.values()
    assert len({pr.OP_HYBRID_KEY, pr.OP_ACCOUNT_STATEMENT, pr.OP_WRAP_WRITE, pr.OP_ENVELOPE_RETIRE}) == 4
    intro = _flat(_doc_section(KEY_PROOF_DOC, "## 14. "))
    assert "Operations `0x07` (14.1), `0x08` (14.3), `0x09` (14.4) and `0x0A` (14.5)" in intro


@pytest.mark.parametrize("case", ENVELOPE_CASES, ids=[c["name"] for c in ENVELOPE_CASES])
def test_the_envelope_retirement_is_reproduced_byte_for_byte(case):
    challenge, account, body = case["challenge"], case["account"], _bytes(case["body"])
    assert (case["op"], case["route"], challenge["op"]) == ("0x0a", "0x0a", "0x0a")
    assert "vault_id" not in challenge
    value = json.loads(body)
    assert list(value) == list(pr.ENVELOPE_RETIRE_BODY_KEYS)
    assert body == json.dumps(value, separators=(",", ":")).encode("ascii")
    stored = case["stored_envelope_sha256"]
    assert value["replaces"] == (None if stored is None else _bytes(stored).hex()) and value["retires"]
    assert value["gives_up"] is None or value["gives_up"] in value["retires"]
    named = None if value["replaces"] is None else bytes.fromhex(value["replaces"])
    assert body == pr.envelope_retire_body(**{**value, "replaces": named})
    fields = _statement_fields(challenge, account, body, op=0x0A)
    assert [_bytes(f["hex"]) for f in case["transcript_fields"]] == fields
    # 14.3's transcript under another operation byte: the same fields but the operation.
    as_statement = _statement_fields(challenge, account, body)
    assert [i for i, (a, b) in enumerate(zip(fields, as_statement)) if a != b] == [1]
    transcript = _digest(fields)
    assert _bytes(case["transcript_sha256"]) == transcript
    assert transcript == pr.envelope_retire_transcript(
        challenge_id=challenge["challenge_id"], nonce_b64=challenge["nonce_b64"], user_id=account["person_id"],
        identity_pem=kp.public_pem(_identity(account)), body=body)
    mac = kp.b64url_decode(case["mac_identity_b64url"])
    assert mac == _role_mac("identity", _identity(account), _server(challenge), transcript)
    assert case["header"] == ["v1", challenge["challenge_id"], case["mac_identity_b64url"], "-", "-"]
    assert _envelope_check(case, case) == case["answer"] == "accepted"


@pytest.mark.parametrize("refusal", ENVELOPE_REFUSALS, ids=[r["name"] for r in ENVELOPE_REFUSALS])
def test_each_refused_envelope_retirement_gives_its_answer(refusal):
    assert refusal["case"] == ENVELOPE_RETIRE["name"] and refusal["route"] == "0x0a"
    assert refusal["answer"] in pr.ENVELOPE_RETIRE_ANSWERS and refusal["answer"] != "accepted"
    assert _envelope_check(refusal, ENVELOPE_RETIRE) == refusal["answer"]


def test_the_envelope_retirement_refusals_are_each_refused_for_the_one_thing_they_change():
    by_name = {r["name"]: r for r in ENVELOPE_REFUSALS}
    assert {r["answer"] for r in ENVELOPE_REFUSALS} | {"accepted"} == set(pr.ENVELOPE_RETIRE_ANSWERS)
    case = ENVELOPE_RETIRE
    # A MAC genuine for operation 0x08 over the same body: the operation byte alone is refused.
    refusal = by_name["an envelope replacement whose MAC was made with the operation byte of 0x08"]
    assert refusal["challenge"]["op"] == "0x0a" and "body" not in refusal
    fields = _statement_fields(refusal["challenge"], case["account"], _bytes(case["body"]), op=0x08)
    assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(case["account"]),
                                                               _server(refusal["challenge"]), _digest(fields))
    # A genuine 0x0A MAC over a challenge issued for 0x08.
    refusal = by_name["an envelope replacement over a challenge issued for operation 0x08"]
    assert refusal["challenge"]["op"] == "0x08"
    fields = _statement_fields(refusal["challenge"], case["account"], _bytes(case["body"]), op=0x0A)
    assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(case["account"]),
                                                               _server(refusal["challenge"]), _digest(fields))
    # The stored envelope changed: the same request, against the envelope it named, is accepted.
    refusal = by_name["an envelope replacement once the stored envelope has changed"]
    assert refusal["header"] == case["header"] and set(refusal) - {"name", "kind", "case", "route", "header",
                                                                   "answer"} == {"stored_envelope_sha256"}
    assert _envelope_check({**refusal, "stored_envelope_sha256": case["stored_envelope_sha256"]}, case) == "accepted"
    # Another spelling of the body: malformed before the challenge is looked up, whatever the challenge.
    for name in ("an envelope replacement serialized with spaces", "an envelope replacement naming its hash in upper "
                 "case", "an envelope replacement that retires no component", "an envelope replacement with the "
                 "proof of possession of a new key"):
        refusal = by_name[name]
        assert refusal["answer"] == "malformed"
        assert _envelope_check({**refusal, "challenge": {**refusal["challenge"], "expiry": 0}}, case) == "malformed"
    # A MAC in a place the operation does not use.
    refusal = by_name["an envelope replacement with a current-key MAC beside its identity MAC"]
    assert refusal["header"][:3] == case["header"][:3] and refusal["header"][3] != "-"


def test_the_two_envelope_retirements_give_up_the_key_in_use_or_none():
    """14.5: the base gives up the caller's key in use and confirms the vault that loses; the second retires the
    waiting key, gives up none and confirms no vault, since nothing is sealed to a waiting key, whatever giving up
    the key in use would lose."""
    statuses = {c["component_id"]: c["status"] for c in ENVELOPE_RETIRE["account"]["components"]}
    in_use = [c for c, s in statuses.items() if s == "active"]
    waiting = [c for c, s in statuses.items() if s == "pending-pop"]
    base, other = (json.loads(_bytes(c["body"])) for c in ENVELOPE_CASES[:2])
    # The third is the base's restore with nothing stored (its own test below).
    assert len(ENVELOPE_CASES) == 3 and ENVELOPE_CASES[1]["account"] == ENVELOPE_RETIRE["account"]
    assert base["gives_up"] == in_use[0] and base["retires"] == in_use and base["keeps"] == waiting
    assert base["lost_vaults"] == ENVELOPE_RETIRE["loss"] != []
    assert other["gives_up"] is None and other["retires"] == waiting and other["keeps"] == in_use
    assert other["lost_vaults"] == [] and ENVELOPE_CASES[1]["loss"] == ENVELOPE_RETIRE["loss"]
    assert b'"gives_up":null}' in _bytes(ENVELOPE_CASES[1]["body"])


def _envelope_variant(refusal: dict) -> dict:
    """A refusal's body as a value, with the base's."""
    return json.loads(_bytes(refusal.get("body", ENVELOPE_RETIRE["body"])))


def _malformed_lost_vaults(base: list) -> dict:
    """Each refusal of the form of ``lost_vaults`` (14.5), by name, and the list it carries in place of the base's
    one vault lost: the base body in all else, so the list alone is what is refused."""
    (entry,) = base
    vault, numbers = entry["vault_id"], entry["generations"]
    other = {r["name"]: r for r in ENVELOPE_REFUSALS}["an envelope replacement confirming a vault the server does "
                                                        "not find"]
    two = _envelope_variant(other)["lost_vaults"]
    assert len(two) == 2 and entry in two and two[0]["vault_id"] < two[1]["vault_id"]
    return {
        "an envelope replacement naming its vaults lost by id alone, as the first body did": [vault],
        "an envelope replacement naming a vault lost with both epochs and generations":
            [{**entry, "epochs": numbers}],
        "an envelope replacement naming a vault lost with neither epochs nor generations": [{"vault_id": vault}],
        "an envelope replacement naming a vault lost with no generation": [{**entry, "generations": []}],
        "an envelope replacement naming the generations of a vault lost out of order":
            [{**entry, "generations": numbers[::-1]}],
        "an envelope replacement naming a generation of a vault lost twice":
            [{**entry, "generations": [numbers[0], *numbers]}],
        "an envelope replacement naming its vaults lost out of order": two[::-1],
        "an envelope replacement naming a vault lost twice": [entry, entry],
        "an envelope replacement naming a vault lost by its generations before its id":
            [{"generations": numbers, "vault_id": vault}],
        "an envelope replacement naming a generation of a vault lost as text":
            [{**entry, "generations": [str(n) for n in numbers]}],
        "an envelope replacement naming whether a vault is lost in whole": [{**entry, "whole": True}],
    }


def test_each_envelope_body_rule_has_its_refusal():
    """14.5: exactly six keys, once each, in their order; ``gives_up`` a lowercase hyphenated uuid or null written
    out, and one of those retired. Each refusal differs from a body the server takes in that one thing."""
    by_name = {r["name"]: r for r in ENVELOPE_REFUSALS}
    base = json.loads(_bytes(ENVELOPE_RETIRE["body"]))
    keys = list(pr.ENVELOPE_RETIRE_BODY_KEYS)
    assert keys == ["encrypted_private_key", "replaces", "keeps", "retires", "lost_vaults", "gives_up"]
    malformed = {
        "an envelope replacement of five keys, without its list of vaults lost":
            lambda v, raw: list(v) == [k for k in keys if k != "lost_vaults"],
        "an envelope replacement of the first design, without the key it gives up":
            lambda v, raw: list(v) == keys[:5],
        "an envelope replacement of seven keys": lambda v, raw: list(v) == [*keys, "note"],
        "an envelope replacement naming the key it gives up twice":
            lambda v, raw: raw.count(b'"gives_up":') == 2 and v == {**base, "gives_up": None},
        "an envelope replacement giving up the string null": lambda v, raw: v == {**base, "gives_up": "null"},
        "an envelope replacement naming the key it gives up in upper case":
            lambda v, raw: v == {**base, "gives_up": base["gives_up"].upper()},
        "an envelope replacement naming the key it gives up without hyphens":
            lambda v, raw: v == {**base, "gives_up": base["gives_up"].replace("-", "")},
        "an envelope replacement giving up a key it does not retire":
            lambda v, raw: v["gives_up"] == base["gives_up"] not in v["retires"],
        **{name: (lambda lost_vaults: lambda v, raw: v == {**base, "lost_vaults": lost_vaults})(lost_vaults)
           for name, lost_vaults in _malformed_lost_vaults(base["lost_vaults"]).items()},
    }
    for name, holds in malformed.items():
        refusal = by_name[name]
        raw = _bytes(refusal["body"])
        assert refusal["answer"] == "malformed" and holds(json.loads(raw), raw), name
        # Malformed whatever the challenge: the body is read before the challenge is looked up.
        assert _envelope_check({**refusal, "challenge": {**refusal["challenge"], "expiry": 0}},
                               ENVELOPE_RETIRE) == "malformed"
    # The same rules, written as the server writes them, take the base body.
    assert pr.signed_body_value(_bytes(ENVELOPE_RETIRE["body"])) == base
    # A key given up in another form is refused as a form, whatever ``retires`` holds; one in the right form that
    # is not retired is refused by the second rule, the form being right.
    for name in ("an envelope replacement giving up the string null",
                 "an envelope replacement naming the key it gives up in upper case",
                 "an envelope replacement naming the key it gives up without hyphens"):
        assert pr.signed_body_value(_bytes(by_name[name]["body"])) is None, name
    value = pr.signed_body_value(_bytes(by_name["an envelope replacement giving up a key it does not retire"]["body"]))
    assert value is not None and value["gives_up"] not in value["retires"]
    # Each list of vaults lost in another form than the one is refused as a form; so is a body with a list of ids,
    # the first body's form, and so is the one form's own list if a vault's id is in capitals.
    for name in _malformed_lost_vaults(base["lost_vaults"]):
        assert pr.signed_body_value(_bytes(by_name[name]["body"])) is None, name
        assert not pr.lost_vaults_form(json.loads(_bytes(by_name[name]["body"]))["lost_vaults"]), name
    assert pr.lost_vaults_form(base["lost_vaults"]) and pr.lost_vaults_form([])
    upper = [{**base["lost_vaults"][0], "vault_id": base["lost_vaults"][0]["vault_id"].upper()}]
    assert not pr.lost_vaults_form(upper)
    with pytest.raises(ValueError):
        pr.envelope_retire_body(**{**base, "replaces": bytes.fromhex(base["replaces"]),
                                   "lost_vaults": [base["lost_vaults"][0]["vault_id"]]})


def test_each_envelope_lock_rule_has_its_refusal_and_its_order():
    """14.5: under the locks, the key given up, the keys retired, the keys kept and the vaults lost, in that order.
    Where a body fails two rules its answer is the earlier one, so a change of the order changes an answer."""
    by_name = {r["name"]: r for r in ENVELOPE_REFUSALS}
    locked = [r for r in ENVELOPE_REFUSALS if r["answer"] in pr.ENVELOPE_RETIRE_LOCKED_ORDER[1:]]
    assert {r["answer"] for r in locked} == set(pr.ENVELOPE_RETIRE_LOCKED_ORDER[1:])
    for refusal in locked:
        # Each over a genuine MAC of its own body: the answer comes from the locks, not the proof.
        assert "body" in refusal and refusal["challenge"]["op"] == "0x0a" and "account" not in refusal
    statuses = {c["component_id"]: c["status"] for c in ENVELOPE_RETIRE["account"]["components"]}
    other = _envelope_variant(by_name["an envelope replacement giving up another person's key"])
    assert other["gives_up"] not in statuses
    assert statuses[_envelope_variant(by_name["an envelope replacement giving up a waiting key"])["gives_up"]] == \
        "pending-pop"
    assert statuses[_envelope_variant(by_name["an envelope replacement giving up a key retired before"])[
        "gives_up"]] == "retired"
    # Two rules fail in each of these; the earlier is the answer.
    two = {"an envelope replacement giving up a waiting key": ("gives-up-not-in-use", "key-in-use"),
           "an envelope replacement retiring another person's key, and keeping nothing":
               ("key-in-use", "components-not-kept"),
           "an envelope replacement that neither keeps nor retires the waiting key, and confirms no vault":
               ("components-not-kept", "loss-confirmation-required")}
    for name, (first, then) in two.items():
        refusal = by_name[name]
        assert refusal["answer"] == first
        order = list(pr.ENVELOPE_RETIRE_LOCKED_ORDER)
        assert order.index(first) + 1 == order.index(then)
    # A waiting key loses nothing: confirming a vault for it differs, and confirming none is taken.
    refusal = by_name["an envelope replacement retiring a waiting key and confirming a vault"]
    assert _envelope_variant(refusal)["gives_up"] is None and _envelope_variant(refusal)["lost_vaults"]
    assert refusal["answer"] == "loss-list-differs"
    assert _envelope_check(ENVELOPE_CASES[1], ENVELOPE_CASES[1]) == "accepted"
    # Confirming none where the key in use loses a vault asks for the confirmation, not the list.
    refusal = by_name["an envelope replacement giving up the key in use with no vault confirmed"]
    assert _envelope_variant(refusal)["lost_vaults"] == [] and refusal["answer"] == "loss-confirmation-required"


def test_a_restore_with_nothing_stored_names_it_with_null():
    """14.5: an account with a key in use and no envelope restores from an older kit with replaces null, written out;
    the body is otherwise the base's. Null is taken only while nothing is stored: null while an envelope is stored,
    and the base's hash while none is, are envelope-changed."""
    case = ENVELOPE_CASES[2]
    value, base = json.loads(_bytes(case["body"])), json.loads(_bytes(ENVELOPE_RETIRE["body"]))
    assert case["stored_envelope_sha256"] is None and b'"replaces":null,' in _bytes(case["body"])
    assert {k: v for k, v in value.items() if k != "replaces"} == {k: v for k, v in base.items() if k != "replaces"}
    assert value["replaces"] is None and _envelope_check(case, case) == "accepted"
    assert _envelope_check({**case, "stored_envelope_sha256": ENVELOPE_RETIRE["stored_envelope_sha256"]},
                           case) == "envelope-changed"
    assert _envelope_check({**ENVELOPE_RETIRE, "stored_envelope_sha256": None}, ENVELOPE_RETIRE) == "envelope-changed"
    assert pr.signed_body_value(_bytes(case["body"])) == value


def test_the_vaults_lost_are_compared_with_their_epochs_or_generations():
    """14.5: the body binds which vaults and which epochs or generations of each; the server compares them with what
    it finds under its locks as sets, and any difference is ``loss-list-differs``: a part that became more or less
    after the read, a vault more or fewer, a vault whose kind changed. Each refusal differs from the accepted base in
    that one thing, and the base's own list against the base's loss is taken."""
    by_name = {r["name"]: r for r in ENVELOPE_REFUSALS}
    base = ENVELOPE_RETIRE
    body = json.loads(_bytes(base["body"]))
    ((vault, kind, numbers),) = [(e["vault_id"], k, e[k]) for e in base["loss"] for k in ("epochs", "generations")
                                 if k in e]
    assert body["lost_vaults"] == base["loss"] and kind == "generations" and len(numbers) == 2
    grown = numbers + [numbers[-1] + 1]
    # The server's loss changed after the read; the body is the base's, over a MAC of its own.
    against = {
        "an envelope replacement whose vault lost grew a generation after the read":
            [{"vault_id": vault, "generations": grown}],
        "an envelope replacement whose vault lost has one generation fewer since the read":
            [{"vault_id": vault, "generations": numbers[1:]}],
        "an envelope replacement against a vault whose kind changed after the read, its generations confirmed and "
        "its epochs found": [{"vault_id": vault, "epochs": numbers}],
    }
    for name, loss in against.items():
        refusal = by_name[name]
        assert _bytes(refusal["body"]) == _bytes(base["body"]) and refusal["loss"] == loss, name
        assert refusal["answer"] == "loss-list-differs", name
        assert _envelope_check({**refusal, "loss": base["loss"]}, base) == "accepted", name
    more = by_name["an envelope replacement against a vault lost since the read"]
    assert _bytes(more["body"]) == _bytes(base["body"]) and base["loss"][0] in more["loss"] and len(more["loss"]) == 2
    assert _envelope_check({**more, "loss": base["loss"]}, base) == "accepted"
    # The body changed against the base's loss.
    confirmed = {
        "an envelope replacement confirming a generation the server does not find":
            [{"vault_id": vault, "generations": grown}],
        "an envelope replacement whose kind changed after the read, its epochs confirmed and its generations found":
            [{"vault_id": vault, "epochs": numbers}],
    }
    for name, lost_vaults in confirmed.items():
        refusal = by_name[name]
        assert _envelope_variant(refusal) == {**body, "lost_vaults": lost_vaults} and "loss" not in refusal, name
        assert refusal["answer"] == "loss-list-differs", name
    # Compared as sets of (vault, kind, number): equal exactly when the lists are, since each is in its one form.
    assert pr.loss_set(base["loss"]) == {(vault, "generations", n) for n in numbers}
    assert pr.loss_set([{"vault_id": vault, "epochs": numbers}]) != pr.loss_set(base["loss"])


@pytest.mark.parametrize("mutant", ["ids-only", "kind-ignored", "fewer-is-enough", "more-is-enough",
                                    "any-order", "a-list-of-ids", "both-kinds", "no-number", "extra-key"])
def test_mutant_the_vaults_lost_rule(monkeypatch, mutant):
    """Each part of the rule of ``lost_vaults``, mutated back, gives another answer in a vector: the vaults compared
    by id alone (the first body's rule), the kind ignored, a body naming less or more than the server finds taken,
    the order of the numbers or the vaults not read, the first body's list of ids taken, a vault with both kinds or
    with no number taken, a third key in a vault lost taken."""
    if mutant == "ids-only":
        monkeypatch.setattr(pr, "loss_set", lambda entries: {e["vault_id"] for e in entries})
    elif mutant == "kind-ignored":
        monkeypatch.setattr(pr, "loss_set", lambda entries: {(e["vault_id"], n) for e in entries
                                                             for k in pr.LOST_NUMBER_KEYS if k in e for n in e[k]})
    elif mutant in ("fewer-is-enough", "more-is-enough"):
        decide = pr.envelope_retire_decision

        def lenient(value, stored, components, loss):
            answer = decide(value, stored, components, loss)
            confirmed, found = pr.loss_set(value["lost_vaults"]), pr.loss_set(loss)
            if answer == pr.LOSS_LIST_DIFFERS and value["gives_up"] is not None and confirmed and \
                    (confirmed < found if mutant == "fewer-is-enough" else confirmed > found):
                return pr.PROOF_ACCEPTED
            return answer
        monkeypatch.setattr(pr, "envelope_retire_decision", lenient)
    elif mutant == "any-order":
        monkeypatch.setattr(pr, "_ascending", lambda values: True)
    else:
        form = pr.lost_vaults_form

        def loose(value):
            if mutant == "a-list-of-ids" and isinstance(value, list) and value and all(isinstance(v, str)
                                                                                     for v in value):
                return True
            if mutant != "a-list-of-ids" and isinstance(value, list) and value and isinstance(value[0], dict):
                entry = value[0]
                if mutant == "both-kinds" and set(entry) == {"vault_id", *pr.LOST_NUMBER_KEYS}:
                    return True
                if mutant == "no-number" and any(entry.get(k) == [] for k in pr.LOST_NUMBER_KEYS):
                    return True
                if mutant == "extra-key" and len(entry) == 3 and list(entry)[:1] == ["vault_id"] and \
                        not set(pr.LOST_NUMBER_KEYS) <= set(entry):
                    return True
            return form(value)
        monkeypatch.setattr(pr, "lost_vaults_form", loose)
    assert any(_envelope_check(r, ENVELOPE_RETIRE) != r["answer"] for r in ENVELOPE_REFUSALS), mutant


def test_an_envelope_retirement_sent_again_after_it_was_taken_retires_nothing():
    """14.5: the same body, over a new challenge, once it was taken. The stored envelope is then the one it carries,
    so ``replaces`` no longer matches, and that is checked first: before the key it gave up, now retired, is looked
    at. Against the envelope it named it would be refused for that key, so even then it retires nothing."""
    refusal = {r["name"]: r for r in ENVELOPE_REFUSALS}["an envelope replacement sent again after it was taken"]
    case = ENVELOPE_RETIRE
    assert "body" not in refusal and refusal["challenge"] != case["challenge"] and refusal["answer"] == \
        "envelope-changed"
    new_envelope = json.loads(_bytes(case["body"]))["encrypted_private_key"]
    assert _bytes(refusal["stored_envelope_sha256"]) == hashlib.sha256(new_envelope.encode("utf-8")).digest()
    before = {c["component_id"]: c["status"] for c in case["account"]["components"]}
    after = {c["component_id"]: c["status"] for c in refusal["account"]["components"]}
    gave_up = json.loads(_bytes(case["body"]))["gives_up"]
    assert before[gave_up] == "active" and after == {**before, gave_up: "retired"}
    assert _envelope_check({**refusal, "stored_envelope_sha256": case["stored_envelope_sha256"]},
                           case) == "gives-up-not-in-use"


# --------------------------------------------------------------------------------------------------------------
# The rules of this round: row ids, the body as signed, the header's MACs, the caller first, and retirement's order
# --------------------------------------------------------------------------------------------------------------


def test_a_body_in_any_other_spelling_is_malformed_and_spends_no_challenge():
    """14.3 and 14.4: the server parses the body, writes it again as compact JSON and compares the bytes. Each
    spelling is refused as malformed, and the same request over an expired challenge is malformed too: the body is
    read before the challenge is looked up."""
    names = ("a kit acknowledgement with its keys in another order",
             "a kit acknowledgement with a letter of its statement escaped",
             "a kit acknowledgement naming its component in upper case",
             "a kit acknowledgement with its statement key repeated", "a back-fill with its vault id key repeated",
             "a kit acknowledgement serialized again with spaces after its MAC was made",
             "a re-grant serialized again with spaces after its MACs were made")
    for name in names:
        refusal = _proof_refusal(name)
        assert refusal["answer"] == "malformed", name
        base = _case(refusal["case"])
        state = _proof_state(refusal, base)
        value = json.loads(state["body"])
        signed = _bytes(base["body"])
        assert state["body"] != signed, name
        assert json.dumps(value, separators=(",", ":")).encode("ascii") != state["body"] or \
            list(value) != list(json.loads(signed)) or state["body"] != state["body"].lower() or \
            len(re.findall(rb'"(?:statement|vault_id)":', state["body"])) == 2, name
        expired = {**state, "challenge": {**state["challenge"], "expiry": 0}}
        assert _run_proof_check(expired) == "malformed", name
    assert pr.signed_body_value(_bytes(_case("an account statement: a kit acknowledgement")["body"])) is not None


def test_a_mac_is_spelled_one_way_and_fills_only_the_places_its_operation_uses():
    """14.3: a MAC is the one canonical spelling of its 32 bytes, and a place the operation does not use holds -."""
    for name in ("a statement whose identity MAC is spelled with a non-zero unused bit",
                 "a back-fill whose current-key MAC is spelled with a non-zero unused bit"):
        refusal = _proof_refusal(name)
        base = _case(refusal["case"])
        changed = [i for i, (a, b) in enumerate(zip(refusal["header"], base["header"])) if a != b]
        assert len(changed) == 1, name
        (i,) = changed
        assert kp.b64url_decode(refusal["header"][i]) == kp.b64url_decode(base["header"][i]), name
        assert refusal["answer"] == "malformed"
    for name in ("a statement with a current-key MAC beside its identity MAC",
                 "a statement with a new-key MAC beside its identity MAC",
                 "a back-fill with a new-key MAC beside its two MACs"):
        refusal = _proof_refusal(name)
        base = _case(refusal["case"])
        assert [p for p in base["header"] if p == "-"] and refusal["answer"] == "malformed", name
        assert sum(p == "-" for p in refusal["header"]) == sum(p == "-" for p in base["header"]) - 1, name


def test_a_person_who_holds_no_key_of_the_vault_learns_nothing_of_its_rows():
    """14.3: the caller is checked first. Rows as stored, with other bytes, and a row the vault does not hold all
    give not-reportable to a person who holds no key of the vault."""
    names = ("a failure report by a person who holds no key of the vault, of a row as it is stored",
             "a failure report by a person who holds no key of the vault, naming other bytes for a row",
             "a failure report by a person who holds no key of the vault, of a row the vault does not hold")
    for name in names:
        refusal = _proof_refusal(name)
        assert refusal["answer"] == "not-reportable", name
        state = _proof_state(refusal, _case(refusal["case"]))
        holders = {h["person_id"] for h in state["vault"].get("holders", [])}
        assert state["account"]["person_id"] not in holders, name
    assert _proof_refusal("a link token's wrap for a link that does not exist")["answer"] == "not-link-owner"


def test_a_row_id_is_the_stored_rows_or_one_no_row_holds():
    """v3 section 10: an id another row holds is in use, a stored row is named by its own id, and one write names
    a row once."""
    answers = {name: _proof_refusal(name)["answer"] for name in (
        "a back-fill whose new row takes the id of a row of another vault",
        "a back-fill whose new row takes the id of another of the vault's rows",
        "a back-fill that names two rows by one id", "a back-fill that names one row twice under two ids",
        "a generation back-fill that names a stored row under a new id")}
    assert answers == {
        "a back-fill whose new row takes the id of a row of another vault": "row-id-in-use",
        "a back-fill whose new row takes the id of another of the vault's rows": "row-id-in-use",
        "a back-fill that names two rows by one id": "malformed",
        "a back-fill that names one row twice under two ids": "malformed",
        "a generation back-fill that names a stored row under a new id": "row-id-not-the-stored-rows"}
    other = _proof_refusal("a back-fill whose new row takes the id of a row of another vault")
    taken = {r["row_id"] for v in other["other_vaults"] for r in v["rows"]}
    assert {r["row_id"] for r in json.loads(_bytes(other["body"]))["rows"]} & taken
    section = _flat(_doc_section(V3_DOC, "## 10. "))
    for words in ("(`row-id-in-use`)", "(`row-id-not-the-stored-rows`)", "one write names a row once"):
        assert words in section, words


def test_a_generations_components_are_not_written_once_the_vault_keeps_no_version_2_form():
    """v3 3.2 and 10.1: a write of a generation's components is refused once no version-2 form of the four kinds is
    left (``no-version-2-form-left``); the re-grant after protection writes none."""
    case = _case("a wrap write: the generation back-fill")
    vault = _proof_vault(case["vault"])
    writer = case["account"]["person_id"]
    assert pr.generation_components_decision(vault, writer, 2) == "accepted"
    gone = replace(vault, version_2_team_keys={}, version_2_team_epochs=frozenset(), version_2_index=frozenset())
    assert not pr.keeps_a_version_2_form(gone)
    assert pr.generation_components_decision(gone, writer, 2) == "no-version-2-form-left"


def test_retirement_answers_its_preconditions_in_the_order_of_section_16_1():
    flat = _flat(_doc_section(V3_DOC, "### 16.1 "))
    order = re.search(r"\*\*The order of the answers\.\*\* (.+?) The kit rule", flat).group(1)
    words = ["open failure report", "does not count", "components missing or not confirmed",
             "without an `active` component", "a direct", "a team data-key", "a team private-key", "a name-index"]
    at = [order.index(w) for w in words]
    assert at == sorted(at)
    assert pr.RETIREMENT_ANSWERS == ("allowed", "open-failure-report", "row-not-verified", "components-not-confirmed",
                                     "holder-without-active-component", "direct-row-missing",
                                     "team-data-key-row-missing", "team-private-key-row-missing",
                                     "name-index-row-missing")
    for answer in pr.RETIREMENT_ANSWERS:
        assert any(e["answer"] == answer for e in _refusals("retirement")), answer
    assert "The kit rule and the legal hold are checked beside these" in flat


REWRAP_DOC = ROOT / "docs" / "design" / "vault-pq-rewrap.md"


def test_the_documents_keep_reports_apart_from_writes_and_pair_the_components():
    write = _flat(_doc_section(KEY_PROOF_DOC, "### 14.4 "))
    assert "a report offered under this operation is refused, whoever makes it." in write
    assert "Every verification report, a manager's included, is an account statement (14.3), not a wrap write." \
        in write
    assert "the earlier-files grant made with a share after protection" in write
    generations = _flat(_doc_section(V3_DOC, "### 3.2 "))
    for text in ("T's two `wrap` components: the hybrid one, from a new 32-byte seed the browser draws, and the "
                 "classical one, whose public key the browser derives from T's team private key, which it holds.",
                 "For the current generation the derived key must equal `vaults.team_public_key`.",
                 "While a reporter's own version-2 row of T still keeps its version-2 value, their browser also "
                 "derives the classical key from the team private key in that row and compares it with T's "
                 "classical component; a mismatch is reported as a failure.",
                 "After retirement no such value is left, and rows are checked against the stored components by "
                 "rules 2 to 4 of 10.1."):
        assert text in generations, text
    grant = _flat(_doc_section(REWRAP_DOC, "### 7.2 "))
    for text in ("Preselected only while `vaults.dek_version` equals `vaults.retirement_epoch`.",
                 "A member who holds that row but has no `active` component (their component was retired by a "
                 "restore from an older kit) is pending: the grant writes the rows only.",
                 "The re-grant that later gives a pending person their wraps is limited to exactly those epochs, "
                 "and to the epochs from the grant's own epoch on that they hold; a person removed before it gets "
                 "nothing, because the removal switched the rows off.",
                 "the manager must hold each epoch given",
                 "A vault whose current epoch is not version-3 only keeps today's share."):
        assert text in grant, text
    assert "`retirement_epoch` records the epoch retirement made" in _flat(_doc_section(V3_DOC, "### 16.2 "))


def test_a_verification_report_is_never_a_wrap_write():
    """A report's body sent under operation 0x09 with genuine MACs: refused as a report for the manager, and for a
    member who does not manage the vault refused before that. The same body under 0x08 is a case."""
    by_manager = _proof_refusal("a manager's verification report offered as a wrap write")
    by_member = _proof_refusal("a verification report offered as a wrap write by a member who does not manage the "
                               "vault")
    own = _case("an account statement: a member's report of rows sealed to their own component")
    for refusal, answer in ((by_manager, "report-is-an-account-statement"), (by_member, "not-a-manager")):
        base = _case(refusal["case"])
        state = _proof_state(refusal, base)
        assert state["route"] == 0x09 == int(state["challenge"]["op"], 16) and refusal["answer"] == answer
        assert state["body"] == _bytes(own["body"])
        transcript = _digest(_wrap_write_fields(state["challenge"], state["account"], state["vault"], state["body"]))
        assert kp.b64url_decode(refusal["header"][2]) == _role_mac("identity", _identity(state["account"]),
                                                                   _server(state["challenge"]), transcript)
        assert kp.b64url_decode(refusal["header"][3]) == _role_mac("current-key", _verifier(state["vault"]),
                                                                   _server(state["challenge"]), transcript)
    assert "account" not in by_manager
    assert _proof_state(by_manager, _case(by_manager["case"]))["account"]["person_id"] in \
        _case(by_manager["case"])["vault"]["managers"]
    assert by_member["account"]["person_id"] not in _case(by_member["case"])["vault"]["managers"]


def _components_body(case: dict, components: list) -> bytes:
    value = json.loads(_bytes(case["body"]))
    return json.dumps({**value, "components": components}, separators=(",", ":")).encode("ascii")


def test_a_generation_gets_both_components_in_one_write_or_none():
    """Only the hybrid component, or only the classical one, is refused; so is a current generation whose
    classical key is not the vault's team public key, and with that one key replaced by it the write is stored."""
    backfill = _case("a wrap write: the generation back-fill")
    writer = backfill["account"]["person_id"]
    pair = json.loads(_bytes(backfill["body"]))["components"]
    vault = _proof_vault(backfill["vault"])
    point = base64.b64decode(pair[1]["public_key"])
    compressed = bytes([2 + point[-1] % 2]) + point[1:49]
    for components, answer in ((pair, "accepted"), (pair[:1], "components-not-paired"),
                               (pair[1:], "components-not-paired"), (pair + pair[1:], "component-refused")):
        assert pr.write_decision(vault, writer, _components_body(backfill, components)) == answer
    # The classical component is the 97-byte uncompressed point: the compressed form, or a point off the curve, is
    # refused.
    for raw in (compressed, b"\x04" + bytes(96)):
        components = [pair[0], {**pair[1], "public_key": base64.b64encode(raw).decode("ascii")}]
        assert pr.write_decision(vault, writer, _components_body(backfill, components)) == "component-refused"
    refusal = _proof_refusal("a back-fill whose current generation's classical key is not the vault's team public "
                             "key")
    sent = json.loads(_bytes(refusal["body"]))["components"]
    assert [(c["generation"], c["kind"]) for c in sent] == [(2, "hybrid"), (2, "classical"), (3, "hybrid"),
                                                            (3, "classical")]
    team_public_key = _bytes(refusal["vault"]["verifier_point"])
    assert base64.b64decode(sent[3]["public_key"]) != team_public_key
    assert refusal["vault"]["team_epoch"] == 3 and refusal["vault"]["team_components"] == []
    fixed = sent[:3] + [{**sent[3], "public_key": base64.b64encode(team_public_key).decode("ascii")}]
    assert pr.write_decision(_proof_vault(refusal["vault"]), writer, _components_body(backfill, fixed)) == "accepted"
    assert refusal["answer"] == "classical-key-not-team-public-key"
    only_hybrid = _proof_refusal("a generation back-fill with the hybrid component of generation 2 and not its "
                                 "classical one")
    assert json.loads(_bytes(only_hybrid["body"]))["components"] == pair[:1]


def test_a_report_counts_only_where_the_classical_component_is_the_version_2_key():
    """A report's vault names each generation's classical component and the key its version-2 rows open to. Where
    they differ, or the component is missing, the report is refused; the cases have them equal."""
    for name in STATEMENT_NAMES[2:4]:
        vault = _case(name)["vault"]
        assert _classical_points(vault["classical_components"]) == _classical_points(vault["version_2_team_keys"])
        assert set(_classical_points(vault["classical_components"])) == {2, 3}
        assert _bytes(vault["verifier_point"]) == _classical_points(vault["classical_components"])[3]
    refused = [r for r in PROOF_REFUSALS if r["answer"] == "classical-key-not-confirmed"]
    assert len(refused) == 4
    for refusal in refused:
        base = _case(refusal["case"])
        changed = {k for k in base["vault"] if base["vault"][k] != refusal["vault"][k]}
        version_2 = _classical_points(refusal["vault"]["version_2_team_keys"])
        if base["vault"]["version_2_team_keys"]:
            assert changed == {"classical_components"}
        else:
            # The report once no version-2 value is left: the same report while it is kept is compared with it,
            # and its epochs keep their version-2 team data-key wraps again.
            assert changed == {"classical_components", "version_2_team_keys", "version_2_team_epochs"}
            assert set(version_2) == {2, 3} and refusal["vault"]["version_2_team_epochs"]
        stored = _classical_points(refusal["vault"]["classical_components"])
        assert stored.get(2) != version_2[2]


def _wrap_of(entry: dict) -> tuple:
    """A wrap given whole: reproduced from its fixed KEM output and opened with its recipient's key."""
    key, ctx, blob = _keys()[entry["recipient_key"]], _wrap_context(entry), _bytes(entry["wrap"])
    assert (entry["kind"], entry["suite"]) == ("direct", "0x0204")
    derived = v3.derive("direct", key, ctx, _bytes(entry["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                              v3.ENC_BYTES])
    assert derived["wrap"] == blob
    assert v3.open_wrap("direct", 0x0204, blob, ctx, key) == _bytes(entry["plaintext"])
    return ctx, blob


def test_the_earlier_files_grant_of_a_direct_vault():
    """A direct vault whose current epoch retirement made: the share's default choice gives the epoch that was
    current when retirement rotated. A person with an active component gets their key row and a wrap sealed to it
    at that epoch; a pending person gets the row only. The later re-grant gives the pending person's new component
    exactly the epochs of the recorded grant and of the share; the granted person reports their row."""
    grant = _case("a wrap write: an earlier-files grant to a person with an active component")
    pending = _case("a wrap write: an earlier-files grant to a pending person")
    regrant = _case("a wrap write: the re-grant of a pending person's earlier-files grant")
    report = _case("an account statement: a report of a direct row given by an earlier-files grant")
    vault = grant["vault"]
    assert vault == pending["vault"] and vault["mode"] == "direct"
    assert vault["dek_epoch"] == vault["retirement_epoch"] == vault["v3_only_epoch"] == 4
    members = {m["person_id"]: m["epochs"] for m in vault["members"]}
    components = {c["component_id"]: (c["person_id"], c["status"]) for c in vault["person_components"]}
    owners = {c["component_id"]: c for c in _load(REFUSALS)["components"]}
    for case, has_wrap in ((grant, True), (pending, False)):
        value = json.loads(_bytes(case["body"]))
        assert list(value) == ["vault_id", "grant", "rows"] and list(value["grant"]) == ["recipient_id", "epochs"]
        recipient = value["grant"]["recipient_id"]
        assert value["grant"]["epochs"] == [vault["retirement_epoch"] - 1]
        assert members[recipient] == [vault["dek_epoch"]]
        assert set(value["grant"]["epochs"]) <= set(members[case["account"]["person_id"]])
        active = [c for c, (p, s) in components.items() if p == recipient and s == "active"]
        assert bool(active) is has_wrap and len(case["wraps"]) == len(value["rows"]) == int(has_wrap)
        for row, entry in zip(value["rows"], case["wraps"]):
            ctx, blob = _wrap_of(entry)
            assert base64.b64decode(row["blob"]) == blob and row["component"] == active[0]
            assert (row["kind"], row["epoch"], row["recipient_id"]) == ("direct", ctx.epoch, recipient)
            assert (ctx.subject_id, ctx.recipient_id) == (vault["vault_id"], recipient)
            assert ctx.recipient_generation == owners[active[0]]["generation"]
            assert entry["recipient_key"] == owners[active[0]]["key"]
    after = regrant["vault"]
    assert after == report["vault"]
    recorded = {g["recipient_id"]: g for g in after["grants"]}
    value = json.loads(_bytes(regrant["body"]))
    assert value["components"] == []
    (recipient,) = {r["recipient_id"] for r in value["rows"]}
    assert recipient == json.loads(_bytes(pending["body"]))["grant"]["recipient_id"]
    assert [r["epoch"] for r in value["rows"]] == sorted(recorded[recipient]["epochs"] +
                                                         [recorded[recipient]["at_epoch"]])
    for row, entry in zip(value["rows"], regrant["wraps"]):
        ctx, blob = _wrap_of(entry)
        assert base64.b64decode(row["blob"]) == blob and ctx.epoch == row["epoch"]
        assert {c["component_id"]: c["status"] for c in after["person_components"]}[row["component"]] == "active"
    (stored,) = after["rows"]
    granted = json.loads(_bytes(grant["body"]))["rows"][0]
    assert stored["row_id"] == granted["row_id"] and stored["recipient_id"] == report["account"]["person_id"]
    assert _bytes(stored["wrap_sha256"]) == hashlib.sha256(_named_wrap(stored["wrap_case"])).digest()
    assert json.loads(_bytes(report["body"]))["rows"] == [{"row_id": stored["row_id"], "epoch": stored["epoch"],
                                                           "wrap_sha256": "".join(stored["wrap_sha256"])}]


def test_the_direct_vault_refusals_are_the_rules_of_section_7_2():
    answers = {r["name"]: r["answer"] for r in PROOF_REFUSALS}
    assert answers["an earlier-files grant of an epoch the manager does not hold"] == "writer-not-holder"
    assert answers["an earlier-files grant on a vault whose current epoch is not version-3 only"] == \
        "current-epoch-not-version-3-only"
    assert answers["a re-grant of an epoch the recorded grant does not name, though a row of it is active"] == \
        "outside-recorded-grant"
    assert answers["a re-grant to a person removed after their earlier-files grant"] == "recipient-does-not-hold"
    assert answers["an earlier-files grant that leaves out the wrap of a person with an active component"] == \
        "grant-rows-differ"
    assert answers["an earlier-files grant on a vault in Team mode"] == "grant-not-offered"
    removed = _proof_refusal("a re-grant to a person removed after their earlier-files grant")
    regrant = _case(removed["case"])
    recipient = json.loads(_bytes(regrant["body"]))["rows"][0]["recipient_id"]
    assert recipient not in {m["person_id"] for m in removed["vault"]["members"]}
    assert removed["vault"]["grants"] == regrant["vault"]["grants"]
    outside = _proof_refusal("a re-grant of an epoch the recorded grant does not name, though a row of it is active")
    (recorded,) = [g for g in outside["vault"]["grants"] if g["recipient_id"] == recipient]
    held = {m["person_id"]: m["epochs"] for m in outside["vault"]["members"]}[recipient]
    epochs = [r["epoch"] for r in json.loads(_bytes(regrant["body"]))["rows"]]
    assert any(e not in recorded["epochs"] and e < recorded["at_epoch"] and e in held for e in epochs)


# --------------------------------------------------------------------------------------------------------------
# v3, 10 and 10.1: the store paths, and a wrap of an earlier epoch
# --------------------------------------------------------------------------------------------------------------


def _source_blob(text: str) -> bytes:
    """The wrap a store-path refusal names in its ``from``: a case of a vector file, or a version-2 vector."""
    m = re.fullmatch(r'([a-z0-9-]+/[a-z0-9-]+\.json)(?:, case "(.+)"|, the byte at 4 set to 3)?', text)
    assert m, text
    doc = json.loads((CRYPTO / m.group(1)).read_text(encoding="utf-8"))
    if m.group(2):
        (case,) = [c for c in doc["cases"] if c["name"] == m.group(2)]
        return _bytes(case["wrap"])
    expected = doc["expected"]
    blob = base64.b64decode(expected.get("wrapped_dek_b64") or expected["wrapped_key_b64"])
    if text.endswith("set to 3"):
        blob = blob[:4] + b"\x03" + blob[5:]
    return blob


@pytest.mark.parametrize("refusal", _v2_stores(), ids=[r["name"] for r in _v2_stores()])
def test_a_version_2_store_path_decides_by_the_header(refusal):
    blob = _bytes(refusal["blob"])
    assert blob == _source_blob(refusal["from"])
    assert pr.v2_store_decision(refusal["path"], blob) == refusal["answer"]
    if blob[:4] == b"DVZ2" and blob[4] == 3:
        assert refusal["answer"] == "not-version-2"


def test_the_store_paths_refuse_every_version_3_wrap_and_take_their_own_version_2_wraps():
    answers = {r["name"]: r["answer"] for r in _v2_stores()}
    assert sorted(answers.values()) == sorted(["not-version-2"] * 4 + ["other-purpose", "accepted", "accepted"])
    v3_doc = json.loads((CRYPTO / "hybrid-wrap-v3" / "hybrid-wrap-v3.json").read_text(encoding="utf-8"))
    for case in v3_doc["cases"]:
        for path in pr.V2_STORE_PATHS:
            assert pr.v2_store_decision(path, _bytes(case["wrap"])) == "not-version-2", (case["name"], path)
    assert pr.v2_store_decision("direct", b"") == pr.v2_store_decision("direct", bytes(40)) == "not-a-version-2-header"
    assert pr.v2_store_decision("linktoken", b"DVZ2\x02\x06\x00\x01" + bytes(32)) == "reserved-not-zero"
    assert pr.v2_store_decision("linktoken", b"DVZ2\x04\x06\x00\x00" + bytes(32)) == "not-version-2"


def _generation_vault(entry: dict) -> pr.GenerationVault:
    return pr.GenerationVault(
        vault_id=entry["vault_id"],
        epoch_generations={e["epoch"]: e["generation"] for e in entry["epoch_generations"]},
        holders={h["person_id"]: frozenset(h["generations"]) for h in entry["holders"]},
        managers=frozenset(entry["managers"]),
        team_components={t["generation"]: t["status"] for t in entry["team_components"]},
        person_components={c["component_id"]: (c["person_id"], c["status"]) for c in entry["person_components"]},
        verified=frozenset((v["kind"], v["epoch"], v["recipient_id"], v["component"]) for v in entry["verified"]))


def _wraps_v3_blob(text: str) -> bytes:
    """The wrap a version-3 store-path row names in its ``from``: a case of hybrid-wrap-v3/, or the wrap a refusal
    there puts in place of its case's."""
    m = re.fullmatch(r'hybrid-wrap-v3/(hybrid-wrap-v3(?:-refusals)?\.json), (case|refusal) "(.+)"', text)
    assert m, text
    doc = json.loads((CRYPTO / "hybrid-wrap-v3" / m.group(1)).read_text(encoding="utf-8"))
    (entry,) = [c for c in doc["cases"] if c["name"] == m.group(3)]
    if m.group(2) == "case":
        return _bytes(entry["wrap"])
    ops = entry["edit"]["wire"]
    assert ops[0] == {"op": "truncate", "to": 0} and {op["op"] for op in ops[1:]} == {"append"}
    return b"".join(bytes.fromhex(op["hex"]) for op in ops[1:])


@pytest.mark.parametrize("refusal", _v3_stores(), ids=[r["name"] for r in _v3_stores()])
def test_a_generation_back_fill_is_stored_by_the_rules_of_its_generation(refusal):
    blob = _bytes(refusal["blob"])
    assert blob == _wraps_v3_blob(refusal["from"])
    write = refusal["write"]
    assert refusal["path"] == write["kind"] in pr.V3_STORE_PATHS
    got = pr.generation_store_decision(_generation_vault(refusal["vault"]), pr.GenerationWrite(blob=blob, **write))
    assert got == refusal["answer"]


def test_the_back_fill_rows_hold_wraps_of_the_generation_they_claim():
    """Each wrap a version-3 store-path row carries is the wrap of hybrid-wrap-v3/ that its write describes: a list
    of generation 2 sealed to the member, the data key of epoch 5 sealed to generation 2's hybrid team key, and that
    epoch's key sealed to generation 3's instead. The answers cover the rules, and the one wrap sealed to the wrong
    generation is refused for it."""
    assert {r["answer"] for r in _v3_stores()} == set(pr.BACKFILL_ANSWERS) - {pr.NOT_THE_SUITES_HEADER,
                                                                              pr.NO_SUCH_EPOCH,
                                                                              pr.NOT_RECIPIENTS_COMPONENT}
    doc = json.loads((CRYPTO / "hybrid-wrap-v3" / "hybrid-wrap-v3.json").read_text(encoding="utf-8"))
    cases = {c["name"]: c for c in doc["cases"]}
    for refusal in _v3_stores():
        write, blob = refusal["write"], _bytes(refusal["blob"])
        wrap = v3.WRAPS[write["kind"]]
        assert blob[:v3.HEADER_BYTES] == v3.header(wrap.suite_id, wrap.purpose)
        if refusal["from"].endswith('case "team private key of an older generation, back-filled"'):
            ctx = cases["team private key of an older generation, back-filled"]["context"]
            assert (write["kind"], write["epoch"], write["recipient_id"]) == ("teampriv", ctx["epoch"],
                                                                              ctx["recipient_id"])
        elif refusal["from"].endswith('case "team data key of an older generation, back-filled"'):
            ctx = cases["team data key of an older generation, back-filled"]["context"]
            assert (write["kind"], write["epoch"], write["component"]) == ("team", ctx["epoch"],
                                                                           ctx["recipient_generation"])
        else:
            assert refusal["from"].endswith('refusal "an older epoch sealed to the current team key"')
            assert (write["kind"], write["epoch"], write["component"], refusal["answer"]) == (
                "team", 5, 3, pr.OTHER_GENERATION)
        epochs = {e["epoch"]: e["generation"] for e in refusal["vault"]["epoch_generations"]}
        assert epochs == {5: 2, 7: 3}


def test_the_store_rules_refuse_what_no_row_shows():
    """The rules no vector row reaches: a header of another suite, an epoch the vault never had, and a component
    that is not the recipient's."""
    (accepted,) = [r for r in _v3_stores() if r["answer"] == "accepted" and r["write"]["kind"] == "team"]
    vault = _generation_vault(accepted["vault"])
    blob = _bytes(accepted["blob"])
    write = dict(accepted["write"])
    assert pr.generation_store_decision(vault, pr.GenerationWrite(blob=blob, **write)) == pr.BACKFILL_STORED
    for change, answer in (({"blob": blob[:5] + b"\x01" + blob[6:]}, pr.NOT_THE_SUITES_HEADER),
                           ({"blob": blob + b"\x00"}, pr.NOT_THE_SUITES_HEADER),
                           ({"epoch": 6}, pr.NO_SUCH_EPOCH),
                           ({"component": 4}, pr.NOT_RECIPIENTS_COMPONENT),
                           ({"recipient_id": accepted["write"]["writer"]}, pr.NOT_RECIPIENTS_COMPONENT)):
        values = {"blob": blob, **write, **change}
        assert pr.generation_store_decision(vault, pr.GenerationWrite(**values)) == answer, change


@pytest.mark.parametrize("refusal", _refusals("count"), ids=_ids("count"))
def test_a_row_counts_only_while_sealed_to_an_active_component_of_its_generation(refusal):
    row = refusal["row"]
    counts = pr.generation_row_counts(_generation_vault(refusal["vault"]), row["kind"], row["epoch"],
                                      row["recipient_id"], row["component"])
    assert ("counts" if counts else "does-not-count") == refusal["answer"]


def test_the_count_rows_cover_a_retired_component_and_another_generation():
    answers = {r["name"]: r["answer"] for r in _refusals("count")}
    assert sorted(answers.values()) == ["counts", *["does-not-count"] * 4]
    # A team private-key row of a generation its recipient no longer holds does not count, though sealed to their
    # active component.
    (other,) = [r for r in _refusals("count") if "holds only generation 3" in r["name"]]
    holders = {h["person_id"]: h["generations"] for h in other["vault"]["holders"]}
    assert other["row"]["epoch"] not in holders[other["row"]["recipient_id"]]
    assert other["vault"]["person_components"][0]["status"] == "active"
    retired = [r for r in _refusals("count") if "retired since" in r["name"]]
    assert len(retired) == 2 and all(r["answer"] == "does-not-count" for r in retired)


def test_the_document_states_the_store_rule():
    section = _flat(_doc_section(V3_DOC, "## 10. "))
    assert "never writes a version-3 wrap into a version-2 column, and its version-2 store paths refuse a header " \
        "whose version is not 2" in section


def test_the_wrap_of_an_earlier_epoch_is_reproduced_and_opens_at_its_epoch():
    case = _case("a direct wrap of an earlier epoch")
    key = _keys()[case["recipient_key"]]
    ctx = _wrap_context(case)
    assert ctx.epoch < case["current_epoch"]
    blob = _bytes(case["wrap"])
    derived = v3.derive("direct", key, ctx, _bytes(case["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                            v3.ENC_BYTES])
    assert derived["wrap"] == blob and case["wrap_length"] == len(blob) == 1721
    for name, value in (("info", "info"), ("ss_pq", "ss_pq"), ("ss_t", "ss_t"), ("shared_secret", "shared_secret"),
                        ("aead_key", "key"), ("base_nonce", "base_nonce")):
        assert _bytes(case[name]) == derived[value], name
    assert _bytes(case["context_bytes"]) == v3.context_bytes(v3.WRAPS["direct"], ctx, key.public_key)
    assert _bytes(case["header"]) == blob[:8] == bytes.fromhex("44565a3203010204")
    for second in (False, True):
        assert v3.open_wrap("direct", 0x0204, blob, ctx, key, stored_public_key=key.public_key,
                            second=second) == _bytes(case["plaintext"])


@pytest.mark.parametrize("refusal", _refusals("wrap-epoch"), ids=_ids("wrap-epoch"))
def test_a_wrap_of_an_earlier_epoch_does_not_open_as_another(refusal):
    case = _case(refusal["case"])
    key = _keys()[case["recipient_key"]]
    assert (refusal["answer"], refusal["step"]) == ("WRAP_FAILED", "open")
    for epoch in (refusal["read_as_epoch"], case["context"]["epoch"] - 1):
        for second in (False, True):
            with pytest.raises(v3.Refused) as refused:
                v3.open_wrap("direct", 0x0204, _bytes(case["wrap"]), _wrap_context(case, epoch=epoch), key,
                             second=second)
            assert (refused.value.answer, refused.value.step) == (refusal["answer"], refusal["step"])


# --------------------------------------------------------------------------------------------------------------
# Key proof, 3.6 and 14.2: the lineage tag
# --------------------------------------------------------------------------------------------------------------


def _epoch(holds: dict, team: bytes) -> pr.TeamEpoch:
    v2 = holds["version_2_team_wrap"]
    v3_wrap = holds["version_3_team_wrap"]
    return pr.TeamEpoch(None if v2 is None else _bytes(v2),
                        team if (v3_wrap is True or isinstance(v3_wrap, dict)) else None)


def _lineage_values(case: dict) -> dict:
    return {"vault_id": case["vault_id"], "prev_epoch": case["prev_epoch"],
            "next_team_epoch": case["next_team_epoch"], "next_verifier_pem": _pem(case["next_verifier_point"])}


@pytest.mark.parametrize("name", ["a lineage tag over an epoch wrapped only in version 3",
                                  "a lineage tag over an epoch that keeps its version-2 wrap"])
def test_a_lineage_tag_is_reproduced_and_verifies(name):
    case = _case(name)
    team = case["next_epoch_holds"]["version_3_team_wrap"]
    key = _keys()[team["recipient_key"]]
    ctx = _wrap_context(team)
    blob = _bytes(team["wrap"])
    assert (team["kind"], team["suite"]) == ("team", "0x0213")
    assert (ctx.recipient_generation, ctx.epoch) == (case["next_team_epoch"], case["next_epoch"])
    assert case["next_epoch"] == case["prev_epoch"] + 1
    derived = v3.derive("team", key, ctx, _bytes(team["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                           v3.ENC_BYTES])
    assert derived["wrap"] == blob
    assert v3.open_wrap("team", 0x0213, blob, ctx, key) == _bytes(team["plaintext"])
    assert _bytes(team["plaintext"]) == bytes.fromhex(kp._FIXED["next_dek_hex"])
    classical = v3.p384_private(_bytes(_load(VECTORS)["classical_keys"][0]["p384_scalar"]))
    assert _bytes(case["next_verifier_point"]) == kp.point(kp.public_pem(classical))
    epoch = _epoch(case["next_epoch_holds"], blob)
    bound = pr.lineage_bound_wrap(epoch)
    v2 = case["next_epoch_holds"]["version_2_team_wrap"]
    assert bound == (blob if v2 is None else _bytes(v2))
    assert _bytes(case["bound_wrap_sha256"]) == hashlib.sha256(bound).digest()
    prev_dek = bytes.fromhex(case["prev_dek_hex"])
    tag = base64.b64decode(case["lineage_tag_b64"])
    # Section 3.6's tag, its last field SHA-256 of the bound wrap: the whole 0x0213 blob, header first, when the
    # epoch has no version-2 wrap (14.2).
    assert tag == kp.lineage_tag(prev_dek, vault_id=case["vault_id"], prev_epoch=case["prev_epoch"],
                                 mode="hierarchical", next_team_epoch=case["next_team_epoch"],
                                 next_verifier_pem=_pem(case["next_verifier_point"]), next_dek_check=None,
                                 next_team_wrap_b64=base64.b64encode(bound).decode())
    assert pr.verify_hierarchical_lineage_tag(tag, prev_dek, next_epoch=epoch, **_lineage_values(case))
    assert not pr.verify_hierarchical_lineage_tag(tag, bytes(32), next_epoch=epoch, **_lineage_values(case))


@pytest.mark.parametrize("refusal", _refusals("lineage"), ids=_ids("lineage"))
def test_a_lineage_tag_over_the_wrong_wrap_does_not_verify(refusal):
    case = _case(refusal["case"])
    blob = _bytes(case["next_epoch_holds"]["version_3_team_wrap"]["wrap"])
    epoch = _epoch(refusal["next_epoch_holds"], blob)
    tag = base64.b64decode(refusal["lineage_tag_b64"])
    request = refusal["request_team_wrap"]
    prev_dek = bytes.fromhex(case["prev_dek_hex"])
    ok = pr.verify_hierarchical_lineage_tag(tag, prev_dek, next_epoch=epoch,
                                            request_team_wrap=None if request is None else _bytes(request),
                                            **_lineage_values(case))
    assert (ok, refusal["answer"]) == (False, "does-not-verify")
    # The tag was made over the wrap it names, so it is a real tag over the wrong wrap, not a damaged one.
    candidates = {hashlib.sha256(b).digest(): b for b in (blob, _bytes(_load(REFUSALS)["version_2_team_wrap"]))}
    bound = candidates[_bytes(refusal["tag_over_sha256"])]
    assert tag == pr.hierarchical_lineage_tag(prev_dek, bound_wrap=bound, **_lineage_values(case))


def test_the_version_2_wrap_of_the_refusals_is_a_committed_team_data_key_wrap():
    doc = json.loads((CRYPTO / "team-wrap-v2" / "team-dek-v2-epoch-1.json").read_text(encoding="utf-8"))
    wrap = _bytes(_load(REFUSALS)["version_2_team_wrap"])
    assert wrap == base64.b64decode(doc["expected"]["wrapped_dek_b64"])
    assert (wrap[:6], len(wrap)) == (b"DVZ2\x02\x02", 68)
    assert _bytes(_case("a lineage tag over an epoch that keeps its version-2 wrap")["next_epoch_holds"]
                  ["version_2_team_wrap"]) == wrap


def _rotation_rows(case: dict) -> list:
    """The 0x0213 rows of the rotation case as the server serves them: base64, the parts joined in order."""
    return [pr.TeamWrapRow(r["epoch"], r["generation"], int(r["suite"], 16), "".join(r["blob_b64"]))
            for r in case["team_rows"]]


def _rotation_values(case: dict, next_team_epoch=None) -> dict:
    return {"vault_id": case["vault_id"], "prev_epoch": case["prev_epoch"],
            "next_team_epoch": case["next_team_epoch"] if next_team_epoch is None else next_team_epoch,
            "next_verifier_pem": _pem(case["next_verifier_point"])}


def _rotation_v2(case: dict) -> dict:
    return {w["epoch"]: _bytes(w["wrap"]) for w in case["version_2_team_wraps"]}


def test_a_version_3_only_rotation_binds_the_decoded_row_of_the_new_epoch_at_the_new_generation():
    """The rotation from epoch 4 (team generation 2) into epoch 5, which starts generation 3 and has no version-2
    team data-key wrap: the tag's last field is SHA-256 of the base64-decoded bytes of the 0x0213 row of epoch 5 at
    generation 3, header first; the tag verifies under the data key of epoch 4 and not under another."""
    case = _case("a lineage tag over the 0x0213 row of a version-3-only rotation")
    assert (case["prev_epoch"] + 1, case["next_epoch"], case["next_team_epoch"]) == (5, 5, 3)
    new = case["new_epoch_wrap"]
    key, ctx, blob = _keys()[new["recipient_key"]], _wrap_context(new), _bytes(new["wrap"])
    assert (new["suite"], ctx.epoch, ctx.recipient_generation) == ("0x0213", 5, 3)
    assert v3.derive("team", key, ctx, _bytes(new["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                       v3.ENC_BYTES])["wrap"] == blob
    assert v3.open_wrap("team", 0x0213, blob, ctx, key) == _bytes(new["plaintext"])
    classical = [k for k in _load(VECTORS)["classical_keys"] if k["name"] == case["classical_team_key"]]
    assert _bytes(case["next_verifier_point"]) == kp.point(kp.public_pem(v3.p384_private(
        _bytes(classical[0]["p384_scalar"]))))
    # The data key of epoch 4 is the plaintext of the lineage cases' team data-key wrap of epoch 4.
    previous = _case("a lineage tag over an epoch wrapped only in version 3")["next_epoch_holds"]["version_3_team_wrap"]
    assert previous["context"]["epoch"] == case["prev_epoch"]
    assert bytes.fromhex(case["prev_dek_hex"]) == _bytes(previous["plaintext"])
    rows = _rotation_rows(case)
    assert [(r.epoch, r.generation) for r in rows] == [(4, 2), (5, 3)]
    assert base64.b64decode(rows[0].blob_b64) == _bytes(previous["wrap"])
    assert base64.b64decode(rows[1].blob_b64, validate=True) == blob
    assert case["next_epoch"] not in _rotation_v2(case) and case["prev_epoch"] in _rotation_v2(case)
    bound = pr.rotation_team_wrap(rows, next_epoch=5, next_generation=3)
    assert bound == blob and _bytes(case["bound_wrap_sha256"]) == hashlib.sha256(blob).digest()
    prev_dek = bytes.fromhex(case["prev_dek_hex"])
    tag = base64.b64decode(case["lineage_tag_b64"])
    assert tag == kp.lineage_tag(prev_dek, vault_id=case["vault_id"], prev_epoch=4, mode="hierarchical",
                                 next_team_epoch=3, next_verifier_pem=_pem(case["next_verifier_point"]),
                                 next_dek_check=None, next_team_wrap_b64="".join(case["team_rows"][1]["blob_b64"]))
    assert pr.verify_rotation_lineage_tag(tag, prev_dek, rows=rows, v2_team_wraps=_rotation_v2(case),
                                          **_rotation_values(case))
    assert not pr.verify_rotation_lineage_tag(tag, bytes(32), rows=rows, v2_team_wraps=_rotation_v2(case),
                                              **_rotation_values(case))


def test_the_rotation_wrap_is_one_row_of_the_new_epoch_at_the_new_generation():
    case = _case("a lineage tag over the 0x0213 row of a version-3-only rotation")
    rows = _rotation_rows(case)
    for epoch, generation in ((5, 2), (4, 3), (6, 3)):
        with pytest.raises(ValueError):
            pr.rotation_team_wrap(rows, next_epoch=epoch, next_generation=generation)
    with pytest.raises(ValueError):
        pr.rotation_team_wrap(rows + [rows[1]], next_epoch=5, next_generation=3)
    other_suite = pr.TeamWrapRow(5, 3, 0x0212, rows[1].blob_b64)
    with pytest.raises(ValueError):
        pr.rotation_team_wrap([rows[0], other_suite], next_epoch=5, next_generation=3)
    v2_blob = base64.b64encode(_bytes(_load(REFUSALS)["version_2_team_wrap"])).decode("ascii")
    with pytest.raises(ValueError):
        pr.rotation_team_wrap([pr.TeamWrapRow(5, 3, 0x0213, v2_blob)], next_epoch=5, next_generation=3)
    # With a version-2 wrap at the new epoch the tag binds that wrap instead (14.2), so this tag does not verify.
    tag = base64.b64decode(case["lineage_tag_b64"])
    v2 = {**_rotation_v2(case), 5: _bytes(_load(REFUSALS)["version_2_team_wrap"])}
    assert not pr.verify_rotation_lineage_tag(tag, bytes.fromhex(case["prev_dek_hex"]), rows=rows, v2_team_wraps=v2,
                                              **_rotation_values(case))


@pytest.mark.parametrize("refusal", _refusals("lineage-rotation"), ids=_ids("lineage-rotation"))
def test_a_rotation_tag_over_anything_but_the_new_rows_bytes_does_not_verify(refusal):
    case = _case(refusal["case"])
    rows = _rotation_rows(case)
    prev_dek = bytes.fromhex(case["prev_dek_hex"])
    tag = base64.b64decode(refusal["lineage_tag_b64"])
    values = _rotation_values(case, refusal["next_team_epoch"])
    ok = pr.verify_rotation_lineage_tag(tag, prev_dek, rows=rows, v2_team_wraps=_rotation_v2(case), **values)
    assert (ok, refusal["answer"]) == (False, "does-not-verify")
    # A real tag over what it names: the decoded bytes of a row, or the base64 text of the new epoch's row.
    candidates = {"the row of the previous epoch": base64.b64decode(rows[0].blob_b64),
                  "the row of the new epoch": base64.b64decode(rows[1].blob_b64),
                  "the base64 text of the row of the new epoch": rows[1].blob_b64.encode("ascii")}
    bound = candidates[refusal["tag_over"]]
    assert _bytes(refusal["tag_over_sha256"]) == hashlib.sha256(bound).digest()
    assert tag == pr.hierarchical_lineage_tag(prev_dek, bound_wrap=bound, **values)


def test_the_rotation_refusals_are_the_three_ways_to_bind_another_wrap():
    over = {r["tag_over"]: r["next_team_epoch"] for r in _refusals("lineage-rotation")}
    assert over == {"the base64 text of the row of the new epoch": 3, "the row of the previous epoch": 3,
                    "the row of the new epoch": 2}


def test_the_document_says_the_epoch_decides_which_wrap_the_tag_binds():
    section = _flat(_doc_section(KEY_PROOF_DOC, "### 14.2 "))
    assert "the last field of §3.6's `msg` is SHA-256 of the whole `0x0213` wrap of epoch *p* + 1" in section
    assert "decided by the epoch, never by the request" in section


# --------------------------------------------------------------------------------------------------------------
# v3, 10.1 and 16.1: failure reports, name-index rows, link tokens, the rows that count, and retirement
# --------------------------------------------------------------------------------------------------------------

FAILURE = "an account statement: a failure report of a row whose generation keeps its version-2 form"
PROTECTED = "an account statement: a report once no version-2 value of the team key is left"
INDEX_WRITE = "a wrap write: a name-index row to a member who holds the name-index key"
INDEX_REPORT = "an account statement: a report of a name-index row"
LINK_WRAP = "an account statement: a link token's wrap, sealed to its owner's active component"
LINK_REPORT = "an account statement: the owner's report of a link token's wrap"


def _rows_of(case: dict) -> list:
    return json.loads(_bytes(case["body"]))["rows"]


def test_a_failure_report_has_the_rows_of_a_verification_report():
    """A failure report names the vault and, per row, its id, epoch and the SHA-256 of the stored wrap, under the
    same rules for who may report; it is refused on a verified row, a second time by the same person, past the
    limit of open reports, and has no effect once no version-2 form of the row's generation is left."""
    case = _case(FAILURE)
    value = json.loads(_bytes(case["body"]))
    assert list(value) == ["statement", "vault_id", "rows"] and value["statement"] == "failed"
    stored = {r["row_id"]: r for r in case["vault"]["rows"]}
    for row in value["rows"]:
        assert row["wrap_sha256"] == "".join(stored[row["row_id"]]["wrap_sha256"])
        assert stored[row["row_id"]]["recipient_id"] == case["account"]["person_id"]
    answers = {r["name"]: r["answer"] for r in PROOF_REFUSALS if r["case"] == FAILURE}
    assert answers == {
        "a failure report once no version-2 value of the row's generation is left": "failure-recorded-no-effect",
        "a failure report of a verified row": "row-verified",
        "a second failure report by the same person on a row they reported failed": "failure-report-open",
        "a failure report by a person who has their limit of open failure reports": "failure-report-limit",
        "a failure report by a person who no longer holds the row's generation": "not-reportable",
        "a failure report of a row of another vault": "not-reportable",
        "a failure report by a person who holds no key of the vault, naming other bytes for a row": "not-reportable",
        "a failure report by a person who holds no key of the vault, of a row as it is stored": "not-reportable",
        "a failure report by a person who holds no key of the vault, of a row the vault does not hold":
            "not-reportable",
        "a failure report that names another epoch for a row": "row-changed",
        "a failure report naming its vault with a row of a second vault": "no-such-row",
        "a verification report naming its vault with one of its rows and a row of a second vault": "no-such-row",
    }
    limit = _proof_refusal("a failure report by a person who has their limit of open failure reports")
    assert set(limit) - {"name", "kind", "case", "route", "header", "answer"} == {"account"}
    assert pr.OPEN_FAILURE_REPORTS == 50 and limit["account"] == {**case["account"], "open_failure_reports": 50}
    # The limit in one vault, as a parameter: the reporter's open reports on the vault's other rows count.
    vault = _proof_vault(case["vault"])
    account = _proof_account(case["account"])
    other = [r for r in vault.rows.values() if r.row_id != value["rows"][0]["row_id"]][0]
    held = {**vault.rows, other.row_id: _reported(vault, other, failed_by=frozenset({account.person_id}))}
    for limit_value, answer in ((1, "failure-report-limit"), (2, "accepted")):
        assert pr.statement_decision(account, {vault.vault_id: replace(vault, rows=held)}, _bytes(case["body"]),
                                     limit=limit_value) == answer
    # Overall, the reporter's open reports elsewhere count, and reaching the limit exactly is still allowed.
    at_limit = pr.OPEN_FAILURE_REPORTS - len(value["rows"])
    for open_reports, answer in ((at_limit, "accepted"), (at_limit + 1, "failure-report-limit")):
        assert pr.statement_decision(replace(account, open_failure_reports=open_reports), {vault.vault_id: vault},
                                     _bytes(case["body"])) == answer
    # A verification report of a row with an open failure report is refused until the row is written again; with
    # none open it is accepted.
    verified = pr.statement_body("verified", vault_id=value["vault_id"], rows=value["rows"])
    assert pr.statement_decision(account, {vault.vault_id: vault}, verified) == "accepted"
    target = vault.rows[value["rows"][0]["row_id"]]
    opened = {**vault.rows, target.row_id: _reported(vault, target, failed_by=frozenset({account.person_id}))}
    assert pr.statement_decision(account, {vault.vault_id: replace(vault, rows=opened)}, verified) == \
        "failure-report-open-on-row"


def test_a_report_of_the_bytes_sent_where_the_server_stored_others_is_refused():
    """The browser's hash of what it sent is not a check of what the server stored: the row is refused as changed,
    and against the stored wrap's hash the same report is accepted."""
    refusal = _proof_refusal("a report naming the hash of the bytes the browser sent, where the server stored other "
                             "bytes")
    base = _case(refusal["case"])
    sent, named = _rows_of(refusal), _rows_of(base)
    assert [(r["row_id"], r["epoch"]) for r in sent] == [(r["row_id"], r["epoch"]) for r in named]
    stored = {r["row_id"]: "".join(r["wrap_sha256"]) for r in base["vault"]["rows"]}
    assert all(r["wrap_sha256"] != stored[r["row_id"]] for r in sent)
    assert refusal["answer"] == "row-changed"
    assert not any(r.verified for r in _proof_vault(base["vault"]).rows.values())


def test_a_rewrite_settles_a_failure_report_and_needs_a_new_verification():
    opened, rewritten, verified = (_retirement(n) for n in (
        "a vault with an open failure report on a row", "the same vault after a manager wrote that row again",
        "the same vault after a holder who did not write it verified the new row"))
    before = {r["row_id"]: r for r in opened["vault"]["rows"]}
    after = {r["row_id"]: r for r in rewritten["vault"]["rows"]}
    (row_id,) = [i for i in before if before[i] != after[i]]
    vault = _proof_vault(opened["vault"])
    old, new = vault.rows[row_id], _stored_row(after[row_id])
    assert replace(old, holdings=frozenset()) == _stored_row(before[row_id])
    assert old.failed_by and not old.verified and pr.open_reporters(vault, old) == old.failed_by
    assert pr.rewrite_row(vault, old, new.created_by, new.wrap_sha256) == new
    assert not new.failed_by and not new.verified and new.wrap_sha256 != old.wrap_sha256
    # The row is the new writer's: another manager's rewrite records them.
    assert pr.rewrite_row(vault, old, _member(), new.wrap_sha256).created_by == _member() != old.created_by
    assert {r["row_id"]: r for r in verified["vault"]["rows"]}[row_id] == {**after[row_id], "verified_by": _member()}
    # A row that counts is never written again, by anyone; one with no failure report open is not either.
    with pytest.raises(ValueError, match="verified-row-kept"):
        pr.rewrite_row(vault, replace(new, verified=True, verified_by=_member()), new.created_by, new.wrap_sha256)
    with pytest.raises(ValueError, match="another-recipients-row-kept"):
        pr.rewrite_row(vault, new, new.created_by, new.wrap_sha256)
    # A rewrite clears every report but a closed one, which stays with the bytes it named.
    closed = replace(old, recorded_by=frozenset({"someone"}), closed=frozenset({("someone", old.wrap_sha256)}))
    again = pr.rewrite_row(vault, closed, new.created_by, new.wrap_sha256)
    assert (again.failed_by, again.recorded_by, again.closed) == (frozenset(), frozenset(), closed.closed)


def _member() -> str:
    return _case(FAILURE)["account"]["person_id"]


def _reported(vault, stored, **state):
    """``stored`` with the state given, its failure reports as made in ``vault``: each records the holding its
    reporter has there (``pr.report_holding``), as ``pr.record_failure`` does."""
    row = replace(stored, **state)
    return pr.with_report_holdings(replace(vault, rows={stored.row_id: row})).rows[stored.row_id]


def _keeps_a_version_2_form(vault: dict) -> bool:
    """Whether a vault as a vector gives it still keeps a version-2 form of one of the four kinds of v3 section 16:
    a direct epoch, a team key or team data-key epoch, or a name-index version."""
    return any(vault.get(k) for k in ("version_2_epochs", "version_2_team_keys", "version_2_team_epochs",
                                      "version_2_index"))


def _retirement(name: str) -> dict:
    (entry,) = [r for r in _refusals("retirement") if r["name"] == name]
    return entry


@pytest.mark.parametrize("entry", _refusals("second-holder"), ids=_ids("second-holder"))
def test_a_row_counts_as_verified_by_the_second_holder_rule(entry):
    vault = _proof_vault(entry["vault"])
    counts = pr.counts_as_verified(vault, vault.rows[entry["row_id"]])
    assert ("counts" if counts else "does-not-count") == entry["answer"]


@pytest.mark.parametrize("entry", _refusals("components"), ids=_ids("components"))
def test_a_generations_components_are_confirmed_by_a_holder_other_than_their_writer(entry):
    confirmed = pr.components_confirmed(_proof_vault(entry["vault"]), entry["generation"])
    assert ("confirmed" if confirmed else "not-confirmed") == entry["answer"]


@pytest.mark.parametrize("entry", _refusals("retirement"), ids=_ids("retirement"))
def test_retirement_is_refused_while_a_row_has_an_open_failure_report_or_does_not_count(entry):
    assert entry["answer"] in pr.RETIREMENT_ANSWERS
    assert pr.retirement_decision(_proof_vault(entry["vault"])) == entry["answer"]


def test_the_second_holder_vectors_are_the_rule_of_section_10_1():
    """The writer of each row and of both generations' components is the manager; a team data-key row verified by
    its writer counts only when they alone hold its generation, and a deleted verifier's report counts for nothing."""
    member = _member()
    direct = {"a direct vault whose every member has a counted row of each epoch that keeps a version-2 form",
              "the same direct vault without the person's row of epoch 3"}
    assert direct <= {e["name"] for e in _refusals("retirement")}
    for entry in [*_refusals("second-holder"), *_refusals("components"), *_refusals("retirement")]:
        vault = entry["vault"]
        if entry["name"] in direct:
            assert vault["mode"] == "direct" and "component_writers" not in vault
            assert all(r["kind"] == "direct" for r in vault["rows"])
            continue
        writers = {w["generation"]: w["person_id"] for w in vault["component_writers"]}
        assert writers == {2: vault["managers"][0], 3: vault["managers"][0]}
        assert all(r["created_by"] == vault["managers"][0] for r in vault["rows"])
    by_name = {e["name"]: e for e in _refusals("second-holder")}
    alone = by_name["a team data-key row verified by its writer, now the only holder of its generation"]
    shared = by_name["a team data-key row verified only by its writer, while another person holds its generation"]
    for entry, answer in ((alone, "counts"), (shared, "does-not-count")):
        (row,) = [r for r in entry["vault"]["rows"] if r["row_id"] == entry["row_id"]]
        assert row["verified_by"] == row["created_by"] and entry["answer"] == answer
        holders = [h["person_id"] for h in entry["vault"]["holders"] if 2 in h["generations"]]
        assert (holders == [row["created_by"]]) is (answer == "counts")
    deleted = by_name["a team data-key row whose verifier's account was deleted"]
    (row,) = [r for r in deleted["vault"]["rows"] if r["row_id"] == deleted["row_id"]]
    assert "verified_by" in row and row["verified_by"] is None
    assert member in {h["person_id"] for h in deleted["vault"]["holders"]}
    # A row that is not served counts for nothing, though its verifier still holds its generation: here the hybrid
    # component it is sealed to is no longer active.
    counted = by_name["a team data-key row verified by a holder of its generation who did not write it"]
    vault = _proof_vault(counted["vault"])
    stored = vault.rows[counted["row_id"]]
    assert counted["answer"] == "counts" and pr.counts_as_verified(vault, stored) is True
    gone = replace(vault, keys=replace(vault.keys, team_components={**vault.keys.team_components,
                                                                    stored.component: "retired"}))
    assert pr.served(gone, stored) is False and pr.holds_row_key(gone, stored.verified_by, stored) is True
    assert pr.verification_counts(gone, stored) is False and pr.counts_as_verified(gone, stored) is False


@pytest.mark.parametrize("name", ["an account statement: a report of a direct row given by an earlier-files grant",
                                  INDEX_REPORT])
def test_a_direct_or_name_index_row_counts_only_when_its_recipient_verified_it(name):
    """A ``direct`` or name-index row counts at retirement when its recipient verified it, and not when another
    person did, nor once a failure report on it is open."""
    case = _case(name)
    vault = _proof_vault(case["vault"])
    stored = vault.rows[_rows_of(case)[0]["row_id"]]
    recipient = stored.recipient_id
    assert recipient == case["account"]["person_id"]
    other = next(p for p in (_member(), "someone else") if p != recipient)
    assert pr.counts_as_verified(vault, replace(stored, verified=True, verified_by=recipient)) is True
    assert pr.counts_as_verified(vault, replace(stored, verified=True, verified_by=other)) is False
    assert pr.counts_as_verified(vault, _reported(vault, stored, verified=True, verified_by=recipient,
                                                  failed_by=frozenset({recipient}))) is False
    # Only the recipient holds a direct or name-index row's key, so another person's report on it has lapsed.
    assert pr.counts_as_verified(vault, _reported(vault, stored, verified=True, verified_by=recipient,
                                                  failed_by=frozenset({other}))) is True
    # So too when the other person holds the same epoch or name-index version: the row is sealed to the recipient's
    # own component, and only its recipient holds its key.
    if stored.kind == "index":
        shared = replace(vault, index_holders={**vault.index_holders, other: frozenset({stored.epoch})})
    else:
        shared = replace(vault, members={**vault.members, other: frozenset({stored.epoch})})
    assert pr.holds_row_key(shared, recipient, stored) is True and pr.holds_row_key(shared, other, stored) is False
    assert pr.counts_as_verified(shared, replace(stored, verified=True, verified_by=other)) is False
    assert pr.counts_as_verified(shared, _reported(shared, stored, verified=True, verified_by=recipient,
                                                   failed_by=frozenset({other}))) is True
    # A failure report sets failed_at while the epoch or name-index version keeps a version-2 form, and after that
    # changes nothing.
    account = _proof_account(case["account"])
    failed = pr.statement_body("failed", vault_id=vault.vault_id, rows=_rows_of(case)[:1])
    field = "version_2_index" if stored.kind == "index" else "version_2_epochs"
    assert getattr(vault, field) == frozenset()
    assert pr.statement_decision(account, {vault.vault_id: vault}, failed) == "failure-recorded-no-effect"
    kept = replace(vault, **{field: frozenset({stored.epoch})})
    assert pr.statement_decision(account, {vault.vault_id: kept}, failed) == "accepted"


def test_a_report_once_no_version_2_value_is_left_is_not_compared_with_one():
    """While a generation keeps its version-2 value its classical component is compared with it; once none is left
    the report is not refused for a classical component, which the rows are checked against in the browser."""
    case = _case(PROTECTED)
    assert case["vault"]["version_2_team_keys"] == []
    account, body = _proof_account(case["account"]), _bytes(case["body"])
    vault = _proof_vault(case["vault"])
    # Generation 2's classical component replaced by generation 3's key.
    wrong = replace(vault, classical_components={**vault.classical_components, 2: vault.classical_components[3]})
    assert pr.statement_decision(account, {vault.vault_id: wrong}, body) == "accepted"
    own = _case("an account statement: a member's report of rows sealed to their own component")
    kept = replace(wrong, version_2_team_keys=_classical_points(own["vault"]["version_2_team_keys"]))
    assert pr.statement_decision(account, {vault.vault_id: kept}, body) == "classical-key-not-confirmed"


def test_a_name_index_row_is_written_and_reported_by_its_own_rules():
    """A name-index row (0x0232, epoch = the name-index key version) is stored only when the writer holds that
    version and so does its recipient, in either vault mode; a Team vault takes no direct row and a direct vault no
    team row."""
    write, report = _case(INDEX_WRITE), _case(INDEX_REPORT)
    (entry,) = write["wraps"]
    key, ctx, blob = _keys()[entry["recipient_key"]], _wrap_context(entry), _bytes(entry["wrap"])
    assert (entry["kind"], entry["suite"], ctx.subject_type, ctx.recipient_type) == ("index", "0x0232", "vault", "user")
    derived = v3.derive("index", key, ctx, _bytes(entry["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                         v3.ENC_BYTES])
    assert derived["wrap"] == blob
    assert v3.open_wrap("index", 0x0232, blob, ctx, key) == _bytes(entry["plaintext"])
    (row,) = json.loads(_bytes(write["body"]))["rows"]
    assert (row["kind"], row["epoch"], row["recipient_id"]) == ("index", ctx.epoch, ctx.recipient_id)
    holders = {h["person_id"]: h["versions"] for h in write["vault"]["index_holders"]}
    assert ctx.epoch in holders[write["account"]["person_id"]] and ctx.epoch in holders[row["recipient_id"]]
    (reported,) = _rows_of(report)
    assert reported["row_id"] == row["row_id"] and reported["wrap_sha256"] == hashlib.sha256(blob).hexdigest()
    # The hierarchical vault takes the same row under its own rules, and neither mode takes the other's kinds.
    backfill = _case("a wrap write: the generation back-fill")
    team = _proof_vault(backfill["vault"])
    writer, member = backfill["account"]["person_id"], _member()
    index_row = {**row, "recipient_id": member, "component": backfill["vault"]["person_components"][0][
        "component_id"]}
    body = pr.wrap_write_body(team.vault_id, [{**index_row, "blob": blob}])
    for holders_value, answer in (({writer: frozenset({2}), member: frozenset({2})}, "accepted"),
                                  ({writer: frozenset({2})}, "recipient-does-not-hold"),
                                  ({member: frozenset({2})}, "writer-not-holder")):
        assert pr.write_decision(replace(team, index_holders=holders_value), writer, body) == answer
    # The store rule itself, for a writer the route's manager check has not already refused.
    both = {writer: frozenset({2}), member: frozenset({2})}
    for managers, answer in (((writer,), "accepted"), ((), "writer-not-holder")):
        assert pr.index_store_decision(writer, managers, both, team.keys.person_components, frozenset(), index_row,
                                       blob) == answer
    direct_row = {**index_row, "kind": "direct"}
    assert pr.write_decision(replace(team, index_holders={writer: frozenset({2}), member: frozenset({2})}), writer,
                             pr.wrap_write_body(team.vault_id, [{**direct_row, "blob": blob}])) == "malformed"
    direct = _proof_vault(write["vault"])
    team_row = {**row, "kind": "team"}
    assert pr.write_decision(direct, writer, pr.wrap_write_body(direct.vault_id, [{**team_row, "blob": blob}])) == \
        "malformed"


def test_a_link_token_wrap_is_the_owners_and_its_report_names_the_stored_wrap():
    """The link-wrap statement carries a 0x0242 wrap sealed to the owner's active component (link kind ``file-link``,
    the wrap's subject type in the same word, epoch 0); the report names the SHA-256 of the wrap the server stores. The
    server cannot see which key a blob is sealed to: a wrap sealed to the owner's retired component is accepted,
    and the owner's read-back with their active component refuses it, so no report follows."""
    case, report = _case(LINK_WRAP), _case(LINK_REPORT)
    value = json.loads(_bytes(case["body"]))
    assert list(value) == ["statement", "link_id", "link_kind", "blob"] and value["link_kind"] == "file-link"
    (entry,) = case["wraps"]
    key, ctx, blob = _keys()[entry["recipient_key"]], _wrap_context(entry), _bytes(entry["wrap"])
    assert base64.b64decode(value["blob"]) == blob
    assert (entry["kind"], entry["suite"], ctx.subject_type, ctx.subject_id, ctx.epoch) == \
        ("linktoken", "0x0242", value["link_kind"], value["link_id"], 0)
    assert ctx.recipient_id == case["account"]["person_id"] == case["links"][0]["owner"]
    owners = {c["component_id"]: c for c in _load(REFUSALS)["components"]}
    (active,) = [c["component_id"] for c in case["account"]["components"] if c["status"] == "active"]
    assert entry["recipient_key"] == owners[active]["key"] and ctx.recipient_generation == owners[active]["generation"]
    derived = v3.derive("linktoken", key, ctx, _bytes(entry["plaintext"]), blob[v3.HEADER_BYTES:v3.HEADER_BYTES +
                                                                             v3.ENC_BYTES])
    assert derived["wrap"] == blob and v3.open_wrap("linktoken", 0x0242, blob, ctx, key) == _bytes(entry["plaintext"])
    assert json.loads(_bytes(report["body"])) == {"statement": "verified-link", "link_id": value["link_id"],
                                                  "wrap_sha256": hashlib.sha256(blob).hexdigest()}
    assert _bytes(report["links"][0]["wrap_sha256"]) == hashlib.sha256(blob).digest()
    (opened,) = _refusals("link-open")
    other = _bytes(opened["wrap"])
    assert (opened["case"], opened["opened_with"], opened["answer"], opened["step"]) == (LINK_WRAP, active,
                                                                                           "WRAP_FAILED", "open")
    sealed = owners[opened["sealed_to"]]
    assert sealed["person_id"] == ctx.recipient_id and opened["sealed_to"] != active
    with pytest.raises(v3.Refused) as refused:
        v3.open_wrap("linktoken", 0x0242, other, ctx, key, stored_public_key=key.public_key)
    assert (refused.value.answer, refused.value.step) == ("WRAP_FAILED", "open")
    retired_ctx = _wrap_context(entry, recipient_generation=sealed["generation"])
    assert v3.open_wrap("linktoken", 0x0242, other, retired_ctx, _keys()[sealed["key"]]) == _bytes(entry["plaintext"])
    body = pr.statement_body("link-wrap", link_id=value["link_id"], link_kind="file-link", blob=other)
    assert pr.link_statement_decision(_proof_account(case["account"]), _links(case["links"]), json.loads(body)) == \
        "accepted"


@pytest.mark.parametrize("entry", _refusals("registration-body"), ids=_ids("registration-body"))
def test_the_registration_body_names_the_stored_envelope(entry):
    assert entry["case"] == "the identity proof of operation 0x07"
    assert entry["answer"] in pr.REGISTRATION_ANSWERS and entry["answer"] != "accepted"
    assert pr.registration_body_decision(_bytes(entry["body"]), _bytes(entry["stored_envelope_sha256"])) == \
        entry["answer"]


def _code_block(section: str, starts: str) -> str:
    """The first fenced block of a section whose first line begins with ``starts``, flattened."""
    for block in re.findall(r"```\n(.*?)```", section, re.S):
        if block.lstrip().startswith(starts):
            return _flat(block)
    raise AssertionError(starts)


def _keys_of(template: str) -> list:
    """The keys a body or a template names, each once, in the order they first appear."""
    return list(dict.fromkeys(re.findall(r'"(\w+)":', template)))


def test_the_key_proof_document_gives_the_bodies_the_vectors_hold():
    """The bodies of 14.1 and 14.3 as the document writes them, and their keys in the order the vectors use."""
    possession = _doc_section(KEY_PROOF_DOC, "### 14.1 ")
    body = _code_block(possession, '{"component_id"')
    assert body == '{"component_id":<uuid>,"challenge_id":<uuid>,"answer":<base64 of 48 bytes>, ' \
                   '"envelope_sha256":<64 lowercase hex>}'
    assert _keys_of(body) == list(json.loads(_bytes(_case("the identity proof of operation 0x07")["body"])))
    for text in ("The body of the proof of possession is compact JSON, with these keys in this order and no others, "
                 "under the rules of 14.3 for keys:",
                 "the server checks the identity MAC first, then the answer and the envelope hash (v3 design, section "
                 "5.4, step 4); any of them failing leaves the component `pending-pop`."):
        assert text in _flat(possession), text
    statement = _doc_section(KEY_PROOF_DOC, "### 14.3 ")
    bodies = _code_block(statement, "kit acknowledgement")
    lines = {
        "kit-acknowledged": 'kit acknowledgement {"statement":"kit-acknowledged","component_ids":[<uuid>, ...]}',
        "web-only": 'early choice {"statement":"web-only"}',
        "verified": 'verification report {"statement":"verified","vault_id":<uuid>, "rows":[{"row_id":<uuid>,'
                    '"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}',
        "failed": 'failure report {"statement":"failed","vault_id":<uuid>, "rows":[{"row_id":<uuid>,'
                  '"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}',
        "failure-closed": 'failure close {"statement":"failure-closed","vault_id":<uuid>,"reporter_id":<uuid>, '
                          '"rows":[{"row_id":<uuid>,"epoch":<int>,"wrap_sha256":<64 lowercase hex>}, ...]}',
        "link-wrap": 'link token wrap {"statement":"link-wrap","link_id":<uuid>, '
                     '"link_kind":"note-link"|"file-link"|"upload-link","blob":<base64>}',
        "verified-link": 'link token report {"statement":"verified-link","link_id":<uuid>,"wrap_sha256":<64 '
                         'lowercase hex>}',
    }
    assert bodies == " ".join(lines.values())
    cases = {c["statement"]: c for c in reversed(_load(VECTORS)["cases"]) if c["kind"] == "account-statement"}
    assert set(cases) == set(lines)
    for name, line in lines.items():
        value = json.loads(_bytes(cases[name]["body"]))
        assert _keys_of(line) == [k for k in _keys_of(json.dumps(value))], name
    kinds = re.search(r'"link_kind":((?:"[\w-]+"\|)*"[\w-]+")', bodies).group(1)
    assert re.findall(r'"([\w-]+)"', kinds) == ["note-link", "file-link", "upload-link"]
    assert list(pr.LINK_KINDS) == ["note-link", "file-link", "upload-link"]
    # One set of words: the link kinds are the subject types of field 3 (v3 design, 5.2) that the table's check takes.
    models = (Path(__file__).resolve().parents[1] / "app" / "core" / "models.py").read_text(encoding="utf-8")
    check = re.search(r'CheckConstraint\("subject_type IN \(([^)]*)\)"', models).group(1)
    assert re.findall(r"'([\w-]+)'", check) == ["vault", *pr.LINK_KINDS]
    assert sorted(v3.SUBJECT_TYPES) == sorted(["vault", *pr.LINK_KINDS])
    flat = _flat(statement)
    for text in ("The bodies are compact JSON, with the keys in this order and no others; an extra or repeated "
                 "key, an empty list or a repeated id is refused as malformed. Every id is a lowercase UUID, "
                 "written as such. The server reads the body as signed: it parses the bytes strictly, writes "
                 "the value again as compact JSON (no whitespace, the keys in the order of its form, no escape "
                 "that is not needed) and compares the result with the bytes received. Any difference is "
                 "malformed, and nothing is consumed: the check comes before the challenge is looked up, so a "
                 "body in another spelling, with spaces, another key order, an escaped letter or an id in upper"
                 " case, is never accepted and spends no challenge, though its MAC is over exactly those bytes:",
                 "A `link-wrap` is accepted only from the link's owner and only sealed to the owner's own `active` "
                 "component; its link and kind must match a link that person owns.",
                 "A failure report has the row binding and the rules for who may report of a verification report.",
                 "The server accepts a verification or failure report under this operation only for rows sealed to "
                 "the caller's own `active` component (for a name-index row, while the caller has an active "
                 "name-index row), and for `0x0213` team data-key rows of a generation at which the caller holds an "
                 "active team private-key row.",
                 "The `wrap_sha256` a report gives is of the bytes the reporter read back from the server in a later "
                 "request, never of what their browser still holds from writing the row; the server compares it "
                 "with the stored row."):
        assert text in flat, text
    write = _flat(_doc_section(KEY_PROOF_DOC, "### 14.4 "))
    for text in ("A row's `kind` is one of `direct`, `team`, `teampriv` and `index`.",
                 "A vault not in Team mode takes no components and only `direct` and `index` rows; a vault in Team "
                 "mode takes `team`, `teampriv` and `index` rows.",
                 "An `index` row is stored only when the writer holds the name-index key (an active name-index row "
                 "of their own) and the recipient has an active name-index row."):
        assert text in write, text
    assert (pr.DIRECT_ROW_KINDS, pr.HIERARCHICAL_ROW_KINDS) == (("direct", "index"), ("team", "teampriv", "index"))


def test_the_v3_document_states_the_rules_the_reference_models():
    """Failure reports and the bytes a check counts on (10.1), retirement's open failure reports (16.1), the proof
    the remove step carries (16.2), CRYPTO_REWRAP in both directions (10, and the rewrap design's section 5), one
    pending component per key type (3.1) and the answer of the proof of possession (5.4)."""
    flat = {p: _flat(_doc_section(V3_DOC, p)) for p in ("### 3.1 ", "### 5.4 ", "## 10. ", "### 10.1 ", "### 16.1 ",
                                                         "### 16.2 ")}
    pins = {
        "### 3.1 ": ["A person also has at most one `pending-pop` component of a key type: a registration is "
                     "refused while another one exists, and a registration never retires or removes anything.",
                     "a person with another `pending-pop` component of the type (`waiting-exists`, 409: \"Your "
                     "post-quantum key is being set up in another tab or on another device. Try again in a "
                     "moment.\"), and nothing is written; then the generation,"],
        "### 5.4 ": ["`answer = HMAC-SHA384(key = c, message = context)`, 48 bytes"],
        "## 10. ": ["`CRYPTO_REWRAP` works in both directions: under `off`, a vault that is not version-3 only gets "
                    "no new version-3 wrap, and a vault whose current epoch is version-3 only still gets version-3 "
                    "wraps only (`docs/design/vault-pq-rewrap.md`, section 5)."],
        "### 10.1 ": [
            "A check counts only on the bytes the reporter read back from the server in a later request, never on "
            "what their browser still holds from writing the row: this matters for a recipient's own `0x0223` and "
            "for the rows a generation's only holder wrote and verifies. The reported `wrap_sha256` is of the "
            "fetched bytes, and the server compares it with the stored row, so a server that stored other bytes "
            "than were sent is caught before retirement.",
            "**A failure report** is the same statement with `failed` (key-proof design, section 14.3), under the "
            "same row binding and the same rules for who may report:"],
        "### 16.2 ": ["The request carries the key proof of operation `0x01` (rekey, section 5.2 of the key proof "
                      "design) with the identity and current-key roles;",
                      "Operation `0x09` is not used. A temporary credential is refused."],
    }
    for section, texts in pins.items():
        for text in texts:
            assert text in flat[section], text
    rewrap = _flat(_doc_section(REWRAP_DOC, "## 5. "))
    for text in ("They never stop a version-3 write to a vault whose current epoch is version-3 only:",
                 "`off` holds in both directions: a new wrap of a vault that is not version-3 only stays version 2 "
                 "(no version-3 wrap is written there), and a vault whose current epoch is version-3 only writes "
                 "version 3 only."):
        assert text in rewrap, text
    # 5.4's answer, computed here with the standard library: HMAC-SHA384 of the context under the challenge.
    pop = _case("proof of possession")
    assert hmac.new(_bytes(pop["challenge"]), _bytes(pop["context_bytes"]), hashlib.sha384).digest() == \
        _bytes(pop["answer"])
    assert (pr.OPEN_FAILURE_REPORTS, pr.OPEN_FAILURE) == (50, "open-failure-report")


def test_the_registration_refusals_change_one_thing_each():
    case = _case("the identity proof of operation 0x07")
    body, stored = _bytes(case["body"]), _bytes(case["stored_envelope_sha256"])
    for entry in _refusals("registration-body"):
        changed = [_bytes(entry["body"]) != body, _bytes(entry["stored_envelope_sha256"]) != stored]
        assert changed.count(True) == 1, entry["name"]
        if _bytes(entry["body"]) != body:
            assert json.loads(_bytes(entry["body"])).keys() <= json.loads(body).keys()



# --------------------------------------------------------------------------------------------------------------
# Reports in order, and which stored row a write may replace (v3, 10 and 10.1; key proof, 14.3)
# --------------------------------------------------------------------------------------------------------------

CLOSE = "an account statement: a manager's close of a failure report on a team data-key row"
REPLACING_WRITE = "a wrap write: a generation back-fill that replaces another manager's components"


def _row_state(row: pr.StoredRow) -> dict:
    out = {"row_id": row.row_id, "wrap_sha256": row.wrap_sha256.hex()}
    if row.created_by is not None:
        out["created_by"] = row.created_by
    if row.verified:
        out["verified_by"] = row.verified_by
    for name in ("failed_by", "recorded_by"):
        if getattr(row, name):
            out[name] = sorted(getattr(row, name))
    if row.closed:
        out["closed"] = [{"person_id": p, "wrap_sha256": s.hex()} for p, s in sorted(row.closed)]
    if row.kept:
        out["kept"] = True
    return out


def _vector_state(entry: dict) -> dict:
    """A row state as a vector writes it, with each SHA-256 joined."""
    out = {**entry, "wrap_sha256": _bytes(entry["wrap_sha256"]).hex()}
    if "closed" in entry:
        out["closed"] = [{**c, "wrap_sha256": _bytes(c["wrap_sha256"]).hex()} for c in entry["closed"]]
    return out


def _caller(vaults: dict, person: str) -> pr.ProofAccount:
    """A step's caller: their components and their reports, open or recorded, in every vault the step's server
    holds; they hold no report elsewhere."""
    components, reports = {}, 0
    for vault in vaults.values():
        people = vault.person_components if isinstance(vault, pr.DirectVault) else vault.keys.person_components
        components.update({c: status for c, (p, status) in people.items() if p == person})
        reports += pr.report_count(vault, person)
    return pr.ProofAccount(person, "", components, reports)


def _replay(entry: dict):
    """Each step of a report-step vector, applied in order: (the step, its answer, the vault after it)."""
    main = entry["vault"]["vault_id"]
    vaults = {e["vault_id"]: _proof_vault(e) for e in [entry["vault"], *entry.get("other_vaults", [])]}
    limit = entry.get("limit", pr.OPEN_FAILURE_REPORTS)
    for step in entry["steps"]:
        answer = None
        if "statement" in step:
            rows = []
            for named in step["rows"]:
                (stored,) = [v.rows[named["row_id"]] for v in vaults.values() if named["row_id"] in v.rows]
                sha = _bytes(named["wrap_sha256"]) if "wrap_sha256" in named else stored.wrap_sha256
                rows.append({"row_id": stored.row_id, "epoch": stored.epoch, "wrap_sha256": sha.hex()})
            values = {"vault_id": step.get("vault_id", main), "rows": rows}
            if "reporter_id" in step:
                values["reporter_id"] = step["reporter_id"]
            body = pr.statement_body(step["statement"], **values)
            answer, vaults = pr.apply_statement(_caller(vaults, step["person_id"]), vaults, body, limit=limit)
        elif step["change"] == "rewrite":
            vault = vaults[main]
            stored = vault.rows[step["row_id"]]
            answer = pr.replacement_decision(vault, stored, step["writer"])
            if answer == "accepted":
                new = pr.rewrite_row(vault, stored, step["writer"], _bytes(step["wrap_sha256"]))
                vaults = {**vaults, main: replace(vault, rows={**vault.rows, new.row_id: new})}
            else:
                with pytest.raises(ValueError, match=answer):
                    pr.rewrite_row(vault, stored, step["writer"], _bytes(step["wrap_sha256"]))
        elif step["change"] == "write":
            vault, body = vaults[main], _bytes(step["body"])
            answer = pr.write_decision(vault, step["writer"], body)
            if answer == "accepted":
                value = json.loads(body)
                components = {c["generation"]: base64.b64decode(c["public_key"]) for c in value["components"]
                              if c["kind"] == "classical"}
                written = [(r, hashlib.sha256(base64.b64decode(r["blob"])).digest()) for r in value["rows"]]
                vaults = {**vaults, main: pr.store_write(vault, step["writer"], components, written)}
        elif step["change"] == "remove":
            vaults = {**vaults, main: pr.remove_member(vaults[main], step["person_id"])}
        elif step["change"] == "add":
            held = {g: step["key_row_id"] for g in step["generations"]}
            vaults = {**vaults, main: pr.add_member(vaults[main], step["person_id"], held)}
        elif step["change"] == "switch-off":
            vaults = {**vaults, main: pr.switch_off_generation(vaults[main], step["person_id"], step["generation"])}
        elif step["change"] == "switch-on":
            vaults = {**vaults, main: pr.switch_on_generation(vaults[main], step["person_id"], step["generation"])}
        elif step["change"] == "new-component":
            vaults = {**vaults, main: pr.add_component(vaults[main], step["person_id"], step["component_id"])}
        elif step["change"] == "stop-managing":
            vaults = {**vaults, main: pr.stop_managing(vaults[main], step["person_id"])}
        elif step["change"] == "retire-old-epochs":
            vaults = {**vaults, main: pr.retire_old_epochs(vaults[main], step["lowest_in_use"])}
        else:
            assert step["change"] == "retire-component"
            vaults = {**vaults, main: pr.retire_component(vaults[main], step["component_id"])}
        yield step, answer, vaults[main]


@pytest.mark.parametrize("entry", _refusals("report-step"), ids=_ids("report-step"))
def test_reports_in_order_give_their_answers_and_leave_their_rows(entry):
    for step, answer, vault in _replay(entry):
        assert answer == step.get("answer"), step
        assert [_row_state(r) for r in vault.rows.values()] == [_vector_state(r) for r in step["rows_after"]], step
        assert pr.retirement_decision(vault) == step["retirement"], step
        assert step["retirement"] in pr.RETIREMENT_ANSWERS


def _steps(name: str) -> list:
    (entry,) = [e for e in _refusals("report-step") if e["name"] == name]
    return entry["steps"]


def _answers(name: str) -> list:
    return [step.get("answer") for step in _steps(name)]


def test_a_verification_that_does_not_count_locks_nothing_and_one_that_counts_is_recorded():
    """A writer's own verification of a ``0x0213`` while another person holds its generation does not count: a
    holder's failure report then takes effect and a manager may write the row again, which clears it; a holder's
    later verification counts. A failure report on a row that counts is recorded, once per reporter, and changes
    nothing; the row is then never written again."""
    name = "a writer's own verification that does not count, a failure report, a new write, a counted verification"
    assert _answers(name) == ["accepted", "accepted", "accepted", "accepted", "row-verified", "failure-report-open",
                              "verified-row-kept"]
    steps = _steps(name)
    assert [s["retirement"] for s in steps] == ["row-not-verified", "open-failure-report", "row-not-verified",
                                                "allowed", "allowed", "allowed", "allowed"]
    team = steps[0]["rows"][0]["row_id"]
    after = [{r["row_id"]: r for r in s["rows_after"]}[team] for s in steps]
    assert after[0]["verified_by"] == after[0]["created_by"] and "failed_by" not in after[0]
    assert "verified_by" not in after[2] and "failed_by" not in after[2] and after[2]["wrap_sha256"] != \
        after[1]["wrap_sha256"]
    assert after[4]["recorded_by"] == [steps[4]["person_id"]] and "failed_by" not in after[4]
    later = _steps("a verification that counts, recorded after the writer's own")
    verifiers = [{r["row_id"]: r for r in s["rows_after"]}[team]["verified_by"] for s in later]
    assert verifiers == [later[0]["person_id"], later[1]["person_id"], later[1]["person_id"]]


def test_a_verification_of_a_row_with_an_open_failure_report_is_refused_until_it_is_written_again():
    # A second holder may report the row while the first holder's report is open: the row is still served.
    steps = _steps("a verification report of a row with an open failure report")
    assert [s.get("answer") for s in steps] == [
        "accepted", "failure-report-open-on-row", "accepted", "failure-report-open-on-row",
        "failure-report-open-on-row", "accepted", "accepted"]
    (row,) = [r for r in steps[2]["rows_after"] if r["row_id"] == steps[2]["rows"][0]["row_id"]]
    assert row["failed_by"] == sorted({steps[0]["person_id"], steps[2]["person_id"]})
    assert _answers("a manager's new write of a row with no failure report open, of another recipient") == [
        "another-recipients-row-kept"]


@pytest.mark.parametrize("how", ["is removed from the vault", "has their key row of the generation switched off",
                                 "has their component retired"])
def test_a_failure_report_lapses_when_its_reporter_no_longer_holds_the_rows_key(how):
    """Read when it is needed, never remembered: the report stays on the row, holds back retirement no longer, no
    longer lets a manager write the row again, and no longer stops a verification."""
    steps = _steps(f"a failure report that lapses when its reporter {how}")
    assert [s.get("answer") for s in steps] == ["accepted", None, "another-recipients-row-kept", "accepted"]
    # A holder with no active component holds retirement back (16.1), before the rows are asked for.
    last = "holder-without-active-component" if how == "has their component retired" else "allowed"
    assert [s["retirement"] for s in steps] == ["open-failure-report", "row-not-verified", "row-not-verified",
                                                last]
    reporter = steps[0]["person_id"]
    team = steps[0]["rows"][0]["row_id"]
    assert {r["row_id"]: r for r in steps[1]["rows_after"]}[team]["failed_by"] == [reporter]


def test_a_report_made_before_a_removal_stays_lapsed_when_its_reporter_is_added_again():
    """A report records the holding through which its reporter held the row's key; adding them again gives them a
    new key row, so the old report is not open again: nothing to close, the manager may not write the row again for
    it, and a new report of theirs takes its place."""
    steps = _steps("a failure report whose reporter is removed and added again stays lapsed")
    assert [s.get("answer") for s in steps] == ["accepted", None, None, "no-open-failure-report",
                                                "another-recipients-row-kept", "accepted"]
    assert [s["retirement"] for s in steps] == ["open-failure-report", "row-not-verified", "row-not-verified",
                                                "row-not-verified", "row-not-verified", "open-failure-report"]
    reporter, team = steps[0]["person_id"], steps[0]["rows"][0]["row_id"]
    assert steps[2]["change"] == "add" and steps[2]["person_id"] == reporter
    assert {r["row_id"]: r for r in steps[3]["rows_after"]}[team]["failed_by"] == [reporter]
    # Added again under the key row they had: the share switches that row on again and raises its count.
    kept = _steps("a failure report whose reporter is added again under the key row they had stays lapsed")
    adds = [s for s in kept if s.get("change") == "add"]
    assert len(adds) == 2 and adds[0]["key_row_id"] == adds[1]["key_row_id"]
    assert [s.get("answer") for s in kept][5:] == ["no-open-failure-report", "another-recipients-row-kept",
                                                   "accepted"]


def test_the_limits_count_open_and_recorded_reports_and_not_lapsed_ones():
    assert _answers("the limit of failure reports, freed when a report lapses") == [
        "accepted", "failure-report-limit", None, "accepted"]
    assert _answers("the limit of failure reports counts those recorded with no effect") == [
        "row-verified", "failure-report-limit"]
    limited = {e["name"]: e["limit"] for e in _refusals("report-step") if "limit" in e}
    assert limited == {
        "the limit of failure reports, freed when a report lapses": 1,
        "the limit of failure reports counts those recorded with no effect": 1,
        "a report of two rows, one below the limit of failure reports": 2,
        "a report of two rows by a person one below the limit through a report in another vault": 2,
    }


def test_a_manager_closes_a_failure_report_on_a_team_data_key_row_and_the_reporter_needs_new_bytes():
    name = "a manager's close of a failure report on a team data-key row"
    assert _answers(name) == ["accepted", "not-a-manager", "no-open-failure-report", "accepted",
                              "failure-report-closed", "no-open-failure-report", "accepted", "accepted", "accepted",
                              "row-changed", "accepted", "no-open-failure-report", "accepted"]
    steps = _steps(name)
    team = steps[0]["rows"][0]["row_id"]
    closed = {r["row_id"]: r for r in steps[3]["rows_after"]}[team]
    assert closed["closed"] == [{"person_id": steps[3]["reporter_id"], "wrap_sha256": closed["wrap_sha256"]}]
    assert "failed_by" not in closed and steps[3]["retirement"] == "row-not-verified"
    # The stale close names the bytes the row held before it was written again.
    assert steps[9]["rows"][0]["wrap_sha256"] == _refusals_vault_sha(name, team)
    assert _answers("a close of a lapsed failure report") == ["accepted", None, "no-open-failure-report"]
    assert _answers("a close of a failure report on a team private-key row, which its recipient alone decides") == [
        "accepted", "recipient-decides", None]
    removed = _steps("a close of a failure report on a team private-key row, which its recipient alone decides")
    assert [s["retirement"] for s in removed][1:] == ["open-failure-report", "row-not-verified"]
    assert _answers("a close by a manager who does not hold the row's generation") == ["not-reportable"]
    assert _answers("a close where the generation's classical component is not its version-2 key") == [
        "classical-key-not-confirmed"]


def _refusals_vault_sha(name: str, row_id: str):
    (entry,) = [e for e in _refusals("report-step") if e["name"] == name]
    (row,) = [r for r in entry["vault"]["rows"] if r["row_id"] == row_id]
    return row["wrap_sha256"]


def test_every_row_a_statement_names_is_a_row_of_the_vault_it_names():
    """With a second vault the member holds a key of on the same server, a row of either named under the other is
    no such row, alone or beside a row of the named vault; under its own vault it is reported."""
    (entry,) = [e for e in _refusals("report-step") if e["name"] == "reports naming a vault and a row of another vault"]
    (second,) = entry["other_vaults"]
    assert second["vault_id"] != entry["vault"]["vault_id"] and second["mode"] == entry["vault"]["mode"]
    member = _member()
    assert member in {h["person_id"] for h in second["holders"]}
    assert [s.get("answer") for s in entry["steps"]] == ["no-such-row"] * 4 + ["accepted", "accepted"]
    for name in ("a failure report naming its vault with a row of a second vault",
                 "a verification report naming its vault with one of its rows and a row of a second vault",
                 "a close of a failure report on a row of another vault"):
        refusal = _proof_refusal(name)
        state = _proof_state(refusal, _case(refusal["case"]))
        assert refusal["answer"] == "no-such-row" and len(state["other_vaults"]) == 1
        own = {r["row_id"] for r in state["vault"]["rows"]}
        other = {r["row_id"] for r in state["other_vaults"][0]["rows"]}
        named = [r["row_id"] for r in json.loads(state["body"])["rows"]]
        assert any(i in other for i in named) and not any(i in own and i in other for i in named)
        # The same request with the second vault's rows moved into the named vault is not refused as no such row.
        moved = {**state["vault"], "rows": [*state["vault"]["rows"],
                                             *[{**r, "vault_id": state["vault"]["vault_id"]}
                                               for r in state["other_vaults"][0]["rows"]]]}
        assert _run_proof_check({**state, "vault": moved, "other_vaults": []}) != "no-such-row"


def test_a_team_data_key_row_of_an_epoch_born_version_3_only_needs_no_verification():
    """Its epoch has no version-2 team data-key wrap though its generation keeps version-2 team private-key rows:
    a failure report on it is recorded with no effect, and it holds nothing back."""
    (entry,) = [e for e in _refusals("report-step")
                if e["name"] == "a failure report of a team data-key row of an epoch born version-3 only"]
    vault = entry["vault"]
    team = entry["steps"][0]["rows"][0]["row_id"]
    (row,) = [r for r in vault["rows"] if r["row_id"] == team]
    generations = {e["epoch"]: e["generation"] for e in vault["epoch_generations"]}
    assert row["kind"] == "team" and row["epoch"] == vault["dek_epoch"]
    assert row["epoch"] not in vault["version_2_team_epochs"]
    assert generations[row["epoch"]] in {k["generation"] for k in vault["version_2_team_keys"]}
    assert [s.get("answer") for s in entry["steps"]] == ["failure-recorded-no-effect", "failure-report-open",
                                                         "accepted"]
    assert all(s["retirement"] == "allowed" for s in entry["steps"])


@pytest.mark.parametrize("entry", _refusals("replacement"), ids=_ids("replacement"))
def test_a_write_replaces_a_stored_row_only_as_section_10_allows(entry):
    vault = _proof_vault(entry["vault"])
    stored = vault.rows[entry["row_id"]]
    answer = pr.replacement_decision(vault, stored, entry["writer"],
                                     replaces_components=entry["replaces_components"])
    assert answer == entry["answer"] and answer in ("accepted", "verified-row-kept", "another-recipients-row-kept")


def test_the_replacement_vectors_cover_both_exceptions_and_protection():
    by_name = {e["name"]: e for e in _refusals("replacement")}
    answers = {n: e["answer"] for n, e in by_name.items()}
    assert sorted(set(answers.values())) == ["accepted", "another-recipients-row-kept", "verified-row-kept"]
    for name, entry in by_name.items():
        stored = {r["row_id"]: r for r in entry["vault"]["rows"]}[entry["row_id"]]
        own = stored["recipient_id"] == entry["writer"]
        if entry["answer"] == "accepted" and not own:
            assert stored.get("failed_by") or stored.get("recorded_by") or entry["replaces_components"], name
            if not stored.get("failed_by") and not entry["replaces_components"]:
                assert stored["recipient_id"] in stored["recorded_by"] and "verified_by" not in stored, name
                assert stored["kind"] != "team" and not _keeps_a_version_2_form(entry["vault"]), name
    direct = [e for e in by_name.values() if e["vault"]["mode"] == "direct"]
    assert {(e["vault"]["version_2_epochs"] == [], e["answer"]) for e in direct} >= {
        (True, "another-recipients-row-kept"), (False, "accepted"), (False, "another-recipients-row-kept")}
    epochs = {e["vault"]["dek_epoch"]: e for e in direct}
    assert set(epochs) == {4}
    rows = {(stored["epoch"], e["answer"]) for e in direct
            for stored in [{r["row_id"]: r for r in e["vault"]["rows"]}[e["row_id"]]]}
    assert (3, "another-recipients-row-kept") in rows and (4, "another-recipients-row-kept") in rows


@pytest.mark.parametrize("entry", _refusals("lost-epoch"), ids=_ids("lost-epoch"))
def test_the_store_refuses_a_team_data_key_row_of_an_epoch_that_lost_its_version_2_wrap(entry):
    vault = _proof_vault(entry["vault"])
    assert pr.lost_epoch_decision(vault, entry["epoch"]) == entry["answer"]
    assert entry["answer"] in ("accepted", "epoch-lost-its-version-2-wrap", "no-version-2-form-left")


def _after_change(entry: dict):
    """A protected-write vector's vault after the change it comes with, by the reference's own functions."""
    vault = _proof_vault(entry["vault"])
    change = entry.get("change")
    if change is None:
        return vault
    if change["change"] == "add":
        return pr.add_member(vault, change["person_id"], {g: change["key_row_id"] for g in change["generations"]})
    assert change["change"] == "team-rotation" and change["source"] in ("lineage", "owner_reset")
    pem = kp.public_pem(v3.p384_private(_bytes(change["team_classical_scalar"])))
    return pr.team_rotation_keys(vault, pem, {k["person_id"]: k["key_row_id"] for k in change["key_rows"]})


@pytest.mark.parametrize("entry", _refusals("protected-write"), ids=_ids("protected-write"))
def test_a_protected_vaults_write_gives_its_answer(entry):
    """v3 sections 10.1 and 16.2: once the vault keeps no version-2 form, a write of the current or a newer epoch is
    taken, version 3 only, and one of an earlier epoch or generation is refused (``no-version-2-form-left``) but the
    re-grant. A taken write, stored, leaves no version-2 form and every row it wrote served to its recipient."""
    vault, body = entry["vault"], _bytes(entry["body"])
    assert not _keeps_a_version_2_form(vault) and vault["retirement_epoch"] == vault["v3_only_epoch"] == 7
    value = json.loads(body)
    assert [base64.b64decode(r["blob"]) for r in value["rows"]] == [_wraps_v3_wrap(n) for n in entry["writes_cases"]]
    after = _after_change(entry)
    assert pr.write_decision(after, entry["writer"], body) == entry["answer"]
    if entry["answer"] != "accepted":
        return
    components = {c["generation"]: base64.b64decode(c["public_key"]) for c in value["components"]
                  if c["kind"] == "classical"}
    written = [(r, hashlib.sha256(base64.b64decode(r["blob"])).digest()) for r in value["rows"]]
    stored = pr.store_write(after, entry["writer"], components, written)
    assert not pr.keeps_a_version_2_form(stored)
    for row, _ in written:
        new = stored.rows[row["row_id"]]
        assert pr.served(stored, new) and not pr.counts_as_verified(stored, new), row


def test_the_protected_vaults_writes_are_a_share_a_rotation_a_reset_and_a_re_grant():
    """The writes a protected vault lives from, each taken: a share's row of the current generation; a team rotation
    and the owner's reset, each with generation 4's two components (the classical one the new team key) and the rows
    of generation 4 and epoch 8; the re-grant of both earlier generations. The refusals: an earlier generation's
    components, an earlier epoch's team data-key row, and after a rotation the row of the epoch before it."""
    by_name = {e["name"]: e for e in _refusals("protected-write")}
    taken = {n: e for n, e in by_name.items() if e["answer"] == "accepted"}
    assert len(taken) == 4 and {e["answer"] for n, e in by_name.items() if n not in taken} == {
        "no-version-2-form-left"}
    sources = sorted(e.get("change", {}).get("source", e.get("change", {}).get("change", "-")) for e in taken.values())
    assert sources == ["-", "add", "lineage", "owner_reset"]
    for entry in taken.values():
        value = json.loads(_bytes(entry["body"]))
        after = _after_change(entry)
        kinds = {(r["kind"], r["epoch"]) for r in value["rows"]}
        change = entry.get("change", {}).get("change")
        if change == "team-rotation":
            assert (after.dek_epoch, after.team_epoch, after.v3_only_epoch) == (8, 4, 8)
            assert [(c["generation"], c["kind"]) for c in value["components"]] == [(4, "hybrid"), (4, "classical")]
            assert base64.b64decode(value["components"][1]["public_key"]) == kp.point(after.verifier_pem)
            assert kinds == {("teampriv", 4), ("team", 8)}
            assert {r["recipient_id"] for r in value["rows"] if r["kind"] == "teampriv"} == set(after.keys.holders)
        elif change == "add":
            assert kinds == {("teampriv", after.team_epoch)} and value["components"] == []
        else:
            assert kinds == {("teampriv", 2), ("teampriv", 3)} and value["components"] == []
    refused = {(json.dumps(sorted({(r["kind"], r["epoch"]) for r in json.loads(_bytes(e["body"]))["rows"]})),
                bool(json.loads(_bytes(e["body"]))["components"]), "change" in e)
               for n, e in by_name.items() if n not in taken}
    assert refused == {('[["teampriv", 2]]', True, False), ('[["team", 5]]', False, False),
                       ('[["team", 7]]', False, True)}


def test_mutant_no_write_of_components_or_a_team_data_key_row_once_protected(monkeypatch):
    """The older rule refused every write of components and every ``0x0213`` row once no version-2 form was left: the
    team rotation and the owner's reset of a protected vault are then refused."""
    components, lost = pr.generation_components_decision, pr.lost_epoch_decision
    monkeypatch.setattr(pr, "generation_components_decision", lambda vault, writer, generation: (
        lambda answer: pr.NO_VERSION_2_LEFT if answer == "accepted" and not pr.keeps_a_version_2_form(vault)
        else answer)(components(vault, writer, generation)))
    monkeypatch.setattr(pr, "lost_epoch_decision", lambda vault, epoch: pr.NO_VERSION_2_LEFT
                        if not pr.keeps_a_version_2_form(vault) else lost(vault, epoch))
    wrong = [e["name"] for e in _refusals("protected-write")
             if pr.write_decision(_after_change(e), e["writer"], _bytes(e["body"])) != e["answer"]]
    rotations = [e["name"] for e in _refusals("protected-write")
                 if e.get("change", {}).get("change") == "team-rotation" and e["answer"] == "accepted"]
    assert sorted(wrong) == sorted(rotations)


@pytest.mark.parametrize("mutant", ["no-refusal", "by-generation-only", "by-epoch-only"])
def test_mutant_a_protected_vaults_earlier_epoch_taken(monkeypatch, mutant):
    """Without the refusal of an earlier epoch's write once protected, or with it on one axis only, a refusal vector
    is taken: the earlier generation's components, or an earlier epoch's team data-key row."""
    components, lost = pr.generation_components_decision, pr.lost_epoch_decision
    if mutant in ("no-refusal", "by-epoch-only"):
        monkeypatch.setattr(pr, "generation_components_decision", lambda vault, writer, generation: (
            lambda answer: "accepted" if answer == pr.NO_VERSION_2_LEFT else answer)(
                components(vault, writer, generation)))
    if mutant in ("no-refusal", "by-generation-only"):
        monkeypatch.setattr(pr, "lost_epoch_decision", lambda vault, epoch: (
            lambda answer: pr.BACKFILL_STORED if answer == pr.NO_VERSION_2_LEFT else answer)(lost(vault, epoch)))
    wrong = [e for e in _refusals("protected-write")
             if pr.write_decision(_after_change(e), e["writer"], _bytes(e["body"])) != e["answer"]]
    assert wrong and all(e["answer"] == "no-version-2-form-left" for e in wrong)


KEPT_CASE = "a component retired once the vault is protected: the rows sealed to it, each the last form of its " \
            "generation, are kept"
KEPT_TOO_CASE = "a component retired once the vault is protected: a row another holder's row of its generation " \
                "also opens is kept too, as is the row of the other generation"
KEPT_OPENED_CASE = "a component retired once the vault is protected, its rows kept: the re-grant to the new " \
                   "component and a failure report on it leave them, and the member's verification of the new row " \
                   "of generation 3 takes that generation's kept row alone"
DIRECT_KEPT_CASE = "a direct vault: a component retired once the vault is protected, its rows kept though the " \
                   "manager holds rows of both epochs, the re-grant, and the verification of epoch 3's new row"
REPLACED_KEPT_CASE = "a component retired while the vault moves, epoch 5 having lost its version-2 wrap and its " \
                     "team data-key row: generation 2's row is kept, and a write replacing generation 2's " \
                     "components, which names no kept row, takes it with it"
KEPT_WHILE_RETIRING_CASE = "a component retired while the vault retires: the row of generation 3, whose epoch 8 " \
                           "was born version-3 only, is kept, and generation 2's, which version 2 still opens, is " \
                           "deleted"
DELETED_WHILE_MOVING_CASES = ("a failure report that lapses when its reporter has their component retired",
                              "a failure report on a team data-key row that lapses when its reporter has a new "
                              "component")
KEPT_CASES = (KEPT_CASE, KEPT_TOO_CASE, KEPT_OPENED_CASE, DIRECT_KEPT_CASE, REPLACED_KEPT_CASE,
              KEPT_WHILE_RETIRING_CASE, *DELETED_WHILE_MOVING_CASES)


def _kept_steps(name: str) -> list:
    (entry,) = [e for e in _refusals("report-step") if e["name"] == name]
    return list(_replay(entry))


def _kept_member() -> str:
    """The member whose component is retired: the recipient of the team private-key rows of the vector's vault."""
    (entry,) = [e for e in _refusals("report-step") if e["name"] == KEPT_CASE]
    (member,) = {r["recipient_id"] for r in entry["vault"]["rows"] if r["kind"] == "teampriv"}
    return member


def _kept(vault) -> set:
    return {(r.kind, r.epoch, r.recipient_id) for r in vault.rows.values() if r.kept}


def test_a_retired_components_rows_are_kept_for_their_recipient_alone():
    """v3 section 3.3: once the vault keeps no version-2 form, a direct or team private-key row is not deleted with
    its component, whoever else holds a row of its epoch or generation. It stays, marked, served to nobody and
    counted toward nothing, offered to its own recipient alone, and a manager's retirement of old epochs takes it
    with its epoch. A row of a generation another served row also opens is kept too."""
    member = _kept_member()
    steps = _kept_steps(KEPT_CASE)
    (_, _, retired), (_, _, renewed), (step, answer, _), (_, _, after) = steps
    kept = {r.row_id: r for r in retired.rows.values() if r.kept}
    assert {(r.kind, r.epoch, r.recipient_id) for r in kept.values()} == {("teampriv", 2, member),
                                                                         ("teampriv", 3, member)}
    for vault in (retired, renewed):
        for row in kept.values():
            stored = vault.rows[row.row_id]
            assert not pr.served(vault, stored) and not pr.counts_as_verified(vault, stored)
            assert pr.offered(vault, member, stored)
            assert not any(pr.offered(vault, p, stored) for p in vault.keys.holders if p != member)
    assert (step["statement"], answer) == ("verified", "not-reportable")
    assert {(r.kind, r.epoch, r.kept) for r in after.rows.values()} == {("teampriv", 3, True), ("team", 7, False)}
    ((_, _, also),) = _kept_steps(KEPT_TOO_CASE)
    third = _third_holder(also, member)
    assert {(r.epoch, r.recipient_id, r.kept) for r in also.rows.values() if r.kind == "teampriv"} == {
        (2, member, True), (3, member, True), (3, third, False)}
    assert pr.served(also, also.rows[_third_row(also, member)])


def _third_holder(vault, member: str) -> str:
    (third,) = {r.recipient_id for r in vault.rows.values() if r.kind == "teampriv" and r.recipient_id != member}
    return third


def _third_row(vault, member: str) -> str:
    (row,) = [r.row_id for r in vault.rows.values() if r.kind == "teampriv" and r.recipient_id != member]
    return row


def test_a_kept_row_goes_once_its_recipient_has_opened_their_new_row():
    """v3 section 3.3 and key proof 14.3: the kept rows stay through the re-grant that writes the member's new rows,
    through the third holder's verification of their own row and through the member's failure report on a new row;
    the member's verification of their new row of generation 3 deletes the kept row of generation 3 and leaves the
    kept row of generation 2. The same in a direct vault, per epoch, though the manager holds served rows of both."""
    member = _kept_member()
    steps = _kept_steps(KEPT_OPENED_CASE)
    assert [s.get("change") or s["statement"] for s, _, _ in steps] == [
        "retire-component", "new-component", "write", "verified", "failed", "verified"]
    assert [a for _, a, _ in steps] == [None, None, "accepted", "accepted", "failure-recorded-no-effect", "accepted"]
    both = {("teampriv", 2, member), ("teampriv", 3, member)}
    assert [_kept(v) for _, _, v in steps] == [both] * 5 + [{("teampriv", 2, member)}]
    (_, _, last) = steps[-1]
    new = [r for r in last.rows.values() if r.recipient_id == member and r.kind == "teampriv" and not r.kept]
    assert {(r.epoch, r.verified) for r in new} == {(2, False), (3, True)}
    direct = _kept_steps(DIRECT_KEPT_CASE)
    (_, _, first) = direct[0]
    (person,) = {r[2] for r in _kept(first)}
    assert _kept(first) == {("direct", 3, person), ("direct", 4, person)}
    assert all(any(pr.served(first, r) for r in first.rows.values() if r.kind == "direct" and r.epoch == e and
                   r.recipient_id != person) for e in (3, 4))
    assert [a for _, a, _ in direct] == [None, None, "accepted", "accepted"]
    assert [_kept(v) for _, _, v in direct] == [_kept(first)] * 3 + [{("direct", 4, person)}]


def test_a_replacement_of_a_generations_components_takes_its_kept_row_unnamed():
    """v3 sections 3.2 and 3.3: while the vault moves, a component given up keeps its team private-key row of
    generation 2, whose epoch 5 lost its version-2 wrap and has no team data-key row; the seed of generation 2 then
    reaches nobody, and a write of generation 2's components that names no kept row is taken and deletes the kept
    row."""
    member = _kept_member()
    (_, _, retired), (step, answer, written) = _kept_steps(REPLACED_KEPT_CASE)
    assert _kept(retired) == {("teampriv", 2, member)}
    assert not pr.keeps_version_2_at(retired, 2) and pr.keeps_version_2_at(retired, 3)
    assert pr.keeps_a_version_2_form(retired) and pr.seed_reaches_nobody(retired, 2)
    value = json.loads(_bytes(step["body"]))
    assert {c["generation"] for c in value["components"]} == {2} and \
        {(r["kind"], r["epoch"]) for r in value["rows"]} == {("teampriv", 2)}
    assert answer == "accepted" and _kept(written) == set()


def test_a_row_is_kept_only_where_no_version_2_form_stands_in_for_it():
    """v3 section 3.3: a component given up while the vault still keeps version-2 forms keeps only the rows of an
    epoch or generation that no version-2 form opens: in a retiring vault, the row of generation 3, whose epoch 8 was
    born version-3 only, is kept, and the row of generation 2 is deleted; in a vault that moves, the rows of a
    component given up are deleted, as they always were."""
    member = _kept_member()
    ((_, _, retiring),) = _kept_steps(KEPT_WHILE_RETIRING_CASE)
    assert _kept(retiring) == {("teampriv", 3, member)}
    assert not any(r.kind == "teampriv" and r.recipient_id == member and r.epoch == 2 for r in retiring.rows.values())
    assert pr.keeps_version_2_at(retiring, 2) and not pr.keeps_version_2_at(retiring, 3)
    for name in DELETED_WHILE_MOVING_CASES:
        retired = [v for s, _, v in _kept_steps(name) if s.get("change") == "retire-component"]
        assert retired and all(_kept(v) == set() for v in retired), name


def test_retirement_sets_a_kept_row_aside():
    """v3 sections 3.3 and 16.1: a kept row counts toward nothing, retirement's check of the rows included, though by
    its own kind it keeps a version-2 form (generation 3 keeps its version-2 team private key; its epoch 8 was born
    version-3 only). Once the team data-key rows are verified by a holder they count for, what holds retirement back
    is the member without a key in use, never the kept row, which nobody can verify."""
    ((_, _, retiring),) = _kept_steps(KEPT_WHILE_RETIRING_CASE)
    (kept,) = [r for r in retiring.rows.values() if r.kept]
    assert pr._keeps_version_2(retiring, kept) and not pr.counts_as_verified(retiring, kept)
    answers = set()
    for holder in sorted({r.recipient_id for r in retiring.rows.values() if r.kind == "teampriv" and not r.kept}):
        rows = {i: replace(r, verified=True, verified_by=holder) if r.kind == "team" else r
                for i, r in retiring.rows.items()}
        vault = replace(retiring, rows=rows)
        if all(pr.counts_as_verified(vault, r) for r in rows.values() if r.kind == "team"):
            answers.add(pr.retirement_decision(vault))
    assert answers == {pr.HOLDER_WITHOUT_COMPONENT}, answers


def test_a_kept_row_goes_with_its_recipients_removal():
    """v3 section 3.3: a kept row goes when its recipient's key rows are switched off, a removal among them; it never
    stays for somebody who no longer holds the vault's keys."""
    ((_, _, retiring),) = _kept_steps(KEPT_WHILE_RETIRING_CASE)
    member = _kept_member()
    assert _kept(retiring) == {("teampriv", 3, member)}
    removed = pr.remove_member(retiring, member)
    assert _kept(removed) == set() and not any(r.recipient_id == member for r in removed.rows.values())


def _last_form(vault, stored) -> bool:
    """The rule before this one: a row kept only when it was the last form of its epoch or generation."""
    if stored.kind not in ("direct", "teampriv") or pr._keeps_version_2(vault, stored):
        return False
    return not any(row.row_id != stored.row_id and row.kind == stored.kind and row.epoch == stored.epoch and
                   pr.served(vault, row) and not pr.open_reporters(vault, row) for row in vault.rows.values())


def _broken_kept_cases() -> list:
    broken = []
    for name in KEPT_CASES:
        (entry,) = [e for e in _refusals("report-step") if e["name"] == name]
        try:
            for step, answer, vault in _replay(entry):
                assert step.get("answer") == answer
                assert [_row_state(r) for r in vault.rows.values()] == [_vector_state(r) for r in step["rows_after"]]
        except (AssertionError, KeyError):
            broken.append(name)
    return broken


@pytest.mark.parametrize("mutant, broken", [
    ("deleted-as-before", (KEPT_CASE, KEPT_TOO_CASE, KEPT_OPENED_CASE, DIRECT_KEPT_CASE, REPLACED_KEPT_CASE,
                           KEPT_WHILE_RETIRING_CASE)),
    ("kept-always", (REPLACED_KEPT_CASE, KEPT_WHILE_RETIRING_CASE, *DELETED_WHILE_MOVING_CASES)),
    ("a-generations-version-2-key-alone", (REPLACED_KEPT_CASE, KEPT_WHILE_RETIRING_CASE)),
    ("the-last-form-alone", (KEPT_TOO_CASE, KEPT_OPENED_CASE, DIRECT_KEPT_CASE, REPLACED_KEPT_CASE,
                             KEPT_WHILE_RETIRING_CASE)),
    ("never-gone-once-opened", (KEPT_OPENED_CASE, DIRECT_KEPT_CASE)),
    ("gone-at-the-write", (KEPT_OPENED_CASE, DIRECT_KEPT_CASE)),
    ("a-replacement-leaves-the-kept-row", (REPLACED_KEPT_CASE,)),
    ("a-replacement-must-name-the-kept-row", (REPLACED_KEPT_CASE,)),
    ("served", ()), ("offered-to-all", ())])
def test_mutant_the_kept_row(monkeypatch, mutant, broken):
    """Each part of the kept row's rule, mutated, gives another answer or other rows after a step, in the vectors
    named: the row deleted with its component as before; every direct and team private-key row kept, a version-2
    form left or not; a generation judged by its version-2 team private key alone, though an epoch of it keeps no
    version-2 wrap; a row kept only as the last form of its epoch or generation, as the rule before this one did; a
    kept row never deleted by its recipient's verification of their
    new row, or deleted already when that row is written; a replacement of the components that leaves the kept row,
    or that must name it; a kept row served, or offered to every holder."""
    if mutant == "deleted-as-before":
        monkeypatch.setattr(pr, "kept_when_given_up", lambda vault, stored: False)
    elif mutant == "kept-always":
        monkeypatch.setattr(pr, "kept_when_given_up", lambda vault, stored: stored.kind in ("direct", "teampriv"))
    elif mutant == "a-generations-version-2-key-alone":
        monkeypatch.setattr(pr, "keeps_version_2_at", lambda vault, number: number in (
            vault.version_2_epochs if isinstance(vault, pr.DirectVault) else vault.version_2_team_keys))
    elif mutant == "the-last-form-alone":
        monkeypatch.setattr(pr, "kept_when_given_up", _last_form)
    elif mutant == "never-gone-once-opened":
        monkeypatch.setattr(pr, "kept_rows_opened", lambda vault, person, stored: frozenset())
    elif mutant == "gone-at-the-write":
        store = pr.store_write

        def deletes_at_the_write(vault, writer, components, written):
            after = store(vault, writer, components, written)
            mine = {(r["kind"], r["epoch"], r["recipient_id"]) for r, _ in written}
            return replace(after, rows={i: r for i, r in after.rows.items()
                                        if not (r.kept and (r.kind, r.epoch, r.recipient_id) in mine)})
        monkeypatch.setattr(pr, "store_write", deletes_at_the_write)
    elif mutant == "a-replacement-leaves-the-kept-row":
        store = pr.store_write

        def leaves_it(vault, writer, components, written):
            after = store(vault, writer, components, written)
            return replace(after, rows={**after.rows, **{i: r for i, r in vault.rows.items() if r.kept}})
        monkeypatch.setattr(pr, "store_write", leaves_it)
    elif mutant == "a-replacement-must-name-the-kept-row":
        unnamed = pr.leaves_a_row_unnamed
        monkeypatch.setattr(pr, "leaves_a_row_unnamed", lambda vault, rows, added: unnamed(vault, rows, added) or any(
            r.kept and r.kind == "teampriv" and r.epoch in added for r in vault.rows.values()))
    elif mutant == "served":
        served = pr.served
        monkeypatch.setattr(pr, "served", lambda vault, stored: stored.kept or served(vault, stored))
    else:
        offered = pr.offered
        monkeypatch.setattr(pr, "offered", lambda vault, person, stored: stored.kept or offered(vault, person, stored))
    assert sorted(_broken_kept_cases()) == sorted(broken), mutant
    if mutant in ("served", "offered-to-all"):
        with pytest.raises(AssertionError):
            test_a_retired_components_rows_are_kept_for_their_recipient_alone()


def _loss_vaults(entry: dict) -> dict:
    return {e["vault_id"]: _proof_vault(e) for e in entry["vaults"]}


@pytest.mark.parametrize("entry", _refusals("loss-list"), ids=_ids("loss-list"))
def test_the_vaults_a_person_would_lose_by_giving_up_their_key(entry):
    """Envelope design section 10, step 3: the list the page names and the write must carry, with the epochs or
    generations of each vault lost."""
    vaults = _loss_vaults(entry)
    assert pr.lost_vaults(vaults, entry["person_id"]) == entry["lost_vaults"]
    assert pr.lost_vaults_form(entry["lost_vaults"])
    lost = {v: pr.lost_in_vault(vault, entry["person_id"]) for v, vault in vaults.items()}
    assert [{"vault_id": v, ("epochs" if vaults[v].mode == "direct" else "generations"): n}
            for v, n in sorted(lost.items()) if n] == entry["lost_vaults"]
    # What the read names and the write sends back, ready for the body as it is: one form, nothing else.
    body = pr.envelope_retire_body("{}", bytes(32), [], [entry["person_id"]], entry["lost_vaults"], None)
    assert json.loads(body)["lost_vaults"] == entry["lost_vaults"]


def test_another_holder_counts_only_as_a_manager_who_opened_a_wrap():
    """Another holder counts against a loss only if they may manage the vault and have opened, by a verification of
    their own, a wrap of that generation sealed to their key in use; or a version-2 form is left. A manager's key
    rows alone, or rows nobody has verified, or a holder who does not manage the vault, leave the vault lost; a vault
    that retires loses a generation whose version-2 team private key is left but one of whose epochs was born
    version-3 only."""
    lost = {e["name"]: e["lost_vaults"] for e in _refusals("loss-list")}
    assert len(lost) == 11 and sum(1 for v in lost.values() if v) == 8
    assert [e["generations"] for e in lost["a protected vault: the member gives up their key; the back-fill's "
                                           "writer manages the vault and holds both generations, but has opened "
                                           "neither"]] == [[2, 3]]
    assert lost["a protected vault: the member gives up their key; the back-fill's writer has opened both "
                "generations"] == []
    assert [e["generations"] for e in lost["a protected vault: the member gives up their key; the back-fill's "
                                           "writer has opened generation 3 alone"]] == [[2]]
    assert [e["generations"] for e in lost["a vault that retires: generation 3 keeps its version-2 team private "
                                           "key, but its epoch 7 was born version-3 only"]] == [[3]]
    assert lost["a vault that moves: the member gives up their key; every generation keeps its version-2 forms"] == []


def test_the_vaults_lost_are_named_in_the_order_of_their_ids():
    """The loss names its vaults in ascending order of their ids, whatever order they are read in: the vector gives
    two vaults lost with the later id first, and the list it names has the earlier first."""
    (entry,) = [e for e in _refusals("loss-list") if e["name"].startswith("two protected vaults:")]
    given = [v["vault_id"] for v in entry["vaults"]]
    named = [v["vault_id"] for v in entry["lost_vaults"]]
    assert given == sorted(given, reverse=True) and named == sorted(given)
    assert [v["generations"] for v in entry["lost_vaults"]] == [[2, 3], [2, 3]]
    vaults = _loss_vaults(entry)
    assert pr.lost_vaults(dict(reversed(list(vaults.items()))), entry["person_id"]) == entry["lost_vaults"]


def test_a_vault_lost_in_part_names_the_same_epochs_as_one_lost_in_whole():
    """14.5: what is bound is which vaults and which epochs or generations of each; whether a vault is lost in whole
    is named, not bound. The pending person who also holds epoch 2, which keeps its version-2 form, loses the vault
    in part; without it, in whole; the epochs lost, and so the body, are the same."""
    by_name = {e["name"]: e for e in _refusals("loss-list")}
    whole = by_name["a protected direct vault: the pending person gives up their key; the manager's rows of epochs 3 "
                    "and 4 are not verified"]
    part = by_name["a direct vault: the pending person gives up their key; they also hold epoch 2, which keeps its "
                   "version-2 form, so the vault is lost in part, with the same epochs"]
    assert part["lost_vaults"] == whole["lost_vaults"] and [e.get("epochs") for e in part["lost_vaults"]] == [[3, 4]]
    (direct,) = [v for v in _loss_vaults(part).values() if v.mode == "direct"]
    held = direct.members[part["person_id"]]
    assert held == {2, 3, 4} and pr.keeps_version_2_at(direct, 2)
    (direct,) = [v for v in _loss_vaults(whole).values() if v.mode == "direct"]
    assert direct.members[whole["person_id"]] == {3, 4}


@pytest.mark.parametrize("mutant", ["key-rows-count", "any-holder-counts", "unverified-counts",
                                    "a-generations-version-2-key-is-enough"])
def test_mutant_the_vaults_lost(monkeypatch, mutant):
    """Each part of the rule, mutated, gives another list in a vector: a manager's key row counted as opened; a
    holder who does not manage the vault counted; a row nobody has verified counted; a generation's version-2 team
    private key counted though an epoch of it keeps no version-2 wrap."""
    if mutant == "key-rows-count":
        monkeypatch.setattr(pr, "opened_by", lambda vault, person, number: number in pr._held_by(vault, person))
    elif mutant == "any-holder-counts":
        monkeypatch.setattr(pr, "_managers_of", lambda vault: pr._holders_now(vault))
    elif mutant == "unverified-counts":
        monkeypatch.setattr(pr, "opened_by", lambda vault, person, number: any(
            r.kind == pr._holding_kind(vault) and r.epoch == number and r.recipient_id == person and not r.kept and
            pr.served(vault, r) for r in vault.rows.values()))
    else:
        monkeypatch.setattr(pr, "keeps_version_2_at", lambda vault, number: number in (
            vault.version_2_epochs if isinstance(vault, pr.DirectVault) else vault.version_2_team_keys))
    assert any(pr.lost_vaults(_loss_vaults(e), e["person_id"]) != e["lost_vaults"] for e in _refusals("loss-list"))


@pytest.mark.parametrize("entry", _refusals("leaving"), ids=_ids("leaving"))
def test_a_leaving_names_what_nobody_who_stays_has_opened(entry):
    """v3 section 16.1: before a removal, a switching off or a deletion, the epochs or generations nobody who stays
    has opened, which the page names before it asks for a confirmation; the server never refuses the leaving."""
    assert pr.unopened_after_leaving(_proof_vault(entry["vault"]), entry["person_id"]) == entry["unopened"]


@pytest.mark.parametrize("mutant", ["managers-only", "key-rows-count", "the-leaver-counts"])
def test_mutant_the_leaving_warning(monkeypatch, mutant):
    """The leaving warning, mutated, names other epochs or generations in a vector: only managers who stay counted
    (a holder who stays and opened them is enough); a key row counted as opened; the person who leaves counted."""
    if mutant == "managers-only":
        holders = pr._holders_now
        monkeypatch.setattr(pr, "_holders_now", lambda vault: holders(vault) & pr._managers_of(vault))
    elif mutant == "key-rows-count":
        monkeypatch.setattr(pr, "opened_by", lambda vault, person, number: number in pr._held_by(vault, person))
    else:
        opened = pr.opened_by
        monkeypatch.setattr(pr, "unopened_after_leaving", lambda vault, person: sorted(
            n for n in frozenset().union(*(pr._held_by(vault, p) for p in pr._holders_now(vault)))
            if not pr.keeps_version_2_at(vault, n) and not any(opened(vault, q, n) for q in pr._holders_now(vault))))
    assert any(pr.unopened_after_leaving(_proof_vault(e["vault"]), e["person_id"]) != e["unopened"]
               for e in _refusals("leaving"))


@pytest.mark.parametrize("entry", _refusals("demotion"), ids=_ids("demotion"))
def test_a_demotion_names_what_nobody_who_stays_and_manages_has_opened(entry):
    """v3 section 16.1: before a demotion, the epochs or generations nobody who stays and may manage the vault's keys
    has opened, which the page names before it asks for a confirmation; the server never refuses the demotion."""
    assert pr.unopened_after_demotion(_proof_vault(entry["vault"]), entry["person_id"]) == entry["unopened"]


@pytest.mark.parametrize("mutant", ["any-holder-who-stays", "the-demoted-counts"])
def test_mutant_the_demotion_warning(monkeypatch, mutant):
    """The demotion warning, mutated, names other generations in a vector: any holder who stays counted (the member
    who opened both, who may not re-grant them); the person demoted counted (the one manager who opened both)."""
    if mutant == "any-holder-who-stays":
        monkeypatch.setattr(pr, "_managers_of", lambda vault: pr._holders_now(vault))
    else:
        holders = pr._holders_now
        monkeypatch.setattr(pr, "unopened_after_demotion", lambda vault, person: sorted(
            n for n in frozenset().union(*(pr._held_by(vault, p) for p in holders(vault)))
            if not pr.keeps_version_2_at(vault, n) and
            not any(pr.opened_by(vault, q, n) for q in pr._managers_of(vault) & holders(vault))))
    assert any(pr.unopened_after_demotion(_proof_vault(e["vault"]), e["person_id"]) != e["unopened"]
               for e in _refusals("demotion"))


@pytest.mark.parametrize("entry", _refusals("passed-over"), ids=_ids("passed-over"))
def test_a_rotation_names_whom_it_passes_over(entry):
    """v3 section 10.1, "Rotations and holders without a key in use": the holders of the current epoch or
    generation with no key in use, whom the rotation's answer names in ``passed_over``; it is never refused for
    them."""
    assert pr.passed_over(_proof_vault(entry["vault"])) == entry["passed_over"]


@pytest.mark.parametrize("mutant", ["a-waiting-key-counts", "every-holder", "nobody"])
def test_mutant_whom_a_rotation_passes_over(monkeypatch, mutant):
    """Whom a rotation passes over, mutated, differs in a vector: a waiting key taken as a key in use; every holder
    named, whatever their key; nobody named."""
    if mutant == "a-waiting-key-counts":
        monkeypatch.setattr(pr, "_has_active_component", lambda vault, person: any(
            p == person and s in ("active", "pending-pop") for p, s in pr._person_components(vault).values()))
    elif mutant == "every-holder":
        monkeypatch.setattr(pr, "_has_active_component", lambda vault, person: False)
    else:
        monkeypatch.setattr(pr, "passed_over", lambda vault: [])
    assert any(pr.passed_over(_proof_vault(e["vault"])) != e["passed_over"] for e in _refusals("passed-over"))


def test_a_team_private_key_row_is_stored_only_once_its_generation_has_components():
    """The rule of v3 section 3.2: the same team private-key row of generation 2, which has no components, is taken in
    the same write as them and refused without them; at the store it is refused while the generation has no hybrid
    component or a retired one."""
    accepted = _case("a wrap write: a team private-key row in the same write as its generation's components")
    refused = _proof_refusal("a team private-key row of a generation that has no components, without them")
    assert accepted["kind"] == "wrap-write" and refused["case"] == accepted["name"]
    assert refused["answer"] == pr.NO_ACTIVE_COMPONENTS == "generation-components-not-active"
    with_them, without = json.loads(_bytes(accepted["body"])), json.loads(_bytes(refused["body"]))
    assert with_them["rows"] == without["rows"] and [(r["kind"], r["epoch"]) for r in without["rows"]] == [
        ("teampriv", 2)]
    assert {c["generation"] for c in with_them["components"]} == {2} and without["components"] == []
    stores = [r for r in _v3_stores() if r["answer"] == pr.NO_ACTIVE_COMPONENTS]
    assert [r["write"]["kind"] for r in stores] == ["teampriv"] * 2
    status = [{c["generation"]: c["status"] for c in r["vault"]["team_components"]}.get(2) for r in stores]
    assert status == [None, "retired"]


def test_the_lost_epoch_vectors_leave_out_every_epoch_without_a_version_2_wrap_by_design():
    """Refused only for an epoch that keeps no version-2 team data-key wrap while its generation keeps its version-2
    value; an epoch from the lower of ``retirement_epoch`` and ``v3_only_epoch`` on was born version-3 only; and
    once no version-2 form of any kind is left, no team data-key row of an earlier epoch is taken, while the current
    epoch's is (v3, 10.1 and 16.2)."""
    by_name = {e["name"]: e for e in _refusals("lost-epoch")}
    answers = {n: e["answer"] for n, e in by_name.items()}
    assert sorted(answers.values()) == ["accepted"] * 5 + ["epoch-lost-its-version-2-wrap", "no-version-2-form-left"]
    for name, entry in by_name.items():
        vault, epoch = entry["vault"], entry["epoch"]
        generation = {e["epoch"]: e["generation"] for e in vault["epoch_generations"]}[epoch]
        kept = generation in {k["generation"] for k in vault["version_2_team_keys"]}
        marks = [vault[k] for k in ("retirement_epoch", "v3_only_epoch") if vault.get(k) is not None]
        by_design = bool(marks) and epoch >= min(marks)
        lost = kept and epoch not in vault["version_2_team_epochs"] and not by_design
        expected = "epoch-lost-its-version-2-wrap" if lost else "accepted"
        earlier = epoch < vault["dek_epoch"]
        assert entry["answer"] == (expected if _keeps_a_version_2_form(vault) or not earlier
                                   else "no-version-2-form-left"), name
        assert not any(r["kind"] == "team" and r["epoch"] == epoch for r in vault["rows"]), name
    born = by_name["a team data-key row of an epoch born version-3 only, while its generation keeps its version-2 "
                   "value"]["vault"]
    assert born["retirement_epoch"] == born["v3_only_epoch"] == born["dek_epoch"] == 8
    later = by_name["a team data-key row of the epoch retirement made, after a later version-3-only rotation"]
    assert later["vault"]["retirement_epoch"] == later["epoch"] < later["vault"]["v3_only_epoch"]
    alone = by_name["a team data-key row of an epoch at v3_only_epoch, with retirement_epoch unset, while its "
                    "generation keeps its version-2 value"]
    assert "retirement_epoch" not in alone["vault"] and alone["vault"]["v3_only_epoch"] == alone["epoch"] == 8
    assert alone["epoch"] not in alone["vault"]["version_2_team_epochs"] and alone["answer"] == "accepted"
    refused = _proof_refusal("a generation back-fill with the team data-key row of an epoch that lost its version-2 "
                             "wrap, while its generation keeps its version-2 value")
    assert refused["answer"] == "epoch-lost-its-version-2-wrap" and refused["kind"] == "wrap-write"
    assert 5 not in refused["vault"]["version_2_team_epochs"] and "v3_only_epoch" not in refused["vault"]
    assert pr.LOST_EPOCH_ROW in pr.PROOF_ANSWERS
    rows = json.loads(_bytes(_case(refused["case"])["body"]))["rows"]
    assert {(r["kind"], r["epoch"]) for r in rows} == {("teampriv", 2), ("team", 5)}


def test_a_failure_reports_reporter_is_judged_as_a_manager_when_the_close_is_asked_for():
    """A reporter who managed the vault's keys when they reported and no longer does is closed like any other;
    one made a manager since the report is not. Taking that right away is the way out when a managing person
    reports every new write of a shared row."""
    name = "a close of a failure report whose reporter managed the vault's keys when reporting and no longer does"
    (entry,) = [e for e in _refusals("report-step") if e["name"] == name]
    member = entry["steps"][0]["person_id"]
    assert member in entry["vault"]["managers"]
    assert _answers(name) == ["accepted", "reporter-manages", None, "accepted", "failure-report-closed"]
    assert (entry["steps"][2]["change"], entry["steps"][2]["person_id"]) == ("stop-managing", member)
    steps = list(_replay(entry))
    reported = steps[0][2]
    row = reported.rows[entry["steps"][0]["rows"][0]["row_id"]]
    closer = entry["steps"][1]["person_id"]
    assert pr.close_row_decision(closer, member, reported, row) == "reporter-manages"
    demoted = pr.stop_managing(reported, member)
    assert pr.close_row_decision(closer, member, demoted, row) == "accepted"
    assert pr.close_row_decision(closer, member, pr.make_manager(demoted, member), row) == "reporter-manages"
    assert row.holdings == demoted.rows[row.row_id].holdings and pr.open_reporters(demoted, row) == {member}


def test_a_generation_back_fill_replaces_another_managers_components_while_no_row_of_it_counts():
    case = _case(REPLACING_WRITE)
    vault = case["vault"]
    assert {c["generation"] for c in vault["team_components"]} >= {2}
    assert {w["generation"]: w["person_id"] for w in vault["component_writers"]}[2] != case["account"]["person_id"]
    written = {(r["kind"], r["epoch"]) for r in json.loads(_bytes(case["body"]))["rows"]}
    stored = {(r["kind"], r["epoch"]) for r in vault["rows"]}
    assert written <= stored
    assert _run_proof_check(_proof_state(case)) == "accepted"
    names = ("a generation back-fill over components of a generation a row of which counts",
             "a generation back-fill over components its own writer wrote",
             "a generation back-fill over components of a generation with no version-2 value left",
             "a back-fill over components of a generation with an epoch that has no version-2 team data-key wrap")
    for name in names:
        refusal = _proof_refusal(name)
        assert refusal["case"] == REPLACING_WRITE and refusal["answer"] == "component-refused"
        assert set(refusal) == {"name", "kind", "case", "route", "vault", "header", "answer"}


def test_whether_a_generations_components_may_be_replaced_is_read_now():
    """The components of a generation are replaced only by a manager who holds it and did not write them, while it
    keeps its version-2 value and every epoch of it its version-2 team data-key wrap, and while no row of it counts
    now: a verification that does not count, a writer's own while another person holds the generation, locks
    nothing."""
    case = _case(REPLACING_WRITE)
    vault = _proof_vault(case["vault"])
    writer = case["account"]["person_id"]
    assert pr.generation_replaceable(vault, 2, writer) is True
    assert pr.generation_replaceable(replace(vault, keys=replace(vault.keys, managers=vault.keys.managers - {writer})),
                                     2, writer) is False
    no_value = {g: k for g, k in vault.version_2_team_keys.items() if g != 2}
    assert pr.generation_replaceable(replace(vault, version_2_team_keys=no_value), 2, writer) is False
    team = next(r for r in vault.rows.values() if r.kind == "team" and vault.keys.epoch_generations.get(r.epoch) == 2)
    holders = {p for p, held in vault.keys.holders.items() if 2 in held}
    checker = next(p for p in sorted(holders) if pr.holds_row_key(vault, p, team))
    other = next(p for p in sorted(holders) if p != checker)
    # The checker's own row, verified by them while another person holds the generation: it does not count.
    own = replace(team, created_by=checker, verified=True, verified_by=checker)
    by_own = replace(vault, rows={**vault.rows, team.row_id: own})
    assert pr.holds_row_key(by_own, checker, own) and pr.verification_counts(by_own, own) is False
    assert pr.generation_replaceable(by_own, 2, writer) is True
    # Another person's row the checker verified: it counts.
    counted = replace(own, created_by=other)
    by_other = replace(vault, rows={**vault.rows, team.row_id: counted})
    assert pr.counts_as_verified(by_other, counted) is True
    assert pr.generation_replaceable(by_other, 2, writer) is False


def test_a_write_replacing_components_replaces_only_team_rows_of_another_recipient():
    """The exception of a write that replaces a generation's components covers that generation's team and team
    private-key rows only: a name-index or direct row of another recipient is kept."""
    for name in (INDEX_REPORT, "an account statement: a report of a direct row given by an earlier-files grant"):
        case = _case(name)
        vault = _proof_vault(case["vault"])
        stored = vault.rows[_rows_of(case)[0]["row_id"]]
        writer = next(m for m in vault.managers if m != stored.recipient_id)
        field = "version_2_index" if stored.kind == "index" else "version_2_epochs"
        kept = replace(vault, **{field: frozenset({stored.epoch})})
        assert pr.replacement_decision(kept, stored, writer, replaces_components=True) == "another-recipients-row-kept"
        reported = _reported(kept, stored, failed_by=frozenset({stored.recipient_id}))
        assert pr.replacement_decision(kept, reported, writer, replaces_components=True) == "accepted"


def test_a_name_index_row_written_over_another_members_row_is_kept_but_under_an_exception():
    """A name-index row already stored for another member is replaced by a manager's write only while its version
    keeps a version-2 form and that member's failure report on it is open; after that only by the re-grant of 10.1,
    when the row was never verified and that member's own report on it still stands."""
    case = _case(INDEX_WRITE)
    (written,) = json.loads(_bytes(case["body"]))["rows"]
    writer = case["account"]["person_id"]
    assert written["kind"] == "index" and written["recipient_id"] != writer
    assert all((r["kind"], r["epoch"], r["recipient_id"]) != ("index", written["epoch"], written["recipient_id"])
               for r in case["vault"]["rows"])
    assert _run_proof_check(_proof_state(case)) == "accepted"
    row = {"row_id": written["row_id"], "vault_id": case["vault"]["vault_id"], "kind": "index",
           "epoch": written["epoch"], "recipient_id": written["recipient_id"], "component": written["component"],
           "wrap_sha256": "ab" * 32, "created_by": writer}

    def answer(stored: dict, version_2: list) -> str:
        vault = {**case["vault"], "rows": [*case["vault"]["rows"], stored], "version_2_index": version_2}
        return _run_proof_check(_proof_state({**case, "vault": vault}))

    reported = {**row, "failed_by": [written["recipient_id"]]}
    assert answer(row, [written["epoch"]]) == "another-recipients-row-kept"
    assert answer(reported, [written["epoch"]]) == "accepted"
    assert answer(reported, []) == "accepted"
    assert answer({**row, "failed_by": [writer]}, []) == "another-recipients-row-kept"
    assert answer(row, []) == "another-recipients-row-kept"
    # The write names the stored row by its own id; under another id it is refused before anything else.
    assert answer({**reported, "row_id": "7d0c4a8e-3b1f-4c2d-9e6a-5f8b7c6d5e4f"}, [written["epoch"]]) == \
        "row-id-not-the-stored-rows"


def test_a_manager_closes_a_recorded_report_too_and_names_a_reporter_by_id():
    """A close names its reporter by id, and takes a report recorded with no effect as well as an open one: both
    count toward the reporter's limits until closed."""
    (entry,) = [e for e in _refusals("replacement")
                if e["name"] == "a manager's write over a team data-key row whose failure report was recorded with no "
                                "effect"]
    vault = _proof_vault(entry["vault"])
    stored = vault.rows[entry["row_id"]]
    (reporter,) = stored.recorded_by
    assert not stored.failed_by and not pr.open_reporters(vault, stored)
    vaults = {vault.vault_id: vault}
    manager = _caller(vaults, entry["writer"])
    rows = [{"row_id": stored.row_id, "epoch": stored.epoch, "wrap_sha256": stored.wrap_sha256.hex()}]
    body = pr.statement_body("failure-closed", vault_id=vault.vault_id, reporter_id=reporter, rows=rows)
    assert pr.report_count(vault, reporter) == 1
    answer, after = pr.apply_statement(manager, vaults, body)
    closed = after[vault.vault_id].rows[stored.row_id]
    assert answer == "accepted" and not closed.recorded_by and (reporter, stored.wrap_sha256) in closed.closed
    assert pr.report_count(after[vault.vault_id], reporter) == 0
    bad = body.replace(reporter.encode(), b"not a person id")
    assert bad != body and pr.statement_decision(manager, vaults, bad) == "malformed"


def test_a_re_grant_never_replaces_another_members_row_but_under_an_exception():
    for name in ("a re-grant over another member's stored row with no failure report open",
                 "a re-grant over another member's once-verified row with their failure report open, once no "
                 "version-2 value is left",
                 "a re-grant over another member's stored direct row of an earlier epoch, after protection",
                 "a re-grant over another member's stored direct row of the current epoch, after protection"):
        refusal = _proof_refusal(name)
        assert refusal["answer"] == "another-recipients-row-kept"
        base = _case(refusal["case"])
        written = {(r["kind"], r["epoch"], r["recipient_id"], r["component"])
                   for r in json.loads(_bytes(base["body"]))["rows"]}
        stored = {(r["kind"], r["epoch"], r["recipient_id"], r["component"]) for r in refusal["vault"]["rows"]}
        assert written & stored and all(k[2] != base["account"]["person_id"] for k in written & stored)


def test_the_close_is_a_statement_of_a_manager_under_the_proof_of_a_report():
    case = _case(CLOSE)
    value = json.loads(_bytes(case["body"]))
    assert list(value) == ["statement", "vault_id", "reporter_id", "rows"] and value["statement"] == "failure-closed"
    assert case["account"]["person_id"] in case["vault"]["managers"]
    stored = {r["row_id"]: r for r in case["vault"]["rows"]}
    for row in value["rows"]:
        assert stored[row["row_id"]]["kind"] == "team"
        assert value["reporter_id"] in stored[row["row_id"]]["failed_by"]
        assert row["wrap_sha256"] == "".join(stored[row["row_id"]]["wrap_sha256"])
    answers = {r["name"]: r["answer"] for r in PROOF_REFUSALS if r["case"] == CLOSE}
    assert answers == {"a close by a holder who does not manage the vault": "not-a-manager",
                       "a close of a failure report on a team private-key row": "recipient-decides",
                       "a close naming a person with no failure report on the row": "no-open-failure-report",
                       "a close of a failure report whose reporter manages the vault's keys": "reporter-manages",
                       "a close of a failure report on a row of another vault": "no-such-row"}
    assert pr.CLOSABLE_KINDS == ("team",)


def test_every_answer_of_a_report_is_given_by_a_vector():
    given = {r["answer"] for r in PROOF_REFUSALS if r["kind"] == "account-statement"}
    given |= {s.get("answer") for e in _refusals("report-step") for s in e["steps"]}
    assert set(pr.REPORT_ANSWERS) <= given, sorted(set(pr.REPORT_ANSWERS) - given)
    assert _proof_refusal("a statement over a challenge issued to another person")["answer"] == "no-challenge"
    challenge = _proof_refusal("a statement over a challenge issued to another person")["challenge"]
    assert challenge["person_id"] != _case(_proof_refusal("a statement over a challenge issued to another person")[
        "case"])["account"]["person_id"]


def test_retirement_needs_the_components_of_every_generation_kept_and_held():
    unconfirmed = _retirement("a vault whose generation 2 keeps its version-2 value and has a holder, but no "
                              "components")
    unheld = _retirement("the same vault once no one holds generation 2")
    assert (unconfirmed["answer"], unheld["answer"]) == ("components-not-confirmed", "allowed")
    for entry in (unconfirmed, unheld):
        assert 2 not in {c["generation"] for c in entry["vault"]["team_components"]}
        assert 2 in {k["generation"] for k in entry["vault"]["version_2_team_keys"]}
    assert any(2 in h["generations"] for h in unconfirmed["vault"]["holders"])
    assert not any(2 in h["generations"] for h in unheld["vault"]["holders"])


PINS = {
    (V3_DOC, "### 3.2 "): [
        "While T keeps its version-2 value, every epoch of T keeps its version-2 team data-key wrap or has no "
        "`0x0213` row, and no row of T counts (10.1), another manager who holds T, not the one who wrote the "
        "components (`created_by`), may replace the components together with their rows, in one transaction of "
        "the same shape. When T's seed reaches nobody, any manager who holds T may replace them, their writer "
        "too, and a `0x0213` row of T that counts does not stop it: no `0x0223` row of T is served (3.3) "
        "without an open failure report on it, so no holder can open T's team private key through the vault and"
        " none can check a `0x0213` row of T either (a holder who lost their component, 10.1, or whose row was "
        "withheld).",
        "A write of T's components, the first or a replacement, names again every `0x0213` and `0x0223` row of T the "
        "server holds but a kept one, or it is refused, so no row is left sealed to components that are gone.",
        "A kept `0x0223` row of T is deleted by that write, which neither names it nor waits for it: it is sealed to a "
        "component its person gave up, so no write can name it, and the seed it holds belongs to the components that "
        "go (3.3, \"The kept row of a key given up\").",
        "An epoch born version-3 only (16.2) has no version-2 wrap, and its `0x0213` row could not be written again, "
        "so while it has that row its generation's components are never replaced.",
        "An epoch whose version-2 wrap was lost and that has no `0x0213` row (after a restore from an old "
        "backup) holds nothing the components could strand, and does not stop a replacement. That, and a row "
        "with an open failure report (10.1), are the only cases in which another recipient's stored component "
        "or row is replaced while the row keeps a version-2 form; for a row that keeps none, after protection or at "
        "an epoch born version-3 only while the vault is `retiring`, neither applies, and only the re-grant of 10.1 "
        "replaces another recipient's row: one never verified, not a `0x0213` row, whose own recipient's failure "
        "report on it still stands.",
        "No `0x0213` or `0x0223` row of T is stored before T's components: only while T's hybrid `wrap` component is "
        "`active`, stored already or written by the same request (`generation-components-not-active`), since a row "
        "sealed before them would seal a seed of components that do not exist, and the first write of the components "
        "would have to name it and could not replace it.",
        "Every write of such rows meets this: the generation back-fill and a team rotation write the components in "
        "the same request as the rows, a version-3-only data-key rotation seals to the current generation's "
        "component, which the back-fill made, a version-3-only creation or owner reset that makes a generation writes "
        "its components with its rows, a member added gets a `0x0223` of a generation only once it has components "
        "(before, the back-fill writes theirs with them), and a re-grant reaches only generations whose components "
        "retirement needed.",
    ],
    (V3_DOC, "### 3.3 "): [
        "| `failed_at` | when a failure report on it took effect (10.1); whether one is open is read from its reports "
        "|",
        "**Failure reports** are kept in `key_wrap_reports`, at most one `open` or `recorded` row per `key_wraps` "
        "row and reporter, beside any number of `closed` ones (a unique index where the state is not `closed`): the"
        " reporter, the wrap's vault (`vault_id`, named with the wrap in one composite foreign key to the wrap's "
        "`id` and `vault_id`, so the two cannot disagree; a link token's row of no vault takes no report), when, "
        "the SHA-256 of the wrap the report named, the reporter's holding of the row's key when they made it (the "
        "id of their key row, that row's `activation_count` then, and the id of their component, 10.1), and its "
        "state: `open` (it took effect), `recorded` (it was recorded with no effect) or `closed` (a manager closed "
        "it, recorded with the manager and when). Its wrap, its vault and its reporter are `ON DELETE CASCADE`: a "
        "report goes with its vault, with its wrap and with its reporter's account; the manager who closed it is "
        "`ON DELETE SET NULL`. Two partial indexes where the state is `open` or `recorded`, one on `vault_id` and "
        "the unique one on (reporter, row), answer the limits of 10.1 per vault, per person and overall. A new "
        "write of the row deletes its `open` and `recorded` reports and keeps its `closed` ones. A report that has "
        "lapsed keeps its stored state (`open` or `recorded`): lapsing is read, never stored. So the reporter's next "
        "report on the same row is written into that row, an update, never a second row beside it, which the unique "
        "index would refuse. An `open` or "
        "`recorded` report stands only while its reporter holds the row's key through that same holding (10.1), and"
        " only while the reporter is the vault's owner or a member whose `vault_members.added_at` is not later than"
        " the report's `reported_at`. A report made through a name-index row keeps no count "
        "(`reporter_key_row_activation` is NULL): that membership rule is what ends it when its reporter is removed"
        " and added again. This is read when it is needed, never stored.",
        "A row is served as usable only if the first two of these hold, and counts toward any check (the "
        "preconditions and the state of section 16, a temporary credential's key authority, a task's progress) only "
        "if all three hold:",
        "- no failure report on it is open (10.1). A row with an open failure report stays served, and only loses its "
        "count.",
    ],
    (V3_DOC, "### 3.3 ") + ("the two floors",): [
        "- **the data floor:** the lowest data-key epoch still in use by the vault's records (files, folder and vault "
        "names, the epochs a hold kept), as the retirement of old epochs computes it today, capped at the current "
        "epoch. It applies to direct and team data-key rows only;",
        "- **the team floor:** the lowest team generation that a surviving `0x0213` row or `vaults.team_key` entry "
        "belongs to. It applies to team private-key rows, `0x0223` rows and team components. It is never the current "
        "generation merely because `vaults.team_key` is NULL, as it is after retirement;",
        "A vault under a legal hold is skipped. Where a floor cannot be computed, nothing is deleted. A manager's "
        "retirement of a vault's old epochs uses the same two floors.",
        "So in a hierarchical vault whose `vaults.team_key` is NULL, after retirement, the team floor is the lowest "
        "generation of a `0x0213` row at or above the data floor; with neither such a row nor such an entry, no team "
        "private-key row, `0x0223` row or component is deleted. A data floor is never above the current epoch, even "
        "when the records name a higher one, so the current epoch's rows always stay.",
        "A manager's retirement of old epochs also deletes the vault's `vault_key_proofs` rows of epochs below the "
        "data floor, and no other: the row of every epoch at or above the data floor stays, the current epoch's "
        "always, because a direct epoch's key check (rule 2 of 10.1) and the lineage tags members check are read from "
        "them, and every key change of a direct vault proves against its current epoch's proof key",
        "The 0.40.0 route differs from these floors in three ways, which the release that ships version-3 rows "
        "changes: it reads the team floor from `vaults.team_key` entries alone, it takes the current generation as the "
        "team floor when no entry survives, and it knows no `key_wraps` row. What it does to a vault meanwhile is in "
        "section 13.",
        "which reads the verifier's standing from the rows now, at each check.",
    ],
    (V3_DOC, "## 13. "): [
        "- an older image's retirement of old epochs (the route of 0.40.0, `POST /ecc/vaults/{id}/retire-version`) "
        "deletes no `key_wraps` row: it does not know the table.",
        "deletes the direct rows below that floor and the `vault_key_proofs` rows below it; and deletes the version-2 "
        "team private-key rows below its team floor, which it reads from the surviving `vaults.team_key` entries "
        "alone. When no entry survives, it takes the current generation as the team floor and deletes the team "
        "private-key row of every older generation.",
        "On a protected vault, where `vaults.team_key` is NULL, it happens at every call, whatever epochs are in use: "
        "those rows are what membership and holding are read from (16.2), so the `0x0223` and `0x0213` rows of older "
        "generations whose epochs are still in use are no longer served, and their files open for nobody until the "
        "newer release returns.",
    ],
    (V3_DOC, "## 10. "): [
        "There are two exceptions, both only while the row keeps a version-2 form (10.1): a generation "
        "back-fill no row of whose generation counts yet, which another manager who holds the generation may "
        "replace together with its components (3.2); and a row with an open failure report, which a manager "
        "settles by writing it again (10.1). For a row that keeps no version-2 form, after protection or at an "
        "epoch born version-3 only while the vault is `retiring` (16.2), neither applies, and one narrower "
        "exception does: a manager writes again a member's row that was never verified, not a `0x0213` row, while that "
        "member's own failure report on it still stands (the re-grant of 10.1). A row that counts is never "
        "replaced, by anyone, but a `0x0213` row of a generation whose seed reaches nobody, which a write of "
        "the generation's components names again (3.2);",
        "and for a team private-key wrap, a recipient who holds no active team private-key row at its generation, or a "
        "generation whose hybrid `wrap` component is not `active`, stored or written by the same request (3.2);",
        "- for a team private-key (`0x0223`) wrap, its generation's hybrid `wrap` component is `active`, stored "
        "already or written by the same request (`generation-components-not-active`, 3.2); a team data-key wrap "
        "needs it already as the component it is sealed to;",
        "**Two holders acting together.** The second-holder rule protects against one dishonest holder, not two who "
        "act together. A person who may manage the vault's keys and another holder of the same generation can make a "
        "bad `0x0213` row count: the first writes it, the second verifies it. An honest holder's failure report on it "
        "is then only recorded: it raises the alert, naming the reporter, and holds nothing back, the row may not be "
        "written again, and the manager of the two may run retirement. Once retirement removes the version-2 form, "
        "the files, folder names and vault name of that epoch open through the vault for no holder of its "
        "generation, the honest ones included; only a copy of the data key someone kept outside the vault still "
        "opens them.",
        "The two cannot read anything they do not hold, make a row of a generation neither of them holds count, make "
        "an honest holder's own `0x0223`, direct or name-index row count, or confirm bad components while an honest "
        "holder of the generation is present, since that holder's own `0x0223` then never counts and retirement "
        "waits for it; a direct vault has no shared row. Removing the verifier before retirement runs leaves the row "
        "uncounted, so the vault stays on version 2 and every file keeps opening. No stronger rule, such as every "
        "other holder's verification of the row, is required: a manager can already delete the vault's files, so "
        "such a pair gains little, and a table of each row's verifiers can be added later without changing any "
        "stored form.",
    ],
    (V3_DOC, "### 10.1 "): [
        "- no row with the same unique key counts as verified now (below), and another recipient's row is "
        "replaced only under the exceptions of section 10. A row that counts is never replaced, by anyone, but "
        "a `0x0213` row of a generation whose seed reaches nobody, with its components (3.2); a row with an "
        "open failure report may be, while it keeps a version-2 form.",
        "Whether it keeps one is judged by its kind: a direct or team data-key (`0x0213`) row by its epoch (for a "
        "team data-key row, an entry of `vaults.team_key` at that epoch), a team private-key (`0x0223`) row by its "
        "generation, a name-index row by its version.",
        "Every row a statement names must be a row of the vault the statement names; any other row, a row of another "
        "vault included, is no such row and refuses the whole statement.",
        "A verification report of a row with an open failure report is refused: a manager first writes the row again, "
        "or closes the report (below). On a row that counts, a further verification changes nothing; on a row whose "
        "verification does not count, a later verification is recorded in its place.",
        "**Counts now.** Wherever these rules let a verification stop a failure report or a replacement, the row must "
        "count now: its verification meets the second-holder rule below at that moment, read under the vault row lock "
        "with its holders and verifiers as they are now, and no failure report on it is open. A verification that "
        "does not count locks nothing: a writer's own `0x0213`, verified while another person holds its generation, "
        "still takes a failure report and may still be written again.",
        "- it takes effect, setting `failed_at`, only on a row that does not count now, and only while the row still "
        "keeps a version-2 form, judged by its kind as above. The row stays served, since the version-2 form beside "
        "it still opens; it only loses its count until it is settled;",
        "- on a row that counts now it is recorded and raises the alert, naming the reporter, and changes nothing, as "
        "once no version-2 form is left;",
        "- a manager settles it by writing the row again, which clears `verified_at`, `verified_by` and `failed_at`; "
        "the new row needs its own verification. Retirement is refused while any row of the vault has an open failure "
        "report (16.1), so a failure never survives into a protected vault and decides nothing there;",
        "- for a row every holder opens with the same key, a `0x0213` team data-key row, a manager who holds its "
        "generation may instead close one reporter's report without writing the row again: only on the manager's own "
        "passing check of the bytes read back from the server in a later request, as above, made under the same "
        "identity proof as a report and naming the reporter (`failure-closed`, key-proof design, section 14.3). A "
        "report whose reporter manages the vault's keys is not closed: they settle it themselves by writing the row "
        "again, and a close would only keep bytes they found bad beyond their reach. Whether the reporter manages the "
        "vault's keys is judged when the close is asked for, not when the report was made: a reporter who no longer "
        "manages them is an ordinary reporter again, and is closed like any other. Taking that right away is the way "
        "out when a person who manages the vault's keys reports every new write of a shared row. The audit log "
        "records the close with the manager's and the reporter's names. A closed report is not open, and "
        "the same reporter's report of the same row is refused until the row holds new bytes (another `wrap_sha256`), "
        "so no holder can report a shared row again after every new write, for ever;",
        "- a team private-key (`0x0223`), direct or name-index row is its recipient's alone: no manager closes a "
        "report on it, and the report holds back only that row, until a new write or the recipient's removal ends it;",
        "- a report records the reporter's holding of the row's key when they make it: the id of their key row at the "
        "row's epoch or generation (for a name-index row, of their name-index row), that key row's `activation_count` "
        "at that moment (`reporter_key_row_activation`; none for a name-index row, which keeps no count), and the id of"
        " the component it reaches them through (for a `0x0213` row, their `active` component). It stands only while "
        "that same key row is active with the same `activation_count` and the same component, and lapses when the "
        "holding ends: they are removed from the vault, their key row is switched off, or their component is retired. "
        "Adding a removed member again switches their key row on again, which raises its `activation_count`, or writes "
        "a new one; either, or a new component, makes a new holding, so an old report of theirs stays lapsed; a new "
        "report of theirs takes its place, in the same row: a lapsed report keeps its stored state, `open` or "
        "`recorded`, since lapsing is read and never stored, so the new report writes that row again and never adds "
        "a second one; the count, not the row's id, tells the new holding from the old. A "
        "name-index row keeps no count, so membership tells it: a removal deletes the member's `vault_members` row and "
        "adding them again inserts a new one with a new `added_at`. Every report stands only while its reporter is the "
        "vault's owner, or a member whose `added_at` is not later than the report's `reported_at` (a membership row "
        "with no `added_at`, written before that column was filled, is taken as not later). A lapsed report takes no "
        "effect, whatever its stored state: it holds back nothing and no longer counts toward their limits. It is "
        "checked when it is read, under the "
        "vault row lock, never remembered;",
        "- reports are bounded: one failure report per row and reporter, open or recorded, and a limit of failure "
        "reports, open or recorded, per person, per vault and overall; lapsed and closed ones are not counted. The "
        "alert to the vault's managers and administrators names the reporter. One holder who reports every row can "
        "hold back that vault's retirement, but stops neither its reading nor the move of any other vault;",
        "- once the row keeps no version-2 form, a failure report changes nothing that is served or counted: it is "
        "recorded, and it raises the alert. This holds for the `0x0213` row of an epoch born version-3 only (16.2), "
        "whose generation may still keep version-2 team private-key rows.",
        "- a `0x0213` row counts as verified only when a holder of its generation other than its writer "
        "(`created_by`) verified it, or when it was verified by its writer, who is the generation's only holder;",
        "Holders and verifiers are read from the rows now, under the vault row lock, at each check that asks "
        "whether a row counts (a failure report, a write, retirement, 16.1), never remembered from the time of "
        "the report: if a second holder exists by then, the only-holder exception no longer applies. The "
        "verifier must hold the generation actively both when they report and when the row is counted, that is, "
        "hold an active team private-key row at it and an active hybrid component of their own: a "
        "verification by someone removed since does not count while they are out, and counts again once they "
        "are added again and hold the generation, since the row's bytes are the ones they checked.",
        "Verification is required only for rows that still keep a version-2 form, which is what retirement removes: "
        "by epoch (direct or team data-key row) or generation (team private-key row), or by version for a name-index "
        "row. An epoch born version-3 only (16.2) has none and needs none, though its generation may keep version-2 "
        "team private-key rows: its key check or lineage tag is written by the proven rotation, creation or owner "
        "reset that made it, and its `0x0213` row holds back nothing.",
    ],
    (V3_DOC, "### 10.1 ") + ("lost epoch",): [
        "- for a team data-key (`0x0213`) wrap, its epoch has not lost its version-2 wrap. An epoch that keeps no "
        "entry of `vaults.team_key` while its generation still keeps its version-2 value, and that was not born "
        "version-3 only (it is below the lower of `retirement_epoch` and `v3_only_epoch` that is set, 16.2), takes no "
        "`0x0213` row (`epoch-lost-its-version-2-wrap`): no version-2 form is left to check such a row against, so a "
        "failure report on it would only be recorded, and once stored it would be the epoch's only copy and hold back "
        "every replacement of its generation's components (3.2);",
        "The vault then stays on version 2: its version-2 forms stay and every file keeps opening. Its settings say "
        "so, with the number of files, folder names and vault names that hang on that epoch's key, and what to do: "
        "open those files and upload them again, or delete them. The status page (a later step) shows this state too.",
        "Once nothing uses the epoch, a manager retires the old epochs (`POST /ecc/vaults/{id}/retire-version`, 3.3): "
        "the epoch's `0x0213` row is below the data floor and goes, though the components it is sealed to cannot be "
        "used, and nothing goes with it but the rows of epochs below the same floor. The generation, which a later "
        "epoch still uses, keeps its components and its `0x0223` rows, since they are not below the team floor. The "
        "data floor is the lowest epoch in use, so while an older epoch is still in use its files are uploaded again "
        "(or deleted) too.",
        "The lost epoch is never the current one, so the data floor's cap at the current epoch never keeps its row: "
        "`vaults.dek_version` and its entry of `vaults.team_key` are in one row and written together by every "
        "creation and rotation, and the retirement of old epochs keeps every entry from the data floor up, so any "
        "copy of a vault's row, a backup's included, holds its current epoch's entry, or a current epoch born "
        "version-3 only, which `v3_only_epoch` in the same row marks.",
        "**A manager's seed withheld, or a component lost.** When a generation's components were written with "
        "no good `0x0223` row for a manager, so that the seed reaches them through nothing they can open, the "
        "way out is that the manager makes an honest holder of the generation a manager, who then writes the "
        "manager's `0x0223` row again. This works only once the person who withheld the seed no longer manages "
        "the vault's keys, removed or with that right taken away: while they manage them, they write the "
        "manager's `0x0223` row again after each failure report the manager makes, which ends the report that "
        "the promoted holder's write needs. When the seed reaches nobody, because no `0x0223` row of the "
        "generation is served without an open failure report on it, any manager who holds the generation "
        "replaces its components with their rows, their writer too, and a `0x0213` row of it that counts does "
        "not stop that (3.2). That covers a person who loses their component, by a restore from an older "
        "recovery kit or a reset of the key: the rows sealed to it go with it (3.1), and with them, in a vault "
        "they alone hold, every way to the seed. Where no version-2 form stands in for them, their direct and team "
        "private-key rows are kept instead, whoever else holds a row (3.3, \"The kept row of a key given up\"): a kept "
        "row counts toward nothing and is deleted "
        "by the replacement, so the way out below is the same, but a newer kit found later opens it for that person "
        "alone, until they state that they opened the row written to their new component. Where the components "
        "still cannot be replaced, the generation "
        "stays on version 2, as above. During `retiring` (16.2) one more thing holds the replacement back: the "
        "epoch the rotation made, born version-3 only, has a `0x0213` row that cannot be written again, so a "
        "loss then is not settled by a replacement. Its way out is the one for a generation left on version 2. "
        "The vault's owner resets its key (`docs/design/vault-zk-key-proof-v1.md`, section 4.4): a "
        "version-3-only team rotation that makes a new generation, with components the person reaches through "
        "their new component, and a new epoch, which `v3_only_epoch` marks (3.3). No proven rotation can make "
        "it: the current epoch opens only through the seed that reaches nobody, and a proven rotation's lineage "
        "tag needs that epoch's key. The files of every epoch before the new one are then uploaded again or "
        "deleted: those of the epochs that still open through version 2 can be uploaded again, and those of the "
        "epochs born version-3 only, the epoch retirement made among them, open for nobody: a manager deletes them, "
        "by hand, once the vault has told them how many there are. Nothing deletes a file by itself because nobody "
        "can open it today. A manager retires the old epochs, every one before the new epoch, and the generations "
        "before the new one "
        "go with them, their components and rows included (3.3). Retiring only the epochs that still open "
        "through version 2 is not enough: the generation of the epoch retirement made would stay, held through "
        "no row by the person who lost their component, and retirement would remove its version-2 team private "
        "key with nothing in its place. Then retirement runs again, by its second transaction or again from its "
        "first.",
    ],
    (V3_DOC, "### 3.1 ") + ("kept row of a key given up",): [
        "In the transaction that retires a component, every `key_wraps` row sealed to it is deleted (3.3), but a "
        "direct or team private-key row that no version-2 form stands in for, which is kept, whoever else holds a "
        "row of it (3.3, \"The kept row of a key given up\").",
        "A `pending-pop` component goes in three ways only: by name in the person's envelope write with the "
        "identity key proof (operation `0x0A` with `gives_up` null, key-proof design, section 14.5), by the "
        "clean-up 30 days after its `created_at`, which retires it and never deletes it, or with the account.",
        "a proof of possession that activates it in between, under that lock, leaves it as it is, where a clean-up "
        "that read the component first and ran later would retire a key just made `active`.",
    ],
    (V3_DOC, "### 3.3 ") + ("kept row of a key given up",): [
        "| `kept_at` | when its person gave up the component it is sealed to and the row was kept (3.1), or empty |",
        "A row sealed to a retired component is never served: it is deleted in the transaction that retires the "
        "component (3.1), or kept, below.",
        "**The kept row of a key given up.** A direct or team private-key row sealed to a component being retired is "
        "kept, not deleted, when its epoch (direct) keeps no version-2 form, or when its generation (team private "
        "key) keeps none or any epoch of that generation keeps none, whoever else holds a row of it: another holder "
        "may leave, or their row may turn out not to open. A newer recovery kit the person finds later still holds "
        "the retired component's private key.",
        "A kept row is of two kinds only: a direct row or a team private-key row (`0x0223`). Every other row sealed "
        "to the component is deleted: a direct or team private-key row whose epoch or generation version 2 still "
        "opens, a team data-key row (`0x0213`), and a name-index row (`0x0232`) or a link-token row, which is never "
        "kept: its version is neither an epoch nor a generation.",
        "- is never served as usable and never counts toward any check (the preconditions and the state of section "
        "16, a key authority, a task's progress, a generation's seed reaching someone, 10.1): every rule above takes "
        "only rows whose `kept_at` is empty;",
        "- is offered to its own recipient alone, while their version-2 table row at its epoch or generation is "
        "active, on a read of its own that answers only the caller's kept rows and names each one's retired "
        "component, never among the rows served for use.",
        "It is never verified, reported, closed or written again: each such statement on it is refused "
        "(`not-reportable`, 10.1);",
        "- is deleted when its recipient states that they opened their served row at the same epoch or generation "
        "(operation `0x08`, `docs/design/vault-zk-key-proof-v1.md`, section 14.3: their own row of the same kind, "
        "sealed to their component in use, in the transaction that records the report; not when that row is written, "
        "since a row written badly opens nothing); when a write replaces its generation's components, which neither "
        "names it nor waits for it, since the seed it opens belongs to components that are gone (3.2); with its "
        "epoch when a manager retires the old epochs (10.1), opened or not, since no file is left under it by then "
        "(10.1, \"Uploading the files again\"); when its recipient's key rows are switched off, as above, a removal "
        "among them; and when their account is deleted (its components go, and the rows sealed to them).",
        "**A key given up as stolen.** A kept row stays though its key was given up as stolen. To a thief who has a "
        "copy of the database made just before the giving up it gives nothing more. A thief whose copy is older, or "
        "who has none, gets from a later copy the keys of the epochs its person held at the giving up; no epoch made "
        "after it is ever in it. It may be the only way back for that person. The read that offers it asks for the "
        "person's second step. What shuts a thief out is a rotation, not the deletion of the row (10.1, \"A stolen "
        "key\").",
        "A kept row goes only as that paragraph says. The start itself deletes one only when its recipient has no "
        "active key row at its epoch or generation, after the same grace as the other rows: an older image that "
        "removes a member does not know the row and leaves it.",
        "What the found kit gives back is what the person held, through their own key, and nothing more:",
    ],
    (KEY_PROOF_DOC, "### 14.4 "): [
        "A `team` row of an epoch that lost its version-2 wrap while its generation keeps its version-2 value is "
        "refused (`epoch-lost-its-version-2-wrap`, v3 design, section 10.1); an epoch born version-3 only is not such "
        "an epoch.",
        "A `teampriv` row is stored only while its generation's hybrid `wrap` component is `active`, stored already or "
        "written by the same write (`generation-components-not-active`, v3 design, section 3.2).",
    ],
    (KEY_PROOF_DOC, "### 3.5 "): [
        "0.33.2 writes the key check at create, rotation and setup; from 0.34.0 the member's browser reads it on the "
        "write path (§11.1), and rows are immutable, so a row written by 0.33.2 is complete when 0.34.0 reads it.",
    ],
    (KEY_PROOF_DOC, "### 3.6 "): [
        "0.33.2 writes the tag on every proven rotation (the server refuses a proven rotation without one, except an "
        "owner reset); from 0.34.0 the member's browser verifies the current epoch's tag when a vault is opened "
        "(§11.2).",
    ],
    (V3_DOC, "## 13. "): [
        "A vault is lost in part where an epoch or generation the person holds keeps no version-2 form and no other "
        "holder counts. Another holder counts only if they may manage the vault and have themselves opened a wrap of "
        "that epoch or generation sealed to their key in use now, and said so by a verification report (operation "
        "`0x08`), or a version-2 wrap of it is left. Neither their key row alone nor a wrap nobody has opened "
        "counts.",
    ],
    (V3_DOC, "### 16.1 ") + ("the leaving",): [
        "- **the kit rule:** for every epoch (direct) and every generation (hierarchical) in use, at least one "
        "active holder of it who may manage the vault has `kit_acknowledged_at` set on their `active` hybrid "
        "component.",
        "**A leaving that leaves an epoch unopened.** Before a removal, a member's own leaving, a demotion, a "
        "switching off, the deletion of an account, or the re-encryption of the files that leaves an epoch or "
        "generation without anybody who has opened a wrap of it, the page names the vaults nobody else is known to "
        "open and asks for a confirmation. The server never refuses it. Where nobody is asked (the automatic "
        "clean-up, the host's tool, an older image), the vault is marked.",
        "The warning is read before the change: a read of its own for the caller gives the same count, for a "
        "member's removal, a member's leaving, a demotion, a switching off and the deletion of an account, then the "
        "person confirms, then the change is asked for.",
        "The change's success answer may carry the same count, worked out again under the vault row lock, for the "
        "paths where nobody is asked, which mark the vault \"at risk: an epoch nobody who stays has opened\", seen "
        "by its remaining key holders and the administrators.",
        "The paths that ask are the removal of a member, from the vault's permissions and from its key members; a "
        "rekey or team rotation that removes one; the switching off of a person's account, which switches off their "
        "key rows in every vault; the deletion of an account, by an administrator or by the host tool's deletion of "
        "a person with their data; a member who leaves by themselves; and a demotion.",
        "None of these routes is built in 0.41.0.",
    ],
    (V3_DOC, "### 16.2 ") + ("a rotation while a key is given up",): [
        "A rotation made while a holder who stays has given up their key and has none in use yet passes them over: "
        "their kept row is of the earlier generation and cannot stand for the new one, and nothing of the new one is "
        "sealed to them.",
        "With the writing of version-3 rows, the page names them first and offers to wait, an owed rotation does not "
        "wait, and their row is written once they have a key in use (10.1, \"Rotations and holders without a key in "
        "use\").",
        "The team key rotates too only when a rotation is owed: someone who held it was removed or gave up their key "
        "as stolen (10.1, \"A stolen key\").",
    ],
    (V3_DOC, "### 10.1 ") + ("a stolen key, uploading again, a rotation's holders",): [
        "**A stolen key.** A condition for turning on the writing of version-3 rows, not something 0.41.0 does: "
        "0.41.0 takes no `CRYPTO_REWRAP` value but `off`, so no server of it seals anything to a hybrid key, and no "
        "release takes another value before the giving up of a key does what this paragraph says.",
        "The page asks whether the key given up may be in someone else's hands. If so, the write ends the person's "
        "other sessions, and every vault without version-2 wraps that they hold owes a rotation: of the data key in "
        "a direct vault, of the team key in a hierarchical one, since an epoch sealed to the old generation opens "
        "with the stolen key. That rotation does not wait. The page also says that files written before it can still "
        "be read by whoever copies them and has the stolen key, until they are uploaded again.",
        "**Uploading the files again.** With the writing of version-3 rows, not in 0.41.0. The files of the old "
        "epochs are uploaded again only once every holder who has a kept row has opened a row of theirs at the new "
        "epoch. The page names who has not, waits, and goes on only when the manager confirms by typing that those "
        "people may lose the vault; the vault is then marked at risk. The old epochs are retired last, and the kept "
        "rows go with them.",
        "no text may promise a button. In 0.41.0 nothing may promise \"stolen\" either, and the page says plainly "
        "what giving a key up does and does not do for somebody whose key was taken.",
        "**Rotations and holders without a key in use.** With the writing of version-3 rows, not in 0.41.0; it holds "
        "for every rotation in this section and in 16.2. A rotation seals the new epoch to the holders who have a "
        "key in use. Before it, the page names the holders who have none and offers to wait. A rotation that is "
        "owed, because someone who held the key left or a key was stolen, does not wait: it is made, and the page "
        "says whom it passed over. The server never refuses a rotation for this. Where it passed somebody over, it "
        "marks the vault at risk until somebody besides its maker has opened the new epoch.",
        "As soon as a person passed over has a key in use, the next browser of a holder who may manage the vault's "
        "keys writes their row. Its answer carries `passed_over`, the ids of the holders without a key in use, as "
        "the server found them under the vault's lock.",
    ],
    (ENVELOPE_DOC, "## 9. ") + ("the kept kinds",): [
        "A rewrite retires nothing, and names every component in `keeps`. A passphrase change retires the person's "
        "waiting key, if there is one: it leaves that key's seed out (section 8) and names it in `retires`, with "
        "`gives_up` null, and every other component in `keeps`; where its envelope lacks the seed of the component "
        "in use, it gives that one up too, once the person has agreed, as a restore does. A component in both "
        "`keeps` and `retires` is malformed.",
        "but a direct or team private-key row whose epoch (direct) keeps no version-2 form, or whose generation "
        "(team private key) keeps none or has an epoch that keeps none. That row it keeps, whoever else holds a row "
        "of it, until the person states that they opened the row written to their new component (v3 design, section "
        "3.3, \"The kept row of a key given up\").",
        "Every other row sealed to the component goes: a team data-key, name-index or link-token row is never kept. "
        "A key given up as stolen keeps its rows the same way. Before the writing of version-3 rows is turned on, "
        "giving one up as stolen must also end the person's other sessions and owe a rotation in every vault without "
        "version-2 wraps that they hold (v3 design, section 10.1, \"A stolen key\"); 0.41.0 does neither.",
    ],
    (KEY_PROOF_DOC, "### 14.5 ") + ("what the confirmation binds",): [
        "`lost_vaults` is written in one order only, so that one loss has exactly one body. Each vault lost is an "
        "object with exactly two keys: `vault_id` first, then `epochs` for a direct vault or `generations` for a "
        "hierarchical one, never both and never neither. The numbers are whole numbers in ascending order, none "
        "twice, and never none. The vaults are in ascending order of their ids, none twice;",
        "Named by the read and not bound: whether a vault is lost in whole (`whole`), how many files no other holder "
        "who may manage the vault is known to have opened, so that they may be lost for good (`files`), and how many "
        "saved link addresses are lost (`links_lost`).",
        "The server computes the loss again under its locks and compares the two as sets of vault, kind and number. "
        "Anything more than was confirmed is a difference, and so is anything less:",
        "The same epochs or generations lost are the same loss, whatever else changed:",
        "The route reads at most 1 MiB (1,048,576 bytes) of body,",
        "So a loss may be too long to confirm in one body.",
        "\"This restore would lose more vaults than one confirmation can name. Nothing was saved. Leave or delete "
        "the vaults you will not need again, or ask the people who manage them to open them, so that fewer are "
        "lost, and try again.\"",
        "A passphrase change gives up a key too; for one, the page says the same with its own first sentence: "
        "\"This change would lose more vaults than one confirmation can name. Nothing was saved. Leave or delete "
        "the vaults you will not need again, or ask the people who manage them to open them, so that fewer are "
        "lost, and try again.\"",
    ],
    (ENVELOPE_DOC, "## 10. ") + ("what the confirmation binds",): [
        "names that loss in `lost_vaults`: each vault with its epochs or generations, exactly as the read gave "
        "them, in their one order (key-proof design, section 14.5), so that a loss confirmed \"in part\" cannot "
        "grow unseen.",
        "whether a vault is lost in whole, the files and the link addresses are told, never confirmed.",
    ],
    (ENVELOPE_DOC, "## 10. "): [
        "every vault with any epoch or generation the person holds that keeps no version-2 form and for which no "
        "other holder counts. Another holder counts only if they may manage the vault and have themselves opened a "
        "wrap of that epoch or generation sealed to their key in use now, and said so by a verification report "
        "(operation `0x08`), or a version-2 wrap of it is left. Neither their key row alone nor a wrap nobody has "
        "opened counts.",
    ],
    (KEY_PROOF_DOC, "### 14.3 ") + ("the kept rows",): [
        "A verification report that takes effect on the caller's own direct or team private-key row, sealed to their "
        "component in use, deletes in the same transaction the caller's kept rows of the same kind at that row's "
        "epoch (direct) or generation (team private key):",
        "A failure report and a close delete none, and nor does the write of the new row.",
    ],
    (KEY_PROOF_DOC, "### 14.5 "): [
        "A vault is lost in part where an epoch or generation the caller holds keeps no version-2 form and no other "
        "holder counts. Another holder counts only if they may manage the vault and have themselves opened a wrap of "
        "that epoch or generation sealed to their key in use now, and said so by a verification report (14.3), or a "
        "version-2 wrap of it is left. Neither their key row alone nor a wrap nobody has opened counts.",
    ],
    (V3_DOC, "### 16.1 "): [
        "- a team row counts as verified under the second-holder rule of 10.1, read now: its verifier is not its "
        "writer and holds the generation actively now (an active team private-key row at it and an active hybrid "
        "component of their own), or its writer is the generation's only holder now;",
        "- no row of the vault has an open failure report (a lapsed, closed or recorded one is not open): such a row "
        "must be written again and verified first, or for a team data-key row its report closed (10.1);",
    ],
    (KEY_PROOF_DOC, "### 14.3 "): [
        "Seven statements change what counts, and one of them stores a value:",
        "A session without the identity key must not be able to make any of them.",
        "It records the reporter's holding of the row's key when it is made, the id of their key row at the "
        "row's epoch or generation (or name-index version), that key row's activation count at that moment, and"
        " the id of their component, and stands only while that same key row is active with the same count and "
        "that component: a report made before a removal stays lapsed once the person is added again, since "
        "adding them again switches their key row on with its count raised.",
        "- a manager's close of one reporter's failure report on a `0x0213` team data-key row (`failure-closed`), "
        "made on the manager's own passing check of the row (v3 design, section 10.1);",
        "A failure report is bounded, lapses, and is settled or closed as v3 design section 10.1 says. It "
        "records the reporter's holding of the row's key when it is made, the id of their key row at the row's "
        "epoch or generation (or name-index version), that key row's activation count at that moment, and the "
        "id of their component, and stands only while that same key row is active with the same count and that "
        "component: a report made before a removal stays lapsed once the person is added again, since adding "
        "them again switches their key row on with its count raised. Every row a report or a close names must "
        "be a row of the vault the statement names; any other row, a row of another vault included, is no such "
        "row and refuses the whole statement. The caller is checked first: a person who holds no key of the "
        "vault the statement names (no active key row, team private-key row or name-index row of it) gets "
        "`not-reportable`, whatever the rows say, so a statement never tells someone outside the vault whether "
        "a row id exists, whether its bytes changed or whether it was deleted.",
        "A close is accepted only from a person who may manage the vault's keys and holds the row's generation, only "
        "for `0x0213` team data-key rows, and only while the reporter it names has a failure report on each row, open "
        "or recorded, that has not lapsed, and who does not manage the vault's keys (such a reporter writes the row "
        "again instead); its `wrap_sha256` is of the bytes the manager read back, as for a report. Whether the "
        "reporter manages the vault's keys is read when the close is asked for, never from the time of the report: a "
        "reporter who no longer manages them is closed like any other. A team private-key, direct or name-index row is "
        "its recipient's alone and takes no close.",
        "A row reported must also be served (v3 design, section 3.3); a row with an open failure report is served and "
        "may be reported by another holder.",
        "A report or a close that the server takes answers `accepted`; a failure report that is only recorded answers "
        "why: `row-verified` (the row counts now) or `failure-recorded-no-effect` (the row keeps no version-2 form). "
        "The refusals of a report or a close, each refusing the whole statement and changing nothing:",
    ],
    (REWRAP_DOC, "## 2. "): [
        "A row with an open failure report (v3 design, section 10.1) stays served but does not count here, so the "
        "task writes it again; a lapsed, closed or recorded report does not stop it counting.",
        "done when every counted version-3 row that keeps a version-2 form (judged by its kind: a direct or team "
        "data-key row by its epoch, a team private-key row by its generation, a name-index row by its version), the "
        "person's `0x0232` included, has a verification that counts now (v3 design, section 10.1).",
    ],
    (REWRAP_DOC, "### 7.1 "): [
        "It binds the vault id, and for each row its id, its epoch and the SHA-256 of its wrap, so a report cannot be "
        "reused for a row written in its place; every row it names must be a row of that vault.",
        "Holders and verifiers are read from the rows now, under the vault's lock, at each check that asks "
        "whether a row counts, never remembered from the report: a second holder who exists by then ends the "
        "only-holder exception. The verifier must hold the generation both when they report and when the row is"
        " counted; a report by someone removed since does not count while they are out, and counts again once "
        "they are added again.",
    ],
}



def test_the_documents_state_the_failure_report_rules_the_reference_models():
    """What counts now, what a failure report does and when it lapses, the close of a shared row's report, that a
    statement's rows are its vault's, and which stored row a write may replace: each sentence as the documents write
    it, in the four places that state it."""
    for (doc, section, *_), texts in PINS.items():
        flat = _flat(_doc_section(doc, section))
        for text in texts:
            assert text in flat, text
    statement = _doc_section(KEY_PROOF_DOC, "### 14.3 ")
    table = re.findall(r"^\| `([a-z0-9-]+)` \| (.+) \|$", statement, re.M)
    assert [answer for answer, _ in table] == ["malformed", "no-such-row", "row-changed", "not-reportable",
                                                "classical-key-not-confirmed", "failure-report-open-on-row",
                                                "failure-report-open", "failure-report-closed", "failure-report-limit",
                                                "not-a-manager", "recipient-decides", "no-open-failure-report",
                                                "reporter-manages"]
    assert {answer for answer, _ in table} | {"row-verified", "failure-recorded-no-effect"} == set(pr.REPORT_ANSWERS)
    assert (pr.VERIFY_FAILURE_OPEN, pr.FAILURE_REPORT_CLOSED, pr.RECIPIENT_DECIDES, pr.NO_OPEN_REPORT,
            pr.ROW_KEPT) == ("failure-report-open-on-row", "failure-report-closed", "recipient-decides",
                             "no-open-failure-report", "another-recipients-row-kept")
    # The stale sentences are gone: a failed row is served, and nothing counts on a verification that does not.
    v3 = _flat(V3_DOC.read_text(encoding="utf-8"))
    for text in ("no failure was reported for it (`failed_at` is empty)", "row with `failed_at` set may be.",
                 "both when they report and at retirement", "no row of whose generation is verified yet",
                 "An `open` report is open only while its reporter still holds the row's key actively",
                 "could not be written again, so its generation's components are never replaced",
                 "the verifier's standing from the rows at retirement", "computes one floor for every kind"):
        assert text not in v3, text
    assert "counts as absent" not in _flat(REWRAP_DOC.read_text(encoding="utf-8"))
    # A given-up key's row is kept only where no version-2 form stands in for it, whoever else holds one;
    # another holder counts only by what they opened; a passphrase change retires the waiting key alone.
    for text in ("The kept last row", "the last form of its epoch", "that a counted version-3 row covers",
                 "that no other active holder who may manage the vault holds", "whether or not that epoch or "
                 "generation keeps a version-2 form", "which is kept, whoever else holds a row of its epoch",
                 "A rewrite and a passphrase change retire nothing", "The one case: the start deletes"):
        assert text not in v3, text
        assert text not in _flat(ENVELOPE_DOC.read_text(encoding="utf-8")), text
    # The confirmation binds the epochs or generations now: the paragraphs that said it must, before the route
    # is built, are gone.
    for doc, text in ((KEY_PROOF_DOC, "What the confirmation must bind before the route is built"),
                      (KEY_PROOF_DOC, "the body above is the one this version's vectors fix"),
                      (ENVELOPE_DOC, "binds the vault ids alone")):
        assert text not in _flat(doc.read_text(encoding="utf-8")), text
    # A registration never removes a waiting key, and the clean-up retires one, never deletes it.
    for text in ("a new registration replaces the pending one", "it removes the `pending-pop` component it replaces",
                 "DELETE FROM user_key_components", "is also removed by the server in three cases"):
        assert text not in _flat(V3_DOC.read_text(encoding="utf-8")), text
    # A stolen key, uploading again and a rotation's holders are written, no longer left open.
    for text in ("Not settled here: whether the rows", "Not settled here: a rotation",
                 "Not settled here: what a team rotation"):
        assert text not in v3, text
    # The member-side checks are specified (key proof, section 11), no longer promised for a later release.
    assert "later release" not in _flat(KEY_PROOF_DOC.read_text(encoding="utf-8"))
