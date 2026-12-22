"""Registering a hybrid key, and the store and lineage rules around it: the documents, the reference and the vectors.

Specified by ``docs/design/vault-zk-hybrid-wrap-v3.md`` (the proof of possession of section 5.4, the store rules of
section 10 and 10.1, the reading order of section 11) and ``docs/design/vault-zk-key-proof-v1.md`` (the lineage tag
of section 3.6, operation 0x07 and the lineage tag over a version-3-only epoch of section 14). No build reads or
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
    assert [c["kind"] for c in _load(VECTORS)["cases"]] == ["pop", "key-proof", "direct", "lineage", "lineage"]
    names = [r["name"] for r in _load(REFUSALS)["cases"]]
    assert len(names) == len(set(names)) == 31
    counts = {k: len(_refusals(k)) for k in ("pop-check", "pop-open", "store-path", "wrap-epoch", "lineage")}
    assert counts == {"pop-check": 17, "pop-open": 3, "store-path": 7, "wrap-epoch": 1, "lineage": 3}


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
    (classical,) = _load(VECTORS)["classical_keys"]
    assert _bytes(classical["p384_scalar"]) == v3.named_p384_scalar(classical["name"])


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
        elif case["kind"] == "lineage":
            team = case["next_epoch_holds"]["version_3_team_wrap"]
            out.append((case["name"], team["recipient_key"], team["kem"],
                        _bytes(team["wrap"])[v3.HEADER_BYTES:v3.HEADER_BYTES + v3.ENC_BYTES]))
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
        else:
            assert diff == [], refusal["name"]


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
    assert body == pr.registration_body(pop["component_id"], pop["challenge_id"], _bytes(pop["answer"]))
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


@pytest.mark.parametrize("refusal", _refusals("store-path"), ids=_ids("store-path"))
def test_a_version_2_store_path_decides_by_the_header(refusal):
    blob = _bytes(refusal["blob"])
    assert blob == _source_blob(refusal["from"])
    assert pr.v2_store_decision(refusal["path"], blob) == refusal["answer"]
    if blob[:4] == b"DVZ2" and blob[4] == 3:
        assert refusal["answer"] == "not-version-2"


def test_the_store_paths_refuse_every_version_3_wrap_and_take_their_own_version_2_wraps():
    answers = {r["name"]: r["answer"] for r in _refusals("store-path")}
    assert sorted(answers.values()) == sorted(["not-version-2"] * 4 + ["other-purpose", "accepted", "accepted"])
    v3_doc = json.loads((CRYPTO / "hybrid-wrap-v3" / "hybrid-wrap-v3.json").read_text(encoding="utf-8"))
    for case in v3_doc["cases"]:
        for path in pr.V2_STORE_PATHS:
            assert pr.v2_store_decision(path, _bytes(case["wrap"])) == "not-version-2", (case["name"], path)
    assert pr.v2_store_decision("direct", b"") == pr.v2_store_decision("direct", bytes(40)) == "not-a-version-2-header"
    assert pr.v2_store_decision("linktoken", b"DVZ2\x02\x06\x00\x01" + bytes(32)) == "reserved-not-zero"
    assert pr.v2_store_decision("linktoken", b"DVZ2\x04\x06\x00\x00" + bytes(32)) == "not-version-2"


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


def test_the_document_says_the_epoch_decides_which_wrap_the_tag_binds():
    section = _flat(_doc_section(KEY_PROOF_DOC, "### 14.2 "))
    assert "the last field of §3.6's `msg` is SHA-256 of the whole `0x0213` wrap of epoch *p* + 1" in section
    assert "decided by the epoch, never by the request" in section

