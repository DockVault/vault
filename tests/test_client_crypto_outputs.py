"""The browser crypto client writes and accepts exactly what it did when its outputs were captured.

``tests/js/client_crypto_outputs.js`` runs every public operation of ``static/js/ecc_crypto.js`` that
touches a primitive, with the page's random source and the platform's key generation replaced inside
that harness by values named after each operation. The fixture beside this file holds what the module
answered at the commit it names, before its code was changed:

* every writer's output, and the sizes of the random draws it made, in order;
* every reader's answer for the writers' FROZEN outputs, so bytes written before must open the same way
  after, whatever the writers do now;
* the code and guard of every refusal the harness provokes;
* the code each operation answers with when the platform has no usable crypto.

Any later version of the module must give the same answers byte for byte. An answer changed on purpose
is listed in ``INTENDED`` below, with what it was, what it is and why; the captured file stays as it was
captured, and the test holds the old value to the file so the record cannot drift. Regenerate the file
only for a change that is meant to change what the client writes or accepts:
``python tests/test_client_crypto_outputs.py --write``.

A case added to the harness later is captured from the module at the commit the file names, run under
the new harness, and its answers are added to the file; the rest of that run must equal the file, so the
whole file still says what that one module did.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import crypto_reference_vectors as reference

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "crypto" / "client-outputs"
FIXTURE = FIXTURE_DIR / "client-outputs.json"
HARNESS = ROOT / "tests" / "js" / "client_crypto_outputs.js"
MODULE = ROOT / "static" / "js" / "ecc_crypto.js"
SCHEMA = "dockvault-crypto-vector-v1"
NOTICE = "PUBLIC TEST VECTOR - NOT A SECRET - NEVER USED BY A DEPLOYMENT"
SECTIONS = ("writers", "readers", "refusals", "unavailable")

# Answers changed on purpose since the file was captured: "section.name": (was, is, why).
INTENDED = {
    "unavailable.unwrapVaultDEK": (
        "WRAP_INVALID @ unwrapVaultDEK.v2.curve",
        "CRYPTO_UNAVAILABLE @ subtle",
        "the reader checked the wrap's ephemeral point with a catch that called every failure a malformed "
        "point; without platform crypto the client has learned nothing about the point, and now says so",
    ),
}

# Public methods that make no output of a primitive: they parse, refuse on a header alone, or only ask what is there.
NO_PRIMITIVE = {"parsePrivateEnvelope", "parseRecoveryKitFile", "refuseNewerContent", "readyForHybridKey"}
# Operations that came after the capture and have frozen vectors of their own, held by the harness named.
HELD_BY_VECTORS = {
    "hybrid_wrap_v3.js": {"hybridKeyFromSeed", "hybridPublicKey", "forgetHybridKey", "openWrapV3", "sameVaultKey",
                          "componentFingerprint", "personFingerprint", "checkHybridPublicKey", "sealWrapV3",
                          "sealAndOpenWrapV3", "shareTeamKeysV3", "answerPossession"},
    "private_key_envelope_v2_writer.js": {"openPrivateEnvelope", "hybridKeyOfEnvelope", "forgetEnvelopeKeys",
                                          "envelopeDigest", "writePrivateEnvelope", "writeRecoveryKit"},
    "account_proof.js": {"computeAccountProof"},
    "zk_content_v2_open.js": {"openContentV2"},
    "note_format.js": {"sealNote", "openNote", "sealNoteLink", "openNoteLink", "openNoteLinkKey", "isNoteLinkKey",
                       "noteWrapSuite", "noteTextHash", "ownPublicKey"},
    "wrap_for_others.js": {"wrapKeyFor", "unwrapKeyFrom"},
    "note_copies.js": {"sealNoteCopy", "openNoteCopy"},
}

# The harness's fixed inputs, restated here so the frozen answers can be checked against them.
NAME = "Quarterly report (final).pdf"
LINK_TOKEN = "dvl_test-only-link-token-0123456789"
CHUNK = 4096


def _labelled_stream(label: str):
    counter = 0
    pending = b""

    def take(n: int) -> bytes:
        nonlocal counter, pending
        while len(pending) < n:
            pending += hashlib.sha256(f"{label}|{counter}".encode()).digest()
            counter += 1
        value, pending = pending[:n], pending[n:]
        return value

    return take


def _fixed(label: str, n: int) -> bytes:
    return _labelled_stream(f"fixed|{label}")(n)


def _scalar(label: str) -> int:
    s = bytearray(_labelled_stream(f"scalar|{label}")(48))
    s[0] &= 0x7F
    s[0] |= 0x01
    return int.from_bytes(bytes(s), "big")


def _agreed_sha256(private_label: str, public_label: str) -> str:
    private = ec.derive_private_key(_scalar(private_label), ec.SECP384R1())
    public = ec.derive_private_key(_scalar(public_label), ec.SECP384R1()).public_key()
    return hashlib.sha256(private.exchange(ec.ECDH(), public)).hexdigest()


def _run(frozen: Path | None) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: frozen outputs cannot be skipped into passing"
    args = [node, str(HARNESS)] + ([str(frozen)] if frozen else [])
    completed = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=300, cwd=ROOT)
    assert completed.returncode == 0, completed.stderr[-4000:]
    return json.loads(completed.stdout)


@pytest.fixture(scope="module")
def frozen() -> dict:
    return reference.load_unreleased_vector(FIXTURE)


@pytest.fixture(scope="module")
def now() -> dict:
    return _run(FIXTURE)


def _differences(expected, actual, where: str) -> list[str]:
    if isinstance(expected, dict) and isinstance(actual, dict):
        found = []
        for key in sorted(set(expected) | set(actual)):
            if key not in actual:
                found.append(f"{where}.{key}: gone")
            elif key not in expected:
                found.append(f"{where}.{key}: new")
            else:
                found.extend(_differences(expected[key], actual[key], f"{where}.{key}"))
        return found
    if expected == actual:
        return []
    shown = [repr(v) if len(repr(v)) < 200 else repr(v)[:200] + "..." for v in (expected, actual)]
    return [f"{where}: was {shown[0]}, is {shown[1]}"]


def test_the_manifest_pins_the_captured_file():
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["test_only"] is True and manifest["notice"] == NOTICE
    assert manifest["vectors"] == [{"path": FIXTURE.name, "sha256": reference.sha256_file(FIXTURE)}]


def test_the_file_says_where_its_outputs_came_from(frozen):
    source = frozen["captured_from"]
    assert re.fullmatch(r"[0-9a-f]{40}", source["commit"])
    assert source["module"] == "static/js/ecc_crypto.js"
    assert source["script"] == "tests/js/client_crypto_outputs.js"


def _expected(frozen: dict, section: str):
    expected = copy.deepcopy(frozen["outputs"][section])
    for where, (was, is_, _why) in INTENDED.items():
        head, _, path = where.partition(".")
        if head != section:
            continue
        *parents, leaf = path.split(".")
        node = expected
        for key in parents:
            node = node[key]
        assert node[leaf] == was, f"{where}: the captured file does not hold what INTENDED says it was"
        node[leaf] = is_
    return expected


@pytest.mark.parametrize("section", SECTIONS)
def test_the_client_answers_as_it_did_when_captured(frozen, now, section):
    found = _differences(_expected(frozen, section), now[section], section)
    assert not found, "the browser crypto client no longer writes or accepts what it did:\n" + "\n".join(found[:40])


def test_each_intended_change_names_an_answer_the_file_holds(frozen):
    """A change listed under a section that does not exist would never be compared."""
    assert INTENDED, "an empty list needs no test"
    for where, (was, is_, why) in INTENDED.items():
        assert where.partition(".")[0] in SECTIONS, where
        assert was != is_ and why, where
    for section in SECTIONS:
        _expected(frozen, section)


def test_every_public_operation_that_reaches_a_primitive_is_captured():
    """The module's own table of public operations is the list: one left out could change unseen."""
    source = MODULE.read_text(encoding="utf-8")
    table = source[source.index("const _OPERATION_DEFAULT_CODE"):]
    table = table[: table.index("});")]
    public = set(re.findall(r"^\s+([A-Za-z0-9_]+):", table, flags=re.MULTILINE))
    harness = HARNESS.read_text(encoding="utf-8")
    missing = {name for name in public if f".{name}(" not in harness}
    assert len(public) > 40
    for name, held in HELD_BY_VECTORS.items():
        other = (HARNESS.parent / name).read_text(encoding="utf-8")
        assert all(f".{operation}(" in other for operation in held), name
    assert missing == NO_PRIMITIVE.union(*HELD_BY_VECTORS.values())


def test_the_readers_read_the_frozen_bytes_and_not_their_own(frozen, tmp_path):
    """A frozen ciphertext that no longer opens must fail here even while the writers still agree."""
    changed = json.loads(FIXTURE.read_text(encoding="utf-8"))
    token = changed["outputs"]["writers"]["wrapLinkTokenV2"]["output"]["container"]
    raw = bytearray(reference.b64d(token))
    raw[-1] ^= 0x01
    changed["outputs"]["writers"]["wrapLinkTokenV2"]["output"]["container"] = reference.b64e(bytes(raw))
    altered = tmp_path / "altered.json"
    altered.write_text(json.dumps(changed), encoding="utf-8")
    result = _run(altered)
    assert result["readers"]["unwrapLinkTokenV2"] != frozen["outputs"]["readers"]["unwrapLinkTokenV2"]


def test_the_captured_answers_are_the_inputs_and_not_only_some_output(frozen):
    """Every reader gave back what its writer was given, computed here without the module."""
    readers = {name: entry["output"] for name, entry in frozen["outputs"]["readers"].items()}
    writers = {name: entry["output"] for name, entry in frozen["outputs"]["writers"].items()}
    dek = _fixed("dek epoch 3", 32).hex()
    plain = _fixed("file content", CHUNK * 2 + 5)
    small = _fixed("small file content", 300)

    unwrapped = readers["unwrapVaultDEK"]
    assert unwrapped["legacy"]["raw_hex"] == unwrapped["v2_direct"]["raw_hex"] == dek
    assert unwrapped["legacy_team"]["raw_hex"] == unwrapped["v2_team"]["raw_hex"] == dek
    assert readers["unwrapNameIndexKeyV2"]["key"]["raw_hex"] == _fixed("name index key", 32).hex()
    assert readers["unwrapLinkTokenV2"]["token"] == LINK_TOKEN
    assert readers["decryptName"] == {"v2": NAME, "v1": NAME}

    content = hashlib.sha256(plain).hexdigest()
    assert readers["decryptFile"] == {
        "legacy_sha256": hashlib.sha256(small).hexdigest(),
        "v2_sha256": content,
        "v2_default_chunk_sha256": hashlib.sha256(small).hexdigest(),
    }
    assert readers["decryptFileV2"]["sha256"] == content
    assert readers["decryptBlobV2"]["sha256"] == content
    assert readers["decryptStreamV2"]["sha256"] == content
    assert readers["decryptStreamV2"]["resumed_sha256"] == hashlib.sha256(plain[CHUNK:]).hexdigest()

    pems = readers["decryptPrivateEnvelope"]
    assert readers["decryptPrivateKey"]["pem_sha256"] == pems["legacy_sha256"] == pems["v1_sha256"]

    team_with_bob = _agreed_sha256("identity team", "identity bob")
    for name, key in readers["unwrapPrivateKeyFromWrapped"].items():
        key = key.get("privateKey", key)
        assert key["agreed_sha256"] == team_with_bob, name
    assert writers["importPrivateKeyPEM"]["not_extractable"]["agreed_sha256"] == _agreed_sha256(
        "identity alice", "identity bob")
    assert readers["openKeyProofKey"]["key"]["agreed_sha256"] == writers["sealKeyProofKey"]["privateKey"][
        "agreed_sha256"]

    # The generated keys came from the harness, not from a real random source.
    assert writers["generateVaultDEK"]["key"]["raw_hex"] == _fixed("writer|generateVaultDEK|secret|0", 32).hex()
    generated = ec.derive_private_key(_scalar("writer|generateKeypair|generated|0"), ec.SECP384R1())
    point = generated.public_key().public_numbers()
    raw = b"\x04" + point.x.to_bytes(48, "big") + point.y.to_bytes(48, "big")
    assert reference.b64d(writers["generateKeypair"]["public"]["raw_b64"]) == raw


def test_the_module_draws_randomness_only_from_the_page():
    """The production module has no deterministic path: the one random source is the page's, read
    through the availability gate, and the harness replaces it from outside."""
    source = MODULE.read_text(encoding="utf-8")
    assert "Math.random" not in source
    assert source.count("getRandomValues(") == 1
    assert "return c.getRandomValues(new Uint8Array(n));" in source
    harness = HARNESS.read_text(encoding="utf-8")
    assert "getRandomValues(view) {" in harness


def _write() -> None:
    outputs = _run(None)
    commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT,
                            check=True).stdout.strip()
    document = {
        "schema": SCHEMA,
        "test_only": True,
        "notice": NOTICE,
        "format": "browser crypto client outputs",
        "description": (
            "What static/js/ecc_crypto.js wrote and accepted when this file was captured, over fixed public "
            "test inputs, with its random source and key generation fixed by the harness alone: every "
            "writer's output and draws, every reader's answer for those frozen outputs, every refusal's code "
            "and guard, and the code each operation gives without usable platform crypto. Captured by "
            "tests/js/client_crypto_outputs.js from the commit named here, before that code was changed; "
            "tests/test_client_crypto_outputs.py holds the code to it."),
        "captured_from": {
            "commit": commit,
            "module": "static/js/ecc_crypto.js",
            "script": "tests/js/client_crypto_outputs.js",
        },
        "outputs": outputs,
    }
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    manifest = {
        "schema": "dockvault-crypto-manifest-v1",
        "test_only": True,
        "notice": NOTICE,
        "format": "browser crypto client outputs",
        "vectors": [{"path": FIXTURE.name, "sha256": reference.sha256_file(FIXTURE)}],
    }
    (FIXTURE_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8",
                                               newline="\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--write"]:
        sys.exit("usage: python tests/test_client_crypto_outputs.py --write")
    _write()
