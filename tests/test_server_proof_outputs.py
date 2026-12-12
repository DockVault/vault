"""The server's proof code writes and accepts exactly what it did when its outputs were captured.

``tests/server_proof_outputs.py`` runs every public answer of ``ecc_pop``, ``ecc_update_pop`` and
``zk_key_proof`` over fixed public inputs. The fixture beside it holds what those modules answered at
the commit it names, before their code was changed. Any later version of the modules must give the
same answers byte for byte: the same challenge text, points, transcripts and MACs, the same proofs
accepted, and every refusal of the same class with the same message.
"""

from __future__ import annotations

import hashlib
import json

import pytest

import crypto_reference_vectors as reference
import server_proof_outputs as outputs

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]


@pytest.fixture(scope="module")
def frozen() -> dict:
    return reference.load_unreleased_vector(outputs.FIXTURE)


@pytest.fixture(scope="module")
def now() -> dict:
    return outputs.capture()


def _differences(expected, actual, where="outputs") -> list:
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
    return [] if expected == actual else [f"{where}: was {expected!r}, is {actual!r}"]


def test_the_manifest_pins_the_captured_file():
    manifest = json.loads((outputs.FIXTURE_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["test_only"] is True and manifest["notice"] == outputs.NOTICE
    assert manifest["vectors"] == [{"path": outputs.FIXTURE.name,
                                    "sha256": hashlib.sha256(outputs.FIXTURE.read_bytes()).hexdigest()}]


def test_the_file_says_where_its_outputs_came_from(frozen):
    source = frozen["captured_from"]
    assert len(source["commit"]) == 40 and set(source["commit"]) <= set("0123456789abcdef")
    assert source["modules"] == list(outputs.MODULES)
    assert source["script"] == "tests/server_proof_outputs.py"


@pytest.mark.parametrize("section", ["registration", "key_update", "key_change"])
def test_the_modules_answer_as_they_did_when_captured(frozen, now, section):
    found = _differences(frozen["outputs"][section], now[section], section)
    assert not found, "the server's proof code no longer writes or accepts what it did:\n" + "\n".join(found[:40])


def test_the_captured_answers_are_the_protocol_and_not_only_the_code(frozen):
    """The MACs the modules expect are those a client computes from its own side of the exchange, and
    a client's correct proof was accepted: the file records working proofs, not merely some output."""
    registration = frozen["outputs"]["registration"]
    assert registration["mac"]["p384"]["ok"] == reference.b64d(registration["client_mac_b64"]).hex()
    assert registration["verify"]["key-p384"] == {"ok": True}

    update = frozen["outputs"]["key_update"]
    assert update["expected_mac"]["p384"]["ok"] == reference.b64d(update["client_mac_b64"]).hex()
    assert update["verify"]["good"] == {"ok": True}

    change = frozen["outputs"]["key_change"]
    for role in ("identity", "current-key", "new-key"):
        assert change["verify_role"][role + "-good"] == {"ok": True}
    assert change["expected_mac"]["identity-p384"]["ok"] == reference.b64d(change["client_mac_b64"]["identity"]).hex()


def test_the_file_records_refusals_of_each_kind(frozen):
    """Refusals the module words itself keep their words; refusals the library makes keep their class."""
    change = frozen["outputs"]["key_change"]
    assert change["public_point"]["p256"] == {"raises": "MalformedProof", "message": "public key is not a P-384 key"}
    assert change["public_point"]["not-a-pem"] == {"raises": "MalformedProof", "message": "public key is not a PEM"}
    assert change["public_point"]["unknown-algorithm"] == {"raises": "Exception", "message": None}
    update = frozen["outputs"]["key_update"]
    assert update["public_point"]["x25519"] == {"raises": "ValueError",
                                                "message": "registered key is not an EC public key"}
    assert update["public_point"]["not-a-pem"] == {"raises": "ValueError", "message": None}
