"""The sealed-secret functions write and answer exactly what they did when their outputs were captured.

``tests/sealed_secret_outputs.py`` runs ``encrypt_secret``, ``decrypt_secret`` and ``decrypt_secret_strict`` of
``app/core/security.py`` over fixed public inputs. The fixture beside it holds what they answered at the commit it
names, before a second format was read. Any later version must give the same answers: the same Fernet tokens from
the writer, byte for byte, and from both readers the same text or the same refusal, with the same class and
message, for every Fernet token and every value that is not of the AES-256-GCM format.
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.fernet import Fernet

import crypto_reference_vectors as reference
import sealed_secret_outputs as outputs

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
    assert {p.name for p in outputs.FIXTURE_DIR.iterdir()} == {"manifest.json", outputs.FIXTURE.name}


def test_the_file_says_where_its_outputs_came_from(frozen):
    source = frozen["captured_from"]
    assert len(source["commit"]) == 40 and set(source["commit"]) <= set("0123456789abcdef")
    assert source["module"] == outputs.MODULE and source["functions"] == list(outputs.FUNCTIONS)
    assert source["script"] == "tests/sealed_secret_outputs.py"
    assert frozen["inputs"] == {"deployment_key": outputs.KEY, "other_key": outputs.OTHER_KEY,
                                "time": outputs.TIME, "iv_hex": outputs.IV.hex()}


def test_the_file_is_ascii_with_short_lines():
    raw = outputs.FIXTURE.read_bytes()
    assert raw.isascii() and b"\r" not in raw and raw.endswith(b"\n")
    assert max(len(line) for line in raw.splitlines()) <= 120


@pytest.mark.parametrize("section", ["writer", "reader"])
def test_the_functions_answer_as_they_did_when_captured(frozen, now, section):
    found = _differences(frozen["outputs"][section], now[section], section)
    assert not found, "the sealed-secret functions no longer write or answer what they did:\n" + "\n".join(found[:40])


def test_the_captured_tokens_are_fernet_with_the_fixed_parts(frozen):
    """The writer's answers are Fernet tokens of their inputs under the deployment key, at the fixed time and IV:
    the file records working seals, not merely some output."""
    fernet = Fernet(outputs.KEY.encode("ascii"))
    sealed = 0
    for name, outcome in frozen["outputs"]["writer"].items():
        plaintext = outputs.WRITER_INPUTS[name]
        if not plaintext:
            assert outcome in ({"returns_input": True}, {"returns": [""]}), name
            continue
        token = outputs.joined(outcome["returns"])
        assert fernet.decrypt(token.encode("ascii")).decode("utf-8") == plaintext, name
        raw = base64.urlsafe_b64decode(token)
        assert raw[0] == 0x80 and int.from_bytes(raw[1:9], "big") == outputs.TIME and raw[9:25] == outputs.IV, name
        sealed += 1
    assert sealed == 7


def test_holding_the_writer_changes_its_time_and_iv_and_nothing_else():
    """The installed library's own encrypt writes the token _encrypt_from_parts makes of that token's time and IV,
    so HeldFernet, which calls _encrypt_from_parts with TIME and IV, writes what encrypt would at that time with that
    IV; and it reads as the library does."""
    key = outputs.KEY.encode("ascii")
    fernet = Fernet(key)
    for plaintext in (b"", b"x", "pässwort".encode("utf-8"), b"0123456789abcdef" * 3):
        token = fernet.encrypt(plaintext)
        raw = base64.urlsafe_b64decode(token)
        assert fernet._encrypt_from_parts(plaintext, int.from_bytes(raw[1:9], "big"), raw[9:25]) == token
    held = outputs.HeldFernet(key)
    assert held.encrypt(b"x") == fernet._encrypt_from_parts(b"x", outputs.TIME, outputs.IV)
    assert held.encrypt(b"x") == held.encrypt(b"x")
    assert held.decrypt(fernet.encrypt(b"x")) == b"x"


def test_the_captured_answers_cover_every_way_a_value_is_read(frozen):
    """Both readers: a token that opens, one that does not (lenient: the value itself; strict: refused), an empty
    value, and legacy plaintext; and every value of the AES-256-GCM format among them is kept apart."""
    reader = frozen["outputs"]["reader"]
    lenient = {json.dumps(r["lenient"], sort_keys=True) for r in reader.values()}
    strict = {json.dumps(r["strict"], sort_keys=True) for r in reader.values()}
    assert '{"returns_input": true}' in lenient
    assert '{"message": "no sealed value", "raises": "ValueError"}' in strict
    assert '{"message": "not a value sealed by this deployment", "raises": "ValueError"}' in strict
    assert any(r["strict"].get("returns") for r in reader.values())
    names = set(reader)
    assert set(outputs.fernet_values()) <= names and set(outputs.plaintext_values()) <= names
    assert {"writer-" + n for n, v in outputs.WRITER_INPUTS.items() if v} <= names
    # None of the reader's values begins with the format's family; all of this_format's values do.
    import sealed_secret_reference as ref
    for name, r in reader.items():
        value = outputs.joined(r["value"])
        assert ref.classify(value) == ref.OTHER, name
    for name, r in frozen["outputs"]["this_format"].items():
        assert ref.classify(outputs.joined(r["value"])) == ref.THIS_FORMAT, name


def test_the_pieces_of_a_text_join_back_and_stay_short():
    for text in ("", "x", "a" * 76, "a" * 77, "é" * 40, "\U0001f511" * 9 + "x"):
        parts = outputs.pieces(text)
        assert outputs.joined(parts) == text
        assert all(len(json.dumps(p, ensure_ascii=True)) - 2 <= outputs.PIECE for p in parts)
    assert outputs.pieces(None) is None and outputs.joined(None) is None
