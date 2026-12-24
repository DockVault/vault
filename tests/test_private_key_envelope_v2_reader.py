"""The browser's reader of the private-key envelope of version 2, held to the frozen vectors.

Specified by ``docs/design/vault-private-key-envelope-v2.md``. ``static/js/ecc_crypto.js`` reads a version-2 envelope
by its passphrase slot, with the key derivation of ``dv-envkdf-pbkdf2-sha256`` only. Every vector,
refusal vector and kit vector is read here by the shipped library under Node (``tests/js/private_key_envelope_v2.js``,
mode ``read``), and its answer is held to the reference's for a build that implements that one key derivation: the
same account key, generation, key records and kept outer records, or the same answer at the same step, after the
same number of key derivations. A later version is unsupported, never a wrong passphrase or a damaged key, and a
cost outside the frozen bounds is refused before anything is derived. Version 1 and the legacy shape read as before.

The page (``static/js/app.js``), run here with the shipped library, unlocks a version-2 envelope with the account's
registered key. Since the page writes no version-2 envelope, it refuses one before the passphrase prompt wherever it
would write an envelope: changing the passphrase, saving a recovery kit, and restoring from a kit of version 2 or
from a kit that holds a version-2 envelope.

Offline: Node, and the reference on the standard library and pyca's ``cryptography``. Still to be seen live: a
browser and the desktop app opening a version-2 envelope.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import private_key_envelope_v2_reference as ref
import test_private_key_envelope_v2_vectors as v2
from app.core.crypto_suites import REGISTRY


pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
CRYPTO_JS = ROOT / "static" / "js" / "ecc_crypto.js"
APP_JS = ROOT / "static" / "js" / "app.js"
V1_FIXTURE = ROOT / "tests" / "fixtures" / "crypto" / "private-envelope-v1" / "zk-private-envelope-v1.json"
LEGACY_FIXTURE = ROOT / "tests" / "fixtures" / "crypto" / "v0.10.0" / "zk-private-envelope-legacy.json"

# The build the shipped reader is: of the envelope-kdf suites, it implements 0x0511 alone.
BUILD = "sha256-only"

# The step of the document's reading order (section 7) each label of the shipped reader stands for.
STEP_OF = {
    "envelope.size": 1, "envelope.json": 2, "envelope.shape": 2, "envelope.newer": 3, "envelope.v2.members": 4,
    "envelope.v2.env.type": 5, "envelope.v2.env.charset": 5, "envelope.v2.env.decode": 5,
    "envelope.v2.env.canonical": 5, "envelope.v2.env.size": 5,
    "envelope.v2.header": 6, "envelope.v2.header.count": 6,
    "envelope.v2.outer.head": 7, "envelope.v2.outer.type": 7, "envelope.v2.outer.length": 7,
    "envelope.v2.outer.cut": 7, "envelope.v2.outer.order": 7, "envelope.v2.slot.count": 7,
    "envelope.v2.slot.length": 7, "envelope.v2.prf.count": 7, "envelope.v2.prf.length": 7,
    "envelope.v2.prf.suite": 7, "envelope.v2.body.length": 7,
    "envelope.v2.kdf.none": 8, "envelope.v2.kdf.unknown": 8, "envelope.v2.kdf.kind": 8,
    "envelope.v2.kdf.unimplemented": 8,
    "envelope.v2.cost.layout": 9, "envelope.v2.cost.floor": 9, "envelope.v2.cost.ceiling": 9,
    "envelope.v2.slot": 10,
    "envelope.v2.body": 11,
    "envelope.v2.record.head": 12, "envelope.v2.record.suite": 12, "envelope.v2.record.generation": 12,
    "envelope.v2.record.length": 12, "envelope.v2.record.cut": 12, "envelope.v2.record.count": 12,
    "envelope.v2.record.order": 12, "envelope.v2.record.kind": 12,
    "envelope.v2.account.none": 13, "envelope.v2.account.key": 13, "envelope.v2.account.mismatch": 13,
}
# The labels of the base64 check, made from the member's name rather than written out.
TEMPLATED = {"envelope.v2.env.type", "envelope.v2.env.charset", "envelope.v2.env.decode", "envelope.v2.env.canonical"}
# Labels outside the reading order: a read without the registered key, and a page without the suite registry.
OUTSIDE = {"envelope.v2.registered", "envelope.v2.registry"}
# The step of the kit's reading order (section 10) each label of the shipped kit reader stands for.
KIT_STEP_OF = {
    "kit.size": 1, "kit.json": 2, "kit.shape": 2, "kit.marker": 3, "kit.version": 4,
    "kit.field.user_id": 5, "kit.field.fingerprint": 5, "kit.field.public_key": 5, "kit.envelope.missing": 6,
}


def _hex_id(n: int) -> str:
    return f"0x{n:04x}"


def _pem(point: bytes) -> str:
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), point)
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _scalar_key(fixture: dict) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int(fixture["inputs"]["identity_private_scalar_hex"], 16), ec.SECP384R1())


def _point_of_der(der_hex: str) -> bytes:
    key = serialization.load_der_private_key(bytes.fromhex(der_hex), password=None)
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _v1() -> dict:
    return json.loads(V1_FIXTURE.read_text(encoding="utf-8"))


def _legacy() -> dict:
    return json.loads(LEGACY_FIXTURE.read_text(encoding="utf-8"))


def _registered() -> dict:
    return {"account": _pem(v2._point("account")), "other": _pem(v2._point("other")), "not a key": "not a key"}


def _expected(text, passphrase, registered: str = "account") -> tuple:
    """The reference's answer for the build the shipped reader is, and the key derivations it ran before it."""
    calls = []

    def counting(*args):
        calls.append(args)
        return v2._derive(*args)

    try:
        if passphrase is None:
            ref.parse(text, build=v2.BUILDS[BUILD])
            return {"parses": True}, 0
        opened = v2._open(text, passphrase, point=v2._point(registered), build=BUILD, derive_fn=counting)
    except ref.Refused as refused:
        return {"answer": refused.answer, "step": refused.step}, len(calls)
    except ref.NotVersion2 as other:
        return {"route": other.route}, len(calls)
    return {"opened": opened}, len(calls)


def _seen(got: dict) -> dict:
    """The shipped reader's answer in the reference's terms."""
    if "code" not in got:
        return {"format": got["format"], "key": got.get("key")}
    operation = got["operation"]
    if operation.startswith("envelope.v1."):
        return {"route": "v1", "code": got["code"]}
    if operation == "envelope.discriminator" or operation.startswith("envelope.legacy"):
        return {"route": "legacy", "code": got["code"]}
    return {"answer": got["code"], "step": STEP_OF.get(operation, operation)}


def _agrees(got: dict, expected: dict, derivations: int, *, with_records: bool = True) -> list:
    """What differs between the shipped reader's answer and the reference's: an empty list when they agree."""
    problems = []
    if got["derivations"] != derivations:
        problems.append(f"{got['derivations']} key derivations, not {derivations}")
    seen = _seen(got)
    if "opened" in expected:
        opened = expected["opened"]
        if seen != {"format": "v2", "key": opened.account_key_der.hex()}:
            problems.append(f"answered {seen}, not the account key")
        elif with_records:
            records = [{"suite": _hex_id(r.suite), "generation": r.generation, "secret": r.secret.hex()}
                       for r in opened.records]
            kept = [{"type": _hex_id(o.type), "value": o.value.hex()} for o in opened.kept_outer]
            for name, mine, theirs in (("generation", got.get("generation"), opened.account_generation),
                                       ("records", got.get("records"), records), ("kept", got.get("kept"), kept)):
                if mine != theirs:
                    problems.append(f"{name}: {mine}, not {theirs}")
    elif "parses" in expected:
        if seen != {"format": "v2", "key": None}:
            problems.append(f"answered {seen}, not a parse")
    elif "route" in expected:
        if seen != {"route": expected["route"], "code": ref.ENVELOPE_INVALID}:
            problems.append(f"answered {seen}, not the {expected['route']} reader's")
    elif seen != expected:
        problems.append(f"answered {seen}, not {expected}")
    return problems


def _node_read(items: list) -> dict:
    return v2._node({"mode": "read", "registered": _registered(), "items": items})


def _envelope_item(name: str, text, passphrase, registered="account") -> dict:
    return {"name": name, "kind": "envelope", "text": text, "passphrase": passphrase, "registered": registered,
            "records": True}


def _kit_item(name: str, text, passphrase, registered="account") -> dict:
    return {"name": name, "kind": "kit", "text": text, "passphrase": passphrase, "registered": registered,
            "records": True}


def _refusal_passphrase(refusal: dict):
    if refusal["expect"] == {"parses": True}:
        return None
    return refusal.get("passphrase", v2._case(refusal["base"])["passphrase"])


def _minimal_env() -> str:
    return json.loads(v2._text(v2._case("minimal")["text"]))["env"]


# Envelopes made here beside the vectors: each with what the reference answers for it, read the same way.
def _made() -> dict:
    minimal = v2._case("minimal")
    passphrase = minimal["passphrase"]
    return {
        "a cost of 1": (v2._at_cost(1), passphrase),
        "a cost of 599,999": (v2._at_cost(599_999), passphrase),
        "a cost of 600,000": (v2._at_cost(600_000), passphrase),
        "version 3 with a passphrase": (json.dumps({"v": 3, "env": _minimal_env()}), passphrase),
        "version 4 as an object": ({"v": 4, "env": _minimal_env()}, passphrase),
    }


@pytest.fixture(scope="module")
def reader() -> dict:
    items = [_envelope_item("vector: " + c["name"], v2._text(c["text"]), c["passphrase"]) for c in v2._cases()]
    kit = v2._kit()
    items.append(_kit_item("kit", v2._text(kit["text"]), kit["recovery_passphrase"]))
    for refusal in v2._refusals():
        items.append(_envelope_item("refusal: " + refusal["name"], v2._refusal_text(refusal),
                                    _refusal_passphrase(refusal), refusal["registered_key"]))
    for refusal in v2._kit_refusals():
        items.append(_kit_item("kit refusal: " + refusal["name"],
                               ref.apply_kit_edit(v2._text(kit["text"]), refusal["edit"]), refusal["passphrase"]))
    for name, (text, passphrase) in _made().items():
        items.append(_envelope_item("made: " + name, text, passphrase))
    minimal = v2._case("minimal")
    for name, registered in (("no registered key", None), ("a registered key that is not one", "not a key")):
        items.append(_envelope_item(name, v2._text(minimal["text"]), minimal["passphrase"], registered))
    v1, legacy = _v1(), _legacy()
    for name, fixture in (("version 1", v1), ("the legacy shape", legacy)):
        text = json.dumps(fixture["expected"]["envelope"])
        password = fixture["inputs"]["password"]
        items.append(_envelope_item(name + " without a registered key", text, password, None))
        items.append(_envelope_item(name + " with another registered key", text, password, "other"))
    return _node_read(items)


# --------------------------------------------------------------------------------------------------------------
# The vectors
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", [c["name"] for c in v2._cases()])
def test_every_vector_reads_as_the_reference_reads_it(reader, name):
    """Each vector opens to the account key, its generation, every key record in order (those of suites this
    build does not implement included) and every outer record but the passphrase slot, in place; a vector whose
    slot names a key derivation this build does not implement is unsupported, before anything is derived."""
    case = v2._case(name)
    expected, derivations = _expected(v2._text(case["text"]), case["passphrase"])
    assert _agrees(reader["vector: " + name], expected, derivations) == []


def _kdf_of(text: str) -> int:
    (slot,) = [o for o in ref.split(ref._env_of(text))[1] if o.type == ref.TYPE_PASSPHRASE]
    return ref.parse_passphrase_slot(slot.value).kdf_suite


def test_the_vectors_this_build_cannot_open_are_only_those_of_the_derivation_it_does_not_implement(reader):
    unopened = {c["name"] for c in v2._cases() if "code" in reader["vector: " + c["name"]]}
    assert unopened == {c["name"] for c in v2._cases() if _kdf_of(v2._text(c["text"])) != ref.KDF_PBKDF2_SHA256}
    assert unopened, "a vector of the other derivation is read"
    for name in unopened:
        assert reader["vector: " + name] == {"code": ref.ENVELOPE_UNSUPPORTED,
                                             "operation": "envelope.v2.kdf.unimplemented", "derivations": 0}


def test_the_kit_reads_as_the_reference_reads_it(reader):
    kit = v2._kit()
    _wrapper, envelope = ref.read_kit(v2._text(kit["text"]))
    expected, derivations = _expected(envelope, kit["recovery_passphrase"])
    assert "opened" in expected
    assert _agrees(reader["kit"], expected, derivations) == []


def test_every_unknown_record_and_outer_record_is_kept_as_it_was(reader):
    """The records this build does not know are what a later rewrite must copy: none is dropped or changed."""
    unknown_records = unknown_outer = 0
    for case in v2._cases():
        got = reader["vector: " + case["name"]]
        if "records" not in got:
            continue
        unknown_records += sum(r["suite"] not in ("0x0101",) for r in got["records"])
        unknown_outer += sum(o["type"] not in ("0x0002",) for o in got["kept"])
    assert unknown_records >= 3 and unknown_outer >= 1


# --------------------------------------------------------------------------------------------------------------
# The refusal vectors
# --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", [r["name"] for r in v2._refusals()])
def test_every_refusal_vector_reads_as_the_reference_reads_it(reader, name):
    """The same answer at the same step after the same key derivations; a vector judged by another version's
    reader goes to it, as before."""
    (refusal,) = [r for r in v2._refusals() if r["name"] == name]
    expected, derivations = _expected(v2._refusal_text(refusal), _refusal_passphrase(refusal),
                                      refusal["registered_key"])
    assert _agrees(reader["refusal: " + name], expected, derivations) == []


@pytest.mark.parametrize("name", [r["name"] for r in v2._kit_refusals()])
def test_every_kit_refusal_vector_reads_as_the_reference_reads_it(reader, name):
    (refusal,) = [r for r in v2._kit_refusals() if r["name"] == name]
    got = reader["kit refusal: " + name]
    text = ref.apply_kit_edit(v2._text(v2._kit()["text"]), refusal["edit"])
    try:
        _wrapper, envelope = ref.read_kit(text)
    except ref.Refused as refused:
        assert got.get("code") == refused.answer, got
        assert KIT_STEP_OF.get(got["operation"]) == refused.step and got["derivations"] == 0, got
        return
    expected, derivations = _expected(envelope, refusal["passphrase"])
    assert _agrees(got, expected, derivations) == []


def test_every_label_of_the_reader_has_its_step(reader):
    """A new check of the reader names its step here, or the refusal tests above cannot place it."""
    source = CRYPTO_JS.read_text(encoding="utf-8")
    written = set(re.findall(r"'(envelope\.v2\.[a-z.]+|envelope\.newer)'", source))
    assert written == (set(STEP_OF) - TEMPLATED - {"envelope.size", "envelope.json", "envelope.shape"}) | OUTSIDE
    for template in ("type", "charset", "decode", "canonical"):
        assert "`envelope.${field}." + template + "`" in source
    assert "this._b64Strict(obj.env, 'v2.env')" in source
    kit = set(re.findall(r"'(kit\.[a-z.]+)'", source)) | {"kit.field.user_id", "kit.field.fingerprint",
                                                         "kit.field.public_key"}
    assert kit - {"kit.type"} == set(KIT_STEP_OF)


# --------------------------------------------------------------------------------------------------------------
# The bounds, a later version, and the registered key
# --------------------------------------------------------------------------------------------------------------


def test_a_cost_below_the_floor_is_refused_before_anything_is_derived(reader):
    """The floor is the frozen 600,000 and inclusive: below it the envelope is refused before any derivation,
    even one sealed correctly at that cost; at it, the envelope opens."""
    for name in ("a cost of 1", "a cost of 599,999"):
        assert reader["made: " + name] == {"code": ref.WORK_FACTOR_REJECTED, "operation": "envelope.v2.cost.floor",
                                           "derivations": 0}, name
    text, passphrase = _made()["a cost of 600,000"]
    expected, derivations = _expected(text, passphrase)
    assert "opened" in expected and _agrees(reader["made: a cost of 600,000"], expected, derivations) == []
    for refusal in ("599,999 iterations", "no iterations"):
        assert reader["refusal: " + refusal] == {"code": ref.WORK_FACTOR_REJECTED,
                                                 "operation": "envelope.v2.cost.floor", "derivations": 0}
    for refusal in ("10,000,001 iterations", "4,294,967,295 iterations"):
        assert reader["refusal: " + refusal] == {"code": ref.WORK_FACTOR_REJECTED,
                                                 "operation": "envelope.v2.cost.ceiling", "derivations": 0}
    assert reader["refusal: exactly 10,000,000 iterations"] == {"format": "v2", "derivations": 0}


def test_a_later_version_is_unsupported_never_a_wrong_passphrase_or_a_damaged_key(reader):
    """Version 3 and above, alone, with version 2's members or with version 1's, as text or as an object, with a
    passphrase or inside a kit: unsupported, before any member is judged and before anything is derived."""
    later = [n for n in reader if n.startswith("refusal: ") and reader[n].get("operation") == "envelope.newer"]
    assert len(later) >= 5
    for name in later + ["made: version 3 with a passphrase", "made: version 4 as an object",
                         "kit refusal: a kit carrying a version-3 envelope"]:
        assert reader[name] == {"code": ref.ENVELOPE_UNSUPPORTED, "operation": "envelope.newer", "derivations": 0}, name
    assert reader["kit refusal: kit version 3"] == {"code": ref.RECOVERY_KIT_UNSUPPORTED, "operation": "kit.version",
                                                    "derivations": 0}


def test_without_the_registered_key_the_read_fails_closed_before_anything_is_derived(reader):
    """The registered key picks the account key out of the records; a read without it, or with one that is not a
    key, refuses before the passphrase costs anything, and never as a wrong passphrase."""
    assert reader["no registered key"] == {"code": "INVALID_INPUT", "operation": "envelope.v2.registered",
                                           "derivations": 0}
    unusable = reader["a registered key that is not one"]
    assert unusable["derivations"] == 0 and unusable["code"] not in (ref.AUTH_FAILED, ref.ENVELOPE_INVALID), unusable


_PLATFORM_FAILURE = """
const { webcrypto } = require('crypto');
global.window = { crypto: webcrypto };
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
global.atob = s => Buffer.from(s, 'base64').toString('binary');
console.error = () => {};
console.warn = () => {};
const Library = require(%s);
const answer = async fn => {
    try { await fn(); return null; } catch (e) { return e && e.isCryptoError ? [e.code, e.operation] : ['THROWN']; }
};
let input = '';
process.stdin.on('data', d => { input += d; });
process.stdin.on('end', async () => {
    const { text, passphrase, registered } = JSON.parse(input);
    const lib = new Library();
    // One read first, so the library has checked its platform and found it working.
    const opened = (await lib.decryptPrivateEnvelope(text, passphrase, registered)).startsWith('-----BEGIN');
    const wrong = await answer(() => lib.decryptPrivateEnvelope(text, passphrase + '!', registered));
    // Then the platform's AES-GCM fails in a way that is not an authentication failure.
    lib._subtle = () => new Proxy(webcrypto.subtle, {
        get: (t, k) => k === 'decrypt'
            ? async () => { const e = new Error('unavailable'); e.name = 'NotSupportedError'; throw e; }
            : (typeof t[k] === 'function' ? t[k].bind(t) : t[k]),
    });
    const platform = await answer(() => lib.decryptPrivateEnvelope(text, passphrase, registered));
    process.stdout.write(JSON.stringify({ opened, wrong, platform }));
});
"""


def test_a_platform_failure_at_the_slot_is_never_a_wrong_passphrase():
    """Only the slot's seal failing to authenticate blames the passphrase. A platform whose AES-GCM fails in
    another way, after the library's own checks passed, is a failed operation, as it is for version 1."""
    node = shutil.which("node")
    assert node, "Node is required"
    minimal = v2._case("minimal")
    request = {"text": v2._text(minimal["text"]), "passphrase": minimal["passphrase"],
               "registered": _registered()["account"]}
    done = subprocess.run([node, "-e", _PLATFORM_FAILURE % json.dumps(str(CRYPTO_JS))], input=json.dumps(request),
                          capture_output=True, text=True, timeout=300, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    got = json.loads(done.stdout)
    assert got["opened"] is True
    assert got["wrong"] == [ref.AUTH_FAILED, "envelope.v2.slot"]
    assert got["platform"] == ["CRYPTO_OPERATION_FAILED", "envelope.v2.slot"]


@pytest.mark.parametrize("name,fixture", [("version 1", _v1), ("the legacy shape", _legacy)])
def test_version_1_and_the_legacy_shape_read_as_before_whatever_registered_key_is_given(reader, name, fixture):
    """The page now hands the registered key to every read; the earlier formats take no notice of it (their key
    is checked against it afterwards, as before), and open to the key they always opened to."""
    point = _scalar_key(fixture()).public_key().public_bytes(serialization.Encoding.X962,
                                                            serialization.PublicFormat.UncompressedPoint)
    without, other = reader[name + " without a registered key"], reader[name + " with another registered key"]
    assert without == other and without["derivations"] == 1, (without, other)
    assert without["format"] == ("v1" if name == "version 1" else "legacy")
    assert _point_of_der(without["key"]) == point


# --------------------------------------------------------------------------------------------------------------
# The constants and the registry
# --------------------------------------------------------------------------------------------------------------


def test_the_readers_constants_are_the_documents_the_registrys_and_its_uses():
    got = v2._node({"mode": "constants"})
    envelope = REGISTRY.by_id(ref.ENVELOPE_V2.__format__("#06x"))
    assert got["uses"]["envelope.v2"] == envelope.name == "dv-envelope-v2"
    assert (got["PRIV_ENVELOPE_V2"], got["PRIV_ENVELOPE_V2_FLOOR"], got["PRIV_ENVELOPE_V2_CEILING"]) == (
        envelope.params["version"], envelope.params["reader_floor"], envelope.params["reader_ceiling"]) == (
        ref.VERSION, ref.READER_FLOOR, ref.READER_CEILING)
    # The derivations it implements are those of the suite its key derivation use serves, and nothing else.
    assert got["PRIV_ENVELOPE_V2_KDFS"] == [REGISTRY.by_name(got["uses"]["envelope.kdf"]).id] == ["0x0511"]
    assert got["PRIV_ENVELOPE_V2_KDF_USES"] == {"0x0511": "envelope.kdf"}
    assert got["PRIV_ENVELOPE_V2_ACCOUNT_KEY"] == REGISTRY.by_name(got["uses"]["key"]).id == _hex_id(ref.KEY_P384)
    assert got["PRIV_ENVELOPE_V2_MAGIC"] == ref.MAGIC.decode("ascii")
    assert got["PRIV_ENVELOPE_V2_RECORD_KINDS"] == list(ref.RECORD_KINDS)
    assert got["RECOVERY_KIT_VERSIONS"] == list(ref.KIT_VERSIONS_READ)
    pairs = {
        "PRIV_ENVELOPE_V2_MAX_BINARY": ref.MAX_BINARY, "PRIV_ENVELOPE_V2_MAX_OUTER": ref.MAX_OUTER_RECORDS,
        "PRIV_ENVELOPE_V2_MAX_OUTER_VALUE": ref.MAX_OUTER_VALUE, "PRIV_ENVELOPE_V2_MAX_PRF": ref.MAX_PRF_SLOTS,
        "PRIV_ENVELOPE_V2_MAX_CREDENTIAL": ref.MAX_CREDENTIAL_ID, "PRIV_ENVELOPE_V2_PRF_INPUT": ref.PRF_INPUT_BYTES,
        "PRIV_ENVELOPE_V2_WRAPPED": ref.WRAPPED_BYTES, "PRIV_ENVELOPE_V2_MIN_BODY": ref.MIN_BODY,
        "PRIV_ENVELOPE_V2_MAX_BODY": ref.MAX_BODY, "PRIV_ENVELOPE_V2_MAX_RECORDS": ref.MAX_INNER_RECORDS,
        "PRIV_ENVELOPE_V2_MAX_SECRET": ref.MAX_SECRET, "PRIV_ENVELOPE_V2_MAX_GENERATION": ref.MAX_GENERATION,
        "PRIV_ENVELOPE_V2_PASSPHRASE_SLOT": ref.TYPE_PASSPHRASE, "PRIV_ENVELOPE_V2_PRF_SLOT": ref.TYPE_PRF,
        "PRIV_ENVELOPE_MAX_SERIALIZED": ref.MAX_SERIALIZED, "RECOVERY_KIT_MAX_FILE": ref.KIT_MAX_FILE,
        "RECOVERY_KIT_MAX_FIELD": ref.KIT_MAX_FIELD,
    }
    assert {k: got[k] for k in pairs} == pairs


def test_the_reader_names_no_suite_and_no_server_code_reads_the_envelope():
    """The client names uses, not suites; and the server stores and returns the envelope without parsing it, in
    any version, as section 12 of the document says."""
    source = CRYPTO_JS.read_text(encoding="utf-8")
    assert not re.search(r"dv-(?:envelope|envkdf|key)-", source)
    for path in (ROOT / "app").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "DVPK" not in text and "PRIV_ENVELOPE" not in text, path
        assert not re.search(r"""encrypted_private_key["']?\]?\s*\)?\s*\.get\(\s*["']v["']""", text), path
        assert not re.search(r"""json\.loads\([^)]*encrypted_private_key""", text), path


# --------------------------------------------------------------------------------------------------------------
# The page
# --------------------------------------------------------------------------------------------------------------


def _function(source: str, name: str) -> str:
    decl = re.search(r"^(async )?function " + re.escape(name) + r"\(", source, re.M)
    assert decl, name
    return source[decl.start():source.index("\n}\n", decl.start()) + 3]


PAGE_FUNCTIONS = ("_zkLeftBehind", "_zkSteps", "_zkUnlockOnce", "zkChangePassphrase", "zkExportRecoveryKey",
                  "zkRestoreFromRecoveryKey", "zkAskNewPassphrase")

PAGE_HARNESS = """
const { webcrypto } = require('crypto');
global.window = { crypto: webcrypto };
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
global.atob = s => Buffer.from(s, 'base64').toString('binary');
console.error = () => {};
console.warn = () => {};
const INPUT = __INPUT__;
const ECCCryptoLibrary = require(INPUT.module);
const real = new ECCCryptoLibrary();
const eccLib = () => real;
const asked = [];
const given = [];
const decrypt = real.decryptPrivateEnvelope.bind(real);
real.decryptPrivateEnvelope = (...args) => {
  asked.push('derive');
  given.push(args.slice(2));
  return decrypt(...args);
};
let _zkUnlockInFlight = null;
let _zkSignOuts = 0;
const zkState = { privateKey: null };
const answer = (name, value) => async () => { asked.push(name); return value; };
const zkFetchPrivateEnvelope = answer('envelope', { has_keypair: true, encrypted_private_key: INPUT.envelope });
const apiRequest = answer('public key', INPUT.public);
const showPrompt = answer('prompt', INPUT.passphrase);
const zkWrapPrivateKey = answer('wrap', 'WRAPPED');
const zkBeside = () => ({
  replaces: 'NAME', loadedFor() {}, ask() {}, takes: async () => false,   // a server without version 2
  async open(...args) {
    asked.push('derive');
    given.push(args.slice(2));
    return (await eccLib().openPrivateEnvelope(...args)).pem;
  },
  afterUnlock() {}, async setUp() {}, async stillStored() {},
});
const zkPutPrivateEnvelope = answer('put', {});
const safeMessageForCode = (code, operation) => code + ' @ ' + operation;
const zkPassphraseProblem = () => null;
let armed = 0;
const zkKeyIsOpen = () => { armed++; };
const notesKeyIs = async () => {};      // notes have their own tests (test_notes_encrypted_page_js.py)
const zkAfterUnlock = () => {};
const zkNudgeWeakPassphrase = () => {};
const tasksAsked = [];
const clientTasksAt = (moment) => { tasksAsked.push(moment); };
"""


def _page(op: str, *, envelope=None, kit=None, public=None, passphrase=None, before="") -> dict:
    """``before`` is JavaScript that runs before the page's key library is made."""
    node = shutil.which("node")
    assert node, "Node is required"
    app = APP_JS.read_text(encoding="utf-8")
    run = {"unlock": "_zkUnlockOnce()", "change": "zkChangePassphrase()",
           "export": "zkExportRecoveryKey(INPUT.passphrase, 'another one')",
           "restore": "zkRestoreFromRecoveryKey(INPUT.kit)"}[op]
    script = before + PAGE_HARNESS + "".join(_function(app, n) for n in PAGE_FUNCTIONS) + f"""
(async () => {{
  let got;
  try {{ got = (await {run} || {{}}).text ? 'a recovery key' : 'done'; }} catch (e) {{
    // The recovery key's window words a coded failure itself: reason() in static/js/key-set-up.js.
    got = 'failed: ' + ({json.dumps(op)} === 'export' && e.isCryptoError ? safeMessageForCode(e.code, 'export')
                          : e.message);
  }}
  const key = zkState.privateKey;
  console.log(JSON.stringify({{ got, asked, given, armed, tasksAsked,
    key: key ? key.type + ' ' + key.algorithm.name + ' ' + key.extractable : null }}));
}})().catch(e => {{ process.stderr.write(String(e && e.stack)); process.exit(1); }});
"""
    request = {"module": str(CRYPTO_JS), "envelope": envelope, "kit": kit, "public": public,
               "passphrase": passphrase}
    # On standard input, with the request written into it: the script is longer than a Windows command line may be.
    done = subprocess.run([node, "-"], input=script.replace("__INPUT__", json.dumps(request)), capture_output=True,
                          text=True, encoding="utf-8", timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def _registered_public(point_name: str = "account") -> dict:
    return {"has_keypair": True, "public_key": _pem(v2._point(point_name)), "user_id": "u", "fingerprint": "f"}


def test_the_page_unlocks_a_version_2_envelope_with_the_registered_key():
    """The unlock hands the registered key to the read, which picks the account key out of the records; the key
    is then checked against it as before, and kept, not extractable; then the unlock's client tasks are asked for."""
    case = v2._case("full")
    out = _page("unlock", envelope=v2._text(case["text"]), public=_registered_public(),
                passphrase=case["passphrase"])
    assert out["got"] == "done", out
    assert out["asked"] == ["envelope", "public key", "prompt", "derive"] and out["armed"] == 1, out
    assert out["given"] == [[_registered_public()["public_key"]]], out
    assert out["key"] == "private ECDH false" and out["tasksAsked"] == ["unlock"], out


@pytest.mark.parametrize("op", ["unlock", "change", "restore"])
@pytest.mark.parametrize("too_old", [True, False])
def test_a_browser_without_bigint_is_told_so_before_anything_is_asked_of_the_person(op, too_old):
    """Every public point is checked with BigInt, so such a browser opens no key: never a wrong passphrase or a
    broken vault, and no passphrase typed for nothing. With BigInt the same run gets to its first question.

    (mutations: leave the check out of `_subtle()`, or out of `eccLib()` -> red.)"""
    node = shutil.which("node")
    assert node, "Node is required"
    app = APP_JS.read_text(encoding="utf-8")
    own = "const real = new ECCCryptoLibrary();\nconst eccLib = () => real;\n"
    first, rest = PAGE_HARNESS.split(own)
    rest = rest[rest.index("let _zkUnlockInFlight"):].replace(
        "answer('prompt', INPUT.passphrase)", "answer('prompt', null)")
    run = {"unlock": "_zkUnlockOnce()", "change": "zkChangePassphrase()",
           "restore": "zkRestoreFromRecoveryKey(INPUT.kit)"}[op]
    script = (first + "const asked = []; let _eccLib = null; const loadPqLibrary = null;\n" + rest
              + "".join(_function(app, n) for n in ("eccLib", *PAGE_FUNCTIONS))
              + ("globalThis.BigInt = undefined;\n" if too_old else "") + f"""
{run}.then(() => 'done', e => e.code ? e.code + ' @ ' + e.operation : e.message)
  .then(got => console.log(JSON.stringify([got, asked])));
""")
    fixture = _v1()
    envelope = json.dumps(fixture["expected"]["envelope"])
    public = {"has_keypair": True, "user_id": "u", "fingerprint": "f",
              "public_key": _scalar_key(fixture).public_key().public_bytes(
                  serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    kit = json.dumps({"type": "dockvault-zk-recovery-key", "version": 1, "user_id": "u", "fingerprint": "f",
                      "public_key": public["public_key"], "recovery": json.loads(envelope)})
    request = {"module": str(CRYPTO_JS), "envelope": envelope, "kit": kit, "public": public, "passphrase": "x"}
    done = subprocess.run([node, "-"], input=script.replace("__INPUT__", json.dumps(request)), capture_output=True,
                          text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    got, asked = json.loads(done.stdout.strip().splitlines()[-1])
    if not too_old:
        assert "prompt" in asked and got in ("Unlock cancelled.", "Cancelled."), (got, asked)
        return
    assert "prompt" not in asked and got == f"CRYPTO_UNAVAILABLE @ {op}", (got, asked)


@pytest.mark.parametrize("opened", ["KeySetUp.open()", "KeySetUp.open({ at: 'file' })"])
@pytest.mark.parametrize("too_old", [True, False])
def test_a_browser_without_bigint_is_told_so_before_the_key_window_opens(opened, too_old):
    """The set-up and the recovery file have a window of their own, which asks for the passphrases. Such a browser
    does not open it, and nothing is asked of the server either. With BigInt the same press opens it.

    (mutations: make the library later in open() of key-set-up.js, or leave the check out of `eccLib()` -> red.)"""
    node = shutil.which("node")
    assert node, "Node is required"
    app = APP_JS.read_text(encoding="utf-8")
    first, rest = PAGE_HARNESS.split("const real = new ECCCryptoLibrary();\nconst eccLib = () => real;\n")
    script = (first + "const asked = []; let _eccLib = null; const loadPqLibrary = null;\n"
              + rest[rest.index("let _zkUnlockInFlight"):] + """
const _zkIdleLockMinutes = 0;
const refreshEncryptionKeyStatus = () => {};
const isCodedCryptoError = e => !!(e && e.code);
const showError = (text) => { asked.push('said ' + text); };
const KeyWindow = { draw(view) { asked.push(`the window at ${view.at}`); }, close() {}, empty() {} };
""" + "".join(_function(app, n) for n in ("eccLib", "_zkLeftBehind", "_zkSteps"))
              + (ROOT / "static" / "js" / "key-set-up.js").read_text(encoding="utf-8")
              + ("globalThis.BigInt = undefined;\n" if too_old else "")
              + f"window.{opened};\nsetTimeout(() => console.log(JSON.stringify(asked)), 50);\n")
    request = {"module": str(CRYPTO_JS), "public": {"has_keypair": True}}
    done = subprocess.run([node, "-"], input=script.replace("__INPUT__", json.dumps(request)), capture_output=True,
                          text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    asked = json.loads(done.stdout.strip().splitlines()[-1])
    assert asked == (["said CRYPTO_UNAVAILABLE @ undefined"] if too_old else ["public key", "the window at file"])


# A platform whose signatures with a P-384 key fail, as an engine without one of the forms the page needs does: the
# family of the account's key fails its check, and everything a passphrase opens still opens.
NO_P384 = """
require('crypto').webcrypto.subtle.sign = async () => { throw new TypeError('not here'); };
"""


@pytest.mark.parametrize("op", ["unlock", "change", "export", "restore"])
@pytest.mark.parametrize("broken", [True, False])
def test_a_browser_that_cannot_compare_the_keys_is_told_so_and_never_that_the_key_or_the_file_is_bad(op, broken):
    """The passphrase was right and the key opened; what fails is this browser. "Another account's key", or "The
    recovery key is corrupt", would have somebody throw a good recovery file away.

    (mutations: answer false for an unavailable check in privateKeyMatchesRegisteredPublicKey; call every failure of
    the first step of a restore corrupt -> red.)"""
    fixture = _v1()
    envelope = json.dumps(fixture["expected"]["envelope"])
    public = {"has_keypair": True, "user_id": "u", "fingerprint": "f",
              "public_key": _scalar_key(fixture).public_key().public_bytes(
                  serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    kit = json.dumps({"type": "dockvault-zk-recovery-key", "version": 1, "user_id": "u", "fingerprint": "f",
                      "public_key": public["public_key"], "recovery": json.loads(envelope)})
    out = _page(op, envelope=envelope, kit=kit, public=public, passphrase=fixture["inputs"]["password"],
                before=NO_P384 if broken else "")
    done = "a recovery key" if op == "export" else "done"
    assert out["got"] == (f"failed: CRYPTO_UNAVAILABLE @ {op}" if broken else done), out
    assert "derive" in out["asked"], out
    if broken:
        assert (out["key"], out["armed"]) == (None, 0) and "put" not in out["asked"], out


def test_the_page_refuses_to_unlock_with_another_accounts_registered_key():
    case = v2._case("minimal")
    out = _page("unlock", envelope=v2._text(case["text"]), public=_registered_public("other"),
                passphrase=case["passphrase"])
    assert out["got"] == "failed: KEY_MISMATCH @ unlock" and out["key"] is None and out["armed"] == 0, out
    assert out["tasksAsked"] == [], out


@pytest.mark.parametrize("op", ["change", "export"])
def test_the_page_writes_no_version_2_envelope_and_refuses_before_the_prompt(op):
    """Changing the passphrase and saving a kit both write an envelope, which this page would write in an older
    format without the records it cannot write: refused once the envelope is read, before any prompt."""
    case = v2._case("full")
    out = _page(op, envelope=v2._text(case["text"]), public=_registered_public(), passphrase=case["passphrase"])
    assert out == {"got": f"failed: ENVELOPE_UNSUPPORTED @ {op}", "asked": ["envelope"], "given": [], "armed": 0,
                   "tasksAsked": [], "key": None}


@pytest.mark.parametrize("op", ["change", "export"])
def test_the_page_still_changes_and_exports_a_version_1_envelope(op):
    """The control: the same operations on a version-1 envelope run past the prompt to the end, as before."""
    fixture = _v1()
    public = {"has_keypair": True, "user_id": "u", "fingerprint": "f",
              "public_key": _scalar_key(fixture).public_key().public_bytes(
                  serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}
    out = _page(op, envelope=json.dumps(fixture["expected"]["envelope"]), public=public,
                passphrase=fixture["inputs"]["password"])
    if op == "export":      # its window has asked already
        assert out["got"] == "a recovery key" and out["asked"][:2] == ["envelope", "derive"], out
    else:
        assert out["got"] == "done" and out["asked"][:3] == ["envelope", "prompt", "derive"], out


def test_the_page_restores_from_no_kit_of_version_2_and_no_version_2_envelope():
    """A restore stores the key, so a kit of version 2, or a kit of version 1 holding a version-2 envelope, is
    refused before the server is asked or a passphrase is typed, with the answer the page gave before."""
    kit = v2._kit()
    out = _page("restore", kit=v2._text(kit["text"]), public=_registered_public(),
                passphrase=kit["recovery_passphrase"])
    assert out == {"got": "failed: RECOVERY_KIT_UNSUPPORTED @ restore", "asked": [], "given": [], "armed": 0,
                   "tasksAsked": [], "key": None}
    (refusal,) = [r for r in v2._kit_refusals() if r["name"] == "a kit of version 1 carrying a version-2 envelope"]
    out = _page("restore", kit=ref.apply_kit_edit(v2._text(kit["text"]), refusal["edit"]),
                public=_registered_public(), passphrase=kit["recovery_passphrase"])
    assert out == {"got": "failed: ENVELOPE_UNSUPPORTED @ restore", "asked": [], "given": [], "armed": 0,
                   "tasksAsked": [], "key": None}


def test_the_page_still_restores_from_a_kit_of_version_1():
    """The control: a kit of version 1 holding a version-1 envelope is restored to the end, as before."""
    fixture = _v1()
    public_pem = _scalar_key(fixture).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    kit = json.dumps({"type": "dockvault-zk-recovery-key", "version": 1, "user_id": "u", "fingerprint": "f",
                      "public_key": public_pem, "recovery": fixture["expected"]["envelope"]})
    out = _page("restore", kit=kit, public={"has_keypair": True, "public_key": public_pem, "user_id": "u"},
                passphrase=fixture["inputs"]["password"])
    assert out["got"] == "done" and out["asked"][:3] == ["public key", "prompt", "derive"], out
    assert out["key"] == "private ECDH false" and out["armed"] == 1, out


def test_a_slot_is_derived_with_the_use_of_the_suite_it_names():
    """The reader picks its key derivation by the slot's KDF suite id, never by a default: given a table that names
    another use for that id, it asks for that use, and the envelope still opens."""
    case = v2._case("minimal")
    got = v2._node({"mode": "kdf-uses", "text": v2._text(case["text"]), "passphrase": case["passphrase"],
                    "registered": _registered()["account"]})
    assert got["uses"] == ["the slot's own derivation"] and got["error"] is None, got
    assert got["key"] == ref.pkcs8_der(ref.p384_test_key("account")).hex()
