"""The version-2 envelopes and recovery kits the page's crypto module writes, opened by the reference.

docs/design/vault-private-key-envelope-v2.md, sections 8 to 10, says what a writer keeps, draws and reads back. Every
text here was written by static/js/ecc_crypto.js in Node and is judged by tests/private_key_envelope_v2_reference.py,
which shares no code with it.

Each of these turns a test here red (mutations of static/js/ecc_crypto.js):
  * keep the envelope key, a passkey slot or an unknown outer record over a passphrase change or a restore;
  * draw a new envelope key, or drop another outer record, in a rewrite with the same passphrase;
  * leave out or change a record of a type this build does not know;
  * send what was written without opening it again, or compare only a part of it;
  * carry a salt or a nonce forward;
  * write a kit whose envelope opens with the envelope key of the stored one;
  * take a source whose key is not the account's;
  * write with another work factor than the one asked for, or below the floor;
  * leave a record, a seed or an envelope key as it was when the call ends.
"""
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import hybrid_wrap_v3_reference as hybrid
import private_key_envelope_v2_reference as ref
import test_private_key_envelope_v2_reader as reader
import test_private_key_envelope_v2_vectors as v2

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

HARNESS = Path(__file__).parent / "js" / "private_key_envelope_v2_writer.js"
NEW, RECOVERY = "a new passphrase, ünïcode too", "the recovery passphrase"
SPOILED = ("body", "record", "dropped record", "another kind", "another seed", "kept", "another unlock",
           "one more unlock", "slot")
NOT_IN_A_KIT = ("kept", "another unlock")
ACCOUNT = {"userId": "0d9c8b7a-1111-4222-8333-444455556666", "fingerprint": "ab:cd"}
HYBRID = 0x0102


def _node(request: dict) -> dict:
    node = shutil.which("node")
    assert node, "Node is required"
    done = subprocess.run([node, str(HARNESS)], input=json.dumps(request), capture_output=True, text=True,
                          encoding="utf-8", timeout=600)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def _source(name: str) -> dict:
    case = v2._case(name)
    return {"source": v2._text(case["text"]), "password": case["passphrase"]}


def _earlier(fixture: dict) -> dict:
    """An envelope of version 1 or of the legacy shape, with the account key that is registered for it."""
    key = reader._scalar_key(fixture)
    return {"source": json.dumps(fixture["expected"]["envelope"]), "password": fixture["inputs"]["password"],
            "registered": reader._pem(ref.public_point(key))}


def _generations(name: str) -> list:
    return [r.generation for r in v2._opened(name).records if r.suite == HYBRID]


def _items() -> list:
    full, minimal = _source("full"), _source("minimal")
    (first, *_rest) = _generations("full")
    kit = v2._kit()
    kit_text = v2._text(kit["text"])
    items = [
        {"name": "rewrite", **full, "change": {}},
        {"name": "rewrite again", **full, "change": {}},
        {"name": "the same passphrase as a new one", **full, "change": {"newPassword": full["password"]}},
        {"name": "new passphrase", **full, "change": {"newPassword": NEW}},
        {"name": "first hybrid key", **minimal, "change": {"newHybridKey": 1}},
        {"name": "next hybrid key", **full, "change": {"newHybridKey": first + 5}},
        {"name": "replaced hybrid key", **full, "change": {"newHybridKey": first + 5, "withoutHybridKeys": [first]}},
        {"name": "a seed nobody registered", **full, "change": {
            "newHybridKey": first, "withoutHybridKeys": [first], "newPassword": NEW}},
        {"name": "hybrid key left out", **full, "change": {"withoutHybridKeys": [first]}},
        {"name": "restore", "source": json.loads(kit_text)["recovery"], "password": kit["recovery_passphrase"],
         "change": {"newPassword": NEW, "fromKit": True}},
        {"name": "restore under the kit's own passphrase", "source": json.loads(kit_text)["recovery"],
         "password": kit["recovery_passphrase"],
         "change": {"newPassword": kit["recovery_passphrase"], "fromKit": True}},
        {"name": "version 1", **_earlier(reader._v1()), "change": {"newHybridKey": 1}},
        {"name": "legacy", **_earlier(reader._legacy()), "change": {}},
        {"name": "kit", "make": "kit", **full, "recoveryPassword": RECOVERY, "account": ACCOUNT},
        {"name": "kit of version 1", "make": "kit", **_earlier(reader._v1()), "recoveryPassword": RECOVERY,
         "account": ACCOUNT},
        {"name": "more work", **minimal, "change": {"iterations": 700000}},
        {"name": "kit with more work", "make": "kit", **minimal, "recoveryPassword": RECOVERY, "account": ACCOUNT,
         "iterations": 700000},
        {"name": "more work kept", "sourceOf": "more work", "password": minimal["password"], "change": {}},
        {"name": "more work kept under a new passphrase", "sourceOf": "more work", "password": minimal["password"],
         "change": {"newPassword": NEW, "iterations": 650000}},
        {"name": "kit of an envelope of more work", "make": "kit", "sourceOf": "more work",
         "password": minimal["password"], "recoveryPassword": RECOVERY, "account": ACCOUNT},
        {"name": "a restore from a kit of more work", "sourceOf": "kit with more work", "password": RECOVERY,
         "change": {"newPassword": NEW, "fromKit": True}},
        {"name": "a restore from an earlier kit", **_earlier(reader._v1()), "sourceOf": "kit of version 1",
         "password": RECOVERY, "change": {"newPassword": NEW, "fromKit": True}},
        {"name": "from a text in another spelling", **full, "change": {"newPassword": NEW},
         "source": json.dumps(dict(reversed(json.loads(full["source"]).items())), indent=1)},
        {"name": "overwritten meanwhile", **full, "overwrite": True, "change": {}},
        {"name": "kit overwritten meanwhile", "make": "kit", **full, "overwrite": True, "recoveryPassword": RECOVERY,
         "account": ACCOUNT},
        # Refused.
        {"name": "a kit under the envelope's own passphrase", "make": "kit", **full,
         "recoveryPassword": full["password"], "account": ACCOUNT},
        {"name": "a kit for nobody", "make": "kit", **full, "recoveryPassword": RECOVERY, "account": None},
        {"name": "a kit without a fingerprint", "make": "kit", **full, "recoveryPassword": RECOVERY,
         "account": {"userId": ACCOUNT["userId"]}},
        {"name": "a platform that takes no key", **full, "trouble": "import", "change": {}},
        {"name": "a platform that takes any signature", **full, "trouble": "verify", "change": {}},
        {"name": "work below the floor", **minimal, "change": {"iterations": 599999}},
        {"name": "work above the ceiling", **minimal, "change": {"iterations": 10000001}},
        {"name": "a kit below the floor", "make": "kit", **minimal, "recoveryPassword": RECOVERY, "account": ACCOUNT,
         "iterations": 599999},
        {"name": "wrong passphrase", **full, "password": "not it", "change": {}},
        {"name": "wrong passphrase of version 1", **_earlier(reader._v1()), "password": "not it", "change": {}},
        {"name": "another account's key", **full, "registered": reader._pem(v2._point("other")), "change": {}},
        {"name": "another account's key in version 1", **_earlier(reader._v1()),
         "registered": reader._pem(v2._point("other")), "change": {}},
        {"name": "a generation that is there", **full, "change": {"newHybridKey": first}},
        {"name": "a generation of 0", **full, "change": {"newHybridKey": 0}},
        {"name": "a generation that is text", **full, "change": {"newHybridKey": "1"}},
        {"name": "to leave out what is not there", **full, "change": {"withoutHybridKeys": [first + 1]}},
        {"name": "a kit without a new passphrase", **full, "change": {"fromKit": True}},
        {"name": "an empty new passphrase", **full, "change": {"newPassword": ""}},
        {"name": "a kit with an empty passphrase", "make": "kit", **full, "recoveryPassword": "", "account": ACCOUNT},
        {"name": "a new key without the library", **minimal, "library": False, "change": {"newHybridKey": 1}},
        {"name": "a rewrite without the library", **full, "library": False, "change": {}},
        {"name": "a kit with a field that is too long", "make": "kit", **full, "recoveryPassword": RECOVERY,
         "account": {**ACCOUNT, "fingerprint": "x" * 5000}},
    ]
    items.append({"name": "spoiled: a new hybrid key", **full, "change": {"newHybridKey": 9}, "spoil": "body"})
    for spoil in SPOILED:
        items.append({"name": f"spoiled: {spoil}", **full, "change": {}, "spoil": spoil})
        if spoil not in NOT_IN_A_KIT:
            items.append({"name": f"spoiled kit: {spoil}", "make": "kit", **full, "recoveryPassword": RECOVERY,
                          "account": ACCOUNT, "spoil": spoil})
    return items


@pytest.fixture(scope="module")
def written() -> dict:
    hybrid_case = v2._opened("full")
    (record, *_rest) = [r for r in hybrid_case.records if r.suite == HYBRID]
    opened = {"text": v2._text(v2._case("full")["text"]), "password": v2._case("full")["passphrase"],
              "registered": reader._pem(v2._point("account")),
              "publicKey": hybrid.HybridKey.from_seed(record.secret).public_key.hex(),
              "other": hybrid.HybridKey.from_seed(bytes(32)).public_key.hex()}
    return _node({"registered": reader._pem(v2._point("account")), "items": _items(), "opened": opened})


def _read(written: dict, name: str, passphrase: str, point: bytes | None = None) -> ref.Opened:
    got = written[name]
    assert "code" not in got, got
    text = got["text"]
    if name.startswith("kit"):
        _kit, envelope = ref.read_kit(text)
        text = json.dumps(envelope, separators=(",", ":"))
    else:
        assert got["sha256"] == hashlib.sha256(text.encode()).hexdigest()
        assert text == ref.serialize(ref._canonical_b64(json.loads(text)["env"])), "not the one text of its bytes"
    return v2._open(text, passphrase, point=point)


def test_every_envelope_is_written_in_the_one_spelling_the_server_takes(written):
    """The version first, then the bytes, no space and no name twice, whatever the text it was made from looked like.
    (mutations: the bytes first, a space -> red.)"""
    texts = {name: got["text"] for name, got in written.items()
             if isinstance(got, dict) and "text" in got and not name.startswith("kit")}
    assert {"rewrite", "first hybrid key", "restore", "version 1", "legacy", "a restore from an earlier kit",
            "from a text in another spelling", "a restore from a kit of more work"} <= set(texts)
    for name, text in texts.items():
        assert re.fullmatch(r'\{"v":2,"env":"[A-Za-z0-9+/]+={0,2}"\}', text), name


def _encoded(items) -> list:
    return [x.encode() for x in items]


@pytest.mark.parametrize("name", ["rewrite", "the same passphrase as a new one"])
def test_a_rewrite_keeps_the_envelope_key_and_every_record(written, name):
    before, passphrase = v2._opened("full"), v2._case("full")["passphrase"]
    after = _read(written, name, passphrase)
    assert after.envelope_key == before.envelope_key
    assert _encoded(after.records) == _encoded(before.records)
    assert _encoded(after.kept_outer) == _encoded(before.kept_outer) and after.kept_outer
    assert after.slot.salt != before.slot.salt and after.slot.nonce != before.slot.nonce
    assert written[name]["droppedUnlocks"] is False and written[name]["newKey"] is None
    assert after.iterations == ref.WRITER_FLOOR and after.kdf_suite == ref.KDF_PBKDF2_SHA256


def test_no_salt_or_nonce_is_used_twice(written):
    passphrase = v2._case("full")["passphrase"]
    seen = []
    for got in (v2._opened("full"), _read(written, "rewrite", passphrase), _read(written, "rewrite again", passphrase)):
        body = got.binary[6 + sum(len(o.encode()) for o in got.outer):]
        seen += [got.slot.salt, got.slot.nonce, body[:12]]
    assert len(set(seen)) == len(seen) == 9


def test_a_new_passphrase_draws_a_new_envelope_key_and_keeps_no_other_unlock(written):
    before, after = v2._opened("full"), _read(written, "new passphrase", NEW)
    assert after.envelope_key != before.envelope_key
    assert after.kept_outer == [] and written["new passphrase"]["droppedUnlocks"] is True
    assert _encoded(after.records) == _encoded(before.records)
    with pytest.raises(ref.Refused) as refused:
        _read(written, "new passphrase", v2._case("full")["passphrase"])
    assert refused.value.answer == ref.AUTH_FAILED


@pytest.mark.parametrize("name, source, gone", [
    ("first hybrid key", "minimal", False), ("next hybrid key", "full", False), ("replaced hybrid key", "full", True)])
def test_a_new_hybrid_key_stands_beside_every_other_record(written, name, source, gone):
    before, got = v2._opened(source), written[name]
    after = _read(written, name, v2._case(source)["passphrase"])
    new = [r for r in after.records if r.suite == HYBRID and r.generation == got["newKey"]["generation"]]
    left_out = _generations(source)[:1] if gone else []
    kept = [r for r in before.records if not (r.suite == HYBRID and r.generation in left_out)]
    assert len(new) == 1 and _encoded(r for r in after.records if r is not new[0]) == _encoded(kept)
    assert hybrid.HybridKey.from_seed(new[0].secret).public_key.hex() == got["newKey"]["publicKey"]
    assert got["newKey"]["opens"] is True
    assert got["hybridGenerations"] == [r.generation for r in after.records if r.suite == HYBRID]
    assert after.envelope_key == before.envelope_key


def test_a_seed_nobody_registered_gives_way_to_a_new_one_under_its_number(written):
    """Whoever knew an earlier passphrase may have put it there, so the page never uses it: one write drops it and
    draws another."""
    first, got = _generations("full")[0], written["a seed nobody registered"]
    [planted] = [r for r in v2._opened("full").records if (r.suite, r.generation) == (HYBRID, first)]
    [new] = [r for r in _read(written, "a seed nobody registered", NEW).records
             if (r.suite, r.generation) == (HYBRID, first)]
    assert new.secret != planted.secret
    assert hybrid.HybridKey.from_seed(new.secret).public_key.hex() == got["newKey"]["publicKey"]


def test_a_hybrid_key_is_left_out_only_where_it_is_named(written):
    before = v2._opened("full")
    after = _read(written, "hybrid key left out", v2._case("full")["passphrase"])
    first = _generations("full")[0]
    assert _encoded(after.records) == _encoded(
        r for r in before.records if (r.suite, r.generation) != (HYBRID, first))


@pytest.mark.parametrize("name", ["restore", "restore under the kit's own passphrase"])
def test_a_restore_takes_every_record_of_the_kit_and_none_of_its_keys(written, name):
    kit = v2._kit()
    _wrapper, envelope = ref.read_kit(v2._text(kit["text"]))
    before = v2._open(json.dumps(envelope), kit["recovery_passphrase"])
    after = _read(written, name, NEW if name == "restore" else kit["recovery_passphrase"])
    assert after.envelope_key != before.envelope_key and after.kept_outer == []
    assert _encoded(after.records) == _encoded(before.records)


@pytest.mark.parametrize("name, fixture", [("version 1", reader._v1), ("legacy", reader._legacy)])
def test_an_earlier_envelope_is_written_as_version_2_with_the_same_key(written, name, fixture):
    key = reader._scalar_key(fixture())
    after = _read(written, name, fixture()["inputs"]["password"], point=ref.public_point(key))
    account = [r for r in after.records if r.suite == ref.KEY_P384]
    assert [(r.generation, r.secret) for r in account] == [(1, ref.pkcs8_der(key))]
    assert len(after.records) == (2 if name == "version 1" else 1)


def test_a_kit_holds_every_record_in_an_envelope_of_its_own(written):
    before, after = v2._opened("full"), _read(written, "kit", RECOVERY)
    assert after.envelope_key != before.envelope_key and after.kept_outer == []
    assert _encoded(after.records) == _encoded(before.records)
    kit, _envelope = ref.read_kit(written["kit"]["text"])
    assert (kit["version"], kit["user_id"], kit["fingerprint"]) == (2, ACCOUNT["userId"], ACCOUNT["fingerprint"])
    assert kit["public_key"] == reader._pem(v2._point("account"))
    assert written["kit"]["hybridGenerations"] == _generations("full")
    key = reader._scalar_key(reader._v1())
    assert len(_read(written, "kit of version 1", RECOVERY, point=ref.public_point(key)).records) == 1


@pytest.mark.parametrize("name, answer", [
    ("wrong passphrase", "AUTH_FAILED @ envelope.v2.slot"),
    ("wrong passphrase of version 1", "AUTH_FAILED @ decryptPrivateEnvelope"),
    ("another account's key", "KEY_MISMATCH @ envelope.v2.account.mismatch"),
    ("another account's key in version 1", "KEY_MISMATCH @ writePrivateEnvelope.account.mismatch"),
    ("a generation that is there", "INVALID_INPUT @ writePrivateEnvelope.newHybridKey"),
    ("a generation of 0", "INVALID_INPUT @ writePrivateEnvelope.newHybridKey"),
    ("a generation that is text", "INVALID_INPUT @ writePrivateEnvelope.newHybridKey"),
    ("to leave out what is not there", "INVALID_INPUT @ writePrivateEnvelope.withoutHybridKeys"),
    ("a kit without a new passphrase", "INVALID_INPUT @ writePrivateEnvelope.password"),
    ("an empty new passphrase", "INVALID_INPUT @ writePrivateEnvelope.password"),
    ("work below the floor", "INVALID_INPUT @ writePrivateEnvelope.iterations"),
    ("work above the ceiling", "INVALID_INPUT @ writePrivateEnvelope.iterations"),
    ("a kit below the floor", "INVALID_INPUT @ writeRecoveryKit.iterations"),
    ("a kit with an empty passphrase", "INVALID_INPUT @ writeRecoveryKit.password"),
    ("a kit under the envelope's own passphrase", "INVALID_INPUT @ writeRecoveryKit.same-passphrase"),
    ("a kit for nobody", "INVALID_INPUT @ writeRecoveryKit.account"),
    ("a kit without a fingerprint", "INVALID_INPUT @ writeRecoveryKit.account"),
    # The platform's trouble is no word about the key: called unusable, it would send its owner to a recovery key.
    ("a platform that takes no key", "CRYPTO_OPERATION_FAILED @ envelope.v2.account.key"),
    ("a platform that takes any signature", "CRYPTO_OPERATION_FAILED @ envelope.v2.account.key"),
    ("a new key without the library", "CRYPTO_NOT_LOADED @ provider.load"),
    ("a kit with a field that is too long", "CRYPTO_OPERATION_FAILED @ writeRecoveryKit.read-back"),
])
def test_what_a_writer_refuses(written, name, answer):
    got = written[name]
    assert "text" not in got and f"{got['code']} @ {got['operation']}" == answer


@pytest.mark.parametrize("spoil", SPOILED)
def test_nothing_that_does_not_read_back_is_handed_out(written, spoil):
    """One step of the writing is changed on its way; the text of a kit has no other outer record to lose."""
    got = written[f"spoiled: {spoil}"]
    assert got.get("operation") == "writePrivateEnvelope.read-back", got
    if spoil not in NOT_IN_A_KIT:
        got = written[f"spoiled kit: {spoil}"]
        assert got.get("operation") == "writeRecoveryKit.read-back", got


def test_a_new_hybrid_key_that_was_not_handed_out_works_no_more(written):
    got = written["spoiled: a new hybrid key"]
    assert (got["operation"], got["keysMade"], got["keysLeft"]) == ("writePrivateEnvelope.read-back", 1, 0)


def test_the_work_factor_a_deployment_asks_for_is_the_one_written(written):
    assert _read(written, "more work", v2._case("minimal")["passphrase"]).iterations == 700000
    assert _read(written, "kit with more work", RECOVERY).iterations == 700000


def test_an_envelope_of_more_work_never_becomes_one_of_less(written):
    """Whoever wrote it asked for that much, and a page that knows of a lower number does not take it back."""
    assert _read(written, "more work kept", v2._case("minimal")["passphrase"]).iterations == 700000
    assert _read(written, "more work kept under a new passphrase", NEW).iterations == 700000
    assert _read(written, "kit of an envelope of more work", RECOVERY).iterations == 700000
    assert _read(written, "a restore from a kit of more work", NEW).iterations == 700000


def test_the_envelope_written_is_of_the_one_given_whatever_the_caller_does_with_it_meanwhile(written):
    before = _encoded(v2._opened("full").records)
    assert _encoded(_read(written, "overwritten meanwhile", v2._case("full")["passphrase"]).records) == before
    assert _encoded(_read(written, "kit overwritten meanwhile", RECOVERY).records) == before


def test_a_write_without_a_new_hybrid_key_needs_no_library(written):
    assert _read(written, "a rewrite without the library", v2._case("full")["passphrase"])


def test_no_secret_outlives_the_call(written):
    left = {name: got["secretsLeft"] for name, got in written.items() if "secretsLeft" in got and got["secretsLeft"]}
    assert not left
    assert written["next hybrid key"]["secretsSeen"] > 6 and written["spoiled: body"]["secretsSeen"] > 3
    # An envelope that opens and is refused had been read: its text, its records and its envelope key.
    assert written["another account's key"]["secretsSeen"] > 4


def test_an_opened_envelope_leaves_only_the_seeds_its_handles_stand_for(written):
    left = written["opened"]["left"]
    assert {held for hybrid_key, held in left if not hybrid_key} == {False}
    assert {held for hybrid_key, held in left if hybrid_key} == {True}


def test_a_write_derives_three_keys_and_a_refused_source_one(written):
    """The present envelope, the new one, and the read-back from the passphrase as typed."""
    assert written["rewrite"]["derivations"] == written["new passphrase"]["derivations"] == 3
    assert written["kit"]["derivations"] == 3 and written["wrong passphrase"]["derivations"] == 1
    assert written["an empty new passphrase"]["derivations"] == 0


def test_an_opened_envelope_gives_its_hybrid_key_once_and_never_its_seed(written):
    got = {name: said for name, said in written["opened"].items() if name != "left"}
    assert got == {
        "format": "v2", "handles": [json.dumps({"generation": g}, separators=(",", ":")) for g in _generations("full")],
        "withoutLibrary": "CRYPTO_NOT_LOADED @ provider.load", "afterwards": True,
        "twice": "INVALID_INPUT @ hybridKeyOfEnvelope.input",
        "another": "KEY_MISMATCH @ hybridKeyFromSeed.publicKey",
        "afterAnother": "INVALID_INPUT @ hybridKeyOfEnvelope.input",
        "nothingToCompare": "INVALID_INPUT @ hybridKeyOfEnvelope.input",
        "unregistered": "INVALID_INPUT @ hybridKeyOfEnvelope.input",
        "forgotten": "INVALID_INPUT @ hybridKeyOfEnvelope.input",
        "digest": hashlib.sha256(v2._text(v2._case("full")["text"]).encode()).hexdigest(),
    }
