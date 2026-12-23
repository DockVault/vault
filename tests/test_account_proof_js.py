"""The page's proof for a request about the account's own keys gives the frozen answers.

``computeAccountProof`` in ``static/js/ecc_crypto.js`` makes the identity proof of a hybrid key's registration, of an
account statement and of an envelope write that retires a key (sections 14.1 and 14.3 of
``docs/design/vault-zk-key-proof-v1.md``). They are held to the frozen vectors in
``tests/fixtures/crypto/pq-registration-v1``. The third has the transcript of an account statement with its own
operation byte, and is held to the Python reference as well. Runs in Node, without a server.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

import pq_registration_reference as pr
import zk_key_proof_reference as kp

pytestmark = [pytest.mark.unit, pytest.mark.crypto_compatibility]

ROOT = Path(__file__).resolve().parents[1]
VECTORS = json.loads((ROOT / "tests/fixtures/crypto/pq-registration-v1/pq-registration-v1.json").read_text("utf-8"))
OPS = {"hybrid_key": 0x07, "account_statement": 0x08, "envelope_retire": 0x0A}
BAD = "INVALID_INPUT"


def _hex(value) -> str:
    return value if isinstance(value, str) else "".join(value)


def _statements() -> list:
    return [c for c in VECTORS["cases"] if c["kind"] == "account-statement"]


def _retirements() -> list:
    return [c for c in VECTORS["cases"] if c["kind"] == "envelope-retire"]


def _frozen() -> dict:
    """Name -> (item, header) for the registration, every account statement and every envelope write that retires."""
    out = {}
    case = next(c for c in VECTORS["cases"] if c["kind"] == "key-proof")
    identity = kp.private_from_scalar(case["identity_scalar_hex"])
    server = kp.private_from_scalar(case["server_scalar_hex"])
    key = next(k for k in VECTORS["keys"] if k["name"] == case["recipient_key"])
    out["registration"] = ({
        "privateKey": kp.private_pem(identity), "publicKeyHex": _hex(key["public_key"]),
        "params": {"op": "hybrid_key", "userId": case["user_id"], "identityPem": kp.public_pem(identity),
                   "bodyString": bytes.fromhex(_hex(case["body"])).decode("ascii"),
                   "challenge": {"challenge_id": case["challenge_id"], "nonce": case["nonce_b64"],
                                 "server_ephemeral_public_key": kp.public_pem(server)},
                   "component": {"id": case["component_id"], "generation": case["generation"]}},
    }, case["header"])
    for case in [*_statements(), *_retirements()]:
        challenge = case["challenge"]
        identity = kp.private_from_scalar(_hex(case["account"]["identity_scalar"]))
        server = kp.private_from_scalar(_hex(challenge["server_scalar"]))
        out[case["name"]] = ({
            "privateKey": kp.private_pem(identity),
            "params": {"op": {"account-statement": "account_statement"}.get(case["kind"], "envelope_retire"),
                       "userId": challenge["person_id"],
                       "identityPem": kp.public_pem(identity),
                       "bodyString": bytes.fromhex(_hex(case["body"])).decode("ascii"),
                       "challenge": {"challenge_id": challenge["challenge_id"], "nonce": challenge["nonce_b64"],
                                     "server_ephemeral_public_key": kp.public_pem(server)}},
        }, ".".join(case["header"]) if isinstance(case["header"], list) else case["header"])
    return out


FROZEN = _frozen()


def _run(items: list) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: this test cannot be skipped into passing"
    done = subprocess.run([node, str(ROOT / "tests/js/account_proof.js")], input=json.dumps({"items": items}),
                          capture_output=True, text=True, encoding="utf-8", timeout=120, cwd=ROOT, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


def _item(name: str, base: str, **change) -> dict:
    item = json.loads(json.dumps(FROZEN[base][0]))
    for where, value in change.items():
        at = item if where in ("privateKey", "publicKeyHex") else item["params"]
        *path, last = where.split("__")
        for step in path:
            at = at[step]
        if value is ...:
            del at[last]
        else:
            at[last] = value
    return {"name": name, **item}


STATEMENT = _statements()[0]["name"]
RETIRE_BODY = json.dumps({
    "encrypted_private_key": "the new envelope \u00e9", "replaces": "5a" * 32, "keeps": [],
    "retires": ["c0a1b2c3-d4e5-4f60-8172-8394a5b6c7d8"], "lost_vaults": [
        {"vault_id": "8e07df83-4f54-406b-8dab-4470bc0ef216", "epochs": [1, 2]}],
    "gives_up": "c0a1b2c3-d4e5-4f60-8172-8394a5b6c7d8"}, separators=(",", ":"),
    ensure_ascii=False)
REFUSED = {
    "no such operation": (dict(base=STATEMENT, op="share"), "op"),
    "an inherited name": (dict(base=STATEMENT, op="constructor"), "op"),
    "a registration without its key": (dict(base="registration", component=...), "op"),
    "a statement with a key": (dict(base=STATEMENT, component={"id": "c0a1b2c3-d4e5-4f60-8172-8394a5b6c7d8",
                                                               "generation": 1}), "op"),
    "a body that is not text": (dict(base=STATEMENT, bodyString={"statement": "web-only"}), "body"),
    "a short nonce": (dict(base=STATEMENT, challenge__nonce="AAEC"), "nonce"),
    "no account": (dict(base=STATEMENT, userId=None), "user"),
    "a challenge without an id": (dict(base=STATEMENT, challenge__challenge_id=...), "challenge"),
    "a key without an id": (dict(base="registration", component__id="x"), "component"),
    "generation zero": (dict(base="registration", component__generation=0), "generation"),
    "a generation as text": (dict(base="registration", component__generation="1"), "generation"),
    "a public key one byte short": (dict(base="registration", publicKeyHex="00" * 1664), "publicKey"),
    "a public key that is no key": (dict(base="registration", publicKeyHex="00" * 1665), "recipient-key"),
    "no private key": (dict(base=STATEMENT, privateKey=None), "identity"),
}


@pytest.fixture(scope="module")
def seen() -> dict:
    items = [{"name": name, **item} for name, (item, _) in FROZEN.items()]
    items.append(_item("retire", STATEMENT, op="envelope_retire", bodyString=RETIRE_BODY))
    upper = FROZEN[STATEMENT][0]["params"]["challenge"]["challenge_id"].upper()
    items.append(_item("a second key", "registration", component__generation=2))
    items.append(_item("an id in capitals", STATEMENT, challenge__challenge_id=upper))
    items += [_item(name, change["base"], **{k: v for k, v in change.items() if k != "base"})
              for name, (change, _) in REFUSED.items()]
    return _run(items)


def test_every_frozen_proof_is_made_byte_for_byte(seen):
    """(mutations: another operation byte, a field left out or in another place, SHA-256 for the new key's hash,
    the body hashed as anything but its UTF-8 bytes, another role -> red.)"""
    assert len(FROZEN) > 8
    assert len(_retirements()) >= 2 or not (ROOT / "docs/pq-key-routes-v1.json").exists()
    assert {name: seen[name]["answer"] for name in FROZEN} == {name: header for name, (_, header) in FROZEN.items()}
    assert seen["an id in capitals"]["answer"] == FROZEN[STATEMENT][1]


def test_no_shared_secret_or_mac_key_of_a_proof_is_left_in_memory(seen):
    """(mutation: overwrite one of the two no more -> red.)"""
    assert {(seen[name]["seen"], seen[name]["left"]) for name in FROZEN} == {(2, 0)}


def test_a_retirement_has_the_transcript_of_a_statement_under_its_own_operation(seen):
    params = FROZEN[STATEMENT][0]["params"]
    challenge = params["challenge"]
    transcript = pr.account_statement_transcript(
        challenge_id=challenge["challenge_id"], nonce_b64=challenge["nonce"], user_id=params["userId"],
        identity_pem=params["identityPem"], body=RETIRE_BODY.encode("utf-8"), op=OPS["envelope_retire"])
    identity = kp.private_from_scalar(_hex(_statements()[0]["account"]["identity_scalar"]))
    mac = kp.role_mac("identity", identity, challenge["server_ephemeral_public_key"], transcript)
    assert seen["retire"]["answer"] == kp.proof_header(challenge["challenge_id"], mac, None, None)


def test_the_operation_bytes_are_the_designs_and_no_other_proofs():
    source = (ROOT / "static/js/ecc_crypto.js").read_text(encoding="utf-8")
    line = source[source.index("this.ACCOUNT_PROOF_OPS = Object.freeze({"):].split("\n", 1)[0]
    got = dict(part.split(": ") for part in line[line.index("{ ") + 2:line.index(" }")].split(", "))
    assert {name: int(value) for name, value in got.items()} == OPS
    assert (OPS["hybrid_key"], OPS["account_statement"]) == (pr.OP_HYBRID_KEY, pr.OP_ACCOUNT_STATEMENT)
    assert not set(OPS.values()) & {*kp.OPS.values(), pr.OP_WRAP_WRITE}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_an_input_the_proof_cannot_bind_is_refused(seen, name):
    code = "KEY_UNUSABLE" if REFUSED[name][1] == "recipient-key" else BAD
    assert seen[name]["answer"] == {"code": code, "operation": f"computeAccountProof.{REFUSED[name][1]}"}
    assert seen[name]["seen"] == 0, "refused before a secret was made"


def test_a_key_of_a_later_generation_is_bound_with_its_number(seen):
    """Every frozen registration is of generation 1. (mutation: bind generation 1 whatever the key's is -> red.)"""
    case = next(c for c in VECTORS["cases"] if c["kind"] == "key-proof")
    item = FROZEN["registration"][0]
    params = item["params"]
    challenge = params["challenge"]
    transcript = pr.hybrid_key_transcript(
        challenge_id=challenge["challenge_id"], nonce_b64=challenge["nonce"], user_id=params["userId"],
        component_id=params["component"]["id"], key_suite=0x0102, generation=2, identity_pem=params["identityPem"],
        public_key=bytes.fromhex(item["publicKeyHex"]), body=params["bodyString"].encode("utf-8"))
    identity = kp.private_from_scalar(case["identity_scalar_hex"])
    mac = kp.role_mac("identity", identity, challenge["server_ephemeral_public_key"], transcript)
    assert seen["a second key"]["answer"] == pr.hybrid_key_proof_header(challenge["challenge_id"], mac)
