"""The proof of possession of a post-quantum key and the lookup of another person's keys, offline: the challenge
(POST /ecc/keys/hybrid/challenge), the answer (POST /ecc/keys/hybrid/pop) and GET /ecc/users/{user_id}/key-components,
driven through the whole application on a throwaway SQLite database (the fixture of test_hybrid_key_routes.py).

Every check of the possession reference (pq-registration-v1-refusals.json, kind pop-check) through the route, with
the answer the route gives; the identity proof of operation 0x07 (pq-registration-v1.json) accepted byte for byte;
the signed body's every refusal; a whole round from a fresh challenge opened by the reference to an active key; each
refusal of these routes with its status, reason and sentence.
"""
import base64
import json
import uuid
from datetime import datetime, timedelta

import pytest

import pq_registration_reference as ref
import zk_key_proof_reference as kp
from hybrid_wrap_v3_reference import HybridKey
from test_hybrid_key_routes import (FIXTURES, KEYS, VECTORS, _b64, _deadlock, _hex, call,  # noqa: F401
                                    component, person, refusal, rows, world)

from app.api import api_server as api  # noqa: E402
from app.api import ecc_router  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.crypto_providers import hybrid_kem  # noqa: E402
from app.core.crypto_providers.interfaces import SelfTestFailed  # noqa: E402
from app.core.security import encrypt_secret  # noqa: E402
from app.core import pq_wrap_marker  # noqa: E402
from app.services import hybrid_keys, zk_key_proof  # noqa: E402

pytestmark = pytest.mark.unit

CHECKS = [c for c in json.loads((FIXTURES / "pq-registration-v1" / "pq-registration-v1-refusals.json")
                                .read_text(encoding="utf-8"))["cases"]]
POP_CHECKS = [c for c in CHECKS if c["kind"] == "pop-check"]
BODY_CHECKS = [c for c in CHECKS if c["kind"] == "registration-body"]
CASES = {c["name"]: c for c in VECTORS["cases"]}
POP = CASES["proof of possession"]
PROOF = CASES["the identity proof of operation 0x07"]

PERSON = POP["person_id"]
OTHER_PERSON = "8f1e2d3c-4b5a-4968-a7b6-c5d4e3f2a1b0"
COMPONENT = POP["component_id"]
SECOND_COMPONENT = "d1e2f3a4-b5c6-4d7e-8f90-a1b2c3d4e5f6"
OTHERS_COMPONENT = "a9b8c7d6-e5f4-4a3b-9c2d-1e0f9a8b7c6d"
CHALLENGE = POP["challenge_id"]
EXPIRY = POP["expiry"]
IDENTITY = kp.private_from_scalar(PROOF["identity_scalar_hex"])
SERVER = kp.private_from_scalar(PROOF["server_scalar_hex"])
STORED_ENVELOPE = PROOF["stored_envelope"]
ENVELOPE_SHA256 = PROOF["stored_envelope_sha256"]
NONCE = PROOF["nonce_b64"]
POP_PATH, CHALLENGE_PATH = "/ecc/keys/hybrid/pop", "/ecc/keys/hybrid/challenge"
MALFORMED = 400, "zk-key-proof-malformed"


def key_of(name):
    """The private key of a named key of the vectors, from its seed."""
    return HybridKey.from_seed(_hex(next(k["seed"] for k in VECTORS["keys"] if k["name"] == name)))


def at(unix):
    return datetime.utcfromtimestamp(unix)


def seed(w, monkeypatch, *, status="pending-pop", challenge_row=True, now=EXPIRY - 1, second=None):
    """The reference's world: the person with the identity key of the 0x07 vector and the stored envelope, the
    components of the refusal file (the person's second one only as ``second`` says: one key of a type waits at a
    time), and the stored challenge of the possession vector; the clock at ``now``."""
    monkeypatch.setattr(hybrid_keys, "now", lambda: at(now))
    # The vector's stored envelope is 512 raw bytes (named_bytes), which the text column cannot hold: the stored
    # text stands in for them, and its hash is theirs.
    real = hybrid_keys.envelope_sha256
    monkeypatch.setattr(hybrid_keys, "envelope_sha256",
                        lambda stored: ENVELOPE_SHA256 if stored == STORED_ENVELOPE else real(stored))
    # It is the envelope that holds the seed: it stands for one of the newer form.
    newer = pq_wrap_marker.is_newer_envelope
    monkeypatch.setattr(pq_wrap_marker, "is_newer_envelope",
                        lambda stored: stored == STORED_ENVELOPE or newer(stored))
    with w.factory() as db:
        for who in (PERSON, OTHER_PERSON):
            db.add(m.User(id=uuid.UUID(who), username="p" + who[:8], password_hash="x", role=m.RoleEnum.USER,
                          is_active=True))
            db.flush()
            db.add(m.UserKeyPair(user_id=uuid.UUID(who), public_key=kp.public_pem(IDENTITY),
                                 encrypted_private_key=STORED_ENVELOPE, fingerprint="f" * 64))
        for cid, who, generation, key, state in ((COMPONENT, PERSON, 1, "pq person", status),
                                                 (SECOND_COMPONENT, PERSON, 2, "pq other", second),
                                                 (OTHERS_COMPONENT, OTHER_PERSON, 1, "pq other", "pending-pop")):
            if state is None:
                continue
            db.add(m.UserKeyComponent(id=uuid.UUID(cid), user_id=uuid.UUID(who), key_suite_id=0x0102,
                                      generation=generation, public_key=_b64(KEYS[key]),
                                      fingerprint=hybrid_keys.fingerprint(KEYS[key]), status=state,
                                      created_at=at(now - 600),
                                      pop_verified_at=at(now - 300) if state == "active" else None,
                                      retired_at=at(now - 60) if state == "retired" else None))
        for who, last in ((PERSON, 2), (OTHER_PERSON, 1)):
            db.add(m.UserKeyGeneration(user_id=uuid.UUID(who), key_suite_id=0x0102, last_generation=last))
        if challenge_row:
            db.add(m.ZkAccountChallenge(
                id=uuid.UUID(CHALLENGE), user_id=uuid.UUID(PERSON), op=7, component_id=uuid.UUID(COMPONENT),
                challenge_sealed=encrypt_secret(base64.b64encode(_hex(POP["challenge"])).decode()),
                server_private_key_sealed=encrypt_secret(kp.private_pem(SERVER)), nonce=NONCE, expires_at=at(EXPIRY),
                created_at=at(EXPIRY - 300)))
        db.commit()


def body_of(answer: bytes, component_id=COMPONENT, challenge_id=CHALLENGE, envelope=ENVELOPE_SHA256) -> bytes:
    return json.dumps({"component_id": component_id, "challenge_id": challenge_id,
                       "answer": base64.b64encode(answer).decode(), "envelope_sha256": envelope},
                      separators=(",", ":")).encode()


def header_for(raw: bytes, caller=PERSON, component_id=COMPONENT, challenge_id=CHALLENGE, generation=1,
               key="pq person", server_public=None, identity=IDENTITY, nonce=NONCE) -> str:
    """The proof header the reference makes for ``raw``: the identity MAC of operation 0x07."""
    digest = ref.hybrid_key_transcript(challenge_id=challenge_id, nonce_b64=nonce, user_id=caller,
                                       component_id=component_id, key_suite=0x0102, generation=generation,
                                       identity_pem=kp.public_pem(identity), public_key=KEYS[key], body=raw)
    return ref.hybrid_key_proof_header(challenge_id, kp.role_mac("identity", identity,
                                                                server_public or kp.public_pem(SERVER), digest))


def answer_pop(w, raw: bytes, header=None, caller=PERSON):
    headers = () if header is False else ((zk_key_proof.HEADER_NAME, header or header_for(raw, caller=caller)),)
    return call(w, uuid.UUID(caller), "POST", raw, path=POP_PATH, headers=headers)


def state(w):
    """(the challenge row is there, {component id: status})."""
    with w.factory() as db:
        there = db.get(m.ZkAccountChallenge, uuid.UUID(CHALLENGE)) is not None
        return there, {str(r.id): r.status for r in db.query(m.UserKeyComponent)}


def key_proof(reason, detail=None):
    refused = zk_key_proof.KeyProofRefusal(reason, detail)
    return refused.status_code, {"detail": refused.detail, "reason": reason}


# ------------------------------------------------------------------------------------------- the vectors

def test_the_identity_proof_of_operation_0x07_is_accepted_byte_for_byte(world, monkeypatch):
    seed(world, monkeypatch)
    raw = _hex(PROOF["body"])
    assert raw == body_of(_hex(POP["answer"]))
    assert header_for(raw) == PROOF["header"]
    status, _h, answer = answer_pop(world, raw, PROOF["header"])
    assert (status, answer) == (200, {"component_id": COMPONENT, "status": "active",
                                      "activated_at": "2026-12-31T23:59:59Z"})
    # The challenge spent, the key active, one audit after the commit.
    assert state(world) == (False, {COMPONENT: "active", OTHERS_COMPONENT: "pending-pop"})
    with world.factory() as db:
        assert db.get(m.UserKeyComponent, uuid.UUID(COMPONENT)).pop_verified_at == at(EXPIRY - 1)
    assert [a["details"] for a in world.audits] == [{"key_suite": "0x0102", "generation": 1, "status": "active",
                                                      "component_id": COMPONENT}]


def test_the_server_computes_the_answer_and_context_of_the_reference():
    context = hybrid_keys.pop_context(PERSON, COMPONENT, 1, KEYS["pq person"], CHALLENGE, EXPIRY)
    claimed = ref.PopContext(person_id=PERSON, component_id=COMPONENT, generation=1, public_key=KEYS["pq person"],
                             challenge_id=CHALLENGE, expiry=EXPIRY)
    assert context == ref.pop_context(claimed)
    assert hybrid_keys.pop_info(context) == ref.pop_info(claimed)
    assert hybrid_keys.pop_answer(_hex(POP["challenge"]), context) == _hex(POP["answer"])
    # The key's number is bound too: each number gives the reference's context, and no two give the same one.
    seen = set()
    for generation in (1, 2, 3, 2 ** 31 - 1):
        claimed = ref.PopContext(person_id=PERSON, component_id=COMPONENT, generation=generation,
                                 public_key=KEYS["pq person"], challenge_id=CHALLENGE, expiry=EXPIRY)
        context = hybrid_keys.pop_context(PERSON, COMPONENT, generation, KEYS["pq person"], CHALLENGE, EXPIRY)
        assert context == ref.pop_context(claimed) and context not in seen
        seen.add(context)


# What the route answers for each answer of the reference's check. An answer of another length than 48 bytes is
# judged by the body's shape before the challenge is consumed (the contract), where the pure check calls it a
# mismatch: refused either way and never activated.
@pytest.mark.parametrize("case", POP_CHECKS, ids=[c["name"] for c in POP_CHECKS])
def test_every_check_of_the_possession_reference(world, monkeypatch, case):
    row = case["row"]
    seed(world, monkeypatch, status=case["component_status"], challenge_row=row is not None, now=case["now"])
    request = case["request"]
    raw = body_of(_hex(request["answer"]), component_id=request["component_id"])
    if row is not None and row["used"]:
        # A used challenge: the row is spent by an earlier answer (here a wrong one), the key still waits.
        assert answer_pop(world, body_of(b"\x00" * 48))[0] == 403
    status, _h, answer = answer_pop(world, raw, header_for(raw, caller=request["caller"],
                                                           component_id=request["component_id"]),
                                    caller=request["caller"])
    there, statuses = state(world)
    expected = case["answer"]
    if expected == "accepted":
        assert (status, answer["status"]) == (200, "active")
        assert (there, statuses[COMPONENT]) == (False, "active")
        return
    assert COMPONENT not in statuses or statuses[COMPONENT] == case["component_status"]
    if expected == "malformed":
        # Not 48 bytes: refused before the challenge is used, which stays for a right answer.
        assert (status, answer) == (400, {"detail": "the answer is not 48 bytes", "reason": MALFORMED[1]})
        assert there
        return
    if expected in ("used", "not-pending", "not-yours", "not-found", "other-component"):
        assert (status, answer) == refusal("pop-challenge-unavailable")
    elif expected == "expired":
        assert (status, answer) == refusal("expired")
    else:
        assert expected == "mac-mismatch"
        assert (status, answer) == refusal("key-check-failed")
    # used_after: whether the challenge is spent after the check.
    assert there is (row is not None and not case["used_after"])
    assert world.audits == []


@pytest.mark.parametrize("case", BODY_CHECKS, ids=[c["name"] for c in BODY_CHECKS])
def test_every_check_of_the_signed_body_reference(world, monkeypatch, case):
    seed(world, monkeypatch)
    stored_hash = case.get("stored_envelope_sha256", ENVELOPE_SHA256)
    monkeypatch.setattr(hybrid_keys, "envelope_sha256", lambda stored: stored_hash)
    raw = _hex(case["body"])
    status, _h, answer = answer_pop(world, raw, header_for(raw))
    there, statuses = state(world)
    if case["answer"] == "malformed":
        assert (status, answer["reason"]) == MALFORMED
        assert there, "a malformed body consumes nothing"
    else:
        assert case["answer"] == "envelope-differs"
        assert (status, answer) == refusal("envelope-differs")
        assert not there, "the challenge is spent before the proofs are checked"
    assert statuses[COMPONENT] == "pending-pop"


# ------------------------------------------------------------------------------------------- a whole round

def test_a_proof_whose_commit_deadlocks_runs_again_and_records_the_key_once(world, monkeypatch):
    """The audit row waits for the commit: a run ended by a deadlock at its commit records nothing, the rerun
    records the key once."""
    seed(world, monkeypatch)
    real, tries = hybrid_keys.prove_possession, []

    def deadlocks_at_the_first_commit(db, *args):
        tries.append(1)
        if len(tries) == 1:
            commit = db.commit

            def fails():
                db.commit = commit
                raise _deadlock()
            db.commit = fails
        return real(db, *args)
    monkeypatch.setattr(hybrid_keys, "prove_possession", deadlocks_at_the_first_commit)
    assert answer_pop(world, GOOD, PROOF["header"])[0] == 200
    assert len(tries) == 2 and [a["details"]["status"] for a in world.audits] == ["active"]


def test_a_whole_round_from_a_fresh_challenge_to_an_active_key(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False, now=1_798_700_000)
    status, _h, issued = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT}, path=CHALLENGE_PATH)
    assert status == 200
    assert set(issued) == {"challenge_id", "expires_at", "expires_in", "server_ephemeral_public_key", "nonce",
                           "sealed_challenge"}
    assert (issued["expires_at"], issued["expires_in"]) == (1_798_700_300, 300)
    assert str(uuid.UUID(issued["challenge_id"])) == issued["challenge_id"]
    assert len(base64.b64decode(issued["nonce"])) == 32 and len(issued["nonce"]) == 44
    sealed = base64.b64decode(issued["sealed_challenge"])
    assert len(sealed) == 1713 and len(issued["sealed_challenge"]) == 2284
    with world.factory() as db:
        stored = db.get(m.ZkAccountChallenge, uuid.UUID(issued["challenge_id"]))
        assert (stored.op, str(stored.component_id), stored.expires_at) == (7, COMPONENT, at(1_798_700_300))
        assert stored.nonce == issued["nonce"] and "BEGIN" not in stored.server_private_key_sealed
    # The person's browser: the key's two halves open the seal under the context it builds itself.
    key = key_of("pq person")
    assert key.public_key == KEYS["pq person"]
    context = ref.PopContext(person_id=PERSON, component_id=COMPONENT, generation=1, public_key=key.public_key,
                             challenge_id=issued["challenge_id"], expiry=issued["expires_at"])
    challenge = ref.open_challenge(key, sealed, context)
    assert ref.open_challenge(key, sealed, context, second=True) == challenge
    raw = body_of(ref.pop_answer(challenge, context), challenge_id=issued["challenge_id"])
    header = header_for(raw, challenge_id=issued["challenge_id"], nonce=issued["nonce"],
                        server_public=issued["server_ephemeral_public_key"])
    status, _h, answer = answer_pop(world, raw, header)
    assert (status, answer) == (200, {"component_id": COMPONENT, "status": "active",
                                      "activated_at": at(1_798_700_000).strftime("%Y-%m-%dT%H:%M:%SZ")})
    # A second answer finds no row.
    assert answer_pop(world, raw, header)[2] == refusal("pop-challenge-unavailable")[1]


def test_a_sealed_challenge_does_not_open_under_another_context(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False)
    _s, _h, issued = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT}, path=CHALLENGE_PATH)
    sealed = base64.b64decode(issued["sealed_challenge"])
    context = ref.PopContext(person_id=PERSON, component_id=COMPONENT, generation=2, public_key=KEYS["pq person"],
                             challenge_id=issued["challenge_id"], expiry=issued["expires_at"])
    with pytest.raises(ref.NotOpened):
        ref.open_challenge(key_of("pq person"), sealed, context)


# ------------------------------------------------------------------------------------------- the challenge route

@pytest.mark.parametrize("which", ["missing", "other person's", "active", "retired"])
def test_a_challenge_for_no_waiting_key_of_ones_own_stores_nothing(world, monkeypatch, which):
    seed(world, monkeypatch, challenge_row=False, status="active" if which == "active" else (
        "retired" if which == "retired" else "pending-pop"))
    target = {"missing": str(uuid.uuid4()), "other person's": OTHERS_COMPONENT}.get(which, COMPONENT)
    status, _h, answer = call(world, uuid.UUID(PERSON), "POST", {"component_id": target}, path=CHALLENGE_PATH)
    assert (status, answer) == refusal("pop-challenge-unavailable")
    with world.factory() as db:
        assert db.query(m.ZkAccountChallenge).count() == 0


@pytest.mark.parametrize("bad", [{}, {"component_id": COMPONENT.upper()}, {"component_id": 7},
                                 {"component_id": COMPONENT[:-1]}, [COMPONENT], b"{not json"])
def test_a_challenge_request_the_route_cannot_read_is_request_invalid_before_the_budget(world, monkeypatch, bad):
    seed(world, monkeypatch, challenge_row=False)
    status, _h, answer = call(world, uuid.UUID(PERSON), "POST", bad, path=CHALLENGE_PATH)
    assert status == 422 and isinstance(answer["detail"], list)
    assert world.limits == []


def test_a_challenge_with_a_provider_that_cannot_run_is_crypto_unavailable(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False)
    hybrid_kem.reset(hybrid_kem.Unavailable("no library"))
    status, headers, answer = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT},
                                   path=CHALLENGE_PATH)
    assert (status, answer["reason"], answer["detail"]) == (503, "crypto-unavailable", api.ENCRYPTION_UNAVAILABLE)
    assert set(answer) == {"detail", "reason", "error_id"} and "retry-after" not in headers
    hybrid_kem.reset()

    def broken(*_a, **_k):
        raise SelfTestFailed("seal")
    monkeypatch.setattr(hybrid_kem, "seal", broken)
    status, _h, answer = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT}, path=CHALLENGE_PATH)
    assert (status, answer["reason"]) == (503, "crypto-unavailable")
    with world.factory() as db:
        assert db.query(m.ZkAccountChallenge).count() == 0


# ------------------------------------------------------------------------------------------- the answer route

def test_an_answer_without_the_proof_header_is_key_proof_required(world, monkeypatch):
    seed(world, monkeypatch)
    status, _h, answer = answer_pop(world, _hex(PROOF["body"]), header=False)
    assert (status, answer) == key_proof("zk-key-proof-required")
    assert state(world)[0]


def _swap(raw: bytes, old: bytes, new: bytes) -> bytes:
    assert raw.count(old) == 1
    return raw.replace(old, new)


GOOD = _hex(PROOF["body"])
GOOD_VALUE = json.loads(GOOD)
SIGNED_BODY_BREAKS = {
    "another key order": json.dumps(dict(reversed(list(GOOD_VALUE.items()))), separators=(",", ":")).encode(),
    "a space": GOOD.replace(b'","', b'", "', 1),
    "an escape that need not be": _swap(GOOD, b'"c0a1', b'"\\u0063' + b"0a1"),
    "a repeated key": GOOD[:-1] + b',"answer":"' + GOOD_VALUE["answer"].encode() + b'"}',
    "a byte-order mark": b"\xef\xbb\xbf" + GOOD,
    "an upper-case id": _swap(GOOD, COMPONENT.encode(), COMPONENT.upper().encode()),
    "an upper-case hex digit": _swap(GOOD, ENVELOPE_SHA256.encode(), ENVELOPE_SHA256.upper().encode()),
    "padding where none is due": _swap(GOOD, GOOD_VALUE["answer"].encode(), GOOD_VALUE["answer"].encode() + b"="),
    "an extra key": GOOD[:-1] + b',"more":1}',
    "a missing key": json.dumps({k: v for k, v in GOOD_VALUE.items() if k != "envelope_sha256"},
                                separators=(",", ":")).encode(),
    "a number for an id": _swap(GOOD, b'"' + COMPONENT.encode() + b'"', b"7"),
    "not JSON": b"{not json",
    "a list": b"[]",
    "a short envelope hash": _swap(GOOD, ENVELOPE_SHA256.encode(), ENVELOPE_SHA256[:-2].encode()),
}


@pytest.mark.parametrize("name", list(SIGNED_BODY_BREAKS))
def test_a_signed_body_that_breaks_a_rule_is_malformed_and_consumes_nothing(world, monkeypatch, name):
    seed(world, monkeypatch)
    raw = SIGNED_BODY_BREAKS[name]
    status, _h, answer = answer_pop(world, raw, PROOF["header"])
    assert (status, answer["reason"]) == MALFORMED
    assert state(world) == (True, {COMPONENT: "pending-pop", OTHERS_COMPONENT: "pending-pop"})
    # The challenge stays usable.
    assert answer_pop(world, GOOD, PROOF["header"])[0] == 200


@pytest.mark.parametrize("header", [
    "garbage", "v2" + PROOF["header"][2:], PROOF["header"][:-4] + ".-.-.-",
    PROOF["header"].replace(CHALLENGE, CHALLENGE.upper()),
    PROOF["header"].replace(CHALLENGE, "0bce08d6-c621-469e-a453-30f09cf2785e"),
    PROOF["header"][:-3] + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.-",
])
def test_a_proof_header_of_the_wrong_shape_is_malformed_and_consumes_nothing(world, monkeypatch, header):
    seed(world, monkeypatch)
    status, _h, answer = answer_pop(world, GOOD, header)
    assert (status, answer["reason"]) == MALFORMED
    assert state(world)[0]
    assert answer_pop(world, GOOD, PROOF["header"])[0] == 200


def test_a_failed_identity_proof_is_key_check_failed_spends_the_challenge_and_leaves_the_key_waiting(world,
                                                                                                    monkeypatch):
    seed(world, monkeypatch)
    other_identity = kp.private_from_scalar("12")
    status, _h, answer = answer_pop(world, GOOD, header_for(GOOD, identity=other_identity))
    assert (status, answer) == refusal("key-check-failed")
    assert state(world) == (False, {COMPONENT: "pending-pop", OTHERS_COMPONENT: "pending-pop"})


def test_an_answer_with_another_active_key_is_active_exists_and_retires_the_waiting_key(world, monkeypatch):
    seed(world, monkeypatch, second="active")
    status, _h, answer = answer_pop(world, GOOD, PROOF["header"])
    assert (status, answer) == refusal("active-exists")
    # The waiting key keeps its row, retired: never deleted.
    assert state(world) == (False, {COMPONENT: "retired", SECOND_COMPONENT: "active",
                                    OTHERS_COMPONENT: "pending-pop"})
    with world.factory() as db:
        assert db.get(m.UserKeyComponent, uuid.UUID(COMPONENT)).retired_at == at(EXPIRY - 1)
        # Its number is not given again.
        assert db.get(m.UserKeyGeneration, (uuid.UUID(PERSON), 0x0102)).last_generation == 2
    assert world.audits == []


def test_an_answer_from_a_temporary_sign_in_is_refused_before_the_budget(world, monkeypatch):
    seed(world, monkeypatch)
    world.temp = True
    for path, body in ((POP_PATH, GOOD), (CHALLENGE_PATH, {"component_id": COMPONENT}),
                       (CHALLENGE_PATH, b"{not json")):
        status, _h, answer = call(world, uuid.UUID(PERSON), "POST", body, path=path,
                                  headers=((zk_key_proof.HEADER_NAME, PROOF["header"]),))
        assert (status, answer) == refusal("zk-temporary-credential")
    status, _h, answer = call(world, uuid.UUID(PERSON), "GET", path=f"/ecc/users/{OTHER_PERSON}/key-components")
    assert (status, answer) == refusal("zk-temporary-credential")
    assert world.limits == []
    assert state(world)[0]


@pytest.mark.parametrize("path, body, bucket", [
    (CHALLENGE_PATH, {"component_id": COMPONENT}, ("ecc:key_proof_challenge", 400, 60)),
    (POP_PATH, GOOD, ("ecc:mutate", 400, 60)),
])
def test_too_many_requests_are_rate_limited_in_their_bucket(world, monkeypatch, path, body, bucket):
    seed(world, monkeypatch)
    world.limited = True
    status, headers, answer = call(world, uuid.UUID(PERSON), "POST", body, path=path,
                                   headers=((zk_key_proof.HEADER_NAME, PROOF["header"]),))
    assert (status, answer) == (429, {"detail": "Too many key-management requests; please slow down."})
    assert "retry-after" in headers and world.limits == [bucket]
    assert state(world)[0]


def test_an_answer_with_a_provider_that_cannot_run_is_crypto_unavailable_and_leaves_the_key_waiting(world,
                                                                                                    monkeypatch):
    seed(world, monkeypatch)

    def broken(*_a, **_k):
        raise SelfTestFailed("mac")
    monkeypatch.setattr(zk_key_proof, "expected_mac", broken)
    status, headers, answer = answer_pop(world, GOOD, PROOF["header"])
    assert (status, answer["reason"]) == (503, "crypto-unavailable") and "retry-after" not in headers
    assert state(world)[1][COMPONENT] == "pending-pop"


def test_an_account_deleted_while_the_request_ran_is_account_gone(world, monkeypatch):
    seed(world, monkeypatch)
    world.gone = True
    status, _h, answer = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT}, path=CHALLENGE_PATH)
    assert (status, answer) == (401, {"detail": "Session has been terminated. Please login again.",
                                      "reason": "zk-account-gone"})
    world.gone = False
    spend = hybrid_keys.consume_challenge

    def spend_then_delete(db, *args):
        captured = spend(db, *args)
        with world.factory() as other:
            other.delete(other.get(m.User, uuid.UUID(PERSON)))
            other.commit()
        return captured
    monkeypatch.setattr(hybrid_keys, "consume_challenge", spend_then_delete)
    status, _h, answer = answer_pop(world, GOOD, PROOF["header"])
    assert (status, answer) == refusal("account-gone")
    assert world.audits == []


# ------------------------------------------------------------------------------------------- another person's keys

def _manager(w):
    """A person who owns a vault with ``PERSON`` in it: may look up a member's key and reaches them."""
    with w.factory() as db:
        boss = m.User(id=uuid.uuid4(), username="boss", password_hash="x", role=m.RoleEnum.USER, is_active=True)
        db.add(boss)
        db.flush()
        vault = m.Vault(id=uuid.uuid4(), name="team", owner_id=boss.id)
        db.add(vault)
        db.flush()
        db.execute(m.vault_members.insert().values(vault_id=vault.id, user_id=uuid.UUID(PERSON)))
        db.commit()
        return boss.id


def test_another_persons_active_keys_only_are_listed(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False, status="retired", second="active")
    boss = _manager(world)
    status, _h, answer = call(world, boss, "GET", path=f"/ecc/users/{PERSON}/key-components")
    assert (status, answer) == (200, {"user_id": PERSON, "components": [
        {"component_id": SECOND_COMPONENT, "key_suite": "0x0102", "generation": 2,
         "public_key": _b64(KEYS["pq other"])}]})
    assert world.limits == [("ecc:public_key", 100, 60)]
    # A waiting key is never given out.
    status, _h, answer = call(world, boss, "GET", path=f"/ecc/users/{OTHER_PERSON}/key-components")
    assert (status, answer["components"]) == (200, [])


def test_a_person_out_of_reach_gets_the_answer_of_one_without_keys(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False, status="active")
    boss = _manager(world)
    t = world.engine
    with t.begin() as c:
        c.execute(m.SystemSetting.__table__.insert().values(key="global", value={
            "sharing_enabled": True, "share_with_contacts_only": True}))
    with world.factory() as db:
        db.query(m.UserKeyComponent).filter(m.UserKeyComponent.id == uuid.UUID(OTHERS_COMPONENT)).update(
            {"status": "active", "pop_verified_at": datetime.utcnow() - timedelta(minutes=1)})
        db.commit()
    # A member of the boss's vault is reached whatever the rule; a stranger is not, and is answered as having none.
    assert len(call(world, boss, "GET", path=f"/ecc/users/{PERSON}/key-components")[2]["components"]) == 1
    status, _h, answer = call(world, boss, "GET", path=f"/ecc/users/{OTHER_PERSON}/key-components")
    assert (status, answer) == (200, {"user_id": OTHER_PERSON, "components": []})
    status, _h, answer = call(world, boss, "GET", path="/ecc/users/not-an-id/key-components")
    assert (status, answer) == (200, {"user_id": "not-an-id", "components": []})


def test_someone_who_manages_no_vault_may_not_look_up_keys(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False, status="active")
    status, _h, answer = call(world, uuid.UUID(OTHER_PERSON), "GET", path=f"/ecc/users/{PERSON}/key-components")
    assert (status, answer) == (403, {"detail": "Only a vault owner or manager may look up a member's key"})
    assert world.limits == [("ecc:public_key", 100, 60)]


def test_a_lookup_beyond_the_budget_is_rate_limited(world, monkeypatch):
    seed(world, monkeypatch, challenge_row=False, status="active")
    boss = _manager(world)
    world.limited = True
    status, _h, answer = call(world, boss, "GET", path=f"/ecc/users/{PERSON}/key-components")
    assert (status, answer) == (429, {"detail": "Too many key-management requests; please slow down."})


def test_the_routes_are_registered_with_their_methods():
    paths = {(r.path, tuple(sorted(r.methods))) for r in ecc_router.router.routes if hasattr(r, "methods")}
    from app.api import hybrid_key_routes
    mine = {(r.path, tuple(sorted(r.methods))) for r in hybrid_key_routes.router.routes}
    assert mine == {("/keys/hybrid", ("POST",)), ("/keys/hybrid", ("GET",)), ("/keys/hybrid/challenge", ("POST",)),
                    ("/keys/hybrid/pop", ("POST",)), ("/users/{user_id}/key-components", ("GET",)),
                    ("/keys/envelope-wait", ("GET",)), ("/account/challenge", ("POST",)),
                    ("/account/statements", ("POST",))}
    assert not mine & paths


# ------------------------------------------------------------------------------------- the check's later rules

def test_a_key_is_not_made_active_under_an_envelope_of_the_older_form(world, monkeypatch):
    seed(world, monkeypatch)
    monkeypatch.setattr(pq_wrap_marker, "is_newer_envelope", lambda stored: False)
    assert answer_pop(world, GOOD, PROOF["header"])[:3:2] == refusal("envelope-differs")
    there, keys = state(world)     # the challenge is spent; the key still waits
    assert not there and keys[COMPONENT] == "pending-pop"
    assert world.audits == []


def test_the_answer_of_a_proof_is_made_before_its_commit(world, monkeypatch):
    """What happens to the rows once the commit is done (here the key's row goes) does not change the answer."""
    seed(world, monkeypatch)
    real = hybrid_keys.prove_possession

    def and_then_the_row_goes(db, *args):
        commit = db.commit

        def commit_then_remove():
            commit()
            with world.factory() as other:
                other.query(m.UserKeyComponent).filter(m.UserKeyComponent.id == uuid.UUID(COMPONENT)).delete()
                other.commit()
        db.commit = commit_then_remove
        return real(db, *args)
    monkeypatch.setattr(hybrid_keys, "prove_possession", and_then_the_row_goes)
    status, _h, answer = answer_pop(world, GOOD, PROOF["header"])
    assert (status, answer["component_id"], answer["status"]) == (200, COMPONENT, "active")


def _challenge_rows(w, who, *, op, component=None, expires):
    with w.factory() as db:
        row = m.ZkAccountChallenge(id=uuid.uuid4(), user_id=uuid.UUID(who), op=op, component_id=component,
                                   server_private_key_sealed="sealed", nonce="n", expires_at=expires,
                                   created_at=expires - timedelta(minutes=5))
        db.add(row)
        db.commit()
        return row.id


def _left(w):
    with w.factory() as db:
        return {r.id for r in db.query(m.ZkAccountChallenge)}


@pytest.mark.parametrize("op", ["possession", "statement"])
def test_a_new_challenge_removes_the_callers_expired_ones(world, monkeypatch, op):
    seed(world, monkeypatch, challenge_row=False, now=1_798_700_000)
    now = at(1_798_700_000)
    gone = _challenge_rows(world, PERSON, op=8, expires=now - timedelta(seconds=1))
    also_gone = _challenge_rows(world, PERSON, op=8, expires=now)
    live = _challenge_rows(world, PERSON, op=8, expires=now + timedelta(seconds=1))
    others = _challenge_rows(world, OTHER_PERSON, op=8, expires=now - timedelta(days=30))
    if op == "possession":
        status, _h, issued = call(world, uuid.UUID(PERSON), "POST", {"component_id": COMPONENT}, path=CHALLENGE_PATH)
    else:
        status, _h, issued = call(world, uuid.UUID(PERSON), "POST", {"op": "account_statement"},
                                  path="/ecc/account/challenge")
    assert status == 200, issued
    assert _left(world) == {live, others, uuid.UUID(issued["challenge_id"])}
    assert gone not in _left(world) and also_gone not in _left(world)


def test_the_pruner_removes_expired_account_challenges_and_keeps_live_ones(world, monkeypatch):
    from sqlalchemy.orm import sessionmaker
    from app.core import retention
    seed(world, monkeypatch, challenge_row=False)
    m.AuditLog.__table__.create(world.engine, checkfirst=True)     # the pruner's records
    now = datetime.utcnow()
    gone = _challenge_rows(world, PERSON, op=8, expires=now - timedelta(seconds=1))
    live = _challenge_rows(world, OTHER_PERSON, op=8, expires=now + timedelta(minutes=1))
    made = []

    def factory():
        made.append(sessionmaker(bind=world.engine, autocommit=False, autoflush=False)())
        return made[-1]
    try:
        done = retention.prune_possession_challenges(retention.Pass(factory, now=now, batch_rows=10))
    finally:
        for other in made:
            other.close()
    assert done.deleted == 1 and _left(world) == {live} and gone not in _left(world)
