"""The 30-day wait before a person's first post-quantum key, offline, through the whole application: the record of
each fetch of the envelope (GET /ecc/keys/private), the wait's state (GET /ecc/keys/envelope-wait), the account's
own statements (POST /ecc/account/challenge, then POST /ecc/account/statements: the web-only choice and the kit
acknowledgement), and the envelope replacement's refusals of a first envelope of the new format.

tests/test_hybrid_key_routes.py has the registration and the replacement's other checks, and the fixtures used here;
tests/test_hybrid_key_routes_pg.py what only PostgreSQL shows.
"""
import base64
import json
import uuid
from datetime import datetime, timedelta

import pytest
from starlette.requests import Request

from test_hybrid_key_routes import (ENVELOPE, ENVELOPE_V1_NEXT, ENVELOPE_V2, ENVELOPE_V2_NEXT, KEY_A,  # noqa: F401
                                    PRIVATE, _sha, call, challenges, component, owner, person, refusal, replace,
                                    stored_envelope, world)

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import session_cookie  # noqa: E402
from app.core.security import SecretPurpose, decrypt_secret_strict  # noqa: E402
from app.services import hybrid_keys, signed_bodies, zk_key_proof  # noqa: E402

pytestmark = pytest.mark.unit

WAIT = "/ecc/keys/envelope-wait"
CHALLENGE = "/ecc/account/challenge"
STATEMENTS = "/ecc/account/statements"
READS = ("X-DV-Crypto", "0x0204 0x0213 0x0223 0x0232 0x0242 0x0503")
PAGE = ("X-DV-Client", "page")
NOW = datetime(2026, 12, 20, 12, 0, 0)


@pytest.fixture
def still(monkeypatch):
    """The routes' clock, held at NOW and moved by hand."""
    at = [NOW]
    monkeypatch.setattr(hybrid_keys, "now", lambda: at[0])
    return at


def _iso(value):
    return value.isoformat() + "Z"


def fetches(w, who):
    with w.factory() as db:
        return [(f.client_kind, f.client_ref, f.client_name, f.last_fetch_at, f.last_listed_v2,
                 f.last_without_header_at) for f in db.query(m.ZkEnvelopeFetch)
                .filter(m.ZkEnvelopeFetch.user_id == who).order_by(m.ZkEnvelopeFetch.last_fetch_at)]


def first_fetch(w, who):
    with w.factory() as db:
        choice = db.get(m.ZkWebOnlyChoice, who)
        return None if choice is None else (choice.first_fetch_at, choice.web_only_chosen_at)


def stored(w, who, envelope):
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).update({"encrypted_private_key": envelope})
        db.commit()


def proof_refusal(reason, sentence=None):
    status, default = zk_key_proof.REFUSALS[reason]
    return status, {"detail": sentence or default, "reason": reason}


# ------------------------------------------------------------------------------------- the record of each fetch

def test_each_fetch_is_recorded_with_its_client_name_time_and_header(world, still):
    who = person(world, waited=False)
    status, _h, answer = call(world, who, "GET", path=PRIVATE, headers=(READS, ("X-DV-Client", "desktop 0.2")))
    assert (status, answer) == (200, {"has_keypair": True, "encrypted_private_key": ENVELOPE,
                                      "envelope_sha256": _sha(ENVELOPE)})
    ref = session_cookie.session_id(f"the session of {who}")
    assert fetches(world, who) == [("token", ref, "desktop 0.2", NOW, True, None)]
    assert first_fetch(world, who) == (NOW, None)
    # The same client again, later, without the header: its one row moves, and the first fetch does not.
    still[0] = NOW + timedelta(days=3)
    assert call(world, who, "GET", path=PRIVATE)[0] == 200
    later = NOW + timedelta(days=3)
    assert fetches(world, who) == [("token", ref, None, later, False, later)]
    assert first_fetch(world, who) == (NOW, None)
    # Another session is another client.
    world.session = "another session"
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert len(fetches(world, who)) == 2 and first_fetch(world, who) == (NOW, None)


@pytest.mark.parametrize("value", ["0X0503", "0x503", "0x0503,0x0204", "0x0503  0x0204", "0x0503 0x204",
                                   " ".join(["0x0503"] * 65), "0x0503;0x0204", "0x05031"])
def test_a_header_that_breaks_the_grammar_is_as_if_absent(world, still, value):
    who = person(world, waited=False)
    assert call(world, who, "GET", path=PRIVATE, headers=(("X-DV-Crypto", value),))[0] == 200
    [(_kind, _ref, _name, _at, listed, without)] = fetches(world, who)
    assert (listed, without) == (False, NOW)


def test_an_unknown_id_beside_the_new_format_is_skipped(world, still):
    who = person(world, waited=False)
    assert call(world, who, "GET", path=PRIVATE, headers=(("X-DV-Crypto", "0xffff 0x0503"),))[0] == 200
    assert fetches(world, who)[0][4:] == (True, None)


def test_a_page_with_its_cookie_is_a_web_session(world, still):
    who = person(world, waited=False)
    scope = {"type": "http", "scheme": "https", "server": ("testserver", 80), "headers": [(b"host", b"testserver")],
             "path": "/", "query_string": b"", "client": ("192.0.2.10", 1)}
    name = session_cookie.cookie_name(Request(scope))
    status, _h, _a = call(world, who, "GET", path=PRIVATE, headers=(("Cookie", f"{name}=the-cookie"), PAGE, READS))
    assert status == 200
    assert fetches(world, who)[0][:3] == ("web-session", session_cookie.session_id(f"the session of {who}"), "page")


def test_a_client_name_is_cut_to_256_characters(world, still):
    who = person(world, waited=False)
    assert call(world, who, "GET", path=PRIVATE, headers=(("X-DV-Client", "n" * 300), READS))[0] == 200
    assert fetches(world, who)[0][2] == "n" * 256


def test_a_newer_envelope_is_refused_to_a_client_that_does_not_read_it_and_that_fetch_does_not_count(world, still):
    who = person(world, waited=False)
    stored(world, who, ENVELOPE_V2)
    status, _h, answer = call(world, who, "GET", path=PRIVATE)
    assert (status, answer) == refusal("zk-envelope-client-too-old")
    assert "encrypted_private_key" not in answer
    assert fetches(world, who)[0][3:] == (NOW, False, None)
    status, _h, answer = call(world, who, "GET", path=PRIVATE, headers=(READS,))
    assert (status, answer["encrypted_private_key"]) == (200, ENVELOPE_V2)


def test_a_held_envelope_is_not_a_fetch(world, still, monkeypatch):
    from app.core import envelope_hold
    who = person(world, waited=False)
    monkeypatch.setattr(envelope_hold, "held_until", lambda db, user, *a: NOW + timedelta(days=1))
    status, _h, answer = call(world, who, "GET", path=PRIVATE, headers=(READS,))
    # The refusal names the stored bytes by their SHA-256, never the bytes: what a restore names in replaces.
    assert (status, answer) == (403, {"detail": zk_key_proof.REFUSALS["zk-envelope-hold"][1],
                                      "reason": "zk-envelope-hold", "envelope_sha256": _sha(ENVELOPE)})
    assert fetches(world, who) == [] and first_fetch(world, who) is None


def test_extra_fields_never_take_the_place_of_the_sentence_or_the_reason():
    from _async_run import run_coroutine
    refused = zk_key_proof.KeyProofRefusal("zk-envelope-hold", extra={"reason": "x", "detail": "y", "z": 1})
    answer = run_coroutine(zk_key_proof.refusal_handler(None, refused))
    assert json.loads(answer.body) == {"detail": zk_key_proof.REFUSALS["zk-envelope-hold"][1],
                                       "reason": "zk-envelope-hold", "z": 1}


def test_an_account_without_an_envelope_records_nothing(world, still):
    who = person(world, pair=False, waited=False)
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[2] == {"has_keypair": False,
                                                                           "encrypted_private_key": None}
    assert fetches(world, who) == [] and first_fetch(world, who) is None


# ------------------------------------------------------------------------------------------------- the wait

def wait(w, who):
    status, _h, answer = call(w, who, "GET", path=WAIT, headers=(READS,))
    assert status == 200
    return answer


def test_a_new_account_waits_as_the_contract_shows_it(world, still):
    who = person(world, waited=False)
    assert wait(world, who) == {"state": "waiting", "first_fetch_at": None, "wait_ends_at": None,
                                "web_only_offered": True, "web_only_chosen_at": None, "clients": []}


def test_the_wait_names_its_clients_and_ends_thirty_days_after_the_last_fetch_without_the_header(world, still):
    who = person(world, waited=False)
    call(world, who, "GET", path=PRIVATE, headers=(READS, PAGE))
    answer = wait(world, who)
    [client] = answer["clients"]
    with world.factory() as db:
        row = db.query(m.ZkEnvelopeFetch).filter(m.ZkEnvelopeFetch.user_id == who).one()
    # No word of signing out: nothing records it, and the record goes 30 days after its last fetch.
    assert client == {"client_id": str(row.id), "kind": "token", "name": "page", "last_fetch_at": _iso(NOW),
                      "reads_new_format": True}
    assert (answer["state"], answer["first_fetch_at"], answer["wait_ends_at"], answer["web_only_offered"]) == (
        "waiting", _iso(NOW), _iso(NOW + timedelta(days=30)), True)
    still[0] = NOW + timedelta(days=10)
    world.session = "an older app"
    call(world, who, "GET", path=PRIVATE, headers=(("X-DV-Client", "an older app"),))
    answer = wait(world, who)
    assert (answer["state"], answer["wait_ends_at"], answer["web_only_offered"]) == (
        "waiting", _iso(NOW + timedelta(days=40)), False)
    assert [c["name"] for c in answer["clients"]] == ["an older app", "page"]
    assert [c["reads_new_format"] for c in answer["clients"]] == [False, True]
    still[0] = NOW + timedelta(days=40)
    assert wait(world, who)["state"] == "ready"
    assert wait(world, who)["wait_ends_at"] is None


def test_thirty_days_of_fetches_that_read_the_new_format_are_ready(world, still):
    who = person(world, waited=False)
    call(world, who, "GET", path=PRIVATE, headers=(READS,))
    still[0] = NOW + timedelta(days=30) - timedelta(seconds=1)
    assert wait(world, who)["state"] == "waiting"
    still[0] = NOW + timedelta(days=30)
    assert wait(world, who) | {"clients": []} == {
        "state": "ready", "first_fetch_at": _iso(NOW), "wait_ends_at": None, "web_only_offered": False,
        "web_only_chosen_at": None, "clients": []}


@pytest.mark.parametrize("setting", ["off", "admin-run"])
def test_a_server_that_makes_no_first_keys_is_off_whatever_the_wait(world, still, setting):
    world.setting = setting
    waited = person(world)
    new = person(world, waited=False)
    for who in (waited, new):
        answer = wait(world, who)
        assert (answer["state"], answer["web_only_offered"], answer["wait_ends_at"]) == ("off", False, None)


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
def test_a_new_format_envelope_is_converted_whatever_the_setting(world, still, setting):
    world.setting = setting
    who = person(world, waited=False)
    stored(world, who, ENVELOPE_V2)
    answer = wait(world, who)
    assert (answer["state"], answer["web_only_offered"], answer["wait_ends_at"]) == ("converted", False, None)


def test_the_wait_is_refused_to_a_temporary_sign_in(world, still):
    who = person(world, waited=False)
    world.temp = True
    assert call(world, who, "GET", path=WAIT)[:3:2] == refusal("zk-temporary-credential")


# ------------------------------------------------------------------------------------ the account's challenge

def test_an_account_challenge_is_stored_for_its_operation(world, still, monkeypatch):
    asked = []
    monkeypatch.setattr(api, "_enforce_step_up", lambda db, user, request, action: asked.append(action))
    who = person(world)
    for op, number in (("account_statement", 0x08), ("envelope_retire", 0x0A)):
        status, _h, answer = call(world, who, "POST", {"op": op}, path=CHALLENGE)
        assert status == 200 and set(answer) == {"challenge_id", "server_ephemeral_public_key", "nonce", "expires_in"}
        assert answer["expires_in"] == 300 and len(base64.b64decode(answer["nonce"])) == 32
        assert answer["server_ephemeral_public_key"].startswith("-----BEGIN PUBLIC KEY-----")
        with world.factory() as db:
            row = db.get(m.ZkAccountChallenge, uuid.UUID(answer["challenge_id"]))
            assert (row.user_id, row.op, row.component_id, row.challenge_sealed, row.nonce, row.expires_at) == (
                who, number, None, None, answer["nonce"], NOW + timedelta(seconds=300))
            private = decrypt_secret_strict(row.server_private_key_sealed, SecretPurpose.ACCOUNT_CHALLENGE_KEY,
                                            row=str(row.id))
        assert "PRIVATE KEY" in private and private not in json.dumps(answer)
    # The second factor of the envelope's replacement is asked for the retirement's challenge alone.
    assert asked == ["account.encryption_key.replace"]
    assert world.limits == [("ecc:key_proof_challenge", 400, 60)] * 2


@pytest.mark.parametrize("bad", [{}, {"op": "rekey"}, {"op": "account_statement", "more": 1}, [], "x"])
def test_a_challenge_body_the_route_cannot_read_is_request_invalid(world, still, bad):
    who = person(world)
    status, _h, answer = call(world, who, "POST", bad, path=CHALLENGE)
    assert status == 422 and isinstance(answer["detail"], list) and world.limits == []


def test_an_account_challenge_needs_a_classical_key_and_ones_own_session(world, still):
    who = person(world, pair=False)
    assert call(world, who, "POST", {"op": "account_statement"}, path=CHALLENGE)[:3:2] == refusal("no-encryption-key")
    other = person(world)
    world.temp = True
    assert call(world, other, "POST", {"op": "account_statement"}, path=CHALLENGE)[:3:2] == refusal(
        "zk-temporary-credential")
    assert world.limits == [("ecc:key_proof_challenge", 400, 60)]


# --------------------------------------------------------------------------------------------- the statements

def _challenge(w, who, op="account_statement"):
    status, _h, issued = call(w, who, "POST", {"op": op}, path=CHALLENGE)
    assert status == 200
    with w.factory() as db:
        row = db.get(m.ZkAccountChallenge, uuid.UUID(issued["challenge_id"]))
        server = decrypt_secret_strict(row.server_private_key_sealed, SecretPurpose.ACCOUNT_CHALLENGE_KEY,
                                       row=str(row.id))
    return issued, server


def _mac(issued, server, who, public, body, op=0x08):
    digest = hybrid_keys.account_transcript(op=op, challenge_id=issued["challenge_id"], nonce_b64=issued["nonce"],
                                            user_id=who, identity_public_key=public, body=body)
    return zk_key_proof.expected_mac(zk_key_proof.ROLE_IDENTITY, server, public, digest)


def _header(challenge_id, mac, current="-"):
    return f"v1.{challenge_id}.{base64.urlsafe_b64encode(mac).decode().rstrip('=')}.{current}.-"


def state(w, who, body: bytes, *, op="account_statement", mac=None, header=None, issued=None):
    """POST /ecc/account/statements with ``body``, proved from a fresh challenge."""
    public = None
    with w.factory() as db:
        public = db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).one().public_key
    if issued is None:
        issued, server = _challenge(w, who, op)
        mac = mac if mac is not None else _mac(issued, server, who, public, body)
    sent = header if header is not None else _header(issued["challenge_id"], mac)
    return call(w, who, "POST", body, path=STATEMENTS, headers=(("X-ZK-Key-Proof", sent), READS))


def account_challenges(w, who):
    with w.factory() as db:
        return db.query(m.ZkAccountChallenge).filter(m.ZkAccountChallenge.user_id == who).count()


WEB_ONLY = b'{"statement":"web-only"}'


def kit(*ids):
    return json.dumps({"statement": "kit-acknowledged", "component_ids": [str(i) for i in ids]},
                      separators=(",", ":")).encode()


def test_a_new_account_says_it_uses_only_the_web_app_and_is_ready(world, owner, still):
    who, _public = owner(ENVELOPE, waited=False)
    status, _h, answer = state(world, who, WEB_ONLY)
    assert (status, answer) == (200, {"result": "accepted"})
    assert account_challenges(world, who) == 0
    after = wait(world, who)
    assert (after["state"], after["web_only_chosen_at"], after["web_only_offered"], after["first_fetch_at"]) == (
        "ready", _iso(NOW), False, None)
    assert [(a["action"], a["details"]) for a in world.audits] == [("zk_account_statement", {"statement": "web-only"})]
    assert world.limits[-1] == ("ecc:mutate", 400, 60)
    # Said again (a page that lost the answer): taken, and the time it was first said stays.
    still[0] = NOW + timedelta(hours=1)
    assert state(world, who, WEB_ONLY)[:3:2] == (200, {"result": "accepted"})
    assert first_fetch(world, who)[1] == NOW


def test_the_web_only_choice_needs_every_fetch_to_have_read_the_new_format(world, owner, still):
    who, _public = owner(ENVELOPE, waited=False)
    call(world, who, "GET", path=PRIVATE, headers=(READS,))
    world.session = "an older app"
    call(world, who, "GET", path=PRIVATE)
    assert state(world, who, WEB_ONLY)[:3:2] == refusal("web-only-not-offered")
    assert account_challenges(world, who) == 0, "the challenge is spent"
    assert first_fetch(world, who) == (NOW, None) and world.audits == []


@pytest.mark.parametrize("setting", ["off", "admin-run"])
def test_the_web_only_choice_is_not_offered_while_the_server_makes_no_first_keys(world, owner, still, setting):
    world.setting = setting
    who, _public = owner(ENVELOPE, waited=False)
    assert state(world, who, WEB_ONLY)[:3:2] == refusal("web-only-not-offered")
    assert first_fetch(world, who) is None


def test_the_web_only_choice_is_not_offered_once_ready_or_converted(world, owner, still):
    ready, _p = owner(ENVELOPE, waited=False)
    call(world, ready, "GET", path=PRIVATE, headers=(READS,))
    still[0] = NOW + timedelta(days=31)
    assert state(world, ready, WEB_ONLY)[:3:2] == refusal("web-only-not-offered")
    converted, _p = owner(ENVELOPE_V2, waited=False)
    assert state(world, converted, WEB_ONLY)[:3:2] == refusal("web-only-not-offered")


def test_a_kit_saved_for_ones_active_keys_is_acknowledged(world, owner, still):
    who, _public = owner(ENVELOPE)
    active = component(world, who, KEY_A, status="active", generation=1)
    status, _h, answer = state(world, who, kit(active))
    assert (status, answer) == (200, {"result": "accepted"})
    [listed] = call(world, who, "GET", path="/ecc/keys/hybrid")[2]["components"]
    assert listed["kit_acknowledged_at"] == _iso(NOW)
    still[0] = NOW + timedelta(days=1)
    assert state(world, who, kit(active))[:3:2] == (200, {"result": "accepted"})
    assert call(world, who, "GET", path="/ecc/keys/hybrid")[2]["components"][0]["kit_acknowledged_at"] == _iso(NOW)
    assert [a["details"] for a in world.audits] == [{"statement": "kit-acknowledged"}] * 2


def test_a_kit_naming_a_key_that_is_not_ones_own_active_key_is_refused(world, owner, still):
    from test_hybrid_key_routes import KEY_B, KEY_C
    who, _public = owner(ENVELOPE)
    other, _p = owner(ENVELOPE)
    active = component(world, who, KEY_A, status="active", generation=1)
    retired = component(world, who, KEY_B, status="retired", generation=2)
    waiting = component(world, who, KEY_C, status="pending-pop", generation=3)
    theirs = component(world, other, KEY_A, status="active", generation=1)
    for named in ((waiting,), (retired,), (theirs,), (uuid.uuid4(),), (active, theirs)):
        assert state(world, who, kit(*named))[:3:2] == refusal("not-own-component")
    with world.factory() as db:
        assert db.get(m.UserKeyComponent, active).kit_acknowledged_at is None
    assert world.audits == []


@pytest.mark.parametrize("body", [
    b'{"statement": "web-only"}', b'{"statement":"web-only","more":1}', b'{"statement":"web-only"}\n',
    b'{"statement":"web-only","component_ids":["00000000-0000-4000-8000-000000000001"]}',
    b'{"statement":"nothing"}', b'{"statement":"kit-acknowledged","component_ids":[]}',
    b'{"component_ids":["00000000-0000-4000-8000-000000000001"],"statement":"kit-acknowledged"}',
    b'{"statement":"kit-acknowledged","component_ids":["00000000-0000-4000-8000-00000000000A"]}',
    b'{"statement":"kit-acknowledged","component_ids":["00000000-0000-4000-8000-000000000001",'
    b'"00000000-0000-4000-8000-000000000001"]}',
    b'{"statement":"web-only","statement":"web-only"}', b'\xef\xbb\xbf{"statement":"web-only"}',
    b'{"statement":"web\\u002donly"}', b'[]', b'', b'{"statement":"kit-acknowledged"}'],
    ids=lambda b: b.decode("utf-8", "replace")[:40])
def test_a_statement_that_is_not_one_of_its_forms_is_malformed_and_spends_nothing(world, owner, still, body):
    who, _public = owner(ENVELOPE, waited=False)
    status, _h, answer = state(world, who, body)
    assert (status, answer["reason"]) == (400, "zk-key-proof-malformed")
    assert account_challenges(world, who) == 1 and first_fetch(world, who) is None


@pytest.mark.parametrize("form", ["failed", "failure-closed", "link-wrap", "verified-link", "verified"])
def test_a_form_this_release_does_not_take_is_answered_as_by_a_server_without_the_route(world, owner, still, form):
    who, _public = owner(ENVELOPE)
    rows = [{"row_id": str(uuid.uuid4()), "epoch": 1, "wrap_sha256": "a" * 64}]
    vid = str(uuid.uuid4())
    value = {"failed": {"statement": "failed", "vault_id": vid, "rows": rows},
             "verified": {"statement": "verified", "vault_id": vid, "rows": rows},
             "failure-closed": {"statement": "failure-closed", "vault_id": vid, "reporter_id": str(uuid.uuid4()),
                                "rows": rows},
             "link-wrap": {"statement": "link-wrap", "link_id": vid, "link_kind": "note-link", "blob": "AAAA"},
             "verified-link": {"statement": "verified-link", "link_id": vid, "wrap_sha256": "a" * 64}}[form]
    status, _h, answer = state(world, who, signed_bodies.compact(value))
    assert (status, answer) == (404, {"detail": "Not Found"})
    assert account_challenges(world, who) == 1


def test_a_statement_without_its_proof_or_with_another_role_is_refused_before_its_challenge(world, owner, still):
    who, public = owner(ENVELOPE, waited=False)
    status, _h, answer = call(world, who, "POST", WEB_ONLY, path=STATEMENTS, headers=(READS,))
    assert (status, answer) == proof_refusal("zk-key-proof-required", hybrid_keys.ACCOUNT_PROOF_REQUIRED)
    issued, server = _challenge(world, who)
    mac = _mac(issued, server, who, public, WEB_ONLY)
    current = base64.urlsafe_b64encode(mac).decode().rstrip("=")
    assert state(world, who, WEB_ONLY, issued=issued, header=_header(issued["challenge_id"], mac, current))[2][
        "reason"] == "zk-key-proof-malformed"
    assert state(world, who, WEB_ONLY, issued=issued, header="v1.not-a-challenge." + current + ".-.-")[2][
        "reason"] == "zk-key-proof-malformed"
    assert account_challenges(world, who) == 1
    # The same challenge, proved: taken.
    assert state(world, who, WEB_ONLY, issued=issued, mac=mac)[:3:2] == (200, {"result": "accepted"})


def test_a_failed_proof_spends_the_challenge_and_changes_nothing(world, owner, still):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    who, public = owner(ENVELOPE, waited=False)
    another = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    failed = proof_refusal("zk-key-proof-failed", hybrid_keys.ACCOUNT_PROOF_FAILED)
    # A MAC over other bytes, one under another operation's byte, one from another identity key, and nothing.
    for make in (lambda i, s: _mac(i, s, who, public, b'{"statement":"web-only" }'),
                 lambda i, s: _mac(i, s, who, public, WEB_ONLY, op=0x0A),
                 lambda i, s: _mac(i, s, who, another, WEB_ONLY),
                 lambda i, s: b"\x00" * 32):
        issued, server = _challenge(world, who)
        assert state(world, who, WEB_ONLY, issued=issued, mac=make(issued, server))[:3:2] == failed
        assert account_challenges(world, who) == 0, "the challenge is spent"
    assert first_fetch(world, who) is None and world.audits == []


def test_a_challenge_of_another_operation_another_person_or_past_its_time_fails(world, owner, still):
    who, public = owner(ENVELOPE, waited=False)
    other, _p = owner(ENVELOPE, waited=False)
    failed = proof_refusal("zk-key-proof-failed", hybrid_keys.ACCOUNT_PROOF_FAILED)
    retire, server = _challenge(world, who, "envelope_retire")
    assert state(world, who, WEB_ONLY, issued=retire, mac=_mac(retire, server, who, public, WEB_ONLY))[:3:2] == failed
    theirs, server = _challenge(world, other)
    assert state(world, who, WEB_ONLY, issued=theirs, mac=_mac(theirs, server, who, public, WEB_ONLY))[:3:2] == failed
    assert account_challenges(world, other) == 1, "another person's challenge is not spent"
    late, server = _challenge(world, who)
    still[0] = NOW + timedelta(seconds=300)
    assert state(world, who, WEB_ONLY, issued=late, mac=_mac(late, server, who, public, WEB_ONLY))[:3:2] == failed
    # Each refused before its proof is looked at: the other operation's and the late one are left as they were.
    assert account_challenges(world, who) == 2 and first_fetch(world, who) is None


def test_a_statement_is_refused_to_a_temporary_sign_in_before_the_budget(world, owner, still):
    who, _public = owner(ENVELOPE, waited=False)
    issued, _server = _challenge(world, who)
    world.temp, world.limits = True, []
    status, _h, answer = call(world, who, "POST", WEB_ONLY, path=STATEMENTS,
                              headers=(("X-ZK-Key-Proof", _header(issued["challenge_id"], b"m" * 32)),))
    assert (status, answer) == refusal("zk-temporary-credential") and world.limits == []


def test_the_transcript_is_the_references(monkeypatch):
    import pq_registration_reference as pr
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    for op in (0x08, 0x0A):
        values = {"challenge_id": str(uuid.uuid4()), "nonce_b64": base64.b64encode(bytes(range(32))).decode(),
                  "user_id": str(uuid.uuid4()), "body": b'{"statement":"web-only"}'}
        assert hybrid_keys.account_transcript(op=op, identity_public_key=public, **values) == \
            pr.account_statement_transcript(op=op, identity_pem=public, **values)


def test_the_signed_body_check_is_the_references_on_every_vector_body():
    import pq_registration_reference as pr
    from test_pq_registration_vectors import _bytes, _load
    bodies = set()

    def walk(value):
        if isinstance(value, dict):
            for key, inner in value.items():
                if key == "body" and isinstance(inner, (str, list)):
                    try:
                        bodies.add(_bytes(inner))
                    except ValueError:  # a body given as its text
                        bodies.add(inner.encode() if isinstance(inner, str) else b"")
                walk(inner)
        elif isinstance(value, list):
            for inner in value:
                walk(inner)
    for name in ("pq-registration-v1.json", "pq-registration-v1-refusals.json"):
        walk(_load(name))
    assert len(bodies) > 50
    for body in bodies:
        assert signed_bodies.value_of(body) == pr.signed_body_value(body), body[:80]


# ------------------------------------------------------------------- the replacement's first envelope of the new format

def test_a_page_that_reads_the_new_format_names_what_it_replaces(world, owner, still):
    who, public = owner(ENVELOPE)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,))
    assert (status, answer) == refusal("replaces-required")
    assert stored_envelope(world, who) == ENVELOPE and challenges(world, who) == 1
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V1_NEXT))
    # A header that breaks the grammar is absent: an older-format body over an older one is taken without it.
    status, _h, answer = replace(world, who, public, ENVELOPE, headers=(("X-DV-Crypto", "0X0503"),))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE))


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
@pytest.mark.parametrize("waited", [True, False], ids=["waited", "waiting"])
def test_an_older_envelope_over_an_older_one_is_taken_by_a_page_that_reads_the_new_format(world, owner, still,
                                                                                          setting, waited):
    world.setting = setting
    who, public = owner(ENVELOPE, waited=waited)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V1_NEXT))


def test_a_first_new_format_envelope_waits_for_the_thirty_days(world, owner, still):
    who, public = owner(ENVELOPE, waited=False)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer) == refusal("pq-key-waiting")
    assert stored_envelope(world, who) == ENVELOPE


@pytest.mark.parametrize("setting", ["off", "admin-run"])
def test_a_first_new_format_envelope_is_refused_while_the_server_makes_no_first_keys(world, owner, still, setting):
    world.setting = setting
    who, public = owner(ENVELOPE)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer) == refusal("pq-key-writes-off")
    assert stored_envelope(world, who) == ENVELOPE


def test_while_both_hold_the_wait_answers_first(world, owner, still):
    world.setting = "off"
    who, public = owner(ENVELOPE, waited=False)
    assert replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))[:3:2] == refusal(
        "pq-key-waiting")


def test_a_first_new_format_envelope_is_taken_once_ready(world, owner, still):
    who, public = owner(ENVELOPE)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2))


@pytest.mark.parametrize("given", ["a retired key", "a number alone", "a key alone"])
@pytest.mark.parametrize("setting", ["off", "on-unlock"])
def test_a_new_format_envelope_of_an_account_once_given_a_number_is_not_a_first(world, owner, still, given,
                                                                                setting):
    world.setting = setting
    who, public = owner(ENVELOPE, waited=False)
    if given == "a retired key":
        component(world, who, KEY_A, status="retired", generation=1)
    elif given == "a key alone":
        # A key row without its number row (written by no release, but either says a number was given).
        component(world, who, KEY_A, status="retired", generation=1)
        with world.factory() as db:
            db.query(m.UserKeyGeneration).filter(m.UserKeyGeneration.user_id == who).delete()
            db.commit()
    else:
        with world.factory() as db:
            db.add(m.UserKeyGeneration(user_id=who, key_suite_id=0x0102, last_generation=1))
            db.commit()
    status, _h, answer = replace(world, who, public, ENVELOPE_V2, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2))
    if given != "a key alone":
        # The number goes on from where it was (its row is what numbers the next key).
        assert call(world, who, "GET", path="/ecc/keys/hybrid")[2]["next_generation"] == 2


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
def test_a_new_format_envelope_over_a_new_format_one_is_not_a_first(world, owner, still, setting):
    world.setting = setting
    who, public = owner(ENVELOPE_V2, waited=False)
    status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, headers=(READS,), replaces=_sha(ENVELOPE_V2))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2_NEXT))


# ----------------------------------------------------------------- the first envelope stored with the classical key

REGISTER = "/ecc/keys/register"


@pytest.fixture
def registering(world, monkeypatch):
    """POST /ecc/keys/register with its proof of possession taken as passed (its own tests check it)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from app.api import ecc_router
    monkeypatch.setattr(ecc_router, "_verify_registration_pop", lambda db, user, request: None)
    monkeypatch.setattr(ecc_router.zk_notices, "key_registered", lambda db, user, key: None)
    public = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def register(who, envelope):
        return call(world, who, "POST", {"public_key": public, "encrypted_private_key": envelope}, path=REGISTER,
                    headers=(READS,))
    return register


def stored_or_none(w, who):
    with w.factory() as db:
        pair = db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).first()
        return None if pair is None else pair.encrypted_private_key


def test_the_calendar_hears_of_a_key_and_a_failure_there_changes_nothing(world, registering, monkeypatch):
    from app.core import calendar_gone
    who, heard = person(world, pair=False, waited=False), []

    def fails(db, user_id):
        heard.append((user_id, stored_or_none(world, who)))
        raise RuntimeError("no")
    monkeypatch.setattr(calendar_gone, "key_was_made", fails)
    assert registering(who, "sealed")[0] == 201
    assert heard == [(who, "sealed")], "after the key is stored"


def test_a_first_new_format_envelope_with_the_key_waits(world, still, registering):
    who = person(world, pair=False, waited=False)
    assert registering(who, ENVELOPE_V2)[:3:2] == refusal("pq-key-waiting")
    assert stored_or_none(world, who) is None


@pytest.mark.parametrize("setting", ["off", "admin-run"])
@pytest.mark.parametrize("waited", [True, False], ids=["waited", "waiting"])
def test_a_first_new_format_envelope_with_the_key_is_refused_while_no_first_keys_are_made(world, still, registering,
                                                                                          setting, waited):
    """In the contract's order for this route, pq-key-writes-off comes before pq-key-waiting."""
    world.setting = setting
    who = person(world, pair=False, waited=waited)
    assert registering(who, ENVELOPE_V2)[:3:2] == refusal("pq-key-writes-off")
    assert stored_or_none(world, who) is None


def test_a_first_new_format_envelope_with_the_key_is_taken_once_ready(world, still, registering):
    who = person(world, pair=False)
    status, _h, answer = registering(who, ENVELOPE_V2)
    assert status == 201 and stored_or_none(world, who) == ENVELOPE_V2


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
@pytest.mark.parametrize("envelope", [ENVELOPE, '{"v":"2","x":1}', "an envelope of no known form", '{"v":2.5}',
                                      "[" * 4000 + "]" * 4000, None],
                         ids=["older", "v as text", "no form", "v not whole", "deep", "none"])
def test_an_envelope_of_another_form_with_the_key_is_taken_as_before(world, still, registering, setting, envelope):
    """Only an envelope the server reads as the new format waits: an older one, one it cannot read as a known form
    (opaque, as before this version) and none at all are stored whatever the setting and the wait."""
    world.setting = setting
    who = person(world, pair=False, waited=False)
    assert registering(who, envelope)[0] == 201
    assert stored_or_none(world, who) == envelope


def test_an_opaque_envelope_over_an_older_one_is_taken_as_before(world, owner, still):
    world.setting = "off"
    who, public = owner(ENVELOPE, waited=False)
    status, _h, answer = replace(world, who, public, "an envelope of no known form", headers=(READS,),
                                 replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha("an envelope of no known form"))


def test_a_restore_while_the_envelope_is_held_back_names_it_by_the_hash_the_hold_gives(world, owner, still,
                                                                                       monkeypatch):
    """A person with a post-quantum key restores from their recovery key file while the stored envelope is held
    back: the page cannot read the envelope, so the name it gives in replaces comes from the hold's refusal."""
    from app.core import envelope_hold
    who, public = owner(ENVELOPE_V2)
    active = component(world, who, KEY_A, status="active", generation=1)
    monkeypatch.setattr(envelope_hold, "held_until", lambda db, user, *a: NOW + timedelta(days=1))
    status, _h, held = call(world, who, "GET", path=PRIVATE, headers=(READS,))
    assert (status, held["reason"]) == (403, "zk-envelope-hold")
    # Without a name the write is refused, its challenge unspent.
    status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, headers=(READS,), keeps=[str(active)])
    assert (status, answer) == refusal("replaces-required") and stored_envelope(world, who) == ENVELOPE_V2
    status, _h, answer = replace(world, who, public, ENVELOPE_V2_NEXT, headers=(READS,), keeps=[str(active)],
                                 replaces=held["envelope_sha256"])
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2_NEXT))
    assert stored_envelope(world, who) == ENVELOPE_V2_NEXT


# ------------------------------------------------------------------- the envelope's form, read at the door

# Each opens as version 2 (or later) in the browser, and none is its writer's own spelling.
NOT_THE_WRITERS = {
    "a fraction": '{"v":2.0,"envelope":"x"}',
    "an exponent": '{"v":2e0,"envelope":"x"}',
    "an escaped name": '{"\\u0076":2,"envelope":"x"}',
    "a name twice": '{"v":2,"envelope":"x","envelope":"y"}',
    "an over-long number first": '{"n":' + "9" * 5000 + ',"v":2,"envelope":"x"}',
    "deep nesting before the version": '{"a":' + "[" * 6000 + "]" * 6000 + ',"v":2}',
    "version 1 then 2": '{"v":1,"v":2,"envelope":"x"}',
    "spaces": '{ "v": 2, "envelope": "x" }',
    "a later version": '{"v":3.0,"envelope":"x"}',
}


@pytest.mark.parametrize("setting", ["off", "on-unlock"])
@pytest.mark.parametrize("waited", [True, False], ids=["waited", "waiting"])
@pytest.mark.parametrize("spelling", list(NOT_THE_WRITERS))
def test_a_newer_envelope_in_another_spelling_is_malformed_on_every_writer(world, owner, still, registering,
                                                                           setting, waited, spelling):
    """Every route that stores an envelope takes one of version 2 or later only as its writer spells it, so that
    the server, the browser and the marker read its form alike. Refused before anything is spent or written,
    whatever the wait and the setting."""
    world.setting = setting
    envelope = NOT_THE_WRITERS[spelling]
    malformed = (400, {"detail": "encrypted_private_key is malformed"})
    who = person(world, pair=False, waited=waited)
    status, _h, answer = registering(who, envelope)
    assert (status, answer) == malformed and stored_or_none(world, who) is None
    who, public = owner(ENVELOPE, waited=waited)
    status, _h, answer = replace(world, who, public, envelope, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer) == malformed
    assert stored_envelope(world, who) == ENVELOPE and challenges(world, who) == 1, "nothing is spent"


def test_an_envelope_that_is_not_an_object_is_taken_as_before(world, owner, still):
    world.setting = "off"
    who, public = owner(ENVELOPE)
    deep = "[" * 6500 + '"v"' + "]" * 6500
    status, _h, answer = replace(world, who, public, deep, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer["envelope_sha256"]) == (200, _sha(deep))


def test_a_restore_where_no_envelope_is_stored_names_nothing(world, owner, still):
    """An account with a key and no stored envelope: there is nothing to name, so a page that reads the new format
    restores without replaces."""
    who, public = owner(None)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V1_NEXT))
    assert stored_envelope(world, who) == ENVELOPE_V1_NEXT


def test_a_hash_named_where_no_envelope_is_stored_is_envelope_changed(world, owner, still):
    """It names something that is not there."""
    who, public = owner(None)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer) == refusal("envelope-changed") and stored_envelope(world, who) is None


def test_a_write_that_names_nothing_over_a_stored_envelope_is_asked_for_its_hash(world, owner, still):
    who, public = owner(ENVELOPE)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,))
    assert (status, answer) == refusal("replaces-required") and stored_envelope(world, who) == ENVELOPE


def test_an_envelope_stored_after_a_write_that_named_nothing_was_read_is_envelope_changed(world, owner, still,
                                                                                         monkeypatch):
    """Another tab stores the account's envelope after this write read that none was stored: under the lock the
    write finds it, and leaves it."""
    who, public = owner(None)
    real = hybrid_keys.replace_envelope

    def crossing(db, user_id, *args):
        stored(world, who, ENVELOPE)
        return real(db, user_id, *args)
    monkeypatch.setattr(hybrid_keys, "replace_envelope", crossing)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,))
    assert (status, answer) == refusal("envelope-changed") and stored_envelope(world, who) == ENVELOPE


# ------------------------------------------------------------------- whose rows each step reads

def test_a_second_account_with_its_own_fetches_and_waiting_key_changes_nothing_of_the_first(world, owner, still):
    """Two accounts whose clients give the same session id: each has its own record, wait and offer, and a newer
    write names only the writer's own keys."""
    first, public = owner(ENVELOPE_V2)
    other = person(world, waited=False)
    component(world, other, KEY_A, status="pending-pop", generation=1)
    world.session = "one session id"
    assert call(world, first, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert call(world, other, "GET", path=PRIVATE)[0] == 200
    ref = session_cookie.session_id("one session id")
    assert [f[:2] + f[4:] for f in fetches(world, first)] == [("token", ref, True, None)]
    assert [f[:2] + f[4:] for f in fetches(world, other)] == [("token", ref, False, NOW)]
    with world.factory() as db:
        db.query(m.ZkWebOnlyChoice).filter(m.ZkWebOnlyChoice.user_id == first).delete()
        db.add(m.ZkWebOnlyChoice(user_id=first, first_fetch_at=NOW))
        db.commit()
    world.setting = "on-unlock"
    stored(world, first, ENVELOPE)
    seen = wait(world, first)
    assert [c["reads_new_format"] for c in seen["clients"]] == [True]
    assert seen["web_only_offered"] is True
    stored(world, first, ENVELOPE_V2)
    status, _h, answer = replace(world, first, public, ENVELOPE_V2_NEXT, headers=(READS,),
                                 replaces=_sha(ENVELOPE_V2))
    assert (status, answer["envelope_sha256"]) == (200, _sha(ENVELOPE_V2_NEXT))


def test_two_kinds_of_client_with_one_id_are_two_clients(world, still):
    who = person(world, waited=False)
    scope = {"type": "http", "scheme": "https", "server": ("testserver", 80), "headers": [(b"host", b"testserver")],
             "path": "/", "query_string": b"", "client": ("192.0.2.10", 1)}
    name = session_cookie.cookie_name(Request(scope))
    assert call(world, who, "GET", path=PRIVATE, headers=(("Cookie", f"{name}=the-cookie"), PAGE, READS))[0] == 200
    assert call(world, who, "GET", path=PRIVATE)[0] == 200
    ref = session_cookie.session_id(f"the session of {who}")
    assert sorted(f[:2] + f[4:] for f in fetches(world, who)) == [("token", ref, False, NOW),
                                                                   ("web-session", ref, True, None)]


@pytest.mark.parametrize("listed, without", [(True, NOW - timedelta(days=1)), (False, None)],
                         ids=["only an earlier fetch without the header", "only the last fetch without it"])
def test_either_half_of_a_fetch_without_the_header_withdraws_the_offer(world, still, listed, without):
    """The offer needs every recorded client to have read the new format: one whose last fetch listed it but an
    earlier one did not, and one whose last fetch did not though it was not counted, each withdraw it."""
    who = person(world, waited=False)
    with world.factory() as db:
        db.add(m.ZkWebOnlyChoice(user_id=who, first_fetch_at=NOW - timedelta(days=2)))
        db.add(m.ZkEnvelopeFetch(id=uuid.uuid4(), user_id=who, client_kind="token", client_ref="r", client_name="x",
                                 last_fetch_at=NOW, last_listed_v2=listed, last_without_header_at=without))
        db.commit()
    assert wait(world, who)["web_only_offered"] is False


# ------------------------------------------------------------------- the record of a fetch, as time goes

def test_a_record_over_thirty_days_old_goes_at_the_next_fetch_and_the_first_fetch_stays(world, still):
    """Only the fetching person's records go: another's old record waits for their own next fetch."""
    who, other = person(world, waited=False), person(world, waited=False)
    world.session = "an old app"
    assert call(world, who, "GET", path=PRIVATE)[0] == 200
    assert call(world, other, "GET", path=PRIVATE)[0] == 200
    still[0] = NOW + timedelta(days=30)
    world.session = "the page"
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert len(fetches(world, who)) == 2, "thirty days to the second: kept"
    still[0] = NOW + timedelta(days=31)
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert [f[1] for f in fetches(world, who)] == [session_cookie.session_id("the page")]
    assert first_fetch(world, who) == (NOW, None)
    assert [f[1] for f in fetches(world, other)] == [session_cookie.session_id("an old app")]


def test_a_clock_that_was_ahead_does_not_hold_the_wait(world, still):
    """A first fetch and a fetch without the header recorded while the clock was 400 days ahead are brought back to
    the next fetch's time, so the wait ends 30 days after the clock is right."""
    who = person(world, waited=False)
    still[0] = NOW + timedelta(days=400)
    assert call(world, who, "GET", path=PRIVATE)[0] == 200
    still[0] = NOW
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert first_fetch(world, who) == (NOW, None)
    assert fetches(world, who)[0][3:] == (NOW, True, NOW)
    still[0] = NOW + timedelta(days=31)
    assert wait(world, who)["state"] == "ready"



def test_a_clock_that_was_ahead_does_not_hold_the_wait_for_an_app_that_never_fetches_again(world, still):
    """An older app fetches while the clock is 400 days ahead and is never used again; the clock is right again and
    only the page fetches: the older app's times are brought back at the page's fetch, so the wait ends 30 days
    after it, not 30 days after the wrong time."""
    who = person(world, waited=False)
    world.session = "an old app"
    still[0] = NOW + timedelta(days=400)
    assert call(world, who, "GET", path=PRIVATE)[0] == 200
    world.session = "the page"
    still[0] = NOW
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    old = [f for f in fetches(world, who) if f[1] == session_cookie.session_id("an old app")]
    assert [f[3:] for f in old] == [(NOW, False, NOW)]
    still[0] = NOW + timedelta(days=31)
    assert call(world, who, "GET", path=PRIVATE, headers=(READS,))[0] == 200
    assert wait(world, who)["state"] == "ready"

def test_a_fetch_that_crosses_a_write_is_answered_and_counted_as_the_envelope_it_gets(world, still, monkeypatch):
    """Another tab stores the first envelope of the new format between the route's first read and the record: the
    fetch is answered as the envelope then stands, refused to a client that cannot read it, and not counted."""
    who = person(world, waited=False)
    real = hybrid_keys.record_fetch

    def crossing(db, user_id, *args):
        stored(world, who, ENVELOPE_V2)
        return real(db, user_id, *args)
    monkeypatch.setattr(hybrid_keys, "record_fetch", crossing)
    status, _h, answer = call(world, who, "GET", path=PRIVATE)
    assert (status, answer) == refusal("zk-envelope-client-too-old")
    assert fetches(world, who)[0][4:] == (False, None)


# ------------------------------------------------------------------- beside an account deleted meanwhile

def test_a_statement_for_an_account_deleted_meanwhile_is_account_gone(world, owner, still):
    who, _public = owner(ENVELOPE)
    issued, _server = _challenge(world, who)
    with world.factory() as db:
        db.query(m.User).filter(m.User.id == who).delete()
        db.commit()
    with world.factory() as db:
        with pytest.raises(hybrid_keys.HybridKeyRefusal) as refused:
            hybrid_keys.consume_account_challenge(db, who, issued["challenge_id"], 0x08, NOW)
    assert refused.value.reason == hybrid_keys.WIRE_REASONS["account-gone"]


def test_a_write_for_an_account_deleted_after_its_challenge_is_spent_is_account_gone(world, owner, still,
                                                                                     monkeypatch):
    from app.api import ecc_router
    who, public = owner(ENVELOPE)
    real = ecc_router._unseal_pop_challenge_key

    def gone(*args):
        with world.factory() as db:
            db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == who).delete()
            db.query(m.User).filter(m.User.id == who).delete()
            db.commit()
        return real(*args)
    monkeypatch.setattr(ecc_router, "_unseal_pop_challenge_key", gone)
    status, _h, answer = replace(world, who, public, ENVELOPE_V1_NEXT, headers=(READS,), replaces=_sha(ENVELOPE))
    assert (status, answer) == refusal("account-gone")


def test_a_registration_whose_wait_for_the_account_row_ran_out_is_busy(world, still, registering, monkeypatch):
    from sqlalchemy.exc import OperationalError

    class Held(Exception):
        pgcode = "55P03"

    def held(*args):
        raise OperationalError("SELECT ... FOR NO KEY UPDATE", {}, Held())
    monkeypatch.setattr(hybrid_keys, "register_first_envelope", held)
    who = person(world, pair=False, waited=False)
    status, headers, answer = registering(who, ENVELOPE)
    assert status == 503 and answer["reason"] == api.BUSY_REASON and "retry-after" in headers
