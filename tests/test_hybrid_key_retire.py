"""An envelope write that retires keys by name (PUT /ecc/keys/private, the retire form, operation 0x0A), offline,
through the whole application: its shape before anything is spent, the account challenge, the identity proof, the
checks under the locks in the contract's order, the rows sealed to a key retired (kept or deleted) and the keys
retired by an UPDATE; and every 0x0A reference vector through the server's own steps.

What only PostgreSQL shows (the locks, every table before and after) is in tests/test_hybrid_key_routes_pg.py.
"""
import json
import sys
import types
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from test_hybrid_key_routes import (ENVELOPE, KEY_A, KEY_B, KEY_C, PRIVATE, SEEDS, _sha, call,  # noqa: F401
                                    component, owner, refusal, replace, stored_envelope, world)
from test_hybrid_key_wait import (READS, _challenge, _header, _mac, account_challenges, proof_refusal,  # noqa: F401
                                  still)

from app.core import models as m  # noqa: E402
from app.services import hybrid_keys, kept_rows, signed_bodies, zk_key_proof  # noqa: E402

pytestmark = pytest.mark.unit

SEEDS_NEXT = '{"v":2,"envelope":"the seeds the kit holds"}'
V1, V2 = "1e000000-0000-4000-8000-000000000001", "2e000000-0000-4000-8000-000000000002"


def body(envelope=SEEDS_NEXT, replaces=None, keeps=(), retires=(), lost=(), gives_up=None) -> bytes:
    return signed_bodies.compact({"encrypted_private_key": envelope, "replaces": replaces,
                                  "keeps": [str(k) for k in keeps], "retires": [str(k) for k in retires],
                                  "lost_vaults": list(lost), "gives_up": None if gives_up is None else str(gives_up)})


def retire(w, who, public, sent: bytes, *, mac=None, issued=None, header=None, op=0x0A, headers=()):
    """PUT /ecc/keys/private with ``sent``, proved under 0x0A from a fresh challenge of the retirement."""
    server = None
    if issued is None and header is None:
        issued, server = _challenge(w, who, "envelope_retire")
    if header is None:
        mac = mac if mac is not None else _mac(issued, server, who, public, sent, op=op)
        header = _header(issued["challenge_id"], mac)
    return call(w, who, "PUT", sent, path=PRIVATE, headers=(("X-ZK-Key-Proof", header), READS, *headers))


@pytest.fixture
def loss(monkeypatch):
    """The loss read's function under the locks (key_loss.lost_vaults) stood in for, with what giving up the key in
    use loses; and each time it, or the look before the locks (key_loss.look_ahead, run as it is), was asked."""
    from app.services import key_loss
    found = SimpleNamespace(vaults=[], asked=[], order=[])
    looked = key_loss.look_ahead

    def lost_vaults(db, user_id):
        found.asked.append(user_id)
        found.order.append("under the locks")
        return found.vaults

    def look_ahead(db, user_id):
        found.order.append("before the locks")
        return looked(db, user_id)
    monkeypatch.setattr(key_loss, "lost_vaults", lost_vaults)
    monkeypatch.setattr(key_loss, "look_ahead", look_ahead)
    return found


def keys(w, who):
    with w.factory() as db:
        return {str(r.id): (r.status, r.retired_at is not None) for r in db.query(m.UserKeyComponent)
                .filter(m.UserKeyComponent.user_id == who)}


def recorded(w, who) -> list:
    """The account's audit rows that the write's own transaction wrote, as (action, details), by action. The rows
    the route writes after it (a failed proof's) go through log_action and are in ``w.audits``."""
    with w.factory() as db:
        return sorted((row.action, row.details) for row in db.query(m.AuditLog).filter(
            m.AuditLog.resource_id == str(who)))


RETIRED, PASSPHRASE = hybrid_keys.RETIRED_ACTION, hybrid_keys.PASSPHRASE_CHANGED_ACTION


def a_person(w, owner, *, stored=SEEDS, waiting=True):
    """A person with a key in use and, unless asked otherwise, a waiting one."""
    who, public = owner(stored)
    in_use = component(w, who, KEY_A, generation=1)
    pending = component(w, who, KEY_B, status="pending-pop", generation=2) if waiting else None
    return who, public, in_use, pending


# ------------------------------------------------------------------------------------------------ what it does

def test_a_restore_retires_a_waiting_key_by_name_and_keeps_the_key_in_use(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
    status, _h, answer = retire(world, who, public, sent)
    assert (status, answer) == (200, {"ok": True, "message": "Encryption key saved.",
                                      "envelope_sha256": _sha(SEEDS_NEXT), "retired": [str(pending)]})
    assert stored_envelope(world, who) == SEEDS_NEXT
    assert keys(world, who) == {str(in_use): ("active", False), str(pending): ("retired", True)}
    # Retiring a waiting key loses nothing, so the loss is never asked for, before the locks or under them.
    assert loss.order == [] and account_challenges(world, who) == 0
    # The write's audit rows are in its own commit: the keys removed, and the passphrase change every envelope write
    # is recorded as. Nothing is written after it.
    assert recorded(world, who) == [
        (RETIRED, {"retired": [str(pending)], "gave_up": None, "vaults_lost": 0, "rows_kept": 0, "rows_deleted": 0}),
        (PASSPHRASE, None)]
    assert world.audits == []


def test_giving_up_the_key_in_use_takes_the_loss_it_was_shown(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    loss.vaults = [{"vault_id": V1, "generations": [2, 3]}, {"vault_id": V2, "epochs": [1]}]
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=loss.vaults)
    status, _h, answer = retire(world, who, public, sent)
    assert status == 200 and answer["retired"] == [str(in_use)]
    assert keys(world, who) == {str(in_use): ("retired", True), str(pending): ("pending-pop", False)}
    assert loss.asked == [who] and loss.order == ["before the locks", "under the locks"]
    assert recorded(world, who)[0] == (RETIRED, {"retired": [str(in_use)], "gave_up": str(in_use), "vaults_lost": 2,
                                                 "rows_kept": 0, "rows_deleted": 0})


def test_giving_up_with_no_place_free_to_look_ahead_is_busy_and_spends_nothing(world, owner, still, loss,
                                                                                monkeypatch):
    """The look before the locks takes one of the loss reads' places: with none free the write is busy, with the
    time to wait, before its challenge is spent or anything is written; retiring only a waiting key looks at
    nothing, so it is never turned away."""
    from app.core import hash_slots
    from app.services import key_loss

    def no_place(db, user_id):
        loss.order.append("before the locks")
        raise hash_slots.Busy("no place")
    monkeypatch.setattr(key_loss, "look_ahead", no_place)
    who, public, in_use, pending = a_person(world, owner)
    loss.vaults = [{"vault_id": V1, "epochs": [1]}]
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=loss.vaults)
    status, headers, answer = retire(world, who, public, sent)
    assert (status, answer["reason"], headers.get("retry-after")) == (503, "busy", "5")
    assert loss.order == ["before the locks"] and account_challenges(world, who) == 1
    assert keys(world, who) == {str(in_use): ("active", False), str(pending): ("pending-pop", False)}
    assert stored_envelope(world, who) == SEEDS and world.audits == []
    other, other_public, kept, waiting = a_person(world, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[kept], retires=[waiting])
    assert retire(world, other, other_public, sent)[0] == 200


def test_a_restore_with_nothing_stored_names_null_and_gives_up_the_key_in_use(world, owner, still, loss):
    who, public, in_use, _pending = a_person(world, owner, stored=None, waiting=False)
    status, _h, answer = retire(world, who, public, body(retires=[in_use], gives_up=in_use))
    assert status == 200 and answer["retired"] == [str(in_use)] and stored_envelope(world, who) == SEEDS_NEXT


# ----------------------------------------------------------------------------- the checks under the locks

def _refused(world, who, public, sent, reason, before):
    assert retire(world, who, public, sent)[::2] == refusal(reason), reason
    assert stored_envelope(world, who) == before[0] and keys(world, who) == before[1], reason
    assert account_challenges(world, who) == 0, "the challenge is spent whatever follows"
    assert world.audits == [] and recorded(world, who) == []


def test_each_check_under_the_locks_refuses_and_writes_nothing(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    other, _p = owner(SEEDS)
    theirs = component(world, other, KEY_C)
    retired = component(world, who, KEY_C, status="retired", generation=3)
    before = (SEEDS, keys(world, who))
    loss.vaults = [{"vault_id": V1, "generations": [2, 3]}]
    sha = _sha(SEEDS)
    cases = [
        ("envelope-changed", body(replaces=_sha("another"), keeps=[in_use], retires=[pending])),
        ("envelope-changed", body(replaces=None, keeps=[in_use], retires=[pending])),
        ("gives-up-not-in-use", body(replaces=sha, keeps=[in_use], retires=[pending], gives_up=pending)),
        ("gives-up-not-in-use", body(replaces=sha, keeps=[in_use, pending], retires=[retired], gives_up=retired)),
        ("gives-up-not-in-use", body(replaces=sha, keeps=[in_use, pending], retires=[theirs], gives_up=theirs)),
        ("key-in-use", body(replaces=sha, keeps=[pending], retires=[in_use])),
        ("key-in-use", body(replaces=sha, keeps=[in_use, pending], retires=[retired])),
        ("key-in-use", body(replaces=sha, keeps=[in_use, pending], retires=[theirs])),
        ("components-not-kept", body(replaces=sha, keeps=[], retires=[pending])),
        ("loss-confirmation-required", body(replaces=sha, keeps=[pending], retires=[in_use], gives_up=in_use)),
        ("loss-list-differs", body(replaces=sha, keeps=[pending], retires=[in_use], gives_up=in_use,
                                   lost=[{"vault_id": V1, "generations": [2]}])),
        ("loss-list-differs", body(replaces=sha, keeps=[pending], retires=[in_use], gives_up=in_use,
                                   lost=[{"vault_id": V1, "generations": [2, 3, 4]}])),
        ("loss-list-differs", body(replaces=sha, keeps=[pending], retires=[in_use], gives_up=in_use,
                                   lost=[{"vault_id": V1, "epochs": [2, 3]}])),
        ("loss-list-differs", body(replaces=sha, keeps=[pending], retires=[in_use], gives_up=in_use,
                                   lost=[{"vault_id": V1, "generations": [2, 3]}, {"vault_id": V2, "epochs": [1]}])),
        ("loss-list-differs", body(replaces=sha, keeps=[in_use], retires=[pending],
                                   lost=[{"vault_id": V1, "generations": [2, 3]}])),
    ]
    for reason, sent in cases:
        _refused(world, who, public, sent, reason, before)


def test_an_envelope_of_the_older_form_keeps_no_key(world, owner, still, loss):
    """Only an envelope of the newer form holds a key's seed: an older one that says it keeps the key in use is
    refused, though every key is named; the same envelope keeping nothing and giving the key up is taken."""
    older_next = '{"v":1,"kdf":"x","sealed":"restored"}'
    who, public, in_use, pending = a_person(world, owner, stored=ENVELOPE)
    sent = body(envelope=older_next, replaces=_sha(ENVELOPE), keeps=[in_use], retires=[pending])
    _refused(world, who, public, sent, "components-not-kept", (ENVELOPE, keys(world, who)))
    sent = body(envelope=older_next, replaces=_sha(ENVELOPE), retires=[pending, in_use], gives_up=in_use)
    assert retire(world, who, public, sent)[0] == 200 and stored_envelope(world, who) == older_next


def test_an_older_form_over_a_newer_envelope_is_refused_after_its_hash(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    before = (SEEDS, keys(world, who))
    _refused(world, who, public, body(envelope=ENVELOPE, replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]),
             "envelope-form-older", before)
    _refused(world, who, public, body(envelope=ENVELOPE, replaces=_sha("x"), keeps=[in_use], retires=[pending]),
             "envelope-changed", before)


def test_a_hash_named_while_nothing_is_stored_is_envelope_changed(world, owner, still, loss):
    who, public, in_use, _pending = a_person(world, owner, stored=None, waiting=False)
    _refused(world, who, public, body(replaces=_sha(SEEDS), retires=[in_use], gives_up=in_use),
             "envelope-changed", (None, keys(world, who)))


def test_where_two_checks_fail_the_earlier_one_answers(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    before = (SEEDS, keys(world, who))
    loss.vaults = [{"vault_id": V1, "epochs": [1]}]
    # A changed envelope before a key given up that is not in use, before a key in use retired, before a key left
    # out, before the loss.
    _refused(world, who, public, body(replaces=_sha("x"), retires=[pending], gives_up=pending), "envelope-changed",
             before)
    _refused(world, who, public, body(replaces=_sha(SEEDS), retires=[pending, in_use], gives_up=pending),
             "gives-up-not-in-use", before)
    _refused(world, who, public, body(replaces=_sha(SEEDS), retires=[in_use]), "key-in-use", before)
    _refused(world, who, public, body(replaces=_sha(SEEDS), retires=[in_use], gives_up=in_use),
             "components-not-kept", before)
    assert loss.asked == [], "the loss is asked for only once every earlier check passed"


# ------------------------------------------------------------------------------------ its shape, before anything

def test_a_retiring_write_with_a_pop_or_without_its_proof_spends_nothing(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
    assert call(world, who, "PUT", sent, path=PRIVATE, headers=(READS,))[::2] == refusal("retires-needs-retire-proof")
    with_pop = dict(json.loads(sent), pop={"challenge_id": str(uuid.uuid4()), "mac": "bWFj"})
    issued, server = _challenge(world, who, "envelope_retire")
    header = _header(issued["challenge_id"], _mac(issued, server, who, public, sent, op=0x0A))
    assert call(world, who, "PUT", with_pop, path=PRIVATE, headers=(("X-ZK-Key-Proof", header), READS))[::2] == \
        refusal("retires-needs-retire-proof")
    assert account_challenges(world, who) == 1 and keys(world, who)[str(pending)][0] == "pending-pop"


def test_a_proof_of_0x0a_on_a_write_that_retires_nothing_is_refused(world, owner, still, loss):
    who, public, in_use, _pending = a_person(world, owner)
    from test_hybrid_key_routes import _b64
    header = _header(str(uuid.uuid4()), b"m" * 32)
    for retires in (None, []):
        sent = {"encrypted_private_key": SEEDS_NEXT, "replaces": _sha(SEEDS), "keeps": [str(in_use)],
                "pop": {"challenge_id": str(uuid.uuid4()), "mac": _b64(b"m" * 32)}}
        if retires is not None:
            sent["retires"] = retires
        assert call(world, who, "PUT", sent, path=PRIVATE, headers=(("X-ZK-Key-Proof", header), READS))[::2] == \
            refusal("retire-proof-without-retires")
    # Without a pop, the replace form's own first answer comes first.
    status, _h, answer = call(world, who, "PUT", {"encrypted_private_key": SEEDS_NEXT, "retires": []}, path=PRIVATE,
                              headers=(("X-ZK-Key-Proof", header), READS))
    assert (status, answer["detail"]) == (400, "pop.challenge_id and pop.mac are required")


@pytest.mark.parametrize("spoil", [
    lambda v: {**v, "lost_vaults": [V1]},
    lambda v: {**v, "lost_vaults": [{"vault_id": V1, "epochs": [1], "generations": [1]}]},
    lambda v: {**v, "lost_vaults": [{"vault_id": V1, "generations": [3, 2]}]},
    lambda v: {**v, "replaces": v["replaces"].upper()},
    lambda v: {**v, "keeps": ["not a uuid"]},
    lambda v: {k: x for k, x in v.items() if k != "gives_up"},
    lambda v: {**v, "gives_up": "null"},
    lambda v: dict(reversed(list(v.items()))),
], ids=["ids alone", "both kinds", "out of order", "hash in capitals", "a key that is no uuid", "five keys",
        "the string null", "keys in another order"])
def test_a_body_that_is_not_the_signed_form_is_malformed_and_spends_nothing(world, owner, still, loss, spoil):
    who, public, in_use, pending = a_person(world, owner)
    sent = signed_bodies.compact(spoil(json.loads(body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))))
    status, _h, answer = retire(world, who, public, sent)
    assert (status, answer["reason"]) == (400, "zk-key-proof-malformed")
    assert account_challenges(world, who) == 1 and keys(world, who)[str(pending)][0] == "pending-pop"


def test_a_body_with_spaces_is_malformed(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    sent = json.dumps(json.loads(body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))).encode()
    assert retire(world, who, public, sent)[0] == 400 and account_challenges(world, who) == 1


def test_a_key_both_kept_and_retired_is_malformed_before_the_challenge_and_the_locks(world, owner, still, loss,
                                                                                    monkeypatch):
    who, public, in_use, pending = a_person(world, owner)
    locked = []
    monkeypatch.setattr(kept_rows, "lock_for_giving_up", lambda *a: locked.append(a))
    for sent in (body(replaces=_sha(SEEDS), keeps=[in_use, pending], retires=[pending]),
                 body(replaces=_sha(SEEDS), keeps=[pending, in_use], retires=[in_use], gives_up=in_use)):
        status, _h, answer = retire(world, who, public, sent)
        assert (status, answer["reason"]) == (400, "zk-key-proof-malformed")
    assert account_challenges(world, who) == 2 and locked == [] and recorded(world, who) == []
    assert keys(world, who) == {str(in_use): ("active", False), str(pending): ("pending-pop", False)}


def test_a_key_given_up_that_it_does_not_retire_is_refused_before_the_challenge(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending], gives_up=in_use)
    assert retire(world, who, public, sent)[::2] == refusal("gives-up-not-retired")
    assert account_challenges(world, who) == 1


def test_the_replace_form_still_answers_a_field_of_the_wrong_shape_as_a_field_error(world, owner, still):
    who, public = owner(SEEDS)
    status, _h, answer = replace(world, who, public, SEEDS_NEXT, replaces=_sha(SEEDS).upper())
    assert status == 422 and [e["loc"] for e in answer["detail"]] == [["body", "replaces"]]
    status, _h, answer = replace(world, who, public, SEEDS_NEXT, replaces=_sha(SEEDS), keeps=["not a uuid"])
    assert status == 422 and [e["loc"] for e in answer["detail"]] == [["body", "keeps", 0]]
    assert stored_envelope(world, who) == SEEDS


def test_an_envelope_too_large_or_in_another_spelling_is_refused_before_the_challenge(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    for envelope, detail in (('{"v":2,"x":"' + "a" * 16400 + '"}', "encrypted_private_key is too large"),
                             ('{ "v":2,"x":1}', "encrypted_private_key is malformed")):
        sent = body(envelope=envelope, replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
        status, _h, answer = retire(world, who, public, sent)
        assert (status, answer["detail"]) == (400, detail)
    assert account_challenges(world, who) == 2


# ------------------------------------------------------------------------------------------------- the proof

def test_a_failed_proof_spends_the_challenge_and_changes_nothing(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
    failed = proof_refusal("zk-key-proof-failed", hybrid_keys.ACCOUNT_PROOF_FAILED)
    # The MAC under 0x08's byte, over other bytes, and from a challenge of 0x08.
    assert retire(world, who, public, sent, op=0x08)[::2] == failed
    issued, server = _challenge(world, who, "envelope_retire")
    other = body(replaces=_sha(SEEDS), keeps=[in_use, pending], retires=[pending])
    assert retire(world, who, public, sent, issued=issued, mac=_mac(issued, server, who, public, other, op=0x0A)
                  )[::2] == failed
    assert account_challenges(world, who) == 0
    # A challenge of another operation is the same refusal, and stays for the request it was issued for.
    issued, server = _challenge(world, who, "account_statement")
    assert retire(world, who, public, sent, issued=issued, mac=_mac(issued, server, who, public, sent, op=0x0A)
                  )[::2] == failed
    assert account_challenges(world, who) == 1 and keys(world, who)[str(pending)][0] == "pending-pop"
    assert stored_envelope(world, who) == SEEDS and recorded(world, who) == []
    # Each failed proof is recorded as the replace form records one, with its reason and never the proof.
    assert [(a["action"], a["status"], a["details"]) for a in world.audits] == [
        ("zk_key_update_pop_failed", "failure", {"reason": why}) for why in ("bad_proof", "bad_proof",
                                                                              "no_live_challenge")]


def test_a_challenge_past_its_time_is_refused(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    issued, server = _challenge(world, who, "envelope_retire")
    still[0] = still[0] + timedelta(seconds=300)
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
    assert retire(world, who, public, sent, issued=issued, mac=_mac(issued, server, who, public, sent, op=0x0A)
                  )[::2] == proof_refusal("zk-key-proof-failed", hybrid_keys.ACCOUNT_PROOF_FAILED)
    assert keys(world, who)[str(pending)][0] == "pending-pop"
    assert [a["details"] for a in world.audits] == [{"reason": "expired"}]


# ------------------------------------------------------------------------------------- reruns and the busy answer

def _deadlock():
    from sqlalchemy.exc import OperationalError
    return OperationalError("SELECT 1", {}, SimpleNamespace(pgcode="40P01"))


def test_a_deadlock_reruns_the_whole_write_and_writes_its_audit_rows_once(world, owner, still, loss, monkeypatch):
    who, public, in_use, pending = a_person(world, owner)
    real, tries = kept_rows.give_up, []

    def deadlocks_once(db, *args, **kwargs):
        tries.append(1)
        answer = real(db, *args, **kwargs)
        if len(tries) == 1:
            raise _deadlock()
        return answer
    monkeypatch.setattr(kept_rows, "give_up", deadlocks_once)
    status, _h, answer = retire(world, who, public, body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))
    assert status == 200 and answer["retired"] == [str(pending)] and len(tries) == 2
    assert [action for action, _d in recorded(world, who)] == [RETIRED, PASSPHRASE]


def test_a_deadlock_after_the_audit_rows_are_added_drops_them_with_the_rest(world, owner, still, loss, monkeypatch):
    """The rows are added before the commit: a deadlock then rolls them back with the change, and the rerun writes
    them once."""
    who, public, in_use, pending = a_person(world, owner)
    real, tries = hybrid_keys.record_retirement, []

    def deadlocks_once(db, *args, **kwargs):
        tries.append(1)
        real(db, *args, **kwargs)
        if len(tries) == 1:
            raise _deadlock()
    monkeypatch.setattr(hybrid_keys, "record_retirement", deadlocks_once)
    status, _h, answer = retire(world, who, public, body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))
    assert status == 200 and len(tries) == 2
    assert [action for action, _d in recorded(world, who)] == [RETIRED, PASSPHRASE]


def test_a_deadlock_while_the_audit_rows_are_added_reruns_the_write_and_is_not_busy(world, owner, still, loss,
                                                                                   monkeypatch):
    """A deadlock is not a row that cannot be written: the whole write runs again, and writes each row once."""
    from app.services import audit_logger
    who, public, in_use, pending = a_person(world, owner)
    real, tries = audit_logger.AuditLogger.build_row, []

    def build_row(self, **row):
        if row.get("action") == RETIRED:
            tries.append(1)
            if len(tries) == 1:
                raise _deadlock()
        return real(self, **row)
    monkeypatch.setattr(audit_logger.AuditLogger, "build_row", build_row)
    status, _h, answer = retire(world, who, public, body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))
    assert status == 200 and len(tries) == 2
    assert [action for action, _d in recorded(world, who)] == [RETIRED, PASSPHRASE]


def _no_row(monkeypatch, how):
    """The audit row of the retirement made impossible to write: built with an error, or built without its action, so
    that the database refuses it."""
    from app.services import audit_logger
    real = audit_logger.AuditLogger.build_row

    def build_row(self, **row):
        if row.get("action") != RETIRED:
            return real(self, **row)
        if how == "not built":
            raise RuntimeError("the audit row could not be built")
        made = real(self, **row)
        made.action = None
        return made
    monkeypatch.setattr(audit_logger.AuditLogger, "build_row", build_row)


@pytest.mark.parametrize("how", ["not built", "refused by the database"])
def test_a_retirement_whose_audit_row_cannot_be_written_retires_nothing_and_is_busy(world, owner, still, loss,
                                                                                     monkeypatch, how):
    who, public, in_use, pending = a_person(world, owner)
    _no_row(monkeypatch, how)
    loss.vaults = [{"vault_id": V1, "epochs": [1]}]
    sent = body(replaces=_sha(SEEDS), keeps=[pending], retires=[in_use], gives_up=in_use, lost=loss.vaults)
    status, headers, answer = retire(world, who, public, sent)
    assert (status, answer["reason"], headers.get("retry-after")) == (503, "busy", "5")
    assert keys(world, who) == {str(in_use): ("active", False), str(pending): ("pending-pop", False)}
    assert stored_envelope(world, who) == SEEDS and recorded(world, who) == [] and world.audits == []


def test_a_set_of_vaults_that_keeps_growing_under_the_locks_answers_busy(world, owner, still, loss, monkeypatch):
    who, public, in_use, pending = a_person(world, owner)
    grew = []

    def always_grows(db, user_id, component_ids):
        grew.append(1)
        db.rollback()
        raise kept_rows.VaultSetGrew()
    monkeypatch.setattr(kept_rows, "lock_for_giving_up", always_grows)
    status, headers, answer = retire(world, who, public,
                                     body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))
    assert (status, answer["reason"], headers.get("retry-after")) == (503, "busy", "5")
    assert len(grew) == hybrid_keys.RETIRE_LOCK_TRIES and keys(world, who)[str(pending)][0] == "pending-pop"


def test_a_set_of_vaults_that_grew_once_is_locked_again_and_the_write_goes_on(world, owner, still, loss, monkeypatch):
    who, public, in_use, pending = a_person(world, owner)
    real, grew = kept_rows.lock_for_giving_up, []

    def grows_once(db, user_id, component_ids):
        grew.append(1)
        if len(grew) == 1:
            db.rollback()
            raise kept_rows.VaultSetGrew()
        return real(db, user_id, component_ids)
    monkeypatch.setattr(kept_rows, "lock_for_giving_up", grows_once)
    status, _h, answer = retire(world, who, public, body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]))
    assert status == 200 and len(grew) == 2


def test_the_write_that_retires_asks_the_second_factor_before_its_budget_and_its_challenge(world, owner, still,
                                                                                          loss, monkeypatch):
    """The retire form is the envelope write: its second factor is asked before its rate budget is charged and before
    its challenge is spent, and once passed the write is charged to the envelope write's own budget."""
    import app.api.api_server as api
    from fastapi import HTTPException
    who, public, in_use, pending = a_person(world, owner)
    issued, server = _challenge(world, who, "envelope_retire")
    sent = body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending])
    header = _header(issued["challenge_id"], _mac(issued, server, who, public, sent, op=0x0A))
    asked = []

    def step_up(_db, _user, _request, action):
        asked.append(action)
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": action})
    monkeypatch.setattr(api, "_enforce_step_up", step_up)
    world.limits.clear()
    assert retire(world, who, public, sent, header=header)[0] == 403
    assert asked == ["account.encryption_key.replace"] and world.limits == []
    assert account_challenges(world, who) == 1 and stored_envelope(world, who) == SEEDS
    assert keys(world, who)[str(pending)][0] == "pending-pop"
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    assert retire(world, who, public, sent, header=header)[0] == 200
    assert [prefix for prefix, _limit, _window in world.limits] == ["ecc:key_update"]


def test_a_temporary_sign_in_is_refused_before_anything(world, owner, still, loss):
    who, public, in_use, pending = a_person(world, owner)
    world.temp = True
    status, _h, _answer = retire(world, who, public, body(replaces=_sha(SEEDS), keeps=[in_use], retires=[pending]),
                                 header=_header(str(uuid.uuid4()), b"m" * 32))
    assert status == 403 and world.limits == []


# -------------------------------------------------------------------------------- every 0x0A reference vector

def _vector_parts():
    from test_pq_registration_vectors import ENVELOPE_CASES, ENVELOPE_REFUSALS
    cases = {c["name"]: c for c in ENVELOPE_CASES}
    out = [(c["name"], c, c, "accepted") for c in ENVELOPE_CASES]
    out += [(r["name"], r, cases[r["case"]], r["answer"]) for r in ENVELOPE_REFUSALS]
    return out


VECTOR_PARTS = _vector_parts()


def _at(seconds: int) -> datetime:
    """A vector's time (seconds since the epoch, UTC) as the account table holds it."""
    return datetime.fromtimestamp(seconds, timezone.utc).replace(tzinfo=None)


def _scalar(value) -> int:
    from test_pq_registration_vectors import _bytes
    return int(_bytes(value).hex(), 16)


def _server_pem(value) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.derive_private_key(_scalar(value), ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def _public_pem(value) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.derive_private_key(_scalar(value), ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# The route's answer for each of the reference's: the same name, or the one refusal the route gives a proof that
# fails (no challenge, another operation's, a MAC that fails are one answer, as the contract says).
ROUTE_ANSWER = {"malformed": "zk-key-proof-malformed", "no-challenge": "zk-key-proof-failed",
                "other-operation": "zk-key-proof-failed", "proof-failed": "zk-key-proof-failed"}


def _a_user(db, user_id: uuid.UUID) -> None:
    if db.get(m.User, user_id) is None:
        db.add(m.User(id=user_id, username="u" + uuid.uuid4().hex[:8], password_hash="x", role=m.RoleEnum.USER,
                      is_active=True))
        db.flush()


def _through_the_server(world, entry, base) -> str:
    """The vector through the server's own steps, in the route's order: the header, the body read as signed, the
    challenge spent (a row of the account table made from the vector's challenge), the identity proof, and the
    decision with the vector's stored hash, the caller's keys and the loss."""
    from test_pq_registration_vectors import _bytes
    from app.api.hybrid_key_routes import _identity_mac
    from app.core.security import encrypt_secret
    challenge, account = entry.get("challenge", base["challenge"]), entry.get("account", base["account"])
    raw = _bytes(entry.get("body", base["body"]))
    stored = entry.get("stored_envelope_sha256", base["stored_envelope_sha256"])
    request = SimpleNamespace(headers={zk_key_proof.HEADER_NAME: ".".join(entry["header"])})
    person = uuid.UUID(account["person_id"])
    try:
        mac = _identity_mac(request, None, hybrid_keys.ACCOUNT_PROOF_REQUIRED)
        value = hybrid_keys.read_retire_body(raw)
        with world.factory() as db:
            _a_user(db, person)
            _a_user(db, uuid.UUID(challenge["person_id"]))
            db.query(m.ZkAccountChallenge).delete()
            db.add(m.ZkAccountChallenge(
                id=uuid.UUID(challenge["challenge_id"]), user_id=uuid.UUID(challenge["person_id"]),
                op=int(challenge["op"], 16), server_private_key_sealed=encrypt_secret(_server_pem(
                    challenge["server_scalar"])), nonce=challenge["nonce_b64"],
                expires_at=_at(challenge["expiry"]),
                created_at=_at(challenge["expiry"] - 300)))
            db.commit()
            captured = hybrid_keys.consume_account_challenge(
                db, person, entry["header"][1], hybrid_keys.OP_ENVELOPE_RETIRE, _at(base["now"]))
            hybrid_keys.check_identity(captured, person, _public_pem(account["identity_scalar"]), raw, mac)
        components = {c["component_id"]: c["status"] for c in account["components"]}
        loss = entry.get("loss", base["loss"])
        hybrid_keys.retire_decision(value, stored and _bytes(stored).hex(), False, components, lambda: loss)
    except zk_key_proof.KeyProofRefusal as refused:
        return refused.reason
    except hybrid_keys.HybridKeyRefusal as refused:
        return refused.reason
    return "accepted"


@pytest.mark.parametrize("name,entry,base,answer", VECTOR_PARTS, ids=[p[0] for p in VECTOR_PARTS])
def test_every_0x0a_vector_is_answered_by_the_server_as_the_reference_answers_it(world, name, entry, base, answer):
    got = _through_the_server(world, entry, base)
    if answer == "malformed" and "giving up a key it does not retire" in name:
        # The reference answers it malformed; the route answers it with its own code (the contract's example).
        assert got == "gives-up-not-retired"
    else:
        assert got == ROUTE_ANSWER.get(answer, answer), name


def test_the_vectors_cover_every_answer_of_the_locked_order():
    import pq_registration_reference as pr
    answers = {answer for _n, _e, _b, answer in VECTOR_PARTS}
    assert set(pr.ENVELOPE_RETIRE_LOCKED_ORDER) <= answers and "accepted" in answers
    assert len(VECTOR_PARTS) == 3 + 46
