"""An encrypted note sent to somebody in the vault (app/core/note_copies.py), offline: what the server takes from the
sender's browser and what it refuses, whose keys it hands out, and what becomes of the copy at the person who got it.
That a copy opens for that person alone is in tests/test_note_copies_js.py; who may send to whom, for this route among
all others, in tests/test_contacts_reach.py."""
import ast
import base64
import threading
import uuid
from pathlib import Path

import pytest

import _sealed_notes as sn
from test_hybrid_key_routes import world  # noqa: F401  (a fixture)
from test_notes_encrypted import actions, ask, digest, encrypted, has_key, person, readable, reason, row, w  # noqa: F401

from app.api import api_server as api
from app.core import models as m
from app.core import contacts, live_session, note_copies, note_encryption_marker, note_migrations, rate_limiter
from app.core import note_encryption as ne

pytestmark = pytest.mark.unit

TREES = {path.name: ast.parse(path.read_text(encoding="utf-8"))
         for path in sorted((Path(__file__).resolve().parents[1] / "app").rglob("*.py"))}


@pytest.fixture
def town(w, monkeypatch):  # noqa: F811
    """Ann keeps her notes to herself; Ben has an encryption key and has chosen nothing; Cy has no key."""
    w.told, w.asked, w.counted = [], [], True
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, title, **more: w.told.append((ids, kind, title, more)))

    def limiter(identifier, limit, window, prefix="rate_limit", fail_open=True, **_more):
        if prefix == "note_public_keys":
            w.asked.append((identifier, limit, window))
            if w.counted is None:
                if fail_open:
                    return True, limit, 0
                raise rate_limiter.RateLimiterUnavailable("nobody counts")
            return w.counted, 0, 30
        return True, limit, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", limiter)

    async def signed_in(_authorization):                # asked before a long body is read
        return live_session.LIVE
    monkeypatch.setattr(live_session, "caller_state", signed_in)
    w.ann, w.ben, w.cy = person(w, name="ann"), person(w, name="ben"), person(w, name="cy", pair=False)
    w.keys = {}
    for who in (w.ann, w.ben):
        public, w.keys[who] = sn.account_key()
        has_key(w, who, public)
    assert ask(w, w.ann, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    w.note = encrypted(w, w.ann, **sn.sealed(key_sha384=w.keys[w.ann]))
    w.audits.clear()
    return w


def copy_for(t, who, **more):
    return sn.copy(t.keys[who], t.keys[t.ann], **more)


def send(t, copy=None, note=None, who=None, by=None):
    body = {"recipient_user_id": str(who or t.ben), **({"copy": copy} if copy else {})}
    return ask(t, by or t.ann, "POST", f"/notes/{note or t.note}/send", **body)


def sent(t, **more):
    """A copy that was sent to Ben: (its id, what the page sent)."""
    copy = copy_for(t, t.ben, **more)
    assert send(t, copy) == (200, {"ok": True})
    return copy["id"], copy


def held_by(t, who):
    with t.factory() as db:
        return db.query(m.Note).filter_by(owner_id=who).count()


# --------------------------------------------------------------------------------------------- sending

def test_a_copy_is_a_note_of_its_own_under_sent_to_me(town):
    """Mutations: the copy kept readable, added to the person's own notes, or without who sent it: caught."""
    before = row(town, town.note)
    one, copy = sent(town)
    (note,) = ask(town, town.ben, "GET", "/notes/received")[1]["notes"]
    assert (note["id"], note["encrypted"], note["adopted"], note["revision"], note["sealed"]) == (
        one, True, False, 1, copy["sealed"])
    assert (note["title"], note["body"]) == (ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY)
    assert (note["sent_from"], note["sent_from_user_id"]) == ("ann", str(town.ann))
    assert ask(town, town.ben, "GET", "/notes")[1]["notes"] == []
    assert row(town, town.note) == before and ne.is_copy(row(town, one)["key"])
    assert not ne.is_copy(before["key"]) and not ne.is_copy(None)


def test_who_gets_it_is_told_that_it_came_and_the_record_names_no_word_of_it(town):
    """The same notice and the same record as for a readable note, word for word."""
    sent(town)
    (told,), (kept,) = town.told, [a for a in town.audits if a["action"] == "note_send"]
    town.told.clear(), town.audits.clear()
    assert ask(town, town.ann, "PUT", "/notes/encryption-choice", choice="later")[0] == 200
    plain = readable(town, town.ann, title="secret plan", body="a word of it")
    assert send(town, note=plain) == (200, {"ok": True})
    assert town.told == [told] == [([str(town.ben)], "note_received", "ann sent you a note",
                                    {"body": "Open your notes to read it.", "target": "#notes"})]
    (as_before,) = [a for a in town.audits if a["action"] == "note_send"]
    assert kept["details"] == as_before["details"] == {"recipient_user_id": str(town.ben)}


def test_the_person_need_not_keep_their_own_notes_to_themselves(town):
    assert ask(town, town.ben, "GET", "/zk-enabled")[1]["notes_encryption"]["choice"] is None
    sent(town)
    assert ask(town, town.ben, "GET", "/zk-enabled")[1]["notes_encryption"]["encrypted"] == 0     # none of theirs yet


def test_there_is_no_way_to_send_such_a_note_readable(town):
    """Mutations: the refusal without a copy, or of a copy beside a readable note, left out: caught."""
    assert reason(send(town)) == "note_encrypted"
    plain = readable(town, town.ann)
    assert reason(send(town, copy_for(town, town.ben), note=plain)) == "note_readable"
    assert held_by(town, town.ben) == 0 and town.told == []
    # Nor by words beside the copy: what this version does not know is refused.
    copy = {**copy_for(town, town.ben), "title": "x"}
    assert send(town, copy)[0] == 422


def test_only_somebody_with_an_encryption_key_can_get_one(town):
    """Mutations: a person without a key taken; the sentence without their name: caught."""
    got = send(town, sn.copy(town.keys[town.ben], town.keys[town.ann]), who=town.cy)
    assert reason(got) == "recipient_no_key"
    assert got[1]["detail"] == ('cy has not set up an encryption key yet. Ask them to do it in their menu, under '
                                '"Encryption key". Until then, you can only send them notes that administrators can '
                                'read.')
    assert held_by(town, town.cy) == 0


@pytest.mark.parametrize("wrong, why", [
    ({"for": "ann"}, "recipient_key_changed"), ({"for": "nobody"}, "recipient_key_changed"),
    ({"from": "ben"}, "note_key_changed"), ({"from": "nobody"}, "note_key_changed")])
def test_the_copy_is_from_the_senders_key_for_the_recipients(town, wrong, why):
    """Mutations: either key not compared with the account's: caught."""
    keys = {"ann": town.keys[town.ann], "ben": town.keys[town.ben], "nobody": sn.account_key()[1]}
    copy = sn.copy(keys[wrong.get("for", "ben")], keys[wrong.get("from", "ann")])
    got = send(town, copy)
    assert reason(got) == why and "Nothing was sent" in got[1]["detail"]
    assert held_by(town, town.ben) == 0


@pytest.mark.parametrize("header", [ne.WRAP_HEADER, ne.LINK_WRAP_HEADER, ne.COPY_WRAP_HEADER[:7] + b"\xc2"])
def test_the_key_says_that_it_is_a_copys(town, header):
    """One wrapped as a note's own would stand among the person's notes as theirs. Mutation: another header taken:
    caught."""
    copy = copy_for(town, town.ben)
    copy["sealed"]["key"] = sn.key(header)
    assert reason(send(town, copy), 400) == "note_not_sealed" and held_by(town, town.ben) == 0


def test_a_copy_is_as_long_as_the_note_was_allowed_to_be_and_no_longer(town):
    """Mutation: the setting of today alone, which keeps a longer note of yesterday from being sent: caught."""
    long = ne.block_for(300_000)
    town.blob = {"note_max_chars": 100_000}
    with town.factory() as db:
        db.query(m.Note).filter_by(id=uuid.UUID(town.note)).update({"sealed_text": sn.text(long)})
        db.commit()
    town.blob = {"note_max_chars": 100}
    sent(town, block=long)
    more = ne.block_for(4 * long)
    assert reason(send(town, copy_for(town, town.ben, block=more)), 400) == "note_too_long"


def test_nothing_goes_once_the_note_was_changed_or_the_setting_is_off(town):
    """Mutations: the revision or the setting not asked; the copy kept with the note's revision: caught."""
    assert ask(town, town.ann, "PATCH", f"/notes/{town.note}", revision=1,
               sealed=sn.sealed(key_sha384=town.keys[town.ann]))[0] == 200
    got = send(town, copy_for(town, town.ben))
    assert reason(got) == "note_changed" and got[1]["revision"] == 2 and "Nothing was sent" in got[1]["detail"]
    town.offered = False
    assert reason(send(town, copy_for(town, town.ben, revision=2)), 403) == "notes_encryption_off"
    assert held_by(town, town.ben) == 0
    town.offered = True
    sent(town, revision=2)
    # The copy is made for its own first revision, whatever the note's was, and opens as no other.
    assert [n["revision"] for n in ask(town, town.ben, "GET", "/notes/received")[1]["notes"]] == [1]


def test_an_id_that_is_taken_is_refused_whoever_has_the_note(town):
    copy = copy_for(town, town.ben)
    for taken in (town.note, sent(town)[0]):
        assert reason(send(town, {**copy, "id": taken})) == "note_id_taken"
    assert held_by(town, town.ben) == 1


def test_an_id_that_was_used_once_is_used_up(town):
    """Whoever sent a copy hears the same before and after the other person deleted it, and brings nothing back. The
    trigger stands for the vault's own (tests/test_notes_sent_pg.py). Mutations: the ids of deleted notes not asked for
    by a sending, or by a new note: each caught."""
    with town.engine.begin() as on:
        on.exec_driver_sql("CREATE TRIGGER used AFTER DELETE ON notes BEGIN INSERT INTO retired_object_ids "
                           "(id, kind, spent_at) VALUES (OLD.id, 5, '2026-01-01 00:00:00.000000'); END")
    one, copy = sent(town)
    before = send(town, copy)
    assert reason(before) == "note_id_taken"
    assert ask(town, town.ben, "DELETE", f"/notes/{one}")[0] == 200
    assert send(town, copy) == before and held_by(town, town.ben) == 0
    mine = sn.sealed(key_sha384=town.keys[town.ann])
    assert reason(ask(town, town.ann, "POST", "/notes", id=one, sealed=mine)) == "note_id_taken"
    sent(town)


def test_a_copy_that_went_is_said_to_be_there_also_when_the_note_was_changed_since(town):
    """Whoever heard no answer sends it once more. Mutation: the revision looked at first, which says "Nothing was
    sent": caught."""
    _one, copy = sent(town)
    own = sn.sealed(key_sha384=town.keys[town.ann])
    assert ask(town, town.ann, "PATCH", f"/notes/{town.note}", revision=1, sealed=own)[0] == 200
    assert reason(send(town, copy)) == "note_id_taken"
    assert reason(send(town, copy_for(town, town.ben))) == "note_changed"


def test_a_field_nobody_knows_is_refused_beside_a_copy_too(town):
    copy = copy_for(town, town.ben)
    assert ask(town, town.ann, "POST", f"/notes/{town.note}/send", recipient_user_id=str(town.ben), copy=copy,
               title="plan")[0] == 422
    assert held_by(town, town.ben) == 0


def test_who_may_send_to_whom_is_what_it_was(town):
    """Before anything is said of the person's key. Mutation: the key looked at first: caught."""
    copy = copy_for(town, town.ben)
    assert send(town, copy, who=town.ann)[0] == 400
    nobody = send(town, copy, who=uuid.uuid4())
    with town.factory() as db:
        db.query(m.User).filter_by(id=town.cy).update({"is_active": False})
        db.commit()
    assert nobody == send(town, copy, who=town.cy) == (404, {"detail": "Recipient not found"})
    assert send(town, copy, by=town.ben)[0] == 404                  # nobody sends another's note
    town.temp = True
    assert send(town, copy)[0] == 403 and held_by(town, town.ben) == 0


# --------------------------------------------------------------------------------------------- whose key it is

def look(t, who, *people):
    status, answer = ask(t, who, "POST", "/notes/public-keys", people=[str(p) for p in people])
    assert status == 200, answer
    return answer["people"]


NOTHING = {"may": False, "name": None, "public_key": None, "key_sha384": None, "registered_after_admin_change": None}


def test_the_sender_learns_of_each_person_whether_they_may_and_what_their_key_is(town):
    """Mutations: a person without a key left out; the hash of another spelling of the key: caught."""
    import hashlib
    nobody = uuid.uuid4()
    with town.factory() as db:
        db.query(m.UserKeyPair).filter_by(user_id=town.ben).update({"registered_after_admin_change": True})
        db.commit()
    ben, cy, none, me = look(town, town.ann, town.ben, town.cy, nobody, town.ann)
    point = base64.b64decode(ben["public_key"])
    assert (len(point), point[0], hashlib.sha384(point).hexdigest()) == (97, 4, town.keys[town.ben])
    assert {k: v for k, v in ben.items() if k != "public_key"} == {
        "id": str(town.ben), "may": True, "name": "ben", "key_sha384": town.keys[town.ben],
        "registered_after_admin_change": True}
    assert cy == {**NOTHING, "id": str(town.cy), "may": True, "name": "cy"}
    assert none == {**NOTHING, "id": str(nobody)} and me == {**NOTHING, "id": str(town.ann)}


def test_of_somebody_out_of_reach_nothing_is_said_but_of_whoever_sent_a_note_that_is_still_there(town, monkeypatch):
    """Mutations: a readable note counted as well; the reach not asked: caught."""
    monkeypatch.setattr(contacts, "may_reach", lambda *_a, **_k: set())
    monkeypatch.setattr(contacts, "reachable_account", lambda db, _me, who, _pol, **_k: db.get(m.User, who))
    assert look(town, town.ben, town.ann) == [{**NOTHING, "id": str(town.ann)}]
    assert send(town, note=readable(town, town.ann))[0] == 200
    assert look(town, town.ben, town.ann) == [{**NOTHING, "id": str(town.ann)}]
    one, _copy = sent(town)
    (ann,) = look(town, town.ben, town.ann)
    assert (ann["may"], ann["name"], ann["key_sha384"]) == (False, "ann", town.keys[town.ann]) and ann["public_key"]
    assert ann["registered_after_admin_change"] is None
    assert look(town, town.ann, town.ben) == [{**NOTHING, "id": str(town.ben)}]
    assert ask(town, town.ben, "DELETE", f"/notes/{one}")[0] == 200
    assert look(town, town.ben, town.ann) == [{**NOTHING, "id": str(town.ann)}]


def test_that_an_administrator_changed_an_account_is_said_only_of_people_one_could_choose(town, monkeypatch):
    """As the share dialog says it (GET /ecc/users/{id}/public-key). Mutations: said of everybody who can be sent a
    note; not of a contact in another department; to somebody from outside: caught."""
    changed = lambda: look(town, town.ann, town.ben)[0]["registered_after_admin_change"]  # noqa: E731
    with town.factory() as db:
        db.query(m.UserKeyPair).filter_by(user_id=town.ben).update({"registered_after_admin_change": True})
        db.commit()
    assert changed() is True
    monkeypatch.setattr(api, "_directory_search_scope", lambda _db: "same_department")
    (ben,) = look(town, town.ann, town.ben)
    assert (ben["may"], ben["key_sha384"], ben["registered_after_admin_change"]) == (True, town.keys[town.ben], None)
    with town.factory() as db:
        first, second = contacts.ordered(town.ann, town.ben)
        db.add(m.Contact(user_a_id=first, user_b_id=second))
        db.commit()
    assert changed() is True
    monkeypatch.setattr(contacts, "may_use", lambda _user: contacts.NOT_FOR_EXTERNAL)
    assert changed() is None


def test_once_a_copy_is_among_ones_own_notes_its_sender_is_nobody_again(town, monkeypatch):
    """Nothing there needs their key any more. Mutation: a note that was added counted as well: caught."""
    one, copy = sent(town)
    monkeypatch.setattr(contacts, "may_reach", lambda *_a, **_k: set())
    assert look(town, town.ben, town.ann)[0]["name"] == "ann"
    assert add(town, one, revision=1, was_sha256=digest(copy["sealed"]),
               sealed=sn.sealed(key_sha384=town.keys[town.ben]))[0] == 200
    assert look(town, town.ben, town.ann) == [{**NOTHING, "id": str(town.ann)}]


def test_keys_are_asked_a_few_at_a_time_and_are_counted(town):
    """Mutations: no limit, an open one when nobody can count, a temporary credential answered: caught."""
    asked = lambda *people: ask(town, town.ann, "POST", "/notes/public-keys", people=[str(p) for p in people])  # noqa: E731
    town.asked.clear()
    assert asked(*[uuid.uuid4() for _ in range(note_copies.PEOPLE_AT_ONCE)])[0] == 200
    assert town.asked == [(str(town.ann), note_copies.LIMIT, note_copies.WINDOW)]
    assert asked(*[uuid.uuid4() for _ in range(note_copies.PEOPLE_AT_ONCE + 1)])[0] == asked()[0] == 422
    town.counted = False
    assert asked(town.ben)[0] == 429
    town.counted = None
    assert asked(town.ben)[0] == 503
    town.counted, town.temp = True, True
    assert asked(town.ben)[0] == 403


def test_nobody_who_is_switched_off_or_from_outside_is_shown(town):
    """As sending refuses them. Whoever sent a copy that still waits is shown without what only a sender is told.
    Mutations: the look not asking for people who stand; that told of a sender who is gone: caught."""
    sent(town)
    for change in ({"is_active": False}, {"is_active": True, "role": m.RoleEnum.EXTERNAL}):
        with town.factory() as db:
            db.query(m.User).filter(m.User.id.in_([town.ann, town.cy])).update(change, synchronize_session=False)
            db.query(m.UserKeyPair).filter_by(user_id=town.ann).update({"registered_after_admin_change": True})
            db.commit()
        ann, cy = look(town, town.ben, town.ann, town.cy)
        assert cy == {**NOTHING, "id": str(town.cy)}
        assert (ann["may"], ann["name"], ann["registered_after_admin_change"]) == (False, "ann", None)


# --------------------------------------------------------------------------------------------- the copy, at its person

def add(t, note, **body):
    return ask(t, t.ben, "POST", f"/notes/{note}/adopt", **body)


def test_it_is_added_to_ones_notes_only_as_a_note_of_ones_own(town):
    """An older page sends no body, and would leave a note under "My notes" that no page opens. Mutations: added as it
    came; the revision left: caught."""
    one, copy = sent(town)
    before = row(town, one)
    assert reason(add(town, one)) == "note_encrypted" and row(town, one) == before
    own = sn.sealed(key_sha384=town.keys[town.ben])
    status, note = add(town, one, revision=1, was_sha256=digest(copy["sealed"]), sealed=own)
    assert (status, note["adopted"], note["revision"], note["sealed"], note["encrypted"]) == (200, True, 2, own, True)
    kept = row(town, one)
    assert (kept["of"], kept["whose"]) == (2, town.keys[town.ben]) and not ne.is_copy(kept["key"])
    assert note["sent_from"] == "ann" and actions(town)[-1] == "note_adopted"
    # From here on it is changed as any other note of theirs.
    assert ask(town, town.ben, "PATCH", f"/notes/{one}", revision=2, sealed=own)[0] == 200


def test_it_can_be_added_readable(town):
    """Mutations: the encrypted text kept beside the readable one; words that were never in it taken: caught."""
    one, copy = sent(town)
    town.blob = {"note_max_chars": 100}                             # a lower limit keeps no text from its owner
    assert add(town, one, revision=1, was_sha256=digest(copy["sealed"]), title="plan", body="b" * 513)[0] == 400
    status, note = add(town, one, revision=1, was_sha256=digest(copy["sealed"]), title="plan", body="b" * 400)
    assert (status, note["adopted"], note["encrypted"], note["revision"]) == (200, True, False, 2)
    assert (note["title"], note["body"]) == ("plan", "b" * 400)
    assert {k: row(town, one)[k] for k in ("key", "text", "whose", "of", "at")} == dict.fromkeys(
        ("key", "text", "whose", "of", "at"))


def test_what_was_opened_is_what_is_added(town):
    """Mutations: the revision, the text or the key of who adds it not compared; a copy's key taken as one's own:
    caught."""
    one, copy = sent(town)
    good = {"revision": 1, "was_sha256": digest(copy["sealed"]), "sealed": sn.sealed(key_sha384=town.keys[town.ben])}
    before = row(town, one)
    assert reason(add(town, one, **{**good, "revision": 2})) == "note_changed"
    assert reason(add(town, one, **{**good, "was_sha256": "0" * 64})) == "note_changed"
    assert reason(add(town, one, **{**good, "sealed": sn.sealed(key_sha384=town.keys[town.ann])})) == "note_key_changed"
    assert reason(add(town, one, **{**good, "sealed": copy["sealed"]}), 400) == "note_not_sealed"
    assert reason(add(town, one, **good, title="plan", body="x"), 400) == "note_two_texts"
    assert reason(add(town, one, **{k: good[k] for k in ("revision", "was_sha256")}, title="plan"), 400) == \
        "note_two_texts"
    assert reason(add(town, one, **{k: good[k] for k in ("revision", "was_sha256")}), 400) == "note_two_texts"
    assert ask(town, town.ann, "POST", f"/notes/{one}/adopt", **good)[0] == 404
    assert row(town, one) == before
    assert add(town, one, **good)[0] == 200
    assert reason(add(town, one, **good)) == "note_added"           # by another page, or an answer was lost


def test_a_long_copy_is_read_aside_when_it_is_sent_and_when_it_is_added(town, monkeypatch):
    """And nothing is read for a note that is not one's own. Mutations: either of the two reads it on the event loop;
    the note is looked for after its text was read: each caught."""
    read, checked, long = [], ne.checked, 32 * ne.BLOCK_STEP

    def seen(*given, **more):
        read.append(threading.current_thread().name)
        return checked(*given, **more)
    monkeypatch.setattr(ne, "checked", seen)

    def aside():
        (thread,) = read
        read.clear()
        return thread.startswith("stored-bytes")
    one, copy = sent(town, block=long)
    assert aside()
    own = {"revision": 1, "was_sha256": digest(copy["sealed"]),
           "sealed": sn.sealed(long, key_sha384=town.keys[town.ben])}
    assert ask(town, town.ann, "POST", f"/notes/{one}/adopt", **own)[0] == 404 and read == []
    assert add(town, one, **own)[0] == 200 and aside()


def test_a_readable_note_is_added_as_before(town):
    assert send(town, note=readable(town, town.ann))[0] == 200
    (note,) = ask(town, town.ben, "GET", "/notes/received")[1]["notes"]
    assert reason(add(town, note["id"], revision=1, was_sha256="0" * 64, title="other", body="words")) == "note_changed"
    status, mine = add(town, note["id"])
    assert (status, mine["adopted"], mine["body"], mine["revision"]) == (200, True, "buy bread", 1)


def _gone(t, who):
    """The account is deleted, as the database does it once the vault's own steps are through."""
    with t.factory() as db:
        db.execute(m.User.__table__.delete().where(m.User.id == who))
        db.commit()


def test_a_deleted_sender_takes_nothing_from_anybody_but_the_copies_they_sent_can_no_longer_be_checked(town):
    """What was added is the person's own. What was not needs the sender's key, which went with the account."""
    waits, _copy = sent(town)
    kept, copy = sent(town)
    own = sn.sealed(key_sha384=town.keys[town.ben])
    assert add(town, kept, revision=1, was_sha256=digest(copy["sealed"]), sealed=own)[0] == 200
    _gone(town, town.ann)
    (note,) = ask(town, town.ben, "GET", "/notes/received")[1]["notes"]
    assert (note["id"], note["encrypted"], note["sent_from"], note["sent_from_user_id"]) == (waits, True, None, None)
    assert look(town, town.ben, town.ann) == [{**NOTHING, "id": str(town.ann)}]
    (mine,) = ask(town, town.ben, "GET", "/notes")[1]["notes"]
    assert (mine["id"], mine["sealed"]) == (kept, own)
    assert ask(town, town.ben, "DELETE", f"/notes/{waits}")[0] == 200


def test_a_deleted_recipient_takes_the_copy_along_and_leaves_the_note(town):
    one, _copy = sent(town)
    before = row(town, town.note)
    _gone(town, town.ben)
    assert row(town, one) is None and row(town, town.note) == before


# --------------------------------------------------------------------------------------------- keys, holds and cases

def test_a_copy_opens_with_the_same_two_keys_after_either_person_renews_their_passphrase(town):
    """A new passphrase, or a stronger lock around the private key, leaves the public half as it is, and an account's
    key is never replaced: nothing here writes one but its registration."""
    sent(town)
    received = ask(town, town.ben, "GET", "/notes/received")[1]["notes"]
    before = look(town, town.ben, town.ann)
    with town.factory() as db:
        for pair in db.query(m.UserKeyPair):
            pair.encrypted_private_key = "locked anew"
        db.commit()
    assert ask(town, town.ben, "GET", "/notes/received")[1]["notes"] == received
    assert look(town, town.ben, town.ann) == before
    made, written = [], []
    for name, tree in TREES.items():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and ast.unparse(node.func).endswith("UserKeyPair"):
                made.append(name)
            targets = node.targets if isinstance(node, ast.Assign) else []
            written += [name for one in targets if isinstance(one, ast.Attribute) and one.attr == "public_key"]
    assert (made, written) == (["ecc_router.py"], [])


def test_nobodys_own_notes_are_in_a_case_or_a_hold_whoever_can_read_them(town):
    """Neither a case nor a legal hold reads or keeps the notes of anybody's Notes page, so a copy is as far from them
    as the note it was made of: what its recipient deletes is gone."""
    readers = [name for name in TREES if any(word in name for word in ("case", "hold", "kept"))]
    assert {"case_access.py", "kept_tables.py", "legal_holds.py"} <= set(readers)
    for name in readers:
        named = {node.attr if isinstance(node, ast.Attribute) else node.id for node in ast.walk(TREES[name])
                 if isinstance(node, (ast.Attribute, ast.Name))}
        named |= {alias.name for node in ast.walk(TREES[name]) if isinstance(node, ast.ImportFrom)
                  for alias in node.names}
        assert "Note" not in named, name
    one, _copy = sent(town)
    assert ask(town, town.ben, "DELETE", f"/notes/{one}")[0] == 200 and row(town, one) is None


# --------------------------------------------------------------------------------------------- an older release

def test_a_copy_keeps_an_older_release_from_starting_until_it_is_readable_or_deleted(town):
    """Mutation: only a person's own notes asked: caught, since the list of the received shows it too."""
    def holds():
        with town.factory() as db:
            return note_encryption_marker.holds(db)
    one, copy = sent(town)
    assert ask(town, town.ann, "DELETE", f"/notes/{town.note}")[0] == 200
    assert holds()
    assert add(town, one, revision=1, was_sha256=digest(copy["sealed"]), title="plan", body="x")[0] == 200
    assert not holds()
    assert "sent" in note_encryption_marker.UNDO


def test_what_an_older_release_added_unopened_waits_again(town):
    """Such a release only moves the note. Mutations: a note of one's own moved too, or its time changed: caught."""
    one, _copy = sent(town)
    other, copy = sent(town)
    own = sn.sealed(key_sha384=town.keys[town.ben])
    assert add(town, other, revision=1, was_sha256=digest(copy["sealed"]), sealed=own)[0] == 200
    with town.factory() as db:
        db.query(m.Note).filter_by(id=uuid.UUID(one)).update({"adopted": True})
        db.commit()
    before = {note: row(town, note) for note in (one, other, town.note)}
    with town.factory() as db:
        assert note_migrations.keep_what_was_written_over(db) == 0
        assert note_migrations.put_back_among_the_received(db) == 1
        assert note_migrations.put_back_among_the_received(db) == 0
        db.commit()
    assert {note: row(town, note) for note in before} == before
    assert [n["id"] for n in ask(town, town.ben, "GET", "/notes/received")[1]["notes"]] == [one]
    assert [n["id"] for n in ask(town, town.ben, "GET", "/notes")[1]["notes"]] == [other]
