"""Notes encrypted in the browser, as the page meets them (app/api/api_server.py, the notes routes), offline: each state
a note can be in, each change of it and each refusal, by reason. What two requests at once do is in
tests/test_notes_encrypted_pg.py, what the database keeps in tests/test_note_sealed_states.py, and what the server takes
for an encrypted note in tests/test_note_encryption_shape.py."""
import base64
import hashlib
import json
import threading
import uuid
from datetime import datetime

import pytest
from fastapi import Depends

from test_hybrid_key_routes import _asgi, world  # noqa: F401  (a fixture and what drives a request)
from test_hybrid_key_routes import person as _person

import _sealed_notes as sn

from app.api import api_server as api
from app.core import database
from app.core import models as m
from app.core import note_encryption as ne
from app.core import live_session, note_encryption_settings, note_migrations

pytestmark = pytest.mark.unit

WORDS = (ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY)
LONG_AGO = datetime(2026, 1, 2, 3, 4, 5)


@pytest.fixture
def w(world, monkeypatch):  # noqa: F811
    world.offered = True
    world.blob = {}
    monkeypatch.setattr(note_encryption_settings, "offered", lambda: world.offered)
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: world.blob)
    return world


@pytest.fixture
def ann(w):
    who = person(w, name="ann")
    assert ask(w, who, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    w.audits.clear()
    return who


def person(w, **made):
    who = _person(w, **made)
    has_key(w, who, sn.PUBLIC_KEY)
    return who


def has_key(w, who, public_key):
    with w.factory() as db:
        db.query(m.UserKeyPair).filter_by(user_id=who).update({"public_key": public_key})
        db.commit()


def ask(w, who, method, path, **body):
    """(status, answer) of one request as ``who``. A version put beside a note is of the words the note has now, where
    ``body`` names no others."""
    if (method, path[-7:]) == ("PUT", "/beside") and "words_sha256" not in body:
        with w.factory() as db:
            note = db.get(m.Note, uuid.UUID(path.split("/")[2]))
            body["words_sha256"] = words(note.title, note.body)
    def db_dep():
        with w.factory() as s:
            yield s

    def user_dep(db=Depends(database.get_db)):
        user = db.get(m.User, who)
        user._is_temp_session = w.temp
        return user
    given = {database.get_db: db_dep, api.get_current_user: user_dep, api.a_token_of_this_vault: lambda: None}
    api.app.dependency_overrides.update(given)
    try:
        status, _headers, answer = _asgi(method, path, body or None, ())
    finally:
        for one in given:
            api.app.dependency_overrides.pop(one)
    return status, answer


def words(title, body):
    """What a browser says of the words it encrypted."""
    text = json.dumps([title or "", body or ""], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def reason(got, status=409):
    """The reason a page is given beside a sentence for the person."""
    assert got[0] == status and got[1]["detail"], got
    return got[1]["reason"]


def readable(w, who, title="plan", body="buy bread"):
    status, note = ask(w, who, "POST", "/notes", title=title, body=body)
    assert status == 200, note
    return note["id"]


def encrypted(w, who, **sealed):
    one = str(uuid.uuid4())
    status, note = ask(w, who, "POST", "/notes", id=one, sealed=sealed or sn.sealed())
    assert status == 200, note
    return one


def beside(w, who, note, revision=1, sealed=None):
    got = ask(w, who, "PUT", f"/notes/{note}/beside", revision=revision, sealed=sealed or sn.sealed())
    assert got[0] == 200, got
    return got


def digest(sealed):
    return ne.digest(base64.b64decode(sealed["text"]))


def confirm(w, who, note, sealed, revision=1):
    return ask(w, who, "POST", f"/notes/{note}/beside/confirm", revision=revision, sha256=digest(sealed))


def row(w, note):
    with w.factory() as db:
        n = db.get(m.Note, uuid.UUID(note))
        return n and dict(title=n.title, body=n.body, revision=n.revision, key=n.sealed_key, text=n.sealed_text,
                          whose=n.sealed_key_sha384, of=n.sealed_revision, at=n.sealed_at, updated=n.updated_at,
                          star=n.is_favorite)


def actions(w):
    return [a["action"] for a in w.audits]


# --------------------------------------------------------------------------------------------- what the page asks first

def test_the_page_learns_at_sign_in_whether_notes_can_be_encrypted_and_what_was_chosen(w):
    """Mutations: offered without a key pair or against the setting; received notes counted: caught."""
    who, bare = person(w), person(w, pair=False)
    said = {"offered": True, "choice": None, "max_chars": 100_000, "readable": 0, "encrypted": 0}
    asked = lambda one: ask(w, one, "GET", "/zk-enabled")[1]["notes_encryption"]  # noqa: E731
    assert asked(who) == said
    assert asked(bare) == {**said, "offered": False}
    w.blob = {"note_max_chars": 5000}
    assert ask(w, who, "PUT", "/notes/encryption-choice", choice="on") == (
        200, {**said, "choice": "on", "max_chars": 5000})
    readable(w, who)
    readable(w, who)
    encrypted(w, who)
    with w.factory() as db:
        db.add(m.Note(owner_id=who, title="sent", body="x", adopted=False))
        db.add(m.Note(owner_id=bare, title="another's", body="x"))
        db.commit()
    assert asked(who) == {**said, "choice": "on", "max_chars": 5000, "readable": 2, "encrypted": 1}
    w.offered = False
    assert asked(who)["offered"] is False and asked(who)["choice"] == "on"
    w.temp = True
    assert "notes_encryption" not in ask(w, who, "GET", "/zk-enabled")[1]


def test_the_choice_is_the_persons_own_and_kept_beside_their_other_preferences(w):
    who = person(w)
    assert ask(w, who, "PUT", "/users/me/preferences", theme="dark")[0] == 200
    for choice in ("later", "on", "on"):
        status, said = ask(w, who, "PUT", "/notes/encryption-choice", choice=choice)
        assert (status, said["choice"]) == (200, choice)
    assert [(a["action"], a["details"]) for a in w.audits if a["action"] == "note_encryption_choice"] == [
        ("note_encryption_choice", {"choice": "later"}), ("note_encryption_choice", {"choice": "on"})]
    # A save of another preference leaves it, and cannot set it.
    ask(w, who, "PUT", "/users/me/preferences", theme="light", notes_encryption_choice="later")
    assert ask(w, who, "GET", "/zk-enabled")[1]["notes_encryption"]["choice"] == "on"
    with w.factory() as db:
        assert db.query(m.UserPreference).filter_by(user_id=who).one().preferences["theme"] == "light"
    for wrong in ("off", "", None, True):
        assert ask(w, who, "PUT", "/notes/encryption-choice", choice=wrong)[0] == 422


def test_on_is_refused_where_it_could_not_be_done_and_later_never_is(w):
    who, bare = person(w), person(w, pair=False)
    assert reason(ask(w, bare, "PUT", "/notes/encryption-choice", choice="on")) == "no_encryption_key"
    w.offered = False
    assert reason(ask(w, who, "PUT", "/notes/encryption-choice", choice="on"), 403) == "notes_encryption_off"
    for one in (who, bare):
        assert ask(w, one, "PUT", "/notes/encryption-choice", choice="later")[1]["choice"] == "later"


# --------------------------------------------------------------------------------------------- a new note, and a save

def test_a_new_encrypted_note_is_kept_and_answered_as_it_came(w, ann):
    one, sealed = str(uuid.uuid4()), sn.sealed()
    status, note = ask(w, ann, "POST", "/notes", id=one, sealed=sealed)
    assert status == 200 and note["sealed"] == sealed
    assert (note["id"], note["revision"], note["encrypted"], note["adopted"]) == (one, 1, True, True)
    assert (note["title"], note["body"]) == WORDS
    assert ask(w, ann, "GET", f"/notes/{one}") == (200, note)
    assert ask(w, ann, "GET", "/notes")[1]["notes"] == [note]
    assert ask(w, ann, "GET", "/notes?limit=5")[1]["notes"] == [note]
    kept = row(w, one)
    assert (kept["whose"], kept["of"], bool(kept["at"])) == (sn.KEY_SHA384, 1, True)
    assert actions(w) == ["note_created"]


def test_a_readable_note_says_that_it_is_one(w, ann):
    note = ask(w, ann, "GET", f"/notes/{readable(w, ann)}")[1]
    assert note["encrypted"] is False and "sealed" not in note


@pytest.mark.parametrize("what, status, why", [
    ({"title": "both"}, 400, "note_two_texts"), ({"body": "both"}, 400, "note_two_texts"),
    ({"id": None}, 400, "note_id_needed")])
def test_a_new_note_is_one_or_the_other(w, ann, what, status, why):
    assert reason(ask(w, ann, "POST", "/notes", **{"id": str(uuid.uuid4()), "sealed": sn.sealed(), **what}),
                  status) == why
    assert ask(w, ann, "GET", "/notes")[1]["notes"] == []


def _new(w, who):
    return ask(w, who, "POST", "/notes", id=str(uuid.uuid4()), sealed=sn.sealed())


def _first_save(w, who):
    return ask(w, who, "PATCH", f"/notes/{w.note}", revision=1, sealed=sn.sealed())


def _beside(w, who):
    return ask(w, who, "PUT", f"/notes/{w.note}/beside", revision=1, sealed=sn.sealed())


def _confirm(w, who):
    return confirm(w, who, w.note, w.waits)


@pytest.mark.parametrize("change", [_new, _first_save, _beside, _confirm])
def test_nothing_becomes_encrypted_unless_offered_with_a_key_and_chosen(w, ann, change):
    """Every way in. Mutation: the question left out of any one of them, or one of its three parts: caught."""
    w.note, w.waits = readable(w, ann), sn.sealed()
    beside(w, ann, w.note, sealed=w.waits)
    before = row(w, w.note)
    w.offered = False
    assert reason(change(w, ann), 403) == "notes_encryption_off"
    w.offered = True
    assert ask(w, ann, "PUT", "/notes/encryption-choice", choice="later")[0] == 200
    assert reason(change(w, ann)) == "notes_encryption_not_chosen"
    assert ask(w, ann, "PUT", "/notes/encryption-choice", choice="on")[0] == 200
    with w.factory() as db:
        db.query(m.UserKeyPair).delete()
        db.commit()
    assert reason(change(w, ann)) == "no_encryption_key"
    assert row(w, w.note) == before and len(ask(w, ann, "GET", "/notes")[1]["notes"]) == 1


def test_an_id_in_use_is_nobodys_to_take(w, ann):
    ben = person(w, name="ben")
    for theirs in (readable(w, ann), readable(w, ben), encrypted(w, ann)):
        before = row(w, theirs)
        assert reason(ask(w, ann, "POST", "/notes", id=theirs, sealed=sn.sealed())) == "note_id_taken"
        assert row(w, theirs) == before


def test_a_save_of_an_encrypted_note_always_raises_the_revision_and_needs_nothing_else(w, ann):
    """Mutations: the revision left where the text is the same bytes, or asked for only at times; the setting or the
    choice asked for again: caught."""
    one, sealed = encrypted(w, ann), sn.sealed()
    since = row(w, one)["at"]
    w.offered = False
    ask(w, ann, "PUT", "/notes/encryption-choice", choice="later")
    for revision in (1, 2):
        status, note = ask(w, ann, "PATCH", f"/notes/{one}", revision=revision, sealed=sealed)
        assert (status, note["revision"], note["sealed"], note["encrypted"]) == (200, revision + 1, sealed, True)
        assert (note["title"], note["body"]) == WORDS
    kept = row(w, one)
    assert (kept["of"], kept["at"]) == (3, since)
    got = ask(w, ann, "PATCH", f"/notes/{one}", revision=2, sealed=sn.sealed())
    assert reason(got) == "note_changed" and got[1]["revision"] == 3
    assert row(w, one) == kept
    assert actions(w) == ["note_created", "note_encryption_choice", "note_updated", "note_updated"]


def test_a_readable_note_may_be_saved_encrypted_at_once(w, ann):
    one, sealed = readable(w, ann), sn.sealed()
    beside(w, ann, one)
    status, note = ask(w, ann, "PATCH", f"/notes/{one}", revision=1, sealed=sealed, is_favorite=True)
    assert (status, note["revision"], note["encrypted"], note["sealed"], note["is_favorite"]) == (
        200, 2, True, sealed, True)
    assert (row(w, one)["title"], row(w, one)["body"], row(w, one)["of"]) == (*WORDS, 2)
    assert actions(w) == ["note_created", "note_encrypted"]


@pytest.mark.parametrize("change, why", [
    ({"sealed": True}, "note_revision_needed"), ({"sealed": True, "revision": 1, "body": "x"}, "note_two_texts"),
    ({"sealed": True, "revision": 1, "readable": True}, "note_two_texts"),
    ({"readable": True, "title": "a", "body": "b"}, "note_revision_needed"),
    ({"readable": True, "title": "a", "revision": 1}, "note_text_needed"),
    ({"readable": True, "body": "b", "revision": 1}, "note_text_needed"),
    ({"readable": True, "revision": 1}, "note_text_needed")])
def test_a_change_says_which_of_the_two_it_is_and_what_it_began_from(w, ann, change, why):
    if "sealed" in change:
        change = {**change, "sealed": sn.sealed()}
    for one in (encrypted(w, ann), readable(w, ann)):
        before = row(w, one)
        assert reason(ask(w, ann, "PATCH", f"/notes/{one}", **change), 400) == why
        assert row(w, one) == before


@pytest.mark.parametrize("change", [{"title": "a"}, {"body": "b"}, {"title": "a", "body": "b", "revision": 1},
                                    {"title": "a", "is_favorite": True}])
def test_a_page_that_does_not_know_writes_nothing_over_an_encrypted_note(w, ann, change):
    """An older page still open shows the placeholder, and its save would send what was typed there. Mutation: the
    refusal left out: caught."""
    one = encrypted(w, ann)
    before = row(w, one)
    got = ask(w, ann, "PATCH", f"/notes/{one}", **change)
    assert reason(got) == "note_encrypted" and got[1]["detail"] == (
        "This note was changed so that only you can read it. Reload the page.")
    assert row(w, one) == before


def test_the_star_works_in_every_state(w, ann):
    waits = readable(w, ann)
    beside(w, ann, waits)
    for one in (readable(w, ann), waits, encrypted(w, ann)):
        before = row(w, one)
        status, note = ask(w, ann, "PATCH", f"/notes/{one}", is_favorite=True)
        assert (status, note["is_favorite"], note["revision"]) == (200, True, 1)
        after = row(w, one)
        assert {**after, "star": False, "updated": before["updated"]} == before


# --------------------------------------------------------------------------------------------- readable again

def test_an_encrypted_note_becomes_readable_again_whatever_is_set_by_then(w, ann):
    """Mutations: the setting or the choice asked for; the encrypted bytes kept; updated_at moved, which turned the
    list of a person's notes round: caught."""
    one = encrypted(w, ann)
    with w.factory() as db:
        db.query(m.Note).update({m.Note.updated_at: LONG_AGO})
        db.commit()
    w.offered = False
    ask(w, ann, "PUT", "/notes/encryption-choice", choice="later")
    w.audits.clear()
    text = {"title": "plan", "body": "buy bread"}
    got = ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=4, **text)
    assert reason(got) == "note_changed" and got[1]["revision"] == 1
    status, note = ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=1, **text)
    assert status == 200 and "sealed" not in note
    assert (note["title"], note["body"], note["revision"], note["encrypted"]) == ("plan", "buy bread", 2, False)
    assert note["updated_at"] == LONG_AGO.isoformat()
    kept = row(w, one)
    assert [kept[k] for k in ("key", "text", "whose", "of", "at")] == [None] * 5
    assert actions(w) == ["note_made_readable"]
    assert ask(w, ann, "PATCH", f"/notes/{one}", body="more")[1]["body"] == "more"


def test_a_note_longer_than_a_limit_set_later_can_still_be_made_readable(w, ann):
    """Its owner could not get it back otherwise. No longer than what the encrypted one can have held. Mutation: today's
    limit alone: caught."""
    one = encrypted(w, ann, **sn.sealed(ne.SMALL_BLOCKS[1]))
    w.blob = {"note_max_chars": 100}
    text = "x" * ne.SMALL_BLOCKS[1]
    assert ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=1, title="t", body=text + "x")[0] == 400
    status, note = ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=1, title="t", body=text)
    assert (status, note["body"]) == (200, text)


# --------------------------------------------------------------------------------------------- beside, and confirmed

def test_a_note_is_taken_over_only_after_its_browser_read_it_back(w, ann):
    """The whole way. Mutations: the text gone at PUT already, updated_at moved, another revision raised: caught."""
    one, first, sealed = readable(w, ann), sn.sealed(), sn.sealed()
    with w.factory() as db:
        db.query(m.Note).update({m.Note.updated_at: LONG_AGO})
        db.commit()
    before = ask(w, ann, "GET", f"/notes/{one}")[1]
    assert reason(ask(w, ann, "GET", f"/notes/{one}/beside"), 404) == "nothing_beside"
    assert reason(confirm(w, ann, one, sealed)) == "nothing_beside"
    for each in (first, sealed):
        assert beside(w, ann, one, sealed=each) == (200, {"revision": 1, "sha256": digest(each)})
    assert ask(w, ann, "GET", f"/notes/{one}")[1] == before, "the text is still the note"
    assert ask(w, ann, "GET", "/notes")[1]["notes"] == [before], "and no list sends the version beside it"
    assert ask(w, ann, "GET", f"/notes/{one}/beside") == (200, {"revision": 1, "sealed": sealed})
    assert reason(confirm(w, ann, one, first)) == "beside_changed"
    assert row(w, one)["title"] == "plan"
    for _ in range(2):                                          # the answer lost, and asked again
        assert confirm(w, ann, one, sealed) == (200, {"revision": 1, "encrypted": True})
    note = ask(w, ann, "GET", f"/notes/{one}")[1]
    assert (note["encrypted"], note["sealed"], note["revision"]) == (True, sealed, 1)
    assert (note["title"], note["body"]) == WORDS and note["updated_at"] == LONG_AGO.isoformat()
    assert actions(w) == ["note_created", "note_encrypted"], "once, and nothing for what only waits"


def test_what_waits_beside_goes_with_a_change_of_the_text_and_stays_with_none(w, ann):
    """Mutation: a changed text leaves the version of the one before beside it: caught."""
    one, sealed = readable(w, ann), sn.sealed()
    beside(w, ann, one, sealed=sealed)
    assert ask(w, ann, "PATCH", f"/notes/{one}", title="plan", revision=1)[1]["revision"] == 1
    assert ask(w, ann, "GET", f"/notes/{one}/beside")[0] == 200
    assert ask(w, ann, "PATCH", f"/notes/{one}", body="two", revision=1)[1]["revision"] == 2
    assert reason(ask(w, ann, "GET", f"/notes/{one}/beside"), 404) == "nothing_beside"
    for got in (confirm(w, ann, one, sealed),
                ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, sealed=sealed)):
        assert reason(got) == "note_changed" and got[1]["revision"] == 2
    assert row(w, one)["body"] == "two" and row(w, one)["key"] is None and row(w, one)["whose"] is None


def test_a_version_of_other_words_under_the_same_number_is_not_kept(w, ann):
    """A restored backup can bring one number with two texts, and the browser may have read the other one. Mutation: the
    number asked for alone: caught."""
    one = readable(w, ann, "plan", "two")
    for other in (words("plan", "one"), words("plantwo", ""), words("", "two"), "0" * 64):
        got = ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, words_sha256=other, sealed=sn.sealed())
        assert reason(got) == "note_changed" and got[1]["revision"] == 1
    assert reason(ask(w, ann, "GET", f"/notes/{one}/beside"), 404) == "nothing_beside"
    for wrong in (None, "", words("plan", "two").upper(), words("plan", "two") + "\n"):
        assert ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, words_sha256=wrong, sealed=sn.sealed())[0] == 422
    beside(w, ann, one)


def test_a_version_of_an_older_text_never_becomes_the_note(w, ann):
    """However it came to stand beside a later one, and though its bytes are named rightly: the later words would be
    gone. Mutation: the check of what stands beside left out of the confirmation: caught."""
    one, sealed = readable(w, ann), sn.sealed()
    beside(w, ann, one, sealed=sealed)
    with w.factory() as db:
        note = db.get(m.Note, uuid.UUID(one))
        note.revision, note.body = 2, "later words"
        db.commit()
    assert reason(confirm(w, ann, one, sealed, revision=2)) == "beside_changed"
    assert row(w, one)["body"] == "later words" and row(w, one)["at"] is None


def test_an_encrypted_note_takes_nothing_beside_it(w, ann):
    one = encrypted(w, ann)
    before = row(w, one)
    for got in (ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, sealed=sn.sealed()),
                ask(w, ann, "GET", f"/notes/{one}/beside"), confirm(w, ann, one, sn.sealed())):
        assert reason(got) == "note_already_encrypted" and got[1]["revision"] == 1
    assert row(w, one) == before


# --------------------------------------------------------------------------------------------- whose, and what shape

def test_nobody_reaches_another_persons_note(w, ann):
    """Mutation: the owner left out of any of the questions: caught."""
    ben = person(w, name="ben")
    ask(w, ben, "PUT", "/notes/encryption-choice", choice="on")
    waits, sealed = readable(w, ann), sn.sealed()
    beside(w, ann, waits, sealed=sealed)
    for one in (waits, encrypted(w, ann)):
        before = row(w, one)
        for got in (ask(w, ben, "GET", f"/notes/{one}"), ask(w, ben, "GET", f"/notes/{one}/beside"),
                    ask(w, ben, "PUT", f"/notes/{one}/beside", revision=1, sealed=sn.sealed()),
                    confirm(w, ben, one, sealed),
                    ask(w, ben, "PATCH", f"/notes/{one}", revision=1, sealed=sn.sealed()),
                    ask(w, ben, "PATCH", f"/notes/{one}", revision=1, readable=True, title="a", body="b"),
                    ask(w, ben, "POST", f"/notes/{one}/adopt"), ask(w, ben, "DELETE", f"/notes/{one}")):
            assert got == (404, {"detail": "Note not found"})
        assert row(w, one) == before
    assert ask(w, ben, "GET", "/notes")[1]["notes"] == []


def test_a_temporary_sign_in_reads_and_changes_none_of_it(w, ann):
    one = readable(w, ann)
    w.temp = True
    for method, path, body in (
            ("PUT", "/notes/encryption-choice", {"choice": "later"}),
            ("PUT", f"/notes/{one}/beside", {"revision": 1, "sealed": sn.sealed()}),
            ("GET", f"/notes/{one}/beside", {}),
            ("POST", f"/notes/{one}/beside/confirm", {"revision": 1, "sha256": "0" * 64}),
            ("PATCH", f"/notes/{one}", {"revision": 1, "sealed": sn.sealed()}),
            ("POST", "/notes", {"id": str(uuid.uuid4()), "sealed": sn.sealed()})):
        assert ask(w, ann, method, path, **body) == (
            403, {"detail": "Notes are not available for temporary sessions"}), (method, path)


@pytest.mark.parametrize("spoil", ["key", "text", "swapped"])
def test_what_no_browser_wrote_is_refused_at_every_way_in(w, ann, spoil):
    """Mutation: the check left out of one of the three: caught."""
    sealed = sn.sealed()
    bad = {"key": {**sealed, "key": sealed["key"][:-4]}, "text": {**sealed, "text": sealed["text"][:-4]},
           "swapped": {**sealed, "key": sealed["text"], "text": sealed["key"]}}[spoil]
    one, other = readable(w, ann), encrypted(w, ann)
    before = row(w, one), row(w, other)
    for got in (ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed=bad),
                ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, sealed=bad),
                ask(w, ann, "PATCH", f"/notes/{one}", revision=1, sealed=bad),
                ask(w, ann, "PATCH", f"/notes/{other}", revision=1, sealed=bad)):
        assert reason(got, 400) == "note_not_sealed"
    assert (row(w, one), row(w, other)) == before


def test_a_note_encrypted_for_another_key_than_the_account_has_is_not_kept(w, ann):
    """A page that was open before the account got its key would leave a note nobody can open, and take the
    readable text away. Mutation: the key not compared at one of the four ways in, or at the confirmation: caught."""
    one, other = readable(w, ann), encrypted(w, ann)
    w.note, w.waits = readable(w, ann), sn.sealed()
    beside(w, ann, w.note, sealed=w.waits)
    before = [row(w, note) for note in (one, other, w.note)]
    theirs, name = sn.account_key()
    for_another = sn.sealed(key_sha384=name)
    changes = (("PUT", f"/notes/{one}/beside"), ("PATCH", f"/notes/{one}"), ("PATCH", f"/notes/{other}"))

    def refused(sealed):
        got = ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed=sealed)
        assert reason(got) == "note_key_changed" and "revision" not in got[1]
        for method, path in changes:
            got = ask(w, ann, method, path, revision=1, sealed=sealed)
            assert reason(got) == "note_key_changed" and got[1]["revision"] == 1, (method, path)
    refused(for_another)
    has_key(w, ann, theirs)
    refused(sn.sealed())
    got = _confirm(w, ann)                      # what waits was made for the key the account had then
    assert reason(got) == "note_key_changed" and got[1]["revision"] == 1
    assert [row(w, note) for note in (one, other, w.note)] == before
    assert len(ask(w, ann, "GET", "/notes")[1]["notes"]) == 3
    # The same key in another spelling is the same key.
    has_key(w, ann, theirs.replace("\n", "\r\n") + "\n")
    assert ask(w, ann, "PATCH", f"/notes/{other}", revision=1, sealed=for_another)[1]["sealed"] == for_another


@pytest.mark.parametrize("gone", ["pair", "unreadable"])
def test_an_encrypted_note_is_not_saved_for_an_account_without_a_key(w, ann, gone):
    one = encrypted(w, ann)
    before = row(w, one)
    with w.factory() as db:
        pairs = db.query(m.UserKeyPair)
        pairs.delete() if gone == "pair" else pairs.update({"public_key": "no key"})
        db.commit()
    got = ask(w, ann, "PATCH", f"/notes/{one}", revision=1, sealed=sn.sealed())
    assert reason(got) == "no_encryption_key" and row(w, one) == before


def test_which_key_a_note_is_for_must_be_said(w, ann):
    sealed = sn.sealed()
    for wrong in (None, "", sn.KEY_SHA384.upper(), sn.KEY_SHA384[:-1], sn.KEY_SHA384 + "0", sn.KEY_SHA384 + "\n"):
        assert ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed={**sealed, "key_sha384": wrong})[0] == 422
    del sealed["key_sha384"]
    assert ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed=sealed)[0] == 422


def test_a_field_this_release_does_not_know_is_refused_and_named(w, ann):
    """A later page that sends a copy of the key along must not believe that it was kept. Mutation: unknown fields
    passed over in any of the five: caught."""
    one, sealed = readable(w, ann), sn.sealed()
    beside(w, ann, one, sealed=sealed)
    before, more = row(w, one), {"copies": ["x"]}
    new = {"id": str(uuid.uuid4())}
    for method, path, body in (
            ("POST", "/notes", {**new, "sealed": sealed, **more}), ("POST", "/notes", {"title": "a", **more}),
            ("POST", "/notes", {**new, "sealed": {**sealed, **more}}),
            ("PATCH", f"/notes/{one}", {"revision": 1, "sealed": sealed, **more}),
            ("PATCH", f"/notes/{one}", {"revision": 1, "sealed": {**sealed, **more}}),
            ("PUT", f"/notes/{one}/beside", {"revision": 1, "sealed": sealed, **more}),
            ("POST", f"/notes/{one}/beside/confirm", {"revision": 1, "sha256": digest(sealed), **more})):
        status, answer = ask(w, ann, method, path, **body)
        assert status == 422 and answer["detail"][0]["loc"][-1] == "copies", (method, path, answer)
        assert "not permitted" in answer["detail"][0]["msg"]
    assert row(w, one) == before and len(ask(w, ann, "GET", "/notes")[1]["notes"]) == 1


# --------------------------------------------------------------------------------------------- which text it was

@pytest.mark.parametrize("change", ["sealed", "readable"])
def test_a_save_that_names_the_text_it_began_from_is_refused_when_another_stands_there(w, ann, change):
    """A restored backup, or two devices, can bring one revision with two texts. Mutation: the revision asked for alone:
    caught."""
    opened, stands = sn.sealed(), sn.sealed()
    one = encrypted(w, ann, **stands)
    what = {"sealed": sn.sealed()} if change == "sealed" else {"readable": True, "title": "a", "body": "b"}
    before = row(w, one)
    got = ask(w, ann, "PATCH", f"/notes/{one}", revision=1, was_sha256=digest(opened), **what)
    assert reason(got) == "note_changed" and got[1]["revision"] == 1 and row(w, one) == before
    status, note = ask(w, ann, "PATCH", f"/notes/{one}", revision=1, was_sha256=digest(stands), **what)
    assert (status, note["revision"], note["encrypted"]) == (200, 2, change == "sealed")


def test_an_encrypted_text_was_not_what_stands_in_a_readable_note(w, ann):
    """The backup is from before the note was encrypted: what is there now was never opened by that page."""
    one = readable(w, ann)
    before = row(w, one)
    got = ask(w, ann, "PATCH", f"/notes/{one}", revision=1, was_sha256=digest(sn.sealed()), sealed=sn.sealed())
    assert reason(got) == "note_changed" and row(w, one) == before
    for wrong in ("", "0" * 63, "G" * 64):
        assert ask(w, ann, "PATCH", f"/notes/{one}", revision=1, was_sha256=wrong, sealed=sn.sealed())[0] == 422


def test_what_is_kept_beside_is_told_from_the_database_and_not_from_the_request(w, ann):
    """The readable text goes on the word of this answer. Mutation: the digest of what was sent: caught."""
    one = readable(w, ann)
    with w.engine.begin() as on:
        on.exec_driver_sql("CREATE TRIGGER another AFTER UPDATE OF sealed_text ON notes BEGIN "
                           "UPDATE notes SET sealed_text = X'00' WHERE id = NEW.id; END")
    assert beside(w, ann, one)[1] == {"revision": 1, "sha256": ne.digest(bytes(1))}


def test_a_note_from_under_a_higher_limit_can_be_encrypted(w, ann, monkeypatch):
    """Mutation: today's limit asked for: caught. Longer than the note can have made it is refused: what a short one is
    to be replaced by is no longer than a short one."""
    one, two = readable(w, ann, body="x" * 8000), readable(w, ann)
    w.blob = {"note_max_chars": 100}
    sealed = sn.sealed(8 * ne.BLOCK_STEP)
    beside(w, ann, one, sealed=sealed)
    assert confirm(w, ann, one, sealed)[0] == 200
    most = ne.block_of(ne.most_sealed_bytes(100 + 255))
    beside(w, ann, two, sealed=sn.sealed(most))
    before = row(w, two)
    for longer in (ne.block_for(most + 1), 8 * ne.BLOCK_STEP):
        got = ask(w, ann, "PUT", f"/notes/{two}/beside", revision=1, sealed=sn.sealed(longer))
        assert reason(got, 400) == "note_too_long" and row(w, two) == before
    w.blob = {"note_max_chars": 1_000_000}              # the most that can be allowed

    async def signed_in(_authorization):                # asked before a body this long is read
        return live_session.LIVE
    monkeypatch.setattr(live_session, "caller_state", signed_in)
    beside(w, ann, two, sealed=sn.sealed(ne.block_of(ne.most_sealed_bytes(1_000_000 + 255))))


def test_a_long_text_is_read_aside_and_never_for_a_note_that_is_not_ones_own(w, ann, monkeypatch):
    """Mutations: any of the three reads it on the event loop, or the note is looked for after its text was read: each
    caught."""
    ben, mine, read, checked = person(w, name="ben"), readable(w, ann), [], ne.checked

    def seen(*given, **more):
        read.append(threading.current_thread().name)
        return checked(*given, **more)
    monkeypatch.setattr(ne, "checked", seen)

    async def signed_in(_authorization):                # asked before a body this long is read
        return live_session.LIVE
    monkeypatch.setattr(live_session, "caller_state", signed_in)
    long, new = sn.sealed(32 * ne.BLOCK_STEP), str(uuid.uuid4())
    for note, who in ((str(uuid.uuid4()), ann), (mine, ben)):
        got = ask(w, who, "PUT", f"/notes/{note}/beside", revision=1, words_sha256="0" * 64, sealed=long)
        assert got[0] == 404 and read == []
    for method, path, body in (("PUT", f"/notes/{mine}/beside", {"revision": 1}), ("POST", "/notes", {"id": new}),
                               ("PATCH", f"/notes/{new}", {"revision": 1})):
        assert ask(w, ann, method, path, sealed=long, **body)[0] == 200, path
        (thread,) = read
        assert thread.startswith("stored-bytes"), path
        read.clear()


def test_an_encrypted_note_is_held_to_the_length_limit_as_far_as_its_block_tells(w, ann):
    w.blob = {"note_max_chars": 100}
    longest = ne.block_of(max(n for n in (ne.sealed_bytes(b) for b in (*ne.SMALL_BLOCKS, 2 * ne.BLOCK_STEP))
                              if n <= ne.most_sealed_bytes(100 + 255)))
    encrypted(w, ann, **sn.sealed(longest))
    got = ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed=sn.sealed(ne.block_for(longest + 1)))
    assert reason(got, 400) == "note_too_long" and "100" in got[1]["detail"]


# --------------------------------------------------------------------------------------------- what else a note can do

def test_an_encrypted_note_can_be_adopted_and_deleted(w, ann):
    one = encrypted(w, ann)
    with w.factory() as db:
        db.query(m.Note).update({m.Note.adopted: False})
        db.commit()
    listed = ask(w, ann, "GET", "/notes/received")[1]["notes"]
    assert [(n["id"], n["encrypted"], "sealed" in n) for n in listed] == [(one, True, True)]
    status, note = ask(w, ann, "POST", f"/notes/{one}/adopt")
    assert (status, note["adopted"], note["sealed"]) == (200, True, listed[0]["sealed"])
    assert ask(w, ann, "DELETE", f"/notes/{one}")[0] == 200 and row(w, one) is None


def test_the_placeholder_is_never_sent_to_anybody(w, ann):
    """Mutations: the refusal left out of sending, or of making a link: caught."""
    ben, one = person(w, name="ben"), encrypted(w, ann)
    got = ask(w, ann, "POST", f"/notes/{one}/send", recipient_user_id=str(ben))
    assert reason(got) == "note_encrypted" and "Reload the page" in got[1]["detail"]
    w.blob = {"public_note_links_enabled": True}
    got = ask(w, ann, "POST", "/note-links", note_id=one, tag_id=str(uuid.uuid4()))
    assert reason(got) == "note_encrypted" and "Reload the page" in got[1]["detail"]
    with w.factory() as db:
        assert db.query(m.Note).filter_by(owner_id=ben).count() == 0 and db.query(m.NoteLink).count() == 0


def test_no_list_reads_a_version_that_only_waits(w, ann, monkeypatch):
    """It may be megabytes long, and nobody is shown it. Mutation: the columns read for every note: caught."""
    waits, one = readable(w, ann), encrypted(w, ann)
    beside(w, ann, waits)
    handed, real = {}, api._note_dict

    def handing(n, key=None, text=None):
        handed[str(n.id)] = (key, text)
        return real(n, key, text)
    monkeypatch.setattr(api, "_note_dict", handing)
    for path in ("/notes", "/notes?limit=5"):
        handed.clear()
        assert {n["id"] for n in ask(w, ann, "GET", path)[1]["notes"]} == {waits, one}
        assert handed[waits] == (None, None) and None not in handed[one]


def test_a_start_of_the_vault_leaves_what_the_page_made(w, ann):
    one = encrypted(w, ann)
    ask(w, ann, "PATCH", f"/notes/{one}", revision=1, sealed=sn.sealed())
    before = row(w, one)
    with w.factory() as db:
        assert note_migrations.keep_what_was_written_over(db) == note_migrations.drop_versions_kept_beside(db) == 0
        db.commit()
    assert row(w, one) == before
