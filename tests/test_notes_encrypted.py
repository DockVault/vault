"""Notes encrypted in the browser, as the page meets them (app/api/api_server.py, the notes routes), offline: each state
a note can be in, each change of it and each refusal, by reason. What two requests at once do is in
tests/test_notes_encrypted_pg.py, what the database keeps in tests/test_note_sealed_states.py, and what the server takes
for an encrypted note in tests/test_note_encryption_shape.py."""
import base64
import uuid
from datetime import datetime

import pytest
from fastapi import Depends

from test_hybrid_key_routes import _asgi, person, world  # noqa: F401  (a fixture and what drives a request)

import _sealed_notes as sn

from app.api import api_server as api
from app.core import database
from app.core import models as m
from app.core import note_encryption as ne
from app.core import note_encryption_settings, note_migrations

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


def ask(w, who, method, path, **body):
    """(status, answer) of one request as ``who``."""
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
                          of=n.sealed_revision, at=n.sealed_at, updated=n.updated_at, star=n.is_favorite)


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
    assert (kept["of"], bool(kept["at"])) == (1, True)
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
    assert reason(got) == "note_encrypted" and got[1]["detail"] == "This note is encrypted. Reload the page."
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
    """Mutations: the setting or the choice asked for; the encrypted bytes kept: caught."""
    one = encrypted(w, ann)
    w.offered = False
    ask(w, ann, "PUT", "/notes/encryption-choice", choice="later")
    w.audits.clear()
    text = {"title": "plan", "body": "buy bread"}
    got = ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=4, **text)
    assert reason(got) == "note_changed" and got[1]["revision"] == 1
    status, note = ask(w, ann, "PATCH", f"/notes/{one}", readable=True, revision=1, **text)
    assert status == 200 and "sealed" not in note
    assert (note["title"], note["body"], note["revision"], note["encrypted"]) == ("plan", "buy bread", 2, False)
    kept = row(w, one)
    assert [kept[k] for k in ("key", "text", "of", "at")] == [None] * 4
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
    assert beside(w, ann, one, sealed=first) == (200, {"revision": 1})
    assert beside(w, ann, one, sealed=sealed) == (200, {"revision": 1})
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
    assert row(w, one)["body"] == "two" and row(w, one)["key"] is None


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
           "swapped": {"key": sealed["text"], "text": sealed["key"]}}[spoil]
    one, other = readable(w, ann), encrypted(w, ann)
    before = row(w, one), row(w, other)
    for got in (ask(w, ann, "POST", "/notes", id=str(uuid.uuid4()), sealed=bad),
                ask(w, ann, "PUT", f"/notes/{one}/beside", revision=1, sealed=bad),
                ask(w, ann, "PATCH", f"/notes/{one}", revision=1, sealed=bad),
                ask(w, ann, "PATCH", f"/notes/{other}", revision=1, sealed=bad)):
        assert reason(got, 400) == "note_not_sealed"
    assert (row(w, one), row(w, other)) == before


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
    assert reason(got) == "note_encrypted" and "cannot be sent" in got[1]["detail"]
    w.blob = {"public_note_links_enabled": True}
    got = ask(w, ann, "POST", "/note-links", note_id=one, tag_id=str(uuid.uuid4()))
    assert reason(got) == "note_encrypted" and "cannot be shared by a link" in got[1]["detail"]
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
