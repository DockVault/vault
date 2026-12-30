"""An encrypted note sent to somebody, on a real PostgreSQL in a throwaway container (docker): two requests at the same
moment, and an account that is deleted meanwhile. Another transaction holds a row until every request waits for it."""
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import text

from test_deleted_vault_dirs_pg import _retire_trigger_statements
from test_two_at_once_pg import _at_once, _person, _request, engine, sessions  # noqa: F401

import _sealed_notes as sn
from _async_run import run_coroutine
from app.api import api_server as api
from app.core import models as m
from app.core import note_encryption as ne
from app.core import note_encryption_settings, note_migrations

pytestmark = [pytest.mark.unit, pytest.mark.docker]

WORDS = (ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY)


class Town:
    """Ann, who has an encrypted note, and Ben, each with a key."""


@pytest.fixture
def town(sessions, monkeypatch):                                                             # noqa: F811
    monkeypatch.setattr(note_encryption_settings, "offered", lambda: True)
    t = Town()
    t.told = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, title, **more: t.told.append(ids))
    t.ann, t.ben, t.keys = _person(sessions), _person(sessions), {}
    with sessions() as db:
        for who in (t.ann, t.ben):
            public, t.keys[who] = sn.account_key()
            db.add(m.UserKeyPair(user_id=who, public_key=public, encrypted_private_key="e", fingerprint="f" * 64))
        db.add(m.UserPreference(user_id=t.ben, preferences={api.NOTES_ENCRYPTION_CHOICE: "on"}))
        kept = {**sn.kept(), "sealed_key_sha384": t.keys[t.ann]}
        db.add(m.Note(id=(note := uuid.uuid4()), owner_id=t.ann, title=WORDS[0], body=WORDS[1],
                      sealed_at=api.datetime.utcnow(), **kept))
        db.commit()
    t.note = note
    return t


def _send(t, copy, to=None):
    async def ask(db):
        body = api.NoteSend(recipient_user_id=to or t.ben, copy=copy)
        await api.send_note(t.note, body, request=_request(), current_user=db.get(m.User, t.ann), db=db)
        return "sent"
    return ask


def _copy(t):
    return sn.copy(t.keys[t.ben], t.keys[t.ann])


def _waiting(sessions, t):                                                                   # noqa: F811
    """A copy that waits under "Sent to me": (its id, the SHA-256 of its text)."""
    copy = _copy(t)
    with sessions() as db:
        assert run_coroutine(_send(t, copy)(db)) == "sent"
    return uuid.UUID(copy["id"]), ne.digest(sn.base64.b64decode(copy["sealed"]["text"]))


def _add(t, note, was, **as_what):
    async def ask(db):
        body = api.NoteAdopt(revision=1, was_sha256=was, **as_what)
        out = await api.adopt_note(note, body, current_user=db.get(m.User, t.ben), db=db)
        return "added", out["encrypted"]
    return ask


def _delete(t, note):
    async def ask(db):
        await api.delete_note(note, current_user=db.get(m.User, t.ben), db=db)
        return "deleted"
    return ask


def _held(note):
    return f"SELECT 1 FROM notes WHERE id = '{note}'"


def _row(sessions, note):                                                                    # noqa: F811
    with sessions() as db:
        n = db.get(m.Note, note)
        return n and (n.owner_id, n.title, n.body, n.revision, n.adopted, n.sealed_at is not None, n.sealed_text)


def test_a_sending_that_is_repeated_makes_one_copy(sessions, engine, town):                   # noqa: F811
    """A page that heard no answer sends the same copy again."""
    copy = _copy(town)
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{town.ben}'", _send(town, copy),
                    _send(town, copy))
    assert sorted(map(str, said)) == ["409", "sent"] and town.told == [[str(town.ben)]]
    assert _row(sessions, uuid.UUID(copy["id"])) == (town.ben, *WORDS, 1, False, True,
                                                     sn.base64.b64decode(copy["sealed"]["text"]))


def test_a_copy_that_was_deleted_does_not_come_back_under_its_id(sessions, engine, town):      # noqa: F811
    """However it went: by itself, or with the account that had it. The database writes the id down, and a deletion
    that is under way is waited for by nobody. Mutation: no trigger for notes: caught."""
    with engine.begin() as on:
        for statement in _retire_trigger_statements():
            on.exec_driver_sql(statement)

    def again(copy, to=None):
        with sessions() as db:
            with pytest.raises(HTTPException) as refused:
                run_coroutine(_send(town, copy, to)(db))
            return refused.value.status_code, refused.value.more["reason"]
    copy, other = _copy(town), _copy(town)
    for one in (copy, other):
        with sessions() as db:
            assert run_coroutine(_send(town, one)(db)) == "sent"
    there = again(copy)
    with sessions() as db:
        assert run_coroutine(_delete(town, uuid.UUID(copy["id"]))(db)) == "deleted"
    assert again(copy) == there == (409, "note_id_taken")
    town.told.clear()
    with sessions() as db:
        cy, public = _person(sessions), sn.account_key()
        db.add(m.UserKeyPair(user_id=cy, public_key=public[0], encrypted_private_key="e", fingerprint="f" * 64))
        db.commit()
        db.execute(text("DELETE FROM users WHERE id = :b"), {"b": town.ben})
        db.commit()
    for_cy = {**sn.copy(public[1], town.keys[town.ann]), "id": other["id"]}
    assert again(for_cy, cy) == there and town.told == []
    with sessions() as db:
        spent = db.query(m.RetiredObjectId.kind).filter(
            m.RetiredObjectId.id.in_([uuid.UUID(one["id"]) for one in (copy, other)])).all()
        assert spent == [(m.RetiredObjectId.KIND_NOTE,)] * 2


def test_somebody_whose_account_goes_meanwhile_is_sent_nothing(sessions, engine, town):       # noqa: F811
    """Mutation: what the database refused passed on as it came: caught (an error of the server's)."""
    copy = _copy(town)
    gone = text(f"DELETE FROM users WHERE id = '{town.ben}'")
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{town.ben}'", _send(town, copy),
                    then=lambda on: on.execute(gone)) == [404]
    assert _row(sessions, uuid.UUID(copy["id"])) is None and town.told == []


@pytest.mark.parametrize("encrypted", (True, False))
def test_a_sender_whose_account_goes_meanwhile_sends_nothing(sessions, engine, town, encrypted):    # noqa: F811
    """They are answered as somebody who is gone when the request comes. Mutation: the sender not looked for: caught
    (the server says it is busy, and the page tries again)."""
    copy = _copy(town) if encrypted else None
    if not encrypted:
        with engine.begin() as on:
            on.execute(text("UPDATE notes SET title = 'plan', body = 'one', sealed_at = NULL, sealed_text = NULL, "
                            "sealed_key = NULL, sealed_key_sha384 = NULL, sealed_revision = NULL "
                            f"WHERE id = '{town.note}'"))
    gone = text(f"DELETE FROM users WHERE id = '{town.ann}'")
    assert _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{town.ann}'", _send(town, copy),
                    then=lambda on: on.execute(gone)) == [401]
    with sessions() as db:
        assert db.query(m.Note).filter(m.Note.owner_id == town.ben).count() == 0
        assert db.get(m.User, town.ben) is not None
    assert town.told == []


def test_of_two_that_add_it_at_once_one_does(sessions, engine, town):                         # noqa: F811
    """One keeps it to themselves, the other lets administrators read it: what the first said stands. Mutation: the note
    read without its lock: caught."""
    note, was = _waiting(sessions, town)
    own = sn.sealed(key_sha384=town.keys[town.ben])
    said = _at_once(sessions, engine, _held(note), _add(town, note, was, sealed=own),
                    _add(town, note, was, title="plan", body="one"))
    assert said.count(409) == 1, said
    ((_word, encrypted),) = [one for one in said if one != 409]
    _who, title, body, revision, adopted, stands, raw = _row(sessions, note)
    assert (revision, adopted, stands) == (2, True, encrypted)
    assert (title, body, raw) == ((*WORDS, sn.base64.b64decode(own["text"])) if encrypted else ("plan", "one", None))


def test_one_that_is_deleted_meanwhile_is_not_added(sessions, engine, town):                  # noqa: F811
    note, was = _waiting(sessions, town)
    said = _at_once(sessions, engine, _held(note), _delete(town, note),
                    _add(town, note, was, sealed=sn.sealed(key_sha384=town.keys[town.ben])))
    assert "deleted" in said and _row(sessions, note) is None, said


def test_a_sender_whose_account_is_deleted_leaves_what_they_sent(sessions, engine, town):     # noqa: F811
    note, _was = _waiting(sessions, town)
    before = _row(sessions, note)
    with engine.begin() as on:
        on.execute(text(f"DELETE FROM users WHERE id = '{town.ann}'"))
    assert _row(sessions, note) == before and _row(sessions, town.note) is None
    with sessions() as db:
        assert db.get(m.Note, note).sent_from_user_id is None


def test_a_start_after_an_older_release_gives_an_unopened_one_back(sessions, engine, town):   # noqa: F811
    note, _was = _waiting(sessions, town)
    with engine.begin() as on:                              # such a release only moves the note
        on.execute(text(f"UPDATE notes SET adopted = true WHERE id = '{note}'"))
    with sessions() as db:
        assert note_migrations.put_back_among_the_received(db) == 1
        db.commit()
    assert _row(sessions, note)[3:6] == (1, False, True)
