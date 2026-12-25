"""Notes encrypted in the browser, on a real PostgreSQL in a throwaway container (docker): two requests for one note at
the same moment, a list with long encrypted notes, and a database from before them. Another transaction holds the note
until every request waits for it, so each began before it could see what the other did."""
import asyncio
import json
import re
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from test_notes_encrypted import words
from test_two_at_once_pg import _at_once, engine, person, sessions  # noqa: F401

import _sealed_notes as sn
from _async_run import run_coroutine
from app.api import api_server as api
from app.core import database
from app.core import models as m
from app.core import note_encryption as ne
from app.core import note_encryption_settings, note_takeover
from app.core.note_migrations import keep_what_was_written_over

pytestmark = [pytest.mark.unit, pytest.mark.docker]

WORDS = (ne.PLACEHOLDER_TITLE, ne.PLACEHOLDER_BODY)


@pytest.fixture
def ann(sessions, person, monkeypatch):                                                      # noqa: F811
    """Somebody who may encrypt their notes, and chose to."""
    monkeypatch.setattr(note_encryption_settings, "offered", lambda: True)
    with sessions() as db:
        db.add(m.UserKeyPair(user_id=person, public_key=sn.PUBLIC_KEY, encrypted_private_key="e", fingerprint="f" * 64))
        db.add(m.UserPreference(user_id=person, preferences={api.NOTES_ENCRYPTION_CHOICE: "on"}))
        db.commit()
    return person


def _note(sessions, owner, state="readable", block=ne.SMALL_BLOCKS[0], **more):               # noqa: F811
    """(the id, the bytes beside or in place of the text)."""
    kept = {} if state == "readable" else sn.kept(block)
    raw = kept.get("sealed_text")
    if state == "encrypted":
        kept.update(sealed_at=api.datetime.utcnow(), title=WORDS[0], body=WORDS[1])
    with sessions() as db:
        db.add(m.Note(id=(one := uuid.uuid4()), owner_id=owner,
                      **{"title": "plan", "body": "one", **kept, **more}))
        db.commit()
    return one, raw


def _held(note):
    return f"SELECT 1 FROM notes WHERE id = '{note}'"


def _stands(sessions, note):                                                                 # noqa: F811
    with sessions() as db:
        n = db.get(m.Note, note)
        return n and (n.title, n.body, n.revision, n.sealed_at is not None, n.sealed_text, n.sealed_revision)


def _save(note, who, **change):
    async def ask(db):
        out = await api.update_note(note, api.NoteUpdate(**change), current_user=db.get(m.User, who), db=db)
        return "saved", out["revision"], out.get("sealed")
    return ask


def _confirm(note, who, raw, revision=1):
    async def ask(db):
        out = await api.confirm_note_beside(
            note, api.NoteBesideConfirm(revision=revision, sha256=ne.digest(raw)), current_user=db.get(m.User, who),
            db=db)
        return "confirmed", out["revision"]
    return ask


def _words_of(db, note):
    with sessionmaker(db.get_bind())() as other:            # the request's own session has read nothing yet
        one = other.get(m.Note, note)
        return words(one.title, one.body)


def _keep(note, who, sealed):
    async def ask(db):
        body = api.NoteBeside(revision=1, words_sha256=_words_of(db, note), sealed=sealed)
        out = await api.keep_note_beside(note, body, current_user=db.get(m.User, who), db=db)
        return "kept", out["revision"]
    return ask


def _delete(note, who):
    async def ask(db):
        await api.delete_note(note, current_user=db.get(m.User, who), db=db)
        return "deleted"
    return ask


def test_a_save_between_the_two_steps_is_never_lost(sessions, engine, ann):                   # noqa: F811
    """The one that matters: the text saved after the browser read its encrypted version back. Mutation: the note read
    for the confirmation without its lock, or the revision not asked: the text is gone."""
    for _ in range(3):
        note, raw = _note(sessions, ann, "beside")
        said = _at_once(sessions, engine, _held(note), _confirm(note, ann, raw), _save(note, ann, body="two"))
        if ("saved", 2, None) in said:
            assert 409 in said and _stands(sessions, note) == ("plan", "two", 2, False, None, None), said
        else:                       # the confirmation came first: the page is told, and still has what was typed
            assert sorted(said, key=str) == [("confirmed", 1), 409], said
            assert _stands(sessions, note) == (*WORDS, 1, True, raw, 1)


def test_a_save_that_came_first_ends_the_confirmation(sessions, engine, ann):                 # noqa: F811
    """The order forced: the text changes in the transaction the confirmation waits for."""
    note, raw = _note(sessions, ann, "beside")
    saved = text("UPDATE notes SET body = 'two', revision = 2, sealed_key = NULL, sealed_text = NULL, "
                 f"sealed_key_sha384 = NULL, sealed_revision = NULL WHERE id = '{note}'")
    assert _at_once(sessions, engine, _held(note), _confirm(note, ann, raw),
                    then=lambda on: on.execute(saved)) == [409]
    assert _stands(sessions, note) == ("plan", "two", 2, False, None, None)


def test_a_confirmation_that_came_first_ends_the_save_of_a_page_that_does_not_know(sessions, engine, ann):  # noqa: F811
    """What an older page typed never lands in the place of the encrypted note."""
    note, raw = _note(sessions, ann, "beside")
    done = text(f"UPDATE notes SET sealed_at = now(), title = 'x', body = 'x' WHERE id = '{note}'")
    assert _at_once(sessions, engine, _held(note), _save(note, ann, body="two"),
                    then=lambda on: on.execute(done)) == [409]
    assert _stands(sessions, note) == ("x", "x", 1, True, raw, 1)


def test_two_confirmations_are_one(sessions, engine, ann, monkeypatch):                       # noqa: F811
    note, raw = _note(sessions, ann, "beside")
    told = []
    monkeypatch.setattr(api, "_audit_change", lambda db, actor, action, *a, **k: told.append(action))
    assert _at_once(sessions, engine, _held(note), _confirm(note, ann, raw), _confirm(note, ann, raw)) == [
        ("confirmed", 1), ("confirmed", 1)]
    assert _stands(sessions, note) == (*WORDS, 1, True, raw, 1) and told == ["note_encrypted"]


def test_a_choice_said_again_while_the_task_is_being_found_done_starts_it_again(sessions, engine, ann):  # noqa: F811
    """An older page wrote a readable note after the task looked for one. Mutation: the task's row read without waiting
    for the report being written: the note stays readable and nothing is left to do."""
    _note(sessions, ann)
    with sessions() as db:
        note_takeover.start(db, ann)
        db.commit()
    unit = f"client_task_progress WHERE user_id = '{ann}'"

    async def choose(db):
        out = await api.choose_notes_encryption(api.NotesEncryptionChoice(choice="on"),
                                                current_user=db.get(m.User, ann), db=db)
        return out["choice"]
    found_done = text(f"UPDATE {unit.replace(' WHERE', ' SET state = ' + repr('done') + ', items_done = 4 WHERE')}")
    assert _at_once(sessions, engine, f"SELECT 1 FROM {unit}", choose,
                    then=lambda on: on.execute(found_done)) == ["on"]
    with sessions() as db:
        one = db.query(m.ClientTaskProgress).filter_by(user_id=ann).one()
        assert (one.state, one.items_done, one.completed_at) == ("pending", 0, None)


def test_bytes_replaced_meanwhile_are_not_confirmed_by_the_digest_of_others(sessions, engine, ann):  # noqa: F811
    """Two browsers take the same note over. Mutation: the digest not compared: bytes nobody read back
    become the note."""
    note, raw = _note(sessions, ann, "beside")
    other = sn.sealed()
    said = _at_once(sessions, engine, _held(note), _keep(note, ann, other), _confirm(note, ann, raw))
    title, body, revision, encrypted, stands, of = _stands(sessions, note)
    assert (revision, of) == (1, 1) and 409 in said, said
    if encrypted:
        assert ("confirmed", 1) in said and stands == raw and (title, body) == WORDS
    else:
        assert ("kept", 1) in said and sn.b64(stands) == other["text"] and (title, body) == ("plan", "one")


def test_a_deletion_between_the_two_steps_is_told(sessions, engine, ann):                     # noqa: F811
    note, raw = _note(sessions, ann, "beside")
    gone = text(f"DELETE FROM notes WHERE id = '{note}'")
    assert _at_once(sessions, engine, _held(note), _confirm(note, ann, raw), _keep(note, ann, sn.sealed()),
                    then=lambda on: on.execute(gone)) == [404, 404]
    note, raw = _note(sessions, ann, "beside")
    said = _at_once(sessions, engine, _held(note), _confirm(note, ann, raw), _delete(note, ann))
    assert "deleted" in said and _stands(sessions, note) is None, said


def test_of_two_encrypted_saves_from_one_revision_exactly_one_is_kept(sessions, engine, ann):  # noqa: F811
    """Mutation: the note read without its lock: both are answered as saved, and one text is gone."""
    note, _raw = _note(sessions, ann, "encrypted")
    mine, yours = sn.sealed(), sn.sealed()
    said = _at_once(sessions, engine, _held(note), _save(note, ann, sealed=mine, revision=1),
                    _save(note, ann, sealed=yours, revision=1))
    assert said.count(409) == 1, said
    ((_word, revision, answered),) = [one for one in said if one != 409]
    *_rest, stands, of = _stands(sessions, note)
    assert (revision, of) == (2, 2) and answered in (mine, yours) and sn.b64(stands) == answered["text"]


def test_the_text_a_save_began_from_is_compared_after_the_wait(sessions, engine, ann):         # noqa: F811
    """Another text of the same revision comes in the transaction the save waits for. Mutation: the note compared as it
    was read before the lock: caught."""
    note, raw = _note(sessions, ann, "encrypted")
    other = sn.text()
    said = _at_once(sessions, engine, _held(note),
                    _save(note, ann, sealed=sn.sealed(), revision=1, was_sha256=ne.digest(raw)),
                    then=lambda on: on.execute(text(f"UPDATE notes SET sealed_text = :t WHERE id = '{note}'"),
                                               {"t": other}))
    assert said == [409] and _stands(sessions, note) == (*WORDS, 1, True, other, 1)


def test_a_note_made_readable_beside_an_encrypted_save_keeps_one_of_the_two(sessions, engine, ann):  # noqa: F811
    note, _raw = _note(sessions, ann, "encrypted")
    sealed = sn.sealed()
    said = _at_once(sessions, engine, _held(note), _save(note, ann, sealed=sealed, revision=1),
                    _save(note, ann, title="plan", body="two", readable=True, revision=1))
    assert said.count(409) == 1, said
    title, body, revision, encrypted, stands, of = _stands(sessions, note)
    assert revision == 2
    assert (title, body, stands, of) == (("plan", "two", None, None) if not encrypted
                                         else (*WORDS, sn.base64.b64decode(sealed["text"]), 2))


def test_two_new_notes_with_one_id_are_one(sessions, engine, ann):                            # noqa: F811
    one = uuid.uuid4()

    def new(sealed):
        async def ask(db):
            out = await api.create_note(api.NoteIn(id=one, sealed=sealed), current_user=db.get(m.User, ann), db=db)
            return out["sealed"]
        return ask
    first, second = sn.sealed(), sn.sealed()
    said = _at_once(sessions, engine, f"SELECT 1 FROM users WHERE id = '{ann}'", new(first), new(second))
    assert said.count(409) == 1 and [s for s in said if s != 409][0] in (first, second), said
    assert _stands(sessions, one)[2:4] == (1, True)


def test_the_star_of_an_encrypted_note_answers_one_revision_and_its_own_text(sessions, engine, ann):  # noqa: F811
    note, _raw = _note(sessions, ann, "encrypted")
    sealed = sn.sealed()
    said = _at_once(sessions, engine, _held(note), _save(note, ann, sealed=sealed, revision=1),
                    _save(note, ann, is_favorite=True))
    for _word, revision, answered in said:
        assert (answered == sealed) == (revision == 2), said


def test_a_list_reads_each_note_with_its_own_text_and_knows_how_long_it_is(sessions, ann, monkeypatch):  # noqa: F811
    """Mutation: the encrypted texts left out of what a list weighs: a hundred long ones would be held at once."""
    from app.core import long_lists
    long_block = 8 * ne.BLOCK_STEP                  # answered whole; in parts it is in tests/test_note_encryption.py
    long, raw = _note(sessions, ann, "encrypted", long_block)
    waits, _raw = _note(sessions, ann, "beside", long_block)
    short, _raw = _note(sessions, ann)
    weighed, real = [], long_lists.answer
    monkeypatch.setattr(long_lists, "answer", lambda db, name, rows, *a, **k: weighed.extend(rows) or real(
        db, name, rows, *a, **k))
    with sessions() as db:
        said = run_coroutine(api.list_notes(current_user=db.get(m.User, ann), db=db, page=None))
    notes = {n["id"]: n for n in said["notes"]}
    assert notes[str(long)]["sealed"]["text"] == sn.b64(raw)
    assert all("sealed" not in notes[str(one)] for one in (waits, short))
    size = {one: int(n) for one, n in weighed}
    assert len(sn.b64(raw)) - 4 <= size[long] <= len(sn.b64(raw)) + 1000 and size[waits] < 1000


@pytest.mark.parametrize("block", (ne.SMALL_BLOCKS[0], 8 * ne.BLOCK_STEP), ids=("short", "long"))
def test_an_encrypted_copy_is_opened_whole(sessions, ann, monkeypatch, block):                 # noqa: F811
    """A long one from a thread, under a place in memory. PostgreSQL counts in decimals where SQLite does not.
    Mutation: the size taken as the database gives it."""
    from app.core import opened_note, rate_limiter
    monkeypatch.setattr(database, "SessionLocal", sessions)
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: {"public_note_links_enabled": True})
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.10")
    monkeypatch.setattr(api._notelink_attempts, "locked", lambda token_hash: False)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    token, raw = uuid.uuid4().hex, sn.text(block)
    key = sn.b64(ne.LINK_WRAP_HEADER + b"k" * (ne.WRAP_BYTES - len(ne.LINK_WRAP_HEADER)))
    with sessions() as db:
        db.add(m.NoteLink(id=(link := uuid.uuid4()), owner_id=ann, token_hash=api._notelink_token_hash(token),
                          token_len=len(token), title_snapshot=ne.PLACEHOLDER_TITLE, secret_kind="none",
                          body_snapshot=ne.PLACEHOLDER_LINK_BODY, encrypted=True, sealed_key=key, sealed_text=raw))
        db.commit()
    parts = []

    async def never():
        await asyncio.sleep(3600)

    async def send(message):
        parts.append(message.get("body", b""))

    async def go():
        with sessions() as db:
            said = await api.redeem_note_link(token, api.NoteLinkRedeem(), None, db)
        if not isinstance(said, opened_note.OpenedNote):
            return said, False
        await said({"type": "http"}, never, send)
        return json.loads(b"".join(parts)), True
    said, long = run_coroutine(go())
    assert long == (block != ne.SMALL_BLOCKS[0]) and said["sealed_text"] == sn.b64(raw)
    with sessions() as db:
        assert db.get(m.NoteLink, link).use_count == 1


# --------------------------------------------------------------------------------------------- a database from before

COLUMNS = "sealed_key", "sealed_text", "sealed_key_sha384", "sealed_revision", "sealed_at"


def _shape(on):
    columns = on.execute(text(
        "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE "
        "table_schema = current_schema() AND table_name = 'notes' AND column_name LIKE 'sealed%' ORDER BY 1")).all()
    checks = on.execute(text("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = "
                             "'notes'::regclass AND conname LIKE 'ck_note_sealed%' ORDER BY 1")).all()
    index = on.execute(text("SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_note_sealed'")).scalar()
    return [tuple(c) for c in columns], [tuple(c) for c in checks], index


def test_a_database_from_before_gets_the_same_table_with_no_note_written_anew(sessions, engine, ann):  # noqa: F811
    """Mutation: a column, a check or the index left out of the statements of a start, or another than the model has."""
    note, _raw = _note(sessions, ann)

    def file_of_the_table(on):
        return on.execute(text("SELECT pg_relation_filenode('notes')")).scalar_one()
    with engine.begin() as on:
        fresh = _shape(on)
        assert [c[0] for c in fresh[0]] == sorted(COLUMNS) and len(fresh[1]) == 2 and fresh[2]
        on.execute(text("DELETE FROM notes WHERE sealed_key IS NOT NULL"))
        for column in COLUMNS:
            on.execute(text(f"ALTER TABLE notes DROP COLUMN {column}"))
        assert _shape(on) == ([], [], None)
        before = file_of_the_table(on)
    for _ in range(2):                                                                        # at every start
        for statement in api.NOTE_SEALED_DDL:
            with engine.begin() as on:
                on.exec_driver_sql(statement)
        with engine.begin() as on:
            assert _shape(on) == fresh and file_of_the_table(on) == before
    assert _stands(sessions, note) == ("plan", "one", 1, False, None, None)
    # What the release before this one writes still goes in, and is a readable note.
    with engine.begin() as on:
        on.execute(text("INSERT INTO notes (id, owner_id, title, body, revision, is_favorite, adopted, created_at, "
                        "updated_at) VALUES (:id, :owner, 'old', 'plain', 1, false, true, now(), now())"),
                   {"id": (later := uuid.uuid4()), "owner": ann})
    assert _stands(sessions, later) == ("old", "plain", 1, False, None, None)


def test_the_statements_of_a_start_hold_these(sessions, engine):                              # noqa: F811
    import inspect
    assert re.search(r"\*NOTE_SEALED_DDL,\s+\*NOTE_LINK_SEALED_DDL,",
                     inspect.getsource(api._run_lightweight_migrations))


LINK_COLUMNS = "sealed_key", "sealed_text", "encrypted"


def _link_shape(on):
    columns = on.execute(text(
        "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE "
        "table_schema = current_schema() AND table_name = 'note_public_links' AND column_name IN "
        "('sealed_key', 'sealed_text', 'encrypted') ORDER BY 1")).all()
    check = on.execute(text("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = "
                            "'note_public_links'::regclass AND conname = 'ck_note_link_sealed'")).scalar()
    return [tuple(c) for c in columns], check


def test_the_links_of_a_database_from_before_stay_what_they_are(sessions, engine, ann):        # noqa: F811
    """The same columns and check as a new table has, and an old link counts as one that is not encrypted, also one the
    release before writes after a rollback. Mutation: a statement left out, or another than the model has."""
    def older(on, one):
        on.execute(text("INSERT INTO note_public_links (id, owner_id, title_snapshot, body_snapshot, token_hash, "
                        "token_len, secret_kind, use_count, view_count, revoked, created_at) VALUES (:id, :owner, "
                        "'plan', 'one', :hash, 20, 'none', 0, 0, false, now())"),
                   {"id": one, "owner": ann, "hash": uuid.uuid4().hex * 2})
    before, after = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as on:
        fresh = _link_shape(on)
        assert [c[0] for c in fresh[0]] == sorted(LINK_COLUMNS) and fresh[1]
        for column in LINK_COLUMNS:
            on.execute(text(f"ALTER TABLE note_public_links DROP COLUMN {column}"))
        assert _link_shape(on) == ([], None)
        older(on, before)
    for _ in range(2):                                                                        # at every start
        for statement in api.NOTE_LINK_SEALED_DDL:
            with engine.begin() as on:
                on.exec_driver_sql(statement)
        with engine.begin() as on:
            assert _link_shape(on) == fresh
    with engine.begin() as on:
        older(on, after)
    with sessions() as db:
        assert [(db.get(m.NoteLink, one).encrypted, db.get(m.NoteLink, one).sealed_text) for one in (before, after)
                ] == [(False, None)] * 2
    for values in ("encrypted = true", "sealed_key = 'k'", "sealed_text = 'k'", "sealed_key = 'k', sealed_text = 'k'",
                   "encrypted = true, sealed_key = 'k'", "encrypted = true, sealed_text = 'k'"):
        with pytest.raises(IntegrityError), engine.begin() as on:
            on.execute(text(f"UPDATE note_public_links SET {values} WHERE id = '{before}'"))


@pytest.mark.parametrize("values", ["sealed_key = 'k'", "sealed_text = 'k'", "sealed_revision = 1",
                                    "sealed_at = now()", "sealed_key = 'k', sealed_text = 'k'",
                                    "sealed_key = 'k', sealed_text = 'k', sealed_revision = 1"])
def test_the_database_refuses_half_an_encrypted_note(sessions, engine, ann, values):          # noqa: F811
    note, _raw = _note(sessions, ann)
    with pytest.raises(IntegrityError), engine.begin() as on:
        on.execute(text(f"UPDATE notes SET {values} WHERE id = '{note}'"))


def test_a_start_after_an_older_release_gives_the_note_back(sessions, engine, ann):           # noqa: F811
    with sessions() as db:                                  # what another test left written over is not counted here
        keep_what_was_written_over(db)
        db.commit()
    note, raw = _note(sessions, ann, "encrypted")
    with engine.begin() as on:                              # typed into the placeholder, and counted as a change
        on.execute(text("UPDATE notes SET title = 'Shopping', body = 'two lemons', revision = 2 "
                        f"WHERE id = '{note}'"))
    with sessions() as db:
        assert keep_what_was_written_over(db) == 1
        db.commit()
    assert _stands(sessions, note) == (*WORDS, 1, True, raw, 1)
    with sessions() as db:
        (new,) = db.query(m.Note).filter(m.Note.owner_id == ann, m.Note.id != note)
        assert (new.title, new.body, new.sealed_key) == ("Shopping", "two lemons", None)
