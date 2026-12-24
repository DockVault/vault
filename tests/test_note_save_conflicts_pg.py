"""Saves of one note at the same moment, and the column that tells them apart on a database from before it, on a real
PostgreSQL in a throwaway container (docker). Another transaction holds the note until both saves wait for it, so each
began before it could see what the other wrote."""
import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import event, text

from test_two_at_once_pg import _at_once, engine, person, sessions  # noqa: F401
from app.api import api_server as api
from app.core import models as m
from app.core.note_migrations import backfill_note_content

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def note(sessions, person):                                                                  # noqa: F811
    with sessions() as db:
        db.add(m.Note(id=(one := uuid.uuid4()), owner_id=person, title="plan", body="one"))
        db.commit()
    return one


def _save(note, person, **change):                                                           # noqa: F811
    async def ask(db):
        out = await api.update_note(note, api.NoteUpdate(**change), current_user=db.get(m.User, person), db=db)
        return out["title"], out["body"], out["revision"]
    return ask


def _stands(sessions, note):                                                                 # noqa: F811
    with sessions() as db:
        n = db.get(m.Note, note)
        return n.title, n.body, n.revision


def _held(note):
    return f"SELECT 1 FROM notes WHERE id = '{note}'"


def test_of_two_saves_from_one_revision_exactly_one_is_kept(sessions, engine, person, note):  # noqa: F811
    """Mutation: the note read without its lock: both are answered as saved, and one text is gone."""
    said = _at_once(sessions, engine, _held(note), _save(note, person, body="mine", revision=1),
                    _save(note, person, body="yours", revision=1))
    assert said.count(409) == 1, said
    (kept,) = [one for one in said if one != 409]
    assert kept in (("plan", "mine", 2), ("plan", "yours", 2)) and _stands(sessions, note) == kept


def test_two_saves_that_name_no_revision_are_both_done_and_counted(sessions, engine, person, note):  # noqa: F811
    """As before, the last one stands; what neither named stays, and a title and a text saved apart are both kept."""
    said = _at_once(sessions, engine, _held(note), _save(note, person, body="mine"), _save(note, person, title="new"))
    assert sorted(one[2] for one in said) == [2, 3], said
    assert _stands(sessions, note) == ("new", "mine", 3)


def test_a_save_beside_the_deletion_of_the_note_is_told_that_it_is_gone(sessions, engine, person, note):  # noqa: F811
    gone = text(f"DELETE FROM notes WHERE id = '{note}'")
    assert _at_once(sessions, engine, _held(note), _save(note, person, body="mine", revision=1),
                    then=lambda on: on.execute(gone)) == [404]


def test_the_answer_is_what_this_save_left_not_a_later_one(sessions, engine, person, note):   # noqa: F811
    """Whoever goes on from the revision in the answer would otherwise replace a text they never saw. Mutation: the
    note read back after the commit."""
    from _async_run import run_coroutine
    with sessions() as db:
        def another(_session):
            with engine.begin() as on:
                on.execute(text(f"UPDATE notes SET body = 'later', revision = revision + 1 WHERE id = '{note}'"))
        event.listen(db, "after_commit", another, once=True)
        assert run_coroutine(_save(note, person, body="mine", revision=1)(db)) == ("plan", "mine", 2)
    assert _stands(sessions, note) == ("plan", "later", 3)


def _start_statement():
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    (found,) = re.findall(r'"(ALTER TABLE notes ADD COLUMN IF NOT EXISTS revision [^"]+)"', source)
    return found


def test_an_older_database_gets_the_column_without_its_notes_being_written_anew(sessions, engine, person):  # noqa: F811
    old = uuid.uuid4()
    insert = text("INSERT INTO notes (id, owner_id, title, body, is_favorite, adopted, created_at, updated_at) "
                  "VALUES (:id, :owner, 'old', 'plain', false, true, now(), now())")          # as an older release does

    def shape(on):
        return on.execute(text(
            "SELECT data_type, is_nullable, column_default FROM information_schema.columns WHERE table_schema = "
            "current_schema() AND table_name = 'notes' AND column_name = 'revision'")).first()

    def file_of_the_table(on):
        return on.execute(text("SELECT pg_relation_filenode('notes')")).scalar_one()
    with engine.begin() as on:
        fresh = shape(on)
        on.execute(text("ALTER TABLE notes DROP COLUMN revision"))
        on.execute(insert, {"id": old, "owner": person})
        before = file_of_the_table(on)
    for _ in range(2):                                                                        # at every start
        with engine.begin() as on:
            on.execute(text(_start_statement()))
            assert tuple(shape(on)) == tuple(fresh) == ("integer", "NO", "1")
            assert file_of_the_table(on) == before, "the table was written anew"
    with sessions() as db:
        assert backfill_note_content(db) >= 1                      # seals the old text, which changes none of it
        db.commit()
    assert _stands(sessions, old) == ("old", "plain", 1)
    with engine.begin() as on:
        assert on.execute(text(f"SELECT body FROM notes WHERE id = '{old}'")).scalar_one().startswith("nenc1:")
        on.execute(insert, {"id": (later := uuid.uuid4()), "owner": person})                  # and after going back
    assert _stands(sessions, later) == ("old", "plain", 1)
