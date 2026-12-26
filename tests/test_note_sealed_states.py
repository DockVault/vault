"""The three states of a note (readable, an encrypted version beside it, encrypted) as the database keeps them, offline:
what the constraints refuse, the row that keeps an older release from starting, and what a start sets right after such a
release ran all the same (app/core/note_encryption_marker.py, app/core/note_migrations.py)."""
import uuid
from datetime import datetime

import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import IntegrityError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _sealed_notes as sn  # noqa: E402
from _kept_db import kept_database  # noqa: E402

from app.core import data_requirements as dr  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import note_encryption as ne  # noqa: E402
from app.core import note_encryption_marker as marker  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.core.note_migrations import (  # noqa: E402
    backfill_note_content, drop_versions_kept_beside, keep_what_was_written_over,
)

pytestmark = pytest.mark.unit

WHEN = datetime(2026, 12, 1, 8, 0, 0)
WORDS = {"title": ne.PLACEHOLDER_TITLE, "body": ne.PLACEHOLDER_BODY}


@pytest.fixture
def make(monkeypatch):
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    with kept_database() as (factory, _engine):
        yield factory


@pytest.fixture
def db(make):
    with make() as session:
        session.expire_on_commit = False
        yield session


def _person(db):
    who = m.User(id=uuid.uuid4(), username="p" + uuid.uuid4().hex[:8], password_hash="x", role=m.RoleEnum.USER,
                 is_active=True)
    db.add(who)
    db.flush()
    return who


def _note(db, owner, state="readable", **values):
    kept = {} if state == "readable" else sn.kept()
    if state == "encrypted":
        kept.update(sealed_at=WHEN, **WORDS)
    n = m.Note(id=uuid.uuid4(), owner_id=owner.id, updated_at=WHEN,
               **{"title": "plan", "body": "buy bread", **kept, **values})
    db.add(n)
    db.commit()
    return n


def _marked(db):
    if not rbm._has_table(db, rbm.TABLE):
        return False
    return rbm._row_there(db, marker.KEY)


@pytest.mark.parametrize("columns", [
    {"sealed_key": "k"}, {"sealed_text": b"t"}, {"sealed_at": WHEN}, {"sealed_revision": 1},
    {"sealed_key": "k", "sealed_text": b"t"}, {"sealed_key": "k", "sealed_revision": 1}, {"sealed_key_sha384": "h"},
    {"sealed_key": "k", "sealed_text": b"t", "sealed_revision": 1}])
def test_no_note_is_kept_with_half_of_what_makes_it_encrypted(db, columns):
    """Mutation: either constraint left out of the model: caught."""
    owner = _person(db)
    db.add(m.Note(owner_id=owner.id, title="t", body="b", **columns))
    with pytest.raises(IntegrityError):
        db.commit()


def test_the_long_text_is_read_only_where_it_is_asked_for(db):
    """Mutation: the columns not deferred: a list of notes would read megabytes it does not show."""
    owner = _person(db)
    one = _note(db, owner, "beside").id
    db.expunge_all()
    said = []
    event.listen(db.get_bind(), "before_cursor_execute", lambda *a: said.append(a[2]))
    n = db.get(m.Note, one)
    assert n.title == "plan" and n.sealed_at is None
    assert said and not any("sealed_text" in one for one in said)
    assert ne.block_of(len(n.sealed_text)) and any("sealed_text" in one for one in said)


# --------------------------------------------------------------------------- the row for older releases

def test_the_row_is_there_exactly_while_a_note_is_encrypted(db):
    """Mutations: the row held by a version that only stands beside, a deleted note not noticed, a note made readable
    not noticed: each caught."""
    owner = _person(db)
    _note(db, owner)
    beside = _note(db, owner, "beside")
    assert not marker.holds(db) and not _marked(db)
    beside.sealed_at, beside.title, beside.body = WHEN, *WORDS.values()
    db.commit()
    assert _marked(db)
    beside.sealed_at = beside.sealed_key = beside.sealed_text = None
    beside.sealed_key_sha384 = beside.sealed_revision = None
    db.commit()
    assert not _marked(db)
    first, second = _note(db, owner, "encrypted"), _note(db, owner, "encrypted")
    assert _marked(db)
    db.delete(first)
    db.commit()
    assert _marked(db)
    db.delete(second)
    db.commit()
    assert not _marked(db)


def test_a_deleted_accounts_notes_hold_the_row_no_longer(db):
    """On PostgreSQL its notes go by the foreign key, which no listener sees; the deletion of the account asks for them.
    Mutation: the notes left out of what a deleted account moves: caught."""
    assert rbm.ENCRYPTED_NOTES in rbm._CHANGES["users"][1]
    owner = _person(db)
    db.commit()
    assert rbm.ENCRYPTED_NOTES in rbm._moved(owner, 1)


def test_an_earlier_release_refuses_to_start_on_it_and_is_told_the_way_back(db):
    owner = _person(db)
    _note(db, owner, "encrypted")
    for version in ("0.40.0", "0.41.0", "0.41.9"):
        assert marker.KEY in {r.key for r in dr.unmet(dr.read_requirements(db.connection()), version)}
    assert marker.KEY not in {r.key for r in dr.unmet(dr.read_requirements(db.connection()), "0.43.0")}
    reason, undo = rbm.texts(marker.KEY)
    assert "release before 0.43.0 cannot show them" in reason
    assert undo.startswith("Only the people themselves can undo it: ask each of them") and "DockVault 0.43.0" in undo


def test_what_the_marker_says_reads_the_rows_is_there():
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    for reader in marker.READERS:
        path, name = reader.split(":")
        assert re.search(rf"^\s*(?:async\s+)?(?:def\s+)?{name}\s*\(", (root / path).read_text(encoding="utf-8"), re.M)


# --------------------------------------------------------------------------- after an older release ran

def _as_an_older_release_writes(db, note_id, **fields):
    """It knows the title and the body, and seals them as this one does."""
    from app.core.security import encrypt_note_field
    for field, value in fields.items():
        db.execute(text(f"UPDATE notes SET {field} = :v WHERE id = :id"),
                   {"v": encrypt_note_field(note_id, value, field) if value else value, "id": note_id.hex})
    db.commit()
    db.expunge_all()


def _all(db, owner):
    db.expunge_all()
    return {n.id: n for n in db.query(m.Note).filter(m.Note.owner_id == owner.id)}


def test_what_was_written_over_an_encrypted_note_becomes_a_note_and_the_words_come_back(db):
    """Mutations: the words not put back, the new note given to nobody or not made, the encrypted bytes touched: each
    caught."""
    ann, ben = _person(db), _person(db)
    hers, his = _note(db, ann, "encrypted"), _note(db, ben, "encrypted")
    kept = (hers.sealed_key, hers.sealed_text)
    _as_an_older_release_writes(db, hers.id, title="Shopping", body="two lemons")
    assert keep_what_was_written_over(db) == 1
    db.commit()
    notes = _all(db, ann)
    old = notes.pop(hers.id)
    assert (old.title, old.body, old.sealed_at) == (*WORDS.values(), WHEN) and old.updated_at == WHEN
    assert (old.sealed_key, old.sealed_text) == kept
    (new,) = notes.values()
    assert (new.title, new.body, new.adopted, new.sealed_at, new.sealed_key) == (
        "Shopping", "two lemons", True, None, None)
    assert set(_all(db, ben)) == {his.id}
    stored = db.execute(text("SELECT title, body FROM notes")).all()
    assert all(value.startswith("nenc1:") for row in stored for value in row)
    assert keep_what_was_written_over(db) == 0, "at the next start there is nothing left to do"


@pytest.mark.parametrize("fields, made", [
    ({"title": "Shopping"}, ("Shopping", "")), ({"body": "two lemons"}, ("", "two lemons")),
    ({"title": "", "body": ""}, None), ({"title": ""}, None)])
def test_the_words_never_become_part_of_a_note(db, fields, made):
    """Mutation: a field left as it was copied into the new note: caught."""
    ann = _person(db)
    hers = _note(db, ann, "encrypted")
    _as_an_older_release_writes(db, hers.id, **fields)
    assert keep_what_was_written_over(db) == (1 if made else 0)
    db.commit()
    notes = _all(db, ann)
    old = notes.pop(hers.id)
    assert (old.title, old.body) == tuple(WORDS.values())
    assert [(n.title, n.body) for n in notes.values()] == ([made] if made else [])


def test_the_revision_an_older_release_counted_is_taken_back(db):
    """The encrypted text opens under the revision it was made for and no other, also where the words stand as they
    did. Mutation: the revision left as it was found: caught."""
    ann = _person(db)
    hers, untouched = _note(db, ann, "encrypted"), _note(db, ann, revision=7)
    db.execute(text("UPDATE notes SET revision = 3 WHERE id = :id"), {"id": hers.id.hex})
    db.commit()
    assert keep_what_was_written_over(db) == 0
    db.commit()
    notes = _all(db, ann)
    assert (notes[hers.id].revision, notes[hers.id].updated_at) == (1, WHEN)
    assert notes[untouched.id].revision == 7


def test_a_note_that_reads_like_the_words_and_one_that_does_not_open_are_left_alone(db):
    ann = _person(db)
    typed = _note(db, ann, **WORDS)
    foreign = _note(db, ann, "encrypted")
    db.execute(text("UPDATE notes SET body = 'nenc1:AAAA' WHERE id = :id"), {"id": foreign.id.hex})
    db.commit()
    assert keep_what_was_written_over(db) == 0
    db.commit()
    assert set(_all(db, ann)) == {typed.id, foreign.id}
    assert db.execute(text("SELECT body FROM notes WHERE id = :id"), {"id": foreign.id.hex}).scalar() == "nenc1:AAAA"


def test_a_version_beside_a_text_is_dropped_at_a_start_and_the_text_stays(db):
    """An older release may have changed the text since. Mutation: encrypted notes dropped too, or none: caught."""
    ann = _person(db)
    beside, encrypted = _note(db, ann, "beside"), _note(db, ann, "encrypted")
    assert drop_versions_kept_beside(db) == 1
    db.commit()
    notes = _all(db, ann)
    n = notes[beside.id]
    assert (n.title, n.body, n.sealed_key, n.sealed_text, n.updated_at) == ("plan", "buy bread", None, None, WHEN)
    assert notes[encrypted.id].sealed_text is not None


def test_the_sealing_of_old_texts_at_a_start_leaves_the_encrypted_columns_alone(db):
    ann = _person(db)
    n = _note(db, ann, "encrypted")
    kept = (n.sealed_key, n.sealed_text, n.sealed_at)
    db.execute(text("UPDATE notes SET title = :t, body = :b"), {"t": WORDS["title"], "b": WORDS["body"]})
    db.commit()
    assert backfill_note_content(db) == 1 and keep_what_was_written_over(db) == 0
    db.commit()
    n = _all(db, ann)[n.id]
    assert (n.sealed_key, n.sealed_text, n.sealed_at) == kept and (n.title, n.body) == tuple(WORDS.values())
    assert db.execute(text("SELECT title FROM notes")).scalar().startswith("nenc1:")


def test_the_words_themselves_are_sealed_at_rest_like_any_text(db):
    n = _note(db, _person(db), "encrypted")
    assert all(v.startswith("nenc1:") for v in db.execute(text("SELECT title, body FROM notes")).first())
    db.refresh(n)
    assert n.title == ne.PLACEHOLDER_TITLE
