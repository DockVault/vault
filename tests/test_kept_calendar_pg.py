"""What a legal hold keeps of the calendar, on a real PostgreSQL in a throwaway container (docker;
app/core/kept_calendar.py): a save keeps the event as it was at the revision before, with its times and every wrap of
that revision; an answer written over, a person who leaves or is taken out, one who comes back, a deleted event with
everything of it, a deleted account and the vault's copies of the keys are kept, whatever does it, and name who did; a
hold that is released, or none, keeps nothing; the tables cannot be emptied; the start refuses what is missing or
changed; an approval and each write at once, in both orders, end with neither refused by the database and the hold
keeping exactly what came after it; the purge waits for the holds, and the purge and an undo of a release at once leave
no hold restored over what was purged.

tests/test_case_events_pg.py covers what a case records of the calendars.
"""
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

import test_calendar_core as core
from test_calendar_pg import _WAITING, _run, engine, w  # noqa: F401
from test_case_events_pg import _approves, _at_once
from app.core import calendar as cal
from app.core import calendar_gone, case_events, kept_calendar as kc, kept_tables as kt, legal_holds
from app.core import data_requirements as dr, recording_marker, rollback_markers as rbm
from app.core import models as m

pytestmark = pytest.mark.unit

NOW = datetime(2027, 3, 1, 12, 0)
LATER = (core.DAY + timedelta(days=2, hours=9), core.DAY + timedelta(days=2, hours=10), 0)


@pytest.fixture(scope="module", autouse=True)
def installed(engine):  # noqa: F811
    with engine.begin() as c:
        kt.install(c)               # an undo of a release reads the files' kept tables too
        kc.install(c)
        kc.install(c)               # every start does it again


@pytest.fixture(autouse=True)
def nothing_left_over(engine):  # noqa: F811
    """Each test begins with no hold standing and nothing kept: the tables are emptied as the triggers allow."""
    yield
    with engine.begin() as c:
        c.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE released_at IS NULL"))
        for _live, kept in kc.KEPT:
            c.execute(text(f"DELETE FROM {kept}"))


def _case(w, *whose, hold=True, status="active"):  # noqa: F811
    """A case about these people's calendars, its hold standing on a vault of its own; what they are in from now on
    is recorded by the triggers."""
    with w.factory() as db:
        case = m.ComplianceCase(id=uuid.uuid4(), status=status, purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=w.cyd, auditor_username="a",
                                requested_at=core.DAY, number=f"C-{uuid.uuid4().hex[:8]}")
        db.add(case)
        db.flush()
        for who in whose:
            db.add(m.ComplianceCaseScope(case_id=case.id, kind=kc.PERSON_EVENTS, target_id=who))
        if hold:
            db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="a", placed_at=core.DAY,
                                    released_at=core.DAY if hold == "released" else None))
        db.commit()
        return case.id


def _rows(w, table, event, order="kept_at"):  # noqa: F811
    with w.engine.begin() as c:
        column = "id" if table == "held_calendar_events" else "event_id"
        return [dict(r._mapping) for r in c.execute(text(f"SELECT * FROM {table} WHERE {column} = :e ORDER BY {order}"),
                                                     {"e": event})]


def _live(w, table, event):  # noqa: F811
    with w.engine.begin() as c:
        column = "id" if table == "calendar_events" else "event_id"
        return [dict(r._mapping) for r in c.execute(text(f"SELECT * FROM {table} WHERE {column} = :e"), {"e": event})]


def _kept(w, event):  # noqa: F811
    """How many rows each kept table holds of ``event``."""
    return {kept: len(_rows(w, kept, event)) for _live_, kept in kc.KEPT}


def _differ(kept, live):
    """What tells the kept rows from the live ones, for a message."""
    return [(k, a.get(k), b.get(k)) for a, b in zip(sorted(kept, key=lambda r: str(r.get("user_id"))),
                                                    sorted(live, key=lambda r: str(r.get("user_id"))))
            for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k) and k not in _KEPT_COLUMNS]


def _without(row, *names):
    return {k: v for k, v in row.items() if k not in names}


_KEPT_COLUMNS = ("kept_at", "kept_reason", "kept_by", "purge_after", "revision")
# A word that says only that something changed (a deletion tells the people of the event so, before it goes).
_MARK = ("mark",)


def test_what_is_kept_is_counted_with_the_notes_of_answers(w):  # noqa: F811
    """Each save under the hold adds what stood before it, and an answer written over its note; an event that is not
    kept adds nothing."""
    _case(w, w.bob)
    id_, other = core._create(w, w.ada, w.bob).id, core._create(w, w.ada, w.cyd).id
    with w.factory() as db:
        assert kc.size(db) == (0, 0)
    core._answer(w, w.bob, id_, 1, "yes")
    core._answer(w, w.bob, id_, 1, "maybe")
    note = len(_rows(w, "held_calendar_answers", id_)[0]["sealed_note"]) + cal.A_NOTE
    with w.factory() as db:
        assert kc.size(db) == (1, note)
    stood = _live(w, "calendar_events", id_)[0]["bytes"]
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    core._change(w, w.ada, other, 1, w.cyd, words="Dinner")
    kept = _rows(w, "held_calendar_answers", id_)
    with w.factory() as db:
        assert kc.size(db) == (1, stood + sum(len(a["sealed_note"]) + cal.A_NOTE for a in kept))
        assert kt.totals(db) == {"files": 0, "folders": 0, "bytes": 0, "events": 1, "event_bytes": kc.size(db)[1]}


# --------------------------------------------------------------------------- the start

def test_the_start_finds_nothing_wrong_with_what_install_makes(w):  # noqa: F811
    with w.factory() as db:
        assert kc.problems(db) == []
        kc.verify(db)


@pytest.mark.parametrize("change, says", [
    ("DROP TRIGGER trg_calendar_events_keep ON calendar_events", "trg_calendar_events_keep is missing"),
    ("ALTER TABLE calendar_answers DISABLE TRIGGER trg_calendar_answers_keep", "not ENABLE ALWAYS"),
    ("ALTER TABLE item_key_copies ENABLE TRIGGER trg_item_key_copies_keep", "not ENABLE ALWAYS"),
    ("DROP TRIGGER trg_calendar_events_keep ON calendar_events; CREATE TRIGGER trg_calendar_events_keep BEFORE UPDATE "
     "OF revision ON calendar_events FOR EACH ROW EXECUTE FUNCTION dv_keep_calendar_event(); ALTER TABLE "
     "calendar_events ENABLE ALWAYS TRIGGER trg_calendar_events_keep", "does not fire on a change of revision, state"),
    ("CREATE OR REPLACE FUNCTION dv_keep_calendar_person() RETURNS trigger LANGUAGE plpgsql AS "
     "$$ BEGIN RETURN OLD; END $$", "dv_keep_calendar_person is missing, or was not made"),
    ("ALTER TABLE calendar_times ADD COLUMN later TEXT", "held_calendar_times.later is missing"),
    ("ALTER TABLE held_calendar_people DROP COLUMN revision", "held_calendar_people.revision is missing"),
    ("DROP TABLE held_item_key_copies CASCADE", "the table held_item_key_copies is missing"),
    ("DROP TRIGGER trg_item_key_copies_hold_truncate ON item_key_copies",
     "trg_item_key_copies_hold_truncate is missing"),
])
def test_the_starts_check_refuses_what_is_missing_or_changed(w, change, says):  # noqa: F811
    with w.factory() as db:
        db.execute(text(change))
        with pytest.raises(RuntimeError) as refused:
            kc.verify(db)
        assert says in str(refused.value)
        db.rollback()
        kc.verify(db)


def test_a_column_added_later_is_kept_too(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        db.execute(text("ALTER TABLE calendar_times ADD COLUMN later TEXT"))
        kc.install(db)
        kc.verify(db)
        db.execute(text("UPDATE calendar_times SET later = 'kept' WHERE event_id = :e"), {"e": id_})
        db.execute(text("UPDATE calendar_events SET revision = revision + 1 WHERE id = :e"), {"e": id_})
        assert db.execute(text("SELECT later FROM held_calendar_times WHERE event_id = :e"), {"e": id_}).scalar() == (
            "kept")
        db.rollback()
    assert case


# --------------------------------------------------------------------------- what is kept

def test_a_save_keeps_the_revision_before_with_its_times_and_everybodys_wrap(w):  # noqa: F811
    """The order inside a save (calendar._write): the revision goes up before the times, people and wraps are written
    anew, so the trigger on the event's row sees what stood. A later change of those lines would show here."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, words="Lunch").id
    event, times, people = (_live(w, "calendar_events", id_)[0], _live(w, "calendar_times", id_),
                            _live(w, "calendar_people", id_))
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner", times=(LATER,))
    (kept,) = _rows(w, "held_calendar_events", id_)
    assert _without(kept, *_KEPT_COLUMNS) == _without(event, "revision") and kept["revision"] == 1
    assert (kept["kept_reason"], kept["kept_by"]) == ("replaced", str(w.ada))
    assert [_without(t, *_KEPT_COLUMNS) for t in _rows(w, "held_calendar_times", id_)] == times
    assert {t["revision"] for t in _rows(w, "held_calendar_times", id_)} == {1}
    kept_people = sorted(_rows(w, "held_calendar_people", id_), key=lambda p: str(p["user_id"]))
    assert [_without(p, *_KEPT_COLUMNS) for p in kept_people] == sorted(people, key=lambda p: str(p["user_id"]))
    assert {p["revision"] for p in kept_people} == {1} and len(kept_people) == 2
    # Each wrap kept is that very revision's, not the new one.
    assert {p["key_revision"] for p in kept_people} == {1}
    assert {p["key_revision"] for p in _live(w, "calendar_people", id_)} == {2}
    assert _live(w, "calendar_events", id_)[0]["revision"] == 2


def test_each_save_keeps_its_own_revision(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    for revision in (1, 2, 3):
        core._change(w, w.ada, id_, revision, w.bob, words=f"Text {revision + 1}")
    assert [k["revision"] for k in _rows(w, "held_calendar_events", id_)] == [1, 2, 3]
    assert sorted(p["revision"] for p in _rows(w, "held_calendar_people", id_)) == [1, 1, 2, 2, 3, 3]


@pytest.mark.parametrize("hold, status", [(False, "active"), (False, "suspended"), ("released", "closed"),
                                          ("released", "active")])
def test_without_a_hold_that_stands_over_the_event_nothing_is_kept(w, hold, status):  # noqa: F811
    """A case that covers the event without a hold, and one whose hold was released (closed, or still reading it),
    keep nothing."""
    _case(w, w.bob, hold=hold, status=status)
    id_ = core._create(w, w.ada, w.bob).id
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    assert set(_kept(w, id_).values()) == {0}


def test_an_event_nobody_covered_is_in_keeps_nothing(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.cyd).id
    core._change(w, w.ada, id_, 1, w.cyd, words="Dinner")
    assert set(_kept(w, id_).values()) == {0}


def test_somebody_who_left_still_holds_the_event(w):  # noqa: F811
    """A record whose part ended still holds the event."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
    core._change(w, w.ada, id_, 1, words="Without Bob")
    assert len(_rows(w, "held_calendar_events", id_)) == 1


def test_a_deleted_event_is_kept_whole_once(w):  # noqa: F811
    """Its times, people, who had left, its answers and the vault's copies: the cascade after it finds no event and
    adds nothing twice."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, w.cyd, readers_="server", key=core.KEY).id
    core._answer(w, w.bob, id_, 1)
    with w.factory() as db:
        cal.leave(db, core._me(db, w.cyd), id_)
    before = {table: _live(w, table, id_) for table in ("calendar_times", "calendar_people", "calendar_past_people",
                                                         "calendar_answers")}
    with w.factory() as db:
        copies = db.query(m.ItemKeyCopy).count()
        cal.delete(db, core._me(db, w.ada), id_)
    (kept,) = _rows(w, "held_calendar_events", id_)
    assert (kept["kept_reason"], kept["kept_by"]) == ("deleted", str(w.ada))
    # Cyd's place was kept when they left, by them; the deletion kept the rest, by Ada.
    assert [p["user_id"] for p in _rows(w, "held_calendar_people", id_) if p["kept_by"] == str(w.cyd)] == [w.cyd]
    for table, rows in before.items():
        assert rows, table
        deleted = [r for r in _rows(w, "held_" + table, id_) if r["kept_by"] == str(w.ada)]
        added = _KEPT_COLUMNS if table in ("calendar_times", "calendar_people") else _KEPT_COLUMNS[:4]
        assert sorted((_without(r, *added, *_MARK) for r in deleted), key=str) == sorted(
            (_without(r, *_MARK) for r in rows), key=str), (table, _differ(deleted, rows))
    held_copies = _rows(w, "held_item_key_copies", id_)
    assert copies and {c["kind"] for c in held_copies} == {"event", "answer"} and len(held_copies) == copies
    assert _live(w, "calendar_events", id_) == []


def test_an_answer_written_over_is_kept_as_it_was(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._answer(w, w.bob, id_, 1, "yes")
    (first,) = _live(w, "calendar_answers", id_)
    core._answer(w, w.bob, id_, 1, "maybe")
    (kept,) = _rows(w, "held_calendar_answers", id_)
    assert _without(kept, *_KEPT_COLUMNS[:4]) == first and kept["kept_reason"] == "replaced"
    assert kept["kept_by"] == str(w.bob)


def test_somebody_who_leaves_is_kept_at_the_revision_they_were_in_and_so_is_their_coming_back(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    (place,) = [p for p in _live(w, "calendar_people", id_) if p["user_id"] == w.bob]
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
    kept = [p for p in _rows(w, "held_calendar_people", id_) if p["user_id"] == w.bob]
    assert [(p["revision"], p["sealed_key"]) for p in kept] == [(1, kept[0]["sealed_key"]), (2, place["sealed_key"])]
    assert kept[-1]["kept_by"] == str(w.bob)
    (past,) = _live(w, "calendar_past_people", id_)
    with w.factory() as db:
        cal.come_back(db, core._me(db, w.bob), id_, scope=core.SCOPE)
    (kept_past,) = _rows(w, "held_calendar_past_people", id_)
    assert _without(kept_past, *_KEPT_COLUMNS[:4]) == past
    assert kept_past["kept_by"] == str(w.bob), "who came back is not named"


def _nobody(w):  # noqa: F811
    """Somebody who has set up no encryption key."""
    with w.factory() as db:
        who = m.User(id=uuid.uuid4(), username=f"eve-{uuid.uuid4().hex[:6]}", password_hash="x", role=m.RoleEnum.USER)
        db.add(who)
        db.commit()
        return who.id


def _goes(w, who, id_):  # noqa: F811
    with w.factory() as db:
        cal.leave(db, core._me(db, who), id_)


def _comes_back(w, who, id_):  # noqa: F811
    with w.factory() as db:
        cal.come_back(db, core._me(db, who), id_, scope=core.SCOPE)


def _organiser_gone(w, who, id_):  # noqa: F811
    """What is still to come is cancelled, which keeps the event with everybody in it, and is no new revision."""
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.ada, w.cyd)
        db.commit()


def _account(w, who, id_):  # noqa: F811
    with w.factory() as db:
        calendar_gone.person_leaves(db, who, w.cyd)
        db.commit()


# What becomes of somebody at the event's second revision, and at which revisions the hold then has them, once for each
# time they were in it.
ENDS = {
    "leaves": ((_goes,), {0: [1, 2]}),
    "is taken out by a save": ((lambda w, who, id_: core._change(w, w.ada, id_, 2, words="Without"),), {0: [1, 2]}),
    "the event is deleted": ((lambda w, who, id_: _drops(w, id_),), {0: [1, 2]}),
    "their account goes": ((_account,), {0: [1, 2]}),
    "leaves twice": ((_goes, _comes_back, _goes), {0: [1, 2], 1: [2]}),
    "comes back to its end": ((_goes, _comes_back, lambda w, who, id_: _drops(w, id_)), {0: [1, 2], 1: [2]}),
    "is taken out, invited again and leaves": ((
        lambda w, who, id_: core._change(w, w.ada, id_, 2, words="Without"),
        lambda w, who, id_: core._change(w, w.ada, id_, 3, who, words="Again"), _goes), {0: [1, 2], 1: [4]}),
    "leaves what the vault cancelled": ((_organiser_gone, _goes), {0: [1, 2, 2]}),
}


@pytest.mark.parametrize("keyed", [True, False], ids=["with a key", "without a key"])
@pytest.mark.parametrize("ends", ENDS)
def test_the_last_version_somebody_was_in_is_kept_as_theirs_once(w, ends, keyed, monkeypatch):  # noqa: F811
    """Without an encryption key every place of theirs looked like the one kept before it, and what they were in last
    was not kept: a case opened later was told one version too few. Mutations: any revision counts, the time they
    came into it does not, who was taken out is kept at the new one: each caught."""
    monkeypatch.setattr(calendar_gone, "_now", lambda: core.DAY - timedelta(days=1))
    who = w.bob if keyed else _nobody(w)
    _case(w, who)
    id_ = core._create(w, w.ada, who).id
    core._change(w, w.ada, id_, 1, who, words="Dinner")
    (steps, theirs), stays = ENDS[ends], []
    for step in steps:
        step(w, who, id_)
    kept = [p for p in _rows(w, "held_calendar_people", id_, "kept_at, revision") if p["user_id"] == who]
    for place in kept:
        if place["added_at"] not in stays:
            stays.append(place["added_at"])
    assert {n: [p["revision"] for p in kept if p["added_at"] == since] for n, since in enumerate(stays)} == theirs


@pytest.mark.parametrize("column, value", [
    ("key_sha384", "f" * 96), ("key_revision", 7), ("answer_no", 7), (None, None)])
def test_a_place_that_became_another_one_since_is_kept_as_it_was_last(w, column, value, monkeypatch):  # noqa: F811
    """The vault cancelled the event at the revision it has, and kept bob's place then. His key is wrapped anew, or his
    answers are counted on, and he leaves. Mutations: each of the three is not looked at: each caught."""
    monkeypatch.setattr(calendar_gone, "_now", lambda: core.DAY - timedelta(days=1))
    _case(w, w.bob)
    id_ = _event(w, w.bob)
    _organiser_gone(w, w.bob, id_)
    if column:
        with w.engine.begin() as c:
            c.execute(text(f"UPDATE calendar_people SET {column} = :v WHERE event_id = :e"), {"v": value, "e": id_})
    was = len(_rows(w, "held_calendar_people", id_))
    [last] = [place for place in _live(w, "calendar_people", id_) if place["user_id"] == w.bob]
    _goes(w, w.bob, id_)
    kept = _rows(w, "held_calendar_people", id_)
    assert len(kept) == was + bool(column)
    assert {name: kept[-1][name] for name in last} == last


@pytest.mark.parametrize("keyed", [True, False], ids=["with a key", "without a key"])
def test_a_later_case_is_told_the_last_version_of_who_left(w, keyed):  # noqa: F811
    who = w.bob if keyed else _nobody(w)
    _case(w, who)
    id_ = _event(w, who, w.cyd)
    for n in (1, 2):
        core._change(w, w.ada, id_, n, who, w.cyd, words=f"Dinner {n}")
    _goes(w, who, id_)
    core._change(w, w.ada, id_, 3, w.cyd, words="Never theirs")
    later = _case(w, who, hold=False)
    assert _approved(w, later) == 1
    (theirs,) = _read(w, later, who)[0].values()
    assert (theirs.version.revision, theirs.earlier) == (3, 2)
    with w.factory() as db:
        (row,) = db.query(m.ComplianceCaseEvent).filter_by(case_id=later).all()
        assert (row.first_revision, row.last_revision) == (1, 3)


def _without_them(w, id_):  # noqa: F811
    seen, save = core._seen(w, id_, 1), core._save(w, w.ada, before="nobody", of=id_, words="Without",
                                                   out=core._all_but(w, id_, w.ada))
    return lambda db: cal.change(db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE)


@pytest.mark.parametrize("keyed", [True, False], ids=["with a key", "without a key"])
@pytest.mark.parametrize("order", ["leaves, then is taken out", "is taken out, then leaves", "leaves twice"])
def test_somebody_who_goes_at_the_moment_another_write_takes_them_out_is_kept_once(w, order, keyed):  # noqa: F811
    who = w.bob if keyed else _nobody(w)
    _case(w, who)
    id_ = _event(w, who)
    goes, out = (lambda db: cal.leave(db, core._me(db, who), id_)), _without_them(w, id_)
    first, second = {"leaves, then is taken out": (goes, out), "is taken out, then leaves": (out, goes),
                     "leaves twice": (goes, goes)}[order]
    done = _at_once(w, first, second, 0.3)
    assert not any(isinstance(one, Exception) for one in done), done
    assert [p["revision"] for p in _rows(w, "held_calendar_people", id_) if p["user_id"] == who] == [1], done


@pytest.mark.parametrize("keyed", [True, False], ids=["with a key", "without a key"])
def test_two_who_leave_at_the_same_moment_are_each_kept_once(w, keyed):  # noqa: F811
    two = [w.bob, w.cyd] if keyed else [_nobody(w), _nobody(w)]
    _case(w, *two)
    id_ = _event(w, *two)
    done = _at_once(w, *((lambda db, who=who: cal.leave(db, core._me(db, who), id_)) for who in two), 0.3)
    assert not any(isinstance(one, (Exception, tuple)) for one in done), done
    assert sorted((p["user_id"], p["revision"]) for p in _rows(w, "held_calendar_people", id_)) == sorted(
        (who, 1) for who in two)


def test_somebody_taken_out_with_a_save_is_kept_once_at_the_revision_before(w):  # noqa: F811
    """Not again at the new one, which is not theirs."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._change(w, w.ada, id_, 1, words="Without Bob")
    assert sorted((str(p["user_id"]), p["revision"]) for p in _rows(w, "held_calendar_people", id_)) == sorted(
        [(str(w.ada), 1), (str(w.bob), 1)])


def test_the_vaults_copies_are_kept_when_vault_becomes_nobody_else(w):  # noqa: F811
    """The decision for a hold: the vault keeps its copy of the key to what the event said before, and of the notes
    written until then. What is written afterwards has no copy."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    core._answer(w, w.bob, id_, 1)
    with w.factory() as db:
        live = {(c.kind, c.item_id, c.number): c.sealed_key for c in db.query(m.ItemKeyCopy)}
    assert {kind for kind, _i, _n in live} == {"event", "answer"}
    core._change(w, w.ada, id_, 1, w.bob, readers_="nobody", before="server")
    with w.factory() as db:
        assert db.query(m.ItemKeyCopy).count() == 0
    kept = {(c["kind"], c["item_id"], c["number"]): c for c in _rows(w, "held_item_key_copies", id_)}
    assert {k: c["sealed_key"] for k, c in kept.items()} == live
    assert {c["event_id"] for c in kept.values()} == {id_} and {c["kept_by"] for c in kept.values()} == {str(w.ada)}


def test_a_newer_revision_with_vault_keeps_the_copy_of_the_one_before(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    core._change(w, w.ada, id_, 1, w.bob, readers_="server", before="server", key=core.KEY,
                 inside={"revision": "2", "readers": "server"})
    assert [(c["kind"], c["number"]) for c in _rows(w, "held_item_key_copies", id_)] == [("event", 1)]


def test_the_case_finds_what_the_triggers_kept_and_its_keys_open_by_the_copies_they_kept(w):  # noqa: F811
    """The whole way: an event saved again and then deleted under the hold is in the case as it was deleted, its first
    revision beside it, and each key comes from the copy the hold kept, recorded first. (The texts of these tests are
    no event's format, so what they say is not read here: tests/test_case_calendar_kept.py reads real ones.)"""
    from app.core import case_calendar_access as cca, case_context, readers
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    core._change(w, w.ada, id_, 1, w.bob, readers_="server", before="server", key=core.KEY, times=(LATER,),
                 inside={"revision": "2", "readers": "server"})
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    with w.factory() as db:
        row = db.get(m.ComplianceCase, case)
        (theirs,) = cca.standing(db, row, w.bob, [id_]).values()
        assert (theirs.version.revision, theirs.removed[1], theirs.earlier) == (2, "deleted", 1)
        assert theirs.times == (LATER,)
        (before,) = cca.earlier_versions(db, row, w.bob, id_, 5)[:1]
        assert (before.revision, before.times) == (1, (core.NINE,))
        assert cca.not_shown(db, row, w.bob) == (0, 0, 0) and cca.how_many(db, row, w.bob) == 1
        kept = {(k.revision): k for k in db.query(m.HeldCalendarEvent).filter_by(id=id_)}
        items = [readers.Item("event", id_, n, kept[n].sealed_text) for n in (1, 2)]
        with case_context.acting_for(case):
            keys = readers.open_kept_copies(db, items, person=db.get(m.User, w.cyd))
        assert keys == {(id_, 1): core.KEY, (id_, 2): core.KEY}
        opened = db.query(m.AuditLog).filter_by(action="item_copies_opened").order_by(
            m.AuditLog.timestamp.desc()).first()
        assert (opened.details["count"], opened.details["kept"]) == (2, 2) and opened.case_id == case


def test_who_left_and_what_changed_after_is_told_by_what_the_triggers_kept(w):  # noqa: F811
    """Bob leaves, the event is changed, then deleted: his calendar has the version he saw, and that it was changed
    since and when; its organiser's has who had left it by then, and when. Mutation: the moment the event was deleted
    for the one it was changed: caught."""
    from app.core import case_calendar_access as cca
    case = _case(w, w.ada, w.bob)
    id_ = core._create(w, w.ada, w.bob, w.cyd, readers_="server", key=core.KEY).id
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
        (left,) = db.query(m.CalendarPastPerson.since).filter_by(event_id=id_).one()
    core._change(w, w.ada, id_, 1, w.cyd, readers_="server", before="server", key=core.KEY,
                 inside={"revision": "2", "readers": "server"})
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    changed, deleted = [r["kept_at"] for r in _rows(w, "held_calendar_events", id_)]
    with w.factory() as db:
        row = db.get(m.ComplianceCase, case)
        his, hers = (cca.standing(db, row, who, [id_])[id_] for who in (w.bob, w.ada))
        assert (his.version.revision, his.changed_after, his.removed[0]) == (1, (changed,), deleted)
        assert (hers.version.revision, hers.changed_after) == (2, None)
        ((told,), _sealed), ((shown,), _too) = (
            cca._shown(db, row, who, [e]) for who, e in ((w.ada, hers), (w.bob, his)))
        assert [(p["id"], p["at"], p["taken_out"]) for p in told["had_left"]] == [
            (str(w.bob), left.isoformat() + "Z", False)] and shown["had_left"] is None


def test_an_event_moved_out_under_a_hold_is_listed_once_by_the_version_the_hold_kept(w):  # noqa: F811
    """Saved again outside the case's dates, an event under a hold has both its kept version and the times the database
    writes of what was moved out: the case lists it once, by the kept version, and counts it once, as moved. Mutation:
    the times of what was moved out not left aside for it (listed and counted twice): caught."""
    from app.core import case_calendar_access as cca
    case = _case(w, w.bob)
    with w.factory() as db:
        db.query(m.ComplianceCase).filter_by(id=case).update(
            {"files_from": core.DAY, "files_to": core.DAY + timedelta(days=1, microseconds=-1)},
            synchronize_session=False)
        db.commit()
    id_ = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    core._change(w, w.ada, id_, 1, w.bob, readers_="server", before="server", key=core.KEY, times=(LATER,),
                 inside={"revision": "2", "readers": "server"})
    assert [r["starts_at"] for r in _rows(w, "compliance_case_event_times", id_, "starts_at")] == [core.NINE[0]]
    with w.factory() as db:
        row = db.get(m.ComplianceCase, case)
        assert [id_ for _when, id_ in cca.in_view(db, row, w.bob)] == [id_]
        assert cca.how_many(db, row, w.bob) == 1 and cca.months_shown(db, row, w.bob)[1:] == (1, 1)
        theirs = cca.standing(db, row, w.bob, [id_])[id_]
        assert (theirs.version.revision, theirs.moved, theirs.moved_since[1]) == (1, None, (LATER,))


def test_a_deleted_account_is_kept_and_names_who_deleted_it(w):  # noqa: F811
    """The organiser's account: the event loses its organiser and what is to come is cancelled, both kept; the
    account's places go, kept."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, times=(LATER,)).id
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.ada, w.cyd)
        db.execute(text("DELETE FROM users WHERE id = :u"), {"u": w.ada})
        db.commit()
    kept = _rows(w, "held_calendar_events", id_)
    assert kept and kept[0]["organiser_id"] == w.ada and {k["kept_by"] for k in kept} == {str(w.cyd)}
    assert [p for p in _rows(w, "held_calendar_people", id_) if p["user_id"] == w.ada]


def test_a_series_deleted_keeps_the_event_of_one_of_its_times_too(w):  # noqa: F811
    _case(w, w.bob)
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, series, 1, w.bob, in_series=(w.bob,)).id
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), series)
    assert _rows(w, "held_calendar_events", one) and _rows(w, "held_calendar_events", series)
    assert _live(w, "calendar_events", one) == []


def test_a_replication_worker_or_a_restore_still_keeps(w):  # noqa: F811
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.engine.begin() as c:
        c.execute(text("SET LOCAL session_replication_role = 'replica'"))
        c.execute(text("DELETE FROM calendar_events WHERE id = :e"), {"e": id_})
    (kept,) = _rows(w, "held_calendar_events", id_)
    assert (kept["kept_reason"], kept["kept_by"]) == ("deleted", None)


def test_the_calendar_tables_cannot_be_emptied_while_a_hold_stands_or_kept_rows_wait(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    for release in (False, True):
        if release:
            core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
            with w.engine.begin() as c:
                c.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = :c"), {"c": case})
        for live, _kept_ in kc.KEPT:
            with w.factory() as db:
                with pytest.raises(DBAPIError) as refused:
                    db.execute(text(f"TRUNCATE {live} CASCADE"))
                assert refused.value.orig.diag.message_hint == "dockvault-legal-hold", live
                db.rollback()


def _hour(days):
    """An hour-long time ``days`` from now (before now when negative), on a whole minute."""
    start = (datetime.utcnow() + timedelta(days=days)).replace(second=0, microsecond=0)
    return (start, start + timedelta(hours=1), 0)


def test_a_cancellation_by_the_vault_is_kept(w):  # noqa: F811
    """Its state changes and its revision does not."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.cancel(db, core._me(db, w.ada), id_)
    (kept,) = _rows(w, "held_calendar_events", id_)
    assert (kept["state"], kept["revision"]) == ("planned", 1) and _live(w, "calendar_events", id_)[0]["state"] != (
        "planned")


def test_an_organiser_gone_from_an_event_that_has_passed_is_kept(w):  # noqa: F811
    """Nothing of a passed event is cancelled: only its organiser goes, and that alone keeps it."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, times=(_hour(-3),)).id
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.ada, w.cyd)
        db.execute(text("DELETE FROM users WHERE id = :u"), {"u": w.ada})
        db.commit()
    kept = _rows(w, "held_calendar_events", id_)
    assert [(k["organiser_id"], k["state"], k["cancelled_from"]) for k in kept] == [(w.ada, "planned", None)]


def test_a_series_cancelled_from_now_is_kept(w):  # noqa: F811
    """A series that has begun is cancelled from now on, its state as it was."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, times=tuple(_hour(days) for days in (-14, -7, 7, 14))).id
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.ada, w.cyd)
        db.commit()
    first = _rows(w, "held_calendar_events", id_)[0]
    assert (first["state"], first["cancelled_from"]) == ("planned", None)
    assert _live(w, "calendar_events", id_)[0]["cancelled_from"] is not None


@pytest.mark.parametrize("table, setting", [
    ("calendar_events", "revision = revision + 1"), ("calendar_events", "state = 'cancelled'"),
    ("calendar_events", "cancelled_from = now()"), ("calendar_events", "organiser_id = :other"),
    ("calendar_answers", "number = number + 1"), ("calendar_answers", "answer = 'no'"),
    ("calendar_answers", "revision = revision + 1"), ("calendar_answers", "suggestion = 'made'"),
    ("calendar_answers", "sealed_note = sealed_note || '\\x00'::bytea")])
def test_each_change_that_is_kept_keeps_on_its_own(w, table, setting):  # noqa: F811
    """Whatever path changes only that column, what was there is kept."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._answer(w, w.bob, id_, 1)
    with w.engine.begin() as c:
        where = "id" if table == "calendar_events" else "event_id"
        assert c.execute(text(f"UPDATE {table} SET {setting} WHERE {where} = :e"), {"e": id_, "other": w.cyd}).rowcount
    assert _kept(w, id_)["held_" + table] == 1


def test_a_table_of_the_calendar_cannot_be_emptied_under_a_hold_or_while_kept_rows_wait(w):  # noqa: F811
    """TRUNCATE fires no row's trigger: it is refused while a hold stands, and while what one kept waits."""
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id

    def refused():
        for live, _kept_ in kc.KEPT:
            with pytest.raises(DBAPIError, match="cannot be emptied"):
                with w.engine.begin() as c:
                    c.execute(text(f"TRUNCATE {live} CASCADE"))
    refused()
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    with w.engine.begin() as c:
        c.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = :c"), {"c": case})
    refused()


def test_a_change_that_changes_none_of_what_is_kept_keeps_nothing(w):  # noqa: F811
    """UPDATE OF fires when such a column is set at all: setting it to what it was keeps nothing."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._answer(w, w.bob, id_, 1)
    with w.engine.begin() as c:
        c.execute(text("UPDATE calendar_events SET revision = revision, state = state, organiser_id = organiser_id, "
                       "cancelled_from = cancelled_from WHERE id = :e"), {"e": id_})
        c.execute(text("UPDATE calendar_answers SET number = number, answer = answer, revision = revision, "
                       "suggestion = suggestion, sealed_note = sealed_note WHERE event_id = :e"), {"e": id_})
    assert set(_kept(w, id_).values()) == {0}


def test_the_copy_of_a_note_whose_answer_went_alone_is_kept(w):  # noqa: F811
    """Taken out, Bob's answers go, and the copies of their notes after them: their trigger finds the answer among those
    kept."""
    _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    core._answer(w, w.bob, id_, 1)
    core._change(w, w.ada, id_, 1, readers_="server", before="server", key=core.KEY,
                 inside={"revision": "2", "readers": "server"})
    kept = _rows(w, "held_item_key_copies", id_)
    assert "answer" in {c["kind"] for c in kept} and {c["event_id"] for c in kept} == {id_}


@pytest.mark.parametrize("statement", [
    "DELETE FROM calendar_people WHERE event_id = :e "
    "AND user_id <> (SELECT organiser_id FROM calendar_events WHERE id = :e)",
    "DELETE FROM calendar_past_people WHERE event_id = :e",
    "DELETE FROM calendar_answers WHERE event_id = :e",
    "DELETE FROM item_key_copies WHERE kind = 'event' AND item_id = :e",
])
def test_a_deletion_by_another_path_during_an_approval_waits_for_its_hold_and_is_kept(w, statement):  # noqa: F811
    """A path that does not hold the event first: the trigger takes it FOR KEY SHARE before it asks, so it waits for the
    approval that holds it, then sees the hold."""
    id_ = core._create(w, w.ada, w.bob, w.cyd, readers_="server", key=core.KEY).id
    core._answer(w, w.bob, id_, 1)
    with w.factory() as db:
        cal.leave(db, core._me(db, w.cyd), id_)
    case = _case(w, w.bob, status="pending")

    def deletes(db):
        assert db.execute(text(statement), {"e": id_}).rowcount
        db.commit()
        return "deleted"
    approved, gone = _at_once(w, _approves(w, case, hold=True), deletes, 0.3)
    assert approved is True and not isinstance(gone, Exception), gone
    table = {"calendar_people": "held_calendar_people", "calendar_past_people": "held_calendar_past_people",
             "calendar_answers": "held_calendar_answers",
             "item_key_copies": "held_item_key_copies"}[statement.split()[2]]
    assert _rows(w, table, id_), _kept(w, id_)


def _unmet(w, version="0.42.1"):
    with w.engine.connect() as c:
        return {r.key for r in dr.unmet(dr.read_requirements(c), version)}


def _no_case_open(w):
    with w.factory() as db:
        db.query(m.ComplianceCase).update({"status": "closed"}, synchronize_session=False)
        rbm.mark(db, rbm.CASE_EVENTS, rbm.KEPT_EVENTS)
        db.commit()


def test_a_hold_on_a_calendar_keeps_an_earlier_release_from_starting_until_the_last_it_kept_is_purged(
        w, monkeypatch):  # noqa: F811
    """While the hold stands its case is not closed and asks for a calendar, so a release before the calendar refuses
    to start (rollback_markers). Released with its case closed, what it kept waits for its purge, which such a release
    never does: the kept calendars' row refuses it until the last kept row is purged, and goes with that purge.
    Mutations: the row left out of a case's status change, or its question asking one table fewer: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    _no_case_open(w)
    case = _case(w, w.bob)
    first, second = (core._create(w, w.ada, w.bob).id for _ in range(2))
    for id_ in (first, second):
        core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
        assert _kept(w, id_)["held_calendar_events"] == 1
    with w.engine.connect() as c:
        with pytest.raises(dr.NewerDataRefusal) as refused:
            dr.check(c, "0.42.1", allow=False)
        assert rbm.CASE_EVENTS in str(refused.value)
    released = datetime.utcnow()
    with w.factory() as db:
        db.get(m.ComplianceCase, case).status = "closed"
        db.query(m.LegalHoldVault).filter_by(case_id=case).update(
            {"released_at": released, "purge_after": released + timedelta(days=30)})
        db.commit()
    unmet = _unmet(w)
    assert rbm.CASE_EVENTS not in unmet and rbm.KEPT_EVENTS in unmet
    with w.engine.connect() as c:
        with pytest.raises(dr.NewerDataRefusal) as refused:
            dr.check(c, "0.42.1", allow=False)
        assert rbm.texts(rbm.KEPT_EVENTS)[0] in str(refused.value)
    after = released + timedelta(days=31)
    turns = iter((True, False))
    assert kc.purge(w.factory, now=after, time_left=lambda: next(turns, False)) == 1
    assert rbm.KEPT_EVENTS in _unmet(w), "one event's kept rows still wait"
    assert kc.purge(w.factory, now=after) == 1
    assert {_kept(w, id_)["held_calendar_events"] for id_ in (first, second)} == {0}
    assert rbm.KEPT_EVENTS not in _unmet(w), "the purge of the last kept rows takes the row away"


def test_a_hold_whose_case_was_narrowed_keeps_an_earlier_release_from_starting(w, monkeypatch):  # noqa: F811
    """The calendars left out of the case, its hold stands and goes on keeping what changes: no case asks for a calendar
    then, and nobody sees the triggers write. Mutation: the row asked of the kept rows alone: caught."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    _no_case_open(w)
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        for item in db.query(m.ComplianceCaseScope).filter_by(case_id=case):
            db.delete(item)
        db.commit()
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    assert _kept(w, id_)["held_calendar_events"] == 1 and rbm.CASE_EVENTS not in _unmet(w)
    assert rbm.KEPT_EVENTS in _unmet(w)


def test_a_close_beside_a_save_that_kept_a_version_waits_for_it_and_leaves_the_row(w, monkeypatch):  # noqa: F811
    """The kept rows are written by a trigger, which no listener sees. A close of the last case that asked for a
    calendar, at the moment a save under its hold has kept a version and not yet committed, waits for that save and
    then writes the row: the version is not left kept with nothing to stop an earlier release. Mutation: the kept
    tables not taken in SHARE mode once no case asks for a calendar: caught (the close commits first, and no row)."""
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.43.0")
    _no_case_open(w)
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    assert rbm.KEPT_EVENTS not in _unmet(w)
    save = w.engine.connect()
    saving = save.begin()
    save.execute(text("UPDATE calendar_events SET revision = revision + 1 WHERE id = :e"), {"e": id_})
    done = {}

    def close():
        try:
            with w.factory() as db:
                db.get(m.ComplianceCase, case).status = "closed"
                db.query(m.LegalHoldVault).filter_by(case_id=case).update({"released_at": datetime.utcnow()})
                db.commit()
            done["closed"] = True
        except Exception as exc:  # noqa: BLE001
            done["closed"] = exc
    closing = threading.Thread(target=close)
    try:
        closing.start()
        closing.join(1.5)
        assert closing.is_alive(), f"the close did not wait for the save: {done}"
        saving.commit()
    finally:
        if saving.is_active:
            saving.rollback()
        save.close()
        closing.join(10)
    assert done == {"closed": True}, done
    assert _kept(w, id_)["held_calendar_events"] == 1
    assert rbm.KEPT_EVENTS in _unmet(w)


# --------------------------------------------------------------------------- an approval and each write at once

def _event(w, *people, server=False):  # noqa: F811
    more = {"readers_": "server", "key": core.KEY} if server else {}
    return core._create(w, w.ada, *people, **more).id


def _changes(w, id_):  # noqa: F811
    seen, save = core._seen(w, id_, 1), core._save(w, w.ada, w.bob, before="nobody", of=id_, words="Dinner")
    return lambda db: cal.change(db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE)


def _answers_again(w, id_):  # noqa: F811
    core._answer(w, w.bob, id_, 1, "yes")
    seen, note = core._seen(w, id_, 1), core._next_note(w, w.bob, id_)
    return lambda db: cal.answer(db, core._me(db, w.bob), id_, seen, "no", note=note)


def _deletes(w, id_):  # noqa: F811
    return lambda db: cal.delete(db, core._me(db, w.ada), id_)


def _account_goes(w, _id):  # noqa: F811
    def work(db):
        calendar_gone.person_leaves(db, w.bob, w.cyd)
        db.execute(text("DELETE FROM users WHERE id = :u"), {"u": w.bob})
        db.commit()
        return "gone"
    return work


def _leaves(w, id_):  # noqa: F811
    return lambda db: cal.leave(db, core._me(db, w.bob), id_)


# What each write keeps when it comes after the approval: (table, rows).
WRITES = {
    "a save": (_changes, ("held_calendar_events", 1)),
    "an answer": (_answers_again, ("held_calendar_answers", 1)),
    "a deletion": (_deletes, ("held_calendar_events", 1)),
    "a deleted account": (_account_goes, ("held_calendar_people", 1)),
    "somebody leaving": (_leaves, ("held_calendar_people", 1)),
}


@pytest.mark.parametrize("write", sorted(WRITES))
def test_a_write_during_an_approval_waits_for_its_hold_and_is_kept(w, write):  # noqa: F811
    make, (table, rows) = WRITES[write]
    id_ = _event(w, w.bob)
    case = _case(w, w.bob, status="pending")
    work = make(w, id_)
    approved, done = _at_once(w, _approves(w, case, hold=True), work, 0.3)
    assert approved is True and not isinstance(done, Exception) and not isinstance(done, tuple), done
    assert len(_rows(w, table, id_)) == rows, _kept(w, id_)


@pytest.mark.parametrize("write", sorted(WRITES))
def test_a_write_before_an_approval_is_waited_for_and_keeps_nothing_it_did_before_the_hold(w, write):  # noqa: F811
    """The write holds the event and has not committed: the approval gives way until it has. What the write did came
    before the hold, so nothing of it is kept; a save after the approval is."""
    make, (table, _rows_) = WRITES[write]
    id_ = _event(w, w.bob)
    case = _case(w, w.bob, status="pending")
    work = make(w, id_)
    done, approved = _at_once(w, work, _approves(w, case, hold=True), 1)
    assert approved is True and not isinstance(done, Exception) and not isinstance(done, tuple), done
    assert set(_kept(w, id_).values()) == {0}
    if _live(w, "calendar_events", id_) and write != "a deleted account":
        revision = _live(w, "calendar_events", id_)[0]["revision"]
        people = (w.bob,) if write in ("a save", "an answer") else ()
        core._change(w, w.ada, id_, revision, *people, words="After the hold")
        assert [k["revision"] for k in _rows(w, "held_calendar_events", id_)] == [revision]


@pytest.mark.parametrize("order", ["approval first", "save first"])
def test_somebody_covered_added_at_an_approval_is_covered_and_the_next_save_keeps_their_revision(w, order):  # noqa: F811
    """The pair that could lock each other out: the save holds the event and wants the turn, the approval has the turn
    and wants the event (case_events.lock gives way). Neither is ended by the database."""
    id_ = _event(w)
    case = _case(w, w.bob, status="pending")
    adds = _changes(w, id_)
    pair = (_approves(w, case, hold=True), adds) if order == "approval first" else (adds, _approves(w, case, hold=True))
    first, second = _at_once(w, *pair, 0.3 if order == "approval first" else 1)
    assert not isinstance(first, (Exception, tuple)) and not isinstance(second, (Exception, tuple)), (first, second)
    assert set(_kept(w, id_).values()) == {0}, "Bob was not in the revision before"
    core._change(w, w.ada, id_, 2, w.bob, words="With Bob")
    assert [k["revision"] for k in _rows(w, "held_calendar_events", id_)] == [2]
    assert {str(p["user_id"]) for p in _rows(w, "held_calendar_people", id_)} == {str(w.ada), str(w.bob)}


# --------------------------------------------------------------------------- the purge

def _purge(w, now, **more):  # noqa: F811
    return kc.purge(w.factory, now=now, **more)


def _release(w, case, purge_after):  # noqa: F811
    with w.engine.begin() as c:
        c.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :p, released_by_username = 'a' "
                       "WHERE case_id = :c"), {"n": legal_holds.utcnow(), "p": purge_after, "c": case})


def test_a_hold_placed_between_the_look_and_the_purge_keeps_the_rows(w, monkeypatch):  # noqa: F811
    """The purge has found an event with nothing over it, and a hold on it is placed before the purge takes it: asked
    again then, it takes nothing. Mutation: not asked again: caught."""
    case = _case(w, w.bob)
    id_ = _event(w, w.bob)
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    _release(w, case, NOW - timedelta(days=1))
    look, placed = kc._one_to_purge, []

    def then_a_hold(db, now, passed):
        event = look(db, now, passed)
        if event is not None and not placed:
            placed.append(_case(w, w.bob))
            with w.engine.begin() as c:
                c.execute(text("INSERT INTO compliance_case_events (case_id, event_id, through_id, since) "
                               "VALUES (:c, :e, :b, now())"), {"c": placed[0], "e": event, "b": w.bob})
        return event
    monkeypatch.setattr(kc, "_one_to_purge", then_a_hold)
    assert _purge(w, NOW) == 0 and placed
    assert _kept(w, id_)["held_calendar_events"] == 1


def test_the_purge_waits_for_every_hold_and_its_delay_then_takes_everything_and_says_so(w):  # noqa: F811
    case, other = _case(w, w.bob), _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd, server=True)
    core._answer(w, w.bob, id_, 1)
    with w.factory() as db:
        cal.leave(db, core._me(db, w.cyd), id_)
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner", readers_="nobody", before="server")
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    kept, counted = _kept(w, id_), []
    assert all(kept.values()), kept

    def purge(now):
        return _purge(w, now, record=lambda _db, n, table: counted.append((table, n)))
    assert purge(NOW) == 0                                              # both stand
    _release(w, case, NOW + timedelta(days=1))
    assert purge(NOW + timedelta(days=2)) == 0                          # the other's still does
    _release(w, other, NOW + timedelta(days=30))
    assert purge(NOW + timedelta(days=29)) == 0 and counted == []       # released, the delay not over
    assert purge(NOW + timedelta(days=31)) == 1
    assert set(_kept(w, id_).values()) == {0}
    assert dict(counted) == kept
    with w.factory() as db:
        (row,) = db.query(m.AuditLog).filter_by(action="held_calendar_purged", resource_id=str(id_)).all()
        assert row.details == {"revisions": kept["held_calendar_events"], "answers": kept["held_calendar_answers"]}


def test_the_purge_leaves_an_event_an_approval_has_locked(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = _event(w, w.bob)
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    _release(w, case, NOW)
    with w.factory() as db:
        db.execute(text("SELECT 1 FROM calendar_events WHERE id = :e FOR UPDATE"), {"e": id_})
        assert _purge(w, NOW + timedelta(days=1)) == 0
        db.rollback()
    assert _purge(w, NOW + timedelta(days=1)) == 1


class _Run:
    def __init__(self, work):
        self.out = []
        self.thread = threading.Thread(target=_run, args=(work, self.out))
        self.thread.start()

    def done(self):
        self.thread.join(60)
        assert self.out, "did not end"
        if isinstance(self.out[0], Exception):
            raise self.out[0]
        return self.out[0]


def _undo(w, case):  # noqa: F811
    def work():
        with w.factory() as db:
            legal_holds.undo_release(db, db.get(m.ComplianceCase, case), by=core._me(db, w.cyd))
            db.commit()
            return "undone"
    return work


def _deleted_and_released(w, purge_in, monkeypatch):  # noqa: F811
    """An event deleted under a hold of a closed case, the hold released, its purge ``purge_in`` from now. The hold's
    vault is none (what an undo does with a vault's row is the files' tests'): the undo's lock of it does nothing."""
    monkeypatch.setattr(legal_holds, "_lock_vaults", lambda db, ids, **kw: [])
    case = _case(w, w.bob)
    id_ = _event(w, w.bob)
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
        db.query(m.ComplianceCase).filter_by(id=case).update({"status": "closed"})
        db.commit()
    after = legal_holds.utcnow() + purge_in
    _release(w, case, after)
    return case, id_, after


def _standing(w, case):  # noqa: F811
    return w.count("SELECT count(*) FROM legal_hold_vaults WHERE case_id = :c AND released_at IS NULL", c=case)


def test_an_undo_that_holds_the_records_first_leaves_the_event_to_the_hold_it_restores(w, monkeypatch):  # noqa: F811
    """The undo has the case's records, before the purge time, and has not committed; the purge, once the time has
    come, leaves the event for its next pass, which finds the hold standing again."""
    case, id_, after = _deleted_and_released(w, timedelta(minutes=10), monkeypatch)     # the undo is before it, always
    locked, go = threading.Event(), threading.Event()
    real = legal_holds._lock_beside

    def lock_beside(db, case_, **kw):
        real(db, case_, **kw)
        locked.set()
        assert go.wait(60)
    monkeypatch.setattr(legal_holds, "_lock_beside", lock_beside)
    undoing = _Run(_undo(w, case))
    assert locked.wait(30), undoing.out
    try:
        assert _purge(w, after + timedelta(seconds=1)) == 0
    finally:
        go.set()
    assert undoing.done() == "undone" and _standing(w, case) == 1
    assert _purge(w, after + timedelta(days=1)) == 0 and all(_kept(w, id_)[t] for t in ("held_calendar_events",))


def _approved(w, case, then=lambda: None):  # noqa: F811
    """``case`` covered as its approval covers it, ``then`` called before it commits."""
    with w.factory() as db:
        row = db.get(m.ComplianceCase, case)
        row.files_from, row.files_to = core.DAY, core.DAY + timedelta(days=1, microseconds=-1)
        db.flush()
        held = db.query(m.LegalHoldVault).filter_by(case_id=case, released_at=None).count() > 0
        case_events.lock(db, row, held=held)
        found = case_events.cover(db, row)
        then()
        db.commit()
        return found


def _read(w, case, who):  # noqa: F811
    from app.core import case_calendar_access as cca
    with w.factory() as db:
        row = db.get(m.ComplianceCase, case)
        ids = [id_ for _when, id_ in cca.in_view(db, row, who)]
        return cca.standing(db, row, who, ids), cca.not_shown(db, row, who)


@pytest.mark.parametrize("released", ["no", "after", "before"])
def test_a_later_case_finds_what_an_earlier_hold_kept_of_an_event_that_is_gone(w, released):  # noqa: F811
    """Deleted under a hold (that stands yet, or was released ``after``), or ``before`` its purge once it was released:
    a case approved since has the event as the hold last kept it, with when it was deleted, and counts it as deleted
    once that is purged. Only within its dates, and only of whom it is about. Mutations: the events of every date or of
    everybody, or the kept version's moment for the deletion: caught."""
    first = _case(w, w.bob, w.cyd)
    inside, outside, others = _event(w, w.bob), _event(w, w.bob), _event(w, w.cyd)
    core._change(w, w.ada, inside, 1, w.bob, words="Dinner")
    core._change(w, w.ada, outside, 1, w.bob, times=(LATER,))
    if released == "before":
        _release(w, first, legal_holds.utcnow() + timedelta(days=30))
    with w.factory() as db:
        for id_ in (inside, outside, others):
            cal.delete(db, core._me(db, w.ada), id_)
    if released == "after":
        _release(w, first, legal_holds.utcnow() + timedelta(days=30))
    with w.factory() as db:
        # The version of it that took place within the dates is not kept: only the one outside them is.
        for table, column in ((m.HeldCalendarEvent, m.HeldCalendarEvent.id), (m.HeldCalendarTime,
                                                                              m.HeldCalendarTime.event_id)):
            db.query(table).filter(column == outside, table.revision == 1).delete()
        (gone,) = db.query(m.ComplianceCaseEvent.until).filter_by(case_id=first, event_id=inside).one()
        db.commit()
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    shown, counted = _read(w, later, w.bob)
    assert set(shown) == {inside} and counted == (0, 0, 0)
    theirs, last = shown[inside], 1 if released == "before" else 2
    assert (theirs.version.revision, theirs.earlier, theirs.until) == (last, last - 1, None)
    assert theirs.removed[1] == "deleted" and abs(theirs.removed[0] - gone) < timedelta(seconds=1)
    assert _approved(w, later) == 1 and len(_read(w, later, w.bob)[0]) == 1, "written again, it adds nothing"
    _release(w, first, NOW - timedelta(days=1))
    assert _purge(w, NOW) >= 1
    assert _read(w, later, w.bob) == ({}, (0, 1, 0))


def _drops(w, id_):  # noqa: F811
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)


@pytest.mark.parametrize("saves_after", [0, 2])
def test_a_later_case_finds_who_had_been_taken_out_before_the_event_was_deleted(w, saves_after):  # noqa: F811
    """Taken out by the organiser, the event saved again or not, then deleted: a case approved since shows the event as
    they last saw it, with when they went, and none of what was saved after. Mutation: only who was in the last version
    kept, or had left it by themselves: caught."""
    _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.bob, w.cyd, words="Dinner")
    core._change(w, w.ada, id_, 2, w.cyd, words="Without Bob")
    for n in range(saves_after):
        core._change(w, w.ada, id_, 3 + n, w.cyd, words="Never Bob's")
    _drops(w, id_)
    went = next(r["kept_at"] for r in _rows(w, "held_calendar_events", id_) if r["revision"] == 2)
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    (theirs,), counted = [*_read(w, later, w.bob)[0].values()], _read(w, later, w.bob)[1]
    assert (theirs.version.revision, theirs.earlier, theirs.until, counted) == (2, 1, went, (0, 0, 0))
    assert theirs.removed[1] == "deleted" and theirs.changed_after == (went,)


def test_a_later_case_finds_each_time_somebody_was_in_an_event_that_is_gone(w):  # noqa: F811
    """In it, taken out, and in it again at another date to its end: what stood in between is not theirs, and the
    version of the first time, within the case's dates, stands for the event. Mutation: one row for a person, of the
    last time: caught."""
    _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.cyd, words="Without Bob")
    core._change(w, w.ada, id_, 2, w.bob, w.cyd, words="Bob again", times=(LATER,))
    _drops(w, id_)
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    shown, counted = _read(w, later, w.bob)
    assert (shown[id_].version.revision, shown[id_].earlier, counted) == (1, 0, (0, 0, 0))
    assert shown[id_].moved_since[1] == (LATER,)


def test_a_later_case_finds_the_earlier_versions_of_who_had_left_an_event_that_is_gone(w):  # noqa: F811
    """Mutation: of who had left only what they last saw: caught."""
    _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.bob, w.cyd, words="Dinner")
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
    core._change(w, w.ada, id_, 2, w.cyd, words="Never Bob's")
    _drops(w, id_)
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    (theirs,) = _read(w, later, w.bob)[0].values()
    assert (theirs.version.revision, theirs.earlier) == (2, 1)


@pytest.mark.parametrize("saves_after", [0, 1])
def test_a_later_case_finds_who_had_been_taken_out_of_an_event_that_is_there(w, saves_after):  # noqa: F811
    """As the hold kept it with them in it, and nothing saved since. Mutation: what a hold kept not asked: caught."""
    _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.bob, w.cyd, words="Dinner")
    core._change(w, w.ada, id_, 2, w.cyd, words="Without Bob")
    for n in range(saves_after):
        core._change(w, w.ada, id_, 3 + n, w.cyd, words="Never Bob's")
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    shown, counted = _read(w, later, w.bob)
    assert (shown[id_].version.revision, shown[id_].earlier, shown[id_].removed, counted) == (2, 1, None, (0, 0, 0))
    assert shown[id_].until is not None and shown[id_].changed_after is not None


@pytest.mark.parametrize("still_in", [True, False])
def test_a_later_case_finds_each_time_somebody_was_in_an_event_that_is_there(w, still_in):  # noqa: F811
    """In it, taken out, and in it again: the first time as well, and of the version between nothing. The same once the
    release of the case's own hold was undone. Mutation: who is in it asked for no time before: caught."""
    from app.core import case_calendar_access as cca
    _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.cyd, words="Without Bob")
    core._change(w, w.ada, id_, 2, w.bob, w.cyd, words="With Bob again")
    if not still_in:
        core._change(w, w.ada, id_, 3, w.cyd, words="Never Bob's")
    later = _case(w, w.bob)
    assert _approved(w, later) == 1
    shown, counted = _read(w, later, w.bob)
    theirs = shown[id_]
    assert (theirs.version and theirs.version.revision, theirs.earlier, counted) == (
        None if still_in else 3, 1, (0, 0, 0))
    with w.factory() as db:
        (first,) = cca.earlier_versions(db, db.get(m.ComplianceCase, later), w.bob, id_, theirs.earlier)
        assert first.revision == 1
        had = db.query(m.ComplianceCaseEvent).filter_by(case_id=later).count()
        case_events.cover(db, db.get(m.ComplianceCase, later))
        assert db.query(m.ComplianceCaseEvent).filter_by(case_id=later).count() == had


def test_a_deletion_nobody_wrote_down_is_told_without_a_moment(w):  # noqa: F811
    """Deleted once the hold was released, and whom its case is about had been taken out before: no record ended with
    the event. A case approved since says that it was deleted and not when, never the moment at which the last kept
    version went. Mutation: that moment for the deletion: caught."""
    first = _case(w, w.bob)
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.cyd, words="Without Bob")
    _release(w, first, legal_holds.utcnow() + timedelta(days=30))
    _drops(w, id_)
    later = _case(w, w.cyd, hold=False)
    assert _approved(w, later) == 1
    theirs = _read(w, later, w.cyd)[0][id_]
    assert (theirs.version.revision, theirs.removed) == (1, (None, "deleted"))


def test_an_event_that_is_gone_is_counted_where_nobody_knows_which_version_they_saw(w):  # noqa: F811
    """Taken out before the hold, and the event saved again before it: the case says that there is one it cannot show,
    as it does of an event that is there. Mutation: such a row dropped: caught."""
    id_ = _event(w, w.bob, w.cyd)
    core._change(w, w.ada, id_, 1, w.cyd, words="Without Bob")
    core._change(w, w.ada, id_, 2, w.cyd, words="Never Bob's")
    hold = _case(w, w.cyd)
    _approved(w, hold)
    _drops(w, id_)
    later = _case(w, w.bob, hold=False)
    assert _approved(w, later) == 1
    assert _read(w, later, w.bob) == ({}, (0, 0, 1))


def test_a_case_approved_once_the_purge_of_an_earlier_hold_is_due_finds_nothing_of_it(w):  # noqa: F811
    first, id_ = _case(w, w.bob), _event(w, w.bob)
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    _release(w, first, legal_holds.utcnow() - timedelta(seconds=1))
    later = _case(w, w.bob)
    assert _approved(w, later) == 0 and _read(w, later, w.bob) == ({}, (0, 0, 0))
    assert _purge(w, legal_holds.utcnow()) == 1


def test_an_approval_that_found_a_deleted_event_first_keeps_it_from_the_purge(w):  # noqa: F811
    """The purge comes due while the approval of a case with a hold has not committed: it leaves the event, and finds
    the new hold at its next pass. Mutation: the records of the event not locked by the approval: caught."""
    first, id_ = _case(w, w.bob), _event(w, w.bob)
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    after = legal_holds.utcnow() + timedelta(days=1)
    _release(w, first, after)
    later, purged = _case(w, w.bob), []
    assert _approved(w, later, lambda: purged.append(_purge(w, after + timedelta(seconds=1)))) == 1
    assert purged == [0] and _purge(w, after + timedelta(days=1)) == 0
    assert set(_read(w, later, w.bob)[0]) == {id_}


def test_a_purge_that_took_the_event_first_leaves_the_undo_too_late(w, monkeypatch):  # noqa: F811
    """The purge, its time come, holds the event's records; the undo, waiting for them, reads the time once it has
    them, and is refused as too late: no hold is restored over what was purged."""
    monkeypatch.setattr(case_events, "LOCK_TRIES", 200)
    case, id_, after = _deleted_and_released(w, timedelta(minutes=10), monkeypatch)     # the undo begins before it
    holding, go = threading.Event(), threading.Event()

    def record(db, n, table):
        holding.set()
        assert go.wait(60)
    purging = _Run(lambda: _purge(w, after + timedelta(seconds=1), record=record))
    assert holding.wait(30)
    undoing = _Run(_undo(w, case))
    deadline = time.monotonic() + 20
    while not w.count(_WAITING) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert w.count(_WAITING), f"the undo did not wait: {undoing.out}"
    real = legal_holds.utcnow                                                           # and its time has come
    monkeypatch.setattr(legal_holds, "utcnow", lambda: real() + timedelta(minutes=10, seconds=1))
    go.set()
    assert purging.done() == 1
    with pytest.raises(legal_holds.HoldRefused) as refused:
        undoing.done()
    assert refused.value.reason == legal_holds.UNDO_TOO_LATE
    assert set(_kept(w, id_).values()) == {0} and _standing(w, case) == 0
