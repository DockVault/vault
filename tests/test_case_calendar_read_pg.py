"""Reading a case's calendars while somebody writes into them, on a real PostgreSQL in a throwaway container (docker;
app/core/case_calendar_access.py). The moment is held open: between the record of a read and the reading, and between
the reading's first statement and the key, another connection deletes the event, saves it again after the person had
left, moves it or seals it for its people only. What comes out is what stood at one moment, judged at that moment, and
never a text the person did not have. And the database's picking of events is the second look's, as offline.

tests/test_case_calendar_read.py covers the rest offline, tests/test_case_events_pg.py what the triggers write.
"""
import json
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

import test_case_calendar_pick as pick
from test_calendar_pg import engine  # noqa: F401
from test_case_calendar_read import (AT, FAR, HOUR, IN_MAY, MAY, _again, _answer, _case, _case_of, _event,
                                     _gone, _month, _why)
from test_cases import _rows, people, settings  # noqa: F401

from app.core import calendar as cal
from app.core import case_access as ca
from app.core import case_calendar_access as cca
from app.core import kept_calendar as kc
from app.core import models as m
from app.core import readers

pytestmark = pytest.mark.unit


@pytest.fixture(scope="module", autouse=True)
def installed(engine):  # noqa: F811
    with engine.begin() as c:
        kc.install(c)


@pytest.fixture
def db(engine):  # noqa: F811
    with engine.begin() as c:           # what a hold kept, and then the tables, which nothing of a hold is left in
        c.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE released_at IS NULL"))
        for _live, kept in kc.KEPT:
            c.execute(text(f"DELETE FROM {kept}"))
        c.execute(text("TRUNCATE users, calendar_events, compliance_cases, item_key_copies, audit_logs CASCADE"))
    with sessionmaker(bind=engine, autoflush=False)() as session:
        yield session


@pytest.fixture
def other(db):
    """Another connection to the same database, as another request has."""
    with sessionmaker(bind=db.get_bind(), autoflush=False)() as session:
        yield session


def _deletes(session, event):
    session.delete(session.get(m.CalendarEvent, event.id))
    session.commit()


def _saves(session, event, *times, **words):
    _again(session, session.get(m.CalendarEvent, event.id), *(times or ((AT, AT + HOUR, 0),)),
           at=datetime(2099, 6, 1), **words)


def _signs_in(session, user):
    """The auditor's own row is written meanwhile, as every request of theirs may do."""
    session.query(m.User).filter_by(id=user.id).update({"last_login": datetime(2027, 1, 1)})
    session.commit()


def _after_the_record(monkeypatch, does):
    kept, done = ca.record, []

    def record(*args, **kw):
        kept(*args, **kw)
        if not done:
            done.append(1)
            does()
    monkeypatch.setattr(ca, "record", record)


def _before_the_key(monkeypatch, does):
    kept, done = readers.open_copies, []

    def opens(*args, **kw):
        if not done:
            done.append(1)
            does()
        return kept(*args, **kw)
    monkeypatch.setattr(cca.readers, "open_copies", opens)


@pytest.mark.parametrize("meanwhile", ("deleted", "saved", "moved", "closed", "left and saved"))
def test_between_the_record_and_the_reading_the_event_is_judged_again(db, other, people, monkeypatch,  # noqa: F811
                                                                      meanwhile):
    event = _event(db, people.otto, people.olga, title="As it was")
    case = _case(db, people, people.olga, **IN_MAY)

    def does():
        if meanwhile == "deleted":
            _deletes(other, event)
        elif meanwhile == "saved":
            _saves(other, event, title="Rewritten")
        elif meanwhile == "moved":
            _saves(other, event, FAR, title="Never shown")
        elif meanwhile == "closed":
            _saves(other, event, readers_="nobody", title="Never shown")
        else:
            other.query(m.CalendarPerson).filter_by(event_id=event.id, user_id=people.olga.id).delete()
            other.commit()
            _saves(other, event, title="Never shown")
        _signs_in(other, people.uma)
    _after_the_record(monkeypatch, does)
    out = _month(db, case, people, people.olga)
    assert "Never shown" not in json.dumps(out)
    assert ([(e["title"], e["why"]) for e in out["events"]], out["gone"]) == {
        "deleted": ([], 1), "saved": ([("Rewritten", None)], 0), "moved": ([(None, cca.MOVED)], 0),
        "closed": ([(None, cca.PEOPLE_ONLY)], 0), "left and saved": ([], 1)}[meanwhile]
    if meanwhile == "closed":
        assert out["events"][0]["closed_since"] and out["events"][0]["changed_since"]


@pytest.mark.parametrize("meanwhile", ("deleted", "saved", "closed"))
def test_once_the_reading_has_begun_everything_is_of_that_moment(db, other, people, monkeypatch,  # noqa: F811
                                                                 meanwhile):
    """The event, its text and the key of it, though all three are gone by the time the key is asked for, and the
    record of the opened key is written into the same transaction."""
    event = _event(db, people.otto, people.olga, title="As it was")
    case = _case(db, people, people.olga)

    def does():
        if meanwhile == "deleted":
            _deletes(other, event)
        else:
            _saves(other, event, FAR, readers_="server" if meanwhile == "saved" else "nobody", title="Later")
        _signs_in(other, people.uma)
    _before_the_key(monkeypatch, does)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["why"], shown["moved"]) == ("As it was", None, None)
    (row,) = _rows(db, "item_copies_opened")
    assert row.details["count"] == 1 and row.case_id == case.id


def test_the_notes_are_judged_and_read_at_one_moment_too(db, other, people, monkeypatch):  # noqa: F811
    event = _event(db, people.otto, people.olga)
    _answer(db, event, people.olga, text="On my way")
    case = _case_of(db, people, people.olga, **IN_MAY)
    with monkeypatch.context() as patch:
        _before_the_key(patch, lambda: (_deletes(other, event), _signs_in(other, people.uma)))
        (note,) = cca.notes(db, case.id, people.uma, people.olga.id, event.id)["notes"]
    assert note["text"] == "On my way"
    second = _event(db, people.otto, people.olga)
    _answer(db, second, people.olga, text="On my way")
    _after_the_record(monkeypatch, lambda: _saves(other, second, FAR))
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, second.id) == cca.NO_SUCH_EVENT


@pytest.mark.parametrize("first", ("not_shown", "in_view"))
def test_an_event_deleted_as_an_export_lists_a_calendar_is_counted_once(db, other, people,  # noqa: F811
                                                                        monkeypatch, first):
    """Among the events or among those deleted, never in both: the two are asked of one moment. Mutation: asked one
    after the other as the database stands: caught."""
    from types import SimpleNamespace
    from app.core import case_export as ce
    events = [_event(db, people.olga) for _n in range(3)]
    case = _case(db, people, people.olga, **IN_MAY)
    real = getattr(cca, first)

    def then_one_goes(session, *args):
        found = real(session, *args)
        _deletes(other, events[1])
        return found
    monkeypatch.setattr(cca, first, then_one_goes)
    export = SimpleNamespace(_db_factory=sessionmaker(bind=db.get_bind()),
                             _case=lambda session, _now: session.get(m.ComplianceCase, case.id))
    calendar = ce.Calendar(id=str(people.olga.id))
    listed = ce.ExportStream._list_calendar(export, calendar)
    assert (len(listed), calendar.about["deleted"]) == (3, 0)


def test_what_the_triggers_keep_is_what_the_case_shows(db, people):  # noqa: F811
    """Moved out, deleted, and written anew after they had left it: listed by what the database wrote itself."""
    june = AT + timedelta(days=40)
    moved, deleted, left, never, back = (_event(db, people.otto, people.olga, at=(at,))
                                         for at in (AT, AT, AT, june, AT))
    case = _case(db, people, people.olga, **IN_MAY)
    _saves(db, moved, FAR), _saves(db, back, FAR), _saves(db, back)
    _deletes(db, deleted), _deletes(db, never)
    _gone(db, left, people.olga, since=AT)
    _saves(db, left, title="Never shown")
    shown = {e["id"]: e["why"] for e in _month(db, case, people, people.olga)["events"]}
    assert shown == {str(moved.id): cca.MOVED, str(back.id): None}
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert [calendar[k] for k in ("events", "moved", "changed", "deleted", "unknown")] == [2, 1, 1, 1, 0]


def test_an_event_given_another_time_within_its_month_under_a_hold_is_not_lost(db, people):  # noqa: F811
    """The whole way, by what the triggers keep: the vault is told the month alone, the case covers some days of it, and
    the event is saved again on another day. It stays in the list without its words, and the version of before is told
    with the note written to it; one written to the event as it is now is not. Mutation: only counted, as without a
    hold: caught."""
    event = _event(db, people.otto, people.olga, at=(datetime(2027, 5, 10, 9),), months=[MAY, MAY], title="The 10")
    _answer(db, event, people.olga, text="I will be there")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="ada", placed_at=AT))
    db.query(m.ComplianceCaseEvent).update({"since": datetime(2020, 1, 1)})     # before the clock's own now
    db.commit()
    later = datetime(2027, 5, 20, 9)
    _again(db, event, (later, later + HOUR, 0), months=[MAY, MAY], title="The 20")
    for again in (True, False):
        db.query(m.CalendarAnswer).filter_by(event_id=event.id).delete()
        db.commit()
        if again:
            _answer(db, event, people.olga, text="Not on the 20th", revision=event.revision)
    out = _month(db, case, people, people.olga)
    (shown,) = out["events"]
    assert (shown["id"], shown["why"], shown["earlier_count"], shown["kept_notes"], out["outside"]) == (
        str(event.id), cca.OUTSIDE, 1, 1, 0) and "The 20" not in json.dumps(out)
    kept = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [(v["title"], v["organiser"]["username"]) for v in kept["earlier"]] == [("The 10", "otto")]
    assert kept["more"] == 1 and db.query(m.HeldCalendarAnswer).count() == 2
    kept = cca.earlier(db, case.id, people.uma, people.olga.id, event.id, offset=1)
    assert ([n["text"] for n in kept["notes"]], kept["more"]) == (["I will be there"], None)


@pytest.mark.parametrize("how", ("leaves", "is taken out"))
def test_who_leaves_an_event_under_a_hold_takes_no_note_out_of_the_case(db, people, how):  # noqa: F811
    """The whole way, by what the triggers keep, for the person's own calendar and the organiser's. Mutation: no notes
    of an event they are in no more: caught."""
    event = _event(db, people.otto, people.olga)
    _answer(db, event, people.olga, text="I may be late")
    case = _case(db, people, people.olga, people.otto)
    db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="ada", placed_at=AT))
    db.query(m.ComplianceCaseEvent).update({"since": datetime(2020, 1, 1)})     # before the clock's own now
    db.commit()
    if how == "leaves":
        cal.leave(db, db.get(m.User, people.olga.id), event.id)
    else:                               # by a save of the organiser's, which makes a new version first
        _saves(db, event)
        cal._out(db, db.query(m.CalendarPerson).filter_by(event_id=event.id, user_id=people.olga.id).all())
        db.commit()
    since = ca._iso(db.query(m.CalendarPastPerson).filter_by(event_id=event.id).one().since)
    for who in (people.olga, people.otto):
        (shown,) = _month(db, case, people, who)["events"]
        assert (shown["title"], shown["kept_notes"], bool(shown["left_at"])) == ("Budget", 1, who is people.olga)
        (note,) = cca.earlier(db, case.id, people.uma, who.id, event.id, offset=shown["earlier_count"])["notes"]
        assert (note["username"], note["text"], note["why"]) == ("olga", "I may be late", None)
        assert note["left_at"] == (shown["left_at"] if who is people.olga else since)
        assert cca.kept_beside(db, case.id, people.uma, who.id, {event.id: 10}, notes=True) == {event.id: [note]}


def test_a_note_opens_for_the_case_after_its_event_became_one_for_its_people_only(db, people):  # noqa: F811
    """The whole way: the save gives up the vault's copy of the note's key, the trigger keeps it, and the case reads the
    note while it stands as it does once the event is deleted. Mutation: only live copies asked: caught."""
    event = _event(db, people.otto, people.olga)
    _answer(db, event, people.olga, text="I may be late")
    case = _case(db, people, people.olga)
    db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="ada", placed_at=AT))
    db.query(m.ComplianceCaseEvent).update({"since": datetime(2020, 1, 1)})     # before the clock's own now
    db.commit()
    _saves(db, event, readers_="nobody", title="For us alone")
    cal._drop_note_copies(db, event.id)
    db.commit()
    assert db.query(m.ItemKeyCopy).filter_by(kind="answer").count() == 0
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["why"]) == (None, cca.PEOPLE_ONLY)
    (note,) = cca.notes(db, case.id, people.uma, people.olga.id, event.id)["notes"]
    assert (note["text"], note["why"]) == ("I may be late", None)
    _deletes(db, event)
    (shown,) = _month(db, case, people, people.olga)["events"]
    page = cca.earlier(db, case.id, people.uma, people.olga.id, event.id, offset=shown["earlier_count"])
    assert [n["text"] for n in page["notes"]] == ["I may be late"]


@pytest.mark.parametrize("seed", range(4, 8))
def test_the_database_picks_as_the_rule_says(db, people, seed):  # noqa: F811
    pick.test_the_database_and_the_second_look_say_the_same_as_the_rule(db, people, seed)


@pytest.mark.parametrize("seed", range(8))
def test_the_database_picks_the_versions_a_hold_kept_as_the_rule_does(db, people, seed):  # noqa: F811
    """What stands there is drawn whole, versions and all: the triggers write nothing beside it."""
    db.execute(text("SET session_replication_role = replica"))
    try:
        pick.test_the_database_picks_the_versions_a_hold_kept_as_the_rule_does(db, people, seed)
    finally:
        db.rollback()
        for _live, kept in kc.KEPT:
            db.execute(text(f"DELETE FROM {kept}"))
        db.execute(text("SET session_replication_role = DEFAULT"))
        db.commit()


def test_of_an_event_that_is_shown_as_it_is_no_kept_version_is_looked_at(db, people):  # noqa: F811
    """Which events a version stands for that a legal hold kept is asked for each month and each calendar of a case. An
    event that is shown as it is needs none, so its versions are not gone through. Mutation: the versions of every event
    ranked, and those of events shown as they are left out only then: caught."""
    from sqlalchemy import event as happens
    stands, gone = _event(db, people.olga, title="It stands"), _event(db, people.olga, title="It is gone")
    case = _case(db, people, people.olga)
    db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="ada", placed_at=AT))
    db.query(m.ComplianceCaseEvent).update({"since": datetime(2020, 1, 1)})     # before the clock's own now
    db.commit()
    for hours in range(1, 6):
        _again(db, stands, (AT + timedelta(hours=hours), AT + timedelta(hours=hours + 1), 0))
    _deletes(db, gone)
    asked = []

    def keep(_conn, _cursor, sql, parameters, *_a):
        if "held_calendar_events" in sql:
            asked.append((sql, parameters))
    happens.listen(db.get_bind(), "before_cursor_execute", keep)
    try:
        assert {id_ for _when, id_ in cca.in_view(db, case, people.olga.id, MAY)} == {stands.id, gone.id}
        assert set(cca.stands_for(db, case, people.olga.id, [stands.id, gone.id])) == {gone.id}
    finally:
        happens.remove(db.get_bind(), "before_cursor_execute", keep)

    def parts(node):
        yield node
        for one in node.get("Plans", ()):
            yield from parts(one)
    looked, cursor = [], db.connection().connection.cursor()
    for sql, parameters in asked:
        cursor.execute("EXPLAIN (ANALYZE, FORMAT JSON) " + sql, parameters)
        looked += [part["Actual Rows"] for part in parts(cursor.fetchone()[0][0]["Plan"])
                   if part.get("Subplan Name") == "CTE kept"]
    assert looked and set(looked) == {1}, "of the event that is gone alone"


def test_a_month_of_very_many_times_is_picked_by_the_database(db, people):  # noqa: F811
    """What the page takes from the database is a page, whatever there is."""
    from sqlalchemy import event as happens
    for n in range(3):
        _event(db, people.olga, at=tuple(AT + timedelta(hours=k) for k in range(1, 300)), title=f"Number {n}")
    case, rows = _case(db, people, people.olga), []
    engine_ = db.get_bind()

    def counts(_conn, cursor, sql, *_a):
        if "calendar_times" in sql and sql.lstrip().startswith("SELECT"):
            rows.append(cursor.rowcount)
    happens.listen(engine_, "after_cursor_execute", counts)
    try:
        assert len(cca.in_view(db, case, people.olga.id, MAY, limit=2)) == 2
        assert cca.how_many(db, case, people.olga.id) == 3
    finally:
        happens.remove(engine_, "after_cursor_execute", counts)
    assert rows and max(rows) <= 3, rows
