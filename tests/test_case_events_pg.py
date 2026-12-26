"""Which calendar events a compliance case covers, on a real PostgreSQL in a throwaway container (docker;
app/core/kept_calendar.py, app/core/case_events.py): the triggers follow who comes into an event and who goes, whatever
does it, with the revision that stood then; a save and an approval at once wait for each other, whichever came first,
and the database ends neither; the start refuses a trigger that is missing or changed.

tests/test_case_events.py covers the rest offline.
"""
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

import test_calendar_core as core
from test_calendar_pg import _WAITING, _run, engine, w  # noqa: F401
from app.core import calendar as cal
from app.core import calendar_gone, case_events, kept_calendar as kc, settings_store
from app.core import models as m

pytestmark = pytest.mark.unit


@pytest.fixture(scope="module", autouse=True)
def installed(engine):  # noqa: F811
    with engine.begin() as c:
        kc.install(c)
        kc.install(c)               # every start does it again


def _case(w, *whose, hold=False, status="active"):  # noqa: F811
    """A case about these people's calendars, its hold standing on a vault of its own."""
    with w.factory() as db:
        case = m.ComplianceCase(id=uuid.uuid4(), status=status, purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=w.cyd, auditor_username="a",
                                requested_at=core.DAY)
        db.add(case)
        db.flush()
        for who in whose:
            db.add(m.ComplianceCaseScope(case_id=case.id, kind=kc.PERSON_EVENTS, target_id=who))
        if hold:
            db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="a", placed_at=core.DAY,
                                    released_at=core.DAY if hold == "released" else None))
        db.commit()
        return case.id


def _parts(w, case, who, event):  # noqa: F811
    """[(first revision, last revision, whether it has ended)] of what the case recorded of ``who`` in ``event``."""
    with w.factory() as db:
        rows = db.query(m.ComplianceCaseEvent).filter_by(case_id=case, through_id=who, event_id=event).order_by(
            m.ComplianceCaseEvent.since)
        return [(r.first_revision, r.last_revision, r.until is not None) for r in rows]


# --------------------------------------------------------------------------- what the triggers write

def test_the_start_finds_nothing_wrong_with_what_install_makes(w):  # noqa: F811
    with w.factory() as db:
        assert kc.problems(db) == []
        kc.verify(db)


def test_whoever_comes_into_an_event_and_goes_is_followed_with_what_stood_then(w):  # noqa: F811
    """Made with them in it, left, come back, taken out with a save: each part with its first and last revision. The
    revision that takes somebody out is not theirs."""
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    assert _parts(w, case, w.bob, id_) == [(1, None, False)]
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
    assert _parts(w, case, w.bob, id_) == [(1, 2, True)], "left by themselves: the revision that stood"
    core._change(w, w.ada, id_, 2, words="Without Bob")
    with w.factory() as db:
        cal.come_back(db, core._me(db, w.bob), id_, scope=core.SCOPE)
    assert _parts(w, case, w.bob, id_)[-1] == (3, None, False)
    core._change(w, w.ada, id_, 3, words="Bob is out")
    assert _parts(w, case, w.bob, id_) == [(1, 2, True), (3, 3, True)], "taken out: the revision before"
    assert _parts(w, case, w.ada, id_) == [], "nobody asked for hers"


def test_the_organiser_is_followed_and_so_are_those_who_are_invited_later(w):  # noqa: F811
    case = _case(w, w.ada, w.cyd)
    id_ = core._create(w, w.ada, w.bob).id
    core._change(w, w.ada, id_, 1, w.bob, w.cyd)
    assert _parts(w, case, w.ada, id_) == [(1, None, False)] and _parts(w, case, w.cyd, id_) == [(2, None, False)]


def test_an_event_deleted_whole_ends_every_part_without_a_revision(w):  # noqa: F811
    case = _case(w, w.ada, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    assert _parts(w, case, w.ada, id_) == _parts(w, case, w.bob, id_) == [(1, None, True)]


def test_a_deleted_account_ends_its_part_and_the_record_stays(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        calendar_gone.person_leaves(db, w.bob)
        db.execute(text("DELETE FROM users WHERE id = :u"), {"u": w.bob})
        db.commit()
    assert _parts(w, case, w.bob, id_) == [(1, 1, True)]


@pytest.mark.parametrize("status,hold,follows", [
    ("pending", False, False), ("active", False, True), ("suspended", False, True), ("closed", False, False),
    ("closed", True, True), ("closed", "released", False), ("hold_only", True, True)])
def test_a_case_follows_while_it_is_open_or_its_hold_stands(w, status, hold, follows):  # noqa: F811
    """A suspended case too: it is taken up again as it stands, with no new cover."""
    case = _case(w, w.bob, hold=hold, status=status)
    id_ = core._create(w, w.ada, w.bob).id
    assert _parts(w, case, w.bob, id_) == ([(1, None, False)] if follows else [])


def test_what_ended_is_written_for_a_closed_case_too(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        db.query(m.ComplianceCase).filter_by(id=case).update({"status": "closed"})
        db.commit()
        cal.leave(db, core._me(db, w.bob), id_)
    assert _parts(w, case, w.bob, id_) == [(1, 1, True)]


def test_the_triggers_fire_for_a_replication_worker_and_a_restore(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.engine.begin() as c:
        c.execute(text("SET LOCAL session_replication_role = 'replica'"))
        c.execute(text("DELETE FROM calendar_people WHERE event_id = :e AND user_id = :u"), {"e": id_, "u": w.bob})
    assert _parts(w, case, w.bob, id_) == [(1, 1, True)]


# --------------------------------------------------------------------------- an approval and a save at once

def _approves(w, case, *, hold):  # noqa: F811
    """The approval of ``case`` up to its commit, as cases.approve does it: locked, covered, active."""
    def go(db):
        row = db.get(m.ComplianceCase, case)
        case_events.lock(db, row, held=hold)
        case_events.cover(db, row)
        row.status = "active"
        db.commit()
        return True
    return go


def _at_once(w, first, second, until):  # noqa: F811
    """``first(db)`` stops before its commit; ``second(db)`` is started then, and is seen to wait before the first goes
    on (``until`` says for how long it is let wait). What each gave."""
    written, go, got = threading.Event(), threading.Event(), ([], [])

    def holding():
        with w.factory() as db:
            commit = db.commit
            db.commit = lambda: (db.flush(), written.set(), go.wait(30), commit())
            return first(db)

    def following():
        with w.factory() as db:
            return second(db)
    one, two = (threading.Thread(target=_run, args=args) for args in ((holding, got[0]), (following, got[1])))
    one.start()
    assert written.wait(30), got[0]
    two.start()
    try:
        deadline, seen = time.monotonic() + 20, False
        while not seen and two.is_alive() and time.monotonic() < deadline:
            seen = bool(w.count(_WAITING))
            time.sleep(0.01)
        assert seen, f"the second did not wait: {got[1]}"
        time.sleep(until)
        assert not got[1], "the second went on before the first was done"
    finally:
        go.set()
        one.join(30), two.join(30)
    return got[0][0], got[1][0]


@pytest.mark.parametrize("hold", [True, False])
def test_a_save_that_brings_somebody_in_before_an_approval_is_waited_for_and_covered(w, hold):  # noqa: F811
    """The save has written its people and not committed. The approval gives way until it has (more than one try), then
    covers what it wrote."""
    case, id_ = _case(w, w.bob, status="pending"), uuid.uuid4()
    save = core._save(w, w.ada, w.bob)
    made, approved = _at_once(w, lambda db: cal.create(db, core._me(db, w.ada), id_, save, scope=core.SCOPE),
                              _approves(w, case, hold=hold), 1)
    assert isinstance(made, cal.Done) and approved is True
    assert _parts(w, case, w.bob, id_) == [(None, None, False)]


@pytest.mark.parametrize("hold", [True, False])
def test_a_save_that_brings_somebody_in_during_an_approval_waits_and_follows_it(w, hold):  # noqa: F811
    case = _case(w, w.bob, status="pending")
    id_ = core._create(w, w.ada).id
    seen, save = core._seen(w, id_, 1), core._save(w, w.ada, w.bob, before="nobody", of=id_)
    approved, changed = _at_once(
        w, _approves(w, case, hold=hold), lambda db: cal.change(db, core._me(db, w.ada), id_, seen, save,
                                                                scope=core.SCOPE), 0.3)
    assert approved is True and isinstance(changed, cal.Done)
    assert _parts(w, case, w.bob, id_) == [(2, None, False)]


@pytest.mark.parametrize("hold", [True, False])
def test_somebody_who_leaves_during_an_approval_waits_and_their_part_ends(w, hold):  # noqa: F811
    case = _case(w, w.bob, status="pending")
    id_ = core._create(w, w.ada, w.bob).id
    approved, left = _at_once(w, _approves(w, case, hold=hold), lambda db: cal.leave(db, core._me(db, w.bob), id_), 0.3)
    assert approved is True and isinstance(left, cal.Done)
    assert _parts(w, case, w.bob, id_) == [(None, 1, True)]


def test_with_a_hold_a_change_or_a_deletion_waits_for_the_approval(w):  # noqa: F811
    """A save that changes no people takes no turn: the event's own row makes it wait for the hold. Without a hold there
    is nothing to wait for."""
    id_ = core._create(w, w.ada, w.bob).id
    case = _case(w, w.bob, status="pending")
    save = core._save(w, w.ada, w.bob, before="nobody", of=id_, words="Dinner")
    seen = core._seen(w, id_, 1)
    approved, changed = _at_once(w, _approves(w, case, hold=True), lambda db: cal.change(
        db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE), 0.3)
    assert approved is True and isinstance(changed, cal.Done)
    other = _case(w, w.bob, status="pending")
    approved, gone = _at_once(w, _approves(w, other, hold=True),
                              lambda db: cal.delete(db, core._me(db, w.ada), id_), 0.3)
    assert approved is True and isinstance(gone, cal.Done)
    assert _parts(w, other, w.bob, id_) == [(None, None, True)]


def test_an_event_that_stays_busy_refuses_the_approval_and_leaves_nothing_locked(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(case_events, "LOCK_TRIES", 2)
    case, id_ = _case(w, w.bob, status="pending"), core._create(w, w.ada, w.bob).id
    with w.factory() as db, w.engine.begin() as other:
        row = db.get(m.ComplianceCase, case)
        own = db.execute(text("SELECT current_setting('lock_timeout')")).scalar()
        other.execute(text("SELECT 1 FROM calendar_events WHERE id = :e FOR UPDATE"), {"e": id_})
        with pytest.raises(case_events.Busy):
            case_events.lock(db, row)
        assert db.execute(text("SELECT current_setting('lock_timeout')")).scalar() == own
        # The turn is free again, though the approval's transaction goes on.
        other.execute(text("SET LOCAL lock_timeout = '2s'"))
        other.execute(text("DELETE FROM calendar_people WHERE event_id = :e AND user_id = :u"), {"e": id_, "u": w.bob})
        db.rollback()


def test_a_series_is_locked_before_what_stands_for_its_times(w, monkeypatch):  # noqa: F811
    """As every write of the calendar holds them: in the other order one of the two is ended by the database."""
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, series, 1, w.bob, in_series=(w.bob,)).id
    case, asked = _case(w, w.bob, status="pending"), []
    with w.factory() as db:
        real = settings_store.forget
        monkeypatch.setattr(settings_store, "forget", lambda s: (asked.append(True), real(s)))
        case_events.lock(db, db.get(m.ComplianceCase, case))
        assert asked, "what was read before the turn is read again"
        from sqlalchemy import event as happens
        said = []
        happens.listen(w.engine, "before_cursor_execute", lambda c, cur, sql, *a: said.append(sql))
        case_events.lock(db, db.get(m.ComplianceCase, case))
        db.rollback()
    (locks,) = [sql for sql in said if "FROM calendar_events" in sql and "FOR UPDATE" in sql]
    assert "series_id IS NOT NULL, calendar_events.id" in locks and "FOR UPDATE OF calendar_events" in locks
    with w.factory() as db:
        case_events.cover(db, db.get(m.ComplianceCase, case))
        db.commit()
    assert _parts(w, case, w.bob, series) == _parts(w, case, w.bob, one) == [(None, None, False)]


# --------------------------------------------------------------------------- what is kept of a version that goes

def _dated(w, case, first, last):  # noqa: F811
    with w.factory() as db:
        db.query(m.ComplianceCase).filter_by(id=case).update({"files_from": first, "files_to": last})
        db.commit()


def _kept(w, case, who, event):  # noqa: F811
    """([(start, end, whether the vault was told it)] kept of ``event``, whether it was noted that it was looked at,
    whether it was closed)."""
    with w.factory() as db:
        T, C = m.ComplianceCaseEventTime, m.ComplianceCaseEvent
        times = db.query(T).filter_by(case_id=case, through_id=who, event_id=event).order_by(T.starts_at)
        part = db.query(C).filter_by(case_id=case, through_id=who, event_id=event).order_by(C.since).first()
        return ([(t.starts_at, t.ends_at, t.told) for t in times], part.times_kept_at is not None,
                part.closed_at is not None)


NINE, LATER = core.NINE[:2], core.LATER[:2]
THE_DAY = (core.DAY, core.DAY + timedelta(days=1) - timedelta(seconds=1))


def test_the_times_of_a_version_that_goes_are_kept_as_far_as_the_case_goes(w):  # noqa: F811
    """Saved again: those it had, not those it gets. A case without dates keeps them all."""
    dated, whole = _case(w, w.bob), _case(w, w.bob)
    _dated(w, dated, *THE_DAY)
    id_ = core._create(w, w.ada, w.bob, times=(core.NINE, core.LATER)).id
    assert _kept(w, dated, w.bob, id_) == ([], False, False), "nothing of one that nobody touched"
    with w.factory() as db:                    # its row written once more, and no new version
        db.execute(text("UPDATE calendar_events SET revision = revision WHERE id = :id"), {"id": id_})
        db.commit()
    assert _kept(w, dated, w.bob, id_) == ([], False, False), "the version is still there"
    core._change(w, w.ada, id_, 1, w.bob, times=(core.LATER,))
    assert _kept(w, dated, w.bob, id_) == ([(*NINE, True)], True, False)
    assert _kept(w, whole, w.bob, id_) == ([(*NINE, True), (*LATER, True)], True, False)


def test_of_a_version_outside_the_dates_it_is_noted_that_it_was(w):  # noqa: F811
    """Else it could not be told from one that went before anything was kept."""
    case = _case(w, w.bob)
    _dated(w, case, core.DAY + timedelta(days=20), None)
    id_ = core._create(w, w.ada, w.bob).id
    core._change(w, w.ada, id_, 1, w.bob, words="Dinner")
    assert _kept(w, case, w.bob, id_) == ([], True, False)


@pytest.mark.parametrize("ends,first,counts", [
    (timedelta(hours=15), timedelta(days=1), False), (timedelta(hours=15, seconds=1), timedelta(days=1), True),
    (timedelta(0), timedelta(hours=9), True), (timedelta(0), timedelta(hours=9, seconds=1), False)])
def test_a_time_is_over_as_its_end_begins(w, ends, first, counts):  # noqa: F811
    """As the case reads it (case_calendar_access._within): until midnight is not in the next day, and what has no
    length is in the moment it has."""
    from app.core import case_calendar_access as cca
    case, start = _case(w, w.bob), core.DAY + timedelta(hours=9)
    _dated(w, case, core.DAY + first, None)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        db.query(m.CalendarTime).filter_by(event_id=id_).update({"ends_at": start + ends})
        db.commit()
    core._change(w, w.ada, id_, 1, w.bob, times=(core.LATER,))
    kept, *_ = _kept(w, case, w.bob, id_)
    assert bool(kept) is counts is cca._within(start, start + ends, core.DAY + first, core.LATER[1])


def test_a_time_left_out_is_kept_only_where_there_is_no_other(w):  # noqa: F811
    case = _case(w, w.bob)
    two, one = (core.NINE, (*LATER, 1)), ((*NINE, 1),)
    for times, kept in ((two, [(*NINE, True)]), (one, [(*NINE, True)])):
        id_ = core._create(w, w.ada, w.bob).id
        core._change(w, w.ada, id_, 1, w.bob, times=times)
        with w.factory() as db:
            db.query(m.ComplianceCaseEventTime).delete()
            db.commit()
        core._change(w, w.ada, id_, 2, w.bob, times=(core.LATER,))
        assert _kept(w, case, w.bob, id_)[0] == kept


def test_of_an_event_whose_times_the_vault_was_not_told_its_months_are_kept(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob, times=(), months=(202711, 202712)).id
    core._change(w, w.ada, id_, 1, w.bob, times=(), months=(202801, 202801))
    assert _kept(w, case, w.bob, id_)[0] == [(datetime(2027, 11, 1), datetime(2028, 1, 1), False)]


def test_a_deletion_keeps_the_times_too_and_an_answer_keeps_nothing(w):  # noqa: F811
    case = _case(w, w.ada, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    core._answer(w, w.bob, id_, 1)
    assert _kept(w, case, w.bob, id_) == ([], False, False)
    with w.factory() as db:
        cal.delete(db, core._me(db, w.ada), id_)
    for who in (w.ada, w.bob):
        assert _kept(w, case, who, id_) == ([(*NINE, True)], True, False)


def test_who_has_left_has_the_version_they_left_kept_and_no_later_one(w):  # noqa: F811
    case = _case(w, w.bob)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.leave(db, core._me(db, w.bob), id_)
    core._change(w, w.ada, id_, 1, times=(core.LATER,))
    assert _kept(w, case, w.bob, id_)[0] == [(*NINE, True)]
    core._change(w, w.ada, id_, 2)
    assert _kept(w, case, w.bob, id_)[0] == [(*NINE, True)], "of the later one they never knew"


def test_when_an_event_is_closed_to_administrators_is_kept(w):  # noqa: F811
    case = _case(w, w.bob)
    w_open = dict(readers_="server", key=core.KEY)
    id_ = core._create(w, w.ada, w.bob, **w_open).id
    core._change(w, w.ada, id_, 1, w.bob, before="server", words="Dinner", **w_open)
    assert _kept(w, case, w.bob, id_)[2] is False
    core._change(w, w.ada, id_, 2, w.bob, before="server")
    assert _kept(w, case, w.bob, id_)[2] is True


@pytest.mark.parametrize("status,hold,keeps", [
    ("pending", False, False), ("suspended", False, True), ("closed", False, False), ("closed", True, True)])
def test_times_are_kept_while_the_case_is_open_or_its_hold_stands(w, status, hold, keeps):  # noqa: F811
    case = _case(w, w.bob, hold=hold)
    id_ = core._create(w, w.ada, w.bob).id
    with w.factory() as db:
        db.query(m.ComplianceCase).filter_by(id=case).update({"status": status})
        db.commit()
    core._change(w, w.ada, id_, 1, w.bob, times=(core.LATER,))
    assert _kept(w, case, w.bob, id_) == ([(*NINE, True)] if keeps else [], keeps, False)


@pytest.mark.parametrize("hold", [True, False])
def test_a_save_during_an_approval_waits_and_its_version_is_kept(w, hold):  # noqa: F811
    """Else an event moved away in that moment would be in the case's record and in no list of it."""
    id_ = core._create(w, w.ada, w.bob).id
    case, seen = _case(w, w.bob, status="pending"), core._seen(w, id_, 1)
    save = core._save(w, w.ada, w.bob, before="nobody", of=id_, times=(core.LATER,))
    approved, changed = _at_once(w, _approves(w, case, hold=hold), lambda db: cal.change(
        db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE), 0.3)
    assert approved is True and isinstance(changed, cal.Done)
    assert _kept(w, case, w.bob, id_) == ([(*NINE, True)], True, False)


# --------------------------------------------------------------------------- the start's check

@pytest.mark.parametrize("change,says", [
    ("DROP TRIGGER trg_calendar_people_cover ON calendar_people", "trg_calendar_people_cover is missing"),
    ("ALTER TABLE calendar_people DISABLE TRIGGER trg_calendar_people_cover_end", "trg_calendar_people_cover_end"),
    ("ALTER TABLE calendar_people ENABLE TRIGGER trg_calendar_people_cover", "trg_calendar_people_cover"),
    ("CREATE OR REPLACE FUNCTION dv_case_event_left() RETURNS trigger LANGUAGE plpgsql AS "
     "$$ BEGIN RETURN OLD; END $$", "dv_case_event_left"),
    ("ALTER TABLE compliance_case_events RENAME TO elsewhere", "compliance_case_events is missing"),
    ("ALTER TABLE compliance_case_event_times RENAME TO elsewhere", "compliance_case_event_times is missing"),
    ("DROP TRIGGER trg_calendar_events_times ON calendar_events", "trg_calendar_events_times is missing"),
    ("DROP TRIGGER trg_calendar_events_times_end ON calendar_events", "trg_calendar_events_times_end is missing"),
])
def test_the_starts_check_refuses_what_is_missing_or_changed(w, change, says):  # noqa: F811
    with w.factory() as db:
        db.execute(text(change))
        assert any(says in found for found in kc.problems(db)), kc.problems(db)
        with pytest.raises(RuntimeError, match="calendar events a case covers"):
            kc.verify(db)
        db.rollback()
