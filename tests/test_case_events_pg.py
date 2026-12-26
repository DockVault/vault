"""Which calendar events a compliance case covers, on a real PostgreSQL in a throwaway container (docker;
app/core/kept_calendar.py, app/core/case_events.py): the triggers follow who comes into an event and who goes, whatever
does it, with the revision that stood then; a save and an approval at once wait for each other, whichever came first,
and the database ends neither; the start refuses a trigger that is missing or changed.

tests/test_case_events.py covers the rest offline.
"""
import threading
import time
import uuid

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


# --------------------------------------------------------------------------- the start's check

@pytest.mark.parametrize("change,says", [
    ("DROP TRIGGER trg_calendar_people_cover ON calendar_people", "trg_calendar_people_cover is missing"),
    ("ALTER TABLE calendar_people DISABLE TRIGGER trg_calendar_people_cover_end", "trg_calendar_people_cover_end"),
    ("ALTER TABLE calendar_people ENABLE TRIGGER trg_calendar_people_cover", "trg_calendar_people_cover"),
    ("CREATE OR REPLACE FUNCTION dv_case_event_left() RETURNS trigger LANGUAGE plpgsql AS "
     "$$ BEGIN RETURN OLD; END $$", "dv_case_event_left"),
    ("ALTER TABLE compliance_case_events RENAME TO elsewhere", "compliance_case_events is missing"),
])
def test_the_starts_check_refuses_what_is_missing_or_changed(w, change, says):  # noqa: F811
    with w.factory() as db:
        db.execute(text(change))
        assert any(says in found for found in kc.problems(db)), kc.problems(db)
        with pytest.raises(RuntimeError, match="calendar events a case covers"):
            kc.verify(db)
        db.rollback()
