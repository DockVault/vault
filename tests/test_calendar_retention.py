"""Past events deleted after a while (app/core/calendar_retention.py, calendar_retention_days), offline on a real
database: which go, which stay, and what else has a say in it. tests/test_calendar_pg.py: the same on PostgreSQL, with
the copies of their keys."""
from datetime import timedelta

import pytest
from test_calendar_core import DAY, NINE, WEEKLY, _create, _move, _row, w  # noqa: F401
from test_host_accounts import world  # noqa: F401

from app.core import calendar as cal
from app.core import calendar_settings as cs
from app.core import chat_settings, person_erase, retention, settings_registry
from app.core import models as m

pytestmark = pytest.mark.unit

HOUR = timedelta(hours=1)
AFTER = NINE[1] + timedelta(days=30)                 # when an event of 1 March, nine to ten, is over for thirty days


@pytest.fixture
def past(w, monkeypatch):  # noqa: F811
    """``past(now)`` runs the pruner's job, with an end of thirty days, and says how many events it deleted."""
    w.says = []
    monkeypatch.setattr(person_erase, "rule_waits", lambda db, now: "a legal hold stands" if w.held else None)
    monkeypatch.setattr(settings_registry, "_say", w.says.append)
    w.held = False

    def days(saved, honoured="the same"):
        monkeypatch.setattr(settings_registry._cache, "rows", {cs.RETENTION_DAYS: (saved, 1)})
        monkeypatch.setattr(chat_settings, "_chain_days", lambda key: {
            cs.RETENTION_DAYS: saved if honoured == "the same" else honoured}[key])
    days(30)

    def run(now):
        (job,) = [one for one in retention.JOBS if one.name == "calendar_events"]
        assert job.held is True
        p = retention.Pass(w.factory, now=now, batch_rows=100)
        p.job_name = job.name
        return job.run(p).deleted
    run.days = days
    return run


def test_an_event_goes_for_everybody_once_it_is_over_for_so_long(w, past):  # noqa: F811
    id_ = _create(w, w.ada, w.bob).id
    later = _create(w, w.cyd, times=((NINE[0] + HOUR, NINE[1] + HOUR, 0),)).id
    assert past(AFTER) == 0 and _row(w, id_) is not None              # to the minute, not one before
    assert past(AFTER + timedelta(seconds=1)) == 1 and _row(w, id_) is None
    assert _row(w, later) is not None
    with w.factory() as db:
        assert {event for (event,) in db.query(m.CalendarPerson.event_id)} == {later}
        assert {event for (event,) in db.query(m.CalendarTime.event_id)} == {later}
        (row,) = db.query(m.AuditLog).filter(m.AuditLog.action == "retention_pruned").all()
        assert (row.resource_id, row.details["deleted"], row.details["table"]) == ("calendar_events", 1,
                                                                                  "calendar_events")


def test_the_last_of_its_times_counts_also_one_that_is_left_out(w, past):  # noqa: F811
    several = _create(w, w.ada, w.bob, times=(NINE, (NINE[0] + 2 * HOUR, NINE[1] + 2 * HOUR, cal.LEFT_OUT))).id
    assert past(AFTER + HOUR) == 0
    assert past(AFTER + 3 * HOUR) == 1 and _row(w, several) is None


def test_a_vote_is_not_over_before_its_end(w, past):  # noqa: F811
    ends = NINE[0] + timedelta(days=10)
    vote = _create(w, w.ada, w.bob, times=(NINE, (NINE[0] + HOUR, NINE[1] + HOUR, 0)), state="vote",
                   vote_ends=ends).id
    assert past(ends + timedelta(days=30)) == 0
    assert past(ends + timedelta(days=30, seconds=1)) == 1 and _row(w, vote) is None


def test_a_series_goes_as_a_whole_after_the_last_of_it(w, past):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    # Its first time was moved to a day after the series' last one: an event of its own, which holds the series.
    late = WEEKLY[-1][1] + timedelta(days=3)
    own = _move(w, w.ada, series, 0, w.bob, in_series=(w.bob,), times=((late - HOUR, late, 0),)).id
    assert past(WEEKLY[-1][1] + timedelta(days=30, hours=1)) == 0
    assert past(late + timedelta(days=30)) == 0 and _row(w, own) is not None
    assert past(late + timedelta(days=30, seconds=1)) == 1            # the series, and with it the one of its own
    assert _row(w, series) is None and _row(w, own) is None


def test_the_single_time_of_a_series_that_goes_on_stays(w, past):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    own = _move(w, w.ada, series, 0, w.bob, in_series=(w.bob,)).id
    assert past(AFTER + timedelta(days=2)) == 0
    assert _row(w, own) is not None and _row(w, series) is not None


def test_an_event_that_told_only_its_months_goes_after_the_last_of_them(w, past):  # noqa: F811
    id_ = _create(w, w.ada, w.bob, times=(), months=(202703, 202704)).id
    assert past(DAY.replace(month=5) + timedelta(days=30) - timedelta(seconds=1)) == 0
    assert past(DAY.replace(month=5) + timedelta(days=30)) == 1 and _row(w, id_) is None


def test_without_an_end_nothing_goes(w, past):  # noqa: F811
    id_ = _create(w, w.ada, w.bob).id
    past.days(0, honoured=400)
    assert past(AFTER + timedelta(days=4000)) == 0 and _row(w, id_) is not None and w.says == []


def test_when_it_was_before_goes_once_it_is_over(w, past):  # noqa: F811
    """Also without an end for the events, and not while a legal hold stands."""
    past.days(0)
    over, later = (_create(w, w.ada, w.bob).id for _ in range(2))
    with w.factory() as db:
        for id_, hours in ((over, 1), (later, 2)):
            db.get(m.CalendarEvent, id_).was_at = NINE[0] - HOUR
            db.query(m.CalendarTime).filter(m.CalendarTime.event_id == id_).update({"ends_at": NINE[0] + hours * HOUR})
        db.commit()
    now = NINE[0] + HOUR + timedelta(seconds=1)
    w.held = True
    assert past(now) == 0 and _row(w, over).was_at is not None
    w.held = False
    assert past(now) == 0 and _row(w, over).was_at is None and _row(w, later).was_at is not None


def test_what_the_record_of_the_settings_honours_has_a_say(w, past):  # noqa: F811
    id_ = _create(w, w.ada, w.bob).id
    much = AFTER + timedelta(days=100)
    past.days(30, honoured=None)
    assert cs.retention_days() is None and past(much) == 0 and "waits" in w.says[0]
    past.days(30, honoured=0)
    assert cs.retention_days() == 0 and past(much) == 0
    past.days(30, honoured=400)
    assert cs.retention_days() == 400 and past(much) == 0
    past.days(90, honoured=30)
    assert cs.retention_days() == 90
    assert _row(w, id_) is not None and past(much) == 1


def test_a_legal_hold_keeps_them(w, past):  # noqa: F811
    id_ = _create(w, w.ada, w.bob).id
    w.held = True
    assert past(AFTER + HOUR) == 0 and _row(w, id_) is not None
    w.held = False
    assert past(AFTER + HOUR) == 1


def test_it_goes_on_in_batches(w, past):  # noqa: F811
    for _ in range(3):
        _create(w, w.ada, w.bob)
    (job,) = [one for one in retention.JOBS if one.name == "calendar_events"]
    p = retention.Pass(w.factory, now=AFTER + HOUR, batch_rows=2)
    p.job_name = job.name
    assert job.run(p).deleted == 3
    with w.factory() as db:
        assert db.query(m.CalendarEvent).count() == 0
