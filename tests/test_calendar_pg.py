"""The calendar on a real PostgreSQL in a throwaway container (docker; app/core/calendar.py): what SQLite cannot show.

  * a change and an answer at once: the answer waits for the event and is then refused, because the event it was
    given to is another one. Without the lock it was kept as an answer to what its writer never saw;
  * two changes begun from the same revision at once: one is saved, the other is told so;
  * two people answer at once: both answers stand;
  * an answer while the event is being deleted: there is no such event any more, not a server error;
  * an event for one time of a series while the series is being deleted: refused, and nothing is left of it;
  * a series and an event for one of its times deleted at once: both are gone, and the database ends neither;
  * two events with invitations at once by one person, who had no calendar before: together no more people than a day
    allows, and one calendar;
  * two events for the same time of a series at once: one is made;
  * somebody leaves while the event is changed with them in it: the change is refused, or they are out of the new one;
  * a deletion of an event writes down its id, also where a whole series goes;
  * a reading while a change is saved between two of its statements: text, key, times and people of one revision;
  * an event made, changed or answered while its organiser's account goes: none stays planned without an organiser;
  * a series and the events for its times are changed while the account of somebody in them goes: both are done;
  * when somebody is busy, read in several parts from more times than one part holds, as offline;
  * what waits for somebody is found in their own events, by the times of each from a month ago on;
  * two processes look for reminders at once: each person is told once; an account deleted meanwhile is left out, and
    the others with it are told; and a look reads the times of its moment through their index, not every event;
  * one process sends a reminder while another takes it up as left behind: one of the two sends it; and where both take
    it up, one does;
  * a page says that it showed a reminder while it is written down that no device took it: it is not offered again;
  * a past event whose time to be kept is over goes, with the server's copy of its key, and its id is written down;
  * the server's copies of keys go with an event, and with a note, that the database itself deletes with an account.

A write that is to come second is started only when the first has written and not committed, and the first commits only
when the second is seen waiting for its lock.
tests/test_calendar_core.py covers the rest offline.
"""
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import test_calendar_core as core  # noqa: E402
from _held_clock import hold  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from test_deleted_vault_dirs_pg import _retire_trigger_statements  # noqa: E402
from app.core import calendar as cal  # noqa: E402
from app.core import calendar_busy as busy  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import calendar_gone, calendar_read  # noqa: E402
from app.core import calendar_reminders as rem  # noqa: E402
from app.core import models as m, push_settings, settings_registry  # noqa: E402

pytestmark = pytest.mark.unit

_PG_NAME = "dvhx-pg-calendar-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_WAITING = "SELECT count(*) FROM pg_locks WHERE NOT granted"


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=caldb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    made = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/caldb")
    try:
        for _ in range(45):
            try:
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception:  # noqa: BLE001 -- still starting
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection")
        m.Base.metadata.create_all(made)
        with made.begin() as c:
            for statement in _retire_trigger_statements():
                if "calendar_events" in statement:
                    c.execute(text(statement))
        yield made
    finally:
        made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


class World:
    """What test_calendar_core's helpers need of a world: ``factory``, people and their ``key``."""

    def __init__(self, engine):
        # As the app's own sessions: nothing is written before the code says so.
        self.engine, self.factory, self.key = engine, sessionmaker(bind=engine, autoflush=False), {}
        for name, (pem, sha) in zip(("ada", "bob", "cyd"), core.PAIRS):
            id_ = uuid.uuid4()
            with engine.begin() as c:
                c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, "
                               "sessions_ended, sftp_enabled, sftp_password_auth) "
                               "VALUES (:id, :name, 'x', 'USER', true, false, 0, true, true)"),
                          {"id": id_, "name": f"{name}-{id_.hex[:6]}"})
            with self.factory() as db:
                db.add(m.UserKeyPair(user_id=id_, public_key=pem, fingerprint=secrets.token_hex(32)))
                db.commit()
            setattr(self, name, id_)
            self.key[id_] = sha

    def count(self, sql, **values):
        with self.engine.begin() as c:
            return c.execute(text(sql), values).scalar()


@pytest.fixture
def w(engine, monkeypatch):
    monkeypatch.setattr(cf, "READY", True)
    monkeypatch.setattr(cf, "check_text", core.Toy.check)
    monkeypatch.setattr(cf, "open_event", core.Toy.open)
    monkeypatch.setattr(cf, "open_note", core.Toy.open)
    monkeypatch.setattr(settings_registry._cache, "rows", {})
    return World(engine)


@pytest.fixture(autouse=True)
def the_calendars_clock(monkeypatch):
    """For the tests of this file, and not in ``w``: others take that one too, and compare when the calendar wrote
    something with the database's own clock, which nobody holds (tests/test_kept_calendar_pg.py)."""
    hold(monkeypatch, core.NOW, *core.ASK, *core.FILLED)


def _run(work, out):
    try:
        out.append(work())
    except cal.CalendarError as exc:
        out.append((exc.status, exc.code))
    except Exception as exc:  # noqa: BLE001 -- the test shows it
        out.append(exc)


def _second_waits_for_first(w, first, second, pause=None):
    """``first(db)`` and ``second(db)`` at once: the second begins when the first has written, and the first commits
    when the second waits. What each gave. ``pause(hold)``: the first calls ``hold`` somewhere before its commit
    instead."""
    written, go, got = threading.Event(), threading.Event(), ([], [])

    def hold():
        if threading.current_thread() is one:
            written.set()
            assert go.wait(30)

    def holding():
        with w.factory() as db:
            commit = db.commit
            if pause is None:
                db.commit = lambda: (db.flush(), hold(), commit())
            return first(db)

    def following():
        with w.factory() as db:
            return second(db)
    one = threading.Thread(target=_run, args=(holding, got[0]))
    two = threading.Thread(target=_run, args=(following, got[1]))
    if pause is not None:
        pause(hold)
    one.start()
    try:
        assert written.wait(30), got[0]
        two.start()
        deadline = time.monotonic() + 20
        while not w.count(_WAITING) and two.is_alive() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert w.count(_WAITING), f"the second did not wait: {got[1]}"
    finally:
        go.set()
        one.join(30)
        if two.ident:
            two.join(30)
    return got[0][0], got[1][0]


def _change(w, id_, words, *invited, **more):
    seen = core._seen(w, id_, 1)
    save = core._save(w, w.ada, *invited, before="nobody", words=words, of=id_, **more)
    return lambda db: cal.change(db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE)


def _answers(w, who, id_, word="yes", **more):
    seen, note = core._seen(w, id_, 1), core._next_note(w, who, id_)
    return lambda db: cal.answer(db, core._me(db, who), id_, seen, word, note=note, **more)


def _deletes(w, id_):
    return lambda db: cal.delete(db, core._me(db, w.ada), id_)


def test_an_answer_that_meets_a_change_is_refused(w):
    id_ = core._create(w, w.ada, w.bob).id
    changed, answered = _second_waits_for_first(w, _change(w, id_, "Dinner", w.bob), _answers(w, w.bob, id_))
    assert isinstance(changed, cal.Done) and answered == (409, "changed")
    assert w.count("SELECT count(*) FROM calendar_answers WHERE event_id = :e", e=id_) == 0


def test_two_changes_from_one_revision(w):
    id_ = core._create(w, w.ada, w.bob).id
    one, two = _second_waits_for_first(w, _change(w, id_, "Dinner", w.bob), _change(w, id_, "Breakfast", w.bob))
    assert isinstance(one, cal.Done) and two == (409, "changed")
    got = core._one(w, w.bob, id_)
    assert (got["revision"], got["text"]) == (2, core.Toy.seal("Dinner"))


def test_two_people_answer_at_once(w):
    id_ = core._create(w, w.ada, w.bob, w.cyd).id
    one, two = _second_waits_for_first(w, _answers(w, w.bob, id_), _answers(w, w.cyd, id_))
    assert isinstance(one, cal.Done) and isinstance(two, cal.Done)
    got = core._one(w, w.ada, id_)
    assert sum(len(p["answers"]) for p in got["people"]) == 2


def test_the_time_is_kept_only_for_the_suggestion_that_was_seen(w):
    """A newer suggestion that comes in meanwhile is not put aside with the one the organiser looked at. What waits is
    asked of PostgreSQL here too."""
    def waits(who):
        with w.factory() as db:
            got = calendar_read.waiting(db, core._me(db, who))
        return {name: {uuid.UUID(one.id) for one in its.events} for name, its in got.items()}

    def keeps(number):
        return lambda db: cal.keep_time(db, core._me(db, w.ada), id_, w.bob, number)
    id_ = core._create(w, w.ada, w.bob).id
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    assert waits(w.bob) == {"answers": {id_, series}, "suggestions": set()}
    core._answer(w, w.bob, id_, 1, "no", suggests=True)
    assert waits(w.ada) == {"answers": set(), "suggestions": {id_}}
    newer, kept = _second_waits_for_first(w, _answers(w, w.bob, id_, "maybe", suggests=True), keeps(1))
    assert isinstance(newer, cal.Done) and kept == (409, "changed")
    assert waits(w.ada)["suggestions"] == {id_}
    with w.factory() as db:
        assert isinstance(keeps(2)(db), cal.Done)
    assert waits(w.ada)["suggestions"] == set() and waits(w.bob)["answers"] == {series}


def test_an_answer_that_meets_the_deletion(w):
    id_ = core._create(w, w.ada, w.bob).id
    gone, answered = _second_waits_for_first(w, _deletes(w, id_), _answers(w, w.bob, id_))
    assert isinstance(gone, cal.Done) and answered == (404, None)


def _moves(w, series, n, *invited, id_=None):
    """An event for one time of ``series``, which is saved with it."""
    times = core._times(w, series, **{f"at_{n}": 2})
    whole = cal.Series(series, core._seen(w, series, 1),
                       core._save(w, w.ada, w.bob, before="nobody", of=series, times=times))
    save = core._save(w, w.ada, *invited, times=((*times[n][:2], 0),))
    return lambda db: cal.create(db, core._me(db, w.ada), id_ or uuid.uuid4(), save, scope=core.SCOPE, series=whole,
                                 replaces=times[n][0])


def test_one_time_of_a_series_that_is_being_deleted(w):
    id_, one = core._create(w, w.ada, w.bob, times=core.WEEKLY).id, uuid.uuid4()
    gone, made = _second_waits_for_first(w, _deletes(w, id_), _moves(w, id_, 1, w.cyd, id_=one))
    assert isinstance(gone, cal.Done) and made == (404, None)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id = :e", e=one) == 0


def test_two_events_for_one_time_of_a_series(w):
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one, two = _second_waits_for_first(w, _moves(w, id_, 1, w.cyd), _moves(w, id_, 1, w.cyd))
    assert isinstance(one, cal.Done) and two == (409, "changed")
    assert w.count("SELECT count(*) FROM calendar_events WHERE series_id = :e", e=id_) == 1


def test_a_time_goes_back_into_its_series_while_the_series_is_deleted(w):
    """Both hold the series first: with the event for the one time held before it, each waited for the other."""
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, id_, 1, w.cyd, in_series=[w.bob]).id
    save = core._save(w, w.ada, w.bob, before="nobody", of=id_, times=core.WEEKLY)
    seen = core._seen(w, id_, 2)
    back, gone = _second_waits_for_first(w, lambda db: cal.change(
        db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE, drops=[one]), _deletes(w, id_))
    assert isinstance(back, cal.Done) and isinstance(gone, cal.Done), (back, gone)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id IN (:a, :b)", a=id_, b=one) == 0


def test_one_time_is_left_while_its_series_is_left(w):
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, id_, 1, w.bob, in_series=[w.bob]).id

    def leaves(which):
        return lambda db: cal.leave(db, core._me(db, w.bob), which)
    first, second = _second_waits_for_first(w, leaves(one), leaves(id_))
    assert isinstance(first, cal.Done) and isinstance(second, cal.Done), (first, second)
    assert core._read(w, w.bob, id_, one) == []


def test_somebody_leaves_while_the_event_is_changed_with_them(w):
    id_ = core._create(w, w.ada, w.bob, w.cyd).id
    left, changed = _second_waits_for_first(w, lambda db: cal.leave(db, core._me(db, w.bob), id_),
                                            _change(w, id_, "Dinner", w.bob, w.cyd))
    assert isinstance(left, cal.Done) and changed == (422, "has_left")
    changed, left = _second_waits_for_first(w, _change(w, id_, "Dinner", w.cyd),
                                            lambda db: cal.leave(db, core._me(db, w.cyd), id_))
    assert isinstance(left, cal.Done) and isinstance(changed, cal.Done)
    assert [p["id"] for p in core._one(w, w.ada, id_)["people"]] == [str(w.ada)]


def test_the_id_of_a_deleted_event_is_written_down(w):
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, id_, 1, w.cyd, in_series=[w.bob]).id
    with w.factory() as db:
        _deletes(w, id_)(db)
    assert w.count("SELECT count(*) FROM retired_object_ids WHERE id IN (:a, :b) AND kind = 4", a=id_, b=one) == 2
    for spent in (id_, one):
        assert core._refused(core._create, w, w.cyd, id_=spent) == (409, "exists")


def test_invitations_at_once_count_each_other(w, monkeypatch):
    monkeypatch.setattr(cal, "MOST_INVITED_A_DAY", 1)

    def make(who):
        return lambda db: cal.create(db, core._me(db, w.ada), uuid.uuid4(), core._save(w, w.ada, who),
                                     scope=core.SCOPE)
    one, two = _second_waits_for_first(w, make(w.bob), make(w.cyd))
    assert isinstance(one, cal.Done) and two == (429, "too_many")
    assert w.count("SELECT invited FROM calendar_books WHERE user_id = :u", u=w.ada) == 1


def test_a_reading_is_of_one_moment(w, monkeypatch):
    id_ = core._create(w, w.ada, w.bob, w.cyd).id
    whole = calendar_read._whole

    def meanwhile(db, *args):
        # After the first statement of the reading, a change of everything is saved.
        got = []
        writer = threading.Thread(target=_run, args=(lambda: _in_its_own(w, _change(
            w, id_, "Dinner", w.bob, out={w.cyd}, times=((core.DAY, core.DAY + timedelta(hours=1), 0),))), got))
        writer.start()
        writer.join(30)
        assert isinstance(got[0], cal.Done), got
        return whole(db, *args)
    monkeypatch.setattr(calendar_read, "_whole", meanwhile)
    got = core._one(w, w.bob, id_)
    assert (got["revision"], got["key_revision"], got["text"], got["invited"]) == (1, 1, core.Toy.seal("Lunch"), 2)
    assert got["times"][0][0] == int((core.NINE[0] - datetime(1970, 1, 1)).total_seconds())
    monkeypatch.setattr(calendar_read, "_whole", whole)
    assert core._one(w, w.bob, id_)["revision"] == 2 and core._read(w, w.cyd, id_) == [], "the change took cyd out"


def _in_its_own(w, work):
    with w.factory() as db:
        return work(db)


def _account_goes(w, who):
    def work(db):
        calendar_gone.person_leaves(db, who)
        db.execute(text("DELETE FROM users WHERE id = :u"), {"u": who})
        db.commit()
        return "gone"
    return work


_ORPHANS = "SELECT count(*) FROM calendar_events WHERE organiser_id IS NULL AND state = 'planned'"


def test_an_event_made_while_its_organisers_account_goes(w):
    """Made first, it is cancelled with the others; after it, there is nobody any more who could make it."""
    def make(db):
        return cal.create(db, core._me(db, w.ada), uuid.uuid4(), core._save(w, w.ada, w.bob), scope=core.SCOPE)
    core._create(w, w.ada, w.bob)
    made, gone = _second_waits_for_first(w, make, _account_goes(w, w.ada))
    assert isinstance(made, cal.Done) and gone == "gone"
    assert core._one(w, w.bob, made.id)["state"] == "cancelled" and w.count(_ORPHANS) == 0


def test_the_same_request_twice_at_once_brings_its_events_in_once(w):
    """A page that got no answer sends it again while the first is still being saved."""
    events = [(uuid.uuid4(), core._save(w, w.ada), "busy") for _ in range(3)]

    def bring(db):
        return cal.bring_in(db, core._me(db, w.ada), events, scope=core.SCOPE)
    first, second = _second_waits_for_first(w, bring, bring)
    ids = [id_ for id_, _save, _as in events]
    assert (first, second) == (cal.Brought(ids, False), cal.Brought(ids, True))
    for id_ in ids:
        assert core._one(w, w.ada, id_)["revision"] == 1
        assert w.count("SELECT count(*) FROM calendar_times WHERE event_id = :id", id=id_) == 1


def test_an_event_that_comes_after_its_organisers_account_went(w):
    def make(db):
        return cal.create(db, core._me(db, w.ada), one, core._save(w, w.ada, w.bob), scope=core.SCOPE)
    one = uuid.uuid4()
    gone, made = _second_waits_for_first(w, _account_goes(w, w.ada), make)
    assert gone == "gone" and not isinstance(made, cal.Done)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id = :e", e=one) == 0


def test_a_change_and_an_answer_while_the_organisers_account_goes(w):
    id_ = core._create(w, w.ada, w.bob).id
    changed, gone = _second_waits_for_first(w, _change(w, id_, "Dinner", w.bob), _account_goes(w, w.ada))
    assert isinstance(changed, cal.Done) and gone == "gone"
    got = core._one(w, w.bob, id_)
    assert (got["revision"], got["state"], got["organiser_deleted"]) == (2, "cancelled", True)
    other = core._create(w, w.cyd, w.bob).id
    gone, answered = _second_waits_for_first(w, _account_goes(w, w.cyd), _answers(w, w.bob, other))
    assert (gone, answered) == ("gone", (409, "no_organiser"))


@pytest.mark.parametrize("who", ["bob", "cyd"])
def test_a_series_takes_its_times_back_while_the_account_of_somebody_in_them_goes(w, monkeypatch, who):
    """Both hold the series first and then what stands for its times. bob is in all of them, cyd only in the two events
    for one time each, which have the lower ids. The account goes while the save holds the series and wants the two.
    Mutation: an account's events held by their ids alone: the database ends one of the two, caught for both."""
    def id_that_begins(with_):
        return uuid.UUID(with_ + uuid.uuid4().hex[1:])
    series, one, two = id_that_begins("f"), id_that_begins("0"), id_that_begins("1")
    core._create(w, w.ada, w.bob, times=core.WEEKLY, id_=series)
    for n, id_ in ((1, one), (2, two)):
        core._move(w, w.ada, series, n, w.bob, w.cyd, in_series=[w.bob], id_=id_)
    save = core._save(w, w.ada, w.bob, before="nobody", of=series, times=core.WEEKLY)
    seen = core._seen(w, series, 3)

    def pause(hold):
        holds = cal._hold
        monkeypatch.setattr(cal, "_hold", lambda db, id_: (holds(db, id_), id_ == series and hold()))
    saved, gone = _second_waits_for_first(w, lambda db: cal.change(
        db, core._me(db, w.ada), series, seen, save, scope=core.SCOPE, drops=[one, two]),
        _account_goes(w, getattr(w, who)), pause)
    assert isinstance(saved, cal.Done) and gone == "gone", (saved, gone)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id IN (:a, :b)", a=one, b=two) == 0
    assert [p["id"] for p in core._one(w, w.ada, series)["people"]] == [str(w.ada)] + [str(w.bob)] * (who == "cyd")


def test_when_somebody_is_busy_is_read_in_parts(w):
    begin = core.DAY
    first = int((begin - cal.EPOCH).total_seconds())
    for n in range(3):
        times = tuple((begin + timedelta(minutes=45 * (3 * k + n)), begin + timedelta(minutes=45 * (3 * k + n) + 15),
                       0) for k in range(140))
        id_ = core._create(w, w.ada, w.bob, w.cyd, times=times).id
        for who, answer in ((w.bob, "yes"), (w.cyd, ("yes", "no", "maybe")[n])):
            core._answer(w, who, id_, 1, answer)
    with w.factory() as db:
        got = busy.read(db, db.get(m.User, w.bob), [w.ada, w.bob, w.cyd, uuid.uuid4()], first, first + 14 * busy.DAY,
                        scope=core.SCOPE)
    every = [[first + 2700 * k, first + 2700 * k + 900] for k in range(420)]
    assert [one["shown"] for one in got] == [True, True, True, False]
    assert got[0]["busy"] == got[1]["busy"] == every
    assert (got[2]["busy"], got[2]["maybe"]) == (every[::3], every[2::3])


def test_the_copies_go_with_what_the_database_deletes(w):
    of_ada = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    of_cyd = core._create(w, w.cyd, w.bob, readers_="server", key=core.KEY).id
    for id_, organiser in ((of_ada, w.ada), (of_cyd, w.cyd)):
        core._answer(w, w.bob, id_, 1, note=core._note(w, w.bob, organiser, 1, readers_="server", key=core.KEY))
    ids = "SELECT count(*) FROM item_key_copies"
    before = w.count(ids)
    with w.factory() as db:
        _account_goes(w, w.ada)(db)
    assert before - w.count(ids) == 0, "the event is still in somebody's calendar"
    with w.factory() as db:
        _account_goes(w, w.bob)(db)
    assert before - w.count(ids) == 3, "the event's, and the two notes'"
    assert w.count("SELECT count(*) FROM item_key_copies WHERE item_id = :e", e=of_cyd) == 1


def test_past_events_go_with_the_copies_of_their_keys_and_their_ids_are_written_down(w, monkeypatch):
    """The pruner's job, whose condition asks of each event, of each of its times and of those that belong to it."""
    from app.core import calendar_retention, calendar_settings, person_erase, retention
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    monkeypatch.setattr(calendar_settings, "retention_days", lambda: 30)
    monkeypatch.setattr(person_erase, "rule_waits", lambda db, now: None)
    ids = "SELECT count(*) FROM item_key_copies"
    before = w.count(ids)
    past = core._create(w, w.ada, w.bob, readers_="server", key=core.KEY).id
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    p = retention.Pass(w.factory, now=core.NINE[1] + timedelta(days=30, hours=1), batch_rows=1)
    p.job_name = "calendar_events"
    assert w.count(ids) == before + 1 and calendar_retention.prune(p).deleted == 1
    assert w.count(ids) == before
    assert w.count("SELECT count(*) FROM retired_object_ids WHERE id = :e", e=past) == 1
    with w.factory() as db:
        assert [id_ for (id_,) in db.query(m.CalendarEvent.id)] == [series]


def _to_be_told(w, now):
    with w.factory() as db:
        ours = {w.ada, w.bob, w.cyd}
        return [one for some in rem.due(db, now - timedelta(minutes=2), now) for one in some if one.user_id in ours]


def _claims(some, now, again=False):
    def work(db):
        got = rem._claim(db, some, now - timedelta(minutes=2), now)
        db.commit()
        return {one.user_id for one in (got.again if again else got.now)}
    return work


def _long_ago(w, id_):
    with w.engine.begin() as c:
        for change in ("calendar_events SET changed_at = :at WHERE id = :e",
                       "calendar_people SET added_at = :at WHERE event_id = :e"):
            c.execute(text("UPDATE " + change), {"at": core.DAY - timedelta(days=30), "e": id_})
    return id_


def test_two_processes_tell_each_person_once(w):
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    assert {one.user_id for one in some} == {w.ada, w.bob}
    assert _second_waits_for_first(w, _claims(some, now), _claims(some[::-1], now)) == ({w.ada, w.bob}, set())


def test_two_processes_that_take_up_what_waits_offer_it_once(w, monkeypatch):
    """Both have read that it waits. Mutation: what the other has taken up some seconds ago is taken up too: caught."""
    monkeypatch.setattr(push_settings, "enabled", lambda: True)
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    with w.factory() as db:
        assert _claims(some, now)(db) == {w.ada, w.bob}
    one, other = (_claims(some, now + timedelta(minutes=1, seconds=s), again=True) for s in (0, 5))
    assert _second_waits_for_first(w, one, other) == ({w.ada, w.bob}, set())


@pytest.mark.parametrize("shown", [True, False], ids=["a page shows it", "a device is told"])
@pytest.mark.parametrize("first", [True, False], ids=["first", "second"])
def test_a_reminder_is_told_by_whoever_has_it_or_by_whoever_takes_it_up(w, monkeypatch, first, shown):
    """Ada and bob are still to be told in one process, and the look of another finds that they are. What a page of
    bob's says it showed goes to no device, whichever of the two has it. Mutation: what is taken up is written anew
    rather than changed: caught, as bob is told twice."""
    monkeypatch.setattr(push_settings, "enabled", lambda: True)
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    with w.factory() as db:
        assert _claims(some, now)(db) == {w.ada, w.bob}
    bobs = [(str(one.user_id), str(one.event_id), cf.seconds(one.starts_at)) for one in some if one.user_id == w.bob]

    def sends(db, written=now):
        its_turn = rem.take(db, bobs, written)
        db.commit()
        return its_turn

    def shows(db):
        rem.shown(db, w.bob, *bobs[0][1:])
    told, later = shows if shown else sends, now + timedelta(minutes=2)
    takes_up = _claims(some, later, again=True)
    if first:
        assert _second_waits_for_first(w, told, takes_up) == (None if shown else True, {w.ada})
    else:
        assert _second_waits_for_first(w, takes_up, told) == ({w.ada, w.bob}, None if shown else False)
        with w.factory() as db:
            assert sends(db, later) is not shown


def test_a_reminder_no_push_service_took_waits_again_and_what_a_later_look_wrote_stays(w, monkeypatch):
    monkeypatch.setattr(push_settings, "enabled", lambda: True)
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    about = [(str(one.user_id), str(one.event_id), cf.seconds(one.starts_at)) for one in some]
    with w.factory() as db:
        assert _claims(some, now)(db) == {w.ada, w.bob}
        for minutes in (0, 1):
            assert rem.take(db, about, now + timedelta(minutes=minutes))
            for _ in range(2):
                rem.put_back(db, about, now + timedelta(minutes=minutes))
            db.commit()
            later = now + timedelta(minutes=minutes + 1)
            assert _claims(some, later, again=True)(db) == {w.ada, w.bob}
            rem.put_back(db, about, now)                    # by whoever had them before
            db.commit()
        assert not rem.take(db, about, now)


@pytest.mark.parametrize("first", [True, False], ids=["the page", "the devices"])
def test_what_a_page_showed_while_no_device_took_it_is_not_offered_again(w, monkeypatch, first):
    """Whichever of the two is first. Mutation: what no device took is written anew: caught."""
    monkeypatch.setattr(push_settings, "enabled", lambda: True)
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    bobs = [(str(one.user_id), str(one.event_id), cf.seconds(one.starts_at)) for one in some if one.user_id == w.bob]
    with w.factory() as db:
        assert _claims(some, now)(db) == {w.ada, w.bob}
        assert rem.take(db, bobs, now)
        db.commit()

    def shows(db):
        rem.shown(db, w.bob, *bobs[0][1:])

    def not_taken(db):
        rem.put_back(db, bobs, now)
        db.commit()
    _second_waits_for_first(w, *((shows, not_taken) if first else (not_taken, shows)))
    with w.factory() as db:
        assert _claims(some, now + timedelta(minutes=1), again=True)(db) == {w.ada}


def test_an_account_deleted_while_it_is_told_leaves_the_others_told(w):
    _long_ago(w, core._create(w, w.ada, w.bob).id)
    now = core.NINE[0] - timedelta(minutes=10)
    some = _to_be_told(w, now)
    assert _second_waits_for_first(w, _account_goes(w, w.bob), _claims(some, now)) == ("gone", {w.ada})
    assert w.count("SELECT count(*) FROM notice_ledger WHERE user_id = :u", u=w.bob) == 0


def _copies(c, id_, table, n, **other):
    """``n`` more rows like those of the event ``id_`` in ``table``, with ``other`` columns of their own."""
    names = c.execute(text("SELECT column_name FROM information_schema.columns WHERE table_name = :t"),
                      {"t": table}).scalars().all()
    its = "id" if "id" in names else "event_id"
    c.execute(text(f"INSERT INTO {table} ({', '.join(names)}) SELECT "
                   + ", ".join(other.get(name, f"t.{name}") for name in names)
                   + f" FROM {table} t, generate_series(1, {n}) n WHERE t.{its} = :e"), {"e": id_})


def _plans(w, look):
    """How PostgreSQL works at each query about times that ``look`` asks: the parts of its plan."""
    asked = []

    def keep(conn, cursor, statement, parameters, context, many):
        if "calendar_times" in statement:
            asked.append((statement, parameters))
    event.listen(w.engine, "before_cursor_execute", keep)
    try:
        look()
    finally:
        event.remove(w.engine, "before_cursor_execute", keep)

    def parts(node):
        yield node
        for one in node.get("Plans", ()):
            yield from parts(one)
    raw = w.engine.raw_connection()
    try:
        plans = []
        for statement, parameters in asked:
            cursor = raw.cursor()
            cursor.execute("EXPLAIN (ANALYZE, FORMAT JSON) " + statement, parameters)
            plans.append(list(parts(cursor.fetchone()[0][0]["Plan"])))
        return plans
    finally:
        raw.close()


def test_a_look_for_reminders_reads_the_times_of_its_moment(w):
    """20,000 events, one an hour, and their people: a look at one minute reads a handful of times."""
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    id_ = _long_ago(w, core._create(w, w.ada, w.bob).id)
    its = "md5('reminded' || n)::uuid"
    with w.engine.begin() as c:
        _copies(c, id_, "calendar_events", 20000, id=its)
        _copies(c, id_, "calendar_times", 20000, event_id=its, starts_at="t.starts_at + n * interval '1 hour'",
                ends_at="t.ends_at + n * interval '1 hour'")
        _copies(c, id_, "calendar_people", 20000, event_id=its)
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("ANALYZE"))
    def look():
        assert len(_to_be_told(w, core.NINE[0] + timedelta(hours=5000, minutes=-10))) == 2
    plans = _plans(w, look)
    assert len(plans) >= len(rem.AHEAD)
    for plan in plans:
        times = {node["Alias"]: node.get("Index Name") for node in plan
                 if node.get("Relation Name") == "calendar_times"}
        assert times.pop("calendar_times") == "idx_calendar_time_start", plan
        assert None not in times.values(), "whether one is the first is looked up in the event's own"
        read = [node for node in plan if node.get("Relation Name", "").startswith("calendar_")]
        assert max(node["Actual Rows"] * node["Actual Loops"] for node in read) < 100, plan


def test_what_waits_is_found_without_the_times_that_are_over_or_are_others(w):
    """A series of years has hundreds of times that are over, and everybody else has events too. Of each event that may
    wait, the times of the last month are read, and the next. Mutations: the times are asked for from the beginning, or
    PostgreSQL may put the two steps into one and work the times out three times: each caught."""
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    coming = core.NOW + timedelta(days=1)
    mine = core._create(w, w.ada, w.bob, times=((coming, coming + timedelta(hours=1), 0),)).id
    theirs = core._create(w, w.cyd, times=((coming, coming + timedelta(hours=1), 0),)).id
    with w.engine.begin() as c:
        for id_, name, events in ((mine, "mine", 50), (theirs, "theirs", 100)):
            its = f"md5('{name}' || n)::uuid"
            for table, names in (("calendar_events", {"id": its}), ("calendar_people", {"event_id": its}),
                                 ("calendar_times", {"event_id": its})):
                _copies(c, id_, table, events, **names)
            c.execute(text("INSERT INTO calendar_times SELECT e.id, t.starts_at - week * interval '7 days', "
                           "t.ends_at - week * interval '7 days', 0 FROM calendar_events e JOIN calendar_times t "
                           "ON t.event_id = e.id, generate_series(1, 399) week WHERE e.organiser_id = :o"),
                      {"o": w.ada if name == "mine" else w.cyd})
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("ANALYZE"))

    def look(who, name, count):
        with w.factory() as db:
            got = calendar_read.waiting(db, core._me(db, who))[name]
        assert (got.count, len(got.events)) == (count, min(count, calendar_read.WAITING_SHOWN))
    for who, name, count in ((w.bob, "answers", 51), (w.ada, "suggestions", 0)):
        read = [node["Actual Loops"] * (node["Actual Rows"] + node.get("Rows Removed by Filter", 0))
                for plan in _plans(w, lambda: look(who, name, count)) for node in plan
                if node.get("Relation Name") == "calendar_times"]
        assert sum(read) <= 51 * 6, (name, read)


def test_when_many_are_busy_is_answered_without_the_rows_of_the_events_of_other_months(w):
    """What says which months an event is in, who is in it and whether they are busy then stands in two indexes. The
    events' rows hold their sealed texts: to read all of them for one question took seconds. Mutations: a column is
    left out of either index, or the index of the months is not there: each caught."""
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    its = "md5('busy' || n)::uuid"
    with w.engine.begin() as c:
        _copies(c, id_, "calendar_events", 5000, id=its, month_from="t.month_from + 100 * (n % 4)",
                month_to="t.month_to + 100 * (n % 4)", text="repeat('x', 2000)")
        _copies(c, id_, "calendar_people", 5000, event_id=its)
    with w.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        for table in ("calendar_events", "calendar_people"):
            c.execute(text(f"VACUUM (ANALYZE, PARALLEL 0) {table}"))
    first = int((core.NINE[0] - cal.EPOCH).total_seconds())

    def look():
        with w.factory() as db:
            got = busy.read(db, db.get(m.User, w.ada), [w.ada, w.bob], first, first + 7 * busy.DAY, scope=core.SCOPE)
        assert len(got[0]["busy"]) == 1
    counting = _plans(w, look)[0]
    theirs = {(node["Alias"], node["Node Type"], node.get("Index Name")) for node in counting
              if node.get("Relation Name") in ("calendar_events", "calendar_people")}
    assert ("calendar_events", "Index Only Scan", "idx_calendar_event_months") in theirs, counting
    assert ("calendar_people", "Index Only Scan", "idx_calendar_person_user") in theirs, counting
