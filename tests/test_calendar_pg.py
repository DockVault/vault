"""The calendar on a real PostgreSQL in a throwaway container (docker; app/core/calendar.py): what SQLite cannot show.

  * a change and an answer at once: the answer waits for the event and is then refused, because the event it was
    given to is another one. Without the lock it was kept as an answer to what its writer never saw;
  * two changes begun from the same revision at once: one is saved, the other is told so;
  * two people answer at once: both answers stand, and the event's tag counts both;
  * an answer while the event is being deleted: there is no such event any more, not a server error;
  * an event for one time of a series while the series is being deleted: refused, and nothing is left of it;
  * a series and an event for one of its times deleted at once: both are gone, and the database ends neither;
  * two events with invitations at once by one person: together no more people than a day allows;
  * a reading while a change is saved between two of its statements: text, key, times and people of one revision;
  * an event made, changed or answered while its organiser's account goes: none stays planned without an organiser;
  * when somebody is busy, read in several parts from more times than one part holds, as offline;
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
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import test_calendar_core as core  # noqa: E402
from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import calendar as cal  # noqa: E402
from app.core import calendar_busy as busy  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import models as m, settings_registry  # noqa: E402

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
        yield made
    finally:
        made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


class World:
    """What test_calendar_core's helpers need of a world: ``factory``, people and their ``key``."""

    def __init__(self, engine):
        self.engine, self.factory, self.key = engine, sessionmaker(bind=engine), {}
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
    return lambda db: cal.change(db, core._me(db, w.ada), id_, 1,
                                 core._save(w, w.ada, *invited, before="nobody", words=words, **more),
                                 scope=core.SCOPE)


def _answers(w, who, id_, **more):
    return lambda db: cal.answer(db, core._me(db, who), id_, 1, "yes", **more)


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
    assert got["tag"] == "1.2.0" and sum(len(p["answers"]) for p in got["people"]) == 2


def test_an_answer_that_meets_the_deletion(w):
    id_ = core._create(w, w.ada, w.bob).id
    gone, answered = _second_waits_for_first(w, _deletes(w, id_), _answers(w, w.bob, id_))
    assert isinstance(gone, cal.Done) and answered == (404, None)


def test_one_time_of_a_series_that_is_being_deleted(w):
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = uuid.uuid4()
    gone, made = _second_waits_for_first(w, _deletes(w, id_), lambda db: cal.create(
        db, core._me(db, w.ada), one, core._save(w, w.ada, w.cyd), scope=core.SCOPE, series=id_, replaces=1))
    assert isinstance(gone, cal.Done) and made == (404, None)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id = :e", e=one) == 0


def test_the_series_and_one_of_its_times_deleted_at_once(w, monkeypatch):
    """The deletion of the one says so in its series: with its own row held first, it waited for the series while the
    series' deletion waited for it, and the database ended one of the two."""
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._create(w, w.ada, w.cyd, series=id_, replaces=1).id
    people = cal._people_of

    def pause(hold):
        monkeypatch.setattr(cal, "_people_of", lambda db, event_id: (hold(), people(db, event_id))[1])
    first, second = _second_waits_for_first(w, _deletes(w, one), _deletes(w, id_), pause)
    assert isinstance(first, cal.Done) and isinstance(second, cal.Done), (first, second)
    assert w.count("SELECT count(*) FROM calendar_events WHERE id IN (:a, :b)", a=id_, b=one) == 0


def test_invitations_at_once_count_each_other(w, monkeypatch):
    monkeypatch.setattr(cal, "MOST_INVITED_A_DAY", 1)

    def make(who):
        return lambda db: cal.create(db, core._me(db, w.ada), uuid.uuid4(), core._save(w, w.ada, who),
                                     scope=core.SCOPE)
    one, two = _second_waits_for_first(w, make(w.bob), make(w.cyd))
    assert isinstance(one, cal.Done) and two == (429, "too_many")


def test_a_reading_is_of_one_moment(w, monkeypatch):
    id_ = core._create(w, w.ada, w.bob, w.cyd).id
    whole = cal._whole

    def meanwhile(db, *args):
        # After the first statement of the reading, a change of everything is saved.
        got = []
        writer = threading.Thread(target=_run, args=(lambda: _in_its_own(w, _change(
            w, id_, "Dinner", w.bob, times=((core.DAY, core.DAY + timedelta(hours=1), False),))), got))
        writer.start()
        writer.join(30)
        assert isinstance(got[0], cal.Done), got
        return whole(db, *args)
    monkeypatch.setattr(cal, "_whole", meanwhile)
    got = core._one(w, w.bob, id_)
    assert (got["revision"], got["key_revision"], got["text"], got["invited"]) == (1, 1, core.Toy.seal("Lunch"), 2)
    assert got["times"][0][0] == int((core.NINE[0] - datetime(1970, 1, 1)).total_seconds())
    monkeypatch.setattr(cal, "_whole", whole)
    assert core._one(w, w.bob, id_)["revision"] == 2 and core._read(w, w.cyd, id_) == [], "the change took cyd out"


def _in_its_own(w, work):
    with w.factory() as db:
        return work(db)


def _account_goes(w, who):
    def work(db):
        cal.person_leaves(db, who)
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


def test_when_somebody_is_busy_is_read_in_parts(w):
    begin = core.DAY
    first = int((begin - busy.EPOCH).total_seconds())
    for n in range(3):
        times = tuple((begin + timedelta(minutes=45 * (3 * k + n)), begin + timedelta(minutes=45 * (3 * k + n) + 15),
                       False) for k in range(140))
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
