"""A write to the calendar and the real deletions of an account at once, on PostgreSQL in a throwaway container
(app/core/calendar_gone.py ``hold``; the order of locks in app/services/sign_in.py, 5b).

Both hold an event and then come to the account's row. A deletion that took the row first (it does, for the keys of
vaults: ecc_router.no_key_came_meanwhile) and then came to the events would wait for a write that waits for it, and the
database would end one of the two: an administrator's deletion that fails, or an answer that is lost.

Also here: whoever writes to an event nobody made any more beside the clean-up, a save beside the people of an event
that is not its own, and the clean-up beside a change that gives an event a time to come. What a legal hold keeps is
written down by the database's own triggers, which hold the event for it, so they are there as in a vault.
"""
import threading
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import test_calendar_core as core  # noqa: E402
import test_calendar_pg as pg  # noqa: E402
from _async_run import run_coroutine  # noqa: E402
from _held_clock import hold  # noqa: E402
from test_calendar_pg import engine  # noqa: E402,F401
from app.api import api_server as api, ecc_router  # noqa: E402
from app.core import calendar as cal, calendar_format as cf, calendar_gone, calendar_retention  # noqa: E402
from app.core import calendar_settings, host_accounts, kept_calendar, kept_tables, models as m  # noqa: E402
from app.core import person_erase, retention, settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(scope="module")
def triggers(engine):  # noqa: F811
    with engine.begin() as c:
        kept_tables.install(c)
        kept_calendar.install(c)
    m.KeptBase.metadata.create_all(engine)


@pytest.fixture
def w(engine, triggers, monkeypatch, tmp_path):  # noqa: F811
    hold(monkeypatch, core.NOW, *core.ASK, *core.FILLED)
    monkeypatch.setattr(cf, "READY", True)
    monkeypatch.setattr(cf, "check_text", core.Toy.check)
    monkeypatch.setattr(cf, "open_event", core.Toy.open)
    monkeypatch.setattr(cf, "open_note", core.Toy.open)
    monkeypatch.setattr(settings_registry._cache, "rows", {})
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    world = pg.World(engine)
    world.root = uuid.uuid4()
    with engine.begin() as c:
        c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                       "sftp_enabled, sftp_password_auth) "
                       "VALUES (:id, :name, 'x', 'ADMIN', true, false, 0, true, true)"),
                  {"id": world.root, "name": f"root-{world.root.hex[:6]}"})
        c.execute(text("UPDATE users SET created_at = now(), updated_at = now() WHERE created_at IS NULL"))
    return world


class Gate:
    """Holds the first that comes to it until it is opened."""

    def __init__(self):
        self.reached, self.opened = threading.Event(), threading.Event()

    def __call__(self):
        if not self.reached.is_set():
            self.reached.set()
            assert self.opened.wait(60), "never opened"


def _account_deleted(w, who, by):
    delete_user = api.delete_user
    while hasattr(delete_user, "__wrapped__"):
        delete_user = delete_user.__wrapped__

    def work(db):
        if by == "the host":
            host_accounts.delete_person(db, api, db.get(m.User, who))
        else:
            run_coroutine(delete_user(user_id=who, current_user=db.get(m.User, w.root), db=db, request=None))
        return "gone"
    return work


def _at_once(w, gate, first, second, waits=True):
    """``first`` runs to ``gate``; then ``second`` runs until it waits for a lock; then the first goes on. What each
    gave. ``waits`` False: the second may as well come to its end meanwhile."""
    got = [], []

    def side(work, out):
        def run():
            with w.factory() as db:
                pg._run(lambda: work(db), out)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread
    one = side(first, got[0])
    assert gate.reached.wait(30), got[0]
    two = side(second, got[1])
    try:
        for _ in range(500):
            if w.count(pg._WAITING) or not two.is_alive():
                break
            two.join(0.02)
        assert not waits or w.count(pg._WAITING), f"the second did not wait: {got[1]}"
    finally:
        gate.opened.set()
        one.join(60), two.join(60)
    return got[0][0], got[1][0]


@pytest.mark.parametrize("by", ["an administrator", "the host"])
@pytest.mark.parametrize("what", ["an answer", "a change"])
def test_a_write_that_comes_while_the_account_is_deleted(w, monkeypatch, by, what):
    """The deletion has the events and the account's row; the write waits, and finds that there is nobody any more."""
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    who, write = (w.bob, pg._answers(w, w.bob, id_)) if what == "an answer" else (
        w.ada, pg._change(w, id_, "Dinner", w.bob))
    gate, real = Gate(), ecc_router.no_key_came_meanwhile
    monkeypatch.setattr(ecc_router, "no_key_came_meanwhile", lambda *a: (real(*a), gate())[0])
    gone, wrote = _at_once(w, gate, _account_deleted(w, who, by), write)
    assert gone == "gone" and w.count("SELECT count(*) FROM users WHERE id = :u", u=who) == 0
    assert isinstance(wrote, tuple) and wrote[0] in (403, 404, 409), wrote
    assert w.count(pg._ORPHANS) == 0


@pytest.mark.parametrize("by", ["an administrator", "the host"])
@pytest.mark.parametrize("what", ["an answer", "a change"])
def test_a_deletion_that_comes_while_the_account_writes(w, monkeypatch, by, what):
    """The write has the event and comes to the account's row: it is saved, and the deletion goes on after it."""
    id_ = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    who, write = (w.bob, pg._answers(w, w.bob, id_)) if what == "an answer" else (
        w.ada, pg._change(w, id_, "Dinner", w.bob))
    gate, real = Gate(), cal._turn
    monkeypatch.setattr(cal, "_turn", lambda db, user: (gate(), real(db, user))[1])
    wrote, gone = _at_once(w, gate, write, _account_deleted(w, who, by))
    assert isinstance(wrote, cal.Done) and gone == "gone", (wrote, gone)
    assert w.count("SELECT count(*) FROM users WHERE id = :u", u=who) == 0 == w.count(pg._ORPHANS)


@pytest.mark.parametrize("by", ["an administrator", "the host"])
@pytest.mark.parametrize("what", ["come back", "are invited again"])
def test_a_deletion_that_comes_while_the_account_is_put_back_into_an_event_it_was_in(w, monkeypatch, by, what):
    """What is written down of the event they were in goes with the account, and the database holds the event for that:
    the deletion holds it before the account's row too. Mutation: only the events they are in are held: the database
    ends one of the two, caught by all four."""
    id_, gate = core._create(w, w.ada, w.bob).id, Gate()
    if what == "come back":
        with w.factory() as db:
            cal.leave(db, core._me(db, w.bob), id_)
        real = cal.in_reach
        monkeypatch.setattr(cal, "in_reach", lambda *a, **k: (gate(), real(*a, **k))[1])

        def write(db):
            return cal.come_back(db, core._me(db, w.bob), id_, scope=core.SCOPE)
    else:
        core._change(w, w.ada, id_, 1)
        seen, save = core._seen(w, id_, 2), core._save(w, w.ada, w.bob, before="nobody", of=id_)
        real = cal._turn
        monkeypatch.setattr(cal, "_turn", lambda db, user: (gate(), real(db, user))[1])

        def write(db):
            return cal.change(db, core._me(db, w.ada), id_, seen, save, scope=core.SCOPE)
    assert w.count("SELECT count(*) FROM calendar_past_people WHERE user_id = :u", u=w.bob) == 1
    wrote, gone = _at_once(w, gate, write, _account_deleted(w, w.bob, by))
    assert isinstance(wrote, cal.Done) and gone == "gone", (wrote, gone)
    assert w.count("SELECT count(*) FROM users WHERE id = :u", u=w.bob) == 0 == w.count(pg._ORPHANS)


@pytest.mark.parametrize("what", ["leave", "are deleted"])
def test_the_last_one_who_goes_and_the_clean_up_do_not_wait_for_each_other(w, monkeypatch, what):
    """Somebody is in the event for one time of a series, not in the series, and nobody made them any more. With them
    both go; the clean-up holds the series and takes the event for its time with it. So does whoever goes: the clean-up
    passes over what they hold. Mutation: only what they are in is held: the database ends one of the two, caught by
    both."""
    monkeypatch.setattr(calendar_settings, "retention_days", lambda: 30)
    monkeypatch.setattr(person_erase, "rule_waits", lambda db, now: None)
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, series, 1, w.cyd, in_series=[w.bob]).id
    with w.engine.begin() as c:                         # as it stands once the account of who made them is gone
        c.execute(text("DELETE FROM calendar_people WHERE event_id = :s"), {"s": series})
        c.execute(text("DELETE FROM calendar_people WHERE user_id = :a"), {"a": w.ada})
        c.execute(text("UPDATE calendar_events SET organiser_id = NULL WHERE id IN (:s, :o)"), {"s": series, "o": one})
    gate = Gate()
    if what == "leave":
        left_with = cal._left_with
        monkeypatch.setattr(cal, "_left_with", lambda *a: (gate(), left_with(*a))[1])

        def goes(db):
            return cal.leave_all(db, core._me(db, w.cyd), w.ada).count
    else:
        off = calendar_gone._off
        monkeypatch.setattr(calendar_gone, "_off", lambda *a: (gate(), off(*a))[1])
        goes = _account_deleted(w, w.cyd, "an administrator")

    def clean_up(_db):
        p = retention.Pass(w.factory, now=core.WEEKLY[-1][1] + timedelta(days=60), batch_rows=100)
        p.job_name = "calendar_events"
        calendar_retention.prune(p)
        return "cleaned"
    went, cleaned = _at_once(w, gate, goes, clean_up, waits=False)
    assert (went, cleaned) == (1 if what == "leave" else "gone", "cleaned")
    assert w.count("SELECT count(*) FROM calendar_events WHERE id IN (:s, :o)", s=series, o=one) == 0


def test_a_save_that_names_the_events_of_others_holds_none_of_them(w, monkeypatch):
    """bob writes to an event, and somebody who is not in it names it, and its series, as times of their own. They are
    refused at once and wait for nobody, so nobody waits for them. Mutation: whatever is named is held: caught."""
    series = core._create(w, w.ada, w.bob, times=core.WEEKLY).id
    one = core._move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    own = core._create(w, w.cyd).id
    seen, save = core._seen(w, own, 1), core._save(w, w.cyd, before="nobody", of=own)
    gate, mark, told = Gate(), cal._mark_mine, []
    monkeypatch.setattr(cal, "_mark_mine", lambda *a: (gate(), mark(*a))[1])

    def names_them(db):
        try:
            return cal.change(db, core._me(db, w.cyd), own, seen, save, scope=core.SCOPE, drops=[one, series])
        finally:
            told.append(gate.opened.is_set())
    wrote, named = _at_once(w, gate, lambda db: cal.keep_mine(db, core._me(db, w.bob), one, shows_as="free",
                                                              reminder_minutes=None), names_them, waits=False)
    assert isinstance(wrote, cal.Done) and named == (409, "changed"), (wrote, named)
    assert told == [False], "they waited for whoever writes to the event"
    assert core._row(w, own).revision == 1


def test_an_event_that_got_a_time_to_come_while_the_clean_up_looked_stays(w, monkeypatch):
    """The clean-up found the event over, by its times, which are in another table; before it had the event, its
    organiser gave it a time to come. The deletion itself asks for the times anew."""
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    monkeypatch.setattr(calendar_settings, "retention_days", lambda: 30)
    monkeypatch.setattr(person_erase, "rule_waits", lambda db, now: None)
    moved, over = (core._create(w, w.ada, w.bob).id for _ in range(2))
    recorded, delete = [], retention.delete

    class Pass(retention.Pass):
        def record(self, db, done, table=None):
            recorded.append(done.deleted)
            super().record(db, done, table)

    def meanwhile(model):
        with w.engine.begin() as c:
            c.execute(text("UPDATE calendar_times SET starts_at = starts_at + interval '300 days', "
                           "ends_at = ends_at + interval '300 days' WHERE event_id = :e"), {"e": moved})
        return delete(model)
    monkeypatch.setattr(retention, "delete", meanwhile)
    p = Pass(w.factory, now=core.NINE[1] + timedelta(days=30, hours=1), batch_rows=100)
    p.job_name = "calendar_events"
    assert calendar_retention.prune(p).deleted == 1 and recorded == [1]
    assert (core._row(w, moved) is not None, core._row(w, over)) == (True, None)


def test_an_event_moved_while_the_clean_up_looked_still_says_when_it_was(w, monkeypatch):
    """The same for the time an event had before it was moved, which the clean-up forgets of one that is over."""
    from sqlalchemy import event
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM calendar_events"))
    monkeypatch.setattr(person_erase, "rule_waits", lambda db, now: None)
    moved, over = (core._create(w, w.ada, w.bob).id for _ in range(2))
    with w.engine.begin() as c:
        c.execute(text("UPDATE calendar_events SET was_at = :t"), {"t": core.NINE[0]})
    p = retention.Pass(w.factory, now=core.NINE[1] + timedelta(hours=1), batch_rows=100)
    p.job_name = "calendar_events"
    seen = []

    @event.listens_for(w.engine, "before_cursor_execute")
    def meanwhile(conn, cursor, statement, parameters, context, many):
        if statement.startswith("UPDATE calendar_events SET was_at") and not seen:
            seen.append(statement)
            with w.engine.begin() as c:
                c.execute(text("UPDATE calendar_times SET starts_at = starts_at + interval '300 days', "
                               "ends_at = ends_at + interval '300 days' WHERE event_id = :e"), {"e": moved})
    try:
        calendar_retention._forget_when_it_was(p)
    finally:
        event.remove(w.engine, "before_cursor_execute", meanwhile)
    assert seen and core._row(w, moved).was_at == core.NINE[0] and core._row(w, over).was_at is None
