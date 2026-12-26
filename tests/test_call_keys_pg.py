"""Messages about a group call's keys at once, on a real PostgreSQL in a throwaway container (docker;
app/core/group_calls.py carry, keys_of, join and leave; app/core/call_list.py).

  * two people join at once: two changes with two numbers, one after the other, and the second's list has the first;
  * two people who wait outside come in at once: the same, and only one of them is the first of the call; one comes in
    while the last person inside leaves: the call is over for them;
  * two people press at once for the last place: one of them has it, also outside;
  * the list read while somebody joins: the number and the people of the same moment;
  * the keeper leaves while its secret is on its way: refused, and the next in line is the keeper;
  * two pages ask at once with a silent keeper: one change of keeper, not two;
  * two pages ask at once with a keeper that sends: each finds the other's ask, so the two of them change it;
  * the keeper's mark and another page's, at once: the page is found out of step;
  * two pages that hold the keeper's secret say so at once: neither waits for the other; one that says it while the
    keeper changes waits, and is not noted under the new one;
  * the keeper is noted at work while another is being named: the new one is not taken for at work;
  * two people press for the check at once: one round, which both are in;
  * the account of the one who began the call is deleted while the call's row is held: it waits for the row before it
    takes the person's place away, so the two never wait for each other; the others are then told who is gone.

In each the first request holds its transaction open until the second is seen waiting for the call's row, and the
result is what the second made of what the first committed. Without the lock the second does not wait, and each of
these comes out wrong (but two pages that agree with the keeper, which share it). Run as processes of their own, as
two web workers would. Offline: tests/test_call_keys_server.py.
"""
import json
import os
import secrets
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_call_keys_server import HALF, OTHER_TAG, TAG, key, kn, sealed  # noqa: E402
from test_group_calls_pg import _ROW_WAIT, _group, _out, _people, _until, _waiting, pg_url  # noqa: E402,F401

from app.core import group_calls as gc  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

ROOT = Path(__file__).resolve().parent.parent

# A list of steps, each as its route makes it and committed by itself. Given a file, the last one holds (everything
# written, its locks held, nothing committed) until that file appears, then commits. Its answer is printed.
_RUN = textwrap.dedent('''
    import json, os, sys, time, uuid
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import set_bare_api_env
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    set_bare_api_env()
    from app.core.config import initialize_runtime
    initialize_runtime(interactive=False)
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import chat, group_calls
    from app.core import chat_settings as cs
    from app.core import models as m
    _value = cs.value
    _most = int(os.environ.get("CALL_HOLDS") or 0)
    cs.value = lambda key: (True if key in (cs.CALLS, cs.GROUP_CALLS) else _most
                            if _most and key == cs.CALL_SERVER_PEOPLE else _value(key))
    group_calls._path_of_new_call = lambda: "server"
    import datetime
    group_calls.mark_started(datetime.datetime(2000, 1, 1))
    steps, go = json.loads(sys.argv[1]), sys.argv[2]
    db = sessionmaker(bind=create_engine({url!r}))()

    def joined(j):
        return {{"call": str(j.call.id), "change": j.change, "listed": j.listed, "first": j.created,
                 "waits": j.waits}}

    def do(step):
        user, arg, tab = db.get(m.User, uuid.UUID(step["who"])), uuid.UUID(step["at"]), step["tab"]
        if step["do"] == "start":
            return joined(group_calls.start(db, user, arg, "audio", tab, {{"v": 1}}, step["key"]))
        if step["do"] == "join":
            return joined(group_calls.join(db, user, arg, tab, {{"v": 1}}, step["key"]))
        if step["do"] == "wait":
            return joined(group_calls.join(db, user, arg, tab, {{"v": 1}}, step["key"], True))
        if step["do"] == "wait first":
            return joined(group_calls.start(db, user, arg, "audio", tab, {{"v": 1}}, step["key"], True))
        if step["do"] == "enter":
            return joined(group_calls.enter(db, user, arg, tab))
        if step["do"] == "leave":
            return {{"change": group_calls.leave(db, user, arg, tab).change}}
        if step["do"] == "delete":
            db.delete(user)
            return {{}}
        if step["do"] == "after":                                       # what the route does once that is committed
            return {{"change": group_calls.take_out(db, arg).change}}
        if step["do"] == "back":                                        # the media server is gone
            back = group_calls.fall_back(db, arg)
            return {{"change": back and back.change}}
        if step["do"] == "list":
            return group_calls.keys_of(db, user, arg, tab)
        c = group_calls.carry(db, user, arg, tab, step["data"])
        sent = [[event, {{str(k): v for k, v in message.items()}}] for event, _, message in c.sends]
        return {{"change": c.change, "answer": c.answer, "sent": sent}}

    out = None
    for i, step in enumerate(steps):
        try:
            out = do(step)
            if go != "-" and i == len(steps) - 1:
                db.flush()
                open(go + ".held", "w").close()
                deadline = time.monotonic() + 90
                while not os.path.exists(go) and time.monotonic() < deadline:
                    time.sleep(0.05)
            db.commit()
        except chat.ChatError as exc:
            db.rollback()
            out = {{"status": exc.status, "detail": exc.detail}}
    print(json.dumps({{"out": out}}))
''')


class Call:
    """A group call through the media server between people of a new group, each with a tab and a key."""

    def __init__(self, url, tmp_path, *names):
        self.url, self.tmp = url, tmp_path
        self.engine = create_engine(url)
        with self.engine.begin() as c:
            self.ids = dict(zip(names, _people(c, *names)))
            self.conv = _group(c, *self.ids.values())
        self.id = None

    def step(self, who, do, **data):
        out = {"who": str(self.ids[who]), "do": do, "at": str(self.conv if do in ("start", "wait first") else self.id),
               "tab": "tab-" + who + "-" + "x" * 8}
        if do in ("start", "join", "wait", "wait first"):
            out["key"] = key(who)
        elif do == "say":
            out["data"] = data
        return out

    def spawn(self, steps, go="-"):
        storage = self.tmp / "storage"
        storage.mkdir(exist_ok=True)
        code = _RUN.format(root=str(ROOT), tests=str(ROOT / "tests"), url=self.url, storage=str(storage))
        return subprocess.Popen([sys.executable, "-c", code, json.dumps(steps), go], cwd=str(ROOT),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={**os.environ, "PYTHONUTF8": "1"})

    def run(self, *steps):
        return _out(self.spawn(steps))

    def of(self, *names):
        """The first of ``names`` starts it, and the others join one after another."""
        self.id = self.run(self.step(names[0], "start"))["call"]
        if names[1:]:
            self.run(*[self.step(n, "join") for n in names[1:]])
        return self

    def sql(self, statement, **values):
        with self.engine.begin() as c:
            got = c.execute(text(statement), dict(values, call=self.id))
            return got.mappings().first() if got.returns_rows else None

    def row(self):
        return self.sql("SELECT * FROM chat_group_calls WHERE id = :call")

    def at_once(self, first, second):
        """``first`` until it holds, ``second`` until it waits for the call's row (or, when nothing makes it wait,
        holds or ends); then both commit, the first before the second. (Each one's answer, whether it waited.)"""
        go1, go2 = (self.tmp / ("go-" + secrets.token_hex(3)) for _ in range(2))
        p1 = self.spawn([first], str(go1))
        _until(lambda: Path(str(go1) + ".held").exists() or p1.poll() is not None, "the first request holds")
        assert Path(str(go1) + ".held").exists(), "the first request ended before holding: %r" % (_out(p1),)
        p2 = self.spawn([second], str(go2))
        seen = _until(lambda: "waiting" if _waiting(self.url, _ROW_WAIT)
                      else "went on" if Path(str(go2) + ".held").exists() or p2.poll() is not None else None,
                      "the second request waits, holds or ends")
        go1.write_text("go")
        a = _out(p1)
        go2.write_text("go")
        return a, _out(p2), seen


@pytest.fixture
def call(pg_url, tmp_path):  # noqa: F811
    made = []

    def make(*names, outside=()):
        made.append(Call(pg_url, tmp_path, *names, *outside).of(*names))
        return made[-1]
    yield make
    for one in made:
        one.engine.dispose()


def _names(listed):
    return [p[2] for p in listed["people"]]


def test_two_people_joining_at_once_are_two_changes_with_two_numbers(call):
    c = call("ann", outside=("ben", "cy"))
    a, b, how = c.at_once(c.step("ben", "join"), c.step("cy", "join"))
    assert (a["change"]["n"], b["change"]["n"]) == (2, 3)
    assert _names(a["listed"]) == [kn("ann"), kn("ben")] and _names(b["listed"]) == [kn("ann"), kn("ben"), kn("cy")]
    assert [p[2] for p in b["change"]["joined"]] == [kn("cy")]           # and not ben once more
    assert c.row()["number"] == 3 and how == "waiting"


def test_two_people_coming_in_from_outside_at_once_are_two_changes_and_one_of_them_is_the_first(call):
    c = call("ann", outside=("ben", "cy"))
    c.run(c.step("ann", "leave"))
    c.id = c.run(c.step("ben", "wait first"))["call"]
    assert c.run(c.step("cy", "wait first"))["call"] == c.id and c.row()["number"] is None
    a, b, how = c.at_once(c.step("ben", "enter"), c.step("cy", "enter"))
    assert (a["change"]["n"], b["change"]["n"], a["first"], b["first"], how) == (1, 2, True, False, "waiting")
    assert _names(b["listed"]) == [kn("ben"), kn("cy")] and str(c.row()["started_by"]) == str(c.ids["ben"])


def test_somebody_who_comes_in_while_the_last_person_leaves_finds_the_call_over(call):
    c = call("ann", outside=("ben",))
    assert c.run(c.step("ben", "wait"))["waits"]
    _, late, how = c.at_once(c.step("ann", "leave"), c.step("ben", "enter"))
    assert (late["status"], late["detail"], how) == (409, gc.ENDED_TEXT, "waiting") and c.row()["state"] == "ended"
    assert c.sql("SELECT count(*) AS n FROM chat_group_call_participants WHERE call_id = :call AND left_at IS NULL")[
        "n"] == 0


def test_the_last_place_is_kept_for_the_one_who_waits_outside(call, monkeypatch):
    c = call("ann", outside=("ben", "cy"))
    monkeypatch.setenv("CALL_HOLDS", "2")
    a, b, how = c.at_once(c.step("ben", "wait"), c.step("cy", "wait"))
    assert a["waits"] and (b["status"], b["detail"], how) == (409, gc.FULL_AT.format(2), "waiting")
    assert c.run(c.step("ben", "enter"))["change"]["n"] == 2


def test_the_list_read_while_somebody_joins_has_the_number_of_its_people(call):
    c = call("ann", outside=("ben",))
    _, listed, how = c.at_once(c.step("ben", "join"), c.step("ann", "list"))
    assert (listed["n"], _names(listed)) == (2, [kn("ann"), kn("ben")]) and how == "waiting"


def test_reading_the_list_holds_up_nobody_else_who_reads_it(call):
    c = call("ann", "ben")
    a, b, how = c.at_once(c.step("ann", "list"), c.step("ben", "list"))
    assert a == b and how == "went on"


def test_a_secret_of_a_keeper_that_leaves_meanwhile_is_refused(call):
    c = call("ann", "ben", "cy")
    secret = c.step("ann", "say", type="secrets", n=3, sealed=[[kn("cy"), sealed("cy")]])
    left, refused, how = c.at_once(c.step("ann", "leave"), secret)
    assert (left["change"]["n"], left["change"]["keeper"]) == (4, kn("ben"))
    assert refused == {"status": 409, "detail": gc.NOT_FROM_HERE} and how == "waiting"
    assert c.row()["keeper_sent"] is None


def _ago(c, column, seconds):
    c.sql(f"UPDATE chat_group_calls SET {column} = COALESCE({column}, now() at time zone 'utc') "
          "- make_interval(secs => :s) WHERE id = :call", s=seconds)


def test_two_asks_at_once_about_a_silent_keeper_are_one_change(call):
    c = call("ann", "ben", "cy", "dee")
    _ago(c, "owed_at", 10)
    a, b, how = c.at_once(*[c.step(n, "say", type="no-secret", n=4) for n in ("cy", "dee")])
    assert (a["change"]["n"], a["change"]["keeper"]) == (5, kn("ben"))
    assert b["change"] is None and b["answer"] == {"n": 5} and how == "waiting"
    assert (c.row()["number"], c.row()["keeper"]) == (5, kn("ben"))


def test_two_asks_at_once_about_a_keeper_that_sends_find_each_other(call):
    c = call("ann", "ben", "cy", "dee")
    c.run(c.step("ann", "say", type="secrets", n=4, sealed=[[kn("ben"), sealed("ben")]]))
    _ago(c, "secret_at", 10)
    _ago(c, "lone_ask_at", 3)                                            # one page's ask alone is not enough
    a, b, how = c.at_once(*[c.step(n, "say", type="no-secret", n=4) for n in ("cy", "dee")])
    assert a["change"] is None
    assert b["change"] and (b["change"]["n"], b["change"]["keeper"]) == (5, kn("ben")) and how == "waiting"


def test_the_keepers_mark_and_another_at_once_are_compared(call):
    c = call("ann", "ben", "cy", "dee")
    a, b, how = c.at_once(c.step("ann", "say", type="tag", n=4, tag=TAG),
                          c.step("dee", "say", type="tag", n=4, tag=OTHER_TAG))
    assert a["sent"] == [] and a["change"] is None
    assert [m["step"] for event, m in b["sent"] if event == "step"] == ["out"]
    assert b["change"]["keeper"] == kn("ben") and how == "waiting"


def _place(c, who):
    return c.sql("SELECT tag_n, confirmed FROM chat_group_call_participants WHERE call_id = :call AND user_id = :u",
                 u=str(c.ids[who]))


def test_two_pages_that_hold_the_keepers_secret_do_not_wait_for_each_other(call):
    c = call("ann", "ben", "cy", "dee")
    c.run(c.step("ann", "say", type="tag", n=4, tag=TAG))
    a, b, how = c.at_once(*[c.step(n, "say", type="tag", n=4, tag=TAG) for n in ("cy", "dee")])
    assert how == "went on"
    for said, who in ((a, "cy"), (b, "dee")):
        assert said == {"change": None, "answer": {"n": 4}, "sent": []}
        assert dict(_place(c, who)) == {"tag_n": 4, "confirmed": 4}


def test_the_last_two_who_confirm_at_one_moment_make_everybody_hold_it(call):
    """Each asks after its own commit, so at least the later one sees both."""
    from sqlalchemy.orm import Session
    from app.core import group_calls
    c = call("ann", "ben", "cy", "dee")

    def hold():
        with Session(c.engine) as db:
            return group_calls.all_hold(db, c.id, 4)
    c.run(c.step("ann", "say", type="tag", n=4, tag=TAG))
    c.run(c.step("ben", "say", type="tag", n=4, tag=TAG))
    assert not hold()
    c.at_once(*[c.step(n, "say", type="tag", n=4, tag=TAG) for n in ("cy", "dee")])
    assert hold()
    c.run(c.step("dee", "leave"))
    assert not hold(), "the secret of a list that is no longer the newest"


def test_a_page_that_says_what_it_holds_while_the_keeper_changes_waits_for_that(call):
    c = call("ann", "ben", "cy", "dee")
    c.run(c.step("ann", "say", type="tag", n=4, tag=TAG))
    a, b, how = c.at_once(c.step("ann", "leave"), c.step("cy", "say", type="tag", n=4, tag=TAG))
    assert a["change"]["keeper"] == kn("ben") and how == "waiting"
    assert b == {"change": None, "answer": {"n": 5}, "sent": []}
    assert dict(_place(c, "cy")) == {"tag_n": None, "confirmed": None}


def test_somebody_who_leaves_waits_for_a_page_that_says_what_it_holds(call):
    c = call("ann", "ben", "cy", "dee")
    c.run(c.step("ann", "say", type="tag", n=4, tag=TAG))
    a, b, how = c.at_once(c.step("cy", "say", type="tag", n=4, tag=TAG), c.step("dee", "leave"))
    assert a["answer"] == {"n": 4} and b["change"]["n"] == 5 and how == "waiting"


def test_a_commit_that_does_not_wait_for_the_disk_is_that_one_alone(call):
    from sqlalchemy.orm import Session
    c = call("ann", "ben")
    now = text("SELECT current_setting('synchronous_commit')")
    with Session(c.engine) as db:
        assert db.execute(now).scalar() == "on"
        gc.not_awaited(db)
        assert db.execute(now).scalar() == "off"
        db.commit()
        assert db.execute(now).scalar() == "on"
    # Nor does whoever is given the same connection next find it so, however the request before it ended.
    one = create_engine(c.engine.url, pool_size=1, max_overflow=0)
    for end in ("commit", "rollback", "close"):
        with Session(one) as db:
            gc.not_awaited(db)
            assert db.execute(now).scalar() == "off"
            who = db.execute(text("SELECT pg_backend_pid()")).scalar()
            getattr(db, end)()
        with Session(one) as db:
            assert (db.execute(text("SELECT pg_backend_pid()")).scalar(), db.execute(now).scalar()) == (who, "on"), end
    one.dispose()


def test_a_keeper_replaced_meanwhile_is_not_noted_as_at_work(call):
    c = call("ann", "ben", "cy")
    _ago(c, "owed_at", 10)
    ask = c.step("cy", "say", type="no-secret", n=3)
    pair = c.step("ann", "say", type="pair", to=kn("cy"), kind="answer", number=1, half=HALF)
    a, b, how = c.at_once(ask, pair)
    assert a["change"]["keeper"] == kn("ben") and b["sent"] and how == "waiting"
    assert c.row()["keeper"] == kn("ben") and c.row()["keeper_paired_at"] is None


def test_two_presses_for_the_check_at_once_are_one_round(call):
    c = call("ann", "ben")
    a, b, how = c.at_once(*[c.step(n, "say", type="check", kind="begin") for n in ("ann", "ben")])
    assert a["answer"] == b["answer"] == {"round": 1}
    assert len(a["sent"]) == 1 and b["sent"] == [] and how == "waiting"


def test_two_pages_that_stop_at_once_are_two_changes_and_neither_is_named(call):
    c = call("ann", "ben", "cy", "dee")
    a, b, how = c.at_once(c.step("ben", "say", type="stopped"), c.step("cy", "say", type="stopped"))
    assert (a["change"]["n"], a["change"]["next"]) == (5, kn("cy")) and how == "waiting"
    assert (b["change"]["n"], b["change"]["next"]) == (6, kn("dee")) and c.row()["number"] == 6


def test_somebody_who_joins_while_the_call_goes_back_to_the_browsers_is_told_the_new_way(call):
    c = call("ann", "ben", outside=("cy",))
    a, b, how = c.at_once(c.step("ann", "back"), c.step("cy", "join"))
    assert (a["change"]["n"], a["change"]["path"]) == (3, "mesh") and how == "waiting"
    assert (b["listed"]["n"], b["listed"]["path"]) == (4, "mesh") and len(b["listed"]["keys"]) == 3
    assert c.run(c.step("ben", "back"))["change"] is None


def test_going_back_to_the_browsers_twice_at_once_is_one_change_and_no_deadlock(call):
    c = call("ann", "ben", "cy")
    with c.engine.connect() as held:
        held.execute(text("SELECT 1 FROM chat_group_calls WHERE id = :c FOR SHARE"), {"c": c.id})
        both = [c.spawn([c.step(who, "back")]) for who in ("ann", "ben")]
        _until(lambda: _waiting(c.url, "SELECT count(*) > 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                                "AND datname = current_database()"), "both wait for the call")
        held.commit()
    changes = [_out(p)["change"] for p in both]
    assert sorted(change["n"] for change in changes if change) == [4] and None in changes


def test_an_account_deleted_while_the_keeper_marks_its_secret_costs_one_more_try(call):
    c = call("ann", "ben", "cy", "dee")
    c.run(c.step("dee", "say", type="tag", n=4, tag=TAG))
    go, mark = c.tmp / "go-deleted", c.step("ann", "say", type="tag", n=4, tag=TAG)
    gone = c.spawn([c.step("dee", "delete")], str(go))
    _until(lambda: Path(str(go) + ".held").exists() or gone.poll() is not None, "the deletion holds")
    keeper = c.spawn([mark])
    _until(lambda: _waiting(c.url, _ROW_WAIT) or keeper.poll() is not None, "the keeper waits for the place")
    assert keeper.poll() is None
    go.write_text("go")
    assert _out(gone) == {}
    # What the route answers by carrying the message once more.
    assert "StaleDataError" in keeper.communicate(timeout=120)[1]
    assert c.row()["confirmed"] is None
    assert c.run(mark)["change"] is None and c.row()["confirmed"] == 4


def test_an_account_deleted_meanwhile_waits_for_the_call_before_it_touches_the_place(call):
    c = call("ann", "ben", "cy")
    with c.engine.connect() as held:
        held.execute(text("SELECT 1 FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": c.conv})
        held.execute(text("SELECT 1 FROM chat_group_calls WHERE id = :c FOR UPDATE"), {"c": c.id})
        gone = c.spawn([c.step("ann", "delete")])
        _until(lambda: _waiting(c.url, _ROW_WAIT) or gone.poll() is not None, "the deletion waits")
        assert gone.poll() is None
        # What a request holding the call does next: with the place locked by the deletion, neither would go on.
        held.execute(text("SET LOCAL lock_timeout = '5s'"))
        held.execute(text("UPDATE chat_group_call_participants SET passed_at = now() WHERE call_id = :c"), {"c": c.id})
        held.commit()
    assert _out(gone) == {}
    told = c.run(c.step("cy", "after"))["change"]
    assert (told["n"], told["left"], told["keeper"], told["next"]) == (4, [kn("ann")], kn("ben"), kn("cy"))
