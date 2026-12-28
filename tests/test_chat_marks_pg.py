"""How far somebody has read a chat, moved from two of their pages in the same moment, on a real PostgreSQL in a
throwaway container (docker; app/core/chat.py read_up_to, clear_for_me and post). One page looks at the mark, then the
other moves it, saved or not yet saved, and then the first one writes. The mark, and where the chat was cleared, only
go forward: each used to be written as it was read, so it went back by the other page's step.

tests/test_chat_core.py has the marks of one page at a time, offline.
"""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import threading
import time

import pytest
from sqlalchemy import event, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _db, _direct, _me, _say, _status, room  # noqa: E402,F401
from test_chat_references_pg import _one, server, world  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def talk(room):
    """bob wrote three messages to ada, who read the first."""
    w = room
    w.cid, _ = _direct(w, w.bob, w.ada)
    for n in range(3):
        _say(w, w.bob, w.cid, f"message {n}")
    with _db(w) as db:
        w.first = _one(w, "SELECT min(seq) FROM chat_messages WHERE kind = 'text'")
        chat.read_up_to(db, _me(db, w.ada), w.cid, w.first)
    return w


def _marks(w):
    with _db(w) as db:
        row = db.query(m.ChatMember).filter_by(conversation_id=w.cid, user_id=w.ada).one()
        return row.last_read_seq - w.first, row.cleared_seq - w.first


def _reads(w, upto):
    def step(db):
        seq, moved = chat.read_up_to(db, _me(db, w.ada), w.cid, w.first + upto)
        return seq - w.first, moved
    return step


def _writes(w):
    return lambda db: chat.post(db, _me(db, w.ada), w.cid, "an answer").message.seq - w.first


def _clears(w, upto=None):
    return lambda db: chat.clear_for_me(db, _me(db, w.ada), w.cid, None if upto is None else w.first + upto)


def _meanwhile(w, monkeypatch, slow, quick, *, saved):
    """``slow`` as one page asks it, and ``quick`` as the other does, from when the slow one has looked at the mark
    until it writes. Not ``saved``: the quick one has written and not saved by then, and saves once the slow one waits
    for it. What each gave."""
    looked, out, real = [], {}, chat.membership
    wrote, go = threading.Event(), threading.Event()

    def look(db, *a, **k):
        found = real(db, *a, **k)
        if threading.current_thread() is threading.main_thread() and not looked:
            looked.append(1)
            other.start()
            if saved:
                go.set()
                other.join(60)
            else:
                assert wrote.wait(60)
                late.start()
        return found

    def held(_conn, _cursor, statement, _parameters, _context, _many):
        if threading.current_thread() is other and statement.startswith("UPDATE chat_members") and not wrote.is_set():
            wrote.set()
            assert go.wait(60), "never told to go on"

    def the_quick_one():
        with _db(w) as db:
            out["quick"] = quick(db)

    def lets_go():
        for _ in range(3000):
            if _one(w, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"):
                out["waited"] = True
                break
            time.sleep(0.01)
        go.set()
    other, late = threading.Thread(target=the_quick_one, daemon=True), threading.Thread(target=lets_go, daemon=True)
    monkeypatch.setattr(chat, "membership", look)
    event.listen(w.engine, "after_cursor_execute", held)
    try:
        with _db(w) as db:
            out["slow"] = slow(db)
        other.join(60)
        assert not other.is_alive() and (saved or out["waited"])
    finally:
        event.remove(w.engine, "after_cursor_execute", held)
        monkeypatch.setattr(chat, "membership", real)
    return out["slow"], out["quick"]


@pytest.mark.parametrize("saved", (True, False), ids=("saved", "not saved yet"))
def test_a_page_that_reads_sets_nothing_back_that_the_other_wrote(talk, monkeypatch, saved):
    """The mark of a message of one's own stands; the read that came late moved nothing, so nobody is told of it.
    Mutation: the mark written as it was read: caught (one back, and told)."""
    assert _meanwhile(talk, monkeypatch, _reads(talk, 2), _writes(talk), saved=saved) == ((3, False), 3)
    assert _marks(talk)[0] == 3


@pytest.mark.parametrize("saved", (True, False), ids=("saved", "not saved yet"))
def test_of_two_reads_the_further_one_stands(talk, monkeypatch, saved):
    assert _meanwhile(talk, monkeypatch, _reads(talk, 1), _reads(talk, 2), saved=saved) == ((2, False), (2, True))
    assert _marks(talk)[0] == 2


@pytest.mark.parametrize("saved", (True, False), ids=("saved", "not saved yet"))
def test_a_read_that_is_further_than_the_other_ones_moves_it(talk, monkeypatch, saved):
    assert _meanwhile(talk, monkeypatch, _reads(talk, 2), _reads(talk, 1), saved=saved) == ((2, True), (1, True))
    assert _marks(talk)[0] == 2


@pytest.mark.parametrize("saved", (True, False), ids=("saved", "not saved yet"))
def test_a_chat_that_is_cleared_keeps_what_the_other_page_read_and_cleared(talk, monkeypatch, saved):
    """Cleared up to an earlier message than the other page did: what was hidden stays hidden, what was read stays read.
    Mutation: either mark written as it was read: caught."""
    _meanwhile(talk, monkeypatch, _clears(talk, 1), _writes(talk), saved=saved)
    assert _marks(talk) == (3, 1)
    _meanwhile(talk, monkeypatch, _clears(talk, 2), _clears(talk), saved=saved)
    assert _marks(talk) == (3, 3)


def test_a_chat_cleared_as_one_is_taken_out_of_it_is_refused(talk, monkeypatch):
    def taken_out(db):
        db.execute(text("DELETE FROM chat_members WHERE user_id = :ada"), {"ada": talk.ada})
        db.commit()
    with _db(talk) as db:
        me = _me(db, talk.ada)
        real, done = chat.membership, []

        def look(*a, **k):
            found = real(*a, **k)
            if not done:
                done.append(1)
                with _db(talk) as other:
                    taken_out(other)
            return found
        monkeypatch.setattr(chat, "membership", look)
        assert _status(chat.clear_for_me, db, me, talk.cid)[0] == 404
