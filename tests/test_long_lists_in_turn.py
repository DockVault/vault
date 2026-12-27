"""Offline: whose turn it is among long lists, whose client is let go, and that no list is ever shorter than it says
(app/core/long_lists.py). Each test names the change to the code that it notices and the others do not.

  * a client that takes steadily gets the whole list however slow its line is; one that takes nothing, or keeps others
    waiting for hardly anything, is let go, and no more of them than the one who waits needs;
  * what waits for its client is counted as it was written, not as it is stored; who waits for room keeps nothing, and
    who has left does not wait;
  * what cannot be made in the middle breaks the answer off;
  * in every part the session is asked after again, on a session of the database that is not the request's.
"""
import asyncio
import collections
import concurrent.futures
import contextlib
import functools
import gc
import json
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, world  # noqa: E402,F401
from test_long_lists import _lists, _long, _rows, _sent  # noqa: E402
from test_long_lists_whole import _got, _list, _raw, _request, folder, places, signed_in  # noqa: E402,F401

from app.api import api_server as api, chat_router  # noqa: E402
from app.core import database, forms_in_memory as fm, hash_slots, live_session, off_loop  # noqa: E402
from app.core import long_lists as ll, models as m, response_hash_utils as R  # noqa: E402
from app.core.paging import Page  # noqa: E402

pytestmark = pytest.mark.unit
KiB, MiB = 1024, 1024 * 1024


def _body(sent):
    return b"".join(one.get("body", b"") for one in sent)


def _whole(rows, read, account="ada", lists=None):
    return ll.WholeList(account, lambda s: None, lambda s, who: [(key, "", size) for key, size in rows],
                        lambda s, who, keys: read(keys), R.JsonList(), lists=lists, view=ll.its_own)


@pytest.fixture
def no_database(monkeypatch):
    class Session:
        def close(self):
            pass
        rollback = close

        def get_transaction(self):
            return None

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="none"))
    monkeypatch.setattr(database, "SessionLocal", Session)


def _piece(size):
    return {"type": "http.response.body", "body": b"x" * size}


# ---- the numbers -------------------------------------------------------------------------------------------------

def test_the_numbers_are_those_of_the_paper():
    """docs/resource-budgets.md names them. One that is changed is changed there too."""
    assert (ll.SHORT_BYTES, ll.SHORT_ROWS, ll.PART_BYTES, ll.PART_ROWS) == (256 * KiB, 1000, 512 * KiB, 500)
    assert (ll.TOGETHER, ll.ONE_ACCOUNT, ll.OPEN_OF_ONE, ll.MOST_WAITING_OF_ONE) == (16 * MiB, 4 * MiB, 3, 16)
    assert (ll.NOT_SIGNED_IN, ll.MOST_VISITORS_WAITING) == (8 * MiB, 32)
    assert (ll.WAIT_SECONDS, ll.STILL_SECONDS, ll.LARGE_THROUGH_SECONDS) == (20, 60, 60)
    assert (ll.SLOW_BYTES_A_SECOND, ll.SLOW_AFTER_SECONDS, ll.SLOW_WINDOW_SECONDS) == (64 * KiB, 30, 10)
    assert (ll.AT_ONCE_ROWS, ll.PIECE_BYTES, ll.TAKEN_BYTES, ll.LOOKS) == (100, 256 * KiB, 32 * KiB, 4)
    assert ll.HANDED_AT_ONCE == 512 * KiB
    assert ll.LISTED == (MiB, 5, None) and ll.PART_OF_ROWS == (3000 * KiB + 24 * KiB, 5, None)
    assert (ll.ROW_TEXT, ll.ROW_MADE, ll.MAKING_TRIES) == (KiB, 4 * KiB, 3)
    assert (ll.COUNTED_TOGETHER, ll.COUNTED_TOGETHER_FROM, chat_router.PERSON_TEXT) == (2, 512 * MiB, 256)
    assert (ll.READY, ll.ROUND_SECONDS) == (((1024 * MiB, 4), (512 * MiB, 2)), 3)


# ---- nothing is missing, or the answer breaks off ----------------------------------------------------------------

def test_a_part_longer_than_a_piece_comes_whole():
    """(a byte lost at the edge of a piece)"""
    text = "".join(chr(97 + i % 26) for i in range(1_000_000))
    got = run_coroutine(_sent(_long(count=2, size=600_000, read=lambda ids: [{"id": i, "body": text} for i in ids])))
    assert json.loads(_body(got)) == {"notes": [{"id": i, "body": text} for i in (0, 1)]}
    assert max(len(one.get("body", b"")) for one in got) == ll.TAKEN_BYTES


@pytest.mark.parametrize("refusals, whole", ((1, True), (2, True), (3, False)))
def test_no_memory_in_the_middle_is_tried_three_times_and_never_makes_a_shorter_list(refusals, whole):
    """(one try; the part left out in silence)"""
    lists, places = _lists()
    take, left, sent = places.take, [refusals], []

    async def short(*args, **kw):
        if places.taken and left[0]:
            left[0] -= 1
            raise fm.NoRoom()
        return await take(*args, **kw)
    places.take = short

    async def send(message):
        sent.append(message)
    if whole:
        run_coroutine(_sent(_long(lists=lists), send=send))
        assert len(json.loads(_body(sent))["notes"]) == 40
    else:
        with pytest.raises(ConnectionError):
            run_coroutine(_sent(_long(lists=lists), send=send))
        assert sent and all(one.get("more_body", True) for one in sent)


def test_before_the_first_byte_there_is_one_wait_for_memory():
    lists, places = _lists()
    asked_for = []

    async def none(*args, **_kw):
        asked_for.append(args)
        raise fm.NoRoom()
    places.take = none
    with pytest.raises(hash_slots.Busy):
        run_coroutine(_sent(_long(lists=lists)))
    assert len(asked_for) == 1


def test_a_page_of_a_long_list_says_how_many_there_are(world, monkeypatch):
    w = world
    ada = _person(w, "ada")
    for i in range(3):
        _insert(w, "notes", owner_id=ada, title=f"n{i}", body="x", adopted=True, is_favorite=False,
                created_at=datetime(2026, 1, 1), updated_at=datetime(2026, 1, 1))
    for short in (ll.SHORT_ROWS, -1):
        monkeypatch.setattr(ll, "SHORT_ROWS", short)
        with w.factory() as db:
            got = run_coroutine(api.list_notes(request=None, current_user=db.get(m.User, ada), db=db, page=Page(1, 1)))
        assert isinstance(got, ll.LongList) == (short < 0)
        got = json.loads(_body(run_coroutine(_sent(got)))) if short < 0 else got
        assert {k: v for k, v in got.items() if k != "notes"} == {"total": 3, "skip": 1, "limit": 1}


# ---- who may still see it ----------------------------------------------------------------------------------------

def test_the_answer_hands_on_whether_the_session_ended():
    db = SimpleNamespace(close=lambda: None)
    long = ll.answer(db, "notes", _rows(3, ll.SHORT_BYTES), lambda s, ids: [], {}, "ada", ended=lambda: True,
                     view=ll.its_own)
    with pytest.raises(ConnectionError):
        run_coroutine(_sent(long))


def test_a_list_sent_as_it_is_made_ends_where_who_sees_what_of_it_changes(no_database):
    """Busy before its first byte, and broken off after: a part that is sent cannot be taken back."""
    seen, db = ["much"], SimpleNamespace(close=lambda: None)

    def ask(read):
        seen[0] = "much"
        return ll.answer(db, "notes", _rows(3, ll.PART_BYTES), read, {}, "ada", view=lambda session: seen[0])
    whole = run_coroutine(_sent(ask(lambda s, ids: [{"id": i} for i in ids])))
    assert len(json.loads(_body(whole))["notes"]) == 3
    waited = ask(None)
    seen[0] = "little"
    with pytest.raises(hash_slots.Busy):
        run_coroutine(_sent(waited))
    parts = []

    def narrowed(_session, ids):
        parts.append(ids)
        seen[0] = "little"
        return [{"id": i} for i in ids]
    with pytest.raises(ConnectionError):
        run_coroutine(_sent(ask(narrowed)))
    assert len(parts) == 1


@pytest.mark.parametrize("route", ("list_notes", "list_received_notes", "list_note_links"))
def test_a_session_that_ended_while_its_list_waited_gets_no_part_at_all(world, monkeypatch, route):
    """(the token not handed over; asked for the first time after 15 seconds, as a download is)"""
    w = world
    ada, asked_for = _person(w, "ada"), []
    monkeypatch.setattr(live_session, "session_claims", lambda _bearer: {"session_token": "s"})
    monkeypatch.setattr(live_session, "_ask_for_a_download", lambda claims, _stored: asked_for.append(claims))
    monkeypatch.setattr(ll, "SHORT_ROWS", -1)
    page = {} if route == "list_note_links" else {"page": None}
    with w.factory() as db:
        long = run_coroutine(getattr(api, route)(request=_request(), current_user=db.get(m.User, ada), db=db, **page))
    sent = []

    async def send(message):
        sent.append(message)
    with pytest.raises(ConnectionError):
        run_coroutine(_sent(long, send=send))
    assert asked_for == [{"session_token": "s"}] and not sent


def _my_shares(w):
    with w.factory() as db:
        return run_coroutine(_raw(api.list_my_shares)(request=_request(), current_user=db.get(m.User, w.olga), db=db))


def test_my_shares_are_mine_and_the_newest_first(signed_in, monkeypatch):
    """(everybody's shares, or in no order: on the event loop and in parts)"""
    w = signed_in
    w.who = "olga"
    shares = w.md.tables["shares"]
    with w.engine.begin() as c:
        first = dict(c.execute(shares.select()).mappings().one())
    more = {k: v for k, v in first.items() if k != "id"}
    theirs = _insert(w, "shares", **{**more, "creator_id": w.max})
    newer, older = (_insert(w, "shares", **{**more, "created_at": first["created_at"] + timedelta(hours=by)})
                    for by in (1, -1))
    want = [str(one) for one in (newer, first["id"], older)]
    assert [one["id"] for one in _my_shares(w)] == want and str(theirs) not in want
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", -1)
    assert [one["id"] for one in json.loads(_got(_my_shares(w))[2])] == want


def test_the_session_is_asked_after_in_every_part_of_my_shares(signed_in, monkeypatch):
    w = signed_in
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", -1)
    long = _my_shares(w)
    rows = long._rows

    def then_ends(*args):
        w.ended = True
        return rows(*args)
    long._rows = then_ends
    with pytest.raises(HTTPException) as refused:
        _got(long)
    assert refused.value.status_code == 401


def test_a_part_asks_nothing_of_the_requests_own_session(world, monkeypatch):
    """(it is closed, and one used again in a thread takes a connection nobody gives back)"""
    w = world
    ada = _person(w, "ada")
    tag = _insert(w, "note_link_tags", name="Open", is_active=True)
    _insert(w, "note_public_links", owner_id=ada, token_hash=uuid.uuid4().hex, token_len=24, title_snapshot="t",
            body_snapshot="b", created_at=datetime.utcnow(), tag_id=tag)
    monkeypatch.setattr(ll, "SHORT_ROWS", -1)
    with w.factory() as db:
        long = run_coroutine(api.list_note_links(request=None, current_user=db.get(m.User, ada), db=db))

        def used(*_args, **_kw):
            raise AssertionError("the request's own session is used in a part")
        monkeypatch.setattr(db, "query", used)
        assert len(json.loads(_body(run_coroutine(_sent(long))))["links"]) == 1


# ---- slow clients ------------------------------------------------------------------------------------------------

def _after(seconds):
    async def send(_message):
        await asyncio.sleep(seconds)
    return send


def _fast(monkeypatch, **seconds):
    monkeypatch.setattr(ll, "_LOOK_SECONDS", 0.01)
    for name, value in seconds.items():
        monkeypatch.setattr(ll, name, value)


def test_a_slow_line_is_not_one_that_stands_still(monkeypatch):
    """A piece of 256 KiB takes longer than the 60 seconds on a line of 4 KiB a second, and is taken all the same.
    (the time counted for a whole piece; added up over the pieces)"""
    _fast(monkeypatch, STILL_SECONDS=0.2)
    lists, _ = _lists()

    async def go():
        async with lists.going_out("ada", MiB) as out:
            await out.taken(_after(0.1), _piece(ll.PIECE_BYTES))
            for _ in range(3):
                await out.taken(_after(0.1), _piece(1))
    run_coroutine(go())


def test_a_whole_answer_too_loses_a_client_that_stands_still(no_database, monkeypatch):
    _fast(monkeypatch, STILL_SECONDS=0.1)
    lists, _ = _lists()

    async def go():
        with pytest.raises(ConnectionError):
            await asyncio.wait_for(_sent(_whole(_rows(3, 10), dict.fromkeys, lists=lists), send=_after(3600)), 5)
        assert not lists._out
    run_coroutine(go())


def test_a_hold_up_of_the_server_itself_counts_two_seconds_at_most(monkeypatch):
    lists, _ = _lists()
    now = [0.0]

    def clock():
        now[0] += 100.0
        return now[0]
    monkeypatch.setattr(ll, "_clock", clock)
    monkeypatch.setattr(ll, "_LOOK_SECONDS", 0.05)

    async def go():
        out = ll.GoingOut(lists, "ada", MiB)
        await out.taken(_after(0.08), _piece(1))
        assert out._waited <= 2 * ll.COUNTED_AT_ONCE == 4
    run_coroutine(go())


def test_a_client_that_takes_steadily_stays_though_others_wait(monkeypatch):
    """(what it took not counted; nobody given the 30 seconds)"""
    _fast(monkeypatch, SLOW_AFTER_SECONDS=0.1, SLOW_WINDOW_SECONDS=0.05)
    lists, _ = _lists()

    async def go():
        async with lists.going_out("ada", 4 * MiB) as out:
            lists._out += [ll.GoingOut(lists, str(n), 4 * MiB) for n in range(3)]
            lists._line.append(("ben", 4 * MiB, asyncio.Event()))
            for _ in range(8):                             # 20 KiB in 20 ms: a MiB a second, for longer than the 0.1 s
                await out.taken(_after(0.02), _piece(20 * KiB))
            assert not out.is_slow() and out._waited > 0.1
            lists._line.clear()
    run_coroutine(go())


def test_a_message_goes_in_bits_and_only_the_last_says_it_is_the_end(monkeypatch):
    """(the first bits say so too, and the client has a part of the list; none says so at an exact multiple)"""
    lists, _ = _lists()
    out, bit = ll.GoingOut(lists, "ada", 1), ll.TAKEN_BYTES

    async def bits(size, more):
        got = []

        async def send(message):
            got.append((len(message["body"]), message["more_body"]))
        await out.taken(send, {"type": "http.response.body", "body": b"x" * size, "more_body": more})
        return got

    async def go():
        assert await bits(3 * bit, False) == [(bit, True), (bit, True), (bit, False)]
        assert await bits(2 * bit + 1, False) == [(bit, True), (bit, True), (1, False)]
        assert await bits(2 * bit, True) == [(bit, True), (bit, True)]
        assert await bits(0, False) == [(0, False)]
    run_coroutine(go())
    assert out._sent == 7 * bit + 1


def test_a_send_that_fails_is_told_and_one_that_is_given_up_ends(monkeypatch):
    """(a failed one passed over: the next bits go into nothing; a given up one goes on, with its bytes)"""
    lists, _ = _lists()
    out, ended = ll.GoingOut(lists, "ada", 1), []

    async def fails(_message):
        raise OSError("the line is cut")

    async def stands(_message):
        try:
            await asyncio.sleep(3600)
        finally:
            ended.append(True)
    message = {"type": "http.response.body", "body": b"x", "more_body": False}
    with pytest.raises(OSError):
        run_coroutine(out.taken(fails, message))
    assert not out._sent
    _fast(monkeypatch, STILL_SECONDS=0.05)
    with pytest.raises(ConnectionError):
        run_coroutine(out.taken(stands, message))
    assert ended == [True] and not out._sent


def test_a_free_line_is_handed_a_long_answer_in_few_turns_of_the_loop():
    """500 KB are 16 bits. Counted are the turns the loop makes until all of them are sent, and the tasks. (a task and a
    wait for every bit)"""
    lists, _ = _lists()

    async def go():
        loop, turns, on, got = asyncio.get_running_loop(), 0, True, []

        def turn():
            nonlocal turns
            turns += 1
            if on:
                loop.call_soon(turn)

        async def send(message):
            got.append(len(message.get("body", b"")))
        made = []

        def factory(loop, coro, **kw):
            made.append(coro)
            return asyncio.Task(coro, loop=loop, **kw)
        loop.set_task_factory(factory)
        out = ll.GoingOut(lists, "ada", MiB)
        turn()
        for size in (ll.PIECE_BYTES, 500_000 - ll.PIECE_BYTES):
            await out.taken(send, _piece(size))
        on = False
        assert sum(got) == out._sent == 500_000 and len(got) == 16 and max(got) == ll.TAKEN_BYTES
        assert len(made) == 2 and turns <= 8, (len(made), turns)
    run_coroutine(go())


def test_a_long_message_on_a_free_line_lets_the_others_in_between():
    """(all of it in one turn of the loop)"""
    lists, _ = _lists()

    async def go():
        got, seen = [], []

        async def send(message):
            got.append(len(message["body"]))

        async def other():
            while sum(got) < 4 * MiB:
                seen.append(sum(got))
                await asyncio.sleep(0)
        beside = asyncio.ensure_future(other())
        await ll.GoingOut(lists, "ada", MiB).taken(send, _piece(4 * MiB))
        await beside
        assert max(b - a for a, b in zip(seen, seen[1:])) <= ll.HANDED_AT_ONCE == 512 * KiB
    run_coroutine(go())


def test_a_line_that_takes_a_bit_a_minute_stays_and_one_that_stops_is_let_go(monkeypatch):
    """Bits of 32 KiB, one every 59 seconds, about 0.5 KB a second: all of them come. Then nothing for 60 seconds. In
    the test's time a second is a thousandth. (the seconds added up over the bits; a bit taken not seen)"""
    _fast(monkeypatch, STILL_SECONDS=0.3)
    lists, _ = _lists()
    out, got = ll.GoingOut(lists, "ada", 1), []

    async def send(message):
        if len(got) == 6:
            await asyncio.sleep(3600)
        await asyncio.sleep(0.2)
        got.append(len(message["body"]))

    async def go():
        with pytest.raises(ll.TooSlow):
            await out.taken(send, _piece(10 * ll.TAKEN_BYTES))
        assert out._sent == sum(got) == 6 * ll.TAKEN_BYTES and 1.4 <= out._waited <= 2.5
    run_coroutine(go())


@pytest.mark.parametrize("how", ("the client is gone", "given up", "both at once", "does not hear it"))
def test_nothing_is_sent_after_the_end_and_no_failure_is_left_lying(how, caplog):
    """The answer ends in the middle: its line is cut, or whoever waits for it is ended. (the bits that are left go on;
    a failure nobody looked at, which stands in the log once the task is thrown away)"""
    lists, _ = _lists()

    async def go():
        got, ending = [], asyncio.Event()

        async def send(message):
            got.append(len(message["body"]))
            if len(got) == 3:
                ending.set()
                if how == "given up":
                    await asyncio.sleep(3600)
                if how == "does not hear it":                  # the send ends well though it was told to stop
                    with contextlib.suppress(asyncio.CancelledError):
                        await asyncio.sleep(3600)
                    return
                raise OSError("the line is cut")
        going = asyncio.ensure_future(ll.GoingOut(lists, "ada", 1).taken(send, _piece(10 * ll.TAKEN_BYTES)))
        await ending.wait()
        if how != "the client is gone":
            going.cancel()
        with pytest.raises(OSError if how == "the client is gone" else (asyncio.CancelledError, OSError)):
            await going
        await asyncio.sleep(0.05)
        assert len(got) == 3
    told = []

    async def heard():
        asyncio.get_running_loop().set_exception_handler(lambda _loop, context: told.append(context["message"]))
        await go()
        gc.collect()
        await asyncio.sleep(0)
    run_coroutine(heard())
    gc.collect()
    assert told == [] and "never retrieved" not in caplog.text


def test_the_pace_is_that_of_the_last_seconds():
    """Who was quick for long and hardly takes anything now is slow, and the other way round. (the pace over all of
    it; nothing ever marked)"""
    lists, _ = _lists()

    def after(*stretches):
        out = ll.GoingOut(lists, "ada", 1)
        for seconds, rate in stretches:
            for _ in range(seconds):
                out._waited += 1
                out._sent += rate
                out._mark()
        assert len(out._marks) <= ll.SLOW_WINDOW_SECONDS + 2
        return out
    quick, slow, window = 100 * ll.SLOW_BYTES_A_SECOND, 1000, int(ll.SLOW_WINDOW_SECONDS)
    was_quick, was_slow = after((60, quick), (window + 1, slow)), after((60, slow), (window + 1, quick))
    assert was_quick.is_slow() and was_quick.pace() == pytest.approx(slow, rel=0.2)
    assert not was_slow.is_slow() and was_slow.pace() == pytest.approx(quick, rel=0.2)


def _slow(lists, account, size, rate):
    """An answer whose client takes ``rate`` bytes a second, for longer than the 30 seconds."""
    out = ll.GoingOut(lists, account, size)
    out._waited, out._sent = 40.0, 40 * rate
    return out


def test_who_gives_way_and_for_whom():
    lists, _ = _lists()
    out, w, x, y = (_slow(lists, who, 4 * MiB, 1) for who in ("ada", "w", "x", "y"))
    fast = [ll.GoingOut(lists, who, 4 * MiB) for who in ("w", "x", "y")]
    lists._out = [out, *fast]
    for waits, so in ((("ben", MiB), True), (("ada", MiB), False), (("w", MiB), False)):
        lists._line = [(*waits, None)]                     # ada's own next one, or w's who has 4 MiB, waits for itself
        assert out._gives_way() is so, waits
    lists._line = [("ben", MiB, None)]
    lists._out = [out]
    assert not out._gives_way(), "there is room"
    lists._out = [out, *fast, ll.GoingOut(lists, "z", 4 * MiB)]
    assert not out._gives_way(), "there would be none without it either"
    small = _slow(lists, "ada", MiB, 1)
    lists._out, lists._line = [small, *fast, ll.GoingOut(lists, "z", 4 * MiB)], [("ada", MiB, None)]
    assert not small._gives_way(), "nobody's own list for their next one"
    lists._line = [("ben", MiB, None)]
    lists._out = [w, x, y, out]
    assert sum(one._gives_way() for one in lists._out) == 1, "one is enough"


def test_several_that_stand_in_the_way_together_go_the_slowest_first_and_no_more_than_it_takes():
    """Where no one of them makes enough room, several do. (one alone looked at: none goes, and the others wait)"""
    lists, _ = _lists()
    small = [_slow(lists, f"p{n}", MiB, rate=1000 * (16 - n)) for n in range(16)]
    lists._out, lists._line = list(small), [("ben", 9 * MiB, None)]
    go = [one for one in small if one._gives_way()]
    assert go == small[-4:], "4 MiB is what a large one is counted as"
    large = _slow(lists, "large", 9 * MiB, rate=50_000)
    lists._out = small[-12:] + [large]
    assert [one for one in lists._out if one._gives_way()] == [large], "the small ones would not do, it does alone"


# ---- turns -------------------------------------------------------------------------------------------------------

def test_what_grows_in_the_writing_waits_for_the_room_it_takes_and_keeps_nothing_meanwhile():
    """Some characters are one byte in a text and six in the answer. (more held than the 16 MiB)"""
    lists, _ = _lists()
    text, made, most = "\x01" * (300 * KiB), [], [0]

    def read(ids):
        made.append(ids)
        return [{"id": i, "body": text} for i in ids]

    async def send(_message):
        most[0] = max(most[0], sum(one.size for one in lists._out))
        await asyncio.sleep(0)

    async def go():
        await asyncio.gather(*(_sent(_long(count=3, size=600 * KiB, lists=lists, account=str(n), read=read), send=send)
                               for n in range(20)))
    run_coroutine(go())
    assert 10 * MiB < most[0] <= ll.TOGETHER
    assert len(made) == 20 * (3 + 1), "the first part is made again, and then the room is asked for as it is"


def test_who_waits_for_room_keeps_no_rows(no_database):
    """(the rows asked for before there is room, and kept)"""
    lists, _ = _lists()
    alive, most = [0], [0]

    class Rows(list):
        def __init__(self, *args):
            super().__init__(*args)
            alive[0] += 1
            most[0] = max(most[0], alive[0])

        def __del__(self):
            alive[0] -= 1

    async def go():
        lists._out = [ll.GoingOut(lists, "ada", 1) for _ in range(3)]
        long = [ll.WholeList("ada", lambda s: None, lambda s, who: Rows([(1, "", 1)]), lambda s, who, keys: {1: 1},
                             R.JsonList(), lists=lists, view=ll.its_own) for _ in range(5)]
        waiting = [asyncio.ensure_future(_sent(one)) for one in long]
        while len(lists._line) < 5:
            await asyncio.sleep(0.01)
        assert most[0] == 1 and not alive[0]
        lists._out.clear()
        for got in await asyncio.gather(*waiting):
            assert _body(got) == b"[1]"
    run_coroutine(go())
    assert not alive[0] and not lists._out and not lists._makers


def test_a_whole_list_counts_what_is_written_and_a_row_made_again_once(no_database):
    """(only what the rows were said to take; what was made of an older version counted on)"""
    lists, _ = _lists()
    held, text = [], "x" * 4000

    def read(keys):
        held.append(lists._out[0].size)
        return {key: {"id": key, "text": text} for key in keys}
    run_coroutine(_sent(_whole([(n, 0) for n in range(ll.PART_ROWS * 3)], read, lists=lists)))
    assert held[0] == ll.PART_ROWS * 3 * ll.ROW_TEXT and held[1] > ll.PART_ROWS * len(text)
    assert held[2] > 2 * ll.PART_ROWS * len(text)
    again = _whole([], lambda keys: {key: {"id": key, "text": text} for key in keys}, lists=lists)
    again._make(None, None, [(1, "a")])
    once = again._bytes
    again._make(None, None, [(1, "b")])
    assert again._bytes == once > len(text)


@pytest.mark.parametrize("kind", ("in parts", "whole"))
def test_who_has_left_waits_no_longer(no_database, kind):
    lists, _ = _lists()

    async def left():
        return {"type": "http.disconnect"}

    async def go():
        lists._out = [ll.GoingOut(lists, "ada", 1) for _ in range(3)]
        long = _long(lists=lists) if kind == "in parts" else _whole(_rows(3, 10), dict.fromkeys, lists=lists)
        got = await asyncio.wait_for(_sent(long, receive=left), 5)
        assert [one.get("status") for one in got] == [499, None] and not lists._line and len(lists._out) == 3
    run_coroutine(go())


@pytest.mark.parametrize("kind", ("in parts", "whole"))
def test_nothing_is_made_for_who_left_before_the_turn_came(no_database, monkeypatch, kind):
    """(a part made for nobody while others wait for theirs)"""
    monkeypatch.setattr(ll, "COUNTED_TOGETHER", 1)
    lists, places = _lists()
    made = []

    def read(keys):
        made.append(keys)
        return [] if kind == "in parts" else {}
    first = _whole(_rows(3, 10), read, lists=lists)
    monkeypatch.setattr(first, "_rows", lambda s, who: made.append("rows") or [])

    async def go():
        left = asyncio.Event()

        async def receive():
            await left.wait()
            return {"type": "http.disconnect"}
        async with lists._making, lists._counting:
            asked = asyncio.ensure_future(_sent(_long(lists=lists, read=read) if kind == "in parts" else first,
                                                receive=receive))
            await asyncio.sleep(0.02)
            left.set()
            await asyncio.sleep(0.02)
        got = await asyncio.wait_for(asked, 5)
        assert [one.get("status") for one in got] == [499, None]
        assert not made and not places.taken and not lists._out and not lists._makers
    run_coroutine(go())


def test_the_pieces_end_when_the_client_leaves():
    async def go():
        left, sent, made = asyncio.Event(), [], []

        async def receive():
            await left.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)
            left.set()
            await asyncio.sleep(0)

        def read(ids):
            made.append(ids)
            return [{"id": i, "body": "x" * 1_000_000} for i in ids]
        await _sent(_long(count=3, size=1_100_000, read=read), receive=receive, send=send)
        assert len(made) == 1 and sum(len(one.get("body", b"")) for one in sent) <= ll.PIECE_BYTES
    run_coroutine(go())


def test_the_room_is_asked_for_by_the_longest_part():
    async def go():
        lists, _ = _lists()
        lists._out, sent = [ll.GoingOut(lists, "ben", 5 * MiB)], []

        async def send(message):
            sent.append(message)
        long = ll.LongList("notes", [(1, 10), (2, 5 * MiB)], lambda ids: [{"id": i} for i in ids], {}, "ada", lists)
        asked = asyncio.ensure_future(_sent(long, send=send))
        await asyncio.sleep(0.1)
        assert not sent, "one of more than 4 MiB at a time"
        lists._out.clear()
        await asked
        assert sent
    run_coroutine(go())


def test_who_has_none_on_its_way_goes_before_who_has_one():
    async def go():
        lists, _ = _lists()
        lists._served.update(ben=9, ada=1)
        lists._out = [ll.GoingOut(lists, "ada", 1), *(ll.GoingOut(lists, str(n), 4 * MiB) for n in range(4))]
        order = []

        async def one(account):
            async with lists.going_out(account, 1):
                order.append(account)
        waiting = [asyncio.ensure_future(one(who)) for who in ("ada", "ben")]
        await asyncio.sleep(0.01)
        assert not order
        lists._out[1].holds(MiB)
        await asyncio.gather(*waiting)
        assert order == ["ben", "ada"]
    run_coroutine(go())


def test_one_account_waits_with_sixteen_and_is_busy_after():
    async def go():
        lists, _ = _lists()
        lists._out = [ll.GoingOut(lists, "ada", 1) for _ in range(3)]
        waiting = [asyncio.ensure_future(_sent(_long(lists=lists))) for _ in range(16)]
        await asyncio.sleep(0.01)
        with pytest.raises(hash_slots.Busy):
            await asyncio.wait_for(_sent(_long(lists=lists)), 1)
        lists._out.clear()
        await asyncio.gather(*waiting)
    run_coroutine(go())


def test_the_wait_for_room_ends_after_its_time(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(ll, "_clock", lambda: now[0])

    async def go():
        lists, _ = _lists()
        lists._out = [ll.GoingOut(lists, "ada", 1) for _ in range(3)]
        waits = asyncio.ensure_future(_sent(_long(lists=lists)))
        now[0] = 19.9
        await asyncio.sleep(0.3)
        assert not waits.done()
        now[0] = 40.0
        with pytest.raises(hash_slots.Busy):
            await asyncio.wait_for(waits, 1)
    run_coroutine(go())


def test_who_waits_for_the_turn_to_make_a_part_keeps_no_place_in_memory():
    """(the place taken first: a note or a file that comes in waits for lists that only wait themselves)"""
    lists, places = _lists()
    most = [0]

    def read(ids):
        most[0] = max(most[0], places.held)
        time.sleep(0.002)
        return [{"id": i} for i in ids]

    async def go():
        await asyncio.gather(*(_sent(_long(lists=lists, account=str(n), read=read)) for n in range(10)))
    run_coroutine(go())
    assert most[0] == 1 and not places.held and not lists._makers


@pytest.mark.parametrize("limit, ready, many", (
    (336 * MiB, 1, 1), (512 * MiB - 1, 1, 1), (512 * MiB, 2, 2), (1024 * MiB - 1, 2, 2), (1024 * MiB, 4, 2),
    (4096 * MiB, 4, 2), (None, 4, 2)))
def test_one_part_is_made_at_a_time_and_a_list_is_counted_meanwhile(no_database, monkeypatch, limit, ready, many):
    """In every vault, however large; as many as its memory is for stand ready, one of an account, each with its place.
    (several made at once: their threads keep the event loop from everybody else; counted in the line of the parts:
    somebody whose list is short waits for all the long ones to have it counted; one account takes all the turns)"""
    with monkeypatch.context() as at_the_start:
        at_the_start.setattr(hash_slots, "turns", lambda: SimpleNamespace(limit=limit))
        places = _lists()[1]
        lists = ll.Lists(lambda: places)
    now, most, order, lock = collections.Counter(), collections.Counter(), [], threading.Lock()

    def works(what, who, *_session):
        with lock:
            now[what] += 1
            most[what] = max(most[what], now[what])
            most["held"] = max(most["held"], places.held)
            order.append(who)
        time.sleep(0.02)
        with lock:
            now[what] -= 1
        return 7

    def counted(who):
        one = _whole(_rows(1, 1), dict.fromkeys, account=who, lists=lists)
        one._size = functools.partial(works, "counted", who)
        return one._how_much(None)

    async def go():
        await asyncio.gather(*(lists.made(functools.partial(works, "made", who), who, 1)
                               for who in ["ada"] * 5 + [f"person {n}" for n in range(12)]))
        assert most["made"] == 1 and most["held"] == ready and len(order) == 17
        assert order.index("person 1") < [at for at, who in enumerate(order) if who == "ada"][1]
        async with contextlib.AsyncExitStack() as all_of_them:
            for _ in range(ready):
                await all_of_them.enter_async_context(lists._making)
            assert await asyncio.wait_for(asyncio.gather(*(counted(str(n)) for n in range(8))), 5) == [7] * 8
            assert most["counted"] == many
            most.clear()
            await asyncio.wait_for(asyncio.gather(*(counted("ada") for _ in range(4))), 5)
            assert most["counted"] == 1, "one of an account"
    run_coroutine(go())
    assert not places.held and not lists._makers and not lists._counting.locked() and not lists._at_work.locked()


async def _until(there, seconds=10):
    """Wait for ``there()``, no longer than ``seconds``."""
    end = time.monotonic() + seconds
    while not there():
        assert time.monotonic() < end, "it did not come"
        await asyncio.sleep(0.005)


@pytest.mark.parametrize("comes_round", (True, False))
def test_the_next_part_waits_for_the_event_loop_to_come_round(monkeypatch, comes_round):
    """Once, and what waited for the loop when the last part ended has had its turn by then; where the loop does not
    come round, no longer than its time. (no wait for the loop: with a list always ready the making never pauses, and a
    sign-in waits for the interpreter at each of its steps; a wait without an end: one step that holds the loop for long
    ends the making of lists for good)"""
    monkeypatch.setattr(ll, "ROUND_SECONDS", 30 if comes_round else 0.1)
    lists, places = _lists(ready=2)
    begun, order, first_began, first_ends = [], [], threading.Event(), threading.Event()

    def first():
        first_began.set()
        assert first_ends.wait(10)

    async def go():
        one = asyncio.ensure_future(lists.made(first, "ada", 1))
        await _until(first_began.is_set)             # each waits in a thread of its own: which came first is not said
        two = asyncio.ensure_future(lists.made(lambda: begun.append(time.monotonic()), "ben", 1))
        await _until(lambda: places.held == 2)
        asyncio.get_running_loop().call_soon(lambda: order.append(len(begun)))
        first_ends.set()
        held = time.monotonic()
        while time.monotonic() < held + (0.4 if comes_round else 10) and not begun:
            time.sleep(0.01)                     # the loop is held, as by a long step
        assert bool(begun) != comes_round
        await asyncio.wait_for(asyncio.gather(one, two), 5)
        assert order == [0 if comes_round else 1]
    run_coroutine(go())
    assert len(begun) == 1 and not places.held and not lists._at_work.locked()


@pytest.mark.parametrize("what", ("fails", "its client leaves", "its request is given up"))
def test_a_part_that_waits_in_its_thread_has_opened_nothing_and_lets_the_next_go(monkeypatch, what):
    """(the session opened before the wait: a connection held by each that waits, and a moment that began too early;
    made for nobody; a lock that is not given back: no list is made any more until the vault is started again)"""
    monkeypatch.setattr(ll, "ROUND_SECONDS", 30)         # so that who is not told of the loop's round is seen to wait
    lists, places = _lists(ready=2)
    opened, go_on = [], threading.Event()

    class Session:
        def __init__(self):
            opened.append(threading.current_thread())

        def close(self):
            pass
    monkeypatch.setattr(database, "SessionLocal", Session)

    def first(_session):
        assert go_on.wait(10)
        if what == "fails":
            raise ValueError("no such part")
        return 1

    async def go():
        gone = asyncio.get_running_loop().create_future()
        on_its_own = [functools.partial(ll._on_its_own_session, work) for work in (first, lambda s: 2, lambda s: 3)]
        one = asyncio.ensure_future(lists.made(on_its_own[0], "ada", 1))
        await _until(lambda: opened)
        two = asyncio.ensure_future(lists.made(on_its_own[1], "ben", 1, gone=gone))
        await _until(lambda: places.held == 2)
        await asyncio.sleep(0.05)
        assert len(opened) == 1, "who waits holds no session"
        if what == "its client leaves":
            gone.set_result(None)
        elif what == "its request is given up":
            two.cancel()
        go_on.set()
        ended = await asyncio.wait_for(asyncio.gather(one, two, return_exceptions=True), 5)
        assert await asyncio.wait_for(lists.made(on_its_own[2], "cy", 1), 2) == 3
        return ended
    one, two = run_coroutine(go())
    assert isinstance(one, ValueError) if what == "fails" else one == 1
    assert two == 2 if what == "fails" else isinstance(
        two, ll._Gone if what == "its client leaves" else asyncio.CancelledError)
    assert len(opened) == (2 if what == "its client leaves" else 3), "nothing is read for who has left"
    assert not places.held and not lists._makers and not lists._at_work.locked()


def test_who_stands_ready_waits_for_the_part_that_is_made_as_long_as_for_a_turn(monkeypatch):
    """(without an end: whoever waits in the line is told "busy" in time, and those that stand ready are not)"""
    monkeypatch.setattr(ll, "WAIT_SECONDS", 0.2)
    monkeypatch.setattr(ll, "ROUND_SECONDS", 30)
    lists, places = _lists(ready=3)
    begun, go_on = threading.Event(), threading.Event()

    def takes_long():
        begun.set()
        assert go_on.wait(10)
        return 1

    async def go():
        one = asyncio.ensure_future(lists.made(takes_long, "ada", 1))
        await _until(begun.is_set)
        others = asyncio.gather(*(lists.made(lambda: 2, who, 1) for who in ("ben", "cy")), return_exceptions=True)
        told = await asyncio.wait_for(others, 5)
        assert [type(each) for each in told] == [hash_slots.Busy] * 2
        assert places.held == 1 and lists._at_work.locked(), "the one that is made goes on"
        go_on.set()
        assert await one == 1
        assert await asyncio.wait_for(lists.made(lambda: 3, "ben", 1), 5) == 3
    run_coroutine(go())
    assert not places.held and not lists._makers and not lists._at_work.locked()


def test_the_round_of_the_loop_is_one_since_the_last_part_was_made(monkeypatch):
    """Also after a wait for it that ran out. (what the loop is told late of the part before is taken for a round since
    this one: the next is begun at once, while others wait for the loop)"""
    monkeypatch.setattr(ll, "ROUND_SECONDS", 0.2)
    lists, told = _lists()[0], []
    loop = SimpleNamespace(call_soon_threadsafe=told.append)           # it comes round where the test says so
    assert lists._after_the_other(lambda: 1, None, loop) == 1
    began = time.monotonic()
    assert lists._after_the_other(lambda: told.pop(0)() or 2, None, loop) == 2         # the round of the first, late
    assert lists._after_the_other(lambda: 3, None, loop) == 3
    assert time.monotonic() - began > 0.35, "each of the two waited for its own"
    assert len(told) == 2 and not lists._at_work.locked()


def test_of_those_that_stand_ready_one_is_made_in_a_round_of_the_loop(monkeypatch):
    """(all of them wait for the same round: they are made one after the other, and nobody else comes in between)"""
    monkeypatch.setattr(ll, "ROUND_SECONDS", 30)
    lists, told, begun = _lists()[0], [], []
    loop = SimpleNamespace(call_soon_threadsafe=told.append)
    ready = [threading.Thread(target=lists._after_the_other, args=(lambda: begun.append(1), None, loop), daemon=True)
             for _ in range(3)]
    for one in ready:
        one.start()
    for many in (1, 2, 3):                       # the first needs no round, each of the others one
        end = time.monotonic() + 10
        while not told and time.monotonic() < end:
            time.sleep(0.005)
        time.sleep(0.05)
        assert len(begun) == many and len(told) == 1
        told.pop()()
    for one in ready:
        one.join(10)
    assert not lists._at_work.locked()


def test_nothing_is_made_for_who_left_while_the_loop_came_round(monkeypatch):
    """The loop learns in that round who has left. (looked for before the wait: made for nobody)"""
    monkeypatch.setattr(ll, "ROUND_SECONDS", 30)
    lists, told, made, gone = _lists()[0], [], [], concurrent.futures.Future()
    loop = SimpleNamespace(call_soon_threadsafe=told.append)
    assert lists._after_the_other(lambda: 1, None, loop) == 1
    comes_round = threading.Timer(0.1, lambda: (gone.set_result(None), told.pop()()))
    comes_round.start()
    with pytest.raises(ll._Gone):
        lists._after_the_other(lambda: made.append(1), gone, loop)
    comes_round.join()
    assert not made and not lists._at_work.locked()


def test_the_lists_leave_threads_and_connections_for_the_others(monkeypatch):
    """With all their turns taken, by lists that wait in their threads. (as many as there are of those kept beside the
    transfers for everything else: then a sign-in, an upload's end or the check of the vault's health is told "busy")"""
    lists, places = _lists(ready=ll.READY[0][1])
    now, most, lock, go_on = [0], [0], threading.Lock(), threading.Event()

    def holds():
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        assert go_on.wait(10)
        with lock:
            now[0] -= 1

    async def go():
        asked = [asyncio.ensure_future(lists.made(holds, f"{counts} {n}", 1, counts=counts))
                 for counts in (True, False) for n in range(10)]
        await _until(lambda: places.held == 6 and now[0] == 3)
        assert await asyncio.wait_for(asyncio.gather(*(off_loop.run_to_end(lambda: 7) for _ in range(20))), 5)
        go_on.set()
        await asyncio.gather(*asked)
    run_coroutine(go())
    assert most[0] == 1 + ll.COUNTED_TOGETHER <= database.LOOP_RESERVE // 2
    assert ll.READY[0][1] + ll.COUNTED_TOGETHER < off_loop.HEADROOM and not places.held


@pytest.mark.parametrize("line", ("_making", "_counting"))
def test_the_wait_for_a_turn_ends_after_its_time(no_database, monkeypatch, line):
    """(a count that waits without an end: its request, and the account's own turn, are held as long)"""
    monkeypatch.setattr(ll, "COUNTED_TOGETHER", 1)
    monkeypatch.setattr(ll, "WAIT_SECONDS", 0.05)
    lists, _ = _lists()

    async def go():
        async with getattr(lists, line):
            with pytest.raises(hash_slots.Busy):
                await asyncio.wait_for(lists.made(lambda: 7, "ada", 1, counts=line == "_counting"), 5)
        assert await lists.made(lambda: 7, "ada", 1, counts=line == "_counting") == 7
    run_coroutine(go())
    assert not lists._makers


def test_a_turn_is_free_again_whatever_became_of_the_part():
    """(a turn lost with each that fails: after a few nobody has a list any more)"""
    lists, places = _lists()

    def fails():
        raise ValueError("no such part")

    async def go():
        for n in range(5):
            with pytest.raises(ValueError):
                await lists.made(fails, str(n), 1)
        again = asyncio.gather(*(lists.made(lambda: 7, str(n), 1) for n in range(5)))
        assert await asyncio.wait_for(again, 5) == [7] * 5
    run_coroutine(go())
    assert not places.held and not lists._makers


def test_one_account_with_many_lists_stands_in_the_line_for_making_once(monkeypatch):
    """(first come, first served)"""
    lists, _ = _lists()
    order = []

    async def go():
        async with lists._making:
            asked = [asyncio.ensure_future(lists.made(lambda who=who: order.append(who), who, 1))
                     for who in ["ada"] * 6 + ["ben", "cy"]]
            await asyncio.sleep(0.01)
        await asyncio.gather(*asked)
        assert order[:3] == ["ada", "ben", "cy"] and len(order) == 8 and not lists._makers
        monkeypatch.setattr(ll, "WAIT_SECONDS", 0.05)
        async with lists._making:
            with pytest.raises(hash_slots.Busy):
                await lists.made(lambda: None, "ada", 1)
        assert await lists.made(lambda: 7, "ada", 1) == 7
        monkeypatch.setattr(ll, "WAIT_SECONDS", 20)
        async with lists._making:
            asked = [asyncio.ensure_future(lists.made(lambda: None, "ada", 1)) for _ in range(17)]
            await asyncio.sleep(0.01)
            with pytest.raises(hash_slots.Busy):
                await asyncio.wait_for(lists.made(lambda: None, "ada", 1), 1)
        await asyncio.gather(*asked)
    run_coroutine(go())


# ---- through the whole application -------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ("in parts", "whole"))
def test_busy_while_the_answer_is_made_reaches_the_client_as_busy(no_database, monkeypatch, kind):
    """The refusal comes when the route has long returned, out of its answer."""
    from _lists_world import _asgi

    async def full(*_args):
        raise hash_slots.Busy("no room was free for one more long answer")
    monkeypatch.setattr(ll.Lists, "_room", full)

    async def route():
        return _long() if kind == "in parts" else _whole(_rows(1, 1), dict.fromkeys, lists=_lists()[0])
    api.app.add_api_route("/a-long-list", route, methods=["GET"])
    mine = api.app.router.routes.pop()
    api.app.router.routes.insert(0, mine)
    try:
        status, headers, body = _asgi("GET", "/a-long-list")
    finally:
        api.app.router.routes.remove(mine)
    assert status == 503 and int(headers["retry-after"]) > 0 and json.loads(body)["reason"] == "busy"
