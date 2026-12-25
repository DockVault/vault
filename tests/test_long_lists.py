"""Offline: a list of long texts goes out in parts (app/core/long_lists.py). The routes that use it are driven on a
PostgreSQL in test_note_encryption.py.
"""
import asyncio
import inspect
import json
import re

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
set_bare_api_env()
from app.api import api_server as api  # noqa: E402
from app.core import forms_in_memory as fm  # noqa: E402
from app.core import hash_slots  # noqa: E402
from app.core import long_lists as ll  # noqa: E402

pytestmark = pytest.mark.unit

KiB = 1024


class _Places:
    """Places in memory: how many are held, and none given where ``none``."""

    def __init__(self, none=False):
        self.none, self.held, self.taken = none, 0, []

    async def take(self, body, account="", kind=None, declared=True):
        if self.none:
            raise fm.NoRoom()
        self.held += 1
        self.taken.append((body, account, kind))
        return self

    def whole(self):
        pass

    def let_go(self):
        self.held -= 1


def _lists(ready=1, **kw):
    """Lists of a test's own, of which ``ready`` parts have their turn at once."""
    places = _Places(**kw)
    lists = ll.Lists(lambda: places)
    lists._making = asyncio.Semaphore(ready)
    return lists, places


async def _never():
    await asyncio.sleep(3600)


async def _sent(answer, receive=_never, send=None):
    got = []

    async def keep(message):
        got.append(message)
    await answer({"type": "http"}, receive, send or keep)
    return got


def _rows(count, size):
    return [(i, size) for i in range(count)]


def _long(count=40, size=100 * KiB, lists=None, read=None, account="ada", rest=None):
    return ll.LongList("notes", _rows(count, size), read or (lambda ids: [{"id": i, "é": "\"\n"} for i in ids]),
                       rest or {}, account, lists or _lists()[0])


# ---- the parts ---------------------------------------------------------------------------------------------------

def test_a_part_ends_by_its_bytes_and_by_its_rows_and_a_longer_text_is_one_of_its_own():
    big = ll.PART_BYTES
    parts = ll.parts_of([(1, big // 2), (2, big // 2), (3, 1), (4, 9 * big), (5, 0), (6, None), (7, big)])
    assert parts == [([1, 2], big), ([3], 1), ([4], 9 * big), ([5, 6, 7], big)]
    assert [len(ids) for ids, _ in ll.parts_of(_rows(ll.PART_ROWS * 2 + 1, 0))] == [ll.PART_ROWS, ll.PART_ROWS, 1]
    assert ll.parts_of([]) == []


def test_only_a_short_list_is_answered_in_one():
    assert ll.is_short([]) and ll.is_short(_rows(1, ll.SHORT_BYTES)) and ll.is_short(_rows(ll.SHORT_ROWS, None))
    assert not ll.is_short(_rows(1, ll.SHORT_BYTES + 1)) and not ll.is_short(_rows(ll.SHORT_ROWS + 1, 0))


def test_the_answer_is_what_the_server_writes_for_the_same_list():
    from starlette.responses import JSONResponse
    for rest in ({}, {"total": 40, "skip": 0, "limit": 40}):
        got = run_coroutine(_sent(_long(rest=rest)))
        whole = JSONResponse({"notes": [{"id": i, "é": "\"\n"} for i in range(40)], **rest})
        assert b"".join(m.get("body", b"") for m in got) == whole.body
        assert got[0]["status"] == 200 and (b"content-type", b"application/json") in got[0]["headers"]
        assert not [h for h in got[0]["headers"] if h[0] == b"content-length"]
        assert [m.get("more_body") for m in got[1:]] == [True] * (len(got) - 2) + [False]


def test_a_list_of_which_nothing_is_left_is_an_empty_one():
    got = run_coroutine(_sent(_long(read=lambda ids: [])))
    assert json.loads(b"".join(m.get("body", b"") for m in got)) == {"notes": []}
    none = run_coroutine(_sent(_long(count=0, rest={"total": 9})))
    assert json.loads(b"".join(m.get("body", b"") for m in none)) == {"notes": [], "total": 9}
    gaps = run_coroutine(_sent(_long(read=lambda ids: [{"id": i} for i in ids if i > 33])))
    assert [n["id"] for n in json.loads(b"".join(m.get("body", b"") for m in gaps))["notes"]] == list(range(34, 40))


# ---- what it takes -----------------------------------------------------------------------------------------------

def test_one_part_is_made_at_a_time_and_the_next_only_when_this_one_was_taken():
    lists, places = _lists()
    making, most, made, taken = [0], [0], [0], [0]

    def read(ids):
        import time
        making[0] += 1
        most[0] = max(most[0], making[0])
        time.sleep(0.002)
        made[0] += 1
        making[0] -= 1
        return [{"id": i} for i in ids]

    async def alone():
        async def send(message):
            taken[0] += bool(message.get("more_body"))
            assert made[0] == taken[0] or message["type"] == "http.response.start", "none is made ahead"
        await _sent(_long(read=read, lists=lists), send=send)

    async def together():
        await asyncio.gather(*(_sent(_long(read=read, lists=lists, account=str(n))) for n in range(6)))
    run_coroutine(alone())
    assert made[0] == 8                                               # 40 of 100 KiB, five in 512 KiB
    lists, places = _lists()
    run_coroutine(together())
    assert most[0] == 1 and len(places.taken) == 6 * 8 and places.held == 0
    assert places.taken[0] == (500 * KiB, "lists:0", ll.LISTED), "a place for the part that is made"


def _held_up(hold):
    """A client that takes the first piece of a list only once ``hold`` is set."""
    async def slow(message):
        if message["type"] == "http.response.body":
            await hold.wait()
    return slow


def test_an_account_has_three_on_their_way_and_another_waits_without_keeping_others_out():
    async def go():
        lists, places = _lists()
        hold = asyncio.Event()
        mine = [asyncio.ensure_future(_sent(_long(lists=lists), send=_held_up(hold))) for _ in range(5)]
        await asyncio.sleep(0.2)
        assert len(lists._out) == ll.OPEN_OF_ONE == 3 and len(lists._line) == 2
        assert places.held == 0, "a client that reads slowly keeps no place in the memory a note or a file waits for"
        await asyncio.wait_for(_sent(_long(lists=lists, account="ben")), 5)
        hold.set()
        await asyncio.gather(*mine)
        assert places.held == 0 and len(places.taken) == 6 * 8 and not lists._out and not lists._line
    run_coroutine(go())


@pytest.mark.parametrize("short_of", ["memory", "the account's own", "everybody's"])
def test_a_list_that_gets_no_place_is_busy_before_anything_is_read_or_sent(short_of, monkeypatch):
    monkeypatch.setattr(ll, "WAIT_SECONDS", 0.05)
    lists, places = _lists(none=short_of == "memory")
    if short_of == "the account's own":
        lists._out = [ll.GoingOut(lists, "ada", 1) for _ in range(3)]
    if short_of == "everybody's":
        lists._out = [ll.GoingOut(lists, str(n), ll.ONE_ACCOUNT) for n in range(4)]
    before = list(lists._out)
    read, sent = [], []

    async def send(message):
        sent.append(message)
    with pytest.raises(hash_slots.Busy) as busy:
        run_coroutine(_sent(_long(read=read.append, lists=lists), send=send))
    assert busy.value.status_code == 503 and busy.value.headers["Retry-After"]
    assert not read and not sent and not places.held and lists._out == before and not lists._line


async def _tries(lists, account, size, seconds=0.05):
    """Whether ``account`` gets room for ``size`` bytes now."""
    async def go():
        async with lists.going_out(account, size):
            return True
    try:
        return await asyncio.wait_for(go(), seconds)
    except asyncio.TimeoutError:
        return False


def test_one_account_takes_a_quarter_of_the_room_and_one_large_answer_counts_as_no_more():
    async def go():
        lists, _ = _lists()
        MiB = 1024 * KiB
        async with lists.going_out("ada", 3 * MiB):
            assert not await _tries(lists, "ada", 2 * MiB) and await _tries(lists, "ada", MiB)
            assert await _tries(lists, "ben", 4 * MiB)
        async with lists.going_out("ada", 40 * MiB) as large:
            assert not await _tries(lists, "ada", 1), "nothing beside a large one of its own account"
            assert not await _tries(lists, "ben", 5 * MiB), "one large one at a time"
            async with lists.going_out("ben", 4 * MiB), lists.going_out("cy", 4 * MiB), lists.going_out("di", 4 * MiB):
                assert not await _tries(lists, "eve", MiB)
                large.holds(MiB)                                    # most of it was taken and let go
                assert await _tries(lists, "eve", 3 * MiB)
            assert await _tries(lists, "ben", 5 * MiB)
        assert await _tries(lists, "ben", 40 * MiB) and not lists._out and not lists._line
    run_coroutine(go())


def test_who_was_served_longest_ago_is_next_and_one_that_does_not_fit_keeps_nobody_out():
    async def go():
        lists, _ = _lists()
        MiB, order = 1024 * KiB, []

        async def one(account, size):
            async with lists.going_out(account, size):
                order.append(account)
        for account in ("cy", "ada", "ben"):
            await one(account, 1)
        order.clear()
        async with lists.going_out("w", 4 * MiB), lists.going_out("x", 4 * MiB), lists.going_out("y", 4 * MiB):
            async with lists.going_out("z", 4 * MiB):
                waiting = [asyncio.ensure_future(one(*of)) for of in
                           (("ada", MiB), ("ada", MiB), ("large", 9 * MiB), ("ben", MiB), ("cy", MiB))]
                await asyncio.sleep(0.05)
                assert not order
                lists._out[0].holds(3 * MiB)                        # room for one of a MiB, never for the large one
                await asyncio.sleep(0.05)
                assert order == ["cy", "ben", "ada", "ada"] or order == ["cy", "ada", "ben", "ada"]
                assert order[0] == "cy", "the one served longest ago"
        await asyncio.gather(*waiting)
        assert order[-1] == "large"
    run_coroutine(go())


@pytest.mark.parametrize("who, room_kept", (("ada", True), (ll.Visitor("a link"), True), (ll.Visitor("late"), False)))
def test_small_ones_do_not_pass_a_longer_one_for_ever(monkeypatch, who, room_kept):
    """There are always more of them, each takes what another gave back, and a longer one never had enough. (never the
    room kept for the one that waits; kept from the start; kept for one more visitor where visitors have their half)"""
    now, MiB = [1000.0], 1024 * KiB
    monkeypatch.setattr(ll, "_clock", lambda: now[0])
    lists, _ = _lists()
    inside, leaves, small = [], {}, [f"s{at}" for at in range(24)]

    async def comes(account, size):
        async with lists.going_out(account, size):
            inside.append(account)
            await leaves[account].wait()
            inside.remove(account)

    async def all_have_had_their_turn():
        for _ in range(100):
            await asyncio.sleep(0)

    async def go():
        first = [] if room_kept else [(ll.Visitor(f"v{at}"), 4 * MiB) for at in range(2)]
        at_once = 16 if room_kept else 8
        leaves.update((account, asyncio.Event()) for account in [one for one, _ in first] + small + [who])
        everybody = []
        for some in (first + [(one, MiB) for one in small[:at_once]],
                     [(who, 40 * MiB if who == "ada" else 4 * MiB)], [(one, MiB) for one in small[at_once:]]):
            everybody += [asyncio.ensure_future(comes(*one)) for one in some]
            await all_have_had_their_turn()
            now[0] += ll.KEPT_AFTER_SECONDS / 4                # who came later has waited less
        assert [one for one in inside if one in small] == small[:at_once] and who not in inside
        leaves["s0"].set()
        await all_have_had_their_turn()
        assert small[at_once] in inside and who not in inside, "it has not waited long: who fits goes"
        now[0] += ll.KEPT_AFTER_SECONDS / 2
        for one in small[1:5]:
            leaves[one].set()
            await all_have_had_their_turn()
        those = [one for one in inside if one in small]
        assert (who in inside) == room_kept
        assert those == (small[5:17] if room_kept else small[5:13])
        leaves["s5"].set()
        await all_have_had_their_turn()
        assert small[17 if room_kept else 13] in inside, "the small ones have all that is left"
        for one in leaves.values():
            one.set()
        await asyncio.wait_for(asyncio.gather(*everybody), 10)
    run_coroutine(go())
    assert not lists._out and not lists._line


def test_a_client_that_hardly_takes_anything_gives_way_only_when_somebody_waits_for_its_room(monkeypatch):
    monkeypatch.setattr(ll, "_LOOK_SECONDS", 0.01)
    monkeypatch.setattr(ll, "SLOW_AFTER_SECONDS", 0.1)
    lists, _ = _lists()
    MiB = 1024 * KiB

    async def slowly(account, size, seconds):
        async def send(message):
            await asyncio.sleep(seconds)
        async with lists.going_out(account, size) as out:
            await out.taken(send, {"type": "http.response.body", "body": b"x"})

    async def go():
        await slowly("ada", 4 * MiB, 0.3)                           # nobody waits
        async with lists.going_out("w", 4 * MiB), lists.going_out("x", 4 * MiB):
            async def others(account):
                async with lists.going_out(account, 4 * MiB):
                    pass
            slow = asyncio.ensure_future(slowly("ada", 4 * MiB, 0.3))
            await asyncio.sleep(0.02)
            await others("ben")                                      # there is room: ada stays
            await slow
            slow = asyncio.ensure_future(slowly("ada", 4 * MiB, 5))
            await asyncio.sleep(0.02)
            async with lists.going_out("y", 4 * MiB):
                await asyncio.wait_for(others("ben"), 1)             # there is none: ada gives way
            with pytest.raises(ConnectionError):
                await slow
    run_coroutine(go())


def test_a_large_answer_has_to_go_faster_than_a_small_one_while_another_large_one_waits():
    lists, _ = _lists()
    MiB = 1024 * KiB
    for size, gives_way in ((4 * MiB, False), (60 * MiB, True)):
        out = ll.GoingOut(lists, "ada", size)
        out._waited, out._sent = 60.0, 60 * 512 * KiB                # half a MiB a second
        lists._out, lists._line = [out], [("ben", 40 * MiB, None)]
        assert out._gives_way() is gives_way
    out._sent = 60 * MiB
    assert not out._gives_way()


def test_a_part_that_cannot_be_read_breaks_the_answer_off():
    lists, places = _lists()

    def read(ids):
        if 20 in ids:
            raise RuntimeError("no database")
        return [{"id": i} for i in ids]
    sent = []

    async def send(message):
        sent.append(message)
    with pytest.raises(RuntimeError):
        run_coroutine(_sent(_long(read=read, lists=lists), send=send))
    assert sent and all(m.get("more_body", True) for m in sent), "never closed as if it were whole"
    assert not places.held


def test_whoever_is_signed_out_meanwhile_gets_no_further_part():
    read, sent = [], []
    answer = ll.LongList("notes", _rows(40, 100 * KiB), lambda ids: read.append(ids) or [{"id": i} for i in ids], {},
                         "ada", _lists()[0], ended=lambda: len(read) >= 2)

    async def send(message):
        sent.append(message)
    with pytest.raises(ConnectionError):
        run_coroutine(_sent(answer, send=send))
    assert len(read) == 2 and all(m.get("more_body", True) for m in sent)


def test_the_first_part_that_cannot_be_read_is_an_error_like_any_other():
    sent = []

    async def send(message):
        sent.append(message)

    def read(ids):
        raise RuntimeError("no database")
    with pytest.raises(RuntimeError):
        run_coroutine(_sent(_long(read=read), send=send))
    assert not sent


def test_nothing_more_is_made_for_a_client_that_is_gone_or_takes_nothing(monkeypatch):
    lists, places = _lists()
    made = []

    def read(ids):
        made.append(ids)
        return [{"id": i} for i in ids]

    async def gone():
        return {"type": "http.disconnect"}
    run_coroutine(_sent(_long(read=read, lists=lists), receive=gone))
    assert len(made) <= 1 and not places.held
    monkeypatch.setattr(ll, "STILL_SECONDS", 0.05)
    made.clear()

    async def stuck(message):
        if message["type"] == "http.response.body":
            await asyncio.sleep(3600)
    with pytest.raises(ConnectionError):
        run_coroutine(_sent(_long(read=read, lists=lists), send=stuck))
    assert len(made) == 1 and not places.held


def test_a_client_that_can_no_longer_be_listened_to_still_gets_the_whole_list():
    async def fails():
        raise RuntimeError("no more to receive")
    got = run_coroutine(_sent(_long(), receive=fails))
    assert len(json.loads(b"".join(m.get("body", b"") for m in got))["notes"]) == 40


def test_a_long_text_goes_out_in_pieces():
    got = run_coroutine(_sent(_long(count=1, size=9 ** 6 * 2, read=lambda ids: [{"body": "x" * 1_000_000}])))
    assert max(len(m.get("body", b"")) for m in got) <= ll.PIECE_BYTES


# ---- the routes --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("route", ["list_notes", "list_received_notes", "list_note_links"])
def test_the_three_lists_go_this_way(route):
    source = inspect.getsource(getattr(api, route))
    more = r"(,\s+\*\*_notes_with_sealed\(\)|, also=[^\n]+\n\s+weighs=[^\n]+)?"
    assert re.search(r"return _answer_long\(db, .*current_user\.id, request" + more + r"\)\n", source, re.S), \
        "with its session"
    assert "query.all()" not in source and "paging.take" not in source


def test_the_requests_own_session_is_closed_only_for_a_long_list(monkeypatch):
    class Db:
        closed = 0

        def close(self):
            self.closed += 1
    db = Db()
    short = ll.answer(db, "notes", _rows(3, 10), lambda session, ids: [(session is db, i) for i in ids],
                      {"total": 3}, "ada", view=ll.its_own)
    assert short == {"notes": [(True, 0), (True, 1), (True, 2)], "total": 3} and not db.closed
    assert isinstance(ll.answer(db, "notes", _rows(3, ll.SHORT_BYTES), None, {}, "ada", view=ll.its_own), ll.LongList)
    assert db.closed == 1
