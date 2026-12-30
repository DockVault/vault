"""The calendar's long answers are made beside the event loop (app/core/calendar_lists.py): in a thread, under a place
in memory, one at a time, and nobody's many keep another's waiting for all of them."""
import asyncio
import json
import threading
import time

import pytest
from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import calendar_lists as lists  # noqa: E402
from app.core import forms_in_memory, hash_slots  # noqa: E402

pytestmark = pytest.mark.unit


class Session:
    def __init__(self):
        self.given_back = 0

    def rollback(self):
        self.given_back += 1


@pytest.fixture(autouse=True)
def places(monkeypatch):
    """A budget of 100 MiB, all of it free; and nothing left over from another test's event loop."""
    for line in ("ANSWERS", "WAITS", "BROUGHT_IN"):
        monkeypatch.setattr(lists, line, lists.Line(line))
    made = forms_in_memory.FormsInMemory(100 * lists.MiB, free=lambda: 1000 * lists.MiB)
    monkeypatch.setattr(forms_in_memory, "forms", lambda: made)
    return made


def test_an_answer_is_made_in_a_thread_while_everybody_else_is_served(places):
    db, seen = Session(), {}

    def make():
        seen.update(thread=threading.current_thread(), given_back=db.given_back, places=places._given_back())
        time.sleep(0.3)
        return {"events": ["é"]}

    async def scene():
        task, turns = asyncio.ensure_future(lists.answer(db, "ada", 1000, make)), 0
        while not task.done():
            await asyncio.sleep(0.01)
            turns += 1
        return await task, turns
    got, turns = run_coroutine(scene())
    assert json.loads(got.body) == {"events": ["é"]} and got.media_type == "application/json"
    assert seen["thread"] is not threading.main_thread() and turns > 5
    assert seen["given_back"] == 1, "the connection is not held while it waits"
    assert seen["places"] >= lists.ANSWER.with_its_body(1000) and places._given_back() == 0


def test_one_is_made_at_a_time_and_accounts_take_turns():
    order, now, most = [], [], []

    def make(who):
        def work():
            now.append(who)
            most.append(len(now))
            time.sleep(0.02)
            now.remove(who)
            order.append(who)
            return {}
        return work

    async def scene():
        many = [asyncio.ensure_future(lists.answer(Session(), "ada", 10, make("ada"))) for _ in range(6)]
        await asyncio.sleep(0.005)
        await asyncio.gather(lists.answer(Session(), "bob", 10, make("bob")), *many)
    run_coroutine(scene())
    assert max(most) == 1 and order.index("bob") <= 2 and len(order) == 7 and lists.ANSWERS.of_account == {}


def test_who_looks_waits_for_nobody_who_brings_events_in_or_asks_what_waits():
    async def scene():
        async with lists.BROUGHT_IN.turn("ada"), lists.WAITS.turn("ada"):
            return await asyncio.wait_for(lists.answer(Session(), "ada", 10, lambda: {"went": True}), 5)
    assert json.loads(run_coroutine(scene()).body) == {"went": True} and lists.BROUGHT_IN.of_account == {}


def test_who_waits_too_long_or_asks_for_too_many_is_told_to_come_back(monkeypatch):
    monkeypatch.setattr(lists, "WAIT_SECONDS", 0.05)
    monkeypatch.setattr(lists, "MOST_WAITING_OF_ONE", 2)
    go, made = threading.Event(), []

    async def scene():
        first = asyncio.ensure_future(lists.answer(Session(), "ada", 10, lambda: {"went": go.wait(10)}))
        await asyncio.sleep(0.02)
        rest = await asyncio.gather(*(lists.answer(Session(), "ada", 10, lambda: made.append(1)) for _ in range(2)),
                                    lists.answer(Session(), "bob", 10, lambda: made.append(1)), return_exceptions=True)
        go.set()
        return rest, await first
    rest, first = run_coroutine(scene())
    assert [type(one) for one in rest] == [hash_slots.Busy] * 3 and made == []
    assert "too many" in rest[1].short_of and "no turn" in rest[0].short_of and "no turn" in rest[2].short_of
    assert json.loads(first.body) == {"went": True} and lists.ANSWERS.of_account == {}


def test_without_memory_nothing_is_made(places, monkeypatch):
    async def no_room(*_args):
        raise forms_in_memory.NoRoom()
    monkeypatch.setattr(places, "take", no_room)
    with pytest.raises(hash_slots.Busy):
        run_coroutine(lists.answer(Session(), "ada", 10, lambda: pytest.fail("made without a place")))


def test_a_failure_gives_the_place_and_the_turn_back(places):
    def fails():
        raise ValueError("no")
    for _ in range(2):
        with pytest.raises(ValueError):
            run_coroutine(lists.answer(Session(), "ada", 10, fails))
    assert places._given_back() == 0 and lists.ANSWERS.of_account == {}
