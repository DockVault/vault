"""The live feed keeps up with what arrives (app/core/live_feed.py, Hub._listen), offline and by a clock of its own.

Messages that have arrived are handed out together, but never so many or so long that the loop's other work goes
without its turn; and when they are read late all the same, the log says so.
"""
import asyncio
import json

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import live_feed, socket_frames  # noqa: E402

pytestmark = pytest.mark.unit

MESSAGE = {"type": "message", "channel": socket_frames.EVENTS_CHANNEL,
           "data": json.dumps({"event": {"type": "notification", "owner_user_id": "ada"}})}
PONG = {"type": "pong", "channel": None, "data": ""}


class Ended(Exception):
    pass


class Clock:
    """The time the hub reads: moved only by the test."""

    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now


class Feed:
    """A subscription whose ``items`` have all arrived: a message, or a silence of one read (None). ``each()`` is called
    as each is read. A ping's answer stands behind the number of items ``waiting`` gives for it, one ping after the
    other; with none left it never comes."""

    def __init__(self, items, each=lambda: None, waiting=()):
        self.items = list(reversed(items))
        self.each = each
        self.waiting = iter(waiting)
        self.pings = []
        self.clock = None

    async def get_message(self, timeout=0.0):
        if not self.items:
            raise Ended
        self.each()
        return self.items.pop()

    async def ping(self):
        self.pings.append(self.clock.now)
        behind = next(self.waiting, None)
        if behind is not None:
            self.items.insert(max(0, len(self.items) - behind), PONG)


def listen(feed, clock, on_hand_out=lambda: None, beside=None, ends=Ended):
    feed.clock = clock

    async def main():
        hub = live_feed.Hub(clock, sessions_ended=None, sees_activity=None, judge_outside=None)
        hub._fan_out = lambda channel, raw: on_hand_out()
        other = asyncio.ensure_future(beside()) if beside else None
        await asyncio.sleep(0)
        try:
            with pytest.raises(ends):
                await hub._listen(feed)
        finally:
            if other is not None:
                other.cancel()
    run_coroutine(main())


def _stretches(items, clock, seconds_each=0.0):
    """How many messages were handed out before each turn of the loop's other work, and after the last."""
    out = [0]

    def handed():
        out[-1] += 1
        clock.now += seconds_each

    async def other_work():
        while True:
            await asyncio.sleep(0)
            out.append(0)
    listen(Feed(items), clock, handed, other_work)
    return [n for n in out if n]


def test_messages_that_have_arrived_are_handed_out_a_hundred_to_a_turn():
    stretches = _stretches([MESSAGE] * 1000, Clock())
    assert stretches == [live_feed.TAKE_MESSAGES] * 10 and live_feed.TAKE_MESSAGES == 100


def test_dear_messages_give_the_loop_its_turn_after_two_milliseconds():
    stretches = _stretches([MESSAGE] * 100, Clock(), seconds_each=0.0007)
    assert stretches == [3] * 33 + [1]       # 0.7, 1.4, 2.1 ms
    assert _stretches([MESSAGE] * 20, Clock(), seconds_each=0.05) == [1] * 20
    assert live_feed.TAKE_SECONDS == 0.002


def _seconds(clock):
    def second():
        clock.now += 1
    return second


def test_the_log_says_how_late_they_are_once_a_minute_and_once_when_it_has_caught_up(capsys):
    """How late: the time a ping's answer took, which stands behind every message not yet read."""
    clock = Clock()
    feed = Feed([MESSAGE] * 40, _seconds(clock), waiting=[0] * 20)
    listen(feed, clock)
    # On time: asked every few seconds, and nothing said.
    assert len(feed.pings) >= 5 and min(b - a for a, b in zip(feed.pings, feed.pings[1:])) > live_feed.ASK_SECONDS
    assert capsys.readouterr().out == ""
    # The first answer stands behind 150 messages of a second each; from then on they are on time again.
    clock = Clock()
    feed = Feed([MESSAGE] * 180, _seconds(clock), waiting=[150] + [0] * 20)
    listen(feed, clock)
    assert capsys.readouterr().out.splitlines() == [
        "[WS] Live updates are 2 seconds behind", "[WS] Live updates are 62 seconds behind",
        "[WS] Live updates are 122 seconds behind", "[WS] Live updates have caught up"]
    assert feed.pings[1] - feed.pings[0] > 150, "one ping at a time"


def test_an_answer_that_comes_late_is_not_taken_for_caught_up(capsys):
    clock = Clock()
    steps = iter([6.0, 30.0, 6.0, 1.0, 20.0, 6.0, 0.5])

    def step():
        clock.now += next(steps)
    # Three pings, answered after 30 s, 21 s (at its first second nobody can know) and half a second.
    listen(Feed([MESSAGE] * 4, step, waiting=[0, 1, 0]), clock)
    assert capsys.readouterr().out.splitlines() == ["[WS] Live updates are 30 seconds behind",
                                                    "[WS] Live updates have caught up"]


def test_messages_alone_keep_a_connection_whose_ping_waits_behind_them():
    """An answer that waits behind much is no dead connection; nothing at all for PONG_WITHIN_SECONDS is."""
    clock = Clock()
    listen(Feed([MESSAGE] * 60, _seconds(clock)), clock)
    clock = Clock()
    listen(Feed([MESSAGE] * 7 + [None] * 40, _seconds(clock)), clock, ends=live_feed._Silent)
    assert clock.now - 1000 == 7 + live_feed.PONG_WITHIN_SECONDS + 1


def test_a_silent_connection_is_asked_after_fifteen_seconds_as_before():
    clock = Clock()
    feed = Feed([None] * 60, _seconds(clock), waiting=[0] * 5)
    listen(feed, clock)
    assert feed.pings[0] == 1000 + live_feed.PING_AFTER_SECONDS + 1 and len(feed.pings) == 3
