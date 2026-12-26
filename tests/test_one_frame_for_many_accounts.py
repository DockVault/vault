"""One live event for several accounts is published once, where everybody who listens reads that form.

The live feed's events for the members of a conversation, a group call or a notice to many people used to be published
once for each person (api_server._publish_to_each has them now). Offline; Redis's side of the publishing script runs
in Lua (tests/_lua_redis.py) over a stand-in that knows who listens to what. Held here:

- one publish for all, and each page receives to the letter what it received before: its own account as the owner and
  never the others; nobody who is not named receives anything, and no right is asked any less;
- while one process of an earlier release listens, or the answer cannot be trusted, each person's frame goes out by
  itself, as before; nobody is told twice and nobody is left out;
- the events of one account stay in the order they were published in, whichever way each went.

That a process asks only the sockets of the accounts a message names: tests/test_live_feed.py.
"""
import json
import uuid

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from redis.exceptions import NoPermissionError, ResponseError, TimeoutError as RedisTimeout  # noqa: E402

import app.api.api_server as api  # noqa: E402
from app.core import database, live_feed, socket_frames as sf  # noqa: E402
from app.services import auth_service  # noqa: E402
from _lua_redis import LuaRedis  # noqa: E402

pytestmark = pytest.mark.unit

ADA, BOB, CY, DEE = (str(uuid.UUID(int=n)) for n in range(1, 5))
EARLIER = (sf.EVENTS_CHANNEL, sf.SIGNAL_CHANNEL)            # what a process of an earlier release listens to
CHAT = {"type": "chat", "chat_event": "message", "conversation_id": "c", "seq": 7, "actor_id": ADA,
        "message_id": "m", "second_factor": False}
SIGNAL = {"type": "group_call", "call_event": "signal", "call_id": "k", "conversation_id": "c", "kind": "video",
          "state": "active", "actor_id": ADA, "device": "d1", "to_device": "d2", "signal": {"type": "offer"},
          "second_factor": False}
NOTICE = {"type": "notification", "notification_type": "note_received", "target": "#notes"}


def viewer(account, **more):
    return sf.Viewer(account, False, False, **more)


class Redis(LuaRedis):
    """``listeners``: the channels each listening process subscribed to, and what each heard, in order."""

    def __init__(self, *listeners):
        super().__init__(lambda: 0)
        self.listeners = [(set(channels), []) for channels in listeners]
        self.asked = self.trips = self.published = 0
        self.fails = None

    def eval(self, script, numkeys, *args):
        self.asked += 1
        self.trips += 1
        if self.fails is not None:
            raise self.fails
        return super().eval(script, numkeys, *args)

    def _pubsub(self, what, *channels):
        assert what == "NUMSUB"
        return [part for c in channels for part in (c, sum(c in heard for heard, _ in self.listeners))]

    def _publish(self, channel, message):
        self.published += 1
        heard = [inbox for channels, inbox in self.listeners if channel in channels]
        for inbox in heard:
            inbox.append((channel, json.loads(message)))
        return len(heard)

    def pipeline(self, transaction=True):
        redis, queued = self, []

        class Pipe:
            def publish(self, channel, message):
                queued.append((channel, message))

            def execute(self):
                redis.trips += 1
                return [redis._publish(*one) for one in queued]
        return Pipe()

    def frames(self, who, at=0):
        """What a socket of ``who`` in the ``at``th process is sent."""
        opened = [(channel, *sf.opened(channel, data)) for channel, data in self.listeners[at][1]]
        given = [sf.frame_for(who, channel, data) for channel, accounts, data in opened
                 if accounts is None or str(who.user_id) in accounts]
        return [frame for frame in given if frame is not None]


@pytest.fixture
def redis(monkeypatch):
    def made(*listeners, here=0):
        r = Redis(*listeners)
        monkeypatch.setattr(database, "redis_client", r)
        monkeypatch.setattr(live_feed, "listening", lambda: here)
        return r
    monkeypatch.setattr(api, "_shared_refused_until", 0.0)
    monkeypatch.setattr(auth_service, "_cache_guard_is_open", lambda now: False)
    return made


@pytest.mark.parametrize("event", [CHAT, SIGNAL, NOTICE], ids=lambda e: e["type"])
def test_one_publish_gives_each_page_the_very_frame_it_got_before(redis, event):
    r = redis(sf.CHANNELS, sf.CHANNELS, here=1)
    assert api._publish_to_each([ADA, BOB, uuid.UUID(CY), BOB], event) is True
    assert (r.published, r.trips) == (1, 1), "one message for three people, in one step"
    shown = {k: v for k, v in event.items() if k != "second_factor"}
    for at in (0, 1):
        for account in (ADA, BOB, CY):
            [frame] = r.frames(viewer(account), at)
            assert frame == {"event": {**shown, "owner_user_id": account}}
            # ... which is the frame the earlier form gives, down to the order its fields are sent in.
            [alone] = sf.for_each([account], event)
            assert json.dumps(frame) == json.dumps(sf.frame_for(viewer(account), sf.EVENTS_CHANNEL, alone))
            assert not [other for other in {ADA, BOB, CY} - {account, event.get("actor_id")}
                        if other in json.dumps(frame)], "a page never learns who else was told"
        assert r.frames(viewer(DEE), at) == []


def test_no_right_is_asked_any_less_of_the_shared_form(redis):
    r = redis(sf.CHANNELS, here=1)
    api._publish_to_each([ADA, BOB], dict(CHAT, second_factor=True))
    assert r.published == 1
    assert r.frames(viewer(ADA)) == []
    assert len(r.frames(viewer(ADA, second_factor=True))) == 1
    assert r.frames(sf.Viewer(ADA, True, False, True)) == [], "a temporary credential's socket gets none"
    said = [data for _, data in r.listeners[0][1]][0]
    del said["event"]["second_factor"]
    assert r.frames(viewer(ADA)) == [], "a frame that does not say so is held"


@pytest.mark.parametrize("named", [None, ADA, {"a": ADA}, 5, [], [5, None], [[ADA]]], ids=repr)
def test_a_shared_message_without_a_proper_list_reaches_nobody(named):
    data = {"event": {**NOTICE, "owner_user_id": ADA, sf.OWNERS_KEY: named}}
    accounts, opened = sf.opened(sf.SHARED_CHANNEL, data)
    assert ADA not in accounts
    assert sf.frame_for(viewer(ADA), sf.SHARED_CHANNEL, opened) is None
    assert sf.frame_for(viewer(ADA), sf.SHARED_CHANNEL, data) is None, "nor is its owner field read there"


@pytest.mark.parametrize("data", [None, [], "x", 5, {}, {"event": "x"}, {"event": NOTICE}], ids=repr)
def test_a_message_that_names_nobody_reaches_nobody(data):
    for channel in (sf.EVENTS_CHANNEL, sf.SHARED_CHANNEL):
        accounts, opened = sf.opened(channel, data)
        assert accounts == frozenset() and sf.frame_for(viewer(ADA), channel, opened) is None


def test_a_list_on_the_earlier_channel_is_not_read():
    data = sf.for_all([ADA, BOB], NOTICE)
    assert sf.opened(sf.EVENTS_CHANNEL, data)[0] == frozenset()
    assert sf.frame_for(viewer(ADA), sf.EVENTS_CHANNEL, data) is None


# --------------------------------------------------------------------------- beside an earlier release

def _each_alone(r, people, asked=1):
    assert (r.asked, r.published) == (asked, len(people))
    for at, (channels, inbox) in enumerate(r.listeners):
        assert [channel for channel, _ in inbox] == [sf.EVENTS_CHANNEL] * len(people)
        for account in people:
            assert [f["event"]["owner_user_id"] for f in r.frames(viewer(account), at)] == [account]


@pytest.mark.parametrize("order", [(EARLIER, sf.CHANNELS), (sf.CHANNELS, EARLIER), (EARLIER,)],
                         ids=["earlier first", "earlier last", "earlier alone"])
def test_while_an_earlier_release_listens_each_frame_goes_out_by_itself(redis, order):
    r = redis(*order)
    api._publish_to_each([ADA, BOB, CY], CHAT)
    _each_alone(r, [ADA, BOB, CY])


def test_fewer_listeners_than_this_process_has_itself_is_no_answer_to_go_by(redis):
    """A server that is one of several counts only its own: the feed's subscription stands at another."""
    r = redis(here=1)
    api._publish_to_each([ADA, BOB], CHAT)
    assert (r.asked, r.published) == (1, 2)
    r = redis(sf.CHANNELS, here=2)
    api._publish_to_each([ADA, BOB], CHAT)
    _each_alone(r, [ADA, BOB])


def test_a_process_with_no_feed_of_its_own_still_asks_for_one_listener(redis):
    r = redis(here=0)
    api._publish_to_each([ADA, BOB], CHAT)
    assert r.published == 2, "nobody counted may be somebody not counted"


@pytest.mark.parametrize("error", [ResponseError("unknown command"), NoPermissionError("no")],
                         ids=["unknown", "denied"])
def test_a_redis_that_refuses_the_question_is_not_asked_again_at_once(redis, monkeypatch, error):
    failures = []
    monkeypatch.setattr(auth_service, "_cache_guard_record_failure", failures.append)
    r = redis(sf.CHANNELS)
    r.fails = error
    for _ in range(3):
        api._publish_to_each([ADA, BOB], CHAT)
    assert (r.asked, r.published) == (1, 6) and failures == [], "it answered: Redis is not taken for gone"
    r.fails = None
    monkeypatch.setattr(api, "_shared_refused_until", api._shared_refused_until - api._SHARED_ASKED_AGAIN_SECONDS)
    api._publish_to_each([ADA, BOB], CHAT)
    assert (r.asked, r.published) == (2, 7)


@pytest.mark.parametrize("told", [None, "yes", [1], -1], ids=repr)
def test_an_answer_that_is_no_count_sends_each_frame_by_itself(redis, monkeypatch, told):
    r = redis(sf.CHANNELS)
    monkeypatch.setattr(r, "eval", lambda *a: told)
    api._publish_to_each([ADA, BOB], CHAT)
    assert r.published == 2


def test_a_redis_that_does_not_answer_is_not_waited_for_twice(redis, monkeypatch):
    failures = []
    monkeypatch.setattr(auth_service, "_cache_guard_record_failure", failures.append)
    r = redis(sf.CHANNELS)
    r.fails = RedisTimeout("no answer")
    with pytest.raises(RedisTimeout):
        api._publish_to_each([ADA, BOB], CHAT)
    assert len(failures) == 1 and r.trips == 1 and r.published == 0
    monkeypatch.setattr(auth_service, "_cache_guard_is_open", lambda now: True)
    assert api._publish_to_each([ADA, BOB], CHAT) is False
    assert r.trips == 1, "and not at all while the guard is open"


def test_one_person_or_nothing_to_tell_asks_nothing(redis):
    r = redis(sf.CHANNELS)
    api._publish_to_each([ADA, ADA], CHAT)
    _each_alone(r, [ADA], asked=0)
    trips = r.trips
    assert api._publish_to_each([], CHAT) is False
    assert api._publish_to_each([ADA, BOB], dict(CHAT, chat_event="anything")) is False
    assert r.trips == trips


def test_the_order_of_one_accounts_events_stays_whichever_way_each_went(redis):
    r = redis(sf.CHANNELS)
    earlier = (set(EARLIER), [])
    for seq in range(12):
        if seq == 4:
            r.listeners.append(earlier)      # an earlier release begins to listen, and is gone again
        if seq == 8:
            r.listeners.remove(earlier)
        api._publish_to_each([ADA, BOB] if seq % 3 else [ADA], dict(CHAT, seq=seq))
    ways = [channel for channel, _ in r.listeners[0][1]]
    assert {sf.EVENTS_CHANNEL, sf.SHARED_CHANNEL} == set(ways)
    assert [f["event"]["seq"] for f in r.frames(viewer(ADA))] == list(range(12))
    assert [f["event"]["seq"] for f in r.frames(viewer(BOB))] == [s for s in range(12) if s % 3]
