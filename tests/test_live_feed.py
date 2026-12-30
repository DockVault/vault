"""The live sockets of one process share one subscription and one session check (app/core/live_feed.py), offline.

Many sockets are opened through the application itself (its middleware, the /ws/monitor handshake and route, over
ASGI: tests/_live_socket_harness.py) against sessions kept in a throwaway SQLite database, and fed by a stand-in for
Redis's publish and subscribe that counts the connections made to it. Each guarantee is held by a test that fails
when the guarantee breaks:

- 150 and 500 sockets subscribe over one connection, and each receives its own frames;
- no frame crosses from one account to another, either way; the Activity signal reaches only a socket that may
  open the Activity page, and stops at the next check for one that may no longer;
- a revoked, signed-out, suspended or locked session, and a switched-off temporary credential, close within five
  seconds and one check; the check is one statement whatever the number of sockets;
- a socket whose client reads too slowly is closed and delays no other; the event loop stays responsive with 500
  sockets, and the loop's default thread pool is not used per socket;
- the subscription survives Redis going away and comes back; a socket opened while it is away is refused as before;
- a page's new socket takes the place of its earlier ones, which end first, and nobody else's.
"""
import asyncio
import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import admin_access, database, live_feed, monitor_feed, socket_frames  # noqa: E402
from app.core import websocket_guard as wg  # noqa: E402
from app.services import auth_service  # noqa: E402
from _live_socket_harness import LoopLag, Sessions, Socket, leave_all, open_all  # noqa: E402

pytestmark = pytest.mark.unit

EVENTS = socket_frames.EVENTS_CHANNEL
SIGNAL = socket_frames.SIGNAL_CHANNEL


# --------------------------------------------------------------------------- a stand-in for Redis

_BROKEN = object()


class Broker:
    """Redis's publish and subscribe, on the test's event loop. ``clients``: the clients the subscription made (one
    connection each); ``open``: the subscriptions not closed. ``drop`` breaks every connection and refuses new ones
    until ``restore``; with ``answers_pings`` off, a connection hears nothing and answers no ping. A subscription
    takes ``close_seconds`` to close."""

    def __init__(self):
        self.up = True
        self.answers_pings = True
        self.close_seconds = 0.0
        self.clients = 0
        self.subscriptions = []
        self.most_open = 0

    @property
    def open(self):
        return [p for p in self.subscriptions if not p.closed]

    def client(self):
        self.clients += 1
        return _Client(self)

    def publish(self, channel, data) -> int:
        raw = data if isinstance(data, str) else json.dumps(data)
        heard = 0
        for p in self.open:
            if channel in p.channels and not p.broken:
                p.inbox.put_nowait({"type": "message", "pattern": None, "channel": channel, "data": raw})
                heard += 1
        return heard

    def drop(self):
        self.up = False
        for p in self.open:
            p.broken = True
            p.inbox.put_nowait(_BROKEN)

    def restore(self):
        self.up = True


class _Client:
    def __init__(self, broker):
        self.broker = broker

    def pubsub(self):
        p = _PubSub(self.broker)
        self.broker.subscriptions.append(p)
        self.broker.most_open = max(self.broker.most_open, len(self.broker.open))
        return p

    async def aclose(self):
        pass


class _PubSub:
    def __init__(self, broker):
        self.broker = broker
        self.inbox = asyncio.Queue()
        self.channels = set()
        self.closed = False
        self.broken = False

    async def subscribe(self, *channels):
        if not self.broker.up or self.broken:
            raise ConnectionError("Redis is not reachable")
        for channel in channels:
            self.channels.add(channel)
            self.inbox.put_nowait({"type": "subscribe", "pattern": None, "channel": channel,
                                   "data": len(self.channels)})

    async def get_message(self, ignore_subscribe_messages=False, timeout=0.0):
        if self.broken:
            raise ConnectionError("the connection was lost")
        if self.inbox.empty():
            try:
                item = await asyncio.wait_for(self.inbox.get(), timeout)
            except asyncio.TimeoutError:
                return None
        else:
            # A message already received is read without waiting, as from a connection's buffer.
            item = self.inbox.get_nowait()
        if item is _BROKEN:
            raise ConnectionError("the connection was lost")
        return item

    async def ping(self):
        if self.broken:
            raise ConnectionError("the connection was lost")
        if self.broker.answers_pings:
            self.inbox.put_nowait({"type": "pong", "pattern": None, "channel": None, "data": ""})

    async def aclose(self):
        if self.broker.close_seconds:
            await asyncio.sleep(self.broker.close_seconds)
        self.closed = True


# --------------------------------------------------------------------------- the application, offline

class World:
    def __init__(self, monkeypatch, directory, check_seconds=0.25):
        self.sessions = Sessions(directory)
        self.broker = Broker()
        self.denied = set()
        monkeypatch.setattr(wg, "connect_allowed", lambda source: True)
        monkeypatch.setattr(database, "SessionLocal", self.sessions.session)
        monkeypatch.setattr(database, "live_feed_redis", self.broker.client)
        monkeypatch.setattr(auth_service, "is_token_denylisted", lambda t: t in self.denied)
        monkeypatch.setattr(auth_service, "denylisted_tokens", lambda ts: [t in self.denied for t in ts])
        if check_seconds is not None:
            monkeypatch.setattr(live_feed, "CHECK_SECONDS", check_seconds)
        monkeypatch.setattr(live_feed, "RETRY_FIRST_SECONDS", 0.05)
        monkeypatch.setattr(live_feed, "RETRY_MAX_SECONDS", 0.2)
        monkeypatch.setattr(live_feed, "RETRY_FLOOR_SECONDS", 0.05)

    def run(self, scenario):
        async def main():
            try:
                return await scenario()
            finally:
                await live_feed.stop()
        return run_coroutine(main())

    @staticmethod
    def hub():
        return live_feed._hubs.get(asyncio.get_running_loop())

    async def open(self, people, **kw):
        """Open a socket for each person, and wait until each has joined the process's live sockets (a socket is told
        it is connected just before) and, when any of them receives frames, until the subscription stands."""
        hub = live_feed._hubs.get(asyncio.get_running_loop())
        before = hub.stats()["open"] if hub is not None else 0
        sockets = await open_all(S.app, people, **kw)
        bad = [s.errors() or s.closed for s in sockets if s.closed is not None]
        assert not bad, bad[:3]
        receives = any(not p.is_temporary for p in people)
        assert await until(lambda: self.hub() is not None and self.hub().stats()["open"] == before + len(people)
                           and (not receives or self.hub().stats()["subscription"] == live_feed.SUBSCRIBED), 30)
        return sockets


@pytest.fixture
def world(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path)
    yield w
    w.sessions.close()


def nudge(person, **more):
    return {"event": {"type": "notification", "owner_user_id": person.user_id, "notification_type": "note",
                      "target": "#notes", **more}}


def signal(count=1):
    return {"events": [{"id": str(uuid.uuid4()), "category": "sign_in"} for _ in range(count)]}


async def until(condition, timeout=10.0, step=0.01):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not condition():
        if loop.time() > end:
            return False
        await asyncio.sleep(step)
    return True


def owners(socket):
    return [f["event"]["owner_user_id"] for f in socket.frames("event")]


# --------------------------------------------------------------------------- a page's new socket and its earlier ones

def _line(n):
    return f"{n:032x}"


async def _joins(world, person, **names):
    """One more socket of ``person``: it, once the server has answered it and it has joined (or was refused)."""
    before = live_feed.stats()["open"]
    socket = await Socket(S.app, person, **names).open()
    await asyncio.wait_for(socket.connected.wait(), 30)
    if socket.closed is None:
        named = len(names.get("line", "")) == 32
        assert await until(lambda: any(m.line == names["line"] for m in getattr(world.hub(), "_members", ()))
                           if named else live_feed.stats()["open"] == before + 1)
    return socket


@pytest.fixture
def slots(monkeypatch):
    fresh = monitor_feed.SocketSlots()
    monkeypatch.setattr(monitor_feed, "SOCKET_SLOTS", fresh)
    return fresh


def test_a_page_that_comes_back_from_a_dead_network_is_not_turned_away_for_its_own_dead_line(world, slots):
    """Ten tabs of one account, whose network went without a word: the server holds all ten. Each comes back with a new
    socket that names its old one; that one ends, and no tab waits a minute for its turn."""
    ana, quinn = world.sessions.people(2)
    place = monitor_feed.slot_key(ana.user_id)

    async def scenario():
        others = await world.open([quinn])
        old = []
        for n in range(monitor_feed.SOCKETS_PER_ACCOUNT):
            old.append(await _joins(world, ana, line=_line(n), replaces=[]))
        assert slots.held(place) == 10
        unnamed = await _joins(world, ana)
        assert unnamed.closed == monitor_feed.SOCKET_REFUSED_CLOSE, "the account's number is full"
        new = []
        for n in range(monitor_feed.SOCKETS_PER_ACCOUNT):
            new.append(await _joins(world, ana, line=_line(100 + n), replaces=[_line(n)]))
        assert [s.closed for s in new] == [None] * 10
        assert await until(lambda: all(s.closed == live_feed.CLOSE_NORMAL for s in old)), [s.closed for s in old]
        assert slots.held(place) == 10, "the places went over: none was given back, none taken twice"
        world.broker.publish(EVENTS, nudge(ana))
        assert await until(lambda: all(len(s.frames("event")) == 1 for s in new))
        assert all(s.frames("event") == [] for s in old), "nothing reaches a page twice"
        await leave_all(new + others)
        assert slots.held(place) == 0
        assert world.hub().stats()["open"] == 0

    world.run(scenario)


def test_a_page_names_every_line_the_server_may_still_hold_and_one_place_is_enough(world, slots):
    ana = world.sessions.person()
    place = monitor_feed.slot_key(ana.user_id)

    async def scenario():
        old = [await _joins(world, ana, line=_line(n)) for n in range(1, 4)]
        assert slots.held(place) == 3
        new = await _joins(world, ana, line=_line(9), replaces=[_line(7), _line(1), _line(2)])
        assert await until(lambda: old[0].closed is not None and old[1].closed is not None)
        assert old[2].closed is None and new.closed is None
        assert await until(lambda: slots.held(place) == 2), slots.held(place)
        await leave_all([old[2], new])
        assert slots.held(place) == 0

    world.run(scenario)


@pytest.mark.parametrize("replaces", [
    None, "0" * 32, 7, {"a": 1}, [_line(5)],
    [None, 3, ["x"], {}, "", "0" * 31, "G" * 32, "0" * 31 + "1\n"],
    [_line(n) for n in range(20, 28)] + [_line(1)],            # no page names more than eight
])
def test_names_that_name_nothing_end_nothing(world, slots, replaces):
    ana = world.sessions.person()

    async def scenario():
        old = await _joins(world, ana, line=_line(1))
        odd = await _joins(world, ana, line="not a name", replaces=[])
        new = await _joins(world, ana, line=_line(2), replaces=replaces)
        await asyncio.sleep(0.05)
        assert [s.closed for s in (old, odd, new)] == [None] * 3
        assert [m.line for m in world.hub()._members] == [_line(1), None, _line(2)]
        assert slots.held(monitor_feed.slot_key(ana.user_id)) == 3
        await leave_all([old, odd, new])

    world.run(scenario)


def test_nobody_ends_the_socket_of_another_account_or_of_another_kind_of_session(world, slots):
    ana, quinn = world.sessions.people(2)
    guest = world.sessions.temporary(ana)

    async def scenario():
        hers = await _joins(world, ana, line=_line(1))
        guests = await _joins(world, guest, line=_line(2))
        named = [_line(1), _line(2)]
        others = [await _joins(world, quinn, line=_line(3), replaces=named),
                  await _joins(world, guest, line=_line(4), replaces=[_line(1)])]
        await asyncio.sleep(0.05)
        assert [s.closed for s in (hers, guests, *others)] == [None] * 4
        own = await _joins(world, guest, line=_line(5), replaces=named)
        assert await until(lambda: guests.closed is not None)
        assert hers.closed is None and own.closed is None
        await leave_all([hers, own, *others])
        assert slots._held == {}

    world.run(scenario)


def test_a_first_message_that_takes_seconds_over_a_slow_network_is_waited_for(world, slots):
    """The page can only say whose it is once it has heard that it was accepted: a whole round trip later."""
    ana = world.sessions.person()

    async def scenario():
        await world.open([ana])
        slow = await _joins(world, ana, late=5.4, line=_line(1))
        assert slow.closed is None and slow.errors() == []

    world.run(scenario)
    assert monitor_feed.AUTH_WAIT_SECONDS == 15.0


# --------------------------------------------------------------------------- many sockets, one connection

@pytest.mark.parametrize("count", [150, 500])
def test_every_socket_subscribes_over_one_connection_and_receives_its_own_frames(world, count):
    people = world.sessions.people(count)

    async def scenario():
        sockets = await world.open(people, timeout=120)
        hub = world.hub()
        assert hub.stats() == {"open": count, "receiving": count, "subscription": live_feed.SUBSCRIBED}
        assert live_feed.stats() == hub.stats()
        assert world.broker.clients == 1 and len(world.broker.open) == 1 and world.broker.most_open == 1
        # One frame for each account, in an order of its own.
        for p in reversed(people):
            assert world.broker.publish(EVENTS, nudge(p)) == 1
        assert await until(lambda: all(len(s.frames("event")) == 1 for s in sockets), 30), \
            sum(len(s.frames("event")) == 1 for s in sockets)
        await asyncio.sleep(0.2)
        assert all(owners(s) == [s.person.user_id] for s in sockets)
        assert all(s.closed is None for s in sockets)
        assert world.broker.clients == 1
        await leave_all(sockets)
        assert await until(lambda: world.broker.open == [])
        assert hub.stats() == {"open": 0, "receiving": 0, "subscription": live_feed.IDLE}

    world.run(scenario)


def test_the_subscription_comes_with_the_first_socket_that_receives_frames_and_goes_with_the_last(world):
    owner, other = world.sessions.people(2)
    temporary = world.sessions.temporary(owner)

    async def scenario():
        # A temporary credential's socket receives no frame: it makes no subscription.
        [t] = await world.open([temporary])
        await asyncio.sleep(0.2)
        assert world.broker.clients == 0
        assert world.hub().stats() == {"open": 1, "receiving": 0, "subscription": live_feed.IDLE}
        [a] = await world.open([owner])
        [b] = await world.open([other])
        assert world.broker.clients == 1
        await a.leave()
        assert len(world.broker.open) == 1
        await b.leave()
        assert await until(lambda: world.broker.open == [])
        assert world.hub().stats()["subscription"] == live_feed.IDLE
        # The next socket makes the subscription again: one at a time, never two.
        [c] = await world.open([owner])
        assert world.broker.clients == 2 and len(world.broker.open) == 1 and world.broker.most_open == 1
        world.broker.publish(EVENTS, nudge(owner))
        assert await until(lambda: owners(c) == [owner.user_id])
        assert t.frames() == [] and t.closed is None
        await leave_all([t, c])

    world.run(scenario)


# --------------------------------------------------------------------------- whose frames

def test_no_frame_crosses_from_one_account_to_another_either_way(world):
    ana, ben = world.sessions.people(2)

    async def scenario():
        # Three tabs each, opened in turn.
        sockets = await world.open([ana, ben, ana, ben, ana, ben])
        mine = {ana.user_id: [s for s in sockets if s.person is ana], ben.user_id: [s for s in sockets if s.person is ben]}
        for k in range(20):
            for p in ((ana, ben) if k % 2 else (ben, ana)):
                world.broker.publish(EVENTS, nudge(p, notification_type=f"n{k}"))
            login = {"type": "login", "is_temporary": True, "temp_username": f"t{k}", "ip": "198.51.100.8",
                     "owner_user_id": (ana if k % 3 else ben).user_id}
            world.broker.publish(EVENTS, {"event": login})
        expected = {ana.user_id: 20 + sum(1 for k in range(20) if k % 3),
                    ben.user_id: 20 + sum(1 for k in range(20) if not k % 3)}
        assert await until(lambda: all(len(s.frames("event")) == expected[s.person.user_id] for s in sockets))
        await asyncio.sleep(0.2)
        for user_id, tabs in mine.items():
            for s in tabs:
                assert set(owners(s)) == {user_id}, owners(s)
                assert len(s.frames("event")) == expected[user_id]
        await leave_all(sockets)

    world.run(scenario)


def test_a_message_for_several_accounts_reaches_each_ones_own_tabs_and_asks_no_other_socket(world, monkeypatch):
    """Published once with the list of the accounts, or once for each: a page is given the same frame, which names its
    own account alone; and only the sockets of the accounts a message names are asked, whoever came and went."""
    ana, ben, cy, dee = world.sessions.people(4)
    temporary = world.sessions.temporary(ana)
    asked = []
    real = socket_frames.frame_for

    def frame_for(viewer, channel, data):
        asked.append(viewer.user_id)
        return real(viewer, channel, data)

    async def scenario():
        assert live_feed.listening() == 0
        a1, a2, b, c, d, t = await world.open([ana, ana, ben, cy, dee, temporary])
        assert live_feed.listening() == 1
        monkeypatch.setattr(socket_frames, "frame_for", frame_for)
        event = {"type": "notification", "notification_type": "note", "target": "#notes"}
        for_all = socket_frames.for_all([ana.user_id, ben.user_id, str(uuid.uuid4())], event)
        assert world.broker.publish(socket_frames.SHARED_CHANNEL, for_all) == 1
        assert await until(lambda: all(len(s.frames("event")) == 1 for s in (a1, a2, b)))
        assert sorted(asked) == sorted([ana.user_id, ana.user_id, ben.user_id])
        for s in (a1, a2, b):
            assert s.frames("event") == [nudge(s.person)]
        asked.clear()
        world.broker.publish(EVENTS, nudge(cy))
        assert await until(lambda: owners(c) == [cy.user_id])
        assert asked == [cy.user_id]
        # One of two tabs goes, and the only tab of another account.
        await a1.leave()
        await b.leave()
        asked.clear()
        world.broker.publish(socket_frames.SHARED_CHANNEL, for_all)
        assert await until(lambda: len(a2.frames("event")) == 2)
        # A signal names no account: every socket that receives frames is asked.
        assert asked == [ana.user_id]
        asked.clear()
        world.broker.publish(SIGNAL, signal())
        assert await until(lambda: len(asked) == 3)
        assert sorted(asked) == sorted([ana.user_id, cy.user_id, dee.user_id])
        assert d.frames("event") == [] and t.frames() == [] and len(c.frames("event")) == 1
        hub = world.hub()
        await leave_all([a2, c, d, t])
        assert await until(lambda: world.broker.open == [] and live_feed.listening() == 0)
        assert hub._by_account == {}, "an account whose last tab went is not kept"

    world.run(scenario)


def test_the_activity_signal_reaches_only_a_socket_that_may_open_the_activity_page(world):
    admin = world.sessions.person("ADMIN")
    user = world.sessions.person()
    temporary = world.sessions.temporary(admin)

    async def scenario():
        sockets = await world.open([admin, user, temporary])
        a, u, t = sockets
        world.broker.publish(SIGNAL, signal(2))
        world.broker.publish(EVENTS, nudge(admin))
        world.broker.publish(EVENTS, nudge(user))
        assert await until(lambda: len(a.frames()) == 2 and len(u.frames()) == 1)
        await asyncio.sleep(0.3)
        assert [f["type"] for f in a.frames("activity")] == ["activity"] and len(a.frames("activity")[0]["events"]) == 2
        assert owners(a) == [admin.user_id]
        assert u.frames("activity") == [] and owners(u) == [user.user_id]
        # The administrator's own temporary credential receives nothing: not the signal, not the nudges.
        assert t.frames() == [] and t.closed is None
        await leave_all(sockets)

    world.run(scenario)


@pytest.mark.parametrize("how", ["demoted", "outside"])
def test_a_socket_that_loses_the_activity_right_stops_receiving_the_signal_at_the_next_check(world, monkeypatch, how):
    admin, other = world.sessions.people(2, role="ADMIN")
    outside = {"now": False}
    monkeypatch.setattr(admin_access, "socket_refused", lambda websocket: outside["now"])

    async def scenario():
        sockets = await world.open([admin, other])
        a, o = sockets
        world.broker.publish(SIGNAL, signal())
        assert await until(lambda: len(a.frames("activity")) == 1 and len(o.frames("activity")) == 1)
        if how == "demoted":
            from app.core.models import RoleEnum, User
            world.sessions._update(User, User.id == uuid.UUID(admin.user_id), role=RoleEnum.USER)
        else:
            # The administration's narrowing now leaves every socket outside; once outside, it stays outside.
            outside["now"] = True
        checks = world.hub().checks
        assert await until(lambda: world.hub().checks >= checks + 2)
        outside["now"] = False
        world.broker.publish(SIGNAL, signal())
        world.broker.publish(EVENTS, nudge(admin))
        assert await until(lambda: len(owners(a)) == 1)
        await asyncio.sleep(0.3)
        assert len(a.frames("activity")) == 1, "the signal still reached a socket that lost the right"
        assert a.closed is None
        assert len(o.frames("activity")) == (2 if how == "demoted" else 1)
        await leave_all(sockets)

    world.run(scenario)


# --------------------------------------------------------------------------- the session check

def test_each_ended_session_closes_within_five_seconds_and_one_check(monkeypatch, tmp_path):
    w = World(monkeypatch, tmp_path, check_seconds=None)
    assert live_feed.CHECK_SECONDS == 5.0
    owner, revoked, suspended, locked, signed_out, kept = w.sessions.people(6)
    switched_off = w.sessions.temporary(owner)
    kept_temporary = w.sessions.temporary(kept)
    ending = {"revoked": revoked, "suspended": suspended, "locked": locked, "signed out": signed_out,
              "switched off": switched_off}

    async def scenario():
        sockets = await w.open([owner, kept, kept_temporary, *ending.values()])
        by_person = {id(s.person): s for s in sockets}
        loop = asyncio.get_running_loop()
        # After a first check, so the period measured is one between two checks, and some time into it, so the
        # change does not fall just before a check.
        hub = w.hub()
        assert await until(lambda: hub.checks >= 1, 15)
        await asyncio.sleep(1.3)
        w.sessions.revoke(revoked)
        w.sessions.suspend(suspended)
        w.sessions.lock(locked)
        w.denied.add(signed_out.session_token)
        w.sessions.switch_off(switched_off)
        changed = loop.time()
        closes = {}

        async def watch(name, s):
            await s.ended.wait()
            closes[name] = loop.time() - changed
        await asyncio.wait_for(asyncio.gather(*(watch(n, by_person[id(p)]) for n, p in ending.items())), 15)
        bound = live_feed.CHECK_SECONDS + w.hub().last_check_seconds + 0.5
        assert all(seconds <= bound for seconds in closes.values()), (closes, bound)
        assert ({name: by_person[id(p)].closed for name, p in ending.items()}
                == dict.fromkeys(ending, live_feed.CLOSE_SESSION_ENDED))
        # The sessions that still stand keep their sockets.
        await asyncio.sleep(live_feed.CHECK_SECONDS + 0.5)
        assert [s.closed for s in sockets[:3]] == [None, None, None]
        await leave_all(sockets)

    try:
        w.run(scenario)
    finally:
        w.sessions.close()


def _window(world, checks):
    """The statements sent while ``checks`` session checks ran, counted from the start of the first to the end of the
    last, each read by the check itself: a check that took the whole wait starts the next at once, which on a loaded
    host can send its statement before the test would have read the count."""
    async def measure():
        hub = world.hub()
        real, marks = hub._check_once, []

        async def check_once():
            marks.append((hub.checks, len(world.sessions.statements)))
            try:
                return await real()
            finally:
                marks.append((hub.checks, len(world.sessions.statements)))

        # A check under way now ends unmarked; the marks start with the next one's start.
        hub._check_once = check_once
        try:
            assert await until(lambda: len(marks) >= 2 * checks, 30)
        finally:
            del hub._check_once
        (start, before), (end, after) = marks[0], marks[2 * checks - 1]
        return end - start, after - before
    return measure()


@pytest.mark.parametrize("count", [1, 150, 500])
def test_one_statement_checks_every_socket_whatever_their_number(world, count):
    people = world.sessions.people(count)

    async def scenario():
        sockets = await world.open(people, timeout=120)
        checks, statements = await _window(world, 3)
        assert statements == checks, (checks, statements)
        assert all(s.closed is None for s in sockets)
        await leave_all(sockets)

    world.run(scenario)


def test_an_activity_viewer_adds_one_statement_for_its_account_not_for_each_socket(world):
    people = world.sessions.people(100)
    admins = world.sessions.people(2, role="ADMIN")

    async def scenario():
        # Each administrator in three tabs.
        sockets = await world.open(people + admins * 3, timeout=60)
        checks, statements = await _window(world, 3)
        assert statements == checks * (1 + len(admins)), (checks, statements)
        await leave_all(sockets)

    world.run(scenario)


def test_a_check_that_cannot_ask_keeps_every_socket_and_the_next_asks_again(world, monkeypatch):
    people = world.sessions.people(3)

    async def scenario():
        sockets = await world.open(people)
        hub = world.hub()
        real = hub._sessions_ended
        failed = threading.Event()

        def cannot_ask(claims):
            failed.set()
            raise RuntimeError("the database cannot be reached")
        hub._sessions_ended = cannot_ask
        # A check under way as the database went away may end with the answer it had: count from the first check
        # that could not ask.
        assert await until(failed.is_set, 30)
        checks = hub.checks
        await asyncio.sleep(live_feed.CHECK_SECONDS * 3)
        assert hub.checks == checks and all(s.closed is None for s in sockets)
        hub._sessions_ended = real
        world.sessions.revoke(people[0])
        assert await until(lambda: sockets[0].closed == live_feed.CLOSE_SESSION_ENDED, 5)
        assert [s.closed for s in sockets[1:]] == [None, None]
        await leave_all(sockets)

    world.run(scenario)


def test_a_socket_that_cannot_be_judged_loses_the_signal_and_the_check_goes_on(world):
    admin = world.sessions.person("ADMIN")
    user = world.sessions.person()

    async def scenario():
        sockets = await world.open([admin, user])
        hub = world.hub()
        hub._judge_outside = lambda websocket: 1 / 0
        checks = hub.checks
        assert await until(lambda: hub.checks >= checks + 2)
        world.broker.publish(SIGNAL, signal())
        world.broker.publish(EVENTS, nudge(admin))
        assert await until(lambda: len(owners(sockets[0])) == 1)
        await asyncio.sleep(0.2)
        assert sockets[0].frames("activity") == []
        # The check itself goes on: a session ended now still closes its socket.
        world.sessions.revoke(user)
        assert await until(lambda: sockets[1].closed == live_feed.CLOSE_SESSION_ENDED, 5)
        assert sockets[0].closed is None
        await sockets[0].leave()

    world.run(scenario)


def test_the_socket_closes_at_its_tokens_end(world, monkeypatch):
    """At the token's end itself, not at the next check: no check runs meanwhile here. The token is made once the other
    socket stands, so that only its own socket has to open while it is good, on a slow machine too, and it ends long
    before the first check."""
    monkeypatch.setattr(live_feed, "CHECK_SECONDS", 30.0)
    from app.core.security import create_access_token
    person, other = world.sessions.people(2)

    async def scenario():
        loop = asyncio.get_running_loop()
        stays = (await world.open([other]))[0]
        opened = loop.time()
        person.token = create_access_token({"sub": person.user_id, "username": person.username,
                                            "session_token": person.session_token, "is_temporary": False},
                                           expires_delta=timedelta(seconds=5))
        ends = (await world.open([person]))[0]
        assert await until(lambda: ends.closed is not None, 20)
        assert ends.closed == 1000 and loop.time() - opened < 15
        assert world.hub().checks == 0
        assert stays.closed is None
        await leave_all([ends, stays])

    world.run(scenario)


def test_a_token_ended_by_the_wall_clock_closes_its_socket_at_the_next_check(world, monkeypatch):
    """A token ends by the wall clock, and the loop's own clock can fall behind it (a host that slept, a clock
    stepped forward): each check then closes every socket whose token has ended by the wall clock, whatever the
    timer set as it opened still says."""
    import time as wall
    from app.core.security import create_access_token

    def token(person, lifetime):
        return create_access_token({"sub": person.user_id, "username": person.username,
                                    "session_token": person.session_token, "is_temporary": False},
                                   expires_delta=lifetime)
    person, other = world.sessions.people(2)
    person.token = token(person, timedelta(minutes=10))
    other.token = token(other, timedelta(hours=3))

    async def scenario():
        loop = asyncio.get_running_loop()
        sockets = await world.open([person, other])
        hub = world.hub()
        real = wall.time
        # The wall clock moves an hour on; the loop's clock does not.
        monkeypatch.setattr(wall, "time", lambda: real() + 3600)
        try:
            moved = loop.time()
            assert await until(lambda: sockets[0].closed is not None, 5), "the socket outlived its token"
            took = loop.time() - moved
            world.broker.publish(EVENTS, nudge(person))
            world.broker.publish(EVENTS, nudge(other))
            assert await until(lambda: owners(sockets[1]) == [other.user_id])
            await asyncio.sleep(0.2)
        finally:
            monkeypatch.setattr(wall, "time", real)
        assert sockets[0].closed == 1000 and owners(sockets[0]) == []
        assert took <= live_feed.CHECK_SECONDS + hub.last_check_seconds + 0.5, took
        # A token the wall clock has not reached keeps its socket.
        assert sockets[1].closed is None
        await leave_all(sockets)

    world.run(scenario)


def test_an_activity_right_that_cannot_be_asked_ends_that_signal_only_and_every_session_close_still_happens(world):
    """The Activity right of one account cannot be asked: that account's sockets lose the signal (it fails closed),
    the other accounts keep theirs, and the sessions found ended at the same check close all the same."""
    admin, other_admin = world.sessions.people(2, role="ADMIN")
    user = world.sessions.person()

    async def scenario():
        a, b, u = await world.open([admin, other_admin, user])
        hub = world.hub()
        real = hub._sees_activity

        def rights(user_id, is_temporary, refused):
            if user_id == admin.user_id:
                raise RuntimeError("the right cannot be asked")
            return real(user_id, is_temporary, refused)
        hub._sees_activity = rights
        world.sessions.revoke(user)
        closed = await until(lambda: u.closed == live_feed.CLOSE_SESSION_ENDED, 5)
        assert closed, "a session close waited on another account's right"
        checks = hub.checks
        assert await until(lambda: hub.checks >= checks + 1)
        world.broker.publish(SIGNAL, signal())
        world.broker.publish(EVENTS, nudge(admin))
        assert await until(lambda: len(owners(a)) == 1 and len(b.frames("activity")) == 1)
        await asyncio.sleep(0.3)
        assert a.frames("activity") == [], "the signal reached a socket whose right could not be asked"
        assert [a.closed, b.closed] == [None, None]
        await leave_all([a, b])

    world.run(scenario)


def test_a_session_close_never_waits_for_the_activity_right(world):
    """The sessions found ended are closed before the Activity rights are asked, so however long those take, the
    closes of the same check do not wait for them."""
    admin = world.sessions.person("ADMIN")
    user = world.sessions.person()

    async def scenario():
        a, u = await world.open([admin, user])
        hub = world.hub()
        real = hub._sees_activity
        asked, release = threading.Event(), threading.Event()

        def rights(*key):
            asked.set()
            release.wait(10)
            return real(*key)
        # Between two checks, the next held at a gate until the session has ended and the Activity right of that
        # check takes as long as the test likes. (A check that took its whole wait starts the next at once, so
        # waiting for one to end is not enough: on a loaded host the next may have asked about the sessions already.)
        real_check, at_gate, go = hub._check_once, asyncio.Event(), asyncio.Event()

        async def gated():
            at_gate.set()
            await go.wait()
            return await real_check()
        hub._check_once = gated
        assert await until(at_gate.is_set, 30)
        world.sessions.revoke(user)
        hub._sees_activity = rights
        go.set()
        try:
            closed = await until(lambda: u.closed == live_feed.CLOSE_SESSION_ENDED, 5)
            assert closed, "the session's close waited for the Activity right"
            assert await until(asked.is_set, 5)
        finally:
            release.set()
            del hub._check_once
        assert a.closed is None
        await a.leave()

    world.run(scenario)


def test_each_check_asks_the_denylist_once_for_every_socket_together(world, monkeypatch):
    people = world.sessions.people(50)
    many, one = auth_service.denylisted_tokens, auth_service.is_token_denylisted
    # Each question with the hub's count of checks when it was asked: the hub counts a check as it ends, so a question
    # asked while the count is k is check k + 1's. A check that took the whole wait starts the next at once, which on a
    # loaded host can ask before the test has read the count; the count tells which check each question was.
    asked = {"together": [], "alone": [], "hub": None}

    def together(tokens):
        tokens = list(tokens)
        asked["together"].append((asked["hub"].checks, tokens))
        return many(tokens)

    def alone(token):
        asked["alone"].append(asked["hub"].checks)
        return one(token)

    async def scenario():
        sockets = await world.open(people)
        # The handshakes are done: from the end of one check to the end of the third after it, count the questions.
        hub = asked["hub"] = world.hub()
        monkeypatch.setattr(auth_service, "denylisted_tokens", together)
        monkeypatch.setattr(auth_service, "is_token_denylisted", alone)
        first = hub.checks
        assert await until(lambda: hub.checks > first)
        start = hub.checks
        assert await until(lambda: hub.checks >= start + 3, 30)
        end = hub.checks
        assert [k for k in asked["alone"] if k >= start] == [], asked["alone"]
        # Checks start + 1 to end, each asked once, for every socket together.
        questions = [(k, tokens) for k, tokens in asked["together"] if start <= k < end]
        assert [k for k, _ in questions] == list(range(start, end)), ([k for k, _ in asked["together"]], start, end)
        assert all(sorted(tokens) == sorted(p.session_token for p in people) for _, tokens in questions)
        await leave_all(sockets)

    world.run(scenario)


def test_the_session_check_runs_in_a_thread_of_its_own_never_on_the_loop(monkeypatch):
    """However long the sessions and the Activity rights take to ask, the loop is not held: both are asked in the
    hub's own thread, not on the loop and not in the loop's default pool."""
    import time as clock
    monkeypatch.setattr(live_feed, "CHECK_SECONDS", 0.2)
    threads = {"sessions": [], "rights": []}

    # Each ask takes HOLD: a loop that waited on one would be held that long. The loop's own lateness on a host as
    # loaded as a full test run stays well under half of it.
    HOLD = 1.0

    def sessions_ended(claims_list):
        threads["sessions"].append(threading.current_thread().name)
        clock.sleep(HOLD)
        return [False] * len(claims_list)

    def sees_activity(*key):
        threads["rights"].append(threading.current_thread().name)
        clock.sleep(HOLD)
        return True

    async def main():
        hub = live_feed.for_this_loop(sessions_ended=sessions_ended, sees_activity=sees_activity,
                                      judge_outside=lambda ws: False)
        hub._connect = Broker().client
        viewer = socket_frames.Viewer(user_id="u1", is_temporary=False, sees_activity=True)
        try:
            member = hub.join(_Viewerless(), viewer, session_token="s", user_id="u1", is_temporary=False,
                              refused_outside=False)
            assert await hub.subscribed()
            lag = LoopLag(0.01).start()
            assert await until(lambda: hub.checks >= 3, 60)
            await lag.stop()
            assert member.viewer.sees_activity and member.why is None
            hub.leave(member)
            return lag.worst()
        finally:
            await live_feed.stop()

    worst = run_coroutine(main(), timeout=120)
    assert worst < HOLD / 2, f"the loop was held {worst * 1000:.0f} ms"
    assert len(threads["sessions"]) >= 3 and len(threads["rights"]) >= 3, threads
    assert all(name.startswith("live-socket-check") for name in threads["sessions"] + threads["rights"]), threads


# --------------------------------------------------------------------------- a slow socket, the loop, the pool

def test_a_socket_too_far_behind_is_closed_and_delays_no_other(world, monkeypatch):
    monkeypatch.setattr(live_feed, "QUEUE_FRAMES", 16)
    slow, *others = world.sessions.people(21)

    async def scenario():
        loop = asyncio.get_running_loop()
        sockets = await world.open([slow, *others])
        stalled, rest = sockets[0], sockets[1:]
        stalled.reading.clear()          # its client stops reading: every send to it waits
        for _ in range(8):
            world.broker.publish(EVENTS, nudge(slow))
        sent = loop.time()
        for p in others:
            world.broker.publish(EVENTS, nudge(p))
        # A send that waited on the stalled socket would wait for ever (its client never reads again); the others are
        # served at once, within seconds on a host as loaded as a full test run.
        assert await until(lambda: all(len(s.frames("event")) == 1 for s in rest), 10)
        assert loop.time() - sent < 5.0
        assert stalled.closed is None    # behind, not yet too far
        for _ in range(live_feed.QUEUE_FRAMES + 2):
            world.broker.publish(EVENTS, nudge(slow))
        assert await until(lambda: stalled.closed is not None, 5)
        assert stalled.closed == live_feed.CLOSE_BEHIND == 1013
        # Everyone else is untouched, and still served.
        for p in others:
            world.broker.publish(EVENTS, nudge(p))
        assert await until(lambda: all(len(s.frames("event")) == 2 for s in rest), 10)
        assert all(s.closed is None for s in rest)
        assert world.hub().stats()["open"] == len(rest)
        await leave_all(rest)

    world.run(scenario)


def test_a_burst_for_one_account_reaches_it_whole_and_in_order(world):
    """Many messages handed out in one turn go into the socket's queue faster than one a turn did: a client that reads
    is not taken for one that fell behind."""
    person = world.sessions.person()

    async def scenario():
        [s] = await world.open([person])
        for k in range(1000):
            world.broker.publish(EVENTS, nudge(person, notification_type=f"n{k}"))
        assert await until(lambda: len(s.frames("event")) == 1000 or s.closed is not None, 20)
        assert s.closed is None
        assert [f["event"]["notification_type"] for f in s.frames("event")] == [f"n{k}" for k in range(1000)]
        await s.leave()

    world.run(scenario)


class _CountingPool(ThreadPoolExecutor):
    def __init__(self):
        super().__init__(max_workers=8)
        self.submitted = 0

    def submit(self, fn, /, *args, **kwargs):
        self.submitted += 1
        return super().submit(fn, *args, **kwargs)


def test_the_loop_stays_responsive_and_its_default_pool_unused_with_500_sockets(world):
    people = world.sessions.people(500)
    admin = world.sessions.person("ADMIN")

    async def scenario():
        pool = _CountingPool()
        asyncio.get_running_loop().set_default_executor(pool)
        sockets = await world.open(people + [admin], timeout=120)
        # At the handshake each socket goes off the loop twice (its session's checks, then whether it may see the
        # Activity signal); nothing after.
        assert pool.submitted == 2 * len(sockets)
        late = []
        while len(late) < 3 and not (late and late[-1] < 0.5):
            burst = len(late) + 1
            lag = LoopLag(0.01).start()
            checks = world.hub().checks
            # A burst: one frame for every account and fifty signals, read by the subscription at once.
            for p in people:
                world.broker.publish(EVENTS, nudge(p))
            for _ in range(50):
                world.broker.publish(SIGNAL, signal())
            assert await until(lambda: all(len(s.frames()) >= burst for s in sockets[:-1]) and
                               len(sockets[-1].frames("activity")) == 50 * burst, 30)
            assert await until(lambda: world.hub().checks >= checks + 3, 10)
            await lag.stop()
            late.append(lag.worst())
        assert pool.submitted == 2 * len(sockets), "the default thread pool was used after the handshakes"
        # About 10 ms here unloaded (the timer's own step). Half a second of the loop's own work comes with every burst;
        # a computer that is busy with other things is late now and then.
        assert late[-1] < 0.5, f"the loop was late in every burst, by {[round(x * 1000) for x in late]} ms"
        assert all(s.closed is None for s in sockets)
        await leave_all(sockets)
        pool.shutdown(wait=False)

    world.run(scenario)


# --------------------------------------------------------------------------- Redis going away

def test_the_subscription_survives_redis_going_away_and_comes_back(world):
    ana, ben = world.sessions.people(2)

    async def scenario():
        sockets = await world.open([ana, ben])
        hub = world.hub()
        world.broker.publish(EVENTS, nudge(ana))
        assert await until(lambda: len(owners(sockets[0])) == 1)
        world.broker.drop()
        assert await until(lambda: hub.stats()["subscription"] in (live_feed.DOWN, live_feed.CONNECTING))
        assert world.broker.publish(EVENTS, nudge(ana)) == 0       # published while it is away: lost
        await asyncio.sleep(0.5)
        # The sockets stay open, and learn nothing meanwhile.
        assert [s.closed for s in sockets] == [None, None]
        assert [len(s.frames()) for s in sockets] == [1, 0] and [s.errors() for s in sockets] == [[], []]
        world.broker.restore()
        assert await until(lambda: hub.stats()["subscription"] == live_feed.SUBSCRIBED, 5)
        assert len(world.broker.open) == 1 and world.broker.most_open == 1
        world.broker.publish(EVENTS, nudge(ben))
        world.broker.publish(EVENTS, nudge(ana))
        assert await until(lambda: owners(sockets[0]) == [ana.user_id] * 2 and owners(sockets[1]) == [ben.user_id])
        await leave_all(sockets)

    world.run(scenario)


def test_once_redis_is_back_every_socket_open_meanwhile_is_told_to_catch_up_once(world):
    """What is published while the subscription is down is lost, so once it stands again each socket that receives
    frames and stayed open is sent one catch-up frame, which carries nothing, and stays open; its page fetches again
    what it shows. A temporary credential's socket is sent none; a socket opened after the subscription stands again
    is sent none; the first subscription sends none; a second outage sends one more."""
    ana, ben, cy = world.sessions.people(3)
    temporary = world.sessions.temporary(ana)

    async def scenario():
        sockets = await world.open([ana, ben, temporary])
        hub = world.hub()
        world.broker.publish(EVENTS, nudge(ana))
        assert await until(lambda: owners(sockets[0]) == [ana.user_id])
        assert [s.catch_ups() for s in sockets] == [0, 0, 0], "the first subscription sends none"
        world.broker.drop()
        assert await until(lambda: hub.stats()["subscription"] in (live_feed.DOWN, live_feed.CONNECTING))
        world.broker.restore()
        assert await until(lambda: [s.catch_ups() for s in sockets[:2]] == [1, 1], 5)
        assert [f for f in sockets[1].sent if isinstance(f, dict) and f.get("type") == "catch_up"] == [
            {"type": "catch_up"}], "it carries nothing"
        [late] = await world.open([cy])
        world.broker.publish(EVENTS, nudge(cy))
        assert await until(lambda: owners(late) == [cy.user_id])
        await asyncio.sleep(0.2)
        assert [s.catch_ups() for s in sockets] == [1, 1, 0] and late.catch_ups() == 0
        assert [s.closed for s in sockets + [late]] == [None] * 4
        world.broker.drop()
        assert await until(lambda: hub.stats()["subscription"] in (live_feed.DOWN, live_feed.CONNECTING))
        world.broker.restore()
        assert await until(lambda: [s.catch_ups() for s in sockets[:2] + [late]] == [2, 2, 1], 5)
        await asyncio.sleep(0.2)
        assert sockets[2].catch_ups() == 0 and [s.catch_ups() for s in sockets[:2] + [late]] == [2, 2, 1]
        assert [s.closed for s in sockets + [late]] == [None] * 4
        await leave_all(sockets + [late])

    world.run(scenario)


def test_a_socket_opened_while_redis_is_away_is_refused_as_before_and_a_temporary_one_is_not(world):
    owner = world.sessions.person()
    temporary = world.sessions.temporary(owner)

    async def scenario():
        world.broker.up = False
        refused = await Socket(S.app, owner).open()
        assert await until(lambda: refused.closed is not None, 10)
        # As when each socket subscribed for itself: told it is connected, then that something failed, then closed.
        assert [f.get("type") for f in refused.sent] == ["connected", "error"]
        assert refused.errors() == ["Internal error"] and refused.closed == 1000
        [t] = await world.open([temporary])
        assert t.closed is None
        world.broker.restore()
        [again] = await world.open([owner])
        world.broker.publish(EVENTS, nudge(owner))
        assert await until(lambda: owners(again) == [owner.user_id])
        await leave_all([t, again])

    world.run(scenario)


def test_a_connection_that_answers_no_ping_is_made_again(world, monkeypatch):
    monkeypatch.setattr(live_feed, "PING_AFTER_SECONDS", 0.3)
    monkeypatch.setattr(live_feed, "PONG_WITHIN_SECONDS", 0.3)
    monkeypatch.setattr(live_feed, "READ_SECONDS", 0.05)
    person = world.sessions.person()

    async def scenario():
        [s] = await world.open([person])
        await asyncio.sleep(1.0)
        assert world.broker.clients == 1, "a connection that answers its pings was made again"
        world.broker.answers_pings = False
        assert await until(lambda: world.broker.clients >= 2, 5)
        world.broker.answers_pings = True
        assert await until(lambda: world.hub().stats()["subscription"] == live_feed.SUBSCRIBED)
        assert len(world.broker.open) == 1
        world.broker.publish(EVENTS, nudge(person))
        assert await until(lambda: owners(s) == [person.user_id])
        # A connection taken for dropped lost what was published meanwhile, as a drop does: the socket catches up.
        assert await until(lambda: s.catch_ups() >= 1) and s.closed is None
        await s.leave()

    world.run(scenario)


def test_a_message_that_is_not_json_reaches_no_socket_and_closes_none(world):
    person = world.sessions.person()

    async def scenario():
        [s] = await world.open([person])
        world.broker.publish(EVENTS, "{not json")
        world.broker.publish(EVENTS, nudge(person))
        assert await until(lambda: owners(s) == [person.user_id])
        assert s.closed is None
        await s.leave()

    world.run(scenario)


def test_the_servers_end_closes_every_socket_and_the_subscription(world):
    people = world.sessions.people(5)

    async def scenario():
        sockets = await world.open(people)
        await live_feed.stop()
        assert await until(lambda: all(s.closed == 1000 for s in sockets), 5)
        assert world.broker.open == []

    world.run(scenario)


# --------------------------------------------------------------------------- one hub per process

class _Viewerless:
    """A socket as the hub holds it, without the application: enough for the hub's own bookkeeping."""
    scope = {}


def test_each_server_process_has_a_subscription_of_its_own():
    """Each web process runs its own event loop, and each loop's hub makes its own subscription: Redis gives every
    subscriber every message, so no process needs another's sockets."""
    brokers = [Broker(), Broker()]
    results, errors = [None, None], []
    # The second process starts once the first holds its hub, and both hold theirs until both are served.
    made = threading.Event()
    both = threading.Barrier(2, timeout=15)
    frame_sent = {"event": {"type": "notification", "owner_user_id": "u1"}}

    def one_process(n):
        broker = brokers[n]

        async def main():
            loop = asyncio.get_running_loop()
            if n == 1:
                assert await loop.run_in_executor(None, made.wait, 15)
            hub = live_feed.for_this_loop(sessions_ended=lambda claims: [False] * len(claims),
                                          sees_activity=lambda *a: False, judge_outside=lambda ws: False)
            made.set()
            try:
                hub._connect = broker.client
                viewer = socket_frames.Viewer(user_id="u1", is_temporary=False, sees_activity=False)
                member = hub.join(_Viewerless(), viewer, session_token="s", user_id="u1", is_temporary=False,
                                  refused_outside=False)
                assert await asyncio.wait_for(hub.subscribed(), 10)
                await loop.run_in_executor(None, both.wait)
                broker.publish(EVENTS, frame_sent)
                frame = await asyncio.wait_for(member.next_frame(), 5)
                hub.leave(member)
                await loop.run_in_executor(None, both.wait)
                return hub, frame
            finally:
                await live_feed.stop()
        try:
            results[n] = run_coroutine(main())
        except BaseException as e:  # noqa: BLE001 -- reported below
            errors.append(f"{n}: {type(e).__name__}: {e}")
            both.abort()

    threads = [threading.Thread(target=one_process, args=(n,)) for n in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert errors == [] and None not in results
    assert results[0][0] is not results[1][0]
    assert [b.clients for b in brokers] == [1, 1]
    assert [frame for _hub, frame in results] == [frame_sent, frame_sent]


def test_a_subscription_made_again_at_once_waits_for_the_last_one_to_close():
    """The last socket that receives frames leaves and the next comes at once, while the old subscription is still
    closing: the new one is made only once the old one has closed, and the socket waits for the new one."""
    broker = Broker()
    broker.close_seconds = 0.3
    nudge_u1 = {"event": {"type": "notification", "owner_user_id": "u1"}}

    async def main():
        hub = live_feed.for_this_loop(sessions_ended=lambda claims: [False] * len(claims),
                                      sees_activity=lambda *a: False, judge_outside=lambda ws: False)
        hub._connect = broker.client
        viewer = socket_frames.Viewer(user_id="u1", is_temporary=False, sees_activity=False)

        def join(session_token):
            return hub.join(_Viewerless(), viewer, session_token=session_token, user_id="u1", is_temporary=False,
                            refused_outside=False)
        try:
            first = join("s1")
            assert await hub.subscribed()
            hub.leave(first)
            second = join("s2")
            assert await hub.subscribed()
            assert broker.clients == 2 and broker.most_open == 1 and len(broker.open) == 1
            broker.publish(EVENTS, nudge_u1)
            assert await asyncio.wait_for(second.next_frame(), 5) == nudge_u1
            hub.leave(second)
        finally:
            await live_feed.stop()

    run_coroutine(main())


def test_a_subscription_waits_for_every_earlier_one_still_closing_and_keeps_its_state():
    """Sockets come and go while an old subscription is still closing: one reader is cancelled while it waits for
    that subscription, and the next socket's reader must wait for every earlier one, not only the last. So there is
    never more than one subscription, and the old one's end does not mark the new one idle (which would refuse every
    socket after it)."""
    broker = Broker()
    broker.close_seconds = 0.3
    nudge_u1 = {"event": {"type": "notification", "owner_user_id": "u1"}}

    async def main():
        hub = live_feed.for_this_loop(sessions_ended=lambda claims: [False] * len(claims),
                                      sees_activity=lambda *a: False, judge_outside=lambda ws: False)
        hub._connect = broker.client
        viewer = socket_frames.Viewer(user_id="u1", is_temporary=False, sees_activity=False)

        def join(session_token):
            return hub.join(_Viewerless(), viewer, session_token=session_token, user_id="u1", is_temporary=False,
                            refused_outside=False)
        try:
            first = join("s1")
            assert await hub.subscribed()
            hub.leave(first)              # its subscription closes, slowly
            second = join("s2")           # its reader waits for that close...
            hub.leave(second)             # ...and is cancelled while it waits
            third = join("s3")
            assert await hub.subscribed()
            await asyncio.sleep(broker.close_seconds + 0.3)   # every earlier subscription has closed by now
            assert broker.most_open == 1 and len(broker.open) == 1, (broker.most_open, len(broker.open))
            assert hub.stats()["subscription"] == live_feed.SUBSCRIBED
            fourth = join("s4")
            assert await hub.subscribed(timeout=1), "a socket was refused while the subscription stood"
            broker.publish(EVENTS, nudge_u1)
            assert await asyncio.wait_for(third.next_frame(), 5) == nudge_u1
            assert await asyncio.wait_for(fourth.next_frame(), 5) == nudge_u1
            hub.leave(third)
            hub.leave(fourth)
        finally:
            await live_feed.stop()

    run_coroutine(main())


def test_a_socket_that_ends_before_it_sends_is_sent_nothing_that_was_waiting():
    """A socket can end (its session, its token) while it still waits for the subscription, before its own task
    sends anything, with frames already queued: what was queued is not sent after the end."""
    async def main():
        hub = live_feed.for_this_loop(sessions_ended=lambda claims: [False] * len(claims),
                                      sees_activity=lambda *a: False, judge_outside=lambda ws: False)
        hub._connect = Broker().client
        viewer = socket_frames.Viewer(user_id="u1", is_temporary=False, sees_activity=False)
        try:
            member = hub.join(_Viewerless(), viewer, session_token="s", user_id="u1", is_temporary=False,
                              refused_outside=False)
            assert member.sender is None
            member.offer({"event": {"type": "notification", "owner_user_id": "u1", "n": 1}})
            member.offer({"event": {"type": "notification", "owner_user_id": "u1", "n": 2}})
            member.end(live_feed.SESSION_ENDED)
            assert await asyncio.wait_for(member.next_frame(), 1) is None
            assert member.close_code == live_feed.CLOSE_SESSION_ENDED
            hub.leave(member)
        finally:
            await live_feed.stop()

    run_coroutine(main())


# --------------------------------------------------------------------------- the denylist, all at once

def test_the_denylist_is_asked_about_every_socket_in_one_call(monkeypatch):
    from app.core.session_hash_utils import hash_session_token
    asked = []

    class _Redis:
        def mget(self, keys):
            asked.append(list(keys))
            return ["1" if k.endswith(hash_session_token("out")) else None for k in keys]

    monkeypatch.setattr(auth_service, "redis_client", _Redis())
    monkeypatch.setattr(auth_service, "_cache_guard_is_open", lambda now: False)
    real = auth_service.denylisted_tokens
    assert real(["in", "out", "", None, "in"]) == [False, True, False, False, False]
    assert len(asked) == 1 and len(asked[0]) == 3
    assert all(k.startswith("denylist:session:") for k in asked[0])
    # Redis unreachable, or its guard open: nothing is taken for signed out (as for one session's check).
    monkeypatch.setattr(auth_service, "redis_client", type("Down", (), {"mget": lambda self, k: 1 / 0})())
    assert real(["in", "out"]) == [False, False]
    monkeypatch.setattr(auth_service, "_cache_guard_is_open", lambda now: True)
    assert real(["in", "out"]) == [False, False]


def test_the_monitoring_metrics_report_the_live_sockets():
    import inspect
    source = inspect.getsource(S.get_monitoring_metrics)
    for line in ('"liveSockets": live_sockets["open"]', '"liveSocketsReceiving": live_sockets["receiving"]',
                 '"liveFeed": live_sockets["subscription"]', "live_sockets = _live_feed.stats()"):
        assert line in source, line
    assert live_feed.stats() == {"open": 0, "receiving": 0, "subscription": live_feed.IDLE}
