"""Notices of calls and messages through the browsers' push services, offline on a real database
(app/core/push_notices.py, the routes that call it in app/api/chat_router.py and app/api/push_router.py, and every
way a sign-in ends in app/api/api_server.py).

  * who gets a notice: the other members of the conversation, never the person whose action it was, never someone
    who muted it (a message), never a device whose sign-in ended, an account turned off, or a device past its
    sign-in's renewal limit; a secure room that asks for a second factor only devices whose sign-in had one;
  * what it says: who wrote or called and what happened, never the text; nobody where the person hides names; a
    secure room's names nothing and opens the front page, and its calls ring nobody;
  * how often: one notice a minute for each conversation and person, each replacing the last on the device; one for
    each call and person; none of a message or a ring while a page of the vault is in front of the person, a missed
    call whatever the pages;
  * the device list: an address the rule refuses or keys that are not keys refused, an address another account holds
    refused, at most ten devices a person (the oldest goes), a renewed sign-in keeps its devices;
  * what ends a device: a 404 or 410 (or an address the rule now refuses) at a send, a sign-out on the device, a
    revocation of the account's sessions (a sign-out everywhere, a lock, a password reset, a provider's logout), a
    second factor of the person's own changed (the devices whose sign-in had ended), a deactivation, the account's deletion, turning notices off on the device, the end of the renewal limit (the
    pruner), and the administrator's switch turned off (the change itself, every send and the pruner);
  * through the routes, to a push service on this host: a message, a missed call, a group call missed, each one
    encrypted request per device, which the service reads back with the browser's keys.
"""
import contextlib
import inspect
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from starlette.requests import Request
from starlette.responses import Response

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from _call_keyed import V1, key_of  # noqa: E402
from _fake_push_service import HOST, Browser, push_service  # noqa: E402
from _lua_redis import LuaRedis  # noqa: E402
from test_chat_core import _db, _direct, _group, _me, room  # noqa: E402,F401
from test_host_accounts import _host, _insert, _named, _person, _rows, world  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import push_notices as pn  # noqa: E402
from app.core import push_settings  # noqa: E402
from app.core import web_push as wp  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit

_REAL_LATER = pn.later          # the fixture below replaces it; the tests of the lanes put it back
from app.api import chat_router as _chat_router  # noqa: E402
_REAL_AFTER = _chat_router._after    # the same for the server's looks at rings

BRAND = "Team Vault"
TAB_A = "tabAAAAAAAAAAAAA"
TAB_B = "tabBBBBBBBBBBBBB"


class FakeRedis:
    """The calls the notices make of the cache, with a clock the test moves."""

    def __init__(self):
        self.now = time.time()
        self.sets = {}
        self.keys = {}
        self.hashes = {}

    def zadd(self, key, mapping):
        self.sets.setdefault(key, {}).update(mapping)

    def zremrangebyscore(self, key, low, high):
        s = self.sets.get(key, {})
        for k in [k for k, v in s.items() if v <= float(high)]:
            del s[k]

    def zremrangebyrank(self, key, start, stop):
        pass

    def expire(self, key, seconds):
        if key in self.hashes:
            self.keys[key] = self.now + seconds

    def zrem(self, key, member):
        self.sets.get(key, {}).pop(member, None)

    def zcount(self, key, low, high):
        return sum(1 for v in self.sets.get(key, {}).values() if v >= float(low))

    def set(self, key, value, nx=False, ex=None):
        until = self.keys.get(key)
        if nx and until is not None and until > self.now:
            return None
        self.keys[key] = self.now + (ex or 10 ** 9)
        return True

    def delete(self, *keys):
        for key in keys:
            for held in (self.sets, self.keys, self.hashes):
                held.pop(key, None)

    def exists(self, key):
        return int(self.keys.get(key, 0) > self.now)

    def _over(self, key):                                     # a hash whose time is up is gone
        if key in self.hashes and self.keys.get(key, self.now) < self.now:
            self.delete(key)

    def hset(self, key, field, value):
        self._over(key)
        self.hashes.setdefault(key, {})[field] = str(value)

    def hgetall(self, key):
        self._over(key)
        return dict(self.hashes.get(key, {}))

    def eval(self, script, numkeys, *keys_and_args):
        for key in keys_and_args[:numkeys]:
            self._over(key)
        lua = LuaRedis(lambda: self.now)
        lua.values = self.hashes
        return lua.eval(script, numkeys, *keys_and_args)


def starting(tab):
    """What a page of this release asks a call with, and below what it answers or joins one with."""
    return _chat_router.CallStart(kind="audio", device=tab, media=V1, key=key_of(tab))


def joining(tab):
    return _chat_router.CallDevice(device=tab, media=V1, key=key_of(tab))


@pytest.fixture
def push(room, monkeypatch):
    """ada, bob, cy, dee in a direct conversation (ada and bob, ``cid``) and a group (all four, ``gid``); notices on;
    every send recorded in ``sent`` (endpoint, notice, ttl, urgency) and answered from ``answer`` (SENT by default);
    every job the routes hand over kept in ``jobs``, every look at a ring once its time is up in ``timers``. A call
    a job names counts as still ringing or going on (the tests of that check put the real one back:
    ``real_call_going``); no back-off on any host is left from another test."""
    w = room
    w.set(CALLS=True, CALL_VIDEO=True, GROUP_CALLS=True)
    w.redis = FakeRedis()
    monkeypatch.setattr(pn, "_redis", lambda: w.redis)
    from app.core import rate_limiter, redis_guard
    # A cache found down by an earlier test (the limiter's breaker, the guard's own memory): not this test's.
    monkeypatch.setattr(redis_guard, "_guard_open_until", 0.0)
    monkeypatch.setattr(rate_limiter, "_cb_is_open", lambda now: False)
    w.on = True
    monkeypatch.setattr(push_settings, "enabled", lambda: w.on)
    monkeypatch.setattr(wp, "extra_hosts", lambda: (HOST,))            # the push service of the tests' browsers
    monkeypatch.setattr(pn, "_brand_name", lambda db: BRAND)
    w.sent, w.answer, w.jobs = [], {}, []

    def send(sub, notice, *, ttl, urgency="normal", private_key=None, timeout=8, answer=None):
        w.sent.append((sub.endpoint, json.loads(notice.decode("utf-8")), ttl, urgency))
        return w.answer.get(sub.endpoint, wp.SENT)

    w.send = send
    w.real_call_going = pn._call_going
    monkeypatch.setattr(pn, "_call_going", lambda job: True)
    monkeypatch.setattr(pn, "_backoff", {})
    monkeypatch.setattr(pn, "_busy_seen", {})
    monkeypatch.setattr(pn, "later", lambda job: w.jobs.append(job))
    monkeypatch.setattr(chat, "nudge", lambda *a, **k: None)
    from app.core import calls, group_calls
    monkeypatch.setattr(calls, "nudge", lambda *a, **k: None)
    monkeypatch.setattr(group_calls, "nudge", lambda *a, **k: None)
    from app.api import chat_router
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)
    # A ring's look once its time is up is kept, not started on a timer (the test of it runs it).
    w.timers = []
    monkeypatch.setattr(chat_router, "_after", lambda seconds, fn, *args: w.timers.append((seconds, fn, args)))
    # The server has been up for longer than a place in a group call may stay silent.
    monkeypatch.setattr(group_calls, "_STARTED", datetime(2000, 1, 1), raising=False)
    monkeypatch.setattr(group_calls, "_LAST_HEARD", None, raising=False)
    monkeypatch.setattr(group_calls, "_RESUMED", None, raising=False)
    w.cid, _ = _direct(w, w.ada, w.bob)
    w.gid = _group(w, w.ada, "Team", [w.bob, w.cy, w.dee])
    return w


def _sign_in(w, who, *, revoked=False):
    """A session of ``who``, signed in without a passkey: (its id, its plain token)."""
    token = uuid.uuid4().hex
    sid = _insert(w, "active_sessions", session_token=hash_session_token(token), user_id=who,
                  ip_address="198.51.100.7", is_active=True, revoked=revoked, passkey_id="none")
    return sid, token


def _device(w, who, *, session=None, second_factor=False, until=None, kept_until=None, path=None):
    """A device of ``who`` with notices on: (its browser, its session id, the session's plain token). Its sign-in's
    token ends at ``until`` (in an hour), its renewal limit at ``kept_until`` (in a day)."""
    sid, token = session or _sign_in(w, who)
    browser = Browser(path or f"ok/{uuid.uuid4().hex}")
    with _db(w) as db:
        pn.subscribe(db, _me(db, who), db.get(m.ActiveSession, sid), endpoint=browser.endpoint, p256dh=browser.p256dh,
                     auth=browser.auth, second_factor=second_factor,
                     until=until or datetime.utcnow() + timedelta(hours=1),
                     kept_until=kept_until or datetime.utcnow() + timedelta(hours=24))
        db.commit()
    return browser, sid, token


def _said(w) -> str:
    """What the notices sent said, as one text; not the devices' addresses, which are random and may hold any letters
    (a name looked for in them could be found by chance)."""
    return json.dumps([sent[1] for sent in w.sent])


def _words_said(w) -> str:
    """_said with every run of eight or more hex digits and hyphens (an id, a tag made of one) put as one mark: a name
    made of the letters a to f (ada) is found in a random id now and then, and is looked for in the words alone."""
    return re.sub(r"[0-9a-f-]{8,}", "#", _said(w))


def _devices(w, who=None):
    rows = _rows(w, "push_subscriptions", **({"user_id": who} if who is not None else {}))
    return sorted(r["endpoint"] for r in rows)


def _deliver(w, job=None, *, now=None):
    """Every job the routes handed over (or ``job``), delivered now (or at ``now``); the sends recorded in
    ``w.sent``."""
    jobs = [job] if job is not None else list(w.jobs)
    w.jobs.clear()
    for j in jobs:
        pn.deliver(j, send=w.send, now=now)


def _post(w, who, cid, text="hello", session=None):
    from app.api import chat_router
    with _db(w) as db:
        me = _me(db, who)
        me._session_token = session[1] if session else None
        chat_router.send_message(cid, chat_router.NewMessage(text=text), None, current_user=me, db=db)


def _to(w, browser):
    return [n for e, n, _t, _u in w.sent if e == browser.endpoint]


def _but_when(notices):
    """The notices without the time each was made, which is now."""
    assert all(abs(n["at"] / 1000 - time.time()) < 60 for n in notices)
    return [{k: v for k, v in n.items() if k != "at"} for n in notices]


# --------------------------------------------------------------------------- who gets a notice, and what it says

def test_a_message_notifies_the_other_members_never_the_writer_nor_who_muted_it_and_never_says_the_text(push):
    w = push
    devices = {who: _device(w, who)[0] for who in (w.ada, w.bob, w.cy, w.dee)}
    with _db(w) as db:
        chat.set_muted(db, _me(db, w.cy), w.gid, True)
        db.commit()
    _post(w, w.ada, w.gid, "the secret plan for monday")
    _deliver(w)
    assert _to(w, devices[w.ada]) == [] and _to(w, devices[w.cy]) == []
    for who in (w.bob, w.dee):
        assert _but_when(_to(w, devices[who])) == [
            {"v": 1, "kind": "message", "title": "ada", "body": "New message in a group", "tag": f"chat-{w.gid}",
             "url": f"/#chat={w.gid}", "ring": False, "seq": 2}]
    assert "secret" not in _said(w) and "Team" not in _said(w)
    assert {(t, u) for _e, _n, t, u in w.sent} == {(pn.TTL_MESSAGE, "normal")}


def test_a_device_whose_session_was_revoked_or_whose_account_is_off_or_past_its_limit_gets_nothing(push):
    """A revoked session's devices are deleted with the revocation; one left behind still gets nothing, as an account
    turned off and a device past its sign-in's renewal limit."""
    w = push
    ended, sid, _ = _device(w, w.bob)
    late, _, _ = _device(w, w.bob, until=datetime.utcnow() - timedelta(hours=2),
                         kept_until=datetime.utcnow() - timedelta(seconds=1))
    live, _, _ = _device(w, w.bob)
    with w.engine.begin() as c:
        t = w.md.tables["active_sessions"]
        c.execute(t.update().where(t.c.id == sid).values(revoked=True))
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert [e for e, *_ in w.sent] == [live.endpoint]
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.bob).values(is_active=False))
    w.sent.clear()
    w.redis.keys.clear()
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert w.sent == []


def test_names_hidden_leave_out_who_on_every_device_of_the_person(push):
    w = push
    one, _, _ = _device(w, w.bob)
    with _db(w) as db:
        pn.set_hide_names(db, _me(db, w.bob), True)
        db.commit()
    two, _, _ = _device(w, w.bob)                       # a device added later keeps the person's choice
    _post(w, w.ada, w.cid)
    _deliver(w)
    for browser in (one, two):
        (notice,) = _to(w, browser)
        assert (notice["title"], notice["body"]) == (BRAND, "New message")
    assert "ada" not in _words_said(w)


def test_hiding_names_is_the_persons_choice_with_or_without_devices(push):
    """The choice is the person's, not a device's: it can be made before any device has notices on, it survives
    every device going (the administrator's switch off deletes them all), and a device turned on afterwards keeps
    it without being told. Other preferences stay as they were."""
    from app.api import api_server
    w = push
    with _db(w) as db:
        db.add(m.UserPreference(user_id=w.bob, preferences={"theme": "dark"}))
        db.commit()
        assert pn.state(db, _me(db, w.bob))["hide_names"] is False
        pn.set_hide_names(db, _me(db, w.bob), True)              # no device yet
        db.commit()
        assert pn.state(db, _me(db, w.bob)) == {"devices": 0, "this_device": False, "hide_names": True}
    _device(w, w.bob)
    with _db(w) as db:
        pn.forget_all(db)
        db.commit()
    assert _devices(w, w.bob) == []
    browser, _, _ = _device(w, w.bob)                          # turned on again, with nothing said about names
    _post(w, w.ada, w.cid)
    _deliver(w)
    (shown,) = _to(w, browser)
    assert (shown["title"], shown["body"]) == (BRAND, "New message")
    with _db(w) as db:
        prefs = db.get(m.UserPreference, w.bob).preferences
        assert prefs == {"theme": "dark", pn.HIDE_NAMES_PREF: "on"}
        # A save of the display preferences (PUT /users/me/preferences) keeps it, and cannot set it.
        assert api_server._sanitize_preferences(prefs) == prefs
        assert pn.HIDE_NAMES_PREF not in api_server.PreferencesUpdate.model_fields
        pn.set_hide_names(db, _me(db, w.bob), False)
        db.commit()
        assert db.get(m.UserPreference, w.bob).preferences == {"theme": "dark", pn.HIDE_NAMES_PREF: "off"}
    w.redis.keys.clear()
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert _to(w, browser)[-1]["title"] == "ada"


def _make_room(w, conv_id, *, second_factor):
    rid = _insert(w, "rooms", enc_name="sealed", state="active", created_at=datetime.utcnow(),
                  require_second_factor=second_factor)
    with w.engine.begin() as c:
        t = w.md.tables["chat_conversations"]
        c.execute(t.update().where(t.c.id == conv_id).values(room_id=rid, channel="general"))
    return rid


def test_the_worker_opens_the_pages_a_notice_may_name_and_no_other():
    """The service worker follows a notice's address only to a chat or to the Rooms page: the server's own two.
    Mutation: #rooms left out of the worker's rule: caught."""
    import pathlib
    import re
    worker = (pathlib.Path(__file__).resolve().parents[1] / "static/js/download-sw.js").read_text(encoding="utf-8")
    rule = re.compile(re.search(r"const NOTICE_URL = /(.+)/;", worker).group(1).replace(r"\/", "/"))
    chat = "/#chat=12345678-1234-1234-1234-123456789abc"
    assert all(rule.match(url) for url in ("/", "/#rooms", "/#calendar", chat))
    assert not any(rule.match(url) for url in ("/#users", "/#rooms/x", "/#calendar/x", "//evil.example", "https://evil.example/", ""))


def test_a_secure_rooms_notice_names_nothing_and_its_calls_ring_nobody(push):
    w = push
    _make_room(w, w.gid, second_factor=False)
    bob, _, _ = _device(w, w.bob)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob),)))
    _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    _deliver(w, pn.Job(pn.RING, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    _deliver(w, pn.Job(pn.GROUP_MISSED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert _but_when(_to(w, bob)) == [
        {"v": 1, "kind": "message", "title": BRAND, "body": "New message in a secure room", "tag": "room-message",
         "url": "/#rooms", "ring": False},
        {"v": 1, "kind": "group_missed", "title": BRAND, "body": "Missed call in a secure room", "tag": "room-call",
         "url": "/#rooms", "ring": False},
    ]
    assert str(w.gid) not in _said(w) and "ada" not in _words_said(w)


def test_a_room_that_asks_for_a_second_factor_notifies_only_devices_signed_in_with_one(push):
    w = push
    _make_room(w, w.gid, second_factor=True)
    without, _, _ = _device(w, w.bob)
    with_it, _, _ = _device(w, w.bob, second_factor=True)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob),)))
    assert [e for e, *_ in w.sent] == [with_it.endpoint]
    assert _to(w, without) == []


# --------------------------------------------------------------------------- how often

def test_one_notice_a_minute_for_each_conversation_and_person(push):
    w = push
    bob, _, _ = _device(w, w.bob)
    for _ in range(3):
        _post(w, w.ada, w.cid)
    _post(w, w.ada, w.gid)
    _deliver(w)
    assert [n["tag"] for n in _to(w, bob)] == [f"chat-{w.cid}", f"chat-{w.gid}"]
    w.redis.now += pn.RATE_SECONDS + 1
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert [n["tag"] for n in _to(w, bob)] == [f"chat-{w.cid}", f"chat-{w.gid}", f"chat-{w.cid}"]


def test_a_notice_that_reached_none_of_the_persons_devices_holds_back_no_other(push):
    """The minute's allowance of a conversation, and a group call's start, count only once a notice was sent: when
    every device's push service failed, or was waiting out a "too many", the next message, or the group's next call,
    is told; once one was sent, the allowance holds as before."""
    w = push
    phone, _, _ = _device(w, w.bob)
    tablet, _, _ = _device(w, w.bob)
    def both(text):
        _post(w, w.ada, w.cid, text)
        _deliver(w)
        _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))

    w.answer = {phone.endpoint: wp.FAILED, tablet.endpoint: wp.FAILED}
    both("hello")
    assert len(w.sent) == 4 and _to(w, phone) and _to(w, tablet)
    w.answer, w.sent[:] = {tablet.endpoint: wp.FAILED}, []
    both("again")
    assert sorted(n["kind"] for n in _to(w, phone)) == ["group_started", "message"]
    w.answer, w.sent[:] = {}, []
    both("and again")                                              # one reached the phone: the minute holds
    assert w.sent == []


@pytest.mark.parametrize("fails", ["reading the names", "deriving the key", "closing the plan's session"])
def test_a_notice_lost_to_a_failure_after_its_allowance_was_taken_holds_back_no_other(push, monkeypatch, fails):
    """The database fails while a notice's words are read, or as the session they were read in ends (its commit),
    or the sending key cannot be derived, after the person's minute (or a group call's five minutes) was taken: that
    notice is lost, and the next message, or the group's next call, is told all the same."""
    from app.core import database
    w = push
    phone, _, _ = _device(w, w.bob)
    target = {"reading the names": (pn, "hiding_names"), "deriving the key": (wp, "derive_private_key"),
              "closing the plan's session": (database, "get_db_context")}[fails]
    real = getattr(*target)

    def broken(*a, **k):
        raise RuntimeError("the database went away")

    @contextlib.contextmanager
    def ends_broken():
        with real() as db:
            yield db
        raise RuntimeError("the database went away")
    monkeypatch.setattr(*target, ends_broken if fails == "closing the plan's session" else broken)
    for job in (pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)),
                pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4()))):
        with pytest.raises(RuntimeError):
            _deliver(w, job)
    assert w.sent == []
    monkeypatch.setattr(*target, real)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert sorted(n["kind"] for n in _to(w, phone)) == ["group_started", "message"]


def test_no_message_or_ring_while_a_page_is_in_front_of_the_person_but_a_missed_call_always(push):
    w = push
    bob, _, _ = _device(w, w.bob)
    pn.mark_here(w.bob, "pageAAAAAAAA", True, now=time.time())
    call = str(uuid.uuid4())
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    _deliver(w, pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    assert [n["kind"] for n in _to(w, bob)] == ["missed"]
    pn.mark_here(w.bob, "pageAAAAAAAA", False)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert [n["kind"] for n in _to(w, bob)] == ["missed", "message"]
    # A mark ends on its own when its page stops saying so.
    pn.mark_here(w.bob, "pageBBBBBBBB", True, now=time.time() - pn.HERE_TTL - 1)
    assert pn.someone_here(w.bob) is False


def test_each_call_notifies_each_person_once_and_its_missed_notice_replaces_its_ring(push):
    w = push
    bob, _, _ = _device(w, w.bob)
    call = str(uuid.uuid4())
    for _ in range(2):
        _deliver(w, pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call, video=True))
        _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    ring, missed = _to(w, bob)
    assert (ring["body"], ring["ring"], missed["body"], missed["ring"]) == ("Incoming video call", True,
                                                                            "Missed call", False)
    assert ring["tag"] == missed["tag"] == f"call-{call}"
    assert [(t, u) for _e, _n, t, u in w.sent] == [(pn.TTL_RING, "high"), (pn.TTL_MISSED, "high")]


def test_without_the_cache_nobody_counts_as_in_front_and_a_burst_is_still_held(push, monkeypatch):
    w = push
    bob, _, _ = _device(w, w.bob)

    class Down:
        def __getattr__(self, name):
            def call(*a, **k):
                raise ConnectionError("no cache")
            return call

    monkeypatch.setattr(pn, "_redis", lambda: Down())
    monkeypatch.setattr(pn, "_local_until", {})
    for _ in range(3):
        _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert len(_to(w, bob)) == 1


# --------------------------------------------------------------------------- the device list

def test_an_address_or_keys_the_rule_refuses_and_another_accounts_address_are_refused(push):
    w = push
    sid, _ = _sign_in(w, w.bob)
    good = Browser()
    with _db(w) as db:
        me, row = _me(db, w.bob), db.get(m.ActiveSession, sid)
        until = datetime.utcnow() + timedelta(hours=1)
        for endpoint, p256dh, auth in [("https://evil.example/x", good.p256dh, good.auth),
                                       ("https://fcm.googleapis.com@evil.example/x", good.p256dh, good.auth),
                                       (good.endpoint.replace(HOST, "fcm.googleapis.com"), good.p256dh, "AAAA")]:
            with pytest.raises(pn.PushError) as refused:
                pn.subscribe(db, me, row, endpoint=endpoint, p256dh=p256dh, auth=auth, until=until, kept_until=until)
            assert refused.value.status == 400
    _device(w, w.ada, path="ok/shared")
    with _db(w) as db:
        with pytest.raises(pn.PushError) as taken:
            pn.subscribe(db, _me(db, w.bob), db.get(m.ActiveSession, sid), endpoint=f"https://{HOST}/ok/shared",
                         p256dh=good.p256dh, auth=good.auth, until=datetime.utcnow() + timedelta(hours=1),
                         kept_until=datetime.utcnow() + timedelta(hours=1))
        assert taken.value.status == 409
    assert len(_devices(w, w.ada)) == 1 and _devices(w, w.bob) == []
    # A session of someone else, or one that ended, takes nothing.
    ended, _ = _sign_in(w, w.bob, revoked=True)
    adas, _ = _sign_in(w, w.ada)
    with _db(w) as db:
        for session in (ended, adas):
            with pytest.raises(pn.PushError) as gone:
                pn.subscribe(db, _me(db, w.bob), db.get(m.ActiveSession, session), endpoint=good.endpoint,
                             p256dh=good.p256dh, auth=good.auth, until=datetime.utcnow() + timedelta(hours=1),
                             kept_until=datetime.utcnow() + timedelta(hours=1))
            assert gone.value.status == 401


def test_at_most_ten_devices_a_person_and_the_oldest_goes(push):
    w = push
    first = _device(w, w.bob)[0]
    for _ in range(pn.MOST_PER_PERSON):
        time.sleep(0.002)
        _device(w, w.bob)
    assert len(_devices(w, w.bob)) == pn.MOST_PER_PERSON
    assert first.endpoint not in _devices(w, w.bob)


def test_the_same_browser_subscribing_again_moves_to_the_new_sign_in(push):
    w = push
    browser, old, _ = _device(w, w.bob, path="ok/again")
    new, _ = _sign_in(w, w.bob)
    _device(w, w.bob, session=(new, "x"), path="ok/again")
    (row,) = _rows(w, "push_subscriptions", user_id=w.bob)
    assert row["session_id"] == new and row["endpoint"] == browser.endpoint


def test_a_renewed_sign_in_keeps_its_devices(push, monkeypatch):
    from app.services import auth_service, sign_in
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(auth_service, "_best_effort_cache", lambda *a, **k: None, raising=False)
    w = push
    sid, token = _sign_in(w, w.bob)
    browser, _, _ = _device(w, w.bob, session=(sid, token))
    now = int(time.time())
    old = {"sub": str(w.bob), "username": "bob", "session_token": token, "is_temporary": False,
           "iat": now - 600, "exp": now + 60, "auth_time": now - 600, "amr": ["pwd"]}
    with _db(w) as db:
        renewed = sign_in.renew(db, _me(db, w.bob), old, client_ip="127.0.0.1")
    new_plain = jwt.decode(renewed.access_token, options={"verify_signature": False})["session_token"]
    (new,) = _rows(w, "active_sessions", session_token=hash_session_token(new_plain))
    (row,) = _rows(w, "push_subscriptions", user_id=w.bob)
    assert row["session_id"] == new["id"] != sid and row["endpoint"] == browser.endpoint


def _turned_on_through_the_route(w, monkeypatch, *, minutes=30, meanwhile=None, closes=False):
    """bob turns notices on through the route, in a sign-in of a minute ago whose token lasts ``minutes``: (the
    browser, the token's claims, the row). ``meanwhile(session id)``: run once the route has read its session, before
    it writes the device (another tab renewing the sign-in, say)."""
    from types import SimpleNamespace
    from app.api import push_router
    from app.core.security import create_access_token
    monkeypatch.setattr(push_router, "_charge", lambda user, limits: None)
    sid, token = _sign_in(w, w.bob)
    now = int(time.time())
    claims = {"sub": str(w.bob), "username": "bob", "session_token": token, "is_temporary": False,
              "auth_time": now - 60, "amr": ["pwd"]}
    jwt_text = create_access_token(dict(claims), expires_delta=timedelta(minutes=minutes))
    payload = jwt.decode(jwt_text, options={"verify_signature": False})
    browser = Browser(f"ok/{uuid.uuid4().hex}")
    body = push_router.SubscriptionIn(endpoint=browser.endpoint,
                                      keys=push_router.Keys(p256dh=browser.p256dh, auth=browser.auth),
                                      closes=closes)
    if meanwhile is not None:
        read = push_router._session_and_until

        def then(db, request, user):
            out = read(db, request, user)
            meanwhile(sid)
            return out

        monkeypatch.setattr(push_router, "_session_and_until", then)
    with _db(w) as db:
        user = _me(db, w.bob)
        user._session_token = token
        push_router.push_subscribe(body, SimpleNamespace(headers={"Authorization": f"Bearer {jwt_text}"},
                                                         client=None),
                                   current_user=user, db=db)
    (row,) = _rows(w, "push_subscriptions", user_id=w.bob)
    return browser, payload, row


def _at(epoch):
    return datetime.fromtimestamp(epoch, tz=timezone.utc).replace(tzinfo=None)


def test_turning_notices_on_while_another_tab_renews_the_sign_in_is_refused_not_lost(push, monkeypatch):
    """The page turns notices on with its old token while another tab presses "Stay signed in": the renewal revokes
    the old session and carries its devices before this request writes. The request sees it and answers 401 (the
    page turns notices on again with its new token) rather than keeping the device on a session that sends nothing,
    while the page would say notices are on."""
    from fastapi import HTTPException
    w = push
    new_sid, _ = _sign_in(w, w.bob)

    def renewed(old_sid):
        with _db(w) as db:
            db.query(m.ActiveSession).filter(m.ActiveSession.id == old_sid).update({"revoked": True})
            pn.carry(db, old_sid, new_sid, until=datetime.utcnow() + timedelta(minutes=30),
                     kept_until=datetime.utcnow() + timedelta(hours=24))
            db.commit()

    with pytest.raises(HTTPException) as refused:
        _turned_on_through_the_route(w, monkeypatch, meanwhile=renewed)
    assert refused.value.status_code == 401
    assert _rows(w, "push_subscriptions", user_id=w.bob) == []


def test_after_its_token_ends_a_device_gets_notices_without_names_until_the_renewal_limit_then_none(push, monkeypatch):
    """Turned on through the route, a device keeps two times: its token's end, until which its notices name who wrote
    or called (the person hides no names here), and its sign-in's renewal limit (when the person signed in, plus 24
    hours by default). Between them the sign-in has ended: every notice names nobody, says the fewest words and opens
    the front page, which asks to sign in. After the limit no message and no call is told, and the pruner deletes the
    row once the reminders of the calendar have ended too."""
    from app.core import retention
    w = push
    browser, payload, row = _turned_on_through_the_route(w, monkeypatch)
    ends = _at(payload["exp"])
    limit = _at(payload["auth_time"]) + timedelta(hours=24)
    assert (row["until"], row["kept_until"], row["ended_unasked"]) == (ends, limit, False)
    with _db(w) as db:
        assert pn.hiding_names(db, [str(w.bob)]) == set()
    message = pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),))
    _deliver(w, message, now=ends - timedelta(seconds=5))
    assert [(n["title"], n["body"], n["url"]) for n in _to(w, browser)] == [("ada", "New message", f"/#chat={w.cid}")]
    w.sent.clear()
    w.redis.keys.clear()
    call = str(uuid.uuid4())
    after = ends + timedelta(seconds=1)
    for job in (message, pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob),)),
                pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call, video=True),
                pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call),
                pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())),
                pn.Job(pn.GROUP_MISSED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4()))):
        _deliver(w, job, now=after)
    shown = _to(w, browser)
    assert [(n["kind"], n["title"], n["body"], n["url"]) for n in shown] == [
        ("message", BRAND, "New message", "/"), ("message", BRAND, "New message", "/"),
        ("ring", BRAND, "Incoming call", "/"), ("missed", BRAND, "Missed call", "/"),
        ("group_started", BRAND, "Group call started", "/"), ("group_missed", BRAND, "Missed group call", "/")]
    # No conversation and no call either: one tag for every message (they collapse into one), a tag of this device
    # and each call for a call's (a missed call replaces its ring, another call's neither), and no id anywhere in
    # what the device is sent.
    (device,) = _rows(w, "push_subscriptions", user_id=w.bob)
    tags = [n["tag"] for n in shown]
    assert tags[:2] == ["ended-chat"] * 2
    assert tags[2] == tags[3] == pn.ended_call_tag(device["id"], call)
    assert len(set(tags[2:])) == 3 and all(re.fullmatch(r"ended-call-[0-9a-f]{16}", t) for t in tags[2:])
    assert shown[2]["ring"] is True and shown[3]["ring"] is False
    for n in shown:
        assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-", json.dumps(n)), n
    # Past the renewal limit: nothing, and the pruner deletes the row.
    w.sent.clear()
    w.redis.keys.clear()
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())),
             now=limit + timedelta(seconds=1))
    _deliver(w, message, now=limit + timedelta(seconds=1))
    assert w.sent == []
    job = next(j for j in retention.JOBS if j.name == "push_devices")
    p = retention.Pass(w.factory, now=limit - timedelta(seconds=1), batch_rows=50)
    p.job_name = job.name
    assert job.run(p).deleted == 0 and _devices(w, w.bob) == [browser.endpoint]
    p = retention.Pass(w.factory, now=limit + timedelta(seconds=1), batch_rows=50)
    p.job_name = job.name
    # Where there is a calendar the device is still reminded of events, until its reminders end too.
    assert job.run(p).deleted == 0 and _devices(w, w.bob) == [browser.endpoint]
    p = retention.Pass(w.factory, now=row["reminders_until"] + timedelta(seconds=1), batch_rows=50)
    p.job_name = job.name
    assert row["reminders_until"] > limit and job.run(p).deleted == 1 and _devices(w, w.bob) == []


def test_the_rings_looks_run_on_one_thread_and_a_look_that_cannot_start_fails_no_call(push, monkeypatch):
    """Every call started sets a look at its ring once its time is up: they all wait on one thread of the server, not
    one each; and when no thread can be started, the call (committed, rung) still answers, and its look is left to
    the next one at the call."""
    from app.api import chat_router
    w = push
    monkeypatch.setattr(chat_router, "_after", _REAL_AFTER)
    monkeypatch.setattr(chat_router, "_timers", [])
    monkeypatch.setattr(chat_router, "_timer_thread", None)
    ran, done = [], threading.Event()

    def look(n):
        ran.append((n, threading.current_thread().name))
        if len(ran) == 30:
            done.set()

    before = {t.ident for t in threading.enumerate()}
    for n in range(30):
        chat_router._after(0.2 + (29 - n) * 0.02, look, n)
    made = [t for t in threading.enumerate() if t.ident not in before
            and (t.name == "call-timers" or isinstance(t, threading.Timer))]
    assert len(made) == 1, f"{len(made)} threads for 30 looks"
    assert done.wait(10)
    assert [n for n, _ in ran] == list(range(29, -1, -1))                     # in the order they fall due
    assert {name for _, name in ran} == {made[0].name}
    # No thread can be started: the call is still made and answered.
    real_start = threading.Thread.start

    def no_thread(self):
        if self.name == "call-timers" or isinstance(self, threading.Timer):
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", no_thread)
    monkeypatch.setattr(chat_router, "_timer_thread", None)
    with _db(w) as db:
        out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                     current_user=_me(db, w.ada), db=db)
    assert json.loads(out.body)["call"]["state"] == "ringing"


def test_a_long_fan_out_reads_its_devices_again_so_a_sign_out_meanwhile_is_not_sent_to(push, monkeypatch):
    """A group's notice goes to many devices, and a slow push service makes that take seconds: a device signed out
    meanwhile (the person asked) gets nothing, and one whose sign-in ended meanwhile gets the notice without names,
    whatever the plan read at the start."""
    w = push
    clock = [1000.0]
    monkeypatch.setattr(pn, "_monotonic", lambda: clock[0])
    devices = {who: _device(w, who) for who in (w.bob, w.cy, w.dee)}
    first, later_ones = [], []

    def slow(sub, body, **kw):
        if not first:
            first.append(sub.endpoint)
            left = sorted(((b, sid) for b, sid, _t in devices.values() if b.endpoint != sub.endpoint),
                          key=lambda pair: pair[0].endpoint)
            (signed_out, signed_out_sid), (ended, ended_sid) = ((b, sid) for b, sid in left)
            later_ones.extend([signed_out, ended])
            with _db(w) as db:
                pn.forget_session(db, signed_out_sid)                       # an asked sign-out, as it happens
                pn.end_unasked(db, ended_sid)                               # the page found its sign-in ended
                db.commit()
        clock[0] += 2                                                       # the push service is slow
        return w.send(sub, body, **kw)

    pn.deliver(pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob), str(w.cy), str(w.dee))), send=slow)
    signed_out, ended = later_ones
    assert [(n["title"], n["body"]) for e, n, *_ in w.sent if e == first[0]] == [("ada", "New message in a group")]
    assert _to(w, signed_out) == []
    assert [(n["title"], n["body"], n["url"]) for n in _to(w, ended)] == [(BRAND, "New message", "/")]
    assert len(w.sent) == 2


def test_a_calls_notices_to_a_device_whose_sign_in_ended_carry_a_tag_of_that_device_and_that_call(push):
    """Two devices whose sign-ins have ended, two calls. On each device one call's ring and missed call share a tag
    (the missed call replaces the ring) and the other call's carry another, so a later call never replaces an
    earlier one's ring or missed call. The same call's tag differs on the two devices, so nothing in them links one
    device to the other. The page of a device's own sign-in, given that device's key, makes the same tag
    (static/js/push.js closeCall; the page's side is checked against the same known answer in test_push_page)."""
    w = push
    gone = datetime.utcnow() - timedelta(minutes=1)
    phones = [_device(w, w.bob, until=gone)[0] for _ in range(2)]
    calls_ = [str(uuid.uuid4()) for _ in range(2)]
    for call in calls_:
        _deliver(w, pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    ids = {r["endpoint"]: r["id"] for r in _rows(w, "push_subscriptions", user_id=w.bob)}
    seen = {}
    for phone in phones:
        shown = _to(w, phone)
        assert [(n["kind"], n["title"]) for n in shown] == [("ring", BRAND), ("missed", BRAND)] * 2
        tags = [n["tag"] for n in shown]
        assert tags[0] == tags[1] != tags[2] == tags[3]
        key = wp.b64url_decode(pn.page_call_tag_key(ids[phone.endpoint]))
        assert tags == [pn.tag_of_call(key, call) for call in calls_ for _ in range(2)]
        seen[phone.endpoint] = set(tags)
    assert not seen[phones[0].endpoint] & seen[phones[1].endpoint]
    # The known answer the page's own test holds too: the bytes 0 to 31 as the key, "c1" as the call.
    assert pn.tag_of_call(bytes(range(32)), "c1") == "ended-call-6bfa1bc231b634e3"


def test_the_tags_the_page_test_holds_are_the_servers_for_its_key():
    """The page's test (tests/test_push_page.py) holds a device's key and, made by hand, the tags of the calls c1 and
    c2 under it: each is the server's, so what the page closes is checked against the tags the server gives."""
    from test_push_page import HARNESS
    held = dict(re.findall(r"const (CALL_TAG_KEY|C1_TAG|C2_TAG) = '([^']+)';", HARNESS))
    key = wp.b64url_decode(held["CALL_TAG_KEY"])
    assert key == bytes(range(32))
    assert held["C1_TAG"] == pn.tag_of_call(key, "c1")
    assert held["C2_TAG"] == pn.tag_of_call(key, "c2")


def test_a_device_whose_token_ends_before_the_next_read_gets_no_name(push, monkeypatch):
    """A fan-out reads its devices again about every second: a token that ends within that second may end before the
    send, so such a device gets the notice without names, at the plan and at every read again; one whose token ends
    later, with names."""
    monkeypatch.setattr(pn, "_monotonic", lambda: 1000.0)        # the sends take no time, on a busy computer too
    w = push
    now = datetime.utcnow()
    soon, _, _ = _device(w, w.bob, until=now + timedelta(seconds=pn.RECHECK_SECONDS / 2))
    later, _, _ = _device(w, w.bob, until=now + timedelta(seconds=pn.RECHECK_SECONDS * 3))
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)), now=now)
    assert [(n["title"], n["body"]) for n in _to(w, soon)] == [(BRAND, "New message")]
    assert [(n["title"], n["body"]) for n in _to(w, later)] == [("ada", "New message")]
    ids = {r["endpoint"]: r["id"] for r in _rows(w, "push_subscriptions", user_id=w.bob)}
    assert pn._still_reachable(set(ids.values()), now) == {ids[soon.endpoint]: False, ids[later.endpoint]: True}


@pytest.mark.parametrize("slow", ["due", "hiding_names"])
def test_a_plan_that_took_longer_than_a_read_again_reads_the_devices_again_before_its_first_send(push, monkeypatch,
                                                                                               slow):
    """The devices are read, then whether each person is due and the words of their notices: when that takes two
    seconds (a slow cache or database), the time counts, so a token that ended meanwhile is seen before the first
    send and that device gets the notice without names."""
    w = push
    now = datetime.utcnow()
    browser, _, _ = _device(w, w.bob, until=now + timedelta(seconds=pn.RECHECK_SECONDS * 1.5))
    shift = [0.0]
    real_monotonic, real = pn._monotonic, getattr(pn, slow)

    def slowly(*a, **k):
        out = real(*a, **k)
        shift[0] += 2 * pn.RECHECK_SECONDS
        return out

    monkeypatch.setattr(pn, "_monotonic", lambda: real_monotonic() + shift[0])
    monkeypatch.setattr(pn, slow, slowly)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)), now=now)
    assert shift[0] > 0
    assert [(n["title"], n["body"]) for n in _to(w, browser)] == [(BRAND, "New message")]


def test_a_renewal_keeps_the_notices_named_and_the_renewal_limit(push, monkeypatch):
    """Stay signed in: the renewal moves the device's named end to the new token's end, and keeps its renewal limit;
    after the old token's end the notices still name who wrote."""
    from app.services import auth_service, sign_in
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(auth_service, "_best_effort_cache", lambda *a, **k: None, raising=False)
    w = push
    browser, payload, row = _turned_on_through_the_route(w, monkeypatch)
    ends, limit = row["until"], row["kept_until"]
    with _db(w) as db:
        renewed = sign_in.renew(db, _me(db, w.bob), dict(payload), client_ip="127.0.0.1",
                                now=datetime.fromtimestamp(payload["exp"] - 30, tz=timezone.utc))
    (row,) = _rows(w, "push_subscriptions", user_id=w.bob)
    assert row["until"] == renewed.expires_at.replace(tzinfo=None) > ends
    assert row["kept_until"] == limit and row["ended_unasked"] is False
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)), now=ends + timedelta(seconds=1))
    assert [(n["title"], n["body"]) for n in _to(w, browser)] == [("ada", "New message")]


def test_the_dialog_is_told_the_renewal_limit_in_words(push):
    from datetime import timedelta as td
    from types import SimpleNamespace
    from app.api import push_router
    assert [pn.kept_words(td(hours=h)) for h in (1, 24, 36, 48, 720)] == [
        "1 hour", "24 hours", "36 hours", "2 days", "30 days"]
    assert pn.kept_words(td(minutes=90)) == "90 minutes"
    # The configuration the dialog reads carries it (the default limit here), so the dialog names a time.
    w = push
    _sid, token = _sign_in(w, w.bob)
    with _db(w) as db:
        user = _me(db, w.bob)
        user._session_token = token
        out = json.loads(push_router.push_config(request=_page_request(), current_user=user, db=db).body)
    assert out["kept_for"] == "24 hours"


# --------------------------------------------------------------------------- what ends a device

@pytest.mark.parametrize("answer", [wp.GONE, wp.REFUSED])
def test_a_device_the_push_service_no_longer_knows_is_deleted_and_one_it_could_not_take_is_kept(push, answer):
    w = push
    gone, _, _ = _device(w, w.bob)
    kept, _, _ = _device(w, w.bob)
    sent, _, _ = _device(w, w.bob)
    w.answer = {gone.endpoint: answer, kept.endpoint: wp.FAILED}
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert _devices(w, w.bob) == sorted([kept.endpoint, sent.endpoint])


def test_nothing_records_when_a_device_was_sent_a_notice(push):
    """A device's row says when notices were turned on there, never when one was last sent: the vault keeps no trace
    of each notice."""
    w = push
    browser, _, _ = _device(w, w.bob)
    (before,) = _rows(w, "push_subscriptions", endpoint=browser.endpoint)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert [e for e, *_ in w.sent] == [browser.endpoint]
    (after,) = _rows(w, "push_subscriptions", endpoint=browser.endpoint)
    assert after == before
    assert set(after) == {"id", "user_id", "session_id", "endpoint", "p256dh", "auth", "second_factor", "until",
                          "kept_until", "reminders_until", "ended_unasked", "created_at"}


class _Sent:
    """A request's body as the sign-out's reader takes it; None: one that cannot be read (the caller went away)."""

    def __init__(self, raw):
        self.raw = raw

    async def body(self):
        if self.raw is None:
            raise ConnectionResetError("the caller went away")
        return self.raw


def _page_request():
    """A request as a route reads it that carries no session of its own (no Authorization header, no cookie)."""
    return Request({"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": [], "scheme": "http", "server": ("vault.test", 80), "client": None})


def _sign_out(w, token, notices=None, *, who=None, body=b""):
    """POST /auth/sign-out with ``token`` of ``who`` (bob), saying ``notices`` ("keep": a sign-out the person did not
    ask for), or sending ``body`` as it is."""
    from types import SimpleNamespace
    from app.api import api_server as api
    from app.core.security import create_access_token
    jwt_text = create_access_token({"sub": str(who or w.bob), "username": "x", "session_token": token,
                                    "is_temporary": False}, expires_delta=timedelta(minutes=5))
    if notices is not None:
        body = json.dumps({"notices": notices}).encode("utf-8")
    keep = run_coroutine(api._sign_out_keeps_notices(_Sent(body)))
    with _db(w) as db:
        return api.sign_out(_page_request(), Response(),
                            credentials=SimpleNamespace(credentials=jwt_text), db=db, keep_notices=keep)


@pytest.fixture
def quiet_sign_out(monkeypatch):
    """The sign-out's records that need the live app (the denylist, the live event, the audit row), left out."""
    from app.api import api_server as api
    from app.services import auth_service
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(api, "broadcast_event", lambda *a, **k: None)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "198.51.100.7")


def test_a_sign_out_the_person_asked_for_ends_its_devices_at_once_and_no_other(push, quiet_sign_out):
    """The sign-out button: the page says nothing more than its token, and the session's devices get nothing from
    then on, also one that a sign-out nobody asked for kept before (another tab of the same session)."""
    from app.api import api_server as api
    w = push
    _, _, token = _device(w, w.bob)
    other, _, _ = _device(w, w.bob)
    with _db(w) as db:
        api._end_web_session(db, token, user_id=w.bob)
    assert _devices(w, w.bob) == [other.endpoint]
    kept, _, kept_token = _device(w, w.bob)
    assert _sign_out(w, kept_token, "keep")["session_ended"] is True
    assert kept.endpoint in _devices(w, w.bob)
    assert _sign_out(w, kept_token)["session_ended"] is False                  # the person asks, from another tab
    assert _devices(w, w.bob) == [other.endpoint]
    _, _, asked = _device(w, w.bob)
    assert _sign_out(w, asked)["session_ended"] is True
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert [e for e, *_ in w.sent] == [other.endpoint] and _devices(w, w.bob) == [other.endpoint]


@pytest.mark.parametrize("body", [b"null", b"{}", b'{"notices": "KEEP"}', b'{"notices": "keep them"}',
                                  b'{"notices": 1}', b'{"notices": "keep"', b'["keep"]', b'"keep"', b"keep",
                                  b"\xff\xfe", None])
def test_a_sign_out_that_says_anything_but_keep_is_the_persons_own_and_ends_the_session(push, quiet_sign_out, body):
    """Only a JSON object whose "notices" is "keep" keeps the devices: anything else a caller sends (another word, a
    body that is not JSON or not an object, one that cannot be read) is a sign-out the person asked for, which ends
    the session and its devices, never a refusal that ends nothing."""
    w = push
    _, _, token = _device(w, w.bob)
    other, _, _ = _device(w, w.bob)
    assert _sign_out(w, token, body=body) == {"signed_out": True, "session_ended": True}
    assert _devices(w, w.bob) == [other.endpoint]
    kept, _, kept_token = _device(w, w.bob)
    assert _sign_out(w, kept_token, body=b'{"notices": "keep", "and": "more"}')["session_ended"] is True
    assert sorted([other.endpoint, kept.endpoint]) == _devices(w, w.bob)


def test_a_sign_out_nobody_asked_for_keeps_the_devices_without_names_until_the_renewal_limit(push, quiet_sign_out):
    """The page found its session run out or refused and signed out on its own, saying so: the session ends (its
    token is refused from then on), and its devices keep getting notices, at once without names, until the sign-in's
    renewal limit. A session that something else had already ended keeps what that decided."""
    w = push
    browser, sid, token = _device(w, w.bob, until=datetime.utcnow() + timedelta(minutes=20))
    assert _sign_out(w, token, "keep") == {"signed_out": True, "session_ended": True}
    (session,) = _rows(w, "active_sessions", id=sid)
    assert session["revoked"] is True
    (row,) = _rows(w, "push_subscriptions", user_id=w.bob)
    assert row["ended_unasked"] is True and row["until"] <= datetime.utcnow()
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert [(n["title"], n["body"], n["url"]) for n in _to(w, browser)] == [(BRAND, "New message", "/")]
    w.sent.clear()
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())),
             now=row["kept_until"] + timedelta(seconds=1))
    assert w.sent == []
    # Ended by an administrator first: a later sign-out of the page that keeps notices brings none back.
    _, revoked_sid, revoked_token = _device(w, w.dee)
    from app.api import api_server as api
    with _db(w) as db:
        api._revoke_sessions(db, session_ids=[revoked_sid])
        db.commit()
    assert _devices(w, w.dee) == []
    with w.engine.begin() as c:
        c.execute(w.md.tables["push_subscriptions"].insert().values(
            id=uuid.uuid4(), user_id=w.dee, session_id=revoked_sid, endpoint=f"https://{HOST}/ok/left-behind",
            p256dh=browser.p256dh, auth=browser.auth, second_factor=False, until=datetime.utcnow(),
            kept_until=datetime.utcnow() + timedelta(hours=1), ended_unasked=False, created_at=datetime.utcnow()))
    assert _sign_out(w, revoked_token, "keep", who=w.dee)["session_ended"] is False
    (left,) = _rows(w, "push_subscriptions", user_id=w.dee)
    assert left["ended_unasked"] is False
    w.sent.clear()
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.dee),), call_id=str(uuid.uuid4())))
    assert w.sent == []


def test_an_administrator_ending_the_sessions_stops_the_devices_whose_sign_in_had_ended(push, quiet_sign_out):
    """The devices that still get notices after their sign-in ended (its token ran out; a sign-out nobody asked for)
    stop at once when an administrator ends the person's sessions, or that one session."""
    from app.api import api_server as api
    w = push
    ran_out, ran_out_sid, _ = _device(w, w.bob, until=datetime.utcnow() - timedelta(minutes=5))
    unasked, _, unasked_token = _device(w, w.bob)
    _sign_out(w, unasked_token, "keep")
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert sorted(e for e, *_ in w.sent) == sorted([ran_out.endpoint, unasked.endpoint])
    with _db(w) as db:
        api._revoke_sessions(db, session_ids=[ran_out_sid])                   # that one session
        db.commit()
    assert _devices(w, w.bob) == [unasked.endpoint]
    with _db(w) as db:
        api._revoke_sessions(db, user_id=w.bob)                               # every session of the person
        db.commit()
    assert _devices(w, w.bob) == []
    w.sent.clear()
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert w.sent == []


@pytest.mark.parametrize("how", ["account", "sessions", "keep-this-one"])
def test_a_revocation_of_the_accounts_sessions_ends_their_devices(push, how):
    """A sign-out everywhere, a lock, a password reset, a second factor changed (keeping the session that changed
    it), a provider's logout (by session): every one revokes through _revoke_sessions."""
    from app.api import api_server as api
    w = push
    this, sid, token = _device(w, w.bob)
    that, other_sid, _ = _device(w, w.bob)
    adas, _, _ = _device(w, w.ada)
    with _db(w) as db:
        if how == "account":
            api._revoke_sessions(db, user_id=w.bob)
        elif how == "sessions":
            api._revoke_sessions(db, session_ids=[sid, other_sid])
        else:
            api._revoke_sessions(db, user_id=w.bob, except_session_token=token)
        db.commit()
    assert _devices(w, w.bob) == ([this.endpoint] if how == "keep-this-one" else [])
    assert _devices(w, w.ada) == [adas.endpoint]


OWN_FACTOR_CHANGES = ["authenticator set up", "authenticator turned off", "recovery codes made again",
                      "passkey added", "passkey confirmed", "passkey removed"]


def _own_factor_change(w, monkeypatch, how):
    """bob changes a second factor of his own through its route (``how``: one of OWN_FACTOR_CHANGES). What the route
    does besides is stood in for: its step-up, its reads of the account's turn, the browser's answer of a new
    passkey, the owner's notice and the record. The revocation of the other sessions after an authenticator is set
    up fails here, so what is checked is the change's own transaction."""
    from types import SimpleNamespace
    from app.api import api_server as api
    from app.core import auditor_rights, webauthn_challenges, webauthn_settings
    from app.services import sign_in
    from app.services import webauthn_service as ws
    for name in ("refuse_a_factor_the_sign_in_could_not_finish", "refuse_enrollment_before_the_accounts_factor",
                 "refuse_a_passkey_at_the_administrations_hold"):
        monkeypatch.setattr(sign_in, name, lambda *a, **k: None)
    for name in ("_factor_before_another_from_a_session", "_session_still_stands_in_the_turn", "_passkey_notice",
                 "_passkey_audit"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)

    def the_revocation_fails(*a, **k):
        raise RuntimeError("the revocation after the change did not run")
    monkeypatch.setattr(api, "_revoke_sessions", the_revocation_fails)
    request = SimpleNamespace(headers={}, client=None)
    now = datetime.utcnow()
    with _db(w) as db:
        bob = _me(db, w.bob)
        if how == "authenticator set up":
            db.add(m.SecondFactorEnrollment(user_id=w.bob, method="totp", secret_enc="x", status="unconfirmed",
                                            confirmed_at=now))
            db.commit()
            monkeypatch.setattr(api, "_sf_recovery_remaining", lambda db, user_id: 10)
            out = run_coroutine(api.acknowledge_recovery_codes(request=request, principal=(bob, None), db=db))
            assert out == {"enrolled": True, "method": "totp"}
        elif how == "authenticator turned off":
            db.add(m.SecondFactorEnrollment(user_id=w.bob, method="totp", secret_enc="x", status="active",
                                            confirmed_at=now))
            db.commit()
            monkeypatch.setattr(api, "_second_factor_effective", lambda db, user: {"required": False})
            monkeypatch.setattr(auditor_rights, "after_own_factor_removed", lambda db, user: None)
            out = run_coroutine(inspect.unwrap(api.disable_second_factor)(request=request, current_user=bob, db=db))
            assert out == {"disabled": True}
        elif how == "recovery codes made again":
            db.add(m.SecondFactorEnrollment(user_id=w.bob, method="totp", secret_enc="x", status="active",
                                            confirmed_at=now))
            db.commit()
            monkeypatch.setattr(api, "_audit_change", lambda *a, **k: None)
            out = run_coroutine(inspect.unwrap(api.regenerate_recovery_codes)(request=request, current_user=bob,
                                                                              db=db))
            assert len(out["recovery_codes"]) == 10
        elif how == "passkey confirmed":
            from app.core import second_factor as sf
            key = m.WebAuthnCredential(user_id=w.bob, credential_id=b"the laptop's", public_key_cose=b"cose",
                                       cose_alg=-7, label="laptop", provisional_until=now + timedelta(days=1))
            db.add(key)
            db.commit()
            monkeypatch.setattr(api, "_passkey_vouchers", lambda db, user_id, row, now: True)
            monkeypatch.setattr(api, "_sf_requirement_for", lambda db, user, action: ({"must_enroll": False}, True))
            monkeypatch.setattr(sf, "consume_step_up_receipt_detail", lambda db, **k: "totp")
            monkeypatch.setattr(api, "_current_session_hash", lambda request: "the session")
            monkeypatch.setattr(api, "_authenticator_app_older_than", lambda db, user_id, when: True)
            monkeypatch.setattr(api, "_passkey_public", lambda db, row, now=None: {
                "provisional": bool(row.provisional_until)})
            out = run_coroutine(inspect.unwrap(api.confirm_my_passkey)(key.id, request=request, current_user=bob,
                                                                       db=db))
            assert out == {"provisional": False}
        elif how == "passkey removed":
            key = m.WebAuthnCredential(user_id=w.bob, credential_id=b"the phone's", public_key_cose=b"cose",
                                       cose_alg=-7, label="phone")
            db.add(key)
            db.commit()
            monkeypatch.setattr(api, "_passkey_last_factor_refusal", lambda db, user, row: None)
            out = run_coroutine(inspect.unwrap(api.remove_my_passkey)(key.id, request=request, current_user=bob,
                                                                      db=db))
            assert out == {"removed": True, "older_sign_ins_ended": False}
        else:
            monkeypatch.setattr(api, "_passkeys_enabled", lambda db: True)
            monkeypatch.setattr(webauthn_challenges, "take", lambda challenge_id, purpose: SimpleNamespace(
                challenge_bytes=b"challenge", user_id=str(w.bob), alone=False))
            monkeypatch.setattr(api, "_passkey_relying_party", lambda db: SimpleNamespace(rp_id="vault.test"))
            monkeypatch.setattr(api, "_passkey_policy", lambda db: SimpleNamespace(attestation="none"))
            monkeypatch.setattr(ws, "verify_registration", lambda rp, policy, **k: SimpleNamespace(
                credential_id=b"the laptop's", public_key_cose=b"cose", cose_alg=-7, sign_count=0, transports=(),
                aaguid=None, backup_eligible=False, backup_state=False, uv_initialized=True, discoverable=True))
            monkeypatch.setattr(webauthn_settings, "device_bound_for", lambda user: False)
            monkeypatch.setattr(api, "_passkey_public", lambda db, row, now=None: {"provisional": False,
                                                                                   "label": "laptop"})
            body = api.PasskeyRegisterVerifyRequest(challenge_id="c1", credential={}, label="laptop")
            run_coroutine(api.passkey_register_verify(body=body, request=request, principal=(bob, None), db=db))
            assert len(_rows(w, "webauthn_credentials", user_id=w.bob)) == 1


@pytest.mark.parametrize("how", OWN_FACTOR_CHANGES)
def test_the_persons_own_second_factor_change_stops_the_devices_whose_sign_in_had_ended(push, quiet_sign_out,
                                                                                        monkeypatch, how):
    """A lost phone whose sign-in had ended (its token ran out, or a sign-out nobody asked for) still gets nameless
    notices until the renewal limit. The person adds, confirms or removes a passkey, sets up, replaces or turns off
    an authenticator app, or makes the recovery codes again: in the same transaction those devices go. The devices of a sign-in that still lives (the
    one that made the change among them) stay, and so do another person's."""
    w = push
    now = datetime.utcnow()
    this, _, _ = _device(w, w.bob)
    live, _, _ = _device(w, w.bob)
    ran_out, _, _ = _device(w, w.bob, until=now - timedelta(minutes=5))
    unasked, _, unasked_token = _device(w, w.bob)
    _sign_out(w, unasked_token, "keep")
    adas, _, _ = _device(w, w.ada, until=now - timedelta(minutes=5))
    assert _devices(w, w.bob) == sorted([this.endpoint, live.endpoint, ran_out.endpoint, unasked.endpoint])
    _own_factor_change(w, monkeypatch, how)
    assert _devices(w, w.bob) == sorted([this.endpoint, live.endpoint])
    assert _devices(w, w.ada) == [adas.endpoint]


# How the text of forget_ended names each of OWN_FACTOR_CHANGES.
_OWN_FACTOR_WORDS = {
    "authenticator set up": "an authenticator app set up, replaced or turned off",
    "authenticator turned off": "an authenticator app set up, replaced or turned off",
    "recovery codes made again": "the recovery codes made again",
    "passkey added": "a passkey added, confirmed or removed",
    "passkey confirmed": "a passkey added, confirmed or removed",
    "passkey removed": "a passkey added, confirmed or removed",
}


@pytest.mark.parametrize("how", OWN_FACTOR_CHANGES)
def test_the_text_of_forget_ended_names_each_change_that_calls_it(how):
    """Each change of a second factor that ends the devices (OWN_FACTOR_CHANGES) is named where forget_ended says
    what calls it, so a reader of the function learns every caller."""
    assert _OWN_FACTOR_WORDS[how] in " ".join(pn.forget_ended.__doc__.split())


def test_turning_off_only_the_sftp_sign_ins_leaves_the_devices(push):
    from app.api import api_server as api
    w = push
    browser, _, _ = _device(w, w.bob)
    with _db(w) as db:
        api._revoke_sessions(db, user_id=w.bob, durable=False)
        db.commit()
    assert _devices(w, w.bob) == [browser.endpoint]


def test_an_administrators_lock_ends_the_devices(push):
    from app.api import user_management_api as um
    w = push
    admin = _person(w, "root", role=m.RoleEnum.ADMIN)
    _device(w, w.bob)
    toggle = inspect.unwrap(um.toggle_user_locked)
    with _db(w) as db:
        run_coroutine(toggle(user_id=w.bob, current_user=db.get(m.User, admin), db=db, request=None))
    assert _rows(w, "users", id=w.bob)[0]["is_locked"] is True
    assert _devices(w, w.bob) == []


def test_a_deactivation_and_a_deletion_end_the_devices(push, capsys):
    w = push
    _device(w, w.bob)
    _device(w, w.cy)
    answer, code, _err = _host(capsys, "suspend", *_named("bob"))
    assert code == 0 and answer["changed"] is True
    assert _devices(w, w.bob) == []
    answer, code, err = _host(capsys, "delete-person", *_named("cy", "--with-data"))
    assert code == 0, (answer, err[-2000:])
    assert _devices(w, w.cy) == [] and _rows(w, "users", id=w.cy) == []


def test_deleting_an_account_or_a_session_in_the_database_takes_its_devices(push):
    """An earlier release knows nothing of the table: the database's own cascade takes the rows with the account or
    the session it deletes."""
    w = push
    _, sid, _ = _device(w, w.bob)
    _device(w, w.dee)
    with w.engine.begin() as c:
        c.execute(w.md.tables["active_sessions"].delete().where(w.md.tables["active_sessions"].c.id == sid))
        c.execute(w.md.tables["chat_members"].delete().where(w.md.tables["chat_members"].c.user_id == w.dee))
        c.execute(w.md.tables["users"].delete().where(w.md.tables["users"].c.id == w.dee))
    assert _devices(w) == []


def test_turning_notices_off_on_the_device_ends_it_and_only_it(push):
    w = push
    one, _, _ = _device(w, w.bob)
    two, _, _ = _device(w, w.bob)
    with _db(w) as db:
        assert pn.forget_endpoint(db, _me(db, w.ada), one.endpoint) == 0      # another's device: nothing
        assert pn.forget_endpoint(db, _me(db, w.bob), one.endpoint) == 1
        db.commit()
        assert pn.state(db, _me(db, w.bob), two.endpoint) == {"devices": 1, "this_device": True,
                                                               "hide_names": False}
    assert _devices(w, w.bob) == [two.endpoint]


def test_the_configuration_knows_the_device_of_this_sign_in_and_no_other(push):
    """The page asks the configuration whether notices are on here without sending its push address: the device of
    the sign-in that asks is this device; another sign-in of the same person, with no device, is not."""
    from types import SimpleNamespace
    from app.api import push_router
    w = push
    _browser, _sid, token = _device(w, w.bob)
    _other_sid, other = _sign_in(w, w.bob)
    for session_token, here in ((token, True), (other, False)):
        with _db(w) as db:
            user = _me(db, w.bob)
            user._session_token = session_token
            out = json.loads(push_router.push_config(request=_page_request(), current_user=user,
                                                     db=db).body)
        assert (out["devices"], out["this_device"]) == (1, here), session_token == token


def test_the_pruner_takes_the_devices_past_their_limit(push, monkeypatch):
    from app.core import retention
    w = push
    late, _, _ = _device(w, w.bob, until=datetime.utcnow() - timedelta(hours=2),
                         kept_until=datetime.utcnow() - timedelta(minutes=1))
    live, _, _ = _device(w, w.bob, until=datetime.utcnow() - timedelta(minutes=1))     # its token ran out: kept
    job = next(j for j in retention.JOBS if j.name == "push_devices")
    p = retention.Pass(w.factory, now=datetime.utcnow(), batch_rows=50)
    p.job_name = job.name
    assert job.run(p).deleted == 1
    assert _devices(w, w.bob) == [live.endpoint]
    assert late.endpoint not in _devices(w)


def test_the_administrators_switch_off_takes_every_device_sends_nothing_and_refuses_new_ones(push):
    from app.api import managed_settings_router as msr
    w = push
    bob, _, _ = _device(w, w.bob)
    _device(w, w.dee)
    w.on = False
    # A process that has not read the change yet: its next send deletes them all, and sends nothing.
    _deliver(w, pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert w.sent == [] and _devices(w) == []
    _device(w, w.bob)
    with _db(w) as db:
        msr._after_applied(db, push_settings.ENABLED)                         # the change itself
    assert _devices(w) == []
    with _db(w) as db:
        assert pn.refusal(_me(db, w.bob)) == "Notices through browser push services are turned off on this vault."
    w.on = True
    with _db(w) as db:
        assert pn.refusal(_me(db, w.bob)) is None
        temp = _me(db, w.bob, temp=True)
        assert pn.refusal(temp) == "A temporary credential cannot turn on notices."
        assert pn.refusal(_me(db, w.sid)) == "This account is not active."


def test_a_temporary_administrator_cannot_turn_notices_on(push):
    """An account made for one run of the administration on demand signs in only there, for that run: it never
    turns notices on, by the rule or through the route."""
    from fastapi import HTTPException
    from app.api import push_router
    w = push
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.dee).values(admin_run_id="run-of-the-test"))
    with _db(w) as db:
        dee = _me(db, w.dee)
        assert pn.refusal(dee) == "A temporary administrator cannot turn on notices."
        assert pn.refusal(_me(db, w.cy)) is None
        browser = Browser("ok/temporary")
        with pytest.raises(HTTPException) as refused:
            push_router.push_subscribe(push_router.SubscriptionIn.model_construct(
                endpoint=browser.endpoint, p256dh=browser.p256dh, auth=browser.auth), None, current_user=dee, db=db)
        assert (refused.value.status_code, refused.value.detail) == (
            403, "A temporary administrator cannot turn on notices.")
    assert _devices(w, w.dee) == []


def test_the_personal_profile_leaves_notices_to_its_administrator_and_has_only_chat_ones():
    from types import SimpleNamespace
    from app.core import deployment_profile as dp
    personal = SimpleNamespace(deployment_profile="personal")
    assert dp.is_personal(personal)
    assert not dp.pins(push_settings.ENABLED, personal)
    assert dp.registered_value(push_settings.ENABLED, personal) is None       # the default, on, as anywhere
    for key in ("rooms_enabled", "chat_calls_enabled", "chat_group_calls_enabled"):
        assert dp.registered_value(key, personal) is False                   # no rooms and no calls there


def test_a_name_in_a_notice_has_no_control_or_direction_characters_and_a_bound():
    assert pn.clean_name("\u202eada\u0000 \u2066lovelace\u200b") == "ada lovelace"
    assert pn.clean_name("x" * 200) == "x" * pn.NAME_MOST
    assert pn.clean_name("\u200b\u0000") is None and pn.clean_name(None) is None


def test_the_switch_is_registered_on_by_default_and_a_value_not_read_counts_as_off(monkeypatch):
    from app.core import settings_registry as reg
    reg.all_specs()
    spec = reg.spec_for(push_settings.ENABLED)
    assert (spec.default, spec.label, spec.page, spec.step_up, spec.level) == (
        True, "Notices through browser push services", "chat", "admin.chat.write", reg.ESSENTIAL)
    for name in ("Google", "Mozilla", "Apple", "Microsoft"):
        assert name in spec.help
    # What the push service learns, said whole where an administrator decides and where a person turns notices on:
    # the vault's address, when, and the urgency that tells a call from a message.
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    told = "this vault (its address) sent a notice to th"
    page = " ".join((root / "static" / "js" / "push.js").read_text(encoding="utf-8").replace("'\n        + '", "")
                    .split())
    for text, urgency in ((" ".join(spec.help.split()), "how urgent it was (an incoming call is urgent"),
                          (page, "when, and whether it was urgent, as a call is.")):
        assert told in text and urgency in text
        assert "sees only" not in text
    monkeypatch.setattr(reg, "resolve", lambda key: (_ for _ in ()).throw(RuntimeError("no database")))
    assert push_settings.enabled() is False


# --------------------------------------------------------------------------- through the routes, to a push service

def test_a_message_a_missed_call_and_a_missed_group_call_each_reach_the_push_service_encrypted(push, tmp_path,
                                                                                                monkeypatch):
    from app.api import chat_router
    from app.core import calls
    w = push
    with push_service(tmp_path, monkeypatch) as service:
        bob, _, _ = _device(w, w.bob)
        dee, _, _ = _device(w, w.dee)
        monkeypatch.setattr(pn, "later", lambda job: w.jobs.append(job))

        monkeypatch.setattr(pn, "_call_going", w.real_call_going)

        def deliver_all():
            jobs = list(w.jobs)
            w.jobs.clear()
            for j in jobs:
                pn.deliver(j)                                     # the real send

        _post(w, w.ada, w.cid, "the words stay in the vault")
        deliver_all()
        with _db(w) as db:
            out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                         current_user=_me(db, w.ada), db=db)
            call_id = json.loads(out.body)["call"]["id"]
        deliver_all()                                              # bob's page is not in front: it rings
        with _db(w) as db:
            chat_router.end_call(uuid.UUID(call_id), chat_router.CallDevice(device=TAB_A), None,
                                 current_user=_me(db, w.ada), db=db)
        deliver_all()
        with _db(w) as db:
            started = chat_router.start_group_call(w.gid, starting(TAB_A), None,
                                                   current_user=_me(db, w.ada), db=db)
            group_id = json.loads(started.body)["call"]["id"]
        deliver_all()
        with _db(w) as db:
            chat_router.leave_group_call(uuid.UUID(group_id), chat_router.CallDevice(device=TAB_A), None,
                                         current_user=_me(db, w.ada), db=db)
        deliver_all()
        got = list(service.requests)
    by_path = {}
    for r in got:
        by_path.setdefault(r["path"], []).append(r)
    bob_path, dee_path = "/" + bob.endpoint.split("/", 3)[3], "/" + dee.endpoint.split("/", 3)[3]
    bobs = [bob.read(r["body"]) for r in by_path[bob_path]]
    assert [(n["kind"], n["title"], n["body"]) for n in bobs] == [
        ("message", "ada", "New message"),
        ("ring", "ada", "Incoming call"),
        ("missed", "ada", "Missed call"),
        ("group_started", "ada", "Group call started"),
        ("group_missed", "ada", "Missed group call"),
    ]
    dees = [dee.read(r["body"]) for r in by_path[dee_path]]
    assert [n["kind"] for n in dees] == ["group_started", "group_missed"]
    assert len({len(r["body"]) for r in got}) == 1, "every notice is the same size"
    assert all(r["headers"]["content-encoding"] == "aes128gcm" and r["headers"]["authorization"].startswith(
        "vapid t=") for r in got)
    assert not any(b"the words stay" in r["body"] for r in got)
    with pytest.raises(Exception):
        dee.read(by_path[bob_path][0]["body"])                    # one browser cannot read another's
    assert calls.RING_SECONDS >= pn.TTL_RING


def test_a_declined_or_answered_call_is_not_a_missed_one(push, monkeypatch):
    from app.api import chat_router
    w = push
    monkeypatch.setattr(pn, "_call_going", w.real_call_going)
    bob, _, _ = _device(w, w.bob)
    for finish in ("answer", "decline"):           # a call declined holds the caller's next one a moment
        with _db(w) as db:
            out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                         current_user=_me(db, w.ada), db=db)
            call_id = uuid.UUID(json.loads(out.body)["call"]["id"])
        _deliver(w)                                # it rings
        with _db(w) as db:
            if finish == "decline":
                chat_router.decline_call(call_id, None, current_user=_me(db, w.bob), db=db)
            else:
                chat_router.answer_call(call_id, joining(TAB_B),
                                        current_user=_me(db, w.bob), db=db)
                chat_router.end_call(call_id, chat_router.CallDevice(device=TAB_B), None,
                                     current_user=_me(db, w.bob), db=db)
    _deliver(w)
    # Each ring's notice is replaced quietly by its answer or decline (on another device), never by a missed call.
    assert [n["kind"] for n in _to(w, bob)] == ["ring", "answered", "ring", "declined"]


def test_a_group_call_is_missed_only_by_the_members_who_never_joined_it(push, monkeypatch):
    from app.api import chat_router
    w = push
    monkeypatch.setattr(pn, "_call_going", w.real_call_going)
    bob, _, _ = _device(w, w.bob)
    session = _sign_in(w, w.dee)
    dee, _, _ = _device(w, w.dee, session=session)
    with _db(w) as db:
        started = chat_router.start_group_call(w.gid, starting(TAB_A), None,
                                               current_user=_me(db, w.ada), db=db)
        group_id = uuid.UUID(json.loads(started.body)["call"]["id"])
    _deliver(w)                                    # the members are told it started
    with _db(w) as db:
        me = _me(db, w.dee)
        me._session_token = session[1]                         # joined on the device that was told
        chat_router.join_group_call(group_id, joining(TAB_B), None, current_user=me, db=db)
    for who, tab in ((w.ada, TAB_A), (w.dee, TAB_B)):              # the last one out ends it
        with _db(w) as db:
            chat_router.leave_group_call(group_id, chat_router.CallDevice(device=tab), None,
                                         current_user=_me(db, who), db=db)
    _deliver(w)
    assert [n["kind"] for n in _to(w, bob)] == ["group_started", "group_missed"]
    assert [n["kind"] for n in _to(w, dee)] == ["group_started"]


def test_a_group_call_joined_on_one_device_replaces_its_notice_on_the_others_and_never_reaches_who_is_in_it(push):
    from app.api import chat_router
    w = push
    session = _sign_in(w, w.dee)
    laptop, _, _ = _device(w, w.dee, session=session)
    phone, _, _ = _device(w, w.dee)
    bob, _, _ = _device(w, w.bob)
    with _db(w) as db:
        started = chat_router.start_group_call(w.gid, starting(TAB_A), None,
                                               current_user=_me(db, w.ada), db=db)
        group_id = uuid.UUID(json.loads(started.body)["call"]["id"])
    start = list(w.jobs)
    _deliver(w)
    for _ in range(2):                                        # joined, left and joined again: said once
        with _db(w) as db:
            me = _me(db, w.dee)
            me._session_token = session[1]
            chat_router.join_group_call(group_id, joining(TAB_B), None, current_user=me, db=db)
        _deliver(w)
        w.redis.now += pn.ONCE_END_SECONDS + 1
    assert [n["kind"] for n in _to(w, laptop)] == ["group_started"]
    began, joined = _to(w, phone)
    assert (joined["kind"], joined["body"], joined["ring"]) == ("answered", "Joined on another device", False)
    assert joined["tag"] == began["tag"] and joined["title"] == began["title"]
    assert [n["kind"] for n in _to(w, bob)] == ["group_started"]
    # A start still on its way when somebody has joined: they are not told of it any more.
    w.sent.clear()
    w.redis.now += pn.GROUP_START_EVERY + 1
    _deliver(w, start[0])
    assert _to(w, phone) == [] == _to(w, laptop) and [n["kind"] for n in _to(w, bob)] == ["group_started"]


def test_somebody_who_joins_while_a_group_calls_start_is_being_sent_is_not_rung_for_it(push, monkeypatch):
    """The start goes to one device after the other: whoever joined meanwhile is told no more, the others still are."""
    from app.api import chat_router
    w = push
    session = _sign_in(w, w.dee)
    for who in (w.bob, w.cy, w.dee):
        _device(w, who, session=session if who == w.dee else None)
    phone, _, _ = _device(w, w.dee)
    with _db(w) as db:
        started = chat_router.start_group_call(w.gid, starting(TAB_A), None,
                                               current_user=_me(db, w.ada), db=db)
        group_id = uuid.UUID(json.loads(started.body)["call"]["id"])
    [start] = w.jobs
    w.jobs.clear()
    real, told = w.send, []

    def send(sub, notice, **kw):
        told.append(sub.endpoint)
        if len(told) == 1:                                    # while the first device is sent to
            with _db(w) as db:
                me = _me(db, w.dee)
                me._session_token = session[1]
                chat_router.join_group_call(group_id, joining(TAB_B), None, current_user=me,
                                            db=db)
        return real(sub, notice, **kw)

    hers, devices = set(_devices(w, w.dee)), pn._devices
    assert phone.endpoint in hers and len(hers) == 2
    monkeypatch.setattr(pn, "_devices",
                        lambda *a, **k: sorted(devices(*a, **k), key=lambda pair: pair[0].endpoint in hers))
    pn.deliver(start, send=send)
    assert len(told) == 2 and not hers & set(told)


# --------------------------------------------------------------------------- read on one device, gone from the others

@pytest.fixture
def quiet(push, monkeypatch):
    """The push service of the tests' browsers serves browsers that let a site close a notice without showing one."""
    monkeypatch.setattr(pn, "QUIET_HOSTS", (HOST,))
    return push


def _closing(w, who, *, closes=True, **kw):
    """A device whose worker closes notices (as its page told the server): (its browser, its session)."""
    session = _sign_in(w, who)
    browser, _, _ = _device(w, who, session=session, **kw)
    [row] = [r for r in _rows(w, "push_subscriptions", user_id=who) if r["endpoint"] == browser.endpoint]
    pn.closes_quietly(row["id"], closes, datetime.utcnow() + timedelta(days=5))
    return browser, session


def _mark(w, who, cid, session=None):
    """``who`` reads ``cid`` to its end, in ``session``; what follows from it stays in ``w.jobs``."""
    from app.api import chat_router
    with _db(w) as db:
        me = _me(db, who)
        me._session_token = session[1] if session else None
        chat_router.mark_read(cid, {"seq": 10 ** 6}, current_user=me, db=db)


def _screen(w, browser):
    """The kinds of the notices that stand on ``browser`` after all it was sent, as its worker shows them
    (static/js/download-sw.js, held to it in tests/test_push_worker.py): one replaces the one under its tag, and one
    that says what was read closes those tags, but not a notice made after it."""
    on = {}
    for n in _to(w, browser):
        if n["kind"] == "read":
            for tag in [t for t in n["read"] if t in on and on[t]["at"] <= n["at"]]:
                del on[tag]
        else:
            on[n["tag"]] = n
    return [n["kind"] for n in on.values()]


def _unread(w, who):
    with _db(w) as db:
        return chat.unread_total(db, _me(db, who))


def _read(w, who, cid, session=None):
    """``who`` reads ``cid`` to its end, in ``session``, and what follows from it is delivered."""
    _mark(w, who, cid, session)
    jobs = list(w.jobs)
    _deliver(w)
    return [j for j in jobs if j.kind == pn.READ]


def test_a_conversation_read_on_one_device_closes_its_notice_on_the_others(quiet):
    w = quiet
    phone, _ = _closing(w, w.bob)
    laptop, at_laptop = _closing(w, w.bob)
    ada, _ = _closing(w, w.ada)
    _post(w, w.ada, w.cid)
    _deliver(w)
    said = _to(w, phone)[0]
    w.sent.clear()
    _read(w, w.bob, w.cid, at_laptop)
    assert _to(w, laptop) == [] == _to(w, ada)                # the page there closes its own; nobody else's
    [closing] = _to(w, phone)
    assert closing == {"v": 1, "kind": "read", "read": [f"chat-{w.cid}"], "at": closing["at"]}
    assert closing["at"] >= said["at"] > 0
    assert [(t, u) for _e, _n, t, u in w.sent] == [(pn.TTL_MESSAGE, "normal")]
    # Read again, with no notice since: nothing is sent, also where the day's push was not used up.
    for key in [k for k in w.redis.keys if k.startswith(pn.READ_KEY)]:
        w.redis.delete(key)
    w.sent.clear()
    _deliver(w, pn.Job(pn.READ, str(w.cid), None, (str(w.bob),), skip_session=str(at_laptop[0])))
    assert _to(w, phone) == []


def test_a_conversation_read_again_without_anything_new_tells_no_device(quiet):
    w = quiet
    _closing(w, w.bob)
    _post(w, w.ada, w.cid)
    w.jobs.clear()
    assert len(_read(w, w.bob, w.cid)) == 1 and _read(w, w.bob, w.cid) == []


def test_what_a_device_was_told_is_kept_for_a_day_and_only_of_one_that_can_close_it(quiet, monkeypatch):
    """Nothing is kept of a device whose browser may not be told, whose worker does not close notices, or whose sign-in
    has ended: its notice names no conversation."""
    w = quiet

    def kept():
        out = {k: round(w.redis.keys[k] - w.redis.now) for k, v in w.redis.hashes.items() if v}
        w.redis.hashes.clear()
        w.redis.now += pn.RATE_SECONDS + 1
        return list(out.values())

    def message():
        _post(w, w.ada, w.cid)
        _deliver(w)

    _closing(w, w.bob)
    message()
    assert kept() == [pn.TOLD_SECONDS] == [24 * 3600]
    with monkeypatch.context() as elsewhere:
        elsewhere.setattr(pn, "QUIET_HOSTS", ("fcm.googleapis.com",))
        message()
    assert kept() == []
    [row] = _rows(w, "push_subscriptions", user_id=w.bob)
    pn.closes_quietly(row["id"], False, datetime.utcnow() + timedelta(days=5))
    message()
    assert kept() == []
    pn.closes_quietly(row["id"], True, datetime.utcnow() + timedelta(days=5))
    with _db(w) as db:
        pn.end_unasked(db, row["session_id"])
        db.commit()
    message()
    assert len(w.sent) == 4 and kept() == []


def test_one_push_closes_no_more_than_fits_in_it_and_the_rest_stays_known(quiet):
    """Each notice is one size at the push service; what does not fit goes with the next."""
    w = quiet
    phone, _ = _closing(w, w.bob)
    [row] = _rows(w, "push_subscriptions", user_id=w.bob)
    for _ in range(pn.READ_MOST + 3):                         # conversations bob is no longer in
        pn._tell(row["id"], f"chat:{uuid.uuid4()}", 1)
    read = pn.Job(pn.READ, str(w.cid), None, (str(w.bob),))
    _deliver(w, read)
    for key in [k for k in w.redis.keys if k.startswith(pn.READ_KEY)]:
        w.redis.delete(key)
    _deliver(w, read)
    assert [len(n["read"]) for n in _to(w, phone)] == [pn.READ_MOST, 3]


def test_the_next_message_after_the_notice_was_closed_is_told_at_once(quiet):
    w = quiet
    phone, _ = _closing(w, w.bob)
    _post(w, w.ada, w.cid)
    _deliver(w)
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert [n["kind"] for n in _to(w, phone)] == ["message"]              # one a minute
    _read(w, w.bob, w.cid)
    _post(w, w.ada, w.cid)
    _deliver(w)
    assert [n["kind"] for n in _to(w, phone)] == ["message", "read", "message"]


def test_what_is_not_read_to_its_notice_keeps_it(quiet):
    """The reading reached the server before the message the notice tells of: the notice stays."""
    from app.api import chat_router
    w = quiet
    phone, _ = _closing(w, w.bob)
    _post(w, w.ada, w.cid)
    with _db(w) as db:
        chat_router.mark_read(w.cid, {"seq": 10 ** 6}, current_user=_me(db, w.bob), db=db)
    [message, read] = [j for j in w.jobs if (j.kind, j.recipients) != (pn.READ, (str(w.ada),))]
    _post(w, w.ada, w.cid)                                    # one more, before either is sent
    w.jobs[:] = [message, read]
    _deliver(w)
    assert [n["kind"] for n in _to(w, phone)] == ["message"]


@pytest.mark.parametrize("kinds", [("ring", "missed"), ("group_started", "group_missed"), ("ring", "answered"),
                                   ("ring", "declined"), ("group_started", "answered")])
def test_a_calls_notice_stays_when_its_conversation_is_read_elsewhere(quiet, kinds):
    """A page left open on a desk reads the call's line by itself: the missed call stays on the phone. And no call's
    notice takes the one push a day that shows nothing."""
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, elsewhere = _closing(w, w.bob)
    cid = w.gid if kinds[0] == "group_started" else w.cid
    call = str(uuid.uuid4())
    for kind in kinds:
        _deliver(w, pn.Job(kind, str(cid), str(w.ada), (str(w.bob),), call_id=call))
        _post(w, w.ada, cid)                                  # stands for the call's line in the conversation
        w.jobs.clear()
        _read(w, w.bob, cid, elsewhere)
        assert _screen(w, phone) == [kind]
    assert [n["kind"] for n in _to(w, phone)] == list(kinds)


def test_a_missed_call_stays_on_the_phone_of_somebody_who_has_just_left_the_desk(quiet):
    """Through the routes: the laptop's page was used a minute ago, so the phone does not ring; nobody answers; the page
    reads the call's line."""
    from app.api import chat_router
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    pn.mark_here(w.bob, "laptop", True, w.redis.now)
    with _db(w) as db:
        out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                     current_user=_me(db, w.ada), db=db)
        call = uuid.UUID(json.loads(out.body)["call"]["id"])
    _deliver(w)
    assert _to(w, phone) == []
    with _db(w) as db:
        chat_router.end_call(call, chat_router.CallDevice(device=TAB_A), None, current_user=_me(db, w.ada), db=db)
    _deliver(w)
    _read(w, w.bob, w.cid, at_laptop)
    assert _screen(w, phone) == ["missed"]


@pytest.mark.parametrize("order", ["message first", "reading first"])
def test_a_message_within_the_minute_of_one_that_was_read_never_ends_unheard(quiet, order):
    """The first message was told and read on the laptop; a second comes within the minute that holds notices back, and
    before the push that says what was read: it has a notice on the phone, whichever is sent first."""
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    _post(w, w.ada, w.cid, "first")
    _deliver(w)
    _mark(w, w.bob, w.cid, at_laptop)
    w.redis.now += 10
    _post(w, w.ada, w.cid, "second")
    read, second = [j for j in w.jobs if (j.kind, j.recipients) != (pn.READ, (str(w.ada),))]
    assert (read.kind, second.kind) == (pn.READ, pn.MESSAGE)
    w.jobs[:] = [second, read] if order == "message first" else [read, second]
    _deliver(w)
    assert _unread(w, w.bob) == 1 and _screen(w, phone) == ["message"]
    _read(w, w.bob, w.cid, at_laptop)
    assert _unread(w, w.bob) == 0 and _screen(w, phone) == []


def test_a_message_held_back_by_the_minute_is_told_by_the_notice_that_stands(quiet):
    """The second came within the minute, before the first was read, and only the first was: the first's notice stays,
    as it is the only sign of the second."""
    from app.api import chat_router
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    for text in ("first", "second"):
        _post(w, w.ada, w.cid, text)
        _deliver(w)
    with _db(w) as db:
        me = _me(db, w.bob)
        me._session_token = at_laptop[1]
        first = db.query(m.ChatMessage.seq).filter(m.ChatMessage.conversation_id == w.cid,
                                                   m.ChatMessage.kind == "text").order_by(m.ChatMessage.seq).first()[0]
        chat_router.mark_read(w.cid, {"seq": first}, current_user=me, db=db)
    _deliver(w)
    assert _unread(w, w.bob) == 1 and _screen(w, phone) == ["message"]


def test_a_message_after_the_phones_own_page_closed_the_notice_is_told(quiet):
    """Whatever the phone's push service: its page closes the notice of what was read there by itself."""
    w = quiet
    phone, at_phone = _closing(w, w.bob)
    _post(w, w.ada, w.cid, "first")
    _deliver(w)
    _read(w, w.bob, w.cid, at_phone)
    w.sent.clear()
    w.redis.now += 10
    _post(w, w.ada, w.cid, "second")
    _deliver(w)
    assert [n["kind"] for n in _to(w, phone)] == ["message"]


def test_a_notice_the_phones_own_page_closed_does_not_cost_the_phones_push_of_the_day(quiet):
    """Read on the phone itself: there is nothing left there to close, whatever is read on the laptop next."""
    w = quiet
    _, at_laptop = _closing(w, w.bob)
    _post(w, w.ada, w.gid)
    _deliver(w)
    phone, at_phone = _closing(w, w.bob)                      # which was never told of that one
    _post(w, w.ada, w.cid)
    _deliver(w)
    _read(w, w.bob, w.cid, at_phone)
    assert _read(w, w.bob, w.gid, at_laptop)
    assert [n["kind"] for n in _to(w, phone)] == ["message"]


def test_a_line_that_nobody_has_to_read_keeps_no_notice(quiet):
    """Read to the end; then somebody left the group, which is no message."""
    from app.api import chat_router
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    _post(w, w.ada, w.gid)
    _deliver(w)
    _mark(w, w.bob, w.gid, at_laptop)
    with _db(w) as db:
        chat_router.leave_conversation(w.gid, None, current_user=_me(db, w.cy), db=db)
    _deliver(w)
    assert _unread(w, w.bob) == 0 and _screen(w, phone) == []


@pytest.mark.parametrize("first", ["the message", "the reading"])
def test_a_reading_and_a_newer_notice_at_the_same_moment_leave_the_newer_one(quiet, first):
    """Two threads of the lane: one sends the push that says what was read, the other a newer message's notice.
    Whichever is being sent while the other is done, the newer notice stays, and is still known to the vault, so it
    goes when that one is read."""
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    _post(w, w.ada, w.cid, "first")
    _deliver(w)
    _mark(w, w.bob, w.cid, at_laptop)
    [read] = w.jobs
    w.jobs.clear()
    w.redis.now += pn.RATE_SECONDS + 1
    if first == "the message":
        _post(w, w.ada, w.cid, "second")
    second = pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),))
    w.jobs.clear()
    real, meanwhile = w.send, []

    def send(sub, notice, **kw):
        out = real(sub, notice, **kw)
        if sub.endpoint == phone.endpoint and not meanwhile:
            meanwhile.append(1)
            if first == "the reading":
                time.sleep(0.01)                              # the vault's clock counts milliseconds
                _post(w, w.ada, w.cid, "second")
                w.jobs.clear()
            pn.deliver(read if first == "the message" else second, send=real)
        return out

    pn.deliver(second if first == "the message" else read, send=send)
    assert _unread(w, w.bob) == 1 and _screen(w, phone) == ["message"]
    w.redis.now += pn.READ_DAY_SECONDS
    _read(w, w.bob, w.cid, at_laptop)
    assert _screen(w, phone) == []


@pytest.mark.parametrize("how", ["cleared", "answered", "left"])
def test_a_conversation_cleared_answered_or_left_closes_its_notice_too(quiet, how):
    """Whoever deletes the chat for themselves, or answers in it, has read what is there: no reading follows."""
    from app.api import chat_router
    w = quiet
    phone, _ = _closing(w, w.bob)
    _, at_laptop = _closing(w, w.bob)
    _post(w, w.ada, w.gid)
    _deliver(w)
    if how == "answered":
        _post(w, w.bob, w.gid, "back", at_laptop)
    else:
        with _db(w) as db:
            me = _me(db, w.bob)
            me._session_token = at_laptop[1]
            {"cleared": chat_router.clear_conversation,
             "left": lambda *a, **k: chat_router.leave_conversation(a[0], None, **k)
             }[how](w.gid, current_user=me, db=db)
        if how == "left":                                     # said by his next reading, wherever it is
            _mark(w, w.bob, w.cid, at_laptop)
            w.jobs.append(pn.Job(pn.READ, str(w.cid), None, (str(w.bob),), skip_session=str(at_laptop[0])))
    _deliver(w)
    assert _screen(w, phone) == []


def test_a_notice_names_its_message_only_where_it_names_the_conversation(quiet):
    """A page on the device closes a notice only once the message it is of was read, and has to know which one that is.
    A device whose sign-in has ended, or a secure room's notice, is told no number, as no conversation either."""
    w = quiet
    phone, _ = _closing(w, w.bob)
    old, _, _ = _device(w, w.bob, until=datetime.utcnow() - timedelta(minutes=1))
    for _ in range(2):
        _post(w, w.ada, w.cid)
        _deliver(w)
        w.redis.now += pn.RATE_SECONDS + 1
    with _db(w) as db:
        last = db.query(m.ChatConversation.last_seq).filter(m.ChatConversation.id == w.cid).scalar()
    assert [n["seq"] for n in _to(w, phone)] == [last - 1, last]
    _deliver(w, pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    _make_room(w, w.gid, second_factor=False)
    _deliver(w, pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob),)))
    assert [("seq" in n) for n in _to(w, phone)] == [True, True, False, False]
    assert _to(w, old) and not any("seq" in n for n in _to(w, old))


@pytest.mark.parametrize("how", ["turned off on it", "signed out", "revoked", "a second factor changed", "one too many",
                                 "the push service says it is gone", "the administrator's switch"])
def test_what_the_cache_keeps_of_a_device_goes_with_it(quiet, how):
    w = quiet
    phone, session = _closing(w, w.bob)
    _post(w, w.ada, w.cid)
    _deliver(w)

    def kept():
        return sorted(k for k in {*w.redis.keys, *(k for k, v in w.redis.hashes.items() if v)}
                      if k.startswith((pn.CLOSES_KEY, pn.TOLD_KEY)))

    assert len(kept()) == 2
    if how == "the push service says it is gone":
        w.answer[phone.endpoint] = wp.GONE
        w.redis.now += pn.RATE_SECONDS + 1
        _post(w, w.ada, w.cid)
        _deliver(w)
    elif how == "one too many":
        for _ in range(pn.MOST_PER_PERSON):
            _device(w, w.bob)
    else:
        with _db(w) as db:
            if how == "turned off on it":
                assert pn.forget_endpoint(db, _me(db, w.bob), phone.endpoint) == 1
            elif how == "signed out":
                assert pn.forget_session(db, session[0]) == 1
            elif how == "revoked":
                assert pn.forget_revoked(db, user_id=w.bob, ended=[session[0]]) == 1
            elif how == "a second factor changed":
                assert pn.forget_ended(db, w.bob, now=datetime.utcnow() + timedelta(hours=2)) == 1
            else:
                assert pn.forget_all(db) == 1
            db.commit()
    assert phone.endpoint not in _devices(w, w.bob) and kept() == []


def test_a_message_read_elsewhere_loses_its_notice_though_a_call_was_missed_after_it(quiet):
    """The call has a notice of its own. A message after it keeps the first one's. Mutation: the call counted."""
    from app.core import chat
    w = quiet
    with _db(w) as db:
        conv, ada = db.get(m.ChatConversation, w.cid), db.get(m.User, w.ada)
        first = chat._system(db, conv, ada, "created")
        db.query(m.ChatMember).filter_by(user_id=w.bob, conversation_id=w.cid).update({"last_read_seq": first.seq})
        told = {f"chat:{w.cid}": first.seq}
        call = {"id": str(uuid.uuid4()), "kind": "audio", "outcome": "missed", "seconds": 0}
        chat._system(db, conv, ada, "call", targets=[w.bob], call=call, missed=True)
        assert chat._unread_counts(db, db.get(m.User, w.bob), [w.cid]) == {w.cid: (1, 1)}
        assert pn._read_since(db, str(w.bob), told) == list(told)
        chat._system(db, conv, ada, "created").kind = "text"
        db.flush()
        assert pn._read_since(db, str(w.bob), told) == []


def test_the_rooms_notice_goes_once_every_channel_it_stands_for_is_read(quiet):
    w = quiet
    phone, _ = _closing(w, w.bob)
    _make_room(w, w.gid, second_factor=False)
    _make_room(w, w.cid, second_factor=False)
    with _db(w) as db:
        db.query(m.ChatConversation).update({"last_seq": 5})
        db.commit()
    for cid in (w.gid, w.cid):
        _deliver(w, pn.Job(pn.MESSAGE, str(cid), str(w.ada), (str(w.bob),)))
    w.sent.clear()
    with _db(w) as db:
        db.query(m.ChatMember).filter(m.ChatMember.user_id == w.bob, m.ChatMember.conversation_id == w.gid).update(
            {"last_read_seq": 5})
        db.commit()
    _deliver(w, pn.Job(pn.READ, str(w.gid), None, (str(w.bob),)))
    assert _to(w, phone) == []                                # the other channel is still unread
    with _db(w) as db:
        db.query(m.ChatMember).filter(m.ChatMember.user_id == w.bob).update({"last_read_seq": 5})
        db.commit()
    _deliver(w, pn.Job(pn.READ, str(w.cid), None, (str(w.bob),)))
    [closing] = _to(w, phone)
    assert closing["read"] == ["room-message"] and str(w.gid) not in _said(w) and str(w.cid) not in _said(w)


@pytest.mark.parametrize("why", ["another push service", "another push service since", "an earlier worker",
                                 "an earlier worker since", "its sign-in ended", "its sign-in ended while sending",
                                 "notices off"])
def test_a_device_that_would_show_something_instead_is_not_told_what_was_read(quiet, monkeypatch, why):
    """... however it was when the notice was shown ("since": it is so only by the time the conversation is read)."""
    w = quiet
    elsewhere = ("fcm.googleapis.com", ".notify.windows.com")
    phone, session = _closing(w, w.bob, closes=why != "an earlier worker")
    if why == "another push service":
        monkeypatch.setattr(pn, "QUIET_HOSTS", elsewhere)
    _post(w, w.ada, w.cid)
    _deliver(w)
    if why == "another push service since":
        monkeypatch.setattr(pn, "QUIET_HOSTS", elsewhere)
    if why == "an earlier worker since":
        [row] = _rows(w, "push_subscriptions", user_id=w.bob)
        pn.closes_quietly(row["id"], False, datetime.utcnow() + timedelta(days=5))
    if why == "its sign-in ended":
        with _db(w) as db:
            pn.end_unasked(db, session[0])
            db.commit()
    _mark(w, w.bob, w.cid)                                    # handed over while notices are still on
    [job] = [j for j in w.jobs if j.kind == pn.READ]
    w.on = why != "notices off"
    if why == "its sign-in ended while sending":
        monkeypatch.setattr(pn, "RECHECK_SENDS", 0)           # read again before each send
        real = pn._still_reachable
        monkeypatch.setattr(pn, "_still_reachable",
                            lambda ids, now, job: dict.fromkeys(real(ids, now, job), False))
    else:
        with _db(w) as db:
            assert pn._plan(db, job, datetime.utcnow()) is None
    _deliver(w)
    assert [n["kind"] for n in _to(w, phone)] == ["message"]


def test_only_the_push_services_of_browsers_that_allow_it_are_told_what_was_read():
    allowed = {h: pn._quiet_host(h) for h in (
        "fcm.googleapis.com", "wns2-am3p.notify.windows.com", "updates.push.services.mozilla.com", "web.push.apple.com",
        "x.push.apple.com", "notify.windows.com.evil.example", "evilnotify.windows.com", "")}
    assert [h for h, does in allowed.items() if does] == ["fcm.googleapis.com", "wns2-am3p.notify.windows.com"]


def test_a_device_is_told_what_was_read_once_a_day_and_one_not_taken_is_not_counted(quiet):
    w = quiet
    phone, _ = _closing(w, w.bob)

    def message_and_read(answer=wp.SENT):
        _post(w, w.ada, w.cid)
        _deliver(w)
        w.sent.clear()
        w.answer[phone.endpoint] = answer
        _read(w, w.bob, w.cid)
        w.answer.clear()
        w.redis.now += pn.RATE_SECONDS + 1
        return [n["kind"] for n in _to(w, phone)]

    assert message_and_read(wp.FAILED) == ["read"]
    assert [message_and_read() for _ in range(3)] == [["read"], [], []]
    w.redis.now += 24 * 3600 - 10 * 60
    assert message_and_read() == []
    w.redis.now += 10 * 60
    assert message_and_read() == ["read"]


def test_what_is_read_in_a_row_goes_in_one_push(quiet, monkeypatch):
    """The first reading waits a little for the next ones, which add nothing of their own: one push closes them all."""
    import queue as queues
    w = quiet
    phone, _ = _closing(w, w.bob)
    for cid in (w.cid, w.gid):
        _post(w, w.ada, cid)
    _deliver(w)
    w.sent.clear()
    assert pn.READ_WAIT_SECONDS == 20
    monkeypatch.setattr(pn, "READ_WAIT_SECONDS", 0.3)
    monkeypatch.setattr(pn, "_held", {})
    monkeypatch.setattr(pn, "_stopping", False)
    lane = queues.Queue()
    for cid in (w.cid, w.gid):
        with _db(w) as db:
            from app.api import chat_router
            chat_router.mark_read(cid, {"seq": 10 ** 6}, current_user=_me(db, w.bob), db=db)
    somebody_else = pn.Job(pn.READ, str(w.gid), None, (str(w.cy),))
    elsewhere = pn.Job(pn.READ, str(w.gid), None, (str(w.bob),), skip_session="another sign-in")
    waited = [pn._read_aside(lane, job) for job in [*w.jobs, somebody_else, elsewhere]]
    w.jobs.clear()
    assert waited == [True] * 4 and lane.empty()
    mine, *others = [lane.get(timeout=5) for _ in range(3)]   # one for each person and sign-in
    assert (mine.recipients, others[0].recipients, others[1].skip_session) == (
        (str(w.bob),), (str(w.cy),), "another sign-in")
    assert pn._hold(lane, mine) is False                      # its wait is over: sent now
    _deliver(w, mine)
    assert lane.empty()
    [closing] = _to(w, phone)
    assert sorted(closing["read"]) == sorted([f"chat-{w.cid}", f"chat-{w.gid}"])


def test_a_sign_in_of_an_earlier_page_takes_back_that_the_worker_closes_notices(quiet, monkeypatch):
    """The route keeps what the page said of its worker, and a page that says nothing is one of an earlier release."""
    from app.api import push_router
    assert push_router.SubscriptionIn(endpoint="https://x.example/", keys={"p256dh": "a", "auth": "b"}).closes is False
    device = uuid.uuid4()
    until = datetime.utcnow() + timedelta(hours=1)
    pn.closes_quietly(device, True, until)
    assert pn._marked(pn.CLOSES_KEY + str(device))
    pn.closes_quietly(device, False, until)
    assert not pn._marked(pn.CLOSES_KEY + str(device))


@pytest.mark.parametrize("closes", [True, False])
def test_the_route_keeps_what_the_page_said_of_its_worker_as_long_as_the_device_gets_notices(quiet, monkeypatch,
                                                                                             closes):
    w = quiet
    _browser, claims, row = _turned_on_through_the_route(w, monkeypatch, closes=closes)
    key = pn.CLOSES_KEY + str(row["id"])
    assert pn._marked(key) is closes
    if closes:
        left = (row["kept_until"] - _at(time.time())).total_seconds()
        assert abs(w.redis.keys[key] - w.redis.now - left) < 60


# --------------------------------------------------------------------------- how the notices are sent

def test_no_database_session_is_open_while_the_push_services_are_called(push, monkeypatch):
    """The devices and the notices are read in one short session, closed before the first send; a device the service
    no longer knows is deleted afterwards in another."""
    from app.core import database
    w = push
    one, _, _ = _device(w, w.bob)
    two, _, _ = _device(w, w.bob)
    w.answer = {one.endpoint: wp.GONE}
    open_now = []
    real = database.get_db_context

    @contextlib.contextmanager
    def counted():
        open_now.append(1)
        try:
            with real() as db:
                yield db
        finally:
            open_now.pop()

    monkeypatch.setattr(database, "get_db_context", counted)
    during = []

    def send(sub, body, **kw):
        during.append(len(open_now))
        return w.send(sub, body, **kw)

    pn.deliver(pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)), send=send)
    assert during == [0, 0]
    assert _devices(w, w.bob) == [two.endpoint]


def test_the_switch_turned_off_during_a_fan_out_stops_the_sends_left(push):
    w = push
    for _ in range(3):
        _device(w, w.bob)

    def send(sub, body, **kw):
        w.on = False                     # the administrator turns notices off as the first one goes
        return w.send(sub, body, **kw)

    pn.deliver(pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)), send=send)
    assert len(w.sent) == 1


def test_an_incoming_call_is_not_sent_once_nobody_can_answer_it(push, monkeypatch):
    """Checked before each send: a ring handed over longer ago than the service would keep it, or whose call no
    longer rings (answered, declined, cancelled, or ringing for too long), is not sent; nor the rest of a group
    call's start once the call has ended."""
    from app.api import chat_router
    w = push
    monkeypatch.setattr(pn, "_call_going", w.real_call_going)
    bob, _, _ = _device(w, w.bob)
    _device(w, w.bob)
    with _db(w) as db:
        out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                     current_user=_me(db, w.ada), db=db)
        call_id = json.loads(out.body)["call"]["id"]
    (ring,) = w.jobs
    w.jobs.clear()
    pn.deliver(ring._replace(queued=time.monotonic() - pn.TTL_RING - 1), send=w.send)
    assert w.sent == []
    w.redis.keys.clear()

    def send_then_end(sub, body, **kw):
        with w.engine.begin() as c:               # the caller hangs up as the first device is sent to
            t = w.md.tables["chat_calls"]
            c.execute(t.update().where(t.c.id == uuid.UUID(call_id)).values(state="ended", outcome="cancelled"))
        return w.send(sub, body, **kw)

    pn.deliver(ring._replace(queued=time.monotonic()), send=send_then_end)
    assert len(w.sent) == 1
    w.sent.clear()
    w.redis.keys.clear()
    pn.deliver(ring._replace(queued=time.monotonic()), send=w.send)
    assert w.sent == []
    assert _to(w, bob) == []


def test_a_push_service_that_asks_to_wait_for_a_device_is_left_alone_that_long_for_that_device_only(push, monkeypatch):
    """A 429 for one device (its endpoint) holds back that device only: another device on the same push service is
    still sent to, an incoming call too. Only when the service answers 429 for several devices within a minute is it
    left alone for all of them, for the longest wait, never beyond the most."""
    w = push
    clock = [1000.0]
    monkeypatch.setattr(pn, "_monotonic", lambda: clock[0])
    bob, _, _ = _device(w, w.bob)
    cy, _, _ = _device(w, w.cy)                       # the same push service
    job = pn.Job(pn.MESSAGE, str(w.gid), str(w.ada), (str(w.bob), str(w.cy)))
    limited = {bob.endpoint}

    def busy(sub, body, *, answer=None, **kw):
        w.sent.append((sub.endpoint,))
        if sub.endpoint in limited:
            answer["retry_after"] = 120
            return wp.BUSY
        return wp.SENT

    counts = pn.deliver(job, send=busy)
    assert (counts[wp.BUSY], counts[wp.SENT]) == (1, 1)
    w.sent.clear()
    clock[0] += 119
    w.redis.keys.clear()
    counts = pn.deliver(job, send=busy)
    assert (counts[wp.BUSY], counts[wp.SENT], w.sent) == (1, 1, [(cy.endpoint,)])   # bob's is not tried
    ring = pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.cy),), call_id=str(uuid.uuid4()))
    assert pn.deliver(ring, send=busy)[wp.SENT] == 1               # a ring to another device of that service goes
    limited.clear()
    clock[0] += 2
    w.redis.keys.clear()
    w.sent.clear()
    assert pn.deliver(job, send=busy)[wp.SENT] == 2
    # Several devices limited at once: the whole service waits, for the longest wait.
    dee, one, two = (f"https://{HOST}/ok/{uuid.uuid4().hex}" for _ in range(3))
    pn._told_to_wait(HOST, bob.endpoint, 40)
    pn._told_to_wait(HOST, one, 41)
    assert not pn._waiting_on(HOST, dee)                           # two devices: still per device
    pn._told_to_wait(HOST, two, None)
    assert pn._waiting_on(HOST, dee) and pn._waiting_on(HOST)
    assert pn._backoff[("host", HOST)][1] == 41
    clock[0] += 42
    assert not pn._waiting_on(HOST, dee)
    # Older than the window, a device's 429 no longer counts toward the service's.
    pn._busy_seen.clear()
    pn._told_to_wait(HOST, bob.endpoint, 5)
    pn._told_to_wait(HOST, cy.endpoint, 5)
    clock[0] += pn.HOST_BUSY_WINDOW + 1
    pn._told_to_wait(HOST, one, 5)
    assert not pn._waiting_on(HOST, dee)
    # Without a wait asked for: it doubles from the first, up to the most; a notice taken ends it.
    waits = []
    for _ in range(7):
        pn._told_to_wait("push.example", "https://push.example/a", None)
        waits.append(pn._backoff["https://push.example/a"][1])
    assert waits == [30, 60, 120, 240, 480, 600, 600]
    pn._told_to_wait("push.example", "https://push.example/a", 99999)
    assert pn._backoff["https://push.example/a"][1] == pn.BACKOFF_MOST
    for n in range(3):
        pn._told_to_wait("push.example", f"https://push.example/{n}", 99999)
    assert pn._backoff[("host", "push.example")][1] == pn.BACKOFF_MOST
    pn._taken("push.example", "https://push.example/a")
    assert "https://push.example/a" not in pn._backoff and ("host", "push.example") not in pn._backoff


@pytest.fixture
def lanes(push, monkeypatch):
    """The real hand-over (later) and lanes of their own. They are stopped as every test's are (tests/conftest.py,
    pytest_runtest_teardown): what they hold is sent before the test's stand-ins (the database, the switch, the
    sends) are put back, and no thread of theirs outlives the test (the lanes' nor the one that holds notices aside
    for their rings)."""
    monkeypatch.setattr(pn, "_lanes", {})
    monkeypatch.setattr(pn, "_lane_threads", {})
    monkeypatch.setattr(pn, "_stopping", False)
    monkeypatch.setattr(pn, "later", _REAL_LATER)
    return push


def test_a_calls_notice_never_waits_behind_messages_and_a_full_lane_drops_only_its_own(lanes, monkeypatch, capsys):
    w = lanes
    monkeypatch.setattr(pn, "QUEUE_SIZE", 1)
    monkeypatch.setattr(pn, "WORKERS", 1)
    _device(w, w.bob)
    entered, gate, rang = threading.Event(), threading.Event(), threading.Event()

    def send(sub, body, **kw):
        if json.loads(body.decode("utf-8"))["kind"] == "message":
            entered.set()
            gate.wait(10)
        else:
            rang.set()
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    try:
        message = pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),))
        pn.later(message)
        assert entered.wait(5)                      # its send hangs
        pn.later(message)                           # waits in the lane
        pn.later(message)                           # the lane is full: dropped
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
        assert rang.wait(5), "the call's notice waited behind a message"
    finally:
        gate.set()
    assert "queue is full; a notice of kind message was dropped" in capsys.readouterr().out


def test_a_ring_never_waits_behind_a_group_calls_fan_out(lanes, monkeypatch):
    """A group call's start or its missed call goes to every member, and a slow push service can hold each of its
    sends for seconds: an incoming call's notice, queued meanwhile, still goes out at once."""
    w = lanes
    for who in (w.bob, w.cy, w.dee):
        _device(w, who)
    entered, gate, rang = threading.Semaphore(0), threading.Event(), threading.Event()

    def send(sub, body, **kw):
        kind = json.loads(body.decode("utf-8"))["kind"]
        if kind in ("group_missed", "group_started"):
            entered.release()
            gate.wait(10)
        elif kind == "ring":
            rang.set()
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    try:
        people = (str(w.bob), str(w.cy), str(w.dee))
        pn.later(pn.Job(pn.GROUP_MISSED, str(w.gid), str(w.ada), people, call_id=str(uuid.uuid4())))
        pn.later(pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), people, call_id=str(uuid.uuid4())))
        assert entered.acquire(timeout=5) and entered.acquire(timeout=5)     # both fan-outs hang at the service
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
        assert rang.wait(5), "the incoming call's notice waited behind a group call's fan-out"
    finally:
        gate.set()


def test_an_answer_or_a_missed_call_waits_for_the_incoming_calls_notice_on_its_way(lanes, monkeypatch):
    """A slow push service is still taking the incoming call's notice when the person answers elsewhere, or the call
    ends: the notice that replaces it waits for it, so it reaches the device after the ring, never before it (where
    the ring would stand again under the same tag), and an answer is not lost for want of the ring's mark."""
    w = lanes
    _device(w, w.bob)
    order, ringing, gate = [], threading.Event(), threading.Event()

    def send(sub, body, **kw):
        kind = json.loads(body.decode("utf-8"))["kind"]
        if kind == "ring":
            ringing.set()
            gate.wait(5)
        order.append(kind)
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    for after in (pn.ANSWERED, pn.MISSED):
        order.clear()
        ringing.clear()
        gate.clear()
        call = str(uuid.uuid4())
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        assert ringing.wait(5)
        pn.later(pn.Job(after, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        time.sleep(0.5)
        assert order == [], "the notice that replaces the ring went before it"
        gate.set()
        _wait_for(lambda: len(order) == 2, f"the {after} notice was lost")
        assert order == ["ring", after]


@pytest.mark.parametrize("after", ["answered", "group_missed"])
def test_joining_or_missing_a_group_call_waits_for_the_notice_of_its_start_on_its_way(lanes, monkeypatch, after):
    """The same for a group call, whose start goes to one member after the other: "Joined on another device" and "Missed
    group call" come after it, so it does not stand on the phone of somebody who is in the call, or once it is over."""
    w = lanes
    _device(w, w.bob)
    order, starting, gate = [], threading.Event(), threading.Event()

    def send(sub, body, **kw):
        kind = json.loads(body.decode("utf-8"))["kind"]
        if kind == "group_started":
            starting.set()
            gate.wait(5)
        order.append(kind)
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    call = str(uuid.uuid4())
    pn.later(pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=call))
    assert starting.wait(5)
    pn.later(pn.Job(after, str(w.gid), str(w.ada), (str(w.bob),), call_id=call))
    time.sleep(0.5)
    assert order == [], "the notice that replaces the start went before it"
    gate.set()
    _wait_for(lambda: len(order) == 2, f"the {after} notice was lost")
    assert order == ["group_started", after] and pn._rings_on_way == {}


def test_many_readings_take_no_place_of_a_messages_notice(lanes, monkeypatch, capsys):
    """A busy group is read by many people while the push service answers slowly: what they read waits aside, one for
    each sign-in, and the next message's notice still finds its place."""
    w = lanes
    monkeypatch.setattr(pn, "QUEUE_SIZE", 5)
    gate, told = threading.Event(), []
    monkeypatch.setattr(pn, "deliver", lambda job, **kw: (gate.wait(10), told.append(job.kind), {})[-1])
    monkeypatch.setattr(pn, "READ_WAIT_SECONDS", 0.2)
    try:
        for _ in range(pn.WORKERS):
            pn.after_message(w.gid, w.ada, [w.bob])
        time.sleep(0.2)                                       # both threads are busy
        for _ in range(3):
            for n in range(pn.QUEUE_SIZE * 2):
                pn.after_read(w.gid, uuid.UUID(int=n), "a sign-in")
        assert pn._lanes["messages"].qsize() == 0 and len(pn._held) == pn.QUEUE_SIZE * 2
        pn.after_message(w.gid, w.ada, [w.bob])
        assert "dropped" not in capsys.readouterr().out
    finally:
        gate.set()
    _wait_for(lambda: len(told) == 3 + pn.QUEUE_SIZE * 2, "what was read was lost")
    assert told.count("message") == 3 and pn._held == {}


def _ring_held_by(gate, order, held_call, ringing, seconds):
    """A push service that holds ``held_call``'s incoming call's notice until ``gate`` opens (at most ``seconds``)
    and records every notice it takes, in ``order``."""
    def send(sub, body, **kw):
        notice = json.loads(body.decode("utf-8"))
        if notice["tag"] == f"call-{held_call}" and notice["kind"] == "ring":
            ringing.set()
            gate.wait(seconds)
        order.append((notice["kind"], notice["tag"]))
        return wp.SENT
    return send


def test_a_notice_waiting_for_its_ring_holds_no_lane_thread(lanes, monkeypatch):
    """While a slow push service takes one call's incoming notice, the missed call's notice that replaces it is put
    aside, not waited for in a lane's thread: the lane's next job (another call's missed call) goes while the first
    still waits. Once the ring has been sent, the first missed call follows it."""
    w = lanes
    monkeypatch.setattr(pn, "_held", {})
    monkeypatch.setattr(pn, "CALL_WORKERS", 1)
    monkeypatch.setattr(pn, "RING_WAIT_SECONDS", 60)
    _device(w, w.bob)
    order, ringing, gate = [], threading.Event(), threading.Event()
    first, second = str(uuid.uuid4()), str(uuid.uuid4())
    monkeypatch.setattr(wp, "send", _ring_held_by(gate, order, first, ringing, 60))
    try:
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=first))
        assert ringing.wait(20)
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=first))
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=second))
        _wait_for(lambda: ("missed", f"call-{second}") in order,
                  "the lane's one thread waited for another call's ring", seconds=20)
        assert ("missed", f"call-{first}") not in order, "the missed call went before its ring"
        assert first in pn._held
    finally:
        gate.set()
    _wait_for(lambda: ("missed", f"call-{first}") in order, "the missed call put aside was lost", seconds=20)
    assert order.index(("ring", f"call-{first}")) < order.index(("missed", f"call-{first}"))
    assert pn._held == {}


def test_a_notice_waiting_for_its_ring_goes_at_its_waits_end_with_the_ring_still_on_its_way(lanes, monkeypatch):
    """A push service that holds an incoming call's notice for half a minute: the missed call's notice put aside
    for it goes once RING_WAIT_SECONDS have passed, the ring still on its way."""
    w = lanes
    monkeypatch.setattr(pn, "_held", {})
    monkeypatch.setattr(pn, "RING_WAIT_SECONDS", 1.0)
    _device(w, w.bob)
    order, ringing, gate = [], threading.Event(), threading.Event()
    call = str(uuid.uuid4())
    monkeypatch.setattr(wp, "send", _ring_held_by(gate, order, call, ringing, 30))
    try:
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        assert ringing.wait(20)
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        _wait_for(lambda: ("missed", f"call-{call}") in order, "the missed call waited past its wait's end",
                  seconds=20)
        assert ("ring", f"call-{call}") not in order
    finally:
        gate.set()
    _wait_for(lambda: ("ring", f"call-{call}") in order, "the ring was lost", seconds=20)
    assert pn._held == {}


def test_a_notice_put_aside_for_its_ring_goes_back_on_its_lane_even_when_the_lane_has_filled_up(lanes, monkeypatch,
                                                                                                  capsys):
    """A missed call waits aside for its incoming call's notice. Meanwhile its lane fills up (its one thread busy,
    one job waiting). Once the ring has been sent the missed call goes back on the lane all the same: it was let in
    once, and it is sent after the jobs before it."""
    w = lanes
    monkeypatch.setattr(pn, "_held", {})
    monkeypatch.setattr(pn, "CALL_QUEUE_SIZE", 1)
    monkeypatch.setattr(pn, "CALL_WORKERS", 1)
    monkeypatch.setattr(pn, "RING_WAIT_SECONDS", 60)
    _device(w, w.bob)
    order = []
    ringing, busy, ring_gate, busy_gate = (threading.Event() for _ in range(4))
    held, first, next_ = (str(uuid.uuid4()) for _ in range(3))

    def send(sub, body, **kw):
        notice = json.loads(body.decode("utf-8"))
        if notice["kind"] == "ring":
            ringing.set()
            ring_gate.wait(30)
        elif notice["tag"] == f"call-{first}":
            busy.set()
            busy_gate.wait(30)
        order.append((notice["kind"], notice["tag"]))
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    try:
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=held))
        assert ringing.wait(20)
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=held))
        _wait_for(lambda: held in pn._held, "the missed call was not put aside for its ring", seconds=20)
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=first))
        assert busy.wait(20)
        pn.later(pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=next_))
        assert pn._lanes["calls"].full()
        ring_gate.set()
        _wait_for(lambda: ("ring", f"call-{held}") in order and held not in pn._held,
                  "the ring was not sent", seconds=20)
    finally:
        ring_gate.set()
        busy_gate.set()
    _wait_for(lambda: ("missed", f"call-{held}") in order, "the missed call put aside was dropped", seconds=20)
    assert order.index(("missed", f"call-{next_}")) < order.index(("missed", f"call-{held}"))
    assert "was dropped" not in capsys.readouterr().out


def _wait_for(check, what, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(what)


def test_each_lanes_sends_count_against_that_lanes_own_cap_of_late_sends(lanes, monkeypatch):
    w = lanes
    for who in (w.bob, w.cy):
        _device(w, who)
    seen, done = {}, threading.Semaphore(0)

    def send(sub, body, **kw):
        seen[json.loads(body.decode("utf-8"))["kind"]] = getattr(wp._here, "lane", None)
        done.release()
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    pn.later(pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    pn.later(pn.Job(pn.GROUP_MISSED, str(w.gid), str(w.ada), (str(w.cy),), call_id=str(uuid.uuid4())))
    for _ in range(3):
        assert done.acquire(timeout=5)
    assert seen == {"message": "messages", "ring": "rings", "group_missed": "calls"}


def test_stopping_the_lanes_sends_what_they_hold_and_waits_for_their_threads(lanes, monkeypatch):
    w = lanes
    browser, _, _ = _device(w, w.bob)
    monkeypatch.setattr(pn, "WORKERS", 1)
    slow = []

    def send(sub, body, **kw):
        time.sleep(0.2)
        slow.append(json.loads(body.decode("utf-8"))["kind"])
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    for conv in (w.cid, w.gid):
        pn.later(pn.Job(pn.MESSAGE, str(conv), str(w.ada), (str(w.bob),)))
    threads = [t for mine in pn._lane_threads.values() for t in mine]
    assert threads
    pn.stop()
    assert slow == ["message", "message"]
    assert not [t for t in threads if t.is_alive()]


def test_a_push_service_that_hangs_holds_the_stop_no_longer_than_it_is_given_and_the_log_says_what_was_lost(
        lanes, monkeypatch, capsys):
    w = lanes
    _device(w, w.bob)
    monkeypatch.setattr(pn, "WORKERS", 1)
    entered, gate = threading.Event(), threading.Event()

    def send(sub, body, **kw):
        entered.set()
        gate.wait(60)
        return wp.SENT

    monkeypatch.setattr(wp, "send", send)
    try:
        for conv in (w.cid, w.gid):
            pn.later(pn.Job(pn.MESSAGE, str(conv), str(w.ada), (str(w.bob),)))
        assert entered.wait(30)
        [thread] = pn._lane_threads["messages"]
        capsys.readouterr()
        began = time.monotonic()
        pn.stop(0.5)
        assert time.monotonic() - began < 30                     # and not the minute the service hangs
        assert "stopped before 2 notice(s) were sent" in capsys.readouterr().out
    finally:
        gate.set()
    thread.join(20)
    assert not thread.is_alive()


def test_the_servers_end_sends_the_notices_of_the_messages_it_has_taken(lanes, monkeypatch, capsys):
    """An update, a moment after somebody wrote: the message is in the vault, and nothing tells of it after the
    start."""
    from app.api import api_server as api
    w = lanes
    _device(w, w.bob)
    sent = []
    monkeypatch.setattr(wp, "send", lambda sub, body, **kw: (time.sleep(0.2),
                                                             sent.append(json.loads(body.decode("utf-8"))["kind"]),
                                                             wp.SENT)[-1])
    for conv in (w.cid, w.gid):
        pn.later(pn.Job(pn.MESSAGE, str(conv), str(w.ada), (str(w.bob),)))
    run_coroutine(api._stop_push_workers())
    assert sent == ["message", "message"] and pn._lanes == {}
    assert "stopped before" not in capsys.readouterr().out
    assert 0 < api.PUSH_STOP_SECONDS < 10, "run_combined.py ends the server ten seconds after it asked it to stop"
    end = inspect.getsource(api.lifespan).split("\n    yield\n", 1)[1]
    assert "await asyncio.gather(_stop_live_sockets(), _stop_push_workers(), " in end


def test_the_push_workers_of_a_test_end_with_it(lanes, monkeypatch):
    """tests/conftest.py ends them after each test: what was read waits aside for its time, and would be sent in a
    later test."""
    import conftest
    w = lanes
    done = []
    monkeypatch.setattr(pn, "deliver", lambda job, **kw: done.append(job.kind) or {})
    pn.later(pn.Job(pn.READ, str(w.cid), None, (str(w.bob),)))
    assert done == [] and pn._held_thread is not None
    test = conftest.pytest_runtest_teardown(None)             # begun as pytest does it, before the fixtures' end
    next(test)
    assert done == [pn.READ]
    assert not [t.name for t in threading.enumerate() if t.name.startswith("push-")]
    with pytest.raises(StopIteration):
        test.send(None)


def test_stopping_the_lanes_sends_a_notice_put_aside_for_its_ring_after_it_and_puts_nothing_aside_from_then_on(
        lanes, monkeypatch):
    """stop() while a slow push service still takes an incoming call's notice and the missed call's waits aside for
    it: the missed call goes back on its lane before the calls lane's thread takes its stop mark, and still goes
    after its ring (deliver waits for it as long as the missed call's own wait has left, here a minute), nothing is
    put aside once the lanes are stopping (it would wait for a lane nobody reads), and the thread that held it ends
    with the lanes'."""
    w = lanes
    monkeypatch.setattr(pn, "_held", {})
    monkeypatch.setattr(pn, "RING_WAIT_SECONDS", 60)
    _device(w, w.bob)
    order, ringing, gate = [], threading.Event(), threading.Event()
    call = str(uuid.uuid4())
    monkeypatch.setattr(wp, "send", _ring_held_by(gate, order, call, ringing, 60))
    waits, waiting = [], threading.Event()
    after_rings = pn._after_rings

    def watched(call_id, seconds=None):
        if call_id == call:
            waits.append(seconds)
            waiting.set()
        return after_rings(call_id, seconds)

    monkeypatch.setattr(pn, "_after_rings", watched)
    missed = pn.Job(pn.MISSED, str(w.cid), str(w.ada), (str(w.bob),), call_id=call)
    stopping = threading.Thread(target=pn.stop, name="test-stop", daemon=True)
    try:
        pn.later(pn.Job(pn.RING, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
        assert ringing.wait(20)
        pn.later(missed)
        _wait_for(lambda: call in pn._held, "the missed call was not put aside for its ring", seconds=20)
        holder, lane = pn._held_thread, pn._lanes["calls"]
        assert holder is not None and holder.is_alive()
        stopping.start()
        assert waiting.wait(20), "stop() lost the missed call put aside"
        assert waits[0] is not None and waits[0] > 30, waits          # its own wait, not none
        assert ("missed", f"call-{call}") not in order                  # the ring is still on its way
        assert not pn._hold(lane, missed), "a notice was put aside while the lanes were stopping"
        read = pn.Job(pn.READ, str(w.cid), None, (str(w.bob),))
        assert not pn._read_aside(lane, read), "what was read was put aside while the lanes were stopping"
        assert pn._held == {}
    finally:
        gate.set()
    _wait_for(lambda: ("missed", f"call-{call}") in order, "stop() lost the missed call put aside", seconds=20)
    assert order.index(("ring", f"call-{call}")) < order.index(("missed", f"call-{call}"))
    stopping.join(30)
    assert not stopping.is_alive()
    assert not holder.is_alive(), "the thread that held the notice outlived stop()"


def test_a_worker_lives_on_after_a_job_that_failed(lanes, monkeypatch):
    seen, done = [], threading.Event()

    def deliver(job, **kw):
        seen.append(job.kind)
        if len(seen) == 1:
            raise RuntimeError("one job failed")
        done.set()
        return {}

    monkeypatch.setattr(pn, "deliver", deliver)
    monkeypatch.setattr(pn, "WORKERS", 1)
    w = lanes
    for _ in range(2):
        pn.later(pn.Job(pn.MESSAGE, str(w.cid), str(w.ada), (str(w.bob),)))
    assert done.wait(5)


def test_a_message_and_a_call_return_while_a_push_service_hangs(lanes, monkeypatch):
    """The routes hand their notices over and return: a push service that does not answer holds no message and no
    call, with the real hand-over and its threads."""
    from app.api import chat_router
    w = lanes
    _device(w, w.bob)
    _device(w, w.ada)
    entered, gate, given_up = threading.Event(), threading.Event(), threading.Event()

    def hangs(sub, body, **kw):
        entered.set()
        if not gate.wait(60):
            given_up.set()
        return wp.SENT

    monkeypatch.setattr(wp, "send", hangs)
    try:
        _post(w, w.ada, w.cid)
        assert entered.wait(30)                                  # the message's notice hangs at the service
        with _db(w) as db:
            out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                         current_user=_me(db, w.ada), db=db)
            call_id = uuid.UUID(json.loads(out.body)["call"]["id"])
        with _db(w) as db:
            chat_router.answer_call(call_id, joining(TAB_B), current_user=_me(db, w.bob),
                                    db=db)
        _post(w, w.bob, w.cid, "on my way")
        # Not by the clock: whoever waited for the service would be here only after it was given up.
        assert not given_up.is_set()
    finally:
        gate.set()


def test_a_muted_group_gets_no_notice_of_its_calls_but_a_two_person_call_still_rings(push):
    """Mute holds for a group call's start and its end, as for messages; the person a two-person call rings is told
    whatever the mute, as their page rings."""
    w = push
    bob, _, _ = _device(w, w.bob)
    dee, _, _ = _device(w, w.dee)
    with _db(w) as db:
        chat.set_muted(db, _me(db, w.dee), w.gid, True)
        chat.set_muted(db, _me(db, w.bob), w.cid, True)
        db.commit()
    group, call = str(uuid.uuid4()), str(uuid.uuid4())
    for kind in (pn.GROUP_STARTED, pn.GROUP_MISSED):
        _deliver(w, pn.Job(kind, str(w.gid), str(w.ada), (str(w.bob), str(w.dee)), call_id=group))
    for kind in (pn.RING, pn.MISSED):
        _deliver(w, pn.Job(kind, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    assert _to(w, dee) == []
    assert [n["kind"] for n in _to(w, bob)] == ["group_started", "group_missed", "ring", "missed"]


def test_a_groups_call_starting_again_and_again_tells_each_member_once_in_a_few_minutes(push):
    w = push
    bob, _, _ = _device(w, w.bob)
    for _ in range(3):                                         # start, leave, start again: a new call each time
        _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.cid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert len(_to(w, bob)) == 2                               # once for each conversation
    w.redis.now += pn.GROUP_START_EVERY + 1
    _deliver(w, pn.Job(pn.GROUP_STARTED, str(w.gid), str(w.ada), (str(w.bob),), call_id=str(uuid.uuid4())))
    assert len(_to(w, bob)) == 3


def test_the_marks_of_a_calls_notices_last_only_as_long_as_the_call(push):
    """... but where a group call's start was shown: that stays on the screen, and joining the call on another device
    hours later still replaces it."""
    w = push
    _device(w, w.bob)
    call, group = str(uuid.uuid4()), str(uuid.uuid4())
    for kind in (pn.RING, pn.MISSED):
        _deliver(w, pn.Job(kind, str(w.cid), str(w.ada), (str(w.bob),), call_id=call))
    for kind in (pn.GROUP_STARTED, pn.GROUP_MISSED):
        _deliver(w, pn.Job(kind, str(w.gid), str(w.ada), (str(w.bob),), call_id=group))
    lives = {}
    for k, t in w.redis.keys.items():
        part = k.split(":")
        about = ":" + part[2] if part[1] == "once" else ":group" if part[1:3] == ["rang", group] else ""
        lives[part[1] + about] = round(t - w.redis.now)
    assert lives.pop("rang:group") == pn.GROUP_RANG_SECONDS
    assert lives == {"once:ring": pn.ONCE_RING_SECONDS, "once:missed": pn.ONCE_END_SECONDS,
                     "rang": pn.ONCE_RING_SECONDS, "group": pn.GROUP_START_EVERY,
                     "once:group_missed": pn.ONCE_END_SECONDS}
    assert pn.ONCE_RING_SECONDS >= pn.TTL_RING and max(lives.values()) <= 300


def _call_row(w, call_id) -> dict:
    (row,) = _rows(w, "chat_calls", id=call_id)
    return row


def test_a_ring_nobody_looks_at_again_ends_missed_once_its_time_is_up_and_the_person_rung_is_told(push, monkeypatch):
    """The caller's tabs closed and the person rung is away: no page looks at the call again. The server looks once
    the ring's time is up, ends it missed (its line, its audit row, its end to both people's tabs) and the person
    rung gets the missed call's notice, which replaces the ring's. Looked at again, nothing more happens; a call
    answered in time is left as it is."""
    from app.api import chat_router
    from app.core import calls
    w = push
    later = w.timers
    bob, _, _ = _device(w, w.bob)
    with _db(w) as db:
        out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                     current_user=_me(db, w.ada), db=db)
        call_id = uuid.UUID(json.loads(out.body)["call"]["id"])
    ((seconds, check, args),) = later
    assert calls.RING_SECONDS < seconds <= calls.RING_SECONDS + 5
    _deliver(w)
    w.jobs.clear()
    check(*args)                                       # looked at too early: it still rings
    assert _call_row(w, call_id)["state"] == "ringing" and w.jobs == []
    with w.engine.begin() as c:                        # its time has passed
        t = w.md.tables["chat_calls"]
        c.execute(t.update().where(t.c.id == call_id)
                  .values(created_at=_call_row(w, call_id)["created_at"] - timedelta(seconds=calls.RING_SECONDS + 1)))
    check(*args)
    row = _call_row(w, call_id)
    assert (row["state"], row["outcome"]) == ("ended", "missed")
    # The server ended it: its own row, naming no one and no address, never the caller's (who did nothing then).
    closed = _rows(w, "audit_logs", action="chat_call_closed")
    assert [(a["user_id"], a["ip_address"], (json.loads(a["details"]) if isinstance(a["details"], str)
                                            else a["details"])["outcome"]) for a in closed] == [(None, None, "missed")]
    assert _rows(w, "audit_logs", action="chat_call") == []
    (job,) = w.jobs
    assert (job.kind, job.recipients, job.call_id) == (pn.MISSED, (str(w.bob),), str(call_id))
    _deliver(w)
    assert [(n["body"], n["tag"]) for n in _to(w, bob)] == [("Incoming call", f"call-{call_id}"),
                                                           ("Missed call", f"call-{call_id}")]
    w.jobs.clear()
    check(*args)
    assert w.jobs == [] and len(_rows(w, "audit_logs", action="chat_call_closed")) == 1
    # Answered in time: the look once its time is up changes nothing.
    later.clear()
    with _db(w) as db:
        chat_router.end_call(call_id, chat_router.CallDevice(device=TAB_A), None, current_user=_me(db, w.ada), db=db)
    with _db(w) as db:
        out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                     current_user=_me(db, w.ada), db=db)
        second = uuid.UUID(json.loads(out.body)["call"]["id"])
    with _db(w) as db:
        chat_router.answer_call(second, joining(TAB_B), current_user=_me(db, w.bob), db=db)
    ((_s, check, args),) = later
    check(*args)
    assert _call_row(w, second)["state"] == "active"


def test_a_ring_answered_or_declined_on_one_device_is_replaced_quietly_on_the_others_it_reached(push):
    """The ring's notice reached bob's phone and tablet; he answers on the phone (its page opened from the notice):
    the tablet's notice becomes "Answered on another device", under the same tag, as urgent as the ring and kept no
    longer; the phone is told nothing (it answered). Declined the same way. Nothing for a ring that reached no device
    (bob was in front of a page, or its sends failed), nothing for the caller, and a cancelled call is the missed
    one, as before. A device the ring never reached (its send failed) is told nothing either."""
    from app.api import chat_router
    w = push
    phone_sid, phone_token = _sign_in(w, w.bob)
    phone, _, _ = _device(w, w.bob, session=(phone_sid, phone_token))
    tablet, _, _ = _device(w, w.bob)
    ada, _, _ = _device(w, w.ada)

    def ring():
        w.redis.keys.clear()
        with _db(w) as db:
            out = chat_router.start_call(w.cid, starting(TAB_A), None,
                                         current_user=_me(db, w.ada), db=db)
            return uuid.UUID(json.loads(out.body)["call"]["id"])

    def as_phone(db):
        me = _me(db, w.bob)
        me._session_token = phone_token
        return me

    def hang_up(call_id):
        with _db(w) as db:
            chat_router.end_call(call_id, chat_router.CallDevice(device=TAB_A), None, current_user=_me(db, w.ada),
                                 db=db)

    answered = ring()
    _deliver(w)
    with _db(w) as db:
        chat_router.answer_call(answered, joining(TAB_B), current_user=as_phone(db), db=db)
    _deliver(w)
    tag = f"call-{answered}"
    assert [n["body"] for n in _to(w, phone)] == ["Incoming call"]
    assert [(n["kind"], n["title"], n["body"], n["tag"], n["ring"]) for n in _to(w, tablet)] == [
        ("ring", "ada", "Incoming call", tag, True), ("answered", "ada", "Answered on another device", tag, False)]
    assert [(t, u) for e, n, t, u in w.sent if n["kind"] == "answered"] == [(pn.TTL_RING, "high")]
    assert _to(w, ada) == []
    hang_up(answered)
    w.sent.clear()
    w.jobs.clear()

    cancelled = ring()
    _deliver(w)
    hang_up(cancelled)
    _deliver(w)
    assert [n["body"] for n in _to(w, tablet)] == ["Incoming call", "Missed call"]
    w.sent.clear()

    unseen = ring()
    pn.mark_here(w.bob, "pageCCCCCCCC", True)             # bob is in front of a page: the ring reached no device
    _deliver(w)
    with _db(w) as db:
        chat_router.answer_call(unseen, joining(TAB_B), current_user=_me(db, w.bob), db=db)
    _deliver(w)
    assert w.sent == []
    hang_up(unseen)
    pn.mark_here(w.bob, "pageCCCCCCCC", False)
    w.jobs.clear()

    lost = ring()
    w.answer = {phone.endpoint: wp.FAILED, tablet.endpoint: wp.FAILED}    # the ring's sends failed: none shows it
    _deliver(w)
    w.answer, w.sent[:] = {}, []
    with _db(w) as db:
        chat_router.answer_call(lost, joining(TAB_B), current_user=_me(db, w.bob), db=db)
    _deliver(w)
    assert w.sent == []
    hang_up(lost)
    w.jobs.clear()

    half = ring()
    w.answer = {tablet.endpoint: wp.FAILED}               # the ring reached the phone only
    _deliver(w)
    w.answer, w.sent[:] = {}, []
    with _db(w) as db:                                    # answered on a computer that has no notices on
        chat_router.answer_call(half, joining(TAB_B), current_user=_me(db, w.bob), db=db)
    _deliver(w)
    assert [(e, n["body"]) for e, n, *_ in w.sent] == [(phone.endpoint, "Answered on another device")]
    hang_up(half)
    w.sent.clear()
    w.jobs.clear()

    declined = ring()                                     # last: a decline holds the caller's next call a moment
    _deliver(w)
    with _db(w) as db:
        chat_router.decline_call(declined, None, current_user=as_phone(db), db=db)
    _deliver(w)
    assert [n["body"] for n in _to(w, tablet)] == ["Incoming call", "Declined on another device"]
    assert [n["body"] for n in _to(w, phone)] == ["Incoming call"]


def test_the_readme_and_the_data_inventory_name_the_push_services_the_vault_sends_to():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    inventory = (root / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    design = (root / "docs" / "design" / "web-push.md").read_text(encoding="utf-8")
    # Every host the rule lets a notice go to, as the rule writes it (a leading dot: any name under it).
    for host in wp.BUILT_IN_HOSTS:
        name = host.lstrip(".*")
        for text, where in ((readme, "README.md"), (inventory, "the data inventory"), (design, "the design note")):
            assert f"`{name}`" in text or f"`*.{name}`" in text or f"of `{name}`" in text, (host, where)
    assert "push_subscriptions" in inventory
    # The browser's auth value is a secret it shares with this server, not a public key.
    (row,) = [line for line in inventory.splitlines() if line.startswith("| `push_subscriptions`")]
    assert "16-byte secret it shares only with this deployment (`auth`)" in row and "public keys" not in row
