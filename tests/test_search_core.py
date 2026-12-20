"""The search box at the top of the web app, offline on a real database (app/core/search.py, app/api/search_router.py).

  * who may search: a temporary credential, a temporary administrator and an inactive account never; an account the
    chat or secure rooms serve, and nobody else (chat and rooms both off, an account from outside with rooms off);
  * people: exactly what the chat's own people search finds, for an account the chat serves; never for an account
    from outside the vault, which also is never found;
  * channels: only the channels of rooms the caller is in and seated in, an internal-only one never for someone from
    outside (a seat planted by hand included), a room that asks for a second factor only with one, a closed room
    only for the vault's own people, nothing once out of the room or while rooms are off;
  * every seat is read, a page at a time, up to what the caller can hold; a seat the caller may not open now is not
    read at all;
  * the route: refused (403) as the core says; charged on the chat's own search limit (429 past it, 503 while the
    limiter cannot be reached, in the search's own words) and, for a name the chat's search would look up where it
    may find a stranger, on the lookup's limits per account and per address (as GET /chat/people is), past which
    people are left out (people_limited) and the channels
    still answered; every answer (a refusal too) no sooner than the lookup's least time; the reading off the event
    loop; nothing in the audit log.

tests/test_api_search.py exercises the route on the running app; tests/test_ui_search.py the box in a browser.
"""
import threading
import uuid
from datetime import datetime

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows  # noqa: E402
from test_rooms_core import _channel, _me, _room, _say, deal, place, world  # noqa: E402,F401

from app.api import search_router  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rate_limiter as rl  # noqa: E402
from app.core import room_settings as rs  # noqa: E402
from app.core import rooms as R  # noqa: E402
from app.core import search as S  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def box(deal, monkeypatch):  # noqa: F811 -- the fixture of test_rooms_core, imported by name
    """The deal's room (ada its admin, bob a member, eve a manager from acme.example), with the chat's settings as
    ``box.chat`` gives them, and cy, a person of the vault in no room."""
    w = deal
    w.cy = _person(w, "cy", email="cy@vault.example")
    w.chat = {}
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: w.chat[key] if key in w.chat else real(key))
    return w


def _run_admin(w):
    with w.factory() as s:
        u = m.User(id=uuid.uuid4(), username="run-admin-" + "0" * 20, email=None, password_hash="x",
                   role=m.RoleEnum.ADMIN, is_active=True, is_locked=False, admin_run_id="a" * 32)
        s.add(u)
        s.commit()
        return u.id


def _signed(db, uid, *, temp=False, mfa=False):
    user = _me(db, uid, temp=temp)
    user._mfa_at = 1_700_000_000 if mfa else None
    return user


def _titles(w, who, text, **kw):
    with w.factory() as db:
        return [c["title"] for c in S.channels(db, _signed(db, who, **kw), text)]


# --------------------------------------------------------------------------- who may search

def test_who_may_search(box, monkeypatch):
    w = box
    run_admin = _run_admin(w)
    with w.factory() as db:
        assert S.refusal(_me(db, w.ada)) is None
        assert S.refusal(_me(db, w.eve)) is None                     # from outside: their rooms' channels
        assert S.refusal(_me(db, w.ada, temp=True)) == S.TEMPORARY
        assert S.refusal(_me(db, w.eve, temp=True)) == S.TEMPORARY
        assert S.refusal(_me(db, run_admin)) == S.SEARCH_OFF          # whatever the chat and rooms say
        assert S.refusal(_me(db, w.sid)) == S.SEARCH_OFF
        w.chat[cs.ENABLED] = False
        assert S.refusal(_me(db, w.ada)) is None                     # rooms still serve them
        w.values[rs.ENABLED] = False
        assert S.refusal(_me(db, w.ada)) == S.SEARCH_OFF             # neither serves them
        w.chat[cs.ENABLED] = True
        assert S.refusal(_me(db, w.ada)) is None
        assert S.refusal(_me(db, w.eve)) == S.SEARCH_OFF             # no chat for someone from outside, no rooms
        # The box's own rule, whatever the chat and the rooms come to allow: a temporary credential, a temporary
        # administrator and an account that is not active never search.
        monkeypatch.setattr(chat, "refusal", lambda user: None)
        monkeypatch.setattr(R, "refusal", lambda user, **kw: None)
        assert S.refusal(_me(db, w.ada)) is None
        assert S.refusal(_me(db, w.ada, temp=True)) == S.TEMPORARY
        assert S.refusal(_me(db, run_admin)) == S.SEARCH_OFF
        assert S.refusal(_me(db, w.sid)) == S.SEARCH_OFF


# --------------------------------------------------------------------------- people

def _route(w, who, q, *, temp=False, mfa=False, ip="203.0.113.9"):
    """The route's answer for ``who`` (its body, or the HTTPException it raised)."""
    request = Request({"type": "http", "method": "GET", "path": "/search", "headers": [], "query_string": b"",
                       "client": (ip, 5000)})
    with w.factory() as db:
        user = _signed(db, who, temp=temp, mfa=mfa)
        try:
            return run_coroutine(search_router.search(request, q, user, db))
        except HTTPException as exc:
            return exc


@pytest.fixture
def limits(monkeypatch):
    """The rate limiter, answering from ``limits.refuse`` (prefixes refused) and ``limits.down``; ``limits.calls``
    records each charge as (prefix, identifier, limit, window); ``limits.waited`` counts the answers held back to
    the lookup's least time."""
    class L:
        calls = []
        refuse = set()
        down = False
        down_for = set()
        waited = 0
        loop_thread = None

    def check(identifier, limit, window, prefix="rate_limit", fail_open=True, entry_id=None):
        assert fail_open is False                                    # every charge here fails closed
        if L.down or prefix in L.down_for:
            raise rl.RateLimiterUnavailable("down")
        L.calls.append((prefix, identifier, limit, window))
        return (prefix not in L.refuse), 0, 0

    async def wait(started):
        L.waited += 1
        L.loop_thread = threading.get_ident()

    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", check)
    monkeypatch.setattr(C, "answer_no_sooner", wait)
    return L


def test_people_are_what_the_chats_own_search_finds(box, limits):
    w = box
    _person(w, "bobby", email="bobby@vault.example")
    out = _route(w, w.ada, "bo")
    with w.factory() as db:
        expected = chat.search_people(db, _me(db, w.ada), "bo")
    assert [p["username"] for p in out["people"]] == ["bob", "bobby"]
    assert out["people"] == expected
    # Someone from outside the vault searches no people, and is never found by anyone.
    assert _route(w, w.eve, "bo")["people"] == []
    assert _route(w, w.ada, "ev")["people"] == []
    # The chat turned off: no people, the rooms' channels still.
    w.chat[cs.ENABLED] = False
    out = _route(w, w.ada, "gen")
    assert out["people"] == [] and [c["title"] for c in out["channels"]] == [R.GENERAL_NAME]
    # Under the chat's contacts-only reach, a stranger is not found here either.
    w.chat[cs.ENABLED] = True
    w.chat[cs.REACH] = cs.REACH_CONTACTS
    assert _route(w, w.ada, "bo")["people"] == []


def test_an_empty_search_finds_nothing(box, limits):
    w = box
    assert _route(w, w.ada, "   ") == {"people": [], "channels": [], "people_limited": False, "channels_limited": False}
    assert [c[0] for c in limits.calls] == [chat.SEARCH_LIMIT[2]]    # nobody looked up: no lookup charged


# --------------------------------------------------------------------------- channels

def test_channels_of_ones_own_rooms_only(box):
    w = box
    plans = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    _channel(w, w.rid, w.ada, "Floor plans")
    other = _room(w, w.cy, "Elsewhere")
    _channel(w, other, w.cy, "Plans B")
    assert _titles(w, w.ada, "plans") == ["Plans", "Floor plans"]      # any case; those that start with it first
    assert _titles(w, w.bob, "PLAN") == ["Plans"]                       # not seated in Floor plans
    assert _titles(w, w.cy, "plan") == ["Plans B"]                      # not in the deal's room
    assert _titles(w, w.eve, "plan") == []
    with w.factory() as db:
        found = S.channels(db, _me(db, w.bob), "plans")
    assert found == [{"id": str(plans), "room_id": str(w.rid), "title": "Plans", "room": "Deal room",
                      "internal_only": False, "closed": False}]
    # A seat in a channel is not enough: someone not in the room finds nothing of it, a seat planted by hand included.
    with w.factory() as db:
        db.add(m.ChatMember(conversation_id=plans, user_id=w.cy, place="member"))
        db.commit()
    assert _titles(w, w.cy, "plan") == ["Plans B"]
    # Out of the room: nothing of it.
    with w.factory() as db:
        R.remove_member(db, _me(db, w.ada), w.rid, w.bob)
    assert _titles(w, w.bob, "plans") == [] and _titles(w, w.bob, "general") == []
    # Rooms turned off: nothing at all.
    w.values[rs.ENABLED] = False
    assert _titles(w, w.ada, "plans") == []


def test_an_internal_only_channel_is_never_found_by_someone_from_outside(box):
    w = box
    board = _channel(w, w.rid, w.ada, "Board", people=[w.bob], internal_only=True)
    assert _titles(w, w.bob, "board") == ["Board"]
    assert _titles(w, w.eve, "board") == []
    # A seat planted by hand finds nothing either.
    with w.factory() as db:
        db.add(m.ChatMember(conversation_id=board, user_id=w.eve, place="member"))
        db.commit()
    assert _titles(w, w.eve, "board") == []
    assert _titles(w, w.eve, "general") == [R.GENERAL_NAME]


def test_a_room_that_asks_for_a_second_factor_is_searched_only_with_one(box):
    w = box
    _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada, mfa=True), w.rid, True)
    assert _titles(w, w.bob, "plans") == []
    assert _titles(w, w.bob, "plans", mfa=True) == ["Plans"]
    assert _titles(w, w.ada, "general") == [] and _titles(w, w.ada, "general", mfa=True) == [R.GENERAL_NAME]


def test_a_closed_room_is_searched_by_the_vaults_own_people_only(box):
    w = box
    with w.factory() as db:
        R.close(db, _me(db, w.ada), w.rid)
    with w.factory() as db:
        found = S.channels(db, _me(db, w.bob), "general")
    assert [(c["title"], c["closed"]) for c in found] == [(R.GENERAL_NAME, True)]
    assert _titles(w, w.eve, "general") == []


def test_a_cleared_channel_is_found_again_once_something_new_is_said(box):
    """As the room's own list of channels: a channel cleared leaves it until something new is said."""
    w = box
    plans = _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    _say(w, plans, w.ada, "first")
    with w.factory() as db:
        chat.clear_for_me(db, _me(db, w.bob), plans)
    assert _titles(w, w.bob, "plans") == []
    _say(w, plans, w.ada, "second")
    assert _titles(w, w.bob, "plans") == ["Plans"]


def test_every_seat_is_read_a_page_at_a_time_up_to_what_one_can_hold(box, monkeypatch):
    """The seats are read newest first a page at a time, so an older channel is found behind newer ones; seats of a
    room the sign-in may not open now are not read at all, so they never use up what is read; and no more is read
    than the caller's rooms can hold (their rooms times the channels a room holds at most)."""
    w = box
    _channel(w, w.rid, w.ada, "Old plans")
    for n in range(3):
        _channel(w, w.rid, w.ada, f"Newer {n}")
    # ada's seats in the deal's room: General, the old channel and three newer ones (five).
    guarded = _room(w, w.ada, "Guarded")
    for n in range(3):
        _channel(w, guarded, w.ada, f"Guarded {n}")
    with w.factory() as db:
        R.set_second_factor(db, _signed(db, w.ada, mfa=True), guarded, True)
    # Four seats in a room that asks for a second factor, every one newer than the deal room's.
    monkeypatch.setattr(S, "PAGE", 1)
    assert _titles(w, w.ada, "plans") == ["Old plans"]                  # behind newer channels, a seat at a time
    monkeypatch.setattr(R, "MAX_CHANNELS", 3)                          # two rooms: at most six seats read
    # Without a second factor the guarded room's seats are not read: the old channel is within the six.
    assert _titles(w, w.ada, "plans") == ["Old plans"]
    # With one they are, ahead of it: past six seats nothing more is read.
    assert _titles(w, w.ada, "plans", mfa=True) == []
    monkeypatch.setattr(R, "MAX_CHANNELS", 200)
    assert _titles(w, w.ada, "plans", mfa=True) == ["Old plans"]


def test_one_search_opens_so_many_titles_at_most_and_says_so(box, limits, monkeypatch):
    """A text that matches nothing would open every title the caller holds, on each search: one search opens at most
    MOST_OPENED, newest first, and says when seats were left unread (channels_limited), never when every one was
    read. Mutations: no bound; the cut said whatever was left: caught."""
    w = box
    for n in range(5):
        _channel(w, w.rid, w.ada, f"Team {n}")
    # ada's seats in the deal's room: General and the five (six).
    opened = []
    real = chat.unseal
    monkeypatch.setattr(chat, "unseal", lambda row_id, *a, **k: opened.append(row_id) or real(row_id, *a, **k))
    monkeypatch.setattr(S, "PAGE", 2)
    monkeypatch.setattr(S, "MOST_OPENED", 4)
    with w.factory() as db:
        assert S.find_channels(db, _signed(db, w.ada), "nothing like it") == ([], True)
    assert len(opened) == 4
    assert _route(w, w.ada, "nothing like it")["channels_limited"] is True
    with w.factory() as db:                                            # found within the bound: what was found
        found, _cut = S.find_channels(db, _signed(db, w.ada), "team")
    assert len(found) == 4
    opened.clear()
    monkeypatch.setattr(S, "MOST_OPENED", 6)                           # every seat within it: nothing left unread
    with w.factory() as db:
        assert S.find_channels(db, _signed(db, w.ada), "nothing like it") == ([], False)
    assert len(opened) == 6
    assert _route(w, w.ada, "nothing like it")["channels_limited"] is False


# --------------------------------------------------------------------------- the route

def test_the_route_refuses_as_the_core_says_and_answers_no_sooner_for_that(box, limits):
    w = box
    run_admin = _run_admin(w)
    for who, kw in ((w.ada, {"temp": True}), (run_admin, {}), (w.sid, {})):
        out = _route(w, who, "bo", **kw)
        assert isinstance(out, HTTPException) and out.status_code == 403, (who, kw, out)
    w.values[rs.ENABLED] = False
    out = _route(w, w.eve, "general")
    assert isinstance(out, HTTPException) and out.status_code == 403
    assert limits.calls == []                                        # refused before anything is charged
    assert limits.waited == 4                                        # and each refusal held back as an answer is


def test_the_route_is_charged_as_the_chats_people_search(box, limits):
    w = box
    _route(w, w.ada, "bo", ip="203.0.113.9")
    assert limits.calls == [
        (chat.SEARCH_LIMIT[2], str(w.ada), chat.SEARCH_LIMIT[0], chat.SEARCH_LIMIT[1]),   # the chat's own count
        ("contact_lookup_ip", "203.0.113.9", C.LOOKUP_LIMIT, C.LOOKUP_WINDOW),
        ("contact_lookup", str(w.ada), C.LOOKUP_LIMIT, C.LOOKUP_WINDOW),
    ]
    assert limits.waited == 1
    # Someone from outside looks nobody up: their search is charged on the search count only.
    limits.calls.clear()
    _route(w, w.eve, "general")
    assert limits.calls == [(chat.SEARCH_LIMIT[2], str(w.eve), chat.SEARCH_LIMIT[0], chat.SEARCH_LIMIT[1])]


def test_past_the_search_limit_the_route_answers_429_and_finds_nothing(box, limits, monkeypatch):
    w = box
    looked = []
    monkeypatch.setattr(chat, "search_people", lambda *a, **k: looked.append(a) or [])
    monkeypatch.setattr(S, "channels", lambda *a, **k: looked.append(a) or [])
    limits.refuse = {chat.SEARCH_LIMIT[2]}
    out = _route(w, w.ada, "bo")
    assert isinstance(out, HTTPException) and out.status_code == 429 and "Retry-After" in out.headers
    assert looked == []
    assert limits.waited == 1


@pytest.mark.parametrize("refused", ["contact_lookup", "contact_lookup_ip"])
@pytest.mark.parametrize("how", ["past", "down"])
def test_past_a_lookup_limit_people_are_left_out_and_the_channels_still_answered(box, limits, monkeypatch, refused,
                                                                                    how):
    """The lookup's limits are shared by everyone behind one address: past them (or while the limiter cannot answer
    for them) nobody is looked up, and the caller's own channels, which look nobody up, are still named."""
    w = box
    _channel(w, w.rid, w.ada, "Bonds")
    looked = []
    monkeypatch.setattr(chat, "search_people", lambda *a, **k: looked.append(a) or [])
    if how == "past":
        limits.refuse = {refused}
    else:
        limits.down_for = {refused}
    out = _route(w, w.ada, "bo")
    assert out["people"] == [] and out["people_limited"] is True
    assert [c["title"] for c in out["channels"]] == ["Bonds"]
    assert looked == []                                              # fail closed: nobody looked up
    assert limits.waited == 1
    # Within the limits again, people are looked up and nothing is marked.
    limits.refuse, limits.down_for = set(), set()
    out = _route(w, w.ada, "bo")
    assert out["people_limited"] is False and len(looked) == 1


def _people_route(w, who, q, *, ip="203.0.113.9"):
    """GET /chat/people's answer for ``who`` (its body, or the HTTPException it raised)."""
    from app.api import chat_router
    request = Request({"type": "http", "method": "GET", "path": "/chat/people", "headers": [], "query_string": b"",
                       "client": (ip, 5000)})
    with w.factory() as db:
        try:
            return run_coroutine(chat_router.chat_people(request, q, _signed(db, who), db))
        except HTTPException as exc:
            return exc


# (reach, the policy's discovery, share_with_contacts_only, charged for one letter, charged for two)
CHARGED = [(cs.REACH_DIRECTORY, C.PREFIX, False, False, True), (cs.REACH_DIRECTORY, C.EXACT, False, True, True),
           (cs.REACH_DIRECTORY, C.OFF, False, False, False), (cs.REACH_DIRECTORY, C.PREFIX, True, False, False),
           (cs.REACH_DIRECTORY, C.EXACT, True, False, False), (cs.REACH_EVERYONE, C.PREFIX, False, False, True),
           (cs.REACH_EVERYONE, C.EXACT, False, False, True), (cs.REACH_EVERYONE, C.OFF, True, False, True),
           (cs.REACH_CONTACTS, C.PREFIX, False, False, False), (cs.REACH_CONTACTS, C.EXACT, False, False, False)]


def test_a_lookup_is_charged_only_where_the_chats_search_may_find_a_stranger(box, limits, monkeypatch):
    """The lookup's limits, per address and per account, are spent only where a person's name typed may find someone
    who is not the caller's contact: never under the contacts reach, nor under the directory's rules with discovery
    off or sharing bound to contacts (contacts only are found there, so a whole office behind one address does not
    spend that address's lookups on them); and not for one character where the search needs two. The search box and
    the chat's own people search are charged alike; uncharged, either still finds the caller's contacts. Mutations:
    either route charged for any text as before; the contacts reach charged: caught."""
    w = box
    _person(w, "bobby", email="bobby@vault.example")
    first, second = C.ordered(w.ada, w.bob)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=datetime.utcnow())
    real = C.policy
    pol = {"discovery": C.PREFIX, "contacts_only": False}
    monkeypatch.setattr(C, "policy", lambda db=None, **k: real(db, **k)._replace(**pol))
    for reach, mode, bound, one_letter, two_letters in CHARGED:
        w.chat[cs.REACH] = reach
        pol.update(discovery=mode, contacts_only=bound)
        for text, charged in (("b", one_letter), ("bo", two_letters)):
            for route in (_route, _people_route):
                limits.calls.clear()
                out = route(w, w.ada, text)
                lookups = [c[0] for c in limits.calls if c[0] != chat.SEARCH_LIMIT[2]]
                case = (route.__name__, reach, mode, bound, text)
                assert lookups == (["contact_lookup_ip", "contact_lookup"] if charged else []), case
                if not charged:
                    with w.factory() as db:
                        me = _me(db, w.ada)
                        found = chat.search_people(db, me, text)
                        assert all(p["contact"] for p in found), case      # nobody but contacts unspent
                    assert out["people"] == found, case


def _room_routes(w, limits, who, text, *, ip="203.0.113.9"):
    """The room's own people search for ``text`` and an add by the username ``text``, as ``who``: each one's answer
    (its body, or the HTTPException it raised) and the lookup's charges it made."""
    from app.api import rooms_router
    out = []
    for path in ("people", "members"):
        request = Request({"type": "http", "method": "GET" if path == "people" else "POST",
                           "path": f"/rooms/{w.rid}/{path}", "headers": [], "query_string": b"", "client": (ip, 5000)})
        before = len(limits.calls)
        with w.factory() as db:
            try:
                if path == "people":
                    got = run_coroutine(rooms_router.people_to_add(str(w.rid), request, text, _signed(db, who), db))
                else:
                    got = rooms_router.add_member(str(w.rid), rooms_router.NewMember(username=text), request,
                                                  _signed(db, who), db)
            except HTTPException as exc:
                got = exc
        out.append((got, [c[0] for c in limits.calls[before:] if c[0].startswith("contact_lookup")]))
    return out


LOOKED_UP = ["contact_lookup_ip", "contact_lookup"]
# (the policy's discovery, share_with_contacts_only, the room's search charged for one letter, for two; an add by name)
ROOM_CHARGED = [(C.PREFIX, False, False, True, True), (C.EXACT, False, True, True, True), (C.OFF, False, False, False,
                False), (C.PREFIX, True, False, False, False), (C.EXACT, True, False, False, False)]


def test_a_rooms_lookup_is_charged_for_its_managers_only_and_where_a_stranger_may_be_found(box, limits, monkeypatch):
    """A room's own people search and an add by username spend the lookup's limits per address and per account only
    once the caller's place is known (an admin or manager of the room from the vault's own: a guest, a plain member,
    someone not in the room spends nothing; a manager from outside adding by username is answered as for nobody and
    spends nothing), and only where the room's lookup may find a stranger: not under discovery off, nor while sharing
    is bound to contacts, nor for one character where prefix discovery needs two; whatever the chat's reach. Mutations:
    the routes charged before the caller's place; charged for any text as before: caught."""
    w = box
    w.chat[cs.REACH] = cs.REACH_CONTACTS                               # the chat's reach does not decide it
    real = C.policy
    pol = {"discovery": C.PREFIX, "contacts_only": False}
    monkeypatch.setattr(C, "policy", lambda db=None, **k: real(db, **k)._replace(**pol))
    for mode, bound, one_letter, two_letters, by_name in ROOM_CHARGED:
        pol.update(discovery=mode, contacts_only=bound)
        for text, charged in (("n", one_letter), ("nobody-here", two_letters)):
            (people, looked), (added, looked_by_name) = _room_routes(w, limits, w.ada, text)
            case = (mode, bound, text)
            assert isinstance(people, dict), case
            assert looked == (LOOKED_UP if charged else []), case
            assert isinstance(added, HTTPException) and added.status_code == 404, case
            assert looked_by_name == (LOOKED_UP if by_name else []), case
    pol.update(discovery=C.EXACT, contacts_only=False)                 # where the vault's own are charged
    (people, looked), (added, looked_by_name) = _room_routes(w, limits, w.ada, "nobody-here")
    assert looked == LOOKED_UP and looked_by_name == LOOKED_UP
    for who, people_status, add_status in ((w.bob, 403, 403), (w.eve, 403, 404), (w.cy, 404, 404)):
        (people, looked), (added, looked_by_name) = _room_routes(w, limits, who, "nobody-here")
        assert (people.status_code, added.status_code) == (people_status, add_status), who
        assert looked == [] and looked_by_name == [], who               # nothing of the address's lookups spent
    (_people, _l), (added, _ln) = _room_routes(w, limits, w.eve, "nobody-here")
    assert added.detail == R.NOBODY_TO_ADD


def _posted(w, who, path, call):
    """A POST route's answer for ``who`` (its body, or the HTTPException it raised): ``call(request, user, db)``."""
    request = Request({"type": "http", "method": "POST", "path": path, "headers": [], "query_string": b"",
                       "client": ("203.0.113.9", 5000)})
    with w.factory() as db:
        try:
            return call(request, _signed(db, who), db)
        except HTTPException as exc:
            return exc


def test_a_chat_request_naming_usernames_is_answered_no_sooner_than_the_lookups_least_time(box, limits,
                                                                                         monkeypatch):
    """Starting a conversation or a group, or adding to one, by username is answered no sooner than the lookup's least
    time after it began, refused or not, so that how long it takes does not tell a name that names nobody from one
    the rule leaves out; a request that names nobody by username is answered as it comes. Mutation: the routes
    answered as they come: caught."""
    from app.api import chat_router
    w = box
    held = []
    monkeypatch.setattr(C, "held_no_sooner", held.append)
    with w.factory() as db:
        gid = chat.create_group(db, _me(db, w.ada), "Team", [str(w.bob)]).id

    def start(**body):
        return _posted(w, w.ada, "/chat/conversations", lambda r, me, db: chat_router.start_conversation(
            chat_router.NewConversation(**body), r, me, db))

    def add(**body):
        return _posted(w, w.ada, f"/chat/conversations/{gid}/members", lambda r, me, db: chat_router.add_people(
            gid, chat_router.People(**body), r, me, db))

    for call, body, status in ((start, {"usernames": ["nobody-here"]}, 404),
                               (start, {"usernames": ["nobody-here", "nor-here"], "title": "G"}, 400),
                               (add, {"usernames": ["nobody-here"]}, 400)):
        held.clear()
        out = call(**body)
        assert isinstance(out, HTTPException) and out.status_code == status, (body, out)
        assert len(held) == 1, body
    for call, status in ((start, 404), (add, 400)):
        held.clear()
        out = call(people=[str(uuid.uuid4())])
        assert isinstance(out, HTTPException) and out.status_code == status
        assert held == []


def test_a_rooms_add_by_username_is_answered_no_sooner_than_the_lookups_least_time(box, limits, monkeypatch):
    """A room's add by username is answered no sooner than the lookup's least time after it began, whoever asks and
    whatever it finds, as the room's lookup is; an add by account id is answered as it comes. Mutation: the add by
    username answered as it comes: caught."""
    from app.api import rooms_router
    w = box
    held = []
    monkeypatch.setattr(C, "held_no_sooner", held.append)

    def add(who, **body):
        return _posted(w, who, f"/rooms/{w.rid}/members", lambda r, me, db: rooms_router.add_member(
            str(w.rid), rooms_router.NewMember(**body), r, me, db))

    for who, body, status in ((w.ada, {"username": "nobody-here"}, 404), (w.bob, {"username": "cy"}, 403),
                              (w.eve, {"username": "cy"}, 404), (w.ada, {"user_id": str(uuid.uuid4())}, 404)):
        held.clear()
        out = add(who, **body)
        assert isinstance(out, HTTPException) and out.status_code == status, (who, body, out)
        assert len(held) == (1 if "username" in body else 0), (who, body)
    held.clear()
    out = add(w.ada, username="cy")                                     # added: answered no sooner either
    assert str(w.cy) in {p["id"] for p in out["members"]} and len(held) == 1


def test_while_the_limiter_cannot_be_reached_the_route_answers_503_in_its_own_words(box, limits):
    limits.down = True
    out = _route(box, box.ada, "bo")
    assert isinstance(out, HTTPException) and out.status_code == 503
    assert out.detail == search_router.UNAVAILABLE                   # a guest with no chat is not told of the chat
    out = _route(box, box.eve, "general")
    assert isinstance(out, HTTPException) and out.detail == "Search is temporarily unavailable."


def test_the_reading_runs_off_the_event_loop(box, limits, monkeypatch):
    w = box
    threads = []
    real_people, real_channels = chat.search_people, S.find_channels
    monkeypatch.setattr(chat, "search_people",
                        lambda *a, **k: threads.append(threading.get_ident()) or real_people(*a, **k))
    monkeypatch.setattr(S, "find_channels",
                        lambda *a, **k: threads.append(threading.get_ident()) or real_channels(*a, **k))
    assert _route(w, w.ada, "bo")["people"]
    assert len(threads) == 2 and limits.loop_thread is not None
    assert limits.loop_thread not in threads


def test_the_chats_people_search_reads_off_the_event_loop(box, limits, monkeypatch):
    """GET /chat/people reads as the search box does: off the event loop, the rules that say whether the lookup is
    charged too (the deployment's discovery policy, read from the database under the directory reach). Mutations:
    the search read on the loop; the charge's rules read on the loop: caught."""
    w = box
    threads, rules = [], []
    real_people, real_policy = chat.search_people, C.policy
    monkeypatch.setattr(chat, "search_people",
                        lambda *a, **k: threads.append(threading.get_ident()) or real_people(*a, **k))
    monkeypatch.setattr(C, "policy", lambda *a, **k: rules.append(threading.get_ident()) or real_policy(*a, **k))
    w.chat[cs.REACH] = cs.REACH_DIRECTORY
    assert _people_route(w, w.ada, "bo")["people"]
    assert len(threads) == 1 and limits.loop_thread is not None
    assert limits.loop_thread not in threads
    assert rules and limits.loop_thread not in rules


def test_text_past_the_longest_searched_is_ignored_not_refused(box, monkeypatch):
    """Through the whole app: a text longer than MAX_TEXT is searched for its first MAX_TEXT characters, as the
    search says, not refused. Mutation: the query's length bounded again: caught (422)."""
    from fastapi import Depends
    from test_contacts import _asgi
    from app.api import api_server as api
    from app.api import user_management_api as um
    w = box

    async def at_once(started):
        return None
    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))   # the middleware's too
    monkeypatch.setattr(C, "answer_no_sooner", at_once)
    seen = []
    real = chat.search_people
    monkeypatch.setattr(chat, "search_people", lambda db, me, text, *a, **k: seen.append(text) or real(db, me, text))

    def db_dep():
        s = w.factory()
        try:
            yield s
        finally:
            s.close()

    def user_dep(db=Depends(api.get_db)):
        return db.get(m.User, w.ada)
    deps = (api.get_current_user, um.get_current_user)
    api.app.dependency_overrides[api.get_db] = db_dep
    for dep in deps:
        api.app.dependency_overrides[dep] = user_dep
    try:
        long = "bo" + "x" * (S.MAX_TEXT + 100)
        status, _headers, body, _took = _asgi("GET", "/search", b"", b"q=" + long.encode())
    finally:
        api.app.dependency_overrides.pop(api.get_db, None)
        for dep in deps:
            api.app.dependency_overrides.pop(dep, None)
    assert status == 200, body
    assert seen == [long[:S.MAX_TEXT]]


def test_a_search_writes_nothing_to_the_audit_log(box, limits):
    w = box
    _channel(w, w.rid, w.ada, "Plans", people=[w.bob])
    before = len(_rows(w, "audit_logs"))
    assert _route(w, w.bob, "pla")["channels"]
    assert _route(w, w.ada, "bo")["people"]
    assert len(_rows(w, "audit_logs")) == before
