"""Group calls, offline on a real database (app/core/group_calls.py).

  * who may take part: off until an administrator turns group calls on (and calls), never under the personal
    profile, never a temporary credential or an account from outside the vault (as in a call between two), only
    from a group conversation or a room's channel, and only a member of it;
  * one call per conversation: starting where one goes on joins it;
  * at most MAX_PEOPLE at once; the same person from a second tab (a reload) moves their place, and does not take a
    second one;
  * one call at a time for a person, across both kinds: a group call is refused to someone in a call between two
    (or calling someone), and a call between two is refused to someone in a group call (or answered as busy toward
    them);
  * a place silent for STALE_SECONDS has left; the call ends with its last person;
  * one person at a time shows a screen (the next is told who), refused while showing a screen is turned off, and
    the share ends with the place (left, moved, silent, removed, suspended, the tab saying so) and with the call;
  * setup messages: only from a participant's tab to another participant's tab of the same call, never to oneself,
    never once either has left, never by someone no longer a member of the conversation (who is taken out of the
    call when their tab next says it is there);
  * the tabs of the people in the call are given only to someone in it;
  * the socket forwards a group-call frame to its own account only, rebuilt from its known fields;
  * the retention job deletes ended group calls older than the chat's window, never a live one.

The PostgreSQL race for the last place is in tests/test_group_calls_pg.py.
"""
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import event

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import _db, _direct, _group, _me, _person, _status, room  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.core import calls  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import group_calls as gc  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import socket_frames  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _server_up_for_long(monkeypatch):
    """The server has been up for longer than a place may stay silent (the time after a restart is tested on its
    own)."""
    monkeypatch.setattr(gc, "_STARTED", datetime(2000, 1, 1), raising=False)
    monkeypatch.setattr(gc, "_LAST_HEARD", None, raising=False)
    monkeypatch.setattr(gc, "_RESUMED", None, raising=False)


SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
OFFER = {"type": "offer", "sdp": SDP}


def tab(name):
    return ("tab" + name + "A" * 16)[:16]


@pytest.fixture
def team(room):
    w = room
    w.set(CALLS=True, GROUP_CALLS=True, CALL_VIDEO=True, CALL_SCREEN=True, CALL_RELAY_ONLY=False)
    w.fay = _person(w, "fay", email="fay@example.com")
    w.gus = _person(w, "gus", email="gus@example.com")
    w.hal = _person(w, "hal", email="hal@example.com")
    w.people = [w.ada, w.bob, w.cy, w.dee, w.fay, w.gus, w.hal]
    w.gid = _group(w, w.ada, "team", w.people[1:])
    return w


def _start(w, who, cid, kind="audio", device=None):
    with _db(w) as db:
        out = gc.start(db, _me(db, who), cid, kind, device or tab(str(who)[:4]))
        got = out.call.id, out.created, out.replaced
        db.commit()
        return got


def _join(w, who, call_id, device=None):
    with _db(w) as db:
        out = gc.join(db, _me(db, who), call_id, device or tab(str(who)[:4]))
        got = out.replaced, out.ended
        db.commit()
        return got


def _leave(w, who, call_id, device=None):
    with _db(w) as db:
        out = gc.leave(db, _me(db, who), call_id, device)
        got = out.left_now, out.ended_now
        db.commit()
        return got


def _alive(w, who, call_id, device=None):
    with _db(w) as db:
        out = gc.alive(db, _me(db, who), call_id, device or tab(str(who)[:4]))
        got = out
        db.commit()
        return got


def _signal(w, who, call_id, to, to_device=None, device=None, data=None):
    with _db(w) as db:
        return gc.signal(db, _me(db, who), call_id, device or tab(str(who)[:4]), to,
                         to_device or tab(str(to)[:4]), data or OFFER)


def _view(w, who, call_id):
    with _db(w) as db:
        return gc.call_dict(db, db.get(m.ChatGroupCall, call_id), who)


def _in(w, call_id):
    with _db(w) as db:
        return sorted(str(p.user_id) for p in gc._live_places(db, call_id))


def _age_places(w, call_id, who=None, seconds=gc.STALE_SECONDS + 5, joined=None):
    """Make the places of ``call_id`` (of ``who`` only, when given) last heard from ``seconds`` ago, and joined
    ``joined`` seconds ago when given."""
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_call_participants"]
        q = t.update().where(t.c.call_id == call_id)
        if who is not None:
            q = q.where(t.c.user_id == who)
        values = {"seen_at": datetime.utcnow() - timedelta(seconds=seconds)}
        if joined is not None:
            values["joined_at"] = datetime.utcnow() - timedelta(seconds=joined)
        c.execute(q.values(**values))


# --------------------------------------------------------------------------- who may take part

def test_group_calls_are_a_preview_off_by_default_and_pinned_off_in_personal_workspaces():
    from app.core import deployment_profile as dp
    from app.core import settings_registry as reg
    reg.all_specs()
    spec = reg.spec_for(cs.GROUP_CALLS)
    assert spec.default is False and spec.label == "Group calls (preview)" and spec.page == cs.PAGE
    # What an administrator reads before turning it on: the cap, and what a mesh asks of each person's connection.
    assert "at most 6" in spec.help and "every other person" in spec.help and "mobile data" in spec.help
    assert spec.step_up == cs.STEP_UP
    assert dp.REGISTERED[cs.GROUP_CALLS] is False


def test_off_personal_temporary_external_and_outside_a_group_are_refused(team, monkeypatch):
    w = team
    with _db(w) as db:
        assert gc.refusal(_me(db, w.ada)) is None
        assert gc.refusal(_me(db, w.ada, temp=True))
    w.set(GROUP_CALLS=False)
    with _db(w) as db:
        assert gc.refusal(_me(db, w.ada)) == gc.GROUP_CALLS_OFF
    assert _status(_start, w, w.ada, w.gid)[0] == 403
    w.set(GROUP_CALLS=True, CALLS=False)
    assert _status(_start, w, w.ada, w.gid)[0] == 403                   # calls off turns group calls off too
    w.set(CALLS=True)
    from app.core import deployment_profile as dp
    monkeypatch.setattr(dp, "is_personal", lambda settings=None: True)
    with _db(w) as db:
        assert gc.refusal(_me(db, w.ada)) == gc.NOT_HERE
    assert _status(_start, w, w.ada, w.gid)[0] == 403
    monkeypatch.setattr(dp, "is_personal", lambda settings=None: False)
    with _db(w) as db:
        assert gc.refusal(_me(db, w.eve))                                # from outside the vault: as calls
    cid, _ = _direct(w, w.ada, w.bob)
    assert _status(_start, w, w.ada, cid)[0] == 400                      # a direct conversation: a call between two
    outsider = _person(w, "ivy", email="ivy@example.com")
    assert _status(_start, w, outsider, w.gid)[0] == 404                 # not a member: no such conversation
    assert _status(_start, w, w.ada, w.gid, "fax")[0] == 400
    assert _status(_start, w, w.ada, w.gid, "audio", "bad tab!")[0] == 400
    w.set(CALL_VIDEO=False)
    assert _status(_start, w, w.ada, w.gid, "video")[0] == 403


# --------------------------------------------------------------------------- one call, six people

def test_starting_where_a_call_goes_on_joins_it_and_the_sixth_place_is_the_last(team):
    w = team
    call_id, created, _ = _start(w, w.ada, w.gid)
    assert created is True
    again, created, _ = _start(w, w.bob, w.gid)
    assert again == call_id and created is False
    for who in (w.cy, w.dee, w.fay, w.gus):
        _join(w, who, call_id)
    assert len(_in(w, call_id)) == gc.MAX_PEOPLE
    status, detail = _status(_join, w, w.hal, call_id)
    assert status == 409 and detail == gc.FULL
    _leave(w, w.gus, call_id)
    _join(w, w.hal, call_id)                                             # a place came free
    assert str(w.hal) in _in(w, call_id) and str(w.gus) not in _in(w, call_id)


def test_the_call_as_read_says_when_it_began_and_what_the_vaults_clock_read(team):
    """Everyone in a group call counts its time from when the vault noted it begun, by the vault's clock, whatever
    their own clocks say: the call as read carries both, to someone in it and to someone not."""
    w = team
    before = datetime.utcnow()
    call_id, _, _ = _start(w, w.ada, w.gid)
    for who in (w.ada, w.bob):
        seen = _view(w, who, call_id)
        after = datetime.utcnow()
        began, now = (datetime.fromisoformat(seen[k][:-1]) for k in ("created_at", "now"))
        assert before - timedelta(seconds=1) <= began <= now <= after, (began, now, before, after)


def test_a_seventh_person_is_told_the_call_is_full_and_gets_no_relay_credential(team, monkeypatch):
    """Through the routes: with six in the call, a seventh member's join is refused as full, and so is their ask for
    the relay's servers; no relay credential is made for them on either way (one is made only for someone the
    call has in it)."""
    from fastapi import HTTPException

    from app.api import chat_router
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    for who in (w.bob, w.cy, w.dee, w.fay, w.gus):
        _join(w, who, call_id)
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)
    monkeypatch.setattr(gc, "nudge", lambda *a, **k: None)
    made = []
    real = calls.ice_servers
    monkeypatch.setattr(calls, "ice_servers", lambda user, relay=False: made.append((str(user.id), relay)) or
                        real(user, relay=relay))
    with _db(w) as db:
        with pytest.raises(HTTPException) as refused:
            chat_router.join_group_call(call_id, chat_router.CallDevice(device=tab("hall")), None,
                                        current_user=_me(db, w.hal), db=db)
        assert (refused.value.status_code, refused.value.detail) == (409, gc.FULL)
        with pytest.raises(HTTPException) as asked:
            chat_router.group_call_ice(call_id, None, current_user=_me(db, w.hal), db=db)
        assert asked.value.status_code == 409
    assert (str(w.hal), True) not in made
    with _db(w) as db:                                   # one of the six: a credential is made
        chat_router.group_call_ice(call_id, None, current_user=_me(db, w.bob), db=db)
    assert made == [(str(w.bob), True)]


def test_a_reload_moves_the_place_and_does_not_take_a_second(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid, device=tab("old"))
    _join(w, w.bob, call_id)
    replaced, _ = _join(w, w.ada, call_id, device=tab("new"))
    assert replaced == tab("old")
    assert _in(w, call_id).count(str(w.ada)) == 1
    view = _view(w, w.bob, call_id)
    assert {p["user_id"]: p["device"] for p in view["people"]}[str(w.ada)] == tab("new")
    # The old tab is no longer in the call: its setup messages are refused, and nobody can address it.
    assert _status(_signal, w, w.ada, call_id, w.bob, device=tab("old"))[0] == 409
    assert _status(_signal, w, w.bob, call_id, w.ada, to_device=tab("old"))[0] == 409
    _signal(w, w.ada, call_id, w.bob, device=tab("new"))


def test_the_last_to_leave_ends_the_call_and_a_silent_place_has_left(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _age_places(w, call_id, who=w.cy)
    out = _alive(w, w.ada, call_id)
    assert [str(u) for u, _d in out.gone] == [str(w.cy)] and not out.ended_now
    assert _leave(w, w.ada, call_id) == (True, False)
    assert _leave(w, w.bob, call_id) == (True, True)
    with _db(w) as db:
        call = db.get(m.ChatGroupCall, call_id)
        assert call.state == gc.ENDED and call.ended_at is not None
    assert _status(_join, w, w.dee, call_id)[0] == 409
    # A new call in the same conversation is a new one.
    new_id, created, _ = _start(w, w.dee, w.gid)
    assert created and new_id != call_id


def test_a_call_whose_people_all_went_silent_ends_when_it_is_next_looked_at(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _age_places(w, call_id)
    new_id, created, _ = _start(w, w.bob, w.gid)
    assert created and new_id != call_id
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED


def test_a_tab_heard_again_after_a_long_silence_keeps_its_place_and_the_call(team, monkeypatch):
    """ada's tab could not reach the server for a minute (her own network), and bob's tab was closed meanwhile; the
    server heard other tabs all along. ada's tab is heard: her place is kept and the call goes on; bob's place ends."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=5), raising=False)
    out = _alive(w, w.ada, call_id)
    assert not out.ended_now and [str(u) for u, _d in out.gone] == [str(w.bob)]
    assert _in(w, call_id) == [str(w.ada)]
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ACTIVE


def test_a_database_outage_of_a_minute_with_no_restart_ends_no_place(team, monkeypatch):
    """The database is away for a minute while ada, bob and cy talk browser to browser; the server itself goes on, and
    hears no tab meanwhile, so every place looks silent. The pruner's pass just after ends nothing. ada's tab is heard
    first: her place is kept and nobody else's ends; bob's is heard next, and cy's place is still there for hers. A
    place still silent once the server has heard again for longer than a place may be silent ends as before, and a
    second silence soon after (someone keeping quiet to keep a place that is gone) puts nothing off."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().where(t.c.id == call_id).values(created_at=datetime.utcnow() - timedelta(minutes=30)))
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 0
    out = _alive(w, w.ada, call_id)
    assert out.gone == () and not out.ended_now
    assert _alive(w, w.bob, call_id).gone == ()
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.cy))
    with _db(w) as db:
        assert gc.live_place(db, w.cy) is not None                   # still in this call, not free for another
        assert db.get(m.ChatGroupCall, call_id).state == gc.ACTIVE
    # The server heard again longer ago than a place may be silent, and nobody has been heard since for a while: cy,
    # never heard again, is out.
    monkeypatch.setattr(gc, "_RESUMED", datetime.utcnow() - timedelta(seconds=gc.STALE_SECONDS + 5), raising=False)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=gc.CUT_OFF_SECONDS + 5),
                        raising=False)
    _age_places(w, call_id, who=w.cy, seconds=120)
    out = _alive(w, w.ada, call_id)
    assert [str(u) for u, _d in out.gone] == [str(w.cy)] and not out.ended_now


def test_a_call_beginning_on_a_quiet_vault_is_not_taken_for_the_server_hearing_again(team, monkeypatch):
    """No tab of a group call was heard for a minute (nobody was in one), then ada starts a call. Her page's first word
    that it is there is not taken for the server hearing again after it was cut off: her tab spoke a moment before, as
    it started the call. So a real outage soon after is still covered, and silent places elsewhere count as before.
    Nor is a start where the call found has everyone in it silent (they left without a word): that call ends, and a
    new one begins."""
    w = team
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    call_id, created, _ = _start(w, w.ada, w.gid)
    _age_places(w, call_id, seconds=gc.ALIVE_SECONDS)
    _alive(w, w.ada, call_id)
    assert created and gc._RESUMED is None
    _join(w, w.bob, call_id)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    new_id, created, _ = _start(w, w.cy, w.gid)
    assert created and new_id != call_id and gc._RESUMED is None
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED


def test_a_join_or_a_start_that_is_the_first_request_after_an_outage_takes_nobodys_place(team, monkeypatch):
    """The database is away for a minute while ada and bob talk browser to browser. The first request the server hears
    after it is dee joining from the call's card: nobody's place is taken for silent, and she finds both in the call.
    Again in another group, where cy's page was reloaded meanwhile: the first request after is cy starting there, and
    fay, silent as long, is still in the call."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    _replaced, gone = _join(w, w.dee, call_id)
    assert gone == () and _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.dee))
    other = _group(w, w.cy, "other", [w.fay])
    monkeypatch.setattr(gc, "_RESUMED", None, raising=False)
    other_id, _, _ = _start(w, w.cy, other, device=tab("cyold"))
    _join(w, w.fay, other_id)
    _age_places(w, other_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    again, created, replaced = _start(w, w.cy, other, device=tab("cynew"))
    assert again == other_id and not created and replaced == tab("cyold")
    assert _in(w, other_id) == sorted(str(u) for u in (w.cy, w.fay))


def test_a_leave_that_is_the_first_request_after_an_outage_takes_nobody_elses_place(team, monkeypatch):
    """The database is away for a minute while ada, bob, cy and dee talk browser to browser. The first request the
    server hears after it is dee closing her tab: her place ends, and the others, silent as long as she was, are still
    in the call."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    for who in (w.bob, w.cy, w.dee):
        _join(w, who, call_id)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    left, ended = _leave(w, w.dee, call_id)
    assert left and not ended
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.cy))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ACTIVE


@pytest.mark.parametrize("how", ["says it is there", "leaves"])
def test_a_tab_with_no_place_that_is_the_first_request_after_an_outage_takes_nobodys_place(team, monkeypatch, how):
    """ada, bob and cy are in a call; dee and fay in another. bob's phone slept, and his place ended as silent (his page
    was not told). Then the database is away for a minute while the others talk browser to browser. The first request
    the server hears after it is from bob's tab, with no place in the call: saying it is there, or leaving. Nobody's
    place is taken for silent, in his call or the other: dee's tab, heard next, still finds fay in hers."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    other = _group(w, w.dee, "other", [w.fay])
    other_id, _, _ = _start(w, w.dee, other)
    _join(w, w.fay, other_id)
    _age_places(w, call_id, who=w.bob)
    assert [str(u) for u, _d in _alive(w, w.ada, call_id).gone] == [str(w.bob)]
    _age_places(w, call_id, seconds=90)
    _age_places(w, other_id, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    heard = gc._LAST_HEARD
    if how == "leaves":
        left, ended = _leave(w, w.bob, call_id, tab(str(w.bob)[:4]))
        assert not left and not ended
    else:
        out = _alive(w, w.bob, call_id)
        assert out.gone == () and not out.ended_now
    # Not a tab heard from: the next silence is not counted from it (were it, a call of his that had ended meanwhile
    # would speak for no place, and dee's tab, next, would take fay's place for silent).
    assert gc._LAST_HEARD == heard
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.cy))
    assert _alive(w, w.dee, other_id).gone == ()
    assert _in(w, other_id) == sorted(str(u) for u in (w.dee, w.fay))


def test_a_server_restart_in_the_middle_of_a_call_ends_no_place(team, monkeypatch):
    """The server is away for a minute (a restart, an upgrade) while ada, bob and cy talk browser to browser. Once
    it is back, nobody is taken for silent for the time it was away: ada's tab is heard first and bob's and cy's
    places are still there for theirs, and the pruner ends nothing. A place still silent once the server has been
    back for longer than a place may be silent ends as before."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().where(t.c.id == call_id).values(created_at=datetime.utcnow() - timedelta(minutes=5)))
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow(), raising=False)          # just started again
    out = _alive(w, w.ada, call_id)
    assert out.gone == () and not out.ended_now
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.cy))
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 0
        view = gc.call_dict(db, db.get(m.ChatGroupCall, call_id), w.ada)
        assert sorted(p["user_id"] for p in view["people"]) == sorted(str(u) for u in (w.ada, w.bob, w.cy))
        assert gc.live_place(db, w.cy) is not None                   # still in this call, not free for another
    assert _alive(w, w.bob, call_id).gone == ()
    # The server has been back for longer than a place may be silent: cy, never heard again, is out.
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow() - timedelta(seconds=gc.STALE_SECONDS + 5), raising=False)
    _age_places(w, call_id, who=w.cy, seconds=90)
    out = _alive(w, w.ada, call_id)
    assert [str(u) for u, _d in out.gone] == [str(w.cy)] and not out.ended_now


def test_a_slow_start_after_a_restart_takes_no_place_for_silent(team, monkeypatch):
    """The server restarts while ada, bob and cy talk, and its start takes 50 s after the code is loaded (the
    database's checks and backfills). The silent places are counted from when it begins to answer, not from when the
    code was loaded: dee joining at once finds everyone still in the call."""
    import inspect
    from app.api import api_server
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow() - timedelta(seconds=80), raising=False)   # loaded
    lines = [line.strip() for line in inspect.getsource(api_server.lifespan).splitlines()]
    marked = lines.index("group_calls.mark_started()")
    after = lines[marked + 1:lines.index("yield", marked)]
    # Just before it serves: only the maintenance comes after, which starts its steps without waiting for them.
    assert [line for line in after if line and not line.startswith(("#", "from "))] == [
        "background_maintenance.start_background(_require_engine)"]
    gc.mark_started()
    replaced, gone = _join(w, w.dee, call_id)
    assert gone == () and _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.cy, w.dee))


# --------------------------------------------------------------------------- one call at a time, both kinds

def test_a_person_in_a_call_between_two_cannot_join_a_group_call_and_back(team):
    w = team
    cid, _ = _direct(w, w.ada, w.bob)
    with _db(w) as db:
        rung = calls.start(db, _me(db, w.ada), cid, "audio", tab("one"))
        one = rung.call.id
        db.commit()
    assert _status(_start, w, w.ada, w.gid)[0] == 409                    # calling someone
    call_id, _, _ = _start(w, w.cy, w.gid)
    # Being rung is not being in a call: bob may still join.
    _join(w, w.bob, call_id)
    # bob is in a group call: answering ada's call is refused, and a new call to him is busy.
    with _db(w) as db:
        assert _status(calls.answer, db, _me(db, w.bob), one, tab("two"))[0] == 409
    with _db(w) as db:
        calls.end(db, _me(db, w.ada), one, tab("one"))
        db.commit()
    with _db(w) as db:
        rung = calls.start(db, _me(db, w.ada), cid, "audio", tab("one"))
        assert rung.call.state == calls.ENDED and rung.call.outcome == calls.BUSY
        db.commit()
    # bob, in the group call, cannot call anyone.
    did, _ = _direct(w, w.bob, w.dee)
    with _db(w) as db:
        assert _status(calls.start, db, _me(db, w.bob), did, "audio", tab("two"))[0] == 409
    # One group call at a time.
    other = _group(w, w.bob, "other", [w.dee, w.fay])
    assert _status(_start, w, w.bob, other)[0] == 409
    _leave(w, w.bob, call_id)
    _start(w, w.bob, other)


def test_a_tab_back_after_its_place_went_silent_does_not_put_its_person_in_two_calls(team):
    """ada was alone in a call; her tab went silent, so she counted as out of it, and she started a call elsewhere from
    another tab (and later a call between two). Her old tab comes back and says it is there: its place is not taken up
    again, since she is in another call; it ends, and the call with it. A tab back to a call while its person is in no
    other call keeps its place."""
    w = team
    x, _, _ = _start(w, w.ada, w.gid, device=tab("adaold"))
    _age_places(w, x, w.ada, seconds=90)
    other = _group(w, w.ada, "other", [w.bob])
    y, _, _ = _start(w, w.ada, other, device=tab("adanew"))
    out = _alive(w, w.ada, x, device=tab("adaold"))
    assert [(str(u), d) for u, d in out.gone] == [(str(w.ada), tab("adaold"))] and out.ended_now
    with _db(w) as db:
        assert gc.live_place(db, w.ada).call_id == y and gc.live_place(db, w.ada, but_call=y) is None
    # A call between two instead: the same.
    _leave(w, w.ada, y, tab("adanew"))
    x, _, _ = _start(w, w.ada, w.gid, device=tab("adaold"))
    _age_places(w, x, w.ada, seconds=90)
    cid, _ = _direct(w, w.ada, w.cy)
    with _db(w) as db:
        rung = calls.start(db, _me(db, w.ada), cid, "audio", tab("adatwo"))
        assert rung.call.state == calls.RINGING
        rung_id = rung.call.id
        db.commit()
    out = _alive(w, w.ada, x, device=tab("adaold"))
    assert [str(u) for u, _d in out.gone] == [str(w.ada)] and out.ended_now
    with _db(w) as db:
        calls.end(db, _me(db, w.ada), rung_id, tab("adatwo"))
        db.commit()
    # In no other call, the tab back keeps its place.
    x, _, _ = _start(w, w.ada, w.gid, device=tab("adaold"))
    _age_places(w, x, w.ada, seconds=90)
    out = _alive(w, w.ada, x, device=tab("adaold"))
    assert out.gone == () and not out.ended_now and _in(w, x) == [str(w.ada)]


def test_a_tab_back_just_after_a_restart_does_not_put_its_person_in_two_calls_either(team, monkeypatch):
    """As above, but the vault restarts before ada's old tab comes back: just after a start no place is taken for
    silent, yet her old tab's place is not taken up again, since she went into another call while it was silent. It
    ends once places are taken for silent again, and she is in one call.

    The other way round: her old place is still there (nobody looked at that call), and the vault is down for a
    minute while she is in the call she went into, with bob. After the restart her tab in that call says it is there:
    its place is taken up again, since the one elsewhere was last heard before it fell silent (it says nothing about where
    she went since). Her old tab's place is not. Once places are taken for silent again, bob's tab saying it is there
    leaves her in his call."""
    from app.core.models import ChatGroupCallParticipant as P
    w = team
    x, _, _ = _start(w, w.ada, w.gid, device=tab("adaold"))
    _age_places(w, x, w.ada, seconds=90)
    other = _group(w, w.ada, "other", [w.bob])
    y, _, _ = _start(w, w.ada, other, device=tab("adanew"))
    _join(w, w.bob, y)

    def seen(call_id):
        with _db(w) as db:
            return db.query(P.seen_at).filter(P.call_id == call_id, P.user_id == w.ada, P.left_at.is_(None)).scalar()
    before = seen(x)
    gc.mark_started()                                    # the server starts again (put back after the test)
    _alive(w, w.ada, x, device=tab("adaold"))
    assert seen(x) == before
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow() - timedelta(seconds=gc.STALE_SECONDS + 5), raising=False)
    with _db(w) as db:
        assert gc.live_place(db, w.ada).call_id == y and gc.live_place(db, w.ada, but_call=y) is None
    # The other way round: x joined 4 minutes ago and silent for 3, y joined 2 minutes ago and silent for one.
    _age_places(w, x, w.ada, seconds=180, joined=240)
    _age_places(w, y, seconds=90, joined=120)
    gc.mark_started()
    before_x, before_y = seen(x), seen(y)
    _alive(w, w.ada, y, device=tab("adanew"))
    assert seen(y) > before_y
    _alive(w, w.ada, x, device=tab("adaold"))
    assert seen(x) == before_x
    monkeypatch.setattr(gc, "_STARTED", datetime.utcnow() - timedelta(seconds=gc.STALE_SECONDS + 5), raising=False)
    _alive(w, w.bob, y)
    assert _in(w, y) == sorted(str(u) for u in (w.ada, w.bob))


def test_a_place_taken_up_again_counts_as_heard_then_so_its_person_is_in_one_call(team):
    """ada was alone in a call on her laptop, which went silent; she started a call elsewhere on her phone, which went
    silent too. The laptop comes back, and its place is taken up again (the phone's is silent). Then the phone comes
    back: the laptop's place, joined long before, was heard from since the phone fell silent, so the phone's place is
    not taken up again, and ada is in one call."""
    w = team
    x, _, _ = _start(w, w.ada, w.gid, device=tab("adalap"))
    _age_places(w, x, w.ada, seconds=200, joined=300)
    other = _group(w, w.ada, "other", [w.bob])
    z, _, _ = _start(w, w.ada, other, device=tab("adapho"))          # allowed: the laptop's place is silent
    _age_places(w, z, w.ada, seconds=90, joined=100)
    _alive(w, w.ada, x, device=tab("adalap"))                         # taken up again
    assert _in(w, x) == [str(w.ada)]
    _alive(w, w.ada, z, device=tab("adapho"))
    assert _in(w, z) == [] and _in(w, x) == [str(w.ada)]


# --------------------------------------------------------------------------- setup messages and who sees what

def test_setup_messages_go_only_between_tabs_in_the_same_call(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    sent = _signal(w, w.ada, call_id, w.bob)
    assert str(sent.to_user) == str(w.bob) and sent.to_device == tab(str(w.bob)[:4])
    assert sent.data == OFFER
    assert _status(_signal, w, w.ada, call_id, w.ada)[0] == 400                    # not to oneself
    assert _status(_signal, w, w.ada, call_id, w.cy)[0] == 409                     # cy is not in the call
    assert _status(_signal, w, w.cy, call_id, w.ada)[0] == 409                     # nor may cy send
    assert _status(_signal, w, w.ada, call_id, w.bob, to_device=tab("zzz"))[0] == 409
    assert _status(_signal, w, w.ada, call_id, w.bob, data={"type": "offer", "sdp": "x"})[0] == 400
    assert _status(_signal, w, w.ada, call_id, w.bob, data={"type": "evil"})[0] == 400
    outsider = _person(w, "ivy", email="ivy@example.com")
    assert _status(_signal, w, outsider, call_id, w.ada)[0] == 404                # as if no call
    # A call in another conversation is another call: its people cannot be reached from this one.
    other = _group(w, w.cy, "other", [w.dee])
    other_id, _, _ = _start(w, w.cy, other)
    _join(w, w.dee, other_id)
    assert _status(_signal, w, w.ada, call_id, w.dee)[0] == 409
    assert _status(_signal, w, w.ada, other_id, w.dee)[0] == 404
    # Once bob leaves, nothing more reaches his tab.
    _leave(w, w.bob, call_id)
    assert _status(_signal, w, w.ada, call_id, w.bob)[0] == 409


def test_someone_removed_from_the_conversation_is_taken_out_of_the_call(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.bob)
        db.commit()
    assert _status(_signal, w, w.bob, call_id, w.ada)[0] == 404
    out = _alive(w, w.bob, call_id)
    assert out.outsider and str(w.bob) in {str(u) for u, _ in out.gone}       # ended as a non-member's place
    assert str(w.bob) not in _in(w, call_id)


def test_only_people_in_the_call_see_its_tabs(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    inside = _view(w, w.ada, call_id)
    assert inside["you_in"] is True and all("device" in p for p in inside["people"])
    outside = _view(w, w.cy, call_id)
    assert outside["you_in"] is False and all("device" not in p for p in outside["people"])
    assert len(outside["people"]) == 2 and outside["max_people"] == gc.MAX_PEOPLE


def test_the_socket_forwards_a_group_call_frame_to_its_own_account_only_and_rebuilt():
    me, other = str(uuid.uuid4()), str(uuid.uuid4())
    frame = {"event": {"type": "group_call", "call_event": "signal", "call_id": "c", "conversation_id": "v",
                       "kind": "audio", "state": "active", "actor_id": other, "device": "d" * 16,
                       "to_device": "e" * 16, "signal": OFFER, "count": 2, "owner_user_id": me,
                       "second_factor": False, "extra": "never forwarded"}}
    viewer = socket_frames.Viewer(me, False, False)
    got = socket_frames.frame_for(viewer, socket_frames.EVENTS_CHANNEL, frame)
    assert got and "extra" not in got["event"] and got["event"]["signal"] == OFFER
    assert "second_factor" not in got["event"]
    # Its publisher did not say the conversation asks for no second factor: only a session with one gets it.
    unsaid = {"event": {k: v for k, v in frame["event"].items() if k != "second_factor"}}
    assert socket_frames.frame_for(viewer, socket_frames.EVENTS_CHANNEL, unsaid) is None
    assert socket_frames.frame_for(viewer._replace(second_factor=True), socket_frames.EVENTS_CHANNEL, unsaid)
    assert socket_frames.frame_for(socket_frames.Viewer(other, False, False), socket_frames.EVENTS_CHANNEL, frame) is None
    assert socket_frames.frame_for(socket_frames.Viewer(me, True, False), socket_frames.EVENTS_CHANNEL, frame) is None
    bad = {"event": dict(frame["event"], call_event="whatever")}
    assert socket_frames.frame_for(viewer, socket_frames.EVENTS_CHANNEL, bad) is None


def test_the_retention_job_deletes_old_ended_group_calls_never_a_live_one(team, monkeypatch):
    from app.core import retention
    w = team
    old, _, _ = _start(w, w.ada, w.gid)
    _leave(w, w.ada, old)
    live, _, _ = _start(w, w.bob, w.gid)
    long_ago = datetime.utcnow() - timedelta(days=40)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().values(created_at=long_ago))
    job = [j for j in retention.JOBS if j.name == "chat_group_calls"][0]
    assert job.held is True

    def ids():
        with _db(w) as db:
            return {c.id for c in db.query(m.ChatGroupCall).all()}

    w.set(RETENTION_DAYS=0)
    job.run(retention.Pass(w.factory, batch_rows=100))
    assert ids() == {old, live}                                           # 0 keeps them
    w.set(RETENTION_DAYS=30)
    monkeypatch.setattr(cs, "_chain_days", lambda: None)
    job.run(retention.Pass(w.factory, batch_rows=100))
    assert ids() == {old, live}                                           # the window is not known
    monkeypatch.setattr(cs, "_chain_days", lambda: 30)
    job.run(retention.Pass(w.factory, batch_rows=100))
    assert ids() == {live}


def test_a_batch_of_candidates_is_rebuilt_one_by_one_and_bounded(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    one = {"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", "sdpMid": "0", "sdpMLineIndex": 0}
    sent = _signal(w, w.ada, call_id, w.bob, data={"type": "candidates", "candidates": [dict(one, extra="x"), one]})
    assert sent.data == {"type": "candidates", "candidates": [one, one]}                  # nothing added is passed on
    too_many = {"type": "candidates", "candidates": [one] * (gc.MAX_CANDIDATES + 1)}
    assert _status(_signal, w, w.ada, call_id, w.bob, data=too_many)[0] == 400
    assert _status(_signal, w, w.ada, call_id, w.bob, data={"type": "candidates", "candidates": []})[0] == 400
    bad = {"type": "candidates", "candidates": [one, {"candidate": "not a candidate"}]}
    assert _status(_signal, w, w.ada, call_id, w.bob, data=bad)[0] == 400
    # A two-person call never takes a batch: the batch is the group calls' own.
    import pytest as _pt
    with _pt.raises(chat.ChatError):
        calls.clean_signal({"type": "candidates", "candidates": [one]})


def test_a_setup_message_carries_the_number_of_the_connection_it_comes_from(team):
    """A page numbers its connections; each setup message says which one it comes from, so the other page can tell
    an offer from a connection already closed (one that crossed another offer on the way) from a new one. The number
    is passed on as it is, bounded; anything else in its place is refused."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    one = {"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", "sdpMid": "0", "sdpMLineIndex": 0}
    assert _signal(w, w.ada, call_id, w.bob, data={"type": "offer", "sdp": SDP, "gen": 7}).data == \
        {"type": "offer", "sdp": SDP, "gen": 7}
    assert _signal(w, w.ada, call_id, w.bob, data={"type": "candidates", "candidates": [one], "gen": 2}).data == \
        {"type": "candidates", "candidates": [one], "gen": 2}
    assert _signal(w, w.ada, call_id, w.bob, data={"type": "candidate", "candidate": one, "gen": 3}).data["gen"] == 3
    assert "gen" not in _signal(w, w.ada, call_id, w.bob, data={"type": "answer", "sdp": SDP}).data
    for bad in (0, -1, gc.MAX_GEN + 1, True, "7", 1.5, [1]):
        assert _status(_signal, w, w.ada, call_id, w.bob, data={"type": "offer", "sdp": SDP, "gen": bad})[0] == 400


# --------------------------------------------------------------------------- removed members, the relay, abandoned calls, video off

VIDEO_SDP = SDP + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\na=sendrecv\r\n"


def test_a_removed_member_counts_no_more_before_any_sweep_and_alive_tells_them_nothing(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.bob)
        db.commit()
    # At once: not listed to the others, and setup messages to bob's tab are refused.
    assert {p["user_id"] for p in _view(w, w.ada, call_id)["people"]} == {str(w.ada), str(w.cy)}
    assert _status(_signal, w, w.ada, call_id, w.bob)[0] == 409
    # The next request that looks ends bob's place, and the others are told he left.
    out = _alive(w, w.cy, call_id)
    assert (w.bob, tab(str(w.bob)[:4])) in [(u, d) for u, d in out.gone]
    # bob's own alive, his place ended already, is answered as anyone outside: as if the call did not exist.
    assert _status(_alive, w, w.bob, call_id)[0] == 404


def test_a_suspended_or_locked_account_counts_no_more_at_once_and_is_told_nothing(team):
    """An account suspended, or locked by an administrator, is out of the call at once: not listed, no setup message
    to or from its tab, not told of the call, and the next request that looks ends its place."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    for who in (w.bob, w.cy, w.dee):
        _join(w, who, call_id)
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.bob).values(is_active=False))
        c.execute(t.update().where(t.c.id == w.cy).values(is_locked=True, locked_until=None))
    assert {p["user_id"] for p in _view(w, w.ada, call_id)["people"]} == {str(w.ada), str(w.dee)}
    assert _status(_signal, w, w.ada, call_id, w.bob)[0] == 409
    assert _status(_signal, w, w.ada, call_id, w.cy)[0] == 409
    with _db(w) as db:
        heard = {str(u) for u in gc.told(db, w.gid)}
    assert str(w.ada) in heard and str(w.bob) not in heard and str(w.cy) not in heard
    out = _alive(w, w.dee, call_id)
    assert {str(u) for u, _ in out.gone} == {str(w.bob), str(w.cy)}
    assert sorted(_in(w, call_id)) == sorted([str(w.ada), str(w.dee)])


def test_suspending_or_locking_someone_in_a_call_ends_their_place_and_tells_the_others_at_once(team, monkeypatch):
    """The administrator's deactivation and lock end the account's places in group calls as part of the change (after
    its commit), and the others' tabs are told it left, so their pages drop its connection then, not when its tab
    goes silent. The last one taken out ends the call."""
    import inspect
    from _async_run import run_coroutine
    from test_host_accounts import _person as _account
    from app.api import user_management_api as um
    w = team
    sent = []
    monkeypatch.setattr(gc, "nudge", lambda ids, call, event, **kw: sent.append((event, {str(i) for i in ids}, kw)))
    admin = _account(w, "root", role=m.RoleEnum.ADMIN)
    call_id, _, _ = _start(w, w.ada, w.gid)
    for who in (w.bob, w.cy):
        _join(w, who, call_id)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_active)(user_id=w.bob, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    assert sorted(_in(w, call_id)) == sorted([str(w.ada), str(w.cy)])
    left = [(ids, kw) for ev, ids, kw in sent if ev == "left" and str(kw.get("actor")) == str(w.bob)]
    assert left and {str(w.ada), str(w.cy)} <= left[0][0] and left[0][1]["device"] == tab(str(w.bob)[:4])
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_locked)(user_id=w.cy, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    assert _in(w, call_id) == [str(w.ada)]
    assert [kw for ev, ids, kw in sent if ev == "left" and str(kw.get("actor")) == str(w.cy) and str(w.ada) in ids]
    _leave(w, w.ada, call_id)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_locked)(user_id=w.cy, current_user=db.get(m.User, admin), db=db,
                                                            request=None))      # unlocked again
    # The last person in a call suspended: the call ends with them.
    call_id, _, _ = _start(w, w.cy, w.gid)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_locked)(user_id=w.cy, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert [ev for ev, ids, kw in sent if ev == "ended"]


def test_the_relay_credential_goes_only_to_someone_in_the_call(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    with _db(w) as db:
        assert isinstance(gc.relay_for(db, _me(db, w.ada), call_id), list)
        with pytest.raises(chat.ChatError) as e:
            gc.relay_for(db, _me(db, w.cy), call_id)                       # a member, not in the call
        assert e.value.status == 409


def test_the_answers_to_a_join_and_to_a_tab_in_the_call_say_whether_network_addresses_are_hidden(team, monkeypatch):
    """An administrator turns on "Hide network addresses in calls" while ada's page holds settings read before. The
    answers to a start, a join and a tab saying it is there carry the setting as it stands, so the page's connections
    from then on go through the relay; with no relay set up, the setting hides nothing, and the answers say so."""
    import json

    from app.api import chat_router
    w = team
    route, _rows, _sent = _routes(w, monkeypatch)
    monkeypatch.setattr(calls, "has_relay", lambda: True)

    def said(answer):
        return (json.loads(answer.body) if hasattr(answer, "body") else answer)["relay_only"]
    assert said(route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")),
                      who=w.ada)) is False
    call_id = _in_call(w)
    w.set(CALL_RELAY_ONLY=True)
    assert said(route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")),
                      who=w.bob)) is True
    assert said(route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa")),
                      who=w.ada)) is True
    monkeypatch.setattr(calls, "has_relay", lambda: False)
    assert said(route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa")),
                      who=w.ada)) is False


def test_a_call_swept_to_its_end_by_a_new_start_is_reported_to_be_told_and_audited(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _age_places(w, call_id)
    with _db(w) as db:
        out = gc.start(db, _me(db, w.bob), w.gid, "audio", tab("bobb"))
        db.commit()
        assert out.created and out.swept is not None and out.swept.id == call_id and out.swept.state == gc.ENDED
        assert out.ended == ()                       # the old call's places are not told under the new call's id


def test_a_call_everyone_left_without_a_word_is_ended_by_the_retention_sweep(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().values(created_at=datetime.utcnow() - timedelta(minutes=30)))
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 0           # still heard from: it goes on
    _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS - 60)
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 0           # silent, not for long: maybe the server's fault
    _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS + 5)
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 1
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert _in(w, call_id) == []


def test_the_pruner_ends_an_abandoned_call_whatever_the_retention_and_while_the_hold_is_on(team, monkeypatch):
    """Ending a call deletes nothing, so the pruner ends one everyone left without a word on every pass: with the
    chat kept forever (retention 0, the default), while the chat's window is not known yet, and while the hold switch
    is on (the pruner's own pass, which then skips every job the switch stops)."""
    from app.core import retention
    w = team
    for days, chain, hold in ((0, 30, False), (30, None, False), (30, 30, True)):
        w.set(RETENTION_DAYS=days)
        monkeypatch.setattr(cs, "_chain_days", lambda chain=chain: chain)
        monkeypatch.setattr(retention, "stored_hold_now", lambda *a, hold=hold, **k: hold)
        monkeypatch.setattr(retention, "chain_holds", lambda *a, hold=hold, **k: hold)
        call_id, created, _ = _start(w, w.ada, w.gid)
        assert created
        with w.engine.begin() as c:
            t = w.md.tables["chat_group_calls"]
            c.execute(t.update().where(t.c.id == call_id)
                      .values(created_at=datetime.utcnow() - timedelta(minutes=30)))
        _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS + 5)
        done = dict(retention.run_pass(w.factory, engine=w.engine, now=datetime.utcnow(), batch_rows=100))
        assert done["chat_group_calls_ended"] is not None, (days, chain, hold)
        assert (done["chat_group_calls"] is None) == hold                   # the switch stops the deleting job
        with _db(w) as db:
            assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED, (days, chain, hold)


def _lines(w, cid):
    """The lines ended group calls left in the conversation ``cid``, as a page and the case reader read them."""
    with _db(w) as db:
        rows = (db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == cid, m.ChatMessage.kind == "system")
                .order_by(m.ChatMessage.seq).all())
        names = chat._names_for(db, rows)
        return [s for s in (chat._system_out(chat._system_body(r), names) for r in rows)
                if s and s["event"] == gc.LINE_EVENT]


@pytest.mark.parametrize("how", ["left", "start", "pruner"])
def test_a_call_that_ends_leaves_one_line_saying_who_started_it_when_how_long_and_how_many(team, how):
    """However a group call ends (its last person leaving, a new start finding everyone in it silent, the pruner
    finding it abandoned), its conversation gets one line: who started it, when it began, how long it went on and how
    many people took part. The line outlives the call's own record, which the retention deletes, and the export's
    text says it. Mutation: an end that writes no line, or one way of ending left out: caught."""
    from app.core import case_export, retention
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _leave(w, w.cy, call_id)
    began = datetime.utcnow() - timedelta(minutes=30)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().where(t.c.id == call_id).values(created_at=began))
    assert _lines(w, w.gid) == []                                         # nothing while it goes on
    if how == "left":
        _leave(w, w.bob, call_id)
        assert _lines(w, w.gid) == []                                     # ada is still in it
        _leave(w, w.ada, call_id)
    elif how == "start":
        _age_places(w, call_id)
        with _db(w) as db:
            out = gc.start(db, _me(db, w.dee), w.gid, "audio", tab("deee"))
            assert out.swept is not None and out.swept.id == call_id
            new_call = out.call.id
            db.commit()
        _leave(w, w.dee, new_call)
    else:
        _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS + 5)
        with _db(w) as db:
            assert gc.end_abandoned(db, datetime.utcnow()) == 1
    lines = _lines(w, w.gid)
    mine = [s for s in lines if s["call"]["id"] == str(call_id)]
    assert len(mine) == 1, (how, lines)
    (line,) = mine
    assert line["actor"] == str(w.ada) and line["actor_name"] == _username(w, w.ada)
    assert line["call"]["kind"] == "audio" and line["call"]["people"] == 3
    with _db(w) as db:                                                  # named in the line, not its sender
        assert {r.sender_id for r in db.query(m.ChatMessage).filter(m.ChatMessage.conversation_id == w.gid,
                                                                    m.ChatMessage.kind == "system")
                if chat._system_body(r).get("event") == gc.LINE_EVENT} == {None}
    assert line["call"]["started_at"] == chat._iso(began)
    with _db(w) as db:
        call = db.get(m.ChatGroupCall, call_id)
        assert call.state == gc.ENDED and line["call"]["seconds"] == gc.summary(call)["seconds"]
    if how == "left":
        assert 1795 <= line["call"]["seconds"] <= 1805
    text = case_export.message_text({"kind": "system", "at": "2026-12-20T10:00:00Z", "system": line})
    assert "group call" in text and "3 people" in text and f"{line['call']['seconds']} s" in text, text
    # The retention deletes the call's record; the line stays.
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().values(created_at=datetime.utcnow() - timedelta(days=40)))
    w.set(RETENTION_DAYS=30)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(cs, "_chain_days", lambda: 30)
        job = [j for j in retention.JOBS if j.name == "chat_group_calls"][0]
        job.run(retention.Pass(w.factory, batch_rows=100))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id) is None
    assert [s["call"]["id"] for s in _lines(w, w.gid)].count(str(call_id)) == 1


def test_a_call_swept_days_later_is_recorded_with_the_length_people_were_in_it(team):
    """A call everyone left without a word on Monday, found by a new start on Friday (or by the pruner): its length
    is the ten minutes people were in it, not four days, and each silent place left when its tab was last heard."""
    w = team
    for how in ("start", "pruner"):
        call_id, _, _ = _start(w, w.ada, w.gid)
        _join(w, w.bob, call_id)
        began = datetime.utcnow() - timedelta(days=4, minutes=10)
        with w.engine.begin() as c:
            t = w.md.tables["chat_group_calls"]
            c.execute(t.update().where(t.c.id == call_id).values(created_at=began))
        _age_places(w, call_id, w.ada, seconds=4 * 86400 + 120)          # ada last heard 8 minutes in
        _age_places(w, call_id, w.bob, seconds=4 * 86400)                # bob last heard 10 minutes in
        with _db(w) as db:
            if how == "start":
                out = gc.start(db, _me(db, w.cy), w.gid, "audio", tab("cyyy"))
                assert out.swept is not None and out.swept.id == call_id
                new_call = out.call.id
            else:
                assert gc.end_abandoned(db, datetime.utcnow()) == 1
            db.commit()
            call = db.get(m.ChatGroupCall, call_id)
            assert call.state == gc.ENDED
            assert 595 <= gc.summary(call)["seconds"] <= 605, (how, gc.summary(call))
            left = {str(p.user_id): p.left_at - began for p in
                    db.query(m.ChatGroupCallParticipant).filter(m.ChatGroupCallParticipant.call_id == call_id)}
            assert timedelta(minutes=7, seconds=55) <= left[str(w.ada)] <= timedelta(minutes=8, seconds=5), how
            assert timedelta(minutes=9, seconds=55) <= left[str(w.bob)] <= timedelta(minutes=10, seconds=5), how
        if how == "start":
            _leave(w, w.cy, new_call)


def test_a_picture_goes_while_video_or_showing_a_screen_is_on_and_none_with_both_off(team):
    """A session description cannot tell a camera from a screen: with video off and showing a screen on, a picture
    line that sends goes (the page sends no camera); with both off, none does, as in a call between two."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    w.set(CALL_VIDEO=False, CALL_SCREEN=True)
    assert _signal(w, w.ada, call_id, w.bob, data={"type": "offer", "sdp": VIDEO_SDP}).to_user == w.bob
    w.set(CALL_VIDEO=True, CALL_SCREEN=False)
    assert _signal(w, w.ada, call_id, w.bob, data={"type": "answer", "sdp": VIDEO_SDP}).to_user == w.bob
    w.set(CALL_VIDEO=False, CALL_SCREEN=False)
    status, detail = _status(_signal, w, w.ada, call_id, w.bob, data={"type": "offer", "sdp": VIDEO_SDP})
    assert status == 403 and "screen sharing" in detail
    assert _signal(w, w.ada, call_id, w.bob).to_user == w.bob            # sound only still goes


def test_the_video_setting_says_a_picture_is_refused_only_with_showing_a_screen_off_too():
    """An administrator who turns video off to keep calls to sound is told what that does: the pages send no camera,
    and the server refuses a picture only while showing a screen is off too."""
    from app.core import settings_registry as registry
    text = registry.spec_for(cs.CALL_VIDEO).help
    assert "audio calls only" not in text
    assert "showing a screen is off too" in text and "pages" in text


# --------------------------------------------------------------------------- showing a screen

# A screen not begun, as the status a request refused for it had: its answer carries it now (alive's ``refused``).
REFUSED_AS = {"taken": 409, "gone": 409, "off": 403}


def _share(w, who, call_id, on=True, device=None):
    """A press of Share (``on``) or Stop: the tab's word that it is there, carrying it. A screen not begun raises
    the refusal it is answered with, as the status a request refused for it had."""
    with _db(w) as db:
        out = gc.alive(db, _me(db, who), call_id, device or tab(str(who)[:4]), screen="begin" if on else "stop")
        got, refused = out.call.id, out.refused
        db.commit()
    if refused:
        raise chat.ChatError(REFUSED_AS[refused[0]], refused[1])
    return got


def _sharing(w, who, call_id):
    """Who shows a screen in ``call_id``, by the answer ``who`` is given: their id, or None (said as gc.NOBODY)."""
    said = _view(w, who, call_id)["sharing"]
    return None if said == gc.NOBODY else said


def _shown(w, call_id, who=None):
    """Whether any place of ``call_id`` (of ``who`` only, when given), ended or not, is still kept as showing a
    screen."""
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_call_participants"]
        q = t.select().where(t.c.call_id == call_id, t.c.sharing_at.isnot(None))
        if who is not None:
            q = q.where(t.c.user_id == who)
        return bool(c.execute(q).fetchall())


def _since_shown(w, call_id, who):
    """Since when ``who``'s place in ``call_id`` (the one not ended) is kept as showing a screen, or None."""
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_call_participants"]
        return c.execute(t.select().where(t.c.call_id == call_id, t.c.user_id == who,
                                          t.c.left_at.is_(None))).one().sharing_at


def _username(w, who):
    with _db(w) as db:
        return db.get(m.User, who).username


def test_a_refused_begin_is_answered_at_the_size_of_every_other_answer():
    """The refusal of a begin as an answer says it, and its pad, take one size together, whether a begin was refused or
    not, and whatever the refusal says: the call over, the tab not in it, showing a screen off, someone else showing
    one (named, however long the name and however its characters are written), the limits as the route words them.
    Written as the answer is: compact JSON, UTF-8. A long name is cut to the length a refusal names."""
    import json

    from app.api import chat_router

    long_names = ["\U0001d7d8" * 255, "\x01" * 255, '"' * 255]
    refusals = [None, ("gone", gc.ENDED_TEXT), ("gone", gc.NOT_FROM_HERE), ("off", gc.SHARING_OFF),
                ("taken", gc.sharing_taken("ada")), *(("taken", gc.sharing_taken(n)) for n in long_names),
                ("limit", chat_router.TOO_MANY), ("limit", chat_router.UNAVAILABLE)]
    assert gc.sharing_taken("ada").startswith("ada is showing")
    assert gc.sharing_taken("b" * 255).startswith("b" * (gc.NAME_IN_REFUSAL - 1) + "\u2026 is showing")
    sizes = set()
    for refused in refusals:
        said, pad = gc.refusal_said(refused)
        assert said == ({"why": refused[0], "detail": refused[1]} if refused else None)
        assert set(pad) <= {"."}
        sizes.add(len(json.dumps({"screen_refused": said, "pad": pad}, ensure_ascii=False,
                                 separators=(",", ":")).encode()))
    assert sizes == {gc.REFUSAL_SIZE}, sizes


def test_who_shows_a_screen_is_said_at_one_length_in_every_answer(team):
    """Nobody is said as the nil id, as long as a person's, to someone in the call or not: no answer's size tells
    whether someone shows a screen."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    said = [_view(w, w.bob, call_id)["sharing"], _view(w, w.dee, call_id)["sharing"]]
    _share(w, w.ada, call_id)
    said += [_view(w, w.bob, call_id)["sharing"], _view(w, w.dee, call_id)["sharing"]]
    assert said == [gc.NOBODY, gc.NOBODY, str(w.ada), gc.NOBODY]
    assert {len(s) for s in said} == {len(str(w.ada))} == {36}


def test_one_person_at_a_time_shows_a_screen_and_the_next_is_told_who(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.ada, call_id)
    assert _sharing(w, w.bob, call_id) == str(w.ada)
    assert _sharing(w, w.dee, call_id) is None                   # who shows a screen: told only to people in the call
    status, detail = _status(_share, w, w.bob, call_id)
    assert status == 409 and detail == gc.sharing_taken(_username(w, w.ada))
    _share(w, w.ada, call_id)                                    # pressed again: still hers
    assert _sharing(w, w.cy, call_id) == str(w.ada)
    _share(w, w.ada, call_id, on=False)
    assert _sharing(w, w.cy, call_id) is None
    _share(w, w.bob, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.bob)
    # Only from the tab in the call, and only by someone in it; refused as the word that the tab is there is.
    assert _status(_share, w, w.cy, call_id, device=tab("other"))[0] == 409
    assert _status(_share, w, w.dee, call_id)[0] == 409             # a member with no place in the call
    outsider = _person(w, "ivy", email="ivy@example.com")
    assert _status(_share, w, outsider, call_id, on=False)[0] == 404    # not a member: as if the call did not exist
    assert _status(_share, w, w.eve, call_id, on=False) == _status(_alive, w, w.eve, call_id)   # a guest: as any word
    assert _status(_alive, w, w.eve, call_id)[0] == 403


def test_showing_a_screen_is_refused_while_turned_off_and_ends_then(team):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    w.set(CALL_SCREEN=False)
    status, detail = _status(_share, w, w.ada, call_id)
    assert status == 403 and detail == gc.SHARING_OFF
    w.set(CALL_SCREEN=True)
    _share(w, w.ada, call_id)
    w.set(CALL_SCREEN=False)
    assert _sharing(w, w.bob, call_id) is None                   # turned off: nobody shows one
    _alive(w, w.ada, call_id)                                    # her tab is told, and her place shows none from now
    w.set(CALL_SCREEN=True)
    assert _sharing(w, w.bob, call_id) is None
    _share(w, w.bob, call_id)
    # Group calls turned off: a Stop is refused as any word of the tab's that it is there, and its page leaves (as
    # leaving goes through then); the share ends with the place.
    w.set(GROUP_CALLS=False)
    assert _status(_share, w, w.bob, call_id, on=False)[0] == 403
    _leave(w, w.bob, call_id, tab(str(w.bob)[:4]))
    w.set(GROUP_CALLS=True)
    assert _sharing(w, w.ada, call_id) is None and not _shown(w, call_id, w.bob)


def _ended_by(w, call_id, how):
    """End cy's share by ``how``; returns the call in which bob then shows his screen."""
    if how == "leaves":
        _leave(w, w.cy, call_id, tab(str(w.cy)[:4]))
    elif how == "moves":
        _join(w, w.cy, call_id, tab("cy2"))                      # a reload, or another window: not showing there
    elif how == "goes silent":
        _age_places(w, call_id, w.cy)
    elif how == "is removed":
        with _db(w) as db:
            chat.remove_member(db, _me(db, w.ada), w.gid, w.cy)
            db.commit()
    elif how == "is suspended":
        with w.engine.begin() as c:
            t = w.md.tables["users"]
            c.execute(t.update().where(t.c.id == w.cy).values(is_active=False))
    elif how == "says so when alive":
        with _db(w) as db:
            gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=False)
            db.commit()
    elif how == "joins again from the same tab":
        _join(w, w.cy, call_id)                                  # a leave lost on the way: the page begins again
    return call_id


@pytest.mark.parametrize("how", ["leaves", "moves", "goes silent", "is removed", "is suspended",
                                 "says so when alive", "joins again from the same tab"])
def test_a_shown_screen_ends_with_the_place(team, how):
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.cy, call_id)
    assert _status(_share, w, w.bob, call_id)[0] == 409
    call_id = _ended_by(w, call_id, how)
    assert _sharing(w, w.bob, call_id) is None, how
    _share(w, w.bob, call_id)
    assert _sharing(w, w.bob, call_id) == str(w.bob), how
    # Once the call is looked at again, nothing kept says cy shows her screen: the place she showed it from ended
    # (its record keeps no time the screen was shown from), or shows none now.
    _alive(w, w.ada, call_id)
    assert not _shown(w, call_id, w.cy), how


def test_a_shown_screen_ends_with_the_call(team):
    """Everyone goes silent while cy shows her screen; the pruner ends the call. Its record shows nobody showing a
    screen, and none of its places keeps a time a screen was shown from."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.cy, call_id)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().values(created_at=datetime.utcnow() - timedelta(minutes=30)))
    _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS + 5)
    with _db(w) as db:
        assert gc.end_abandoned(db, datetime.utcnow()) == 1
    with _db(w) as db:
        call = db.get(m.ChatGroupCall, call_id)
        assert call.state == gc.ENDED
        assert gc.call_dict(db, call, w.ada)["sharing"] == gc.NOBODY
    assert not _shown(w, call_id)


def test_a_place_gone_silent_while_another_begins_showing_a_screen_ends_and_its_screen_with_it(team):
    """cy shows her screen, then her tab cannot reach the server for a minute, and bob presses Share. His press is
    his tab's word that it is there, which sweeps the call first: cy's silent place ends, and her screen with it, so
    bob begins. Her tab, heard from again, has no place in the call: it shows nothing, and asks nothing."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.cy, call_id)
    _age_places(w, call_id, who=w.cy, seconds=gc.STALE_SECONDS + 5)
    _share(w, w.bob, call_id)
    assert str(w.cy) not in _in(w, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.bob)
    assert not _shown(w, call_id, w.cy)
    with _db(w) as db:
        out = gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=True)
        db.commit()
    assert not out.left_now and str(w.cy) not in _in(w, call_id) and not _shown(w, call_id, w.cy)
    status, detail = _status(_share, w, w.cy, call_id)
    assert status == 409 and detail == gc.NOT_FROM_HERE
    assert _sharing(w, w.ada, call_id) == str(w.bob)


def test_a_place_taken_up_again_after_it_went_silent_shows_no_screen_even_with_nobody_else_showing_one(team):
    """cy shows her screen, then her tab cannot reach the server for a minute; nobody else shows one. Her tab is heard
    from again (it says it still shows one): her place is taken up but shows no screen, and nobody is told she shows
    one, until her page asks again, which is let through."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.cy, call_id)
    _age_places(w, call_id, who=w.cy, seconds=gc.STALE_SECONDS + 5)
    with _db(w) as db:
        out = gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=True)
        db.commit()
    assert not out.gone and str(w.cy) in _in(w, call_id)
    assert _sharing(w, w.ada, call_id) is None
    assert not _shown(w, call_id, w.cy)
    _share(w, w.cy, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.cy)


@pytest.mark.parametrize("away", ["the database away", "a restart"])
def test_a_screen_shown_through_an_outage_stays_shown(team, monkeypatch, away):
    """cy shows her screen. Then the server cannot hear the tabs for a minute (its database away, or it starts again):
    every place is a minute silent. cy's tab is heard from first, still showing it. Her place counted all along (the
    server was away, not her tab), so she still shows it, since the time she began, and nobody else can begin."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _share(w, w.cy, call_id)
    began = _since_shown(w, call_id, w.cy)
    _age_places(w, call_id, seconds=90)
    if away == "a restart":
        monkeypatch.setattr(gc, "_STARTED", datetime.utcnow(), raising=False)
    else:
        monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    with _db(w) as db:
        out = gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=True)
        db.commit()
    assert not out.gone and str(w.cy) in _in(w, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.cy)
    assert _shown(w, call_id, w.cy)
    assert _since_shown(w, call_id, w.cy) == began
    status, detail = _status(_share, w, w.bob, call_id)
    assert status == 409 and detail == gc.sharing_taken(_username(w, w.cy))


def _shown_since(w, call_id, who, when):
    """Note ``who``'s place in ``call_id`` as showing a screen since ``when``, as a record can stand that was written
    before a begin swept the call first (two places noted, the earlier one silent when the later began)."""
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_call_participants"]
        c.execute(t.update().where(t.c.call_id == call_id, t.c.user_id == who, t.c.left_at.is_(None))
                  .values(sharing_at=when))


def test_after_an_outage_a_place_that_did_not_count_before_it_shows_no_screen_while_another_shows_one(team,
                                                                                                    monkeypatch):
    """cy's place is noted as showing her screen since two minutes ago, bob's since one: his began while hers did not
    count. Then the server cannot hear the tabs for a minute, and cy's tab is the first heard from after it: her
    place is taken up (the outage counts against nobody), but bob is the one showing a screen.

    The two notes are written here by hand: the server ends a place that does not count before anyone else may begin
    (the test of a place gone silent while another begins shows it), so they cannot both arise. This and the next
    test hold the rule kept for it should they ever: the later share is kept."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _shown_since(w, call_id, w.cy, datetime.utcnow() - timedelta(seconds=180))
    _age_places(w, call_id, who=w.cy, seconds=120)
    _shown_since(w, call_id, w.bob, datetime.utcnow() - timedelta(seconds=120))
    _age_places(w, call_id, who=w.ada, seconds=90)
    _age_places(w, call_id, who=w.bob, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    with _db(w) as db:
        out = gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=True)
        db.commit()
    assert gc._RESUMED is not None
    assert not out.gone and str(w.cy) in _in(w, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.bob)
    assert not _shown(w, call_id, w.cy)


def test_after_an_outage_the_later_share_is_kept_whichever_tab_is_heard_from_first(team, monkeypatch):
    """As above, but bob's tab is the first heard from after the outage, and cy's is never heard from: bob's share,
    the later one, is still the one kept, and the call names him; cy's place, once heard from, shows none."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    _join(w, w.cy, call_id)
    _shown_since(w, call_id, w.cy, datetime.utcnow() - timedelta(seconds=180))
    _age_places(w, call_id, who=w.cy, seconds=120)
    _shown_since(w, call_id, w.bob, datetime.utcnow() - timedelta(seconds=120))
    _age_places(w, call_id, who=w.ada, seconds=90)
    _age_places(w, call_id, who=w.bob, seconds=90)
    monkeypatch.setattr(gc, "_LAST_HEARD", datetime.utcnow() - timedelta(seconds=90), raising=False)
    with _db(w) as db:
        out = gc.alive(db, _me(db, w.bob), call_id, tab(str(w.bob)[:4]), sharing=True)
        db.commit()
    assert gc._RESUMED is not None
    assert not out.gone and str(w.cy) in _in(w, call_id)
    assert _shown(w, call_id, w.bob)
    assert _sharing(w, w.ada, call_id) == str(w.bob)
    with _db(w) as db:
        gc.alive(db, _me(db, w.cy), call_id, tab(str(w.cy)[:4]), sharing=True)
        db.commit()
    assert not _shown(w, call_id, w.cy) and _sharing(w, w.ada, call_id) == str(w.bob)


def test_a_word_that_the_tab_shows_none_does_not_end_a_share_begun_after_it_arrived(team):
    """ada's tab says it shows no screen, then she presses Share; her begin goes through first, and her earlier word
    is read only after it (it waited for the call's locks). That word is older than her share: she keeps showing it.
    A Stop that arrived before a begin is older too. A word that arrived after the begin ends it, as ever."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    # The begin, noted just after this word arrives (as when it waited for the locks while the begin went through).
    _shown_since(w, call_id, w.ada, datetime.utcnow() + timedelta(seconds=30))
    for word in ({"sharing": False}, {"screen": "stop"}):
        with _db(w) as db:
            gc.alive(db, _me(db, w.ada), call_id, tab(str(w.ada)[:4]), **word)
            db.commit()
        assert _shown(w, call_id, w.ada), word
    _shown_since(w, call_id, w.ada, datetime.utcnow() - timedelta(seconds=1))
    with _db(w) as db:
        gc.alive(db, _me(db, w.ada), call_id, tab(str(w.ada)[:4]), sharing=False)
        db.commit()
    assert not _shown(w, call_id, w.ada)


@pytest.mark.parametrize("word", [{"sharing": False}, {"screen": "stop"}], ids=["sharing False", "stop"])
def test_a_word_that_the_tab_shows_none_arriving_after_a_begin_ends_it_however_long_the_begin_waited(
        team, monkeypatch, word):
    """ada's page asks again to show her screen, and that begin waits 5 s for the call's locks; she presses Stop 2 s
    after it arrived, and her tab's word that it shows none is read after the begin went through. That word arrived
    after the begin did: it ends the share (the share is noted from the begin's arrival, not from when it had the
    locks), and bob may show his."""
    w = team
    call_id, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, call_id)
    base = datetime.utcnow()
    clock = [base]
    real_locked = gc._locked_call

    class _Clock(datetime):
        @classmethod
        def utcnow(cls):
            return clock[0]

    def _waited(db, call_id):
        clock[0] = clock[0] + timedelta(seconds=5)          # the locks, had 5 s after the word arrived
        return real_locked(db, call_id)

    monkeypatch.setattr(gc, "datetime", _Clock)
    monkeypatch.setattr(gc, "_locked_call", _waited)
    _share(w, w.ada, call_id)
    assert _since_shown(w, call_id, w.ada) == base
    clock[0] = base + timedelta(seconds=2)                  # her word that it shows none arrived 2 s after the begin
    with _db(w) as db:
        gc.alive(db, _me(db, w.ada), call_id, tab(str(w.ada)[:4]), **word)
        db.commit()
    assert not _shown(w, call_id, w.ada)
    clock[0] = base + timedelta(seconds=10)
    _share(w, w.bob, call_id)
    assert _sharing(w, w.ada, call_id) == str(w.bob)


def test_a_member_who_may_message_none_of_the_others_may_still_start_a_group_call(team, monkeypatch):
    w = team
    monkeypatch.setattr(chat, "may_message", lambda *a, **k: False)
    call_id, created, _ = _start(w, w.ada, w.gid)
    assert created


# --------------------------------------------------------------------------- who to connect to, and who is told

def _start_view(w, who, cid, device=None):
    with _db(w) as db:
        out = gc.start(db, _me(db, who), cid, "audio", device or tab(str(who)[:4]))
        db.commit()
        return out.call.id, out.view


def _join_view(w, who, call_id, device=None):
    with _db(w) as db:
        out = gc.join(db, _me(db, who), call_id, device or tab(str(who)[:4]))
        db.commit()
        return out.view


def test_who_a_tab_connects_to_is_read_under_the_locks_so_two_joining_at_once_never_both_offer(team):
    """The view start and join return (the people a new tab offers to) is the call as it stood under the locks: a
    person who joins after it was taken is never in it, so for each two people only the later one offers."""
    w = team
    call_id, first = _start_view(w, w.ada, w.gid)
    second = _join_view(w, w.bob, call_id)
    third = _join_view(w, w.cy, call_id)

    def others(view, me):
        return {p["user_id"] for p in view["people"] if p["user_id"] != str(me)}
    assert others(first, w.ada) == set()
    assert others(second, w.bob) == {str(w.ada)}
    assert others(third, w.cy) == {str(w.ada), str(w.bob)}
    assert all(v["you_in"] and all("device" in p for p in v["people"]) for v in (first, second, third))


def test_start_checks_membership_again_under_the_lock(team, monkeypatch):
    """A removal that commits while the starter waits for the conversation's lock is seen: no call is made, no
    place taken (and so no relay credential is given)."""
    w = team
    real_lock = chat._lock

    def lock_then_removed(db, conversation_id):
        got = real_lock(db, conversation_id)
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == conversation_id,
                                      m.ChatMember.user_id == w.bob).delete()
        return got
    monkeypatch.setattr(chat, "_lock", lock_then_removed)
    with _db(w) as db:
        with pytest.raises(chat.ChatError):
            gc.start(db, _me(db, w.bob), w.gid, "audio", tab("bobb"))
        db.rollback()
    with _db(w) as db:
        assert db.query(m.ChatGroupCall).filter(m.ChatGroupCall.conversation_id == w.gid).count() == 0


def _new(w, who, cid=None):
    with _db(w) as db:
        got = chat._unread_counts(db, _me(db, who), [cid or w.gid]).get(cid or w.gid, chat.NOTHING_NEW)
        return tuple(got)


def test_a_group_call_that_ended_without_them_is_new_to_the_members_who_never_joined(team):
    """Not while it goes on; not to whoever joined, however shortly, nor to whoever started it; not to someone from
    outside the vault, who takes no part in calls; not to a member added after it. Mutations: who joined counted;
    everybody's joining taken for one's own: caught."""
    w = team
    with _db(w) as db:
        db.add(m.ChatMember(conversation_id=w.gid, user_id=w.eve))
        db.commit()
    first, _, _ = _start(w, w.ada, w.gid)
    _join(w, w.bob, first)
    _leave(w, w.bob, first)
    assert _new(w, w.cy) == (0, 0)
    _leave(w, w.ada, first)
    assert [_new(w, p) for p in (w.cy, w.dee, w.bob, w.ada, w.eve)] == [(1, 1), (1, 1), (0, 0), (0, 0), (0, 0)]
    second, _, _ = _start(w, w.bob, w.gid)
    _leave(w, w.bob, second)
    assert [_new(w, p) for p in (w.cy, w.bob, w.ada)] == [(2, 2), (0, 0), (1, 1)]
    with _db(w) as db:
        chat.mark_read(db, _me(db, w.cy), w.gid, 10 ** 9)
        db.commit()
    assert _new(w, w.cy) == (0, 0)


def test_the_calls_somebody_joined_are_asked_for_once_and_not_for_each_missed_one(team):
    """Asked for each missed call, 12,000 of them and 6,000 joined took PostgreSQL 25 seconds; asked for once, a
    hundredth of one."""
    asked = []
    with _db(team) as db:
        engine = db.get_bind()
        event.listen(engine, "before_cursor_execute", lambda _c, _cur, sql, args, *_: asked.append((sql, args)))
        chat._unread_counts(db, _me(db, team.cy), [team.gid])
        (sql, args), = [q for q in asked if "chat_group_call_participants" in q[0]]
        plan = {row[0]: (row[1], row[-1]) for row in db.connection().exec_driver_sql("EXPLAIN QUERY PLAN " + sql, args)}
    read = [parent for parent, step in plan.values() if "chat_group_call_participants" in step]
    # Read as a list of its own, made once; asked anew for each line it would be a CORRELATED LIST SUBQUERY.
    assert read and all(plan[parent][1].startswith("LIST SUBQUERY") for parent in read), plan


def test_guests_and_suspended_members_are_told_nothing_of_a_group_call(team, monkeypatch):
    from app.api import chat_router
    w = team
    with _db(w) as db:
        for uid in (w.eve, w.sid):                       # a guest, and a suspended account, in the conversation
            db.add(m.ChatMember(conversation_id=w.gid, user_id=uid))
        db.commit()
    told = []
    monkeypatch.setattr(gc, "nudge", lambda ids, call, event, **kw: told.append((event, {str(i) for i in ids}, kw)))
    call_id, _ = _start_view(w, w.ada, w.gid)
    with _db(w) as db:
        call = db.get(m.ChatGroupCall, call_id)
        chat_router._group_told(db, None, _me(db, w.ada), call, joined=(w.ada, tab("adaa")))
        chat_router._group_told(db, None, _me(db, w.ada), call, left=[(w.bob, tab("bobb"))])
    everyone = set().union(*(ids for _, ids, _ in told))
    assert str(w.eve) not in everyone and str(w.sid) not in everyone
    assert str(w.bob) in everyone                       # the conversation's own people are told
    outside_joined = [kw for ev, ids, kw in told if ev == "joined" and str(w.ada) not in ids]
    assert outside_joined and all("actor" not in kw for kw in outside_joined)   # who joined, only to those inside


def test_the_started_frame_from_the_route_goes_to_the_members_who_may_take_part_only(team, monkeypatch):
    """Through the start route: the frame saying a call started goes to the members who may take part (the same
    people as every other frame), never to a room's guest, an account from outside the vault, a suspended or a locked
    account, and not to the person who started it."""
    from app.api import chat_router
    w = team
    with _db(w) as db:
        for uid in (w.eve, w.sid):                       # a guest, and a suspended account, in the conversation
            db.add(m.ChatMember(conversation_id=w.gid, user_id=uid))
        db.commit()
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.hal).values(is_locked=True, locked_until=None))
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)
    sent = []
    monkeypatch.setattr(gc, "nudge", lambda ids, call, event, **kw: sent.append((event, {str(i) for i in ids}, kw)))
    with _db(w) as db:
        chat_router.start_group_call(w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), None,
                                     current_user=_me(db, w.ada), db=db)
    [(ids, kw)] = [(ids, kw) for ev, ids, kw in sent if ev == "started"]
    assert ids == {str(u) for u in (w.bob, w.cy, w.dee, w.fay, w.gus)}
    assert str(kw["actor"]) == str(w.ada)


def test_the_join_route_answers_with_the_people_read_under_the_locks_not_after_the_commit(team, monkeypatch):
    """The route's answer (who this tab offers to) is the view read under the locks. Someone who joins between
    this join's commit and the building of its answer must not be in it, or both would offer to each other."""
    import json
    from app.api import chat_router
    w = team
    call_id, _ = _start_view(w, w.ada, w.gid)
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)

    def cy_joins_meanwhile(db, request, user, call, **kw):
        _join_view(w, w.cy, call_id)                 # another session, committed before the answer is built
    monkeypatch.setattr(chat_router, "_group_told", cy_joins_meanwhile)
    with _db(w) as db:
        resp = chat_router.join_group_call(call_id, chat_router.CallDevice(device=tab("bobb")), None,
                                           current_user=_me(db, w.bob), db=db)
    people = {p["user_id"] for p in json.loads(resp.body)["call"]["people"]}
    assert str(w.cy) in _in(w, call_id)                # cy did join meanwhile
    assert people == {str(w.ada), str(w.bob)}          # and is not in bob's answer: cy offers to bob, not both ways


# --------------------------------------------------------------------------- the audit log

def test_every_join_leave_end_and_refusal_of_a_group_call_is_in_the_audit_log(team, monkeypatch):
    """Through the routes: a start, a join, a move to another tab, each refusal (an account from outside the vault, a
    full call), a leave, a place found silent (the row names that person, with no address: it was not their request),
    a member removed taking themself out, a call ended by its last person, and one the pruner ended with everyone in
    it silent (the server's row: no one acted)."""
    from fastapi import HTTPException
    from test_host_accounts import _audit
    from app.api import chat_router
    from app.core import retention
    w = team
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)
    monkeypatch.setattr(gc, "nudge", lambda *a, **k: None)

    def route(fn, *args, who):
        with _db(w) as db:
            return fn(*args, None, current_user=_me(db, who), db=db)

    def refused(fn, *args, who):
        with pytest.raises(HTTPException) as e:
            route(fn, *args, who=who)
        return e.value.status_code

    def rows(action):
        return [(r["username"], r["status"], {k: v for k, v in (r["details"] or {}).items() if k != "call_id"},
                 r["ip_address"]) for r in _audit(w, action)]

    start = chat_router.CallStart(kind="audio", device=tab("adaa"))
    route(chat_router.start_group_call, w.gid, start, who=w.ada)
    call_id = _in_call(w)
    for who in (w.bob, w.cy, w.dee, w.fay, w.gus):
        route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab(str(who)[:4])), who=who)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bob2")), who=w.bob)
    assert refused(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("halh")), who=w.hal) == 409
    assert refused(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("eve1")),
                   who=w.eve) == 403
    joined = rows("chat_group_call_joined")
    assert [(u, d["outcome"]) for u, _, d, _ in joined] == [
        ("ada", "started"), ("bob", "joined"), ("cy", "joined"), ("dee", "joined"), ("fay", "joined"),
        ("gus", "joined"), ("bob", "moved")]
    assert sorted((u, s, d["reason"]) for u, s, d, _ in rows("chat_group_call_refused")) == [
        ("eve", "failure", "not allowed"), ("hal", "failure", "full")]
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("bob2")), who=w.bob)
    _age_places(w, call_id, w.cy)
    route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab(str(w.dee)[:4])), who=w.dee)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.gus)
        db.commit()
    assert refused(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab(str(w.gus)[:4])),
                   who=w.gus) == 404
    left = rows("chat_group_call_left")
    assert [(u, d["outcome"]) for u, _, d, _ in left] == [("bob", "left"), ("cy", "silent"), ("gus", "taken out")]
    assert left[1][3] is None                       # cy's row: noticed in dee's request, so no address of dee's
    # Everyone left goes silent: the pruner ends the call, with a row for each place and the server's own end row.
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_calls"]
        c.execute(t.update().where(t.c.id == call_id).values(created_at=datetime.utcnow() - timedelta(minutes=30)))
    _age_places(w, call_id, seconds=gc.ABANDONED_SECONDS + 5)
    [job] = [j for j in retention.JOBS if j.name == "chat_group_calls_ended"]
    job.run(retention.Pass(w.factory, batch_rows=100))
    assert sorted(u for u, _, d, _ in rows("chat_group_call_left")[3:]) == ["ada", "dee", "fay"]
    [closed] = _audit(w, "chat_group_call_closed")
    assert closed["username"] is None and closed["user_id"] is None
    assert closed["details"]["outcome"] == "everyone silent" and closed["resource_id"] == str(w.gid)
    # A call its last person leaves: ended by that person.
    route(chat_router.start_group_call, w.gid, start, who=w.ada)
    route(chat_router.leave_group_call, _in_call(w), chat_router.CallDevice(device=tab("adaa")), who=w.ada)
    assert [(u, d["kind"]) for u, _, d, _ in rows("chat_group_call")] == [("ada", "audio")]


def _in_call(w):
    """The id of the group call going on in the team's conversation."""
    with _db(w) as db:
        return db.query(m.ChatGroupCall).filter(m.ChatGroupCall.conversation_id == w.gid,
                                                m.ChatGroupCall.state == gc.ACTIVE).one().id


def _routes(w, monkeypatch):
    """(route, rows, sent): call a group-call route as someone (no request: no address), the audit rows of an
    action as (username, status, details without the call's id), and the frames sent as (event, ids, fields)."""
    from test_host_accounts import _audit
    from app.api import chat_router
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: True)
    sent = []
    monkeypatch.setattr(gc, "nudge", lambda ids, call, event, **kw: sent.append((event, {str(i) for i in ids}, kw)))

    def route(fn, *args, who):
        with _db(w) as db:
            return fn(*args, None, current_user=_me(db, who), db=db)

    def rows(action):
        return [(r["username"], r["status"], {k: v for k, v in (r["details"] or {}).items() if k != "call_id"})
                for r in _audit(w, action)]
    return route, rows, sent


def test_showing_a_screen_in_a_group_call_writes_no_audit_row(team, monkeypatch):
    """Through the routes: ada begins to show her screen, presses again while it goes on, bob is refused while hers is
    shown, she stops, bob begins his and stops. None of it is recorded: the audit log gains no row, and no row in it
    names a screen. The start and the join are recorded, as ever."""
    from pydantic import ValidationError
    from test_host_accounts import _rows
    from app.api import chat_router
    w = team
    route, rows, _ = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    assert [who for who, _, _ in rows(gc.JOINED_ACTION)] == ["ada", "bob"]
    before = _rows(w, "audit_logs")

    def screen(who, device, on=True):
        body = chat_router.GroupAlive(device=tab(device), screen="begin" if on else "stop")
        return route(chat_router.group_call_alive, call_id, body, who=who)
    assert screen(w.ada, "adaa")["screen_refused"] is None
    screen(w.ada, "adaa")
    refused = screen(w.bob, "bobb")                               # said in the answer, as any word's answer is
    assert refused["screen_refused"] == {"why": "taken", "detail": gc.sharing_taken(_username(w, w.ada))}
    screen(w.ada, "adaa", on=False)
    screen(w.bob, "bobb")
    assert _sharing(w, w.ada, call_id) == str(w.bob)
    screen(w.bob, "bobb", on=False)
    with pytest.raises(ValidationError):                          # any other word is malformed: a 422 at the route
        chat_router.GroupAlive(device=tab("bobb"), screen="share")
    after = _rows(w, "audit_logs")
    assert len(after) == len(before), [r["action"] for r in after[len(before):]]
    assert not [r["action"] for r in after if "screen" in (r["action"] + repr(r["details"])).lower()]


def test_a_leave_after_the_tab_could_not_reach_the_server_is_in_the_audit_log(team, monkeypatch):
    """bob's tab could not reach the server for a minute, then bob presses Leave. His place had already gone silent,
    but the leave is his: one row says bob left, and ada's page is told his tab is gone."""
    from app.api import chat_router
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    _age_places(w, call_id, w.bob, seconds=90)
    sent.clear()
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    assert [(u, d["outcome"]) for u, _, d in rows("chat_group_call_left")] == [("bob", "left")]
    assert [(ids, kw["device"]) for ev, ids, kw in sent if ev == "left" and kw.get("device")] == [
        ({str(w.ada)}, tab("bobb"))]
    assert _in(w, call_id) == [str(w.ada)]


def test_a_call_found_with_everyone_silent_in_a_members_request_is_ended_by_the_server(team, monkeypatch):
    """ada left; bob's tab then went silent. dee, a member with no place in the call, looks at it (her page asks
    whether it goes on): the call ends there, and the record says the server ended it (everyone silent), not dee."""
    from app.api import chat_router
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("adaa")), who=w.ada)
    _age_places(w, call_id, w.bob, seconds=90)
    sent.clear()
    route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("deee")), who=w.dee)
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert rows("chat_group_call") == []
    [(user, _status, details)] = rows("chat_group_call_closed")
    assert user is None and details["outcome"] == "everyone silent"
    [kw] = [kw for ev, _ids, kw in sent if ev == "ended"]
    assert kw["actor"] is None


def test_a_leave_by_someone_with_no_place_that_finds_everyone_silent_is_recorded_as_the_servers_end(
        team, monkeypatch):
    """ada left; bob's tab then went silent. dee, a member whose page still shows the call though she holds no place
    in it, presses Leave: the call ends there, and the record says the server ended it (everyone silent), not dee."""
    from app.api import chat_router
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("adaa")), who=w.ada)
    _age_places(w, call_id, w.bob, seconds=90)
    sent.clear()
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("deee")), who=w.dee)
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert rows("chat_group_call") == []
    [(user, _status, details)] = rows("chat_group_call_closed")
    assert user is None and details["outcome"] == "everyone silent"
    [kw] = [kw for ev, _ids, kw in sent if ev == "ended"]
    assert kw["actor"] is None


def test_someone_removed_from_the_group_or_leaving_it_is_out_of_its_call_at_once(team, monkeypatch):
    """ada removes cy from the group, then bob leaves it, during a call: each is out of the call in that same
    request (the others are told which tab to drop), not when someone's tab next says it is there."""
    from app.api import chat_router
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    for who in (w.bob, w.cy, w.dee):
        route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab(str(who)[:4])), who=who)
    sent.clear()
    with _db(w) as db:
        chat_router.remove_person(w.gid, w.cy, None, current_user=_me(db, w.ada), db=db)
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob, w.dee))
    assert [(ids, kw["device"]) for ev, ids, kw in sent if ev == "left" and kw.get("device")] == [
        ({str(u) for u in (w.ada, w.bob, w.dee)}, tab(str(w.cy)[:4]))]
    with _db(w) as db:
        chat_router.leave_conversation(w.gid, None, current_user=_me(db, w.bob), db=db)
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.dee))
    assert [(u, d["outcome"]) for u, _, d in rows("chat_group_call_left")] == [("cy", "taken out"), ("bob", "taken out")]


def test_a_call_ended_by_taking_someone_out_is_the_servers_and_only_the_conversations_left_are_looked_at(
        team, monkeypatch):
    """bob is alone in a call when an administrator suspends him: the call ends with him, and the record says the
    server ended it (taken out), not the administrator, whose own row records the suspension. Then cy, whose tab died
    while she was alone in a call in another group (her place silent, not swept yet), joins the team's call and ada
    removes her from the team: only the team's call is looked at. The other call, and cy's place in it, are left to
    that call's own people: nothing ends there, and no frame or row about it follows from ada's removal."""
    import inspect
    from _async_run import run_coroutine
    from test_host_accounts import _person as _account
    from app.api import chat_router
    from app.api import user_management_api as um
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    admin = _account(w, "root", role=m.RoleEnum.ADMIN)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("bobb")), who=w.bob)
    call_id = _in_call(w)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_active)(user_id=w.bob, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert rows("chat_group_call") == []
    [(user, _status, details)] = rows("chat_group_call_closed")
    assert user is None and details["outcome"] == "taken out"
    [kw] = [kw for ev, _ids, kw in sent if ev == "ended"]
    assert kw["actor"] is None
    other = _group(w, w.cy, "other", [w.dee])
    route(chat_router.start_group_call, other, chat_router.CallStart(kind="audio", device=tab("cyyy")), who=w.cy)
    other_call = _in_call_of(w, other)
    _age_places(w, other_call, w.cy, seconds=90)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    route(chat_router.join_group_call, _in_call(w), chat_router.CallDevice(device=tab("cyyy")), who=w.cy)
    sent.clear()
    with _db(w) as db:
        chat_router.remove_person(w.gid, w.cy, None, current_user=_me(db, w.ada), db=db)
    assert _in(w, _in_call(w)) == [str(w.ada)]
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, other_call).state == gc.ACTIVE
    assert _in(w, other_call) == [str(w.cy)]
    assert [ev for ev, _ids, _kw in sent if ev == "ended"] == []
    assert len(rows("chat_group_call_closed")) == 1 and rows("chat_group_call") == []


def test_the_record_of_a_call_the_server_ended_says_what_ended_it(team, monkeypatch):
    """The server's record of a call it ended says what ended it. ada left a call bob was in; bob was then removed from
    the group, and no request has taken him out yet. dee, with no place in the call, presses Leave: the call ends
    there because bob was taken out, not because everyone went silent. In a new call, ada's and cy's tabs both go
    silent before an administrator suspends cy: that call ends because everyone in it was silent, not because cy was
    taken out (her place had ended when it was last heard from). An account deleted while alone in a call takes its
    place with it: that call ends with it, taken out."""
    import inspect
    from _async_run import run_coroutine
    from test_host_accounts import _person as _account
    from app.api import chat_router
    from app.api import user_management_api as um
    w = team
    route, rows, _sent = _routes(w, monkeypatch)

    def outcomes():
        return [d["outcome"] for _u, _s, d in rows("chat_group_call_closed")]
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("adaa")), who=w.ada)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.bob)
        db.commit()
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("deee")), who=w.dee)
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ENDED
    assert outcomes() == ["taken out"]
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    second = _in_call(w)
    route(chat_router.join_group_call, second, chat_router.CallDevice(device=tab("cyyy")), who=w.cy)
    _age_places(w, second, seconds=90)
    admin = _account(w, "root", role=m.RoleEnum.ADMIN)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_active)(user_id=w.cy, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, second).state == gc.ENDED
    assert outcomes() == ["taken out", "everyone silent"]
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("dee1")), who=w.dee)
    third = _in_call(w)
    with w.engine.begin() as c:
        t = w.md.tables["chat_group_call_participants"]
        c.execute(t.delete().where(t.c.call_id == third))       # as an account's deletion takes its places with it
    with _db(w) as db:
        chat_router.group_calls_lost_standing(db, uuid.uuid4(), [(third, tab("dee1"))])
    assert outcomes() == ["taken out", "everyone silent", "taken out"]


def test_the_row_of_someone_no_longer_counting_whose_tab_had_gone_silent_says_so(team, monkeypatch):
    """bob is alone in a call; his tab went silent a minute ago, and then he was removed from the group (no request
    has looked at the call since). His tab comes back and says it is there: he is out of the call, and his row says
    his place went silent, as the call's own record does (everyone in it was silent), not that he was taken out. The
    same for cy, suspended by an administrator while her tab was silent, alone in the next call."""
    import inspect
    from fastapi import HTTPException
    from _async_run import run_coroutine
    from test_host_accounts import _person as _account
    from app.api import chat_router
    from app.api import user_management_api as um
    w = team
    route, rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("bobb")), who=w.bob)
    call_id = _in_call(w)
    _age_places(w, call_id, seconds=90)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.bob)
        db.commit()
    with pytest.raises(HTTPException) as e:
        route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("bobb")), who=w.bob)
    assert e.value.status_code == 404
    assert [(u, d["outcome"]) for u, _s, d in rows("chat_group_call_left")] == [("bob", "silent")]
    assert [d["outcome"] for _u, _s, d in rows("chat_group_call_closed")] == ["everyone silent"]
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("cyyy")), who=w.cy)
    _age_places(w, _in_call(w), seconds=90)
    admin = _account(w, "root", role=m.RoleEnum.ADMIN)
    with _db(w) as db:
        run_coroutine(inspect.unwrap(um.toggle_user_active)(user_id=w.cy, current_user=db.get(m.User, admin), db=db,
                                                            request=None))
    assert [(u, d["outcome"]) for u, _s, d in rows("chat_group_call_left")] == [("bob", "silent"), ("cy", "silent")]
    assert [d["outcome"] for _u, _s, d in rows("chat_group_call_closed")] == ["everyone silent", "everyone silent"]


def _in_call_of(w, conversation_id):
    """The id of the group call going on in a conversation."""
    with _db(w) as db:
        return db.query(m.ChatGroupCall).filter(m.ChatGroupCall.conversation_id == conversation_id,
                                                m.ChatGroupCall.state == gc.ACTIVE).one().id


@pytest.fixture
def channel(team, monkeypatch):
    """A room by ada with bob (a manager and overseer: in every channel by his role) and cy, and its private channel
    ``w.cid`` with cy added; ada, bob and cy in its group call ``w.call``. The room's routes as the group-call ones."""
    from app.api import rooms_router
    from app.core import room_settings as rs
    from app.core import rooms as R
    from app.core.config import settings
    w = team
    real = rs.value
    monkeypatch.setattr(rs, "value", lambda key: {rs.ENABLED: True, rs.CREATORS: rs.CREATORS_PEOPLE}.get(key)
                        if key in (rs.ENABLED, rs.CREATORS) else real(key))
    for name in ("plan_max_rooms", "plan_max_guests_per_room", "plan_max_guests_total"):
        monkeypatch.setattr(settings, name, -1)
    monkeypatch.setattr(rooms_router, "_charge", lambda user, limits: None)
    with _db(w) as db:
        w.rid = R.create(db, _me(db, w.ada), "Deal room").id
    with _db(w) as db:
        R.add_member(db, _me(db, w.ada), w.rid, w.bob, role=R.MANAGER)
    with _db(w) as db:
        R.set_role(db, _me(db, w.ada), w.rid, w.bob, role=R.MANAGER, overseer=True)
    with _db(w) as db:
        R.add_member(db, _me(db, w.ada), w.rid, w.cy)
    with _db(w) as db:
        w.cid = R.create_channel(db, _me(db, w.ada), w.rid, "Due diligence", people=[w.cy]).id
    w.call, _, _ = _start(w, w.ada, w.cid)
    _join(w, w.bob, w.call)
    _join(w, w.cy, w.call)
    return w


def test_a_role_change_that_closes_a_channel_takes_its_person_out_of_its_call_at_once(channel, monkeypatch):
    """bob is in the channel by his role (an overseer). ada makes him a plain member: he is no longer in the channel,
    and his place in its call ends in the same request (the others' pages drop him now); the call goes on."""
    from app.api import rooms_router
    w = channel
    route, rows, sent = _routes(w, monkeypatch)
    route(rooms_router.change_member, str(w.rid), str(w.bob), rooms_router.MemberChange(role="member"), who=w.ada)
    assert _in(w, w.call) == sorted(str(u) for u in (w.ada, w.cy))
    assert [(u, d["outcome"]) for u, _s, d in rows("chat_group_call_left")] == [("bob", "taken out")]
    assert [kw["device"] for ev, _ids, kw in sent if ev == "left" and kw.get("device")] == [tab(str(w.bob)[:4])]


def test_someone_taken_out_of_a_channel_or_leaving_it_is_out_of_its_call_at_once(channel, monkeypatch):
    """ada takes cy out of the channel: cy's place in its call ends in that request. Then the call is still on for ada
    and bob."""
    from app.api import rooms_router
    w = channel
    route, rows, sent = _routes(w, monkeypatch)
    route(rooms_router.remove_from_channel, str(w.rid), str(w.cid), str(w.cy), who=w.ada)
    assert _in(w, w.call) == sorted(str(u) for u in (w.ada, w.bob))
    assert [(u, d["outcome"]) for u, _s, d in rows("chat_group_call_left")] == [("cy", "taken out")]
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, w.call).state == gc.ACTIVE


def test_a_channel_deleted_during_a_call_ends_the_call_for_everyone_in_it_at_once(channel, monkeypatch):
    """ada deletes the channel while its call goes on: the call goes with it, each of the people it had is told it
    ended (their pages close it now), and the record says the server ended it because the channel was deleted."""
    from app.api import rooms_router
    w = channel
    route, rows, sent = _routes(w, monkeypatch)
    route(rooms_router.delete_channel, str(w.rid), str(w.cid), who=w.ada)
    [(ids, kw)] = [(ids, kw) for ev, ids, kw in sent if ev == "ended"]
    assert ids == {str(w.ada), str(w.bob), str(w.cy)} and kw.get("count") == 0
    [(user, _status, details)] = rows("chat_group_call_closed")
    assert user is None and details["outcome"] == "channel deleted"
    assert sorted(u for u, _s, _d in rows("chat_group_call_left")) == ["ada", "bob", "cy"]
    assert rows("chat_group_call") == []


def test_leaving_a_call_is_counted_against_a_generous_limit(team, monkeypatch):
    """Each leave takes the conversation's lock, as a message does: it is counted, against the same limit as a tab
    saying it is there. Refused (too many), it changes nothing."""
    from fastapi import HTTPException
    from app.api import chat_router
    w = team
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    charged = []

    def charge(user, limits, **kw):
        charged.append((str(user.id), limits))
        raise HTTPException(status_code=429, detail="Too many requests; please slow down.")
    monkeypatch.setattr(chat_router, "_charge", charge)
    with pytest.raises(HTTPException) as e:
        route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    assert e.value.status_code == 429 and charged == [(str(w.bob), calls.ALIVE_LIMIT)]
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob))


def test_leaving_a_call_goes_through_while_the_limits_cannot_be_counted(team, monkeypatch):
    """The store that keeps the request counts is away. bob presses Leave: it goes through and frees his place at once
    (a leave only frees things; refused, his place would stay until it went silent). ada's tab saying it is there is
    still refused while the counts cannot be kept, as every other request of the chat is."""
    from fastapi import HTTPException
    from app.api import chat_router
    from app.core import rate_limiter as rl
    w = team
    charge = chat_router._charge
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    monkeypatch.setattr(chat_router, "_charge", charge)

    def away(*a, **kw):
        if kw.get("fail_open", True):
            return True, 0, 0
        raise rl.RateLimiterUnavailable("away")
    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", away)
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    assert _in(w, call_id) == [str(w.ada)]
    with pytest.raises(HTTPException) as e:
        route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa")), who=w.ada)
    assert e.value.status_code == 503 and _in(w, call_id) == [str(w.ada)]


def test_beginning_to_show_a_screen_is_counted_as_a_join_is_and_stopping_as_a_word_that_the_tab_is_there(
        team, monkeypatch):
    """A begin is counted as the tab's word that it is there (which carries it), and against the same few a minute as
    a start or a join; a stop only as the word, counted as every word is. A begin refused by its limit is said in the
    answer: the word itself goes through, and nothing is begun."""
    from fastapi import HTTPException
    from app.api import chat_router
    from app.core import calls
    w = team
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    counted = []
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits, **kw: counted.append((limits, kw)) or True)
    for screen in ("begin", "stop", None):
        route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa"), screen=screen),
              who=w.ada)
    route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa"), sharing=False), who=w.ada)
    assert counted == [(calls.ALIVE_LIMIT, {}), (calls.CALL_LIMIT, {}), (calls.ALIVE_LIMIT, {}),
                       (calls.ALIVE_LIMIT, {}), (calls.ALIVE_LIMIT, {})]

    def limited(user, limits, **kw):
        if limits == calls.CALL_LIMIT:
            raise HTTPException(status_code=429, detail="Too many requests; please slow down.")
        return True
    monkeypatch.setattr(chat_router, "_charge", limited)
    out = route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa"), screen="begin"),
                who=w.ada)
    assert out["screen_refused"] == {"why": "limit", "detail": "Too many requests; please slow down."}
    assert not _shown(w, call_id)


def test_while_the_limits_cannot_be_counted_every_word_is_refused_alike_and_a_stop_is_kept_with_the_next(
        team, monkeypatch):
    """The store that keeps the request counts is away. ada, showing her screen, stops: her tab's words say so (an older
    page's Stop too), and each is refused as any word then is (503), before anything is read, so nothing on its way or
    in the server's work tells it from another; her turn is still noted. bob's begin is refused alike, so nobody can
    take the turn meanwhile. The store back, her tab's next word lets it go, and bob may begin."""
    from fastapi import HTTPException
    from app.api import chat_router
    from app.core import rate_limiter as rl
    w = team
    charge = chat_router._charge
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa"), screen="begin"), who=w.ada)
    assert _sharing(w, w.bob, call_id) == str(w.ada)
    monkeypatch.setattr(chat_router, "_charge", charge)

    def away(*a, **kw):
        if kw.get("fail_open", True):
            return True, 0, 0
        raise rl.RateLimiterUnavailable("away")
    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", away)
    read = []
    alive = gc.alive
    monkeypatch.setattr(gc, "alive", lambda *a, **kw: read.append(kw) or alive(*a, **kw))
    answers = []
    for body in (chat_router.GroupAlive(device=tab("adaa")), chat_router.GroupAlive(device=tab("adaa"), sharing=False),
                 chat_router.GroupAlive(device=tab("adaa"), screen="stop")):
        with pytest.raises(HTTPException) as e:
            route(chat_router.group_call_alive, call_id, body, who=w.ada)
        answers.append((e.value.status_code, e.value.detail, e.value.headers))
    assert answers == [(503, chat_router.UNAVAILABLE, None)] * 3
    assert read == [] and _shown(w, call_id, w.ada)
    with pytest.raises(HTTPException) as e:
        route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("bobb"), screen="begin"),
              who=w.bob)
    assert (e.value.status_code, e.value.detail) == (503, chat_router.UNAVAILABLE) and not _shown(w, call_id, w.bob)

    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 0, 0))
    route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("adaa"), sharing=False), who=w.ada)
    assert not _shown(w, call_id)
    out = route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("bobb"), screen="begin"),
                who=w.bob)
    assert out["screen_refused"] is None and _sharing(w, w.ada, call_id) == str(w.bob)


def _failing(exc):
    def fail(*a, **kw):
        raise exc
    return fail


def _lock_wait():
    from sqlalchemy.exc import OperationalError

    class Ran(Exception):
        pgcode = "55P03"
    return OperationalError("SELECT 1", {}, Ran())


def test_a_word_that_fails_is_answered_alike_whatever_it_carries_and_names_no_step_of_a_begin(team, monkeypatch):
    """A database error inside a begin, or inside a plain word, is raised in its place by the route, from one line,
    with nothing chained: the server's log of it (its class and where it was raised) is the same for both and names no
    step of a begin. A statement whose lock wait ran out is let through as it is, in both, to be answered busy (503,
    naming the route only), as any request's is. Nothing either did is kept."""
    from sqlalchemy.exc import IntegrityError
    from app.api import chat_router
    from app.core.safe_log import exception_outline
    w = team
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    begin = chat_router.GroupAlive(device=tab("adaa"), screen="begin")
    plain = chat_router.GroupAlive(device=tab("adaa"))

    def failed(body, where, exc):
        with monkeypatch.context() as m:
            m.setattr(*where, _failing(exc))
            with pytest.raises(Exception) as e:
                route(chat_router.group_call_alive, call_id, body, who=w.ada)
        return e.value

    for exc in (IntegrityError("INSERT", {}, Exception("duplicate")), RuntimeError("broken")):
        in_begin = failed(begin, (gc, "_begin", exc), exc)
        in_word = failed(plain, (gc, "_sweep_why", exc), exc)
        for got in (in_begin, in_word):
            assert type(got) is chat_router.GroupCallWordFailed
            assert got.__cause__ is None and got.__suppress_context__
        outline = exception_outline(in_begin)
        assert outline == exception_outline(in_word)
        assert "_begin" not in outline and "group_calls.py" not in outline and "screen" not in outline.lower()
    for where, body in (((gc, "_begin"), begin), ((gc, "_sweep_why"), plain)):
        exc = _lock_wait()
        assert failed(body, where, exc) is exc
    assert not _shown(w, call_id)


def test_a_leave_while_the_limits_cannot_be_counted_ends_only_that_place(team, monkeypatch):
    """The store that keeps the request counts has been away for a minute: every tab's word that it is there was
    refused meanwhile, so all three places look silent. bob closes his tab. His leave still goes through, but it ends
    only his place: ada and cy are still in, and the call goes on (swept, their places would have ended it)."""
    from app.api import chat_router
    from app.core import rate_limiter as rl
    w = team
    charge = chat_router._charge
    route, _rows, _sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    for who in (w.bob, w.cy):
        route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab(str(who)[:4])), who=who)
    _age_places(w, call_id, seconds=90)
    monkeypatch.setattr(chat_router, "_charge", charge)

    def away(*a, **kw):
        if kw.get("fail_open", True):
            return True, 0, 0
        raise rl.RateLimiterUnavailable("away")
    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", away)
    route(chat_router.leave_group_call, call_id, chat_router.CallDevice(device=tab(str(w.bob)[:4])), who=w.bob)
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.cy))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ACTIVE


def test_a_join_refused_because_the_room_was_closed_says_so_in_the_audit_log(channel, monkeypatch):
    """cy left the channel's call; then ada closes the room. cy's join is refused, and its row says why: the room is
    closed (not a bad request)."""
    from fastapi import HTTPException
    from app.api import chat_router
    from app.core import rooms as R
    w = channel
    route, rows, _sent = _routes(w, monkeypatch)
    route(chat_router.leave_group_call, w.call, chat_router.CallDevice(device=tab(str(w.cy)[:4])), who=w.cy)
    with _db(w) as db:
        R.close(db, _me(db, w.ada), w.rid)
        db.commit()
    with pytest.raises(HTTPException) as e:
        route(chat_router.join_group_call, w.call, chat_router.CallDevice(device=tab(str(w.cy)[:4])), who=w.cy)
    assert e.value.status_code == 409
    assert [(u, d["reason"]) for u, _s, d in rows("chat_group_call_refused")] == [("cy", "room closed")]


def test_someone_no_longer_in_the_conversation_looking_at_a_call_changes_nothing(team, monkeypatch):
    """cy was removed from the group and holds no place in its call. Her request about the call is refused as if it
    did not exist, before anything is locked or swept: the silent places stay for the people of the call to sweep,
    and no row names her."""
    from fastapi import HTTPException
    from app.api import chat_router
    w = team
    route, rows, sent = _routes(w, monkeypatch)
    route(chat_router.start_group_call, w.gid, chat_router.CallStart(kind="audio", device=tab("adaa")), who=w.ada)
    call_id = _in_call(w)
    route(chat_router.join_group_call, call_id, chat_router.CallDevice(device=tab("bobb")), who=w.bob)
    with _db(w) as db:
        chat.remove_member(db, _me(db, w.ada), w.gid, w.cy)
        db.commit()
    _age_places(w, call_id, seconds=90)
    sent.clear()
    with pytest.raises(HTTPException) as e:
        route(chat_router.group_call_alive, call_id, chat_router.GroupAlive(device=tab("cyyy")), who=w.cy)
    assert e.value.status_code == 404
    assert _in(w, call_id) == sorted(str(u) for u in (w.ada, w.bob))
    with _db(w) as db:
        assert db.get(m.ChatGroupCall, call_id).state == gc.ACTIVE
    assert rows("chat_group_call_left") == [] and rows("chat_group_call") == [] and sent == []
