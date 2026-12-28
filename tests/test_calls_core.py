"""Calls, offline on a real database (app/core/calls.py), and the call relay's setup (dockvault.py).

  * who may call: turned off, a temporary credential, video while video is off, a group, someone out of reach, a
    browser tab name that is not one;
  * one call at a time: a second call in the same conversation, the caller already in a call or calling, and a
    callee in another call or calling (answered at once as busy); being rung is not being in a call (nobody can
    keep a person busy by ringing them), and a call declined holds the caller's next call a moment;
  * the call's life: answer (only the person rung, once), decline, cancel, hang up from the tab in the call only,
    a call failed to start, a call nobody answered (missed), a call one browser left (either side silent), each
    written once as a line in the conversation that both people read, with its length; a call found over by a
    page's catch-up or by the next call is ended there and handed back to be told and audited;
  * a non-party is answered as if the call did not exist, for every step;
  * setup messages: only while the call goes on, only from the tab in it, to the other side's tab, rebuilt from
    the fields WebRTC writes and bounded;
  * the socket forwards a call frame to its own account only, rebuilt from its known fields;
  * the relay's credentials (the TURN REST scheme), the page's configuration, and "hide network addresses" only
    with a relay;
  * the retention job deletes ended calls older than the chat's window, never a live one;
  * the relay's lines in .env.example, the setup tool, and the compose file it adds while CALL_RELAY=on.

The routes and two real browsers are exercised by tests/test_api_calls.py and tests/test_ui_calls.py.
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import re
import secrets
import shutil
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _call_keyed import V1, key_of, keyed  # noqa: E402
from test_chat_core import _db, _direct, _group, _me, _page, _rows, _say, _status, room  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.core import call_keys, calls  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import socket_frames  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
TAB_A = "tabAAAAAAAAAAAAA"
TAB_A2 = "tabA2AAAAAAAAAAA"
TAB_B = "tabBBBBBBBBBBBBB"
TAB_B2 = "tabB2BBBBBBBBBBB"
SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"


def _start(w, who, cid, kind="audio", device=TAB_A):
    with _db(w) as db:
        rung = calls.start(db, _me(db, who), cid, kind, device, V1)
        out = rung.call.id, rung.call.state, rung.call.outcome
        db.commit()                                     # the route commits; the core leaves it to the route
        return out


def _answer(db, me, call_id, device):
    return calls.answer(db, me, call_id, device, V1, key_of(device))


def _signal(db, me, call_id, device, data):
    """``data`` as a page of this release sends it: an offer and an answer go with their halves of the keys."""
    return calls.signal(db, me, call_id, device, keyed(data, device))


def _do(w, fn, who, call_id, *a, **kw):
    with _db(w) as db:
        out = fn(db, _me(db, who), call_id, *a, **kw)
        call = out.call if isinstance(out, (calls.Change, calls.Signal)) else out
        got = out, call.state, call.outcome
        db.commit()
        return got


def _row(w, call_id):
    with _db(w) as db:
        c = db.get(m.ChatCall, call_id)
        return {"state": c.state, "outcome": c.outcome, "caller_device": c.caller_device,
                "callee_device": c.callee_device, "answered_at": c.answered_at, "ended_at": c.ended_at}


def _age(w, call_id, **values):
    with w.engine.begin() as c:
        t = w.md.tables["chat_calls"]
        c.execute(t.update().where(t.c.id == call_id).values(**values))


def _call_lines(w, who, cid):
    return [x["system"]["call"] for x in _page(w, who, cid)["messages"]
            if x["kind"] == "system" and x["system"] and x["system"]["event"] == "call"]


def test_calls_are_experimental_and_off_until_an_administrator_turns_them_on():
    from app.core import settings_registry as reg
    reg.all_specs()
    spec = reg.spec_for(cs.CALLS)
    assert spec.default is False and spec.label == "Calls (experimental)" and spec.page == cs.PAGE
    assert "Experimental, so off until an administrator turns it on." in spec.help
    assert spec.step_up == cs.STEP_UP


@pytest.fixture
def phone(room):
    w = room
    w.set(CALLS=True, CALL_VIDEO=True, CALL_SCREEN=True, CALL_RELAY_ONLY=False)
    w.cid, _ = _direct(w, w.ada, w.bob)
    return w


# --------------------------------------------------------------------------- who may call

def test_calls_refuse_when_off_a_temporary_credential_and_video_when_video_is_off(phone):
    w = phone
    with _db(w) as db:
        assert calls.refusal(_me(db, w.ada)) is None
        assert calls.refusal(_me(db, w.ada, temp=True))                  # a temporary credential
    w.set(CALLS=False)
    with _db(w) as db:
        assert calls.refusal(_me(db, w.ada)) == calls.CALLS_OFF
        assert calls.config(_me(db, w.ada))["available"] is False
        assert calls.config(_me(db, w.ada))["ice_servers"] == []
    assert _status(_start, w, w.ada, w.cid)[0] == 403
    w.set(CALLS=True, CALL_VIDEO=False)
    assert _status(_start, w, w.ada, w.cid, "video")[0] == 403
    assert _start(w, w.ada, w.cid, "audio")[1] == calls.RINGING


def test_a_call_needs_a_direct_conversation_a_reachable_person_and_a_tab_name(phone):
    w = phone
    gid = _group(w, w.ada, "team", [w.bob, w.cy])
    assert _status(_start, w, w.ada, gid)[0] == 400                      # groups: not yet
    assert _status(_start, w, w.ada, w.cid, "fax")[0] == 400
    for device in ("short", "x" * 33, "has space here!", "", None, "tab/../../etc"):
        assert _status(_start, w, w.ada, w.cid, "audio", device)[0] == 400
    assert _status(_start, w, w.cy, w.cid)[0] == 404                     # not a member: no such conversation
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.bob).values(is_active=False))
    assert _status(_start, w, w.ada, w.cid)[0] == 403                    # out of reach


# --------------------------------------------------------------------------- one call at a time

def test_one_call_per_conversation_and_per_person_and_a_busy_callee(phone):
    w = phone
    call_id, state, _ = _start(w, w.ada, w.cid)
    assert state == calls.RINGING
    assert _status(_start, w, w.bob, w.cid)[0] == 409                    # one already rings here
    other, _ = _direct(w, w.ada, w.cy)
    assert _status(_start, w, w.ada, other)[0] == 409                    # the caller is calling someone
    # bob, being rung by ada, is not busy: cy's call rings too.
    cyb, _ = _direct(w, w.cy, w.bob)
    rings, state, _ = _start(w, w.cy, cyb)
    assert state == calls.RINGING
    _do(w, calls.end, w.cy, rings, None)
    # dee calls ada, who is calling bob: busy, ended at once, written as a line.
    dea, _ = _direct(w, w.dee, w.ada)
    busy_id, state, outcome = _start(w, w.dee, dea)
    assert (state, outcome) == (calls.ENDED, calls.BUSY)
    assert _call_lines(w, w.ada, dea) == [{"id": str(busy_id), "kind": "audio", "outcome": "busy", "seconds": 0}]
    # bob answers ada: now cy's call to bob is busy, and ada cannot call anyone else.
    _do(w, _answer, w.bob, call_id, TAB_B)
    assert _start(w, w.cy, cyb)[2] == calls.BUSY
    assert _status(_start, w, w.ada, other)[0] == 409
    # Once ada's call ends, bob can be called again.
    _do(w, calls.end, w.ada, call_id, TAB_A)
    assert _start(w, w.cy, cyb)[1] == calls.RINGING


def test_a_person_being_rung_can_still_call_someone(phone):
    w = phone
    _start(w, w.ada, w.cid)                                              # ada rings bob
    bc, _ = _direct(w, w.bob, w.cy)
    assert _start(w, w.bob, bc, device=TAB_B)[1] == calls.RINGING        # bob calls cy all the same


def test_a_declined_call_holds_the_callers_next_call_a_moment(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _do(w, calls.decline, w.bob, call_id)
    status, detail = _status(_start, w, w.ada, w.cid)
    assert status == 429 and "declined" in detail
    back, state, _ = _start(w, w.bob, w.cid, device=TAB_B)
    assert state == calls.RINGING                                        # bob may call back at once
    _do(w, calls.end, w.bob, back, TAB_B)
    _age(w, call_id, ended_at=datetime.utcnow() - timedelta(seconds=calls.DECLINE_PAUSE_SECONDS + 1))
    assert _start(w, w.ada, w.cid)[1] == calls.RINGING


def test_an_expired_ringing_call_does_not_block_a_new_one(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _age(w, call_id, created_at=datetime.utcnow() - timedelta(seconds=calls.RING_SECONDS + 5))
    with _db(w) as db:
        rung = calls.start(db, _me(db, w.bob), w.cid, "audio", TAB_B, V1)
        assert rung.call.state == calls.RINGING and rung.call.id != call_id
        assert [c.id for c in rung.ended] == [call_id]                  # handed back, to be told and audited
        db.commit()
    assert _row(w, call_id)["outcome"] == calls.MISSED
    assert [x["outcome"] for x in _call_lines(w, w.bob, w.cid)] == ["missed"]


# --------------------------------------------------------------------------- the call's life

def test_the_pages_of_these_tests_say_what_a_page_of_this_release_says():
    offer = keyed({"type": "offer", "sdp": SDP}, TAB_A)
    assert call_keys.page_version(V1) == call_keys.VERSION
    assert call_keys.clean_key(key_of(TAB_A)) == offer["key"] != key_of(TAB_B)
    assert call_keys.halves({"type": "offer"}, offer)["half"] == offer["half"]


@pytest.mark.parametrize("kind", ["two", "group"])
def test_a_call_begun_before_the_update_goes_on_and_nobody_new_takes_part_in_it(phone, kind):
    """Its pages are from before calls had keys of their own and are not asked for any: they are heard, their setup
    messages pass as they are, and they hang up. A new call of such a page is refused with what to do."""
    from app.core import group_calls as gc
    w = phone
    w.set(GROUP_CALLS=True)
    offer = {"type": "offer", "sdp": SDP}
    if kind == "two":
        call_id, _, _ = _start(w, w.ada, w.cid)
        _do(w, _answer, w.bob, call_id, TAB_B)
        _age(w, call_id, media=None, callee_key=None)
        assert _do(w, calls.alive, w.ada, call_id, TAB_A)[1] == calls.ACTIVE
        assert _do(w, calls.signal, w.ada, call_id, TAB_A, offer)[0].data == offer
        assert _do(w, calls.signal, w.bob, call_id, TAB_B, {"type": "restart"})[0].data == {"type": "restart"}
        assert _do(w, calls.end, w.bob, call_id, TAB_B)[2] == calls.ANSWERED
        status, said = _status(_do, w, calls.start, w.ada, w.cid, "audio", TAB_A)
    else:
        gid = _group(w, w.ada, "Four", [w.bob, w.cy])
        with _db(w) as db:
            call_id = gc.start(db, _me(db, w.ada), gid, "audio", TAB_A, V1, key_of(TAB_A)).call.id
            gc.join(db, _me(db, w.bob), call_id, TAB_B, V1, key_of(TAB_B))
            db.commit()
        with w.engine.begin() as c:
            c.execute(w.md.tables["chat_group_calls"].update().values(media=None))
            c.execute(w.md.tables["chat_group_call_participants"].update().values(key=None, key_name=None))
        with _db(w) as db:
            assert gc.alive(db, _me(db, w.ada), call_id, TAB_A).call.state == gc.ACTIVE
            assert gc.signal(db, _me(db, w.ada), call_id, TAB_A, w.bob, TAB_B, offer).data == offer
            assert _status(gc.join, db, _me(db, w.cy), call_id, TAB_B2, V1, key_of(TAB_B2)) == (409, call_keys.OLD_CALL)
            status, said = _status(gc.join, db, _me(db, w.cy), call_id, TAB_B2)
    assert (status, said) == (409, call_keys.OLD_PAGE) and "reload" in said.lower()


def test_answer_once_in_one_tab_then_hang_up_from_that_tab_only(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid, "video")
    assert _status(_do, w, _answer, w.ada, call_id, TAB_A)[0] == 403        # the caller cannot answer
    assert _status(_do, w, _answer, w.cy, call_id, TAB_B)[0] == 404         # nor anyone else
    _, state, _ = _do(w, _answer, w.bob, call_id, TAB_B)
    assert state == calls.ACTIVE and _row(w, call_id)["callee_device"] == TAB_B
    assert _status(_do, w, _answer, w.bob, call_id, TAB_B2)[0] == 409       # answered elsewhere
    assert _status(_do, w, calls.end, w.bob, call_id, TAB_B2)[0] == 409          # not the tab in the call
    assert _status(_do, w, calls.end, w.cy, call_id, TAB_B)[0] == 404
    _age(w, call_id, answered_at=datetime.utcnow() - timedelta(seconds=754))
    change, state, outcome = _do(w, calls.end, w.bob, call_id, TAB_B)
    assert change.ended_now and (state, outcome) == (calls.ENDED, calls.ANSWERED)
    again, _, _ = _do(w, calls.end, w.ada, call_id, TAB_A)
    assert again.ended_now is False                                              # told and audited once
    lines = _call_lines(w, w.ada, w.cid)
    assert len(lines) == 1 and lines[0]["outcome"] == "answered" and lines[0]["kind"] == "video"
    assert 750 <= lines[0]["seconds"] <= 760
    assert _call_lines(w, w.bob, w.cid) == lines                                 # both read the same line
    page = _page(w, w.bob, w.cid)["messages"][-1]
    assert page["system"]["actor"] == str(w.ada) and page["system"]["actor_name"] == "ada"


@pytest.mark.parametrize("who, failed, outcome", [("caller", False, calls.CANCELLED), ("caller", True, calls.FAILED),
                                                  ("callee", False, calls.DECLINED)])
def test_hanging_up_before_an_answer(phone, who, failed, outcome):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    person, tab = (w.ada, TAB_A) if who == "caller" else (w.bob, None)
    change, state, got = _do(w, calls.end, person, call_id, tab, failed=failed)
    assert change.ended_now and (state, got) == (calls.ENDED, outcome)
    assert [x["outcome"] for x in _call_lines(w, w.bob, w.cid)] == [outcome]


def test_decline_is_the_callees_and_ends_a_ringing_call_once(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    assert _status(_do, w, calls.decline, w.ada, call_id)[0] == 403
    assert _status(_do, w, calls.decline, w.cy, call_id)[0] == 404
    change, state, outcome = _do(w, calls.decline, w.bob, call_id)
    assert change.ended_now and (state, outcome) == (calls.ENDED, calls.DECLINED)
    assert _do(w, calls.decline, w.bob, call_id)[0].ended_now is False
    # Calls turned off while it rang: the person rung can still decline and either can still hang up.
    _age(w, call_id, ended_at=datetime.utcnow() - timedelta(seconds=calls.DECLINE_PAUSE_SECONDS + 1))
    call2, _, _ = _start(w, w.ada, w.cid)
    w.set(CALLS=False)
    assert _do(w, calls.decline, w.bob, call2)[0].ended_now


def test_nobody_answering_is_a_missed_call_and_silent_browsers_end_the_call(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _age(w, call_id, created_at=datetime.utcnow() - timedelta(seconds=calls.RING_SECONDS + 1))
    assert _status(_do, w, _answer, w.bob, call_id, TAB_B)[0] == 409
    with _db(w) as db:
        db.query(m.ChatCall).all()                       # loaded before the catch-up, as a session might have
        live, ended = calls.live_for(db, _me(db, w.bob))
        assert live == [] and [c.id for c in ended] == [call_id]
        db.commit()
    with _db(w) as db:
        assert calls.live_for(db, _me(db, w.bob)) == ([], [])          # ended once
    assert _row(w, call_id)["outcome"] == calls.MISSED
    assert [x["outcome"] for x in _call_lines(w, w.bob, w.cid)] == ["missed"]
    # An answered call whose browsers said nothing for STALE_SECONDS has ended.
    call2, _, _ = _start(w, w.ada, w.cid)
    _do(w, _answer, w.bob, call2, TAB_B)
    change, state, _ = _do(w, calls.alive, w.ada, call2, TAB_A)
    assert not change.ended_now and state == calls.ACTIVE
    stale = datetime.utcnow() - timedelta(seconds=calls.STALE_SECONDS + 1)
    _age(w, call2, caller_seen_at=stale, callee_seen_at=stale)
    change, state, outcome = _do(w, calls.alive, w.bob, call2, TAB_B)
    assert change.ended_now and (state, outcome) == (calls.ENDED, calls.ANSWERED)


def _seen(w, call_id):
    with _db(w) as db:
        c = db.get(m.ChatCall, call_id)
        return c.caller_seen_at, c.callee_seen_at


def _new(w, who):
    with _db(w) as db:
        (listed,) = [c for c in chat.list_for(db, _me(db, who)) if c["id"] == str(w.cid)]
        assert chat.unread_total(db, _me(db, who)) == (0 if listed["muted"] else listed["unread"])
        return listed["unread"], listed["missed_calls"]


def _read(w, who):
    with _db(w) as db:
        chat.mark_read(db, _me(db, who), w.cid, 10 ** 9)
        db.commit()


def _marks(w):
    return [r["client_id"] for r in _rows(w, "chat_messages", kind="system") if r["client_id"]]


def test_a_missed_call_counts_as_unread_for_the_person_rung_until_the_chat_is_read(phone):
    """Unanswered, hung up before an answer, or busy: one each, beside the messages; never for the caller; muted, it is
    in no sum. Mutations: the caller counted; an outcome left out: caught."""
    w = phone
    _say(w, w.ada, w.cid, "hello")
    assert _new(w, w.bob) == (1, 0)
    for n, outcome in enumerate((calls.MISSED, calls.CANCELLED), 1):
        call_id, _, _ = _start(w, w.ada, w.cid)
        if outcome == calls.MISSED:
            with _db(w) as db:
                assert calls.end_unanswered(db, call_id, datetime.utcnow() + timedelta(seconds=calls.RING_SECONDS + 1))
                db.commit()
        else:
            _do(w, calls.end, w.ada, call_id, TAB_A)
        assert _row(w, call_id)["outcome"] == outcome and _new(w, w.bob) == (1 + n, n)
    other, _ = _direct(w, w.bob, w.cy)
    _start(w, w.bob, other, device=TAB_B)
    assert _start(w, w.ada, w.cid)[2] == calls.BUSY and _new(w, w.bob) == (4, 3)
    assert _new(w, w.ada) == (0, 0)
    with _db(w) as db:
        chat.set_muted(db, _me(db, w.bob), w.cid, True)
        db.commit()
    assert _new(w, w.bob) == (4, 3)
    _read(w, w.bob)
    assert _new(w, w.bob) == (0, 0)


@pytest.mark.parametrize("how", ["answered", "declined", "failed"])
def test_a_call_answered_declined_or_never_begun_is_not_a_missed_one(phone, how):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    if how == "answered":
        _do(w, _answer, w.bob, call_id, TAB_B)
        _do(w, calls.end, w.ada, call_id, TAB_A)
    elif how == "declined":
        _do(w, calls.decline, w.bob, call_id)
    else:
        _do(w, calls.end, w.ada, call_id, TAB_A, failed=True)
    assert _row(w, call_id)["outcome"] == how and len(_call_lines(w, w.bob, w.cid)) == 1
    assert _new(w, w.bob) == _new(w, w.ada) == (0, 0) and _marks(w) == []


def test_a_missed_calls_line_has_its_call_for_a_name_and_no_other_line_has_one(phone):
    """What chat_messages.client_id holds of a line the vault writes: "missed:" and the call's id, on a missed call's
    line only. The count goes by it, so nothing else may be kept there; a line of an earlier release has none and is
    never counted; no sender can give a message such a name; and nobody is told it."""
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _do(w, calls.end, w.ada, call_id, TAB_A)
    assert _marks(w) == [f"missed:{call_id.hex}"] == [chat.MISSED_CALL + call_id.hex]
    assert not chat.CLIENT_ID.fullmatch(chat.MISSED_CALL + call_id.hex)
    for who in (w.ada, w.bob):
        assert [x["client_id"] for x in _page(w, who, w.cid)["messages"]] == [None]
    with w.engine.begin() as c:                          # the same line as an earlier release wrote it
        t = w.md.tables["chat_messages"]
        c.execute(t.update().where(t.c.kind == "system").values(client_id=None))
    assert _new(w, w.bob) == (0, 0) and [x["outcome"] for x in _call_lines(w, w.bob, w.cid)] == ["cancelled"]


def test_alive_from_the_tab_in_the_call_keeps_it_going_and_one_side_alone_does_not(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _do(w, _answer, w.bob, call_id, TAB_B)
    old = datetime.utcnow() - timedelta(seconds=calls.STALE_SECONDS - 5)
    _age(w, call_id, caller_seen_at=old, callee_seen_at=old)
    _do(w, calls.alive, w.ada, call_id, TAB_A2)          # another tab of ada's: not counted
    _do(w, calls.alive, w.bob, call_id, TAB_B2)          # nor of bob's
    assert _seen(w, call_id) == (old, old)
    _do(w, calls.alive, w.ada, call_id, TAB_A)
    _do(w, calls.alive, w.bob, call_id, TAB_B)
    assert all(t > old for t in _seen(w, call_id))
    with _db(w) as db:
        live, ended = calls.live_for(db, _me(db, w.bob))
        assert [c.id for c in live] == [call_id] and ended == []
        assert calls.call_dict(live[0], w.bob)["you"] == "callee"
    assert _status(_do, w, calls.alive, w.cy, call_id, TAB_A)[0] == 404
    # bob's page went away: ada saying she is there does not keep the call going.
    _age(w, call_id, callee_seen_at=datetime.utcnow() - timedelta(seconds=calls.STALE_SECONDS + 1))
    assert _status(_do, w, _signal, w.ada, call_id, TAB_A, {"type": "offer", "sdp": "v=0\r\n"})[0] == 409
    change, state, outcome = _do(w, calls.alive, w.ada, call_id, TAB_A)
    assert change.ended_now and (state, outcome) == (calls.ENDED, calls.ANSWERED)


# --------------------------------------------------------------------------- setup messages

def test_setup_messages_pass_only_while_the_call_goes_on_between_its_two_tabs(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    offer = {"type": "offer", "sdp": SDP}
    assert _status(_do, w, _signal, w.ada, call_id, TAB_A, offer)[0] == 409       # not answered yet
    _do(w, _answer, w.bob, call_id, TAB_B)
    sent, _, _ = _do(w, _signal, w.ada, call_id, TAB_A, offer)
    assert (sent.to_user, sent.to_device, sent.data) == (w.bob, TAB_B, keyed(offer, TAB_A))
    sent, _, _ = _do(w, _signal, w.bob, call_id, TAB_B, {"type": "answer", "sdp": SDP})
    assert (sent.to_user, sent.to_device) == (w.ada, TAB_A)
    # Each side sends its own part: offers are the caller's, answers and requests for a new offer the other's.
    for who, tab, kind in ((w.bob, TAB_B, "offer"), (w.ada, TAB_A, "answer")):
        assert _status(_do, w, _signal, who, call_id, tab, {"type": kind, "sdp": SDP}) == (
            409, "This call setup message is for the other side to send.")
    sent, _, _ = _do(w, _signal, w.bob, call_id, TAB_B, {"type": "restart"})
    assert (sent.to_user, sent.data["type"]) == (w.ada, "restart")
    assert _status(_do, w, _signal, w.ada, call_id, TAB_A2, offer)[0] == 409     # another tab
    assert _status(_do, w, _signal, w.cy, call_id, TAB_A, offer)[0] == 404
    _do(w, calls.end, w.ada, call_id, TAB_A)
    assert _status(_do, w, _signal, w.ada, call_id, TAB_A, offer)[0] == 409       # ended


def test_setup_messages_are_rebuilt_from_webrtcs_fields_and_bounded():
    clean = calls.clean_signal
    assert clean({"type": "offer", "sdp": SDP, "extra": "<script>"}) == {"type": "offer", "sdp": SDP}
    cand = {"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 54321 typ host", "sdpMid": "0",
            "sdpMLineIndex": 0, "usernameFragment": "abcd", "evil": 1}
    assert clean({"type": "candidate", "candidate": cand}) == {
        "type": "candidate", "candidate": {"candidate": cand["candidate"], "sdpMid": "0", "sdpMLineIndex": 0}}
    # The end-of-candidates marker: an empty candidate.
    assert clean({"type": "candidate", "candidate": {"candidate": "", "sdpMid": None, "sdpMLineIndex": None}})
    # An offer to connect anew has a number, which its answer gives back; the person called asks for one with nothing.
    assert clean({"type": "offer", "sdp": SDP, "try": 3}) == {"type": "offer", "sdp": SDP, "try": 3}
    assert clean({"type": "answer", "sdp": SDP, "try": calls.MAX_TRY})["try"] == calls.MAX_TRY
    assert clean({"type": "restart", "sdp": SDP, "try": 1, "evil": 1}) == {"type": "restart"}
    # Or, for a connection that has ended, with the number of the last offer they had (0: the first).
    for n in (0, 7, calls.MAX_TRY):
        assert clean({"type": "restart", "ended": n, "evil": 1}) == {"type": "restart", "ended": n}
    bad = [{"type": "restart", "ended": n} for n in (-1, True, False, "1", 1.5, calls.MAX_TRY + 1)] + [
           {"type": "offer", "sdp": SDP, "try": n} for n in (0, -1, True, "1", 1.5, calls.MAX_TRY + 1)] + [
           None, [], "offer", {"type": "bye"}, {"type": "offer"}, {"type": "offer", "sdp": 5},
           {"type": "offer", "sdp": "hello"}, {"type": "answer", "sdp": "v=0" + "a" * calls.MAX_SDP},
           {"type": "candidate"}, {"type": "candidate", "candidate": "candidate:1"},
           {"type": "candidate", "candidate": {"candidate": "not a candidate"}},
           {"type": "candidate", "candidate": {"candidate": "candidate:" + "1" * calls.MAX_CANDIDATE}},
           {"type": "candidate", "candidate": {"candidate": "candidate:1", "sdpMid": 3}},
           {"type": "candidate", "candidate": {"candidate": "candidate:1", "sdpMid": "m" * 65}},
           {"type": "candidate", "candidate": {"candidate": "candidate:1", "sdpMLineIndex": True}},
           {"type": "candidate", "candidate": {"candidate": "candidate:1", "sdpMLineIndex": -1}},
           {"type": "candidate", "candidate": {"candidate": "candidate:1", "sdpMLineIndex": "0"}}]
    for data in bad:
        with pytest.raises(chat.ChatError) as e:
            clean(data)
        assert e.value.status == 400, data


def test_the_vaults_default_sounds_are_the_first_set_until_an_administrator_picks_another(phone):
    w = phone
    with _db(w) as db:
        assert calls.config(_me(db, w.ada))["sounds"] == cs.SOUND_SETS[0] == "motif"
    w.set(CALL_SOUNDS="piano")
    with _db(w) as db:
        assert calls.config(_me(db, w.ada))["sounds"] == "piano"


# --------------------------------------------------------------------------- the socket

def test_a_call_frame_reaches_its_own_account_only_rebuilt_from_its_fields(phone, monkeypatch):
    from app.api import api_server as api
    w = phone
    sent = []
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: sent.extend((channel, f) for f in frames))
    call_id, _, _ = _start(w, w.ada, w.cid)
    with _db(w) as db:
        call = db.get(m.ChatCall, call_id)
        calls.nudge(w.bob, call, "signal", actor=w.ada, device=TAB_A, to_device=TAB_B,
                    data={"type": "offer", "sdp": SDP})
    assert [c for c, _ in sent] == [socket_frames.EVENTS_CHANNEL]
    data = json.loads(sent[0][1])
    data["event"]["smuggled"] = "x"
    bob = socket_frames.Viewer(str(w.bob), False, False)
    frame = socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, data)["event"]
    assert "smuggled" not in frame
    assert frame == {"type": "call", "call_event": "signal", "call_id": str(call_id),
                     "conversation_id": str(w.cid), "kind": "audio", "state": "ringing", "actor_id": str(w.ada),
                     "device": TAB_A, "to_device": TAB_B, "signal": {"type": "offer", "sdp": SDP},
                     "owner_user_id": str(w.bob)}
    assert socket_frames.frame_for(socket_frames.Viewer(str(w.ada), False, False),
                                   socket_frames.EVENTS_CHANNEL, data) is None
    assert socket_frames.frame_for(socket_frames.Viewer(str(w.bob), True, False),
                                   socket_frames.EVENTS_CHANNEL, data) is None
    data["event"]["call_event"] = "anything"
    assert socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, data) is None
    sent.clear()
    with _db(w) as db:
        calls.nudge(w.bob, db.get(m.ChatCall, call_id), "anything")
    assert sent == []                                                     # not worth publishing


def test_an_answered_calls_frames_and_record_say_when_it_was_answered_and_what_the_vaults_clock_read(phone,
                                                                                                    monkeypatch):
    """Each page counts the call's time from when the vault noted it answered, by the vault's clock, whatever the
    page's own clock says: an answered call's frames carry both, through the frame rebuilt from its fields, and so
    does the call as read. A call not yet answered sends neither in its frames."""
    from app.api import api_server as api
    w = phone
    sent = []
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: sent.extend((channel, f) for f in frames))
    call_id, _, _ = _start(w, w.ada, w.cid)
    bob = socket_frames.Viewer(str(w.bob), False, False)
    with _db(w) as db:
        calls.nudge(w.bob, db.get(m.ChatCall, call_id), "ring", actor=w.ada, device=TAB_A)
    frame = socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, json.loads(sent[0][1]))["event"]
    assert "answered_at" not in frame and "now" not in frame
    answered = datetime.utcnow().replace(microsecond=0) - timedelta(seconds=30)
    _age(w, call_id, state=calls.ACTIVE, answered_at=answered, callee_device=TAB_B)
    sent.clear()
    before = datetime.utcnow()
    with _db(w) as db:
        call = db.get(m.ChatCall, call_id)
        calls.nudge(w.ada, call, "answered", actor=w.bob, device=TAB_B)
        read = calls.call_dict(call, w.ada)
    after = datetime.utcnow()
    ada = socket_frames.Viewer(str(w.ada), False, False)
    frame = socket_frames.frame_for(ada, socket_frames.EVENTS_CHANNEL, json.loads(sent[0][1]))["event"]
    assert frame["answered_at"] == read["answered_at"] == answered.isoformat() + "Z"
    for said in (frame["now"], read["now"]):
        assert before <= datetime.fromisoformat(said[:-1]) <= after, (said, before, after)


# --------------------------------------------------------------------------- the relay's credentials

def test_no_relay_no_servers_and_hiding_addresses_needs_a_relay(phone, monkeypatch):
    from app.core.config import settings
    w = phone
    for name in ("call_turn_urls", "call_turn_secret", "call_stun_urls"):
        monkeypatch.setattr(settings, name, "", raising=False)
    w.set(CALL_RELAY_ONLY=True)
    with _db(w) as db:
        cfg = calls.config(_me(db, w.ada))
    assert cfg["available"] and cfg["ice_servers"] == [] and cfg["relay"] is False
    assert calls.relay_seconds() == 0
    assert cfg["relay_only"] is False                                      # nothing to force through


def test_the_turn_credential_is_the_rest_scheme_and_expires(phone, monkeypatch):
    from app.core.config import settings
    w = phone
    secret = secrets.token_hex(16)
    monkeypatch.setattr(settings, "call_turn_urls", "turn:relay.example:3478?transport=udp, "
                                                    "turn:relay.example:3478?transport=tcp", raising=False)
    monkeypatch.setattr(settings, "call_turn_secret", secret, raising=False)
    monkeypatch.setattr(settings, "call_turn_ttl_seconds", 600, raising=False)
    monkeypatch.setattr(settings, "call_stun_urls", "stun:stun.example:3478", raising=False)
    w.set(CALL_RELAY_ONLY=True)
    before = int(time.time())
    with _db(w) as db:
        cfg = calls.config(_me(db, w.ada))
    # Asking for the settings gives no relay credential: it is made only for a call the person is in.
    assert cfg["ice_servers"] == [{"urls": ["stun:stun.example:3478"]}]
    call_id, _, _ = _start(w, w.ada, w.cid)
    with _db(w) as db:
        stun, turn = calls.relay_for(db, _me(db, w.ada), call_id)
        assert calls.relay_for(db, _me(db, w.bob), call_id)[1]["username"].endswith(uuid.UUID(str(w.bob)).hex)
        assert _status(calls.relay_for, db, _me(db, w.cy), call_id)[0] == 404        # not in the call
    assert stun == {"urls": ["stun:stun.example:3478"]}
    assert turn["urls"] == ["turn:relay.example:3478?transport=udp", "turn:relay.example:3478?transport=tcp"]
    expiry, who = turn["username"].split(":")
    # Rounded to the TTL: valid between one and two TTLs, and the same name for a person for a while (so the relay's
    # quota per name is a quota per person).
    assert int(expiry) % 600 == 0
    assert before + 600 <= int(expiry) <= int(time.time()) + 1200
    assert who == uuid.UUID(str(w.ada)).hex
    # The page is told how long that is, so it can ask for another one before a connection it makes late in a call.
    assert 600 <= calls.relay_seconds() <= 1200
    assert int(time.time()) + calls.relay_seconds() - int(expiry) in (-1, 0, 599, 600)     # 600: a new one began
    with _db(w) as db:
        again = calls.relay_for(db, _me(db, w.ada), call_id)[1]["username"]
    assert again == turn["username"] or int(again.split(":")[0]) == int(expiry) + 600
    want = base64.b64encode(hmac.new(secret.encode(), turn["username"].encode(), hashlib.sha1).digest()).decode()
    assert turn["credential"] == want
    assert cfg["relay"] and cfg["relay_only"]
    assert secret not in json.dumps(cfg) and secret not in json.dumps(turn)
    _do(w, calls.end, w.ada, call_id, TAB_A)                                   # over: no credential for it
    with _db(w) as db:
        assert _status(calls.relay_for, db, _me(db, w.ada), call_id)[0] == 409


# --------------------------------------------------------------------------- retention

def test_the_retention_job_deletes_old_ended_calls_and_never_a_live_one(phone, monkeypatch):
    from app.core import retention
    w = phone
    old, _, _ = _start(w, w.ada, w.cid)
    _do(w, calls.end, w.ada, old, TAB_A)
    live, _, _ = _start(w, w.ada, w.cid)
    _do(w, _answer, w.bob, live, TAB_B)
    long_ago = datetime.utcnow() - timedelta(days=40)
    _age(w, old, created_at=long_ago)
    _age(w, live, created_at=long_ago, caller_seen_at=datetime.utcnow(), callee_seen_at=datetime.utcnow())
    job = [j for j in retention.JOBS if j.name == "chat_calls"][0]
    assert job.held is True

    def ids():
        with _db(w) as db:
            return {c.id for c in db.query(m.ChatCall).all()}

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


# --------------------------------------------------------------------------- the relay's setup

_spec = importlib.util.spec_from_file_location("dockvault_calls_mod", ROOT / "dockvault.py")
dv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dv)
RELAY_FILE = ROOT / "deploy" / "docker-compose.call-relay.yml"


def test_every_call_setting_is_in_env_example_and_the_setup_tool():
    from app.core.config import Settings
    # The media server's have a test of their own (tests/test_call_media_config.py).
    fields = {n.upper() for n in Settings.model_fields if n.startswith("call_") and not n.startswith("call_media")}
    assert fields == {"CALL_TURN_URLS", "CALL_TURN_SECRET", "CALL_TURN_TTL_SECONDS", "CALL_STUN_URLS"}
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    relay_text = RELAY_FILE.read_text(encoding="utf-8")
    for name in dv.CALL_ENV_KEYS:
        assert re.search(r"^# %s=" % name, example, re.M), name
    assert fields <= set(dv.CALL_ENV_KEYS)
    for name in set(dv.CALL_ENV_KEYS) - fields - {"CALL_RELAY"}:
        assert "${%s" % name in relay_text, name                          # read by the relay's compose file


def test_setup_writes_the_relays_lines_and_a_fresh_set_keeps_them():
    cfg = {"call_relay": "on", "call_relay_host": "vault.example.com", "call_turn_secret": "ab" * 32,
           "call_turn_urls": dv.call_relay_urls("vault.example.com")}
    text = "\n".join(dv.build_env_lines(dict(_minimal_cfg(), **cfg)))
    assert "CALL_RELAY=on" in text and "CALL_RELAY_HOST=vault.example.com" in text
    assert "CALL_TURN_SECRET='%s'" % ("ab" * 32) in text
    assert ("CALL_TURN_URLS='turn:vault.example.com:3478?transport=udp,turn:vault.example.com:3478?transport=tcp'"
            in text)
    plain = "\n".join(dv.build_env_lines(_minimal_cfg()))
    assert "CALL_" not in plain                                            # an install without it says nothing
    assert dv.call_relay_on(dv.parse_env(text)) and not dv.call_relay_on(dv.parse_env(plain))


def test_the_relays_public_address_is_written_only_when_given_and_only_a_public_ipv4():
    cfg = {"call_relay": "on", "call_relay_host": "vault.example.com", "call_turn_secret": "ab" * 32,
           "call_turn_urls": dv.call_relay_urls("vault.example.com"), "call_relay_external_ip": "8.8.4.4"}
    assert "CALL_RELAY_EXTERNAL_IP=8.8.4.4" in "\n".join(dv.build_env_lines(dict(_minimal_cfg(), **cfg)))
    cfg.pop("call_relay_external_ip")
    assert "CALL_RELAY_EXTERNAL_IP" not in "\n".join(dv.build_env_lines(dict(_minimal_cfg(), **cfg)))
    assert dv.relay_public_ipv4("8.8.4.4")
    for wrong in ("10.1.2.3", "192.168.1.9", "127.0.0.1", "203.0.113.9", "::1", "2001:4860::8888", "vault", ""):
        assert not dv.relay_public_ipv4(wrong), wrong
    assert dv.relay_address_guess("8.8.4.4") == "8.8.4.4"
    assert dv.relay_address_guess("127.0.0.1") is None                    # a private address offers nothing
    assert dv.relay_address_guess("") is None


def _minimal_cfg():
    return {"server_name": "vault.example.com", "encryption_key": "k" * 44, "jwt_secret_key": "j" * 64,
            "vault_db_password": "p" * 32, "redis_password": "r" * 48, "admin_username": "admin",
            "admin_email": "admin@example.com", "admin_password": "x" * 20, "compose_profiles": "combined",
            "deployment_id": "d" * 32, "run_sftp": False, "web_host_port": 443, "sftp_host_port": 2322,
            "invite_token_pepper": "i" * 64, "audit_fingerprint_key": "a" * 64, "audit_chain_key": "c" * 64,
            "update_check_enabled": False, "plan_log_pull": False, "log_token_pepper": ""}


def _tool_at(tmp_path, env_text):
    (tmp_path / "deploy").mkdir(exist_ok=True)
    shutil.copy(RELAY_FILE, tmp_path / "deploy" / RELAY_FILE.name)
    (tmp_path / ".env").write_text(env_text, encoding="utf-8")
    return dv.DockVault(dv.Palette(False), root=str(tmp_path))


@pytest.mark.parametrize("env_text, named", [("", False), ("CALL_RELAY=off\n", False), ("# CALL_RELAY=on\n", False),
                                             ("CALL_RELAY=on\n", True), ("CALL_RELAY=true\n", True)])
def test_the_relays_compose_file_is_named_only_while_env_runs_it(tmp_path, env_text, named):
    command = _tool_at(tmp_path, env_text)._dc("up", "-d")
    assert (os.path.join(str(tmp_path), "deploy", RELAY_FILE.name) in command) is named
    assert command[-2:] == ["up", "-d"]


def test_the_relay_never_relays_to_private_or_loopback_addresses_and_drops_privileges():
    import yaml
    service = yaml.safe_load(RELAY_FILE.read_text(encoding="utf-8"))["services"]["call-relay"]
    script = service["command"][0]
    for denied in ("10.0.0.0-10.255.255.255", "127.0.0.0-127.255.255.255", "169.254.0.0-169.254.255.255",
                   "172.16.0.0-172.31.255.255", "192.168.0.0-192.168.255.255", " ::1 ", "fc00::-",
                   "fe80::-", "64:ff9b:1::-", "fec0::-", "2001:db8::-", "100.64.0.0-100.127.255.255"):
        assert denied in script
    assert "ext=$${CALL_RELAY_EXTERNAL_IP}" in script                     # nor to the host's own address
    assert 'hosts="$$hosts $$ext"' in script
    assert 'for own in $$hosts; do echo "denied-peer-ip=$$own"; done' in script
    assert "/proc/net/fib_trie" in script and "/proc/net/if_inet6" in script   # nor any address of its interfaces
    assert 'awk -v hosts="$$hosts"' in script                             # allowed ranges lose the host's addresses
    assert "max-bps=" in script and "total-quota=$$((" in script        # bounded, within the port range
    assert "use-auth-secret" in script and "no-tcp-relay" in script and "no-multicast-peers" in script
    assert "--static-auth-secret" not in script                           # never on a command line
    assert service["cap_drop"] == ["ALL"] and service["cap_add"] == ["NET_BIND_SERVICE"]
    assert service["read_only"] is True and "no-new-privileges:true" in service["security_opt"]
    assert re.search(r"@sha256:[0-9a-f]{64}$", service["image"])


# --------------------------------------------------------------------------- policy edges and races

def test_a_person_in_a_call_cannot_answer_a_second_one_until_they_hang_up(phone):
    w = phone
    cyb, _ = _direct(w, w.cy, w.bob)
    first, _, _ = _start(w, w.ada, w.cid, device=TAB_A)
    second, _, _ = _start(w, w.cy, cyb, device=TAB_A2)
    _do(w, _answer, w.bob, first, TAB_B)
    with _db(w) as db:
        assert _status(_answer, db, _me(db, w.bob), second, TAB_B2) == (
            409, "You are in another call. Hang it up first.")
    assert _row(w, second)["state"] == calls.RINGING                      # it still rings
    _do(w, calls.end, w.bob, first, TAB_B)
    _do(w, _answer, w.bob, second, TAB_B2)
    assert _row(w, second)["state"] == calls.ACTIVE


def test_nobody_is_ever_in_two_answered_calls(phone):
    w = phone
    cya, _ = _direct(w, w.cy, w.ada)
    from_cy, _, _ = _start(w, w.cy, cya, device=TAB_B2)
    to_bob, state, _ = _start(w, w.ada, w.cid, device=TAB_A)        # being rung, she may still call
    assert state == calls.RINGING
    with _db(w) as db:                                               # but not answer while she rings someone
        assert _status(_answer, db, _me(db, w.ada), from_cy, TAB_A2) == (
            409, "You are calling someone else. Hang up that call first.")
    # Were she in a call with cy all the same (two answers at once), bob could not answer hers.
    now = datetime.utcnow()
    _age(w, from_cy, state=calls.ACTIVE, answered_at=now, caller_seen_at=now, callee_seen_at=now,
         callee_device=TAB_A2)
    with _db(w) as db:
        assert _status(_answer, db, _me(db, w.bob), to_bob, TAB_B) == (409, "They are in another call now.")
    assert _row(w, to_bob)["state"] == calls.RINGING
    _do(w, calls.end, w.ada, from_cy, TAB_A2)
    _do(w, _answer, w.bob, to_bob, TAB_B)
    assert _row(w, to_bob)["state"] == calls.ACTIVE


def _allowed_ranges(allowed, hosts):
    """Run the relay's own awk program (from the compose file) over ``allowed`` with the host addresses ``hosts``:
    (the allowed-peer-ip lines, the warnings)."""
    import subprocess
    text = RELAY_FILE.read_text(encoding="utf-8")
    start = text.index('awk -v hosts="$$hosts" \'') + len('awk -v hosts="$$hosts" \'')
    end = text.index("            }'", start) + len("            }")
    program = text[start:end].replace("$$", "$")
    out = subprocess.run([shutil.which("awk"), "-v", f"hosts={hosts}", program], input="\n".join(allowed) + "\n",
                         capture_output=True, text=True, timeout=20)
    return out.stdout.split(), out.stderr


@pytest.mark.skipif(shutil.which("awk") is None, reason="needs awk")
def test_a_range_the_relay_may_reach_never_holds_an_address_of_the_host():
    lines, warned = _allowed_ranges(["10.0.0.0-10.255.255.255", " 192.168.1.5 ", "fd00::-fd00::ff",
                                     "10.0.0.9-10.0.0.1", "999.1.1.1", "172.16.0.0-172.16.0.3"],
                                    "10.0.0.4 10.0.0.0 172.16.0.3 10.255.255.255 8.8.8.8 10.0.0.5")
    assert lines == ["allowed-peer-ip=10.0.0.1-10.0.0.3", "allowed-peer-ip=10.0.0.6-10.255.255.254",
                     "allowed-peer-ip=192.168.1.5-192.168.1.5", "allowed-peer-ip=172.16.0.0-172.16.0.2"]
    assert "IPv6 range in CALL_RELAY_ALLOWED_PEERS is not used: fd00::-fd00::ff" in warned
    assert "not used: 10.0.0.9-10.0.0.1" in warned and "not used: 999.1.1.1" in warned
    assert _allowed_ranges(["10.0.0.7"], "10.0.0.7")[0] == []              # a single address of the host: nothing


def _sdp(video_direction=None, port=9):
    lines = ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "m=audio 9 UDP/TLS/RTP/SAVPF 111", "a=sendrecv",
             f"m=video {port} UDP/TLS/RTP/SAVPF 96", "a=rtpmap:96 VP8/90000"]
    if video_direction:
        lines.append(f"a={video_direction}")
    return "\r\n".join(lines) + "\r\n"


def test_with_video_and_screen_off_no_picture_is_offered_or_agreed_to(phone):
    w = phone
    w.set(CALL_VIDEO=False, CALL_SCREEN=False)
    call_id, _, _ = _start(w, w.ada, w.cid)
    _do(w, _answer, w.bob, call_id, TAB_B)
    for direction in (None, "sendrecv", "sendonly"):                 # none written is sendrecv
        with _db(w) as db:
            assert _status(_signal, db, _me(db, w.ada), call_id, TAB_A,
                           {"type": "offer", "sdp": _sdp(direction)})[0] == 403
            assert _status(_signal, db, _me(db, w.bob), call_id, TAB_B,
                           {"type": "answer", "sdp": _sdp(direction)})[0] == 403
    bundled = _sdp("sendrecv", port=0) + "a=bundle-only\r\n"            # port 0 under BUNDLE is a live section
    twice = _sdp("sendrecv") + "a=recvonly\r\n"                         # browsers disagree on which one counts
    with _db(w) as db:
        assert _status(_signal, db, _me(db, w.ada), call_id, TAB_A, {"type": "offer", "sdp": bundled})[0] == 403
        assert _status(_signal, db, _me(db, w.ada), call_id, TAB_A, {"type": "offer", "sdp": twice}) == (
            400, "Not a valid session description.")
    with _db(w) as db:
        for ok in (_sdp("recvonly"), _sdp("inactive"), _sdp("sendrecv", port=0), SDP):
            assert _signal(db, _me(db, w.ada), call_id, TAB_A, {"type": "offer", "sdp": ok}).data["sdp"] == ok
    w.set(CALL_SCREEN=True)                          # a screen may be shown: the picture is the page's to keep
    with _db(w) as db:
        _signal(db, _me(db, w.ada), call_id, TAB_A, {"type": "offer", "sdp": _sdp("sendrecv")})


def test_only_the_tab_in_a_call_hangs_it_up(phone):
    w = phone
    call_id, _, _ = _start(w, w.ada, w.cid)
    _do(w, _answer, w.bob, call_id, TAB_B)
    for device in (None, TAB_B2):
        with _db(w) as db:
            assert _status(calls.end, db, _me(db, w.bob), call_id, device)[0] == 409
    assert _row(w, call_id)["state"] == calls.ACTIVE
    _do(w, calls.end, w.bob, call_id, TAB_B)
    assert _row(w, call_id)["state"] == calls.ENDED
