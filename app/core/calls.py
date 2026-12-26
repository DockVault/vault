"""Audio and video calls between the two people of a direct conversation.

The call runs between the two browsers (WebRTC): sound, picture and screen go from one to the other and never through
this server, each frame sealed by the page that sends it under a secret the two pages make for this call
(static/js/call_keys.js; what the server carries of it: app/core/call_keys.py). Where the two cannot reach each other
directly (a strict company network), the media goes through the call relay (TURN, ``CALL_TURN_URLS``), which forwards
packets it cannot read. The server's part is the call's record and its setup:

- ``start``: the caller rings the other person. Refused while calls are off (chat_calls_enabled), for video while
  video is off, outside a direct conversation, toward someone the caller may no longer message, while a call is
  already ringing or going on in that conversation, while the caller is in a call or calling someone, and for a
  moment after the other person declined the caller's last call. Toward someone in another call (or calling
  someone) it ends at once as ``busy``. Being rung is not being in a call: a person rung can still be rung by
  someone else, and can still call someone, so nobody can keep a person "busy" by ringing them.
- ``answer`` / ``decline``: the person rung answers in one browser tab (``device``: a random name the tab picked for
  itself) or declines; their other tabs stop ringing.
- ``signal``: the browsers' setup messages (the session description, network candidates), passed from one side's
  tab to the other's over the socket, only while the call is going on, only between its two tabs, and only of the
  shapes WebRTC writes, each bounded in size.
- ``alive``: each side says it is still there every few seconds; a call nobody answers in RING_SECONDS is missed,
  and one where either side went silent for STALE_SECONDS has ended. Both are noticed whenever the call is next
  looked at, and the server looks at a ringing call again a moment after RING_SECONDS (``end_unanswered``, from a
  timer in the process that started the call; after a restart the next look ends it); a call is ended only under its
  conversation's lock, read again under it (``_expire``), so it ends once, with one line, one audit entry and one
  word to each side.
- ``end``: either side hangs up (the caller, before an answer, cancels).

How each call ended is written in the conversation as a line (a missed call, a call of 12 minutes), naming the
caller by id as the other lines do.

The relay's credentials are made here (``ice_servers``), only for a person in a call that rings or goes on (the
answer to a start, and ``relay_for``): the TURN REST scheme (a name of an expiry time and the account, and an
HMAC-SHA1 of it under ``CALL_TURN_SECRET``), so the relay needs no list of accounts and a credential is useless
after one to two CALL_TURN_TTL_SECONDS.

What an administrator turns off is refused here too, not only in the page: with video and screen sharing both off,
a session description that would send a picture is refused (``_sends_video``). Camera and screen travel on the same
track, so with one of them on, which of the two is sent is the page's to keep.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from datetime import datetime, timedelta
from typing import NamedTuple, Optional

from app.core import call_keys
from app.core import chat
from app.core import chat_settings as cs
from app.core import crypto_policy

AUDIO = "audio"
VIDEO = "video"
KINDS = (AUDIO, VIDEO)

RINGING = "ringing"
ACTIVE = "active"
ENDED = "ended"

ANSWERED = "answered"
MISSED = "missed"
DECLINED = "declined"
CANCELLED = "cancelled"
BUSY = "busy"
FAILED = "failed"

# Unanswered this long, a call is missed (the caller's page hangs up just after).
RING_SECONDS = 45
# After the other person declined, the caller's next call to them waits this long.
DECLINE_PAUSE_SECONDS = 15
# A going call one side of which has said nothing for STALE_SECONDS has ended. The pages say they are there every
# ALIVE_SECONDS, and a page that lost its connection tries for 45 seconds to come back (static/js/call_connection.js,
# GIVE_UP_MS): its last word can be ALIVE_SECONDS older than the loss, and its first one after it can be slow to
# arrive. Shorter than all of that together, the vault would end a call that has just come back.
ALIVE_SECONDS = 15
STALE_SECONDS = 75

# Per account: calls started, and setup messages (a call's setup sends a few dozen; renegotiating for a screen adds
# a few more).
CALL_LIMIT = (12, 60, "chat_call")
SIGNAL_LIMIT = (900, 60, "chat_signal")
ALIVE_LIMIT = (60, 60, "chat_call_alive")
# Reading the list of an encrypted group call, which a page does after it missed a change. Counted on its own: a page
# that reads it often, while many people come and go, must not use up the words that keep its place.
LIST_LIMIT = (60, 60, "chat_call_list")
# What one message brings to each of up to 49 others: a step of the check (a round has at most eight from one page),
# and secrets for more than MANY people at once (the page that makes them sends one such message a second at most).
CHECK_LIMIT = (60, 60, "chat_call_check")
SECRETS_LIMIT = (120, 60, "chat_call_secrets")
MANY = 5
CONFIG_LIMIT = (30, 60, "chat_call_config")

# The advisory lock class a person's calls are started under (one start at a time per caller).
CALLER_LOCK = 0x636c

DEVICE = re.compile(r"[A-Za-z0-9_-]{8,32}")
# ``restart``: the person called asks the caller, the side that offers, for new network addresses, or, where the
# connection itself has ended on their side, for a new one (``ended``: the number of the last offer they had, 0 for the
# first, so that the caller knows which connection is meant).
SIGNAL_TYPES = ("offer", "answer", "candidate", "restart")
# The number of an offer to connect anew, at most (``try``), which its answer gives back.
MAX_TRY = 10000
MAX_SDP = 32 * 1024
MAX_CANDIDATE = 1024
MAX_MID = 64
# The number of the connection a setup message comes from, at most (``gen``).
MAX_GEN = 2 ** 31 - 1
# A check that nobody is in the middle, while it runs: a second press within this time joins it. And the most in one
# call: a page takes part in no more.
ROUND_SECONDS = 10
MAX_ROUNDS = 30

NOT_FOUND = "No such call."
CALLS_OFF = "Calls are turned off on this vault."
# The operator's list of what the vault may encrypt with (CRYPTO_ALLOWED_SUITES) leaves out what a call needs.
CALLS_NOT_ALLOWED = ("Calls cannot be made on this vault: its encryption rules do not allow what calls are encrypted "
                     "with. Your administrator can change that.")


class Ring(NamedTuple):
    call: object
    others: list
    ended: tuple = ()          # calls of that conversation found over, ended here (told and audited by the caller)


class OtherPage(chat.ChatError):
    """The person rung answered, and one of the two pages is from before calls were encrypted (``old``: "caller" or
    "callee"). There can be no call between them, so ``call`` ended with that press: the request is refused, and what
    it did is kept."""

    def __init__(self, call, old: str):
        super().__init__(409, call_keys.OLD_CALLER if old == "caller" else call_keys.OLD_PAGE)
        self.call = call
        self.old = old


class Change(NamedTuple):
    """A call as it stands after a request, and whether it ended in that request (so its end is told and audited
    once)."""
    call: object
    ended_now: bool


def refusal(user) -> Optional[str]:
    """Why ``user`` may not make or take calls now, or None."""
    why = chat.refusal(user)
    if why:
        return why
    if not cs.value(cs.CALLS):
        return CALLS_OFF
    if not crypto_policy.calls_allowed():
        return CALLS_NOT_ALLOWED
    return None


def require(user) -> None:
    why = refusal(user)
    if why:
        raise chat.ChatError(403, why)


def _device(device) -> str:
    if not isinstance(device, str) or not DEVICE.fullmatch(device):
        raise chat.ChatError(400, "A call needs the browser tab's name (8 to 32 letters, digits, - or _).")
    return device


def _uuid(value, detail: str = NOT_FOUND) -> uuid.UUID:
    try:
        return value if isinstance(value, uuid.UUID) else uuid.UUID(str(value))
    except (ValueError, TypeError):
        raise chat.ChatError(404, detail)


def _locked_call(db, call_id):
    """The call row, locked until the transaction ends (PostgreSQL), or None. Its conversation is locked first, as
    start locks it before the calls in it, so the two never wait on each other."""
    from app.core.models import ChatCall
    cid = _uuid(call_id)
    row = db.query(ChatCall.conversation_id).filter(ChatCall.id == cid).first()
    if row is None:
        return None
    chat._lock(db, row[0])
    # Read again under the lock, over any copy this session loaded before it (which may be out of date).
    q = db.query(ChatCall).filter(ChatCall.id == cid).populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update()
    return q.first()


def _party(call, me) -> str:
    """``caller`` or ``callee`` for ``me``; ChatError 404 for anyone else (the same as no call)."""
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    if str(call.caller_id) == str(me.id):
        return "caller"
    if str(call.callee_id) == str(me.id):
        return "callee"
    raise chat.ChatError(404, NOT_FOUND)


def _live(db, conversation_id=None, user_ids=()):
    from sqlalchemy import or_
    from app.core.models import ChatCall
    q = db.query(ChatCall).filter(ChatCall.state != ENDED)
    if conversation_id is not None:
        q = q.filter(ChatCall.conversation_id == conversation_id)
    if user_ids:
        ids = list(user_ids)
        q = q.filter(or_(ChatCall.caller_id.in_(ids), ChatCall.callee_id.in_(ids)))
    return q.all()


def _over(call, now=None) -> Optional[str]:
    """How ``call`` ends because its time has passed, or None: unanswered for RING_SECONDS (missed), or going on
    while either side has been silent for STALE_SECONDS. Reads only: ``_expire`` ends it."""
    now = now or datetime.utcnow()
    if call.state == RINGING and now - call.created_at > timedelta(seconds=RING_SECONDS):
        return MISSED
    if call.state == ACTIVE:
        since = call.answered_at or call.created_at
        heard = min(call.caller_seen_at or since, call.callee_seen_at or since)
        if now - heard > timedelta(seconds=STALE_SECONDS):
            return ANSWERED
    return None


def limit_of_many(data):
    """The limit of its own that a message about a group call's keys counts against, since it goes to many, or None.
    ``data`` is as it came, not yet checked."""
    if not isinstance(data, dict):
        return None
    if data.get("type") == "check":
        return CHECK_LIMIT
    sealed = data.get("sealed")
    return SECRETS_LIMIT if data.get("type") == "secrets" and isinstance(sealed, list) and len(sealed) > MANY else None


def _expire(db, call, now=None) -> bool:
    """End ``call`` when its time has passed (``_over``). True when it ended here. The call must be locked
    (``_locked_call``, or its conversation's lock already held and the row read under it)."""
    outcome = _over(call, now)
    if outcome is None:
        return False
    _finish(db, call, outcome, now=now)
    return True


def _finish(db, call, outcome: str, *, now=None) -> None:
    """End the call with ``outcome`` and write how it ended in its conversation."""
    from app.core.models import ChatConversation, User
    now = now or datetime.utcnow()
    if call.state == ENDED:
        return
    if call.state == ACTIVE:
        outcome = ANSWERED
    call.state = ENDED
    call.outcome = outcome
    call.ended_at = now
    call.callee_key = call.round_at = None          # the call's keys go with it
    conv = chat._lock(db, call.conversation_id) or db.get(ChatConversation, call.conversation_id)
    caller = db.get(User, call.caller_id)
    if conv is not None and caller is not None:
        # Missed by the person rung: nobody answered, the caller hung up first, or they were in another call.
        chat._system(db, conv, caller, "call", targets=[call.callee_id], call=summary(call),
                     missed=outcome in (MISSED, CANCELLED, BUSY))


def summary(call) -> dict:
    """How a call went, as its line in the conversation keeps it: its id, kind, outcome and length in seconds."""
    seconds = 0
    if call.answered_at and call.ended_at:
        seconds = max(0, int((call.ended_at - call.answered_at).total_seconds()))
    return {"id": str(call.id), "kind": call.kind, "outcome": call.outcome, "seconds": seconds}


def call_dict(call, me_id=None) -> dict:
    party = None
    if me_id is not None:
        party = "caller" if str(call.caller_id) == str(me_id) else "callee"
    # The version its pages speak, and to the caller the key of the tab that answered, so a page that missed the answer
    # learns it as it learns that tab's name. A call begun before the update that brought the keys has neither.
    keys = {}
    if call.media is not None:
        keys = {"media": {"v": call.media}, "peer_key": call.callee_key if party == "caller" else None}
    return {
        **keys,
        "id": str(call.id),
        "conversation_id": str(call.conversation_id),
        "caller_id": str(call.caller_id),
        "callee_id": str(call.callee_id),
        "kind": call.kind,
        "state": call.state,
        "outcome": call.outcome,
        "you": party,
        "created_at": chat._iso(call.created_at),
        "answered_at": chat._iso(call.answered_at),
        "ended_at": chat._iso(call.ended_at),
        "ring_seconds": RING_SECONDS,
        # The other side's tab, to the people in the call (the name its answer told): a page that missed the answer
        # learns from this where its setup messages go.
        "peer_device": (call.callee_device if party == "caller" else call.caller_device) if party else None,
        # The vault's clock as this is written: each page reads the call's time from when it was answered, by the
        # vault's clock, so both people see the same time whatever their own clocks say.
        "now": chat._iso(datetime.utcnow()),
    }


# --------------------------------------------------------------------------- the call's life

def start(db, me, conversation_id, kind: str, device: str, media=None) -> Ring:
    """Ring the other person of a direct conversation. Returns the call (``busy`` and ended at once when they are in
    another call) and the person rung. ``media``: the version of the calls' encryption the page speaks
    (call_keys.page_version); the call keeps it, and the page that answers speaks the same."""
    from app.core.models import ChatCall
    require(me)
    device = _device(device)
    version = call_keys.page_version(media)
    if kind not in KINDS:
        raise chat.ChatError(400, "A call is audio or video.")
    if kind == VIDEO and not cs.value(cs.CALL_VIDEO):
        raise chat.ChatError(403, "Video calls are turned off on this vault. You can make an audio call.")
    conv, _ = chat.membership(db, conversation_id, me.id)
    if conv.kind != chat.DIRECT:
        raise chat.ChatError(400, "Calls are between two people for now: start the call from a direct conversation.")
    chat._still_reachable(db, me, conv.id)
    _my_turn(db, me.id)
    chat._lock(db, conv.id)
    others = [i for i in chat.member_ids(db, conv.id) if str(i) != str(me.id)]
    if len(others) != 1:
        raise chat.ChatError(400, "This conversation has nobody to call.")
    other = others[0]
    now = datetime.utcnow()
    ended = []
    # The calls of this conversation, read under its lock: one over is ended here; one still on refuses.
    for live in db.query(ChatCall).filter(ChatCall.conversation_id == conv.id, ChatCall.state != ENDED) \
            .populate_existing().all():
        if not _expire(db, live, now):
            raise chat.ChatError(409, "A call is already going on in this conversation.")
        ended.append(live)
    declined = db.query(ChatCall.id).filter(
        ChatCall.conversation_id == conv.id, ChatCall.caller_id == me.id, ChatCall.outcome == DECLINED,
        ChatCall.ended_at > now - timedelta(seconds=DECLINE_PAUSE_SECONDS)).first()
    if declined is not None:
        raise chat.ChatError(429, "They declined your call. You can call again in a moment.")
    call = ChatCall(id=uuid.uuid4(), conversation_id=conv.id, caller_id=me.id, callee_id=other, kind=kind,
                    state=RINGING, caller_device=device, created_at=now, caller_seen_at=now, media=version)
    db.add(call)
    db.flush()
    # Calls of other conversations are only read here (their own lock is not taken while this one is held): one
    # whose time has passed counts as over, and is ended when it is next looked at under its own lock.
    busy = False
    for live in _live(db, user_ids=[other, me.id]):
        if live.conversation_id == conv.id or _over(live, now):
            continue
        if str(me.id) in (str(live.caller_id), str(live.callee_id)):
            if live.state == ACTIVE or str(live.caller_id) == str(me.id):
                raise chat.ChatError(409, "You are already in a call, maybe in another window. Hang up there "
                                          "first, or wait a minute for it to end.")
            continue                      # somebody rings me: I may still call
        if live.state == ACTIVE or str(live.caller_id) == str(other):
            busy = True                   # the other is in a call, or calling someone
    # A group call counts as a call (app/core/group_calls.py): read under the caller's turn, as the calls above.
    from app.core import group_calls
    if group_calls.live_place(db, me.id, now) is not None:
        raise chat.ChatError(409, "You are in a group call. Leave it first.")
    if group_calls.live_place(db, other, now) is not None:
        busy = True
    if busy:
        _finish(db, call, BUSY, now=now)
    return Ring(call, [other], ended)


def _my_turn(db, *user_ids) -> None:
    """One start or answer at a time for a person (PostgreSQL): two tabs pressing call at once cannot both ring, and
    two answers that would put the same person in two calls cannot both go through. An answer takes both people's
    turns, in the order of their ids; a start takes one. Taken before the conversation's lock, and nothing that holds
    a conversation's lock takes one, so they never wait on each other in a circle."""
    if db.get_bind().dialect.name != "postgresql":
        return
    from sqlalchemy import text
    from app.core import settings_store
    for uid in sorted({str(u) for u in user_ids}):
        db.execute(text("SELECT pg_advisory_xact_lock(:c, hashtext(:k))"), {"c": CALLER_LOCK, "k": uid})
        # What this transaction read of the settings before the wait is dropped: a read under the turn sees them as
        # they are now (calls turned off meanwhile, say), as every turn does.
        settings_store.forget(db)


def answer(db, me, call_id, device: str, media=None, key=None):
    """The person rung answers in this tab. Refused (409) once the call was answered elsewhere, ended or missed, and
    while they are in another call that goes on (the page hangs that one up first). Taken under the person's turn,
    as a start is, so two answers at once in two tabs cannot both put them in a call. Refused too while the person
    answering is ringing someone else (their page hangs that up first), and while the caller is in another call that
    goes on: nobody is ever in two answered calls. Both people's turns are taken, so an answer to a call of each of
    them at the same moment waits for the other. The tab answers with the version it speaks (``media``: as for
    ``start``) and its public ``key``, kept for the caller's page while the call goes on. With one page of the two from
    before the update the call ends (OtherPage)."""
    from app.core.models import ChatCall
    require(me)
    device = _device(device)
    old = None
    try:
        version = call_keys.page_version(media)
    except chat.ChatError:
        version, old = None, "callee"
    key = call_keys.clean_key(key) if version is not None else None
    peek = db.get(ChatCall, _uuid(call_id))
    _my_turn(db, me.id, *([peek.caller_id] if peek is not None else []))
    call = _locked_call(db, call_id)
    if _party(call, me) != "callee":
        raise chat.ChatError(403, "Only the person called can answer.")
    _expire(db, call)
    if call.state != RINGING:
        raise chat.ChatError(409, "This call was answered elsewhere or has ended." if call.state == ACTIVE
                             else "This call has ended.")
    if old is None and call.media != version:
        old = "caller" if call.media is None else "callee"
    if old is not None:
        # Left ringing, the caller would wait for somebody who has already pressed Accept.
        _finish(db, call, FAILED)
        raise OtherPage(call, old)
    now = datetime.utcnow()
    for other in _live(db, user_ids=[me.id, call.caller_id]):
        if other.id == call.id or _over(other, now):
            continue
        mine = str(me.id) in (str(other.caller_id), str(other.callee_id))
        if mine and other.state == ACTIVE:
            raise chat.ChatError(409, "You are in another call. Hang it up first.")
        if mine and str(other.caller_id) == str(me.id):
            raise chat.ChatError(409, "You are calling someone else. Hang up that call first.")
        if not mine and other.state == ACTIVE:
            raise chat.ChatError(409, "They are in another call now.")
    from app.core import group_calls
    if group_calls.live_place(db, me.id, now) is not None:
        raise chat.ChatError(409, "You are in a group call. Leave it first.")
    if group_calls.live_place(db, call.caller_id, now) is not None:
        raise chat.ChatError(409, "They are in another call now.")
    call.state = ACTIVE
    call.callee_device = device
    call.callee_key = key
    call.answered_at = now
    call.caller_seen_at = now
    call.callee_seen_at = now
    return call


def decline(db, me, call_id) -> Change:
    """The person rung declines. Always allowed while the chat is (calls turned off while it rang included)."""
    why = chat.refusal(me)
    if why:
        raise chat.ChatError(403, why)
    call = _locked_call(db, call_id)
    if _party(call, me) != "callee":
        raise chat.ChatError(403, "Only the person called can decline.")
    was = call.state
    if call.state == RINGING and not _expire(db, call):
        _finish(db, call, DECLINED)
    return Change(call, was != ENDED and call.state == ENDED)


def end(db, me, call_id, device: Optional[str] = None, *, failed: bool = False) -> Change:
    """Hang up. Before an answer the caller cancels (``failed``: the caller's page could not start the call). Hanging
    up an ended call changes nothing. Always allowed while the chat is, so a call can be ended after calls were
    turned off."""
    why = chat.refusal(me)
    if why:
        raise chat.ChatError(403, why)
    call = _locked_call(db, call_id)
    party = _party(call, me)
    was = call.state
    if call.state == ENDED or _expire(db, call):
        return Change(call, was != ENDED)
    if call.state == ACTIVE:
        # Only the tab in the call hangs it up: a request without a tab's name is one of another tab.
        mine = call.caller_device if party == "caller" else call.callee_device
        if device is None or device != mine:
            raise chat.ChatError(409, "This call is going on in another window.")
    if call.state == RINGING:
        if party == "callee":
            _finish(db, call, DECLINED)
        else:
            _finish(db, call, FAILED if failed else CANCELLED)
    else:
        _finish(db, call, ANSWERED)
    return Change(call, True)


def alive(db, me, call_id, device: str) -> Change:
    """One side says it is still in the call. Answers the call as it stands (ended, when the other side hung up or
    went silent)."""
    require(me)
    device = _device(device)
    call = _locked_call(db, call_id)
    party = _party(call, me)
    was = call.state
    if call.state == ENDED or _expire(db, call):
        return Change(call, was != ENDED)
    if party == "caller" and device == call.caller_device:
        call.caller_seen_at = datetime.utcnow()
    elif party == "callee" and call.state == ACTIVE and device == call.callee_device:
        call.callee_seen_at = datetime.utcnow()
    return Change(call, False)


class Signal(NamedTuple):
    call: object
    to_user: uuid.UUID
    to_device: str
    data: dict


def clean_signal(data) -> dict:
    """A setup message rebuilt from the fields WebRTC writes, each checked and bounded; anything else refused (400).
    Nothing the sender added beyond them is passed on."""
    if not isinstance(data, dict) or data.get("type") not in SIGNAL_TYPES:
        raise chat.ChatError(400, "Not a call setup message.")
    kind = data["type"]
    if kind == "restart":
        ended = data.get("ended")
        if ended is None:
            return {"type": kind}
        if not isinstance(ended, int) or isinstance(ended, bool) or not 0 <= ended <= MAX_TRY:
            raise chat.ChatError(400, "Not a call setup message.")
        return {"type": kind, "ended": ended}
    if kind in ("offer", "answer"):
        sdp = data.get("sdp")
        if not isinstance(sdp, str) or not sdp.startswith("v=0") or len(sdp) > MAX_SDP:
            raise chat.ChatError(400, "Not a session description.")
        out = {"type": kind, "sdp": sdp}
        number = data.get("try")
        if number is not None:
            if not isinstance(number, int) or isinstance(number, bool) or not 0 < number <= MAX_TRY:
                raise chat.ChatError(400, "Not a session description.")
            out["try"] = number
        return out
    cand = data.get("candidate")
    if not isinstance(cand, dict):
        raise chat.ChatError(400, "Not a network candidate.")
    text = cand.get("candidate")
    mid = cand.get("sdpMid")
    index = cand.get("sdpMLineIndex")
    if not isinstance(text, str) or len(text) > MAX_CANDIDATE or (text and not text.startswith("candidate:")):
        raise chat.ChatError(400, "Not a network candidate.")
    if mid is not None and (not isinstance(mid, str) or len(mid) > MAX_MID):
        raise chat.ChatError(400, "Not a network candidate.")
    if index is not None and (not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < 64):
        raise chat.ChatError(400, "Not a network candidate.")
    return {"type": "candidate", "candidate": {"candidate": text, "sdpMid": mid, "sdpMLineIndex": index}}


def numbered(cleaned: dict, data) -> dict:
    """``cleaned`` with which of the sender's connections the message comes from (``gen``, a whole number from 1 to
    MAX_GEN; a page numbers its connections upward), when it says so: the other side can then tell a message from a
    connection the sender has already closed, such as an offer that crossed another one on the way."""
    gen = data.get("gen")
    if gen is not None:
        if not isinstance(gen, int) or isinstance(gen, bool) or not 0 < gen <= MAX_GEN:
            raise chat.ChatError(400, "Not a call setup message.")
        cleaned["gen"] = gen
    return cleaned


def short_enough(cleaned: dict) -> None:
    """Refuse a setup message longer than any browser writes. The keys an encrypted call adds have lengths of their
    own (call_keys.halves)."""
    if len(json.dumps(cleaned)) > MAX_SDP + 1024:
        raise chat.ChatError(400, "The call setup message is too long.")


def _sends_video(sdp: str) -> bool:
    """Whether a session description offers or agrees to send a picture: a video section that is open (a port other
    than 0, or port 0 with ``a=bundle-only``, which under BUNDLE is a live section) whose direction is sendrecv or
    sendonly (sendrecv when none is written, as the standard says). A section with more than one direction line is
    refused (ChatError 400): browsers do not agree on which one counts."""
    sending = False
    in_video, port_open, bundled, direction = False, False, False, None

    def _close():
        return in_video and (port_open or bundled) and direction in (None, "sendrecv", "sendonly")

    for line in sdp.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if line.startswith("m="):
            sending = sending or _close()
            parts = line[2:].split()
            in_video = bool(parts) and parts[0] == "video"
            port_open = len(parts) > 1 and parts[1] != "0"
            bundled = False
            direction = None
        elif line == "a=bundle-only":
            bundled = True
        elif line in ("a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"):
            if direction is not None and in_video:
                raise chat.ChatError(400, "Not a valid session description.")
            direction = line[2:]
    return sending or _close()


def signal(db, me, call_id, device: str, data) -> Signal:
    """A setup message from this side's tab to the other side's, while the call is going on. With video and screen
    sharing both off, one that would send a picture is refused."""
    require(me)
    device = _device(device)
    cleaned = clean_signal(data)
    short_enough(cleaned)
    if (cleaned["type"] in ("offer", "answer") and not cs.value(cs.CALL_VIDEO) and not cs.value(cs.CALL_SCREEN)
            and _sends_video(cleaned["sdp"])):
        raise chat.ChatError(403, "Video and screen sharing are turned off in calls on this vault.")
    from app.core.models import ChatCall
    call = db.query(ChatCall).filter(ChatCall.id == _uuid(call_id)).first()
    party = _party(call, me)
    to = _other_side(call, party, device)
    # The one who called makes the offers, the other answers them and asks for a new one (restart).
    if cleaned["type"] in ("offer", "answer") and (cleaned["type"] == "offer") != (party == "caller"):
        raise chat.ChatError(409, "This call setup message is for the other side to send.")
    if call.media is not None:
        numbered(call_keys.halves(cleaned, data), data)
    return Signal(call, *to, cleaned)


def _other_side(call, party: str, device: str) -> tuple:
    """(person, tab) of the other side of a call going on, for a message from this side's tab ``device``."""
    if call.state != ACTIVE or _over(call):
        raise chat.ChatError(409, "This call is not going on.")
    if device != (call.caller_device if party == "caller" else call.callee_device):
        raise chat.ChatError(409, "This call is going on in another window.")
    if party == "caller":
        return call.callee_id, call.callee_device
    return call.caller_id, call.caller_device


class Checked(NamedTuple):
    call: object
    to: dict                    # {person: tab} the message goes to; empty when a press joined the round that runs
    data: dict


def check(db, me, call_id, device: str, data) -> Checked:
    """A step of the check that nobody is in the middle, from this side's tab to the other's (a round begun: to both).
    The vault numbers the rounds and passes the steps on; it keeps no result. With a round go the two people and
    their names, read once for both, so that both pages check the same list."""
    require(me)
    device = _device(device)
    message = call_keys.clean(data)
    if message["type"] != "check":
        raise chat.ChatError(400, "Not a call key message.")
    from app.core.models import ChatCall
    begin = message["kind"] == "begin"
    call = _locked_call(db, call_id) if begin else db.query(ChatCall).filter(ChatCall.id == _uuid(call_id)).first()
    to_user, to_device = _other_side(call, _party(call, me), device)
    if call.media is None:
        raise chat.ChatError(409, "This call has no keys of its own.")
    if not begin:
        if message["round"] != call.round:
            raise chat.ChatError(409, "This check is over. Start a new one.")
        return Checked(call, {to_user: to_device}, {k: v for k, v in message.items() if k != "type"})
    now = datetime.utcnow()
    running = call.round_at is not None and now - call.round_at < timedelta(seconds=ROUND_SECONDS)
    if running and message.get("after") != call.round:      # else that round is over for the one who presses again
        return Checked(call, {}, {"round": call.round})
    if (call.round or 0) >= MAX_ROUNDS:
        raise chat.ChatError(429, "This call cannot be checked any more.")
    call.round, call.round_at = (call.round or 0) + 1, now
    names = chat._usernames(db, [call.caller_id, call.callee_id])
    people = [[str(uid), (names.get(str(uid)) or "")[:100]] for uid in (call.caller_id, call.callee_id)]
    return Checked(call, {me.id: device, to_user: to_device},
                   {"kind": "round", "round": call.round, "people": people})


def can_take(db, me, call_id, device: str) -> tuple:
    """A tab of the person rung says whether its browser can take an encrypted call: (the call, the caller's tab).
    Passed on to the caller's page and kept nowhere. The ring goes on: another window, or a phone the ring woke, may
    still take it. The tab is None once the call does not ring any more: a page says this after it has read its
    cryptography, and the call may be over or taken by then. That is no mistake of the page."""
    require(me)
    _device(device)
    from app.core.models import ChatCall
    call = db.query(ChatCall).filter(ChatCall.id == _uuid(call_id)).first()
    if _party(call, me) != "callee":
        raise chat.ChatError(403, "Only the person called can say so.")
    if call.state != RINGING or _over(call) or call.media is None:
        return call, None
    return call, call.caller_device


def end_unanswered(db, call_id, now=None):
    """End ``call_id`` when it still rings past RING_SECONDS (missed): the server's own look at a ring once its time
    is up, for a call no page looks at again (the caller's tabs closed, the person rung away). The call when it
    ended here, else None (answered, declined, cancelled or gone). Locked as every end."""
    call = _locked_call(db, call_id)
    if call is None or call.state != RINGING:
        return None
    return call if _expire(db, call, now) else None


def live_for(db, me):
    """The calls ringing or going on for ``me`` now (a page opened while one rings shows it), and the calls found
    over, ended here (to be told and audited). Each one over is ended under its own lock, read again under it,
    taken in the order of the conversations' ids, so two of these at once wait for each other rather than end a
    call twice."""
    now = datetime.utcnow()
    out, over = [], []
    for call in _live(db, user_ids=[me.id]):
        (over if _over(call, now) else out).append(call.id)
    ended = []
    from app.core.models import ChatCall
    rows = db.query(ChatCall.id, ChatCall.conversation_id).filter(ChatCall.id.in_(over)).all() if over else []
    for call_id, _conv in sorted(rows, key=lambda r: str(r[1])):
        call = _locked_call(db, call_id)
        if call is not None and _expire(db, call, now):
            ended.append(call)
    live = db.query(ChatCall).filter(ChatCall.id.in_(out)).all() if out else []
    return live, ended


# --------------------------------------------------------------------------- the relay

def ice_servers(user, *, relay: bool = False) -> list:
    """The STUN servers, and with ``relay`` the TURN servers with a credential made for ``user`` now (the TURN REST
    scheme the relay checks with its shared secret). The relay's credential is given only for a call the person is
    in (``relay_for``, and the answer to a start), never to anyone who merely asks. Empty when nothing is set up: the
    browsers then connect only directly, which works on one network."""
    from app.core.config import settings
    out = []
    stun = [u.strip() for u in (getattr(settings, "call_stun_urls", "") or "").split(",") if u.strip()]
    if stun:
        out.append({"urls": stun})
    turn = [u.strip() for u in (getattr(settings, "call_turn_urls", "") or "").split(",") if u.strip()]
    secret = getattr(settings, "call_turn_secret", "") or ""
    if relay and turn and secret:
        ttl = int(getattr(settings, "call_turn_ttl_seconds", 7200) or 7200)
        # The expiry is rounded to the TTL, so a person's credential (and so its name) is the same for a while: the
        # relay's quota per name is then a quota per person, not per page load. Valid between one and two TTLs.
        expiry = (int(time.time()) // ttl + 2) * ttl
        username = f"{expiry}:{uuid.UUID(str(user.id)).hex}"
        digest = hmac.new(secret.encode("utf-8"), username.encode("utf-8"), hashlib.sha1).digest()
        out.append({"urls": turn, "username": username, "credential": base64.b64encode(digest).decode("ascii")})
    return out


def relay_seconds() -> int:
    """How long a relay credential given now is still valid (0: no relay). A page in a long call asks for another one
    in time, for a connection it makes late in the call."""
    from app.core.config import settings
    if not has_relay():
        return 0
    ttl = int(getattr(settings, "call_turn_ttl_seconds", 7200) or 7200)
    now = int(time.time())
    return (now // ttl + 2) * ttl - now


def has_relay() -> bool:
    from app.core.config import settings
    return bool((getattr(settings, "call_turn_urls", "") or "").strip()
                and (getattr(settings, "call_turn_secret", "") or ""))


def relay_only() -> bool:
    """Every call goes through the relay ("Hide network addresses in calls", with a relay set up)."""
    return bool(cs.value(cs.CALL_RELAY_ONLY)) and has_relay()


def config(user) -> dict:
    """What a page needs to place and take calls."""
    why = refusal(user)
    return {
        "available": why is None,
        "reason": why,
        "video": bool(cs.value(cs.CALL_VIDEO)),
        "screen_share": bool(cs.value(cs.CALL_SCREEN)),
        "relay_only": relay_only(),
        "relay": has_relay(),
        "ice_servers": ice_servers(user) if why is None else [],
        "ring_seconds": RING_SECONDS,
        "alive_seconds": ALIVE_SECONDS,
        "sounds": cs.value(cs.CALL_SOUNDS),
    }


def relay_for(db, me, call_id) -> list:
    """The servers, the relay's credential included, for a call ``me`` is in while it rings or goes on. Refused (404
    to anyone else, 409 once it is over) so a credential is only ever made for a call."""
    require(me)
    from app.core.models import ChatCall
    call = db.query(ChatCall).filter(ChatCall.id == _uuid(call_id)).first()
    _party(call, me)
    if call.state == ENDED or _over(call):
        raise chat.ChatError(409, "This call has ended.")
    return ice_servers(me, relay=True)


# --------------------------------------------------------------------------- the live part

def nudge(user_id, call, event: str, *, actor=None, device=None, to_device=None, data=None, about_keys=None) -> None:
    """A call frame to ``user_id``'s own sessions: the call, what happened (``ring``, ``answered``, ``ended``,
    ``signal``), who did it, the tab it came from or is for, and for ``signal`` the cleaned setup message; in an
    encrypted call also ``can_take`` and ``check`` (``about_keys``: what they say, and to the caller, with
    ``answered`` the key of the tab that answered and with ``ended`` whose page is too old). Best-effort: never
    raises."""
    from app.core import socket_frames
    try:
        from app.api.api_server import _guarded_publish_many
        event_data = {"type": "call", "call_event": event, "call_id": str(call.id),
                      "conversation_id": str(call.conversation_id), "kind": call.kind, "state": call.state,
                      "owner_user_id": str(user_id)}
        if call.outcome:
            event_data["outcome"] = call.outcome
        if actor is not None:
            event_data["actor_id"] = str(actor)
        if device is not None:
            event_data["device"] = device
        if to_device is not None:
            event_data["to_device"] = to_device
        if data is not None:
            event_data["signal"] = data
        if about_keys is not None:
            event_data["about_keys"] = about_keys
        if call.answered_at is not None:
            # When it was answered, and the vault's clock as this is sent: the call's time on both pages.
            event_data["answered_at"] = chat._iso(call.answered_at)
            event_data["now"] = chat._iso(datetime.utcnow())
        frame = {"event": event_data}
        if socket_frames.worth_publishing(frame):
            _guarded_publish_many(socket_frames.EVENTS_CHANNEL, [json.dumps(frame)])
    except Exception as exc:  # noqa: BLE001 -- the pages ask again (alive) and catch up
        print(f"⚠ call frame not published: {type(exc).__name__}")


# --------------------------------------------------------------------------- retention

def prune_calls(p, *, model=None):
    """Ended calls older than chat_retention_days, as the messages are; nothing while it is 0 (kept)."""
    from app.core import retention
    from app.core import settings_registry as registry
    from app.core.models import ChatCall
    model = model or ChatCall
    days = cs.retention_days()
    if days is None:
        registry._say("The pruner's call job waits for the audit chain")
        return retention.JobResult()
    if not days:
        return retention.JobResult()
    cut = p.now - timedelta(days=days)
    return p.delete_in_batches(model, retention.deletable(model, p.now, model.created_at < cut, model.state == ENDED),
                               model.created_at)
