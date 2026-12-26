"""Group calls: audio and video calls among the people of a group conversation or of a room's channel.

Up to MAX_PEOPLE at once, each browser connected to each other one (a mesh): the sound and picture go between the
browsers over WebRTC, encrypted by them, or through the call relay where two cannot reach each other, and never
through this server. The server keeps that the call goes on and who is in it (each person's tab), and passes the
browsers' setup messages, each from one participant's tab to another participant's tab of the same call.

- ``start``: a member of the conversation starts the call (refused while calls or group calls are off, under the
  personal profile, outside a group conversation or a room's channel, in a closed room, and while the person is in
  a call already). A call already going on in that conversation is joined instead: one call per conversation.
- ``join``: a member of the conversation takes a place, refused once MAX_PEOPLE are in (counted under the
  conversation's lock, so two people taking the last place at once cannot both have it; the call's row is locked
  too). Starting takes the same conversation lock, which is what keeps it to one call per conversation: before the
  first call exists there is no call row to lock (tests/test_group_calls_pg.py forces both races). The same person joining from another tab
  (a reload) moves their place to that tab, and the others drop the old one.
- ``enter``: the way into a call that goes through a media server, for a page that says it waits (``waits``). Its
  start or join gives a place outside: not on the numbered list, so nobody's page gives it a key, and the media server
  sends it nothing. The page connects, and says that it is ready; only then is the person in the call: on the list and
  counted, and the others are rung if they are the first. Until then the people inside read who is joining. The place
  is kept, also in a full call, for WAIT_SECONDS. In a call between the browsers the list is what lets two pages
  connect, so there a person is in at once, and their page shows the waiting view; only the seventh, for whom the call
  moves up to the media server, waits outside until their own connection to it stands.
- ``leave``: the person's place ends. The call ends with its last person inside.
- ``alive``: each tab says it is still there every few seconds; a place silent for STALE_SECONDS has left (noticed
  whenever the call is next looked at, under its lock, so no timer runs on the server). The same word, sent at once,
  carries a press of Share or Stop (``screen``): the tab begins or stops showing its screen. One person at a time,
  read under the call's locks, so two people pressing at once cannot both begin; refused while showing a screen is
  turned off, the refusal in the answer, which is otherwise a tab's word like any other. The share ends with the
  place: the tab stops, moves to another tab, leaves, goes silent, or its person no longer counts (removed,
  suspended), and with the call. The screen itself goes between the browsers, as the picture does.
- ``carry``: a tab's message about the call's keys, passed on to whom it is for (app/core/call_keys.py; ``media``: the
  version the pages speak, None in a call begun before the update that brought the keys, which goes on without them).
  The people of a call are a numbered list (app/core/call_list.py): every change made here to who is in it, whichever
  request noticed it, ends with ``_settle``, which numbers it once.
- ``signal``: a setup message from the sender's tab to one other participant's tab, only while both are in the call
  and still members of its conversation, of the shapes WebRTC writes (app/core/calls.py clean_signal).

One call at a time for a person, across both kinds: a group call is refused to someone in a two-person call or
calling someone, and app/core/calls.py refuses a two-person call to someone in a group call. Both take the person's
turn first (calls._my_turn), then the conversation's lock, then the call's row, so they never wait in a circle. A
room's turn comes before all of those (app/core/rooms.py _turn: deleting a channel takes it, then the channel's lock,
then its call's row), and nothing that holds a conversation's lock or a call's row takes a room's turn.

Who may call follows the two-person calls (calls.refusal): an account from outside the vault (a room's guest), a
temporary credential and an administrator of the host are refused, as in a call between two.
"""
from __future__ import annotations

import json
import threading
import math
import uuid
from datetime import datetime, timedelta
from typing import NamedTuple, Optional

from app.core import call_keys
from app.core import call_list
from app.core import calls
from app.core import chat
from app.core import chat_settings as cs
from app.core import media_server

AUDIO = calls.AUDIO
VIDEO = calls.VIDEO
ACTIVE = "active"
ENDED = "ended"

# The most people in one group call between the browsers: each sends its sound and picture once per other person. One
# that goes through a media server holds more (most).
MAX_PEOPLE = 6
# A place outside is kept this long. Once RAN_OUT_EACH of a person's in one call came to nothing for all that time, one
# after the other, their next is given only as long after the last: nobody keeps a full call's last place from the rest.
WAIT_SECONDS = 60
RAN_OUT_EACH = 3
# A tab says it is there every ALIVE_SECONDS; silent this long, its place has left. As long as in a call between two: a
# tab that lost its connection tries as long to come back.
ALIVE_SECONDS = calls.ALIVE_SECONDS
STALE_SECONDS = calls.STALE_SECONDS
# When this process began to serve (mark_started, as the server's start ends; until then, when this module was
# loaded). No place is taken for silent for the time the server itself was away (a restart or an upgrade, and the
# start's own work before it answers): the sound and picture go on between the browsers meanwhile, and each tab says
# it is there again once the server answers, within ALIVE_SECONDS. A place silent since before then is counted from
# then (_stale).
_STARTED = datetime.utcnow()


def mark_started(now=None) -> None:
    """The server answers from now (called just before it starts to serve)."""
    global _STARTED
    _STARTED = now or datetime.utcnow()


# When a tab of a group call last said it was there (alive), in this process; None before the first since the start.
_LAST_HEARD = None
# When the server last found it had been cut off from the tabs (alive), in this process; None if never since the start.
_RESUMED = None
_GRACE_LOCK = threading.Lock()
# Each tab says it is there every ALIVE_SECONDS. When this process heard no tab for twice that, and then hears one that
# was itself silent that long, it was the server that could not hear them (its database away for a while, its own
# network), not everyone leaving every call at once: the sound and picture went on between the browsers meanwhile. Then
# no place is taken for silent for the time it could not hear, as after a start (_since). A call that merely begins on
# a quiet vault is not that: its first tab was heard a moment before. At most once in ABANDONED_SECONDS, so someone
# alone in a call with a tab that is gone cannot keep that tab's place by keeping quiet a while, again and again.
CUT_OFF_SECONDS = 2 * ALIVE_SECONDS

# The pruner ends a call only once everyone in it has been silent this long: far longer than the server can fail to
# hear the calls going on and have them go on, so a pass that comes as the server hears them again never ends them. A
# member who looks at the call ends it sooner (STALE_SECONDS).
ABANDONED_SECONDS = 10 * 60


def _heard(now, silent_since, *, tab: bool = True) -> None:
    """The server hears from a group call, before the call is swept. It hears again after it was cut off when no tab
    was heard for CUT_OFF_SECONDS and the places this request speaks for were silent that long too (``silent_since``:
    when the newest of them was last heard from; None when it speaks for none). A join, a leave from someone with no
    place left in the call, and a tab's word that it is there from a tab with no place of its own in it (its place
    ended, or moved to another tab), speak for the call's places; a start, a leave from someone with a place, and a
    tab's word from its own place, for the person's own. ``tab``: a tab with a place saying it is there, from which the
    next silence is counted; a join, a start, a leave and a tab with no place pass False, and only tell that the
    server hears again."""
    global _LAST_HEARD, _RESUMED
    cut = timedelta(seconds=CUT_OFF_SECONDS)
    with _GRACE_LOCK:
        last = _LAST_HEARD
        if tab:
            _LAST_HEARD = now
        if (last is not None and now - last > cut and silent_since is not None and now - silent_since > cut
                and (_RESUMED is None or now - _RESUMED > timedelta(seconds=ABANDONED_SECONDS))):
            _RESUMED = now


def _since():
    """From when places are counted silent at the earliest: the server's start (mark_started), or when it last heard
    again after it was cut off from the tabs (_heard)."""
    resumed = _RESUMED
    return _STARTED if resumed is None else max(_STARTED, resumed)


GROUP_CALLS_OFF = "Group calls are turned off on this vault."
NOT_HERE = "Group calls are not offered on this deployment."
FULL_AT = "This call is full: at most {} people can be in it at once."
FULL = FULL_AT.format(MAX_PEOPLE)
# Why a call holds no more than the browsers do between them, said after FULL_AT.
FELL_WHY = " The server for larger calls could not be reached during this call, so it stays at that number."
AWAY_WHY = " The server for larger calls cannot be reached just now. Try again in a moment."
NOT_FOUND = calls.NOT_FOUND
BUSY_TWO = "You are in a call already, maybe in another window. Hang up there first."
BUSY_GROUP = "You are in another group call. Leave it first."
ENDED_TEXT = "This call has ended."
NOT_THROUGH_SERVER = "This call goes between the browsers."
# The event of the line an ended call leaves in its conversation (chat._system).
LINE_EVENT = "group_call"
NOT_IN_CALL = "You are not in this call."
NOT_FROM_HERE = "You are not in this call from this window."
SHARING_OFF = "Showing a screen is turned off on this vault."
OTHER_WINDOW = "That person is not in this call from that window."
NO_KEYS = "This call has no keys of its own."
NOT_KEEPER = "Another page makes this call's secret now."
TOO_LARGE = "This call is too large to check."
ROUNDS_USED = "You have started this check as often as one person can in one call. Someone else can start it."
CHECK_OVER = "This check is over. Start a new one."
KEY_TAKEN = "This page could not join. Reload it, then join again."
WAIT_OVER = "Joining took too long. Try again."
RAN_OUT = "Joining this call did not work {} times. You can try again in {} seconds."
# Why a screen was not begun (alive, ``screen`` "begin"): someone else shows theirs; showing a screen is turned off;
# the tab has no place in the call (or the call ended); too many begun of late (the route's limit).
BEGIN_REFUSED = ("taken", "off", "gone", "limit")


# A name in a refusal, at most (a longer one, as an identity provider may give, is cut, with an ellipsis): the answer
# that carries it is padded to one size (REFUSAL_SIZE), which a name of any length could otherwise outgrow.
NAME_IN_REFUSAL = 64


def sharing_taken(name: str) -> str:
    """The refusal to someone who would show their screen while ``name`` shows theirs."""
    if len(name) > NAME_IN_REFUSAL:
        name = name[:NAME_IN_REFUSAL - 1] + "\u2026"
    return f"{name} is showing their screen. One person at a time can show a screen in a group call."


class Joined(NamedTuple):
    call: object
    created: bool           # the call was started by this request
    replaced: Optional[str]  # the tab this person's place moved from (a reload), or None
    ended: tuple = ()        # places found silent and left here: [(user_id, device)]
    swept: object = None     # a call found with everyone in it silent, ended here (to be told and audited as ended)
    view: Optional[dict] = None  # the call as this person sees it, read under the locks (who to connect to)
    swept_gone: tuple = ()   # the places of the ``swept`` call ended here: [(user_id, device)]
    swept_taken: bool = False  # the ``swept`` call ended by taking someone out, not everyone in it silent (_sweep_why)
    change: Optional[dict] = None  # the change to the call's numbered list (call_list.settle), to tell its people
    listed: Optional[dict] = None  # that list, read under the locks, for this tab
    waits: bool = False      # the place is outside: ``created``, ``change`` and a view from inside come with enter
    again: bool = False      # an entry said again: they were in already


class Left(NamedTuple):
    call: object
    left_now: bool          # this person's place ended in this request
    ended_now: bool         # the call ended in this request
    gone: tuple = ()        # other places found silent and left here: [(user_id, device)]
    outsider: bool = False  # the person is no longer a member: taken out, and answered as anyone outside
    taken: bool = False     # a call that ended here ended by taking someone out, not everyone in it silent (_sweep_why)
    refused: Optional[tuple] = None  # a screen not begun (alive): (why, from BEGIN_REFUSED; what the person is told)
    change: Optional[dict] = None  # the change to the call's numbered list (call_list.settle), to tell its people
    waited: bool = False    # a place of this person's outside ended in this request


class Signal(NamedTuple):
    call: object
    to_user: uuid.UUID
    to_device: str
    data: dict


def refusal(user) -> Optional[str]:
    """Why ``user`` may not take part in group calls now, or None."""
    why = calls.refusal(user)
    if why:
        return why
    from app.core import deployment_profile
    if deployment_profile.is_personal():
        return NOT_HERE
    if not cs.value(cs.GROUP_CALLS):
        return GROUP_CALLS_OFF
    return None


def require(user) -> None:
    why = refusal(user)
    if why:
        raise chat.ChatError(403, why)


def _standing(db, conversation_id, only=None) -> list:
    """The members of a conversation who may take part in its group calls now: active accounts, not locked by an
    administrator, that may use chats. A room's guests, accounts from outside the vault, and suspended or locked
    accounts are not. ``only``: asked of these people alone (a call has 50, its conversation may have a thousand)."""
    from app.core.models import ChatMember, User
    from app.services.auth_service import admin_locked
    q = (db.query(User).join(ChatMember, ChatMember.user_id == User.id)
         .filter(ChatMember.conversation_id == conversation_id))
    if only is not None:
        q = q.filter(User.id.in_(list(only)))
    return [u for u in q.all() if u.is_active and not admin_locked(u) and chat.refusal(u) is None]


def told(db, conversation_id, only=None) -> list:
    """The members of a conversation who hear of its group calls (_standing). A room's guests, accounts from outside
    the vault, and suspended or locked accounts are told nothing (they take no part). ``only``: of these people."""
    return [u.id for u in _standing(db, conversation_id, only)]


def _conversation(db, me, conversation_id):
    """The group conversation or room channel ``me`` is a member of and may reach now (chat.membership: the chat's
    and the room's rules, read again on every request), else ChatError."""
    conv, _ = chat.membership(db, conversation_id, me.id)
    if conv.kind != chat.GROUP:
        raise chat.ChatError(400, "A group call is made from a group conversation or a room's channel.")
    chat._room_open(db, conv)
    return conv


def _live_places(db, call_id, *, keys: bool = True):
    """The places of ``call_id`` not left, read again from the database (over any copy this session holds) after
    what this session changed is written, so a change made in this request is never read over. Without ``keys`` a
    place's full key is read only when it is asked for: 2 KB each, and most messages need none."""
    from sqlalchemy.orm import defer
    from app.core.models import ChatGroupCallParticipant as P
    db.flush()
    q = db.query(P).filter(P.call_id == call_id, P.left_at.is_(None))
    if not keys:
        q = q.options(defer(P.key))
    return q.populate_existing().order_by(P.joined_at).all()


def _inside(places) -> list:
    return [p for p in places if p.inside_at is not None]


def _keyed(places) -> list:
    """The places on the numbered list: those with a key, and nobody who waits outside."""
    return [p for p in _inside(places) if p.key_name]


def was_held(call) -> bool:
    """Whether anybody has been inside the call: its numbered list has had a first number (whoever is in a call without
    one never waited). One in which nobody ever was, was no call to the others: nobody was rung for it, no line is
    written, and nobody missed it. Not read from its places, which go with a deleted account."""
    return call.media is None or bool(call.number)


def people_inside(db, call_id) -> list:
    """The ids of who has a place in the call, but for those who wait outside."""
    from app.core.models import ChatGroupCallParticipant as P
    return [r[0] for r in db.query(P.user_id).filter(P.call_id == call_id, P.left_at.is_(None),
                                                     P.inside_at.isnot(None)).distinct().all()]


def _nobody_left(db, call) -> bool:
    """Whether ``call`` is over: nobody is inside, and somebody was, or nobody waits outside either."""
    places = _live_places(db, call.id)
    return not _inside(places) and (not places or was_held(call))


def _settle(db, call, now, **how) -> Optional[dict]:
    """After any change to who is in ``call`` (locked): the change to its numbered list, to tell its people, or None.
    A call from before the encryption has no list, and one that ended needs none."""
    if call.media is None or call.state != ACTIVE:
        return None
    return call_list.settle(call, _keyed(_live_places(db, call.id)), now, since=_since(), **how)


def _close(place, at) -> None:
    """``place`` ends: a screen shown ends with it, and nothing of its keys stays."""
    place.left_at = at
    place.sharing_at = None
    call_list.forget_place(place)


def _stale(place, now) -> bool:
    if place.inside_at is None:
        return now >= _waits_until(place)
    return now - max(place.seen_at, _since()) > timedelta(seconds=STALE_SECONDS)


def _waits_until(place):
    """When a place outside runs out, however often its tab is heard from."""
    return max(place.joined_at, _since()) + timedelta(seconds=WAIT_SECONDS)


def _members(db, call, places) -> set:
    """The people among ``places`` of ``call`` whose places count (_standing): a member removed from the conversation,
    or whose account was suspended or locked, counts no more at once."""
    return {str(uid) for uid in told(db, call.conversation_id, {p.user_id for p in places})}


def _present(db, call, now) -> list:
    """The places that count now: not left, not silent for STALE_SECONDS, and of a person still a member of the
    conversation who may take part (one removed from it, or suspended, is out of the call at once, before any sweep
    notices)."""
    places = _live_places(db, call.id)
    members = _members(db, call, places)
    return [p for p in places if not _stale(p, now) and str(p.user_id) in members]


def _sweep(db, call, now, *, end_empty: bool = True) -> list:
    """End the places of ``call`` silent for STALE_SECONDS; end the call when nobody is left (``end_empty``: not
    while a place is about to be taken in it). The call must be locked. Returns [(user_id, device)] of the places
    ended (_sweep_why)."""
    return _sweep_why(db, call, now, end_empty=end_empty)[0]


def _sweep_why(db, call, now, *, end_empty: bool = True) -> tuple:
    """_sweep, and whether a place it ended was still heard from and of someone who no longer counts (removed,
    suspended): a call it ended then ended as that place did, now, by taking its person out; else everyone in it had
    gone silent, and it ended when the last of them was heard from. Returns ([(user_id, device)], taken).

    A silent place left when its tab was last heard from, not when the sweep noticed (which may be days later, when
    someone next looks at the call); a place of someone no longer a member left now. A call the sweep ends ended
    when its last place left, so its recorded length is the time people were in it."""
    gone, taken = [], False
    places = _live_places(db, call.id)
    members = _members(db, call, places)
    for place in places:
        silent = _stale(place, now)
        if place.inside_at is None:
            # Never in the call, so nobody saw it leave; and when it ran out is what the next try is counted from.
            if silent or str(place.user_id) not in members:
                _close(place, _waits_until(place) if silent else now)
            continue
        if silent or str(place.user_id) not in members:
            _close(place, min(place.seen_at, now) if silent else now)
            gone.append((place.user_id, place.device))
            taken = taken or not silent
    if end_empty and call.state == ACTIVE and _nobody_left(db, call):
        _end(db, call, _last_left(db, call, now))
    return gone, taken


def _end(db, call, at) -> None:
    """End ``call`` (its conversation's lock held, then its own) at ``at``, and write its line in the conversation:
    who started it, when, how long it went on and how many people took part. The line is a message of the
    conversation, so a legal hold on it keeps the line after the retention deletes the call's own record. The starter
    is named in the line only, not as its sender: the request that ends a call is often someone else's, and a line
    sent as the starter would wait for their account's row while a deletion of that account waits for the call's."""
    from sqlalchemy import distinct, func
    from app.core.models import ChatConversation, ChatGroupCallParticipant as P, User
    call.state = ENDED
    call.ended_at = at
    call_list.forget_call(call)
    for place in _live_places(db, call.id):         # they waited outside
        _close(place, max(place.joined_at, at))
    db.flush()
    db.query(P).filter(P.call_id == call.id, P.rounds_begun.isnot(None)).update({P.rounds_begun: None},
                                                                               synchronize_session=False)
    if not was_held(call):
        return
    conv = chat._lock(db, call.conversation_id) or db.get(ChatConversation, call.conversation_id)
    if conv is None:
        return
    db.flush()
    people = (db.query(func.count(distinct(P.user_id))).filter(P.call_id == call.id, P.inside_at.isnot(None))
              .scalar() or 0)
    starter = db.get(User, call.started_by) if call.started_by is not None else None
    # Missed by every member who never joined it (chat._unread_counts).
    chat._system(db, conv, starter, LINE_EVENT, sent_by_actor=False, missed=True,
                 call=dict(summary(call), people=int(people), started_at=chat._iso(call.created_at)))


def closed_outcome(taken: bool) -> str:
    """What the audit row of a call the server ended says ended it (Left.taken, Joined.swept_taken)."""
    return "taken out" if taken else "everyone silent"


def _last_left(db, call, now):
    """When the last place of ``call`` (everyone has left) was left: never before the call began, never after
    ``now``; ``now`` when the call has no place at all (its people's accounts deleted)."""
    from sqlalchemy import func
    from app.core.models import ChatGroupCallParticipant as P
    db.flush()
    last = db.query(func.max(P.left_at)).filter(P.call_id == call.id, P.inside_at.isnot(None)).scalar()
    if last is None:
        return now
    return min(max(last, call.created_at), now)


def _locked_call(db, call_id):
    """The group call's row, locked until the transaction ends (PostgreSQL), after its conversation's lock; or
    None."""
    from app.core.models import ChatGroupCall
    cid = calls._uuid(call_id)
    row = db.query(ChatGroupCall.conversation_id).filter(ChatGroupCall.id == cid).first()
    if row is None:
        return None
    chat._lock(db, row[0])
    q = db.query(ChatGroupCall).filter(ChatGroupCall.id == cid).populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update()
    return q.first()


def live_place(db, user_id, now=None, *, but_call=None, heard_after=None):
    """The place ``user_id`` holds in a group call going on (not silent for STALE_SECONDS), or None; with
    ``heard_after``, only one heard from after that time. Read only."""
    from sqlalchemy import or_
    from app.core.models import ChatGroupCall, ChatGroupCallParticipant as P
    now = now or datetime.utcnow()
    q = (db.query(P).join(ChatGroupCall, ChatGroupCall.id == P.call_id)
         .filter(P.user_id == user_id, P.left_at.is_(None), ChatGroupCall.state == ACTIVE))
    if now - _since() > timedelta(seconds=STALE_SECONDS):                  # as _stale
        q = q.filter(P.seen_at >= now - timedelta(seconds=STALE_SECONDS))
    if now - _since() >= timedelta(seconds=WAIT_SECONDS):
        q = q.filter(or_(P.inside_at.isnot(None), P.joined_at > now - timedelta(seconds=WAIT_SECONDS)))
    if but_call is not None:
        q = q.filter(P.call_id != but_call)
    if heard_after is not None:
        q = q.filter(P.seen_at > heard_after)
    return q.first()


def going_on(db, conversation_id):
    """The group call going on in ``conversation_id``, as a copy that outlives its row: (call, [(user_id, device)] of
    its places, the members told of it), or None. Read only; for a conversation about to be deleted (with its calls)."""
    from types import SimpleNamespace
    from app.core.models import ChatGroupCall, ChatGroupCallParticipant as P
    call = (db.query(ChatGroupCall).filter(ChatGroupCall.conversation_id == conversation_id,
                                           ChatGroupCall.state == ACTIVE).first())
    if call is None:
        return None
    places = [(r[0], r[1]) for r in db.query(P.user_id, P.device).filter(
        P.call_id == call.id, P.left_at.is_(None), P.inside_at.isnot(None))]
    copy = SimpleNamespace(id=call.id, conversation_id=call.conversation_id, kind=call.kind, state=ENDED,
                           created_at=call.created_at, ended_at=None, room=call.room)
    return copy, places, told(db, conversation_id)


def places_of(db, user_id, *, conversations=None, room_id=None) -> list:
    """The places ``user_id`` holds in group calls going on: [(call_id, device)]; only in the conversations
    ``conversations``, or in the channels of the room ``room_id``, when given. Read only; for an account about to
    lose its standing, read before the change (a deleted account's places go with it)."""
    from app.core.models import ChatConversation, ChatGroupCall, ChatGroupCallParticipant as P
    q = (db.query(P.call_id, P.device).join(ChatGroupCall, ChatGroupCall.id == P.call_id)
         .filter(P.user_id == user_id, P.left_at.is_(None), ChatGroupCall.state == ACTIVE))
    if conversations is not None:
        q = q.filter(ChatGroupCall.conversation_id.in_([calls._uuid(c) for c in conversations]))
    if room_id is not None:
        q = (q.join(ChatConversation, ChatConversation.id == ChatGroupCall.conversation_id)
             .filter(ChatConversation.room_id == room_id))
    return [(r[0], r[1]) for r in q.all()]


def take_out(db, call_id, now=None) -> Optional[Left]:
    """Sweep ``call_id`` now, under its locks (the conversation's, then the call's; no person's turn, as leave): the
    places of everyone who no longer counts end here (an account suspended, locked or deleted a moment ago), and the
    call ends with its last place. None when the call is gone or over."""
    call = _locked_call(db, call_id)
    if call is None or call.state != ACTIVE:
        return None
    now = now or datetime.utcnow()
    gone, taken = _sweep_why(db, call, now)
    return Left(call, False, call.state == ENDED, tuple(gone), taken=taken, change=_settle(db, call, now))


def _in_two_person_call(db, me, now) -> bool:
    """Whether ``me`` is in a two-person call that goes on, or calling someone."""
    for live in calls._live(db, user_ids=[me.id]):
        if calls._over(live, now):
            continue
        if live.state == calls.ACTIVE or str(live.caller_id) == str(me.id):
            return True
    return False


def _not_in_another_call(db, me, now, *, but_call=None) -> None:
    """Refused (409) while ``me`` is in a two-person call that goes on, calling someone, or in another group call.
    Read under ``me``'s turn."""
    if _in_two_person_call(db, me, now):
        raise chat.ChatError(409, BUSY_TWO)
    if live_place(db, me.id, now, but_call=but_call) is not None:
        raise chat.ChatError(409, BUSY_GROUP)


def _went_into_another_call(db, me, now, *, but_call, since) -> bool:
    """Whether ``me`` went into another call after ``since`` (when a tab of theirs fell silent): a two-person call
    that goes on, or a place in another group call heard from after it (joined, moved to a tab, or taken up again
    then). A place last heard from before says nothing about where they went since (a dead tab's, still there while no
    place is taken for silent). Read under ``me``'s turn."""
    return (_in_two_person_call(db, me, now)
            or live_place(db, me.id, now, but_call=but_call, heard_after=since) is not None)


def _current(db, conversation_id):
    from app.core.models import ChatGroupCall
    q = (db.query(ChatGroupCall).filter(ChatGroupCall.conversation_id == conversation_id,
                                        ChatGroupCall.state == ACTIVE).populate_existing())
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update()
    return q.first()


def _path_of_new_call() -> str:
    """Which way a call that starts now goes: through the media server when this deployment runs one and it answers,
    else between the browsers (a mesh). Asked before any lock is taken: the answer may take a second."""
    if cs.value(cs.CALL_SMALL_DIRECT):
        return call_list.MESH
    at = media_server.server()
    return call_list.SERVER if at is not None and media_server.healthy_now(at) else call_list.MESH


def most(call) -> int:
    """The most people in ``call`` at once. A call between the browsers that may still move up holds as many as the
    media server, if that answers when the seventh comes."""
    if call.path == call_list.SERVER:
        return cs.value(cs.CALL_SERVER_PEOPLE)
    return max(MAX_PEOPLE, cs.value(cs.CALL_SERVER_PEOPLE)) if _may_move_up(call) else MAX_PEOPLE


def _may_move_up(call) -> bool:
    """Whether a call between the browsers may go through the media server from its seventh person on: an encrypted
    one, where small calls are kept direct and there is a media server, and never one that had to leave it. It moves
    once: nothing brings it back but that server's end."""
    # Only an encrypted call has a way at all.
    return (call.path == call_list.MESH and call.fell_at is None and call.state == ACTIVE
            and bool(cs.value(cs.CALL_SMALL_DIRECT)) and media_server.server() is not None)


def _server_answers(db, call, me) -> Optional[bool]:
    """Asked before any lock is taken (the answer may take a second), and only for a person who may be the seventh of
    ``call``: whether the media server answers, so that the call can move up for them (None: not asked). One place
    early, because somebody else may come first."""
    from app.core.models import ChatGroupCallParticipant as P
    if call is None or not _may_move_up(call):
        return None
    others = db.query(P.id).filter(P.call_id == call.id, P.left_at.is_(None), P.user_id != me.id).count()
    at = media_server.server()
    return media_server.healthy_now(at) if at is not None and others >= MAX_PEOPLE - 1 else None


def _take_place(db, me, call, device, now, key=None, *, answers: Optional[bool] = None, waits: bool = False) -> tuple:
    """``me`` takes a place in ``call`` (locked) from tab ``device``, in an encrypted call with that tab's public
    ``key``: (replaced tab or None, places swept, the way the call goes from now or None when it goes as before,
    whether the place is outside). ``answers``: the media server does (_server_answers), so a seventh person moves the
    call up to it. ``waits``: their page can wait outside, and does where the call goes through a media server or will
    for them; the place they hold inside, from another window, stays theirs until this one goes in (enter)."""
    gone = _sweep(db, call, now, end_empty=False)
    if call.state != ACTIVE:
        raise chat.ChatError(409, ENDED_TEXT)
    places = _live_places(db, call.id)
    mine = [p for p in places if str(p.user_id) == str(me.id)]
    name = call_keys.name_of(key) if key is not None else None
    if name is not None and any(p.key_name == name for p in places if p not in mine):
        raise chat.ChatError(409, KEY_TAKEN)            # one key for one person
    waits = waits and name is not None
    within = _inside(mine)
    for waiting in mine:
        if waiting.inside_at is None:                   # one place outside for a person: this one
            _close(waiting, now)
    if within and not (waits and call.path == call_list.SERVER):
        place = within[0]
        old = place.device
        for extra in within[1:]:
            _close(extra, now)
        # A join never comes from a page showing a screen: from another tab the screen was shown from the tab the place
        # moves from, and from the same tab (its leave lost on the way) the page begins the call again with none.
        place.sharing_at = None
        place.device = device
        place.seen_at = now
        if place.key_name != name:              # the same key again: a join whose answer was lost, and no change
            call_list.place_key(place, key, name, now)
        return (old if old != device else None), gone, None, False
    # Everybody else with a place, also outside: theirs is kept for them.
    others = len({str(p.user_id) for p in places if p not in mine})
    path = None
    if others >= MAX_PEOPLE and most(call) > MAX_PEOPLE and answers and _may_move_up(call):
        call.room = call.room or media_server.new_room()
        path = call_list.SERVER
    holds = most(call) if path or call.path == call_list.SERVER else MAX_PEOPLE
    if others >= holds:
        why = "" if call.path != call_list.MESH else FELL_WHY if call.fell_at else AWAY_WHY if answers is False else ""
        raise chat.ChatError(409, FULL_AT.format(holds) + why)
    if waits and (path or call.path == call_list.SERVER):
        _not_again_yet(db, me, call, now)
        _add_place(db, me, call, device, now, key, name, outside=True)
        return None, gone, None, True                   # the call moves up when they go in, not for a try
    _add_place(db, me, call, device, now, key, name)
    return None, gone, path, False


def _add_place(db, me, call, device, now, key, name, *, outside: bool = False) -> None:
    from sqlalchemy import null
    from app.core.models import ChatGroupCallParticipant as P
    place = P(id=uuid.uuid4(), call_id=call.id, user_id=me.id, device=device, joined_at=now, seen_at=now,
              inside_at=null() if outside else now)
    if name is not None:
        place.shown = me.username[:call_list.SHOWN]
        call_list.place_key(place, key, name, now)
    db.add(place)
    db.flush()


def _not_again_yet(db, me, call, now) -> None:
    """Refused (429) while the last RAN_OUT_EACH places of ``me``'s in ``call`` all came to nothing outside and the last
    ran out less than WAIT_SECONDS ago. One left, or given up for another try, ended before its time and is none of
    those; nor is one they came in with."""
    from app.core.models import ChatGroupCallParticipant as P
    db.flush()
    last = (db.query(P.inside_at, P.joined_at, P.left_at).filter(P.call_id == call.id, P.user_id == me.id)
            .order_by(P.joined_at.desc()).limit(RAN_OUT_EACH).all())
    wait = timedelta(seconds=WAIT_SECONDS)
    if len(last) < RAN_OUT_EACH or any(into is not None or left is None or left - joined < wait
                                       for into, joined, left in last):
        return
    seconds = math.ceil((max(left for _, _, left in last) + wait - now).total_seconds())
    if seconds > 0:
        raise chat.ChatError(429, RAN_OUT.format(RAN_OUT_EACH, seconds))


def start(db, me, conversation_id, kind: str, device: str, media=None, key=None, waits: bool = False) -> Joined:
    """Start a group call in a conversation from this tab, or join the one going on there. ``media``: the version of
    the calls' encryption the page speaks, with the tab's public ``key`` (call_keys.page_version). ``waits``: the page
    can wait outside (enter)."""
    from app.core.models import ChatGroupCall
    require(me)
    device = calls._device(device)
    version = call_keys.page_version(media)
    key = call_keys.clean_key(key) if version is not None else None
    if kind not in calls.KINDS:
        raise chat.ChatError(400, "A call is audio or video.")
    if kind == VIDEO and not cs.value(cs.CALL_VIDEO):
        raise chat.ChatError(403, "Video calls are turned off on this vault. You can make an audio call.")
    conv = _conversation(db, me, conversation_id)
    path = _path_of_new_call() if version is not None else None
    answers = _server_answers(db, current_for(db, me, conversation_id), me)
    calls._my_turn(db, me.id)
    chat._lock(db, conv.id)
    _conversation(db, me, conv.id)          # again, under the lock a removal takes too
    now = datetime.utcnow()
    call = _current(db, conv.id)
    swept = None
    swept_taken = False
    gone = []
    swept_gone = []
    if call is not None:
        # Only the person's own place speaks for the server hearing again here (a page reloaded meanwhile): a call
        # found where someone starts one, with nobody in it heard from for a while, is one its people left without a
        # word (its card showed nobody in it), not one the server could not hear.
        own = [p.seen_at for p in _live_places(db, call.id) if str(p.user_id) == str(me.id)]
        _heard(now, max(own, default=None), tab=False)
        old_gone, swept_taken = _sweep_why(db, call, now)
        if call.state != ACTIVE:
            swept, call = call, None          # it ended now, nobody in it who counts: told and audited as ended
            swept_gone = old_gone
        else:
            gone, swept_taken = old_gone, False
            call_keys.same_kind(call.media, version)
    _not_in_another_call(db, me, now, but_call=call.id if call is not None else None)
    held = call is not None and was_held(call)
    if call is None:
        call = ChatGroupCall(id=uuid.uuid4(), conversation_id=conv.id, started_by=me.id, kind=kind, state=ACTIVE,
                             created_at=now, media=version)
        call.path = path
        if path == call_list.SERVER:
            call.room = media_server.new_room()
        db.add(call)
        db.flush()
    replaced, more, up, outside = _take_place(db, me, call, device, now, key, answers=answers, waits=waits)
    change = _settle(db, call, now, path=up)
    return Joined(call, not held and not outside, replaced, tuple(gone) + tuple(more), swept,
                  call_dict(db, call, me.id, now), tuple(swept_gone), swept_taken, change, _listed(db, call), outside)


def _listed(db, call) -> Optional[dict]:
    """The numbered list of ``call`` (locked), or None for a call from before the encryption."""
    return call_list.listed(call, _keyed(_live_places(db, call.id))) if call.media is not None else None


def join(db, me, call_id, device: str, media=None, key=None, waits: bool = False) -> Joined:
    """Take a place in a group call going on, from this tab (``media``, ``key``, ``waits``: as for ``start``)."""
    from app.core.models import ChatGroupCall
    require(me)
    device = calls._device(device)
    version = call_keys.page_version(media)
    key = call_keys.clean_key(key) if version is not None else None
    peek = db.get(ChatGroupCall, calls._uuid(call_id))
    if peek is None:
        raise chat.ChatError(404, NOT_FOUND)
    _conversation(db, me, peek.conversation_id)
    answers = _server_answers(db, peek, me)
    calls._my_turn(db, me.id)
    call = _locked_call(db, call_id)
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    _conversation(db, me, call.conversation_id)          # again, under the locks
    if call.state == ACTIVE:
        call_keys.same_kind(call.media, version)
    now = datetime.utcnow()
    # The people of the call this person saw going on (its card shows only a call someone is in), nobody heard from
    # for a while, when the server heard no tab either: the server was the one cut off (_heard), and a join that is the
    # first request it hears after takes nobody's place for silent.
    _heard(now, max((p.seen_at for p in _live_places(db, call.id)), default=None), tab=False)
    _not_in_another_call(db, me, now, but_call=call.id)
    held = was_held(call)
    replaced, gone, up, outside = _take_place(db, me, call, device, now, key, answers=answers, waits=waits)
    change = _settle(db, call, now, path=up)
    # Who is in the call is read here, under the locks: a person who joins after this commits is not in it, and
    # offers to this tab; this tab offers only to the people already in. Read after the commit, two people joining
    # at once could each find the other and both offer.
    return Joined(call, not held and not outside, replaced, tuple(gone), None, call_dict(db, call, me.id, now),
                  change=change, listed=_listed(db, call), waits=outside)


def enter(db, me, call_id, device: str) -> Joined:
    """This tab, which waited outside, is ready: its person is in the call from now. One change of the numbered list,
    in which their window before, if they had one inside, goes; and the call's way up to the media server, when this is
    the seventh person of one between the browsers. ``created``: they are the first, and the others are rung. Said
    again (its answer was lost), it changes nothing."""
    from app.core.models import ChatGroupCall
    require(me)
    device = calls._device(device)
    peek = db.get(ChatGroupCall, calls._uuid(call_id))
    if peek is None:
        raise chat.ChatError(404, NOT_FOUND)
    _conversation(db, me, peek.conversation_id)
    call = _locked_call(db, call_id)
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    _conversation(db, me, call.conversation_id)          # again, under the locks
    now = datetime.utcnow()
    mine = [p for p in _live_places(db, call.id) if str(p.user_id) == str(me.id)]
    _heard(now, max((p.seen_at for p in mine), default=None), tab=False)
    gone = _sweep(db, call, now)
    if call.state != ACTIVE:
        raise chat.ChatError(409, ENDED_TEXT)
    places = _live_places(db, call.id)
    place = next((p for p in places if str(p.user_id) == str(me.id) and p.inside_at is None and p.device == device),
                 None)
    if place is None:
        _from(_inside(places), me, device, WAIT_OVER)    # in already, or their place ran out
        return Joined(call, False, None, tuple(gone), None, call_dict(db, call, me.id, now),
                      change=_settle(db, call, now), listed=_listed(db, call), again=True)
    path = None
    if call.path == call_list.MESH and len({p.user_id for p in _inside(places)} - {me.id}) >= MAX_PEOPLE:
        if not call.room or not _may_move_up(call):      # it fell back to the browsers while they waited
            raise chat.ChatError(409, FULL_AT.format(MAX_PEOPLE) + (FELL_WHY if call.fell_at else ""))
        path = call_list.SERVER
    first = not was_held(call)
    replaced = None
    for before in _inside(places):
        if str(before.user_id) == str(me.id):
            replaced = before.device if before.device != device else replaced
            _close(before, now)
    place.inside_at = place.joined_at = place.seen_at = place.key_at = now
    if first:
        call.started_by, call.created_at = me.id, now
    change = _settle(db, call, now, path=path)
    return Joined(call, first, replaced, tuple(gone), None, call_dict(db, call, me.id, now), change=change,
                  listed=_listed(db, call))


def _member_or_404(db, me, call):
    """The call's conversation, when ``me`` is still a member who may reach it, else ChatError (404 to anyone else,
    as if the call did not exist)."""
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    return _conversation(db, me, call.conversation_id)


def leave(db, me, call_id, device: Optional[str] = None, *, sweep: bool = True) -> Left:
    """End this person's place (from the tab in it; without a tab's name, any of theirs). Always allowed while the
    person is a member, so a call can be left after group calls were turned off. Without ``sweep`` (a leave let
    through while the tabs saying they are there are refused) only this person's place ends: places gone silent
    meanwhile stay, and the call ends only when no place at all is left."""
    from app.core.models import ChatGroupCall
    peek = db.get(ChatGroupCall, calls._uuid(call_id))
    if peek is None:
        raise chat.ChatError(404, NOT_FOUND)
    chat.membership(db, peek.conversation_id, me.id)
    call = _locked_call(db, call_id)
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    now = datetime.utcnow()
    if sweep:
        # The person's own place speaks for the server hearing again: a leave that is the first request after the
        # server could not hear the tabs takes nobody else's place for silent. With no place of their own (it ended
        # as silent while their tab could not reach the server, and their page was not told), they speak for the
        # call's places, as a join does: their page saw the call going on.
        own = [p.seen_at for p in _live_places(db, call.id) if str(p.user_id) == str(me.id)]
        if not own:
            own = [p.seen_at for p in _live_places(db, call.id)]
        _heard(now, max(own, default=None), tab=False)
    return _leave_locked(db, me, call, device, now, sweep=sweep)


def _leave_locked(db, me, call, device, now, *, sweep: bool = True) -> Left:
    was = call.state
    gone, left, waited = [], False, False
    swept, taken = _sweep_why(db, call, now) if sweep else ((), False)
    for uid, d in swept:
        if str(uid) == str(me.id) and device is not None and d == device:
            # This tab's own place, ended as silent a moment ago (it could not reach the server for a while): the
            # leave is still this person's own (its time is when the tab was last heard from).
            left = True
        else:
            gone.append((uid, d))
    for place in _live_places(db, call.id):
        if str(place.user_id) == str(me.id) and (device is None or place.device == device):
            waited = waited or place.inside_at is None
            left = left or place.inside_at is not None
            _close(place, now)
    if call.state == ACTIVE and _nobody_left(db, call):
        _end(db, call, now)
    return Left(call, left, was == ACTIVE and call.state == ENDED, tuple(gone), taken=taken,
                change=_settle(db, call, now), waited=waited)


def alive(db, me, call_id, device: str, *, sharing: Optional[bool] = None, screen: Optional[str] = None) -> Left:
    """This tab is still in the call. Answers the call as it stands; a person no longer a member of the conversation
    (removed, the room left or closed) is taken out of the call here. ``sharing`` False: the tab shows no screen
    (its stop may have been lost on the way), and its place shows none from now; also so while showing a screen is
    turned off. Not when the place began showing one after this word arrived (it waited for the call's locks
    meanwhile, as a begin went through): the word is older than the share.

    ``screen``: a press of Share ("begin"), carried by this word so that nothing on its way (the request's path, its
    answer's status) tells it from any other; "stop" is read as ``sharing`` False, the word a Stop rides in. Begin
    is read after the call is swept, under the same locks: refused (``refused``, the answer stays a tab's word) while
    someone else in the call shows a screen, while showing a screen is turned off, or when the tab has no place in
    the call. Nothing about a screen shown is recorded: no audit row, and the place keeps only, while it goes on,
    since when (so one person at a time shows one); it ends with the place, or when they stop."""
    if screen not in (None, "begin", "stop"):
        raise chat.ChatError(400, "Not a screen to begin or stop.")
    if screen == "stop":
        sharing = False
    arrived = datetime.utcnow()
    require(me)
    device = calls._device(device)
    from app.core.models import ChatGroupCall, ChatGroupCallParticipant as P
    peek = db.get(ChatGroupCall, calls._uuid(call_id))
    if peek is None:
        raise chat.ChatError(404, NOT_FOUND)
    held = db.query(P.device, P.seen_at).filter(P.call_id == peek.id, P.user_id == me.id, P.left_at.is_(None)).all()
    if not held:
        # Someone with no place in the call: a member, or nothing is done (no lock is taken, nothing swept).
        chat.membership(db, peek.conversation_id, me.id)
    # This tab's place, silent long enough that the person may have gone into another call meanwhile (from another tab):
    # it is kept only if they did not, read under their turn, which a start or a join takes too (_my_turn, before the
    # locks below), so the two cannot both go through. Counted from the tab's own last word, also just after a start
    # or an outage (when no place is taken for silent): the person may have gone into another call before.
    late = any(d == device and datetime.utcnow() - seen > timedelta(seconds=STALE_SECONDS - 10) for d, seen in held)
    if late:
        calls._my_turn(db, me.id)
    call = _locked_call(db, call_id)
    if call is None:
        raise chat.ChatError(404, NOT_FOUND)
    now = datetime.utcnow()
    try:
        _conversation(db, me, call.conversation_id)
    except chat.ChatError:
        out = _leave_locked(db, me, call, None, now)
        # Their own place, still heard from, ended here: taken out (a call it ends, ends so).
        return Left(out.call, out.left_now, out.ended_now,
                    out.gone + ((me.id, device),) if out.left_now else out.gone, outsider=True,
                    taken=out.taken or out.left_now, change=out.change)
    was = call.state
    # This tab is heard from first, then the call is swept: a tab back after it could not reach the server (its own
    # network, or the server away) keeps its place, and only the places still silent end. When the server had heard no
    # tab for a while, and this tab was silent as long, it was the one cut off, and nothing is swept until the others
    # could be heard again (_heard).
    mine = [p for p in _live_places(db, call.id) if str(p.user_id) == str(me.id) and p.device == device]
    if mine:
        _heard(now, max(p.seen_at for p in mine))
    else:
        # A tab with no place in the call (it ended as silent while the tab could not reach the server, and its page
        # was not told): not a tab heard from, from which the next silence is counted. It speaks for the call's places,
        # as a join does, so when it is the first request after the server could not hear the tabs, nobody's place is
        # taken for silent, here or in the other calls.
        _heard(now, max((p.seen_at for p in _live_places(db, call.id)), default=None), tab=False)
    for place in mine:
        silent = now - place.seen_at > timedelta(seconds=STALE_SECONDS)
        if silent and (not late or _went_into_another_call(db, me, now, but_call=call.id, since=place.seen_at)):
            # Gone silent, and into another call meanwhile: not heard from here, it ends as any silent place (below,
            # or once no place is spared for silent any more).
            continue
        # Whether the place counted until now: silent for long, but not while the server could not hear the tabs
        # (after an outage, or a restart, its silence is not counted; _stale reads that, once _heard above has
        # decided whether the server is resuming).
        counted = not _stale(place, now)
        place.seen_at = now
        # A place taken up again after it did not count shows no screen: meanwhile someone else may have begun showing
        # theirs. A page still showing one asks again (its next word), under the one-at-a-time check. The same when
        # another place began showing one after this place did, as it can only have while this one did not count
        # (after an outage that began then, both count again): the later one began under the check, so it is the one
        # kept, whichever of the two tabs is heard from first.
        stopped = sharing is False and not (place.sharing_at is not None and place.sharing_at > arrived)
        if (not counted or stopped or not cs.value(cs.CALL_SCREEN)
                or (place.sharing_at is not None
                    and any(p.sharing_at is not None and p.sharing_at > place.sharing_at
                            for p in _present(db, call, now) if p is not place))):
            place.sharing_at = None
    gone, taken = _sweep_why(db, call, now)
    refused = _begin(db, me, call, device, now, arrived) if screen == "begin" else None
    return Left(call, False, was == ACTIVE and call.state == ENDED, tuple(gone), taken=taken, refused=refused,
                change=_settle(db, call, now))


def _begin(db, me, call, device, now, arrived) -> Optional[tuple]:
    """This tab begins showing its screen in ``call`` (locked, swept): None, or why not (Left.refused). Only while
    showing a screen is on, and only while nobody else in the call shows one (naming them). The share is noted from
    when the begin arrived (``arrived``), not from when it had the locks: a word that the tab shows none, read after
    it, ends it if it arrived after the begin did, however long the begin waited for the locks."""
    if call.state != ACTIVE:
        return ("gone", ENDED_TEXT)
    places = _inside(_present(db, call, now))
    mine = next((p for p in places if str(p.user_id) == str(me.id) and p.device == device), None)
    if mine is None:
        return ("gone", NOT_FROM_HERE)
    if not cs.value(cs.CALL_SCREEN):
        return ("off", SHARING_OFF)
    other = _sharer([p for p in places if p is not mine])
    if other is not None:
        name = chat._usernames(db, [other.user_id]).get(str(other.user_id)) or "Someone"
        return ("taken", sharing_taken(name))
    if mine.sharing_at is None:
        mine.sharing_at = min(arrived, now)
    return None


# Network candidates in one setup message, at most: a page sends those it found in the last moment together, so a
# mesh of six does not send each of its many candidates as a request of its own.
MAX_CANDIDATES = 30
MAX_GEN = calls.MAX_GEN


def clean_signal(data) -> dict:
    """A setup message as calls.clean_signal rebuilds it, or a batch of network candidates (``candidates``: each one
    rebuilt the same way, at most MAX_CANDIDATES). Either may say which of the sender's connections it comes from
    (calls.numbered)."""
    if isinstance(data, dict) and data.get("type") == "candidates":
        items = data.get("candidates")
        if not isinstance(items, list) or not 0 < len(items) <= MAX_CANDIDATES:
            raise chat.ChatError(400, "Not a batch of network candidates.")
        out = {"type": "candidates",
               "candidates": [calls.clean_signal({"type": "candidate", "candidate": c})["candidate"] for c in items]}
    else:
        out = calls.clean_signal(data)
    return calls.numbered(out, data)


def signal(db, me, call_id, device: str, to_user, to_device: str, data) -> Signal:
    """A setup message from this person's tab in the call to another participant's tab in the same call. Both must
    hold their places now, and the sender must still be a member of the conversation; anything else is refused."""
    require(me)
    device = calls._device(device)
    to_device = calls._device(to_device)
    cleaned = clean_signal(data)
    calls.short_enough(cleaned)
    # A picture goes while video or showing a screen is on, as in a call between two: a session description cannot
    # tell a camera from a screen, so with video off the page sends no camera. With both off, no picture at all.
    if (cleaned["type"] in ("offer", "answer") and not cs.value(cs.CALL_VIDEO) and not cs.value(cs.CALL_SCREEN)
            and calls._sends_video(cleaned["sdp"])):
        raise chat.ChatError(403, "Video and screen sharing are turned off in calls on this vault.")
    from app.core.models import ChatGroupCall
    call = db.query(ChatGroupCall).filter(ChatGroupCall.id == calls._uuid(call_id)).first()
    _member_or_404(db, me, call)
    if call.state != ACTIVE:
        raise chat.ChatError(409, ENDED_TEXT)
    now = datetime.utcnow()
    places = _inside(_present(db, call, now))
    mine = _from(places, me, device)
    if call.media is not None:
        if call.path != call_list.MESH:
            raise chat.ChatError(409, "This call does not go between the browsers.")
        call_keys.halves(cleaned, data)
        _own_key(cleaned, mine)
    target = calls._uuid(to_user, "No such person in this call.")
    if str(target) == str(me.id):
        raise chat.ChatError(400, "A setup message goes to another person in the call.")
    if not any(str(p.user_id) == str(target) and p.device == to_device for p in places):
        raise chat.ChatError(409, OTHER_WINDOW)
    return Signal(call, target, to_device, cleaned)


def _from(places, me, device, why: str = NOT_FROM_HERE):
    """``me``'s place in the call from tab ``device``, among those that count now, else ChatError (409, ``why``)."""
    place = next((p for p in places if str(p.user_id) == str(me.id) and p.device == device), None)
    if place is None:
        raise chat.ChatError(409, why)
    return place


def _own_key(message, place) -> None:
    """An offer carries the key its tab joined with, the one the others were told."""
    if message.get("key", place.key) != place.key:
        raise chat.ChatError(400, "A call setup message with another key.")


# --------------------------------------------------------------------------- the keys of an encrypted call

class Each(dict):
    """A message of their own for each person: {user: message}."""


class Carried(NamedTuple):
    call: object
    sends: tuple                     # what to pass on: [(event, {user: tab} or None for all in it, message or Each)]
    change: Optional[dict] = None    # the change to the numbered list it brought about
    answer: Optional[dict] = None    # what the tab itself is told
    holds: Optional[int] = None      # the number whose secret this tab has now confirmed to hold


def _row(db, call_id, *, read: bool = False):
    """The call's row alone, locked until the transaction ends (``read``: only against changes), or None. Its
    conversation's lock is not taken: a message about keys writes no line there and ends no call, and fifty tabs that
    confirm a secret do not hold up the conversation. Nothing that holds this lock then waits for the conversation's."""
    from app.core.models import ChatGroupCall
    q = db.query(ChatGroupCall).filter(ChatGroupCall.id == calls._uuid(call_id)).populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update(read=read)
    return q.first()


def not_awaited(db) -> None:
    """This transaction's commit does not wait until the disk has it (PostgreSQL). For what the pages of a call say
    again and again and what nobody was promised: that a tab is there, that it holds the secret, that the keeper is at
    work. Most come one after the other under the call's lock, fifty for each change, and on a slow disk each would
    wait a tenth of a second for the one before. What a server that loses its power forgets is less than a second of
    it, and the next change makes up for it. Never for a change to the list: two of those with one number
    would be two secrets with one number."""
    if db.get_bind().dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("SET LOCAL synchronous_commit TO off"))


def _encrypted(db, me, call_id, *, lock=None):
    """The encrypted call ``me`` may reach, going on, with the row's lock when asked ("read", "write")."""
    from app.core.models import ChatGroupCall
    call = db.get(ChatGroupCall, calls._uuid(call_id))
    _member_or_404(db, me, call)
    if lock is not None:
        call = _row(db, call_id, read=lock == "read")
        if call is None:
            raise chat.ChatError(404, NOT_FOUND)
    if call.state != ACTIVE:
        raise chat.ChatError(409, ENDED_TEXT)
    if call.media is None:
        raise chat.ChatError(409, NO_KEYS)
    return call


def keys_of(db, me, call_id, device: str) -> dict:
    """The numbered list, to a tab in the call. The number and the places are read under the call's lock: read one
    after the other without it, a list could carry the number of the change before."""
    require(me)
    device = calls._device(device)
    call = _encrypted(db, me, call_id, lock="read")
    _from(_keyed(_present(db, call, datetime.utcnow())), me, device)
    return _listed(db, call)


def carry(db, me, call_id, device: str, data) -> Carried:
    """A message about the call's keys from this tab, which must hold its place: checked for form and size
    (call_keys.clean) and passed on to whom it is for. The vault sets who it is from.

    - ``pair``: one side's half of a pair's secret, to one other tab, named by its key.
    - ``secrets``: the call's secret, sealed for each of the others; each tab gets its own. From the keeper only. One
      for somebody no longer on the list is left out.
    - ``tag`` and ``no-secret``: what this tab holds; the keeper may change for it (call_list). ``stopped``: it holds
      nothing any more, and makes no secret for the others.
    - ``check``: a step of the check that nobody is in the middle. The vault numbers the rounds."""
    require(me)
    device = calls._device(device)
    message = call_keys.clean(data)
    kind = message["type"]
    if kind == "tag":
        agreed = _agrees(db, me, call_id, device, message)
        if agreed is not None:
            return agreed
    begin = kind == "check" and message["kind"] == "begin"
    changes = "write" if begin or kind in ("secrets", "tag", "no-secret", "stopped") else None
    call = _encrypted(db, me, call_id, lock=changes)
    now = datetime.utcnow()
    if kind in ("tag", "no-secret", "stopped"):
        return _holds(db, call, me, device, message, now)
    present = _keyed(_present(db, call, now))
    mine = _from(present, me, device)
    if kind == "check":
        return (_begin_check(db, call, mine, present, now, message.get("after")) if begin
                else _check(call, mine, present, message))
    if call.path != call_list.SERVER:
        raise chat.ChatError(409, NOT_THROUGH_SERVER)
    if kind == "pair":
        return _pair(db, call, mine, present, message, now)
    return _secrets(call, mine, present, message, now)


def _agrees(db, me, call_id, device, message) -> Optional[Carried]:
    """A tab says that it holds the keeper's secret (call_list.agrees), else None and nothing is written. The call's
    row is only shared with the others who say so, so fifty of them do not wait for one another; whatever changes the
    call waits for them, and they for it. Looked at first without the lock: when the keeper has not said its own mark
    yet, this one is for ``_holds``, which must not find the row shared by itself."""
    from sqlalchemy import and_, or_
    from sqlalchemy.orm import defer
    from app.core.models import ChatGroupCallParticipant as P

    def look(call, note):
        if call is None or call.state != ACTIVE or call.media is None or call.path != call_list.SERVER:
            return False
        rows = (db.query(P).options(defer(P.key)).populate_existing()
                .filter(P.call_id == call.id, P.left_at.is_(None), P.key_name.isnot(None), P.inside_at.isnot(None),
                        or_(P.key_name == call.keeper, and_(P.user_id == me.id, P.device == device))).all())
        keeper = next((p for p in rows if p.key_name == call.keeper), None)
        mine = next((p for p in rows if p.user_id == me.id and p.device == device), None)
        if keeper is None or mine is None or _stale(mine, datetime.utcnow()):
            return False
        if not note:
            return mine is not keeper and keeper.tag_n == message["n"] and keeper.tag == message["tag"]
        return bool(_members(db, call, [mine])) and call_list.agrees(call, keeper, mine, message["n"], message["tag"])

    if not look(_encrypted(db, me, call_id), False):
        return None
    call = _row(db, call_id, read=True)
    if look(call, True):
        return Carried(call, (), None, {"n": call.number}, message["n"])
    db.rollback()                        # lets go of the shared row, or two of these would wait for each other
    return None


def _holds(db, call, me, device, message, now) -> Carried:
    """What this tab holds, or that it holds nothing. Everyone in the call sends one for every change, one after the
    other under the call's lock: with 50 people that is what a call costs most, so the places are read once, and of
    the people only the sender is asked whether they still count (_present asks it of all)."""
    places = _keyed(_live_places(db, call.id, keys=False))
    mine = _from([p for p in places if str(p.user_id) == str(me.id) and not _stale(p, now)], me, device)
    if not _members(db, call, [mine]):
        raise chat.ChatError(409, NOT_FROM_HERE)
    if call.path != call_list.SERVER:
        raise chat.ChatError(409, NOT_THROUGH_SERVER)
    kind, had = message["type"], mine.confirmed
    if kind == "stopped":
        return Carried(call, (), call_list.stopped(call, places, mine, now, _since()), {"n": call.number})
    if kind == "tag":
        change, steps = call_list.tag(call, places, mine, message["n"], message["tag"], now, _since())
    else:
        change, steps = call_list.ask(call, places, mine, message["n"], now, _since())
    return Carried(call, tuple(("step", None, {"n": call.number, "name": name, "step": step})
                               for name, step in steps), change, {"n": call.number},
                   # Its first word of it only: said again it tells nobody anything.
                   mine.confirmed if kind == "tag" and mine.confirmed not in (None, had) else None)


def all_hold(db, call_id, n) -> bool:
    """Whether everybody the secret ``n`` was made for has said that they hold it: it is the newest list's still, and
    everyone on that list whose page holds secrets at all has confirmed it, the keeper too. Asked after the commit of
    each who says so: of the last two at one moment, the later one sees both. Their pages then use the secret at once
    and wait no longer for one another. One silent or out of step, and they wait out their second."""
    from sqlalchemy import or_
    from app.core.models import ChatGroupCall as C, ChatGroupCallParticipant as P
    missing = (db.query(P.id).filter(P.call_id == C.id, P.left_at.is_(None), P.key_name.isnot(None),
                                     P.inside_at.isnot(None), P.stopped.isnot(True),
                                     or_(P.confirmed.is_(None), P.confirmed != n)).exists())
    return db.query(C.id).filter(C.id == call_id, C.state == ACTIVE, C.path == call_list.SERVER, C.number == n,
                                 ~missing).first() is not None


def _pair(db, call, mine, present, message, now) -> Carried:
    _own_key(message, mine)
    target = next((p for p in present if p.key_name == message["to"] and p is not mine), None)
    if target is None:
        raise chat.ChatError(409, OTHER_WINDOW)
    if (mine.key_name == call.keeper and call.owed_at is not None
            and (call.keeper_paired_at is None or call.keeper_paired_at < call.owed_at)):
        # Once for each change: the keeper is at work on it. Not when another keeper was named meanwhile.
        from app.core.models import ChatGroupCall as C
        db.query(C).filter(C.id == call.id, C.keeper == mine.key_name).update({C.keeper_paired_at: now},
                                                                              synchronize_session=False)
    return Carried(call, (("pair", {target.user_id: target.device}, dict(message, **{"from": mine.key_name})),))


def _secrets(call, mine, present, message, now) -> Carried:
    n = message["n"]
    if mine.key_name != call.keeper or not call_list.current(call, n):
        raise chat.ChatError(409, NOT_KEEPER)
    call_list.sent(call, n, now)
    by_name = {p.key_name: p for p in present if p is not mine}
    to, each = {}, Each()
    for name, sealed in message["sealed"]:
        if name in by_name:
            to[by_name[name].user_id] = by_name[name].device
            each[by_name[name].user_id] = {"n": n, "from": mine.key_name, "sealed": sealed}
    return Carried(call, (("secret", to, each),) if to else (), None, {"n": call.number})


def _begin_check(db, call, mine, present, now, after) -> Carried:
    from sqlalchemy import func
    from app.core.models import ChatGroupCallParticipant as P
    if len(present) > call_list.CHECK_PEOPLE:
        raise chat.ChatError(409, TOO_LARGE)
    db.flush()
    begun = db.query(func.sum(P.rounds_begun)).filter(P.call_id == call.id, P.user_id == mine.user_id).scalar() or 0
    number, now_begun = call_list.begin_round(call, mine, int(begun), now, after)
    if number is None:
        raise chat.ChatError(429, ROUNDS_USED)
    told_all = (("check", None, {"kind": "round", "round": number, "from": mine.key_name}),) if now_begun else ()
    return Carried(call, told_all, None, {"round": number})


def _check(call, mine, present, message) -> Carried:
    different = message["kind"] == "different"
    if message["round"] != call.round or (call.round_at is None and not different):
        raise chat.ChatError(409, CHECK_OVER)
    if different and not any(p.key_name == message["name"] for p in present if p is not mine):
        raise chat.ChatError(409, OTHER_WINDOW)
    out = {k: v for k, v in message.items() if k != "type"}
    out["from"] = mine.key_name
    return Carried(call, (("check", {p.user_id: p.device for p in present if p is not mine}, out),))


def fall_back(db, call_id, now=None) -> Optional[Carried]:
    """The media server is gone: the call goes on between the browsers, for everyone at once and for good, as one
    numbered change. None when it does not go through one, is over, or has more people than a mesh holds (it waits).
    The caller asked the media server itself; a tab's word alone is not enough."""
    call = _row(db, call_id)
    if call is None or call.state != ACTIVE or call.path != call_list.SERVER:
        return None
    places = _keyed(_live_places(db, call.id))
    if len(places) > MAX_PEOPLE:
        return None
    now = now or datetime.utcnow()
    call.fell_at = now                      # it does not go there again (_may_move_up)
    return Carried(call, (), call_list.settle(call, places, now, path=call_list.MESH, since=_since()))


# --------------------------------------------------------------------------- through the media server

class Passage(NamedTuple):
    """What the media server is told of one place in a call: never who it is."""
    room: str                        # the room's name there, random
    name: str                        # the name of the tab's key
    sources: list                    # what it may send
    people: int                      # the most in the room
    hears: bool = True               # False: its person waits outside, and is sent nothing


def passage(db, me, call_id, device: str) -> Passage:
    """The place of ``me``'s tab in a call that goes through the media server, else ChatError. Read only."""
    require(me)
    device = calls._device(device)
    call = _encrypted(db, me, call_id)
    places = [p for p in _present(db, call, datetime.utcnow()) if p.key_name]
    # A tab may hold both: it waits outside with a new key, and is inside with the one before until it goes in.
    mine = _from(sorted(places, key=lambda p: p.inside_at is not None), me, device)
    if not call.room or (call.path != call_list.SERVER and (mine.inside_at is not None or not _may_move_up(call))):
        raise chat.ChatError(409, NOT_THROUGH_SERVER)
    # Twice what the call holds: a person who moves to another window is there with both until the new one goes in.
    return Passage(call.room, mine.key_name, sources_now(), 2 * most(call), mine.inside_at is not None)


def sources_now() -> list:
    """What a person may send through the media server, as the settings stand."""
    return media_server.sources_allowed(camera=bool(cs.value(cs.CALL_VIDEO)), screen=bool(cs.value(cs.CALL_SCREEN)))


def path_of(db, call_id) -> Optional[str]:
    """Which way the call goes now."""
    from app.core.models import ChatGroupCall
    return db.query(ChatGroupCall.path).filter(ChatGroupCall.id == calls._uuid(call_id)).scalar()


def rooms_there(db) -> list:
    """The calls that may have a room at the media server: going on, or over and not yet closed there."""
    from app.core.models import ChatGroupCall
    return [str(r[0]) for r in db.query(ChatGroupCall.id).filter(ChatGroupCall.room.isnot(None)).all()]


def room_of(db, call_id) -> Optional[str]:
    """The name of the call's room at the media server, or None."""
    from app.core.models import ChatGroupCall
    return db.query(ChatGroupCall.room).filter(ChatGroupCall.id == calls._uuid(call_id)).scalar()


def names_there(db, call_id) -> Optional[dict]:
    """The names that belong in the call's room at the media server now, each with whether it hears the others (those
    who wait outside do not); None when the room is to be closed: the call is over or gone, or goes between the
    browsers and nobody waits to be its seventh."""
    from app.core.models import ChatGroupCall
    call = db.get(ChatGroupCall, calls._uuid(call_id))
    if call is None or call.state != ACTIVE:
        return None
    places = [p for p in _present(db, call, datetime.utcnow()) if p.key_name]
    if call.path != call_list.SERVER:
        places = [p for p in places if p.inside_at is None] if _may_move_up(call) else []
        if not places:
            return None
    return {p.key_name: p.inside_at is not None for p in places}


def room_closed(db, call_id, room: str) -> None:
    """The room is closed at the media server: its name is not kept."""
    from app.core.models import ChatGroupCall as C
    db.query(C).filter(C.id == calls._uuid(call_id), C.room == room).update({C.room: None}, synchronize_session=False)


def _sharer(places):
    """The place showing its screen among ``places`` (those that count now), or None; none while showing a screen is
    turned off."""
    if not cs.value(cs.CALL_SCREEN):
        return None
    shown = [p for p in places if p.sharing_at is not None]
    # The latest: a place noted later began under the one-at-a-time check, while the earlier one did not count (alive).
    return max(shown, key=lambda p: p.sharing_at) if shown else None


def relay_for(db, me, call_id) -> list:
    """The servers, the relay's credential included, for a group call ``me`` may be in (a member of its conversation,
    the call going on)."""
    require(me)
    from app.core.models import ChatGroupCall
    call = db.query(ChatGroupCall).filter(ChatGroupCall.id == calls._uuid(call_id)).first()
    _member_or_404(db, me, call)
    if call.state != ACTIVE:
        raise chat.ChatError(409, ENDED_TEXT)
    if not any(str(p.user_id) == str(me.id) for p in _present(db, call, datetime.utcnow())):
        raise chat.ChatError(409, NOT_IN_CALL)
    return calls.ice_servers(me, relay=True)


def current_for(db, me, conversation_id):
    """The group call going on in a conversation ``me`` is a member of, or None (read only: places silent for
    STALE_SECONDS are not counted)."""
    from app.core.models import ChatGroupCall
    conv, _ = chat.membership(db, conversation_id, me.id)
    return (db.query(ChatGroupCall).filter(ChatGroupCall.conversation_id == conv.id, ChatGroupCall.state == ACTIVE)
            .first())


# Who shows a screen, in an answer, when nobody does (or to someone not in the call): the nil id, as long as any
# person's, so that no answer's size says whether someone shows one.
NOBODY = "00000000-0000-0000-0000-000000000000"

# The answer to a tab's word is one size whether or not it refuses a begin (app/api/chat_router.py
# group_call_alive): the refusal as said (``screen_refused``, whose sentence may name who shows a screen) and a pad
# of dots take REFUSAL_SIZE bytes together, as the answer is written (compact JSON, UTF-8). A sentence naming
# someone fits whatever their name: it names at most NAME_IN_REFUSAL characters, of six bytes each at most as written
# (a control character escaped).
REFUSAL_SIZE = 1280


def refusal_said(refused: Optional[tuple]) -> tuple:
    """(screen_refused, pad) for the answer to a word: the refusal of a begin as said, {"why", "detail"} or None,
    and the dots that make the two REFUSAL_SIZE bytes together."""
    said = {"why": refused[0], "detail": refused[1]} if refused else None
    size = len(json.dumps({"screen_refused": said, "pad": ""}, ensure_ascii=False, separators=(",", ":")).encode())
    return said, "." * max(0, REFUSAL_SIZE - size)


def call_dict(db, call, me_id=None, now=None) -> dict:
    """The call as a member of its conversation sees it. The tabs of the people in it (needed to address setup
    messages), who shows their screen (else NOBODY) and who waits outside (``joining``) are given only to someone in
    the call. ``you_wait``: this person waits outside themselves."""
    now = now or datetime.utcnow()
    present = _present(db, call, now) if call.state == ACTIVE else []
    places = _inside(present)
    waiting = {str(p.user_id) for p in present if p.inside_at is None}
    inside = me_id is not None and any(str(p.user_id) == str(me_id) for p in places)
    shown = _sharer(places) if inside else None
    people = []
    for p in places:
        row = {"user_id": str(p.user_id), "joined_at": chat._iso(p.joined_at)}
        if inside:
            row["device"] = p.device
        people.append(row)
    # In an encrypted call: the version its pages speak, and to someone in it the list's newest number, so a page
    # that missed a change learns it with its next word.
    keys = {} if call.media is None else {"media": {"v": call.media}, "n": call.number if inside else None}
    return {
        **keys,
        "id": str(call.id),
        "conversation_id": str(call.conversation_id),
        "kind": call.kind,
        "state": call.state,
        "started_by": str(call.started_by) if call.started_by else None,
        "created_at": chat._iso(call.created_at),
        "ended_at": chat._iso(call.ended_at),
        "people": people,
        "max_people": most(call),
        "you_in": inside,
        "you_wait": str(me_id) in waiting,
        "joining": sorted(waiting - {str(p.user_id) for p in places}) if inside else [],
        "sharing": str(shown.user_id) if shown is not None else NOBODY,
        "alive_seconds": ALIVE_SECONDS,
        # The vault's clock as this is written: each page reads the call's time from when it began, by the vault's
        # clock, so everyone in it sees the same time whatever their own clocks say.
        "now": chat._iso(datetime.utcnow()),
    }


def summary(call) -> dict:
    seconds = 0
    if call.ended_at and call.created_at:
        seconds = max(0, int((call.ended_at - call.created_at).total_seconds()))
    return {"id": str(call.id), "kind": call.kind, "seconds": seconds}


# --------------------------------------------------------------------------- the live part

def nudge(user_ids, call, event: str, *, actor=None, device=None, to_device=None, data=None, count=None, db=None,
          second_factor=None, about_keys=None, waits=None) -> None:
    """A group-call frame to each of ``user_ids``' own sessions: the call, what happened (``started``, ``joined``,
    ``left``, ``ended``, ``signal``; ``waiting``: they wait outside, or no more, ``waits``), who, from which tab, for
    which tab (``to_device``: one, or each person's), and for ``signal`` the cleaned setup message; in an encrypted
    call also a ``change`` to its list, a ``pair``, ``secret``, ``step``, ``held`` or ``check`` message
    (``about_keys``: one for all, or Each person's own). Each also says whether the call's conversation asks for a
    second factor, as chat.nudge does (as its room stood when its channel was deleted, or now). Best-effort: never raises."""
    import json
    from app.core import socket_frames
    try:
        from app.api.api_server import _guarded_publish_many, _publish_to_each
        user_ids = list(user_ids)
        if not user_ids:
            return
        if second_factor is None:
            second_factor = chat.second_factor_of(db, call.conversation_id)
        ev = {"type": "group_call", "call_event": event, "call_id": str(call.id),
              "conversation_id": str(call.conversation_id), "kind": call.kind, "state": call.state,
              socket_frames.SECOND_FACTOR_KEY: bool(second_factor)}
        own_tab, own_message = isinstance(to_device, dict), isinstance(about_keys, Each)
        if actor is not None:
            ev["actor_id"] = str(actor)
        if device is not None:
            ev["device"] = device
        if to_device is not None and not own_tab:
            ev["to_device"] = to_device
        if data is not None:
            ev["signal"] = data
        if about_keys is not None and not own_message:
            ev["about_keys"] = about_keys
        if count is not None:
            ev["count"] = int(count)
        if waits is not None:
            ev["waits"] = bool(waits)
        if not own_tab and not own_message:
            _publish_to_each(user_ids, ev)
            return
        # For each person's own tab, or a message of their own: a frame for each, together.
        out = []
        for uid in user_ids:
            theirs = {**ev, "owner_user_id": str(uid), **({"to_device": to_device[uid]} if own_tab else {}),
                      **({"about_keys": about_keys[uid]} if own_message else {})}
            if socket_frames.worth_publishing({"event": theirs}):
                out.append(json.dumps({"event": theirs}))
        if out:
            _guarded_publish_many(socket_frames.EVENTS_CHANNEL, out)
    except Exception as exc:  # noqa: BLE001 -- the pages ask again (alive) and catch up
        print(f"⚠ group call frame not published: {type(exc).__name__}")


# --------------------------------------------------------------------------- retention

def prune_group_calls(p, *, model=None):
    """Ended group calls older than chat_retention_days, as the messages are; nothing while it is 0 (kept)."""
    from app.core import retention
    from app.core import settings_registry as registry
    from app.core.models import ChatGroupCall
    model = model or ChatGroupCall
    days = cs.retention_days()
    if days is None:
        registry._say("The pruner's group call job waits for the audit chain")
        return retention.JobResult()
    if not days:
        return retention.JobResult()
    cut = p.now - timedelta(days=days)
    return p.delete_in_batches(model, retention.deletable(model, p.now, model.created_at < cut, model.state == ENDED),
                               model.created_at)


def forget_leftovers(db, now) -> None:
    """Clear what is kept of calls' keys only while they go on, where nothing else did: from a call between two both of
    whose browsers vanished (it ends when somebody looks at it), and from places left and calls ended under an older
    release, which does not know these columns. While the server heard nobody, nobody counts as vanished (_since)."""
    from sqlalchemy import and_, false, func, or_
    from app.core.models import ChatCall, ChatGroupCall, ChatGroupCallParticipant as P
    old = now - timedelta(seconds=ABANDONED_SECONDS)
    since = func.coalesce(ChatCall.answered_at, ChatCall.created_at)
    lost = and_(func.coalesce(ChatCall.caller_seen_at, since) < old,
                func.coalesce(ChatCall.callee_seen_at, since) < old) if _since() <= old else false()
    db.query(ChatCall).filter(ChatCall.callee_key.isnot(None), or_(ChatCall.state == ENDED, lost)).update(
        {ChatCall.callee_key: None, ChatCall.round_at: None}, synchronize_session=False)
    of_a_place = (*call_list._PLACE, "out_cause", "stopped")
    db.query(P).filter(P.key_name.isnot(None), P.left_at.isnot(None)).update(
        {getattr(P, field): None for field in of_a_place}, synchronize_session=False)
    db.query(ChatGroupCall).filter(ChatGroupCall.told_names.isnot(None), ChatGroupCall.state == ENDED).update(
        {getattr(ChatGroupCall, field): None for field in call_list._CALL}, synchronize_session=False)


def end_abandoned_job(p):
    """The pruner's job: end the calls everyone left without a word (end_abandoned). It deletes nothing, so it runs on
    every pass: whatever the chat's retention (kept while it is 0, the default), and while the hold switch is on.
    After its commit, the members of each call ended are told (their cards close). What is left of ended calls' keys
    goes too (forget_leftovers)."""
    from types import SimpleNamespace
    from app.core import retention
    with p.transaction() as db:
        forget_leftovers(db, p.now)
    with p.transaction() as db:
        told_of = [(SimpleNamespace(id=c.id, conversation_id=c.conversation_id, kind=c.kind, state=c.state),
                    told(db, c.conversation_id)) for c in abandoned(db, p.now)]
    for call, members in told_of:
        nudge(members, call, "ended", count=0)
        chat.nudge(members, call.conversation_id, "message")         # its line, for the pages open on it
    return retention.JobResult()


def end_abandoned(db, now) -> int:
    """End the calls everyone left without a word, and commit. Returns how many (abandoned)."""
    n = len(abandoned(db, now))
    db.commit()
    return n


def abandoned(db, now) -> list:
    """End the calls everyone left without a word (every tab closed or lost): every place silent for
    ABANDONED_SECONDS, so the call is ended (and later pruned) even when nobody comes back to it. Each place ended and
    each call ended gets its audit row in the same transaction (the server's: no one acted). Returns the calls
    ended.

    Each call's conversation is locked before the call, as every other change to a call takes them, since its end
    writes a line there; a conversation or a call someone is busy with is left to the next pass, so the pruner never
    waits for a lock."""
    from sqlalchemy import and_, exists
    from app.core.models import ChatConversation, ChatGroupCall, ChatGroupCallParticipant as P
    ended = []
    old = now - timedelta(seconds=ABANDONED_SECONDS)
    if _since() > old:
        return ended
    heard = exists().where(and_(P.call_id == ChatGroupCall.id, P.left_at.is_(None), P.seen_at >= old))
    found = (db.query(ChatGroupCall.id, ChatGroupCall.conversation_id)
             .filter(ChatGroupCall.state == ACTIVE, ChatGroupCall.created_at < old, ~heard).all())
    for call_id, conversation_id in found:
        if (db.query(ChatConversation.id).filter(ChatConversation.id == conversation_id)
                .with_for_update(skip_locked=True).first()) is None:
            continue
        call = (db.query(ChatGroupCall)
                .filter(ChatGroupCall.id == call_id, ChatGroupCall.state == ACTIVE, ~heard).populate_existing()
                .with_for_update(skip_locked=True).first())
        if call is None:
            continue
        gone = _sweep(db, call, now)
        audit_gone(db, call, gone, add_only=True)
        if call.state == ENDED and was_held(call):
            audit(db, CLOSED_ACTION, call, add_only=True, outcome="everyone silent", seconds=summary(call)["seconds"])
            ended.append(call)
    return ended


# --------------------------------------------------------------------------- the audit log

JOINED_ACTION = "chat_group_call_joined"
LEFT_ACTION = "chat_group_call_left"
ENDED_ACTION = "chat_group_call"
CLOSED_ACTION = "chat_group_call_closed"      # ended by the server: no one acted
REFUSED_ACTION = "chat_group_call_refused"


def refusal_reason(exc) -> str:
    """What an audit row says of a refused start, join or relay credential: a fixed reason, never the text shown."""
    if exc.detail == FULL:
        return "full"
    if exc.detail in (BUSY_TWO, BUSY_GROUP):
        return "in another call"
    if exc.detail == ENDED_TEXT:
        return "ended"
    if exc.detail == WAIT_OVER or exc.status == 429:
        return "waited too long"
    if exc.detail in (call_keys.OLD_PAGE, call_keys.OLD_CALL):
        return "before the update"
    if exc.detail == NOT_IN_CALL:
        return "not in the call"
    from app.core import rooms
    if exc.detail == rooms.READ_ONLY:
        return "room closed"
    if exc.status == 404:
        return "not found"
    if exc.status == 403:
        return "not allowed"
    return "invalid"


def audit(db, action, call=None, *, user=None, person=None, ip=None, conversation_id=None, status="success",
          add_only=False, **details) -> None:
    """One audit row of a group call: its id and kind, and ``details``. Written by ``user``, the person whose own
    request it records (at ``ip``); or naming ``person``, whose place ended in someone else's request or by the server
    (written with no address, browser or route of the request that noticed it); or by the server (neither: no one
    acted). Neither ``user``'s row nor ``person``'s is written once the account is gone (deleted while the request
    ran: the row could name no one). ``add_only``: added to ``db``'s transaction, to commit with the change it
    records; else written and committed now. Best-effort: never raises, and a write of its own that failed is rolled
    back, so the request goes on with ``db`` (what it records was committed before)."""
    import contextvars
    from app.core.models import User
    try:
        row = {}
        if call is not None:
            row = {"call_id": str(call.id), "kind": call.kind}
            conversation_id = call.conversation_id
        row.update(details)
        resource_id = str(conversation_id) if conversation_id else None
        if user is not None:
            # Read from the database, not from the request's own copy of the account, which outlives its deletion.
            if db.query(User.id).filter(User.id == user.id).first() is not None:
                _audit_write(db, action, status, resource_id, row, user, None, ip, add_only)
        elif person is None or db.get(User, person) is not None:
            # Outside any request's context: nothing of whoever's request noticed is recorded on the row.
            contextvars.Context().run(_audit_write, db, action, status, resource_id, row, None, person, None,
                                      add_only)
    except Exception as exc:  # noqa: BLE001 -- what was done stands without its row, as the chat's other rows
        if not add_only:
            # Left as it is, the session refuses every later query of the request (the leave that noticed an
            # account deleted under it answered 500); a row added to the caller's transaction is the caller's.
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
        print(f"⚠ group call audit row not written: {type(exc).__name__}")


def _audit_write(db, action, status, resource_id, details, user, person, ip, add_only) -> None:
    from app.services.audit_logger import AuditLogger
    logger = AuditLogger(db)
    if add_only:
        db.add(logger.build_row(action=action, status=status, user=user, user_id=person, ip_address=ip,
                                resource_type="chat", resource_id=resource_id, details=details))
    else:
        logger.log_action(action=action, status=status, user=user, user_id=person, ip_address=ip,
                          resource_type="chat", resource_id=resource_id, details=details)


def ended_silent(db, call_id, user_id) -> Optional[bool]:
    """Whether the place of ``user_id`` in ``call_id`` that ended last ended as silent (when its tab was last heard
    from), not by taking them out or by their leaving; None when there is none (an account or a channel deleted:
    its places went with it)."""
    from app.core.models import ChatGroupCallParticipant as P
    row = (db.query(P.left_at, P.seen_at).filter(P.call_id == call_id, P.user_id == user_id, P.left_at.isnot(None),
                                                 P.inside_at.isnot(None))
           .order_by(P.left_at.desc()).first())
    return None if row is None else row[0] <= row[1]


def audit_gone(db, call, gone, *, skip=None, add_only=False) -> None:
    """A row for each person whose place ended in someone else's request or by the server (``gone``: [(user_id,
    device)], but ``skip``, whose own request it is): their tab went silent ("silent", as the server's record of a
    call that ends so), or they no longer count and their tab was still heard from ("taken out": removed from the
    conversation, suspended, locked). A place no longer there is worded by whether its person still counts."""
    standing = {str(u) for u in told(db, call.conversation_id)}
    done = set()
    for uid, _device in gone:
        if (skip is not None and str(uid) == str(skip)) or str(uid) in done:
            continue
        done.add(str(uid))
        silent = ended_silent(db, call.id, uid)
        audit(db, LEFT_ACTION, call, person=uid, add_only=add_only,
              outcome="silent" if (str(uid) in standing if silent is None else silent) else "taken out")
