"""Notices of calls and new messages on people's phones and computers, through their browsers' push services.

A page that is closed, or in the background on a phone, gets no frame from the server: the browser has suspended it.
Only a notice through the browser's own push service reaches it (app/core/web_push.py: what is sent, encrypted and
signed, and the rules on where it may go). This module decides who gets which notice, keeps the devices that may
get them, and sends them from threads of its own, so a slow push service never holds a message or a call.

Who gets what. Every notice goes only to people the live frames of the same event go to (the members of the
conversation the chat nudges, the people a call rings), and never to the person whose action it was:

- an incoming call (two people), to the person rung, while none of their pages is in front of them (urgency high,
  kept by the push service only while the call rings); answered or declined on one of their devices, the notice is
  replaced quietly on the others it reached ("Answered on another device", "Declined on another device");
- a group call started, to its conversation's members who have not muted it and have not joined it, the same way, at
  most once in GROUP_START_EVERY for each conversation and person; none for a secure room's channel; joined on one of
  their devices, the notice is replaced quietly on the others it reached ("Joined on another device");
- a missed call: a two-person call that ended unanswered (the caller hung up, or nobody answered), to the person
  rung (whatever the mute, as the ring), and a group call that ended, to the members who never joined it and have not
  muted the group; as urgent as the ring, whose notice it replaces, with a sound;
- a new message, to the conversation's members who have not muted it, while none of their pages is in front of them,
  at most one per conversation per person in RATE_SECONDS; the notice replaces the one before it on the device;
- an event of theirs that begins soon (app/core/calendar_reminders.py), to each person who is to be told, while none of
  their pages is in front of them (an open page says it itself): how soon, and nothing else, not even whose event it is;
- an invitation to an event, another time for one, its cancellation, or a vote that ends soon
  (app/core/calendar_notices.py), to those it concerns, while none of their pages is in front of them, at most one of
  each kind in RATE_SECONDS: who organises it, and never which event.

What a notice says: who wrote or called (their username) and what happened ("New message", "Missed call"), never what
was written, and nothing at all of a secure room ("New message in a secure room", "Missed call in a secure room"; no
name, no room, no channel, and it opens the vault's front page). A person may hide the names on all their devices.
A device whose sign-in has ended is sent the fewest words (ENDED_WORDS: "New message", "Incoming call", "Missed
call", "Missed group call", "Group call started"), with the vault's name as the title, whatever the person chose, and
it opens the vault's front page, which asks to sign in. A secure room that asks for a sign-in with a second factor
sends its notices only to a device whose sign-in had one, as its live frames.

Which devices. A device the person turned notices on for (app/core/models.py PushSubscription), up to its sign-in's
renewal limit (``kept_until``: when the person signed in, plus the limit the administrator set; 24 hours by default).
Reminders of events go on for REMINDER_DAYS after the sign-in (``reminders_until``): they tell nobody anything of the
event, and a phone that is not opened every day is what they are for. While the sign-in lives (``until``, the end of its
token, moved forward at each renewal, "Stay signed in") its notices follow the person's choice of names; once it has
ended without a sign-out the person asked for (its token ran out, or the page found it refused and signed out on its
own: end_unasked), they name nobody, until the limit, after which nothing is sent and the pruner deletes the row. A
sign-out the person asked for deletes the session's devices, and so does every revocation of the account's sessions (a
sign-out everywhere, by the person or an administrator, a password change, a lock, a deactivation, a provider's logout),
the account's deletion and the administrator's switch. A second factor of the person's own changed (forget_ended)
deletes the devices of their sign-ins that have ended and keeps those that live. At most MOST_PER_PERSON per person (the
oldest goes). A device whose push service answers 404 or 410 is deleted. While the administrator's switch
(app/core/push_settings.py) is off nothing is sent and every device is deleted.

"In front of them": a page that is visible, has the focus and was used in the last three minutes (a key, a click, a
touch), or has a call, says so every HERE_EVERY seconds (POST /push/here), and says when it stops (the same, with here
false; static/js/live.js there); the mark lives in the cache for HERE_TTL seconds. A page left open on an empty desk
says that it stopped, so the phone gets the notice. When the page was last used is not sent. The mark is never shown
to anyone, and is kept whether or not the person shows when they are online in the chat. While the cache cannot be
read, nobody counts as in front of a page, and the notice is sent. A missed call is sent whatever the pages.

Read on one device, gone from the others (after_read). A browser must show something for each push, or it shows a
notice of its own or takes the permission back. Google's and Microsoft's push services serve browsers that let a site
be told something now and then without showing it (QUIET_HOSTS), so only those are told, only while the
device's sign-in lives, and only once its worker has said that it closes notices (closes_quietly; an earlier release's
worker would show "New notice"): what the person read in READ_WAIT_SECONDS goes in one push, one a day for each device,
as such a browser counts them against how much the site is used there. Only the notices of messages go so (READ_KINDS):
a missed call stays until somebody looks at it on that device, and an answer or a decline elsewhere, which asks nothing
of anybody, is not worth the day's push. A conversation counts as read once the person has read the message the device
was told of and nothing of others in it is left unread, so a notice never goes while there is still something new.
Everywhere else (an iPhone or iPad, Safari, Firefox, a device whose sign-in has ended) the notice goes when the vault
is opened on that device (static/js/push.js). For this the cache keeps, for TOLD_SECONDS, of which conversations a
device was sent a notice that may still be on its screen.

No audit row per notice; nothing about a notice is logged but a count of failures by kind.
"""
from __future__ import annotations

import hashlib
import hmac
import queue
import random
import re
import threading
import time
import urllib.parse
import uuid
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from typing import Iterable, NamedTuple, Optional

from app.core import push_settings
from app.core import redis_guard
from app.core import web_push

MOST_PER_PERSON = 10
RATE_SECONDS = 60
HERE_TTL = 70
HERE_EVERY = 30
HERE_KEY = "push:here:"
HERE_MOST_PAGES = 50
RATE_KEY = "push:rate:"
ONCE_KEY = "push:once:"
# A group call's start is told to each member at most once in GROUP_START_EVERY seconds for each conversation, so
# starting and leaving calls in a loop cannot ring a group's phones again and again.
GROUP_START_KEY = "push:group:"
GROUP_START_EVERY = 300
# How long the mark that a call's notice went to a person is kept: as long as the call can still ring, and a little
# for the notice of its end, which each call sends once.
ONCE_RING_SECONDS = 60
ONCE_END_SECONDS = 120
# That an incoming call's notice reached a device (push:rang:<call>:<device>): its answer or decline elsewhere is
# sent to that device only, to replace it. As long as the call can ring.
RANG_KEY = "push:rang:"
# A group call's start stays on the screen while the call goes on: joined on another device hours later, it is still
# replaced there.
GROUP_RANG_SECONDS = 4 * 3600
# What was read goes from the person's other devices (the module's text above). TOLD_KEY of a device: a conversation
# ("chat:" or, a secure room's channel, "room:", and its id) -> the number of its last message when the device was sent
# a notice of it. CLOSES_KEY of a device: its worker closes notices. READ_KEY of a device: its push of the day was sent.
TOLD_KEY = "push:told:"
TOLD_SECONDS = 24 * 3600
CLOSES_KEY = "push:closes:"
READ_KEY = "push:read:"
# What became of a reminder of an event that may be offered again (app/core/calendar_reminders.py), for as long as it
# may be: that it went to the page in front of the person (_pages_stay_silent); which devices have got it, and that
# one of the person's has (_Reminders).
SOON_KEY = "push:soon:"
SOON_SECONDS = 2 * 3600
PAGE_LOOKS = 2
PUT_BACK_WAITS = (1, 3, 10)  # seconds between two tries to write down that a reminder waits again (_Reminders.back)
READ_DAY_SECONDS = 24 * 3600
READ_WAIT_SECONDS = 20
READ_MOST = 15               # conversations in one push: what its size holds
QUIET_HOSTS = ("fcm.googleapis.com", ".notify.windows.com")
# The person's choice to leave names out of their notices, in their preferences (app/api/api_server.py keeps it).
HIDE_NAMES_PREF = "push_hide_names"
TTL_RING = 45
TTL_MISSED = 24 * 3600
TTL_MESSAGE = 24 * 3600
TTL_GROUP_START = 120
QUEUE_SIZE = 1000
WORKERS = 2
CALL_QUEUE_SIZE = 200
CALL_WORKERS = 2
EVENT_QUEUE_SIZE = 200
EVENT_WORKERS = 2
REMINDER_QUEUE_SIZE = 200
REMINDER_WORKERS = 4
# A device that did not take its last reminder, FAILED_LATELY seconds ago at most, has its turn as if its event began
# FAILED_COMES_LATER seconds later than it does (_Lines). A reminder ten minutes before an event is of use for so long;
# and so it comes after everybody else whose event begins then, but before those who have five minutes more. Of the
# lane's threads at most FAILED_AT_ONCE ask such devices while anybody else waits.
FAILED_LATELY = 900
FAILED_COMES_LATER = 290
FAILED_AT_ONCE = REMINDER_WORKERS - 1
RING_QUEUE_SIZE = 200
RING_WORKERS = 2
# The limit on the routes a page calls (per account): subscribing and its settings, and the "in front" heartbeat.
CHANGE_LIMIT = (20, 300, "push_change")
HERE_LIMIT = (60, 60, "push_here")
NAME_MOST = 60

MESSAGE = "message"
RING = "ring"
MISSED = "missed"
GROUP_STARTED = "group_started"
GROUP_MISSED = "group_missed"
# A ring answered or declined, or a group call joined, on another device of the person: replaces the call's notice
# quietly.
ANSWERED = "answered"
DECLINED = "declined"
KINDS = (MESSAGE, RING, MISSED, GROUP_STARTED, GROUP_MISSED, ANSWERED, DECLINED)
# An event begins soon: every such notice has one tag, so two at the same moment are one line on the screen, and the
# page, once open, says which events.
EVENT_SOON = "calendar_soon"
# What people are told of an event otherwise (app/core/calendar_notices.py), with its words. One tag for each kind, so
# several stand as one line on the screen, and no notice says which event it is of.
EVENT_WORDS = {"calendar_invited": "Invitation to an event", "calendar_changed": "New time for an event",
               "calendar_cancelled": "Event cancelled", "calendar_vote": "A vote ends soon",
               "calendar_suggested": "Suggests another time", "calendar_taken": "Took the time you suggested",
               "calendar_kept": "Keeps the time"}
EVENT_KINDS = (EVENT_SOON, *EVENT_WORDS)
EVENT_TAGS = {kind: kind.replace("_", "-") for kind in EVENT_KINDS}
REMINDER_DAYS = 30
# Read on another device: shows nothing, and closes what was read (static/js/download-sw.js).
READ = "read"
# The notices such a push closes: messages alone (the module's text above).
READ_KINDS = frozenset({MESSAGE})
# The notices of a call (a missed call's, an answer's elsewhere, replace its ring under the call's tag).
CALL_NOTICE_KINDS = frozenset({RING, MISSED, GROUP_STARTED, GROUP_MISSED, ANSWERED, DECLINED})
# The tags of the notices a device whose sign-in has ended is sent (notice): for a call's, ENDED_CALL_PREFIX and 16
# hex characters keyed by the vault, that device and that call (ended_call_tag), so one call's notices replace each
# other there and never another call's; for every message's, one tag.
ENDED_CALL_PREFIX = "ended-call-"
ENDED_CHAT_TAG = "ended-chat"
# The one tag of every message's notice of a secure room's channels.
ROOM_MESSAGE_TAG = "room-message"
# What a device whose sign-in has ended is told: no name, no group, no room, no kind of call, whatever the person chose.
ENDED_WORDS = {MESSAGE: "New message", RING: "Incoming call", MISSED: "Missed call", GROUP_MISSED: "Missed group call",
               GROUP_STARTED: "Group call started", ANSWERED: "Answered on another device",
               DECLINED: "Declined on another device"}

ADDED_ACTION = "push_device_added"
REMOVED_ACTION = "push_device_removed"

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069]")


class PushError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --------------------------------------------------------------------------- who may turn notices on

def refusal(user) -> Optional[str]:
    """Why ``user`` may not turn notices on now, or None."""
    if not push_settings.enabled():
        return "Notices through browser push services are turned off on this vault."
    if getattr(user, "_is_temp_session", False):
        return "A temporary credential cannot turn on notices."
    if not getattr(user, "is_active", False):
        return "This account is not active."
    from app.core import run_admins
    if run_admins.is_one(user):
        return "A temporary administrator cannot turn on notices."
    return None


def kept_words(limit: timedelta) -> str:
    """How long after a sign-in its devices get notices (the renewal limit), as the device dialog says it: "24
    hours", "30 days", "90 minutes"."""
    minutes = max(1, int(round(limit.total_seconds() / 60)))
    if minutes % 60:
        return f"{minutes} minutes"
    hours = minutes // 60
    if hours >= 48 and hours % 24 == 0:
        return f"{hours // 24} days"
    return "1 hour" if hours == 1 else f"{hours} hours"


def clean_name(name) -> Optional[str]:
    """A name as a notice shows it: no control or direction characters, spaces folded, at most NAME_MOST long."""
    if not isinstance(name, str):
        return None
    text = " ".join(_CONTROL.sub("", name).split())[:NAME_MOST]
    return text or None


# --------------------------------------------------------------------------- the devices

def _model():
    from app.core.models import PushSubscription
    return PushSubscription


def _present(db) -> bool:
    from app.services.sign_in import table_present
    return table_present(db, "push_subscriptions")


def subscribe(db, user, session_row, *, endpoint: str, p256dh: str, auth: str, second_factor: bool = False,
              until: datetime, kept_until: datetime, reminders_until: Optional[datetime] = None,
              now: Optional[datetime] = None):
    """Keep this browser's permission for ``user`` in this sign-in (``session_row``): with names (as the person
    chooses) until its token ends (``until``), without them until its renewal limit (``kept_until``), and reminders of
    events until ``reminders_until``, all naive UTC.
    Refuses an endpoint the rule refuses, keys that are not keys, and an endpoint another account holds (409). The
    same endpoint again (a page that subscribes once more) is updated in place and moves to this sign-in. The person's
    oldest devices beyond MOST_PER_PERSON go. Does not commit."""
    PS = _model()
    now = now or datetime.utcnow()
    why = web_push.endpoint_problem(endpoint)
    if why is not None:
        raise PushError(400, f"This browser's push address cannot be used: {why}.")
    try:
        web_push.check_keys(p256dh, auth)
    except web_push.PushRuleError as exc:
        raise PushError(400, f"This browser's push keys cannot be used: {exc}.") from None
    if session_row is None or session_row.revoked or str(session_row.user_id) != str(user.id):
        raise PushError(401, "This session has ended.")
    row = db.query(PS).filter(PS.endpoint == endpoint).with_for_update().first()
    if row is not None and str(row.user_id) != str(user.id):
        raise PushError(409, "This browser's push address belongs to another account; reload the page.")
    if row is None:
        row = PS(id=uuid.uuid4(), user_id=user.id, endpoint=endpoint)
        db.add(row)
    # Given again now: the newest, the last to go when the person has too many.
    row.created_at = now
    row.session_id = session_row.id
    row.p256dh = p256dh
    row.auth = auth
    row.second_factor = bool(second_factor)
    row.until = min(until, kept_until)
    row.kept_until = kept_until
    row.reminders_until = reminders_until
    row.ended_unasked = False
    db.flush()
    mine = (db.query(PS.id).filter(PS.user_id == user.id).order_by(PS.created_at.desc(), PS.id.desc()).all())
    _delete(db, [r[0] for r in mine[MOST_PER_PERSON:]])
    return row


def _delete(db, ids) -> int:
    """The devices ``ids``, deleted, and with them what the cache keeps of their notices (_forget_marks). Does not
    commit: should the deletion be taken back, the device is only not told what is read elsewhere until its next
    sign-in."""
    ids = list(ids)
    if not ids:
        return 0
    PS = _model()
    n = db.query(PS).filter(PS.id.in_(ids)).delete(synchronize_session=False)
    _forget_marks(ids)
    return n


def _ids_of(query) -> list:
    return [r[0] for r in query.with_entities(_model().id).all()]


def forget_endpoint(db, user, endpoint) -> int:
    """This browser's permission for ``user``, deleted (turning notices off on the device). Does not commit."""
    if not isinstance(endpoint, str) or not endpoint:
        return 0
    PS = _model()
    return _delete(db, _ids_of(db.query(PS).filter(PS.user_id == user.id, PS.endpoint == endpoint)))


def forget_session(db, session_id) -> int:
    """The permissions given in one sign-in, deleted (a sign-out the person asked for). Does not commit."""
    if session_id is None or not _present(db):
        return 0
    return _delete(db, _ids_of(db.query(_model()).filter(_model().session_id == session_id)))


def end_unasked(db, session_id, now: Optional[datetime] = None) -> int:
    """One sign-in ended by a sign-out nobody asked for (the page found its session run out or refused): its devices
    stay, from now on without names, until its renewal limit. Called only by the call that ended the session; a
    session already ended keeps what its end decided. Does not commit."""
    if session_id is None or not _present(db):
        return 0
    PS = _model()
    now = now or datetime.utcnow()
    mine = db.query(PS).filter(PS.session_id == session_id)
    mine.filter(PS.until > now).update({PS.until: now}, synchronize_session=False)
    return mine.update({PS.ended_unasked: True}, synchronize_session=False)


def forget_revoked(db, *, user_id=None, session_ids=None, ended=()) -> int:
    """The permissions of every revoked session of ``user_id`` (or among ``session_ids``), and of the sessions in
    ``ended`` (revoked in this transaction, not yet written), deleted: a revocation of an account's sessions (a
    sign-out everywhere, a lock, a deactivation, a password reset) ends them. The devices are read first (at most
    MOST_PER_PERSON a person), then their sessions. Does not commit."""
    from app.core.models import ActiveSession
    if (user_id is None and session_ids is None and not ended) or not _present(db):
        return 0
    PS = _model()
    ended = [i for i in (ended or ()) if i is not None]
    found = []
    if ended:
        found += db.query(PS.id, PS.session_id).filter(PS.session_id.in_(ended)).all()
    if user_id is not None or session_ids is not None:
        q = db.query(PS.id, PS.session_id)
        if user_id is not None:
            q = q.filter(PS.user_id == user_id)
        if session_ids is not None:
            q = q.filter(PS.session_id.in_([i for i in session_ids if i is not None]))
        found += q.all()
    if not found:
        return 0
    over = {str(i) for i in ended}
    ask = list({r.session_id for r in found if r.session_id is not None and str(r.session_id) not in over})
    if ask:
        over |= {str(r[0]) for r in db.query(ActiveSession.id).filter(ActiveSession.id.in_(ask),
                                                                     ActiveSession.revoked.is_(True)).all()}
    return _delete(db, {r.id for r in found if str(r.session_id) in over})


def forget_ended(db, user_id, now: Optional[datetime] = None) -> int:
    """The person changed a second factor of their own (an authenticator app set up, replaced or turned off, the
    recovery codes made again, a passkey added, confirmed or removed): the devices of their sign-ins that have ended
    are deleted, those signed out (asked or not) and those whose token ran out, so a lost phone whose sign-in had
    ended learns of no call or message any more. A sign-in that still lives keeps its devices. The devices are read
    first (at most MOST_PER_PERSON), then their sessions. In the change's transaction; does not commit."""
    from app.core.models import ActiveSession
    if user_id is None or not _present(db):
        return 0
    PS = _model()
    now = now or datetime.utcnow()
    found = db.query(PS.id, PS.session_id, PS.ended_unasked, PS.until).filter(PS.user_id == user_id).all()
    if not found:
        return 0
    ask = list({r.session_id for r in found
                if r.session_id is not None and not r.ended_unasked and r.until is not None and r.until > now})
    standing = set()
    if ask:
        standing = {str(r[0]) for r in db.query(ActiveSession.id).filter(ActiveSession.id.in_(ask),
                                                                         ActiveSession.revoked.is_(False)).all()}
    gone = [r.id for r in found if str(r.session_id) not in standing or r.ended_unasked
            or r.until is None or r.until <= now]
    return _delete(db, gone)


def forget_all(db) -> int:
    """Every device's permission, deleted (the administrator's switch is off). Does not commit."""
    if not _present(db):
        return 0
    ids = _ids_of(db.query(_model()))
    n = db.query(_model()).delete(synchronize_session=False)
    _forget_marks(ids)
    return n


def _naive(when: datetime) -> datetime:
    return when.astimezone(timezone.utc).replace(tzinfo=None) if when.tzinfo else when


def reminded_until(signed_in: datetime, kept_until: datetime) -> datetime:
    """Until when a device is reminded of events whose person signed in at ``signed_in``: REMINDER_DAYS, or as long as
    it is told of anything."""
    return max(_naive(signed_in) + timedelta(days=REMINDER_DAYS), _naive(kept_until))


def carry(db, old_session_id, new_session_id, *, until: Optional[datetime] = None,
          kept_until: Optional[datetime] = None, signed_in: Optional[datetime] = None) -> int:
    """A renewed sign-in keeps its devices: their permissions move to the new session, with names until its new token
    ends (``until``, naive UTC or aware). Their renewal limit is the sign-in's (``kept_until``): counted from the same
    sign-in, it is the one they had, unless the administrator has changed the limit since. In the renewal's
    transaction."""
    if old_session_id is None or new_session_id is None or not _present(db):
        return 0
    PS = _model()
    values = {PS.session_id: new_session_id}
    if until is not None:
        values[PS.until] = _naive(until)
    if kept_until is not None:
        values[PS.kept_until] = _naive(kept_until)
        if signed_in is not None:
            values[PS.reminders_until] = reminded_until(signed_in, kept_until)
    return db.query(PS).filter(PS.session_id == old_session_id).update(values, synchronize_session=False)


def set_hide_names(db, user, hide: bool) -> None:
    """The person's choice to leave names out of their notices, kept with their preferences (``user_preferences``),
    so it holds for every device, before the first and after the last. Locks the row it merges into (as
    PUT /users/me/preferences does) and leaves the other preferences as they are. Does not commit."""
    from app.core.models import UserPreference
    row = db.query(UserPreference).filter(UserPreference.user_id == user.id).with_for_update().first()
    stored = dict(row.preferences) if row is not None and isinstance(row.preferences, dict) else {}
    stored[HIDE_NAMES_PREF] = "on" if hide else "off"
    if row is None:
        db.add(UserPreference(user_id=user.id, preferences=stored))
    else:
        row.preferences = stored          # a new dict, so the change is tracked
    db.flush()


def hiding_names(db, user_ids) -> set:
    """Which of ``user_ids`` (strings) chose to leave names out of their notices."""
    from app.core.models import UserPreference
    ids = [uuid.UUID(str(u)) for u in user_ids]
    if not ids:
        return set()
    rows = db.query(UserPreference.user_id, UserPreference.preferences).filter(UserPreference.user_id.in_(ids)).all()
    return {str(uid) for uid, prefs in rows if isinstance(prefs, dict) and prefs.get(HIDE_NAMES_PREF) == "on"}


def state(db, user, endpoint=None, *, session_id=None) -> dict:
    """What the page shows: how many devices, whether this one (the browser at ``endpoint``, or the browser of the
    sign-in ``session_id``) is among them, whether the person hides names. Never an address."""
    PS = _model()
    rows = db.query(PS.endpoint, PS.session_id).filter(PS.user_id == user.id).all()
    here = any((endpoint and r[0] == endpoint) or (session_id is not None and str(r[1]) == str(session_id))
               for r in rows)
    return {"devices": len(rows), "this_device": bool(here),
            "hide_names": str(user.id) in hiding_names(db, [user.id])}


def device_of_session(db, user, session_id):
    """The id of ``user``'s device given in the sign-in ``session_id`` (the newest, if more than one); None."""
    if session_id is None:
        return None
    PS = _model()
    row = (db.query(PS.id).filter(PS.user_id == user.id, PS.session_id == session_id)
           .order_by(PS.created_at.desc(), PS.id.desc()).first())
    return row[0] if row is not None else None


def sweep_while_off(db) -> int:
    """While the switch is off, every permission goes. Commits what it deletes."""
    if push_settings.enabled():
        return 0
    n = forget_all(db)
    db.commit()
    return n


# --------------------------------------------------------------------------- "in front of a page"

def _redis():
    from app.core.database import redis_client
    return redis_client


def mark_here(user_id, page: str, here: bool, now: Optional[float] = None) -> None:
    """A page of ``user_id`` is in front of them (``here``) or no longer. Best-effort, behind the cache's read-through
    guard (app/core/redis_guard.py): while the cache is down nothing is marked, and the notices are sent."""
    now = now or time.time()
    key = HERE_KEY + str(user_id)
    r = _redis()

    def write():
        if here:
            r.zadd(key, {page: now + HERE_TTL})
            r.zremrangebyscore(key, "-inf", now)
            r.zremrangebyrank(key, 0, -HERE_MOST_PAGES - 1)
            r.expire(key, HERE_TTL + 15)
        else:
            r.zrem(key, page)
        return True

    redis_guard.best_effort("push_notices.mark_here", write)


def forget_here(user_id) -> None:
    r = _redis()
    redis_guard.best_effort("push_notices.forget_here", lambda: r.delete(HERE_KEY + str(user_id)))


def someone_here(user_id, now: Optional[float] = None) -> bool:
    """Whether a page of ``user_id`` is in front of them now. False when the cache cannot say (the notice is sent)."""
    now = now or time.time()
    r = _redis()
    return bool(redis_guard.best_effort("push_notices.someone_here",
                                        lambda: r.zcount(HERE_KEY + str(user_id), now, "+inf"), default=0))


# A stand-in for the cache's one-at-a-time keys when it cannot be reached: per process, so a burst is still held.
_local_lock = threading.Lock()
_local_until: dict = {}
_NOT_ASKED = object()


def _first_in(key: str, seconds: int) -> bool:
    """Whether this is the first use of ``key`` in ``seconds`` (the cache's SET NX; this process's own memory when
    the cache cannot be reached, or its guard says it is down)."""
    r = _redis()
    taken = redis_guard.best_effort("push_notices.first_in", lambda: r.set(key, "1", nx=True, ex=seconds),
                                    default=_NOT_ASKED)
    if taken is not _NOT_ASKED:
        return bool(taken)
    now = time.monotonic()
    with _local_lock:
        if len(_local_until) > 10000:
            for k in [k for k, t in _local_until.items() if t <= now]:
                del _local_until[k]
        if _local_until.get(key, 0) > now:
            return False
        _local_until[key] = now + seconds
        return True


def _give_back(key: str) -> None:
    """``key`` taken by ``_first_in`` given back: nothing it allowed reached the person."""
    r = _redis()
    redis_guard.best_effort("push_notices.give_back", lambda: r.delete(key), default=None)
    with _local_lock:
        _local_until.pop(key, None)


def _marked(key: str) -> bool:
    """Whether ``key`` was set by ``_first_in`` and still lives (the cache, or this process's own memory)."""
    r = _redis()
    found = redis_guard.best_effort("push_notices.marked", lambda: r.exists(key), default=_NOT_ASKED)
    if found is not _NOT_ASKED:
        return bool(found)
    with _local_lock:
        return _local_until.get(key, 0) > time.monotonic()


# --------------------------------------------------------------------------- read on one device, gone from the others

def closes_quietly(device_id, does: bool, kept_until: datetime, now: Optional[datetime] = None) -> None:
    """Whether the worker of the device closes notices when told to, as its page asked it at this sign-in
    (POST /push/subscriptions): kept as long as the device gets notices."""
    _give_back(CLOSES_KEY + str(device_id))
    if does:
        left = int((kept_until - (now or datetime.utcnow())).total_seconds())
        _first_in(CLOSES_KEY + str(device_id), max(60, left))


def _quiet_host(host: str) -> bool:
    return any(host == h or (h.startswith(".") and host.endswith(h)) for h in QUIET_HOSTS)


def _tell(device_id, field: str, seq: int) -> None:
    """The device was sent a notice of the conversation ``field``, whose last message then was ``seq``."""
    key, r = TOLD_KEY + str(device_id), _redis()

    def write():
        r.hset(key, field, seq)
        r.expire(key, TOLD_SECONDS)
        return True

    redis_guard.best_effort("push_notices.tell", write)


def _told(device_id) -> dict:
    r = _redis()
    found = redis_guard.best_effort("push_notices.told", lambda: r.hgetall(TOLD_KEY + str(device_id))) or {}
    return {str(field): int(seq) for field, seq in found.items()}


# Takes from a device's list (KEYS[1]) each conversation whose number is still the one given with it (ARGV: a
# conversation, its number, the next one): what the device was told since, of a newer message, stays known.
_UNTELL = """
for i = 1, #ARGV, 2 do
    if redis.call('HGET', KEYS[1], ARGV[i]) == ARGV[i + 1] then
        redis.call('HDEL', KEYS[1], ARGV[i])
    end
end
return 1
"""


def _untell(device_id, seen: dict) -> None:
    """The notices of the conversations ``seen`` (as _told: each with the number of the message it was of) are gone
    from the device."""
    pairs, r = [str(part) for pair in seen.items() for part in pair], _redis()
    if pairs:
        redis_guard.best_effort("push_notices.untell",
                                lambda: r.eval(_UNTELL, 1, TOLD_KEY + str(device_id), *pairs))


def _forget_marks(device_ids) -> None:
    """What the cache keeps of devices that are gone."""
    keys, r = [key + str(i) for i in device_ids for key in (CLOSES_KEY, TOLD_KEY)], _redis()
    for n in range(0, len(keys), 1000):
        part = keys[n:n + 1000]
        redis_guard.best_effort("push_notices.forget_marks", lambda part=part: r.delete(*part))
    with _local_lock:
        for key in keys:
            _local_until.pop(key, None)


def _read_since(db, uid: str, told: dict) -> list:
    """Which of the conversations ``told`` (_told) the person has read: up to the message the device was told of, and
    with no message of others left unread (a line of the vault's own, somebody joined or left, is nothing to read, and
    a missed call has a notice of its own); or is no longer in."""
    from types import SimpleNamespace
    from app.core import chat
    from app.core.models import ChatMember
    ids = {field: _uuid(field.partition(":")[2]) for field in told}
    rows = (db.query(ChatMember.conversation_id, ChatMember.last_read_seq)
            .filter(ChatMember.user_id == _uuid(uid),
                    ChatMember.conversation_id.in_([i for i in ids.values() if i is not None])).all())
    upto = {str(conv): int(read or 0) for conv, read in rows}      # clearing a chat reads it too (chat.clear_for_me)
    left = chat._unread_counts(db, SimpleNamespace(id=_uuid(uid)), [conv for conv, _read in rows])
    new = {str(conv) for conv, n in left.items() if n.total > n.calls}
    return [field for field, seq in told.items()
            if upto.get(str(ids[field]), seq) >= seq and str(ids[field]) not in new]


def _plan_read(db, job: Job, now: datetime) -> Optional[_Plan]:
    """What a push to each of the person's other devices closes: the notices of the conversations they have read. The
    Rooms page's notice, one for every channel, once every channel the device was told of is read. The device of the
    sign-in they read in closes its own (static/js/push.js)."""
    if not push_settings.enabled() or not _present(db):
        return None
    uid, sends = str(job.recipients[0]), []
    for d, alive in _devices(db, [uid], now, second_factor_only=False):
        told = _told(d.id)
        if not told:
            continue
        read = _read_since(db, uid, told)
        if job.skip_session and str(d.session_id) == job.skip_session:
            _untell(d.id, {field: told[field] for field in read})
            continue
        if not alive or not _quiet_host(_host(d.endpoint)) or not _marked(CLOSES_KEY + str(d.id)):
            continue
        closed = [field for field in read if field.startswith("chat:")][:READ_MOST]
        tags = ["chat-" + field[len("chat:"):] for field in closed]
        rooms = [field for field in told if field.startswith("room:")]
        if rooms and set(rooms) <= set(read):
            closed, tags = closed + rooms, tags + [ROOM_MESSAGE_TAG]
        if not tags:
            continue
        body = web_push.notice_bytes({"v": 1, "kind": READ, "read": tags, "at": _millis(now)})
        sends.append(_Send(uid, d.id, _host(d.endpoint), web_push.Subscription(d.endpoint, d.p256dh, d.auth),
                           body, None, closes={field: told[field] for field in closed}))
    ttl, urgency = _ttl_and_urgency(READ)
    return _Plan(sends, ttl, urgency) if sends else None


def _millis(when: datetime) -> int:
    """When a notice was made, naive UTC, for the worker: what was read closes only the notices made before it."""
    return int(when.replace(tzinfo=timezone.utc).timestamp() * 1000)


# --------------------------------------------------------------------------- what a notice says

class Job(NamedTuple):
    kind: str
    conversation_id: str
    actor_id: Optional[str]
    recipients: tuple
    call_id: Optional[str] = None
    video: bool = False
    queued: float = 0.0          # when it was handed over (time.monotonic()); 0: now
    skip_session: Optional[str] = None   # the sign-in that answered, declined, joined or read: its devices know it
    counted: bool = False        # an incoming call's notice counted as on its way when it was handed over
    wait_until: float = 0.0      # put aside until then (_hold, _read_aside; time.monotonic()); 0: never
    says: str = ""               # how soon an event begins, in words
    until: float = 0.0           # of no use from then on (time.time()); 0: no such moment
    about: tuple = ()            # for each recipient the event and which time of it: (person, event, seconds)
    written: Optional[datetime] = None   # a reminder: the look that wrote it down as still to be sent
    ahead: int = 0               # and how long before, in minutes, they wished to be told


def _brand_name(db) -> str:
    try:
        from app.config.effective import get_effective_branding
        name = (get_effective_branding(db).app_name or "").strip()
        return name[:60] or "DockVault"
    except Exception:  # noqa: BLE001
        return "DockVault"


def _username(db, user_id) -> Optional[str]:
    from app.core.models import User
    uid = _uuid(user_id)
    if uid is None:
        return None
    return clean_name(db.query(User.username).filter(User.id == uid).scalar())


def wording(kind: str, *, room: bool, group: bool, name: Optional[str], brand: str, video: bool = False,
            ended: bool = False) -> tuple:
    """(title, body) of a notice. ``name`` None: names hidden, or none to give. A secure room names nothing. To a
    device whose sign-in has ended (``ended``): the vault's name and the fewest words, whatever else is given."""
    if ended:
        return brand, ENDED_WORDS.get(kind, ENDED_WORDS[MESSAGE])
    if room:
        body = "Missed call in a secure room" if kind in (MISSED, GROUP_MISSED) else "New message in a secure room"
        return brand, body
    title = name or brand
    if kind == MESSAGE:
        body = "New message in a group" if group else "New message"
    elif kind == RING:
        body = "Incoming video call" if video else "Incoming call"
    elif kind == MISSED:
        body = "Missed call"
    elif kind == GROUP_STARTED:
        body = "Group call started"
    elif kind == ANSWERED:
        body = "Joined on another device" if group else "Answered on another device"
    elif kind == DECLINED:
        body = "Declined on another device"
    else:
        body = "Missed group call"
    return title, body


def call_tag_key(device_id, encryption_key: Optional[str] = None) -> bytes:
    """The key of one device's call tags (ended_call_tag): HMAC-SHA256 of the device's id under the vault's tag key
    (web_push.derive_tag_key)."""
    return hmac.new(web_push.derive_tag_key(encryption_key), str(device_id).encode("utf-8"), hashlib.sha256).digest()


def tag_of_call(key: bytes, call_id) -> str:
    """A call's tag on the device whose key is ``key`` (call_tag_key): ENDED_CALL_PREFIX and the first 16 hex
    characters of HMAC-SHA256 of the call's id. The page of that device makes the same (static/js/push.js)."""
    return ENDED_CALL_PREFIX + hmac.new(key, str(call_id).encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def ended_call_tag(device_id, call_id) -> str:
    """The tag of ``call_id``'s notices to the device ``device_id`` once its sign-in has ended. It names no call: it
    tells the device nothing its screen does not already show, and links nothing across devices (another device's
    tag of the same call differs)."""
    return tag_of_call(call_tag_key(device_id), call_id)


def page_call_tag_key(device_id) -> Optional[str]:
    """The key of ``device_id``'s call tags, base64url, for the page of that device's own sign-in (GET /push/config,
    POST /push/subscriptions): it closes with it the ring of a call it took that was shown while the sign-in had
    ended (static/js/push.js closeCall). None without the vault's key."""
    try:
        return web_push.b64url(call_tag_key(device_id))
    except web_push.PushRuleError:
        return None


def notice(kind: str, *, conversation_id: str, call_id: Optional[str], room: bool, group: bool, name: Optional[str],
           brand: str, video: bool = False, ended: bool = False, device_id=None) -> dict:
    """The notice the service worker shows (static/js/download-sw.js): its title, its words, the tag that replaces
    an earlier notice of the same conversation or call, and the address it opens. A secure room's names nothing and
    opens the Rooms page. One to a device whose sign-in has ended (``ended``; the device is ``device_id``) names
    nothing either and opens the front page, where the vault asks to sign in. Such a device is told no conversation
    and no call either: a call's notices carry a tag of that device and that call (ended_call_tag; a missed call still
    replaces its ring, an answer elsewhere
    quietly too, and another call's notices replace neither), and every message's one tag, so its messages collapse
    into one "New message"."""
    title, body = wording(kind, room=room, group=group, name=name, brand=brand, video=video, ended=ended)
    if ended:
        if kind in CALL_NOTICE_KINDS:
            if device_id is None:
                raise ValueError("a call's notice to a device whose sign-in has ended is made for that device")
            tag = ended_call_tag(device_id, call_id or conversation_id)
        else:
            tag = ENDED_CHAT_TAG
        url = "/"
    elif room:
        tag = "room-call" if kind in (MISSED, GROUP_MISSED) else ROOM_MESSAGE_TAG
        url = "/#rooms"
    else:
        tag = f"call-{call_id}" if kind in CALL_NOTICE_KINDS and call_id else f"chat-{conversation_id}"
        url = f"/#chat={conversation_id}"
    return {"v": 1, "kind": kind, "title": title, "body": body, "tag": tag, "url": url,
            "ring": kind == RING}


def _ttl_and_urgency(kind: str) -> tuple:
    # An answer or a decline elsewhere replaces a ring still on the screen: as urgent as the ring, and no longer
    # worth delivering than it. A missed call replaces it too, and a phone at rest is given only what is urgent: with
    # less it would go on saying "Incoming call" until it is next picked up. It is worth telling for a day.
    return {RING: (TTL_RING, "high"), GROUP_STARTED: (TTL_GROUP_START, "high"), MISSED: (TTL_MISSED, "high"),
            GROUP_MISSED: (TTL_MISSED, "high"), ANSWERED: (TTL_RING, "high"),
            DECLINED: (TTL_RING, "high")}.get(kind, (TTL_MESSAGE, "normal"))


# --------------------------------------------------------------------------- sending

def _uuid(value) -> Optional[uuid.UUID]:
    """A job's id (a string: jobs cross threads as plain values) as the database's columns take it."""
    if value is None or isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


def _conversation(db, conversation_id):
    from app.core.models import ChatConversation
    cid = _uuid(conversation_id)
    if cid is None:
        return None
    return db.query(ChatConversation).filter(ChatConversation.id == cid).first()


def _muted(db, conversation_id, user_ids) -> set:
    from app.core.models import ChatMember
    ids = [i for i in (_uuid(u) for u in user_ids) if i is not None]
    rows = (db.query(ChatMember.user_id).filter(ChatMember.conversation_id == _uuid(conversation_id),
                                                ChatMember.user_id.in_(ids),
                                                ChatMember.muted.is_(True)).all())
    return {str(r[0]) for r in rows}


def _reachable(db, query, now: datetime, *, reminder: bool = False):
    """``query`` (of push_subscriptions, joined to nothing yet) narrowed to the devices that get a notice now, with
    their session's ``revoked``: only an active account's, before the renewal limit (for the ``reminder`` of an event,
    before the end that such reminders have there), and of a session nobody revoked, or one a sign-out nobody asked for
    ended."""
    from sqlalchemy import or_
    from app.core.models import ActiveSession, User
    PS = _model()
    return (query.join(ActiveSession, ActiveSession.id == PS.session_id).join(User, User.id == PS.user_id)
            .filter(User.is_active.is_(True), (PS.reminders_until if reminder else PS.kept_until) > now,
                    or_(ActiveSession.revoked.is_(False), PS.ended_unasked.is_(True))))


def _lives(revoked, ended_unasked, until, now: datetime) -> bool:
    """Whether a device's sign-in lives, for a notice with names: its session stands, no sign-out nobody asked for
    ended it, and its token ends more than RECHECK_SECONDS after ``now``. A fan-out reads its devices again that
    often (_send_all), so a token that runs out between two reads never gets a name: a device whose token ends
    sooner gets the notice without names."""
    return (not revoked and not ended_unasked and until is not None
            and until > now + timedelta(seconds=RECHECK_SECONDS))


def _devices(db, user_ids, now: datetime, *, second_factor_only: bool, reminder: bool = False) -> list:
    """The devices of ``user_ids`` that get a notice now (_reachable), each with whether its sign-in still lives
    (_lives): (device, alive)."""
    from app.core.models import ActiveSession
    PS = _model()
    ids = [i for i in (_uuid(u) for u in user_ids) if i is not None]
    q = _reachable(db, db.query(PS, ActiveSession.revoked), now, reminder=reminder).filter(PS.user_id.in_(ids))
    if second_factor_only:
        q = q.filter(PS.second_factor.is_(True))
    return [(d, _lives(revoked, d.ended_unasked, d.until, now)) for d, revoked in q.all()]


def _still_told(db, job: Job) -> set:
    """Whom the notice of an event is for at this moment, of those it was made for."""
    from app.core import calendar_notices, calendar_reminders
    if job.kind == EVENT_SOON:
        return calendar_reminders.still_wanted(db, job.about)
    return calendar_notices.still_told(db, job.kind, job.about)


def _still_reachable(device_ids, now: datetime, job: Optional[Job] = None) -> dict:
    """Of ``device_ids``, those that still get a notice now, read again in a short session of its own: device id ->
    whether its sign-in still lives (_lives). A device whose session was signed out, revoked or deleted since is not in
    it, nor, for the notice of an event (``job``), that of a person who is not to be told of it any more."""
    from app.core import database
    from app.core.models import ActiveSession
    PS = _model()
    with database.get_db_context() as db:
        rows = (_reachable(db, db.query(PS.id, PS.until, PS.ended_unasked, ActiveSession.revoked), now,
                           reminder=job is not None and job.kind == EVENT_SOON).filter(PS.id.in_(list(device_ids))))
        if job is not None and job.kind in EVENT_KINDS:
            rows = rows.filter(PS.user_id.in_([_uuid(u) for u in _still_told(db, job)]))
        rows = rows.all()
    return {i: _lives(revoked, ended, until, now) for i, until, ended, revoked in rows}


def candidates(db, job: Job) -> list:
    """The ids (strings) of ``job``'s recipients who may get its notice at all: never the actor, never someone who
    muted the conversation (a message, a group call's start or its end). A two-person call rings the person called
    whatever the mute, as their page does."""
    people = list(dict.fromkeys(str(r) for r in job.recipients if r is not None and str(r) != str(job.actor_id)))
    if job.kind in (MESSAGE, GROUP_STARTED, GROUP_MISSED) and people:
        muted = _muted(db, job.conversation_id, people)
        people = [p for p in people if p not in muted]
    return people


def _allowance(job: Job, uid: str) -> Optional[tuple]:
    """The key, and its seconds, that a message's notice (one a minute for each conversation), one of an event (one a
    minute for each kind, whatever the event; a reminder takes none) or a group call's start (one in GROUP_START_EVERY)
    takes for ``uid``: given back when none of the person's devices was sent the notice
    (_deliver), so a notice that never arrived holds back no other."""
    if job.kind == MESSAGE:
        return f"{RATE_KEY}{uid}:{job.conversation_id}", RATE_SECONDS
    if job.kind == GROUP_STARTED:
        return f"{GROUP_START_KEY}{uid}:{job.conversation_id}", GROUP_START_EVERY
    if job.kind in EVENT_WORDS:
        return f"{RATE_KEY}{uid}:{job.kind}", RATE_SECONDS
    return None


def _joined(db, call_id, *, inside: bool = False) -> set:
    """Who has joined the group call (ids as strings), also if they still wait outside; ``inside``: who has been in
    it."""
    from app.core.models import ChatGroupCallParticipant as P
    q = db.query(P.user_id).filter(P.call_id == _uuid(call_id))
    if inside:
        q = q.filter(P.inside_at.isnot(None))
    return {str(r[0]) for r in q.distinct().all()}


def _soon_key(whose, once: str) -> str:
    return f"{SOON_KEY}{whose}:{once}"


def _soon_keys(job: Job, uid: str, device_id=None) -> list:
    """What the cache knows the reminders in ``job`` for ``uid``, or for a device of theirs, by
    (calendar_reminders.once)."""
    from app.core import calendar_reminders
    return [_soon_key(device_id or uid, calendar_reminders.once(event, starts, job.ahead))
            for person, event, starts in job.about if person == uid]


def _has_them(job: Job, uid: str, device_id=None) -> bool:
    """Whether the device, or without one any of the person's, has got all that ``job`` has for ``uid``."""
    return all(_marked(key) for key in _soon_keys(job, uid, device_id))


def has_reminder(user_id, once: str) -> bool:
    """Whether a device of the person has got that reminder (calendar_reminders.once)."""
    return _marked(_soon_key(user_id, once))


def _pages_stay_silent(job: Job, uid: str) -> bool:
    """Whether the reminder in ``job`` went to the page in front of ``uid`` at PAGE_LOOKS looks, and is still here to be
    sent: that page does not hear the vault, or it would have said that it showed it (POST
    /calendar/events/.../reminded). Each look counts once."""
    keys = _soon_keys(job, uid)
    return not any(any([_first_in(f"{key}:{n}", SOON_SECONDS) for key in keys]) for n in range(PAGE_LOOKS))


def due(job: Job, uid: str, now_s: Optional[float] = None) -> bool:
    """Whether ``uid``, who has a device for it, gets ``job``'s notice now: not while a page of theirs is in front of
    them (all but a missed call, and a reminder of an event that such a page does not show: _pages_stay_silent), each
    conversation at most once in RATE_SECONDS for a message and in GROUP_START_EVERY for a group call's start, each
    call once for each person and kind; an answer or a decline elsewhere only to the devices that got the incoming
    call's notice (_plan)."""
    if job.kind in (MESSAGE, RING, GROUP_STARTED, *EVENT_KINDS) and someone_here(uid, now_s):
        return job.kind == EVENT_SOON and _pages_stay_silent(job, uid)
    allowance = _allowance(job, uid)
    if allowance is not None:
        return _first_in(*allowance)
    if job.call_id:
        seconds = ONCE_RING_SECONDS if job.kind == RING else ONCE_END_SECONDS
        return _first_in(f"{ONCE_KEY}{job.kind}:{job.call_id}:{uid}", seconds)
    return True


class _Send(NamedTuple):
    user_id: str
    device_id: object
    host: str
    subscription: web_push.Subscription
    body: bytes
    ended_body: Optional[bytes]  # sent instead when the device's sign-in has ended since the plan was read; or nothing
    tells: Optional[tuple] = None    # (conversation, its last message's number): what the notice is of (_tell)
    closes: Optional[dict] = None    # the conversations whose notices it closes, as _told has them (_plan_read)


class _Plan(NamedTuple):
    sends: list
    ttl: int
    urgency: str
    allowances: dict = {}        # person -> the key their notice took (_allowance), given back if none was sent
    told: frozenset = frozenset()       # of a reminder: who has it on another device already


def _plan(db, job: Job, now: datetime) -> Optional[_Plan]:
    """Everything ``job``'s sends need, read in ``db``: the devices, their notices (each person's own choice of
    names), the time to live and the urgency. None when nobody gets a notice."""
    if job.kind == READ:
        return _plan_read(db, job, now)
    if job.kind in EVENT_KINDS:
        return _plan_event(db, job, now)
    if job.kind not in KINDS:
        return None
    if not push_settings.enabled():
        sweep_while_off(db)
        return None
    if not _present(db):
        return None
    conv = _conversation(db, job.conversation_id)
    if conv is None:
        return None
    from app.core import chat
    room = getattr(conv, "room_id", None) is not None
    if room and job.kind in (RING, GROUP_STARTED, ANSWERED, DECLINED):
        return None
    if job.kind == MESSAGE and not room:
        from app.core import chat_settings as cs
        if not cs.value(cs.ENABLED):
            return None
    people = candidates(db, job)
    if people and job.kind == GROUP_STARTED:
        joined = _joined(db, job.call_id)
        people = [p for p in people if p not in joined]
    if not people:
        return None
    second_factor_only = room and bool(chat.asks_second_factor(db, conv.id))
    by_person = {}
    for d, alive in _devices(db, people, now, second_factor_only=second_factor_only):
        if job.skip_session and str(d.session_id) == job.skip_session:
            continue                      # the device that answered, declined or joined knows it
        if job.kind in (ANSWERED, DECLINED) and not _marked(f"{RANG_KEY}{job.call_id}:{d.id}"):
            continue                      # this device never showed the incoming call
        by_person.setdefault(str(d.user_id), []).append((d, alive))
    due_people = [uid for uid in by_person if due(job, uid)]
    allowances = {uid: _allowance(job, uid)[0] for uid in due_people if _allowance(job, uid) is not None}
    try:
        return _planned(db, job, conv, room, [pair for uid in due_people for pair in by_person[uid]], allowances, now)
    except Exception:
        # The notice is lost (the database or the cache failed while its words were read): what it took is given
        # back, so the person's next message, or the group's next call, is not held back for it.
        for key in allowances.values():
            _give_back(key)
        raise


def _plan_event(db, job: Job, now: datetime) -> Optional[_Plan]:
    """_plan for the notice of an event: the devices of those who are to be told now and have no page in front of
    them. It never says which event. A reminder names nobody either; the others are titled with who organises it, or
    who suggests another time (calendar_notices.shown_to), for a person who does not hide names, on a device whose
    sign-in lives."""
    from app.core import calendar, calendar_notices, calendar_reminders
    if not push_settings.enabled() or not _present(db):
        return None
    reminder = job.kind == EVENT_SOON
    if reminder:
        # What another process or a later look has taken up is theirs to send.
        job = job._replace(about=tuple(calendar_reminders.still_unsent(db, job.about, job.written)))
    wanted = _still_told(db, job)
    devices, have = _devices(db, wanted, now, second_factor_only=False, reminder=reminder), frozenset()
    if reminder:
        # Not to a device that has got it, or perhaps has it: that one says nothing of the person (_Reminders.heard).
        devices = [one for one in devices if not _has_them(job, str(one[0].user_id), one[0].id)]
        have = frozenset(uid for uid in {str(one[0].user_id) for one in devices} if _has_them(job, uid))
    told = {uid for uid in sorted({str(d.user_id) for d, _alive in devices}) if due(job, uid)}
    allowances = {uid: _allowance(job, uid)[0] for uid in told if _allowance(job, uid) is not None}
    try:
        hidden = set() if reminder else hiding_names(db, told)
        brand, name = _brand_name(db), None if reminder else _username(db, job.actor_id)
        if name and told and job.kind == calendar_notices.kind_of(calendar.SUGGESTED):
            name = calendar_notices.shown_to(db, min(told), job.actor_id, name)     # it goes to the organiser alone

        def shown(title, url):
            return web_push.notice_bytes({
                "v": 1, "kind": job.kind, "title": title, "tag": EVENT_TAGS[job.kind], "ring": False,
                "body": f"You have an event {job.says}" if reminder else EVENT_WORDS[job.kind],
                "at": _millis(now), "url": url})
        named, unnamed, ended = shown(name or brand, "/#calendar"), shown(brand, "/#calendar"), shown(brand, "/")
        sends = [_Send(str(d.user_id), d.id, _host(d.endpoint), web_push.Subscription(d.endpoint, d.p256dh, d.auth),
                       ended if not alive else unnamed if str(d.user_id) in hidden else named, ended)
                 for d, alive in devices if str(d.user_id) in told]
    except Exception:
        for key in allowances.values():
            _give_back(key)
        raise
    ttl, urgency = (int(job.until - time.time()), "high") if reminder else _ttl_and_urgency(job.kind)
    if reminder:
        # Whoever is not to be told any more waits for nothing, nor does who has got it on one device where no other is
        # to be asked, and nobody does once it is of no use. Whoever has a page in front of them, or no device, waits
        # on: the next look offers it again to the pages they have then.
        waits = {uid for uid in wanted if ttl > 0 and (uid in told or not _has_them(job, uid))}
        calendar_reminders.forget(db, [one for one in job.about if one[0] not in waits], job.written)
    return _Plan(sends, ttl, urgency, allowances, have) if sends and ttl > 0 else None


def _planned(db, job: Job, conv, room: bool, devices: list, allowances: dict, now: datetime) -> Optional[_Plan]:
    """The rest of _plan, once each person's notice was found due: the words of each device's notice."""
    from app.core import chat
    if not devices:
        return None
    hidden = hiding_names(db, {str(d.user_id) for d, alive in devices if alive})
    brand = _brand_name(db)
    group = getattr(conv, "kind", None) == chat.GROUP
    name = None if room or not any(alive for _d, alive in devices) else _username(db, job.actor_id)

    last = int(conv.last_seq or 0)

    def shown(ended=False, **how):
        said = notice(job.kind, conversation_id=str(conv.id), call_id=job.call_id, room=room, group=group,
                      brand=brand, video=job.video, ended=ended, **how)
        if job.kind == MESSAGE and not room and not ended:
            # Which message it is of: a page open on the device closes it only once that one was read. Not on a
            # notice that names no conversation, where it would only tell how much is written.
            said["seq"] = last
        return web_push.notice_bytes({**said, "at": _millis(now)})

    # A device whose sign-in has ended gets the fewest words whatever the person chose (wording), a call's under a
    # tag of its own (notice); one whose sign-in lives, the person's choice of names.
    bodies = {"named": shown(name=name), "hidden": shown(name=None)}
    every_ended = None if job.kind in CALL_NOTICE_KINDS else shown(name=None, ended=True)
    ttl, urgency = _ttl_and_urgency(job.kind)
    tells = (("room:" if room else "chat:") + str(conv.id), last) if job.kind in READ_KINDS else None
    sends = []
    for d, alive in devices:
        ended = every_ended if every_ended is not None else shown(name=None, ended=True, device_id=d.id)
        body = ended if not alive else bodies["hidden" if str(d.user_id) in hidden else "named"]
        sends.append(_Send(str(d.user_id), d.id, _host(d.endpoint),
                           web_push.Subscription(d.endpoint, d.p256dh, d.auth), body, ended,
                           tells=tells if alive else None))
    return _Plan(sends, ttl, urgency, allowances)


def _host(endpoint: str) -> str:
    try:
        return (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    except ValueError:
        return ""


def _call_going(job: Job) -> bool:
    """Whether the call an incoming call's notice or a group call's start is about still rings, or still goes on: a
    notice of a call nobody can answer any more is not sent. Read in a short session of its own."""
    from app.core import database
    from app.core.models import ChatCall, ChatGroupCall
    cid = _uuid(job.call_id)
    if cid is None:
        return False
    try:
        with database.get_db_context() as db:
            if job.kind == RING:
                from app.core import calls
                row = db.query(ChatCall.state, ChatCall.created_at).filter(ChatCall.id == cid).first()
                return (row is not None and row[0] == calls.RINGING
                        and (row[1] is None
                             or datetime.utcnow() - row[1] < timedelta(seconds=calls.RING_SECONDS)))
            from app.core import group_calls
            state = db.query(ChatGroupCall.state).filter(ChatGroupCall.id == cid).scalar()
            return state == group_calls.ACTIVE
    except Exception:  # noqa: BLE001 -- a call that cannot be read is not rung
        return False


def _in_the_call(job: Job, uid: str) -> bool:
    """Whether ``uid`` joined the group call while the notices of its start were being sent: their devices are not told
    of it any more. Read in a short session of its own."""
    if job.kind != GROUP_STARTED:
        return False
    from app.core import database
    try:
        with database.get_db_context() as db:
            return uid in _joined(db, job.call_id)
    except Exception:  # noqa: BLE001 -- as a call that cannot be read: nobody is rung for it
        return True


def _ours_to_send(job: Job, uid: str) -> bool:
    """Whether the reminder in ``job`` is still this process's to send to ``uid``: it counts as sent with that, right
    before their first device is asked. In a short session of its own."""
    from app.core import calendar_reminders, database
    with database.get_db_context() as db:
        return calendar_reminders.take(db, [one for one in job.about if one[0] == uid], job.written)


class _Reminders:
    """The reminders of one job on their way: each device by itself (ask), when its turn has come (_Lines). ``read``:
    when its devices were read (_monotonic). ``told``: who has theirs on another device already."""

    def __init__(self, job: Job, sends: list, read: float, told=()):
        self.job, self.read, self.since, self.told = job, read, 0, set(told)
        self.alive = {item.device_id: True for item in sends}      # as planned; later as in _still_reachable
        self.devices = list(self.alive)
        self.about: dict = {}                  # person -> what the job has for them
        self.missing: dict = {}                # person -> those of their devices that have still to get it
        for one in job.about:
            self.about.setdefault(one[0], []).append(one)
        for item in sends:
            self.missing.setdefault(item.user_id, set()).add(item.device_id)

    def _still(self, now: datetime) -> dict:
        """The job's devices that still get a notice, read again as those of every other fan-out are (_send_all)."""
        self.since += 1
        read = _monotonic()
        if self.since > RECHECK_SENDS or read - self.read >= RECHECK_SECONDS:
            self.alive = _still_reachable(self.devices, now, self.job)
            self.read, self.since = read, 1
        return self.alive

    def ask(self, item: _Send, now: datetime, send) -> Optional[str]:
        """What became of ``item``; None: it was not sent, as it is of no use any more, the device or the person is not
        to be told, a page has shown it, or another process or a later look has it. The person's reminders count as told
        right before the device is asked (_ours_to_send) and wait again right after (back), where it did not take them,
        another one of theirs has still to be asked, or none has them for sure."""
        job, uid = self.job, item.user_id
        if not _still_worth_sending(job):
            return None
        alive = self._still(now).get(item.device_id)
        if alive is None:
            return None
        if _waiting_on(None, item.subscription.endpoint):
            return web_push.BUSY
        ours, answer = True, {}                # where the database does not say so, they are written back
        try:
            ours = _ours_to_send(job, uid)
            if not ours:
                return None
            outcome = send(item.subscription, item.body if alive else item.ended_body,
                           ttl=max(0, int(job.until - time.time())), urgency="high",
                           private_key=web_push.derive_private_key(), answer=answer)
            self.heard(item, outcome, answer)
        finally:
            if ours:
                self.back(uid)
        if outcome in (web_push.GONE, web_push.REFUSED):
            from app.core import database
            with database.get_db_context() as db:
                _delete(db, [item.device_id])
        return outcome

    def heard(self, item: _Send, outcome: str, answer: dict) -> None:
        """``answer["perhaps"]``: it went out, and no answer came. The device is not asked again, as it may show it; nor
        does that say that the person has heard it."""
        host, endpoint, got = item.host, item.subscription.endpoint, outcome == web_push.SENT
        if got:
            self.told.add(item.user_id)
            _taken(host, endpoint)
        elif outcome == web_push.FAILED:
            _did_not_take(endpoint)
        elif outcome == web_push.BUSY:
            _told_to_wait(host, endpoint, answer.get("retry_after"))
        may_have_it = got or answer.get("perhaps")
        if may_have_it or outcome in (web_push.GONE, web_push.REFUSED):
            self.missing[item.user_id].discard(item.device_id)
        keys = _soon_keys(self.job, item.user_id, item.device_id) if may_have_it else []
        for key in keys + (_soon_keys(self.job, item.user_id) if got else []):
            _first_in(key, SOON_SECONDS)

    def back(self, uid: str, tries: tuple = PUT_BACK_WAITS) -> None:
        """What is left of a person's waits again, for a page of theirs too, and what is done is forgotten. What waits
        is tried a few times more (``tries``): nobody else would write it down."""
        from app.core import calendar_reminders, database
        done = time.time() >= self.job.until or (not self.missing[uid] and _has_them(self.job, uid))
        write, why = calendar_reminders.forget if done else calendar_reminders.put_back, ""
        for wait in (0, *(() if done else tries)):
            time.sleep(wait)
            try:
                with database.get_db_context() as db:
                    write(db, self.about[uid], self.job.written)
                return
            except Exception as exc:  # noqa: BLE001 -- the others are told all the same
                why = type(exc).__name__
        if not done:
            print(f"⚠ push: a reminder that was not taken does not wait for the next look ({why})")


# What became of a device that is not asked again for that reminder; None: it was not to be asked (_Reminders.ask).
_DONE_WITH = (None, web_push.SENT, web_push.GONE, web_push.REFUSED)


class _Turn(NamedTuple):
    """A device that waits for its reminder."""
    item: _Send
    of: _Reminders
    mixed: float                 # the person's place among the others, another one at each look


class _Lines(queue.Queue):
    """The lane of the reminders of events. A push service that cannot be reached, and a device that does not answer,
    hold a thread for as long as a send may take, and at nine o'clock many people wait at once. So whom a free thread
    asks next is chosen each time (_next): whose event begins soonest, as whoever has more time can wait. Where a device
    did not take its last reminder, its event counts as one a little later: it comes after everybody else's that begins
    then, but before those who have five minutes more, as it may work again. One thread is kept for the others while any
    of them waits: many such devices would hold them all until their events are over. Of those who are alike in that,
    somebody at the push service with the fewest requests on their way, so that one that is away holds up nobody at
    another; then who has not got theirs on any device yet, so that a slow push service tells everybody there once before
    it tells anybody twice; then whose failure is the longest ago; then in an order that is another at each look. So
    everybody's turn comes, and nobody is left out for what somebody else's device did. Of one person's devices one is
    asked at a time.

    Whose turn has not come by the next look is offered anew by that one, in the words that are right by then, and
    comes before those whose event is as soon and who had theirs. A job is planned before the next device is asked. All
    of this is per process, in memory; what is still to be told is in the database (app/core/calendar_reminders.py)."""

    def __init__(self, most: int = 0):
        super().__init__()
        self.most = most                       # so many jobs wait at most; 0: any number
        self.turns: list = []                  # those that wait
        self.asked: list = []                  # those whose device a thread asks now
        self.look: Optional[datetime] = None   # the last look a job came from
        self.became = Counter()                # what became of its turns
        self.closed = False

    def _next(self) -> _Turn:
        on_way, now = Counter(one.item.host for one in self.asked), _monotonic()

        def failed(one) -> Optional[float]:
            when = _failed.get(one.item.subscription.endpoint)
            return None if when is None or now - when > FAILED_LATELY else when
        enough = sum(failed(one) is not None for one in self.asked) >= FAILED_AT_ONCE

        def place(one):
            when, until, again = failed(one), one.of.job.until, one.item.user_id in one.of.told
            if when is None:
                return False, until, on_way[one.item.host], again, 0.0, one.mixed
            return enough, until + FAILED_COMES_LATER, on_way[one.item.host], again, when, one.mixed
        return min(self._free(), key=place)

    def _free(self) -> list:
        people = {one.item.user_id for one in self.asked}
        return [one for one in self.turns if one.item.user_id not in people]

    def _qsize(self) -> int:
        return len(self.queue) or len(self._free())

    def _put(self, one) -> None:
        if one is _STOP:
            self.queue.append(one)
        elif self.closed:
            return
        elif isinstance(one, _Turn):
            self.turns.append(one)
        elif self.most and len(self.queue) >= self.most:
            raise queue.Full
        else:
            self.queue.append(one)

    def _get(self):
        if self.queue and (self.queue[0] is not _STOP or not self._free()):
            return self.queue.popleft()
        turn = self._next()
        self.turns.remove(turn)
        self.asked.append(turn)
        return turn

    def take_up(self, one, *, now: Optional[datetime] = None, send=None) -> Optional[str]:
        """What a thread got: a job, whose devices get in line, or a turn, whose device is asked. Gives what became of
        that one (_Reminders.ask), or the kind of an error."""
        now = now or datetime.utcnow()
        if isinstance(one, Job):
            return self._in_line(one, now)
        try:
            outcome = one.of.ask(one.item, now, send or web_push.send)
        except Exception as exc:  # noqa: BLE001 -- the others are told all the same
            outcome = type(exc).__name__
        finally:
            with self.mutex:
                self.asked.remove(one)
        with self.mutex:
            self.became[outcome] += 1
            last = not (self.queue or self.turns or self.asked)
        if last:
            self._say()
        return outcome

    def _in_line(self, job: Job, now: datetime) -> None:
        from app.core import database
        read = _monotonic()
        with database.get_db_context() as db:
            plan = _plan(db, job, now)
        with self.mutex:
            new, late, again = self.look is None or job.written > self.look, len(self.turns), set(job.about)
            if new:
                self.look = job.written
            self.turns = [one for one in self.turns if not again.issuperset(one.of.about[one.item.user_id])]
        if new:
            self._say(late)
        if plan is not None:
            of, mixed = _Reminders(job, plan.sends, read, plan.told), {}
            for item in plan.sends:
                self.put(_Turn(item, of, mixed.setdefault(item.user_id, random.random())))

    def _say(self, late: int = 0) -> None:
        """In the log: how many devices were not told at the last look (``late``: had not had their turn by this one),
        and why."""
        with self.mutex:
            became, self.became = self.became, Counter()
        why = [f"{n} {what}" for what, n in became.items() if what not in _DONE_WITH]
        if late:
            why.append(f"{late} had no turn")
        if why:
            print(f"⚠ push: reminders that were not taken, and are offered again at the next look: {', '.join(why)}")

    def close(self) -> int:
        """The process ends, and its time is up: nobody gets a turn any more. Whoever waits is told after the next
        start. Gives how many."""
        with self.mutex:
            self.closed, waited = True, len(self.queue) + len(self.turns)
            self.turns.clear()
            self.queue = deque(one for one in self.queue if one is _STOP)
            return waited - len(self.queue)

    def leave(self) -> None:
        """... and what is on its way does not end in time. A device that is still being asked may show the notice: it
        is not asked again, but the person's other devices and their pages are."""
        for one in list(self.asked):
            one.of.heard(one.item, web_push.FAILED, {"perhaps": True})
            one.of.back(one.item.user_id, ())


def _still_worth_sending(job: Job) -> bool:
    """Checked before each send: the administrator's switch is still on, and a notice that matters only while its
    call rings (an incoming call, a group call's start) is younger than its time to live and its call still goes on."""
    if not push_settings.enabled() or (job.until and time.time() >= job.until):
        return False
    if job.kind in (RING, GROUP_STARTED):
        ttl, _ = _ttl_and_urgency(job.kind)
        if job.queued and _monotonic() - job.queued >= ttl:
            return False
        return _call_going(job)
    return True


# A push service that answered 429 for a device is not sent to again for that device until the wait it asked for
# (or, without one, a wait that doubles from BACKOFF_FIRST) has passed, either way at most BACKOFF_MOST: a device
# whose service limits it holds back no other device of the same service. Only when the same service answers 429 for
# HOST_BUSY_DEVICES different devices within HOST_BUSY_WINDOW seconds is it left alone for every device, for the
# longest of those waits (at most BACKOFF_MOST). A notice taken ends the device's wait and the service's. Per
# process; a notice meanwhile is not sent, and a reminder of an event waits for the next look.
BACKOFF_FIRST = 30
BACKOFF_MOST = 600
HOST_BUSY_DEVICES = 3
HOST_BUSY_WINDOW = 60
BACKOFF_KEPT_MOST = 5000
_backoff_lock = threading.Lock()
_backoff: dict = {}            # endpoint, or ("host", host) -> (until, the last wait)
_busy_seen: dict = {}          # host -> {endpoint: when it last answered 429}
_failed: dict = {}             # endpoint -> when it last did not take a reminder, until it takes a notice


def _monotonic() -> float:
    return time.monotonic()


def _waiting_on(host: Optional[str], endpoint: Optional[str] = None) -> bool:
    """``host`` None: whether the device is, whatever its service."""
    now = _monotonic()
    with _backoff_lock:
        for key in (("host", host), endpoint):
            entry = _backoff.get(key) if key is not None else None
            if entry is not None and entry[0] > now:
                return True
        return False


def _set_wait(key, asked: Optional[int], now: float) -> int:
    last = _backoff.get(key, (0.0, 0))[1]
    wait = asked if asked is not None else (min(last * 2, BACKOFF_MOST) if last else BACKOFF_FIRST)
    wait = max(1, min(int(wait), BACKOFF_MOST))
    _backoff[key] = (now + wait, wait)
    return wait


def _told_to_wait(host: str, endpoint: str, asked: Optional[int]) -> None:
    now = _monotonic()
    with _backoff_lock:
        if len(_backoff) > BACKOFF_KEPT_MOST:
            for k in [k for k, (until, _w) in _backoff.items() if until <= now]:
                del _backoff[k]
        wait = _set_wait(endpoint, asked, now)
        seen = _busy_seen.setdefault(host, {})
        seen[endpoint] = now
        for e in [e for e, t in seen.items() if t <= now - HOST_BUSY_WINDOW]:
            del seen[e]
        if len(seen) > BACKOFF_KEPT_MOST:
            seen.clear()
        if len(seen) >= HOST_BUSY_DEVICES:
            longest = max([wait] + [_backoff.get(e, (0.0, 0))[1] for e in seen])
            _set_wait(("host", host), longest, now)
        if len(_busy_seen) > BACKOFF_KEPT_MOST:
            _busy_seen.clear()


def _did_not_take(endpoint: str) -> None:
    """Others are asked before them the next time (_Lines)."""
    with _backoff_lock:
        if len(_failed) > BACKOFF_KEPT_MOST:
            _failed.clear()
        _failed[endpoint] = _monotonic()


def _taken(host: str, endpoint: Optional[str] = None) -> None:
    with _backoff_lock:
        _backoff.pop(("host", host), None)
        _failed.pop(endpoint, None)
        if endpoint is not None:
            _backoff.pop(endpoint, None)
            seen = _busy_seen.get(host)
            if seen is not None:
                seen.pop(endpoint, None)
                if not seen:
                    _busy_seen.pop(host, None)


# An incoming call's notice, or a group call's start, on its way (handed over, or being sent): the notices that replace
# it under the same tag (WAITS_FOR_RING: an answer, a join or a decline elsewhere, a missed call) wait for it, at most
# RING_WAIT_SECONDS, so they never reach a device before it, and an answer finds the mark a ring that reached a device
# leaves. Per process; the
# web server is one. A lane's thread does not wait: it puts the notice aside (_hold) and takes the lane's next job;
# the notice goes back on its lane once the ring has been sent, or at RING_WAIT_SECONDS, whichever comes first.
RING_WAIT_SECONDS = web_push.SEND_TIMEOUT_SECONDS + 2
RINGS = frozenset({RING, GROUP_STARTED})
WAITS_FOR_RING = frozenset({ANSWERED, DECLINED, MISSED, GROUP_MISSED})
_rings_lock = threading.Condition()
_rings_on_way: dict = {}         # call id -> how many of its incoming call's notices are on their way
_held: dict = {}                 # call id -> [(lane, job)] put aside until its ring has been sent (_hold), and what a
#                                  person read in one sign-in, until its wait ends (_read_aside)
_held_thread: Optional[threading.Thread] = None
_stopping = False                # stop() under way: nothing more is put aside, and the push-held thread ends


def _ring_on_way(call_id: Optional[str], by: int) -> None:
    if not call_id:
        return
    with _rings_lock:
        left = _rings_on_way.get(call_id, 0) + by
        if left > 0:
            _rings_on_way[call_id] = left
        else:
            _rings_on_way.pop(call_id, None)
            # Back on their lanes under the lock (the put never waits): stop() finds each either still aside or
            # already on its lane ahead of the stop marks.
            for lane, job in _held.pop(call_id, []):
                _back_on(lane, job)
            _rings_lock.notify_all()


def _hold(lane: queue.Queue, job: Job) -> bool:
    """Whether ``job`` (WAITS_FOR_RING) was put aside because its incoming call's notice is still on its way: it goes
    back on ``lane`` once that has been sent, or at its wait's end."""
    if job.kind not in WAITS_FOR_RING or not job.call_id:
        return False
    with _rings_lock:
        if _stopping:
            return False                   # the lanes are stopping: deliver waits for its ring, as long as is left
        now = time.monotonic()
        until = job.wait_until or now + RING_WAIT_SECONDS
        if not _rings_on_way.get(job.call_id) or until <= now:
            return False
        _put_aside(job.call_id, lane, job._replace(wait_until=until))
    return True


def _read_aside(lane: queue.Queue, job: Job) -> bool:
    """What was read waits aside for READ_WAIT_SECONDS before it goes on ``lane``, so what the person reads in a row
    goes in one push; while one waits for a sign-in, the next has nothing to add (_plan_read looks at every
    conversation) and goes. Never on the lane meanwhile: a busy group read by many people takes no message's place
    there. False while the lanes stop: it goes on the lane now."""
    key = f"read:{job.recipients[0]}:{job.skip_session}"
    with _rings_lock:
        if _stopping:
            return False
        if key not in _held:
            _put_aside(key, lane, job._replace(wait_until=time.monotonic() + READ_WAIT_SECONDS))
    return True


def _put_aside(key: str, lane: queue.Queue, job: Job) -> None:
    """``job`` waits under ``key`` until its ``wait_until``. The caller holds _rings_lock."""
    global _held_thread
    _held.setdefault(key, []).append((lane, job))
    if _held_thread is None or not _held_thread.is_alive():
        _held_thread = threading.Thread(target=_release_held, name="push-held", daemon=True)
        _held_thread.start()
    _rings_lock.notify_all()


def _release_held() -> None:
    """One thread for the process: puts back on its lane each notice whose wait has ended. Ends when the lanes stop
    (stop())."""
    global _held_thread
    with _rings_lock:
        while not _stopping:
            now = time.monotonic()
            due = []
            for call_id in list(_held):
                waiting = [(lane, job) for lane, job in _held[call_id] if job.wait_until > now]
                due += [(lane, job) for lane, job in _held[call_id] if job.wait_until <= now]
                if waiting:
                    _held[call_id] = waiting
                else:
                    del _held[call_id]
            for lane, job in due:
                _back_on(lane, job)       # under the lock, as in _ring_on_way
            if not due:
                ends = [job.wait_until for held in _held.values() for _lane, job in held]
                _rings_lock.wait(max(0.0, min(ends) - now) if ends else None)
        _held_thread = None


def _back_on(lane: queue.Queue, job: Job) -> None:
    """``job``, put aside for its ring (_hold), back on ``lane``. It was let in once (later): it is not refused for
    the lane's size now, so a lane that filled up meanwhile never costs it, and the put never waits (it runs on a
    rings lane's thread, from _ring_on_way, and on the push-held thread)."""
    with lane.mutex:
        lane._put(job)
        lane.unfinished_tasks += 1
        lane.not_empty.notify()


def _after_rings(call_id: Optional[str], seconds: Optional[float] = None) -> bool:
    """Wait until no incoming call's notice of ``call_id`` is on its way, at most ``seconds``. Whether none is."""
    if not call_id:
        return True
    end = time.monotonic() + (RING_WAIT_SECONDS if seconds is None else seconds)
    with _rings_lock:
        while _rings_on_way.get(call_id):
            left = end - time.monotonic()
            if left <= 0:
                return False
            _rings_lock.wait(left)
    return True


def deliver(job: Job, *, now: Optional[datetime] = None, send=None) -> dict:
    """Send ``job``'s notices now: returns counts by outcome (see _deliver)."""
    if job.kind in RINGS:
        if not job.counted:
            _ring_on_way(job.call_id, 1)
        try:
            return _deliver(job, now=now, send=send)
        finally:
            _ring_on_way(job.call_id, -1)
    if job.kind in WAITS_FOR_RING:
        _after_rings(job.call_id, max(0.0, job.wait_until - time.monotonic()) if job.wait_until else None)
    return _deliver(job, now=now, send=send)


def _deliver(job: Job, *, now: Optional[datetime] = None, send=None) -> dict:
    """Send ``job``'s notices now: returns counts by outcome. No database transaction is held while the push services
    are called: the devices and the notices are read in one short session, closed before the first send; a device
    whose service answered 404 or 410, or whose address the rule now refuses, is deleted afterwards in another.
    Nothing records when a device was sent a notice. A reminder of an event: as the reminders' lane does, but in this
    thread alone."""
    from app.core import database
    if job.kind == EVENT_SOON:
        lines, became = _Lines(), Counter()
        lines.put(job)
        while not lines.empty():
            became[lines.take_up(lines.get(), now=now, send=send)] += 1
        return became
    send = send or web_push.send
    # The plan's own time counts: a plan that took longer than RECHECK_SECONDS reads the devices again before its
    # first send.
    now, t0 = now or datetime.utcnow(), _monotonic()
    counts = {web_push.SENT: 0, web_push.GONE: 0, web_push.REFUSED: 0, web_push.FAILED: 0, web_push.BUSY: 0}
    plan = None
    try:
        with database.get_db_context() as db:
            plan = _plan(db, job, now)
    except BaseException:
        # The session's end failed (its commit) once the plan had taken what it allows: given back, as below.
        for allowance in (plan.allowances.values() if plan is not None else ()):
            _give_back(allowance)
        raise
    if plan is None:
        return counts
    gone = []
    reached = set()
    try:
        key = web_push.derive_private_key()
        _send_all(job, plan, key, send, counts, gone, reached, now, t0)
    finally:
        for uid, allowance in plan.allowances.items():
            if uid not in reached:
                _give_back(allowance)
    if gone:
        with database.get_db_context() as db:
            _delete(db, gone)
    return counts


# A fan-out reads its devices again before a send once RECHECK_SECONDS have passed since the last read, or
# RECHECK_SENDS sends: a device signed out, revoked or deleted meanwhile is not sent to, and one whose sign-in ended
# meanwhile gets the notice without names.
RECHECK_SECONDS = 1.0
RECHECK_SENDS = 20


def _send_all(job: Job, plan: _Plan, key, send, counts: dict, gone: list, reached: set, now: datetime,
              t0: float) -> None:
    """``plan``'s sends. ``now`` and ``t0`` (_monotonic()) were read together, before the plan was read: the time
    since counts towards the next read again."""
    started = checked = t0
    since_check = 0
    alive = None                  # device id -> its sign-in still lives, as last read again; None: as planned
    for item in plan.sends:
        if not _still_worth_sending(job):
            break
        if since_check >= RECHECK_SENDS or _monotonic() - checked >= RECHECK_SECONDS:
            try:
                alive = _still_reachable({i.device_id for i in plan.sends},
                                         now + timedelta(seconds=_monotonic() - started), job)
            except Exception:  # noqa: BLE001 -- devices that cannot be read again are not sent to
                break
            checked, since_check = _monotonic(), 0
        body = item.body
        if alive is not None:
            if item.device_id not in alive:
                continue
            if not alive[item.device_id]:
                body = item.ended_body
        if body is None:
            continue
        if _waiting_on(item.host, item.subscription.endpoint):
            counts[web_push.BUSY] += 1
            continue
        if _in_the_call(job, item.user_id):
            continue
        slot = READ_KEY + str(item.device_id) if item.closes else None
        if slot is not None and not _first_in(slot, READ_DAY_SECONDS):
            continue                      # told once today already
        since_check += 1
        answer: dict = {}
        outcome = send(item.subscription, body, ttl=plan.ttl, urgency=plan.urgency, private_key=key,
                       answer=answer)
        counts[outcome] = counts.get(outcome, 0) + 1
        if slot is not None and outcome != web_push.SENT:
            _give_back(slot)
        if outcome in (web_push.GONE, web_push.REFUSED):
            gone.append(item.device_id)
        elif outcome == web_push.BUSY:
            _told_to_wait(item.host, item.subscription.endpoint, answer.get("retry_after"))
        elif outcome == web_push.SENT:
            reached.add(item.user_id)
            _taken(item.host, item.subscription.endpoint)
            _sent(job, item)


def _sent(job: Job, item: _Send) -> None:
    """What later notices need to know of one that reached a device."""
    rang = f"{RANG_KEY}{job.call_id}:{item.device_id}"
    if job.kind == RING:
        _first_in(rang, ONCE_RING_SECONDS)
    elif job.kind == GROUP_STARTED:
        _first_in(rang, GROUP_RANG_SECONDS)
    elif job.kind == ANSWERED:
        _give_back(rang)                  # joined again later: there is nothing left to replace
    if item.tells is not None and _quiet_host(item.host) and _marked(CLOSES_KEY + str(item.device_id)):
        _tell(item.device_id, *item.tells)
    if item.closes:
        _untell(item.device_id, item.closes)


# Five lanes, each a bounded queue with its own threads, and a lane that is full drops its own new jobs: an incoming
# call's notice, and the answer or decline that replaces it (one person each, urgent, worth sending for 45 seconds),
# never wait behind a fan-out; a missed call's and a group call's notices (a group's fan-out can be long) never wait
# behind a message's; a burst of messages never costs a call's notice. Reminders of events, which come for many people
# in the same minute, have a lane of their own (_Lines): nobody's message or call waits for them. What people are told
# of an event otherwise has another, so that neither takes room from the other. A reminder that finds its lane full is
# not lost: it stays written down as unsent (app/core/calendar_reminders.py).
RING_KINDS = frozenset({RING, ANSWERED, DECLINED})
CALL_KINDS = frozenset({MISSED, GROUP_STARTED, GROUP_MISSED})
_lanes: dict = {}
_lane_threads: dict = {}
_lanes_lock = threading.Lock()
_STOP = None
STOP_WAIT_SECONDS = 20


def _lane_of(kind: str) -> str:
    if kind == EVENT_SOON:
        return "reminders"
    if kind in EVENT_KINDS:
        return "events"
    return "rings" if kind in RING_KINDS else "calls" if kind in CALL_KINDS else "messages"


def _lane_size(name: str) -> tuple:
    """(the lane's queue size, its threads), read when the lane is made."""
    if name == "rings":
        return RING_QUEUE_SIZE, RING_WORKERS
    if name == "calls":
        return CALL_QUEUE_SIZE, CALL_WORKERS
    if name == "events":
        return EVENT_QUEUE_SIZE, EVENT_WORKERS
    if name == "reminders":
        return REMINDER_QUEUE_SIZE, REMINDER_WORKERS
    return QUEUE_SIZE, WORKERS


def _worker(lane: queue.Queue, name: str = "") -> None:
    web_push.in_lane(name)
    while True:
        job = lane.get()
        if job is _STOP:
            return
        try:
            if isinstance(lane, _Lines):
                if isinstance(job, _Turn):
                    web_push.in_lane(f"{name} {job.item.host}")
                lane.take_up(job)
                continue
            if _hold(lane, job):
                continue
            counts = deliver(job)
            failed = counts.get(web_push.FAILED, 0) + counts.get(web_push.BUSY, 0)
            if failed:
                print(f"⚠ push: {failed} notice(s) of kind {job.kind} not taken by the push service now")
        except Exception as exc:  # noqa: BLE001 -- a worker never dies; nothing about the notice is logged
            print(f"⚠ push: a notice was not sent ({type(exc).__name__})")


def _lane(name: str) -> queue.Queue:
    lane = _lanes.get(name)
    if lane is not None:
        return lane
    with _lanes_lock:
        lane = _lanes.get(name)
        if lane is None:
            _started_again()
            size, workers = _lane_size(name)
            lane = _Lines(size) if name == "reminders" else queue.Queue(maxsize=size)
            threads = [threading.Thread(target=_worker, args=(lane, name), name=f"push-{name}-{n}", daemon=True)
                       for n in range(workers)]
            for t in threads:
                t.start()
            _lanes[name] = lane
            _lane_threads[name] = threads
    return lane


def _started_again() -> None:
    """A lane made after stop(): notices may be put aside for their rings again."""
    global _stopping
    with _rings_lock:
        _stopping = False


def later(job: Job) -> None:
    """Hand ``job`` to this process's push workers and return at once. Never raises; a full lane drops the job (a
    notice is a hint: the page shows everything when it is opened; a reminder is offered again by the next look)."""
    try:
        if not job.recipients or not push_settings.enabled():
            return
        lane = _lane(_lane_of(job.kind))
        if job.kind == READ and _read_aside(lane, job):
            return
        counted = job.kind in RINGS and bool(job.call_id)
        if counted:
            _ring_on_way(job.call_id, 1)
        try:
            lane.put_nowait(job._replace(queued=_monotonic(), counted=counted))
        except BaseException:
            if counted:
                _ring_on_way(job.call_id, -1)
            raise
    except queue.Full:
        print(f"⚠ push: the notice queue is full; a notice of kind {job.kind} "
              + ("waits for the next look" if job.kind == EVENT_SOON else "was dropped"))
    except Exception as exc:  # noqa: BLE001
        print(f"⚠ push: a notice was not queued ({type(exc).__name__})")


def stop(seconds: float = STOP_WAIT_SECONDS) -> None:
    """Stop this process's push workers (the server's end, and each test's): each lane's jobs are sent first, what
    waits aside for a ring among them (still after its ring: deliver waits for it as long as the job's own wait has
    left), then each thread takes the stop mark and returns, and so does the push-held thread; waits for them, at most
    ``seconds``. What was not sent by then is lost with the process, and said in the log; but the reminders of events
    that are left go out after the next start, while they are of use (_Lines.close)."""
    global _stopping
    with _lanes_lock:
        lanes = dict(_lanes)
        threads = dict(_lane_threads)
        _lanes.clear()
        _lane_threads.clear()
    with _rings_lock:
        # Nothing is put aside from now on; what waits for a ring goes back on its lane now, before each thread's
        # stop mark, with its own wait: deliver sends it once its ring has gone, or at that wait's end.
        _stopping = True
        for waiting in _held.values():
            for lane, job in waiting:
                _back_on(lane, job)
        _held.clear()
        holder = _held_thread
        _rings_lock.notify_all()
    end = time.monotonic() + seconds
    lines = [lane for lane in lanes.values() if isinstance(lane, _Lines)]
    for name, lane in lanes.items():
        for _ in threads.get(name, ()):
            try:
                lane.put(_STOP, timeout=max(0.1, end - time.monotonic()))
            except queue.Full:
                pass
    for mine in threads.values():
        for t in mine:
            t.join(max(0.0, end - time.monotonic()))
    if holder is not None:
        holder.join(max(0.0, end - time.monotonic()))
    left = sum(lane.close() for lane in lines)
    for lane in lines:
        lane.leave()
    left += sum(t.is_alive() for mine in threads.values() for t in mine)         # each still sends one
    for lane in lanes.values():
        with lane.mutex:
            left += sum(job is not _STOP for job in lane.queue)
    if left:
        print(f"⚠ push: stopped before {left} notice(s) were sent")


# --------------------------------------------------------------------------- the events (called by the routes)

def _ids(values: Iterable) -> tuple:
    return tuple(str(v) for v in values if v is not None)


def after_read(conversation_id, user_id, session_id=None) -> None:
    """``user_id`` read ``conversation_id`` in the sign-in ``session_id``: its notices go from their other devices. Its
    next message is told at once, not held back by the once-a-minute mark of one that was read: the notice of that one
    may be gone already, closed by the page of the device it stands on."""
    _give_back(f"{RATE_KEY}{user_id}:{conversation_id}")
    later(Job(READ, str(conversation_id), None, _ids([user_id]), skip_session=str(session_id) if session_id else None))


def after_message(conversation_id, actor_id, recipients) -> None:
    """A message was written in ``conversation_id`` (and committed); ``recipients``: the people its nudge went to."""
    later(Job(MESSAGE, str(conversation_id), str(actor_id), _ids(recipients)))


def after_event_soon(says: str, until: datetime, about, written: datetime, ahead: int) -> None:
    """Events begin ``says`` ("in 10 minutes"); ``about``: who is told, of which event and which time of it. Of no use
    from ``until`` (naive UTC) on. ``written``: the look that wrote them down as still to be sent. ``ahead``: how long
    before, in minutes, they wished to be told."""
    about = tuple(about)
    later(Job(EVENT_SOON, "", None, _ids(dict.fromkeys(person for person, _event, _starts in about)), says=says,
              until=until.replace(tzinfo=timezone.utc).timestamp(), about=about, written=written, ahead=ahead))


def after_event(kind: str, actor_id, event_id, people) -> None:
    """``people`` are told ``kind`` (one of EVENT_WORDS) of an event that ``actor_id`` organises, or None whose account
    is gone; of a suggestion, by whoever suggests it."""
    people = _ids(people)
    later(Job(kind, "", str(actor_id) if actor_id else None, people,
              about=tuple((person, str(event_id), 0) for person in people)))


def after_ring(call, others) -> None:
    """A two-person call rings ``others``."""
    later(Job(RING, str(call.conversation_id), str(call.caller_id), _ids(others), call_id=str(call.id),
              video=getattr(call, "kind", None) == "video"))


def after_answer(call, session_id=None) -> None:
    """The person rung answered (on the sign-in ``session_id``): the incoming call's notice on their other devices is
    replaced quietly."""
    later(Job(ANSWERED, str(call.conversation_id), str(call.caller_id), _ids([call.callee_id]), call_id=str(call.id),
              skip_session=str(session_id) if session_id else None))


def after_call_end(call, session_id=None) -> None:
    """A two-person call ended: missed by the person rung when nobody answered or the caller hung up first; declined
    by them (on the sign-in ``session_id``), the incoming call's notice on their other devices is replaced
    quietly."""
    outcome = getattr(call, "outcome", None)
    if outcome == "declined":
        later(Job(DECLINED, str(call.conversation_id), str(call.caller_id), _ids([call.callee_id]),
                  call_id=str(call.id), skip_session=str(session_id) if session_id else None))
        return
    if outcome not in ("missed", "cancelled"):
        return
    later(Job(MISSED, str(call.conversation_id), str(call.caller_id), _ids([call.callee_id]),
              call_id=str(call.id)))


def session_of(db, user) -> Optional[str]:
    """The id of the sign-in a request came with (its token's session row), or None. Never raises."""
    token = getattr(user, "_session_token", None)
    if not token:
        return None
    try:
        from app.core.models import ActiveSession
        from app.core.session_hash_utils import hash_session_token
        found = db.query(ActiveSession.id).filter(ActiveSession.session_token == hash_session_token(token)).scalar()
        return str(found) if found is not None else None
    except Exception:  # noqa: BLE001 -- best-effort, as every notice
        return None


def after_group_start(call, members) -> None:
    later(Job(GROUP_STARTED, str(call.conversation_id), str(call.started_by) if call.started_by else None,
              _ids(members), call_id=str(call.id)))


def after_group_join(call, user_id, session_id=None) -> None:
    """``user_id`` joined a group call (on the sign-in ``session_id``): the notice of its start on their other devices
    is replaced quietly."""
    later(Job(ANSWERED, str(call.conversation_id), str(call.started_by) if call.started_by else None, _ids([user_id]),
              call_id=str(call.id), skip_session=str(session_id) if session_id else None))


def after_group_end(db, call, members) -> None:
    """A group call ended: the members who were never in it missed it."""
    try:
        joined = _joined(db, call.id, inside=True)
    except Exception:  # noqa: BLE001 -- best-effort, as every notice
        return
    missed = [m for m in members if str(m) not in joined]
    later(Job(GROUP_MISSED, str(call.conversation_id), str(call.started_by) if call.started_by else None,
              _ids(missed), call_id=str(call.id)))
