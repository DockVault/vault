"""Which frames the app-wide web socket (/ws/monitor) passes to which connection.

The socket carries these frames, and nothing else:

- the Activity signal (app/core/audit_signal.py): the id and category of each new audit row, only to a
  signed-in administrator's own session (not a temporary credential), who can open the Activity page;
- a notification nudge, to the person it is for, carrying no title or text: the page fetches the
  notification itself;
- "your temporary credential signed in", to the account that created it, carrying the credential's name
  and address;
- a chat nudge, to each member of a conversation (app/core/chat.py), carrying the conversation's id, the kind of
  change, a sequence number, the acting account's id, a message's id and, about a channel of a secure room, the
  room's id, never any text or name: the page fetches the messages itself;
- a call frame, to each of the two people of a call (app/core/calls.py): the call, what happened (rung, answered,
  declined or ended, or a setup message), the acting account, the browser tab it came from or is for, and for a
  setup message that message as the server rebuilt it (a session description or a network candidate);
- a group-call frame, to each person of a group call's conversation (app/core/group_calls.py): the call, what
  happened (started, joined, left, ended, or a setup message), the acting account, the browser tabs, how many are
  in the call, and for a setup message that message as the server rebuilt it; and to the people in it only, that
  somebody waits outside it, or no more;
- in an encrypted call, to the people in it only: the other side's public key with its answer, whether a browser rung
  can take such a call, whose page is too old for one, and for a group call each change to its numbered list, the
  sealed messages about its keys and the steps of the check that nobody is in the middle (``about_keys``:
  app/core/call_keys.py, app/core/call_list.py), each rebuilt by the server; never a secret, which only the browsers
  can open;
- a calendar nudge, to each person of an event that changed (app/core/calendar.py), carrying the event's id and
  nothing else: the page fetches the event itself;
- a calendar reminder (app/core/calendar_reminders.py): the event's id, which time of it is meant, how soon that is
  in words ("in 10 minutes") and what the page knows the reminder by should it come again, never what the event is.

Besides these, a socket that stayed open while its process's subscription was down is sent one CATCH_UP frame
when the subscription stands again (app/core/live_feed.py): it carries nothing, and the page fetches again
what the frames it may have missed would have made it fetch.

A frame for several accounts is published once, on a channel of its own (SHARED_CHANNEL), with the list of the accounts
(OWNERS_KEY) where a frame for one has its owner; a frame for one, and every frame while a process of an earlier
release listens, goes out for each account by itself on EVENTS_CHANNEL (api_server._publish_to_each). A page sees no
difference: its frame names its own account as the owner, and never the others of the list.

A temporary credential's own socket receives none of them: the nudges and sign-in frames belong to the
account behind it, and one credential must not learn another's name and address.

A chat nudge or group-call frame about a secure room's channel, where the room asks for a sign-in with a second
factor, reaches only a session that signed in with one (its token's mfa_at), as reading the room does
(rooms.second_factor_refusal): another session of a member gets none of that room's frames, not even its ids
(but the one that says an admin asked for the second factor, by ids: its page must let the room go). Its
publisher states whether the conversation asks for it (SECOND_FACTOR_KEY, chat.asks_second_factor), and a frame
that does not say it does not is held from every session without the second factor. A session whose state is not
known counts as one without.

Until 0.33.0 an administrator's socket also received every upload, download, sign-in and sign-out in the
deployment, for the Live Monitor page. The page is gone and so is that feed. Frames are passed by listing
what may pass rather than what to hold back, so a frame type added later stays off the socket until it
is added here.
"""
from typing import NamedTuple, Optional

from app.core import audit_signal

EVENTS_CHANNEL = "activity_events"
SIGNAL_CHANNEL = audit_signal.CHANNEL
# One frame for several accounts. An earlier release does not listen to it: nothing is published on it while one runs.
SHARED_CHANNEL = "activity_events_shared"
OWNERS_KEY = "owner_user_ids"
CHANNELS = (EVENTS_CHANNEL, SIGNAL_CHANNEL, SHARED_CHANNEL)
# The frame of a socket that may have missed frames while the subscription was down: no content at all.
CATCH_UP = {"type": "catch_up"}
# The kinds of chat nudge (app/core/chat.py nudge).
CHAT_EVENTS = frozenset({"message", "update", "read", "typing", "members"})
# The kinds of call frame (app/core/calls.py nudge).
CALL_EVENTS = frozenset({"ring", "answered", "ended", "signal", "can_take", "check"})
# The kinds of group-call frame (app/core/group_calls.py nudge).
GROUP_CALL_EVENTS = frozenset({"started", "joined", "left", "ended", "signal", "change", "pair", "secret", "step",
                               "held", "check", "waiting"})
# The frames about a conversation that may be a secure room's channel, and the field in which their publisher says
# whether it asks for a second factor (False: it does not). The field is read here and never passed on.
ROOM_KINDS = frozenset({"chat", "group_call"})
SECOND_FACTOR_KEY = "second_factor"
_KEYS = {
    "notification": ("type", "notification_type", "target", "owner_user_id"),
    "login": ("type", "is_temporary", "temp_username", "ip", "owner_user_id", "timestamp"),
    "chat": ("type", "chat_event", "conversation_id", "seq", "actor_id", "message_id", "room_id",
             "owner_user_id"),
    "call": ("type", "call_event", "call_id", "conversation_id", "kind", "state", "outcome", "actor_id", "device",
             "to_device", "signal", "answered_at", "now", "about_keys", "owner_user_id"),
    "group_call": ("type", "call_event", "call_id", "conversation_id", "kind", "state", "actor_id", "device",
                   "to_device", "signal", "count", "waits", "about_keys", "owner_user_id"),
    "calendar": ("type", "event_id", "starts_at", "says", "once", "owner_user_id"),
}


class Viewer(NamedTuple):
    user_id: str
    is_temporary: bool
    # An administrator's own interactive session: may open the Activity page.
    sees_activity: bool
    # The session signed in with a second factor (its token's mfa_at): a room that asks for one sends it its frames.
    # Not known counts as not.
    second_factor: bool = False


def second_factor_of_claims(claims) -> bool:
    """Whether a session's token says its sign-in had a second factor: its mfa_at, read as get_current_user reads it
    for a request (rooms.second_factor_refusal). A claim missing or of another kind says it did not."""
    if not isinstance(claims, dict):
        return False
    at = claims.get("mfa_at")
    return isinstance(at, int) and bool(at)


def _inner(data):
    if not isinstance(data, dict):
        return {}
    inner = data.get("event")
    return inner if isinstance(inner, dict) else data


def _forwardable_kind(inner) -> Optional[str]:
    """The kind of an EVENTS_CHANNEL frame that its owner's socket may receive, or None."""
    if inner.get("owner_user_id") is None:
        return None
    kind = inner.get("type")
    if kind in ("notification", "calendar") or (kind == "login" and inner.get("is_temporary")):
        return kind
    if kind == "chat" and inner.get("chat_event") in CHAT_EVENTS:
        return kind
    if kind == "call" and inner.get("call_event") in CALL_EVENTS:
        return kind
    if kind == "group_call" and inner.get("call_event") in GROUP_CALL_EVENTS:
        return kind
    return None


def worth_publishing(event_data) -> bool:
    """Whether any connection could receive this frame, so whether it is worth publishing at all."""
    return _forwardable_kind(_inner(event_data)) is not None


def for_each(owners, event) -> list:
    """The frames of ``event`` for each of these accounts by itself, as every release reads them."""
    return [{"event": {**event, "owner_user_id": owner}} for owner in owners]


def for_all(owners, event) -> dict:
    """The one frame of ``event`` for all of these accounts (SHARED_CHANNEL)."""
    return {"event": {**event, OWNERS_KEY: list(owners)}}


def opened(channel: str, data):
    """``(accounts, data)``: the accounts whose sockets a published message is for (None: it names none, so every
    socket is asked), and the message as frame_for reads it. A list of accounts is made a set, asked once for each
    socket."""
    inner = _inner(data)
    if channel == SHARED_CHANNEL:
        named = inner.get(OWNERS_KEY)
        accounts = frozenset(n for n in named if isinstance(n, str)) if isinstance(named, list) else frozenset()
        return accounts, {"event": {**inner, OWNERS_KEY: accounts}}
    if channel == EVENTS_CHANNEL:
        owner = inner.get("owner_user_id")
        return (frozenset() if owner is None else frozenset((str(owner),))), data
    return None, data


def frame_for(viewer: Viewer, channel: str, data) -> Optional[dict]:
    """The frame this connection receives for a published message, or None. A frame is rebuilt from
    the fields its reader uses, so nothing else a publisher put in it reaches the socket."""
    if channel == SIGNAL_CHANNEL:
        if not viewer.sees_activity:
            return None
        events = audit_signal.parse_message(data)
        return {"type": "activity", "events": events} if events else None
    if channel not in (EVENTS_CHANNEL, SHARED_CHANNEL) or viewer.is_temporary:
        return None
    inner = _inner(data)
    if channel == SHARED_CHANNEL:
        # From here on as if it had been published for this account alone.
        me, named = str(viewer.user_id), inner.get(OWNERS_KEY)
        inner = {**inner, "owner_user_id": me if isinstance(named, (list, frozenset)) and me in named else None}
    kind = _forwardable_kind(inner)
    if kind is None or str(inner["owner_user_id"]) != str(viewer.user_id):
        return None
    if kind in ROOM_KINDS and inner.get(SECOND_FACTOR_KEY) is not False and viewer.second_factor is not True:
        return None
    return {"event": {k: inner[k] for k in _KEYS[kind] if k in inner}}


def catch_up_for(viewer: Viewer) -> Optional[dict]:
    """The frame of a socket that stayed open while the subscription was down, or None: a temporary credential's
    socket, which receives no frame, is given none."""
    if viewer.is_temporary:
        return None
    return dict(CATCH_UP)
