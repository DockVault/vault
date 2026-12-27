"""Who is online in the chat, for the people one shares a conversation with.

A signed-in page on the Chats feature says it is there once a minute (POST /chat/presence). The mark is a key in
Redis that expires on its own (``TTL`` seconds), so a closed tab, a lost connection or a signed-out session stops
showing as online within that time; nothing about presence is written to the database or the audit log.

The answer to each heartbeat is the caller's conversation partners who are online now. It is empty, for everyone,
while the administrator's ``chat_presence`` setting is off. A person who chose not to show when they are online
(``users.chat_show_online`` false) is never marked, and sees nobody's status either: showing is mutual. An account
that is no longer active is never reported. Only people who share a conversation with the caller are ever named,
so the heartbeat cannot be used to ask about anyone else.

What else shows that a person is there follows the same rule: that they are typing, and how far they have read
(activity_shown, activity_told). Neither reaches anyone while the person hides when they are online, and in a chat of
the Chats page both go only between people who may message each other now, whatever administrator power either acts
with. In a secure room's channel, whose people were brought together by the room, the reach rule is not asked. A
person's own sessions always have their own read mark. Each of the two has its own setting for the deployment.
"""
from __future__ import annotations

from app.core import chat_settings as cs

TTL = 75
KEY = "chat:online:"
# A page sends one heartbeat as it opens and one about every minute: room for many open tabs, and for reloads.
LIMIT = (30, 60, "chat_presence")
# The most partners one answer looks up (the members of the caller's conversations, without repeats).
MOST = 2000


def shows(user) -> bool:
    """Whether ``user`` lets others see when they are online (their own choice; unset means yes)."""
    return getattr(user, "chat_show_online", None) is not False


def enabled() -> bool:
    return bool(cs.value(cs.PRESENCE))


def _redis():
    from app.core.database import redis_client
    return redis_client


def mark(user) -> None:
    """Mark ``user`` online for TTL seconds. Best-effort."""
    try:
        _redis().set(KEY + str(user.id), "1", ex=TTL)
    except Exception as exc:  # noqa: BLE001 -- presence is a hint; the chat works without it
        print(f"⚠ chat presence not marked: {type(exc).__name__}")


def unmark(user_id) -> None:
    try:
        _redis().delete(KEY + str(user_id))
    except Exception as exc:  # noqa: BLE001
        print(f"⚠ chat presence not cleared: {type(exc).__name__}")


def partners(db, user) -> list:
    """The active accounts who share a conversation with ``user``, let others see when they are online, and whom
    ``user`` may message under the reach rule in force now. A conversation stays when the rule narrows (a contact
    removed, who may reach a person changed), and a group can hold people its members may not message: neither shows
    when someone is online to a person who could not write to them."""
    from app.core import chat
    from app.core.models import ChatMember, User
    mine = db.query(ChatMember.conversation_id).filter(ChatMember.user_id == user.id)
    rows = (db.query(User.id)
            .join(ChatMember, ChatMember.user_id == User.id)
            .filter(ChatMember.conversation_id.in_(mine.scalar_subquery()),
                    User.id != user.id,
                    User.is_active.is_(True),
                    User.chat_show_online.isnot(False))
            .distinct()
            .limit(MOST)
            .all())
    ids = [r[0] for r in rows]
    if not ids:
        return []
    reachable = chat.may_message(db, user, ids)
    return [i for i in ids if str(i) in reachable]


def activity_shown(db, viewer, *, in_room: bool = False):
    """The condition on ``users`` of the people whose typing and read marks ``viewer`` may see: those who do not hide
    when they are online, and outside a secure room those ``viewer`` may message, and who may message them, now. What
    it says of ``viewer`` means nothing: their own marks are always theirs."""
    from sqlalchemy import and_
    from app.core import chat
    from app.core.models import User
    showing = User.chat_show_online.isnot(False)
    return showing if in_room else and_(showing, *chat.may_message_each_other(db, viewer))


def activity_told(db, actor, conversation_id, *, in_room: bool = False) -> list:
    """The people of the conversation who are told that ``actor`` is typing or has read something: nobody while
    ``actor`` hides when they are online, else everyone in it in a secure room, and those ``actor`` may message, and
    who may message them, now outside of one. Never ``actor``."""
    from app.core import chat
    from app.core.models import ChatMember, User
    if not shows(actor):
        return []
    told = db.query(ChatMember.user_id).filter(ChatMember.conversation_id == conversation_id,
                                               ChatMember.user_id != actor.id)
    if not in_room:
        told = told.join(User, User.id == ChatMember.user_id).filter(*chat.may_message_each_other(db, actor))
    return [r[0] for r in told.all()]


def online_partners(db, user) -> list:
    """The ids (strings) of ``user``'s partners online now; empty while presence is off or ``user`` hides theirs."""
    if not enabled() or not shows(user):
        return []
    ids = partners(db, user)
    if not ids:
        return []
    try:
        found = _redis().mget([KEY + str(i) for i in ids])
    except Exception as exc:  # noqa: BLE001
        print(f"⚠ chat presence not read: {type(exc).__name__}")
        return []
    return sorted(str(i) for i, v in zip(ids, found) if v)


def heartbeat(db, user) -> dict:
    """The page is here: mark the caller (when presence is on and they show it) and answer who is online."""
    if not enabled():
        return {"enabled": False, "shown": shows(user), "online": []}
    if shows(user):
        mark(user)
    else:
        unmark(user.id)
    return {"enabled": True, "shown": shows(user), "online": online_partners(db, user)}
