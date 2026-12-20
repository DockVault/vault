"""The search box at the top of the web app (GET /search, app/api/search_router.py): the people one may message, and
the channels of one's own secure rooms. It finds nothing the place it comes from would not show.

- People: the chat's own people search (chat.search_people), so its reach rule, the deployment's discovery mode,
  each person's choice of who may find them, contacts and the department scope, with its rate limits and its least
  answer time. Only for someone the chat serves; an account from outside the vault is never found and never
  searches people.
- Channels: the titles of the channels of the secure rooms the caller is in and may open now. Secure rooms turned
  on, a member of the room and seated in the channel, a closed room only for the vault's own people, an internal-only
  channel never for someone from outside, and a room that asks for a second factor only to a sign-in that used one:
  the rules chat._gate and rooms.find apply to a channel opened. These are conditions of the query, so a seat the
  caller may not open now is never read. Titles are sealed at rest and there is no index: the caller's own seats are
  read newest first, PAGE at a time, and their titles opened here for this answer only, until LIMIT match or every
  seat the caller can hold has been read (their rooms times rooms.MAX_CHANNELS, the most a room holds).

A temporary credential and a temporary administrator never search; anyone else may while the chat or secure rooms
serve them. Nothing is written: no audit row, no record of what was typed.
"""
from __future__ import annotations

import unicodedata
from typing import Optional

SEARCH_OFF = "Search is not available to this account."
TEMPORARY = "A temporary credential cannot search."

# The most channels one answer names, how many of the caller's seats are read at a time to find them, and the most
# titles one search opens: past that it stops and asks for a longer text (channels_limited).
LIMIT = 20
PAGE = 200
MOST_OPENED = 2000
# The longest text searched; the rest is ignored, as the chat's people search ignores it.
MAX_TEXT = 255


def people_refusal(user) -> Optional[str]:
    """Why ``user`` may not search people now (the chat's own refusal), or None."""
    from app.core import chat
    return chat.refusal(user)


def channels_refusal(user) -> Optional[str]:
    """Why ``user`` may not search the channels of their rooms now (the rooms' own refusal), or None."""
    from app.core import rooms
    return rooms.refusal(user)


def refusal(user) -> Optional[str]:
    """Why ``user`` may not use the search box now, or None: a temporary credential, a temporary administrator and an
    account that is not active never; anyone else while the chat or secure rooms serve them."""
    if getattr(user, "_is_temp_session", False):
        return TEMPORARY
    from app.core import run_admins
    if run_admins.is_one(user):
        return SEARCH_OFF
    # A guard for a direct call: through the route, the session's own check refuses an inactive account first.
    if not getattr(user, "is_active", False):
        return SEARCH_OFF
    if people_refusal(user) is None or channels_refusal(user) is None:
        return None
    return SEARCH_OFF


def people_would_look(db, text) -> bool:
    """Whether the chat's people search (chat.search_people) looks anyone up for ``text``, branch for branch: any text
    under the contacts reach and under exact or no discovery; under the everyone reach and prefix discovery only text
    of at least contacts.MIN_PREFIX characters (shorter, it finds nobody). A lookup is charged only when it does,
    and then only where it may find a stranger (charges_lookup)."""
    from app.core import chat_settings as cs
    from app.core import contacts
    text = (text or "").strip()[:MAX_TEXT]
    if not text:
        return False
    reach = cs.value(cs.REACH)
    if reach == cs.REACH_CONTACTS:
        return True
    if reach == cs.REACH_EVERYONE:
        return len(text) >= contacts.MIN_PREFIX
    if contacts.policy(db).discovery in (contacts.OFF, contacts.EXACT):
        return True
    return len(text) >= contacts.MIN_PREFIX


def strangers_looked_up(db, me) -> bool:
    """Whether the chat's people search may answer ``me`` with someone who is not their contact, so that a lookup of
    a person is charged on the lookup's limits per account and per address: under the everyone reach, and under the
    directory's rules while discovery is on and sharing is not bound to contacts (or ``me`` acts with administrator
    power, whom that rule does not bind). Under the contacts reach and under discovery off it answers contacts only:
    nobody else is looked up, so a whole office behind one address does not spend that address's lookups on it."""
    from app.core import chat_settings as cs
    reach = cs.value(cs.REACH)
    if reach == cs.REACH_CONTACTS:
        return False
    if reach == cs.REACH_EVERYONE:
        return True
    return directory_finds_strangers(db, me)


def directory_finds_strangers(db, me) -> bool:
    """Whether the deployment's discovery rules let ``me`` find someone who is not their contact: discovery is not
    off, and sharing is not bound to contacts or ``me`` acts with administrator power. The chat's directory reach and
    a secure room's own lookup (rooms.charges_lookup) both look people up under these rules."""
    from app.core import chat
    from app.core import contacts
    pol = contacts.policy(db)
    return pol.discovery != contacts.OFF and (not pol.contacts_only or chat._acts_as_admin(me))


def charges_lookup(db, me, text) -> bool:
    """Whether a people search for ``text`` is charged on the lookup's limits: it looks anyone up (people_would_look)
    and may find a stranger (strangers_looked_up). The search box and the chat's own people search ask this alike."""
    return people_would_look(db, text) and strangers_looked_up(db, me)


def _fold(text) -> str:
    return unicodedata.normalize("NFKC", str(text or "")).casefold().strip()


def channels(db, me, text, *, limit: int = LIMIT) -> list:
    """The channels of ``me``'s rooms whose title holds ``text`` (any case): [{"id", "room_id", "title", "room",
    "internal_only", "closed"}], titles that start with it first. Empty while secure rooms do not serve ``me``."""
    return find_channels(db, me, text, limit=limit)[0]


def find_channels(db, me, text, *, limit: int = LIMIT) -> tuple:
    """(channels, cut): channels() and whether the search stopped at MOST_OPENED titles with seats left unread, so
    that a text matching nothing costs a bounded number of titles opened per request, whatever one holds."""
    if channels_refusal(me) is not None:
        return [], False
    needle = _fold((text or "")[:MAX_TEXT])
    if not needle:
        return [], False
    from sqlalchemy import and_, func, or_
    from app.core import chat, rooms
    from app.core.models import ChatConversation, ChatMember, Room, RoomMember
    outside = rooms.is_external(me)
    newest = func.coalesce(ChatConversation.last_message_at, ChatConversation.created_at)
    q = (db.query(ChatConversation, Room, newest)
         .join(ChatMember, and_(ChatMember.conversation_id == ChatConversation.id, ChatMember.user_id == me.id))
         .join(Room, Room.id == ChatConversation.room_id)
         .join(RoomMember, and_(RoomMember.room_id == Room.id, RoomMember.user_id == me.id))
         # As the room's own list of channels (chat.list_for): one cleared shows again once something new is said.
         .filter(or_(ChatMember.cleared_at.is_(None), ChatConversation.last_seq > ChatMember.cleared_seq))
         # The room lets them in now (rooms.reachable): open, or closed for the vault's own people only.
         .filter(Room.state == rooms.ACTIVE if outside else Room.state.in_((rooms.ACTIVE, rooms.CLOSED))))
    if not getattr(me, "_mfa_at", None):
        q = q.filter(Room.require_second_factor.isnot(True))            # rooms.second_factor_refusal
    if outside:
        q = q.filter(ChatConversation.internal_only.isnot(True))
    # Every seat the caller can hold: no room holds more than rooms.MAX_CHANNELS channels; and no more than
    # MOST_OPENED in one search.
    held = (db.query(func.count(RoomMember.room_id)).filter(RoomMember.user_id == me.id).scalar() or 0) \
        * rooms.MAX_CHANNELS
    bound = min(held, MOST_OPENED)
    found = []
    room_names: dict = {}
    read = 0
    last = None
    while len(found) < limit and read < bound:
        page = q
        if last is not None:
            page = page.filter(or_(newest < last[0], and_(newest == last[0], ChatConversation.id > last[1])))
        rows = page.order_by(newest.desc(), ChatConversation.id).limit(min(PAGE, bound - read)).all()
        if not rows:
            break
        read += len(rows)
        last = (rows[-1][2], rows[-1][0].id)
        for conv, room, _when in rows:
            # The query's conditions, checked again on what it read.
            if not rooms.reachable(room, me) or rooms.second_factor_refusal(room, me):
                continue
            if outside and conv.internal_only:
                continue
            title = chat.unseal(conv.id, conv.enc_title, "title") or ""
            if needle not in _fold(title):
                continue
            if room.id not in room_names:
                room_names[room.id] = rooms.name_of(room)
            found.append({"id": str(conv.id), "room_id": str(room.id), "title": title, "room": room_names[room.id],
                          "internal_only": bool(conv.internal_only), "closed": room.state == rooms.CLOSED})
            if len(found) >= limit:
                break
    cut = False
    if len(found) < limit and read >= bound and held > bound and last is not None:
        # Seats left behind the last one read: the text should be longer.
        cut = q.filter(or_(newest < last[0], and_(newest == last[0], ChatConversation.id > last[1]))).first() \
            is not None
    found.sort(key=lambda c: (not _fold(c["title"]).startswith(needle), _fold(c["title"]), _fold(c["room"])))
    return found, cut
