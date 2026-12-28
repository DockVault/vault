"""The chat: conversations between people, their messages, and the files sent with them.

Conversations are ``direct`` (two people, one conversation per pair: ``direct_key``) or named ``group``s. A person
may start a conversation with, add to a group, or send files to whom the chat's reach rule lets them (may_message,
chat_settings.REACH): under ``directory`` the deployment's reach rule (app/core/contacts.py: may_reach, which asks
each person's own choice of who may share with them or invite them), under ``contacts`` only accepted contacts,
under ``everyone`` any active internal account. Once a conversation exists, its members may write in it whatever the
rule says now: being written to and unable to answer would be absurd. The department scope
(directory_search_scope ``same_department``) narrows every mode, for an account not acting with administrator power.

Each message has a sequence number (``seq``) that orders it. Posting takes the conversation's row lock, so within a
conversation sequence order is commit order: a reader that fetched everything up to ``seq`` N and asks for what
came after never misses a message committed later with a smaller number. The conversation's ``last_seq`` is the
newest; each member's ``last_read_seq``, ``cleared_seq`` and ``joined_seq`` are compared with it.

Text is sealed at rest (security.encrypt_chat_field). A message deleted for everyone keeps its row, emptied, so the
others see that something was deleted and nothing of it; a message deleted for oneself is hidden from that person only
(``chat_message_hides``).

Files: the sender picks files of Standard vaults they may read (the vault's password asked as a download asks it).
The sender's own attachment row points at the file they sent; each recipient gets a copy in their default vault's
Shared folder (app/core/default_vault.py), re-encrypted under that vault, and a row pointing at it, written by a
delivery that runs after the message is answered (deliver_pending), so a message with files is as quick to send as
one without. The socket nudges the members when the copies are in.

The live part (app/core/socket_frames.py): every change sends each member's own sessions a nudge with the
conversation's id, a sequence number and the kind of change, never any text; the page fetches what changed over
HTTPS, under its own authorization. Typing signals are nudges too, sent to the others only.

Functions take the request's session; they raise ChatError with an HTTP status and words for the person.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta
from typing import Iterable, NamedTuple, Optional

from sqlalchemy.exc import DBAPIError

from app.core import chat_settings as cs
from app.core import one_at_a_time, profile_photos

DIRECT = "direct"
GROUP = "group"

PAGE_LIMIT = 50
MAX_PAGE = 200
TITLE_MAX = 80
CLIENT_ID = re.compile(r"[A-Za-z0-9_-]{8,64}")
# What ``client_id`` holds on the line of a call that somebody missed: this and the call's id (32 hex characters). It
# is what makes the line count as unread (_unread_counts), as how a call ended is sealed in the line's body. No sender
# can give a message such a name (CLIENT_ID has no colon). The line of any other call, and every line written before
# there were such marks, has none.
MISSED_CALL = "missed:"

# Rate limits, per account: (limit, window seconds, prefix).
SEND_LIMIT = (60, 60, "chat_send")
TYPING_LIMIT = (30, 60, "chat_typing")
CREATE_LIMIT = (20, 60, "chat_create")
SEARCH_LIMIT = (60, 60, "chat_search")
# Renaming, removing, leaving, clearing, editing and deleting: each writes a row or a line and tells every member.
CHANGE_LIMIT = (60, 60, "chat_change")
READ_LIMIT = (240, 60, "chat_read")
# Messages with files, which each make a copy per file and recipient: fewer than plain messages.
FILES_LIMIT = (20, 600, "chat_files")
# The copies one message may ask for (files times recipients) and their bytes together: the defaults (10 files,
# 50 people) fit; a larger group or more files is refused rather than queued for an hour.
MAX_COPIES_PER_MESSAGE = 500
MAX_COPY_BYTES_PER_MESSAGE = 10 * 1024 ** 3
# Copies made at once in one process, whatever the number of messages sent (deliver_later).
DELIVERY_WORKERS = 2

# How often one copy is tried, and the seconds before the second and the third try: most of what stops a copy is over
# at once (a lock the database did not give, a main vault deleted while the copy was written).
DELIVERY_TRIES = 3
DELIVERY_PAUSES = (0.5, 3.0)
# A copy that waits this long, and that this process does not have in hand, was left by one that stopped
# (finish_deliveries).
LEFT_BEHIND_AFTER = timedelta(minutes=1)
LEFT_BEHIND_AT_ONCE = 500

# A delivery that has not finished an hour after its message was written is given up as cut short.
PENDING_GIVES_UP = timedelta(hours=1)

NOT_FOUND = "No such conversation."
MESSAGE_NOT_FOUND = "No such message."
# A file a message names that is not there for the person: one that does not exist, one in a vault the conversation
# does not take files from, one they may not read. The same words for each, so a refusal says nothing of which.
FILE_NOT_FOUND = "No such file."
FILE_GONE = "A file you picked is no longer there."


# A lock the database did not give: a deadlock it ended here (40P01), a wait longer than a request waits (55P03).
_LOCK_NOT_HAD = ("40P01", "55P03")
BUSY = "The vault is busy with this right now. Try again in a moment."
ADMINISTRATORS_REACH_CONTACTS = ("On this deployment an administrator messages only their own contacts, as everyone "
                                 "does.")
GROUPS_OFF = "Group chats are turned off on this vault."


class ChatError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --------------------------------------------------------------------------- who may use the chat

class Unread(NamedTuple):
    """What is new in a conversation for one person: all of it, and how many of that are calls they missed."""
    total: int
    calls: int = 0


NOTHING_NEW = Unread(0)


def refusal(user) -> Optional[str]:
    """Why ``user`` may not use the chat now, or None."""
    if not cs.value(cs.ENABLED):
        return "Chat is turned off on this vault."
    if getattr(user, "_is_temp_session", False):
        return "A temporary credential cannot use the chat."
    from app.core import run_admins
    if run_admins.is_one(user):
        return run_admins.NO_CHAT
    from app.core.models import RoleEnum
    if getattr(user, "role", None) == RoleEnum.EXTERNAL:
        return "This account cannot use the chat."
    return None


def require(user) -> None:
    why = refusal(user)
    if why:
        raise ChatError(403, why)


def _acts_as_admin(user) -> bool:
    """Whether ``user`` passes the chat's reach rule as an administrator acting with administrator power. Never under
    the personal profile (app/core/deployment_profile.py): the people there may be strangers to each other, and its
    administration is for administering, so an administrator messages whom anybody else there would, their contacts."""
    from app.core import contacts, deployment_profile
    return not deployment_profile.is_personal() and contacts._acts_as_admin(user)


def nobody_words(user, words: str) -> str:
    """``words``, the refusal of someone ``user`` may not message; to an administrator under the personal profile with
    the reason their administrator power does not reach further. The same whoever was named, so it tells nothing of
    them."""
    from app.core import contacts, deployment_profile
    if deployment_profile.is_personal() and contacts._acts_as_admin(user):
        return f"{words} {ADMINISTRATORS_REACH_CONTACTS}"
    return words


def _department_scope(db, me_id):
    """The condition a stranger must meet under directory_search_scope ``same_department`` (None: none)."""
    from app.core import contacts, policy_settings
    blob = contacts.stored_settings(db)
    if policy_settings.search_scope(blob) == "same_department":
        return contacts.same_department(me_id)
    return None


def _active_internal():
    """The condition of the accounts there are to message: active, of the vault's own, and a person's (not a temporary
    administrator's, which nobody finds: app/core/run_admins.py)."""
    from sqlalchemy import and_
    from app.core.models import RoleEnum, User
    return and_(User.is_active == True, User.role != RoleEnum.EXTERNAL, User.admin_run_id.is_(None))  # noqa: E712


def may_message(db, me, target_ids=(), *, files: bool = False, usernames=(), as_admin: Optional[bool] = None) -> set:
    """The ids (as strings) among ``target_ids``, and of the people named exactly (byte for byte, as find_exact
    compares) by ``usernames``, that ``me`` may start a conversation with, add to a group, or (with ``files``) send
    files to, under the chat's reach rule. Never ``me`` themselves. One statement reads the names and the rule
    together, the same statements whatever the names name, so that a name that names nobody and one the rule leaves
    out cost the same work. ``as_admin`` False: as anybody else would, whatever administrator power ``me`` acts
    with."""
    from sqlalchemy import or_
    from app.core import contacts
    from app.core.models import User
    ids = [i for i in contacts._read_ids(target_ids) if str(i) != str(me.id)]
    names = _names_given(usernames)
    if not ids and not names:
        return set()
    named = ([User.id.in_(ids)] if ids else []) + ([User.username.in_(names)] if names else [])
    conditions = _may_be_messaged(db, me, contacts.policy(db), files=files, as_admin=as_admin)
    return {str(r[0]) for r in db.query(User.id).filter(or_(*named), *conditions).all()}


def _may_be_messaged(db, me, pol, *, files: bool = False, as_admin: Optional[bool] = None) -> list:
    """The conditions on ``users`` of the people ``me`` may message (may_message), ``pol`` the policy in force."""
    from sqlalchemy import or_
    from app.core import contacts
    from app.core.models import User
    # Only active people of this vault, whatever the rule: a suspended or external account is nobody here.
    conditions = [User.id != me.id, _active_internal()]
    reach = cs.value(cs.REACH)
    admin = _acts_as_admin(me) if as_admin is None else as_admin
    if reach == cs.REACH_CONTACTS:
        conditions.append(contacts.contact_exists(me.id, User.id))
    elif reach == cs.REACH_EVERYONE:
        stranger = _everyone_lets_in(db, me, pol, files=files, as_admin=admin)
        if stranger is not None:
            conditions.append(or_(contacts.contact_exists(me.id, User.id), stranger))
    else:
        scope = None if admin else ("same_department" if _department_scope(db, me.id) is not None else None)
        conditions.extend(contacts.reach_conditions(me, pol, scope=scope, as_admin=admin))
    return conditions


def may_message_each_other(db, me) -> list:
    """The conditions on ``users`` of the people ``me`` may message now who may message ``me`` too, neither with
    administrator power: between them what the chat shows of what somebody is doing (chat_presence) goes. Of the rules
    only the directory's asks the choices of the person reached, so there ``me``'s own are asked for the way back: a
    stranger may message ``me`` only while ``me`` lets anyone find them and share with them."""
    from app.core import contacts
    from app.core.models import User
    pol = contacts.policy(db)
    conditions = _may_be_messaged(db, me, pol, as_admin=False)
    if cs.value(cs.REACH) != cs.REACH_DIRECTORY:
        return conditions
    if (contacts.findable_in_force(getattr(me, contacts.FINDABLE_COLUMN, None), pol) == contacts.ANYONE
            and contacts.reachable_in_force(getattr(me, contacts.REACHABLE_COLUMN, None), pol) == contacts.ANYONE):
        return conditions
    return [*conditions, contacts.contact_exists(me.id, User.id)]


def _everyone_lets_in(db, me, pol, *, files: bool, as_admin: bool):
    """Under the everyone reach, the condition on ``users`` a person who is not ``me``'s contact must meet (None:
    none): the department scope, and with ``files`` that they let anyone share with them (their own "who may share
    with me" in force: contacts while share_with_contacts_only holds), since a file gives the recipient a copy in
    their own vault, as a share does. Not who may find them, nor the discovery mode: under everyone the chat finds
    everyone. Someone acting with administrator power, whom neither rule binds for a share, meets none."""
    from sqlalchemy import and_, func
    from app.core import contacts
    from app.core.models import User
    if as_admin:
        return None
    wanted = []
    scope = _department_scope(db, me.id)
    if scope is not None:
        wanted.append(scope)
    if files:
        if pol.contacts_only:
            from sqlalchemy import false
            wanted.append(false())
        else:
            wanted.append(func.coalesce(User.reachable_by, pol.reachable) == contacts.ANYONE)
    return and_(*wanted) if wanted else None


def _named(db, me, ids) -> set:
    """The ids (as strings) among ``ids`` that ``me`` may name by account id when starting a conversation or adding
    to a group, whose answer then spells their usernames out: under the directory reach those whose names ``me``
    could find (contacts.names_shown: under exact_username a contact, under the department scope someone of ``me``'s
    departments), every one under the others (under everyone, whoever may be messaged is found by the start of their
    name; under contacts, they are ``me``'s contacts). Anyone else is given by their exact username (may_message),
    as the search finds them."""
    from app.core import contacts
    ids = {str(i) for i in ids}
    if not ids or cs.value(cs.REACH) != cs.REACH_DIRECTORY:
        return ids
    scope = None if _acts_as_admin(me) else ("same_department" if _department_scope(db, me.id) is not None
                                             else None)
    shown = contacts.names_shown(db, me, ids, contacts.policy(db), scope=scope)
    return ids if shown is None else ids & shown


# Usernames one request names at most, and the longest one read.
MAX_USERNAMES = 500


def _names_given(usernames) -> list:
    """The usernames a request names, as may_message reads them: once each, each a text of 1 to 255 characters, at
    most MAX_USERNAMES of them."""
    return [u for u in dict.fromkeys(usernames or []) if isinstance(u, str) and 0 < len(u) <= 255][:MAX_USERNAMES]


def _id_text(value) -> str:
    """An account id as its canonical text (so one id written two ways is one), anything else as it came."""
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError):
        return str(value)


def _given(db, me, people=()) -> list:
    """The ids (as strings) ``me`` gives by account id to start a conversation with or to add to a group that ``me``
    may name so (_named), once each. One given by id whose name ``me`` could not find is left out as one who does not
    exist is. People given by their exact username are read with the rule (may_message's ``usernames``)."""
    by_id = list(dict.fromkeys(_id_text(p) for p in (people or [])))
    named = _named(db, me, by_id)
    return [p for p in by_id if p in named]


def who_finds(db, user) -> Optional[str]:
    """Who may find and message ``user`` in the chat whatever they chose, as their privacy page says it: under the
    everyone reach ``everyone`` (every active person of this vault), or ``department`` under the department scope
    (the people of their departments, and their contacts); None where their own choices count, or the chat does not
    serve them."""
    if refusal(user) is not None or cs.value(cs.REACH) != cs.REACH_EVERYONE:
        return None
    from app.core import contacts, policy_settings
    scoped = policy_settings.search_scope(contacts.stored_settings(db)) == "same_department"
    return "department" if scoped else "everyone"


def search_people(db, me, text: str, limit: int = 20) -> list:
    """The people ``me`` may find to message, for the text typed: [{"id", "username", "contact"}]. Under ``directory``
    the deployment's discovery mode (prefix, exact username, off: contacts only); under ``contacts`` the caller's
    contacts; under ``everyone`` the start of any active account's username or email. An email address is matched as
    contacts.address_matches says: only when all of it is typed, while the vault shows addresses to administrators
    only. Each found person is also one ``me`` may message."""
    from sqlalchemy import or_
    from app.core import contacts, person_card
    from app.core.models import User
    text = (text or "").strip()
    if len(text) > 255:
        text = text[:255]
    reach = cs.value(cs.REACH)
    pol = contacts.policy(db)
    found: list = []
    like = contacts.escape_like(text) + "%"
    if reach == cs.REACH_CONTACTS or (reach == cs.REACH_DIRECTORY and pol.discovery == contacts.OFF):
        if text:
            q = db.query(User.id, User.username).filter(User.id != me.id, _active_internal(),
                                                        contacts.contact_exists(me.id, User.id),
                                                        User.username.ilike(like, escape="\\"))
        else:
            q = db.query(User.id, User.username).filter(User.id != me.id, _active_internal(),
                                                        contacts.contact_exists(me.id, User.id))
        found = q.order_by(User.username).limit(limit).all()
    elif reach == cs.REACH_EVERYONE:
        if len(text) < contacts.MIN_PREFIX:
            return []
        # Anyone may be found by their username here; by an email address only someone whose address the member lists
        # would show (contacts.emails_shown): a contact who did not choose nobody, or under prefix discovery someone
        # findable by anyone, and everyone to an administrator. Otherwise the search would spell hidden addresses out,
        # a prefix at a time.
        by_email = contacts.address_matches(me, text)
        if not _acts_as_admin(me):
            from sqlalchemy import and_, func
            shown = contacts.contact_not_hidden(me.id, pol)
            if pol.discovery == contacts.PREFIX and not pol.contacts_only:
                shown = or_(shown, func.coalesce(User.findable_by, pol.findable) == contacts.ANYONE)
            by_email = and_(by_email, shown)
        conditions = [User.id != me.id, _active_internal(), or_(User.username.ilike(like, escape="\\"), by_email)]
        scope = None if _acts_as_admin(me) else _department_scope(db, me.id)
        if scope is not None:
            conditions.append(or_(scope, contacts.contact_exists(me.id, User.id)))
        found = db.query(User.id, User.username).filter(*conditions).order_by(User.username).limit(limit).all()
    else:
        strangers = None if _acts_as_admin(me) else _department_scope(db, me.id)
        if pol.discovery == contacts.EXACT:
            exact = contacts.find_exact(db, me.id, text, pol, strangers=strangers)
            rows = [exact] if exact else []
            rows += [r for r in contacts.contact_suggestions(db, me.id, text, pol, limit=limit)
                     if not exact or r[0] != exact[0]]
            found = rows[:limit]
        else:
            if len(text) < contacts.MIN_PREFIX:
                return []
            found = (db.query(User.id, User.username)
                     .filter(User.id != me.id, contacts.visible(me.id, pol, strangers=strangers),
                             or_(User.username.ilike(like, escape="\\"), contacts.address_matches(me, text)))
                     .order_by(User.username).limit(limit).all())
    ids = [r[0] for r in found]
    allowed = may_message(db, me, ids)
    mine = _contact_set(db, me.id, ids)
    people = [{"id": str(r[0]), "username": r[1], "contact": str(r[0]) in mine}
              for r in found if str(r[0]) in allowed]
    return person_card.full_names(db, me, profile_photos.add_to(db, me, people))


def _contact_set(db, me_id, ids) -> set:
    from sqlalchemy import or_, and_
    from app.core.models import Contact
    if not ids:
        return set()
    rows = db.query(Contact.user_a_id, Contact.user_b_id).filter(or_(
        and_(Contact.user_a_id == me_id, Contact.user_b_id.in_(ids)),
        and_(Contact.user_b_id == me_id, Contact.user_a_id.in_(ids)))).all()
    return {str(b if str(a) == str(me_id) else a) for a, b in rows}


# --------------------------------------------------------------------------- sealing

def seal(row_id, text: str, field: str) -> str:
    from app.core.security import encrypt_chat_field
    return encrypt_chat_field(row_id, text, field)


def unseal(row_id, token: Optional[str], field: str) -> Optional[str]:
    if not token:
        return None
    from app.core.security import decrypt_chat_field
    try:
        return decrypt_chat_field(row_id, token, field)
    except Exception:  # noqa: BLE001 -- a value that does not open reads as nothing, never as its seal
        return None


# Removed from what people write: control characters (but new lines and tabs), the embeddings, overrides and isolates
# that reorder a line (which can show "exe.pdf" for "fdp.exe"), the invisible characters that hide or split words
# (zero-width space, word joiner, byte-order mark, the interlinear annotation marks), lone surrogates and the line and
# paragraph separators. Everything else stays: the joiners and tags emoji are built from, the marks that set a line's
# direction (LRM, RLM, the Arabic letter mark), and characters newer than this server's Unicode tables.
_HIDDEN = frozenset(
    [chr(c) for c in range(0x202A, 0x202F)] + [chr(c) for c in range(0x2066, 0x206A)]
    + ["\u200b", "\u2060", "\ufeff", "\u180e", "\ufff9", "\ufffa", "\ufffb", "\u2028", "\u2029"])


def _shown(ch) -> bool:
    import unicodedata
    if ch in _HIDDEN:
        return False
    return unicodedata.category(ch) not in ("Cc", "Cs")


# Characters that draw nothing although they are letters or symbols (the Hangul fillers, the blank braille pattern):
# kept inside text, but a message or a name made only of them and spaces is empty.
_BLANK_LOOKING = frozenset(["ㅤ", "ᅟ", "ᅠ", "ﾠ", "⠀"])
_FLAG = "\U0001F3F4"


def _is_tag(ch) -> bool:
    return 0xE0000 <= ord(ch) <= 0xE007F


def _without_stray_tags(text: str) -> str:
    """The Unicode tag characters (U+E0000-E007F) draw nothing, so they can carry text nobody sees. Their one use is a
    subdivision flag (England's, Scotland's): the black flag followed by tags. Those are kept; any other tag goes."""
    out = []
    for ch in text:
        if _is_tag(ch) and not (out and (out[-1] == _FLAG or _is_tag(out[-1]))):
            continue
        out.append(ch)
    return "".join(out)


def clean_text(text, *, limit: int) -> str:
    """``text`` as a message holds it: a string, control characters other than new lines and tabs removed, invisible
    tag characters removed (but in a flag), new lines normalised, trimmed; empty when it holds nothing that draws;
    refused (400) when longer than ``limit``."""
    if not isinstance(text, str):
        raise ChatError(400, "A message is text.")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(ch for ch in text if ch in "\n\t" or _shown(ch))
    text = _without_stray_tags(text).strip()
    if all(ch.isspace() or ch in _BLANK_LOOKING for ch in text):
        text = ""
    if len(text) > limit:
        raise ChatError(400, f"A message holds at most {limit} characters.")
    return text


def clean_title(title) -> Optional[str]:
    if title is None:
        return None
    if not isinstance(title, str):
        raise ChatError(400, "A group's name is text.")
    title = " ".join(clean_text(title, limit=TITLE_MAX * 4).split())
    if not title:
        return None
    if len(title) > TITLE_MAX:
        raise ChatError(400, f"A group's name holds at most {TITLE_MAX} characters.")
    return title


# --------------------------------------------------------------------------- conversations

def membership(db, conversation_id, me_id):
    """(conversation, member row) when ``me_id`` is a member, else ChatError 404 (the same as no conversation)."""
    from app.core.models import ChatConversation, ChatMember
    try:
        cid = conversation_id if isinstance(conversation_id, uuid.UUID) else uuid.UUID(str(conversation_id))
    except (ValueError, TypeError):
        raise ChatError(404, NOT_FOUND)
    row = (db.query(ChatConversation, ChatMember)
           .join(ChatMember, ChatMember.conversation_id == ChatConversation.id)
           .filter(ChatConversation.id == cid, ChatMember.user_id == me_id).first())
    if row is None:
        raise ChatError(404, NOT_FOUND)
    _gate(db, row[0], me_id)
    return row[0], row[1]


def _gate(db, conv, me_id) -> None:
    """Who may reach a conversation they are a member of, decided here for every route that names one. A chat of the
    Chats page: the chat's own rules (chat_enabled), and never an account from outside the vault. A secure room's
    channel: secure rooms turned on, the person still in the room, and an internal-only channel never reached by
    someone from outside the vault (app/core/rooms.py)."""
    from app.core.models import RoleEnum, User
    user = db.get(User, me_id)
    if user is None:
        raise ChatError(404, NOT_FOUND)
    if conv.room_id is None:
        if user.role == RoleEnum.EXTERNAL:
            raise ChatError(404, NOT_FOUND)
        why = refusal(user)
        if why:
            raise ChatError(403, why)
        return
    from app.core import rooms
    why = rooms.refusal(user)
    if why:
        raise ChatError(403, why)
    if rooms.membership(db, conv.room_id, user.id) is None:
        raise ChatError(404, NOT_FOUND)
    if conv.internal_only and user.role == RoleEnum.EXTERNAL:
        raise ChatError(404, NOT_FOUND)
    from app.core.models import Room
    room = db.get(Room, conv.room_id)
    if room is None or not rooms.reachable(room, user):
        raise ChatError(404, NOT_FOUND)
    why = rooms.second_factor_refusal(room, user)
    if why:
        raise ChatError(403, why)


def _room_open(db, conv) -> None:
    """A closed room's channels take nothing new: no message, edit, deletion for everyone, typing or change."""
    if conv.room_id is None:
        return
    from app.core import rooms
    from app.core.models import Room
    room = db.get(Room, conv.room_id)
    if room is None or room.state != rooms.ACTIVE:
        raise ChatError(409, rooms.READ_ONLY)


def _not_a_channel(conv) -> None:
    """A room's channel is managed from its room (app/core/rooms.py), never with a group's own controls."""
    if conv.room_id is not None:
        raise ChatError(409, "A channel's name and people are changed in its room.")


def _from_outside(user) -> bool:
    from app.core.models import RoleEnum
    return getattr(user, "role", None) == RoleEnum.EXTERNAL


def _lock(db, conversation_id):
    """The conversation's row, locked until the transaction ends (PostgreSQL), so posts in one conversation are
    numbered in the order they commit."""
    from app.core.models import ChatConversation
    # populate_existing: the row as it is once locked, not as this session read it before the wait.
    q = db.query(ChatConversation).filter(ChatConversation.id == conversation_id).populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update()
    return q.first()


def _locked(db, conversation_id):
    """The conversation's row, locked (_lock), for a change made in it: ChatError 404 when it is gone, deleted while
    this request waited for its lock (a room's channel deleted, a group's last person leaving)."""
    conv = _lock(db, conversation_id)
    if conv is None:
        raise ChatError(404, NOT_FOUND)
    return conv


def _direct_key(a, b) -> str:
    x, y = sorted([str(a), str(b)])
    return f"{x}:{y}"


def member_ids(db, conversation_id) -> list:
    from app.core.models import ChatMember
    return [r[0] for r in db.query(ChatMember.user_id).filter(ChatMember.conversation_id == conversation_id).all()]


def _people_now(db, ids) -> set:
    """The ids (as strings) among ``ids`` whose accounts are still people there are to message (_active_internal). A
    member whose account was deactivated stays in the group's history, but counts for nothing the group does now: not
    for the files check, not for the copies, not for the group's size."""
    from app.core.models import User
    ids = [uuid.UUID(str(i)) for i in ids]
    if not ids:
        return set()
    return {str(r[0]) for r in db.query(User.id).filter(User.id.in_(ids), _active_internal()).all()}


def _others_now(db, conversation_id, me) -> list:
    """The other members a message with files reaches: those whose accounts are still active."""
    others = [i for i in member_ids(db, conversation_id) if str(i) != str(me.id)]
    live = _people_now(db, others)
    return [i for i in others if str(i) in live]


def open_direct(db, me, other_id=None, *, username=None):
    """The direct conversation between ``me`` and the person given by account id ``other_id`` or by their exact
    ``username`` (_given), made now when there is none. A person ``me`` may not message, or names by an id whose name
    ``me`` could not find, is answered as one who does not exist (404). Returns (conversation, made)."""
    from sqlalchemy.exc import IntegrityError
    from app.core.models import ChatConversation, ChatMember
    allowed = may_message(db, me, _given(db, me, [] if other_id is None else [other_id]),
                          usernames=[] if username is None else [username])
    if not allowed:
        raise ChatError(404, nobody_words(me, "Nobody you may message has that name."))
    other = uuid.UUID(next(iter(allowed)))
    key = _direct_key(me.id, other)
    found = db.query(ChatConversation).filter(ChatConversation.direct_key == key).first()
    if found is not None:
        _ensure_member(db, found.id, me.id)
        _ensure_member(db, found.id, other)
        db.commit()
        return found, False
    conv = ChatConversation(id=uuid.uuid4(), kind=DIRECT, direct_key=key, created_by=me.id)
    db.add(conv)
    db.add(ChatMember(conversation_id=conv.id, user_id=me.id, place="member"))
    db.add(ChatMember(conversation_id=conv.id, user_id=other, place="member"))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        found = db.query(ChatConversation).filter(ChatConversation.direct_key == key).first()
        if found is None:
            raise
        return found, False
    return conv, True


def _ensure_member(db, conversation_id, user_id) -> None:
    from app.core.models import ChatMember
    if db.query(ChatMember.user_id).filter(ChatMember.conversation_id == conversation_id,
                                           ChatMember.user_id == user_id).first() is None:
        db.add(ChatMember(conversation_id=conversation_id, user_id=user_id, place="member"))


def create_group(db, me, title, people, usernames=(), *, invited: Optional[list] = None) -> object:
    """A new group named ``title`` with ``me`` (its owner) and the people ``me`` may message among those given by
    account id (``people``) or by their exact username (``usernames``): _given. Those who ask to be asked first are
    invited instead (app/core/group_invites.py), and their ids put into ``invited``."""
    from app.core import group_invites
    from app.core.models import ChatConversation, ChatMember
    if not cs.value(cs.GROUPS):
        raise ChatError(403, GROUPS_OFF)
    title = clean_title(title)
    if not title:
        raise ChatError(400, "A group needs a name.")
    allowed = may_message(db, me, _given(db, me, people), usernames=usernames)
    if not allowed:
        raise ChatError(400, nobody_words(me, "Add at least one person you may message."))
    if len(allowed) + 1 > int(cs.value(cs.MAX_GROUP)):
        raise ChatError(400, f"A group holds at most {int(cs.value(cs.MAX_GROUP))} people.")
    conv = ChatConversation(id=uuid.uuid4(), kind=GROUP, created_by=me.id)
    conv.enc_title = seal(conv.id, title, "title")
    db.add(conv)
    db.add(ChatMember(conversation_id=conv.id, user_id=me.id, place="owner"))
    asked = group_invites.asked_first(db, me, allowed)
    for uid in allowed - asked:
        db.add(ChatMember(conversation_id=conv.id, user_id=uuid.UUID(uid), place="member"))
    db.flush()
    group_invites.invite(db, me, conv.id, asked)
    _system(db, conv, me, "created", title=title)
    db.commit()
    if invited is not None:
        invited.extend(sorted(asked))
    return conv


def _usernames(db, ids) -> dict:
    from app.core.models import User
    ids = [i for i in ids if i is not None]
    if not ids:
        return {}
    return {str(r[0]): r[1] for r in db.query(User.id, User.username).filter(User.id.in_(ids)).all()}


def _system(db, conv, actor, event: str, *, targets: Iterable = (), title: Optional[str] = None,
            call: Optional[dict] = None, sent_by_actor: bool = True, since: Optional[int] = None,
            missed: bool = False):
    """A line the server writes in the conversation (someone created it, joined, left, was removed, renamed it; a
    call and how it ended, ``call`` from app/core/calls.py summary; a group call that ended, from
    app/core/group_calls.py, whose ``actor`` is None when the account that started it has gone). With
    ``sent_by_actor`` False the line is the server's alone: the actor is named only in its body, so writing it locks
    no row of the actor's account (the group call's line, which a request of someone else writes). ``since`` is the
    message after which the one person a line takes out read, for a case on their chats (app/core/case_chats.py
    _stints): no line may say when they came. The page is not given it. ``missed``: the call was one that somebody
    may have missed, and the line counts as unread for them (MISSED_CALL)."""
    from app.core.models import ChatMessage
    # Ids only: the names are looked up when the line is read (_system_out), so an erased person's name is not kept
    # in the lines others wrote about them.
    body = {"event": event, "actor": str(actor.id) if actor is not None else None,
            "targets": [str(t) for t in targets]}
    if title is not None:
        body["title"] = title
    if call is not None:
        body["call"] = call
    if since is not None:
        body["since"] = int(since)
    msg = ChatMessage(id=uuid.uuid4(), conversation_id=conv.id,
                      sender_id=actor.id if actor is not None and sent_by_actor else None, kind="system",
                      client_id=MISSED_CALL + uuid.UUID(call["id"]).hex if missed else None)
    msg.enc_body = seal(msg.id, json.dumps(body), "body")
    _stamp(db, conv, msg)
    return msg


def _stamp(db, conv, msg) -> None:
    """Add ``msg`` and make it the conversation's newest message (the caller holds the conversation's lock or made
    the conversation in this transaction)."""
    from sqlalchemy import update
    from app.core.models import ChatConversation
    now = datetime.utcnow()
    msg.created_at = now
    db.add(msg)
    db.flush()
    db.execute(update(ChatConversation).where(ChatConversation.id == conv.id)
               .values(last_seq=msg.seq, last_message_at=now))
    conv.last_seq = msg.seq
    conv.last_message_at = now


def rename(db, me, conversation_id, title):
    conv, member = membership(db, conversation_id, me.id)
    _not_a_channel(conv)
    if conv.kind != GROUP:
        raise ChatError(400, "Only a group has a name.")
    title = clean_title(title)
    if not title:
        raise ChatError(400, "A group needs a name.")
    conv = _locked(db, conv.id)
    conv.enc_title = seal(conv.id, title, "title")
    _system(db, conv, me, "renamed", title=title)
    db.commit()
    return conv


def add_members(db, me, conversation_id, people, usernames=(), *, invited: Optional[list] = None) -> list:
    """Add the people ``me`` may message among those given by account id (``people``) or by their exact username
    (``usernames``, _given) to a group ``me`` owns; returns the ids added. Those who ask to be asked first are invited
    instead (app/core/group_invites.py), and their ids put into ``invited``."""
    from app.core import group_invites
    from app.core.models import ChatMember
    conv, member = membership(db, conversation_id, me.id)
    _not_a_channel(conv)
    if conv.kind != GROUP:
        raise ChatError(400, "People can be added to a group only.")
    if not cs.value(cs.GROUPS):
        raise ChatError(403, GROUPS_OFF)
    conv = _locked(db, conv.id)
    _require_owner(db, conv, me, "Only the group's owner can add people.")
    # Those ``me`` invited already are neither invited twice nor added, whatever they chose since: they have their
    # answer to give. Whom an earlier owner invited ``me`` is not told (group_invites.people_invited): they are added or
    # invited as anybody is. Each of them takes a place in the group.
    waiting = group_invites.waiting(db, conv.id)
    present = {str(i) for i in member_ids(db, conv.id)} | {uid for uid, by in waiting.items() if by == str(me.id)}
    allowed = may_message(db, me, _given(db, me, people), usernames=usernames) - present
    if not allowed:
        raise ChatError(400, nobody_words(me, "Nobody to add: add people you may message who are not in the group."))
    # Only the active members fill the group: a deactivated account keeps its row and takes no place.
    if len(_people_now(db, (present | set(waiting)) - allowed)) + len(allowed) > int(cs.value(cs.MAX_GROUP)):
        raise ChatError(400, f"A group holds at most {int(cs.value(cs.MAX_GROUP))} people.")
    asked = group_invites.asked_first(db, me, allowed)
    added = sorted(allowed - asked)
    for uid in added:
        db.add(ChatMember(conversation_id=conv.id, user_id=uuid.UUID(uid), place="member",
                          joined_seq=conv.last_seq or 0))
    db.flush()
    group_invites.clear(db, conv.id, added)
    group_invites.invite(db, me, conv.id, asked)
    if added:
        _system(db, conv, me, "added", targets=added)
    db.commit()
    if invited is not None:
        invited.extend(sorted(asked))
    return added


def _require_owner(db, conv, me, refusal: str) -> None:
    """Under the group's lock: ``me`` owns it, read again now (an owner who left meanwhile handed it on). A group whose
    owner's account was deleted (the membership goes with the account, and nothing hands the group on there) or
    deactivated is handed to its longest-standing active member here, as leaving hands it on: an owner nobody can
    reach any more would leave nobody able to add or remove people."""
    from app.core.models import ChatMember, User
    rows = (db.query(ChatMember, User.is_active).join(User, User.id == ChatMember.user_id)
            .filter(ChatMember.conversation_id == conv.id)
            .order_by(ChatMember.joined_at, ChatMember.user_id).populate_existing().all())
    if rows and not any(r.place == "owner" and active for r, active in rows):
        heir = next((r for r, active in rows if active), None)
        if heir is not None:
            for r, _active in rows:
                if r.place == "owner":
                    r.place = "member"
            heir.place = "owner"
            db.flush()
    rows = [r for r, _active in rows]
    mine = next((r for r in rows if str(r.user_id) == str(me.id)), None)
    if mine is None:
        raise ChatError(404, NOT_FOUND)
    if mine.place != "owner":
        raise ChatError(403, refusal)


def remove_member(db, me, conversation_id, user_id, *, uninvited: Optional[list] = None) -> bool:
    """Remove someone from a group ``me`` owns, or withdraw the invitation ``me`` sent them; whether they were in it.
    The ids of those whose invitation ended with them are put into ``uninvited``."""
    from app.core import group_invites
    from app.core.models import ChatMember
    conv, member = membership(db, conversation_id, me.id)
    _not_a_channel(conv)
    if conv.kind != GROUP:
        raise ChatError(400, "People can be removed from a group only.")
    if str(user_id) == str(me.id):
        leave(db, me, conversation_id, uninvited=uninvited)
        return True
    conv = _locked(db, conv.id)
    _require_owner(db, conv, me, "Only the group's owner can remove people.")
    row = db.query(ChatMember).filter(ChatMember.conversation_id == conv.id, ChatMember.user_id == user_id).first()
    if row is None:
        if not group_invites.withdraw(db, conv.id, user_id, by=me.id):
            raise ChatError(404, "That person is not in the group.")
        db.commit()
        return False
    db.delete(row)
    ended = group_invites.sender_left(db, conv.id, user_id)
    _system(db, conv, me, "removed", targets=[user_id])
    db.commit()
    if uninvited is not None:
        uninvited.extend(ended)
    return True


def leave(db, me, conversation_id, *, uninvited: Optional[list] = None) -> None:
    """Leave a group. The last to leave deletes it; when its owner leaves, the longest-standing member owns it. The
    invitations they sent and nobody answered go with them (the invited people's ids are put into ``uninvited``)."""
    from app.core import group_invites
    from app.core.models import ChatConversation, ChatMember
    conv, member = membership(db, conversation_id, me.id)
    _not_a_channel(conv)
    if conv.kind != GROUP:
        raise ChatError(400, "You can leave a group only; delete the chat for yourself instead.")
    conv = _locked(db, conv.id)
    # Again under the lock: they may have left already, been taken out, or come to own the group meanwhile.
    member = one_at_a_time.as_it_stands(db, member, to_delete=True)
    if member is None:
        raise ChatError(404, NOT_FOUND)
    db.delete(member)
    ended = group_invites.sender_left(db, conv.id, me.id)
    if uninvited is not None:
        uninvited.extend(ended)
    db.flush()
    rest = (db.query(ChatMember).filter(ChatMember.conversation_id == conv.id)
            .order_by(ChatMember.joined_at, ChatMember.user_id).all())
    if not rest:
        db.query(ChatConversation).filter(ChatConversation.id == conv.id).delete(synchronize_session=False)
        db.commit()
        return
    if member.place == "owner" and not any(r.place == "owner" for r in rest):
        live = _people_now(db, [r.user_id for r in rest])
        next((r for r in rest if str(r.user_id) in live), rest[0]).place = "owner"
    _system(db, conv, me, "left")
    db.commit()


def clear_for_me(db, me, conversation_id, seq=None) -> None:
    """"Delete chat for me": everything up to message ``seq`` is hidden from ``me``, and the conversation leaves their
    list until something newer is said in it. ``seq`` is the last message they had in front of them when they were
    asked: one that came while the question was open stays, and is new to them. Without it, everything up to now. What
    was hidden before stays hidden. The others keep the chat as it is."""
    from app.core.models import ChatMember
    conv, member = membership(db, conversation_id, me.id)
    last = int(conv.last_seq or 0)
    upto = last if seq is None else min(int(seq), last)
    cleared, read = ChatMember.cleared_seq, ChatMember.last_read_seq
    there = _marks(db, member).update({cleared: _greater(cleared, upto), read: _greater(read, upto),
                                       ChatMember.cleared_at: datetime.utcnow()}, synchronize_session=False)
    if not there:                                                   # taken out of it since it was read
        db.rollback()
        raise ChatError(404, NOT_FOUND)
    db.commit()


def set_muted(db, me, conversation_id, muted: bool) -> None:
    conv, member = membership(db, conversation_id, me.id)
    member.muted = bool(muted)
    db.commit()


def mark_read(db, me, conversation_id, seq) -> int:
    return read_up_to(db, me, conversation_id, seq)[0]


def read_up_to(db, me, conversation_id, seq) -> tuple:
    """``(the seq read up to now, whether it moved)``: the mark only moves forward, never past the last message. The
    others are told only when it moved, so repeating a read tells nobody anything."""
    from app.core.models import ChatMember
    conv, member = membership(db, conversation_id, me.id)
    try:
        seq = int(seq)
    except (TypeError, ValueError):
        raise ChatError(400, "seq is a number.")
    seq = max(0, min(seq, int(conv.last_seq or 0)))
    if seq <= (member.last_read_seq or 0):
        return int(member.last_read_seq or 0), False
    moved = bool(_marks(db, member).filter(ChatMember.last_read_seq < seq)
                 .update({ChatMember.last_read_seq: seq}, synchronize_session=False))
    db.commit()
    if not moved:           # further by now, by another page of theirs; or taken out of it, refused as anyone outside
        db.expire(member)
        _conv, member = membership(db, conversation_id, me.id)
        seq = int(member.last_read_seq or 0)
    return seq, moved


def _marks(db, member):
    """The row of ``member``, for moving its marks in the database itself: another page of the same person may move them
    in the same moment, and a mark written as it was read a moment before would set that one back."""
    from app.core.models import ChatMember
    return db.query(ChatMember).filter(ChatMember.conversation_id == member.conversation_id,
                                       ChatMember.user_id == member.user_id)


def _floor(member) -> int:
    return max(int(member.cleared_seq or 0), int(member.joined_seq or 0))


def conversation_dict(db, me, conv, member, *, people=None, last=None, unread=NOTHING_NEW, invited=None) -> dict:
    """The conversation as ``me``'s page reads it, its people with their names and the version of each one's photo
    (app/core/profile_photos.py). ``people``, who is in it (_people_in), and ``invited``, the people ``me`` invited to
    each group (group_invites.people_invited), where the caller read them for many conversations at once; None: read
    here. Only a group's owner is given whom they invited to it (``invited``)."""
    from app.core import group_invites
    if people is None:
        people = _people_in(db, me, [conv])
    heir, mine = people.heirs.get(str(conv.id)), str(me.id)
    members = []
    for _conversation, uid, place, read_to in people.seats.get(str(conv.id), ()):
        person = people.persons.get(uid)
        if person is None:                      # their account was deleted between the two statements of _people_in
            continue
        role = "owner" if uid == heir else ("member" if heir and place == "owner" else place)
        entry = {"id": uid, "username": person.username, "role": role, "active": person.active}
        if person.reads:
            entry["last_read_seq"] = int(read_to or 0)
        if person.photo:
            entry["photo"] = person.photo
        members.append(entry)
    title = unseal(conv.id, conv.enc_title, "title") if conv.kind == GROUP else None
    if conv.kind == DIRECT:
        other = next((p for p in members if p["id"] != mine), None)
        title = other["username"] if other else "Conversation"
    role = _role(conv, member, people)
    asked = {}
    if conv.kind == GROUP and conv.room_id is None and role == "owner":
        if invited is None:
            invited = group_invites.people_invited(db, me, [conv.id])
        asked = {"invited": invited.get(conv.id, [])}
    return {"id": str(conv.id), "kind": conv.kind, "title": title, "members": members, **asked,
            "role": role, "muted": bool(member.muted),
            "last_seq": int(conv.last_seq or 0), "last_read_seq": int(member.last_read_seq or 0),
            "floor_seq": _floor(member), "unread": unread.total, "missed_calls": unread.calls,
            "last_message_at": _iso(conv.last_message_at), "created_at": _iso(conv.created_at),
            "last_message": last, "room_id": str(conv.room_id) if conv.room_id else None,
            "channel": conv.channel, "internal_only": bool(conv.internal_only)}


class Person(NamedTuple):
    """Somebody in a conversation, as ``me`` is shown them: ``reads``, whether ``me`` sees how far they have read
    (chat_presence), and ``photo``, the version of their photo, if they have one."""
    username: str
    active: bool
    reads: bool
    photo: Optional[str]


class People(NamedTuple):
    """Who is in some conversations, as ``me`` is shown them, every id as its text: ``seats``, {conversation: [its rows,
    each (conversation, person, place, last message read)]}, ``persons``, {person: Person}, and ``heirs`` (_heirs)."""
    seats: dict
    persons: dict
    heirs: dict


def _read_as_text(db, column):
    """``column``, an id, read as its text: an object made of each costs more than all else that is done with it."""
    from sqlalchemy import String, Uuid, cast, type_coerce
    if db.get_bind().dialect.name == "postgresql":
        return cast(column, String)
    return type_coerce(column, Uuid(as_uuid=False))


def _people_in(db, me, convs) -> People:
    """The People of ``convs``, all of the Chats page or all of one room, in one statement for one conversation and in
    two for many: each person is read once, however many of them they are in. Every member of every chat is a row of
    the chat list, thousands of them, so the rows are the table's own, which cost less than those of the class."""
    from sqlalchemy import false, select
    from app.core import chat_presence
    from app.core.models import ChatMember, User
    receipts, member = bool(cs.value(cs.RECEIPTS)), ChatMember.__table__.c
    here = member.conversation_id.in_([c.id for c in convs])
    seat = (_read_as_text(db, member.conversation_id), _read_as_text(db, member.user_id), member.place,
            member.last_read_seq)
    person = (User.username, User.is_active,
              chat_presence.activity_shown(db, me, in_room=convs[0].room_id is not None) if receipts else false(),
              profile_photos.version_beside(me))
    if len(convs) == 1:
        rows = db.execute(select(*seat, *person).select_from(ChatMember.__table__)
                          .join(User, User.id == member.user_id).where(here)).all()
        found, sat = [(r[1], *r[4:]) for r in rows], [r[:4] for r in rows]
    else:
        sat = db.execute(select(*seat).where(here)).all()
        found = db.execute(select(_read_as_text(db, User.id), *person)
                           .where(User.id.in_(select(member.user_id).where(here)))).all()
    mine = str(me.id)
    persons = {uid: Person(name, bool(active), receipts and (uid == mine or bool(shown)), photo)
               for uid, name, active, shown, photo in found}
    seats: dict = {}
    for row in sat:
        seats.setdefault(row[0], []).append(row)
    return People(seats, persons, _heirs(db, seats, persons, [str(c.id) for c in convs if c.kind == GROUP]))


def _heirs(db, seats, persons, groups) -> dict:
    """{group: who is shown as its owner} for those of ``groups`` whose owner's account was deleted or deactivated: the
    longest-standing active member, who becomes the owner on their first change of it (_require_owner)."""
    from sqlalchemy import select
    from app.core.models import ChatMember
    active = {uid for uid, person in persons.items() if person.active}
    left = [g for g in groups if not any(r[2] == "owner" and r[1] in active for r in seats.get(g, ()))]
    if not left:
        return {}
    first: dict = {}
    for group, uid, joined in db.execute(
            select(_read_as_text(db, ChatMember.conversation_id), _read_as_text(db, ChatMember.user_id),
                   ChatMember.joined_at)
            .where(ChatMember.conversation_id.in_([uuid.UUID(g) for g in left]))):
        if uid in active:
            first[group] = min(first.get(group, (datetime.max, "")), (joined or datetime.min, uid))
    return {group: uid for group, (_joined, uid) in first.items()}


def _role(conv, member, people) -> str:
    """What ``member``, the reader's own row, makes them in the conversation as they are shown it."""
    return "owner" if people.heirs.get(str(conv.id)) == str(member.user_id) else member.place


def as_listed(db, me, conv, member, *, newest=None) -> dict:
    """One conversation as ``me``'s list has it, its last message and unread count included, and ``listed`` true; so a
    page that is told of a change asks for that one and not for the list. One that is in no list of ``me``'s now
    (cleared, with nothing new in it) is answered without them, ``listed`` false. A secure room's channel is as
    conversation_dict answers it: its numbers are the room's to tell. ``newest``: (the last message ``me`` sees in it,
    how many files of it), where the caller has read them."""
    if conv.room_id is not None:
        return conversation_dict(db, me, conv, member)
    if _is_listed(me, conv, member):
        # The caller has just read this seat (membership): it is not asked for a second time.
        return {**next(one_by_one(db, me, rows=[(conv, member)], newest=newest)), "listed": True}
    return {**conversation_dict(db, me, conv, member), "listed": False}


def list_for(db, me, *, room_id=None) -> list:
    """``me``'s conversations, newest first, each with its members, last visible message and unread count. A
    conversation ``me`` cleared leaves the list until something new is said in it. The Chats page's chats, or with
    ``room_id`` that room's channels ``me`` is in (the caller has checked that ``me`` is in the room)."""
    return list(one_by_one(db, me, room_id=room_id))


def one_by_one(db, me, *, room_id=None, rows=None, newest=None):
    """The conversations of ``list_for``, each made when it is asked for; with ``rows``, (conversation, ``me``'s
    membership) of chats of that list the caller has read, those alone (``newest``, for one: as_listed)."""
    from sqlalchemy import func, select
    from app.core import group_invites
    from app.core.models import ChatMember, ChatMessage
    if rows is None:
        rows = _listed(db, me, room_id=room_id)
    if not rows:
        return
    ids = [c.id for c, _ in rows]
    people = _people_in(db, me, [c for c, _ in rows])
    unread = _unread_counts(db, me, ids, newest[0].seq if newest is not None else None)
    if newest is not None:
        last_rows, counts = [newest[0]], {newest[0].id: newest[1]}
    else:
        # The newest message each person may see in each chat: the greatest seq per chat (seq rises across every chat).
        tops = (db.query(_in_each(db, me, func.max(ChatMessage.seq), _cleared_or_joined())
                         .scalar_subquery().label("seq"))
                .select_from(ChatMember).filter(ChatMember.user_id == me.id, ChatMember.conversation_id.in_(ids))
                .subquery())
        # A subquery of its own (never correlated with the outer chat_messages): the seqs, then their rows.
        last_rows = db.query(ChatMessage).filter(ChatMessage.seq.in_(select(tops.c.seq))).all()
        counts = _attachment_counts(db, me.id, [m.id for m in last_rows])
    last = {m.conversation_id: m for m in last_rows}
    names = _names_for(db, last_rows, {uid: person.username for uid, person in people.persons.items()})
    # Nobody but a group's owner is told whom they invited to it, so nothing is asked for one who owns none.
    invited = {} if room_id is not None else group_invites.people_invited(
        db, me, [c.id for c, member in rows if c.kind == GROUP and _role(c, member, people) == "owner"])
    for conv, member in rows:
        msg = last.get(conv.id)
        preview = None
        if msg is not None:
            preview = _preview(msg, names, counts.get(msg.id, 0))
        yield conversation_dict(db, me, conv, member, people=people, last=preview,
                                unread=unread.get(conv.id, NOTHING_NEW), invited=invited)


def people_listed(db, me):
    """The query of the memberships whose people ``list_for`` names in ``me``'s chats: (chat, person)."""
    from sqlalchemy.orm import aliased
    from app.core.models import ChatConversation, ChatMember
    everyone = aliased(ChatMember)
    return (db.query(everyone.conversation_id, everyone.user_id).select_from(ChatMember)
            .join(ChatConversation, ChatConversation.id == ChatMember.conversation_id)
            .join(everyone, everyone.conversation_id == ChatMember.conversation_id)
            .filter(ChatConversation.room_id.is_(None), *_in_a_list(me)))


def people_of(db, conversation_id):
    """The query of the memberships of the conversation: (chat, person)."""
    from app.core.models import ChatMember
    return db.query(ChatMember.conversation_id, ChatMember.user_id).filter(
        ChatMember.conversation_id == conversation_id)


def _greater(a, b):
    """The greater of an integer column and another, or a number, in any database (PostgreSQL's GREATEST is not
    SQLite's)."""
    from sqlalchemy import case
    return case((a >= b, a), else_=b)


def _preview(msg, names: dict, files: int) -> dict:
    text = None
    if msg.kind == "text" and msg.deleted_at is None:
        text = unseal(msg.id, msg.enc_body, "body")
        if text is not None and len(text) > 140:
            text = text[:140] + "…"
    system = None
    if msg.kind == "system":
        system = _system_out(_system_body(msg), names)
    return {"id": str(msg.id), "seq": int(msg.seq), "kind": msg.kind, "text": text,
            "deleted": msg.deleted_at is not None, "files": files, "system": system,
            "sender_id": str(msg.sender_id) if msg.sender_id else None,
            "sender_name": names.get(str(msg.sender_id)) if msg.sender_id else None,
            "created_at": _iso(msg.created_at)}


def _system_body(msg) -> Optional[dict]:
    raw = unseal(msg.id, msg.enc_body, "body")
    if not raw:
        return None
    try:
        body = json.loads(raw)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _system_ids(body) -> list:
    if not body:
        return []
    ids = [body.get("actor")] + [t.get("id") if isinstance(t, dict) else t for t in body.get("targets") or []]
    out = []
    for i in ids:
        try:
            out.append(uuid.UUID(str(i)))
        except (ValueError, TypeError):
            pass
    return out


def _system_out(body, names: dict) -> Optional[dict]:
    """A system line as the page reads it: the event, the title, and the people by id with their names now (None
    for an account that has gone)."""
    if not body:
        return None
    targets = [t.get("id") if isinstance(t, dict) else t for t in body.get("targets") or []]
    out = {"event": body.get("event"), "actor": body.get("actor"), "actor_name": names.get(str(body.get("actor"))),
           "targets": [{"id": str(t), "username": names.get(str(t))} for t in targets]}
    if body.get("title") is not None:
        out["title"] = body.get("title")
    call = body.get("call")
    if isinstance(call, dict):
        out["call"] = {"id": str(call.get("id") or ""), "kind": call.get("kind"), "outcome": call.get("outcome"),
                       "seconds": int(call.get("seconds") or 0)}
        if "people" in call:                    # a group call: how many took part, and when it began
            out["call"]["people"] = int(call.get("people") or 0)
            out["call"]["started_at"] = str(call["started_at"]) if call.get("started_at") else None
    return out


def _names_for(db, rows, known=None) -> dict:
    """The usernames of the senders of ``rows`` and of the people their system lines name. ``known``, {id: username},
    are those the caller has just read: only the others are asked for."""
    ids = {m.sender_id for m in rows if m.sender_id}
    for m in rows:
        if m.kind == "system":
            ids.update(_system_ids(_system_body(m)))
    known = known or {}
    names = {str(i): known[str(i)] for i in ids if str(i) in known}
    names.update(_usernames(db, [i for i in ids if str(i) not in known]))
    return names


def _in_a_list(me) -> tuple:
    """What a row (conversation, ``me``'s membership) must meet to be in one of ``me``'s lists."""
    from sqlalchemy import or_
    from app.core.models import ChatConversation, ChatMember
    return (ChatMember.user_id == me.id,
            # The gate's internal-only rule, in the list too: a seat someone from outside still has in an
            # internal-only channel (left by a change the room has not caught up with) lists nothing.
            ChatConversation.internal_only.isnot(True) if _from_outside(me) else ChatConversation.id.isnot(None),
            or_(ChatMember.cleared_at.is_(None), ChatConversation.last_seq > ChatMember.cleared_seq))


def _is_listed(me, conv, member) -> bool:
    """_in_a_list for one row that has been read: whether it is in the list of ``me``'s it belongs to."""
    if str(member.user_id) != str(me.id) or (conv.internal_only and _from_outside(me)):
        return False
    return member.cleared_at is None or conv.last_seq > member.cleared_seq


def _listed(db, me, *, room_id=None) -> list:
    """The (conversation, ``me``'s membership) rows list_for lists, newest first, at most 500."""
    from sqlalchemy import func
    from app.core.models import ChatConversation, ChatMember
    return (db.query(ChatConversation, ChatMember)
            .join(ChatMember, ChatMember.conversation_id == ChatConversation.id)
            .filter(ChatConversation.room_id.is_(None) if room_id is None else ChatConversation.room_id == room_id)
            .filter(*_in_a_list(me))
            .order_by(func.coalesce(ChatConversation.last_message_at, ChatConversation.created_at).desc())
            .limit(500).all())


def unread_in_rooms(db, me, room_ids) -> dict:
    """How many messages ``me`` has not read in each channel they are in of the rooms ``room_ids`` (the caller has
    checked that they reach them): {room: [(channel, count, muted)]}, the channels each room's list shows, in two
    statements however many rooms there are."""
    from app.core.models import ChatConversation, ChatMember
    out: dict = {r: [] for r in room_ids}
    if not out:
        return out
    rows = (db.query(ChatConversation.id, ChatConversation.room_id, ChatMember.muted)
            .join(ChatMember, ChatMember.conversation_id == ChatConversation.id)
            .filter(ChatConversation.room_id.in_(list(out)), *_in_a_list(me))
            .order_by(ChatConversation.created_at, ChatConversation.id).all())
    counts = _unread_counts(db, me, [r[0] for r in rows])
    for channel, room, muted in rows:
        out[room].append((channel, counts.get(channel, NOTHING_NEW), bool(muted)))
    return out


def _unread_counts(db, me, ids, upto=None) -> dict:
    """What is new for ``me`` in each of the conversations ``ids``: {id: Unread}, those with nothing new left out. New
    are the messages others wrote and the calls ``me`` missed (MISSED_CALL), after the last one read, and up to the
    message ``upto`` where the answer says that one is the last. A two-person call's line is its caller's, so it is new
    to the other person alone; a group call's is new to whoever never joined it, unless they take no part in the
    vault's calls (an account from outside it).

    Counted chat by chat (``_in_each``): a long chat that was read costs a look into the index, one that was not only
    what is new in it."""
    from sqlalchemy import String, cast, func, literal
    from app.core.models import ChatGroupCallParticipant, ChatMember, ChatMessage
    if not ids:
        return {}
    # Asked for once, not for each line: a question for each would look at every call ``me`` ever joined each time.
    joined = (db.query(literal(MISSED_CALL) + func.replace(cast(ChatGroupCallParticipant.call_id, String), "-", ""))
              .filter(ChatGroupCallParticipant.user_id == me.id))
    new = (_in_each(db, me, func.count(ChatMessage.seq), _greater(ChatMember.last_read_seq, _cleared_or_joined()))
           .filter(ChatMessage.sender_id.is_(None) | (ChatMessage.sender_id != me.id), ChatMessage.deleted_at.is_(None)))
    if upto is not None:
        new = new.filter(ChatMessage.seq <= upto)
    messages = new.filter(ChatMessage.kind == "text")
    missed = new.filter(ChatMessage.kind == "system", ChatMessage.client_id.like(MISSED_CALL + "%"),
                        ChatMessage.sender_id.isnot(None) if refusal(me) else ChatMessage.client_id.notin_(joined))
    rows = (db.query(ChatMember.conversation_id, messages.scalar_subquery(), missed.scalar_subquery())
            .filter(ChatMember.user_id == me.id, ChatMember.conversation_id.in_(ids)).all())
    return {conversation: Unread(int(said) + int(calls), int(calls)) for conversation, said, calls in rows
            if said or calls}


def _cleared_or_joined():
    """The last message of a conversation that a member's row says they do not see."""
    from app.core.models import ChatMember
    return _greater(ChatMember.cleared_seq, ChatMember.joined_seq)


def _in_each(db, me, what, after):
    """``what`` of the messages after ``after`` that ``me`` did not hide, for the conversation of each ChatMember row of
    the statement this stands in. Asked so, each conversation's messages are read from the index on (conversation_id,
    seq), from the newest back to ``after``. Joined instead, PostgreSQL reads whole conversations: it does not know how
    few of a long one's messages come after that."""
    from app.core.models import ChatMember, ChatMessage, ChatMessageHide
    hidden = db.query(ChatMessageHide.message_id).filter(ChatMessageHide.user_id == me.id)
    return (db.query(what).filter(ChatMessage.conversation_id == ChatMember.conversation_id, ChatMessage.seq > after,
                                  ~ChatMessage.id.in_(hidden)).correlate(ChatMember))


def unread_total(db, me) -> int:
    """The Chats list's unread count (messages and missed calls), without its previews: the same conversations
    (list_for's), muted ones left out, and no message opened."""
    ids = [conv.id for conv, member in _listed(db, me) if not member.muted]
    return sum(new.total for new in _unread_counts(db, me, ids).values())


# --------------------------------------------------------------------------- messages

def _visible(db, me, member, conversation_id):
    from app.core.models import ChatMessage, ChatMessageHide
    hidden = db.query(ChatMessageHide.message_id).filter(ChatMessageHide.user_id == me.id)
    return (db.query(ChatMessage).filter(ChatMessage.conversation_id == conversation_id,
                                         ChatMessage.seq > _floor(member), ~ChatMessage.id.in_(hidden)))


def page(db, me, conversation_id, *, before=None, after=None, limit=None, people=None) -> dict:
    """A page of the conversation's messages ``me`` sees, oldest first: the newest ``limit`` (default), those before
    ``before``, or those after ``after`` (the catch-up after a nudge). ``people``: the mark of the conversation's
    people the caller has from an answer before, empty for none (without_known_people); None: who takes them as they
    are, every time."""
    from app.core.models import ChatMessage
    conv, member = membership(db, conversation_id, me.id)
    try:
        limit = max(1, min(int(limit or PAGE_LIMIT), MAX_PAGE))
    except (TypeError, ValueError):
        limit = PAGE_LIMIT
    q = _visible(db, me, member, conv.id)
    if after is not None:
        rows = q.filter(ChatMessage.seq > int(after)).order_by(ChatMessage.seq.asc()).limit(limit + 1).all()
        more = len(rows) > limit
        rows = rows[:limit]
        older = None
    else:
        if before is not None:
            q = q.filter(ChatMessage.seq < int(before))
        rows = q.order_by(ChatMessage.seq.desc()).limit(limit + 1).all()
        older = len(rows) > limit
        rows = list(reversed(rows[:limit]))
        more = False
    files = _attachments_for(db, me, [m.id for m in rows])
    # A page that ends with the newest message there is has the chat's last line in hand.
    newest = (rows[-1], len(files.get(rows[-1].id, ()))) if rows and before is None and not more else None
    conversation = as_listed(db, me, conv, member, newest=newest)
    messages = messages_out(db, me, rows, {p["id"]: p["username"] for p in conversation["members"]}, files)
    if people is not None:
        conversation = without_known_people(conversation, people)
    return {"conversation": conversation, "messages": messages, "has_older": bool(older), "has_newer": bool(more)}


def without_known_people(conversation: dict, known: str) -> dict:
    """``conversation`` for a page that keeps its people from one answer to the next: with their mark (``people``),
    and where that is the one the page names (``known``), without its ``members`` and whom ``me`` ``invited``. They
    are the most of the answer and seldom change, while every message that is read changes how far somebody has read:
    so that is no part of the mark, and is told beside it (``read``: for each of them in the order of their ids, None
    where ``me`` sees no read mark). All else that is left out is in the mark, whatever it is: what differs in one
    letter from what the page has is sent whole."""
    people = sorted(conversation["members"], key=lambda p: p["id"])
    left_out = [[{**p, "last_read_seq": 0} if "last_read_seq" in p else p for p in people],
                conversation.get("invited")]
    mark = hashlib.sha256(json.dumps(left_out).encode("ascii")).hexdigest()[:32]
    if mark != known:
        return {**conversation, "people": mark}
    kept = {key: value for key, value in conversation.items() if key not in ("members", "invited")}
    return {**kept, "people": mark, "read": [p.get("last_read_seq") for p in people]}


def messages_out(db, me, rows, known=None, files=None) -> list:
    """``rows`` as ``me`` reads them; ``known``: names the caller has just read (_names_for), and ``files``, what they
    have attached (_attachments_for), where the caller read that."""
    if not rows:
        return []
    from app.core.models import ChatMember, ChatMessage, ChatMessageHide
    names = _names_for(db, rows, known)
    if files is None:
        files = _attachments_for(db, me, [m.id for m in rows])
    reply_ids = [m.reply_to_id for m in rows if m.reply_to_id]
    replies = {}
    if reply_ids:
        # A quoted message shows only when the reader sees it themselves: not one from before they joined or
        # cleared the chat, and not one they hid.
        floors = {r.conversation_id: _floor(r) for r in db.query(ChatMember).filter(
            ChatMember.user_id == me.id, ChatMember.conversation_id.in_({m.conversation_id for m in rows})).all()}
        hidden = {r[0] for r in db.query(ChatMessageHide.message_id).filter(
            ChatMessageHide.user_id == me.id, ChatMessageHide.message_id.in_(reply_ids)).all()}
        for r in db.query(ChatMessage).filter(ChatMessage.id.in_(reply_ids)).all():
            if r.id in hidden or r.seq <= floors.get(r.conversation_id, 1 << 62):
                continue
            replies[r.id] = r
    names.update(_names_for(db, list(replies.values()), known))
    out = []
    for m in rows:
        d = message_dict(m, names, files.get(m.id, []))
        if str(m.sender_id) != str(me.id):
            d["client_id"] = None   # the sender's own name for it, for their retries
        if m.reply_to_id:
            r = replies.get(m.reply_to_id)
            if r is None or r.conversation_id != m.conversation_id:
                d["reply_to"] = {"id": str(m.reply_to_id), "missing": True}
            else:
                d["reply_to"] = _preview(r, names, 0)
        out.append(d)
    return out


def message_dict(m, names: dict, files: list) -> dict:
    deleted = m.deleted_at is not None
    text = None if deleted or m.kind != "text" else unseal(m.id, m.enc_body, "body")
    return {"id": str(m.id), "seq": int(m.seq), "conversation_id": str(m.conversation_id), "kind": m.kind,
            "sender_id": str(m.sender_id) if m.sender_id else None,
            "sender_name": names.get(str(m.sender_id)) if m.sender_id else None,
            "text": text, "system": _system_out(_system_body(m), names) if m.kind == "system" else None,
            "created_at": _iso(m.created_at), "edited_at": _iso(m.edited_at), "deleted": deleted,
            "client_id": m.client_id if m.kind == "text" else None, "files": [] if deleted else files}


def get_message(db, me, message_id):
    """(message, conversation, member) for a message ``me`` sees, else ChatError 404."""
    from app.core.models import ChatMessage, ChatMessageHide
    try:
        mid = message_id if isinstance(message_id, uuid.UUID) else uuid.UUID(str(message_id))
    except (ValueError, TypeError):
        raise ChatError(404, MESSAGE_NOT_FOUND)
    msg = db.query(ChatMessage).filter(ChatMessage.id == mid).first()
    if msg is None:
        raise ChatError(404, MESSAGE_NOT_FOUND)
    try:
        conv, member = membership(db, msg.conversation_id, me.id)
    except ChatError:
        raise ChatError(404, MESSAGE_NOT_FOUND)
    if msg.seq <= _floor(member) or db.query(ChatMessageHide.message_id).filter(
            ChatMessageHide.message_id == msg.id, ChatMessageHide.user_id == me.id).first() is not None:
        raise ChatError(404, MESSAGE_NOT_FOUND)
    return msg, conv, member


class Posted(NamedTuple):
    message: object
    conversation: object
    made: bool
    pending: list   # [(attachment source row id)] waiting for delivery


def post(db, me, conversation_id, text, *, client_id=None, reply_to=None, files=None, passwords=None,
         receipts=None) -> Posted:
    """Write ``text`` (and ``files``: [(vault_id, file_id)] of Standard vaults ``me`` may read, ``passwords`` the
    vaults' passwords by id, ``receipts`` what those gave, app/core/vault_receipts.py) in the conversation. A retry with
    the same ``client_id`` returns the message already written. The copies for the recipients are made afterwards
    (deliver_pending)."""
    from app.core.models import ChatMessage
    conv, member = membership(db, conversation_id, me.id)
    _room_open(db, conv)
    limit = int(cs.value(cs.MAX_LENGTH))
    text = clean_text(text if text is not None else "", limit=limit)
    files = list(files or [])
    if not text and not files:
        raise ChatError(400, "A message needs text or a file.")
    if client_id is not None:
        if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
            raise ChatError(400, "client_id is 8 to 64 letters, digits, '-' or '_'.")
        done = (db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id, ChatMessage.sender_id == me.id,
                                             ChatMessage.client_id == client_id).first())
        if done is not None:
            return Posted(done, conv, False, [])
    reply_id = None
    if reply_to:
        try:
            reply_id = uuid.UUID(str(reply_to))
        except (ValueError, TypeError):
            raise ChatError(400, "reply_to is a message id.")
        # Only a message ``me`` sees: never one from before they joined or cleared the chat, or one they hid.
        target = _visible(db, me, member, conv.id).filter(ChatMessage.id == reply_id).first()
        if target is None:
            raise ChatError(400, "The message you reply to is not in this conversation.")
    if conv.kind == DIRECT:
        _still_reachable(db, me, conv.id)
    in_room = conv.room_id is not None
    if not files:
        sources = []
    elif in_room:
        sources = _refs_or_busy(db, me, conv, files)
    else:
        sources = _check_files(db, me, conv, files, passwords or {}, receipts)
    conv = _locked(db, conv.id)
    if client_id is not None:
        # Again under the lock: the same message sent twice at once is written once.
        done = (db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id, ChatMessage.sender_id == me.id,
                                             ChatMessage.client_id == client_id).first())
        if done is not None:
            db.rollback()
            return Posted(done, conv, False, [])
    msg = ChatMessage(id=uuid.uuid4(), conversation_id=conv.id, sender_id=me.id, kind="text", client_id=client_id,
                      reply_to_id=reply_id)
    msg.enc_body = seal(msg.id, text, "body")
    _stamp(db, conv, msg)
    pending = []
    if sources and in_room:
        _write_ref_rows(db, me, msg, sources)
    elif sources:
        pending = _write_attachment_rows(db, me, conv, msg, sources)
    member.last_read_seq = msg.seq
    from sqlalchemy.exc import IntegrityError, OperationalError
    try:
        db.commit()
    except OperationalError as failed:
        # The database ended a wait of the commit: a reference's vault (its foreign key) held by a hold's approval
        # or undo that waits for this conversation in its turn (a deadlock), or held longer than a request waits.
        # Nothing was written: busy, to try again, as _refs_or_busy answers.
        if getattr(getattr(failed, "orig", None), "pgcode", None) not in _LOCK_NOT_HAD:
            raise
        db.rollback()
        raise ChatError(503, BUSY)
    except IntegrityError:
        db.rollback()
        done = (db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id, ChatMessage.sender_id == me.id,
                                             ChatMessage.client_id == client_id).first()) if client_id else None
        if done is not None:
            return Posted(done, conv, False, [])
        if sources and _a_file_went(db, sources):
            # A file deleted between the check and the commit (its row's foreign key refused): the file the person
            # picked is not there, which is what they are told, in the words its check would have used.
            raise ChatError(404, FILE_NOT_FOUND if in_room else FILE_GONE)
        raise
    return Posted(msg, conv, True, pending)


def _refs_or_busy(db, me, conv, files) -> list:
    """_check_refs, answered as busy (503, to try again, nothing written) when the database ended its lock on the
    files: a deletion took them in another order (a deadlock), or held one longer than a request waits."""
    from sqlalchemy.exc import OperationalError
    try:
        return _check_refs(db, me, conv, files)
    except OperationalError as failed:
        if getattr(getattr(failed, "orig", None), "pgcode", None) not in _LOCK_NOT_HAD:
            raise
        db.rollback()
        raise ChatError(503, BUSY)


def references_written(db, msg) -> list:
    """[(vault id, file id)] of the references a channel message was written with, as its rows hold them, in their
    order (a vault deleted since the commit: None)."""
    from app.core.models import ChatAttachment
    return [(str(v) if v else None, str(f)) for v, f in db.query(ChatAttachment.vault_id, ChatAttachment.sent_file_id)
            .filter(ChatAttachment.message_id == msg.id, ChatAttachment.state == "ref")
            .order_by(ChatAttachment.position).all()]


def _a_file_went(db, sources) -> bool:
    """Whether a file or a vault of ``sources`` no longer exists (read after a refused commit). Deleting a vault
    deletes its files first, so a vault gone is a file gone: the vault question is defence in depth."""
    from app.core.models import File, Vault
    files = {s.file_id for s in sources}
    vaults = {s.vault_id for s in sources}
    have_files = {r[0] for r in db.query(File.id).filter(File.id.in_(files)).all()}
    have_vaults = {r[0] for r in db.query(Vault.id).filter(Vault.id.in_(vaults)).all()}
    return have_files != files or have_vaults != vaults


def already_written(db, me, conversation_id, client_id):
    """The message ``me`` already wrote in the conversation with ``client_id`` (a retry), or None. Refused (404) for a
    conversation ``me`` is not in."""
    from app.core.models import ChatMessage
    conv, _ = membership(db, conversation_id, me.id)
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        return None
    return (db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id, ChatMessage.sender_id == me.id,
                                         ChatMessage.client_id == client_id).first())


def _still_reachable(db, me, conversation_id) -> None:
    """In a conversation between two people, the other must still be one ``me`` may message: the reach rule is the
    one in force now (narrowed since, or the account suspended, the conversation stays readable but takes nothing
    new)."""
    others = [i for i in member_ids(db, conversation_id) if str(i) != str(me.id)]
    if not others or not may_message(db, me, others):
        raise ChatError(403, "You can no longer send messages to this person.")


def _editable(msg, me, window_key: str, allow_key: str, what: str) -> None:
    if msg.kind != "text" or str(msg.sender_id) != str(me.id):
        raise ChatError(403, f"You can {what} only your own messages.")
    if msg.deleted_at is not None:
        raise ChatError(409, "This message was deleted.")
    if not cs.value(allow_key):
        raise ChatError(403, f"This vault does not let people {what} messages.")
    window = int(cs.value(window_key) or 0)
    if window and msg.created_at and datetime.utcnow() - msg.created_at > timedelta(minutes=window):
        raise ChatError(403, f"Messages can be {what}ed only within {window} minutes of sending."
                        if what == "edit" else f"Messages can be deleted for everyone only within {window} minutes.")


def edit(db, me, message_id, text):
    """Change the text of ``me``'s own message. New words are a new message to the reader: in a conversation between
    two people the other must still be one ``me`` may message, as for sending. The text is written only while the
    message is not deleted, in the same statement, so an edit racing a delete for everyone never puts text back."""
    from app.core.models import ChatMessage
    msg, conv, member = get_message(db, me, message_id)
    _room_open(db, conv)
    _editable(msg, me, cs.EDIT_WINDOW, cs.ALLOW_EDIT, "edit")
    if conv.kind == DIRECT:
        _still_reachable(db, me, conv.id)
    text = clean_text(text, limit=int(cs.value(cs.MAX_LENGTH)))
    if not text and not _has_files(db, msg.id):
        raise ChatError(400, "A message needs text; delete it instead.")
    written = (db.query(ChatMessage)
               .filter(ChatMessage.id == msg.id, ChatMessage.deleted_at.is_(None))
               .update({ChatMessage.enc_body: seal(msg.id, text, "body"), ChatMessage.edited_at: datetime.utcnow()},
                       synchronize_session=False))
    if written != 1:
        db.rollback()
        raise ChatError(409, "This message was deleted.")
    db.commit()
    db.refresh(msg)
    return msg, conv


def delete(db, me, message_id, scope: str):
    """Delete a message for ``me`` only (``me``) or for everyone (``everyone``, the sender only: the text is wiped,
    the row stays as "deleted")."""
    from app.core.models import ChatAttachment, ChatMessageHide
    msg, conv, member = get_message(db, me, message_id)
    if scope == "me":
        if db.query(ChatMessageHide.message_id).filter(ChatMessageHide.message_id == msg.id,
                                                      ChatMessageHide.user_id == me.id).first() is None:
            from sqlalchemy.exc import IntegrityError
            db.add(ChatMessageHide(message_id=msg.id, user_id=me.id))
            try:
                db.commit()
            except IntegrityError:      # hidden by a second request meanwhile: hidden all the same
                db.rollback()
        return msg, conv
    if scope != "everyone":
        raise ChatError(400, "scope is 'me' or 'everyone'.")
    if msg.kind == "system":
        raise ChatError(403, "A line the vault wrote cannot be deleted for everyone.")
    _room_open(db, conv)
    _editable(msg, me, cs.DELETE_WINDOW, cs.ALLOW_DELETE_ALL, "delete")
    if one_at_a_time.as_it_stands(db, msg) is None:
        raise ChatError(404, "No such message.")
    _editable(msg, me, cs.DELETE_WINDOW, cs.ALLOW_DELETE_ALL, "delete")        # deleted while this waited
    msg.enc_body = None
    msg.deleted_at = datetime.utcnow()
    # The attachment rows go (their names with them); the copies already delivered are the recipients' files.
    db.query(ChatAttachment).filter(ChatAttachment.message_id == msg.id).delete(synchronize_session=False)
    db.commit()
    return msg, conv


def _has_files(db, message_id) -> bool:
    from app.core.models import ChatAttachment
    return db.query(ChatAttachment.id).filter(ChatAttachment.message_id == message_id).first() is not None


# --------------------------------------------------------------------------- files

class Source(NamedTuple):
    vault_id: uuid.UUID
    file_id: uuid.UUID
    name: str
    mime: Optional[str]
    size: int


def _sharing_on(db) -> bool:
    from app.core import policy_settings, settings_store
    try:
        blob = settings_store.global_settings(db) or {}
    except Exception:  # noqa: BLE001
        blob = {}
    try:
        return bool(policy_settings.in_force(policy_settings.SHARING_KEY, blob))
    except Exception:  # noqa: BLE001 -- unreadable counts as the most closed
        return False


def _may_share(db, me) -> bool:
    """Whether ``me`` may create an internal share with at least one active share type (its create-allowlist:
    blocked people, allowed people and departments, everyone else when it enrols new users). A file sent in a chat
    gives its recipients a copy, which is more than a share gives, so a person an administrator keeps from sharing
    sends no files either. Unreadable counts as no."""
    from app.core import sharing_policy
    from app.core.models import ShareTag, user_groups
    try:
        groups = [str(r[0]) for r in db.query(user_groups.c.group_id).filter(user_groups.c.user_id == me.id)]
        for tag in db.query(ShareTag).filter(ShareTag.is_active.is_(True)).all():
            # A share type that only lets people view, or allows no download, does not stand for giving a copy.
            if getattr(tag, "force_view_only", False) or getattr(tag, "max_downloads_cap", None) == 0:
                continue
            allowlist = {"is_active": tag.is_active, "blocked_user_ids": tag.blocked_user_ids,
                         "allowed_user_ids": tag.allowed_user_ids,
                         "allowed_department_ids": tag.allowed_department_ids,
                         "auto_enroll_new_users": tag.auto_enroll_new_users}
            if sharing_policy.user_can_create_with_tag(allowlist, me.id, groups):
                return True
    except Exception:  # noqa: BLE001 -- the most closed answer
        return False
    return False


def _check_files(db, me, conv, files, passwords, receipts=None) -> list:
    """Each file of ``files`` as a Source, after asking what a download asks (the vault's permission and password,
    a Standard vault, a file without a password of its own) and that the recipients may be sent files."""
    from app.core.authorization import PermissionService
    from app.core.models import File
    from app.core import file_expiry
    from app.services.vault_service import VaultService
    from app.core.endpoint_permissions import endpoint_permission_denial
    if conv.room_id is not None:                  # post sends a room's channel to _check_refs; never copies there
        raise ChatError(409, "Files in a room are kept in the room's own vault, not sent from yours.")
    if not cs.value(cs.ATTACHMENTS):
        raise ChatError(403, "Sending files in messages is turned off on this vault.")
    if not _sharing_on(db):
        raise ChatError(403, "Sharing is turned off on this vault, so files cannot be sent.")
    # Sending a file gives its recipients a copy to keep: what a download gives, so it asks the download permission
    # the copy and download routes ask.
    if endpoint_permission_denial(db, me, "FILE_DOWNLOAD") is not None:
        raise ChatError(403, "Your account may not download files, so it may not send them either.")
    if not _may_share(db, me):
        raise ChatError(403, "Your account may not share files, so it may not send them in a chat.")
    most = int(cs.value(cs.MAX_FILES))
    if len(files) > most:
        raise ChatError(400, f"A message carries at most {most} files.")
    others = _others_now(db, conv.id, me)
    _refuse_strangers_for_files(db, me, others)
    _refuse_who_cannot_receive(db, others)
    _refuse_too_many_copies([Source(None, None, "", None, 0)] * len(files), others)
    service = VaultService(db, PermissionService(db))
    seen = set()
    out = []
    opened = {}
    for item in files:
        try:
            vault_id, file_id = uuid.UUID(str(item[0])), uuid.UUID(str(item[1]))
        except (ValueError, TypeError, IndexError):
            raise ChatError(400, "Each file is a vault id and a file id.")
        if (vault_id, file_id) in seen:
            continue
        seen.add((vault_id, file_id))
        if vault_id not in opened:
            opened[vault_id] = _open_vault(service, vault_id, me, passwords.get(str(vault_id)),
                                           (receipts or {}).get(str(vault_id)))
        vault = opened[vault_id]
        if getattr(vault, "room_id", None) is not None:
            raise ChatError(409, "Files of a secure room stay in the room.")
        if getattr(vault, "type", "standard") != "standard":
            raise ChatError(400, "Files of zero-knowledge vaults cannot be sent in a chat yet.")
        f = db.query(File).filter(File.id == file_id, File.vault_id == vault_id).first()
        if f is None or file_expiry.is_expired(f):
            raise ChatError(404, FILE_GONE)
        if f.password_hash:
            raise ChatError(400, "A file with a password of its own cannot be sent in a chat.")
        try:
            service._resolve_download(f.id, me, None, False)
        except Exception:  # noqa: BLE001 -- answered as a file the sender may not send
            raise ChatError(403, "You may not send one of the files you picked.")
        out.append(Source(vault_id, file_id, f.original_name or f.name or "file", f.mime_type,
                          int(f.size_bytes or 0)))
    _refuse_too_many_copies(out, others)
    return out


def _refuse_too_many_copies(sources, others) -> None:
    """At most MAX_COPIES_PER_MESSAGE copies (files times recipients) and MAX_COPY_BYTES_PER_MESSAGE of them."""
    if len(sources) * len(others) > MAX_COPIES_PER_MESSAGE:
        raise ChatError(400, f"A message makes at most {MAX_COPIES_PER_MESSAGE} copies (files times the people who "
                             f"get them). Send fewer files, or send them to fewer people.")
    if sum(s.size for s in sources) * len(others) > MAX_COPY_BYTES_PER_MESSAGE:
        raise ChatError(400, "These files are too large to send to this many people at once. Send fewer files, or "
                             "send them to fewer people.")


# The answer when someone in the conversation may not be sent files: under the everyone reach because they take files
# only from their contacts or the department scope leaves them out; under the directory's rules also because they do
# not let strangers find them.
FILES_REFUSED = ("Files cannot be sent to everyone in this conversation: the choices of someone here, or the vault's "
                 "rules, do not let you share files with them.")


def _refuse_strangers_for_files(db, me, others) -> None:
    if not others:
        return
    allowed = may_message(db, me, others, files=True)
    if any(str(o) not in allowed for o in others):
        raise ChatError(403, FILES_REFUSED)


def _refuse_who_cannot_receive(db, others) -> None:
    """Each copy goes into its recipient's main vault. Someone who may not have one now (vault creation taken away
    from them, or only zero-knowledge vaults allowed them) cannot receive one, even into a main vault they already
    have: the sender is told here, at Send, before anything is written. Their copy would fail with the same reason
    (_deliver_one). The text does not say which rule it is."""
    from app.core import default_vault
    from app.core.models import User
    if not others:
        return
    people = db.query(User).filter(User.id.in_([uuid.UUID(str(o)) for o in others])).all()
    if any(default_vault.refusal_to_receive(db, person) is not None for person in people):
        if len(others) == 1:
            raise ChatError(403, "Files cannot be sent to this person: their account has no main vault to receive "
                                 "files in.")
        raise ChatError(403, "Files cannot be sent to everyone in this conversation: someone here has no main vault "
                             "to receive files in.")


def _open_vault(service, vault_id, me, password, receipt=None):
    from app.services.vault_service import (InvalidPasswordError, PasswordRequiredError, RateLimitExceededError,
                                            VaultNotFoundError)
    from app.core.authorization import PermissionDeniedError, ResourceNotFoundError
    try:
        return service.get_vault(vault_id, me, password, require_password=True, receipt=receipt)
    except PasswordRequiredError:
        raise ChatError(401, "A vault you picked files from needs its password.")
    except InvalidPasswordError:
        raise ChatError(401, "The password of a vault you picked files from is wrong.")
    except RateLimitExceededError:
        raise ChatError(429, "Too many vault password attempts. Please try again later.")
    except (VaultNotFoundError, PermissionDeniedError, ResourceNotFoundError):
        raise ChatError(404, "A vault you picked files from is not there.")


def _check_refs(db, me, conv, files, *, lock=True) -> list:
    """Each file of ``files`` as a Source, for a secure room's channel, where a file is not copied: the message points
    at it where it is. A file of this channel's vault or of a room-wide vault of the same room, which ``me`` may read,
    live, and without a password of its own; anything else is no such file, in the same words whatever the reason.

    Nothing of what a copy asks (sharing turned on, the share types, who accepts files, the copies' sizes, the second
    factor a share asks) is asked: a reference gives no one anything new. Everyone who reads the channel reads its
    vault and the room-wide vaults, and a channel's vault never becomes another channel's, so an internal-only
    channel's files never reach a channel people from outside read. The files are read FOR KEY SHARE, so none can be
    deleted before the message is written (``lock``; not for a check that writes nothing, check_files).

    Who may send at all (the room, the channel, a temporary credential, the room's second factor) was asked by
    membership() before this, and a vault that fits the channel is one its reader reads: the vault_powers question is
    defence in depth, reached only if the sender lost the channel or the room between the two (a removal committed
    meanwhile), and then answered as any file out of reach."""
    from app.core import file_expiry, rooms
    from app.core.models import File, Vault
    if not cs.value(cs.ATTACHMENTS):
        raise ChatError(403, "Sending files in messages is turned off on this vault.")
    most = int(cs.value(cs.MAX_FILES))
    if len(files) > most:
        raise ChatError(400, f"A message carries at most {most} files.")
    readable: dict = {}
    picked = []
    for item in files:
        try:
            vault_id, file_id = uuid.UUID(str(item[0])), uuid.UUID(str(item[1]))
        except (ValueError, TypeError, IndexError):
            raise ChatError(400, "Each file is a vault id and a file id.")
        if (vault_id, file_id) in picked:
            continue
        if vault_id not in readable:
            vault = db.query(Vault).filter(Vault.id == vault_id).first()
            fits = vault is not None and vault.is_active and _in_channels_reach(vault, conv.id, conv.room_id)
            powers = rooms.vault_powers(db, me, vault) if fits else None
            readable[vault_id] = bool(powers and powers.get("read"))
        if not readable[vault_id]:
            raise ChatError(404, FILE_NOT_FOUND)
        picked.append((vault_id, file_id))
    # Every file in one statement, locked in the order of their ids whatever the order they were picked in: two
    # messages never wait for each other, and a deletion that takes the files in another order is ended by the
    # database rather than left waiting (post answers it as busy).
    # Only files of the vaults just found readable are locked: a file named with another vault's id is never waited
    # for, and is no such file as before.
    q = (db.query(File).filter(File.id.in_({f for _, f in picked}), File.vault_id.in_({v for v, _ in picked}),
                               file_expiry.live_clause()).order_by(File.id))
    if lock and db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update(read=True, key_share=True)
    found = {f.id: f for f in q.all()}
    out = []
    for vault_id, file_id in picked:
        f = found.get(file_id)
        if f is None or f.vault_id != vault_id:
            raise ChatError(404, FILE_NOT_FOUND)
        if f.password_hash:
            raise ChatError(400, "A file with a password of its own cannot be sent in a chat.")
        out.append(Source(vault_id, file_id, f.original_name or f.name or "file", f.mime_type,
                          int(f.size_bytes or 0)))
    return out


def _in_channels_reach(vault, conversation_id, room_id) -> bool:
    """Whether ``vault`` is one a message of the channel ``conversation_id`` (of room ``room_id``) may point into: a
    vault of the same room, room-wide or the channel's own."""
    return (vault is not None and room_id is not None and vault.room_id == room_id
            and (vault.channel_id is None or vault.channel_id == conversation_id))


NO_CHANNEL_UPLOAD = "You cannot add files to this channel's files."
# The upload's own words for someone without the permission to upload files (endpoint_permissions).
NO_UPLOAD_PERMISSION = ("You do not have permission to access this resource. Required permission: FILE_UPLOAD")


def check_files(db, me, conversation_id, files, *, uploads=()) -> None:
    """Whether a message of a secure room's channel may carry ``files`` (references, [(vault_id, file_id)]) and
    ``uploads``, the files from the computer ([(size in bytes, extension)]), asked before anything is uploaded or
    written: the web app asks it at Send, so a refusal leaves nothing behind (no file uploaded, no channel vault made).
    Raises the first refusal, in the words the steps after it would use; writes nothing and locks nothing.

    Of the files from the computer only their size and extension are known here (never a name), which is all the
    upload judges them by: _check_channel_uploads asks what the upload asks. The upload itself asks it all again."""
    conv, _member = membership(db, conversation_id, me.id)
    if conv.room_id is None:
        raise ChatError(400, "Only a room's channel checks its files before a message is sent.")
    _room_open(db, conv)
    if not cs.value(cs.ATTACHMENTS):
        raise ChatError(403, "Sending files in messages is turned off on this vault.")
    uploads = [(max(0, int(size or 0)), _extension(ext)) for size, ext in uploads]
    most = int(cs.value(cs.MAX_FILES))
    # Counted as the send counts them: one reference for each file named, one for each file uploaded.
    if len(files) + len(uploads) > most:
        raise ChatError(400, f"A message carries at most {most} files.")
    if files:
        _check_refs(db, me, conv, files, lock=False)
    if uploads:
        _check_channel_uploads(db, me, conv, uploads)


def _extension(ext) -> str:
    """The part of a file's name after its last dot, from what the web app sent, as the upload reads it: without the
    control characters it takes out of a name (init_chunked_upload), lowercased (upload_policy.file_ext), nothing
    else taken away."""
    kept = "".join(c for c in str(ext or "") if ord(c) >= 32 and ord(c) != 127)
    return kept.rsplit(".", 1)[-1].lower()


def _check_channel_uploads(db, me, conv, uploads) -> None:
    """What the upload asks of each file from the computer (app/api/api_server.py, init_chunked_upload), asked of
    ``uploads`` ([(size, extension)]) before any is sent, in its words and its order: ``me`` may make the channel's
    vault when it has none; ``me`` may upload files; the vault, when it is there, takes files from ``me``; the vault
    takes files of each type and of each size; and the vault's own size limit, the room's space, the deployment's
    storage limit and the free space the storage keeps leave room for them all. A size over the largest file is
    refused before the room's space is asked. The room's space is asked of the files together, as the uploads one
    after another would meet it: so someone who may upload into the channel learns from the answer whether the room
    has room for up to MAX_FILES files (chat_settings, 10 unless set, at most 50) of the largest size, where one
    upload tells of one such file."""
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import endpoint_permissions, rooms
    from app.core.models import Vault
    vault = db.query(Vault).filter(Vault.channel_id == conv.id).first()
    if vault is None:
        # Making the channel's vault is the page's first step. As rooms.channel_vault makes it: a standard vault,
        # which one required to make zero-knowledge vaults does not make.
        why = rooms.vault_type_refusal(db, me)
        if why:
            raise ChatError(403, rooms.CHANNEL_REQUIRES_ZERO_KNOWLEDGE if why == rooms.REQUIRES_ZERO_KNOWLEDGE else why)
    # The permission to upload files, which the upload asks before the vault. Someone from outside holds none, and in
    # a room vault they reach the room stands in for it, as it will in the channel's vault made for them
    # (endpoint_permissions.ROOM_FILE_GROUPS).
    denied = endpoint_permissions.endpoint_permission_denial(db, me, "FILE_UPLOAD",
                                                             {"vault_id": vault.id if vault is not None else None})
    if denied and not (vault is None and rooms.is_external(me)):
        raise ChatError(403, NO_UPLOAD_PERMISSION)
    if vault is not None:
        powers = rooms.vault_powers(db, me, vault)
        if not (vault.is_active and powers and powers.get("write")):
            raise ChatError(403, NO_CHANNEL_UPLOAD)
    allowed, largest = api._upload_policy(db)
    owner = None
    if vault is not None:
        largest, owner = api._owner_file_size(db, vault, largest)
    total = sum(size for size, _ext in uploads)
    try:
        for size, ext in uploads:
            api._enforce_file_type(f"file.{ext}" if ext else "file", allowed)
            if size > largest:
                raise HTTPException(status_code=413, detail=api._file_size_detail(
                    size, largest, owner, me, f"File exceeds maximum size of {largest // (1024 * 1024)}MB"))
        if vault is not None and vault.size_limit and (vault.total_size_bytes or 0) + total > vault.size_limit:
            raise HTTPException(status_code=413, detail="File would exceed the vault size limit")
        limit = rooms.storage_limit()
        if limit is not None and total > 0 and rooms.storage_used(db, conv.room_id) + total > limit:
            raise HTTPException(status_code=413, detail=rooms.storage_text(limit))
        api._enforce_deployment_storage_quota(db, total)
        api._enforce_free_space(total)
    except HTTPException as exc:
        raise ChatError(exc.status_code, exc.detail) from None


def _write_ref_rows(db, me, msg, sources) -> None:
    """One row per file, held by the sender, pointing at the file where it is; every reader of the channel sees it."""
    from app.core.models import ChatAttachment
    for pos, src in enumerate(sources):
        row = ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=me.id, vault_id=src.vault_id,
                             file_id=src.file_id, sent_file_id=src.file_id, size_bytes=src.size, state="ref",
                             position=pos)
        row.enc_meta = _meta(row.id, src)
        db.add(row)


def _meta(row_id, src: Source) -> str:
    return seal(row_id, json.dumps({"name": src.name, "mime": src.mime}), "meta")


def _write_attachment_rows(db, me, conv, msg, sources) -> list:
    """The sender's row for each file, and a waiting row for each recipient; returns the waiting rows' ids."""
    from app.core.models import ChatAttachment
    # Read again under the conversation's lock (post takes it before this): a person added since the files were
    # checked is asked the same question first. A deactivated member gets no waiting row: their copy could never be
    # made.
    others = _others_now(db, conv.id, me)
    _refuse_strangers_for_files(db, me, others)
    _refuse_too_many_copies(sources, others)
    pending = []
    for pos, src in enumerate(sources):
        row = ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=me.id, vault_id=src.vault_id,
                             file_id=src.file_id, sent_file_id=src.file_id, size_bytes=src.size, state="source",
                             position=pos)
        row.enc_meta = _meta(row.id, src)
        db.add(row)
        for uid in others:
            wait = ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=uid, size_bytes=src.size,
                                  state="pending", position=pos, source_file_id=src.file_id)
            wait.enc_meta = _meta(wait.id, src)
            db.add(wait)
            pending.append(wait.id)
    return pending


# Copies a worker makes before it turns to the next sender's (deliver_later).
DELIVERY_BATCH = 10


class _TakingTurns:
    """The delivery workers' queue, taken in turns by sender: each sender's batches wait in their own line, and the
    workers serve the lines in rotation, one batch from each. So one person who sends many large files waits behind
    their own sends, never in front of everyone else's."""

    def __init__(self):
        from collections import OrderedDict, deque
        self._lines = OrderedDict()           # sender -> deque of (ids, on_changed)
        self._deque = deque
        self._ready = threading.Condition()

    def put(self, sender, item) -> None:
        with self._ready:
            line = self._lines.get(sender)
            if line is None:
                line = self._lines[sender] = self._deque()
            line.append(item)
            self._ready.notify()

    def get(self):
        with self._ready:
            while not self._lines:
                self._ready.wait()
            sender, line = next(iter(self._lines.items()))
            item = line.popleft()
            del self._lines[sender]
            if line:                          # the sender's next batch waits at the back of the rotation
                self._lines[sender] = line
            return item


_deliveries = None
_deliveries_turn = threading.Lock()
_in_hand: set = set()       # the copies this process has taken on and not finished; under _deliveries_turn


def deliver_later(attachment_ids, on_changed, *, sender=None) -> None:
    """Hand ``attachment_ids`` to this process's delivery workers and return at once. At most DELIVERY_WORKERS copies
    are made at a time, in threads of their own, so a burst of sends neither takes the threads that answer requests
    nor runs hundreds of copies at once; the copies go in batches of DELIVERY_BATCH, the senders' batches in turns
    (_TakingTurns). ``on_changed(conversation_id)`` is called (in a worker) for each conversation whose files changed,
    once a batch. A copy the process did not reach before stopping is taken up again by the next one
    (finish_deliveries); one it already has in hand is not taken on twice."""
    global _deliveries
    with _deliveries_turn:
        ids = [aid for aid in dict.fromkeys(attachment_ids) if aid not in _in_hand]
        _in_hand.update(ids)
        if _deliveries is None:
            _deliveries = _TakingTurns()
            for n in range(DELIVERY_WORKERS):
                threading.Thread(target=_delivery_worker, name=f"chat-delivery-{n}", daemon=True).start()
    for start in range(0, len(ids), DELIVERY_BATCH):
        _deliveries.put(str(sender), (ids[start:start + DELIVERY_BATCH], on_changed))


def _delivery_worker() -> None:
    while True:
        ids, on_changed = _deliveries.get()
        try:
            for cid in deliver_pending(ids):
                try:
                    on_changed(cid)
                except Exception:  # noqa: BLE001 -- the page catches up by itself
                    pass
        except Exception:  # noqa: BLE001 -- deliver_pending never raises; a worker never dies
            pass
        finally:
            with _deliveries_turn:
                _in_hand.difference_update(ids)


def deliver_pending(attachment_ids) -> list:
    """Make each waiting recipient's copy: the file read as its sender may read it, written into the recipient's
    default vault's Shared folder as the recipient. Returns the ids of the conversations whose files changed, those of
    copies that could not be made among them: the sender and the recipient are told of these too. Never raises."""
    return list({cid for cid in map(_deliver_in_tries, attachment_ids) if cid})


def _deliver_in_tries(aid):
    """One waiting copy, tried up to DELIVERY_TRIES times, each try in a session of its own. A try begins at the
    copy's row, and a copy, its row and what the Shared folder says of it are written in one transaction, so nothing
    arrives twice. A copy no try could make says so (``error``); when even that cannot be written, it stays waiting and
    finish_deliveries takes it up again. The conversation whose files changed, or None. Never raises: one copy that
    cannot be made must not stop the others."""
    from app.core.database import get_db_context
    from app.core.safe_log import log_failure
    stopped = None
    for attempt in range(DELIVERY_TRIES):
        if attempt:
            time.sleep(DELIVERY_PAUSES[attempt - 1])
        try:
            with get_db_context() as db:
                return _deliver_one(db, aid)
        except Exception as exc:  # noqa: BLE001 -- tried again, then said
            stopped = exc
    log_failure("a chat attachment was not delivered", stopped)
    try:
        with get_db_context() as db:
            return _fail(db, aid, "error")
    except Exception:  # noqa: BLE001 -- the database cannot be written: it stays waiting
        return None


def finish_deliveries(p):
    """The pruner's job over copies nobody is making: the process that had them stopped, or could not write what became
    of them. Each is handed to this process's workers again; one whose message is older than PENDING_GIVES_UP is given
    up (``interrupted``), and both sides' pages are told. Without it a copy a restart cut off looked for an hour as if
    it were on its way, and its sender was never told that it did not arrive."""
    from app.core.models import ChatAttachment, ChatMessage
    from app.core.retention import JobResult
    with p.transaction() as db:
        waiting = (db.query(ChatAttachment.id, ChatMessage.created_at, ChatMessage.sender_id)
                   .join(ChatMessage, ChatMessage.id == ChatAttachment.message_id)
                   .filter(ChatAttachment.state == "pending", ChatMessage.created_at < p.now - LEFT_BEHIND_AFTER)
                   .order_by(ChatMessage.created_at, ChatAttachment.position).limit(LEFT_BEHIND_AT_ONCE).all())
    with _deliveries_turn:
        left = [row for row in waiting if row.id not in _in_hand]
    again: dict = {}
    for row in left:
        if not _given_up(row.created_at, p.now):
            again.setdefault(row.sender_id, []).append(row.id)
        elif p.time_left():
            with p.transaction() as db:
                cid = _fail(db, row.id, "interrupted")
            if cid:
                tell_files_changed(cid)
    for sender, ids in again.items():
        deliver_later(ids, tell_files_changed, sender=sender)
    return JobResult()


def _given_up(written, now) -> bool:
    """Whether a copy still waiting for a message ``written`` then is given up by ``now``."""
    return written is not None and now - written > PENDING_GIVES_UP


def tell_files_changed(cid) -> None:
    """Tell a conversation's members that its files changed, from a worker or a job: a session of its own."""
    from app.core import database
    with database.get_db_context() as db:
        members = member_ids(db, cid)
        guarded = asks_second_factor(db, cid)
    nudge(members, cid, "update", second_factor=guarded)


def _fail(db, aid, reason: str):
    from app.core.models import ChatMessage
    row = _waiting_row(db, aid)
    if row is None:
        return None
    row.state, row.reason, row.file_id, row.vault_id, row.source_file_id = "failed", reason, None, None, None
    cid = db.query(ChatMessage.conversation_id).filter(ChatMessage.id == row.message_id).scalar()
    db.commit()
    return cid


def _waiting_row(db, aid):
    """The row of a copy still waiting, locked until the transaction ends (PostgreSQL) and read as it is then; None
    once the copy was made or failed, or the row went."""
    from app.core.models import ChatAttachment
    q = db.query(ChatAttachment).filter(ChatAttachment.id == aid, ChatAttachment.state == "pending").populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        q = q.with_for_update()
    return q.first()


class _Withdrawn(Exception):
    """The copy written is no longer wanted: nothing of it stays."""


def _deliver_one(db, aid):
    """Make the copy of the waiting row ``aid``, or write why there is none; the conversation whose files changed.

    The file is written first, holding no lock. Its row, the attachment's, what the Shared folder says of it (who sent
    it, from where) and its record in the audit log are then one transaction (finalize_streaming_upload), so a copy is
    there whole or not at all. That transaction takes its locks in the one order: the recipient's main vault, the rows
    of the two people, the conversation, the attachment (_still_wanted). The deletion of the vault or of either account
    begins with the first of them it needs, so it comes wholly before the copy or wholly after."""
    import hashlib
    from app.core import default_vault
    from app.core.authorization import PermissionService
    from app.core.models import ChatAttachment, ChatMessage, File, SharedItem, User
    from app.services.vault_service import StorageLimitExceeded, FileTooLargeError, VaultService
    row = db.query(ChatAttachment).filter(ChatAttachment.id == aid).first()
    if row is None:
        return None
    msg = db.query(ChatMessage).filter(ChatMessage.id == row.message_id).first()
    if row.state != "pending":
        # Settled by a try whose answer was lost: the pages may not know.
        return msg.conversation_id if msg is not None else None
    if msg is None or msg.deleted_at is not None:
        return _fail(db, aid, "withdrawn")
    sender = db.query(User).filter(User.id == msg.sender_id).first() if msg.sender_id else None
    recipient = db.query(User).filter(User.id == row.holder_id).first()
    source = db.query(File).filter(File.id == row.source_file_id).first() if row.source_file_id else None
    if recipient is None or not recipient.is_active:
        return _fail(db, aid, "recipient_gone")
    if sender is None or not _still_sending(db, msg, sender, recipient.id):
        return _fail(db, aid, "withdrawn")
    if source is None:
        return _fail(db, aid, "source_gone")
    why = default_vault.refusal_to_receive(db, recipient)
    if why is not None:
        return _fail(db, aid, why)
    try:
        target = default_vault.ensure(db, recipient, via="chat")
    except default_vault.Unavailable as why:
        return _fail(db, aid, why.reason)
    service = VaultService(db, PermissionService(db))
    name = source.original_name or source.name or "file"
    try:
        service._refuse_a_copy_without_room(target.vault_id, int(source.size_bytes or 0), user=recipient)
        reader = service.open_download_stream(source.id, sender, allow_share=False)
    except (StorageLimitExceeded, FileTooLargeError):
        return _fail(db, aid, "no_room")
    except DBAPIError:                  # the database, not the file: tried again
        raise
    except Exception:  # noqa: BLE001 -- the sender can no longer read it
        return _fail(db, aid, "source_gone")
    try:
        file_info, ctx = service.upload_file_streaming(target.vault_id, name, recipient,
                                                       folder_id=target.shared_folder_id, mime_type=source.mime_type)
        hasher = hashlib.sha256()
        with ctx:
            for chunk in reader.chunks():
                hasher.update(chunk)
                ctx.write_chunk(chunk)
        total = ctx.total_bytes
    finally:
        reader.close()
    # Read before the copy's transaction, which reads everything again: a source file deleted meanwhile still has its
    # row in what is recorded.
    conversation_id, sender_id, recipient_id = msg.conversation_id, sender.id, recipient.id
    facts = {"source_file_id": str(source.id), "source_vault_id": str(source.vault_id),
             "dest_vault_id": str(target.vault_id), "recipient_user_id": str(recipient_id),
             "resource_id": str(conversation_id)}
    made = None

    def under_lock():
        nonlocal made
        made = _still_wanted(db, aid, conversation_id, sender_id, recipient_id)
        if made is None:
            raise _Withdrawn()

    def with_row(new_file):
        made.state, made.reason, made.source_file_id = "delivered", None, None
        made.vault_id, made.file, made.sent_file_id = target.vault_id, new_file, new_file.id
        db.add(SharedItem(file=new_file, holder_id=recipient_id, sender_id=sender_id,
                          conversation_id=conversation_id, via="chat"))
        db.add(_record_of(db, sender, {**facts, "new_file_id": str(new_file.id)}))
    try:
        # A name the folder has already: the copy takes the first free "name (2).ext", chosen as its row is written, so
        # files of one name sent at once all arrive.
        service.finalize_streaming_upload(file_info, total, hasher.hexdigest(), rename_on_clash=True,
                                          under_lock=under_lock, with_row=with_row)
    except (StorageLimitExceeded, FileTooLargeError):
        return _fail(db, aid, "no_room")
    except _Withdrawn:
        return _fail(db, aid, "withdrawn")
    except Exception:
        # Its bytes go, unless a row names them after all, or nobody can say yet (the commit may still come).
        service.remove_unrecorded(file_info)
        raise
    return conversation_id


def _still_wanted(db, aid, conversation_id, sender_id, recipient_id):
    """The attachment's row when the copy just written stays, asked in the transaction that writes its file's row, once
    the vault's row is locked. None when the message was deleted for everyone meanwhile (which removes the rows), the
    recipient removed, or the sender no longer able to send.

    What decides is locked, then read again. The rows of the two people first, their keys alone (FOR KEY SHARE, as the
    rows written below name them): the deletion of an account holds its row while it waits for the conversations of
    the person's places. Then the conversation, as post, add_members and remove_member take it, so a removal is either
    seen here or waits until the copy is there. Then the attachment's own row."""
    from app.core import settings_store
    from app.core.models import ChatMessage, User
    db.expire_all()
    settings_store.forget(db)
    people = db.query(User).filter(User.id.in_([sender_id, recipient_id])).order_by(User.id).populate_existing()
    if db.get_bind().dialect.name == "postgresql":
        people = people.with_for_update(read=True, key_share=True)
    sender = {user.id: user for user in people.all()}.get(sender_id)
    if sender is None or _lock(db, conversation_id) is None:
        return None
    row = _waiting_row(db, aid)
    msg = db.query(ChatMessage).filter(ChatMessage.id == row.message_id).first() if row is not None else None
    wanted = msg is not None and msg.deleted_at is None and _still_sending(db, msg, sender, recipient_id)
    return row if wanted else None


def _record_of(db, sender, facts: dict):
    """The audit row of one delivered copy, as a file copy's: the file it came from, the vault it went to and the new
    file's id, so a file a chat carried can be followed from its source to every copy. The sender is the actor.
    Written in the copy's own transaction, so there is one for each copy: after it, a sender whose account was deleted
    at that moment made the row impossible to write, and the copy was taken for one that failed."""
    from app.services.audit_logger import AuditLogger
    return AuditLogger(db).build_row(action="chat_file_delivered", status="success", user=sender,
                                     resource_type="file", resource_id=facts["new_file_id"], details=facts)


def _still_sending(db, msg, sender, recipient_id) -> bool:
    """Whether a copy of ``msg``'s file still goes to ``recipient_id``, asked before the copy is written and again
    as its row is: files in messages and sharing still on for the vault, the sender's account active and still allowed
    to send files (to download them, and a share type that admits them, as at Send), and the recipient's account
    active and still in the conversation. So an administrator who turns sharing off stops the copies still waiting."""
    from app.core.endpoint_permissions import endpoint_permission_denial
    from app.core.models import ChatMember, User
    if not cs.value(cs.ATTACHMENTS) or not _sharing_on(db):
        return False
    if (not sender.is_active or endpoint_permission_denial(db, sender, "FILE_DOWNLOAD") is not None
            or not _may_share(db, sender)):
        return False
    if db.query(User.id).filter(User.id == recipient_id, User.is_active == True).first() is None:  # noqa: E712
        return False
    return db.query(ChatMember.user_id).filter(ChatMember.conversation_id == msg.conversation_id,
                                               ChatMember.user_id == recipient_id).first() is not None


def _shown_to(me_id):
    """Which attachment rows a reader sees of the messages they read: those they hold (the file they sent, their copy)
    and, in a secure room's channel only, every reference (``ref``), whoever sent it. A reference never shows in a
    person chat, nor a row someone else holds anywhere. The query must join the message's conversation."""
    from sqlalchemy import and_, or_
    from app.core.models import ChatAttachment, ChatConversation
    return or_(and_(ChatAttachment.holder_id == me_id, ChatAttachment.state != "ref"),
               and_(ChatAttachment.state == "ref", ChatConversation.room_id.isnot(None)))


def _attachments_for(db, me, message_ids) -> dict:
    """{message id: [attachment as ``me`` sees it]}. A reference says whether ``me`` may open and download it, from
    what the room lets them do in its vault, asked once per vault on the page; one in a vault they no longer read
    says nothing of where it is. A copy ``me`` received says whether it is still in their Shared folder
    (``in_shared``), asked once for the page, and whether they may move it to another folder (``can_move``: a move
    needs the right to delete files). A file ``me`` sent says who did not get it (``undelivered``)."""
    from app.core import rooms
    from app.core.models import ChatAttachment, ChatConversation, ChatMessage, Vault
    if not message_ids:
        return {}
    rows = (db.query(ChatAttachment, ChatMessage.created_at)
            .join(ChatMessage, ChatMessage.id == ChatAttachment.message_id)
            .join(ChatConversation, ChatConversation.id == ChatMessage.conversation_id)
            .filter(ChatAttachment.message_id.in_(message_ids), _shown_to(me.id))
            .order_by(ChatAttachment.position).all())
    out: dict = {}
    now = datetime.utcnow()
    expired = _expired_files(db, [a.file_id for a, _ in rows
                                  if a.file_id and a.state in ("source", "delivered", "ref")])
    vault_ids = {a.vault_id for a, _ in rows if a.state == "ref" and a.file_id and a.vault_id}
    vaults = {v.id: v for v in db.query(Vault).filter(Vault.id.in_(vault_ids)).all()} if vault_ids else {}
    powers = {vid: rooms.vault_powers(db, me, vault) for vid, vault in vaults.items()}
    downloads = bool(powers) and _may_download_files(db, me)
    # Each reference only in the reach of its own channel (as _check_refs wrote it): any other is out of reach.
    homes = {r[0]: (r[1], r[2]) for r in db.query(ChatMessage.id, ChatConversation.id, ChatConversation.room_id)
             .join(ChatConversation, ChatConversation.id == ChatMessage.conversation_id)
             .filter(ChatMessage.id.in_({a.message_id for a, _ in rows if a.vault_id in powers}))} if powers else {}
    in_shared = _in_shared_folder(db, {a.file_id for a, _ in rows
                                       if a.state == "delivered" and a.holder_id == me.id and a.file_id})
    missed = _undelivered(db, me, rows, now)
    asked: dict = {}
    reached: dict = {}
    for a, written in rows:
        item = attachment_dict(a, written=written, now=now, me_id=me.id)
        if a.state == "source":
            item["undelivered"] = missed.get((a.message_id, a.position), [])
        if a.file_id in expired:
            _out_of_reach(item, gone=True)
        elif (a.state in ("source", "delivered") and a.holder_id == me.id and item["available"] and a.vault_id
              and not _reaches(db, me, a.vault_id, reached)):
            _out_of_reach(item, gone=False)     # the sender lost the vault the file was sent from, say
        elif a.state == "ref" and item["available"]:
            power = powers.get(a.vault_id)
            if not (power and power.get("read") and _in_channels_reach(vaults[a.vault_id], *homes[a.message_id])):
                _out_of_reach(item, gone=False)
            else:
                item["can_download"] = bool(power.get("download")) and downloads
                item["vault_label"] = _vault_label(vaults[a.vault_id])
        if a.state == "delivered" and a.holder_id == me.id and item["available"]:
            item["in_shared"] = a.file_id in in_shared
            item["can_move"] = _may_move_files(db, me, a.vault_id, asked)
        out.setdefault(a.message_id, []).append(item)
    return out


def _undelivered(db, me, rows, now) -> dict:
    """{(message id, place in it): the people who did not get their copy of that file}, for the files ``me`` sent among
    ``rows``. Of each the id, the username, and whether sending it again may help (``again``: the delivery broke off).
    Why a copy could not be made otherwise (no room, no main vault) is about the recipient's account, so only the
    recipient reads it."""
    from app.core.models import ChatAttachment, User
    sent = {a.message_id: written for a, written in rows if a.state == "source" and a.holder_id == me.id}
    if not sent:
        return {}
    out: dict = {}
    for mid, place, state, reason, uid, name in (
            db.query(ChatAttachment.message_id, ChatAttachment.position, ChatAttachment.state, ChatAttachment.reason,
                     User.id, User.username).join(User, User.id == ChatAttachment.holder_id)
            .filter(ChatAttachment.message_id.in_(list(sent)), ChatAttachment.state.in_(("failed", "pending")))
            .order_by(User.username).all()):
        if state == "failed" or _given_up(sent[mid], now):
            out.setdefault((mid, place), []).append(
                {"id": str(uid), "username": name, "again": state == "pending" or reason in ("error", "interrupted")})
    return out


def _reaches(db, me, vault_id, reached: dict) -> bool:
    """Whether ``me`` may still open ``vault_id``, as opening the attachment asks (open_attachment), asked once per
    vault for the page: a card offers nothing its action would then refuse."""
    if vault_id not in reached:
        from app.core.authorization import PermissionService
        reached[vault_id] = PermissionService(db).can_access_vault(me, vault_id)
    return reached[vault_id]


def _may_move_files(db, me, vault_id, asked: dict) -> bool:
    """Whether ``me`` may move a file within ``vault_id`` (the vault's move route needs the right to delete files),
    asked once per vault for the page."""
    if vault_id not in asked:
        from app.core.endpoint_permissions import endpoint_permission_denial
        asked[vault_id] = endpoint_permission_denial(db, me, "FILE_DELETE", {"vault_id": vault_id}) is None
    return asked[vault_id]


def _in_shared_folder(db, file_ids) -> set:
    """The ids among ``file_ids`` of files that sit in a Shared folder (a default vault's system folder): one query."""
    from app.core.models import File, SystemFolder
    if not file_ids:
        return set()
    return {r[0] for r in db.query(File.id).join(SystemFolder, SystemFolder.folder_id == File.folder_id)
            .filter(File.id.in_(file_ids), SystemFolder.role == "shared").all()}


def _vault_label(vault) -> str:
    """How a reference names the room vault its file is in: a channel's vault is "Channel files"."""
    from app.core import rooms
    return rooms.CHANNEL_VAULT_NAME if vault.channel_id is not None else (vault.name or rooms.ROOM_VAULT_NAME)


def _expired_files(db, file_ids) -> set:
    """The ids among ``file_ids`` of files that have expired (none while expiry is not enforced): one query."""
    from app.core import file_expiry
    from app.core.models import File
    if not file_ids or not file_expiry.enforcement_enabled():
        return set()
    return {r[0] for r in db.query(File.id).filter(File.id.in_(set(file_ids)), file_expiry.expired_clause()).all()}


def _may_download_files(db, me) -> bool:
    """Whether ``me`` may download files at all, as the download asks (the FILE_DOWNLOAD permission). Someone from
    outside holds no permission group: in a room vault they reach, the room decides instead (vault_powers)."""
    from app.core import rooms
    from app.core.endpoint_permissions import endpoint_permission_denial
    return rooms.is_external(me) or endpoint_permission_denial(db, me, "FILE_DOWNLOAD") is None


def _out_of_reach(item: dict, *, gone: bool) -> dict:
    """An attachment its holder can no longer open: ``gone`` when its file was deleted, expired or moved to another
    vault, else the holder no longer reaches the vault it is in. Nothing says where it is."""
    item.update({"available": False, "gone": gone, "can_download": False, "vault_id": None, "file_id": None})
    return item


def _attachment_counts(db, me_id, message_ids) -> dict:
    """{message id: how many of its attachments ``me_id`` sees} (_shown_to)."""
    from sqlalchemy import func
    from app.core.models import ChatAttachment, ChatConversation, ChatMessage
    if not message_ids:
        return {}
    return {r[0]: int(r[1]) for r in db.query(ChatAttachment.message_id, func.count(ChatAttachment.id))
            .join(ChatMessage, ChatMessage.id == ChatAttachment.message_id)
            .join(ChatConversation, ChatConversation.id == ChatMessage.conversation_id)
            .filter(ChatAttachment.message_id.in_(message_ids), _shown_to(me_id))
            .group_by(ChatAttachment.message_id).all()}


def attachment_dict(a, *, written=None, now=None, me_id=None) -> dict:
    """An attachment row as a message shows it. ``sent``: the row is the reader's (``me_id``) own: the file they sent,
    or a reference they made."""
    meta = {}
    raw = unseal(a.id, a.enc_meta, "meta")
    if raw:
        try:
            meta = json.loads(raw) or {}
        except ValueError:
            meta = {}
    state = a.state
    reason = a.reason if state == "failed" else None
    if state == "pending" and _given_up(written, now or datetime.utcnow()):
        state, reason = "failed", "interrupted"
    # A row that points at a file: the file sent, a copy kept, a file referenced where it is.
    held = state in ("source", "delivered", "ref")
    return {"id": str(a.id), "name": meta.get("name") or "file", "mime": meta.get("mime"),
            "size": int(a.size_bytes or 0), "state": state, "reason": reason,
            "available": bool(a.file_id) and held,
            # The file of a copy kept is gone once its row lost the file (deleted, or moved to another vault).
            "gone": held and not a.file_id,
            # A copy is its holder's own: they may always download it.
            "can_download": bool(a.file_id) and held,
            "vault_id": str(a.vault_id) if a.vault_id and held else None,
            "file_id": str(a.file_id) if a.file_id and held else None,
            "sent": state == "source" or (state == "ref" and me_id is not None and str(a.holder_id) == str(me_id))}


def open_attachment(db, me, attachment_id) -> dict:
    """Where the file of an attachment ``me`` holds is now: its vault, folder and file, and whether the vault asks a
    password; refused (404) for one ``me`` does not hold or whose file has gone. A reference in a room's channel
    opens for every reader of the channel (_open_reference)."""
    from app.core import default_vault
    from app.core.models import ChatAttachment, ChatMessage, File, Folder, Vault
    try:
        aid = uuid.UUID(str(attachment_id))
    except (ValueError, TypeError):
        raise ChatError(404, "No such file.")
    row = db.query(ChatAttachment).filter(ChatAttachment.id == aid).first()
    if row is not None and row.state == "ref":
        return _open_reference(db, me, row)
    if row is None or row.holder_id != me.id:
        raise ChatError(404, "No such file.")
    msg = db.query(ChatMessage).filter(ChatMessage.id == row.message_id).first()
    if msg is None:
        raise ChatError(404, "No such file.")
    conv, member = membership(db, msg.conversation_id, me.id)
    # Only from a message ``me`` still sees (not one they hid, nor one from before they cleared the chat); the copy
    # itself stays theirs in Shared, where they open it as any file.
    if _visible(db, me, member, conv.id).filter(ChatMessage.id == msg.id).first() is None:
        raise ChatError(404, "No such file.")
    out = attachment_dict(row, written=msg.created_at)
    if out["state"] not in ("source", "delivered"):
        out.update({"available": False, "vault_id": None, "file_id": None})
        return out
    from app.core import file_expiry
    f = db.query(File).filter(File.id == row.file_id).first() if row.file_id else None
    if f is None or file_expiry.is_expired(f):
        return _out_of_reach(out, gone=True)
    # Where it is now, only while ``me`` may still read that vault (a sender may have lost a shared vault, a
    # recipient may have moved the copy to a vault of someone else's): otherwise it is out of their reach.
    from app.core.authorization import PermissionService
    if not PermissionService(db).can_access_vault(me, f.vault_id):
        return _out_of_reach(out, gone=False)
    vault = db.query(Vault).filter(Vault.id == f.vault_id).first()
    folder_name = None
    if f.folder_id:
        folder = db.query(Folder).filter(Folder.id == f.folder_id).first()
        folder_name = folder.name if folder is not None else None
    out.update({"available": True, "vault_id": str(f.vault_id), "file_id": str(f.id),
                "folder_id": str(f.folder_id) if f.folder_id else None, "folder_name": folder_name,
                "name": f.original_name or f.name or out["name"], "mime": f.mime_type or out["mime"],
                "size": int(f.size_bytes or 0), "vault_has_password": bool(vault and vault.password_hash),
                # Whether the page may draw a small picture of it by itself: only a file in a vault of ``me``'s own
                # with no password. One reached through someone else's vault or a share is never fetched unasked
                # (a share counts its previews).
                "thumbnail": bool(vault is not None and vault.owner_id == me.id and not vault.password_hash),
                "vault_name": vault.name if vault is not None and vault.type == "standard" else None,
                "folder_role": default_vault.system_role(db, f.folder_id)})
    return out


# The files a card may draw a small picture of by itself: the pictures a browser shows, at most this large.
THUMBNAIL_TYPES = re.compile(r"image/(png|jpe?g|gif|webp|avif|bmp)", re.IGNORECASE)
THUMBNAIL_MAX = 8 * 1024 * 1024


def _open_reference(db, me, row) -> dict:
    """Where the file a reference points at is now, for a reader of the room's channel it was sent in: the reader's
    way into the conversation asked as for any message (the room, the channel, the second factor, a message they
    still see), else no such file. A file deleted, moved to another vault or expired is gone; one in a vault the
    reader no longer reads is out of reach and says nothing of where it is. The name is the one sealed when it was
    sent."""
    from app.core import default_vault, file_expiry, rooms
    from app.core.models import ChatConversation, ChatMessage, File, Folder, Vault
    msg = db.query(ChatMessage).filter(ChatMessage.id == row.message_id).first()
    conv = db.query(ChatConversation).filter(ChatConversation.id == msg.conversation_id).first() if msg else None
    if conv is None or conv.room_id is None:
        raise ChatError(404, FILE_NOT_FOUND)
    try:
        conv, member = membership(db, conv.id, me.id)
    except ChatError as exc:
        # Whatever the gate says (secure rooms turned off, a temporary credential or administrator, not in the
        # channel), no such file, as for any other id; only the room's second factor is said, to someone in the
        # channel, who signs in again with it.
        if exc.status == 403 and exc.detail == rooms.SECOND_FACTOR:
            raise
        raise ChatError(404, FILE_NOT_FOUND)
    if _visible(db, me, member, conv.id).filter(ChatMessage.id == msg.id).first() is None:
        raise ChatError(404, FILE_NOT_FOUND)
    out = attachment_dict(row, written=msg.created_at, me_id=me.id)
    f = db.query(File).filter(File.id == row.file_id).first() if row.file_id else None
    if f is None or file_expiry.is_expired(f):
        return _out_of_reach(out, gone=True)
    vault = db.query(Vault).filter(Vault.id == f.vault_id).first()
    powers = rooms.vault_powers(db, me, vault) if _in_channels_reach(vault, conv.id, conv.room_id) else None
    if not (powers and powers.get("read")):
        return _out_of_reach(out, gone=False)
    folder_name = None
    if f.folder_id:
        folder = db.query(Folder).filter(Folder.id == f.folder_id).first()
        folder_name = folder.name if folder is not None else None
    mime = f.mime_type or out["mime"]
    size = int(f.size_bytes or 0)
    out.update({"available": True, "vault_id": str(f.vault_id), "file_id": str(f.id),
                "folder_id": str(f.folder_id) if f.folder_id else None, "folder_name": folder_name,
                "mime": mime, "size": size, "vault_has_password": bool(vault.password_hash),
                "can_download": bool(powers.get("download")) and _may_download_files(db, me),
                # A room vault takes no shares, so a small picture counts no share's preview: drawn for a picture
                # of a type a browser shows and no larger than THUMBNAIL_MAX.
                "thumbnail": bool(THUMBNAIL_TYPES.fullmatch(mime or "") and size <= THUMBNAIL_MAX
                                  and not vault.password_hash),
                "vault_name": _vault_label(vault),
                "folder_role": default_vault.system_role(db, f.folder_id)})
    return out


# --------------------------------------------------------------------------- the live part

def _facts(db, conversation_id) -> tuple:
    """What a nudge about ``conversation_id`` must know of its room, in one statement: (whether its frames may reach
    only sessions that signed in with a second factor, whether it is the channel of a secure room that is not open,
    the room's id). A conversation outside rooms: (False, False, None). A room that cannot be found: (True, True, its
    id). No such conversation, or nothing that can be read: (True, None, None), the second factor asked, and whether
    the room is open and which it is not known."""
    from app.core.models import ChatConversation, Room
    try:
        cid = conversation_id if isinstance(conversation_id, uuid.UUID) else uuid.UUID(str(conversation_id))
        row = (db.query(ChatConversation.room_id, Room.id, Room.require_second_factor, Room.state)
               .outerjoin(Room, Room.id == ChatConversation.room_id)
               .filter(ChatConversation.id == cid).first())
    except Exception:  # noqa: BLE001 -- not known: held from sessions without the second factor
        return True, None, None
    if row is None:
        return True, None, None
    room_id, found, required, state = row
    if room_id is None:
        return False, False, None
    if found is None:
        return True, True, room_id
    return bool(required), state != "active", room_id


def asks_second_factor(db, conversation_id) -> bool:
    """Whether the frames about ``conversation_id`` may reach only sessions that signed in with a second factor: it
    is the channel of a secure room that asks for one, or that cannot be told (no such conversation, a room that
    cannot be read, the database not answering). A conversation outside rooms, or the channel of a room that does
    not ask, does not (socket_frames.frame_for)."""
    return _facts(db, conversation_id)[0]


def second_factor_of(db, conversation_id) -> bool:
    """asks_second_factor in ``db``, or in a session of its own when ``db`` is None (a job, a worker); True when that
    cannot be read."""
    if db is not None:
        return asks_second_factor(db, conversation_id)
    from app.core import database
    try:
        with database.get_db_context() as own:
            return asks_second_factor(own, conversation_id)
    except Exception:  # noqa: BLE001 -- not known: held from sessions without the second factor
        return True


def _from_this_vault(db, user_ids) -> list:
    """Those of ``user_ids`` who are not people from outside the vault (accounts that are gone go too); none when
    that cannot be read."""
    from app.core.models import RoleEnum, User
    try:
        ids = [u if isinstance(u, uuid.UUID) else uuid.UUID(str(u)) for u in user_ids]
        inside = {str(r[0]) for r in db.query(User.id).filter(User.id.in_(ids), User.role != RoleEnum.EXTERNAL).all()}
    except Exception:  # noqa: BLE001 -- not known: nobody is told, and the pages catch up by themselves
        return []
    return [u for u in user_ids if str(u) in inside]


def _audience(db, user_ids, conversation_id, second_factor, tell_outside=False):
    """Whom a nudge about ``conversation_id`` goes to, whether it asks for a second factor (``second_factor`` when
    the caller read it, else read now), and the id of the secure room it is a channel of (or None). Nobody from outside
    the vault hears of a secure room that is not open: it is closed to them (its channels, its files, and what goes on
    in them). ``tell_outside``: they are told even so (the room's closing itself, once, so that their open pages read
    it again and let it go)."""
    asks, not_open, room_id = _facts(db, conversation_id)
    if not_open and not tell_outside:
        user_ids = _from_this_vault(db, user_ids)
    return user_ids, asks if second_factor is None else second_factor, room_id


def nudge(user_ids, conversation_id, kind: str, *, seq: Optional[int] = None, actor=None,
          message_id=None, db=None, second_factor: Optional[bool] = None, tell_outside: bool = False,
          room_id=None) -> None:
    """A chat nudge to each of ``user_ids``' own sessions: the conversation, the kind of change (``message``,
    ``update``, ``read``, ``typing``, ``members``), a sequence number, the acting account and a message id. No
    text. Each also says whether the conversation asks for a second factor (``second_factor``, read before the
    conversation was deleted; else read now with ``db``, or a session of its own), which the socket reads and does
    not pass on. About a channel of a secure room it carries the room's id, so that the page knows which list to read
    again (``room_id`` when the channel was deleted, else read now). People from outside the vault are left out of a
    nudge about a secure room that is not open, unless ``tell_outside`` (_audience). Best-effort: never raises."""
    from app.core import socket_frames
    try:
        from app.api.api_server import _publish_to_each
        user_ids = list(user_ids)
        if not user_ids:
            return
        if db is not None:
            user_ids, second_factor, found = _audience(db, user_ids, conversation_id, second_factor, tell_outside)
        else:
            from app.core import database
            try:
                with database.get_db_context() as own:
                    user_ids, second_factor, found = _audience(own, user_ids, conversation_id, second_factor,
                                                               tell_outside)
            except Exception:  # noqa: BLE001 -- not known: held from sessions without the second factor
                second_factor, found = True if second_factor is None else second_factor, None
        room_id = found or room_id
        event = {"type": "chat", "chat_event": kind, "conversation_id": str(conversation_id),
                 socket_frames.SECOND_FACTOR_KEY: bool(second_factor)}
        if seq is not None:
            event["seq"] = int(seq)
        if actor is not None:
            event["actor_id"] = str(actor)
        if message_id is not None:
            event["message_id"] = str(message_id)
        if room_id is not None:
            event["room_id"] = str(room_id)
        _publish_to_each(user_ids, event)
    except Exception as exc:  # noqa: BLE001 -- the page catches up by itself
        print(f"⚠ chat nudge not published: {type(exc).__name__}")


# --------------------------------------------------------------------------- retention

def prune_messages(p, *, model=None):
    """Messages older than chat_retention_days; nothing while it is 0 (keep them), nor while the audit chain cannot
    give it. What a hold keeps of them records that they expired, not that someone deleted them."""
    from app.core import retention
    from app.core import settings_registry as registry
    from app.core.models import ChatMessage
    model = model or ChatMessage
    days = cs.retention_days()
    if days is None:
        registry._say("The pruner's chat job waits for the audit chain")
        return retention.JobResult()
    if not days:
        return retention.JobResult()
    cut = p.now - timedelta(days=days)
    return p.delete_in_batches(model, retention.deletable(model, p.now, model.created_at < cut), model.created_at,
                               reason="expired")


def _iso(when) -> Optional[str]:
    return when.isoformat() + "Z" if when else None
