"""The chat's routes (app/core/chat.py), for signed-in people; a temporary credential is refused on every one.

Every route answers 403 while the chat is turned off (chat_enabled). A conversation or message the caller is not a
member of answers 404, the same as one that does not exist. Sending, typing signals, starting conversations and
searching people are limited per account, failing closed while the limiter cannot be reached.

Message text never reaches the server's log or the audit log: the audit rows of the chat say what happened (a
conversation started, people added or removed, a message deleted for everyone, files sent and to how many people),
never what was written. The row of an administrator who starts a conversation or adds people to a group also holds the
account ids of those people (_named_by_an_administrator).
"""
from __future__ import annotations

import heapq
import itertools
import threading
import time
import uuid
from contextlib import contextmanager
from typing import List, Literal, Optional

from fastapi import Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import chat
from app.core import chat_settings as cs
from app.core import long_lists, made_aside
from app.core import push_notices
from app.core import rooms as rooms_core
from app.core import search as search_core
from app.core.database import get_db
from app.core.models import User
from app.core.response_hash_utils import ITEMS, JsonList, JsonListWithETag

router = api_router(tags=["Chat"])


def _raise(exc: chat.ChatError):
    raise HTTPException(status_code=exc.status, detail=exc.detail)


def _as_it_stands(answer: dict) -> JSONResponse:
    """``answer`` of the chat, made of texts, numbers, true, false, None, lists and dicts and nothing else, written so:
    a chat's many people are not looked through for what is not (response_hash_utils.JsonList ``plain``)."""
    return JSONResponse(answer)


def _ready(user) -> None:
    try:
        chat.require(user)
    except chat.ChatError as exc:
        _raise(exc)


def _ready_in(user) -> None:
    """For a route that names a conversation, a message or a file of one: a temporary credential and an inactive
    account are refused here, and chat.membership decides the rest for the conversation named (the chat's rules for a
    chat of the Chats page, the room's for a secure room's channel, which people from outside the vault may reach)."""
    if getattr(user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="A temporary credential cannot use the chat.")
    if not getattr(user, "is_active", False):
        raise HTTPException(status_code=403, detail="This account is not active.")


UNAVAILABLE = "The chat is temporarily unavailable."
TOO_MANY = "Too many requests; please slow down."


def _charge(user, limits, *, frees: bool = False) -> bool:
    """Count a request against ``limits``, and say whether it was counted. Refused (503) while the counts cannot be
    kept (their store away), but a request that only frees something (``frees``: a leave) then goes through uncounted
    (False), since refusing it would only keep taken what it frees."""
    from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter, retry_after_seconds
    limit, window, prefix = limits
    try:
        allowed, _, reset = rate_limiter.check_rate_limit(identifier=str(user.id), limit=limit, window=window,
                                                          prefix=prefix, fail_open=False)
    except RateLimiterUnavailable:
        if frees:
            return False
        raise HTTPException(status_code=503, detail=UNAVAILABLE)
    if not allowed:
        raise HTTPException(status_code=429, detail=TOO_MANY,
                            headers={"Retry-After": str(retry_after_seconds(reset, window))})
    return True


def _audit_by_server(db, action: str, *, resource_id=None, details=None) -> None:
    """An audit row the server writes on its own: no person and no address, and nothing of whichever request it
    happens in. Best-effort: never raises."""
    import contextvars
    try:
        contextvars.Context().run(_server_audit_write, db, action, str(resource_id) if resource_id else None,
                                  details or {})
    except Exception:  # noqa: BLE001 -- what was done stands without its row
        pass


def _server_audit_write(db, action: str, resource_id, details) -> None:
    from app.services.audit_logger import AuditLogger
    AuditLogger(db).log_action(action=action, status="success", resource_type="chat", resource_id=resource_id,
                               details=details)


def _audit(db, request, user, action: str, *, resource_id=None, details=None) -> None:
    """``request`` None: the server's own doing (a ring whose time ran out), with no address to record."""
    try:
        from app.api.api_server import get_client_ip
        from app.services.audit_logger import AuditLogger
        ip = get_client_ip(request) if request is not None else None
        AuditLogger(db).log_action(action=action, status="success", user=user, ip_address=ip,
                                   resource_type="chat", resource_id=str(resource_id) if resource_id else None,
                                   details=details or {})
    except Exception:  # noqa: BLE001 -- what was done stands without its row, as a contact's change does
        pass


def _named_by_an_administrator(user, ids) -> dict:
    """``{"user_ids": [...]}`` for the audit row of an administrator who starts a conversation, adds people to one or
    withdraws an invitation: whom they brought together, whatever address they are signed in at. Nothing for anybody
    else: whom a person talks with is not written into a log their administrators read."""
    from app.core.admin_power import holds_admin_role
    return {"user_ids": sorted(str(i) for i in ids)} if holds_admin_role(user) else {}


def _invited_count(invited) -> dict:
    """``{"invited": n}`` for the audit row of people added where some were invited instead."""
    return {"invited": len(invited)} if invited else {}


def _tell_invited(user, conversation_id, invited) -> None:
    """The notice in the bell of each person ``user`` invited to a group: who asks, never the group's name, which is
    kept sealed. Given once for a group, whatever becomes of the invitation (group_invites)."""
    from app.api.api_server import _notify_users
    from app.core import group_invites
    if invited:
        _notify_users(invited, group_invites.NOTICE, title=f"{user.username} invited you to a group chat",
                      body="Open Chats to accept or decline.", target=group_invites.NOTICE_TARGET,
                      dedup_prefix=f"{group_invites.NOTICE}:{conversation_id}", once=True)


def _tell_waiting(conversation_id, ids, **known) -> None:
    """The pages of people invited to a group read their list again: the invitation went, or the group has another
    name. It names nobody, as the answer to an invitation does not."""
    chat.nudge(ids, conversation_id, "members", **known)


def _forget_invitation(user_id, conversation_id) -> None:
    """An invitation answered or withdrawn leaves no notice in the bell."""
    from app.api.api_server import _forget_notice
    from app.core import group_invites
    _forget_notice(user_id, f"{group_invites.NOTICE}:{conversation_id}:{user_id}")


def _members(db, conversation_id) -> list:
    return chat.member_ids(db, conversation_id)


def _others(db, conversation_id, me_id) -> list:
    return [m for m in chat.member_ids(db, conversation_id) if str(m) != str(me_id)]


# --------------------------------------------------------------------------- settings and people

@router.get("/chat/config")
def chat_config(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What the web app needs to offer the chat: whether this account may use it (``available``, and ``reason``
    when not) and the deployment's chat settings that shape the page, with the people search's discovery mode."""
    from app.core import contacts
    why = chat.refusal(current_user)
    settings = cs.config()
    try:
        settings["discovery"] = contacts.policy(db).discovery
    except Exception:  # noqa: BLE001 -- the page's hint only
        settings["discovery"] = None
    from app.core import chat_presence
    # ``channels``: whether the account reaches secure rooms' channels (app/core/rooms.py), also when the Chats page
    # is not its (an account from outside the vault).
    return {"available": why is None, "reason": why, "settings": settings, "me": str(current_user.id),
            "show_online": chat_presence.shows(current_user),
            "channels": rooms_core.refusal(current_user) is None}


class MyChat(BaseModel):
    show_online: Optional[bool] = None


@router.put("/chat/me")
def update_my_chat(body: MyChat, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    """The caller's own chat choices: ``show_online``, whether the people they talk with see when they are online
    (hiding it also hides everyone else's from them, and shows nobody that they are typing or what they have read:
    chat_presence). Recorded as ``privacy_changed``."""
    from app.core import chat_presence
    _ready(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    user = db.query(User).filter(User.id == current_user.id).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    from app.core import one_at_a_time
    if (body.show_online is not None and chat_presence.shows(user) != body.show_online
            and one_at_a_time.as_it_stands(db, user) is not None and chat_presence.shows(user) != body.show_online):
        old = chat_presence.shows(user)
        user.chat_show_online = None if body.show_online else False
        db.commit()
        if not body.show_online:
            chat_presence.unmark(user.id)
        _audit(db, request, user, "privacy_changed", resource_id=user.id,
               details={"changes": {"chat_show_online": {"old": old, "new": bool(body.show_online)}}})
    return {"show_online": chat_presence.shows(user)}


@router.post("/chat/presence")
def presence(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The caller's page is here (sent about once a minute while it is open): marks the caller online for a short
    time, unless they hide it, and answers which of the people they share a conversation with are online now:
    ``{"enabled", "shown", "online": [ids]}``. Nothing is stored."""
    from app.core import chat_presence
    _ready(current_user)
    _charge(current_user, chat_presence.LIMIT)
    return chat_presence.heartbeat(db, current_user)


@router.delete("/chat/presence")
def presence_gone(current_user: User = Depends(get_current_user)):
    """The caller's page is closing or signing out: stop showing them as online now rather than when the mark
    expires."""
    from app.core import chat_presence
    _ready(current_user)
    chat_presence.unmark(current_user.id)
    return {"status": "gone"}


@router.get("/chat/people")
async def chat_people(request: Request, q: str = Query("", max_length=255),
                      current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The people the caller may message whose name starts with ``q`` (the deployment's discovery rules and each
    person's choice, or the administrator's override for the chat): ``{"people": [{"id", "username",
    "contact"}]}``. With an empty ``q``, the caller's contacts."""
    from app.core import contacts
    started = contacts.clock()
    try:
        _ready(current_user)
        _charge(current_user, chat.SEARCH_LIMIT)
        # The reading runs off the event loop, as the search box's does: a slow directory holds up no other request.
        # So does the reading of the rules that say whether the lookup is charged.
        if await run_in_threadpool(search_core.charges_lookup, db, current_user, q):
            # A name typed is a lookup of a person: where it may find a stranger, charged to the caller's address
            # too, as the search box charges it.
            from app.api.api_server import _charge_lookup
            _charge_lookup(current_user, request)
        return {"people": await run_in_threadpool(chat.search_people, db, current_user, q)}
    finally:
        # Answered no sooner than the lookup's least time, found or not.
        await contacts.answer_no_sooner(started)


# --------------------------------------------------------------------------- conversations

class NewConversation(BaseModel):
    people: List[str] = Field(default_factory=list, max_length=500)
    usernames: List[str] = Field(default_factory=list, max_length=chat.MAX_USERNAMES)
    title: Optional[str] = Field(default=None, max_length=400)


class ConversationChange(BaseModel):
    title: Optional[str] = Field(default=None, max_length=400)
    muted: Optional[bool] = None


class People(BaseModel):
    people: List[str] = Field(default_factory=list, max_length=500)
    usernames: List[str] = Field(default_factory=list, max_length=chat.MAX_USERNAMES)


def _charge_names(db, current_user, request, usernames) -> None:
    """People given by their exact username are looked up as the search looks them up: charged so too, where a
    stranger may be found (search_core.strangers_looked_up)."""
    if usernames and search_core.strangers_looked_up(db, current_user):
        from app.api.api_server import _charge_lookup
        _charge_lookup(current_user, request)


@contextmanager
def _names_answered(usernames):
    """For a request that names people by username: its answer, found or refused, comes no sooner than the lookup's
    least time after it began (contacts.held_no_sooner), so how long it takes does not tell a name that names nobody
    from one the rule leaves out. A request naming none is answered as it comes."""
    from app.core import contacts
    if not usernames:
        yield
        return
    started = contacts.clock()
    try:
        yield
    finally:
        contacts.held_no_sooner(started)


# A route here runs in a thread, so with so few people in its answer only the writing of it holds the others up, a few
# milliseconds, and it is made as it stands. With more it is made aside (app/core/made_aside.py).
AT_ONCE_PEOPLE = 1000
# What a person takes in the text of such an answer, about: their id, their name, how far they have read. A chat takes
# long_lists.ROW_TEXT beside its people, for its ids and its last line. The rows they are read as take four times that.
PERSON_TEXT = 256


def _text_of(session, people) -> int:
    """The bytes the answer that names ``people``, a query of (chat, person), takes until it is sent, about."""
    from sqlalchemy import distinct, func
    named = people.subquery()
    chats, many = session.query(func.count(distinct(named.c.conversation_id)), func.count()).select_from(named).one()
    return chats * long_lists.ROW_TEXT + many * PERSON_TEXT


def _made_aside(request, db, user, people, make):
    """The answer of ``make(session, who)`` where ``people(session, who)``, the query of the people in it (_text_of),
    gives more than AT_ONCE_PEOPLE; None where it is short."""
    from app.api.api_server import _let_in_again
    if made_aside.at_most(people(db, user), AT_ONCE_PEOPLE):
        return None
    who, let_in = user.id, _let_in_again(request)
    db.close()
    return made_aside.InOneGo(who, let_in, lambda session, user: _text_of(session, people(session, user)), make,
                              kept=long_lists.ROW_TEXT // PERSON_TEXT)


@router.get("/chat/conversations")
def list_conversations(current_user: User = Depends(get_current_user), db: Session = Depends(get_db),
                       request: Request = None):
    """The caller's conversations, newest first, each with its members, last message and unread count; and the groups
    they are invited to (``invitations``: the group's name and who asked, nothing more of it). With an ETag: a page
    asks for the list at every return to it, and is told 304 where nothing in it changed."""
    from app.core import group_invites
    _ready(current_user)

    def make(session, user):
        _ready(user)
        shape = {"conversations": [ITEMS], "invitations": group_invites.waiting_for(session, user)}
        return JsonListWithETag(request, shape, plain=True), ([one] for one in chat.one_by_one(session, user))
    aside = _made_aside(request, db, current_user, chat.people_listed, make)
    if aside is not None:
        return aside
    answer, items = make(db, current_user)
    for some in items:
        answer.add(some)
    return answer.answer()


@router.post("/chat/conversations")
def start_conversation(body: NewConversation, request: Request, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """One person and no title: the direct conversation with them (the one already there, or a new one). A title,
    or more than one person: a new group. People are given by account id (``people``) or by their exact username
    (``usernames``); under the directory's rules an id whose name the caller could not find counts as nobody
    (chat._given). Only people the caller may message are added, or invited where they ask to be asked first
    (``invited``: their ids); a direct conversation with one the caller may not message is answered as nobody by that
    name (404). A request that names usernames is answered no sooner than the lookup's
    least time, whatever they name (_names_answered)."""
    with _names_answered(body.usernames):
        _ready(current_user)
        _charge(current_user, chat.CREATE_LIMIT)
        _charge_names(db, current_user, request, body.usernames)
        invited: list = []
        try:
            if len(body.people) + len(body.usernames) == 1 and not (body.title or "").strip():
                conv, made = chat.open_direct(db, current_user, (body.people or [None])[0],
                                              username=(body.usernames or [None])[0])
            else:
                conv, made = chat.create_group(db, current_user, body.title, body.people, body.usernames,
                                               invited=invited), True
        except chat.ChatError as exc:
            _raise(exc)
    if made:
        _audit(db, request, current_user, "chat_conversation_started", resource_id=conv.id,
               details={"kind": conv.kind, "people": len(chat.member_ids(db, conv.id)), **_invited_count(invited),
                        **_named_by_an_administrator(current_user,
                                                     [*_others(db, conv.id, current_user.id), *invited])})
        chat.nudge(_others(db, conv.id, current_user.id), conv.id, "members", seq=conv.last_seq,
                   actor=current_user.id, db=db)
        _tell_invited(current_user, conv.id, invited)
    _, member = chat.membership(db, conv.id, current_user.id)
    return {"conversation": chat.conversation_dict(db, current_user, conv, member), "made": made, "invited": invited}


@router.get("/chat/conversations/{conversation_id}")
def get_conversation(conversation_id: uuid.UUID, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db), request: Request = None):
    """One conversation, as the list has it (chat.as_listed): what a page asks for when it is told of a change."""
    def seat_of(session, user):
        _ready_in(user)
        try:
            return chat.membership(session, conversation_id, user.id)
        except chat.ChatError as exc:
            _raise(exc)

    def make(session, user):
        one = chat.as_listed(session, user, *seat_of(session, user))
        return JsonList({"conversation": ITEMS}, plain=True), ([one],)
    seat = seat_of(db, current_user)
    return _made_aside(request, db, current_user, lambda session, _user: chat.people_of(session, conversation_id),
                       make) or _as_it_stands({"conversation": chat.as_listed(db, current_user, *seat)})


@router.patch("/chat/conversations/{conversation_id}")
def change_conversation(conversation_id: uuid.UUID, body: ConversationChange, request: Request,
                        current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Rename a group (any member), or mute or unmute the conversation for the caller."""
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        if "title" in body.model_fields_set and body.title is not None:
            conv = chat.rename(db, current_user, conversation_id, body.title)
            chat.nudge(_members(db, conv.id), conv.id, "message", seq=conv.last_seq, actor=current_user.id, db=db)
            from app.core import group_invites
            _tell_waiting(conv.id, group_invites.waiting(db, conv.id), db=db)
        if body.muted is not None:
            chat.set_muted(db, current_user, conversation_id, body.muted)
            # The caller's other sessions: a muted conversation is in none of their numbers.
            chat.nudge([current_user.id], conversation_id, "read", actor=current_user.id, db=db)
        conv, member = chat.membership(db, conversation_id, current_user.id)
    except chat.ChatError as exc:
        _raise(exc)
    return {"conversation": chat.conversation_dict(db, current_user, conv, member)}


@router.post("/chat/conversations/{conversation_id}/members")
def add_people(conversation_id: uuid.UUID, body: People, request: Request,
               current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Add people the caller may message, given by account id (chat._given) or by their exact username, to a group
    the caller owns; answered no sooner than the lookup's least time when it names usernames (_names_answered). Those
    who ask to be asked first are invited instead (``invited``: their ids; app/core/group_invites.py)."""
    with _names_answered(body.usernames):
        _ready_in(current_user)
        _charge(current_user, chat.CREATE_LIMIT)
        _charge_names(db, current_user, request, body.usernames)
        invited: list = []
        try:
            added = chat.add_members(db, current_user, conversation_id, body.people, body.usernames, invited=invited)
            conv, member = chat.membership(db, conversation_id, current_user.id)
        except chat.ChatError as exc:
            _raise(exc)
    _audit(db, request, current_user, "chat_people_added", resource_id=conv.id,
           details={"added": len(added), **_invited_count(invited),
                    **_named_by_an_administrator(current_user, [*added, *invited])})
    if added:
        chat.nudge(_members(db, conv.id), conv.id, "members", seq=conv.last_seq, actor=current_user.id, db=db)
    _tell_invited(current_user, conv.id, invited)
    return {"conversation": chat.conversation_dict(db, current_user, conv, member), "added": added,
            "invited": invited}


@router.post("/chat/invitations/{conversation_id}/accept")
def accept_invitation(conversation_id: uuid.UUID, request: Request, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """Join the group the caller was invited to."""
    from app.core import group_invites
    _ready(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        conv = group_invites.accept(db, current_user, conversation_id)
        conv, member = chat.membership(db, conv.id, current_user.id)
    except chat.ChatError as exc:
        _raise(exc)
    _audit(db, request, current_user, "chat_invitation_accepted", resource_id=conv.id)
    _forget_invitation(current_user.id, conv.id)
    chat.nudge(_members(db, conv.id), conv.id, "members", seq=conv.last_seq, actor=current_user.id, db=db)
    return {"conversation": chat.conversation_dict(db, current_user, conv, member)}


@router.post("/chat/invitations/{conversation_id}/decline")
def decline_invitation(conversation_id: uuid.UUID, request: Request, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """Decline an invitation to a group: it is deleted, and only who sent it is told that their list changed."""
    from app.core import group_invites
    _ready(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        sender = group_invites.decline(db, current_user, conversation_id)
    except chat.ChatError as exc:
        _raise(exc)
    _audit(db, request, current_user, "chat_invitation_declined", resource_id=conversation_id)
    _forget_invitation(current_user.id, conversation_id)
    chat.nudge([sender], conversation_id, "members", db=db)
    return {"status": "declined"}


@router.delete("/chat/conversations/{conversation_id}/members/{user_id}")
def remove_person(conversation_id: uuid.UUID, user_id: uuid.UUID, request: Request,
                  current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Remove someone from a group the caller owns (or leave it, for the caller's own id), or withdraw their
    invitation to it."""
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        chat.membership(db, conversation_id, current_user.id)     # 404 for a conversation the caller is not in
        before = chat.member_ids(db, conversation_id)             # the removed person is told too
        uninvited: list = []
        was_in = chat.remove_member(db, current_user, conversation_id, user_id, uninvited=uninvited)
    except chat.ChatError as exc:
        _raise(exc)
    if not was_in:
        _audit(db, request, current_user, "chat_invitation_withdrawn", resource_id=conversation_id,
               details=_named_by_an_administrator(current_user, [user_id]))
        _forget_invitation(user_id, conversation_id)
        _tell_waiting(conversation_id, [user_id], db=db)
        return {"status": "withdrawn"}
    _audit(db, request, current_user, "chat_person_removed", resource_id=conversation_id,
           details={"target_user_id": str(user_id)})
    for invited in uninvited:
        _forget_invitation(invited, conversation_id)
    chat.nudge(before, conversation_id, "members", actor=current_user.id, db=db)
    _tell_waiting(conversation_id, uninvited, db=db)
    group_calls_member_gone(db, user_id, conversations=[conversation_id], request=request)
    return {"status": "removed"}


@router.post("/chat/conversations/{conversation_id}/leave")
def leave_conversation(conversation_id: uuid.UUID, request: Request, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        chat.membership(db, conversation_id, current_user.id)
        before = chat.member_ids(db, conversation_id)
        guarded = chat.asks_second_factor(db, conversation_id)  # the last to leave deletes the group
        uninvited: list = []
        chat.leave(db, current_user, conversation_id, uninvited=uninvited)
    except chat.ChatError as exc:
        _raise(exc)
    _audit(db, request, current_user, "chat_left", resource_id=conversation_id)
    for invited in uninvited:
        _forget_invitation(invited, conversation_id)
    chat.nudge(before, conversation_id, "members", actor=current_user.id, second_factor=guarded)
    _tell_waiting(conversation_id, uninvited, second_factor=guarded)
    group_calls_member_gone(db, current_user.id, conversations=[conversation_id], request=request)
    return {"status": "left"}


class ChatClear(BaseModel):
    seq: Optional[int] = Field(default=None, ge=0, le=2 ** 53)


@router.post("/chat/conversations/{conversation_id}/clear")
def clear_conversation(conversation_id: uuid.UUID, body: Optional[ChatClear] = None,
                       current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Delete the chat for the caller only: what was said so far is hidden from them, or what was said up to message
    ``seq``, the last one their page showed as they were asked."""
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        chat.clear_for_me(db, current_user, conversation_id, body.seq if body else None)
    except chat.ChatError as exc:
        _raise(exc)
    chat.nudge([current_user.id], conversation_id, "members", actor=current_user.id, db=db)
    push_notices.after_read(conversation_id, current_user.id, push_notices.session_of(db, current_user))
    return {"status": "cleared"}


@router.post("/chat/conversations/{conversation_id}/read")
def mark_read(conversation_id: uuid.UUID, body: dict, current_user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """Mark the conversation read up to ``seq``. The others are told when read receipts are on, and only those the
    caller's activity shows to (chat_presence.activity_told); the caller's other sessions always are (their unread
    counts)."""
    from app.core import chat_presence
    _ready_in(current_user)
    _charge(current_user, chat.READ_LIMIT)
    try:
        seq, moved = chat.read_up_to(db, current_user, conversation_id, (body or {}).get("seq"))
    except chat.ChatError as exc:
        _raise(exc)
    if moved:
        told = [current_user.id]
        if cs.value(cs.RECEIPTS):
            # Taken out of it since the read was written, or its room closed: nobody is told of someone who is no
            # longer there, and the read that is stored is answered as any other.
            try:
                conv, _member = chat.membership(db, conversation_id, current_user.id)
                told += chat_presence.activity_told(db, current_user, conversation_id,
                                                    in_room=conv.room_id is not None)
            except chat.ChatError:
                pass
        chat.nudge(told, conversation_id, "read", seq=seq, actor=current_user.id, db=db)
        push_notices.after_read(conversation_id, current_user.id, push_notices.session_of(db, current_user))
    return {"last_read_seq": seq}


@router.post("/chat/conversations/{conversation_id}/typing")
def typing(conversation_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Tell the others the caller is typing (nothing is stored): those the caller's activity shows to
    (chat_presence.activity_told), nobody while the caller hides when they are online. Ignored while typing indicators
    are off; refused, as sending is, to someone the caller may no longer message."""
    from app.core import chat_presence
    _ready_in(current_user)
    # Charged first: the reach check below reads the people rules, and is no cheaper for a refusal.
    _charge(current_user, chat.TYPING_LIMIT)
    try:
        conv, _member = chat.membership(db, conversation_id, current_user.id)
        chat._room_open(db, conv)
        if conv.kind == chat.DIRECT:
            chat._still_reachable(db, current_user, conv.id)
    except chat.ChatError as exc:
        _raise(exc)
    if not cs.value(cs.TYPING):
        return {"status": "off"}
    told = chat_presence.activity_told(db, current_user, conversation_id,
                                       in_room=conv.room_id is not None)
    chat.nudge(told, conversation_id, "typing", actor=current_user.id, db=db)
    return {"status": "sent"}


# --------------------------------------------------------------------------- messages

class FileRef(BaseModel):
    vault_id: str = Field(max_length=64)
    file_id: str = Field(max_length=64)


class NewMessage(BaseModel):
    text: Optional[str] = Field(default="", max_length=100000)
    client_id: Optional[str] = Field(default=None, max_length=64)
    reply_to: Optional[str] = Field(default=None, max_length=64)
    files: List[FileRef] = Field(default_factory=list, max_length=60)
    # The passwords of the password-protected vaults the files come from, by vault id. Never logged or stored.
    vault_passwords: dict = Field(default_factory=dict)
    # Or the open receipt a vault's password gave (app/core/vault_receipts.py), by vault id.
    vault_receipts: dict = Field(default_factory=dict)


class MessageChange(BaseModel):
    text: str = Field(max_length=100000)


class MessageDelete(BaseModel):
    scope: str = Field(max_length=16)


@router.get("/chat/conversations/{conversation_id}/messages")
def list_messages(conversation_id: uuid.UUID, before: Optional[int] = Query(None, ge=0),
                  after: Optional[int] = Query(None, ge=0), limit: int = Query(chat.PAGE_LIMIT, ge=1, le=chat.MAX_PAGE),
                  people: Optional[str] = Query(None, max_length=64),
                  current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """A page of messages, oldest first: the newest, those before ``before``, or those after ``after``; and how the
    conversation stands. With ``people``, the mark an answer gave of who is in it (empty: none yet), they are left out
    while they are the same (chat.without_known_people)."""
    _ready_in(current_user)
    try:
        page = chat.page(db, current_user, conversation_id, before=before, after=after, limit=limit, people=people)
    except chat.ChatError as exc:
        _raise(exc)
    return _as_it_stands(page)


@router.post("/chat/conversations/{conversation_id}/messages")
def send_message(conversation_id: uuid.UUID, body: NewMessage, request: Request,
                 current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Write a message. With ``files`` (Standard vaults the caller may read; ``vault_passwords`` or
    ``vault_receipts`` for those with a password), each other member gets a copy in their main vault's Shared folder,
    made just after the answer. In a secure room's channel ``files`` are files of the room's vaults, which the message
    points at where they are (no copy, no password). A retry with the same ``client_id`` answers the message already written."""
    _ready_in(current_user)
    if body.client_id:
        # A retry of a message already written (its answer lost) is answered with it, before any charge or second
        # factor: it sends nothing new.
        try:
            done = chat.already_written(db, current_user, conversation_id, body.client_id)
        except chat.ChatError as exc:
            _raise(exc)
        if done is not None:
            return {"message": chat.messages_out(db, current_user, [done])[0], "made": False}
    _charge(current_user, chat.SEND_LIMIT)
    if body.files:
        _charge(current_user, chat.FILES_LIMIT)
        # Whether the caller is in the conversation first: a second factor asked of anyone would tell someone who is
        # not in it whether its id is a room's channel.
        try:
            in_room = chat.membership(db, conversation_id, current_user.id)[0].room_id is not None
        except chat.ChatError as exc:
            _raise(exc)
        if not in_room:
            # Files sent are files shared: the second factor the sharing policy asks for a share, asked here too (the
            # web app proves it and sends the message again with the same client_id). A file referenced in a
            # room's channel is shared with no one: it stays where it is, for those who read it already.
            from app.api.api_server import _enforce_step_up
            _enforce_step_up(db, current_user, request, "share.create")
    passwords, receipts = ({str(k): v for k, v in (given or {}).items()
                            if isinstance(v, str) and len(v) <= 1024 and len(str(k)) <= 64}
                           for given in (body.vault_passwords, body.vault_receipts))
    try:
        posted = chat.post(db, current_user, conversation_id, body.text, client_id=body.client_id,
                           reply_to=body.reply_to, files=[(f.vault_id, f.file_id) for f in body.files],
                           passwords=passwords, receipts=receipts)
    except chat.ChatError as exc:
        _raise(exc)
    msg, conv = posted.message, posted.conversation
    if posted.made:
        if body.files and conv.room_id is not None:
            # The rows written, in the ids' one spelling: a file picked twice, spelled two ways, is one row.
            referenced = chat.references_written(db, msg)
            _audit(db, request, current_user, "chat_files_referenced", resource_id=conv.id,
                   details={"message_id": str(msg.id), "count": len(referenced),
                            "vault_ids": sorted({v for v, _ in referenced if v}),
                            "file_ids": [f for _, f in referenced]})
        elif body.files:
            sent = list(dict.fromkeys((str(f.vault_id), str(f.file_id)) for f in body.files))
            _audit(db, request, current_user, "chat_files_sent", resource_id=conv.id,
                   details={"count": len(sent), "recipients": len(_others(db, conv.id, current_user.id)),
                            "vault_ids": sorted({v for v, _ in sent}), "file_ids": [f for _, f in sent]})
        members = _members(db, conv.id)
        chat.nudge(members, conv.id, "message", seq=msg.seq, actor=current_user.id,
                   message_id=msg.id, db=db)
        push_notices.after_message(conv.id, current_user.id, members)
        # Whoever answers has read what is there (chat.post): its notices go from their other devices too.
        push_notices.after_read(conv.id, current_user.id, push_notices.session_of(db, current_user))
        if posted.pending:
            chat.deliver_later(posted.pending, chat.tell_files_changed, sender=current_user.id)
    return {"message": chat.messages_out(db, current_user, [msg])[0], "made": posted.made}


class UploadInfo(BaseModel):
    """A file from the computer, by what the upload judges it by: its size, and the part of its name after the last
    dot (the vault's allowed file types). No name goes to the check. Room for the longest name a file system gives a
    file."""
    size: int = Field(ge=0, le=2 ** 53)
    extension: str = Field(default="", max_length=255)


class FilesCheck(BaseModel):
    files: List[FileRef] = Field(default_factory=list, max_length=60)
    uploads: List[UploadInfo] = Field(default_factory=list, max_length=60)


@router.post("/chat/conversations/{conversation_id}/files/check")
def check_files(conversation_id: uuid.UUID, body: FilesCheck, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Whether the files of a message in a secure room's channel can be sent, asked at Send before any file from the
    computer is uploaded: ``{"ok": true}``, or the first refusal (chat.check_files). Writes nothing."""
    _ready_in(current_user)
    _charge(current_user, chat.SEND_LIMIT)
    try:
        chat.check_files(db, current_user, conversation_id, [(f.vault_id, f.file_id) for f in body.files],
                         uploads=[(u.size, u.extension) for u in body.uploads])
    except chat.ChatError as exc:
        _raise(exc)
    return {"ok": True}


@router.get("/chat/messages/{message_id}")
def get_message(message_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _ready_in(current_user)
    try:
        msg, _, _ = chat.get_message(db, current_user, message_id)
    except chat.ChatError as exc:
        _raise(exc)
    return {"message": chat.messages_out(db, current_user, [msg])[0]}


@router.patch("/chat/messages/{message_id}")
def edit_message(message_id: uuid.UUID, body: MessageChange, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    """Edit one's own message; it shows "edited" from then on."""
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        msg, conv = chat.edit(db, current_user, message_id, body.text)
    except chat.ChatError as exc:
        _raise(exc)
    chat.nudge(_members(db, conv.id), conv.id, "update", seq=msg.seq, actor=current_user.id, message_id=msg.id,
               db=db)
    return {"message": chat.messages_out(db, current_user, [msg])[0]}


@router.post("/chat/messages/{message_id}/delete")
def delete_message(message_id: uuid.UUID, body: MessageDelete, request: Request,
                   current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """``scope`` ``me``: hide the message from the caller only. ``everyone``: the sender deletes it for all; the
    others see that a message was deleted, and its text is removed from the server."""
    _ready_in(current_user)
    _charge(current_user, chat.CHANGE_LIMIT)
    try:
        msg, conv = chat.delete(db, current_user, message_id, body.scope)
    except chat.ChatError as exc:
        _raise(exc)
    if body.scope == "everyone":
        _audit(db, request, current_user, "chat_message_deleted", resource_id=conv.id)
        chat.nudge(_members(db, conv.id), conv.id, "update", seq=msg.seq, actor=current_user.id, message_id=msg.id,
                   db=db)
    else:
        chat.nudge([current_user.id], conv.id, "update", seq=msg.seq, actor=current_user.id, message_id=msg.id,
                   db=db)
    return {"status": "deleted", "scope": body.scope}


# --------------------------------------------------------------------------- files

@router.get("/chat/attachments/{attachment_id}")
def open_attachment(attachment_id: uuid.UUID, current_user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    """Where the file of an attachment the caller holds is now (its vault, folder and file), to preview, download or
    show it; ``available`` false once it was deleted or moved to another vault."""
    _ready_in(current_user)
    try:
        return {"attachment": chat.open_attachment(db, current_user, attachment_id)}
    except chat.ChatError as exc:
        _raise(exc)


@router.get("/chat/unread")
def unread(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """How many messages the caller has not read, in conversations they did not mute (the side menu's count),
    charged on the chat's reading limit and counted without opening a message."""
    if chat.refusal(current_user) or rooms_core.is_external(current_user):
        return {"unread": 0}    # someone from outside has no chats of their own (a room counts its channels itself)
    _charge(current_user, chat.READ_LIMIT)
    return {"unread": chat.unread_total(db, current_user)}


# --------------------------------------------------------------------------- calls (app/core/calls.py)

from app.core import calls  # noqa: E402 -- the calls' routes, kept beside the chat's


class CallStart(BaseModel):
    kind: str = Field(max_length=8)
    device: str = Field(max_length=32)
    # The version of the calls' encryption the page speaks, and in a group call the tab's public key
    # (app/core/call_keys.py, which checks both).
    media: Optional[dict] = None
    key: Optional[str] = Field(default=None, max_length=2220)
    # A group call's page that can wait outside until it is ready (app/core/group_calls.py enter).
    waits: bool = False


class CallDevice(BaseModel):
    device: Optional[str] = Field(default=None, max_length=32)
    failed: bool = False
    # With an answer or a join: as in CallStart (``waits``: with a join).
    media: Optional[dict] = None
    key: Optional[str] = Field(default=None, max_length=2220)
    waits: bool = False


class CallCanTake(BaseModel):
    device: str = Field(max_length=32)
    can: bool


class CallSignal(BaseModel):
    device: str = Field(max_length=32)
    data: dict


def _call_ready(user) -> None:
    try:
        calls.require(user)
    except chat.ChatError as exc:
        _raise(exc)


CALL_ENDED_ACTION = "chat_call"
CALL_CLOSED_ACTION = "chat_call_closed"     # ended by the server: its ring's time ran out, or its tabs went silent


def _told_of_end(db, request, user, call, *, by_server: bool = False, old=None) -> None:
    """After a call ended (and the transaction committed): the audit row, the line in the conversation for both
    people's pages, and the call's end to both people's tabs. ``by_server``: the call ended because its time ran out
    (its ring unanswered, its tabs silent), found by the server's own look or by a request that happened to look at
    it; its row is the server's (no person, no address), as a group call's, never that of whoever looked. ``old``:
    whose page is from before the update, where the call ended for that (calls.OtherPage); the caller's page says it."""
    summary = calls.summary(call)
    details = {"call_id": summary["id"], "kind": summary["kind"], "outcome": summary["outcome"],
               "seconds": summary["seconds"]}
    if by_server:
        _audit_by_server(db, CALL_CLOSED_ACTION, resource_id=call.conversation_id, details=details)
    else:
        _audit(db, request, user, CALL_ENDED_ACTION, resource_id=call.conversation_id, details=details)
    people = [call.caller_id, call.callee_id]
    chat.nudge(people, call.conversation_id, "message", actor=user.id, db=db)
    for uid in people:
        calls.nudge(uid, call, "ended", actor=user.id,
                    about_keys={"old": old} if old and uid == call.caller_id else None)
    declined = call.outcome == calls.DECLINED
    push_notices.after_call_end(call, push_notices.session_of(db, user) if declined else None)


# A ring is looked at again once its time is up, a moment after: nobody may look at it otherwise.
RING_CHECK_AFTER = calls.RING_SECONDS + 2


# The server's looks at rings once their time is up: one thread runs them all, in the order they fall due, so a burst
# of calls costs no thread each. A look that cannot be kept (more than TIMERS_MOST waiting, a thread that cannot
# start) is left to the next look at the call, by a page or a new call; nothing is kept across a restart either.
TIMERS_MOST = 10000
_timers_lock = threading.Condition()
_timers: list = []                           # heap of (when, its number, fn, args)
_timer_numbers = itertools.count()
_timer_thread = None


def _after(seconds: float, fn, *args) -> None:
    """``fn(*args)`` once ``seconds`` have passed, on the thread of the server's looks. Never raises: the call it is
    for has been committed and rung, and its answer must not fail for want of a look."""
    global _timer_thread
    try:
        with _timers_lock:
            if len(_timers) >= TIMERS_MOST:
                print("[CALLS] too many rings waiting for their look; this one is left to the next look")
                return
            heapq.heappush(_timers, (time.monotonic() + seconds, next(_timer_numbers), fn, args))
            if _timer_thread is None or not _timer_thread.is_alive():
                thread = threading.Thread(target=_run_timers, name="call-timers", daemon=True)
                thread.start()
                _timer_thread = thread
            _timers_lock.notify()
    except Exception as exc:  # noqa: BLE001 -- the look is left to the next one at the call
        print(f"[CALLS] a ring's look could not be set: {type(exc).__name__}")


def _run_timers() -> None:
    while True:
        with _timers_lock:
            while not _timers or _timers[0][0] > time.monotonic():
                _timers_lock.wait(_timers[0][0] - time.monotonic() if _timers else None)
            _when, _n, fn, args = heapq.heappop(_timers)
        try:
            fn(*args)
        except Exception as exc:  # noqa: BLE001 -- the thread runs the next look
            print(f"[CALLS] a ring's look failed: {type(exc).__name__}")


def _end_if_unanswered(call_id, caller_id) -> None:
    """A ring's time is up: a call still ringing is missed, told as any end and audited as the server's, so the person
    rung gets the missed call (its line in the conversation, its notice) even when no page of either person looks at
    the call again. Nothing when it was answered, declined or cancelled. Never raises."""
    from app.core import database
    try:
        with database.get_db_context() as db:
            call = calls.end_unanswered(db, call_id)
            if call is None:
                return
            db.commit()
            caller = db.get(User, caller_id)
            if caller is not None:
                _told_of_end(db, None, caller, call, by_server=True)
    except Exception as exc:  # noqa: BLE001 -- the call ends the next time a page looks at it
        print(f"[CALLS] a ring's end could not be checked: {type(exc).__name__}")


@router.get("/chat/calls/config")
def call_config(current_user: User = Depends(get_current_user)):
    """Whether the caller may make and take calls, what the deployment allows in them, and the STUN servers (the
    relay's credential comes only with a call). Never cached; rate-limited."""
    if not calls.refusal(current_user):
        _charge(current_user, calls.CONFIG_LIMIT)
    return JSONResponse(calls.config(current_user), headers={"Cache-Control": "no-store"})


@router.get("/chat/calls/live")
def live_calls(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The calls ringing or going on for the caller now: a page opened while a call rings shows it. A call found
    over is ended here, told as any end and audited as the server's (whoever looked did not end it)."""
    if calls.refusal(current_user):
        return {"calls": []}
    found, ended = calls.live_for(db, current_user)
    out = [calls.call_dict(c, current_user.id) for c in found]
    db.commit()
    for call in ended:
        _told_of_end(db, request, current_user, call, by_server=True)
    return {"calls": out}


@router.post("/chat/conversations/{conversation_id}/calls")
def start_call(conversation_id: uuid.UUID, body: CallStart, request: Request,
               current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Ring the other person of a direct conversation from this tab (``device``). Answers the call: ``busy`` and
    ended at once when they are in another call."""
    _call_ready(current_user)
    _charge(current_user, calls.CALL_LIMIT)
    try:
        rung = calls.start(db, current_user, conversation_id, body.kind, body.device, body.media)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    call = rung.call
    db.commit()
    for over in rung.ended:
        _told_of_end(db, request, current_user, over, by_server=True)
    if call.state == calls.ENDED:
        _told_of_end(db, request, current_user, call)
    else:
        for uid in rung.others:
            calls.nudge(uid, call, "ring", actor=current_user.id)
        push_notices.after_ring(call, rung.others)
        _after(RING_CHECK_AFTER, _end_if_unanswered, call.id, current_user.id)
        # The caller's other tabs learn that this one is calling.
        calls.nudge(current_user.id, call, "ring", actor=current_user.id, device=body.device)
    out = {"call": calls.call_dict(call, current_user.id)}
    if call.state != calls.ENDED:
        # The relay's credential, given with a call the person is in (it is the person's, valid until it expires).
        out["ice_servers"] = calls.ice_servers(current_user, relay=True)
        out["ice_seconds"] = calls.relay_seconds()
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@router.get("/chat/calls/{call_id}/ice")
def call_ice(call_id: uuid.UUID, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The servers for a call the caller is in while it rings or goes on, the relay's credential included (the person
    rung asks for it as they answer). Never cached; rate-limited."""
    _call_ready(current_user)
    _charge(current_user, calls.CONFIG_LIMIT)
    try:
        servers = calls.relay_for(db, current_user, call_id)
    except chat.ChatError as exc:
        _raise(exc)
    return JSONResponse({"ice_servers": servers, "ice_seconds": calls.relay_seconds()},
                        headers={"Cache-Control": "no-store"})


@router.post("/chat/calls/{call_id}/can-take")
def call_can_take(call_id: uuid.UUID, body: CallCanTake, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """A window of the person rung says whether its browser can take this call; the caller's tab is told while it
    rings."""
    _call_ready(current_user)
    _charge(current_user, calls.ALIVE_LIMIT)
    try:
        call, tab = calls.can_take(db, current_user, call_id, body.device)
    except chat.ChatError as exc:
        _raise(exc)
    if tab is None:
        return {"status": "over"}
    calls.nudge(call.caller_id, call, "can_take", actor=current_user.id, device=body.device, to_device=tab,
                about_keys={"can": body.can})
    return {"status": "sent"}


@router.post("/chat/calls/{call_id}/answer")
def answer_call(call_id: uuid.UUID, body: CallDevice, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db), request: Request = None):
    """Answer in this tab. The caller's tab is told (with this tab's name, for the setup messages); the caller's
    other tabs and this person's other tabs stop ringing."""
    _call_ready(current_user)
    _charge(current_user, calls.CALL_LIMIT)
    try:
        call = calls.answer(db, current_user, call_id, body.device, body.media, body.key)
    except calls.OtherPage as exc:
        db.commit()
        _told_of_end(db, request, current_user, exc.call, old=exc.old)
        _raise(exc)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    for uid in (call.caller_id, call.callee_id):
        key = {"key": call.callee_key} if call.callee_key and uid == call.caller_id else None
        calls.nudge(uid, call, "answered", actor=current_user.id, device=body.device, about_keys=key)
    push_notices.after_answer(call, push_notices.session_of(db, current_user))
    return {"call": calls.call_dict(call, current_user.id)}


@router.post("/chat/calls/{call_id}/decline")
def decline_call(call_id: uuid.UUID, request: Request, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    try:
        call, ended_now = calls.decline(db, current_user, call_id)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    if ended_now:
        _told_of_end(db, request, current_user, call)
    return {"call": calls.call_dict(call, current_user.id)}


@router.post("/chat/calls/{call_id}/end")
def end_call(call_id: uuid.UUID, body: CallDevice, request: Request, current_user: User = Depends(get_current_user),
             db: Session = Depends(get_db)):
    """Hang up (before an answer: cancel). Ending an ended call changes nothing."""
    try:
        call, ended_now = calls.end(db, current_user, call_id, body.device, failed=body.failed)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    if ended_now:
        _told_of_end(db, request, current_user, call)
    return {"call": calls.call_dict(call, current_user.id)}


@router.post("/chat/calls/{call_id}/alive")
def call_alive(call_id: uuid.UUID, body: CallDevice, request: Request, current_user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    """This tab is still in the call. Answers the call as it stands, so a tab that missed the end learns of it."""
    _call_ready(current_user)
    _charge(current_user, calls.ALIVE_LIMIT)
    try:
        call, ended_now = calls.alive(db, current_user, call_id, body.device or "")
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    if ended_now:
        _told_of_end(db, request, current_user, call, by_server=True)
    return {"call": calls.call_dict(call, current_user.id)}


@router.post("/chat/calls/{call_id}/signal")
def call_signal(call_id: uuid.UUID, body: CallSignal, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """A setup message from this tab to the other side's tab in the call (a session description or a network
    candidate), rebuilt and passed on; nothing is stored."""
    _call_ready(current_user)
    _charge(current_user, calls.SIGNAL_LIMIT)
    try:
        sent = calls.signal(db, current_user, call_id, body.device, body.data)
    except chat.ChatError as exc:
        _raise(exc)
    calls.nudge(sent.to_user, sent.call, "signal", actor=current_user.id, device=body.device,
                to_device=sent.to_device, data=sent.data)
    return {"status": "sent"}


@router.post("/chat/calls/{call_id}/keys")
def call_keys_message(call_id: uuid.UUID, body: CallSignal, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """A step of the check that nobody is in the middle of this call, passed on; a round begun answers its number."""
    _call_ready(current_user)
    _charge(current_user, calls.SIGNAL_LIMIT)
    try:
        out = calls.check(db, current_user, call_id, body.device, body.data)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    for uid, tab in out.to.items():
        calls.nudge(uid, out.call, "check", actor=current_user.id, device=body.device, to_device=tab,
                    about_keys=out.data)
    return {"status": "sent", "round": out.data["round"]}


# --------------------------------------------------------------------------- group calls (app/core/group_calls.py)

from app.core import group_calls  # noqa: E402 -- the group calls' routes, kept beside the calls'


class GroupSignal(BaseModel):
    device: str = Field(max_length=32)
    to_user: str = Field(max_length=64)
    to_device: str = Field(max_length=32)
    data: dict


class GroupAlive(CallDevice):
    # False: this tab shows no screen (its stop may have been lost on the way).
    sharing: Optional[bool] = None
    # A press of Share or Stop, said with the word that the tab is there (sent at once): nothing on the way, neither
    # the request's path nor its answer's status, tells it from any other such word.
    screen: Optional[Literal["begin", "stop"]] = None


def _group_ready(user) -> None:
    try:
        group_calls.require(user)
    except chat.ChatError as exc:
        _raise(exc)


def _ip(request):
    """The client's address for an audit row written in ``request``; None outside a request."""
    if request is None:
        return None
    try:
        from app.api.api_server import get_client_ip
        return get_client_ip(request)
    except Exception:  # noqa: BLE001 -- the row is written without it
        return None


def _group_refused(db, request, user, exc, *, conversation_id=None, call_id=None, kind=None) -> None:
    """The audit row of a start, join or relay credential refused to ``user`` (after the request's rollback): why,
    as a fixed reason (group_calls.refusal_reason), never the text shown."""
    details = {"reason": group_calls.refusal_reason(exc)}
    if call_id is not None:
        details["call_id"] = str(call_id)
    if kind in calls.KINDS:
        details["kind"] = kind
    group_calls.audit(db, group_calls.REFUSED_ACTION, user=user, ip=_ip(request), status="failure",
                      conversation_id=conversation_id, **details)


def _group_told(db, request, user, call, *, joined=None, left=(), ended=False, outcome=None, change=None) -> None:
    """After a group call changed (and the transaction committed), each member of its conversation is told. The tab
    of a person who joined or left is told only to the people in the call (who connect to it); the other members
    learn only that the call goes on and how many are in it, for the card in the conversation. Members who take no
    part (a room's guests, suspended accounts) are told nothing. ``change``: in an encrypted call, the change to its
    numbered list, told to the people in it. A call that ended gets its audit row: by ``user``,
    whose request ended it, or by the server (``user`` None: ``outcome`` says how)."""
    _media_follows(call)
    if ended and not group_calls.was_held(call):
        return                          # nobody was ever in it: no call to anybody but who tried
    members = group_calls.told(db, call.conversation_id)
    inside = {str(uid) for uid in group_calls.people_inside(db, call.id)}
    count = len(inside)
    outside = [m for m in members if str(m) not in inside]
    in_ids = [m for m in members if str(m) in inside]
    guarded = chat.asks_second_factor(db, call.conversation_id)
    for uid, device in left:
        group_calls.nudge(in_ids, call, "left", actor=uid, device=device, count=count, second_factor=guarded)
    if left:
        group_calls.nudge(outside, call, "left", count=count, second_factor=guarded)
    if joined is not None:
        uid, device = joined
        group_calls.nudge(in_ids, call, "joined", actor=uid, device=device, count=count, second_factor=guarded)
        group_calls.nudge(outside, call, "joined", count=count, second_factor=guarded)
    if change is not None:
        group_calls.nudge(in_ids, call, "change", second_factor=guarded, about_keys=change)
    if ended:
        seconds = group_calls.summary(call)["seconds"]
        if user is None:
            group_calls.audit(db, group_calls.CLOSED_ACTION, call, outcome=outcome or "taken out", seconds=seconds)
        else:
            group_calls.audit(db, group_calls.ENDED_ACTION, call, user=user, ip=_ip(request), seconds=seconds)
        group_calls.nudge(members, call, "ended", actor=getattr(user, "id", None), count=0, second_factor=guarded)
        chat.nudge(members, call.conversation_id, "message", db=db, second_factor=guarded)    # its line
        push_notices.after_group_end(db, call, members)


def _media_follows(call) -> None:
    """The media server, where the call has a room there, takes out who is no longer on the list. Nobody waits."""
    if getattr(call, "room", None):
        from app.api.media_passage_router import WATCH
        WATCH.changed(call.id, call.room)


def group_calls_lost_standing(db, user_id, places, *, request=None) -> None:
    """After an account lost its standing (suspended, locked by an administrator, deleted) and that was committed:
    its places in group calls (``places``: [(call_id, tab)], read before the change) end at once, and the others are
    told, so their pages drop its connection now rather than when its tab goes silent. Each call in a transaction of
    its own; best-effort (a call missed here is still swept at the next look, the account counting no more).

    A call that ends here ends by the server: whoever's change it follows is not in the call, often not a member of
    its conversation, and their own row records that change. Its row says "taken out", or "everyone silent" when
    everyone in it had gone silent before (this person too: their place had ended when it was last heard from)."""
    by_call = {}
    for call_id, device in places:
        by_call.setdefault(call_id, []).append(device)
    for call_id, devices in by_call.items():
        try:
            out = group_calls.take_out(db, call_id)
            db.commit()
            if out is None:
                continue
            left, taken = list(out.gone), out.taken
            if db.get(User, user_id) is None:
                # A deleted account's places went with it, before any sweep could end them: told from what was read,
                # and taken out (a call left with nobody in it ended with them).
                seen = {(str(u), d) for u, d in left}
                deleted = [(user_id, d) for d in devices if (str(user_id), d) not in seen]
                left, taken = left + deleted, taken or bool(deleted)
            group_calls.audit_gone(db, out.call, left)
            _group_told(db, request, None, out.call, left=left, ended=out.ended_now,
                        outcome=group_calls.closed_outcome(taken), change=out.change)
        except Exception as exc:  # noqa: BLE001 -- the account's change stands; the call is swept at its next look
            db.rollback()
            print(f"⚠ group call place not ended: {type(exc).__name__}")


def group_calls_member_gone(db, user_id, *, conversations=None, room_id=None, request=None) -> None:
    """After someone was removed from a group or a room, or left one, and that was committed: their places in the
    group calls of the conversations they left (``conversations``, or every channel of the room ``room_id``) end at
    once where they no longer count, and the others are told (group_calls_lost_standing), so the others' pages drop
    their connection now rather than at the next look. A place where they still count stays, and a call in any other
    conversation is not looked at. Best-effort."""
    try:
        places = group_calls.places_of(db, user_id, conversations=conversations, room_id=room_id)
    except Exception as exc:  # noqa: BLE001 -- the change stands; the call is swept at its next look
        db.rollback()
        print(f"⚠ group call places not read: {type(exc).__name__}")
        return
    if places:
        group_calls_lost_standing(db, user_id, places, request=request)


def group_call_deleted(db, gone, request=None, *, second_factor=True) -> None:
    """After a room's channel was deleted with a group call going on in it (``gone``: group_calls.going_on, read by
    rooms.delete_channel under the room's turn and the channel's lock, as the delete that took the call and its places
    with it was made): each place and the call's end are recorded as the server's, and the members it had are told it
    ended, so their pages close it now; ``second_factor``: whether the room asked for a second factor, read there too.
    Best-effort."""
    if gone is None:
        return
    from datetime import datetime
    call, places, members = gone
    _media_follows(call)
    try:
        call.ended_at = datetime.utcnow()
        group_calls.audit_gone(db, call, places)
        group_calls.audit(db, group_calls.CLOSED_ACTION, call, outcome="channel deleted",
                          seconds=group_calls.summary(call)["seconds"])
    except Exception as exc:  # noqa: BLE001 -- the channel is gone either way
        db.rollback()
        print(f"⚠ group call end not recorded: {type(exc).__name__}")
    group_calls.nudge(members, call, "ended", count=0, second_factor=second_factor)


def _group_waiting(db, call, user_id, waits: bool) -> None:
    """The people in the call are told that ``user_id`` waits outside, or no more. Nobody else is."""
    group_calls.nudge([uid for uid in group_calls.told(db, call.conversation_id, group_calls.people_inside(db, call.id))
                       if str(uid) != str(user_id)], call, "waiting", actor=user_id, db=db, waits=waits)


def _group_in(db, request, user, out, device) -> None:
    """After a start, a join or an entry was committed (``out``): somebody waits outside, or is in the call, and then
    the history has them, and the others hear of it; by their devices, when they are the first."""
    call = out.call
    group_calls.audit_gone(db, call, out.ended)
    if out.waits:
        push_notices.after_group_join(call, user.id, push_notices.session_of(db, user))
        if out.ended or out.change is not None:
            _group_told(db, request, None, call, left=list(out.ended), change=out.change)
        else:
            _media_follows(call)
        return _group_waiting(db, call, user.id, True)
    group_calls.audit(db, group_calls.JOINED_ACTION, call, user=user, ip=_ip(request),
                      outcome="started" if out.created else ("moved" if out.replaced else "joined"))
    if out.created:
        members = group_calls.told(db, call.conversation_id)
        group_calls.nudge([m for m in members if str(m) != str(user.id)], call, "started", actor=user.id, count=1,
                          db=db)
        push_notices.after_group_start(call, members)
    else:
        push_notices.after_group_join(call, user.id, push_notices.session_of(db, user))
    left = list(out.ended)
    if out.replaced:
        left.append((user.id, out.replaced))
    _group_told(db, request, user, call, joined=(user.id, device), left=left, change=out.change)


def _group_joined(user, view, listed=None) -> JSONResponse:
    """The answer to a start, join or entry: the call as read under its locks (the people this tab offers to), the
    relay's servers, only to someone that view has in the call or waiting outside it, and whether every connection goes
    through the relay (the setting as it stands now: a page's own copy may be older); in an encrypted call also its
    numbered list, read under the same locks, which nobody outside is given."""
    inside = bool(view and view.get("you_in"))
    ice = calls.ice_servers(user, relay=True) if inside or (view and view.get("you_wait")) else []
    out = {"call": view, "ice_servers": ice, "ice_seconds": calls.relay_seconds() if ice else 0,
           "relay_only": calls.relay_only()}
    if inside and listed is not None:
        out["list"] = listed
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@router.post("/chat/conversations/{conversation_id}/group-call")
def start_group_call(conversation_id: uuid.UUID, body: CallStart, request: Request,
                     current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Start a group call in a group conversation or a room's channel from this tab, or join the one going on
    there. Answers the call and the relay's servers."""
    _charge(current_user, calls.CALL_LIMIT)
    try:
        out = group_calls.start(db, current_user, conversation_id, body.kind, body.device, body.media, body.key,
                                body.waits)
    except chat.ChatError as exc:
        db.rollback()
        _group_refused(db, request, current_user, exc, conversation_id=conversation_id, kind=body.kind)
        _raise(exc)
    db.commit()
    if out.swept is not None:
        # The call going on here was found with nobody in it who counts (silent, or no longer a member): ended by
        # the server, not by this person.
        group_calls.audit_gone(db, out.swept, out.swept_gone)
        _group_told(db, request, None, out.swept, ended=True, outcome=group_calls.closed_outcome(out.swept_taken))
    _group_in(db, request, current_user, out, body.device)
    return _group_joined(current_user, out.view, out.listed)


@router.get("/chat/conversations/{conversation_id}/group-call")
def current_group_call(conversation_id: uuid.UUID, current_user: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """The group call going on in a conversation, for its card (null when none, or while group calls are off)."""
    if group_calls.refusal(current_user):
        return {"call": None, "available": False}
    try:
        call = group_calls.current_for(db, current_user, conversation_id)
    except chat.ChatError as exc:
        _raise(exc)
    out = group_calls.call_dict(db, call, current_user.id) if call is not None else None
    if out is not None and not out["people"]:
        out = None
    return JSONResponse({"call": out, "available": True}, headers={"Cache-Control": "no-store"})


@router.post("/chat/group-calls/{call_id}/join")
def join_group_call(call_id: uuid.UUID, body: CallDevice, request: Request,
                    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _charge(current_user, calls.CALL_LIMIT)
    try:
        out = group_calls.join(db, current_user, call_id, body.device, body.media, body.key, body.waits)
    except chat.ChatError as exc:
        db.rollback()
        _group_refused(db, request, current_user, exc, call_id=call_id)
        _raise(exc)
    db.commit()
    _group_in(db, request, current_user, out, body.device)
    return _group_joined(current_user, out.view, out.listed)


@router.post("/chat/group-calls/{call_id}/enter")
def enter_group_call(call_id: uuid.UUID, body: CallDevice, request: Request,
                     current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """This tab waited outside the call and is ready: its person is in it from now. Answers as a join does. Counted as a
    tab's word: the start or the join before it was counted as one."""
    _charge(current_user, calls.ALIVE_LIMIT)
    try:
        out = group_calls.enter(db, current_user, call_id, body.device or "")
    except chat.ChatError as exc:
        db.rollback()
        _group_refused(db, request, current_user, exc, call_id=call_id)
        _raise(exc)
    db.commit()
    if out.again:
        group_calls.audit_gone(db, out.call, out.ended)
        if out.ended or out.change is not None:
            _group_told(db, request, None, out.call, left=list(out.ended), change=out.change)
    else:
        _group_in(db, request, current_user, out, body.device)
    return _group_joined(current_user, out.view, out.listed)


@router.post("/chat/group-calls/{call_id}/leave")
def leave_group_call(call_id: uuid.UUID, body: CallDevice, request: Request,
                     current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Counted as a tab saying it is there: generous for a page, but a member posting it in a loop does not hold the
    # conversation's lock (the one a message takes) over and over. Let through while the counts cannot be kept: a
    # leave only frees a place, which would otherwise stay until it goes silent. Such a leave ends only this tab's
    # place, though: the tabs saying they are there are refused meanwhile, so the others' places look silent and are
    # not swept out by it.
    counted = _charge(current_user, calls.ALIVE_LIMIT, frees=True)
    try:
        out = group_calls.leave(db, current_user, call_id, body.device, sweep=counted)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    if out.left_now:
        group_calls.audit(db, group_calls.LEFT_ACTION, out.call, user=current_user, ip=_ip(request), outcome="left")
    group_calls.audit_gone(db, out.call, out.gone, skip=current_user.id if out.left_now else None)
    left = list(out.gone)
    if out.left_now:
        left.append((current_user.id, body.device))
    # A leave by someone with no place in the call (gone silent, or moved to another tab) that finds nobody in it
    # who counts (everyone silent, or the last ones no longer members) ends the call as the server's, as alive does:
    # this person's leave only noticed it.
    _group_told(db, request, current_user if out.left_now else None, out.call, left=left, ended=out.ended_now,
                outcome=group_calls.closed_outcome(out.taken), change=out.change)
    if out.waited and not out.ended_now:
        _group_waiting(db, out.call, current_user.id, False)
    return {"call": group_calls.call_dict(db, out.call, current_user.id)}


class GroupCallWordFailed(RuntimeError):
    """A tab's word that it is in a group call failed, whatever it carried: raised in place of the failure, so that
    the server's log of it (its class and where it was raised, app/core/safe_log.py exception_outline) is the same
    for every word, and never names a step of a screen begun."""


def _rollback(db) -> None:
    try:
        db.rollback()
    except Exception:  # noqa: BLE001 -- the connection itself may be gone: the request's session ends with it
        pass


def _lock_wait_ran_out(exc) -> bool:
    from app.api.api_server import LOCK_WAIT_RAN_OUT
    from sqlalchemy.exc import OperationalError
    return (isinstance(exc, OperationalError)
            and getattr(getattr(exc, "orig", None), "pgcode", None) == LOCK_WAIT_RAN_OUT)


@router.post("/chat/group-calls/{call_id}/alive")
def group_call_alive(call_id: uuid.UUID, body: GroupAlive, request: Request,
                     current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """This tab is still in the call. Answers the call as it stands (who is in it, who shows their screen), so a tab
    that missed a frame catches up; whether every connection goes through the relay now (turned on during the call:
    the page's next connections do); and whether showing a screen is still on (turned off: the page stops showing
    one).

    It also carries a press of Share (``screen`` "begin"), and a Stop as the word that the tab shows none
    (``sharing`` false; "stop" is read the same), so that no request reveals a screen shown, to this server's logs
    or to a proxy's: not by its path, nor its status (a screen not begun is said in the answer, ``screen_refused``),
    nor its size (who shows a screen is said at one length, group_calls.NOBODY for nobody, and a refusal is padded
    to one size with whatever answer says none, group_calls.refusal_said), nor a line of its own
    (none is written for an answered word, app/core/log_redaction.py unlogged_request). Beginning is counted against
    the limits as a start or a join is (a refusal for them is said in the answer too). The screen goes between the
    browsers; the others learn it from the sharer's page, and nothing about it is recorded (no audit row).

    Every word is answered alike whatever it carries when it cannot be: while the counts cannot be kept (their store
    away), refused (503) before anything is read (a Stop is kept with the tab's first word after; meanwhile nobody can
    begin, as a begin is refused alike); a statement that waited too long for a lock, the busy answer; any other
    failure, one raised here, so that what the log says of it names no step of a begin."""
    _group_ready(current_user)
    _charge(current_user, calls.ALIVE_LIMIT)
    screen, limited = body.screen, None
    try:
        if screen == "begin":
            try:
                _charge(current_user, calls.CALL_LIMIT)
            except HTTPException as exc:
                screen, limited = None, ("limit", exc.detail)
        out = group_calls.alive(db, current_user, call_id, body.device or "", sharing=body.sharing, screen=screen)
        if not (out.change or out.gone or out.left_now or out.ended_now or out.outsider):
            group_calls.not_awaited(db)
        db.commit()
    except chat.ChatError as exc:
        _rollback(db)
        _raise(exc)
    except HTTPException:
        _rollback(db)
        raise
    except Exception as exc:  # noqa: BLE001 -- any failure is answered as any word's is, naming no step of a begin
        _rollback(db)
        if _lock_wait_ran_out(exc):
            raise                                   # the busy answer (app/api/api_server.py), naming the route only
        raise GroupCallWordFailed() from None
    if out.outsider and (out.left_now or any(str(u) == str(current_user.id) for u, _ in out.gone)):
        # No longer a member (removed, the room left or closed): their own request took them out, or found their
        # place gone silent before (it ended when it was last heard from, as the call's record then says).
        silent = group_calls.ended_silent(db, out.call.id, current_user.id)
        group_calls.audit(db, group_calls.LEFT_ACTION, out.call, user=current_user, ip=_ip(request),
                          outcome="silent" if silent else "taken out")
    group_calls.audit_gone(db, out.call, out.gone, skip=current_user.id if out.outsider else None)
    if out.gone or out.ended_now or out.change is not None:
        # A call that ended here ended because its places went silent, or because someone (this person, maybe) no
        # longer counts: the server's doing, not this person's (whose request only noticed it).
        _group_told(db, request, None, out.call, left=list(out.gone), ended=out.ended_now,
                    outcome=group_calls.closed_outcome(out.taken), change=out.change)
    if out.outsider:
        # No longer a member: taken out above, and told no more of the call than anyone outside it.
        _raise(chat.ChatError(404, group_calls.NOT_FOUND))
    said, pad = group_calls.refusal_said(out.refused or limited)
    return {"call": group_calls.call_dict(db, out.call, current_user.id), "relay_only": calls.relay_only(),
            "screen_share": bool(cs.value(cs.CALL_SCREEN)), "screen_refused": said, "pad": pad}


@router.get("/chat/group-calls/{call_id}/keys")
def group_call_list(call_id: uuid.UUID, device: str = Query(max_length=32),
                    current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The numbered list of an encrypted group call, to a tab in it (one that missed a change): who is in it, by which
    key, with the name shown, and the keeper and the next."""
    _group_ready(current_user)
    _charge(current_user, calls.LIST_LIMIT)
    try:
        out = group_calls.keys_of(db, current_user, call_id, device)
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    db.commit()
    return JSONResponse(out, headers={"Cache-Control": "no-store"})


@router.post("/chat/group-calls/{call_id}/keys")
def group_call_keys_message(call_id: uuid.UUID, body: CallSignal, current_user: User = Depends(get_current_user),
                            db: Session = Depends(get_db)):
    """A message about the keys of an encrypted group call from this tab, checked for form and size and passed on to
    whom it is for (group_calls.carry). Answers the list's newest number, or the number of a check begun."""
    from sqlalchemy.orm.exc import StaleDataError
    _group_ready(current_user)
    _charge(current_user, calls.SIGNAL_LIMIT)
    told_to_all = calls.limit_of_many(body.data)
    if told_to_all is not None:
        _charge(current_user, told_to_all)
    for again in (False, True):
        try:
            out = group_calls.carry(db, current_user, call_id, body.device, body.data)
            tell = _group_carried(db, out)
            if out.change is None and "round" not in (out.answer or {}):
                group_calls.not_awaited(db)
            db.commit()
            break
        except chat.ChatError as exc:
            db.rollback()
            _raise(exc)
        except StaleDataError:
            # Somebody else's place went away under it, with their account. The message is still good: once more.
            db.rollback()
            if again:
                raise
    tell()
    return dict(out.answer or {}, status="sent")


def _group_carried(db, out):
    """What tells each page what a message about keys brought: first the change to the list, then each part to whom it
    is for. Everything it needs is read here, before the commit (the call may be gone after it); the caller calls what
    this returns once that is done."""
    from types import SimpleNamespace
    call = SimpleNamespace(id=out.call.id, conversation_id=out.call.conversation_id, kind=out.call.kind,
                           state=out.call.state)

    def all_hold():
        if out.holds is not None and group_calls.all_hold(db, call.id, out.holds):
            group_calls.nudge(group_calls.told(db, call.conversation_id, group_calls.people_inside(db, call.id)), call,
                              "held", db=db, about_keys={"n": out.holds})
    if out.change is None and not out.sends:
        return all_hold                          # most messages: a tab says that it holds what it should
    everyone = group_calls.told(db, call.conversation_id, group_calls.people_inside(db, call.id))
    guarded = chat.asks_second_factor(db, call.conversation_id)

    def tell():
        if out.change is not None:
            group_calls.nudge(everyone, call, "change", second_factor=guarded, about_keys=out.change)
        for event, to, message in out.sends:
            group_calls.nudge(everyone if to is None else to, call, event, to_device=to, second_factor=guarded,
                              about_keys=message)
        all_hold()
    return tell


@router.get("/chat/group-calls/{call_id}/ice")
def group_call_ice(call_id: uuid.UUID, request: Request, current_user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    _charge(current_user, calls.CONFIG_LIMIT)
    try:
        servers = group_calls.relay_for(db, current_user, call_id)
    except chat.ChatError as exc:
        db.rollback()
        _group_refused(db, request, current_user, exc, call_id=call_id)
        _raise(exc)
    return JSONResponse({"ice_servers": servers, "ice_seconds": calls.relay_seconds()},
                        headers={"Cache-Control": "no-store"})


@router.post("/chat/group-calls/{call_id}/signal")
def group_call_signal(call_id: uuid.UUID, body: GroupSignal, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
    """A setup message from this tab to one other person's tab in the same group call, rebuilt and passed on;
    nothing is stored."""
    _group_ready(current_user)
    _charge(current_user, calls.SIGNAL_LIMIT)
    try:
        sent = group_calls.signal(db, current_user, call_id, body.device, body.to_user, body.to_device, body.data)
    except chat.ChatError as exc:
        _raise(exc)
    group_calls.nudge([sent.to_user], sent.call, "signal", actor=current_user.id, device=body.device,
                      to_device=sent.to_device, data=sent.data, db=db)
    return {"status": "sent"}
