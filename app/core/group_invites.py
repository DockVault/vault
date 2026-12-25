"""Invitations to a group chat of the Chats page (``chat_group_invites``).

Each person says who may put them into a group without asking (``users.group_addable_by``, set with GET and PUT
/account/privacy): ``anyone`` who may message them, their ``contacts`` only, or ``nobody``. Whoever else may message
them and adds them to a group invites them instead: they are not in it, and nobody writes to them there, until they
accept. The choice holds for everyone who adds people, administrators among them. Where a person chose nothing it is
``anyone``, as groups always worked, and under the personal profile (app/core/deployment_profile.py) ``nobody``: its
people may be strangers to each other but for the one contact who makes the group. It is about groups alone: an
invitation to an event of the calendar does not ask it (app/core/calendar.py, in_reach).

What each side is told:
  * the person invited sees who invited them and the group's name; not who is in it, how many they are, or anything
    said there. Once they accept they see what is said from then on, as someone added does;
  * the group's owner sees whom they invited themselves, among the group's people, and may withdraw it. Its other
    members see nothing before the person accepts, nor does the owner of what an earlier owner sent who is in the group
    still: it waits, holds its place, and goes when the new owner invites the same person;
  * declining deletes the invitation. The notice of an invitation is given once for a group, so inviting somebody
    again rings no bell.

An invitation is one row, there while it waits for an answer: accepted, declined or withdrawn it is deleted, and it
goes with the group, with either account, and when who sent it leaves the group. While that person's account is
deactivated, or they are not in the group (0.40.0 lets them leave and keeps the row), or the person invited is in the
group already (0.40.0 adds them and keeps the row; the next start deletes it), it is neither shown nor accepted and
counts nowhere. Otherwise it takes a place in the group (``chat_max_group_members``), so a group never invites more
people than it can hold. A secure room's people are its own (app/core/rooms.py): none of this applies to its channels.
"""
from __future__ import annotations

import uuid
from typing import Optional

from app.core import contacts

COLUMN = contacts.GROUP_ADD_COLUMN
ADDABLE = contacts.PERSON_CHOICES[COLUMN]

NOTICE = "chat_invitation"
NOTICE_TARGET = "#chats"
GONE = "This invitation is no longer open."
FULL = "The group is full. Ask who invited you to make room, then accept again."
# The most invitations GET /chat/conversations answers with, newest first.
LISTED = 100


def default() -> str:
    """Who may add a person who chose nothing."""
    from app.core import deployment_profile
    return contacts.NOBODY if deployment_profile.is_personal() else contacts.ANYONE


def in_force(own) -> str:
    """A person's own choice, or the deployment's where they made none (or one this release does not know)."""
    return own if own in ADDABLE else default()


def asked_first(db, me, ids) -> set:
    """The ids (as strings) among ``ids``, people ``me`` may message, whom ``me`` invites rather than adds."""
    from app.core import chat
    from app.core.models import User
    ids = [uuid.UUID(str(i)) for i in ids]
    if not ids:
        return set()
    said = {str(uid): in_force(own) for uid, own in
            db.query(User.id, User.group_addable_by).filter(User.id.in_(ids)).all()}
    contacts_only = {uid for uid, choice in said.items() if choice == contacts.CONTACTS}
    mine = chat._contact_set(db, me.id, [uuid.UUID(i) for i in contacts_only])
    return {uid for uid, choice in said.items() if choice == contacts.NOBODY} | (contacts_only - mine)


def waiting(db, conversation_id) -> dict:
    """{who is invited to the group and can still answer (_answerable): who invited them}, ids as strings."""
    from app.core.models import ChatGroupInvite
    return {str(uid): str(by) for uid, by in db.query(ChatGroupInvite.user_id, ChatGroupInvite.invited_by)
            .filter(ChatGroupInvite.conversation_id == conversation_id, _answerable()).all()}


def _answerable():
    """The condition of an invitation the invited person is shown (_open): whoever sent it holds an active account and
    is in the group, and the person is not (_in_the_group). Any other waits for that to be so again, or for another
    invitation in its place (invite), and until then counts nowhere."""
    from sqlalchemy import exists
    from app.core.models import ChatGroupInvite, ChatMember, User
    sender, place = User.__table__.alias(), ChatMember.__table__.alias()
    return exists().where(sender.c.id == ChatGroupInvite.invited_by, sender.c.is_active.is_(True),
                          place.c.conversation_id == ChatGroupInvite.conversation_id,
                          place.c.user_id == sender.c.id) & ~_in_the_group()


def _in_the_group():
    """The condition of an invitation whose person is in the group: an earlier release, which knows no invitations,
    added them."""
    from sqlalchemy import exists
    from app.core.models import ChatGroupInvite, ChatMember
    own = ChatMember.__table__.alias()
    return exists().where(own.c.conversation_id == ChatGroupInvite.conversation_id,
                          own.c.user_id == ChatGroupInvite.user_id)


def clear_answered_by_an_earlier_release(db) -> int:
    """Delete the invitations of people who are in the group already (the caller commits); returns how many. Left, one
    would come up again the day its person leaves the group."""
    from app.core.models import ChatGroupInvite
    return db.query(ChatGroupInvite).filter(_in_the_group()).delete(synchronize_session=False)


def invite(db, me, conversation_id, ids) -> None:
    """Write ``me``'s invitations of ``ids`` (the caller holds the group's lock, or made it in this transaction), in
    the place of any that could not be answered or that an earlier owner sent."""
    from app.core.models import ChatGroupInvite
    clear(db, conversation_id, ids)
    for uid in sorted(ids):
        db.add(ChatGroupInvite(conversation_id=conversation_id, user_id=uuid.UUID(str(uid)), invited_by=me.id))
    db.flush()


def people_invited(db, me, conversation_ids) -> dict:
    """{group: [{"id", "username", "photo"}, ...]} of those ``me``, the groups' owner, invited to each of
    ``conversation_ids`` and who have not answered. Not those an earlier owner invited: ``me`` may not know them, and
    they have not agreed to be known here."""
    from app.core import profile_photos
    from app.core.models import ChatGroupInvite, User
    ids = list(conversation_ids)
    if not ids:
        return {}
    out: dict = {}
    people = []
    for conv, uid, username in (db.query(ChatGroupInvite.conversation_id, User.id, User.username)
                                .join(User, User.id == ChatGroupInvite.user_id)
                                .filter(ChatGroupInvite.conversation_id.in_(ids), ChatGroupInvite.invited_by == me.id,
                                        _answerable())
                                .order_by(User.username).all()):
        people.append({"id": str(uid), "username": username})
        out.setdefault(conv, []).append(people[-1])
    if people:
        profile_photos.add_to(db, me, people)
    return out


def _open(db, me):
    """The query of ``me``'s open invitations with their groups and who sent them: an active member of the group."""
    from sqlalchemy import and_
    from app.core.models import ChatConversation, ChatGroupInvite, ChatMember, User
    return (db.query(ChatGroupInvite, ChatConversation, User)
            .join(ChatConversation, ChatConversation.id == ChatGroupInvite.conversation_id)
            .join(User, User.id == ChatGroupInvite.invited_by)
            .join(ChatMember, and_(ChatMember.conversation_id == ChatGroupInvite.conversation_id,
                                   ChatMember.user_id == ChatGroupInvite.invited_by))
            .filter(ChatGroupInvite.user_id == me.id, User.is_active.is_(True), ~_in_the_group()))


def waiting_for(db, me) -> list:
    """``me``'s open invitations, newest first; none while group chats are turned off."""
    from app.core import chat, chat_settings
    from app.core.models import ChatGroupInvite
    if not chat_settings.value(chat_settings.GROUPS):
        return []
    rows = _open(db, me).order_by(ChatGroupInvite.created_at.desc()).limit(LISTED).all()
    return [{"conversation_id": str(conv.id), "title": chat.unseal(conv.id, conv.enc_title, "title"),
             "invited_by": {"id": str(by.id), "username": by.username}, "created_at": chat._iso(inv.created_at)}
            for inv, conv, by in rows]


def accept(db, me, conversation_id):
    """``me`` joins the group they were invited to, from its newest message on; returns the group."""
    from app.core import chat, chat_settings
    from app.core.models import ChatGroupInvite, ChatMember
    if not chat_settings.value(chat_settings.GROUPS):
        raise chat.ChatError(403, chat.GROUPS_OFF)
    conv = chat._lock(db, conversation_id)
    found = _open(db, me).filter(ChatGroupInvite.conversation_id == conversation_id).first() if conv else None
    if found is None:
        raise chat.ChatError(404, GONE)
    present = chat.member_ids(db, conv.id)
    if not any(str(i) == str(me.id) for i in present):
        if len(chat._people_now(db, present)) + 1 > int(chat_settings.value(chat_settings.MAX_GROUP)):
            raise chat.ChatError(409, FULL)
        db.add(ChatMember(conversation_id=conv.id, user_id=me.id, place="member", joined_seq=conv.last_seq or 0))
        db.flush()
        chat._system(db, conv, me, "added", targets=[me.id])
    db.delete(found[0])
    db.commit()
    return conv


def decline(db, me, conversation_id) -> Optional[uuid.UUID]:
    """Delete ``me``'s invitation to the group; returns who sent it. Under the group's lock, as accept: of the two at
    once, the later finds no invitation."""
    from app.core import chat
    from app.core.models import ChatGroupInvite
    chat._lock(db, conversation_id)
    row = db.query(ChatGroupInvite.invited_by).filter(ChatGroupInvite.conversation_id == conversation_id,
                                                      ChatGroupInvite.user_id == me.id).first()
    if row is None or not withdraw(db, conversation_id, me.id):
        raise chat.ChatError(404, GONE)
    db.commit()
    return row[0]


def withdraw(db, conversation_id, user_id, *, by=None) -> bool:
    """Delete the invitation of ``user_id`` to the group, or only one ``by`` sent (the caller commits); whether there
    was one."""
    from app.core.models import ChatGroupInvite
    rows = db.query(ChatGroupInvite).filter(ChatGroupInvite.conversation_id == conversation_id,
                                            ChatGroupInvite.user_id == user_id)
    if by is not None:
        rows = rows.filter(ChatGroupInvite.invited_by == by)
    return bool(rows.delete(synchronize_session=False))


def clear(db, conversation_id, ids) -> None:
    """Delete any invitation of ``ids`` to the group (the caller commits)."""
    from app.core.models import ChatGroupInvite
    if ids:
        db.query(ChatGroupInvite).filter(ChatGroupInvite.conversation_id == conversation_id,
                                         ChatGroupInvite.user_id.in_([uuid.UUID(str(i)) for i in ids])
                                         ).delete(synchronize_session=False)


def sender_left(db, conversation_id, user_id) -> list:
    """``user_id`` is no longer in the group: what they sent goes with them (the caller commits); returns the ids of
    those it was sent to, whose notices end with it."""
    from app.core.models import ChatGroupInvite
    sent = db.query(ChatGroupInvite).filter(ChatGroupInvite.conversation_id == conversation_id,
                                            ChatGroupInvite.invited_by == user_id)
    ids = [str(row.user_id) for row in sent.all()]
    clear(db, conversation_id, ids)
    return ids
