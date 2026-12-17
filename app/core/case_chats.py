"""The chats a compliance case covers: whose, what the approval writes of them, and who is told of it
(docs/design/chat-holds-and-export.md; what a hold keeps of them: app/core/kept_chats.py).

A case asks for chats by scope items of their own: ``person_chats`` (the conversations a person is in, for the time they
are) and ``room_chats`` (every channel of a secure room). The approval writes a row of ``compliance_case_chats`` for each
part of a conversation covered; the database keeps those rows true from then on. What a case reads is those rows, as long
as the scope item they came through still stands (a narrowing removes it: the hold keeps the conversation, the auditor
no longer reads it), and the case's dates, by when a message was written (app/core/case_chat_access.py).
"""
from __future__ import annotations

import uuid
from typing import Dict, List, Optional

from app.core import case_rules as rules

VIEWED = "case_chat_viewed"
PERSON, ROOM = "person", "room"                   # how a part of a conversation came into the case
OWN, ROOMS, BOTH = "own", "rooms", "both"         # whose chats a notice says they are, to the person told


def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


# --------------------------------------------------------------------------- whose chats

def items(db, case) -> list:
    """The chat items of the case's scope (case_rules.ScopeItem), in id order."""
    from app.core.models import ComplianceCaseScope as S
    return [rules.ScopeItem(kind, target) for kind, target in db.query(S.kind, S.target_id)
            .filter(S.case_id == case.id, S.kind.in_(rules.CHAT_KINDS)).order_by(S.kind, S.target_id)]


def asked(db, case) -> bool:
    return bool(items(db, case))


def grouped(chat_items) -> Dict[str, List[uuid.UUID]]:
    """{"person": [people], "room": [rooms]} of ``chat_items``."""
    out: Dict[str, List[uuid.UUID]] = {PERSON: [], ROOM: []}
    for item in chat_items:
        out[PERSON if item.kind == rules.PERSON_CHATS else ROOM].append(item.target_id)
    return out


def to_pick(db, viewer, person) -> dict:
    """What a case could cover of ``person``'s chats, for choosing: how many conversations they are in, and the secure
    rooms they are in, each with its size (its name only for a ``viewer`` who is in it)."""
    from sqlalchemy import func
    from app.core import rooms
    from app.core.models import ChatConversation, ChatMember, Room, RoomMember, Vault

    def per_room(model, ids):
        return dict(db.query(model.room_id, func.count()).filter(model.room_id.in_(ids)).group_by(model.room_id))

    found = (db.query(Room, RoomMember.room_role).join(RoomMember, RoomMember.room_id == Room.id)
             .filter(RoomMember.user_id == person.id).order_by(Room.created_at, Room.id).all())
    ids = [r.id for r, _role in found]
    people, channels, vaults = [per_room(model, ids) for model in (RoomMember, ChatConversation, Vault)]
    mine = {r[0] for r in db.query(RoomMember.room_id).filter(RoomMember.user_id == viewer.id,
                                                              RoomMember.room_id.in_(ids))}
    return {"chats": int(db.query(func.count()).select_from(ChatMember).filter(ChatMember.user_id == person.id)
                         .scalar() or 0),
            "rooms": [{"id": str(r.id), "name": rooms.name_of(r) if r.id in mine else None, "role": role,
                       "created_at": _iso(r.created_at), "people": int(people.get(r.id, 0)),
                       "channels": int(channels.get(r.id, 0)), "vaults": int(vaults.get(r.id, 0))}
                      for r, role in found]}


def subjects(db, case) -> Dict[str, List[uuid.UUID]]:
    """Whose chats ``case`` covers now (or asks for, while it waits)."""
    return grouped(items(db, case))


def ever(db, case) -> Dict[str, List[uuid.UUID]]:
    """Whose chats ``case`` covers or did: those a narrowing left out too, whose notices and page go on."""
    from app.core.models import ComplianceCaseChat as C
    out = subjects(db, case)
    for through, who in (db.query(C.through, C.through_id).filter(C.case_id == case.id).distinct()
                         .order_by(C.through_id)):
        if who not in out[through]:
            out[through].append(who)
    return out


def room_admins(db, room_id) -> list:
    """The people who answer for a secure room: its admins."""
    from app.core.models import RoomMember
    from app.core.rooms import ADMIN
    return [r[0] for r in db.query(RoomMember.user_id).filter(RoomMember.room_id == room_id,
                                                              RoomMember.room_role == ADMIN)
            .order_by(RoomMember.user_id)]


def told(db, whose: dict) -> dict:
    """{person id (text): whose chats they are to them} of everyone to tell about ``whose`` chats (subjects)."""
    out = {str(p): OWN for p in whose[PERSON]}
    for room in whose[ROOM]:
        for admin in room_admins(db, room):
            out[str(admin)] = ROOMS if out.get(str(admin), ROOMS) == ROOMS else BOTH
    return out


def with_chats(db, case, counts: dict, *, whose: Optional[dict] = None, summary: bool = False,
               **alone) -> dict:
    """``counts`` ({person: what their notice counts}) with whose chats the case covers added for each person told of
    them; a person told of chats only counts no vault, and the rest of their notice is ``alone``. ``summary``: with how
    many conversations the auditor read."""
    people = told(db, subjects(db, case) if whose is None else whose)
    read = {"chats_read": chats_read(db, case)} if summary and people else {}
    for person, chats in people.items():
        counts.setdefault(person, {"vaults": 0, **alone}).update(chats=chats, **read)
    return counts


def chats_read(db, case) -> int:
    """How many conversations the case's auditor read under it."""
    from sqlalchemy import func
    from app.core.models import AuditLog
    return int(db.query(func.count(func.distinct(AuditLog.resource_id))).filter(
        AuditLog.case_id == case.id, AuditLog.action == VIEWED, AuditLog.status == "success").scalar() or 0)


def kept_messages(db, case) -> int:
    """How many deleted messages are kept of the conversations ``case`` covers."""
    from sqlalchemy import func
    from app.core.models import ComplianceCaseChat as C, HeldChatMessage as K
    return int(db.query(func.count(K.id)).filter(K.conversation_id.in_(
        db.query(C.conversation_id).filter(C.case_id == case.id))).scalar() or 0)


def whose_names(db, case, viewer) -> dict:
    """The people and the secure rooms whose chats ``case`` covers, for who may read whom the case is about. A room's
    name only for a ``viewer`` who is in it, or the case's auditor once the case is approved, who reads it there."""
    from app.core import chat, rooms
    from app.core.models import Room, RoomMember
    whose = subjects(db, case)
    names = chat._usernames(db, whose[PERSON])
    q = db.query(Room).filter(Room.id.in_(whose[ROOM]))
    if not (str(case.auditor_id) == str(viewer.id) and case.status == rules.ACTIVE):
        q = q.filter(Room.id.in_(db.query(RoomMember.room_id).filter(RoomMember.user_id == viewer.id)))
    found = {r.id: rooms.name_of(r) for r in q} if whose[ROOM] else {}
    return {"people": [{"user_id": str(p), "username": names.get(str(p))} for p in whose[PERSON]],
            "rooms": [{"room_id": str(r), "name": found.get(r)} for r in whose[ROOM]]}


def told_of(db, case, conversation_ids) -> dict:
    """{person (text): (whose chats they are to them, how many of ``conversation_ids``)} of everyone told that those
    conversations of ``case`` were read out: the people whose chats they are, and the admins of their rooms."""
    from app.core.models import ComplianceCaseChat as C
    out: dict = {}
    now = {who for found in subjects(db, case).values() for who in found}
    for conv, through, who in (db.query(C.conversation_id, C.through, C.through_id)
                               .filter(C.case_id == case.id, C.conversation_id.in_(list(conversation_ids))).distinct()):
        if who not in now:
            continue
        for person, chats in told(db, {PERSON: [], ROOM: [], through: [who]}).items():
            before, convs = out.get(person, (chats, set()))
            out[person] = (chats if before == chats else BOTH, convs | {conv})
    return {person: (chats, len(convs)) for person, (chats, convs) in out.items()}


def tells(db, case, user_id) -> bool:
    """Whether ``case`` covers, or covered, chats ``user_id`` is told about."""
    return str(user_id) in told(db, ever(db, case))


def cases_telling(db, user_id) -> list:
    """The cases that told ``user_id`` of their chats, or of the channels of a secure room they are an admin of."""
    from sqlalchemy import and_, or_
    from app.core.models import ComplianceCase, ComplianceCaseChat as C, ComplianceCaseScope as S, RoomMember
    from app.core.rooms import ADMIN
    mine = [r[0] for r in db.query(RoomMember.room_id).filter(RoomMember.user_id == user_id,
                                                              RoomMember.room_role == ADMIN)]
    found = {r[0] for r in db.query(S.case_id).filter(or_(
        and_(S.kind == rules.PERSON_CHATS, S.target_id == user_id),
        and_(S.kind == rules.ROOM_CHATS, S.target_id.in_(mine))))}
    found |= {r[0] for r in db.query(C.case_id).filter(C.through_id.in_([user_id, *mine])).distinct()}
    return [r[0] for r in db.query(ComplianceCase.id).filter(ComplianceCase.id.in_(list(found)),
                                                             ComplianceCase.notice_written_at.isnot(None))]


# --------------------------------------------------------------------------- the approval

def _places(db, whose: dict) -> list:
    """(conversation, through, through id, from, to) of every part of a conversation ``whose`` chats are, now. A group
    a person left is covered from their first message in it to their last: their place in it is no longer known."""
    from sqlalchemy import func
    from app.core.models import ChatConversation, ChatMember, ChatMessage
    out = []
    for person in whose[PERSON]:
        mine = [(conv, joined) for conv, joined in db.query(ChatMember.conversation_id, ChatMember.joined_seq)
                .filter(ChatMember.user_id == person)]
        out += [(conv, PERSON, person, int(joined or 0), None) for conv, joined in mine]
        left = (db.query(ChatMessage.conversation_id, func.min(ChatMessage.seq), func.max(ChatMessage.seq))
                .filter(ChatMessage.sender_id == person, ChatMessage.kind == "text")
                .group_by(ChatMessage.conversation_id))
        still = {conv for conv, _joined in mine}
        out += [(conv, PERSON, person, int(first) - 1, int(last)) for conv, first, last in left if conv not in still]
    for room in whose[ROOM]:
        out += [(conv, ROOM, room, 0, None) for (conv,) in db.query(ChatConversation.id)
                .filter(ChatConversation.room_id == room)]
    return out


def lock(db, case) -> None:
    """Lock the conversations the approval of ``case`` will cover, in id order, until it commits: a message deleted
    meanwhile waits, then finds the hold (app/core/kept_chats.py). Asked again until no other has come."""
    from app.core.models import ChatConversation
    whose, have = subjects(db, case), set()
    for _ in range(5):
        wanted = sorted({p[0] for p in _places(db, whose)} - have, key=str)
        if not wanted:
            return
        (db.query(ChatConversation.id).filter(ChatConversation.id.in_(wanted)).order_by(ChatConversation.id)
         .with_for_update().all())
        have |= set(wanted)


def cover(db, case) -> int:
    """Write what ``case`` covers of the chats, as it is now; a part already written stays as it is. Returns how many
    conversations."""
    from app.core.models import ComplianceCaseChat as C
    have = {(r.conversation_id, r.through_id, int(r.from_seq)) for r in db.query(C).filter(C.case_id == case.id)}
    open_ = {(r.conversation_id, r.through_id) for r in db.query(C).filter(C.case_id == case.id, C.to_seq.is_(None))}
    places = _places(db, subjects(db, case))
    for conv, through, who, first, last in places:
        if (conv, who, first) not in have and (conv, who) not in open_:
            db.add(C(case_id=case.id, conversation_id=conv, through=through, through_id=who, from_seq=first,
                     to_seq=last))
    db.flush()
    return len({p[0] for p in places})


# --------------------------------------------------------------------------- what the people told of it see

def read_of(db, case, user_id) -> list:
    """What the case's auditor read of the chats ``user_id`` is told about, newest first: when, and how many messages.
    Which conversation only while they are in it (its people, as they see them)."""
    from app.core import chat
    from app.core.models import AuditLog, ChatMember, ComplianceCaseChat as C
    whose = ever(db, case)
    mine = [p for p in whose[PERSON] if str(p) == str(user_id)]
    mine += [r for r in whose[ROOM] if str(user_id) in {str(a) for a in room_admins(db, r)}]
    if not mine:
        return []
    convs = {str(r[0]) for r in db.query(C.conversation_id).filter(C.case_id == case.id, C.through_id.in_(mine))}
    rows = (db.query(AuditLog).filter(AuditLog.case_id == case.id, AuditLog.action == VIEWED,
                                      AuditLog.status == "success", AuditLog.resource_id.in_(sorted(convs)))
            .order_by(AuditLog.timestamp.desc()).limit(200).all()) if convs else []
    here = {str(r[0]) for r in db.query(ChatMember.conversation_id).filter(ChatMember.user_id == user_id)}
    people: dict = {}
    for cid in {r.resource_id for r in rows} & here:
        ids = [r[0] for r in db.query(ChatMember.user_id).filter(ChatMember.conversation_id == uuid.UUID(cid))]
        names = chat._usernames(db, ids)
        people[cid] = sorted(names[str(i)] for i in ids if str(i) != str(user_id) and names.get(str(i)))
    return [{"at": _iso(r.timestamp), "messages": int((r.details or {}).get("messages") or 0),
             "with": people.get(r.resource_id)} for r in rows]
