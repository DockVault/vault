"""The chats a compliance case covers: whose, what the approval writes of them, and who is told of it
(docs/design/chat-holds-and-export.md; what a hold keeps of them: app/core/kept_chats.py).

A case asks for chats by scope items of their own: ``person_chats`` (the conversations a person is in, for the time they
are) and ``room_chats`` (every channel of a secure room). The approval writes a row of ``compliance_case_chats`` for each
part of a conversation covered; the database keeps those rows true from then on. What a case reads is those rows, as long
as the scope item they came through still stands (a narrowing removes it: the hold keeps the conversation, the auditor
no longer reads it), and the case's dates, by when a message was written (app/core/case_chat_access.py).
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from app.core import case_cover
from app.core import case_rules as rules

logger = logging.getLogger(__name__)

VIEWED, EXPORTED = "case_chat_viewed", "case_chat_exported"
PERSON, ROOM = "person", "room"                   # how a part of a conversation came into the case
OWN, ROOMS, BOTH = "own", "rooms", "both"         # whose chats a notice says they are, to the person told


# A step that writes a case's cover waits this long for one lock, then lets go of every lock of the chats and asks again,
# this many times. Shorter than the database's deadlock_timeout (a second): a message, a clean-up or an account's
# deletion that goes through the same conversations in another order is never the one the database ends.
LOCK_WAIT_MS, LOCK_TRIES = 400, 20


Busy = case_cover.Busy                 # the conversations to cover stayed with other work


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


def recorded(db, case) -> bool:
    """Whether ``case`` has records of what it covers (compliance_case_chats): a narrowing leaves them, and while the
    case's hold stands or waits they keep what they cover."""
    from app.core.models import ComplianceCaseChat as C
    return db.query(C.case_id).filter(C.case_id == case.id).first() is not None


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
    many of those conversations the auditor read or exported."""
    whose = subjects(db, case) if whose is None else whose
    people = told(db, whose)
    read = chats_read(db, case, whose) if summary and people else {}
    for person, chats in people.items():
        counts.setdefault(person, {"vaults": 0, **alone}).update(
            chats=chats, **({"chats_read": read.get(person, 0)} if summary else {}))
    return counts


def chats_read(db, case, whose: dict) -> dict:
    """{person told about ``whose`` chats (text): how many of the conversations they are told about the case's auditor
    read or exported}: never how many of anyone else's."""
    from app.core.models import AuditLog, ComplianceCaseChat as C
    read = {r[0] for r in db.query(AuditLog.resource_id).filter(
        AuditLog.case_id == case.id, AuditLog.action.in_((VIEWED, EXPORTED)), AuditLog.status == "success").distinct()}
    by: dict = {}
    for conv, who in db.query(C.conversation_id, C.through_id).filter(C.case_id == case.id).distinct():
        if str(conv) in read:
            by.setdefault(who, set()).add(conv)
    theirs: dict = {}
    for who in whose[PERSON]:
        theirs.setdefault(str(who), set()).update(by.get(who, ()))
    for room in whose[ROOM]:
        for admin in room_admins(db, room):
            theirs.setdefault(str(admin), set()).update(by.get(room, ()))
    return {person: len(convs) for person, convs in theirs.items()}


def kept_messages(db, case, *, holds=None) -> int:
    """How many deleted messages are kept of the conversations ``case`` covers. With ``holds`` (the case's, for its
    auditor) only those kept while one of them stood: what another case kept before or after is another
    investigation's."""
    from sqlalchemy import and_, false, func, or_
    from app.core.models import ComplianceCaseChat as C, HeldChatMessage as K
    q = db.query(func.count(K.id)).filter(K.conversation_id.in_(
        db.query(C.conversation_id).filter(C.case_id == case.id)))
    if holds is not None:
        q = q.filter(or_(false(), *[and_(K.kept_at >= h.placed_at, *([K.kept_at <= h.released_at] if h.released_at
                                                                    is not None else [])) for h in holds]))
    return int(q.scalar() or 0)


def whose_names(db, case, viewer, *, held: bool = False) -> dict:
    """The people and the secure rooms whose chats ``case`` covers, for who may read whom the case is about. A room's
    name only for a ``viewer`` who is in it, or the case's auditor once the case is approved, who reads it there.
    ``held`` adds those a narrowing left out, whose chats the case's records go on covering under its hold, each
    marked ``no_longer_read`` when the case no longer reads them."""
    from app.core import chat, rooms
    from app.core.models import Room, RoomMember
    read = subjects(db, case)
    whose = ever(db, case) if held else read

    def mark(kind, who) -> dict:
        return {"no_longer_read": who not in read[kind]} if held else {}
    names = chat._usernames(db, whose[PERSON])
    q = db.query(Room).filter(Room.id.in_(whose[ROOM]))
    if not (str(case.auditor_id) == str(viewer.id) and case.status == rules.ACTIVE):
        q = q.filter(Room.id.in_(db.query(RoomMember.room_id).filter(RoomMember.user_id == viewer.id)))
    found = {r.id: rooms.name_of(r) for r in q} if whose[ROOM] else {}
    return {"people": [{"user_id": str(p), "username": names.get(str(p)), **mark(PERSON, p)} for p in whose[PERSON]],
            "rooms": [{"room_id": str(r), "name": found.get(r), **mark(ROOM, r)} for r in whose[ROOM]]}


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


def in_parts(model, spans, case):
    """The messages (``model``: the live ones, or those a legal hold kept) of the parts ``spans`` of a conversation, each
    (after which, up to which or None), that were written within the case's dates."""
    from sqlalchemy import and_, or_
    clause = or_(*[and_(model.seq > first, *([] if last is None else [model.seq <= last])) for first, last in spans])
    bounds = ([model.created_at >= case.files_from] if case.files_from is not None else []) + \
             ([model.created_at <= case.files_to] if case.files_to is not None else [])
    return and_(clause, *bounds)


# --------------------------------------------------------------------------- the approval

def _places(db, whose: dict, *, stints: Optional[dict] = None) -> list:
    """(conversation, through, through id, from, to) of every part of a conversation ``whose`` chats are, now. A group
    a person left is covered for each time they were in it, from when they joined to when they left (_stints); one
    they are back in, for each earlier time as well as from their present joining."""
    from sqlalchemy import func
    from app.core.models import ChatConversation, ChatMember, ChatMessage
    out = []
    people = list(whose[PERSON])
    if stints is None:
        stints = _stints(db, people) if people else {}
    for person in people:
        mine = [(conv, joined) for conv, joined in db.query(ChatMember.conversation_id, ChatMember.joined_seq)
                .filter(ChatMember.user_id == person)]
        out += [(conv, PERSON, person, int(joined or 0), None) for conv, joined in mine]
        still = {conv: int(joined or 0) for conv, joined in mine}
        found = {}
        for conv, parts in stints.get(str(person), {}).items():
            if conv in still:                           # back in it: the times before the present one
                parts = [(first, last) for first, last in parts if last <= still[conv]]
            if parts:
                found[conv] = parts
        out += [(conv, PERSON, person, first, last) for conv, parts in found.items() for first, last in parts]
        # A room's channel a person lost their seat in with no line saying so (an older release wrote none): there,
        # as before, from their first message in it to their last.
        left = (db.query(ChatMessage.conversation_id, func.min(ChatMessage.seq), func.max(ChatMessage.seq))
                .filter(ChatMessage.sender_id == person, ChatMessage.kind == "text")
                .group_by(ChatMessage.conversation_id))
        out += [(conv, PERSON, person, int(first) - 1, int(last)) for conv, first, last in left
                if conv not in still and conv not in found]
    for room in whose[ROOM]:
        out += [(conv, ROOM, room, 0, None) for (conv,) in db.query(ChatConversation.id)
                .filter(ChatConversation.room_id == room)]
    return out


def _places_gone(db, case, whose: dict) -> list:
    """_places of the conversations that are gone and that a legal hold kept, another case's or its own, while it stands
    or waits for its purge: a hold is placed first so that the case asked for after it finds what was deleted meanwhile.
    Each time a person was in one is read from the place kept as they left it, or the conversation went with them in it,
    and from its lines for who had left before the hold. Only the parts with a message within the case's dates."""
    from sqlalchemy import exists, func
    from app.core import kept_chats
    from app.core.models import (ChatConversation, HeldChatConversation as K, HeldChatMember as P,
                                 HeldChatMessage as M)
    ids = {conv: (kept_at, room) for conv, kept_at, room in db.query(K.id, K.kept_at, K.room_id).filter(
        ~exists().where(ChatConversation.id == K.id), ~kept_chats.purgeable(K.id, datetime.utcnow()))}
    if not ids:
        return []
    out = {(conv, ROOM, room, 0): None for conv, (_at, room) in ids.items() if room in whose[ROOM]}
    stints = _stints(db, whose[PERSON], conversations=ids, kept=True) if whose[PERSON] else {}
    for person in whose[PERSON]:
        times = [(conv, *part) for conv, parts in stints.get(str(person), {}).items() for part in parts]
        for conv, joined, at in db.query(P.conversation_id, P.joined_seq, P.kept_at).filter(
                P.user_id == person, P.conversation_id.in_(ids)):
            last = None if at >= ids[conv][0] else int(db.query(func.max(M.seq)).filter(
                M.conversation_id == conv, M.created_at <= at).scalar() or 0)
            times.append((conv, int(joined or 0), last))
        for conv, first, last in times:
            had = out.get((conv, PERSON, person, first), 0)
            out[conv, PERSON, person, first] = None if None in (had, last) else max(had, last)
    return [(*key, last) for key, last in out.items() if db.query(M.id).filter(
        M.conversation_id == key[0], in_parts(M, [(key[3], last)], case)).first() is not None]


def _group_seqs(db) -> dict:
    """{group: its newest message's number}: a line written in a group since raises it (chat._stamp)."""
    from app.core import chat
    from app.core.models import ChatConversation
    return dict(db.query(ChatConversation.id, ChatConversation.last_seq).filter(ChatConversation.kind == chat.GROUP))


def _stints_again(db, people, early: dict, seen: dict) -> dict:
    """``early`` (_stints read before the turn, when the groups' numbers were ``seen``) brought up to now: the groups
    whose number moved since, or that are new, are read again, the others kept as read, and those deleted since are
    left out. Under the turn, so the groups read again are the few written in meanwhile, not every group of the
    deployment."""
    now = _group_seqs(db)
    changed = {conv for conv, seq in now.items() if seen.get(conv) != seq}
    fresh = _stints(db, people, conversations=changed) if changed else {}
    out = {person: {conv: parts for conv, parts in convs.items() if conv in now and conv not in changed}
           for person, convs in early.items()}
    for person, convs in fresh.items():
        out.setdefault(person, {}).update(convs)
    return out


def _stints(db, people, *, conversations=None, kept: bool = False) -> dict:
    """{person id (str): {conversation: [(from, to), ...]}}: each time each of ``people`` was in a group (or a room's
    channel), read from the lines the server writes there (app/core/chat.py _system). A time in it starts at the line
    that added them (so the messages after it), or at the group's start for someone in it from when it was made (no
    line adds them); it ends at the line saying they left or were removed. A room's channel gives a seat by role with no
    line, and an overseer from outside one that begins late: the line that ends such a seat says where it began
    (``since``, app/core/rooms.py _seat_gone). A line that only names someone who is not in
    the group (a call they started before they left, a room an administrator handed over) begins none. A person who
    only read is covered as one who wrote. A time with no line ending it is the person's present place, which their
    membership gives (_places).
    Every group's lines are read once for all ``people``; with ``conversations``, only those groups'. ``kept``: of what
    a legal hold kept of them."""
    from app.core import chat, models
    ChatConversation, ChatMessage = ((models.HeldChatConversation, models.HeldChatMessage) if kept else
                                     (models.ChatConversation, models.ChatMessage))
    wanted = {str(p) for p in people}
    rows = (db.query(ChatMessage.id, ChatMessage.conversation_id, ChatMessage.seq, ChatMessage.enc_body,
                     ChatConversation.created_by)
            .join(ChatConversation, ChatConversation.id == ChatMessage.conversation_id)
            .filter(ChatConversation.kind == chat.GROUP, ChatMessage.kind == "system")
            .order_by(ChatMessage.conversation_id, ChatMessage.seq))
    if conversations is not None:
        rows = rows.filter(ChatMessage.conversation_id.in_(list(conversations)))
    out: dict = {}
    since: dict = {}                       # (person, conversation) -> where their present time in it starts
    for mid, conv, seq, enc, maker in rows.yield_per(1000):
        raw = chat.unseal(mid, enc, "body")
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        if not isinstance(body, dict):
            continue
        event, actor = body.get("event"), str(body.get("actor"))
        targets = {str(t.get("id") if isinstance(t, dict) else t) for t in body.get("targets") or []}
        for person in wanted & (targets | {actor}):
            key = (person, conv)
            before = conv in out.get(person, {})       # they left it once already
            if event == "added" and person in targets:
                since.setdefault(key, int(seq) - 1)
            elif event == "room_handed_over":
                # The administrator who hands a room over is not in it. Who it goes to is in it from this line, unless
                # they were in it already: added by a line of its own (since has it), or its maker, whom no line adds.
                if person in targets:
                    since.setdefault(key, 0 if str(maker) == person and not before else int(seq) - 1)
            elif (event == "left" and person == actor) or (event == "removed" and person in targets):
                began = since.pop(key, 0)
                if isinstance(body.get("since"), int):
                    began = body["since"]
                out.setdefault(person, {}).setdefault(conv, []).append((began, int(seq)))
            elif not before:
                since.setdefault(key, 0)   # they act in it, so they were in it from its start
            # Else the line names someone who left (a group call they started, which ended after they went): being
            # back in it takes a line that adds them.
    return out


def lock(db, case, *, conversations: bool = True, records: bool = False) -> None:
    """Before ``case``'s cover is written (cover): take the turn of who is in which conversation (kept_chats.TURN), and
    with ``conversations`` (a hold will stand) the rows of those it will cover, until the transaction ends: a message
    deleted meanwhile waits, then finds the hold. With ``records`` (an undo of a release) the conversations are also
    those the case recorded (compliance_case_chats), which a person it follows may have left since, and the case's
    records themselves are then locked FOR UPDATE: they stand for a conversation deleted since, which has no row to
    lock, and the purges take them FOR KEY SHARE (kept_chats.covers_in_use). Raises Busy, the transaction as it was,
    when they are not to be had. Nothing outside PostgreSQL.

    The groups' lines are read before the turn, which would otherwise hold every join and leave of the deployment
    while they are; under it only the groups written in meanwhile are read again (_stints_again), and what the case
    covers is kept for its cover in this transaction (cover), which does not read them a third time."""
    from sqlalchemy import or_
    from app.core import kept_chats
    from app.core.models import ChatConversation, ComplianceCaseChat as C
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    whose = subjects(db, case)
    people = list(whose[PERSON])
    seen = _group_seqs(db) if people else {}
    early = _stints(db, people) if people else {}

    def take() -> list:
        places = _places(db, whose, stints=_stints_again(db, people, early, seen) if people else {})
        gone = _places_gone(db, case, whose)
        wanted = {p[0] for p in places} if conversations else set()
        if records:
            wanted |= {r[0] for r in db.query(C.conversation_id).filter(C.case_id == case.id)}
        if wanted:
            (db.query(ChatConversation.id).filter(ChatConversation.id.in_(wanted)).order_by(ChatConversation.id)
             .with_for_update().all())
        if records or gone:
            # A conversation that is gone has no row: while the records of it are locked, whatever case they are of, the
            # purge leaves what a hold kept of it (kept_chats.covers_in_use).
            key = (C.case_id, C.conversation_id, C.through_id, C.from_seq)
            db.query(*key).filter(or_(C.conversation_id.in_({p[0] for p in gone}), *(
                [C.case_id == case.id] if records else []))).order_by(*key).with_for_update().all()
        return places + _places_gone(db, case, whose)
    places = case_cover.under_the_turn(db, kept_chats.TURN, take, tries=LOCK_TRIES, wait_ms=LOCK_WAIT_MS)
    db.info[_PLACES] = (db.get_transaction(), case.id, places)


_PLACES = "case_chats.places"         # what lock read under the turn, for cover in the same transaction


def _places_now(db, case) -> list:
    """What ``case`` covers, as lock read it under the turn in this transaction, or read now."""
    kept = db.info.pop(_PLACES, None)
    if kept is not None and kept[0] is db.get_transaction() and kept[1] == case.id:
        return kept[2]
    whose = subjects(db, case)
    return _places(db, whose) + _places_gone(db, case, whose)


COVERED = "case_chats_covered"                      # the audit row of a cover written after an upgrade (cover_unrecorded)


def unrecorded(db) -> list:
    """The open cases whose scope asks for chats and that a release knowing no chats approved or held: no row under the
    case counts the conversations its approval, its hold or a later cover covered (case_cover.unrecorded)."""
    return case_cover.unrecorded(db, rules.CHAT_KINDS, "chats", COVERED)


def cover_unrecorded(db) -> list:
    """Cover the chats of each case a release that knew no chats approved or held (unrecorded): going back to it and
    returning leaves a case whose scope asks for chats with no record of them, which reads none and whose hold keeps
    none. Its cover is written as its approval writes it (lock, then cover), with an audit row under the case saying
    how many conversations (case_cover.cover_unrecorded). Run at each start and in the pruner's daily pass. Returns the
    ids of the cases covered."""
    def write(case) -> int:
        lock(db, case)
        return cover(db, case)
    return case_cover.cover_unrecorded(db, unrecorded(db), write, word="chats", action=COVERED, what="chats",
                                       logger=logger)


def cover(db, case) -> int:
    """Write what ``case`` covers of the chats, as it is now, the turn taken (lock). Written again (a release undone),
    it adds what came since: a part that ended goes on when the person is back in it. Returns how many conversations."""
    from app.core.models import ComplianceCaseChat as C
    have = {(r.conversation_id, r.through_id, int(r.from_seq)): r for r in db.query(C).filter(C.case_id == case.id)}
    open_ = {(conv, who) for (conv, who, _first), r in have.items() if r.to_seq is None}
    places = _places_now(db, case)
    for conv, through, who, first, last in places:
        if (conv, who) in open_:
            continue
        row = have.get((conv, who, first))
        if row is None:
            db.add(C(case_id=case.id, conversation_id=conv, through=through, through_id=who, from_seq=first,
                     to_seq=last))
        elif last is None or last > row.to_seq:
            row.to_seq = last
    db.flush()
    return len({p[0] for p in places})


# --------------------------------------------------------------------------- what the people told of it see

def read_of(db, case, user_id) -> list:
    """What the case's auditor read of the chats ``user_id`` is told about, newest first: when, how many messages, and
    whether a copy was exported.
    Which conversation only while they are in it (its people, as they see them)."""
    from app.core import chat
    from app.core.models import AuditLog, ChatMember, ComplianceCaseChat as C
    whose = ever(db, case)
    mine = [p for p in whose[PERSON] if str(p) == str(user_id)]
    mine += [r for r in whose[ROOM] if str(user_id) in {str(a) for a in room_admins(db, r)}]
    if not mine:
        return []
    convs = {str(r[0]) for r in db.query(C.conversation_id).filter(C.case_id == case.id, C.through_id.in_(mine))}
    rows = (db.query(AuditLog).filter(AuditLog.case_id == case.id, AuditLog.action.in_((VIEWED, EXPORTED)),
                                      AuditLog.status == "success", AuditLog.resource_id.in_(sorted(convs)))
            .order_by(AuditLog.timestamp.desc()).limit(200).all()) if convs else []
    here = {str(r[0]) for r in db.query(ChatMember.conversation_id).filter(ChatMember.user_id == user_id)}
    people: dict = {}
    for cid in {r.resource_id for r in rows} & here:
        ids = [r[0] for r in db.query(ChatMember.user_id).filter(ChatMember.conversation_id == uuid.UUID(cid))]
        names = chat._usernames(db, ids)
        people[cid] = sorted(names[str(i)] for i in ids if str(i) != str(user_id) and names.get(str(i)))
    return [{"at": _iso(r.timestamp), "messages": int((r.details or {}).get("messages") or 0),
             "exported": r.action == EXPORTED,
             "with": people.get(r.resource_id)} for r in rows]
