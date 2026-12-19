"""How a compliance case's auditor reads the chats the case covers (app/core/case_chats.py: which those are).

Only the compliance routes and a case's export use this, as they use app/core/case_access.py. A read is checked and
recorded as a file's is: the case, its window and its auditor; the conversation and the messages in it, as the case
covers them and within its dates (by when a message was written); the hourly limit on views; and the record, committed
before the answer. Live and kept messages (app/core/kept_chats.py) are shown together, in the order they were written.
"""
from __future__ import annotations

from typing import Optional, Set

from app.core import case_access as ca
from app.core import case_chats
from app.core import case_rules as rules
from app.core import kept_chats

VIEWED, LISTED = case_chats.VIEWED, "case_chats_listed"
PAGE, PAGE_MAX = 100, 200
NO_SUCH_CHAT = "no_such_chat"

# Why a file sent with a message is shown by its name and size only, as the reader and the export say it. Listed
# from the most telling: when copies of one file fail for different reasons, the first of these that applies is said.
NOT_OPENED_DATES = "Not opened: outside the case's dates"
NOT_OPENED_FOLDERS = "Not opened: outside the folders the case covers"
NOT_OPENED_VAULT = "Not opened: not in a vault the case covers"
_NOT_OPENED = (NOT_OPENED_DATES, NOT_OPENED_FOLDERS, NOT_OPENED_VAULT)

ca.TEXTS.setdefault(NO_SUCH_CHAT, "No such conversation in this case.")
ca.STATUS.setdefault(NO_SUCH_CHAT, 404)


# --------------------------------------------------------------------------- what the case reads

def parts(db, case, conversation_id=None) -> dict:
    """{conversation id: [(after, up to or None)]} the case reads now."""
    from app.core.models import ComplianceCaseChat as C
    whose = case_chats.subjects(db, case)
    ids = whose[case_chats.PERSON] + whose[case_chats.ROOM]
    if not ids:
        return {}
    q = db.query(C).filter(C.case_id == case.id, C.through_id.in_(ids))
    if conversation_id is not None:
        q = q.filter(C.conversation_id == conversation_id)
    out: dict = {}
    for r in q.order_by(C.conversation_id, C.from_seq):
        out.setdefault(r.conversation_id, []).append((int(r.from_seq), None if r.to_seq is None else int(r.to_seq)))
    return out


def _in_parts(model, spans, case):
    from sqlalchemy import and_, or_
    clause = or_(*[and_(model.seq > first, *([] if last is None else [model.seq <= last])) for first, last in spans])
    bounds = ([model.created_at >= case.files_from] if case.files_from is not None else []) + \
             ([model.created_at <= case.files_to] if case.files_to is not None else [])
    return and_(clause, *bounds)


def _messages(db, case, conversation_id, spans, now) -> list:
    """[live query, kept query] of the messages of one conversation the case reads. A message is in one of them."""
    from app.core.models import ChatMessage as L, HeldChatMessage as K
    return [db.query(L).filter(L.conversation_id == conversation_id, _in_parts(L, spans, case)),
            db.query(K).filter(K.conversation_id == conversation_id, _in_parts(K, spans, case),
                               ~kept_chats.purgeable(K.conversation_id, now))]


def _conversation(db, conversation_id, now):
    """The conversation, live or kept, and whether it is kept; (None, False) when neither is there."""
    from app.core.models import ChatConversation, HeldChatConversation as K
    live = db.get(ChatConversation, conversation_id)
    if live is not None:
        return live, False
    kept = db.query(K).filter(K.id == conversation_id, ~kept_chats.purgeable(K.id, now)).first()
    return kept, kept is not None


def _people(db, conversation_id, now) -> list:
    """[(person id, in it now)] of everyone in the conversation, or known to have been: the people who left while a hold
    kept it. Those in it first."""
    from app.core.models import ChatMember, HeldChatMember as K
    here = [r[0] for r in db.query(ChatMember.user_id).filter(ChatMember.conversation_id == conversation_id)
            .order_by(ChatMember.joined_at, ChatMember.user_id)]
    gone = [r[0] for r in db.query(K.user_id).filter(K.conversation_id == conversation_id,
                                                     ~kept_chats.purgeable(K.conversation_id, now))
            .order_by(K.kept_at)]
    return [(p, True) for p in here] + [(p, False) for p in dict.fromkeys(gone) if p not in here]


def _described(db, conv, kept: bool, now) -> dict:
    from app.core import chat, rooms
    from app.core.models import Room
    people = _people(db, conv.id, now)
    names = chat._usernames(db, [p for p, _here in people])
    room = db.get(Room, conv.room_id) if conv.room_id is not None else None
    return {"id": str(conv.id), "kind": "channel" if conv.room_id is not None else conv.kind,
            "title": chat.unseal(conv.id, conv.enc_title, "title"), "room": rooms.name_of(room) if room else None,
            "deleted": kept, "people": [{"id": str(p), "username": names.get(str(p)), "left": not here}
                                        for p, here in people]}


def about(db, conversation_id, now) -> Optional[dict]:
    """What a conversation is, as a listing says it, or None when it is neither there nor kept."""
    conv, kept = _conversation(db, conversation_id, now)
    return _described(db, conv, kept, now) if conv is not None else None


def there(db, conversation_id, now) -> bool:
    return _conversation(db, conversation_id, now)[0] is not None


def listing(db, case_id, user, *, now=None) -> dict:
    """The conversations ``case_id`` reads, the one last written in first: who is in each, and how many messages of it
    the case reads, from when to when. Recorded once in ten minutes, before it is answered."""
    from sqlalchemy import func
    now = now or ca.utcnow()
    case = ca.case_for(db, case_id, user, now=now)
    out = []
    for conversation_id, spans in parts(db, case).items():
        conv, kept = _conversation(db, conversation_id, now)
        if conv is None:
            continue
        count, first, last = 0, None, None
        for q in _messages(db, case, conversation_id, spans, now):
            model = q.column_descriptions[0]["entity"]
            n, low, high = q.with_entities(func.count(model.id), func.min(model.created_at),
                                           func.max(model.created_at)).one()
            count += int(n or 0)
            first = min([t for t in (first, low) if t is not None], default=None)
            last = max([t for t in (last, high) if t is not None], default=None)
        out.append({**_described(db, conv, kept, now), "messages": count, "first": ca._iso(first),
                    "last": ca._iso(last)})
    out.sort(key=lambda c: (c["last"] or "", c["id"]), reverse=True)
    ca.record_once(db, case, user, LISTED, resource_type="case", resource_id=case_id, details={"chats": len(out)},
                   now=now)
    return {"chats": out}


def _files(db, case, message_ids, now) -> dict:
    """{message id: [file sent with it]}: each once, whoever holds a copy, with the copy the case can open. A file the
    case does not open says why (``not_opened``): outside the case's dates (judged by the file's own upload and change
    times), outside the folders it covers, or not in a vault it covers (a copy whose vault was deleted is not there and
    says nothing). One the case could open is opened by the id the
    row had when it was written when the row has lost it: a file deleted while a legal hold kept it is kept under that
    id."""
    from app.core import chat
    from app.core.models import ChatAttachment, HeldChatAttachment as K
    if not message_ids:
        return {}
    rows = db.query(ChatAttachment).filter(ChatAttachment.message_id.in_(message_ids)).all()
    rows += (db.query(K).filter(K.message_id.in_(message_ids), ~kept_chats.purgeable(K.conversation_id, now)).all())
    covered: Set = set(ca.covering_rows(db, case))
    out: dict = {}
    for a in sorted(rows, key=lambda a: (a.position or 0, a.state != "source", str(a.id))):
        shown = chat.attachment_dict(a)
        entry = out.setdefault(a.message_id, {}).setdefault(
            a.position or 0, {"name": shown["name"], "mime": shown["mime"], "size": shown["size"], "vault_id": None,
                              "file_id": None, "not_opened": None})
        file_id = a.file_id or a.sent_file_id
        if entry["file_id"] is not None or file_id is None:
            continue                              # opened already, or nothing to open (a copy that never arrived)
        if a.vault_id is None:
            continue                              # its vault was deleted: the file is not there, nothing to say
        if a.vault_id not in covered:
            _not_opened(entry, NOT_OPENED_VAULT)
            continue
        try:
            ca.file_for(db, case, file_id, now=now)
        except ca.Refused as refused:
            _not_opened(entry, {ca.OUT_OF_RANGE: NOT_OPENED_DATES, ca.OUT_OF_SCOPE: NOT_OPENED_FOLDERS}
                        .get(refused.reason))
            continue
        entry["vault_id"], entry["file_id"], entry["not_opened"] = str(a.vault_id), str(file_id), None
    return {mid: [files[p] for p in sorted(files)] for mid, files in out.items()}


def _not_opened(entry: dict, reason: Optional[str]) -> None:
    """Say ``reason`` for a file not opened, unless a more telling one is said already (None: nothing to say, as for a
    file that is not there at all)."""
    if reason is None:
        return
    have = entry["not_opened"]
    if have is None or _NOT_OPENED.index(reason) < _NOT_OPENED.index(have):
        entry["not_opened"] = reason


def _earlier(db, message_ids, now) -> dict:
    """{message id: its kept texts, oldest first}."""
    from app.core.models import HeldChatText as T
    out: dict = {}
    if message_ids:
        for t in (db.query(T).filter(T.message_id.in_(message_ids), ~kept_chats.purgeable(T.conversation_id, now))
                  .order_by(T.replaced_at, T.id)):
            out.setdefault(t.message_id, []).append(t)
    return out


def shown(db, case, rows, now) -> list:
    """``rows`` (messages, live or kept) as the case reads them."""
    from app.core import chat
    from app.core.models import HeldChatMessage
    ids = [m.id for m in rows]
    names, files, earlier = chat._names_for(db, rows), _files(db, case, ids, now), _earlier(db, ids, now)
    out = []
    for m in rows:
        gone = isinstance(m, HeldChatMessage)
        texts = earlier.get(m.id, [])
        wiped = next((t for t in reversed(texts) if t.wiped), None)
        words = None
        if m.kind == "text":
            words = chat.unseal(m.id, m.enc_body if m.enc_body else (wiped.enc_body if wiped else None), "body")
        out.append({
            "id": str(m.id), "seq": int(m.seq), "kind": m.kind, "at": ca._iso(m.created_at),
            "sender": {"id": str(m.sender_id), "username": names.get(str(m.sender_id))} if m.sender_id else None,
            "text": words, "system": chat._system_out(chat._system_body(m), names) if m.kind == "system" else None,
            # Deleted for everyone before a hold kept the conversation: what it said is gone.
            "text_gone": m.kind == "text" and words is None and (m.deleted_at is not None),
            "edited_at": ca._iso(m.edited_at), "deleted_at": ca._iso(m.deleted_at),
            "removed_at": ca._iso(m.kept_at) if gone else None, "removed_why": m.kept_reason if gone else None,
            "earlier": [{"text": chat.unseal(m.id, t.enc_body, "body"), "until": ca._iso(t.replaced_at)}
                        for t in texts if not t.wiped],
            "reply_to": str(m.reply_to_id) if m.reply_to_id else None, "files": files.get(m.id, [])})
    return out


def read_rows(db, case, conversation_id, spans, now, *, after: Optional[int] = None, before: Optional[int] = None,
              limit: int = PAGE) -> list:
    """Up to ``limit`` messages of the conversation, live and kept together, oldest first: the first after ``after``, or
    the last before ``before``."""
    rows = []
    for q in _messages(db, case, conversation_id, spans, now):
        model = q.column_descriptions[0]["entity"]
        if after is not None:
            q = q.filter(model.seq > after)
        if before is not None:
            q = q.filter(model.seq < before)
        rows += q.order_by(model.seq.desc() if before is not None else model.seq).limit(limit).all()
    rows.sort(key=lambda m: m.seq)
    return rows[-limit:] if before is not None else rows[:limit]


def page(db, case_id, user, conversation_id, *, after: Optional[int] = None, before: Optional[int] = None,
         limit: int = PAGE, now=None) -> dict:
    """A page of one conversation, recorded before it is answered: which messages, how many. Raises ca.Refused."""
    now = now or ca.utcnow()
    limit = max(1, min(int(limit), PAGE_MAX))
    case = ca.case_for(db, case_id, user, now=now)
    cid = rules.as_id(conversation_id)
    spans = parts(db, case, cid).get(cid) if cid is not None else None
    conv, kept = _conversation(db, cid, now) if spans else (None, False)
    if conv is None:
        raise ca.Refused(NO_SUCH_CHAT)
    if after is not None:
        before = None
    rows = read_rows(db, case, cid, spans, now, after=after, before=before, limit=limit + 1)
    more = len(rows) > limit
    rows = rows[-limit:] if before is not None else rows[:limit]
    out = {"chat": _described(db, conv, kept, now), "messages": shown(db, case, rows, now),
           "more_after": more if before is None else True, "more_before": more if before is not None else bool(after)}
    if rows:
        details = {"messages": len(rows), "first_seq": int(rows[0].seq), "last_seq": int(rows[-1].seq)}
        ca._lock_auditor(db, user)
        if ca.views_in_last_hour(db, user, now) >= ca.view_rate(case):
            raise ca.Refused(ca.VIEW_RATE)
        ca.record(db, case, user, VIEWED, resource_type="chat", resource_id=cid, details=details)
    return out
