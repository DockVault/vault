"""Keep what is deleted or changed in a chat under a legal hold: the kept tables of the chats, the triggers that fill
them, and the start's check that they stand (the files' own: app/core/kept_tables.py, whose catalog reads and shapes
are used here). What a case covers of the chats, and who is told: docs/design/chat-holds-and-export.md.

A conversation is under a hold while a case that covers it (``compliance_case_chats``) has a standing hold (a row of
``legal_hold_vaults`` with no ``released_at``). While it is, the database keeps, in the deleting transaction and
whatever removes the row (the retention job, a cascade from an account, a group or a room, any path written later):

- a deleted message, with the list of files sent with it (``held_chat_messages``, ``held_chat_attachments``);
- the text an edit replaces or a deletion for everyone wipes (``held_chat_texts``);
- a deleted conversation, its title with it (``held_chat_conversations``);
- a person's place in a conversation, when they leave it (``held_chat_members``).

The copies are made BEFORE the row goes, row by row: a message's attachments are its children, and the database
removes them after the message itself, so only before can they be copied with it. The texts stay sealed as they were:
the key comes from the message's own id, which a copy keeps.

A message deleted while a hold is being placed: the approval locks the conversations it covers (FOR UPDATE) until it
commits, and each trigger takes the conversation's row FOR KEY SHARE before it asks whether a hold stands, so it waits
for the approval and then sees it (each statement of the function reads afresh at READ COMMITTED).

Two more triggers keep ``compliance_case_chats`` true while the case's access is open or its hold stands: a covered
person who joins a conversation brings it into the case (``from_seq`` from the place itself), one who leaves ends their
part of it at the conversation's last message, and a new channel of a covered room is covered from its start.

Every trigger is ENABLE ALWAYS and checked at the start, as the files' are. Postgres only.
"""
from __future__ import annotations

from typing import Iterable

from sqlalchemy import text

from app.core import kept_tables as kt

# The live tables and the tables that keep their deleted rows. Each kept table has the live one's columns and
# kept_tables.EXTRA_COLUMNS; the attachments' also the conversation, which the live row reaches by its message.
KEPT = (("chat_messages", "held_chat_messages"), ("chat_attachments", "held_chat_attachments"),
        ("chat_conversations", "held_chat_conversations"), ("chat_members", "held_chat_members"))
CONVERSATION = {"held_chat_messages": "conversation_id", "held_chat_attachments": "conversation_id",
                "held_chat_conversations": "id", "held_chat_members": "conversation_id"}
EXTRA = {"held_chat_attachments": (("conversation_id", "uuid"),)}
NO_ID = ("held_chat_members",)      # a person may leave a conversation more than once
# Indexes of a kept table beyond its conversation's: a kept attachment is found by the file it pointed at when it was
# written, after that file was deleted.
INDEXES = {"held_chat_attachments": ("sent_file_id",)}
TEXTS = "held_chat_texts"
COVERED = "compliance_case_chats"
PERSON_CHATS, ROOM_CHATS = "person_chats", "room_chats"      # the scope kinds (app/core/case_rules.py)

_ROW, _BEFORE, _INSERT, _DELETE, _UPDATE, _TRUNCATE = 1, 2, 4, 8, 16, 32

# A conversation under a hold, as the files trigger asks it too (a file a held message points at is kept).
_HELD = kt.HELD_CONVERSATION
_WAIT = "    PERFORM 1 FROM chat_conversations c WHERE c.id = {conversation} FOR KEY SHARE;\n"
_NOW = "(statement_timestamp() AT TIME ZONE 'utc')"
# Who is in which conversation, and what a case covers of them, change in turn: whoever joins or leaves one, or makes a
# channel, takes this lock shared (the triggers below), and a step that writes a case's cover takes it alone
# (case_chats.lock), each until its transaction ends. So a join seen by neither the approval nor the trigger is not
# possible: one that began first is waited for and read, one that comes after finds the case approved.
TURN = (0x6b63, 1)
_TAKE_TURN = f"    PERFORM pg_advisory_xact_lock_shared({TURN[0]}, {TURN[1]});\n"
# The cases whose coverage follows what happens: access open, or a hold standing.
_FOLLOWS = ("(c.status = 'active' OR EXISTS (SELECT 1 FROM legal_hold_vaults h WHERE h.case_id = c.id "
            "AND h.released_at IS NULL))")


class Trigger:
    """``column``: the column, or the columns (a tuple), an UPDATE trigger fires on a change of."""

    def __init__(self, name, table, function, tgtype, *, column=None):
        self.name, self.table, self.function, self.tgtype, self.column = name, table, function, tgtype, column

    @property
    def columns(self) -> str:
        return ", ".join(self.column) if isinstance(self.column, tuple) else str(self.column)

    def ddl(self) -> list:
        when = "BEFORE" if self.tgtype & _BEFORE else "AFTER"
        event = ("DELETE" if self.tgtype & _DELETE else "INSERT" if self.tgtype & _INSERT
                 else "TRUNCATE" if self.tgtype & _TRUNCATE else f"UPDATE OF {self.columns}")
        each = "ROW" if self.tgtype & _ROW else "STATEMENT"
        return [f"CREATE OR REPLACE TRIGGER {self.name} {when} {event} ON {self.table} FOR EACH {each} "
                f"EXECUTE FUNCTION {self.function}()",
                f"ALTER TABLE {self.table} ENABLE ALWAYS TRIGGER {self.name}"]


TRIGGERS = tuple(Trigger(f"trg_{live}_keep", live, f"dv_keep_{live}", _ROW | _BEFORE | _DELETE)
                 for live, _kept in KEPT) + (
    Trigger("trg_chat_messages_keep_text", "chat_messages", "dv_keep_chat_text", _ROW | _BEFORE | _UPDATE,
            column="enc_body"),
    Trigger("trg_chat_members_cover", "chat_members", "dv_case_chat_joined", _ROW | _INSERT),
    Trigger("trg_chat_conversations_cover", "chat_conversations", "dv_case_chat_channel", _ROW | _INSERT),
) + tuple(Trigger(f"trg_{live}_hold_truncate", live, "dv_hold_no_chat_truncate", _BEFORE | _TRUNCATE)
          for live, _kept in KEPT)


# --------------------------------------------------------------------------- the functions

def _copy(kept: str, columns: Iterable[str], source: str, *, extra: str = "", extra_value: str = "",
          rows: str = "") -> str:
    """The INSERT that copies a row (``source``: OLD, or the alias of ``rows``) into ``kept``."""
    columns = list(columns)
    target = ", ".join(kt._q(c) for c in columns)
    values = ", ".join(f"{source}.{kt._q(c)}" for c in columns)
    again = "" if kept in NO_ID else " ON CONFLICT (id) DO NOTHING"
    return (f"        INSERT INTO {kept} ({target}{extra}, kept_at, kept_reason, kept_by)\n"
            f"        SELECT {values}{extra_value}, {_NOW}, why, left(who, 64){rows}{again};\n")


def _keep_body(live: str, columns: dict) -> str:
    """The function that copies a row of ``live`` before it goes, when its conversation is under a hold."""
    kept = dict(KEPT)[live]
    reasons = ", ".join(f"'{r}'" for r in kt.REASONS if r != kt.DEFAULT_REASON)
    declare = (f"\nDECLARE\n    why text := current_setting('{kt.REASON_SETTING}', true);\n"
               f"    who text := NULLIF(current_setting('{kt.ACTOR_SETTING}', true), '');\n    conversation uuid;\n"
               f"BEGIN\n    -- columns: {kt.signature(columns[live])}\n"
               f"    IF why IS NULL OR why NOT IN ({reasons}) THEN\n        why := '{kt.DEFAULT_REASON}';\n"
               "    END IF;\n")
    if live == "chat_attachments":
        # Deleted with its message, its row was copied with the message's: the message is gone and there is nothing
        # to do. Deleted alone (a deletion for everyone, a copy taken back), the message says which conversation.
        find = ("    SELECT m.conversation_id INTO conversation FROM chat_messages m WHERE m.id = OLD.message_id;\n"
                "    IF conversation IS NULL THEN\n        RETURN OLD;\n    END IF;\n")
        copy = _copy(kept, columns[live], "OLD", extra=", conversation_id", extra_value=", conversation")
    else:
        find = f"    conversation := OLD.{CONVERSATION[kept]};\n"
        copy = _copy(kept, columns[live], "OLD")
    if live == "chat_messages":
        copy += _copy("held_chat_attachments", columns["chat_attachments"], "a", extra=", conversation_id",
                      extra_value=", conversation", rows=" FROM chat_attachments a WHERE a.message_id = OLD.id")
    wait = "" if live == "chat_conversations" else _WAIT.format(conversation="conversation")
    if live == "chat_members":
        wait = _TAKE_TURN + wait
    after = ""
    if live == "chat_members":
        # The covered person's part of the conversation ends with its last message. A conversation deleted whole
        # leaves no last message to read and needs no end: nothing more is written in it.
        after = (f"    UPDATE {COVERED} cc SET to_seq = (SELECT c.last_seq FROM chat_conversations c "
                 "WHERE c.id = OLD.conversation_id)\n"
                 "    WHERE cc.conversation_id = OLD.conversation_id AND cc.through_id = OLD.user_id "
                 "AND cc.to_seq IS NULL;\n")
    return (declare + find + wait + f"    IF EXISTS ({_HELD.format(conversation='conversation')}) THEN\n" + copy
            + "    END IF;\n" + after + "    RETURN OLD;\nEND\n")


TEXT_BODY = (
    "\nBEGIN\n"
    "    IF OLD.enc_body IS NULL OR OLD.enc_body IS NOT DISTINCT FROM NEW.enc_body THEN\n        RETURN NEW;\n"
    "    END IF;\n" + _WAIT.format(conversation="OLD.conversation_id")
    + f"    IF EXISTS ({_HELD.format(conversation='OLD.conversation_id')}) THEN\n"
    f"        INSERT INTO {TEXTS} (id, message_id, conversation_id, enc_body, wiped, replaced_at)\n"
    f"        VALUES (gen_random_uuid(), OLD.id, OLD.conversation_id, OLD.enc_body, NEW.enc_body IS NULL, {_NOW});\n"
    "    END IF;\n    RETURN NEW;\nEND\n")


def _cover_body(kind: str, target: str, through: str, conversation: str, from_seq: str, condition: str = "") -> str:
    """The function that covers a conversation joined or made. A person back where they joined it before (a channel
    their role puts them in is theirs from its start each time) goes on with the part that ended when they left."""
    return (f"\nBEGIN\n{condition}{_TAKE_TURN}"
            f"    INSERT INTO {COVERED} (case_id, conversation_id, through_id, from_seq, through)\n"
            f"    SELECT c.id, {conversation}, {target}, {from_seq}, '{through}'\n"
            "    FROM compliance_cases c JOIN compliance_case_scopes s ON s.case_id = c.id\n"
            f"    WHERE s.kind = '{kind}' AND s.target_id = {target} AND {_FOLLOWS}\n"
            "    ON CONFLICT (case_id, conversation_id, through_id, from_seq) DO UPDATE SET to_seq = NULL;\n"
            "    RETURN NULL;\nEND\n")


JOINED_BODY = _cover_body(PERSON_CHATS, "NEW.user_id", "person", "NEW.conversation_id", "COALESCE(NEW.joined_seq, 0)")
CHANNEL_BODY = _cover_body(ROOM_CHATS, "NEW.room_id", "room", "NEW.id", "0",
                           "    IF NEW.room_id IS NULL THEN\n        RETURN NULL;\n    END IF;\n")

TRUNCATE_BODY = (
    "\nBEGIN\n"
    f"    IF EXISTS (SELECT 1 FROM {COVERED} cc JOIN legal_hold_vaults h ON h.case_id = cc.case_id "
    "AND h.released_at IS NULL)\n"
    + "".join(f"       OR EXISTS (SELECT 1 FROM {kept})\n" for kept in [k for _l, k in KEPT] + [TEXTS])
    + "    THEN\n"
    "        RAISE EXCEPTION '% cannot be emptied while a legal hold stands or kept rows wait for their purge', "
    f"TG_TABLE_NAME\n            USING HINT = '{kt.HOLD_HINT}';\n"
    "    END IF;\n    RETURN NULL;\nEND\n")


def function_bodies(live_columns: dict) -> dict:
    """{function name: body} for every trigger function, ``live_columns`` being {live table: [columns]}."""
    bodies = {f"dv_keep_{live}": _keep_body(live, live_columns) for live, _kept in KEPT}
    bodies.update(dv_keep_chat_text=TEXT_BODY, dv_case_chat_joined=JOINED_BODY, dv_case_chat_channel=CHANNEL_BODY,
                  dv_hold_no_chat_truncate=TRUNCATE_BODY)
    return bodies


# --------------------------------------------------------------------------- building and checking them

def install(db) -> None:
    """Build or align the kept tables of the chats and (re)create every trigger, in ``db``'s transaction (the
    caller commits once)."""
    live_columns = {}
    for live, kept in KEPT:
        live_cols = kt.columns_of(db, live)
        if not live_cols:
            raise RuntimeError(f"the table {live} does not exist")
        live_columns[live] = [c[0] for c in live_cols]
        if not kt.columns_of(db, kept):
            db.execute(text(f"CREATE TABLE IF NOT EXISTS {kept} (LIKE {live})"))
        wanted = live_cols + [(n, k, False) for n, k in EXTRA.get(kept, ())]
        for statement in kt.alignment(wanted, kt.columns_of(db, kept)):
            db.execute(text(statement.format(table=kept)))
        if kept not in NO_ID and not kt._has_primary_key(db, kept):
            db.execute(text(f"ALTER TABLE {kept} ADD PRIMARY KEY (id)"))
        if CONVERSATION[kept] != "id":
            db.execute(text(f"CREATE INDEX IF NOT EXISTS idx_{kept}_conversation ON {kept} (conversation_id)"))
        if INDEXES.get(kept):
            have = {c[0] for c in kt.columns_of(db, kept)}
            for column in INDEXES[kept]:
                if column in have:              # a live table without it yet (its start statement not run) has none
                    db.execute(text(f"CREATE INDEX IF NOT EXISTS idx_{kept}_{column} ON {kept} ({column})"))
    for name, body in function_bodies(live_columns).items():
        db.execute(text(kt.function_ddl(name, body)))
    for trigger in TRIGGERS:
        for statement in trigger.ddl():
            db.execute(text(statement))


def problems(db) -> list:
    """What is wrong with the kept tables of the chats and their triggers, in plain words; empty when nothing is."""
    found, live_columns = [], {}
    for live, kept in KEPT:
        live_cols = kt.columns_of(db, live)
        live_columns[live] = [c[0] for c in live_cols]
        have = {name: kind for name, kind, _ in kt.columns_of(db, kept)}
        if not have:
            found.append(f"the table {kept} is missing")
            continue
        for name, kind in [(c[0], c[1]) for c in live_cols] + list(EXTRA.get(kept, ())) + list(kt.EXTRA_COLUMNS):
            if have.get(name) != kind:
                found.append(f"{kept}.{name} is missing or not {kind}")
    for table in (TEXTS, COVERED):
        if not kt.columns_of(db, table):
            found.append(f"the table {table} is missing")
    found += trigger_problems(db, TRIGGERS)
    if all(live_columns.values()):
        found += function_problems(db, function_bodies(live_columns))
    return found


def trigger_problems(db, triggers) -> list:
    """What is wrong with ``triggers`` as they stand in the database, in plain words."""
    found = []
    rows = {r[0]: r for r in db.execute(text(kt._TRIGGER_SQL), {"names": [t.name for t in triggers]}).fetchall()}
    for trigger in triggers:
        row = rows.get(trigger.name)
        if row is None:
            found.append(f"the trigger {trigger.name} is missing")
            continue
        _name, relation, enabled, tgtype, function, _old, definition = row
        if relation != trigger.table:
            found.append(f"the trigger {trigger.name} is on {relation}, not {trigger.table}")
        if enabled != "A":
            found.append(f"the trigger {trigger.name} is not ENABLE ALWAYS (it is {enabled!r})")
        if int(tgtype) != trigger.tgtype:
            found.append(f"the trigger {trigger.name} fires at the wrong time (type {tgtype})")
        if function != trigger.function:
            found.append(f"the trigger {trigger.name} calls {function}, not {trigger.function}")
        if " WHEN " in (definition or ""):
            found.append(f"the trigger {trigger.name} does not fire for every row")
        if trigger.column and f"UPDATE OF {trigger.columns} " not in (definition or ""):
            found.append(f"the trigger {trigger.name} does not fire on a change of {trigger.columns}")
    return found


def function_problems(db, expected: dict) -> list:
    """What is wrong with the trigger functions, which must have the bodies ``expected``."""
    have = dict(db.execute(text(kt._FUNCTION_SQL), {"names": sorted(expected)}).fetchall())
    return [f"the function {name} is missing, or was not made for the columns its table has now"
            for name, body in expected.items() if have.get(name) != body]


def verify(db) -> None:
    """Refuse to serve without every kept table and trigger as install() makes them (as kept_tables.verify)."""
    try:
        found = problems(db)
    except Exception as exc:  # noqa: BLE001 -- a database that cannot answer is not a pass
        raise RuntimeError("Could not check the legal hold triggers of the chats, so what a hold keeps cannot be "
                           f"trusted: {type(exc).__name__}: {exc}") from exc
    if found:
        raise RuntimeError("The legal hold tables or triggers of the chats are not as they must be: "
                           + "; ".join(found) + ". Messages deleted or changed in a chat under a legal hold would not "
                           "be kept. Check the migration output above for the step that failed.")


# --------------------------------------------------------------------------- the purge after a release

def _models() -> list:
    """(model, its conversation column) of everything kept of the chats."""
    from app.core import models as m
    return [(m.HeldChatMessage, m.HeldChatMessage.conversation_id), (m.HeldChatText, m.HeldChatText.conversation_id),
            (m.HeldChatAttachment, m.HeldChatAttachment.conversation_id),
            (m.HeldChatMember, m.HeldChatMember.conversation_id), (m.HeldChatConversation, m.HeldChatConversation.id)]


def purgeable(column, now):
    """Kept rows (``column``: their conversation) that may be purged: no case that covers the conversation has a hold
    that stands, nor one whose release or lapse waits for its purge."""
    from sqlalchemy import and_, exists, or_
    from app.core.models import ComplianceCaseChat as C, LegalHoldVault as H
    return ~exists().where(and_(C.conversation_id == column, H.case_id == C.case_id,
                                or_(H.released_at.is_(None), H.purge_after.is_(None), H.purge_after > now)))


def covers_in_use(db, conversations) -> set:
    """Of ``conversations``, those a case's record of what it covers (``compliance_case_chats``) is locked for by
    another transaction now: an undo of a release locks its case's records FOR UPDATE before it reads the time
    (legal_holds.undo_release), and they are all it can lock for a conversation deleted since. The others' records
    are taken FOR KEY SHARE, SKIP LOCKED, until the transaction ends: an undo that comes after waits for this one,
    then finds its time past. A purge leaves what such a conversation kept for its next pass."""
    from app.core.models import ComplianceCaseChat as C
    ids = sorted(set(conversations), key=str)
    if not ids:
        return set()
    key = (C.case_id, C.conversation_id, C.through_id, C.from_seq)
    every = set(db.query(*key).filter(C.conversation_id.in_(ids)).all())
    had = set(db.query(*key).filter(C.conversation_id.in_(ids)).order_by(*key)
              .with_for_update(key_share=True, skip_locked=True).all())
    return {row[1] for row in every - had}


def _one_to_purge(db, now, passed: set):
    """A conversation with kept rows to purge, its row locked while it has one, and the cases' records of it taken
    (covers_in_use); one an approval or an undo locked first is left alone (``passed`` then holds it), or None."""
    from app.core.models import ChatConversation
    for _model, column in _models():
        q = db.query(column).filter(column.isnot(None), purgeable(column, now))
        if passed:
            q = q.filter(column.notin_(passed))
        found = q.first()
        while found is not None:
            got = (db.query(ChatConversation.id).filter(ChatConversation.id == found[0])
                   .with_for_update(skip_locked=True).first())
            if (got is not None or db.query(ChatConversation.id).filter(ChatConversation.id == found[0]).first()
                    is None) and not covers_in_use(db, [found[0]]):
                return found[0]
            passed.add(found[0])
            found = q.filter(column.notin_(passed)).first()
    return None


def purge(session_factory, *, now, time_left=lambda: True, record=None, limit_statements=None) -> int:
    """Delete what a hold kept of the chats once every hold over them is released and past its delay: a conversation
    a transaction, its ``held_chat_purged`` row in it (how many messages and earlier texts). Returns how many
    conversations."""
    from app.services.audit_logger import AuditLogger
    done, passed = 0, set()
    while time_left():
        db = session_factory()
        try:
            if limit_statements:
                limit_statements(db)
            conversation = _one_to_purge(db, now, passed)
            if conversation is None:
                db.rollback()
                return done
            gone = {}
            for model, column in _models():
                # Asked again now that the conversation is locked: a hold placed meanwhile keeps its rows.
                gone[model.__tablename__] = (db.query(model).filter(column == conversation, purgeable(column, now))
                                             .delete(synchronize_session=False))
                if record and gone[model.__tablename__]:
                    record(db, gone[model.__tablename__], model.__tablename__)
            if any(gone.values()):
                db.add(AuditLogger(db).build_row(
                    action="held_chat_purged", status="success", resource_type="chat", resource_id=str(conversation),
                    details={"messages": gone["held_chat_messages"], "texts": gone["held_chat_texts"]}))
                done += 1
            passed.add(conversation)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
    return done
