"""Which rows of the audit log are about the compliance cases somebody may not read (app/core/cases.py: hidden_from).

A row written under a case has the case's id (audit_logs.case_id, app/core/case_context.py). Some rows about a case have
none: what a hold kept, and what its purge deleted later, is written when no case is at hand; and a name revealed
outside a case belongs to none. Those name the vault, the conversation or the calendar event, and that is how they are
found here: by the vaults, the conversations and the events of the case. A row that names neither (a request for a case
that was refused, a wrong code at a step of compliance access) cannot be told to be about anybody;
docs/guides/hardening.md lists those kinds.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

# The rows without a case that name a vault (details.vault_id): a file a hold kept and its purge, a deletion refused for
# what no hold is on record for any more, a name revealed and the word of it to the vault's owner.
REVEALS = ("audit_name_revealed", "owner_notice_written")
OF_A_VAULT = ("held_file_kept", "held_file_purged", "hold_blocked_delete") + REVEALS
# The one that names a conversation (resource_id).
OF_A_CHAT = "held_chat_purged"
# The one that names a calendar event (resource_id).
OF_AN_EVENT = "held_calendar_purged"
# A request for a case that was refused. Under the case when there is one, though the answer said that there is none.
REFUSED = "case_access_refused"

# Why, of those reasons (app/core/case_access.py) that the record tells and the answer does not.
NO_CASE = "no_case"
NOT_AUDITOR = "not_your_case"
TEMPORARY = "temporary_credential"
NO_SUCH_FILE = "no_such_file"
OUT_OF_SCOPE = "out_of_scope"
OUT_OF_RANGE = "out_of_range"
# Another auditor's case, and a file the case does not cover, answered as ones that do not exist: their own reason
# would tell the auditor that a case with that id is there, or a file outside the case. The record keeps the reason
# itself, and the auditor who asked reads it in Activity as the answer was (as_answered). An administrator, who has a
# list of the cases, is told NOT_AUDITOR (case_access.case_for).
SAID = {NOT_AUDITOR: NO_CASE, OUT_OF_SCOPE: NO_SUCH_FILE, OUT_OF_RANGE: NO_SUCH_FILE}
# Refused before the case was known to be the auditor's: its number is on the record and was not in the answer.
NOT_THEIRS_YET = (TEMPORARY, NO_CASE, NOT_AUDITOR)


def may_be_hidden(row) -> bool:
    """Whether ``row`` is of a case, or of a kind that can be about one: only then is anything looked up for it."""
    return (getattr(row, "case_id", None) is not None or row.action in OF_A_VAULT
            or row.action in (OF_A_CHAT, OF_AN_EVENT))


def is_refusal_of(row, viewer_id) -> bool:
    """Whether ``row`` is a refused request of ``viewer_id``'s own."""
    return row.action == REFUSED and viewer_id is not None and str(row.user_id) == str(viewer_id)


def refusals_of(AuditLog, viewer_id):
    """The same as a condition on ``AuditLog``, never NULL."""
    from sqlalchemy import and_, false, func
    return func.coalesce(and_(AuditLog.action == REFUSED, AuditLog.user_id == uuid.UUID(str(viewer_id))), false())


def as_answered(details) -> dict:
    """``details`` of a refused request, for the auditor who asked: with the reason the answer gave, and no more than it
    did of a case that may be another auditor's."""
    kept = dict(details) if isinstance(details, dict) else {}
    reason = kept.get("reason")
    if reason in NOT_THEIRS_YET:
        return {"reason": SAID.get(reason, reason)}
    return {**kept, "reason": SAID[reason]} if reason in SAID else kept


def answered_text(AuditLog):
    """The text of as_answered(details), which a search of the auditor's own refused requests looks in."""
    from sqlalchemy import String, case, cast, func
    text, reason = cast(AuditLog.details, String), AuditLog.details["reason"].as_string()
    for recorded in (OUT_OF_SCOPE, OUT_OF_RANGE):
        text = func.replace(text, recorded, SAID[recorded])
    return case(*((reason == early, json.dumps(as_answered({"reason": early}))) for early in NOT_THEIRS_YET),
                else_=text)


def _named(row, key: str) -> Optional[str]:
    details = getattr(row, "details", None)
    value = details.get(key) if isinstance(details, dict) else None
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class Hidden:
    """What of the audit log ``viewer`` does not read: the rows of ``cases``, and those of none that are about
    ``vaults``, ``chats`` or calendar ``events``, what the cases cover. Nothing when empty, which is what nearly
    everybody gets.

    An auditor (``by_right``: who reads the log without being an administrator) reads their own refused requests, as
    they were answered (as_answered): one withheld would tell them that there is a case, and that it concerns them,
    where the answer said that there is none."""
    viewer: Optional[str] = None
    cases: Tuple[uuid.UUID, ...] = ()
    vaults: Tuple[str, ...] = ()
    chats: Tuple[str, ...] = ()
    by_right: bool = False
    events: Tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.cases)

    def holds(self, row) -> bool:
        """Whether ``row`` is one of them."""
        if not self:
            return False
        if getattr(row, "case_id", None) is not None:
            return row.case_id in self.cases and not (self.by_right and is_refusal_of(row, self.viewer))
        if row.action == OF_A_CHAT:
            return row.resource_id in self.chats
        if row.action == OF_AN_EVENT:
            return row.resource_id in self.events
        return row.action in OF_A_VAULT and _named(row, "vault_id") in self.vaults and not self._own_reveal(row)

    def _own_reveal(self, row) -> bool:
        # Shown as it is: hidden from the auditor who asked for the name, it would tell them that the vault is in a
        # case about them.
        return (row.action in REVEALS and self.viewer is not None
                and self.viewer in (str(row.user_id), _named(row, "auditor_id")))

    def rows(self, AuditLog):
        """The same as a condition on ``AuditLog``: true or false for every row, never NULL, so it can be negated."""
        from sqlalchemy import and_, false, func, not_, or_
        of_them = AuditLog.case_id.in_(self.cases)
        found = [and_(of_them, not_(refusals_of(AuditLog, self.viewer)))
                 if self.by_right and self.viewer is not None else of_them]
        if self.vaults:
            own = false()
            if self.viewer is not None:
                own = and_(AuditLog.action.in_(REVEALS), func.coalesce(or_(
                    AuditLog.user_id == uuid.UUID(self.viewer),
                    AuditLog.details["auditor_id"].as_string() == self.viewer), false()))
            found.append(and_(AuditLog.case_id.is_(None), AuditLog.action.in_(OF_A_VAULT),
                              AuditLog.details["vault_id"].as_string().in_(self.vaults), not_(own)))
        if self.chats:
            found.append(and_(AuditLog.case_id.is_(None), AuditLog.action == OF_A_CHAT,
                              AuditLog.resource_id.in_(self.chats)))
        if self.events:
            found.append(and_(AuditLog.case_id.is_(None), AuditLog.action == OF_AN_EVENT,
                              AuditLog.resource_id.in_(self.events)))
        return func.coalesce(or_(*found), false())


def of_cases(db, viewer_id, case_ids: Iterable, *, by_right: bool = False) -> Hidden:
    """The Hidden of ``viewer_id`` for the cases ``case_ids``, with what those cases cover: the vaults they were given
    or hold, those of a secure room they are tied to or read a channel of (a hold keeps a file a message there points
    at), the conversations and the calendar events. In two queries, however many cases there are; none without
    one."""
    from sqlalchemy import literal, or_, select, union
    from app.core.models import (ChatConversation, ComplianceCaseChat, ComplianceCaseEvent, ComplianceCaseRoom,
                                 ComplianceCaseVault, LegalHoldVault, Vault)
    cases = tuple(sorted(case_ids, key=str))
    if not cases:
        return Hidden()
    tied = select(ComplianceCaseRoom.room_id).where(ComplianceCaseRoom.case_id.in_(cases))
    channels = (select(ChatConversation.room_id)
                .join(ComplianceCaseChat, ComplianceCaseChat.conversation_id == ChatConversation.id)
                .where(ComplianceCaseChat.case_id.in_(cases), ChatConversation.room_id.isnot(None)))
    vaults = db.execute(union(
        select(ComplianceCaseVault.vault_id).where(ComplianceCaseVault.case_id.in_(cases)),
        select(LegalHoldVault.vault_id).where(LegalHoldVault.case_id.in_(cases)),
        select(Vault.id).where(or_(Vault.room_id.in_(tied), Vault.room_id.in_(channels))))).scalars()
    beside = db.execute(union(
        select(ComplianceCaseChat.conversation_id, literal("chat")).where(ComplianceCaseChat.case_id.in_(cases)),
        select(ComplianceCaseEvent.event_id, literal("event")).where(ComplianceCaseEvent.case_id.in_(cases)))).all()

    def of(kind):
        return tuple(sorted(str(item) for item, what in beside if what == kind))
    return Hidden(str(viewer_id) if viewer_id is not None else None, cases, tuple(sorted(str(v) for v in vaults)),
                  of("chat"), by_right, of("event"))
