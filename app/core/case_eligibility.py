"""Who may approve a compliance case, or confirm its legal hold, as the independent second person.

The one rule every two-person approval uses (app/core/independence.py, compliance_refusal_reason), with the
auditor as both the one who asked and the account the case is about. Besides the rule's own refusals (the
auditor, an administrator in the auditor's lineage either way, anyone who changed the auditor's sign-in details
in the 14 days before the request or since, an administrator of less than 14 days, one whose password someone
else set, or who had such a password, or a change to their sign-in by someone else, in the last 14 days), it
refuses whoever created the auditor's account and an administrator in that creator's lineage either way (one the
creator made, one who made the creator: read now and as the grant's proposal kept it), whoever changed the
auditor's sign-in details while the auditor's grant stood (the grant's own list), a person the case concerns, whoever
proposed the auditor's grant and an administrator in the proposer's lineage either way (read now and as the grant
kept it when it was proposed), and whoever could have signed in as the proposer or the auditor at the proposal (the
grant's own lists). A case whose grant is no longer recorded refuses everyone: the grant's lists could not be read.

independent_approvers() is who could approve now: administrators who can act, with an authenticator set up (the
approval asks for its code), refused by nothing. When there is none, the server's operator approves on the host
(app/core/host_compliance.py), and only then: the host operator has no account the exclusions could apply to.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from app.core import credential_changes as cc
from app.core import independence as ind

NOT_ABLE = "not_able"
NO_GRANT = "no_grant"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def owners_of(db, vault_id, owner_id) -> list:
    """The people who answer for a vault in a case or a hold: its owner, or the admins of the secure room it is of,
    which has none. They are told of each step, and none of them investigates, approves, places or confirms."""
    if owner_id is not None:
        return [owner_id]
    from app.core.models import RoomMember, Vault
    from app.core.rooms import ADMIN
    return [row[0] for row in db.query(RoomMember.user_id).join(Vault, Vault.room_id == RoomMember.room_id)
            .filter(Vault.id == vault_id, RoomMember.room_role == ADMIN).order_by(RoomMember.user_id)]


def in_rooms_of(db, user_id) -> set:
    """The vaults of the secure rooms ``user_id`` is an admin of: those owners_of answers with them."""
    from app.core.models import RoomMember, Vault
    from app.core.rooms import ADMIN
    return {row[0] for row in db.query(Vault.id).join(RoomMember, RoomMember.room_id == Vault.room_id)
            .filter(RoomMember.user_id == user_id, RoomMember.room_role == ADMIN)}


def concerned(db, case) -> list:
    """The ids of the people the case concerns: the owners of its vaults (as recorded, and whoever owns one now: a
    vault that changed hands concerns its new owner at once, before the approval reads the owners again; a secure
    room's vault: the room's admins, likewise), custodians, people whose calendar or chats it covers and the admins of
    the rooms whose channels it does, the admins of the rooms its hold keeps through someone in them
    (compliance_case_rooms: their room is kept, so none of them decides on the hold, though nothing tells them of it),
    and people named."""
    from app.core import case_chats, case_events
    from app.core.models import ComplianceCasePerson, ComplianceCaseRoom, ComplianceCaseVault, RoomMember, Vault
    from app.core.rooms import ADMIN
    people = [row[0] for row in db.query(ComplianceCasePerson.user_id).filter(ComplianceCasePerson.case_id == case.id)]
    owners = [row[0] for row in db.query(Vault.owner_id)
              .join(ComplianceCaseVault, ComplianceCaseVault.vault_id == Vault.id)
              .filter(ComplianceCaseVault.case_id == case.id, Vault.owner_id.isnot(None))]
    for (vault_id,) in (db.query(Vault.id).join(ComplianceCaseVault, ComplianceCaseVault.vault_id == Vault.id)
                        .filter(ComplianceCaseVault.case_id == case.id, Vault.owner_id.is_(None))):
        owners += owners_of(db, vault_id, None)
    owners += [uuid.UUID(p) for p in case_chats.told(db, case_chats.subjects(db, case))]
    owners += case_events.subjects(db, case)
    owners += [row[0] for row in db.query(RoomMember.user_id)
               .join(ComplianceCaseRoom, ComplianceCaseRoom.room_id == RoomMember.room_id)
               .filter(ComplianceCaseRoom.case_id == case.id, RoomMember.room_role == ADMIN)
               .order_by(RoomMember.user_id)]
    return list(dict.fromkeys(people + owners))


def concerning(db, person_id) -> set:
    """The ids of the cases that concern ``person_id``: concerned() asked the other way round, in a fixed number of
    queries however many cases there are. The two are kept in step by a test (tests/test_activity_hidden_cases.py)."""
    from sqlalchemy import and_, or_, select
    from app.core import case_rules as rules
    from app.core.models import (ComplianceCase, ComplianceCasePerson, ComplianceCaseRoom, ComplianceCaseScope,
                                 ComplianceCaseVault, RoomMember, Vault)
    from app.core.rooms import ADMIN
    if person_id is None or db.query(ComplianceCase.id).first() is None:
        return set()
    my_rooms = select(RoomMember.room_id).where(RoomMember.user_id == person_id, RoomMember.room_role == ADMIN)
    vault, scope = ComplianceCaseVault, ComplianceCaseScope
    found = (
        db.query(ComplianceCasePerson.case_id).filter(ComplianceCasePerson.user_id == person_id),
        db.query(vault.case_id).join(Vault, Vault.id == vault.vault_id).filter(
            or_(Vault.owner_id == person_id, and_(Vault.owner_id.is_(None), Vault.room_id.in_(my_rooms)))),
        db.query(scope.case_id).filter(or_(
            and_(scope.kind.in_((rules.PERSON_CHATS, rules.PERSON_EVENTS)), scope.target_id == person_id),
            and_(scope.kind == rules.ROOM_CHATS, scope.target_id.in_(my_rooms)))),
        db.query(ComplianceCaseRoom.case_id).filter(ComplianceCaseRoom.room_id.in_(my_rooms)))
    return {row[0] for rows in found for row in rows}


def starter_changers(db, case, now: datetime) -> set:
    """Who may not decide ``case`` because of what they changed of the account that started it: who changed its sign-in
    details from 14 days before the start on, and who could have started it in that account's name, as kept with the
    case (``asked_as``)."""
    return (cc.changers(db, case.auditor_id, min(case.requested_at or now, now) - cc.WINDOW)
            | set(case.asked_as or []))


def stopper_refusal(db, case, person) -> Optional[str]:
    """Why the administrator ``person`` may not take a step on ``case`` or its hold that only keeps, narrows, closes or
    turns down (app/core/independence.py), or None: one the case concerns never does, as they are not shown it."""
    if not cc.can_approve(person):
        return NOT_ABLE
    if str(person.id) in {str(p) for p in concerned(db, case)}:
        return ind.CONCERNED
    return ind.stopping_refusal(person)


def approver_refusal(db, case, approver, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``approver`` (an account) may not decide ``case`` or its hold as the independent second person, or None when
    they may."""
    from app.core import admin_grants
    from app.core.models import AuditorGrant, User
    now = now or utcnow()
    if not cc.can_approve(approver):
        return NOT_ABLE
    grant = db.get(AuditorGrant, case.grant_id) if case.grant_id is not None else None
    if grant is None:
        return NO_GRANT
    from app.core.auditor_rights import creator_of
    auditor = db.get(User, case.auditor_id)
    records = admin_grants.of(db, [approver.id, case.auditor_id, grant.proposed_by])
    requested_at = case.requested_at or now
    creator, creator_grant = creator_of(db, auditor)
    kept = grant.proposal_snapshot or {}
    reason = ind.compliance_refusal_reason(
        approver.id, requester_id=case.auditor_id, subject_id=case.auditor_id,
        approver_grant=records.get(approver.id), requester_grant=records.get(case.auditor_id),
        subject_grant=records.get(case.auditor_id),
        changed=starter_changers(db, case, now), requested_at=requested_at,
        approver_sign_in=ind.sign_in_refusals(db, [approver], now)[approver.id],
        subject_created_by=creator, creator_grant=creator_grant, kept_creator=kept.get("creator"),
        kept_creator_lineage=kept.get("creator_lineage") or [],
        credential_changers=grant.credential_changers or [], concerned=concerned(db, case),
        proposer_id=grant.proposed_by, proposer_grant=records.get(grant.proposed_by),
        kept_proposer=kept.get("requester"), kept_proposer_lineage=kept.get("lineage") or [])
    if reason is None and str(approver.id) in (kept.get("asked_as") or []) + (kept.get("subject_as") or []):
        return ind.COULD_BE_AUDITOR
    return reason


def independent_approvers(db, case, now: Optional[datetime] = None) -> list:
    """The administrators who could approve ``case`` now (the module docstring)."""
    from app.core.auditor_rights import active_totp
    from app.core.models import RoleEnum, User
    now = now or utcnow()
    admins = db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
    return [a for a in admins if active_totp(db, a.id) is not None and approver_refusal(db, case, a, now) is None]
