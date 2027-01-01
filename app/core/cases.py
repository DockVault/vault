"""Compliance cases with access: asking for one, approving and turning it down, withdrawing, extending, narrowing,
recording an objection, closing, and the clock that expires unapproved cases and ends access. The rules are in
app/core/case_rules.py; the routes in app/api/compliance_router.py; the server's operator approves and turns down
on the host (app/core/host_compliance.py) only when no administrator can.

Asking. An auditor whose right is in force asks for a case with the compliance step-up: what it is for and on
what basis, a justification of at least 30 characters (sealed; read only by the auditor, the administrators who
could approve it and the host), a note to the owners (sealed), the vaults, folders and custodians it covers
(resolved now into the list the approver sees and the owners it concerns), the people it names, a time range of
files, the days of access, and whether it may export, open password-protected vaults without their password, and
hold. An auditor the case concerns is refused, as is a sixth open case, a scope over COMPLIANCE_MAX_CASE_VAULTS,
and a password-protected vault while the deployment refuses them. Nothing is readable yet and the owners are not
told: the administrators who could approve it are, in the app.

Approving. An administrator independent of the auditor (app/core/case_eligibility.py), with the step-up and the
case's version (If-Match), approves it; in one transaction: the status, the number (the year's counter, locked),
the settings in force (a case never widens when .env changes later), the access period from now, the hold rows
(placed at the auditor's request, confirmed by the approval), each owner's notice in the app, its email outbox row
and its audit row (app/core/owner_notices.py), and the approval's audit row. A failure in any of them fails the
approval: nothing becomes readable without the owner's notice. The owners and the approver's eligibility are read
again at the approval, under the case's lock: a vault that changed hands tells its new owner, and an approver who
became a person concerned is refused.

The rest. Turning down takes the same eligibility and a reason the auditor sees. The auditor withdraws while it
waits. An independent administrator extends active access within the period and total ceilings, and the owners
are told. The scope narrows with no approval (by the auditor, or an independent administrator); a vault left out
covers nothing from then on and its owner is told; a legal hold on it stays until it is released. An objection by
an owner (or recorded for one by an administrator) is kept sealed and shown to whoever extends the case. Closing,
by the auditor or an independent administrator with a reason, releases the case's holds (their purge waits as for
any release) and tells the owners with a summary.

The clock (the pruner's job ``compliance_cases``, app/core/retention.py): a case unapproved after 7 days expires;
at the end of its access a case closes, or keeps only its legal hold (``hold_only``) while one stands, and the
owners are told with a summary of the files opened and the exports.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from app.core.admin_power import acts_as_admin
from app.core import after_commit
from app.core import case_rules as rules
from app.core import compliance_settings as cs
from app.core import independence as ind
from app.core import owner_notices
from app.core.case_context import acting_for

HOST_OPERATOR = "operator@host"
SYSTEM = "system"
NOTICE_TYPE = "compliance_case"
TARGET = "#compliance"
OBJECTION_MAX = 4000

# Why a step is refused, beyond the case rules' own reasons.
NOT_ALLOWED = "not_allowed"
CONCERNED_BEHIND = "concerned_behind"    # somebody the case concerns could lately have signed in as them
EXPIRED = "expired_unapproved"
VERSION_MISMATCH = "version_mismatch"
NO_REASON = "no_reason"
NOT_INDEPENDENT_HOST = "independent_admin"
NO_OBJECTION = "no_objection"
SFTP_VERSION = "sftp_version"
HOLD_STANDS_AGAIN = "hold_stands_again"

TEXTS = {
    rules.NOT_NOW: "the case is not in a state that allows this",
    rules.ACCESS_OFF: "compliance access is turned off on this deployment (COMPLIANCE_ACCESS=disabled)",
    rules.AUDITOR_NOT_LIVE: "the auditor's right is not in force now",
    rules.ACCESS_ENDED: "the case's access has ended",
    rules.NOT_STARTED: "the case's access has not started",
    rules.NOT_ACTIVE: "the case is not active",
    rules.BAD_PURPOSE: "choose what the case is for",
    rules.BAD_BASIS: "choose the case's legal basis",
    rules.NO_LIA_REFERENCE: "legitimate interests need the reference of the balancing test",
    rules.SHORT_JUSTIFICATION: f"the justification needs at least {rules.JUSTIFICATION_MIN} characters",
    rules.NO_OWNER_NOTE: "write the note the vaults' owners read",
    rules.NO_ART9_CONDITION: "special-category data needs the condition of Art. 9(2) the case rests on",
    rules.BAD_ART9_CONDITION: "that is not a condition of Art. 9(2) a case may rest on",
    rules.NO_SCOPE: "say which vaults, folders, chats, calendars or people the case covers",
    rules.BAD_SCOPE_KIND: "a case covers vaults, folders, custodians, secure rooms, chats and calendars only",
    rules.NO_SUCH_ROOM: "one of those secure rooms does not exist",
    rules.HOLD_NEEDS_VAULT: ("a legal hold stands on vaults, and the chats and calendars follow it: add a vault of the "
                             "person or of the secure room to the case, or ask for it without a hold"),
    rules.CHATS_BUSY: "the chats it covers are being changed just now: try again in a moment",
    rules.EVENTS_BUSY: "the calendars it covers are being changed just now: try again in a moment",
    rules.NO_SUCH_VAULT: "one of those vaults does not exist",
    rules.NO_SUCH_FOLDER: "one of those folders does not exist",
    rules.NO_SUCH_PERSON: "one of those people does not exist",
    rules.NO_VAULTS: "the case covers no vault",
    rules.TOO_MANY_VAULTS: "that is more vaults than one case may cover (COMPLIANCE_MAX_CASE_VAULTS)",
    rules.TOO_MANY_CASES: f"an auditor may have at most {rules.MAX_OPEN_CASES} cases open at a time",
    rules.AUDITOR_CONCERNED: "the case concerns you: an auditor does not investigate themselves",
    rules.BAD_DAYS: "say for how many days access is needed",
    rules.TOO_LONG: "that is longer than a case may give (COMPLIANCE_MAX_ACCESS_DAYS, COMPLIANCE_MAX_TOTAL_DAYS)",
    rules.BAD_RANGE: "the range of files ends before it starts",
    rules.PASSWORD_VAULT_REFUSED: "this deployment keeps vaults with a password out of cases",
    rules.OVERRIDE_NOT_ALLOWED: "this deployment does not let a case open vaults without their password",
    rules.EXPORT_OFF: "exports are turned off on this deployment (COMPLIANCE_EXPORT=disabled)",
    rules.WIDENS: "that covers more than the case does: a wider scope needs a new case and its approval",
    NOT_ALLOWED: "you may not do this for this case",
    CONCERNED_BEHIND: ("in the 14 days before, somebody the case concerns made your account, made you an "
                       "administrator, or changed how you sign in: the auditor or another administrator can do this"),
    EXPIRED: "nobody approved the case in time: it expired",
    VERSION_MISMATCH: "the case changed since you read it: read it again first",
    NO_REASON: "say why",
    NOT_INDEPENDENT_HOST: ("an independent administrator can decide this case, so the server's operator may not: the "
                           "host operator has no account the independence rule could check"),
    NO_OBJECTION: "write the objection",
    SFTP_VERSION: "an SFTP server of another version may be running: a hold cannot be placed now",
    HOLD_STANDS_AGAIN: ("a legal hold of the case stands again (its release was undone): closing the case releases "
                        "it, which asks for your code; try again"),
    # The independence rule's reasons about the auditor's account, said of a case with access.
    ind.CREATED_SUBJECT: "you created the auditor's account, so you knew its first password",
    ind.MADE_BY_CREATOR: "whoever created the auditor's account made you an administrator",
    ind.MADE_CREATOR: "you made whoever created the auditor's account an administrator",
    ind.MADE_BY_PROPOSER: "whoever proposed the auditor's right made you an administrator",
    ind.MADE_PROPOSER: "you made whoever proposed the auditor's right an administrator",
}


class CaseRefused(Exception):
    """A step refused: ``reason`` (a code of TEXTS, or of the independence rule), the HTTP status, details."""

    def __init__(self, reason: str, *, code: int = 409, detail: Optional[str] = None):
        super().__init__(reason)
        self.reason, self.code, self.detail = reason, code, detail


def text(reason: Optional[str]) -> str:
    if reason in TEXTS:
        return TEXTS[reason]
    from app.core import legal_holds
    return legal_holds.text(reason)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def access_enabled() -> bool:
    from app.core import auditor_rights
    return auditor_rights.access_enabled()


def _days(key: str, case) -> int:
    return int(cs.case_value(key, case.settings_at_approval if case is not None else None))


# --------------------------------------------------------------------------- reading

def open_count(db, auditor_id) -> int:
    """The auditor's cases that give or wait to give access."""
    from app.core.models import ComplianceCase
    return (db.query(ComplianceCase).filter(ComplianceCase.auditor_id == auditor_id,
                                            ComplianceCase.status.in_(rules.OPEN)).count())


def vault_rows(db, case, *, covering_only: bool = False) -> list:
    from app.core.models import ComplianceCaseVault
    rows = (db.query(ComplianceCaseVault).filter(ComplianceCaseVault.case_id == case.id)
            .order_by(ComplianceCaseVault.vault_id).all())
    return [r for r in rows if r.folder_ids != []] if covering_only else rows


def scope_map(rows) -> dict:
    """{vault id: None (the whole vault) or a frozenset of folder ids} of a case's vault rows."""
    return {r.vault_id: (None if r.folder_ids is None else frozenset(uuid.UUID(str(f)) for f in r.folder_ids))
            for r in rows}


def _facts(db, vault_id) -> Optional[rules.VaultFacts]:
    from app.core.models import Vault
    row = db.query(Vault.id, Vault.owner_id, Vault.type, Vault.password_hash).filter(Vault.id == vault_id).first()
    if row is None:
        return None
    from app.core.case_eligibility import owners_of
    return rules.VaultFacts(row[0], row[1], row[2] or "standard", row[3] is not None,
                            tuple(owners_of(db, row[0], None)) if row[1] is None else ())


def resolve(db, items) -> rules.Resolution:
    """What ``items`` cover, read from the database now."""
    from app.core.models import Folder, User, Vault
    return rules.resolve_scope(
        items, vault=lambda vid: _facts(db, vid),
        folder_vault=lambda fid: db.query(Folder.vault_id).filter(Folder.id == fid).scalar(),
        owned_by=lambda person: [rules.VaultFacts(r[0], r[1], r[2] or "standard", r[3] is not None)
                                 for r in db.query(Vault.id, Vault.owner_id, Vault.type, Vault.password_hash)
                                 .filter(Vault.owner_id == person).order_by(Vault.created_at, Vault.id)],
        person_exists=lambda person: db.query(User.id).filter(User.id == person).first() is not None,
        room=lambda room_id: _room_facts(db, room_id))


def _room_facts(db, room_id) -> Optional[rules.RoomFacts]:
    """A secure room and its vaults, or None: no such room."""
    from app.core import case_chats
    from app.core.models import Room, Vault
    if db.query(Room.id).filter(Room.id == room_id).first() is None:
        return None
    vaults = [_facts(db, r[0]) for r in db.query(Vault.id).filter(Vault.room_id == room_id)
              .order_by(Vault.created_at, Vault.id)]
    return rules.RoomFacts(room_id, tuple(case_chats.room_admins(db, room_id)), tuple(vaults))


def ancestry(db, folder_id) -> list:
    """A folder's parents toward its vault's root (without itself)."""
    from app.core.models import Folder
    chain, seen = [], set()
    cur = db.query(Folder.parent_folder_id).filter(Folder.id == folder_id).scalar()
    while cur is not None and cur not in seen:
        seen.add(cur)
        chain.append(cur)
        cur = db.query(Folder.parent_folder_id).filter(Folder.id == cur).scalar()
    return chain


def is_auditor_of(case, person) -> bool:
    return person is not None and str(getattr(person, "id", "")) == str(case.auditor_id)


def auditor_standing(db, case, now: Optional[datetime] = None):
    """The case's auditor's right as it stands now (auditor_rights.auditor_live), and whether it is still the grant
    the case was asked under."""
    from app.core import auditor_rights
    from app.core.models import User
    auditor = db.get(User, case.auditor_id)
    standing = auditor_rights.auditor_live(db, auditor, now) if auditor is not None else None
    live = bool(standing is not None and standing.live and standing.grant is not None
                and case.grant_id is not None and str(standing.grant.id) == str(case.grant_id))
    return live, standing


def effective_status(db, case, now: Optional[datetime] = None) -> str:
    live, _ = auditor_standing(db, case, now) if case.status == rules.ACTIVE else (True, None)
    return rules.effective_status(case.status, access_enabled=access_enabled(), auditor_live=live)


def approver_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why the administrator ``person`` may not approve or extend ``case``, or close it while a hold stands, as the
    independent second person, or None (app/core/case_eligibility.py)."""
    from app.core import case_eligibility
    return case_eligibility.approver_refusal(db, case, person, now) if acts_as_admin(person) else NOT_ALLOWED


def stopper_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why the administrator ``person`` may not turn ``case`` down, narrow it or close it without a hold, or None. Nor
    may somebody whose account a person the case concerns made, or could have signed in to, in the 14 days before
    (credential_changes.could_sign_in_as): it would be that person who ends the case about themselves."""
    from app.core import case_eligibility, credential_changes
    if not acts_as_admin(person):
        return NOT_ALLOWED
    why = case_eligibility.stopper_refusal(db, case, person)
    if why is None and {str(p) for p in case_eligibility.concerned(db, case)} & set(
            credential_changes.kept_askers(db, person.id, now or utcnow())):
        return CONCERNED_BEHIND
    return why


def independent_approvers(db, case, now: Optional[datetime] = None) -> list:
    from app.core import case_eligibility
    return case_eligibility.independent_approvers(db, case, now)


# --------------------------------------------------------------------------- recording and telling

def _audit(db, action: str, case, *, actor=None, actor_name: Optional[str] = None, status: str = "success",
           details: Optional[dict] = None) -> None:
    """The step's audit row, in the caller's transaction, under the case."""
    from app.services.audit_logger import AuditLogger
    with acting_for(case.id):
        db.add(AuditLogger(db).build_row(
            action=action, status=status, user=actor, username=None if actor is not None else actor_name,
            resource_type="case", resource_id=str(case.id),
            details={"case_number": case.number, **(details or {})}))


def record_refusal(db, action: str, case, *, actor, reason: str) -> None:
    """Record a refused step on its own (its work rolled back first). Never raises."""
    from app.core import legal_holds
    legal_holds.record_refusal(db, action, case, actor=actor, reason=reason)


_NOTICES = "compliance_case_notices"


def _tell(db, people: Iterable, title: str, body: str) -> None:
    """Tell ``people`` (ids) in the app once the transaction commits; nothing when it rolls back. Never the
    justification, a vault, file or folder name, or a person named."""
    ids = [str(p) for p in dict.fromkeys(str(x) for x in people if x)]
    if ids:
        after_commit.later(db, _NOTICES, {"people": ids, "title": title, "body": body})


def _deliver(notices) -> None:
    try:
        from app.api import api_server as api
        for notice in notices:
            api._notify_users(notice["people"], NOTICE_TYPE, title=notice["title"], body=notice["body"], target=TARGET)
    except Exception as exc:  # noqa: BLE001 -- a notice never undoes the step
        print(f"Warning: a compliance case notice was not sent ({type(exc).__name__})")


after_commit.handler(_NOTICES, _deliver)


def _admins(db, case) -> list:
    """The active administrators to tell of a step on ``case``, but for those it concerns: they learn of it only as
    its owners do."""
    from app.core import case_eligibility
    from app.core.models import RoleEnum, User
    db.flush()  # the case's people as the step left them (the session does not flush on its own)
    concerned = {str(p) for p in case_eligibility.concerned(db, case)}
    return [r[0] for r in db.query(User.id).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True))
            if str(r[0]) not in concerned]


def reference(case) -> str:
    return case.number or str(case.id).replace("-", "")[:8]


def _who(name: Optional[str]) -> str:
    return "the server's operator" if name == HOST_OPERATOR else (name or "an administrator")


# --------------------------------------------------------------------------- asking

def _clean(value) -> str:
    return (value or "").strip() if isinstance(value, str) else ""


def _as_ids(values, reason: str) -> list:
    out = []
    for v in values or ():
        vid = rules.as_id(v)
        if vid is None:
            raise CaseRefused(reason, code=404)
        if vid not in out:
            out.append(vid)
    return out


def _scope_refusal(refused) -> CaseRefused:
    """A request's refusal for its scope: what does not exist is not found (404), anything else is malformed."""
    code = 404 if refused.reason in (rules.NO_SUCH_VAULT, rules.NO_SUCH_FOLDER, rules.NO_SUCH_PERSON,
                                     rules.NO_SUCH_ROOM) else 422
    return CaseRefused(refused.reason, code=code)


def request_case(db, auditor, *, purpose, legal_basis, justification, owner_note, scope, lia_reference=None,
                 special_category: bool = False, art9_condition=None, criminal_offence: bool = False,
                 named_user_ids=(), files_from: Optional[datetime] = None, files_to: Optional[datetime] = None,
                 access_days: Optional[int] = None, can_export: bool = False, password_override: bool = False,
                 hold: Optional[bool] = None, now: Optional[datetime] = None):
    """Ask for a case as ``auditor`` (whose right the caller found in force), in the caller's transaction. Returns
    the pending case. Raises CaseRefused."""
    from app.core import auditor_rights, credential_changes, legal_holds
    from app.core.models import (ComplianceCase, ComplianceCasePerson, ComplianceCaseScope, ComplianceCaseVault,
                                 User)
    from app.core.security import seal_case_field
    now = now or utcnow()
    if not access_enabled():
        raise CaseRefused(rules.ACCESS_OFF)
    standing = auditor_rights.auditor_live(db, auditor, now)
    if not standing.live:
        raise CaseRefused(rules.AUDITOR_NOT_LIVE, code=403)
    problems = rules.text_problems(purpose=purpose, legal_basis=legal_basis, lia_reference=lia_reference,
                                   justification=justification, owner_note=owner_note,
                                   special_category=bool(special_category), art9_condition=art9_condition)
    if problems:
        raise CaseRefused(problems[0], code=422)
    why = rules.range_refusal(files_from, files_to)
    if why:
        raise CaseRefused(why, code=422)
    days = rules.DEFAULT_ACCESS_DAYS if access_days is None else access_days
    why = rules.access_days_refusal(days, int(cs.current(cs.MAX_ACCESS_DAYS)))
    if why:
        raise CaseRefused(why, code=422)
    for why in (rules.export_refusal(bool(can_export), cs.current(cs.EXPORT)),
                rules.override_refusal(bool(password_override), cs.current(cs.PASSWORD_VAULTS))):
        if why:
            raise CaseRefused(why, code=409)
    why = rules.open_cases_refusal(open_count(db, auditor.id))
    if why:
        raise CaseRefused(why, code=409)
    try:
        items = rules.parse_scope(scope)
        resolution = resolve(db, items)
    except rules.CaseRuleRefused as refused:
        raise _scope_refusal(refused)
    why = rules.vault_count_refusal(len(resolution.vaults), int(cs.current(cs.MAX_CASE_VAULTS)),
                                    beside=resolution.chats or bool(resolution.events_of))
    if why:
        raise CaseRefused(why, code=422)
    if hold is None:
        hold = rules.hold_by_default(purpose) and bool(resolution.vaults)
    if hold and not resolution.vaults:
        raise CaseRefused(rules.HOLD_NEEDS_VAULT, code=422)
    named = _as_ids(named_user_ids, rules.NO_SUCH_PERSON)
    for person in named:
        if db.query(User.id).filter(User.id == person).first() is None:
            raise CaseRefused(rules.NO_SUCH_PERSON, code=404)
    concerned = rules.persons_concerned(resolution, named)
    why = rules.auditor_refusal(auditor.id, concerned)
    if why:
        raise CaseRefused(why, code=403)
    policy = rules.password_policy(None, cs.current(cs.PASSWORD_VAULTS), override_requested=bool(password_override))
    for vid in resolution.vaults:
        why = rules.password_vault_refusal(policy, resolution.facts[vid].has_password)
        if why:
            raise CaseRefused(why, code=409)

    # An open case holds back every change and deletion the audit log's paths make (compliance_retention.holds_back):
    # it opens in its turn, after any of them that checked before it has ended.
    legal_holds.take_turn(db, shared=False)
    # The people it names are read again in the turn: an account deleted while the request waited for it is gone
    # now, and the case would go on naming it (the database refuses only its auditor, and as an error). Refused, in
    # the words the checks above give.
    gone = legal_holds.accounts_gone(db, [auditor.id, *concerned])
    if uuid.UUID(str(auditor.id)) in gone:
        raise CaseRefused(rules.AUDITOR_NOT_LIVE, code=403)
    # What it covers is read again too, and the request refused when something it covered is gone, as a fresh
    # request for it is refused, in the order the checks above refuse: a vault deleted meanwhile, alone or with its
    # owner, as one that does not exist (a folder deleted alone, or a custodian, likewise), before a person named.
    # The case is still written from the first reading: a vault a custodian gained meanwhile is not added, and one
    # of their vaults deleted alone (the custodian kept) is refused as a vault that does not exist, where a fresh
    # request would cover the vaults left. Deleting a vault takes neither the turn nor a row lock, so one deleted
    # after this reading and before the commit is still written, as one deleted just after the commit is, and the
    # approval leaves it out. (The route takes the turn before it calls this, so there both readings fall inside it.)
    try:
        again = resolve(db, items)
    except rules.CaseRuleRefused as refused:
        raise _scope_refusal(refused)
    if set(resolution.vaults) - set(again.vaults):
        raise CaseRefused(rules.NO_SUCH_VAULT, code=404)
    if gone:
        raise CaseRefused(rules.NO_SUCH_PERSON, code=404)
    case = ComplianceCase(
        id=uuid.uuid4(), status=rules.PENDING, purpose=purpose, legal_basis=legal_basis,
        lia_reference=_clean(lia_reference)[:255] or None, special_category=bool(special_category),
        art9_condition=(art9_condition or None) if special_category else None,
        criminal_offence=bool(criminal_offence), justification_enc="", owner_note_enc="", auditor_id=auditor.id,
        auditor_username=auditor.username, grant_id=standing.grant.id, requested_at=now, access_days=days,
        asked_as=credential_changes.kept_askers(db, auditor.id, now),
        hold_requested=bool(hold), can_export=bool(can_export),
        password_override=bool(password_override), files_from=files_from, files_to=files_to, created_at=now,
        updated_at=now, version=1)
    case.justification_enc = seal_case_field(case.id, _clean(justification)[:rules.TEXT_MAX], "justification")
    case.owner_note_enc = seal_case_field(case.id, _clean(owner_note)[:rules.TEXT_MAX], "owner_note")
    db.add(case)
    db.flush()
    for item in items:
        db.add(ComplianceCaseScope(case_id=case.id, kind=item.kind, target_id=item.target_id))
    for vid, folders in resolution.vaults.items():
        facts = resolution.facts[vid]
        db.add(ComplianceCaseVault(case_id=case.id, vault_id=vid, vault_type_at_approval=facts.type,
                                   folder_ids=None if folders is None else sorted(str(f) for f in folders),
                                   owner_id_at_approval=facts.owner_id))
    for person, why_concerned in concerned.items():
        db.add(ComplianceCasePerson(case_id=case.id, user_id=person, why=why_concerned))
    db.flush()
    _audit(db, "case_requested", case, actor=auditor,
           details={"purpose": purpose, "vaults": len(resolution.vaults), "days": days,
                    "hold": case.hold_requested, **_beside_asked(resolution)})
    approvers = [a.id for a in independent_approvers(db, case, now)]
    _tell(db, approvers or _admins(db, case), "A case waits for approval",
          f"{auditor.username} asked for case {reference(case)} "
          f"({_covers_words(len(resolution.vaults), resolution.chats, resolution.events_of)}, "
          f"{days} days). "
          + ("An independent administrator approves or turns it down on the Compliance page."
             if approvers else "No administrator can approve it: the server's operator decides on the host."))
    return case


def _beside_asked(resolution) -> dict:
    """For the request's record: whose chats and whose calendars it asks for, counted."""
    return {**({"chats": len(resolution.chats_of) + len(resolution.chats_in)} if resolution.chats else {}),
            **({"calendars": len(resolution.events_of)} if resolution.events_of else {})}


def _covers_words(vaults: int, chats, calendars) -> str:
    """"3 vaults and chats", "1 vault", "chats", "3 vaults, chats and calendars"."""
    beside = [word for word, there in (("chats", chats), ("calendars", calendars)) if there]
    words = ([f"{vaults} vault{'' if vaults == 1 else 's'}"] if vaults or not beside else []) + beside
    return " and ".join([", ".join(words[:-1]), words[-1]]) if len(words) > 1 else words[0]


# --------------------------------------------------------------------------- approving and turning down

def check_version(case, if_match) -> None:
    """Refuse (412) a step on a case that changed since the caller read it: ``if_match`` is the version it read."""
    if if_match is None or str(if_match).strip() == "":
        raise CaseRefused(VERSION_MISMATCH, code=428)
    digits = "".join(ch for ch in str(if_match) if ch.isdigit())
    if not digits or int(digits) != int(case.version or 1):
        raise CaseRefused(VERSION_MISMATCH, code=412)


def _waiting_refusal(db, case, person, now) -> Optional[str]:
    """Why ``case`` cannot be decided at all now, or not by the server's operator (``person`` None), or None."""
    if rules.step_refusal(case.status, rules.APPROVE):
        return rules.NOT_NOW
    if rules.pending_expired(case.requested_at, now):
        return EXPIRED
    if person is None:
        return NOT_INDEPENDENT_HOST if independent_approvers(db, case, now) else None
    return None


def decision_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` (None: the server's operator) may not approve ``case`` now, or None."""
    now = now or utcnow()
    why = _waiting_refusal(db, case, person, now)
    return why if why or person is None else approver_refusal(db, case, person, now)


def turn_down_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` (None: the server's operator) may not turn ``case`` down now, or None. Whoever asked for it takes
    it back instead (withdraw)."""
    why = _waiting_refusal(db, case, person, now or utcnow())
    if why or person is None:
        return why
    return ind.ASKED if is_auditor_of(case, person) else stopper_refusal(db, case, person, now)


def _refresh_owners(db, case) -> None:
    """Read each vault's owner again at the approval: a vault that changed hands concerns its new owner. A vault
    gone since the request covers nothing."""
    from app.core.models import ComplianceCasePerson
    people = {str(p.user_id) for p in db.query(ComplianceCasePerson).filter(ComplianceCasePerson.case_id == case.id)}
    for row in vault_rows(db, case, covering_only=True):
        facts = _facts(db, row.vault_id)
        if facts is None:
            row.folder_ids = []
            continue
        row.owner_id_at_approval, row.vault_type_at_approval = facts.owner_id, facts.type
        for person in (facts.owner_id, *facts.stewards):
            if person is not None and str(person) not in people:
                db.add(ComplianceCasePerson(case_id=case.id, user_id=person, why="owner"))
                people.add(str(person))
    from app.core import case_chats
    for room_id in case_chats.subjects(db, case)[case_chats.ROOM]:
        for person in case_chats.room_admins(db, room_id):
            if str(person) not in people:
                db.add(ComplianceCasePerson(case_id=case.id, user_id=person, why="owner"))
                people.add(str(person))
    db.flush()


def _owner_counts(db, case, rows, *, hold: bool) -> dict:
    """{owner: {vaults, rooms, zero_knowledge, with_password, hold}} of ``rows`` (a secure room's vault counts for
    each of the room's admins, and in ``rooms``)."""
    from app.core.case_eligibility import owners_of
    out = {}
    for row in rows:
        facts = _facts(db, row.vault_id)
        for owner in owners_of(db, row.vault_id, row.owner_id_at_approval):
            c = out.setdefault(str(owner), {"vaults": 0, "zero_knowledge": 0, "with_password": 0, "hold": hold})
            c["vaults"] += 1
            if row.owner_id_at_approval is None:
                c["rooms"] = c.get("rooms", 0) + 1
            c["zero_knowledge"] += 1 if row.vault_type_at_approval == "zero_knowledge" else 0
            c["with_password"] += 1 if facts is not None and facts.has_password else 0
    return out


def _lock_beside(db, case, *, held: bool) -> None:
    """The turns of who is in which event and in which conversation, for the calendars and chats ``case`` asks for, and
    with ``held`` the rows a hold will keep. The calendars first (case_events.lock)."""
    from app.core import case_chats, case_events
    if case_events.asked(db, case):
        try:
            case_events.lock(db, case, held=held)
        except case_events.Busy:
            raise CaseRefused(rules.EVENTS_BUSY)
    if case_chats.asked(db, case):
        try:
            case_chats.lock(db, case, conversations=held)
        except case_chats.Busy:
            raise CaseRefused(rules.CHATS_BUSY)


def approve(db, case, *, approver=None, now: Optional[datetime] = None):
    """Approve ``case`` as ``approver`` (None: the server's operator), in the caller's transaction, the case locked
    by the caller. Everything the approval gives, and every owner's notice of it, is written here or nothing is.
    Raises CaseRefused."""
    from app.core import case_chats, case_eligibility, case_events, case_numbers, legal_holds
    from app.core.models import LegalHoldVault
    now = now or utcnow()
    if not access_enabled():
        raise CaseRefused(rules.ACCESS_OFF)
    why = decision_refusal(db, case, approver, now)
    if why:
        raise CaseRefused(why, code=403 if why not in (rules.NOT_NOW, EXPIRED, NOT_INDEPENDENT_HOST) else 409)
    live, _standing = auditor_standing(db, case, now)
    if not live:
        raise CaseRefused(rules.AUDITOR_NOT_LIVE)
    if case.hold_requested:
        # The holds must cover every deletion that commits after them: wait for a deletion that holds a vault's
        # row (every deleting path takes it FOR NO KEY UPDATE), each row in id order as placing a hold does. The
        # owners are read below, after the wait; a vault deleted meanwhile is gone there and covers nothing.
        legal_holds._lock_vaults(db, [row.vault_id for row in vault_rows(db, case, covering_only=True)],
                                 missing_ok=True)
        _lock_beside(db, case, held=True)   # as for the vaults: a message or an event deleted meanwhile waits
    _refresh_owners(db, case)
    # Again, now that the owners are read afresh: a vault that came to the auditor concerns them.
    why = rules.auditor_refusal(case.auditor_id, {p: None for p in case_eligibility.concerned(db, case)})
    if why:
        raise CaseRefused(why, code=403)
    if approver is not None:
        why = approver_refusal(db, case, approver, now)   # again, now that the owners are read afresh
        if why:
            raise CaseRefused(why, code=403)
    rows = vault_rows(db, case, covering_only=True)
    chats, calendars = case_chats.asked(db, case), case_events.asked(db, case)
    if not case.hold_requested:
        _lock_beside(db, case, held=False)  # who comes into or leaves a conversation or an event is waited for
    why = rules.vault_count_refusal(len(rows), int(cs.current(cs.MAX_CASE_VAULTS)), beside=chats or calendars)
    if why is None and case.hold_requested and not rows:
        why = rules.HOLD_NEEDS_VAULT    # its vaults were deleted since it was asked for
    if why:
        raise CaseRefused(why)
    current_policy = cs.current(cs.PASSWORD_VAULTS)
    for why in (rules.override_refusal(case.password_override, current_policy),
                rules.export_refusal(case.can_export, cs.current(cs.EXPORT)),
                rules.access_days_refusal(case.access_days, int(cs.current(cs.MAX_ACCESS_DAYS)))):
        if why:
            raise CaseRefused(why)
    policy = rules.password_policy(None, current_policy, override_requested=case.password_override)
    for row in rows:
        facts = _facts(db, row.vault_id)
        why = rules.password_vault_refusal(policy, bool(facts and facts.has_password))
        if why:
            raise CaseRefused(why)
    if case.hold_requested:
        try:
            legal_holds.sftp_guard(db)
        except legal_holds.HoldRefused as refused:
            raise CaseRefused(SFTP_VERSION, detail=refused.detail)

    name = approver.username if approver is not None else HOST_OPERATOR
    # The number is unique, so writing it changes a key of the case's row: a row naming this case waits for the
    # approval to commit. No rule records under a case still pending, so none waits on it.
    case.number = case_numbers.allocate(db, now)
    case.status = rules.ACTIVE
    case.approved_by = approver.id if approver is not None else None
    case.approved_by_username, case.approved_by_operator, case.approved_at = name, approver is None, now
    case.settings_at_approval = cs.snapshot()
    case.password_policy = policy
    case.access_starts_at, case.access_ends_at = rules.access_window(now, case.access_days)
    case.total_access_days = case.access_days
    case.version = (case.version or 1) + 1
    case.updated_at = now
    db.flush()
    covered = {**({"chats": case_chats.cover(db, case)} if chats else {}),
               **({case_events.WORD: case_events.cover(db, case)} if calendars else {})}
    _audit(db, "case_approved", case, actor=approver, actor_name=name,
           details={"vaults": len(rows), "days": case.access_days, "hold": case.hold_requested,
                    "by_operator": approver is None, **covered})
    if case.hold_requested:
        # The auditor places the holds the case asked for: their row names their account (the audit log's check
        # takes a row naming an account it is not linked to for one a database writer unlinked).
        from app.core.models import User
        auditor = db.get(User, case.auditor_id)
        for row in rows:
            db.add(LegalHoldVault(case_id=case.id, vault_id=row.vault_id, placed_by=case.auditor_id,
                                  placed_by_username=case.auditor_username, placed_at=now,
                                  confirmed_by=case.approved_by, confirmed_by_username=name, confirmed_at=now))
            legal_holds._audit(db, "hold_placed", case, actor=auditor, actor_name=case.auditor_username,
                               vault_id=row.vault_id, details={"by_approval": True})
            legal_holds._audit(db, "hold_confirmed", case, actor=approver, actor_name=name, vault_id=row.vault_id,
                               details={"by_approval": True})
        legal_holds.clear_kept_dates(db, [row.vault_id for row in rows])
        db.flush()
        legal_holds.tie_rooms_of(db, case, now=now)    # the rooms it names, and those its people are in: kept
        legal_holds._sync_marker(db)
    for row in rows:
        row.notice_written_at = now
    owner_notices.tell_owners(db, case, owner_notices.ACTIVATION, _with_beside(
        db, case, _owner_counts(db, case, rows, hold=case.hold_requested), hold=case.hold_requested), now=now)
    case.notice_written_at = now
    _tell(db, [case.auditor_id] + _admins(db, case), "Case approved",
          f"{_who(name)} approved case {case.number}: {case.auditor_username} can open "
          f"{_covers_words(len(rows), chats, calendars)} until {case.access_ends_at:%Y-%m-%d %H:%M} UTC. "
          + ("The people concerned were told." if covered else "Their owners were told."))
    return case


def reject(db, case, *, by=None, reason: str, now: Optional[datetime] = None):
    """Turn ``case`` down as ``by`` (None: the server's operator), with ``reason`` (the auditor reads it), in the
    caller's transaction. Raises CaseRefused."""
    from app.core.security import seal_case_field
    now = now or utcnow()
    if not _clean(reason):
        raise CaseRefused(NO_REASON, code=422)
    why = turn_down_refusal(db, case, by, now)
    if why:
        raise CaseRefused(why, code=403 if why not in (rules.NOT_NOW, EXPIRED, NOT_INDEPENDENT_HOST) else 409)
    name = by.username if by is not None else HOST_OPERATOR
    case.status = rules.REJECTED
    case.rejected_by, case.rejected_by_username = getattr(by, "id", None), name
    case.reject_reason_enc = seal_case_field(case.id, _clean(reason)[:rules.TEXT_MAX], "reject_reason")
    _finish(case, now, by=by, name=name)
    _audit(db, "case_rejected", case, actor=by, actor_name=name)
    _tell(db, [case.auditor_id], "Case turned down",
          f"{_who(name)} turned down case {reference(case)}. The reason is on the Compliance page.")
    return case


def _finish(case, now: datetime, *, by=None, name: Optional[str] = None) -> None:
    """A case reaching a final state: when, by whom, and until when its records are kept."""
    case.closed_at = now
    case.closed_by = getattr(by, "id", None)
    case.closed_by_username = name
    case.records_kept_until = now + timedelta(days=_days(cs.RECORD_MIN_DAYS, case))
    case.version = (case.version or 1) + 1
    case.updated_at = now


def withdraw(db, case, *, by, now: Optional[datetime] = None):
    """The auditor withdraws ``case`` while it waits. Raises CaseRefused."""
    now = now or utcnow()
    if not is_auditor_of(case, by):
        raise CaseRefused(NOT_ALLOWED, code=403)
    if rules.step_refusal(case.status, rules.WITHDRAW):
        raise CaseRefused(rules.NOT_NOW)
    case.status = rules.WITHDRAWN
    _finish(case, now, by=by, name=by.username)
    _audit(db, "case_withdrawn", case, actor=by)
    return case


# --------------------------------------------------------------------------- extending

def extend_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    now = now or utcnow()
    if rules.step_refusal(case.status, rules.EXTEND):
        return rules.NOT_NOW
    if not access_enabled():
        return rules.ACCESS_OFF
    if not rules.access_open(case.access_starts_at, case.access_ends_at, now):
        return rules.ACCESS_ENDED
    return approver_refusal(db, case, person, now)


def extend(db, case, *, by, days, now: Optional[datetime] = None):
    """Extend ``case``'s access by ``days`` as the independent administrator ``by``, in the caller's transaction
    (the case locked by the caller): within the period and total ceilings, the stricter of the values at its
    approval and now. The owners are told in the same transaction. Raises CaseRefused."""
    now = now or utcnow()
    why = extend_refusal(db, case, by, now)
    if why:
        raise CaseRefused(why, code=403 if why not in (rules.NOT_NOW, rules.ACCESS_OFF, rules.ACCESS_ENDED) else 409)
    live, _ = auditor_standing(db, case, now)
    if not live:
        raise CaseRefused(rules.AUDITOR_NOT_LIVE)
    try:
        new_end, total = rules.extension(case.access_starts_at, case.access_ends_at, days, now=now,
                                         max_access_days=_days(cs.MAX_ACCESS_DAYS, case),
                                         max_total_days=_days(cs.MAX_TOTAL_DAYS, case))
    except rules.CaseRuleRefused as refused:
        raise CaseRefused(refused.reason, code=422 if refused.reason in (rules.BAD_DAYS, rules.TOO_LONG) else 409)
    case.access_ends_at, case.total_access_days = new_end, total
    case.version = (case.version or 1) + 1
    case.updated_at = now
    _audit(db, "case_extended", case, actor=by, details={"days": days, "ends_at": _iso(new_end)})
    rows = vault_rows(db, case, covering_only=True)
    owner_notices.tell_owners(db, case, owner_notices.EXTENSION,
                              _with_beside(db, case, _owner_counts(db, case, rows, hold=False)),
                              now=now, details={"by": by.username, "ends_at": new_end})
    _tell(db, [case.auditor_id], "Case extended",
          f"{by.username} extended case {case.number} until {new_end:%Y-%m-%d %H:%M} UTC.")
    return case


# --------------------------------------------------------------------------- narrowing

def narrow_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    if rules.step_refusal(case.status, rules.NARROW):
        return rules.NOT_NOW
    if is_auditor_of(case, person):
        return None
    return stopper_refusal(db, case, person, now)


def narrow(db, case, *, by, scope=None, chats=None, calendars=None, files_from=None, files_to=None,
           keep_range: bool = True, now: Optional[datetime] = None):
    """Narrow ``case`` to ``scope`` (and the time range), with no approval, as its auditor or an independent
    administrator, in the caller's transaction (the case locked). Anything wider is refused (WIDENS). A vault left
    out covers nothing from then on and, once the case is active, its owner is told; a hold on it stays. ``scope``
    None leaves the vaults as they are, ``chats`` (the chat items that stay) None the chats, and ``calendars`` (the
    calendar items that stay) None the calendars: those given must all be the case's own, and whoever's chats are left
    out are told likewise. Raises CaseRefused."""
    from app.core import case_chats, case_events
    from app.core.models import ComplianceCaseScope
    now = now or utcnow()
    why = narrow_refusal(db, case, by, now)
    if why:
        raise CaseRefused(why, code=409 if why == rules.NOT_NOW else 403)
    rows = vault_rows(db, case)
    old = scope_map(rows)
    had = {kinds: found for kinds, found in ((rules.CHAT_KINDS, case_chats.items(db, case)),
                                             ((rules.PERSON_EVENTS,), case_events.items(db, case)))}
    try:
        stay = {kinds: was if given is None else (rules.parse_scope(given) if given else [])
                for (kinds, was), given in zip(had.items(), (chats, calendars))}
        staying = [item for some in stay.values() for item in some]
        # Every vault left out, what stays beside them is enough (all of it is checked below); none, the rule says so.
        items = None if scope is None else (rules.parse_scope(scope) if scope or not staying else [])
        new = old if items is None else resolve(db, items).vaults if items else {}
    except rules.CaseRuleRefused as refused:
        raise _scope_refusal(refused)
    if any(i.kind in kinds for i in items or () for kinds in had) or any(
            i.kind not in kinds for kinds, some in stay.items() for i in some):
        raise CaseRefused(rules.BAD_SCOPE_KIND, code=422)
    if any(set(stay[kinds]) - set(was) for kinds, was in had.items()):
        raise CaseRefused(rules.WIDENS)
    if all(folders is not None and not folders for folders in new.values()):
        if not staying:
            raise CaseRefused(rules.NO_SCOPE, code=422)
        if case.status == rules.PENDING and case.hold_requested:
            raise CaseRefused(rules.HOLD_NEEDS_VAULT, code=422)
    why = rules.narrowing_refusal(old, new, ancestry=lambda f: ancestry(db, f))
    if why:
        raise CaseRefused(why)
    if keep_range:
        files_from, files_to = case.files_from, case.files_to
    why = rules.time_narrowing_refusal(case.files_from, case.files_to, files_from, files_to)
    if why:
        raise CaseRefused(why, code=409 if why == rules.WIDENS else 422)
    after = rules.narrowed(old, new)
    removed = []
    for row in rows:
        covers = after[row.vault_id]
        before = row.folder_ids
        row.folder_ids = None if covers is None else sorted(str(f) for f in covers)
        if before != [] and row.folder_ids == []:
            removed.append(row)
    case.files_from, case.files_to = files_from, files_to
    gone = [i for was in had.values() for i in was if i not in staying]
    left = case_chats.grouped(i for i in gone if i.kind in rules.CHAT_KINDS)
    scopes = db.query(ComplianceCaseScope).filter(ComplianceCaseScope.case_id == case.id)
    if items is not None:
        scopes.filter(ComplianceCaseScope.kind.notin_([k for kinds in had for k in kinds])).delete(
            synchronize_session=False)
        for item in items:
            db.add(ComplianceCaseScope(case_id=case.id, kind=item.kind, target_id=item.target_id))
    for item in gone:
        scopes.filter(ComplianceCaseScope.kind == item.kind,
                      ComplianceCaseScope.target_id == item.target_id).delete(synchronize_session=False)
    case.version = (case.version or 1) + 1
    case.updated_at = now
    db.flush()
    _audit(db, "case_scope_narrowed", case, actor=by,
           details={"vaults": sum(1 for r in rows if r.folder_ids != []), "removed": len(removed),
                    **{word: len(stay[kinds]) for (kinds, was), word in zip(had.items(), ("chats", "calendars"))
                       if was}})
    if (removed or gone) and case.status != rules.PENDING:
        owner_notices.tell_owners(db, case, owner_notices.SCOPE_REMOVED, _with_beside(
            db, case, _owner_counts(db, case, removed, hold=False), chats=left,
            calendars=[i.target_id for i in gone if i.kind == rules.PERSON_EVENTS]), now=now)
    if not is_auditor_of(case, by):
        _tell(db, [case.auditor_id], "Case narrowed",
              f"{_who(by.username)} narrowed case {reference(case)}. What it covers now is on the Compliance page.")
    return case


# --------------------------------------------------------------------------- objections

def owns_a_vault_in(db, case, person) -> bool:
    """Whether ``person`` owns a vault of ``case`` (or is an admin of the secure room it is of), or it covers their
    chats (or the channels of a room they are an admin of) or their calendar, and they were told of it: a case nobody
    approved yet, or that told others only, does not exist for them."""
    from app.core import case_chats, case_events
    if case.notice_written_at is not None and (case_chats.tells(db, case, person.id)
                                               or case_events.tells(db, case, person.id)):
        return True
    from sqlalchemy import or_
    from app.core.case_eligibility import in_rooms_of
    from app.core.models import ComplianceCaseVault
    return db.query(ComplianceCaseVault).filter(
        ComplianceCaseVault.case_id == case.id, ComplianceCaseVault.notice_written_at.isnot(None),
        or_(ComplianceCaseVault.owner_id_at_approval == person.id,
            ComplianceCaseVault.vault_id.in_(in_rooms_of(db, person.id)))).first() is not None


def objection_refusal(db, case, person) -> Optional[str]:
    """Why ``person`` may not record an objection on ``case``, or None: an owner of one of its vaults, or an
    administrator recording one for an owner."""
    if rules.step_refusal(case.status, rules.OBJECTION):
        return rules.NOT_NOW
    if acts_as_admin(person) or owns_a_vault_in(db, case, person):
        return None
    return NOT_ALLOWED


def objections(case) -> list:
    """The objections recorded on ``case``, opened: [{by, as, at, text}]."""
    from app.core.security import is_case_sealed, open_case_field
    if not is_case_sealed(case.objection_enc):
        return []
    try:
        entries = json.loads(open_case_field(case.id, case.objection_enc, "objection"))
    except Exception:  # noqa: BLE001 -- a record that does not open is shown as such, never as text
        return [{"by": None, "as": None, "at": None, "text": None, "unreadable": True}]
    return entries if isinstance(entries, list) else []


def record_objection(db, case, *, by, text_: str, now: Optional[datetime] = None):
    """Record an owner's objection on ``case`` (by the owner, or by an administrator for them), sealed with the case.
    Whoever extends the case reads it. Raises CaseRefused."""
    from app.core.security import seal_case_field
    now = now or utcnow()
    why = objection_refusal(db, case, by)
    if why:
        raise CaseRefused(why, code=409 if why == rules.NOT_NOW else 403)
    body = _clean(text_)
    if not body:
        raise CaseRefused(NO_OBJECTION, code=422)
    entries = [e for e in objections(case) if not e.get("unreadable")]
    as_owner = owns_a_vault_in(db, case, by)
    entries.append({"by": by.username, "as": "owner" if as_owner else "administrator", "at": _iso(now),
                    "text": body[:OBJECTION_MAX]})
    case.objection_enc = seal_case_field(case.id, json.dumps(entries), "objection")
    case.version = (case.version or 1) + 1
    case.updated_at = now
    _audit(db, "case_objection_recorded", case, actor=by, details={"by_owner": as_owner})
    _tell(db, [a for a in _admins(db, case) if str(a) != str(by.id)] + [case.auditor_id], "Objection recorded",
          f"An objection was recorded on case {reference(case)}. Whoever extends the case reads it first.")
    return case


# --------------------------------------------------------------------------- closing and the clock

def close_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` may not close ``case`` now, or None: its auditor (while they stand as they did, when a hold
    stands: closing releases it), or an independent administrator. While a hold stands, closing asks for all that its
    release asks for: what it kept is deleted some days later."""
    from app.core import legal_holds
    now = now or utcnow()
    if rules.step_refusal(case.status, rules.CLOSE):
        return rules.NOT_NOW
    held = bool(legal_holds.standing(db, case.id))
    if is_auditor_of(case, person):
        return legal_holds.starter_refusal(db, case, person, now) if held else None
    return approver_refusal(db, case, person, now) if held else stopper_refusal(db, case, person, now)


def _counts_since_approval(db, case) -> tuple:
    """(files opened, exports) under the case: the counts kept on the case once it has been closed
    COUNTS_SETTLE_DAYS (keep_counts), its audit rows of each kind until then."""
    if getattr(case, "counts_kept_at", None) is not None:
        return int(case.files_opened_count or 0), int(case.exports_count or 0)
    return counted_rows(db, [case.id]).get(case.id, (0, 0))


# How long after a case closes its counts are kept on it (keep_counts): an export streaming when the case closed
# has long ended, and its rows are still in the table (they stay at least COMPLIANCE_RECORD_MIN_DAYS, 365 at the
# least, and until the counts are kept: compliance_retention.case_rows_kept).
COUNTS_SETTLE_DAYS = 30


def counted_rows(db, case_ids) -> dict:
    """{case id: (files opened, exports)} from the audit rows under each case, in one query: the distinct files of
    its case_file_viewed rows and its case_export_completed rows, successes only. A case with neither is left
    out."""
    from sqlalchemy import func
    from app.core.models import AuditLog
    if not case_ids:
        return {}
    out = {}
    rows = (db.query(AuditLog.case_id, AuditLog.action, func.count(func.distinct(AuditLog.resource_id)),
                     func.count(AuditLog.id))
            .filter(AuditLog.case_id.in_(list(case_ids)),
                    AuditLog.action.in_(("case_file_viewed", "case_export_completed")), AuditLog.status == "success")
            .group_by(AuditLog.case_id, AuditLog.action).all())
    for case_id, action, distinct, total in rows:
        opened, exports = out.get(case_id, (0, 0))
        if action == "case_file_viewed":
            opened = int(distinct or 0)
        else:
            exports = int(total or 0)
        out[case_id] = (opened, exports)
    return out


def keep_counts(db, now: Optional[datetime] = None) -> int:
    """Keep on each case closed COUNTS_SETTLE_DAYS ago the counts of its audit rows (files opened, exports), once:
    after its records' floor its rows follow the audit log's retention (archived, or pruned), and the Compliance
    page and its owners' summary still read its counts. Returns how many cases."""
    from app.core.models import ComplianceCase
    now = now or utcnow()
    due = (db.query(ComplianceCase).filter(ComplianceCase.closed_at.isnot(None),
                                           ComplianceCase.closed_at <= now - timedelta(days=COUNTS_SETTLE_DAYS),
                                           ComplianceCase.counts_kept_at.is_(None))
           .with_for_update(skip_locked=True).limit(500).all())
    counted = counted_rows(db, [c.id for c in due])
    for case in due:
        case.files_opened_count, case.exports_count = counted.get(case.id, (0, 0))
        case.counts_kept_at = now
    return len(due)


def _summary_counts(db, case, *, held: set) -> dict:
    from app.core import case_chats, case_events
    from app.core.case_eligibility import owners_of
    opened, exports = _counts_since_approval(db, case)
    rows = vault_rows(db, case)
    counts = {}
    for row in rows:
        if row.notice_written_at is None:
            continue
        for owner in owners_of(db, row.vault_id, row.owner_id_at_approval):
            c = counts.setdefault(str(owner), {"vaults": 0, "hold": False, "files_opened": opened,
                                               "exports": exports})
            c["vaults"] += 1
            if row.owner_id_at_approval is None:
                c["rooms"] = c.get("rooms", 0) + 1
            c["hold"] = c["hold"] or row.vault_id in held
    return _with_beside(db, case, counts, chats=case_chats.ever(db, case), calendars=case_events.ever(db, case),
                        hold=bool(held), files_opened=opened, exports=exports, summary=True)


def _with_beside(db, case, counts: dict, *, chats=None, calendars=None, summary: bool = False, **alone) -> dict:
    """``counts`` of the vaults' owners, with those told of their chats and their calendar beside the vaults: those the
    case covers, or ``chats`` and ``calendars`` when given."""
    from app.core import case_chats, case_events
    counts = case_chats.with_chats(db, case, counts, whose=chats, summary=summary, **alone)
    return case_events.with_calendars(db, case, counts, whose=calendars, summary=summary, **alone)


def close(db, case, *, by, reason: str, now: Optional[datetime] = None):
    """Close ``case`` as ``by`` with ``reason``, in the caller's transaction (the case locked): its holds are
    released (their purge waits as for any release) and the owners are told with a summary. A case that only
    holds is closed by releasing its hold. Raises CaseRefused."""
    from app.core import legal_holds
    from app.core.security import seal_case_field
    now = now or utcnow()
    if not _clean(reason):
        raise CaseRefused(NO_REASON, code=422)
    why = close_refusal(db, case, by, now)
    if why:
        raise CaseRefused(why, code=409 if why == rules.NOT_NOW else 403)
    if case.status == rules.HOLD_ONLY:
        legal_holds.release(db, case, by=by, reason=_clean(reason), now=now)
        return case
    if legal_holds.standing(db, case.id):
        legal_holds.release(db, case, by=by, reason=_clean(reason), now=now, tell_owners=False)
    case.status = rules.CLOSED
    case.close_reason_enc = seal_case_field(case.id, _clean(reason)[:rules.TEXT_MAX], "close_reason")
    _finish(case, now, by=by, name=by.username)
    _audit(db, "case_closed", case, actor=by)
    owner_notices.tell_owners(db, case, owner_notices.CLOSED, _summary_counts(db, case, held=set()), now=now,
                              details={"by": by.username})
    _tell(db, [case.auditor_id] + _admins(db, case), "Case closed", f"{by.username} closed case {reference(case)}.")
    return case


def expire_pending(db, now: Optional[datetime] = None) -> int:
    """Cases nobody approved within PENDING_DAYS expire. Returns how many."""
    from app.core.models import ComplianceCase
    now = now or utcnow()
    count = 0
    for case in (db.query(ComplianceCase).filter(ComplianceCase.status == rules.PENDING)
                 .with_for_update(skip_locked=True).all()):
        if not rules.pending_expired(case.requested_at, now):
            continue
        case.status = rules.EXPIRED_UNAPPROVED
        _finish(case, now, name=SYSTEM)
        _audit(db, "case_expired_unapproved", case, actor_name=SYSTEM)
        _tell(db, [case.auditor_id], "Case expired",
              f"Nobody approved case {reference(case)} within {rules.PENDING_DAYS} days, so it expired.")
        count += 1
    return count


def end_due(db, now: Optional[datetime] = None) -> int:
    """Access that reached its end: the case closes, or keeps only its legal hold while one stands; the owners are
    told with a summary. Returns how many cases."""
    from app.core import legal_holds
    from app.core.models import ComplianceCase
    now = now or utcnow()
    count = 0
    for case in (db.query(ComplianceCase).filter(ComplianceCase.status.in_((rules.ACTIVE, rules.SUSPENDED)),
                                                 ComplianceCase.access_ends_at <= now)
                 .with_for_update(skip_locked=True).all()):
        held = {h.vault_id for h in legal_holds.standing(db, case.id)}
        after = rules.next_status(case.status, rules.END_ACCESS, hold_stands=bool(held))
        _audit(db, "case_access_ended", case, actor_name=SYSTEM, details={"hold_only": after == rules.HOLD_ONLY})
        if after == rules.HOLD_ONLY:
            case.status = rules.HOLD_ONLY
            case.version = (case.version or 1) + 1
            case.updated_at = now
        else:
            case.status = rules.CLOSED
            _finish(case, now, name=SYSTEM)
            _audit(db, "case_closed", case, actor_name=SYSTEM, details={"access_ended": True})
        owner_notices.tell_owners(db, case, owner_notices.ACCESS_ENDED, _summary_counts(db, case, held=held), now=now)
        _tell(db, [case.auditor_id], "Case access ended",
              f"Access under case {case.number} ended" + (": its legal hold stands until it is released."
                                                           if held else "; the case is closed."))
        count += 1
    return count


# --------------------------------------------------------------------------- what a viewer sees

def concerns(db, case, person) -> bool:
    """Whether ``case`` concerns ``person``: an owner of one of its vaults (recorded, or now), a custodian, or
    someone it names (case_eligibility.concerned)."""
    from app.core import case_eligibility
    pid = getattr(person, "id", None)
    return pid is not None and str(pid) in {str(p) for p in case_eligibility.concerned(db, case)}


def may_see(db, case, viewer) -> bool:
    """Whether ``viewer`` may see ``case`` on the Compliance page: its auditor, or an administrator it does not
    concern. An administrator a case concerns sees it only as an owner does (Access to my vaults): nothing before
    it tells them, and nothing at all when they own none of its vaults."""
    if is_auditor_of(case, viewer):
        return True
    return acts_as_admin(viewer) and not concerns(db, case, viewer)


def hidden_from(db, viewer):
    """What of the audit log ``viewer`` does not read, though an administrator or an auditor (case_rows.Hidden, empty
    for nearly everybody): the rows about the cases that concern them, but for one they are the auditor of. The log
    says nothing more of these rows to them than that there was a compliance event
    (app/services/activity_events.py, hidden_view). An auditor reads the rows of every other case, though its pages are
    for its own auditor and the administrators (may_see), and their own refused requests, of any case, as they were
    answered (own_refusals). Anybody else reads their own rows alone, with none of a case among them
    (hold_refusals.hidden_from_their_own)."""
    from app.core import case_eligibility, case_rows
    from app.core.models import ComplianceCase
    pid = getattr(viewer, "id", None)
    found = case_eligibility.concerning(db, pid) if pid is not None else set()
    if found:
        found -= {row[0] for row in db.query(ComplianceCase.id).filter(ComplianceCase.auditor_id == pid)}
    return case_rows.of_cases(db, pid, found, by_right=own_refusals(viewer) is not None)


def own_refusals(viewer) -> Optional[str]:
    """Whose refused requests ``viewer`` reads in the audit log as they were answered, not as they were recorded: an
    auditor's own (their id). None for an administrator, who is told which cases there are."""
    if acts_as_admin(viewer) or getattr(viewer, "id", None) is None:
        return None
    return str(viewer.id)


def _open(case, column: str, field: str) -> Optional[str]:
    from app.core.security import is_case_sealed, open_case_field
    value = getattr(case, column, None)
    if not is_case_sealed(value):
        return None
    try:
        return open_case_field(case.id, value, field)
    except Exception:  # noqa: BLE001 -- a sealed value that does not open is shown as such, never as text
        return None


def case_view(db, case, viewer, *, now: Optional[datetime] = None, detail: bool = False, light: bool = False) -> dict:
    """``case`` as ``viewer`` (its auditor, or an administrator it does not concern: may_see) may see it. The
    justification only for the auditor and an administrator who could approve it; the people named, the reasons it
    was turned down or closed and the owners' objections never to anyone the case concerns (the routes show such an
    administrator nothing here; this holds should one reach it). Never a vault, file or folder name. ``light`` (a
    list of cases): only what the list shows, without the texts, what each step would allow and the vaults'
    figures, which the case's own page reads."""
    from app.core import auditor_rights as rights
    from app.core import case_chats, case_events, legal_holds
    from app.core.models import ComplianceCasePerson, User
    now = now or utcnow()
    admin = acts_as_admin(viewer)
    own = is_auditor_of(case, viewer)
    eligible = admin and not light and approver_refusal(db, case, viewer, now) is None
    people = db.query(ComplianceCasePerson).filter(ComplianceCasePerson.case_id == case.id).all()
    concerned = concerns(db, case, viewer)
    names = {}
    ids = {p.user_id for p in people} | {r.owner_id_at_approval for r in vault_rows(db, case)}
    for uid, username in db.query(User.id, User.username).filter(User.id.in_([i for i in ids if i is not None])):
        names[uid] = username

    def may(refusal):
        why = refusal(db, case, viewer, now)
        return {"may": why is None, "why_not": None if why is None else {"reason": why, "text": text(why)}}

    vaults = []
    for row in vault_rows(db, case):
        facts = _facts(db, row.vault_id)
        entry = {"vault_id": str(row.vault_id), "type": row.vault_type_at_approval,
                 "covers": "whole" if row.folder_ids is None else ("nothing" if row.folder_ids == [] else "folders"),
                 "folders": len(row.folder_ids or []), "owner": names.get(row.owner_id_at_approval),
                 "room": facts is not None and facts.owner_id is None,
                 "exists": facts is not None, "has_password": bool(facts and facts.has_password),
                 "owner_told_at": _iso(row.notice_written_at)}
        if admin and facts is not None and not light:
            entry.update(_vault_numbers(db, row.vault_id))
            entry["you_are_member"] = _is_member(db, viewer, row.vault_id, facts.owner_id)
        vaults.append(entry)
    out = {
        "id": str(case.id), "reference": reference(case), "number": case.number, "status": case.status,
        "effective_status": effective_status(db, case, now), "version": case.version,
        "purpose": case.purpose, "legal_basis": case.legal_basis, "lia_reference": case.lia_reference,
        "special_category": case.special_category, "art9_condition": case.art9_condition,
        "criminal_offence": case.criminal_offence, "auditor": case.auditor_username,
        "requested_at": _iso(case.requested_at),
        "pending_until": _iso(rules.pending_until(case.requested_at)) if case.status == rules.PENDING else None,
        "access_days": case.access_days, "can_export": case.can_export, "password_override": case.password_override,
        "password_policy": case.password_policy, "hold": case.hold_requested,
        "approved_by": case.approved_by_username, "approved_by_operator": case.approved_by_operator,
        "approved_at": _iso(case.approved_at), "access_starts_at": _iso(case.access_starts_at),
        "access_ends_at": _iso(case.access_ends_at), "total_access_days": case.total_access_days,
        "files_from": _iso(case.files_from), "files_to": _iso(case.files_to),
        "owners_told": {"at": _iso(case.notice_written_at), "email": case.notice_email_status},
        "closed_at": _iso(case.closed_at), "closed_by": case.closed_by_username, "vaults": vaults,
        "holds_standing": len(legal_holds.standing(db, case.id)), "chats": case_chats.asked(db, case),
        "calendars": case_events.asked(db, case),
    }
    # Whom the case is about: never to an administrator it concerns, who sees it only as an owner does.
    named = own or (admin and not concerned)
    if light:
        if named and out["chats"]:
            out["chats_of"] = case_chats.whose_names(db, case, viewer)
        if named and out["calendars"]:
            out["calendars_of"] = case_events.whose_names(db, case)
        return out
    out["you_may"] = {"approve": may(lambda d, c, p, n: decision_refusal(d, c, p, n) if admin else NOT_ALLOWED),
                    "reject": may(lambda d, c, p, n: turn_down_refusal(d, c, p, n) if admin else NOT_ALLOWED),
                    "extend": may(extend_refusal), "narrow": may(narrow_refusal), "close": may(close_refusal),
                    "withdraw": may(lambda d, c, p, n: (None if is_auditor_of(c, p) and c.status == rules.PENDING
                                                        else NOT_ALLOWED)),
                    "objection": may(lambda d, c, p, n: objection_refusal(d, c, p))}
    if own or eligible:
        out["justification"] = _open(case, "justification_enc", "justification")
    if own or admin:
        out["owner_note"] = _open(case, "owner_note_enc", "owner_note")
    # The people named, and free text that may name whom the case is about.
    if named:
        out["reject_reason"] = _open(case, "reject_reason_enc", "reject_reason")
        out["close_reason"] = _open(case, "close_reason_enc", "close_reason")
        out["objections"] = objections(case)
        out["people"] = [{"user_id": str(p.user_id), "username": names.get(p.user_id), "why": p.why}
                         for p in sorted(people, key=lambda p: (p.why, str(p.user_id)))]
        out["chats_of"] = case_chats.whose_names(db, case, viewer)
        out["calendars_of"] = case_events.whose_names(db, case)
    if admin and detail:
        auditor = db.get(User, case.auditor_id)
        out["auditor_provenance"] = rights.provenance(db, auditor)
        grant = rights.grant_by_id(db, case.grant_id) if case.grant_id is not None else None
        out["grant"] = ({"id": str(grant.id), "proposed_by": grant.proposed_by_username,
                         "approved_by": grant.approved_by_username, "approved_at": _iso(grant.approved_at)}
                        if grant is not None else None)
        out["auditor_open_cases"] = open_count(db, case.auditor_id)
        out["independent_approvers"] = [a.username for a in independent_approvers(db, case, now)] \
            if case.status == rules.PENDING else []
    return out


def _vault_numbers(db, vault_id) -> dict:
    from app.core.models import Vault
    row = db.query(Vault.file_count, Vault.total_size_bytes, Vault.created_at).filter(Vault.id == vault_id).first()
    return {"file_count": int(row[0] or 0), "bytes": int(row[1] or 0), "created_at": _iso(row[2])} if row else {}


def _is_member(db, person, vault_id, owner_id) -> bool:
    """Whether ``person`` can open the vault themselves: an approver is told when they can open a vault of the case themselves."""
    from app.core.authorization import PermissionService
    if owner_id is not None and str(owner_id) == str(person.id):
        return True
    try:
        return PermissionService(db).get_vault_permissions(person, vault_id) is not None
    except Exception:  # noqa: BLE001 -- unknown membership is said as none
        return False


# --------------------------------------------------------------------------- the host

def _host_approve(db, case, *, reason=None):
    """dockvault.py cases approve: the server's operator approves, only when no administrator could."""
    from app.core.host_operator import _refuse
    try:
        approve(db, case, approver=None)
    except CaseRefused as refused:
        record_refusal(db, "case_approved", case, actor=None, reason=refused.reason)
        return _refuse(text(refused.reason).capitalize() + "." + (f" {refused.detail}" if refused.detail else ""))
    return {"id": str(case.id), "number": case.number, "status": case.status,
            "access_ends_at": _iso(case.access_ends_at)}


def _host_reject(db, case, *, reason=None):
    """dockvault.py cases reject: the server's operator turns the case down, only when no administrator could."""
    from app.core.host_operator import _refuse
    try:
        reject(db, case, by=None, reason=reason or "")
    except CaseRefused as refused:
        record_refusal(db, "case_rejected", case, actor=None, reason=refused.reason)
        return _refuse(text(refused.reason).capitalize() + ".")
    return {"id": str(case.id), "status": case.status}


def _register_host_steps() -> None:
    from app.core import host_compliance
    host_compliance.register_case_step("approve", _host_approve)
    host_compliance.register_case_step("reject", _host_reject)


_register_host_steps()
