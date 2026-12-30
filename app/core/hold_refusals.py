"""What a legal hold refuses, beside the deletions it keeps (app/core/kept_tables.py): deleting a vault it keeps
anything of, retiring a zero-knowledge vault's older key versions while it keeps anything of the vault, and
deleting the account of a person a held case is about (its custodian). Each refusal answers 409 with a sentence
that says why, and records ``hold_blocked_delete`` under the case (audit_logs.case_id). The sentence names the
case to whoever may know it: the vault's owner (who was told of it) and an administrator; another manager of the
vault refused a retire is told only that a hold keeps it (app/core/owner_access.py).

A hold keeps a vault while it stands (a row of ``legal_hold_vaults`` with ``released_at`` NULL: a lapse sets it
too), and after its release while what it kept still waits for its purge -- files and folders deleted from the
vault, and the old names of objects renamed in it (kept_tables.has_kept_rows): until then the release can be
undone, and what was kept must still open. So:

- **Deleting the vault.** Its directory holds the kept blobs, and the database refuses the delete on its own (the
  ``vaults`` trigger). The route asks first, so the answer says why, and takes the trigger's refusal (a hold placed
  in between) for the same answer (is_trigger_refusal).
- **Messages under a hold that point at a vault's files.** A message in a secure room's channel points at a file of
  the room's vaults; while a hold keeps the conversation, the file is kept when deleted and its vault cannot be
  deleted (kept_tables). The case covers the conversation, not the vault, so the answer names no case: whoever
  deletes the vault was never told of it. The refusal is recorded under the case all the same.
- **Retiring older key versions** of a zero-knowledge vault deletes the wrapped keys of the epochs below the lowest
  one in use: the kept files, folders and old names were sealed under their epochs, and their owner needs those
  keys to open them for the case. The route asks under the vault's row lock, which a placing waits for, so a hold
  placed meanwhile comes after the retire.
- **Deleting a custodian's account.** A case can be about a person (a custodian, in its scope or among the people
  it concerns): a hold under it covers the account too, which cannot be deleted while a vault the case holds is
  kept as above. The check takes the turn of holds and deletions shared (legal_holds.take_turn), so a hold an
  approval committed before it is seen and one placed meanwhile waits for the deleting transaction; the delete
  asks before it locks any vault row, the order a placing takes them in.
- **Deleting the account of a vault's owner.** An account that owns a vault cannot be deleted, nor can a vault a
  hold keeps: an administrator's deletion asks, in the same turn and before it locks any vault row, whether a hold
  keeps a vault the person owns, so the answer names the hold, one placed on the vault directly included (its case,
  hold-only, is not open and names nobody as its custodian).

A per-person erase waits while any confirmed hold stands or any case is open (compliance_retention.holds_back), the
custodian's included; an erase is refused anyway while an account has the name.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional, Tuple

ACTION = "hold_blocked_delete"


def hidden_from_their_own(query):
    """``query`` of audit rows, less those tied to a compliance case (``case_id`` set), every refusal for a hold and
    every refused request for a case (one that is there is tied to it, one that is not is tied to none, and the answer
    said the same of both): for a person's own view of their rows (the dashboard's recent events, their activity) when
    they are not an administrator. Such a row can name the person a case is about, and the case's number. The row
    itself keeps who tried, for the administrators and the case's auditor. By design it also leaves out what a person
    did in a case themselves (an auditor's reads and exports) and the rows of the notices an owner was sent about one:
    they see those in the case's own pages and in the notices, not in these views."""
    from app.core.case_rows import REFUSED
    from app.core.models import AuditLog
    return query.filter(AuditLog.case_id.is_(None), AuditLog.action.notin_((ACTION, REFUSED)))


# What a refusal kept from happening (the audit row's ``kind``).
VAULT = "vault"
KEY_VERSIONS = "key_versions"
ACCOUNT = "account"
KINDS = (VAULT, KEY_VERSIONS, ACCOUNT)


@dataclass
class Keeping:
    """What keeps a vault or an account: the cases whose holds stand, and those released whose kept rows still wait
    for their purge (with the latest time a purge may start). A kept row whose hold row is gone names no case."""
    standing: List[Tuple[uuid.UUID, Optional[str]]] = field(default_factory=list)
    waiting: List[Tuple[uuid.UUID, Optional[str]]] = field(default_factory=list)
    purge_after: Optional[datetime] = None
    # The cases whose holds keep messages pointing at files of the vault (a secure room's channel): a standing one over
    # a file still in it, or one that stands or waits for its purge over a file kept of it. Recorded, never named.
    by_messages: List[Tuple[uuid.UUID, Optional[str]]] = field(default_factory=list)
    # Whether the answer is that messages under a hold point at files of the vault: one of them stands over a file
    # still in it, or keeps a file kept of it (the vaults trigger refuses for either), and no hold stands on the vault
    # itself. It names no case and no date: the vault is kept as long as those messages are.
    messages_point: bool = False

    def cases(self) -> List[Tuple[uuid.UUID, Optional[str]]]:
        seen, out = set(), []
        for case_id, number in self.standing + self.waiting + self.by_messages:
            if case_id not in seen:
                seen.add(case_id)
                out.append((case_id, number))
        return out


def _dialect(db) -> Optional[str]:
    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001 -- a stand-in session without a database
        return None
    return getattr(getattr(bind, "dialect", None), "name", None)


def _numbers(db, case_ids) -> dict:
    from app.core.models import ComplianceCase
    ids = sorted({c for c in case_ids if c is not None}, key=str)
    if not ids:
        return {}
    return {cid: number for cid, number in db.query(ComplianceCase.id, ComplianceCase.number)
            .filter(ComplianceCase.id.in_(ids)).all()}


def _now() -> datetime:
    from app.core.legal_holds import utcnow
    return utcnow()


def _waits(purge_after, now: datetime) -> bool:
    """Whether a released hold still keeps what it kept: its purge time has not come (or is not known), so the
    release can still be undone (legal_holds.purgeable_vaults_clause, undo_refusal)."""
    return purge_after is None or purge_after > now


def _latest(purges) -> Optional[datetime]:
    """The latest of the purge times, or None when one of them is not known."""
    purges = list(purges)
    if not purges or any(p is None for p in purges):
        return None
    return max(purges)


def _by_messages(db, vid, now: datetime) -> Tuple[set, set]:
    """(the cases whose standing holds cover a conversation with a message pointing at a file still in the vault
    ``vid``, those whose holds stand or wait for their purge covering one pointing at a file kept of it): the
    conditions of the files and vaults triggers (kept_tables) and of the purge (legal_holds.purgeable_vaults_clause)."""
    from sqlalchemy import or_
    from app.core import legal_holds
    from app.core.models import ComplianceCaseChat as C, File, HeldFile, LegalHoldVault as H

    def asked(model, hold) -> set:
        found = set()
        for conversation, pointing in legal_holds._pointing(model.id):
            found |= {r[0] for r in db.query(C.case_id).join(H, H.case_id == C.case_id)
                      .filter(model.vault_id == vid, *pointing, C.conversation_id == conversation, hold)
                      .distinct().all()}
        return found
    return (asked(File, H.released_at.is_(None)),
            asked(HeldFile, or_(H.released_at.is_(None), H.purge_after.is_(None), H.purge_after > now)))


def vault_keeping(db, vault_id, now: Optional[datetime] = None) -> Optional[Keeping]:
    """What keeps ``vault_id``, or None when nothing does: a hold on it, what one kept of it, or messages a hold
    keeps that point at a file of it. Nothing on a database without the kept tables; on Postgres a read that fails
    is raised, so the caller's step fails with nothing done."""
    from app.core import kept_tables
    from app.core.models import LegalHoldVault
    if not kept_tables._readable(db):
        return None
    vid = uuid.UUID(str(vault_id))
    now = now or _now()
    live, kept = _by_messages(db, vid, now)
    if not live and not kept_tables.vault_keeps(db, vault_id):
        return None
    rows = (db.query(LegalHoldVault.case_id, LegalHoldVault.released_at, LegalHoldVault.purge_after)
            .filter(LegalHoldVault.vault_id == vid).all())
    numbers = _numbers(db, [r[0] for r in rows] + list(live | kept))
    keeping = Keeping()
    keeping.by_messages = sorted(((c, numbers.get(c)) for c in live | kept),
                                 key=lambda e: (str(e[1] or ""), str(e[0])))
    keeping.messages_point = bool(live or kept)
    by_number = lambda r: str(numbers.get(r[0]) or "")  # noqa: E731
    standing = sorted((r for r in rows if r[1] is None), key=by_number)
    keeping.standing = [(r[0], numbers.get(r[0])) for r in standing]
    if not keeping.standing:
        # Released: what the holds kept waits until no release of them waits any more (the purge's own rule), so
        # every release whose purge time has not come is named, with the latest of their purge times. A case's
        # delay is the stricter of its value at approval and now, so an earlier release can wait longer than a
        # later one. When every purge time has come, the next pass of the purge takes the rows: the releases of
        # the latest purge time are named, unless messages point at files of the vault, kept or still in it (a
        # release whose time has come keeps nothing more, and its case is not named for what messages keep). A
        # release keeps only while what it kept of the vault waits for the purge (as custodian_keeping asks): one
        # that kept nothing is not named for what messages keep either.
        released = [r for r in rows if r[1] is not None]
        if released and not kept_tables.has_kept_rows(db, vid):
            released = []
        waiting = [r for r in released if _waits(r[2], now)]
        if not waiting and released and not keeping.messages_point:
            last = max(r[2] for r in released)
            waiting = [r for r in released if r[2] == last]
        keeping.waiting = [(r[0], numbers.get(r[0])) for r in sorted(waiting, key=by_number)]
        keeping.purge_after = _latest(r[2] for r in waiting)
    return keeping


def owned_vault_keeping(db, vault_ids, now: Optional[datetime] = None) -> Optional[Tuple[uuid.UUID, Keeping]]:
    """The first of ``vault_ids`` (a person's vaults, in their order) that something keeps, with what keeps it
    (vault_keeping), or None when nothing keeps any of them."""
    for vault_id in vault_ids:
        keeping = vault_keeping(db, vault_id, now)
        if keeping is not None:
            return vault_id, keeping
    return None


def owned_vaults_keeping(db, vault_ids, now: Optional[datetime] = None) -> list:
    """Every one of ``vault_ids`` (a person's vaults, in their order) that something keeps, as (its id, its name, what
    keeps it): a zero-knowledge vault's label, None when it has none (its real name is sealed in the browser). The
    vaults are loaded whole: a standard vault's name is sealed at rest, and opened as its row is loaded."""
    from app.core.models import Vault
    kept = [(vault_id, vault_keeping(db, vault_id, now)) for vault_id in vault_ids]
    kept = [(vault_id, keeping) for vault_id, keeping in kept if keeping is not None]
    named = db.query(Vault).filter(Vault.id.in_([v for v, _k in kept])).all() if kept else []
    names = {vault.id: vault.name for vault in named}
    return [(vault_id, names.get(vault_id) or None, keeping) for vault_id, keeping in kept]


def custodian_keeping(db, user_id, now: Optional[datetime] = None) -> Optional[Keeping]:
    """What keeps the account ``user_id``, or None: a case about the person (its custodian, their chats or their
    calendar) with a hold that stands, or a released hold whose purge time has not come on a vault whose kept rows
    still wait for their purge (with the latest of those purge times). Takes the turn of holds and deletions shared
    first (Postgres only); on Postgres a read that fails is raised, so the delete fails with nothing done."""
    from app.core import case_rules
    return _about(db, user_id, case_rules.WHY_THEIR_ACCOUNT, case_rules.KEEPS_THEIR_ACCOUNT, now)


def rooms_of_keeping(db, user_id, now: Optional[datetime] = None) -> Optional[Keeping]:
    """What keeps the secure rooms ``user_id`` is in, or None: as custodian_keeping, but only of the cases that ask for
    all their vaults or for their chats. A hold on their calendar alone keeps their account and no room (the same list
    legal_holds.tie_rooms_of goes by when the hold is placed)."""
    from app.core import case_rules
    return _about(db, user_id, case_rules.WHY_THEIR_ROOMS, case_rules.KEEPS_THEIR_ROOMS, now)


def _about(db, user_id, whys, kinds, now) -> Optional[Keeping]:
    """What keeps something of ``user_id``: the cases that concern them for one of ``whys`` or ask for one of ``kinds``
    of theirs."""
    from app.core import legal_holds
    from app.core.models import ComplianceCasePerson, ComplianceCaseScope
    if _dialect(db) == "postgresql":
        legal_holds.take_turn(db, shared=True)
    uid = uuid.UUID(str(user_id))
    cases = {r[0] for r in db.query(ComplianceCasePerson.case_id)
             .filter(ComplianceCasePerson.user_id == uid, ComplianceCasePerson.why.in_(whys)).all()}
    cases |= {r[0] for r in db.query(ComplianceCaseScope.case_id)
              .filter(ComplianceCaseScope.kind.in_(kinds), ComplianceCaseScope.target_id == uid).all()}
    return _cases_keeping(db, cases, now or _now())


def room_keeping(db, room_id, now: Optional[datetime] = None) -> Optional[Keeping]:
    """What keeps the secure room ``room_id`` as a whole, or None: a case the room is tied to (compliance_case_rooms,
    legal_holds.tie_room: a room the case names, or one someone it is about was in while its hold kept them), with a
    hold that stands, or a released hold whose purge time has not come on a vault whose kept rows still wait for
    their purge. The tie lasts whatever a narrowing leaves of the case's scope. Takes the turn of holds and deletions
    shared first (Postgres only)."""
    from app.core import legal_holds
    from app.core.models import ComplianceCaseRoom
    if _dialect(db) == "postgresql":
        legal_holds.take_turn(db, shared=True)
    rid = uuid.UUID(str(room_id))
    cases = {r[0] for r in db.query(ComplianceCaseRoom.case_id).filter(ComplianceCaseRoom.room_id == rid).all()}
    return _cases_keeping(db, cases, now or _now())


def _cases_keeping(db, cases, now) -> Optional[Keeping]:
    """What of ``cases`` keeps what they are about: those whose hold stands, and those released whose kept rows still
    wait for their purge (with the latest of those purge times); None when none does."""
    from app.core import kept_tables
    from app.core.models import LegalHoldVault
    if not cases:
        return None
    rows = (db.query(LegalHoldVault.case_id, LegalHoldVault.vault_id, LegalHoldVault.released_at,
                     LegalHoldVault.purge_after)
            .filter(LegalHoldVault.case_id.in_(sorted(cases, key=str))).all())
    numbers = _numbers(db, [r[0] for r in rows])
    keeping, kept, purges = Keeping(), {}, []
    for case_id, vault_id, released_at, purge_after in sorted(
            rows, key=lambda r: (str(numbers.get(r[0]) or ""), str(r[1]))):
        entry = (case_id, numbers.get(case_id))
        if released_at is None:
            if entry not in keeping.standing:
                keeping.standing.append(entry)
            continue
        # A release whose purge time has come can no longer be undone: what the vault still keeps then is kept
        # for another hold, not for this case.
        if not _waits(purge_after, now):
            continue
        if vault_id not in kept:
            kept[vault_id] = kept_tables.has_kept_rows(db, vault_id)
        if kept[vault_id]:
            if entry not in keeping.waiting:
                keeping.waiting.append(entry)
            purges.append(purge_after)
    if not keeping.standing and not keeping.waiting:
        return None
    keeping.purge_after = _latest(purges)
    return keeping


# --------------------------------------------------------------------------- what the refusal says

def _cases_text(cases) -> str:
    numbers = [n for _cid, n in cases if n]
    if not numbers:
        return "a case"
    if len(numbers) == 1:
        return f"case {numbers[0]}"
    return "cases " + ", ".join(numbers[:-1]) + " and " + numbers[-1]


def _cases_end(cases) -> str:
    return _cases_text(cases) + (" end" if len([n for _cid, n in cases if n]) > 1 else " ends")


def _until(keeping: Keeping, *, dated: bool = True) -> str:
    """Until when what a released hold kept waits: until its purge, after the purge's date when it is known and
    ``dated``."""
    when = f" after {keeping.purge_after:%Y-%m-%d}" if dated and keeping.purge_after is not None else ""
    return f"until they are purged{when}"


MESSAGES_POINT = ("Messages under a legal hold point at files in this vault: it cannot be deleted while the hold "
                  "keeps them. Your administrator can tell you more.")


def named_to(db, actor, keeping: Keeping, *, owner_id=None) -> bool:
    """Whether a refusal for a vault names its cases to ``actor``: to the vault's owner (``owner_id``), who was told
    of them, and to who may read every one of them (cases.may_see: an administrator whom none concerns, or the
    auditor of them). Anybody else, an administrator whom one concerns too, is told of a hold, never of which case."""
    from app.core import host_accounts
    if owner_id is not None and owner_id == actor.id:
        return True
    said = keeping.standing or keeping.waiting
    return host_accounts.cases_named_for(db, actor, [case_id for case_id, _number in said]) is not None


def told_of(db, person, case_ids) -> bool:
    """Whether ``person`` was told of every one of the cases ``case_ids`` as somebody who answers for a vault in it: a
    notice of the case was written to them (owner_notices.tell_owners writes a row for each, sent by email or not,
    kept as long as the case). An admin of a secure room was, when they were one at a step of the case; one who came
    to run the room after the last step was not."""
    from app.core.models import ComplianceNoticeOutbox as O
    cases = {c for c in case_ids if c is not None}
    if not cases:
        return False
    return cases == {c for (c,) in db.query(O.case_id).filter(O.user_id == person.id, O.case_id.in_(cases)).distinct()}


def vault_text(keeping: Keeping, *, named: bool = True) -> str:
    """Why the vault cannot be deleted. ``named`` False (named_to): "a case", and no date of a released hold's purge,
    as account_text."""
    if keeping.standing:
        return (f"This vault is under a legal hold until {_cases_end(keeping.standing if named else [])}: it cannot "
                "be deleted while it is. Your administrator can tell you more.")
    if keeping.messages_point:
        return MESSAGES_POINT
    return (f"This vault keeps files, folders or names a legal hold of {_cases_text(keeping.waiting if named else [])} "
            f"kept, {_until(keeping, dated=named)}: it can be deleted then. Your administrator can tell you more.")


def key_versions_text(keeping: Keeping, *, name_cases: bool = True) -> str:
    """``name_cases`` False for a manager who is neither the vault's owner nor an administrator, and for an
    administrator who may not read the case (named_to): they are told that the vault is held, never by which case
    (app/core/owner_access.py), nor the date of a released hold's purge."""
    if keeping.standing:
        hold = f"a legal hold until {_cases_end(keeping.standing)}" if name_cases else "a legal hold"
        return (f"This vault is under {hold}: its older key versions are kept while it is, so what the hold keeps "
                "can still be opened.")
    if keeping.messages_point:
        return ("Messages under a legal hold point at files in this vault: its older key versions are kept while the "
                "hold keeps them, so the files can still be opened.")
    of_case = f" of {_cases_text(keeping.waiting)}" if name_cases else ""
    return (f"This vault keeps files, folders or names a legal hold{of_case} kept, "
            f"{_until(keeping, dated=name_cases)}: its older key versions are kept until then, so they can still be "
            "opened.")


def account_text(keeping: Keeping, *, named: bool = True) -> str:
    """Why the account cannot be deleted, naming the cases by their numbers unless ``named`` is False (for an
    administrator who may not read every one of them: "a case", and no date of a released hold's purge, which tells
    of the case as well)."""
    standing = keeping.standing if named else []
    waiting = keeping.waiting if named else []
    if keeping.standing:
        return (f"This person is the custodian of {_cases_text(standing)}, whose legal hold stands: the "
                "account cannot be deleted until the hold ends.")
    return (f"This person is the custodian of {_cases_text(waiting)}, whose legal hold kept files, folders "
            f"or names that wait for their purge: the account cannot be deleted {_until(keeping, dated=named)}.")


def owned_vault_text(keeping: Keeping, name: str, *, named: bool = True, vault: Optional[str] = None) -> str:
    """Why the account of ``name`` cannot be deleted when ``keeping`` keeps a vault they own: neither can the vault.
    The cases and the date of a released hold's purge as account_text says them (``named``). ``vault`` says which of
    their vaults it is, for the server's operator (owned_vaults_text), who is told all that keeps it, one sentence
    each, the cases whose messages point at its files among them; without it, the first reason alone."""
    standing = keeping.standing if named else []
    waiting = keeping.waiting if named else []
    pointing = [c for c in keeping.by_messages if c not in keeping.standing]
    owned = f"vault {name} owns" + (f" ({vault})" if vault is not None else "")
    said = []
    if keeping.standing:
        said.append(f"A {owned} is under a legal hold until {_cases_end(standing)}: neither the vault nor the "
                    "account can be deleted while it is.")
    if keeping.messages_point and (pointing or not said):
        of_case = f" of {_cases_text(pointing)}" if vault is not None else ""
        said.append(f"Messages under a legal hold{of_case} point at files in a {owned}: neither the vault nor the "
                    "account can be deleted while the hold keeps them.")
    if keeping.waiting or not said:
        said.append(f"A {owned} keeps files, folders or names a legal hold of {_cases_text(waiting)} kept, "
                    f"{_until(keeping, dated=named)}: neither the vault nor the account can be deleted until then.")
    return " ".join(said) if vault is not None else said[0]


def owned_vaults_text(held, name: str) -> str:
    """Why the account of ``name`` cannot be deleted, for the server's operator on the host: what keeps each vault of
    ``held`` (owned_vaults_keeping), the vault named, or its id given when it has no name, with every case and until
    when. The cases are named: ``named`` is for an administrator, who may be one a case concerns (cases.may_see). The
    operator has no account here a case could concern, and reads the numbers from the host's own list of the cases
    (app/core/host_compliance.py)."""
    return " ".join(
        owned_vault_text(keeping, name, vault=f'"{label}"' if label else f"without a name, its id is {vault_id}")
        for vault_id, label, keeping in held)


# --------------------------------------------------------------------------- recording it

def record(db, actor, kind: str, keeping: Optional[Keeping], *, vault_id=None, target=None) -> None:
    """Record the refusal: ``db``'s work is rolled back first, then one ``hold_blocked_delete`` row per case that
    keeps it (one with no case when none is named), committed on its own. The purge time is written on the rows of
    the cases whose release waits for it, never on a case's whose messages keep the vault. ``target`` is the account
    a refused account delete was for. Never raises: the refusal stands whether or not its row is written."""
    from app.core.case_context import acting_for
    from app.services.audit_logger import AuditLogger
    if kind not in KINDS:
        raise ValueError(f"not a refusal under a hold: {kind!r}")
    try:
        details = {"kind": kind}
        if vault_id is not None:
            details["vault_id"] = str(vault_id)
        if target is not None:
            details.update({"target_user_id": str(target.id), "target_username": target.username})
        date = keeping.purge_after.isoformat() if (
            keeping is not None and not keeping.standing and keeping.purge_after is not None) else None
        waiting = {case_id for case_id, _ in keeping.waiting} if keeping is not None else set()
        resource = ("user", details["target_user_id"]) if target is not None else (
            "vault", details.get("vault_id"))
        db.rollback()
        cases = keeping.cases() if keeping is not None else []
        logger = AuditLogger(db)
        for case_id, number in cases or [(None, None)]:
            own = {**({"case_number": number} if number else {}),
                   **({"purge_after": date} if date is not None and case_id in waiting else {})}
            with acting_for(case_id):
                db.add(logger.build_row(
                    action=ACTION, status="failure", user=actor, resource_type=resource[0],
                    resource_id=resource[1], details={**details, **own}))
        db.commit()
    except Exception:  # noqa: BLE001
        try:
            db.rollback()
        except Exception:  # noqa: BLE001
            pass


def is_trigger_refusal(exc) -> bool:
    """Whether ``exc`` is the database refusing to delete a vault a legal hold keeps (the ``vaults`` trigger raises
    with kept_tables.HOLD_HINT as its hint)."""
    from app.core import kept_tables
    orig = getattr(exc, "orig", None)
    diag = getattr(orig, "diag", None)
    return getattr(diag, "message_hint", None) == kept_tables.HOLD_HINT
