"""Legal holds: placing one, its confirmation by a second person, the lapse of one nobody confirmed, the review
prompt, releasing it and undoing a release, and the purge of what a released hold kept.

A hold keeps what is deleted from a vault: while a row of ``legal_hold_vaults`` stands for the vault (placed,
neither released nor lapsed), the database copies every file and folder row deleted from it into the kept tables
and the blob stays on disk (app/core/kept_tables.py). A hold preserves; it does not freeze use: members keep
reading, uploading and deleting, and for them a deletion is done.

Placing. A hold-only case (no content, no names: counts and sizes only) is placed by a live auditor or an
administrator who is not a person the case concerns (an owner of one of its vaults), with the compliance
step-up, and takes effect at once: each vault's row is locked FOR UPDATE first, which waits for a deletion that
holds the vault's row lock, so the hold covers every deletion that commits after it. It is refused while an SFTP
server of another version may run (sftp_guard): an older SFTP server's own delete would destroy the blob the
trigger keeps the row of. While anything is held, every pass of the pruner asks again and tells the administrators
when one may run (sftp_while_held), since the SFTP container can change after the placing. The owner of each vault
is told in the placing transaction, in the app and by email through the outbox (app/core/owner_notices.py), as for
every later step of the hold; the administrators after it.

Confirming. A different person, independent of the one who placed it by the one rule every two-person step uses
(app/core/independence.py), confirms it within COMPLIANCE_HOLD_CONFIRM_DAYS, or the server's operator does on the
host. Unconfirmed, it lapses: it keeps nothing more, what it kept follows the release path, and the person who
placed it cannot place another unconfirmed hold on any of those vaults for PLACE_BLOCK_DAYS (another person can).
So one person cannot keep deleted data for ever with rolling holds. Nor can one person keep more than
MAX_UNCONFIRMED_CASES hold-only cases waiting for confirmation at once. Until it is confirmed a hold keeps what is
deleted from its vaults but holds no erase or other deletion of records back (compliance_retention.holds_back): the
confirmation takes the turn of holds and deletions, as a placing does.

Reviewing. Every COMPLIANCE_HOLD_REVIEW_DAYS the case's auditor and the administrators are asked whether the hold
is still needed; answering records ``hold_reviewed``. Nothing is released by the clock: that would destroy evidence.

Releasing. The case's auditor or an independent administrator releases a case's holds, with a reason. What they
kept is purged COMPLIANCE_HOLD_PURGE_DELAY_DAYS later; until then an independent administrator can undo the
release, which restores the same holds with their confirmation. A hold-only case closes when its holds end, and
reopens when the release is undone. A kept file is purged only when no hold stands on its vault and no release of
one waits for its purge, nor does a case that covers a conversation whose message points at the file (a secure
room's channel: kept_tables); the purge secure-deletes the blob and records ``held_file_purged``.

The timers (the lapse, the review prompt, the purge) run as the pruner's job ``legal_holds``
(app/core/retention.py): off the event loop, one runner at a time.
"""
from __future__ import annotations

import uuid
import weakref
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable, List, Optional

from app.core.admin_power import acts_as_admin
from app.core import after_commit
from app.core import case_rules
from app.core import compliance_settings as cs
from app.core import independence as ind
from app.core import run_admins
from app.core.case_context import acting_for

HOST_OPERATOR = "operator@host"
SYSTEM = "system"
NOTICE_TYPE = "legal_hold"
TARGET = "#compliance"
# After a lapse, the person who placed the hold cannot place another unconfirmed one on its vaults this long.
PLACE_BLOCK_DAYS = 30
# How many hold-only cases one person may have waiting for a second person's confirmation at once.
MAX_UNCONFIRMED_CASES = 5
# What a hold-only case is for and on what basis, and the least its justification says: the case rules' own (one
# list for every case).
JUSTIFICATION_MIN = case_rules.JUSTIFICATION_MIN
TEXT_MAX = case_rules.TEXT_MAX
PURPOSES = case_rules.PURPOSES
LEGAL_BASES = case_rules.LEGAL_BASES

# Why a step is refused.
ACCESS_OFF = "compliance_disabled"
NOT_ALLOWED = "not_allowed"
TEMPORARY = "temporary_administrator"
NO_VAULTS = "no_vaults"
TOO_MANY_VAULTS = "too_many_vaults"
NO_SUCH_VAULT = "no_such_vault"
PLACER_CONCERNED = "placer_concerned"
PLACE_BLOCKED = "place_blocked"
TOO_MANY_UNCONFIRMED = "too_many_unconfirmed"
SFTP_VERSION = "sftp_version"
BAD_PURPOSE = case_rules.BAD_PURPOSE
BAD_BASIS = case_rules.BAD_BASIS
NO_LIA_REFERENCE = case_rules.NO_LIA_REFERENCE
SHORT_JUSTIFICATION = case_rules.SHORT_JUSTIFICATION
NO_OWNER_NOTE = case_rules.NO_OWNER_NOTE
NOTHING_TO_CONFIRM = "nothing_to_confirm"
CONFIRM_TOO_LATE = "confirm_too_late"
INDEPENDENT_ADMIN = "independent_admin"
NOTHING_TO_RELEASE = "nothing_to_release"
NO_REASON = "no_reason"
NOTHING_TO_REVIEW = "nothing_to_review"
NOTHING_TO_UNDO = "nothing_to_undo"
UNDO_TOO_LATE = "undo_too_late"
PLACER = "placer"
STARTER_CHANGED = "starter_changed"
DELETION_RUNNING = "deletion_running"

TEXTS = {
    ACCESS_OFF: "compliance access is turned off on this deployment (COMPLIANCE_ACCESS=disabled)",
    NOT_ALLOWED: "only an auditor whose right is in force, or an administrator, can place a legal hold",
    TEMPORARY: run_admins.NO_HOLD,
    NO_VAULTS: "name at least one vault",
    TOO_MANY_VAULTS: "that is more vaults than one case may hold (COMPLIANCE_MAX_CASE_VAULTS)",
    NO_SUCH_VAULT: "one of those vaults does not exist",
    PLACER_CONCERNED: ("you own one of those vaults, or are an admin of its secure room, or those are your chats or "
                       "your calendar: a hold on it must be placed by someone it does not concern"),
    PLACE_BLOCKED: (f"a hold you placed on one of those vaults ended unconfirmed (it lapsed, or it was released) "
                    f"less than {PLACE_BLOCK_DAYS} days ago: another person must place the next one"),
    TOO_MANY_UNCONFIRMED: (f"{MAX_UNCONFIRMED_CASES} legal holds you placed are waiting for another person to "
                           "confirm them: you can place another once one of them is confirmed, released or has "
                           "lapsed"),
    SFTP_VERSION: "an SFTP server of another version may be running",
    BAD_PURPOSE: "choose what the case is for",
    BAD_BASIS: "choose the case's legal basis",
    NO_LIA_REFERENCE: "legitimate interests need the reference of the balancing test",
    SHORT_JUSTIFICATION: f"the justification needs at least {JUSTIFICATION_MIN} characters",
    NO_OWNER_NOTE: "write the note the vault's owner reads",
    NOTHING_TO_CONFIRM: "no hold of this case waits for confirmation",
    CONFIRM_TOO_LATE: "the time to confirm this hold has passed: it lapses",
    INDEPENDENT_ADMIN: ("an independent administrator can confirm this hold, so the server's operator may not: the "
                        "host operator has no account the independence rule could check"),
    NOTHING_TO_RELEASE: "no hold of this case stands",
    NO_REASON: "say why the hold is released",
    NOTHING_TO_REVIEW: "no hold of this case stands",
    NOTHING_TO_UNDO: "no release of this case can be undone",
    UNDO_TOO_LATE: "the purge after that release has begun: it can no longer be undone",
    PLACER: "the person who placed the hold cannot confirm it",
    STARTER_CHANGED: ("someone else changed your sign-in details, or added an SSH key to your account, since the "
                      "case started: an independent administrator must do this"),
    DELETION_RUNNING: ("a step that deletes or changes audit records is running, and this waits for it to end: "
                       "nothing was changed and no code was used; try again in a minute"),
    # The independence rule's reasons, said of a case (whoever started it: its auditor, or the administrator who
    # placed a hold-only case). "not_able" is said as well to any caller whose account was deleted while the step ran
    # (an owner, an auditor or an administrator: app/api/compliance_router.py, _caller_kept), so it names no role.
    "not_able": "your account can no longer do this: it was deleted, deactivated or locked, or its role changed",
    "no_grant": "the auditor's grant is no longer recorded, so nobody can be shown to be independent of it",
    ind.ASKED: "you started the case",
    ind.OWN_ACCOUNT: "you started the case",
    ind.MADE_BY_REQUESTER: "the person who started the case made you an administrator",
    ind.MADE_REQUESTER: "you made the person who started the case an administrator",
    ind.CHANGED_ACCOUNT: ("you could have signed in as the person who started the case when they started it, or "
                          f"changed how they sign in since. {ind.WHO_ELSE}"),
    ind.BECAME_ADMIN_AFTER: "you became an administrator after the case started",
    ind.NEW_ADMIN: "you had been an administrator for less than 14 days when the case started",
    ind.PASSWORD_NOT_OWN: ind.PASSWORD_NOT_OWN_SAID,
    ind.OWN_PASSWORD_FIRST: ind.OWN_PASSWORD_FIRST_SAID,
    ind.MADE_BY_SUBJECT: "the person who started the case made you an administrator",
    ind.MADE_SUBJECT: "you made the person who started the case an administrator",
    ind.CREATED_SUBJECT: "you created the account of the person who started the case",
    ind.MADE_BY_CREATOR: "whoever created the account of the person who started the case made you an administrator",
    ind.MADE_CREATOR: "you made whoever created the account of the person who started the case an administrator",
    ind.CHANGED_SUBJECT: "you changed the auditor's sign-in details while their right stood",
    ind.CONCERNED: "the case concerns you",
    ind.PROPOSED: "you proposed the auditor's right",
    ind.MADE_BY_PROPOSER: "whoever proposed the auditor's right made you an administrator",
    ind.MADE_PROPOSER: "you made whoever proposed the auditor's right an administrator",
}


class HoldRefused(Exception):
    """A step refused, with its reason (a code above, or one of the independence rule's), its HTTP status and,
    for the SFTP guard, the explanation."""

    def __init__(self, reason: str, *, code: int = 409, detail: Optional[str] = None):
        super().__init__(reason)
        self.reason, self.code, self.detail = reason, code, detail


def text(reason: Optional[str]) -> str:
    """A reason in plain words."""
    if reason in TEXTS:
        return TEXTS[reason]
    from app.core import auditor_rights
    return auditor_rights.text(reason)


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def _days(key: str, case) -> int:
    """A hold setting for ``case``: the stricter of the value at its start and the current one."""
    return int(cs.case_value(key, case.settings_at_approval if case is not None else None))


def access_enabled() -> bool:
    from app.core import auditor_rights
    return auditor_rights.access_enabled()


# --------------------------------------------------------------------------- reading

def standing(db, case_id) -> list:
    """The case's holds that stand (neither released nor lapsed)."""
    from app.core.models import LegalHoldVault
    return (db.query(LegalHoldVault).filter(LegalHoldVault.case_id == case_id,
                                            LegalHoldVault.released_at.is_(None))
            .order_by(LegalHoldVault.vault_id).all())


def held_vault_ids(db) -> set:
    """Every vault a hold stands on."""
    from app.core.models import LegalHoldVault
    return {r[0] for r in db.query(LegalHoldVault.vault_id).filter(LegalHoldVault.released_at.is_(None)).distinct()}


def confirm_deadline(hold, case) -> datetime:
    """When an unconfirmed hold lapses: its recorded deadline, or sooner when COMPLIANCE_HOLD_CONFIRM_DAYS was
    lowered since."""
    by_setting = hold.placed_at + timedelta(days=_days(cs.HOLD_CONFIRM_DAYS, case))
    return min(hold.confirm_by_deadline, by_setting) if hold.confirm_by_deadline is not None else by_setting


def concerned(db, case) -> set:
    from app.core.case_eligibility import concerned as _concerned
    return {str(p) for p in _concerned(db, case)}


# --------------------------------------------------------------------------- who may decide

def decider_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why the administrator ``person`` may not confirm or release ``case``'s holds as the independent second person, or
    None. The one rule (app/core/independence.py) with whoever started the case (its auditor, or the administrator who
    placed a hold-only case) as the one who asked and the account it is about; for a case of an auditor's grant, the
    grant's exclusions too (case_eligibility)."""
    from app.core import admin_grants, case_eligibility, credential_changes as cc
    from app.core.models import User
    now = now or utcnow()
    if case.grant_id is not None:
        return case_eligibility.approver_refusal(db, case, person, now)
    if not cc.can_approve(person):
        return "not_able"
    from app.core.auditor_rights import creator_of
    starter = db.get(User, case.auditor_id)
    records = admin_grants.of(db, [person.id, case.auditor_id])
    requested_at = case.requested_at or now
    creator, creator_grant = creator_of(db, starter)
    return ind.compliance_refusal_reason(
        person.id, requester_id=case.auditor_id, subject_id=case.auditor_id,
        approver_grant=records.get(person.id), requester_grant=records.get(case.auditor_id),
        subject_grant=records.get(case.auditor_id),
        changed=case_eligibility.starter_changers(db, case, now), requested_at=requested_at,
        approver_sign_in=ind.sign_in_refusals(db, [person], now)[person.id],
        subject_created_by=creator, creator_grant=creator_grant,
        credential_changers=[], concerned=concerned(db, case), proposer_id=None)


def is_case_auditor(case, person) -> bool:
    return person is not None and str(getattr(person, "id", "")) == str(case.auditor_id)


def starter_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person``, who started ``case`` (its auditor, or the administrator who placed a hold-only case), may
    not release its holds on their own now, nor review them as an auditor (review_refusal), or None. They may while
    they still stand as they did: an auditor whose right is in force (auditor_rights.auditor_live), or, for a case an
    administrator started, an administrator able to act (credential_changes.can_approve) whose password is their own
    and whose sign-in details nobody else has changed since the case started. A case started as an auditor (it records
    the grant) counts only the auditor right: being an administrator as well does not stand in for a right that is no
    longer in force. A change by someone else is kept on the case (after_starter_change), so it counts for as long as the
    case is kept, not only while the change's own record lives. A starter who lost that standing, or whoever took
    over their account, does not end a hold alone: an independent administrator does (decider_refusal)."""
    from app.core import auditor_rights, credential_changes as cc, password_origin
    now = now or utcnow()
    standing_now = auditor_rights.auditor_live(db, person, now)
    if standing_now.live:
        return None
    if case.grant_id is not None:
        return standing_now.reason
    if not (acts_as_admin(person) and cc.can_approve(person)):
        return "not_able"
    if password_origin.is_set_by_other(person):
        return ind.PASSWORD_NOT_OWN
    if case.starter_changed_at is not None:
        return STARTER_CHANGED
    if auditor_rights._changed_since(db, person, case.requested_at) is not None:
        return STARTER_CHANGED
    return None


_HAS_CASES = weakref.WeakSet()


def _has_cases(db) -> bool:
    """Whether the database has the cases table (a database built only with the tables a test needs may not, and
    a stand-in for a session has no database at all; neither holds a case). Remembered for the engine once found."""
    get_bind = getattr(db, "get_bind", None)
    if get_bind is None:
        return False
    bind = get_bind()
    engine = getattr(bind, "engine", bind)
    if engine in _HAS_CASES:
        return True
    from sqlalchemy import inspect
    if inspect(bind).has_table("compliance_cases"):
        _HAS_CASES.add(engine)
        return True
    return False


def after_starter_change(db, target, kind: str, now: Optional[datetime] = None) -> int:
    """Someone else just changed ``target``'s sign-in details (``kind``: a credential change's kind), in the caller's
    transaction. Every case ``target`` started keeps the first such change from then on (starter_changed_at and
    starter_changed_kind), which starter_refusal reads: the change's own record is deleted 14 days after it
    applied, and the account's own flags clear when it sets its own password or enrolls an authenticator again,
    while the case and its holds may stand for years. Every case the account started began before now, so each
    one is marked, closed ones too (an undone release reopens a case). Returns how many cases were marked."""
    from app.core.models import ComplianceCase
    if target is None or getattr(target, "id", None) is None or not _has_cases(db):
        return 0
    now = now or utcnow()
    marked = 0
    for case in (db.query(ComplianceCase).filter(ComplianceCase.auditor_id == target.id,
                                                 ComplianceCase.starter_changed_at.is_(None))
                 .with_for_update().all()):
        case.starter_changed_at = now
        case.starter_changed_kind = str(kind)[:16]
        marked += 1
    return marked


# --------------------------------------------------------------------------- the turn of holds and deletions

# A hold or a case and the deletions they hold back take turns: every step that makes a hold stand, confirms one or
# opens a case takes this lock, exclusively, in its own transaction before it writes; every path of the audit log
# and the records that changes or deletes what they hold back takes it shared, in the transaction that checks for
# them and then changes (compliance_retention.holds_back). So a hold committed before such a check is seen by it,
# and one placed while such a transaction runs is written once that transaction has ended.
HOLD_TURN = (0x6c68, 1)
# How long a step that makes a hold stand or opens a case waits for the turn while a deletion step holds it, at most:
# a deletion step holds it for its whole transaction (an archived day's scan or rewrite can take seconds), longer
# than the connection's lock_timeout (app/core/database.py). Postgres queues the step ahead of every deletion step
# that asks after it, so it waits only for those already running.
TURN_WAIT_SECONDS = 30
# What a lock wait that ran out raises: lock_timeout (55P03), or the statement's own timeout (57014).
_TURN_TIMEOUTS = ("55P03", "57014")


class TurnBusy(Exception):
    """The turn of holds and deletions stayed with a deletion step for longer than TURN_WAIT_SECONDS: nothing was
    written, and the step can be asked for again."""


def take_turn(db, *, shared: bool) -> None:
    """Take the turn of holds and deletions in ``db``'s transaction (held until it ends): shared for a path that
    checks for holds before it changes or deletes, exclusive for a step that makes a hold stand or opens a case.
    Taking it again in a transaction that holds it returns at once. Nothing outside PostgreSQL.

    The exclusive turn waits up to TURN_WAIT_SECONDS for a deletion step that holds it, the connection's
    lock_timeout and statement_timeout raised for that one statement only, then raises TurnBusy with the transaction
    as it was (the wait runs in a savepoint)."""
    from sqlalchemy import text as sql
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return
    params = {"c": HOLD_TURN[0], "k": HOLD_TURN[1]}
    from app.core import settings_store
    if shared:
        db.execute(sql("SELECT pg_advisory_xact_lock_shared(:c, :k)"), params)
        settings_store.forget(db)
        return
    from sqlalchemy.exc import DBAPIError
    wait_ms = int(TURN_WAIT_SECONDS * 1000)
    before = db.execute(sql("SELECT current_setting('lock_timeout'), current_setting('statement_timeout')")).one()
    point = db.begin_nested()
    try:
        db.execute(sql("SELECT set_config('lock_timeout', :lock, true), set_config('statement_timeout', :stmt, true)"),
                   {"lock": f"{wait_ms}ms", "stmt": f"{wait_ms + 10000}ms"})
        db.execute(sql("SELECT pg_advisory_xact_lock(:c, :k)"), params)
    except DBAPIError as exc:
        point.rollback()                     # the settings go back with it
        if getattr(getattr(exc, "orig", None), "pgcode", None) in _TURN_TIMEOUTS:
            raise TurnBusy() from None
        raise
    point.commit()
    settings_store.forget(db)
    db.execute(sql("SELECT set_config('lock_timeout', :lock, true), set_config('statement_timeout', :stmt, true)"),
               {"lock": before[0], "stmt": before[1]})
    # Had: the deletion steps may start again once this transaction ends (want_turn).
    settings_store.remove(db, TURN_WANTED)


def accounts_gone(db, person_ids) -> set:
    """Which of ``person_ids`` have no account now. A step that names people asks it again once it has the turn:
    an account's deletion holds the turn from its checks to its commit, so one deleted while the step waited for
    the turn is gone by then, and the step is refused rather than writing a case that names it."""
    from app.core.models import User
    ids = {uuid.UUID(str(p)) for p in person_ids if p is not None}
    if not ids:
        return set()
    there = {uuid.UUID(str(row[0])) for row in db.query(User.id).filter(User.id.in_(sorted(ids, key=str)))}
    return ids - there


# A step that gave up waiting for the turn (TurnBusy) says so (want_turn): until it has had the turn, or for
# TURN_WANTED_MINUTES at most, no deletion step starts (compliance_retention.holds_back), so the step asked again
# waits only for the one that held the turn when it gave up.
TURN_WANTED = "hold_turn_wanted"
TURN_WANTED_MINUTES = 10


def want_turn() -> None:
    """Say, in a transaction of its own, that a step that makes a hold stand or opens a case gave up waiting for the
    turn (see TURN_WANTED). Nothing outside PostgreSQL. Never raises."""
    from app.core import settings_store
    from app.core.database import SessionLocal
    db = None
    try:
        db = SessionLocal()
        bind = db.get_bind()
        if bind is None or bind.dialect.name != "postgresql":
            return
        until = {"until": (utcnow() + timedelta(minutes=TURN_WANTED_MINUTES)).isoformat()}
        settings_store.write(db, TURN_WANTED, until)
        db.commit()
    except Exception:  # noqa: BLE001 -- the step asked again still waits its turn, only behind more deletion steps
        if db is not None:
            db.rollback()
    finally:
        if db is not None:
            db.close()


def turn_wanted(db) -> bool:
    """Whether a step that makes a hold stand or opens a case gave up waiting for the turn less than
    TURN_WANTED_MINUTES ago and has not had it since. Nothing outside PostgreSQL."""
    from sqlalchemy import text as sql
    bind = db.get_bind()
    if bind is None or bind.dialect.name != "postgresql":
        return False
    value = db.execute(sql("SELECT value FROM system_settings WHERE key = :k"), {"k": TURN_WANTED}).scalar()
    try:
        until = datetime.fromisoformat((value or {})["until"])
    except (KeyError, TypeError, ValueError):
        return False
    return until > utcnow()


# --------------------------------------------------------------------------- the SFTP guard

def sftp_guard(db) -> None:
    """Refuse a step that makes a hold stand while an SFTP server of another version may run: an SFTP
    server older than the triggers' release deletes a held file's blob even though the trigger keeps its row."""
    from app.core.sftp_versions import sftp_same_version
    check = sftp_same_version(db)
    if not check.ok:
        raise HoldRefused(SFTP_VERSION, detail=check.explain())


SFTP_WARNING_TITLE = "An SFTP server of another version may be running"


def sftp_while_held(db, now: Optional[datetime] = None):
    """sftp_guard's question again, at every pass of the pruner's legal_holds job while a hold stands or what one
    kept waits for its purge (legal_hold_marker.holds_or_kept): the SFTP container can be replaced after a hold was
    placed, and one older than the triggers' release deletes a held file's bytes (the trigger keeps its row). When
    one may run, the log says so at each pass and every active administrator is told, once a day while the answer
    stays the same. Returns the answer, or None when nothing is held or kept.

    ``now`` (the pass's time) dates the notice only. The SFTP processes are looked for on the clock as it is when
    they are: the pass's time was taken before the runner's turn, the settings' refresh and the jobs before this one
    (sealing among them), and a window measured back from it took in a row its process stopped refreshing that long
    ago, which then hid the warning for a pass."""
    from app.core import legal_hold_marker
    from app.core.sftp_versions import sftp_same_version
    now = now or utcnow()
    if not legal_hold_marker.holds_or_kept(db):
        return None
    check = sftp_same_version(db)
    if check.ok:
        return check
    print(f"Warning: an SFTP server of another version may run while legal holds keep files: {check.explain()}")
    body = (check.explain() + " Legal holds keep files: an SFTP server older than this release deletes the bytes of "
            "a file a hold keeps when someone deletes it over SFTP. Update the SFTP container to this version.")
    _tell_administrators(SFTP_WARNING_TITLE, body,
                         f"sftp-version-{check.reason}-{'-'.join(check.versions)[:100]}-{now.date().isoformat()}")
    return check


def _tell_administrators(title: str, body: str, dedup: str) -> None:
    """Every active administrator, in the app, once for ``dedup``. Never raises."""
    try:
        from app.api import api_server as api
        from app.core.database import get_db_context
        from app.core.models import RoleEnum, User
        with get_db_context() as session:
            admins = [str(a[0]) for a in session.query(User.id).filter(User.role == RoleEnum.ADMIN,
                                                                         User.is_active.is_(True)).all()]
        api._notify_users(admins, NOTICE_TYPE, title=title, body=body, target=TARGET, dedup_prefix=dedup)
    except Exception as exc:  # noqa: BLE001 -- the log line stands
        print(f"Warning: the administrators were not told ({type(exc).__name__})")


# --------------------------------------------------------------------------- recording and telling

def _audit(db, action: str, case, *, actor=None, actor_name: Optional[str] = None, vault_id=None,
           status: str = "success", details: Optional[dict] = None):
    """The step's audit row, in the caller's transaction, under the case (audit_logs.case_id)."""
    from app.services.audit_logger import AuditLogger
    with acting_for(case.id):
        db.add(AuditLogger(db).build_row(
            action=action, status=status, user=actor, username=None if actor is not None else actor_name,
            resource_type="vault" if vault_id is not None else "case",
            resource_id=str(vault_id) if vault_id is not None else str(case.id),
            details={"case_number": case.number, **({"vault_id": str(vault_id)} if vault_id is not None else {}),
                     **(details or {})}))


# --------------------------------------------------------------------------- rooms a hold keeps

def _template(db, case_id):
    """The case's first hold that stands: a vault held through a room is held as it is (who placed and confirmed it,
    and by when it must be confirmed), so that each step on the case's holds acts on it too."""
    from app.core.models import LegalHoldVault
    return (db.query(LegalHoldVault).filter(LegalHoldVault.case_id == case_id, LegalHoldVault.released_at.is_(None),
                                            LegalHoldVault.lapsed_at.is_(None))
            .order_by(LegalHoldVault.placed_at, LegalHoldVault.vault_id).first())


def _hold_through_room(db, case, vault_ids, room_id, now) -> list:
    """Hold each of ``vault_ids`` (a tied room's vaults) for ``case`` as its standing holds are held. Returns the
    vaults held now (those already held are left as they are). The vaults' rows are locked first, in id order, as
    every placing locks them (_lock_vaults): a file deletion already running in one ends first, and one that comes
    later sees the hold. A vault deleted meanwhile is left out."""
    from app.core.models import LegalHoldVault
    like = _template(db, case.id)
    if like is None:
        return []
    vault_ids = [row.id for row in _lock_vaults(db, vault_ids, missing_ok=True)]
    added = []
    for vault_id in vault_ids:
        if db.get(LegalHoldVault, (case.id, vault_id)) is not None:
            continue
        db.add(LegalHoldVault(case_id=case.id, vault_id=vault_id, placed_by=like.placed_by,
                              placed_by_username=like.placed_by_username, placed_at=now,
                              confirm_by_deadline=like.confirm_by_deadline, confirmed_by=like.confirmed_by,
                              confirmed_by_username=like.confirmed_by_username, confirmed_at=like.confirmed_at))
        _audit(db, "hold_placed", case, actor_name=like.placed_by_username, vault_id=vault_id,
               details={"through_room": str(room_id)})
        added.append(vault_id)
    if added:
        clear_kept_dates(db, added)
        db.flush()
    return added


def tie_room(db, case, room_id, user_id=None, *, now: Optional[datetime] = None) -> None:
    """Tie the secure room ``room_id`` to ``case``, whose hold keeps it: as a room the case names (``user_id`` None),
    or as one someone it is about is in (``user_id``). The tie lasts while the case does (compliance_case_rooms),
    and the room's vaults are held with the case's, those made later too (hold_new_room_vault): preservation first, a
    file deleted from one is kept as from any held vault. In the caller's transaction, under the turn of holds."""
    from app.core.models import ComplianceCaseRoom, Vault
    now = now or utcnow()
    rid = uuid.UUID(str(room_id))
    uid = uuid.UUID(str(user_id)) if user_id is not None else None
    q = db.query(ComplianceCaseRoom).filter(ComplianceCaseRoom.case_id == case.id, ComplianceCaseRoom.room_id == rid)
    q = q.filter(ComplianceCaseRoom.user_id.is_(None) if uid is None else ComplianceCaseRoom.user_id == uid)
    row = q.first()
    if row is None:
        db.add(ComplianceCaseRoom(case_id=case.id, room_id=rid, user_id=uid, tied_at=now))
    elif row.left_at is not None:
        row.left_at = None                          # back in the room: the tie is as while they were in it
    _hold_through_room(db, case, [v for (v,) in db.query(Vault.id).filter(Vault.room_id == rid)], rid, now)


def tie_rooms_of(db, case, *, now: Optional[datetime] = None) -> None:
    """At the placement of ``case``'s hold: tie each room it names, and each room someone it is about is in now, by all
    their vaults or by their chats (case_rules.KEEPS_THEIR_ROOMS, as hold_refusals.rooms_of_keeping asks)."""
    from app.core import case_rules
    from app.core.models import ComplianceCaseScope, RoomMember
    kinds = dict(db.query(ComplianceCaseScope.target_id, ComplianceCaseScope.kind).filter(
        ComplianceCaseScope.case_id == case.id,
        ComplianceCaseScope.kind.in_((case_rules.ROOM,) + case_rules.KEEPS_THEIR_ROOMS)))
    for target, kind in sorted(kinds.items(), key=lambda kv: str(kv[0])):
        if kind == case_rules.ROOM:
            tie_room(db, case, target, now=now)
        else:
            for (room_id,) in db.query(RoomMember.room_id).filter(RoomMember.user_id == target).order_by(
                    RoomMember.room_id):
                tie_room(db, case, room_id, target, now=now)


def _hold_rooms_again(db, case, now) -> None:
    """Once ``case``'s released hold stands again (undo_release): what its rooms gained while no hold stood is held
    too, as it would have been. A room someone the case is about joined meanwhile is tied now (rooms._tie_if_held
    ties only for a hold that stands), and the vaults made meanwhile in each room the case is tied to are held
    (hold_new_room_vault found no hold to follow)."""
    from app.core.models import ComplianceCaseRoom, Vault
    tie_rooms_of(db, case, now=now)
    for (room_id,) in (db.query(ComplianceCaseRoom.room_id).filter(ComplianceCaseRoom.case_id == case.id)
                       .distinct().order_by(ComplianceCaseRoom.room_id)):
        _hold_through_room(db, case, [v for (v,) in db.query(Vault.id).filter(Vault.room_id == room_id)], room_id,
                           now)


def hold_new_room_vault(db, room_id, vault_id, *, now: Optional[datetime] = None) -> None:
    """A vault made in a room tied to a case whose hold stands is held for it as the room's other vaults are. Takes the
    turn of holds and deletions shared first (Postgres): no hold is released between the question and the row."""
    from app.core import hold_refusals
    from app.core.models import ComplianceCase, ComplianceCaseRoom
    if hold_refusals._dialect(db) == "postgresql":
        take_turn(db, shared=True)
    now = now or utcnow()
    for (case_id,) in db.query(ComplianceCaseRoom.case_id).filter(
            ComplianceCaseRoom.room_id == uuid.UUID(str(room_id))).distinct().order_by(ComplianceCaseRoom.case_id):
        case = db.get(ComplianceCase, case_id)
        if case is not None:
            _hold_through_room(db, case, [vault_id], room_id, now)


def record_refusal(db, action: str, case, *, actor, reason: str) -> None:
    """Record a refused step on its own (its work is rolled back first). Never raises."""
    from app.services.audit_logger import AuditLogger
    try:
        db.rollback()
        with acting_for(case.id if case is not None else None):
            db.add(AuditLogger(db).build_row(
                action=action, status="failure", user=actor if getattr(actor, "id", None) is not None else None,
                username=None if getattr(actor, "id", None) is not None else HOST_OPERATOR,
                resource_type="case", resource_id=str(case.id) if case is not None else None,
                details={"reason": reason, **({"case_number": case.number} if case is not None else {})}))
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()


# What is told after a commit goes through the one after-commit dispatcher (app/core/after_commit.py): a listener
# this module added on its first import broke the commit whenever that import happened inside another commit.
_NOTICES = "legal_hold_notices"


def _owner_notices(db, case, vault_owner_pairs, kind: str, now: datetime, **details) -> None:
    """Tell the owners of the vaults in ``vault_owner_pairs`` of ``kind``, in the caller's transaction, in the app
    and through the email outbox (app/core/owner_notices.py): the notices exist exactly when the step does, and
    a failure to write them fails the step."""
    from app.core import owner_notices
    from app.core.case_eligibility import owners_of
    by_owner = {}
    for vault_id, owner_id in vault_owner_pairs:
        for owner in owners_of(db, vault_id, owner_id):
            by_owner.setdefault(str(owner), {})[str(vault_id)] = owner_id is None
    from app.core import case_chats, case_events
    counts = case_chats.with_chats(db, case, {
        owner: {"vaults": len(vaults), **({"rooms": sum(vaults.values())} if any(vaults.values()) else {})}
        for owner, vaults in by_owner.items()}, whose=case_chats.ever(db, case))
    # Whose calendar it covers, or did: the hold keeps what is changed or deleted in it as in the chats.
    counts = case_events.with_calendars(db, case, counts, whose=case_events.ever(db, case))
    owner_notices.tell_owners(db, case, kind, counts, now=now, details=details)


def queue(db, notice: dict) -> None:
    """Tell the administrators (and the case's auditor) once the caller's transaction commits; nothing when it
    rolls back."""
    after_commit.later(db, _NOTICES, notice)


def _deliver_notices(notices) -> None:
    try:
        deliver(notices)
    except Exception as exc:  # noqa: BLE001 -- a notice never undoes the step
        print(f"Warning: a legal hold notice was not sent ({type(exc).__name__})")


def deliver(notices: Iterable[dict]) -> None:
    """Every active administrator the case does not concern, and the case's auditor, in the app, after the commit.
    Never a vault, file or folder name, the justification or a person named."""
    from app.api import api_server as api
    from app.core.database import get_db_context
    from app.core.models import RoleEnum, User
    with get_db_context() as db:
        admins = [str(a[0]) for a in db.query(User.id).filter(User.role == RoleEnum.ADMIN,
                                                                User.is_active.is_(True)).all()]
    for notice in notices:
        # An administrator the case concerns learns of it only as its owners do (their own notices).
        left_out = set(notice.get("concerned") or ())
        people = [a for a in admins if a not in left_out] + (
            [str(notice["auditor_id"])] if notice.get("auditor_id") else [])
        api._notify_users(people, NOTICE_TYPE, title=notice["title"], body=notice["body"], target=TARGET)


def _tell(db, case, title: str, body: str) -> None:
    db.flush()  # the case's people as the step left them (the session does not flush on its own)
    queue(db, {"title": title, "body": body, "auditor_id": str(case.auditor_id),
               "concerned": sorted(concerned(db, case))})


after_commit.handler(_NOTICES, _deliver_notices)


# --------------------------------------------------------------------------- placing

def _clean(value: Optional[str]) -> str:
    return (value or "").strip()


def check_case_text(purpose, legal_basis, lia_reference, justification, owner_note) -> None:
    """Refuse (422) text the case rules do not accept, with the first reason (case_rules.text_problems)."""
    problems = case_rules.text_problems(purpose=purpose, legal_basis=legal_basis, lia_reference=lia_reference,
                                        justification=justification, owner_note=owner_note)
    if problems:
        raise HoldRefused(problems[0], code=422)


def may_place(db, person) -> Optional[str]:
    """Why ``person`` may not place a hold at all, or None: a live auditor or an active administrator. A temporary
    administrator of the administration on demand may not (TEMPORARY): the hold would stand past its run."""
    from app.core import auditor_rights
    from app.core import credential_changes as cc
    if not access_enabled():
        return ACCESS_OFF
    if run_admins.is_one(person):
        return TEMPORARY
    if acts_as_admin(person) and cc.can_approve(person):
        return None
    return None if auditor_rights.auditor_live(db, person).live else NOT_ALLOWED


def placing_refused(why: str) -> HoldRefused:
    """The refusal of a placing for ``why`` (may_place): 403 when the person may not place one, else 409."""
    return HoldRefused(why, code=403 if why in (NOT_ALLOWED, TEMPORARY) else 409)


def _lock_vaults(db, vault_ids: List[uuid.UUID], *, missing_ok: bool = False) -> list:
    """Each vault's (id, owner, type), its row locked FOR UPDATE, in id order: the lock waits for a deletion
    holding the row (every deleting path takes it FOR NO KEY UPDATE), so a hold covers every deletion that
    commits after it. A vault that is not there (gone, or deleted by the transaction the lock waited for) refuses
    the step, or with ``missing_ok`` is left out."""
    from app.core.models import Vault
    rows = []
    for vid in sorted(vault_ids, key=str):
        row = (db.query(Vault.id, Vault.owner_id, Vault.type).filter(Vault.id == vid)
               .with_for_update().first())
        if row is None:
            if missing_ok:
                continue
            raise HoldRefused(NO_SUCH_VAULT, code=404)
        rows.append(row)
    return rows


def _check_block(db, placer, vault_ids, now: datetime, beside: Iterable = ()) -> None:
    """Refuse a placing by whoever placed a hold on one of ``vault_ids``, or covering one of ``beside`` (somebody's
    chats or calendar), that ended unconfirmed (it lapsed, or it was released before anyone confirmed it) less than
    PLACE_BLOCK_DAYS ago. Releasing one's own unconfirmed hold and placing another would otherwise keep deleted data
    for good with no second person ever agreeing."""
    from sqlalchemy import and_, or_
    from app.core.models import ComplianceCaseScope, LegalHoldVault
    since = now - timedelta(days=PLACE_BLOCK_DAYS)
    same = [and_(ComplianceCaseScope.kind == c.kind, ComplianceCaseScope.target_id == c.target_id) for c in beside]
    covering = [LegalHoldVault.vault_id.in_(vault_ids)]
    if same:
        covering.append(LegalHoldVault.case_id.in_(db.query(ComplianceCaseScope.case_id).filter(or_(*same))))
    blocked = (db.query(LegalHoldVault.vault_id)
               .filter(or_(*covering), LegalHoldVault.placed_by == placer.id,
                       LegalHoldVault.confirmed_at.is_(None), LegalHoldVault.released_at.isnot(None),
                       LegalHoldVault.released_at > since).first())
    if blocked is not None:
        raise HoldRefused(PLACE_BLOCKED)


def _check_unconfirmed(db, placer, now: datetime) -> None:
    """Refuse a placing by whoever has MAX_UNCONFIRMED_CASES hold-only cases waiting for a second person's
    confirmation already (a hold of theirs standing unconfirmed, before its confirm deadline). Placing one needs
    nobody else, and each keeps what is deleted from its vaults until it is confirmed or lapses. Counted in the
    exclusive turn of holds and deletions, so two placings by one person at once count each other."""
    from sqlalchemy import func, or_
    from app.core.models import LegalHoldVault
    waiting = (db.query(func.count(func.distinct(LegalHoldVault.case_id)))
               .filter(LegalHoldVault.placed_by == placer.id, LegalHoldVault.confirmed_at.is_(None),
                       LegalHoldVault.released_at.is_(None), LegalHoldVault.lapsed_at.is_(None),
                       or_(LegalHoldVault.confirm_by_deadline.is_(None), LegalHoldVault.confirm_by_deadline > now))
               .scalar())
    if int(waiting or 0) >= MAX_UNCONFIRMED_CASES:
        raise HoldRefused(TOO_MANY_UNCONFIRMED)


def _lock_beside(db, case, *, chats: bool, events: bool, records: bool = False) -> None:
    """What the hold of ``case`` will keep of the calendars (``events``) and of the ``chats``, the calendars first
    (case_events.lock)."""
    from app.core import case_chats, case_events, case_rules, cases
    for wanted, module, busy in ((events, case_events, case_rules.EVENTS_BUSY),
                                 (chats, case_chats, case_rules.CHATS_BUSY)):
        if wanted:
            try:
                module.lock(db, case, records=records)
            except module.Busy:
                raise HoldRefused(busy, detail=cases.text(busy))


def place_hold_only(db, placer, vault_ids: Iterable, *, purpose: str, legal_basis: str, justification: str,
                    owner_note: str, chats: Iterable = (), calendars: Iterable = (),
                    lia_reference: Optional[str] = None, now: Optional[datetime] = None):
    """Open a hold-only case holding ``vault_ids`` at once, and with them ``chats`` and ``calendars`` (the items of a
    case's scope: a person's chats, a secure room's channels; a person's calendar), placed by ``placer``, in the
    caller's transaction (the caller commits). Raises HoldRefused."""
    from app.core import auditor_rights, case_chats, case_events, case_numbers, cases, credential_changes
    from app.core.case_eligibility import owners_of
    from app.core.models import (ComplianceCase, ComplianceCasePerson, ComplianceCaseScope, ComplianceCaseVault,
                                 LegalHoldVault)
    from app.core.security import seal_case_field
    now = now or utcnow()
    why = may_place(db, placer)
    if why is not None:
        raise placing_refused(why)
    check_case_text(purpose, legal_basis, lia_reference, justification, owner_note)
    ids = []
    for value in vault_ids or ():
        try:
            vid = uuid.UUID(str(value))
        except (TypeError, ValueError):
            raise HoldRefused(NO_SUCH_VAULT, code=404)
        if vid not in ids:
            ids.append(vid)
    if not ids:
        raise HoldRefused(NO_VAULTS, code=422)
    if len(ids) > int(cs.current(cs.MAX_CASE_VAULTS)):
        raise HoldRefused(TOO_MANY_VAULTS, code=422)
    take_turn(db, shared=False)
    try:
        chats = case_rules.parse_scope(chats) if chats else []
        calendars = case_rules.parse_scope(calendars) if calendars else []
        if any(c.kind not in case_rules.CHAT_KINDS for c in chats) or any(
                c.kind != case_rules.PERSON_EVENTS for c in calendars):
            raise case_rules.CaseRuleRefused(case_rules.BAD_SCOPE_KIND)
        beside = chats + calendars
        whose = cases.resolve(db, beside)
    except case_rules.CaseRuleRefused as refused:
        raise HoldRefused(refused.reason, code=422 if refused.reason == case_rules.BAD_SCOPE_KIND else 404,
                          detail=cases.text(refused.reason))
    # The placer is the case's auditor: their account, deleted while the step waited for the turn, is refused here
    # rather than met by the database as an error (accounts_gone).
    if accounts_gone(db, [placer.id]):
        raise HoldRefused(NOT_ALLOWED, code=403)
    vaults = _lock_vaults(db, ids)
    owners = {str(person) for v in vaults for person in owners_of(db, v.id, v.owner_id)}
    people = {str(person): why for person, why in case_rules.persons_concerned(whose, ()).items()}
    people = {**{owner: "owner" for owner in owners}, **people}
    if str(placer.id) in people:
        raise HoldRefused(PLACER_CONCERNED, code=403)
    sftp_guard(db)
    _check_block(db, placer, ids, now, beside)
    _check_unconfirmed(db, placer, now)

    standing_grant = auditor_rights.auditor_live(db, placer)
    case = ComplianceCase(id=uuid.uuid4(), status="hold_only", purpose=purpose, legal_basis=legal_basis,
                          lia_reference=_clean(lia_reference)[:255] or None, auditor_id=placer.id,
                          auditor_username=placer.username, justification_enc="", owner_note_enc="",
                          grant_id=standing_grant.grant.id if standing_grant.live else None,
                          asked_as=credential_changes.kept_askers(db, placer.id, now),
                          requested_at=now, hold_requested=True, access_days=0,
                          settings_at_approval=cs.snapshot(), created_at=now, updated_at=now)
    case.justification_enc = seal_case_field(case.id, _clean(justification)[:TEXT_MAX], "justification")
    case.owner_note_enc = seal_case_field(case.id, _clean(owner_note)[:TEXT_MAX], "owner_note")
    # The number now: a hold-only case is in force from its start, and the owner's notice cites it.
    case.number = case_numbers.allocate(db, now)
    db.add(case)
    db.flush()
    deadline = now + timedelta(days=_days(cs.HOLD_CONFIRM_DAYS, case))
    for v in vaults:
        db.add(ComplianceCaseScope(case_id=case.id, kind="vault", target_id=v.id))
        db.add(ComplianceCaseVault(case_id=case.id, vault_id=v.id, vault_type_at_approval=v.type or "standard",
                                   owner_id_at_approval=v.owner_id, notice_written_at=now))
        db.add(LegalHoldVault(case_id=case.id, vault_id=v.id, placed_by=placer.id,
                              placed_by_username=placer.username, placed_at=now, confirm_by_deadline=deadline))
        _audit(db, "hold_placed", case, actor=placer, vault_id=v.id,
               details={"confirm_by": _iso(deadline), "hold_only": True})
    clear_kept_dates(db, [v.id for v in vaults])
    for c in beside:
        db.add(ComplianceCaseScope(case_id=case.id, kind=c.kind, target_id=c.target_id))
    for person, why in people.items():
        db.add(ComplianceCasePerson(case_id=case.id, user_id=uuid.UUID(person), why=why))
    db.flush()
    tie_rooms_of(db, case, now=now)               # the rooms the people whose chats it holds are in: kept
    if beside:
        case.notice_written_at = now
        _lock_beside(db, case, chats=bool(chats), events=bool(calendars))
        covered = {**({"chats": case_chats.cover(db, case)} if chats else {}),
                   **({case_events.WORD: case_events.cover(db, case)} if calendars else {})}
        _audit(db, "hold_placed", case, actor=placer, details={**covered, "hold_only": True,
                                                               "confirm_by": _iso(deadline)})
    _owner_notices(db, case, [(v.id, v.owner_id) for v in vaults], "hold_placed", now)
    _tell(db, case, "Legal hold placed",
          f"{placer.username} placed a legal hold under case {case.number} on "
          f"{cases._covers_words(len(vaults), chats, calendars)}. Another administrator must confirm it by "
          f"{deadline:%Y-%m-%d}, or it lapses.")
    _sync_marker(db)
    return case


# --------------------------------------------------------------------------- confirming

def confirmable(db, case, now: Optional[datetime] = None) -> list:
    """``case``'s holds that stand unconfirmed and may still be confirmed: before their confirm deadline (past it a
    hold lapses, whether or not the periodic job has run yet)."""
    now = now or utcnow()
    return [h for h in standing(db, case.id) if h.confirmed_at is None and now < confirm_deadline(h, case)]


def confirm_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` may not confirm ``case``'s holds, or None."""
    now = now or utcnow()
    unconfirmed = [h for h in standing(db, case.id) if h.confirmed_at is None]
    if not unconfirmed:
        return NOTHING_TO_CONFIRM
    if not confirmable(db, case, now):
        return CONFIRM_TOO_LATE
    if any(str(h.placed_by) == str(person.id) for h in standing(db, case.id)):
        return PLACER
    return decider_refusal(db, case, person, now)


def independent_confirmers(db, case, now: Optional[datetime] = None) -> list:
    """The administrators who could confirm ``case``'s holds now: able to act, independent of whoever placed them,
    and with an authenticator set up (the confirmation asks for its code). None of them: the server's operator
    confirms on the host."""
    from app.core.auditor_rights import active_totp
    from app.core.models import RoleEnum, User
    now = now or utcnow()
    admins = db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
    return [a for a in admins if active_totp(db, a.id) is not None and confirm_refusal(db, case, a, now) is None]


def confirm(db, case, *, by=None, now: Optional[datetime] = None) -> int:
    """Confirm every hold of ``case`` that stands unconfirmed and may still be confirmed, as ``by`` (None: the
    server's operator on the host), in the caller's transaction. Returns how many.

    From its confirmation a hold holds back every erase and other deletion of records
    (compliance_retention.holds_back), so this takes the turn of holds and deletions first, as a placing does: one
    that checked before it ends first, and one that checks after it sees it. Raises TurnBusy when a deletion step
    keeps the turn too long."""
    now = now or utcnow()
    take_turn(db, shared=False)
    # The confirmer's account, deleted while the step waited for the turn, is refused here as one who may not act
    # (decider_refusal's words), rather than met by the database as an error: confirmed_by and the audit row name it
    # (accounts_gone).
    if by is not None and accounts_gone(db, [by.id]):
        raise HoldRefused("not_able", code=403)
    name = by.username if by is not None else HOST_OPERATOR
    count = 0
    confirmed = []
    for hold in confirmable(db, case, now):
        hold.confirmed_at, hold.confirmed_by_username = now, name
        hold.confirmed_by = by.id if by is not None else None
        _audit(db, "hold_confirmed", case, actor=by, actor_name=name, vault_id=hold.vault_id)
        confirmed.append(hold)
        count += 1
    if count:
        _owner_notices(db, case, _owners(db, case, confirmed), "hold_confirmed", now, by=name)
        _tell(db, case, "Legal hold confirmed",
              f"{name} confirmed the legal hold of case {case.number}. It stands until it is released.")
    return count


# --------------------------------------------------------------------------- reviewing

def review_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` may not say that ``case``'s hold is still needed, or None. It only keeps, so any administrator may
    whose password is their own, whoever placed the hold among them (case_eligibility.stopper_refusal); an auditor who
    is none, as for a release (starter_refusal)."""
    if not standing(db, case.id):
        return NOTHING_TO_REVIEW
    if is_case_auditor(case, person) and not acts_as_admin(person):
        return starter_refusal(db, case, person, now)
    from app.core import case_eligibility
    return case_eligibility.stopper_refusal(db, case, person)


def review(db, case, *, by, now: Optional[datetime] = None) -> int:
    """Record that the hold is still needed (``hold_reviewed``). Returns how many holds."""
    now = now or utcnow()
    holds = standing(db, case.id)
    for hold in holds:
        hold.last_reviewed_at = now
        hold.review_prompted_at = None
        _audit(db, "hold_reviewed", case, actor=by, vault_id=hold.vault_id)
    return len(holds)


def review_base(hold) -> datetime:
    return hold.last_reviewed_at or hold.confirmed_at or hold.placed_at


def prompt_reviews(db, now: Optional[datetime] = None) -> int:
    """Ask the case's auditor and the administrators about each hold whose review is due, once per period.
    Releases nothing."""
    from app.core.models import ComplianceCase, LegalHoldVault
    now = now or utcnow()
    asked = 0
    by_case = {}
    for hold in db.query(LegalHoldVault).filter(LegalHoldVault.released_at.is_(None)).all():
        case = by_case.get(hold.case_id) or db.get(ComplianceCase, hold.case_id)
        by_case[hold.case_id] = case
        due = review_base(hold) + timedelta(days=_days(cs.HOLD_REVIEW_DAYS, case))
        if now < due or (hold.review_prompted_at is not None and hold.review_prompted_at >= due):
            continue
        hold.review_prompted_at = now
        asked += 1
    for case_id, case in by_case.items():
        if any(h.review_prompted_at == now for h in standing(db, case_id)):
            _tell(db, case, "Legal hold review",
                  f"The legal hold of case {case.number} has stood {_days(cs.HOLD_REVIEW_DAYS, case)} days since "
                  "it was last reviewed. Say whether it is still needed; nothing is released by the clock.")
    return asked


# --------------------------------------------------------------------------- releasing and undoing

def release_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why ``person`` may not release ``case``'s holds, or None: the case's starter while they stand as they did
    (starter_refusal), or an independent administrator (decider_refusal)."""
    if not standing(db, case.id):
        return NOTHING_TO_RELEASE
    if is_case_auditor(case, person):
        return starter_refusal(db, case, person, now)
    return decider_refusal(db, case, person, now)


def _close_hold_only(db, case, *, by, by_name: str, reason: Optional[str], now: datetime) -> None:
    from app.core.security import seal_case_field
    if case.status != "hold_only" or standing(db, case.id):
        return
    case.status = "closed"
    case.closed_at, case.closed_by, case.closed_by_username = now, getattr(by, "id", None), by_name
    case.close_reason_enc = seal_case_field(case.id, reason, "close_reason") if reason else None
    case.records_kept_until = now + timedelta(days=_days(cs.RECORD_MIN_DAYS, case))
    case.version = (case.version or 1) + 1
    case.updated_at = now
    _audit(db, "case_closed", case, actor=by, actor_name=by_name, details={"by_release": True})


def _set_kept_purge(db, vault_ids, when: Optional[datetime]) -> None:
    """Show on the kept rows of vaults no hold stands on when they will be purged (or None: not, after an undo)."""
    from app.core.models import HeldFile, HeldFolder
    for vid in vault_ids:
        for model in (HeldFile, HeldFolder):
            db.query(model).filter(model.vault_id == vid).update({model.purge_after: when},
                                                                 synchronize_session=False)


def clear_kept_dates(db, vault_ids) -> int:
    """Take the purge time off the kept files and folders of ``vault_ids``, vaults a hold now stands on: what an
    earlier release dated is kept again until that hold ends, as after an undo, and the next release or lapse dates
    it again. A kept row's date is what a case reads by (case_access), so a row the purge leaves must not carry a
    passed one. Placing a hold and approving a case with a hold run this, and so does the start
    (clear_kept_dates_under_standing_holds). It only ever removes a date and never deletes anything. The kept old
    names carry no date. Returns how many rows lost one."""
    from app.core.models import HeldFile, HeldFolder
    ids = list(vault_ids)
    if not ids:
        return 0
    return sum(db.query(model).filter(model.vault_id.in_(ids), model.purge_after.isnot(None))
               .update({model.purge_after: None}, synchronize_session=False)
               for model in (HeldFile, HeldFolder))


def clear_kept_dates_under_standing_holds(db) -> int:
    """At each start, in its turn and one transaction: the rule of clear_kept_dates over every vault a hold stands
    on. A release before 0.40.0 left its dates on what it had kept when a later hold was placed on the vault; the
    purge left those rows, but a case of the later hold could not open them once the date passed. This takes the
    holds' turn, as placing a hold does, so no release dates a row between the read of the holds and the clearing.
    It only ever removes a date and never deletes anything; a second run changes nothing. Going back is sound: an
    earlier release also treats a kept row with no date as kept while a hold stands (its purge decides by the
    vault's holds, its cases read a row with no date). Returns how many rows lost a date."""
    take_turn(db, shared=False)
    return clear_kept_dates(db, held_vault_ids(db))


def release(db, case, *, by=None, reason: str, now: Optional[datetime] = None, tell_owners: bool = True) -> int:
    """Release every hold of ``case`` that stands, as ``by`` (None: the server's operator), with ``reason``, in
    the caller's transaction. What they kept is purged COMPLIANCE_HOLD_PURGE_DELAY_DAYS later, unless the release
    is undone first. The owners are told, unless the caller tells them itself (``tell_owners`` False: closing a
    case says so in its own notice). Returns how many holds."""
    from app.core.security import seal_case_field
    now = now or utcnow()
    name = by.username if by is not None else HOST_OPERATOR
    purge_at = now + timedelta(days=_days(cs.HOLD_PURGE_DELAY_DAYS, case))
    holds = standing(db, case.id)
    for hold in holds:
        hold.released_at, hold.released_by, hold.released_by_username = now, getattr(by, "id", None), name
        hold.release_reason_enc = seal_case_field(case.id, reason, "release_reason", item_id=hold.vault_id)
        hold.purge_after = purge_at
        _audit(db, "hold_released", case, actor=by, actor_name=name, vault_id=hold.vault_id,
               details={"purge_after": _iso(purge_at)})
    db.flush()
    still_held = held_vault_ids(db)
    _set_kept_purge(db, [h.vault_id for h in holds if h.vault_id not in still_held], purge_at)
    _close_hold_only(db, case, by=by, by_name=name, reason=reason, now=now)
    if holds:
        if tell_owners:
            _owner_notices(db, case, _owners(db, case, holds), "hold_released", now, purge_after=purge_at)
        _tell(db, case, "Legal hold released",
              f"{name} released the legal hold of case {case.number}. What it kept is purged after "
              f"{purge_at:%Y-%m-%d}, unless an administrator undoes the release first.")
    _sync_marker(db)
    return len(holds)


def _owners(db, case, holds) -> list:
    """The vaults of ``holds`` that the case covers, each with its owner at approval (None: a secure room's vault,
    whose admins answer for it). A vault held only through a room the case is tied to (tie_room) is left out: each step
    on such a hold is told to the administrators and the case's auditor alone, never to the room's admins or members,
    so nothing tells the people in a room that someone among them is being investigated, or names the case."""
    from app.core.models import ComplianceCaseVault
    owners = dict(db.query(ComplianceCaseVault.vault_id, ComplianceCaseVault.owner_id_at_approval)
                  .filter(ComplianceCaseVault.case_id == case.id).all())
    return [(h.vault_id, owners[h.vault_id]) for h in holds if h.vault_id in owners]


def last_release(db, case_id) -> list:
    """The holds of the case's last release (not a lapse), when they still wait for their purge."""
    from app.core.models import LegalHoldVault
    rows = (db.query(LegalHoldVault).filter(LegalHoldVault.case_id == case_id,
                                            LegalHoldVault.released_at.isnot(None),
                                            LegalHoldVault.lapsed_at.is_(None)).all())
    if not rows:
        return []
    last = max(r.released_at for r in rows)
    return [r for r in rows if r.released_at == last]


def undo_refusal(db, case, person, now: Optional[datetime] = None) -> Optional[str]:
    """Why the administrator ``person`` may not undo the last release of ``case``'s holds, or None."""
    from app.core import case_eligibility
    now = now or utcnow()
    holds = last_release(db, case.id)
    if not holds or standing(db, case.id):
        return NOTHING_TO_UNDO
    if any(h.purge_after is None or h.purge_after <= now for h in holds):
        return UNDO_TOO_LATE
    # It only keeps: whoever changed a colleague's sign-in details and released the hold alone would otherwise keep
    # them from undoing it until after the purge, as would the one who made them an administrator.
    return case_eligibility.stopper_refusal(db, case, person)


def undo_release(db, case, *, by, now: Optional[datetime] = None) -> int:
    """Restore the holds of the case's last release, with their confirmation, in the caller's transaction (the
    caller has checked undo_refusal and the SFTP guard). A hold-only case the release closed opens again.

    The vaults' rows are locked FOR UPDATE first, as a placing locks them, then the rows of the calendar events and of
    the conversations the case covers now or recorded before (one a person it follows has left since too), then the
    case's own records of what it covers (compliance_case_events and compliance_case_chats, which stand for an event or
    a conversation deleted since: it has no row), a case narrowed to its vaults alone included (its records stay, and
    keep holding), and the purge time is read again once they are: the purge leaves a vault, a conversation or a record
    so locked for its next pass, and a purge that took one first has finished with it by then, so its time has come and
    the undo is refused (UNDO_TOO_LATE). A hold is never restored over kept rows, kept messages or files its
    conversations point at, that a purge has already taken."""
    from app.core import case_chats, case_events
    now = now or utcnow()
    take_turn(db, shared=False)
    # Whoever undoes it, their account deleted while the step waited for the turn, is refused here as one who may not
    # act, as at a confirmation: the audit row names them.
    if accounts_gone(db, [by.id]):
        raise HoldRefused("not_able", code=403)
    holds = last_release(db, case.id)
    _lock_vaults(db, [h.vault_id for h in holds])
    # A case narrowed to its vaults alone asks for no chats, but its records stay and the hold it restores keeps what
    # they cover (kept_chats.purgeable): they are locked all the same.
    chats = bool(holds) and (case_chats.asked(db, case) or case_chats.recorded(db, case))
    events = bool(holds) and (case_events.asked(db, case) or case_events.recorded(db, case))
    _lock_beside(db, case, chats=chats, events=events, records=True)
    at = max(now, utcnow())
    if any(h.purge_after is None or h.purge_after <= at for h in holds):
        raise HoldRefused(UNDO_TOO_LATE)
    for hold in holds:
        hold.released_at = hold.released_by = hold.released_by_username = None
        hold.release_reason_enc = hold.purge_after = None
        _audit(db, "hold_release_undone", case, actor=by, vault_id=hold.vault_id)
    db.flush()
    if chats:
        # The conversations joined since the release (their rows locked above): nothing followed them while no hold
        # stood.
        case_chats.cover(db, case)
    if events:
        case_events.cover(db, case)         # and the events
    _set_kept_purge(db, [h.vault_id for h in holds], None)
    if holds:
        _hold_rooms_again(db, case, now)
    if holds and case.status == "closed" and case.closed_at is not None and case.hold_requested \
            and (case.access_days or 0) == 0:
        case.status = "hold_only"
        case.closed_at = case.closed_by = case.closed_by_username = case.close_reason_enc = None
        case.records_kept_until = None
        case.version = (case.version or 1) + 1
        case.updated_at = now
    if holds:
        _owner_notices(db, case, _owners(db, case, holds), "hold_restored", now)
        _tell(db, case, "Legal hold restored",
              f"{by.username} undid the release of the legal hold of case {case.number}: it stands again.")
    _sync_marker(db)
    return len(holds)


# --------------------------------------------------------------------------- the clock

def lapse_due(db, now: Optional[datetime] = None) -> int:
    """Holds nobody confirmed in time lapse: they keep nothing more, and what they kept follows the release path.
    Returns how many."""
    from app.core.models import ComplianceCase, LegalHoldVault
    now = now or utcnow()
    count = 0
    touched = {}
    for hold in (db.query(LegalHoldVault).filter(LegalHoldVault.released_at.is_(None),
                                                 LegalHoldVault.confirmed_at.is_(None))
                 .with_for_update(skip_locked=True).all()):
        case = touched.get(hold.case_id) or db.get(ComplianceCase, hold.case_id)
        if now < confirm_deadline(hold, case):
            continue
        purge_at = now + timedelta(days=_days(cs.HOLD_PURGE_DELAY_DAYS, case))
        hold.lapsed_at = hold.released_at = now
        hold.released_by_username = SYSTEM
        hold.purge_after = purge_at
        touched[hold.case_id] = case
        _audit(db, "hold_lapsed", case, actor_name=SYSTEM, vault_id=hold.vault_id,
               details={"purge_after": _iso(purge_at)})
        count += 1
    db.flush()
    still_held = held_vault_ids(db)
    for case_id, case in touched.items():
        lapsed = [h for h in db.query(LegalHoldVault).filter(LegalHoldVault.case_id == case_id,
                                                              LegalHoldVault.lapsed_at == now).all()]
        _set_kept_purge(db, [h.vault_id for h in lapsed if h.vault_id not in still_held], lapsed[0].purge_after)
        _close_hold_only(db, case, by=None, by_name=SYSTEM, reason=None, now=now)
        _owner_notices(db, case, _owners(db, case, lapsed), "hold_lapsed", now)
        _tell(db, case, "Legal hold lapsed",
              f"Nobody confirmed the legal hold of case {case.number} in time, so it lapsed. Its placer cannot "
              f"place another unconfirmed hold on those vaults for {PLACE_BLOCK_DAYS} days.")
    if count:
        _sync_marker(db)
    return count


def purgeable_vaults_clause(model, now: datetime):
    """Rows of the kept table ``model`` that may be purged: no hold stands on their vault and no release of one
    waits for its purge. A kept file, besides, while no case whose hold stands or waits for its purge covers a
    conversation whose message points at it (_pointing): the rule of the kept messages
    (kept_chats.purgeable), so a release, a lapse and an undo keep it exactly as they keep those messages."""
    from sqlalchemy import and_, exists, not_, or_
    from app.core.models import HeldFile, LegalHoldVault
    standing_or_waiting = exists().where(
        LegalHoldVault.vault_id == model.vault_id,
        or_(LegalHoldVault.released_at.is_(None), LegalHoldVault.purge_after.is_(None),
            LegalHoldVault.purge_after > now))
    if model is not HeldFile:
        return and_(not_(standing_or_waiting))
    return and_(not_(standing_or_waiting), not_(messages_keep_clause(model, now)))


def messages_keep_clause(model, now: datetime):
    """Kept files of ``model`` (HeldFile) that a message points at in a conversation a case whose hold stands or waits
    for its purge covers (kept_chats.purgeable): the purge leaves them, whatever their own purge date says."""
    from sqlalchemy import exists, or_
    from app.core import kept_chats
    return or_(*(exists().where(*pointing, ~kept_chats.purgeable(conversation, now))
                 for conversation, pointing in _pointing(model.id)))


def _pointing(file_id):
    """[(the conversation column, the conditions)] that find the messages pointing at the file ``file_id`` (a column,
    or an id): a reference in a secure room's channel (a ``ref`` row) names it by the id it was written with, a live
    row through its message, or one kept with its deleted message (app/core/kept_tables.py, the files trigger)."""
    from app.core.models import ChatAttachment as A, ChatMessage as M, HeldChatAttachment as K
    return [(M.conversation_id, (A.state == "ref", A.sent_file_id == file_id, M.id == A.message_id)),
            (K.conversation_id, (K.state == "ref", K.sent_file_id == file_id))]


def _pointed_at_still_purgeable(db, rows, now: datetime) -> list:
    """Of the kept files ``rows`` (locked), those still to purge once the conversations whose messages point at them
    are locked too (FOR KEY SHARE, SKIP LOCKED: the mode a deletion's trigger takes, so an approval or an undo that
    holds one FOR UPDATE now leaves its files for the next pass, and one that takes it after this waits for this
    transaction), and the cases' records of those conversations the same way (an undo holds its case's records,
    which stand for a conversation deleted since: kept_chats.covers_in_use), asked again under those locks: a hold an
    undo or an approval committed meanwhile is seen."""
    from app.core import kept_chats
    from app.core.models import ChatAttachment as A, ChatConversation, ChatMessage as M, HeldChatAttachment as K
    from app.core.models import HeldFile
    ids = [r.id for r in rows]
    if not ids:
        return rows
    pairs = set(db.query(A.sent_file_id, M.conversation_id).join(M, M.id == A.message_id)
                .filter(A.state == "ref", A.sent_file_id.in_(ids)).all())
    pairs |= set(db.query(K.sent_file_id, K.conversation_id)
                 .filter(K.state == "ref", K.sent_file_id.in_(ids), K.conversation_id.isnot(None)).all())
    if not pairs:
        return rows
    wanted = sorted({conv for _fid, conv in pairs}, key=str)
    there = {r[0] for r in db.query(ChatConversation.id).filter(ChatConversation.id.in_(wanted))}
    got = {r[0] for r in db.query(ChatConversation.id).filter(ChatConversation.id.in_(wanted))
           .order_by(ChatConversation.id).with_for_update(key_share=True, skip_locked=True).all()}
    taken = (there - got) | kept_chats.covers_in_use(db, wanted)
    busy = {fid for fid, conv in pairs if conv in taken}
    ids = [fid for fid in ids if fid not in busy]
    still = {r[0] for r in db.query(HeldFile.id).filter(HeldFile.id.in_(ids),
                                                        purgeable_vaults_clause(HeldFile, now))} if ids else set()
    return [r for r in rows if r.id in still]


def purge(session_factory, *, now: Optional[datetime] = None, batch: int = 200,
          time_left: Callable[[], bool] = lambda: True, record: Optional[Callable] = None,
          destroy: Optional[Callable] = None, limit_statements: Optional[Callable] = None) -> int:
    """Delete the kept rows whose holds are all released and past their delay, a batch per transaction (each
    file's ``held_file_purged`` row in it), then destroy their blobs, and the kept folders and old names of
    vaults with nothing left to purge. Returns how many files."""
    from sqlalchemy import select
    from app.core import removal_notes
    from app.core.deleted_vault_dirs import storage_root
    from app.core.models import HeldFile, HeldFolder, HeldNameHistory, Vault
    from app.services.audit_logger import AuditLogger
    now = now or utcnow()
    destroy = destroy or _destroy_blobs
    done = 0
    while time_left():
        db = session_factory()
        try:
            if limit_statements:
                limit_statements(db)
            candidates = [r[0] for r in db.query(HeldFile.vault_id).filter(purgeable_vaults_clause(HeldFile, now))
                          .distinct().limit(batch).all()]
            # The vaults' rows first (FOR NO KEY UPDATE, SKIP LOCKED: the mode a deletion in the vault takes too): a
            # vault whose row a placing or an undo holds FOR UPDATE now, or a deletion holds, is left for the next
            # pass, so nothing is purged from under a hold that is being placed or restored; one that takes the row
            # after this waits for this transaction.
            locked = []
            for vid in sorted(candidates, key=str):
                got = (db.query(Vault.id).filter(Vault.id == vid)
                       .with_for_update(key_share=True, skip_locked=True).first())
                if got is not None or db.query(Vault.id).filter(Vault.id == vid).first() is None:
                    locked.append(vid)
            candidates = locked
            rows = (db.query(HeldFile.id, HeldFile.vault_id, HeldFile.storage_path, HeldFile.kept_reason,
                             HeldFile.kept_at)
                    .filter(HeldFile.vault_id.in_(candidates), purgeable_vaults_clause(HeldFile, now))
                    .order_by(HeldFile.kept_at, HeldFile.id).limit(batch)
                    .with_for_update(of=HeldFile, skip_locked=True).all()) if candidates else []
            rows = _pointed_at_still_purgeable(db, rows, now)
            if rows:
                db.query(HeldFile).filter(HeldFile.id.in_([r.id for r in rows])).delete(synchronize_session=False)
                audit = AuditLogger(db)
                for r in rows:
                    db.add(audit.build_row(action="held_file_purged", status="success", resource_type="file",
                                           resource_id=str(r.id),
                                           details={"vault_id": str(r.vault_id), "kept_reason": r.kept_reason,
                                                    "kept_at": _iso(r.kept_at)}))
                if record:
                    record(db, len(rows), HeldFile.__tablename__)
            note = removal_notes.write(storage_root(), [(r.id, r.storage_path) for r in rows])
            db.commit()
        except BaseException:
            db.rollback()
            db.close()
            raise
        db.close()
        if rows:
            destroy([r.storage_path for r in rows])
            if note is not None:
                note.over()
            done += len(rows)
        if len(rows) < batch:
            break
    # Folders and old names go with the last of their vault's files.
    db = session_factory()
    try:
        if limit_statements:
            limit_statements(db)
        for model in (HeldFolder, HeldNameHistory):
            gone = (db.query(model).filter(purgeable_vaults_clause(model, now),
                                           ~model.vault_id.in_(select(HeldFile.vault_id)))
                    .delete(synchronize_session=False))
            if gone and record:
                record(db, gone, model.__tablename__)
        _sync_marker(db)
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()
    return done


def _destroy_blobs(paths) -> None:
    """Destroy purged blobs through the one gate every committed blob's destruction passes (it finds no kept row
    for them now)."""
    from app.core.authorization import PermissionService
    from app.core.database import get_db_context
    from app.services.vault_service import VaultService
    with get_db_context() as db:
        VaultService(db, PermissionService(db))._destroy_blobs(paths)


def _sync_marker(db) -> None:
    from app.core import legal_hold_marker
    legal_hold_marker.sync(db)


# --------------------------------------------------------------------------- the host

def _host_confirm(db, case, *, reason=None):
    """dockvault.py cases confirm-hold: the server's operator confirms the case's holds, only when no
    administrator could (independent_confirmers): the confirmation is the hold's second person, and the operator
    has no account the independence rule could check. A refusal for that reason is recorded."""
    from app.core.host_operator import _refuse
    now = utcnow()
    if not any(h.confirmed_at is None for h in standing(db, case.id)):
        return _refuse(text(NOTHING_TO_CONFIRM).capitalize() + ".")
    if not confirmable(db, case, now):
        return _refuse(text(CONFIRM_TOO_LATE).capitalize() + ".")
    others = independent_confirmers(db, case, now)
    if others:
        record_refusal(db, "hold_confirmed", case, actor=None, reason=INDEPENDENT_ADMIN)
        return _refuse(f"An independent administrator can confirm this hold "
                       f"({', '.join(sorted(a.username for a in others))}), so the server's operator may not: the "
                       "host operator has no account the independence rule could check.")
    try:
        count = confirm(db, case, by=None, now=now)
    except TurnBusy:
        record_refusal(db, "hold_confirmed", case, actor=None, reason=DELETION_RUNNING)
        want_turn()
        return _refuse(text(DELETION_RUNNING).capitalize() + ".")
    return {"id": str(case.id), "number": case.number, "confirmed": count}


def _register_host_step() -> None:
    from app.core import host_compliance
    host_compliance.register_case_step("confirm-hold", _host_confirm)


_register_host_step()
