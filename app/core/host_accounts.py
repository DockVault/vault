"""What the server's operator does to the people of a deployment from the host, for a managing operator's tooling
(python -m app.core.host_operator: invite, revoke-invite, suspend, reactivate, delete-person --with-data, and the
counts of status). app/core/host_operator.py parses the command and answers; the work is here.

* ``invite`` makes a single-use invitation for one email address. It is the way a person enters a deployment that
  has no administrator, so it stands whether or not the administrators' invitation switch is on (the invitation is
  marked ``made_by_host``), and it binds that one address: the account it makes takes the invitation's address and
  no other (the acceptance, app/api/api_server.py accept_invite, and single sign-on's, app/services/sso_sign_in.py
  judge_invitation, already hold an invitation that names an address to it). It is refused when the deployment is
  full: PLAN_MAX_USERS counts the active accounts and the invitations not yet used, both read under one turn (an
  advisory lock on PostgreSQL), so two invitations made at once cannot take one last place. Its secret goes into
  the answer alone: the record keeps the token's public prefix, as an administrator's invitation's does. With no
  ``--username`` the username is drawn (``user-`` and eight hex digits) and the invitation says so
  (``username_drawn``): the person may then choose their own when they accept, by the rules of sign-up, and keeps
  the drawn one if they choose none.
* ``revoke-invite`` revokes an invitation that has not been used yet, by its token, by the id ``invite`` answered, or
  by its address (every invitation to it still waiting), for one whose link was lost.
* ``lookup --invitation`` says what became of an invitation, by its id: waiting, accepted (and by which address) or
  ended. An accepted one made here is kept as long as the account it made (app/core/working_records.py).
* ``suspend`` and ``reactivate`` turn an account off and on exactly as an administrator's toggle does: the same
  code (app/api/user_management_api.py set_account_active).
* ``delete-person --with-data`` deletes the account with everything it alone owns, in one transaction: its vaults
  with their folders and files (zero-knowledge ones too): the rows a vault's own deletion deletes, in a few statements
  (app/services/vault_service.py delete_vaults_rows_at_once), then each vault's directory once the transaction has
  committed, and what could not be removed said (``dirs_left``: the pruner removes such a directory at a later
  pass, an hour after the deletion, unless a legal hold keeps it: app/core/deleted_vault_dirs.py);
  its notes, links, upload links and shares, and its memberships in other people's vaults, which go with the account
  as they go when an administrator deletes one. A vault it owns that other people are members of is the person's
  and goes with them; so does their main vault, with what others put there (files sent in a chat, uploads of its
  members). This is the operator's erase with the data, by design: an administrator's deletion, which keeps the
  data, refuses instead while the person owns another vault or their main vault holds what others keep there
  (app/api/api_server.py). Refused while a legal hold keeps the person or a vault of theirs, while an open compliance case
  covers them or a vault of theirs, while they are a case's auditor, and for the last administrator who can act.

Every change is recorded as the server's operator's (``operator@host``) and told as an administrator's would be.

``suspend``, ``delete-person``, ``set-limits`` and ``set-entitlements`` take ``--not-a-manager``: refused when the
account manages people or audits (app/core/run_admins.py reaches_a_manager), judged under the account's own lock
(refuse_a_manager), so a tool that looked an account up first never acts on one that became a manager meanwhile.
"""
from __future__ import annotations

import re
import secrets
import types
import uuid
from datetime import datetime, timedelta
from typing import Optional

from app.core.credential_changes import HOST_OPERATOR

# Who the records and the notices name for a change made here: no account (its id is None), the server's operator.
HOST = types.SimpleNamespace(id=None, username=HOST_OPERATOR)
BY = "host operator"
# The server itself, as the actor of what it does on its own (the sweeper's deletion of a temporary administrator,
# app/core/run_admins.py): its rows name no one.
SYSTEM = None

# The turn every invitation made here takes before it counts the places (PostgreSQL's advisory locks: a class of its
# own, app/core/one_at_a_time.py lists the others).
PLACES_LOCK = (0x6976, 1)

# The username an invitation pre-assigns when the operator names none: a form no account can be mistaken for.
DRAWN_PREFIX = "user-"

# The least time a managing operator's tooling leaves a command it starts (its alarm is at most 14 seconds, and a
# command is not started with less than 8 left): status answers within it, the web app never loaded.
SHORTEST_ALARM_SECONDS = 8
# How many seconds status waits for the database's counts before it answers without them: what the shortest alarm
# leaves once the command has started (about two seconds) and with a second to spare.
COUNTS_SECONDS = 5.0
# The longest a statement of those counts may run, in milliseconds (PostgreSQL): within COUNTS_SECONDS.
COUNTS_STATEMENT_MS = 4000

NOTHING_MADE = " Nothing was made."
NOTHING_CHANGED = " Nothing was changed."
NOTHING_DELETED = " Nothing was deleted."

NO_EMAIL = "Name the person's email address with --email." + NOTHING_MADE
NO_PEPPER = ("Invitations are unavailable: the invite-token secret is not configured (INVITE_TOKEN_PEPPER)."
             + NOTHING_MADE)
NO_SUCH_INVITATION = ("No invitation waiting to be used has that token: it may be unknown, used, expired or revoked "
                      "already." + NOTHING_CHANGED)
NO_SUCH_INVITATION_ID = NO_SUCH_INVITATION.replace("has that token", "has that id")
NO_INVITATION_TO = "No invitation waiting to be used goes to that address." + NOTHING_CHANGED
WHICH_INVITATION = ("Name the invitation with --token-stdin (its token, on standard input), --token, --invitation (the "
                    "id its invite answered) or --email (every invitation to that address still waiting)")
A_MANAGER = ("{name} manages people or audits here, and --not-a-manager asks to leave such an account alone."
             + NOTHING_CHANGED)
FULL_PLACES = ("This deployment is full: PLAN_MAX_USERS allows {cap} account(s), and {accounts} active account(s) "
               "and {pending} invitation(s) not yet used take them.")
FULL = FULL_PLACES + NOTHING_MADE
NAME_TAKEN = "The username {name!r} is taken: an account, an account's email address or an invitation waiting has it."
ADDRESS_TAKEN = "The address {email} is taken: an account or an invitation waiting has it."
WITH_DATA = ("delete-person deletes the account and everything it alone owns (its vaults and their files, its notes, "
             "links and shares): say so with --with-data." + NOTHING_DELETED)
IN_A_CASE = ("{name} or a vault {name} owns is in {case}, which is {status}: the account cannot be deleted while the "
             "case is open." + NOTHING_DELETED)
AN_AUDITOR = ("{name} is the auditor of {case}: an auditor's account is kept with the records of its cases."
              + NOTHING_DELETED)
# IN_A_CASE for an administrator who may not read the case (cases.may_see): neither the case nor its status named.
IN_AN_OPEN_CASE = ("{name} or a vault {name} owns is in an open compliance case: the account cannot be deleted while "
                   "the case is open." + NOTHING_DELETED)
# The case named in AN_AUDITOR for an administrator who may not read it.
SOME_CASE = "a compliance case"
# The account was deleted by another deletion while this one waited for its turn.
GONE_MEANWHILE = "The account {name!r} was deleted meanwhile, by another deletion." + NOTHING_DELETED

# Why delete_person refused, in a word a caller can act on (Refused.why): a legal hold keeps the person or a vault of
# theirs, a compliance case keeps them (an open case, or one they are the auditor of), the last administrator who can
# act, or another deletion came first.
HELD, IN_CASE, LAST_ADMINISTRATOR, GONE = "legal_hold", "compliance_case", "last_administrator", "gone"


class Refused(Exception):
    """A refusal, with the answer the host command gives for it (exit status 2): the sentence that says why, and
    anything a tool reads beside it (``full`` when the deployment has no place left). ``why``, when given, says why in
    a word (GONE, ...), for a caller that acts on it; it is not part of the answer."""

    def __init__(self, message: str, *, why: Optional[str] = None, **extra):
        super().__init__(message)
        self.why = why
        self.answer = {"ok": False, "error": message, **extra}


def _iso(when: Optional[datetime]) -> Optional[str]:
    return when.replace(microsecond=0).isoformat() + "Z" if when is not None else None


def _on_postgres(db) -> bool:
    try:
        return db.get_bind().dialect.name == "postgresql"
    except Exception:  # noqa: BLE001 -- a stand-in session
        return False


def as_id(text) -> Optional[uuid.UUID]:
    """The id written in ``text``, or None when it is none."""
    try:
        return uuid.UUID(str(text or "").strip())
    except ValueError:
        return None


def refuse_a_manager(db, user, *, locked: bool = True) -> None:
    """``--not-a-manager``: refuse, with ``db`` rolled back, when ``user`` manages people or audits
    (run_admins.reaches_a_manager). Asked twice: once before anything (not ``locked``), and again under the account's
    row lock, taken here at its place in the order of the locks (app/services/sign_in.py) and held until the change is
    committed. A change of role, a grant to manage people and an auditor right's proposal each take that lock before
    they write, so one of them under way is waited for and seen, and one that comes later finds the change done. As
    app/core/credential_changes.py _lock_account it leaves the row's key free, so a row that names the account waits
    for nothing here."""
    from app.core.models import User
    from app.core.run_admins import reaches_a_manager
    name = user.username
    if locked and db.query(User).filter(User.id == user.id).populate_existing().with_for_update(
            key_share=True).first() is None:
        db.rollback()
        raise Refused(GONE_MEANWHILE.format(name=name).replace(NOTHING_DELETED, NOTHING_CHANGED), why=GONE)
    if reaches_a_manager(db, user):
        db.rollback()
        raise Refused(A_MANAGER.format(name=name), manager=True)


# --------------------------------------------------------------------------- the places

def _pending(query, now: datetime):
    """``query`` narrowed to the invitations that can still be used: not revoked, not accepted, not expired."""
    from app.core.models import AccountInvitation as Inv
    return query.filter(Inv.revoked_at.is_(None), Inv.accepted_at.is_(None), Inv.expires_at > now)


def places_taken(db, now: Optional[datetime] = None) -> tuple:
    """(active accounts, invitations not yet used): what PLAN_MAX_USERS counts (:func:`check_a_place`). An account
    counts while it is active, unless it is a temporary administrator (made for a run of the administration on
    demand, app/core/run_admins.py: no person, so an invitation during a run is judged as it would be outside one)
    or an account a secure room's invitation made, while it stays an account from outside (the rooms' guest ceilings
    count it, app/core/rooms.py);
    an invitation while it can still be used. All in one statement, so all are read in one snapshot: an acceptance
    (an invitation used, an account made, in one commit) is counted once, never in neither. Each count has an index
    of its own (:data:`PLACES_INDEXES`; the temporary administrators', ix_users_admin_run_id): the active accounts are
    counted from their index alone, and the temporary administrators and the rooms' guests among them taken off (no
    account is both: a temporary administrator is an administrator)."""
    from sqlalchemy import func, select
    from app.core.models import AccountInvitation, RoleEnum, User
    now = now or datetime.utcnow()
    accounts = select(func.count(User.id)).where(User.is_active == True).scalar_subquery()  # noqa: E712
    for_a_run = select(func.count(User.id)).where(User.admin_run_id.isnot(None),
                                                  User.is_active == True).scalar_subquery()  # noqa: E712
    room_guests = select(func.count(User.id)).where(User.room_guest.is_(True), User.role == RoleEnum.EXTERNAL,
                                                    User.is_active == True).scalar_subquery()  # noqa: E712
    pending = select(func.count(AccountInvitation.id)).where(
        AccountInvitation.revoked_at.is_(None), AccountInvitation.accepted_at.is_(None),
        AccountInvitation.expires_at > now).scalar_subquery()
    counted = db.execute(select(accounts, for_a_run, room_guests, pending)).one()
    return int(counted[0] or 0) - int(counted[1] or 0) - int(counted[2] or 0), int(counted[3] or 0)


# What a path asks a place for (check_a_place's ``own``): an account made or brought back (it takes a place); the
# account an invitation's acceptance makes (it takes the place its own invitation holds); an invitation (it holds a
# place until it is used, revoked or expires).
ACCOUNT = "account"
ACCEPTANCE = "acceptance"
INVITATION = "invitation"


class NoPlace(Exception):
    """No place is left for what was asked: ``cap`` (PLAN_MAX_USERS), and what takes the places besides it: the
    active accounts and the invitations not yet used. Its text is :data:`FULL_PLACES`; each path answers it in its
    own words."""

    def __init__(self, cap: int, accounts: int, pending: int, taken: int):
        super().__init__(FULL_PLACES.format(cap=cap, accounts=accounts, pending=pending))
        self.cap, self.accounts, self.pending, self.taken = cap, accounts, pending, taken


class NameTaken(Exception):
    """The username of the account being made is another account's in another case or the same, found under the
    places' turn (:func:`check_a_place`'s ``account``): an account made at the same moment took it. ``name``: the
    username asked for; ``holder``: the other account's, as it is stored. Each path answers it in its own words."""

    def __init__(self, name: str, holder: str):
        super().__init__(f"The username {name!r} is taken: another account holds it as {holder!r}.")
        self.name, self.holder = name, holder


class AnotherWaits(Exception):
    """Another invitation, not used yet, is for the same username (``for_the_name``) or the same address."""

    def __init__(self, for_the_name: bool):
        super().__init__("another invitation waits for this username" if for_the_name
                         else "another invitation waits for this address")
        self.for_the_name = for_the_name


def _the_only_invitation(db, invitation, now: datetime) -> None:
    """Under the places' turn: :class:`AnotherWaits` when a second invitation waits for ``invitation``'s username or
    address. Two people would hold a link to one account, and revoking one of the links would leave the other."""
    from sqlalchemy import func
    from app.core.models import AccountInvitation
    from app.core.username_identity import same_username
    others = _pending(db.query(AccountInvitation.id).filter(AccountInvitation.id != invitation.id), now)
    if others.filter(same_username(AccountInvitation.username, invitation.username)).first():
        raise AnotherWaits(True)
    if invitation.email and others.filter(
            func.lower(AccountInvitation.email) == invitation.email.lower()).first():
        raise AnotherWaits(False)


def _name_kept(db, account) -> None:
    """Under the places' turn: :class:`NameTaken` when another account holds ``account``'s username in any case
    (app/core/username_identity.py)."""
    from app.core.username_identity import username_holder
    holder = username_holder(db, account.username, exclude_user_id=account.id)
    if holder is not None:
        raise NameTaken(account.username, holder)


def check_a_place(db, cap, *, own: str = ACCOUNT, written: bool = True, now: Optional[datetime] = None,
                  wait=None, account=None) -> None:
    """The one places check of every path that brings an account into being or back, or makes an invitation: raises
    :class:`NoPlace` when ``cap`` (PLAN_MAX_USERS; -1 or None for no limit) has no place left for it.

    ``written``: the caller has done its own work in ``db``'s transaction (the account made, or set active; the
    invitation claimed, or made), and it is flushed here. Then the places' turn is taken, held until the transaction
    ends, and the places are counted under it, the caller's own write among them: two paths at once in two processes
    count one after the other, the second with the first's write. Called last, so the turn is held for the count and
    the commit alone; nothing takes another lock after it (app/services/sign_in.py, "The order of the locks"). A
    refusal leaves the transaction as it stands: the caller rolls it back.

    Not ``written``: a judgment, with nothing taken and nothing written (the single sign-on callback's look at an
    invitation, an administrator's test sign-in, a refusal said before a password is hashed): the one asked for is
    counted as if it were made.

    An acceptance (``own`` ACCEPTANCE) uses the place its own invitation holds: refused only when the active accounts,
    its own counted, would be more than ``cap`` (an invitation made when invitations held no place can still find
    none). Anything else is refused when the active accounts and the invitations not yet used, its own counted, would
    be more than ``cap``. The counts the refusal carries are of the others (``taken``: those that count against it).

    ``wait``, when given, takes the turn: ``wait(db, take)`` (a web route's shorter wait, app/services/sign_in.py
    with_a_short_wait). With no limit nothing is counted.

    ``account``, ``written``: the account the caller made, or the invitation it is made for. Under the turn, before
    the places are counted, its username is judged against every other account's, in any case: :class:`NameTaken` when
    another holds it, an account made at the same moment whose commit the turn waited for among them. Every path that
    makes an account passes it, so the turn is taken for it even with no limit. An invitation is judged against the
    others that wait too: :class:`AnotherWaits`."""
    capped = cap is not None and int(cap) >= 0
    if not capped and not (written and account is not None):
        return
    if written:
        db.flush()
        if wait is None:
            take_the_places_turn(db)
        else:
            wait(db, lambda: take_the_places_turn(db))
        if account is not None:
            _name_kept(db, account)
            if own == INVITATION:
                _the_only_invitation(db, account, now or datetime.utcnow())
    if not capped:
        return
    accounts, pending = places_taken(db, now)
    if written:
        if own == INVITATION:
            pending = max(pending - 1, 0)
        else:
            accounts = max(accounts - 1, 0)
    taken = accounts if own == ACCEPTANCE else accounts + pending
    if taken + 1 > int(cap):
        raise NoPlace(int(cap), accounts, pending, taken)


def take_a_place(db, cap, tail: str, now: Optional[datetime] = None) -> None:
    """An invitation from the host: take the places' turn (held until ``db``'s transaction ends) before anything is
    read, and refuse, with ``db`` rolled back, when no place is left for one more invitation (:func:`check_a_place`).
    The address and the username are then read and the invitation written under the turn. ``tail`` ends the refusal
    (what was not done)."""
    take_the_places_turn(db)
    try:
        check_a_place(db, cap, own=INVITATION, written=False, now=now)
    except NoPlace as full:
        db.rollback()
        raise Refused(str(full) + tail, full=True)


def take_the_places_turn(db) -> None:
    """The turn at the deployment's places, held until ``db``'s transaction ends: every path that takes a place
    counts the places under it, so a second one meanwhile counts the first's write. On PostgreSQL a
    transaction-scoped advisory lock, whose wait the connection's lock_timeout bounds, or the shorter wait a web
    route sets (app/services/sign_in.py with_a_short_wait; a wait that ran out is answered busy); elsewhere
    nothing."""
    if not _on_postgres(db):
        return
    from sqlalchemy import text
    from app.core import settings_store
    db.execute(text("SELECT pg_advisory_xact_lock(:c, :k)"), {"c": PLACES_LOCK[0], "k": PLACES_LOCK[1]})
    settings_store.forget(db)


# The indexes of the places' counts (places_taken) and of the lookups of an address an invitation waiting holds,
# made at the start when missing (app/api/api_server.py _run_lightweight_migrations); each reads the same on SQLite
# and PostgreSQL. An invitation made here stays once it is accepted (app/core/working_records.py), so without the
# first the count of those not yet used would read one row for every person who ever came by one.
PLACES_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_account_invitation_unused ON account_invitations (expires_at) "
    "WHERE accepted_at IS NULL AND revoked_at IS NULL",
    "CREATE INDEX IF NOT EXISTS idx_account_invitation_unused_email ON account_invitations (lower(email)) "
    "WHERE accepted_at IS NULL AND revoked_at IS NULL",
    "CREATE INDEX IF NOT EXISTS idx_user_active ON users (id) WHERE is_active = true",
)


def draw_username() -> str:
    """A username for an invitation the operator named none for: ``user-`` and eight random hex digits, nothing
    taken from the person's address (a stranger who knows the address cannot guess it)."""
    return DRAWN_PREFIX + secrets.token_hex(4)


def _name_taken(db, name: str, now: datetime) -> bool:
    """Whether an account or an invitation still waiting holds ``name`` in any case, or an account holds it as its
    address (app/core/username_identity.py)."""
    from app.core.email_identity import email_in_use
    from app.core.models import AccountInvitation
    from app.core.username_identity import same_username, username_in_use
    return bool(username_in_use(db, name) or email_in_use(db, name)
                or _pending(db.query(AccountInvitation.id).filter(same_username(AccountInvitation.username, name)),
                            now).first())


def _address_taken(db, email: str, now: datetime) -> bool:
    from sqlalchemy import func
    from app.core.email_identity import email_in_use
    from app.core.models import AccountInvitation
    return bool(email_in_use(db, email) or _pending(db.query(AccountInvitation.id).filter(
        func.lower(AccountInvitation.email) == email.lower()), now).first())


def make_invitation(db, *, email: str, username: str, drawn: bool, ttl_hours: int, pepper: str, cap,
                    now: Optional[datetime] = None, limits: Optional[dict] = None) -> dict:
    """Make the invitation and commit it with its record, under the places' turn: refused (with ``db`` rolled back)
    when the deployment is full (``cap``: PLAN_MAX_USERS, -1 or None for no limit), when the address is taken, or
    when the username is (one ``drawn`` here is drawn again instead). ``limits``: what the invitation grants its
    account ({column: value}, app/core/account_limits.py), kept on it and written onto the account at its acceptance.
    Returns the answer's fields; the token in them is the only copy there is, and ``invitation`` is the invitation's
    id, which opens nothing: what became of it is asked by it later (invitation_state), and it is revoked by it."""
    from app.core import invitations
    from app.core.models import AccountInvitation
    from app.services.audit_logger import AuditLogger
    now = now or datetime.utcnow()
    take_a_place(db, cap, NOTHING_MADE, now)
    if _address_taken(db, email, now):
        db.rollback()
        raise Refused(ADDRESS_TAKEN.format(email=email) + NOTHING_MADE)
    tries = 0
    while _name_taken(db, username, now):
        tries += 1
        if not drawn or tries > 5:
            db.rollback()
            raise Refused(NAME_TAKEN.format(name=username) + NOTHING_MADE)
        username = draw_username()
    plaintext, prefix = invitations.mint_invite()
    expires_at = now + timedelta(hours=int(ttl_hours))
    # A drawn username is the person's to replace when they accept (accept_invite, the single sign-on acceptance).
    inv = AccountInvitation(username=username, email=email, role="user", token_prefix=prefix,
                            token_hash=invitations.hash_invite_token(plaintext, pepper), expires_at=expires_at,
                            created_at=now, created_by=None, made_by_host=True, limits=limits or None,
                            username_drawn=True if drawn else None)
    db.add(inv)
    db.flush()
    # Recorded in the transaction that makes it, as the server's operator's: the token's public prefix, as an
    # administrator's invitation's record keeps it, never the token; and the limits it grants, when it grants any.
    details = {"username": username, "email": email, "role": "user", "token_prefix": prefix,
               "expires_at": _iso(expires_at), "by": BY}
    if limits:
        details["limits"] = dict(limits)
    db.add(AuditLogger(db).build_row(
        action="account_invitation_created", status="success", user=HOST,
        resource_type="account_invitation", resource_id=str(inv.id), details=details))
    inv_id = inv.id
    db.commit()
    answer = {"invitation": str(inv_id), "token": plaintext, "path": f"/?invite={plaintext}",
              "expires_at": _iso(expires_at), "username": username, "email": email}
    if limits:
        # Under the names limits, set-limits and set-entitlements answer them (the row and its record keep the
        # columns' names): the limits as limits, the extras as entitlements.
        from app.core.account_limits import ANSWER_KEYS, ENTITLEMENT_ANSWER_KEYS
        granted_limits = {ANSWER_KEYS[c]: v for c, v in limits.items() if c in ANSWER_KEYS}
        granted_extras = {ENTITLEMENT_ANSWER_KEYS[c]: v for c, v in limits.items() if c in ENTITLEMENT_ANSWER_KEYS}
        if granted_limits:
            answer["limits"] = granted_limits
        if granted_extras:
            answer["entitlements"] = granted_extras
    return answer


def invite(db, api, *, email, ttl_hours, username=None, entitlements=None) -> dict:
    """``invite``: the checks an administrator's invitation makes, less the invitation switch, then make_invitation.
    The username and the address are read by the administrators' own form (api_server.InviteCreate), and the
    address by the deployment's rules for the email of new accounts (ASCII, the sign-up domain rules).
    ``entitlements`` (``--entitlements``): the limits and extras the account gets instead of the deployment's
    defaults, storage-gb=N, vaults=N and file-size-mb=N, read as set-limits reads them, and zero-knowledge=on|off and
    public-links=on|off, read as set-entitlements reads them (app/core/account_limits.py); a name this release does
    not grant is refused."""
    from pydantic import ValidationError
    from app.core import account_limits, invitations
    from app.core.account_policy import MAX_INVITE_TTL_HOURS, MIN_INVITE_TTL_HOURS
    from app.core.config import settings
    from app.core.email_identity import normalize_email
    limits = None
    if entitlements is not None:
        try:
            limits = account_limits.parse_entitlements(entitlements, max_storage_gb=settings.max_storage_gb,
                                                       ceiling_mb=settings.max_file_size_mb)
        except account_limits.Refused as refused:
            raise Refused(str(refused) + NOTHING_MADE)
    if not (email or "").strip():
        raise Refused(NO_EMAIL)
    if ttl_hours is None or not MIN_INVITE_TTL_HOURS <= int(ttl_hours) <= MAX_INVITE_TTL_HOURS:
        said = "" if ttl_hours is None else f": {ttl_hours} is not"
        raise Refused(f"Say how long the invitation stands with --ttl-hours H, from {MIN_INVITE_TTL_HOURS} to "
                      f"{MAX_INVITE_TTL_HOURS} hours{said}." + NOTHING_MADE)
    drawn = username is None
    try:
        form = api.InviteCreate(username=draw_username() if drawn else username, email=email.strip(), role="user")
    except ValidationError as exc:
        errors = exc.errors()
        where = ".".join(str(p) for p in errors[0].get("loc", ())) if errors else ""
        what = errors[0].get("msg", "it does not read") if errors else "it does not read"
        raise Refused(f"The invitation's {where or 'details'} does not read: {what}." + NOTHING_MADE)
    address = normalize_email(form.email)
    if not address:
        raise Refused(NO_EMAIL)
    refusal = api._invite_email_refusal(api._account_policy(db), address)
    if refusal:
        raise Refused(refusal + NOTHING_MADE)
    pepper = api._invite_pepper()
    if not invitations.pepper_ok(pepper):
        raise Refused(NO_PEPPER)
    return make_invitation(db, email=address, username=form.username, drawn=drawn, ttl_hours=int(ttl_hours),
                           pepper=pepper, cap=settings.plan_max_users, limits=limits)


# What became of an invitation, as ``lookup --invitation`` says it.
WAITING, ACCEPTED, ENDED = "waiting", "accepted", "ended"
# An invitation's id as whoever keeps it may read it.
AN_ID = re.compile(r"[A-Za-z0-9-]{8,64}")
NOT_AN_ID = ("That is not an invitation's id: it has 8 to 64 letters, digits and dashes, as invite answered it. "
             "Nothing was looked up.")


def invitation_state(db, invitation, now: Optional[datetime] = None) -> dict:
    """``lookup --invitation``: what became of the invitation with this id (the one ``invite`` answered, or the row's
    for one made before it did). ``state`` is WAITING while it can still be used; ACCEPTED once an account was made by
    it, with the address the account holds today and whether the vault has it confirmed
    (app/core/email_confirmation.py), or ``account`` None when that account is gone; ENDED when it expired, was
    revoked, or there is none with that id. Nothing else of the account, and nothing is changed. What cannot be an id
    at all is refused, never answered as an invitation that ended: whoever asks would take it for this person's."""
    from app.core import email_confirmation
    from app.core.models import AccountInvitation, User
    if not AN_ID.fullmatch(invitation or ""):
        raise Refused(NOT_AN_ID)
    now = now or datetime.utcnow()
    invitation_id = as_id(invitation)
    row = (db.query(AccountInvitation).filter(AccountInvitation.id == invitation_id).first()
           if invitation_id is not None else None)
    if row is not None and row.accepted_at is not None:
        # Accepted before anything else: an administrator can still mark such a row revoked, which undoes nothing.
        user = db.query(User).filter(User.id == row.accepted_user_id).first() if row.accepted_user_id else None
        account = None if user is None else {"email": user.email or None,
                                             "email_confirmed": email_confirmation.confirmed(user)}
        return {"invitation": {"state": ACCEPTED}, "account": account}
    waiting = row is not None and row.revoked_at is None and row.expires_at > now
    return {"invitation": {"state": WAITING if waiting else ENDED}, "account": None}


def revoke_invitation(db, api, token=None, *, invitation=None, email=None, now: Optional[datetime] = None) -> int:
    """``revoke-invite``: the invitation with this ``token``, or with this id (``invitation``), or every one to this
    address (``email``), while it can still be used, is revoked and recorded. Returns how many were. An unknown, used,
    expired or revoked one is refused in one sentence, which says none of these: a token is a secret, and the refusal
    tells nothing of one. Each is revoked by one conditional statement, so an acceptance that claims it at the same
    moment either comes first (and it is left alone) or finds it revoked."""
    from sqlalchemy import func
    from app.core.email_identity import normalize_email
    from app.core.models import AccountInvitation
    now = now or datetime.utcnow()
    if sum(given is not None for given in (token, invitation, email)) != 1:
        raise Refused(WHICH_INVITATION + ": one of them." + NOTHING_CHANGED)
    if token is not None:
        found, missing = _by_its_token(db, api, token), NO_SUCH_INVITATION
    elif invitation is not None:
        rows, missing = db.query(AccountInvitation).filter(AccountInvitation.id == as_id(invitation)), \
            NO_SUCH_INVITATION_ID
        found = rows.all() if as_id(invitation) is not None else []
    else:
        address, missing = normalize_email(email), NO_INVITATION_TO
        found = _pending(db.query(AccountInvitation).filter(
            func.lower(AccountInvitation.email) == address.lower()), now).order_by(
                AccountInvitation.id).all() if address else []
    revoked = sum(_revoke_one(db, row, now) for row in found)
    if not revoked:
        db.rollback()
        raise Refused(missing)
    db.commit()
    return revoked


def _by_its_token(db, api, token) -> list:
    """The invitation with this token, whatever became of it: a list of one, or empty."""
    from app.core import invitations
    from app.core.models import AccountInvitation
    pepper = api._invite_pepper()
    if not invitations.pepper_ok(pepper):
        raise Refused(NO_PEPPER.replace(NOTHING_MADE, NOTHING_CHANGED))
    token = token.strip()
    if not token:
        raise Refused("The token is empty. " + WHICH_INVITATION + "." + NOTHING_CHANGED)
    for row in db.query(AccountInvitation).filter(
            AccountInvitation.token_prefix == invitations.token_prefix(token)).all():
        if invitations.invite_tokens_match(token, pepper, row.token_hash):
            return [row]
    return []


def _revoke_one(db, found, now: datetime) -> int:
    """Revoke ``found`` while it can still be used, with its record, in ``db``'s transaction: 1, or 0 when an
    acceptance or another revocation came first."""
    from app.core.models import AccountInvitation
    from app.services.audit_logger import AuditLogger
    claimed = _pending(db.query(AccountInvitation).filter(AccountInvitation.id == found.id), now).update(
        {AccountInvitation.revoked_at: now, AccountInvitation.full_name: None, AccountInvitation.phone: None},
        synchronize_session=False)
    from app.core import rollback_markers
    rollback_markers.mark(db, rollback_markers.INVITATIONS)  # written without the ORM: brought in line at the commit
    if claimed != 1:
        return 0
    db.add(AuditLogger(db).build_row(
        action="account_invitation_revoked", status="success", user=HOST,
        resource_type="account_invitation", resource_id=str(found.id),
        details={"username": found.username, "email": found.email, "token_prefix": found.token_prefix, "by": BY}))
    return 1


# --------------------------------------------------------------------------- suspend and reactivate

def _http_refusal(exc, tail: str) -> str:
    detail = getattr(exc, "detail", None)
    if isinstance(detail, dict):
        detail = detail.get("message") or detail.get("reason")
    return str(detail or "The change was refused.") + tail


def set_active(db, api, user, active: bool, *, not_a_manager: bool = False) -> bool:
    """``suspend`` (``active`` False) and ``reactivate``: the account turned off or on by the code an administrator's
    toggle runs (app/api/user_management_api.py set_account_active): off, its zero-knowledge keys to other people's
    vaults are switched off, every session ends at once and for good (web, SFTP, a sign-in on its way), and it loses
    its standing (an administrator's open requests and invitations, an auditor right); off, nothing signs in as it
    (SFTP keys, temporary credentials, devices) and its links stop answering, as the checks at every request say.
    On, it takes a place as every reactivation does, in that code, after the account's sessions turn: refused
    (``full``) when the active accounts and the invitations not yet used fill PLAN_MAX_USERS, counted under the
    places' turn, so a reactivation never takes the place an invitation holds. That turn is waited for as long as the
    connection's lock timeout lets it (app/core/database.py), not a web route's short wait: the command runs off the
    server's loop. Held longer even so, nothing changes and the answer is busy (exit 2). Recorded and told as the
    server's operator's. Returns whether it changed: an account that already is so is left alone, with no record and
    no notice. ``not_a_manager``: refused when the account manages people or audits, judged again in the account's
    turn (refuse_a_manager)."""
    from fastapi import HTTPException
    from app.api import user_management_api as um
    from app.services.audit_logger import AuditLogger
    if not_a_manager:
        refuse_a_manager(db, user, locked=False)
    if bool(user.is_active) == bool(active):
        return False
    try:
        um.set_account_active(db, user, bool(active), actor=HOST, short_wait=False,
                              in_turn=(lambda: refuse_a_manager(db, user)) if not_a_manager else None)
    except HTTPException as exc:
        db.rollback()
        full = exc.__cause__
        if isinstance(full, NoPlace):
            raise Refused(str(full) + NOTHING_CHANGED, full=True)
        if exc.status_code == 503:
            raise Refused(api.BUSY_TRY_AGAIN, busy=True)
        raise Refused(_http_refusal(exc, NOTHING_CHANGED))
    AuditLogger(db).log_action(
        action="USER_STATUS_CHANGED", status="success", user=HOST, resource_type="user", resource_id=str(user.id),
        details={"target_username": user.username, "is_active": bool(active), "by": BY})
    api._notify_account_status_changes(db, user, by_name=HOST_OPERATOR, active=(not active, bool(active)))
    return True


# --------------------------------------------------------------------------- SFTP, turned off by an administrator

MADE_WITHOUT_SFTP = ("{name} is a temporary administrator, which is made without SFTP access. People sign in there "
                     "with an account of their own." + NOTHING_CHANGED)


def restore_sftp(db, api, user) -> dict:
    """``restore-sftp``: turn on again what an administrator turned off of the account's SFTP, its access or signing in
    there with the password (app/core/sftp_switches.py), for a person with nobody left to ask, the only administrator
    among them. What the person turned off is left as it is, theirs to turn on. An account that signs in only through
    its provider has no password to sign in with, so that switch stays off and ``left_off`` says why. Judged and
    written in the account's turn, with one ``user_updated`` record as the server's operator's, and the person is told.
    ``turned_on``: the switches, by their column; none writes and tells nothing."""
    from datetime import datetime, timezone
    from app.core import account_targets, sftp_switches, sso_only
    from app.services.audit_logger import AuditLogger
    if user.admin_run_id is not None:
        raise Refused(MADE_WITHOUT_SFTP.format(name=user.username))
    api._sessions_turn(db, user.id)
    sftp_switches.read_again(db, user)
    db.refresh(user, attribute_names=["sso_only"])         # they may have come to have no password meanwhile
    held = [switch for switch in sftp_switches.HELD if sftp_switches.is_held(user, switch)]
    left_off = None
    if user.sso_only and sftp_switches.PASSWORD in held:
        held.remove(sftp_switches.PASSWORD)
        left_off = ("SFTP password sign-in stays off: the account signs in only through its organisation's provider "
                    f"and has no password. Use an SSH key, or {sso_only.password_remedy(db, user)} first.")
    if held:
        changes = {}
        for switch in held:
            sftp_switches.turn(user, switch, True, by_themselves=False)
            changes[switch] = {"old": False, "new": True}
            changes[sftp_switches.HELD[switch]] = {"old": True, "new": False}
        user.updated_at = datetime.now(timezone.utc)
        db.add(AuditLogger(db).build_row(
            action="user_updated", status="success", user=HOST, resource_type="user", resource_id=str(user.id),
            details={"updated_username": user.username, "changes": changes, "by": BY}))
    db.commit()
    if held:
        what = sftp_switches.called(held)
        api._notify_account_change(
            db, user, ntype="account_changed",
            title=f"{what} {'was' if len(held) == 1 else 'were'} turned on for your account",
            change=f"The server's operator turned on {what}, which an administrator had turned off.",
            by=api._actor_text(HOST_OPERATOR), target=account_targets.SFTP)
    return {"account": user.username, "turned_on": held, "left_off": left_off}


# --------------------------------------------------------------------------- a person's limits

NO_LIMIT_NAMED = ("Name what to set: --storage-gb N|default, --vaults N|default or --file-size-mb N|default."
                  + NOTHING_CHANGED)
NO_ENTITLEMENT_NAMED = ("Name what to set: --zero-knowledge on|off|default or --public-links on|off|default."
                        + NOTHING_CHANGED)

def _answer_key(column: str) -> str:
    """The answer's name for the column a limit or an extra is kept in (account_limits.ANSWER_KEYS,
    ENTITLEMENT_ANSWER_KEYS)."""
    from app.core.account_limits import ANSWER_KEYS, ENTITLEMENT_ANSWER_KEYS
    return ANSWER_KEYS.get(column) or ENTITLEMENT_ANSWER_KEYS[column]


def limits_of(db, user) -> dict:
    """``limits``: the person's limits in force where the account signs in, what they use, their extras in force and
    their own values (app/core/account_limits.py plan_of, the account's plan as the web app answers it too, an
    administrator's own plan aside: that tells the exemption of the request). Changes nothing."""
    from app.core import account_limits
    return account_limits.plan_of(db, user)


def _write_own(db, user, wanted: dict, also=None, *, not_a_manager: bool = False) -> list:
    """Write the person's own values ``wanted`` ({column: value}) that move, with one ``user_updated`` record, its
    ``changes`` saying what each was and is, as the server's operator's, and commit; none moving writes no record.
    ``also``: called with the columns that moved, before the commit, to write what follows them in the same
    transaction. ``not_a_manager``: refused when the account manages people or audits, judged under the account's lock
    (refuse_a_manager). Returns the answer's names of the values that moved."""
    from datetime import timezone
    from app.services.audit_logger import AuditLogger
    if not_a_manager:
        refuse_a_manager(db, user)
    changes = {}
    for column, value in wanted.items():
        old = getattr(user, column)
        if old != value:
            changes[column] = {"old": old, "new": value}
            setattr(user, column, value)
    if changes:
        user.updated_at = datetime.now(timezone.utc)
        db.add(AuditLogger(db).build_row(
            action="user_updated", status="success", user=HOST, resource_type="user", resource_id=str(user.id),
            details={"updated_username": user.username, "changes": changes, "by": BY}))
        if also is not None:
            also(changes)
    db.commit()
    return [_answer_key(column) for column in changes]


def set_limits(db, user, *, storage_gb=None, vaults=None, file_size_mb=None, not_a_manager: bool = False) -> dict:
    """``set-limits``: the person's own storage limit, vault count and file size, each as its option gives it (``N``
    or ``default``, which sets it back to the deployment's), each one not given left as it is. Every value is read
    before anything is written: one that does not read, is out of range or is above the deployment's ceiling
    (MAX_STORAGE_GB, MAX_FILE_SIZE_MB) refuses the whole change. The values that move are written with one
    ``user_updated`` record, its ``changes`` saying what each was and is, as the server's operator's, in one
    transaction; none moving writes no record. A limit set below what the person uses keeps what they have, readable,
    and refuses only what is new. Returns the account's limits as ``limits`` answers them, with ``changed``."""
    from app.core import account_limits
    from app.core.config import settings
    if storage_gb is None and vaults is None and file_size_mb is None:
        raise Refused(NO_LIMIT_NAMED)
    wanted = {}
    try:
        if storage_gb is not None:
            wanted["storage_quota_bytes"] = account_limits.host_storage(storage_gb,
                                                                       max_storage_gb=settings.max_storage_gb)
        if vaults is not None:
            wanted["vault_limit"] = account_limits.host_vaults(vaults)
        if file_size_mb is not None:
            wanted["file_size_limit_bytes"] = account_limits.host_file_size(file_size_mb,
                                                                            ceiling_mb=settings.max_file_size_mb)
    except account_limits.Refused as refused:
        raise Refused(str(refused) + NOTHING_CHANGED)

    def _main_vault(changes):
        # Under the personal profile the main vault's size is the storage limit (default_vault.main_vault_size).
        if "storage_quota_bytes" in changes:
            from app.core import default_vault
            db.flush()
            default_vault.follow_storage_limit(db, user)
    changed = _write_own(db, user, wanted, also=_main_vault, not_a_manager=not_a_manager)
    return {**limits_of(db, user), "changed": changed}


def set_entitlements(db, user, *, zero_knowledge=None, public_links=None, not_a_manager: bool = False) -> dict:
    """``set-entitlements``: the person's own extras, whether they may make zero-knowledge vaults and publish public
    links (note, file and upload links), each as its option gives it (``on``, ``off``, or ``default``, which sets it
    back to the deployment's per-person default), each one not given left as it is. Both are read before anything is
    written: one that does not read (an empty value among them: only default resets) refuses the whole change. Recorded
    as set-limits records its change. Off keeps what the person made: their zero-knowledge vaults stay usable, and
    their links stop answering until it is on again. Returns what ``limits`` answers, with ``changed``."""
    from app.core import account_limits
    if zero_knowledge is None and public_links is None:
        raise Refused(NO_ENTITLEMENT_NAMED)
    wanted = {}
    try:
        for column, given in ((account_limits.ZERO_KNOWLEDGE, zero_knowledge),
                              (account_limits.PUBLIC_LINKS, public_links)):
            if given is not None:
                wanted[column] = account_limits.host_entitlement(given, account_limits.ENTITLEMENT_OPTIONS[column])
    except account_limits.Refused as refused:
        raise Refused(str(refused) + NOTHING_CHANGED)
    # The person's turn at the vaults they own, held until the commit: a zero-knowledge create already under way reads
    # the answer again under it (api_server._create_in_turn), so none is made once this one is answered.
    account_limits.take_vault_turn(db, user.id)
    changed = _write_own(db, user, wanted, not_a_manager=not_a_manager)
    return {**limits_of(db, user), "changed": changed}


# --------------------------------------------------------------------------- delete with data

def _case_name(case) -> str:
    if getattr(case, "number", None):
        return f"compliance case {case.number}"
    return "a compliance case waiting for approval"


def audited_case(db, user_id):
    """The first case (closed or not) the person is the auditor of, else None. Such an account is kept with the
    records of its cases: the database refuses its deletion (compliance_cases.auditor_id, ON DELETE RESTRICT)."""
    from app.core.models import ComplianceCase
    return (db.query(ComplianceCase).filter(ComplianceCase.auditor_id == user_id)
            .order_by(ComplianceCase.requested_at).first())


def case_refusal(db, user, vault_ids) -> Optional[str]:
    """The sentence for ``user`` when a compliance case keeps the account (:func:`case_in_the_way`, ``vault_ids``:
    the vaults they own), else None: the host's delete-person and an administrator's deletion in the app refuse
    with it."""
    in_the_way = case_in_the_way(db, user.id, vault_ids)
    if in_the_way is None:
        return None
    sentence, case = in_the_way
    return case_sentence(user, sentence, case, named=True)


def cases_named_for(db, viewer, case_ids) -> Optional[list]:
    """The cases ``case_ids`` (None for a kept row that names no case is passed over) as ``viewer`` may be told of
    them, [(id, number)], when ``viewer`` may read every one of them (app/core/cases.py, may_see: the case's auditor,
    or an administrator it does not concern); None when there is one they may not read, or one that is not found:
    then no case is named to them, by its number or otherwise."""
    from app.core import cases
    from app.core.models import ComplianceCase
    named = []
    for case_id in case_ids:
        if case_id is None:
            continue
        case = db.get(ComplianceCase, case_id)
        if case is None or not cases.may_see(db, case, viewer):
            return None
        named.append((case.id, case.number))
    return named


def case_sentence(user, sentence: str, case, *, named: bool) -> str:
    """case_refusal's sentence (``sentence``: IN_A_CASE or AN_AUDITOR, for ``case``), naming the case and its status
    only when ``named``: for an administrator who may not read the case, one that names neither."""
    if named:
        return sentence.format(name=user.username, case=_case_name(case), status=case.status)
    if sentence == IN_A_CASE:
        return IN_AN_OPEN_CASE.format(name=user.username)
    return sentence.format(name=user.username, case=SOME_CASE)


def case_in_the_way(db, user_id, vault_ids) -> Optional[tuple]:
    """(the kind of refusal, the case) when a compliance case keeps the account: the person is a case's auditor (its
    account is kept with the case, closed or not: AN_AUDITOR), or an open case (waiting, active or suspended) is
    about the person, or covers or asks for a vault they own or a folder in one (IN_A_CASE). None otherwise."""
    from app.core.models import ComplianceCasePerson, ComplianceCaseScope
    audited = audited_case(db, user_id)
    if audited is not None:
        return AN_AUDITOR, audited
    ids = set(r[0] for r in db.query(ComplianceCasePerson.case_id).filter(ComplianceCasePerson.user_id == user_id))
    ids |= set(r[0] for r in db.query(ComplianceCaseScope.case_id).filter(
        ComplianceCaseScope.kind == "custodian", ComplianceCaseScope.target_id == user_id))
    ids |= _cases_covering(db, vault_ids)
    case = _first_open(db, ids)
    return (IN_A_CASE, case) if case is not None else None


def open_case_covering(db, vault_ids):
    """The open compliance case (the earliest asked for) that covers or asks for one of ``vault_ids`` or a folder in
    one, whoever it is about; None when none does."""
    return _first_open(db, _cases_covering(db, vault_ids))


def _cases_covering(db, vault_ids) -> set:
    from sqlalchemy import select
    from app.core.models import ComplianceCaseScope, ComplianceCaseVault, Folder
    vault_ids = list(vault_ids)
    if not vault_ids:
        return set()
    ids = set(r[0] for r in db.query(ComplianceCaseVault.case_id).filter(ComplianceCaseVault.vault_id.in_(vault_ids)))
    ids |= set(r[0] for r in db.query(ComplianceCaseScope.case_id).filter(
        ComplianceCaseScope.kind == "vault", ComplianceCaseScope.target_id.in_(vault_ids)))
    folders = select(Folder.id).where(Folder.vault_id.in_(vault_ids))
    ids |= set(r[0] for r in db.query(ComplianceCaseScope.case_id).filter(
        ComplianceCaseScope.kind == "folder", ComplianceCaseScope.target_id.in_(folders)))
    return ids


def _first_open(db, ids):
    from app.core import case_rules as rules
    from app.core.models import ComplianceCase
    if not ids:
        return None
    return (db.query(ComplianceCase).filter(ComplianceCase.id.in_(sorted(ids, key=str)),
                                            ComplianceCase.status.in_(rules.OPEN))
            .order_by(ComplianceCase.requested_at).first())


# What delete-person's refusal names to do instead, when a case keeps the account (see suspend_instead).
SUSPEND = "suspend"


def suspend_instead(db, user) -> dict:
    """``{"instead": "suspend"}`` for a delete-person refused because a case keeps ``user``'s account, when ``suspend``
    would turn it off: the account active, and not the last administrator who can act (as the web app decides to offer
    "Disable instead", app/api/api_server.py _may_disable_instead; read without locks, and suspend asks again). Else
    ``{}``, also when that cannot be read: it never raises, so the refusal it goes with is always given."""
    from app.core.admin_power import holds_admin_role
    from app.core.last_admin import is_last_able_admin, is_last_by_address
    from app.core.models import RoleEnum, User
    try:
        if not getattr(user, "is_active", False):
            return {}
        if holds_admin_role(user):
            admins = db.query(User).filter(User.role == RoleEnum.ADMIN).all()
            if is_last_able_admin(admins, user.id) or is_last_by_address(db, admins, user.id):
                return {}
    except Exception:  # noqa: BLE001 -- a hint, never in the way of the refusal
        return {}
    return {"instead": SUSPEND}


def delete_person(db, api, user, *, by=HOST, record_refusals: bool = True, not_a_manager: bool = False) -> dict:
    """``delete-person --with-data``: see the module's text. The refusals come first, each before anything is
    changed and in the order of the locks an administrator's deletion takes (the turn of holds and deletions, then
    the vault rows, then the account's turn at its sessions, then the administrators' rows: app/services/sign_in.py,
    "The order of the locks"); a hold refusal is recorded under its case (unless ``record_refusals`` is false: a
    caller that tries again on every pass records it once). Each refusal is a Refused whose ``why`` says it in a word.
    Then, in one transaction, as when an administrator deletes an account: the zero-knowledge vaults of other people
    where it held the current key marked as owing a rotation, its standing lost, then each vault it owns with its
    rows, and the account, each with its record. Whatever the caller added to the session before goes in the same
    transaction. Once that has committed, each vault's directory is removed, the account's deletion is recorded with
    what went, and what the lost standing tells is told. Returns the counts of what went: ``vaults``, ``files`` and
    ``bytes`` (the files' sizes as the database holds them), and ``dirs_left``: the vaults' directories still on the
    disk (a removal that failed; the pruner removes them later, app/core/deleted_vault_dirs.py).

    ``by`` is who deletes: the server's operator on the host (HOST, the default), whose rows say so, or the server
    itself (SYSTEM). ``not_a_manager``: refused when the account manages people or audits, judged first of all, and
    again in the account's turn (refuse_a_manager)."""
    from sqlalchemy import func
    from app.api.ecc_router import no_key_came_meanwhile, record_rotations_owed_by
    from app.core import account_limits, hold_refusals
    from app.core.admin_power import holds_admin_role
    from app.core.authorization import PermissionService
    from app.core.last_admin import removes_last_admin, why_kept
    from app.core.models import File, User, Vault
    from app.services.audit_logger import AuditLogger
    from app.services.vault_service import VaultService
    if not_a_manager:
        refuse_a_manager(db, user, locked=False)
    name, user_id = user.username, user.id
    signed = {"by": BY} if by is HOST else {}

    def refused_under_a_hold(kind, keeping, **about):
        if record_refusals:
            hold_refusals.record(db, by, kind, keeping, **about)
        else:
            db.rollback()

    # A held case about the person (its custodian) keeps the account; asked in the turn of holds and deletions,
    # before any vault row is locked, as the administrators' deletion asks it.
    keeping = hold_refusals.custodian_keeping(db, user.id)
    if keeping is not None:
        refused_under_a_hold(hold_refusals.ACCOUNT, keeping, target=user)
        raise Refused(hold_refusals.account_text(keeping) + NOTHING_DELETED, why=HELD, **suspend_instead(db, user))
    # The person's turn at the vaults they own, as the administrators' deletion takes it: none is made meanwhile.
    account_limits.take_vault_turn(db, user_id)
    owned = [vid for (vid,) in db.query(Vault.id).filter(Vault.owner_id == user.id).order_by(Vault.id).all()]
    # Every vault of theirs a hold keeps, not the first alone: the answer names each, and each is recorded.
    held = hold_refusals.owned_vaults_keeping(db, owned)
    if held:
        for vault_id, _label, keeping in held:
            refused_under_a_hold(hold_refusals.VAULT, keeping, vault_id=vault_id)
        raise Refused(hold_refusals.owned_vaults_text(held, name) + NOTHING_DELETED, why=HELD,
                      **suspend_instead(db, user))
    in_the_way = case_refusal(db, user, owned)
    if in_the_way is not None:
        db.rollback()
        raise Refused(in_the_way, why=IN_CASE, **suspend_instead(db, user))

    # Vault rows first (a rotation holding one goes on to write key rows, which lock the users they name), then the
    # account's turn at its sessions, then the last-administrator check, which locks every administrator's row.
    record_rotations_owed_by(db, user.id)
    api._sessions_turn(db, user.id)
    # Read again in the account's turn: another deletion of it that ended meanwhile leaves nothing to delete, and
    # its record is not written twice.
    if db.query(User.id).filter(User.id == user_id).first() is None:
        db.rollback()
        raise Refused(GONE_MEANWHILE.format(name=name), why=GONE)
    if not_a_manager:
        refuse_a_manager(db, user)
    if holds_admin_role(user) and removes_last_admin(db, user):
        kept = why_kept(db, user)
        db.rollback()
        raise Refused(kept + NOTHING_DELETED, why=LAST_ADMINISTRATOR)

    files, size = (db.query(func.count(File.id), func.coalesce(func.sum(File.size_bytes), 0))
                   .filter(File.vault_id.in_(owned)).one()) if owned else (0, 0)
    lost = api._account_lost_standing(db, user, actor=by, because="deleted")
    service = VaultService(db, PermissionService(db))
    logger = AuditLogger(db)
    vaults = db.query(Vault).filter(Vault.id.in_(owned)).order_by(Vault.id).all() if owned else []
    for vault in vaults:
        # None for a zero-knowledge vault without a label: its name is sealed in the browser (as delete_vault says).
        vault_name = str(vault.name) if vault.name else None
        db.add(logger.build_row(action="vault_deleted", status="success", user=by, resource_type="vault",
                                resource_id=str(vault.id), details={"vault_name": vault_name, **signed}))
    try:
        # In a few statements, not a file at a time: a person within the free limits may hold tens of thousands of
        # files. The vaults trigger refuses a held vault's deletion as its statement runs.
        service.delete_vaults_rows_at_once(owned, getattr(by, "username", None))
        from app.core import calendar_gone, rollback_markers
        calendar_gone.hold(db, user_id)                 # before the account's row, as a save of theirs takes them
        no_key_came_meanwhile(db, user_id)
        # The database's cascade deletes the account's member rows, which may leave a vault with no version-2 wrap.
        rollback_markers.mark(db, rollback_markers.PQ_ONLY_VAULTS)
        # What they organised and others are in is cancelled, not taken from them.
        calendar_gone.person_leaves(db, user_id, by)
        db.delete(user)
        db.commit()
    except Exception as exc:
        db.rollback()
        if hold_refusals.is_trigger_refusal(exc):
            raise Refused(_held_meanwhile(db, name, owned, by, record=record_refusals) + NOTHING_DELETED, why=HELD,
                          **suspend_instead(db, user))
        raise
    # The directories once the rows are gone, never before (as a vault's own deletion removes it). What could not be
    # removed is said, in the answer and in the account's record; the pruner's pass removes it later, an hour after
    # the deletion and through the same gate (app/core/deleted_vault_dirs.py).
    dirs_left = 0
    for vault_id in owned:
        service.remove_vault_dir(vault_id)
        if service._get_vault_path(vault_id).exists():
            dirs_left += 1
    logger.log_action(action="user_deleted", status="success", user=by, resource_type="user",
                      resource_id=str(user_id),
                      details={"deleted_username": name, "vaults": len(owned), "file_count": int(files),
                               "bytes": int(size), "dirs_left": dirs_left, **signed})
    api._announce_lost_standing(db, lost)
    return {"vaults": len(owned), "files": int(files), "bytes": int(size), "dirs_left": dirs_left}


HELD_MEANWHILE = "A legal hold was placed on a vault of this person's while it was being deleted."


def _held_meanwhile(db, name, owned, by=HOST, *, record: bool = True) -> str:
    """The database refused to delete a vault of ``name``'s (the vaults trigger: a hold placed after the checks above):
    the refusal recorded under each case that holds one as ``by``'s (unless ``record`` is false), as a vault's own
    deletion records it (app/api/api_server.py delete_vault), and the sentence the checks above give. Never raises."""
    from app.core import hold_refusals
    try:
        held = hold_refusals.owned_vaults_keeping(db, owned)
    except Exception:  # noqa: BLE001 -- the refusal stands without naming its case
        db.rollback()
        held = []
    if record:
        for vault_id, _label, keeping in held or [(None, None, hold_refusals.Keeping())]:
            hold_refusals.record(db, by, hold_refusals.VAULT, keeping, vault_id=vault_id)
    return hold_refusals.owned_vaults_text(held, name) if held else HELD_MEANWHILE


# --------------------------------------------------------------------------- the counts of status

def status_counts(db, now: Optional[datetime] = None) -> dict:
    """What status says of the deployment from the database's own totals, counts only (never a walk over files):
    ``people`` (``total`` accounts, ``active``, ``suspended``, and ``invited_pending``: invitations not yet used),
    ``storage`` (``used_bytes``, what the deployment's storage limit counts; ``limit_bytes``, that limit or None),
    ``vaults`` (the active vaults), and ``temporary_administrators`` (``current``: those of the open run of the
    administration on demand; ``left_over``: those of earlier runs not yet removed, app/core/run_admins.py), who are
    no people and are left out of ``people``. On a database the first start of this release has not brought up to
    date yet (status is answered before the app), none is counted apart and every account is a person, as before."""
    from sqlalchemy import func
    from app.core import run_admins
    from app.core.models import AccountInvitation, User, Vault
    from app.services import vault_service
    now = now or datetime.utcnow()
    people = db.query(func.count(User.id))
    if run_admins.column_present(db):
        people = people.filter(User.admin_run_id.is_(None))
    total = people.scalar() or 0
    active = people.filter(User.is_active == True).scalar() or 0  # noqa: E712
    pending = _pending(db.query(func.count(AccountInvitation.id)), now).scalar() or 0
    vaults = db.query(func.count(Vault.id)).filter(Vault.is_active == True).scalar() or 0  # noqa: E712
    return {"people": {"total": int(total), "active": int(active), "suspended": int(total) - int(active),
                       "invited_pending": int(pending)},
            "storage": {"used_bytes": int(vault_service.deployment_storage_used(db)),
                        "limit_bytes": vault_service.deployment_storage_limit_bytes(db)},
            "vaults": int(vaults),
            "temporary_administrators": run_admins.counts(db)}


COUNTS_FAILED = ("The database could not be read, so people, storage and vaults are not given; the rest of the "
                 "answer stands. The container's standard error says why.")
COUNTS_LATE = ("The database did not answer within {seconds:g} seconds, so people, storage and vaults are not given; "
               "the rest of the answer stands.")


def counts_from_the_database(seconds: float = COUNTS_SECONDS) -> dict:
    """status_counts read through this container's own database connection, without the web app, within
    ``seconds``: on time, the counts; late or failing (a database out of reach or slow), the same keys with None
    and ``counts_unavailable``, the sentence that says so, so that status still says which surface the web address
    serves. What went wrong is written on standard error. The runtime is set up here, on the calling thread (it sets
    the process's settings, which only its own start does); the database is read on a thread of its own, which the
    process leaves behind if it is late."""
    import threading
    import traceback

    def unavailable(why):
        return {"people": None, "storage": None, "vaults": None, "temporary_administrators": None,
                "counts_unavailable": why}
    try:
        from app.core import database
        database.initialize_consumers()
    except Exception:  # noqa: BLE001 -- the counts are not given; the rest of the answer stands
        traceback.print_exc()
        return unavailable(COUNTS_FAILED)
    read = {}

    def count():
        try:
            with database.SessionLocal() as db:
                if _on_postgres(db):
                    from sqlalchemy import text
                    db.execute(text("SELECT set_config('statement_timeout', :ms, true)"),
                               {"ms": str(COUNTS_STATEMENT_MS)})
                read["counts"] = status_counts(db)
                db.rollback()
        except Exception:  # noqa: BLE001
            read["failed"] = True
            traceback.print_exc()

    worker = threading.Thread(target=count, name="status-counts", daemon=True)
    worker.start()
    worker.join(seconds)
    if "counts" in read:
        return read["counts"]
    return unavailable(COUNTS_FAILED if read.get("failed") else COUNTS_LATE.format(seconds=seconds))
