"""Who gave an account the email address it holds, and where no link to choose a password is mailed for it.

A link to choose a password opens the account to whoever reads the mailbox. An address the account gave itself says
nothing of whose that is: a change of one's own address asks for the current password, and at most for a code typed
from the new mailbox, and whoever was signed in had both. So the account keeps, for the address it holds now:

  * ``users.email_given_for``: that somebody else gave it whose word counts (an administrator, also in an invitation,
    the server's operator, the organisation's provider), as a digest of that address: it counts for no other one, and
    again when the account goes back to it;
  * ``users.email_by_account_at``: the day the account changed to it itself, whoever set the password and however
    long ago; ``users.email_unproven_before``: the address before the first such change (NULL: none, or not known);
  * neither: typed at a sign-up, written by a user who is no administrator (one who manages users, or who invited
    somebody to a room), or from before these columns with nothing in the records.

**At a promotion** a link is mailed only to an address so given (:func:`given_by_somebody_else`): whoever wrote
another could be the one who reads it, and would be an administrator then. There whoever promotes hands the link over
in person, and is told why (api_server._address_at_promotion).

**After it** nothing is mailed there either, for "Forgot your password?" or from the Users page, until the address
has been shown to be the person's: ``users.email_waits_from``. The person signs in with the password they chose through
the link that was handed to them, and types the code sent to the address (:func:`proven_by_the_person`); or another
administrator confirms the address, or sets one, under the rule for changes to somebody's sign-in details. The page
asks once after a sign-in (``users.email_waits_told_at``) and offers it under Your account from then on. It waits again
when another administrator, or the server's operator, hands over a link or sets a password for that account
(:func:`waits_again`): whoever needs that cannot sign in, so the code typed before may have been somebody else's.

Who was an administrator before the vault kept this goes on getting links by email, except where the records show that
the account changed its address itself before it became one: from ``GRACE_DAYS`` after the upgrade, or from when
the person was asked on the page, links wait there as well. They are told at the upgrade (:func:`fill_at_upgrade`).

**An account that is no administrator's** gets its links at the address it holds, with one exception: an address it
changed to while somebody else may have known its password (app/core/password_origin.py, known_since) gets none until
that time is over: ``users.email_unproven_at``. While that is noted, a first sign-in through a provider does not find
the account by the address either (:func:`confirmed_as_theirs`). It goes when the person types a code once they have had
a password of their own for long enough, when an administrator confirms the address, or sets another one.

Written by the routes of an account's own change (:func:`change_by_the_account`) and by those that give one
(:func:`give`). Any change of the address clears the rest first (email_confirmation.address_changed, a listener on the
column). Where an administrator made that change, its record keeps that the address before was the account's own
(credential_changes.applied_email_payload), and for as long as the record counts no link is mailed to either.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import text

COLUMNS = ("email_given_for", "email_by_account_at", "email_unproven_at", "email_unproven_before", "email_waits_from",
           "email_waits_told_at")
# Added on an existing deployment with the filling, once (add_columns_once). Nullable, no default: an earlier release
# reads and writes the table without them.
DDL = ("ALTER TABLE users"
       " ADD COLUMN IF NOT EXISTS email_given_for VARCHAR(64),"
       " ADD COLUMN IF NOT EXISTS email_by_account_at TIMESTAMP,"
       " ADD COLUMN IF NOT EXISTS email_waits_from TIMESTAMP,"
       " ADD COLUMN IF NOT EXISTS email_waits_told_at TIMESTAMP")
# How long somebody who was an administrator before the upgrade goes on getting links at an address their account
# chose before it became one: so long they are told, and can show that it is theirs.
GRACE_DAYS = 14


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _address(user) -> str:
    return (getattr(user, "email", None) or "").strip()


# --------------------------------------------------------------------------- who gave it

def give(user, by=None) -> None:
    """The address ``user`` holds was given to the account by ``by`` (an account), or by the server's operator, an
    administrator's invitation or the organisation's provider (None). Call it after the address is set. One written by
    a user who is no administrator counts as given by nobody."""
    from app.core.admin_power import holds_admin_role
    from app.core.email_confirmation import mark_for
    counts = bool(_address(user)) and (by is None or holds_admin_role(by))
    user.email_given_for = mark_for(_address(user)) if counts else None


def given_by_somebody_else(user) -> bool:
    from app.core.email_confirmation import mark_for
    mark = getattr(user, "email_given_for", None)
    return (isinstance(mark, str) and bool(_address(user)) and mark == mark_for(_address(user))
            and not chosen_by_the_account(user))


def chosen_by_the_account(user) -> bool:
    """Whether the account changed to the address it holds itself, whenever that was."""
    return any(getattr(user, column, None) is not None for column in ("email_by_account_at", "email_unproven_at"))


def stands(user) -> bool:
    """Whether it did so while somebody else may have known its password."""
    return getattr(user, "email_unproven_at", None) is not None


def confirmed_as_theirs(user) -> bool:
    """Whether the vault takes the address for the person's, so that a first sign-in through a provider finds the
    account by it: it was confirmed (app/core/email_confirmation.py), and the account did not change to it while
    somebody else may have known its password. A code typed from the new mailbox then says no more of whose it is than
    the change did."""
    from app.core.email_confirmation import confirmed
    return confirmed(user) and not stands(user)


def cleared_by_a_change(user) -> None:
    """The account holds another address now, whoever changed it: what was noted of the one before says nothing of this
    one. (The listener on the column; the digest names its address itself.)"""
    user.email_by_account_at = user.email_unproven_at = user.email_unproven_before = None
    user.email_waits_from = user.email_waits_told_at = None


def change_by_the_account(user, address, now: Optional[datetime] = None, *, by_code: bool = False) -> None:
    """Give ``user`` the address (None: none) its own session asked for, in the caller's transaction and in the
    account's turn, and note it. The first address of several stays noted; one that is back to it is as it was before.
    An administrator's address that waits goes on waiting at the new one, unless the change was made with the code
    sent there (``by_code``) or goes back to an address somebody else gave."""
    from app.core import password_origin
    from app.core.email_confirmation import _folded
    now, before, own = now or _now(), user.email, chosen_by_the_account(user)
    day, known, first = user.email_by_account_at, user.email_unproven_at, user.email_unproven_before
    waiting, asked = user.email_waits_from, user.email_waits_told_at
    user.email = address                                    # the listener clears the notes
    if _folded(address) != _folded(before):
        first = (first if own else before) or None
        shown = by_code
        if first and _folded(address) == _folded(first):
            day = known = first = None
            shown = by_code or given_by_somebody_else(user)
        else:
            day, by_the_person = now, waiting is not None and by_code
            known = None if by_the_person or password_origin.known_since(user, now) is None else now
        if shown:
            waiting = asked = None
    user.email_by_account_at, user.email_unproven_at, user.email_unproven_before = day, known, first
    user.email_waits_from, user.email_waits_told_at = waiting, asked


# --------------------------------------------------------------------------- an administrator's address, until shown

def waits(user) -> bool:
    """Whether the vault waits to be shown that the address of ``user``, an administrator, is the person's: links stop
    going there now, or on the day it says."""
    from app.core.admin_power import holds_admin_role
    return getattr(user, "email_waits_from", None) is not None and holds_admin_role(user)


def becomes_an_administrator(user, now: Optional[datetime] = None) -> bool:
    """``user`` is being made an administrator, in the caller's transaction and the account's turn: nothing is mailed
    to an address nobody else gave until it has been shown to be the person's. Returns whether it waits now."""
    user.email_waits_from = user.email_waits_told_at = None
    if _address(user) and not given_by_somebody_else(user):
        user.email_waits_from = now or _now()
    return user.email_waits_from is not None


def waits_again(user, now: Optional[datetime] = None) -> None:
    """Somebody else sets a password for ``user`` or hands over a link: where that is an administrator, the address
    waits to be shown again."""
    from app.core.admin_power import holds_admin_role
    if holds_admin_role(user):
        becomes_an_administrator(user, now)


def no_link_by_mail(user, now: Optional[datetime] = None) -> bool:
    """Whether no link to choose a password is mailed to the address ``user`` holds."""
    from app.core import password_origin
    from app.core.admin_power import holds_admin_role
    if not holds_admin_role(user):
        return stands(user) and password_origin.known_since(user, now) is not None
    if waits(user):
        return user.email_waits_from <= (now or _now())
    return stands(user)


def can_be_proven_now(user) -> bool:
    """Whether a code typed from the mailbox would show that the address is the person's. For an administrator's that
    waits: whoever is signed in chose the password through the link that was handed over. Otherwise once the person has
    had a password of their own for as long as password_origin counts."""
    from app.core import password_origin
    return bool(_address(user)) and (waits(user) or (stands(user) and password_origin.known_since(user) is None))


def a_code_does_something(user) -> bool:
    """Whether a code typed from the mailbox would change anything now: it confirms the address, or shows that it is
    the person's."""
    from app.core.email_confirmation import confirmed
    return not confirmed(user) or can_be_proven_now(user)


def shown_to_be_theirs(user) -> None:
    """Links are mailed to the address of ``user`` again, and a provider's sign-in may find the account by it. Who gave
    it stays noted, for the next promotion."""
    user.email_unproven_at = user.email_waits_from = user.email_waits_told_at = None


def proven_by_the_person(user) -> None:
    """The person typed the code sent to the address the account holds."""
    if can_be_proven_now(user):
        shown_to_be_theirs(user)


def told(user, now: Optional[datetime] = None) -> None:
    """The person was asked on the page whether the address is theirs: it does not ask again by itself, and links stop
    going there now where they were to stop later."""
    now = now or _now()
    if waits(user):
        user.email_waits_told_at = now
        user.email_waits_from = min(user.email_waits_from, now)


# --------------------------------------------------------------------------- the accounts from before, at the upgrade

# The audit rows that say who gave an account an address.
_ACTIONS = ("user_created", "user_updated", "USER_UPDATED", "credential_change_approved", "self_account_update",
            "email_change_confirmed", "email_confirmed")
# A mark that the vault confirmed an address is written with what confirmed it, and its audit row right after.
_WITH = timedelta(seconds=60)


def _records(db, administrators) -> dict:
    """{account id (str): (own, given, vouched)} from the audit rows in the table, oldest first: ``own`` the day of the
    first change to an address the account made since somebody else gave it one, the day of the last such change and the
    address before the first (None: named neither there nor in a change to its sign-in details); ``given`` when an
    administrator (the ids ``administrators``) or the server's operator gave it one, with nothing of its own since;
    ``vouched`` when the address it held was last confirmed, by a code or an administrator."""
    from app.core import credential_changes as cc
    from app.core.models import AuditLog, CredentialChange
    own, given, vouched, by_an_administrator, held = {}, {}, {}, {}, {}
    at_a_change = {}                            # {account id: [(when, the address it held from then on), ...]}
    for account, when, payload in db.query(CredentialChange.target_user_id, CredentialChange.applied_at,
                                           CredentialChange.payload).filter(
            CredentialChange.applied_at.isnot(None)).order_by(CredentialChange.applied_at):
        kept = payload if isinstance(payload, dict) else {}
        address = kept.get("new_email") or kept.get("email_at_change")
        if isinstance(address, str):
            at_a_change.setdefault(str(account), []).append((when, address))
    rows = (db.query(AuditLog.action, AuditLog.user_id, AuditLog.username, AuditLog.resource_id, AuditLog.details,
                     AuditLog.timestamp)
            .filter(AuditLog.action.in_(_ACTIONS), AuditLog.status == "success", AuditLog.timestamp.isnot(None))
            .order_by(AuditLog.timestamp, AuditLog.id).yield_per(2000))
    for action, actor, name, resource, details, when in rows:
        details = details if isinstance(details, dict) else {}
        actor, before, after = str(actor) if actor is not None else None, None, None
        if action in ("self_account_update", "email_change_confirmed"):
            if action == "self_account_update" and "email" not in (details.get("fields") or []):
                continue
            account, themselves, before, after = actor, True, details.get("old_email"), details.get("new_email")
        elif action == "email_confirmed":
            account = resource if details.get("method") == "administrator" else actor
            if account:
                vouched[account] = when
                if details.get("method") == "administrator":
                    by_an_administrator[account] = when
            continue
        else:
            account, themselves = resource, False
            if action in ("user_updated", "USER_UPDATED"):
                changes = details.get("changes")
                if not (isinstance(changes, dict) and "email" in changes):
                    continue
                themselves = actor is not None and actor == account
                if isinstance(changes["email"], dict):
                    before, after = changes["email"].get("old"), changes["email"].get("new")
            elif action == "credential_change_approved" and (
                    details.get("kind") != "email"
                    or when - by_an_administrator.get(account, datetime.min) <= _WITH):
                continue                        # no address, or a confirmation of the one the account held
        if not account:
            continue
        if themselves:
            if before is None and account not in own:
                before = held.get(account) or next(
                    (address for at, address in reversed(at_a_change.get(account, ())) if at < when), None)
            first, _last, named = own.get(account) or (when, when, before)
            own[account] = (first, when, named)
            given.pop(account, None)
        else:
            own.pop(account, None)
            given.pop(account, None)
            if actor in administrators or (actor is None and name == cc.HOST_OPERATOR):
                given[account] = when
        held[account] = after
    return {account: (own.get(account), given.get(account), vouched.get(account))
            for account in {*own, *given, *vouched}}


def _rows_gone_until(db) -> datetime:
    """The time up to which rows may be missing from the audit table: moved into the archive, or deleted."""
    from app.core import password_origin
    from app.core.config import settings
    from app.core.models import AuditArchiveBlock, AuditLog
    from app.core.table_presence import has_table
    gone = [datetime.min]
    if has_table(db, AuditArchiveBlock.__tablename__):
        gone += [last + timedelta(hours=1) for (last,) in db.query(AuditArchiveBlock.last_hour).order_by(
            AuditArchiveBlock.last_hour.desc()).limit(1)]
    for details, when in db.query(AuditLog.details, AuditLog.timestamp).filter(
            AuditLog.action == "retention_pruned", AuditLog.resource_id == password_origin._AUDIT_JOB,
            AuditLog.timestamp.isnot(None)):
        gone.append(password_origin._parse_iso(details.get("newest") if isinstance(details, dict) else None) or when)
    days = getattr(settings, "audit_log_retention_days", 0)
    if isinstance(days, int) and not isinstance(days, bool) and days > 0:
        gone.append(_now() - timedelta(days=days))
    return max(gone)


def _made_with(db, administrators) -> dict:
    """{account id: digests of the addresses it was made with}, where whoever wrote it counts: an administrator's (the
    ids ``administrators``) or the host's invitation, or the provider at the first sign-in."""
    from app.core.email_confirmation import mark_for
    from app.core.models import AccountInvitation, ExternalIdentity
    from app.core.table_presence import has_table
    found = {}
    if has_table(db, AccountInvitation.__tablename__):
        for account, address, by, host in db.query(
                AccountInvitation.accepted_user_id, AccountInvitation.email, AccountInvitation.created_by,
                AccountInvitation.made_by_host).filter(AccountInvitation.accepted_user_id.isnot(None),
                                                       AccountInvitation.email.isnot(None)):
            if host or str(by) in administrators:
                found.setdefault(account, set()).add(mark_for(address))
    if has_table(db, ExternalIdentity.__tablename__):
        for account, address in db.query(ExternalIdentity.user_id, ExternalIdentity.email_at_link).filter(
                ExternalIdentity.linked_by == "jit", ExternalIdentity.email_at_link.isnot(None)):
            found.setdefault(account, set()).add(mark_for(address))
    return found


def fill_at_upgrade(db, now: Optional[datetime] = None) -> int:
    """Note for every account that is there already what its own row and the audit rows say of who gave it the address
    it holds, in the caller's transaction; returns how many changed to it themselves.

    Given by somebody else: the account was made with it (_made_with; or the vault confirmed it as an administrator made
    the account), or an administrator's change of it is the last there is, with no later row gone. Of the account's own:
    its change is the last. Neither where the rows do not reach. An own change made while somebody else may have known
    the password, a time that still runs (password_origin.known_since), is noted as such.

    And who is an administrator by now, made one after such a change, is to show that the address is theirs, from
    GRACE_DAYS on: links go there until then, and they are told (to_be_told). Not where the record of who
    made them one is missing (the first administrator, those of long standing), nor for an address they changed to as an
    administrator. One read of each table, and writes of a thousand accounts at a time."""
    from types import SimpleNamespace
    from app.core import password_origin
    from app.core.admin_power import holds_admin_role
    from app.core.email_confirmation import _folded, confirmed, mark_for
    from app.core.models import AdminGrant, User
    db.flush()
    administrators = {str(i) for i, role in db.query(User.id, User.role).all()
                      if holds_admin_role(SimpleNamespace(role=role))}
    now, records, gone = now or _now(), _records(db, administrators), _rows_gone_until(db)
    made_with = _made_with(db, administrators)
    made_one = dict(db.query(AdminGrant.user_id, AdminGrant.granted_at).all())
    names = ("id", "email", "role", "created_at", "created_by", "email_confirmed_at", "email_confirmed_for",
             "password_hash", "password_set_by", "password_set_by_other_at", "password_set_by_other_ended_at",
             "password_known_since", "password_nobody_knows")
    changes, themselves = [], 0
    for row in db.query(*(getattr(User, name) for name in names)).filter(User.email.isnot(None)).all():
        user = SimpleNamespace(**dict(zip(names, row)))
        own, given, vouched = records.get(str(user.id)) or (None, None, None)
        marked = user.email_confirmed_at if confirmed(user) else None
        note = {"id": user.id}
        if own is not None:
            first, last, before = own
            if before and _folded(before) == _folded(user.email):
                continue                                # it is back at the one it had
            if marked is not None and marked > max(last, vouched or last) + _WITH:
                continue                                # somebody gave it one since, in a row that is gone
            themselves += 1
            note |= {"email_by_account_at": last, "email_unproven_before": (before or "").strip() or None}
            known = password_origin.known_since(user, now)
            if known is not None and last >= known:
                note["email_unproven_at"] = last
            granted = made_one.get(user.id)
            if holds_admin_role(user) and ((granted is not None and first < granted) or "email_unproven_at" in note):
                note["email_waits_from"] = now + timedelta(days=GRACE_DAYS)
        elif (mark_for(user.email) in made_with.get(user.id, ())
              or (marked is not None and str(user.created_by) in administrators
                  and user.created_at is not None and abs(marked - user.created_at) <= _WITH
                  and not (vouched is not None and abs(vouched - marked) <= _WITH))
              or (given is not None and (given > gone or (marked is not None and abs(marked - given) <= _WITH)))):
            note["email_given_for"] = mark_for(user.email)
        else:
            continue
        changes.append(note)
    alike = {}
    for note in changes:
        alike.setdefault(tuple(sorted(note)), []).append(note)
    for notes in alike.values():
        for start in range(0, len(notes), 1000):
            db.bulk_update_mappings(User, notes[start:start + 1000])
    db.expire_all()
    return themselves


def columns_exist(db) -> bool:
    return db.execute(text(
        "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name = 'users' AND column_name = 'email_waits_from'")).first() is not None


def add_columns_once(db, now: Optional[datetime] = None) -> Optional[int]:
    """On a deployment whose ``users`` table has no such columns yet, add them and fill them (fill_at_upgrade) in the
    caller's transaction, after the columns of app/core/password_origin.py, which the filling reads. None when they were
    there already: filled once, when they are added."""
    if columns_exist(db):
        return None
    db.execute(text("SET LOCAL lock_timeout = 0"))
    db.execute(text(DDL))
    return fill_at_upgrade(db, now)


def to_be_told(db, now: Optional[datetime] = None) -> list:
    """The administrators whose links go on for some days yet (fill_at_upgrade), as (id, username, address, the one
    before it, the day they changed to it, the day the links stop): each is told, and so are the others."""
    from app.core.admin_power import holds_admin_role
    from app.core.models import User
    rows = (db.query(User).filter(User.email_waits_from > (now or _now()), User.email.isnot(None),
                                  User.is_active.is_(True)).order_by(User.username).all())
    return [(user.id, user.username, user.email, user.email_unproven_before, user.email_by_account_at,
             user.email_waits_from)
            for user in rows if holds_admin_role(user)]
