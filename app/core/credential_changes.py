"""Changes an administrator makes to someone else's sign-in credentials, and the rule on them.

These changes count, each as one change:
  * a password set by the administrator;
  * a password reset link, copied or emailed;
  * a second-factor reset;
  * an email address change;
  * an SSH key added to the account;
  * a passkey removed from it.
A password and a reset link may take the account's passkeys and other second factors with them
(takes_the_factors): that is one change still.

One such change may be made to an account within 14 days. A second change in that window, by the same
administrator or any other, is not made: it is held as a request that a DIFFERENT administrator must
approve, and it expires after 7 days. With no other administrator who could approve it, the second
change is refused, and the person who runs the server can make it on the host (``dockvault.py
accounts``), where it is recorded as the host operator's.

A different administrator means one independent of the change (refusal_reason in app/core/independence.py,
the rule compliance access shares, with the records in app/core/admin_grants.py). The approver:
  0. is not the person whose account the change is for. With nobody else who may approve, a second
     change to an administrator's own account is refused, and only the host tool can make it;
  1. is not the administrator who asked;
  2. made no credential change to that account (asked for one that was made, or approved one) in the
     14 days before the request, or since. Otherwise the administrator who made the first change could
     approve the second through someone else's request: make an administrator account, ask as it, and
     approve as themselves;
  3. is not in the lineage of the one who asked, and the one who asked is not in theirs: neither made
     the other an administrator, directly or through administrators they made;
  4. had been an administrator for at least 14 days when the request was made. An administrator from
     before these records existed, and the first one the server set up, count as long-standing. This
     closes what the lineage alone cannot: two accounts one administrator made for the purpose (neither
     in the other's lineage), and an administrator whose maker was demoted or deleted;
  5. holds a password they set themselves (app/core/password_origin.py). Whoever set an administrator's
     password could otherwise sign in as them and approve their own change: set an ordinary user's
     password, wait for another administrator to promote that user, and approve as them. (A promotion
     takes such a password back as well; an administrator created with one keeps it until they set their
     own.) It has been theirs for 14 days, and nobody else, the host operator included, changed their
     sign-in details in that time: whoever set the password could sign in as them and replace it with
     one that counts as theirs;
  6. could not have signed in as the one who asked when they asked: the same trick with the roles the
     other way round (could_sign_in_as, kept with the request). Nor as whoever made that one an
     administrator, made their account or changed how they sign in, in the 14 days before: each of those
     acts keeps who could have done it in whose name (made_as), as the account in between may be gone.
With nobody left who may approve, the host tool can.

Only an administrator's second change is held. A user given the permission to manage users can make
a first change to an ordinary user's account, but a second one within the window is refused when asked
for (NotAnAdministrator): an approval needs the one who asked to be an administrator who can act, so
nobody could ever approve it, and it would only have waited seven days to expire.

And the administrator who asked must still be one who can act (can_approve) when it is approved. An
administrator who is demoted, deactivated, locked by an administrator or deleted has every request
they have open withdrawn at that moment (withdraw_open), and a request whose asker is no longer an
active administrator is never approved. Rules 2 and 3 read what stood when the request was held
(snapshot, kept on the held row) as well as what stands at approval, and refuse if either does:
demoting or deleting the one who asked erases their lineage and the record of their earlier change,
which would otherwise clear the way for the administrator who made them.

The residual, accepted: someone who creates several administrator accounts and waits 14 days can then
approve their own changes through them, and so can someone who has kept a colleague's account for 14 days.
Every step of that is visible: every administrator is told when
an administrator is created or promoted, and the user is told of every change to their sign-in
details, held or made. A stricter rule (no maker in common) would leave a deployment whose first
administrator made all the others with no approver but the host tool.

Why: moving an account's email address and then resetting its password takes two credential changes. One
administrator acting alone, or one whose session was stolen, can no longer make both. A lock is deliberately
not part of it: the account keeps working while a request waits, because a hostile administrator could
otherwise lock anyone out by asking.

A new password and the second factors are one change where the administrator asks for both in one step. In
two steps the second waited for somebody else, and where there is one administrator it was refused: whoever
had stolen a password and added a passkey stayed in the account after either step alone. So one administrator
can open an account that has a second factor. The person is told at once, in the app and by email, the
account's key for zero-knowledge vaults is held (app/core/envelope_hold.py), and the change is on record.

A person changing their own credentials is not affected, and nothing here is consulted for it.

This module holds the rule and the records. It never commits: each caller adds what it builds to its
own transaction, so a change and its record land together or not at all. The routes that apply a
change (and the approval that applies a held one) live in app/api/api_server.py and call
:func:`decide` first.
"""
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set

from app.core import account_targets, password_origin
from app.core.admin_power import holds_admin_role
from app.core.models import CredentialChange, RoleEnum, User
# The rule on who may approve, and its reasons, are shared with compliance access (app/core/independence.py).
from app.core.independence import (  # noqa: F401 -- these names are this module's as well
    ASKED, BECAME_ADMIN_AFTER, CHANGED_ACCOUNT, CHANGED_REQUESTER, MADE_BY_REQUESTER, MADE_REQUESTER, NEW_ADMIN,
    OWN_ACCOUNT, PASSWORD_NOT_OWN, REQUESTER_GONE, SIGN_IN_CHANGED, TENURE, refusal_reason, sign_in_refusals)

WINDOW = timedelta(days=14)
HOLD = timedelta(days=7)

# The name the records, the audit log and the notifications use for whoever runs the server, acting
# through `dockvault.py accounts`. A username may not contain '@', so no account can carry it.
HOST_OPERATOR = "operator@host"

PASSWORD = "password"
RESET_LINK = "reset_link"
SECOND_FACTOR = "second_factor"
EMAIL = "email"
SSH_KEY = "ssh_key"
PASSKEY = "passkey"

# What each kind is called in a list, and the verb phrase a sentence uses ("alice asked to ...").
KIND_LABELS = {
    PASSWORD: "New password",
    RESET_LINK: "Password reset link",
    SECOND_FACTOR: "Second factor reset",
    EMAIL: "Email address change",
    SSH_KEY: "SSH key added",
    PASSKEY: "Passkey removed",
}
KIND_PHRASES = {
    PASSWORD: "set a new password",
    RESET_LINK: "create a password reset link",
    SECOND_FACTOR: "reset the second factor",
    EMAIL: "change the email address",
    SSH_KEY: "add an SSH key",
    PASSKEY: "remove a passkey",
}


def account_target(kind: str) -> str:
    """The tab of Your account on which its owner sees what a change of this kind changed: what its notice opens."""
    return {EMAIL: account_targets.PROFILE, SSH_KEY: account_targets.SFTP}.get(kind, account_targets.SIGN_IN)

MADE = "made"            # applied at once: the first change in the window
HELD = "held"            # waiting for another administrator
APPROVED = "approved"    # held, then approved and applied
DENIED = "denied"        # held, then turned down by another administrator
WITHDRAWN = "withdrawn"  # held, then taken back by the administrator who asked
EXPIRED = "expired"      # held, and nobody decided within HOLD
APPLIED = (MADE, APPROVED)


class NotAnAdministrator(Exception):
    """A second change in the window, asked for by someone who is not an administrator who can act: a
    user given the permission to manage users. Only an administrator's request is held for another's
    approval, and an approval checks that the one who asked is still an administrator who can act, so a
    request of theirs could never be approved: it is refused when asked for instead. Carries the change
    that opened the window."""

    def __init__(self, last_change: CredentialChange):
        super().__init__("only an administrator may ask for a second change")
        self.last_change = last_change


class NoApprover(Exception):
    """A second change in the window, and no administrator other than the one asking could approve
    it. Carries the change that opened the window, and why each other administrator who can sign in
    may not approve: ``refusals`` is [(username, reason)], empty when there is no such administrator."""

    def __init__(self, last_change: CredentialChange, refusals=None):
        super().__init__("no other administrator can approve")
        self.last_change = last_change
        self.refusals = list(refusals or [])


def utcnow() -> datetime:
    """Now as these columns store it: UTC with no time zone attached."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def is_confirmation(kind: str, payload) -> bool:
    """Whether a change of ``kind`` with ``payload`` is an administrator's confirmation of the address the
    account holds: recorded as a change to the email address (it is counted and held like one), and changing no
    address. A request says ``confirm``; what an applied one keeps says ``confirmed_only``."""
    payload = payload or {}
    return kind == EMAIL and bool(payload.get("confirm") or payload.get("confirmed_only"))


# A new password, or a reset link, that takes the account's passkeys and other second factors with it: what a
# request says, and what an applied change keeps.
REMOVE_SECOND_FACTORS = "remove_second_factors"
SECOND_FACTORS_REMOVED = "second_factors_removed"


# The changes an administrator makes to put out somebody who has got into the account: beside each that waits or is
# refused, the page and the server name what works at once, a lock.
AGAINST_A_STRANGER = (PASSWORD, RESET_LINK, SECOND_FACTOR, PASSKEY)


def takes_the_factors(kind: str, payload) -> bool:
    """Whether a change of ``kind`` with ``payload`` is a password or a reset link that also removes the account's
    passkeys and other second factors: one change to its sign-in details, counted, held and approved as one."""
    payload = payload or {}
    return kind in (PASSWORD, RESET_LINK) and bool(payload.get(REMOVE_SECOND_FACTORS)
                                                   or payload.get(SECOND_FACTORS_REMOVED))


def what_of(change) -> tuple:
    """(kind, payload) of a recorded change, for :func:`label`, :func:`phrase` and :func:`request_label`."""
    return change.kind, getattr(change, "payload", None)


def label(kind: str, payload=None) -> str:
    if is_confirmation(kind, payload):
        return "Email address confirmed"
    named = KIND_LABELS.get(kind, kind)
    return f"{named}, second factors removed" if takes_the_factors(kind, payload) else named


def phrase(kind: str, payload=None) -> str:
    """What a change does, as it reads after "asked to": "change the email address". ``payload``, where the
    caller has it, tells a confirmation of the address from a change of it."""
    if is_confirmation(kind, payload):
        return "confirm the email address"
    said = KIND_PHRASES.get(kind, "change sign-in details")
    return f"{said} and remove the passkeys and other second factors" if takes_the_factors(kind, payload) else said


def request_label(kind: str, payload=None) -> str:
    """What a request waiting for approval asks for, as a heading: "Add an SSH key". A change that
    was made is named by label() instead ("SSH key added")."""
    text = phrase(kind, payload)
    return text[:1].upper() + text[1:]


def last_applied(db, target_id, now: Optional[datetime] = None) -> Optional[CredentialChange]:
    """The newest change applied to this account within the window, or None."""
    now = now or utcnow()
    return (db.query(CredentialChange)
            .filter(CredentialChange.target_user_id == target_id,
                    CredentialChange.status.in_(APPLIED),
                    CredentialChange.applied_at.isnot(None),
                    CredentialChange.applied_at > now - WINDOW)
            .order_by(CredentialChange.applied_at.desc())
            .first())


def email_changes_in_window(db, target_id, now: Optional[datetime] = None) -> List[CredentialChange]:
    """The email address changes an administrator (or the host operator) applied to this account within
    the window, oldest first. Their ``payload`` keeps the address before and after (see
    applied_email_payload), which a self-service reset link reads: within the window it goes to the
    address the account had before (app/api/api_server.py, _self_service_reset_destination). A confirmation of
    the address the account holds is recorded among them and moved no address: it is not one of these."""
    now = now or utcnow()
    rows = (db.query(CredentialChange)
            .filter(CredentialChange.target_user_id == target_id,
                    CredentialChange.kind == EMAIL,
                    CredentialChange.status.in_(APPLIED),
                    CredentialChange.applied_at > now - WINDOW)
            .order_by(CredentialChange.applied_at.asc())
            .all())
    return [row for row in rows if not is_confirmation(EMAIL, row.payload)]


def applied_email_payload(result: dict) -> dict:
    """What an applied email change keeps, from what applying it returned: the address before and the
    address after. Kept for the window only; the periodic prune deletes the row after it."""
    result = result or {}
    kept = {"previous_email": result.get("old_email"), "new_email": result.get("new_email")}
    if result.get("confirmed_only"):
        kept["confirmed_only"] = True       # the address stayed: an administrator vouched for it (is_confirmation)
    if result.get("old_unproven"):
        # The address before was put there by the account while somebody else may have known its password
        # (app/core/unproven_address.py): no link goes back there.
        kept["old_unproven"] = True
    if result.get("old_chosen"):
        # Put there by the account itself, whenever that was: whoever is made an administrator in the window chooses a
        # new password (app/core/password_at_promotion.py).
        kept["old_chosen"] = True
    return kept


def applied_payload(kind: str, email_before, result: dict) -> dict:
    """What an applied change keeps for the window, from the account's address just before it was applied
    and what applying it returned. An email change keeps the address before and after
    (applied_email_payload); any other change, the address the account had (``email_at_change``), and whether it
    took the account's second factors with it (takes_the_factors).

    The address before the change is where the code that releases the account's encryption-key envelope
    goes during the hold the change starts (app/core/envelope_hold.py), and where a notice about the
    account's encryption key also goes: not the address the account has later, which whoever made the
    change could have moved through the account's own settings, with the password they set."""
    if kind == EMAIL:
        return applied_email_payload(result)
    kept = {"email_at_change": email_before}
    if (result or {}).get(SECOND_FACTORS_REMOVED):
        kept[SECOND_FACTORS_REMOVED] = True
    return kept


def address_before(change: CredentialChange) -> Optional[str]:
    """The account's email address just before ``change`` was applied: for an email change the address it
    replaced, for any other the address the account had. An empty string when it had none. None when the
    row does not say: a change other than an email change applied before 0.34.0 kept no address."""
    payload = change.payload or {}
    key = "previous_email" if change.kind == EMAIL else "email_at_change"
    if key not in payload:
        return None
    return (payload.get(key) or "").strip()


def first_applied(db, target_id, now: Optional[datetime] = None) -> Optional[CredentialChange]:
    """The oldest change applied to this account within the window, or None."""
    now = now or utcnow()
    return (db.query(CredentialChange)
            .filter(CredentialChange.target_user_id == target_id,
                    CredentialChange.status.in_(APPLIED),
                    CredentialChange.applied_at.isnot(None),
                    CredentialChange.applied_at > now - WINDOW)
            .order_by(CredentialChange.applied_at.asc())
            .first())


def window_ends(change: CredentialChange) -> Optional[datetime]:
    """When a further change to that account stops needing approval."""
    return change.applied_at + WINDOW if change.applied_at else None


def can_approve(admin) -> bool:
    """An administrator who could sign in and approve: active, and not locked by an administrator.
    A lock that wrong passwords armed runs out by itself, so it does not count here."""
    from app.services.auth_service import admin_locked
    return (holds_admin_role(admin)
            and getattr(admin, "is_active", None) is not False
            and not admin_locked(admin))


# Why an administrator may not approve a held request (refusal_reason, in app/core/independence.py, with the
# reasons ASKED .. SIGN_IN_CHANGED in the order they are checked). Each is said in plain words on the Users
# page, in the refusal of an approval (403), and in the refusal of a second change nobody may approve (409):
# see app/api/api_server.py.


def changers(db, target_id, since: datetime) -> Set:
    """The administrators who made a credential change to ``target_id`` applied after ``since``: who
    asked for it, and, for a held change that was approved, who approved it. Either one made it happen."""
    rows = (db.query(CredentialChange.requested_by_id, CredentialChange.decided_by_id, CredentialChange.status)
            .filter(CredentialChange.target_user_id == target_id,
                    CredentialChange.status.in_(APPLIED),
                    CredentialChange.applied_at.isnot(None),
                    CredentialChange.applied_at > since)
            .all())
    out = set()
    for requested_by, decided_by, status in rows:
        if requested_by is not None:
            out.add(requested_by)
        if status == APPROVED and decided_by is not None:
            out.add(decided_by)
    return out


def could_sign_in_as(db, account_id, at: datetime) -> Set:
    """The administrators who could have signed in as ``account_id`` around ``at``, and so have asked in its name: in
    the 14 days before, who changed its sign-in details, set a password it held then (or holds still), made or invited
    it, or made it an administrator; and whoever could have signed in as one of those. A change, an administrator's
    record and an account keep the last ones from when they were made (made_as): the account in between may be deleted
    by now, and its records with it. A request keeps what is found when it is made: a change's record is deleted 14
    days after it."""
    from app.core import admin_grants
    since = at - WINDOW
    found, look = set(), {account_id} - {None}
    while look:
        people, kept = set(), []
        for asked, decided, snapshot_kept in (
                db.query(CredentialChange.requested_by_id, CredentialChange.decided_by_id,
                         CredentialChange.approval_snapshot)
                .filter(CredentialChange.target_user_id.in_(look), CredentialChange.status.in_(APPLIED),
                        CredentialChange.applied_at > since).all()):
            people |= {asked, decided}
            kept.append(snapshot_kept)
        for account in db.query(User).filter(User.id.in_(look)).all():
            if password_origin.is_set_by_other(account) or password_origin.set_by_other_ended_since(account, since):
                people.add(account.password_set_by)
            if account.created_at is not None and account.created_at > since:
                people.add(account.created_by)
                kept.append(account.made_as)
        for grant in admin_grants.of(db, look).values():
            if admin_grants.granted_after(grant, since):
                people.add(grant.granted_by_id)
                kept.append(grant.made_as)
        people |= {uuid.UUID(one) for k in kept if k for one in (k.get("requester"), *(k.get("asked_as") or ())) if one}
        look = people - found - {None}
        found |= look
    return found


def kept_askers(db, account_id, at: datetime) -> List[str]:
    """could_sign_in_as() as a request keeps it."""
    return sorted(str(x) for x in could_sign_in_as(db, account_id, at))


def made_as(db, maker_id, at: datetime, kept: Optional[dict] = None) -> Optional[dict]:
    """What a change applied at once, an administrator's record and an account keep of who made them (could_sign_in_as).
    None: nobody with an account did (the host operator, or somebody who signed up). ``kept``: what an invitation
    kept of its maker when it was made, counted beside it: whoever made it then may hold its link, however long
    after it is accepted, and the maker's account may be gone by then."""
    if maker_id is None:
        return kept
    askers = set(kept_askers(db, maker_id, at)) | set((kept or {}).get("asked_as") or ())
    return {"requester": str(maker_id), "asked_as": sorted(askers)}


def refusals(db, requester_id, *, target_id=None, requested_at: Optional[datetime] = None,
             now: Optional[datetime] = None) -> Dict:
    """{administrator: why they may not approve, or None when they may} for every administrator other
    than ``requester_id`` who could sign in, for a change to ``target_id`` asked for at ``requested_at``
    (default now). Without ``target_id`` the changes already made to an account are not looked at."""
    from app.core import admin_grants
    now = now or utcnow()
    requested_at = requested_at or now
    admins = [a for a in db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
              if a.id != requester_id and can_approve(a)]
    grants = admin_grants.of(db, [a.id for a in admins] + [requester_id])
    changed = changers(db, target_id, min(requested_at, now) - WINDOW) if target_id is not None else set()
    sign_in = sign_in_refusals(db, admins, now)
    asked_as = could_sign_in_as(db, requester_id, requested_at)
    return {a: refusal_reason(a.id, requester_id=requester_id, approver_grant=grants.get(a.id),
                              requester_grant=grants.get(requester_id), changed=changed,
                              requested_at=requested_at, target_id=target_id,
                              approver_sign_in=sign_in[a.id]) or (CHANGED_REQUESTER if a.id in asked_as else None)
            for a in admins}


def snapshot(db, *, requester_id, target_id, requested_at: datetime) -> dict:
    """What rules 2 and 3 read about a request, as it stands when it is held, for the held row to keep:
    the administrator who asked, their lineage (who made them one, and so on), who could have asked in
    their name (could_sign_in_as), and the administrators who made a change to the account in the 14 days
    before (changers). Ids as strings.

    Demoting the one who asked deletes their lineage, and deleting them deletes it and the name on
    their earlier change, so the records at approval time alone would no longer refuse the
    administrator who made them."""
    from app.core import admin_grants
    grant = admin_grants.of(db, [requester_id]).get(requester_id) if requester_id is not None else None
    return {"requester": str(requester_id) if requester_id is not None else None,
            "lineage": [str(x) for x in ((grant.lineage or []) if grant is not None else [])],
            "asked_as": kept_askers(db, requester_id, requested_at),
            "changed": sorted(str(x) for x in changers(db, target_id, requested_at - WINDOW))}


def _held_refusal(change: CredentialChange, approver_id, *, approver_grant, requester_grant, requester,
                  changed: Set, approver_sign_in: Optional[str]) -> Optional[str]:
    """Why ``approver_id`` may not approve the held ``change``: the rules against the records as they
    stand (refusal_reason, with ``requester`` the account that asked, None when it is gone, ``changed``
    changers() now, and what sign_in_refusals() says of the approver), then against the
    snapshot kept when it was held. None when neither refuses."""
    # The one who asked must still be an administrator who can act. Deleted, their id on the request
    # is gone (NULL) and there is no account to read.
    if requester is None or not can_approve(requester):
        return REQUESTER_GONE
    reason = refusal_reason(approver_id, requester_id=change.requested_by_id, approver_grant=approver_grant,
                            requester_grant=requester_grant, changed=changed,
                            requested_at=change.requested_at, target_id=change.target_user_id,
                            approver_sign_in=approver_sign_in)
    if reason is not None:
        return reason
    # What was kept when it was held. (The asker is the one the request names, checked above; while
    # they can act, it is the same account. An approver the asker made is refused by the approver's own
    # record, which only a new grant after the request replaces, and that is refused by rule 4.)
    kept = change.approval_snapshot or {}
    if str(approver_id) in (kept.get("lineage") or []):
        return MADE_REQUESTER
    if str(approver_id) in (kept.get("changed") or []):
        return CHANGED_ACCOUNT
    if str(approver_id) in (kept.get("asked_as") or []):
        return CHANGED_REQUESTER
    return None


def _held_context(db, change: CredentialChange, approver_ids: Iterable, now: datetime):
    """(grants, the account that asked or None, changers now) for judging approvers of ``change``."""
    from app.core import admin_grants
    requested_at = change.requested_at or now
    requester = db.get(User, change.requested_by_id) if change.requested_by_id is not None else None
    grants = admin_grants.of(db, list(approver_ids) + [change.requested_by_id])
    return grants, requester, changers(db, change.target_user_id, min(requested_at, now) - WINDOW)


def held_refusals(db, change: CredentialChange, now: Optional[datetime] = None) -> Dict:
    """{administrator: why they may not approve the held ``change``, or None when they may} for every
    administrator who could sign in, other than the one who asked (approval_refusal, for each)."""
    now = now or utcnow()
    admins = [a for a in db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
              if a.id != change.requested_by_id and can_approve(a)]
    grants, requester, changed = _held_context(db, change, [a.id for a in admins], now)
    sign_in = sign_in_refusals(db, admins, now)
    return {a: _held_refusal(change, a.id, approver_grant=grants.get(a.id),
                             requester_grant=grants.get(change.requested_by_id), requester=requester,
                             changed=changed, approver_sign_in=sign_in[a.id])
            for a in admins}


def approvers(db, requester_id, change: Optional[CredentialChange] = None, *, target_id=None,
              now: Optional[datetime] = None) -> List[User]:
    """The administrators who could approve a change asked for by ``requester_id``: able to sign in,
    and independent of it (the module docstring's rules). With ``change``, the change held (judged as
    approval_refusal judges it); with ``target_id``, a change to that account asked for now."""
    if change is not None:
        found = held_refusals(db, change, now=now)
    else:
        found = refusals(db, requester_id, target_id=target_id, now=now)
    return [a for a, reason in found.items() if reason is None]


# What the Users page says before one of two administrators changes how the other signs in. "At least": a new password
# or a reset link counts until 14 days after the other chose a password of their own. The host (dockvault.py accounts
# and cases) decides the four that are named; it extends no case, releases no hold and changes no directory.
TWO_NOTE = (f"For at least {WINDOW.days} days you two cannot approve for each other. Whoever runs the server can approve "
            "a sign-in change, an auditor, a case or a legal hold.")


def other_of_two(db, admin_id):
    """The account of the other administrator, where two can approve and ``admin_id`` is one of them; else None (a
    temporary administrator never has the 14 days it takes, so one more of those changes nothing). None as well where
    one of the two made the other an administrator: those never approve for each other, so nothing ends."""
    from app.core import admin_grants, run_admins
    pair = [a.id for a in db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
            if can_approve(a) and not run_admins.is_one(a)]
    if len(pair) != 2 or admin_id not in pair:
        return None
    other = pair[1 - pair.index(admin_id)]
    grants = admin_grants.of(db, pair)
    if admin_grants.made_by(grants.get(other), admin_id) or admin_grants.made_by(grants.get(admin_id), other):
        return None
    return other


def _lock_account(db, target_id) -> None:
    """Take the account's row lock, so two administrators changing it at the same moment are counted
    one after the other: the second waits for the first to commit, then finds its change. The caller holds the
    account's turn at its sessions already (app/services/sign_in.py, "The order of the locks"). The lock leaves
    the row's key free (FOR NO KEY UPDATE): a row that names the account, written by a sign-in in its turn, waits
    for nothing here."""
    db.query(User.id).filter(User.id == target_id).with_for_update(key_share=True).first()


def decide(db, *, requester_id, target_id, now: Optional[datetime] = None) -> Optional[CredentialChange]:
    """Whether a change to ``target_id`` asked for by ``requester_id`` (None: the host operator) may
    be made now.

    Returns None when it may: no change was applied to the account within the window. Returns the
    change that opened the window when this one must be held instead. Raises :class:`NotAnAdministrator`
    when it would have to be held but the one asking is not an administrator who can act (a user given
    the permission to manage users), whose request nobody could approve; and :class:`NoApprover`, with
    why each other administrator may not approve, when it would have to be held but nobody could
    approve it. The host operator is the way round the rule, so a change it asks for is never held.

    Call it before applying anything, in the transaction that will apply or hold the change."""
    now = now or utcnow()
    _lock_account(db, target_id)
    if requester_id is None:
        return None
    last = last_applied(db, target_id, now)
    if last is None:
        return None
    if not can_approve(db.get(User, requester_id)):
        raise NotAnAdministrator(last)
    found = refusals(db, requester_id, target_id=target_id, requested_at=now, now=now)
    if not any(reason is None for reason in found.values()):
        raise NoApprover(last, sorted((a.username, reason) for a, reason in found.items()))
    return last


def record_made(db, *, kind, target_id, requester_id, requester_name, summary=None,
                now: Optional[datetime] = None) -> CredentialChange:
    """Record a change that is applied at once, in the caller's transaction."""
    now = now or utcnow()
    row = CredentialChange(target_user_id=target_id, kind=kind, status=MADE,
                           requested_by_id=requester_id, requested_by_name=requester_name,
                           requested_at=now, applied_at=now, summary=summary,
                           approval_snapshot=made_as(db, requester_id, now))
    db.add(row)
    # Written now, so a second change in the same request (an address and a password in one save)
    # finds this one: the application's sessions do not flush before a query on their own.
    db.flush()
    return row


def hold(db, *, kind, target_id, requester_id, requester_name, summary, payload,
         now: Optional[datetime] = None) -> CredentialChange:
    """Record a change as a request waiting for approval, in the caller's transaction, with what the
    approval rule reads as it stands now (snapshot)."""
    now = now or utcnow()
    row = CredentialChange(target_user_id=target_id, kind=kind, status=HELD,
                           requested_by_id=requester_id, requested_by_name=requester_name,
                           requested_at=now, expires_at=now + HOLD, summary=summary,
                           payload=payload or {},
                           approval_snapshot=snapshot(db, requester_id=requester_id, target_id=target_id,
                                                      requested_at=now))
    db.add(row)
    db.flush()
    return row


def is_open(change: CredentialChange, now: Optional[datetime] = None) -> bool:
    """A held request nobody has decided and whose time has not run out."""
    now = now or utcnow()
    return change.status == HELD and (change.expires_at is None or change.expires_at > now)


def may_approve(change: CredentialChange, approver_id) -> bool:
    """Anyone but the administrator who asked, on the request alone. None is the host operator, who may
    approve any. approval_refusal adds what the administrator records say."""
    return approver_id is None or approver_id != change.requested_by_id


def approval_refusal(db, change: CredentialChange, approver_id, now: Optional[datetime] = None, *,
                     sign_in: Optional[Dict] = None) -> Optional[str]:
    """Why ``approver_id`` may not approve ``change`` (one of the reasons above), or None when they
    may: not the one who asked, not the person the change is for, the one who asked still an active
    administrator, the rules on who made whom and who changed the account both against the records as
    they stand and against what was kept when it was held (snapshot), the approver's tenure, and an
    approver nobody else could have signed in as lately (sign_in_refusals). None is the host operator,
    who may approve any request. ``sign_in``: sign_in_refusals() for the approver, worked out once for a
    list of requests; read here when it is not handed in."""
    if approver_id is None:
        return None
    if approver_id == change.requested_by_id:
        return ASKED
    now = now or utcnow()
    grants, requester, changed = _held_context(db, change, [approver_id], now)
    if sign_in is None:
        sign_in = sign_in_refusals(db, [db.get(User, approver_id)], now)
    return _held_refusal(change, approver_id, approver_grant=grants.get(approver_id),
                         requester_grant=grants.get(change.requested_by_id), requester=requester,
                         changed=changed, approver_sign_in=sign_in.get(approver_id))


def _decide(change, status, decider_id, decider_name, now):
    change.status = status
    change.decided_by_id = decider_id
    change.decided_by_name = decider_name
    change.decided_at = now
    change.payload = None   # nothing a decided request held is needed any more


def approve(change: CredentialChange, *, approver_id, approver_name, now: Optional[datetime] = None) -> None:
    """Mark a held request approved and applied. The caller has applied it and commits both."""
    now = now or utcnow()
    _decide(change, APPROVED, approver_id, approver_name, now)
    change.applied_at = now


def claim_approval(db, change: CredentialChange, *, approver_id, approver_name,
                   now: Optional[datetime] = None) -> bool:
    """Mark a held request approved in ONE guarded statement, before anything is applied, in the
    caller's transaction. Returns False, changing nothing, when the request is no longer held and open
    in the database: another administrator (or the expiry sweep) decided it first.

    Why a guarded statement and not the row lock alone: applying a reset link commits part-way (the
    token is minted and committed on its own), which releases the lock the approval took. A second
    approval waiting on that lock would then read the row, find it still held, and apply the change a
    second time. Claimed here first, the row is already approved by the time anything commits, and only
    one approval can ever match ``status = 'held'``."""
    from sqlalchemy import null, or_, update
    now = now or utcnow()
    tbl = CredentialChange.__table__
    claimed = db.execute(
        update(tbl)
        .where(tbl.c.id == change.id, tbl.c.status == HELD,
               or_(tbl.c.expires_at.is_(None), tbl.c.expires_at > now))
        .values(status=APPROVED, decided_by_id=approver_id, decided_by_name=approver_name,
                decided_at=now, applied_at=now, payload=null())
    ).rowcount
    if claimed != 1:
        return False
    # The statement went straight to the table: bring the caller's copy into step without marking it
    # changed.
    from sqlalchemy.orm.attributes import set_committed_value
    for key, value in (("status", APPROVED), ("decided_by_id", approver_id), ("decided_by_name", approver_name),
                       ("decided_at", now), ("applied_at", now), ("payload", None)):
        set_committed_value(change, key, value)
    return True


def deny(change: CredentialChange, *, decider_id, decider_name, now: Optional[datetime] = None) -> str:
    """Turn a held request down. The administrator who asked withdraws it; anyone else denies it.
    Returns the status set."""
    now = now or utcnow()
    status = WITHDRAWN if (decider_id is not None and decider_id == change.requested_by_id) else DENIED
    _decide(change, status, decider_id, decider_name, now)
    return status


def withdraw_open(db, requester_id, *, decider_id, decider_name,
                  now: Optional[datetime] = None) -> List[CredentialChange]:
    """Withdraw, in the caller's transaction, every open request ``requester_id`` asked for, and return
    them: its asker is no longer an administrator who can act (demoted, deactivated, locked by an
    administrator, or about to be deleted). ``decider`` is the administrator whose change that was.
    Rows are taken FOR UPDATE, so an approval in progress finishes first and its request is then no
    longer held; one that starts after finds it withdrawn."""
    now = now or utcnow()
    rows = (db.query(CredentialChange)
            .filter(CredentialChange.requested_by_id == requester_id, CredentialChange.status == HELD,
                    CredentialChange.expires_at > now)
            .order_by(CredentialChange.requested_at)
            .with_for_update().all())
    for change in rows:
        _decide(change, WITHDRAWN, decider_id, decider_name, now)
    return rows


def expire_due(db, now: Optional[datetime] = None) -> List[CredentialChange]:
    """Mark every held request whose time ran out as expired, in the caller's transaction, and return
    them. Rows are claimed FOR UPDATE SKIP LOCKED, so an approval in progress keeps its row and two
    sweeps never both expire one."""
    now = now or utcnow()
    due = (db.query(CredentialChange)
           .filter(CredentialChange.status == HELD, CredentialChange.expires_at <= now)
           .with_for_update(skip_locked=True).all())
    for change in due:
        _decide(change, EXPIRED, None, None, now)
    return due


def prune_done(db, now: Optional[datetime] = None) -> int:
    """Delete, in the caller's transaction, the records nothing reads any more: a change applied more
    than 14 days ago (it no longer holds the window open), and a request denied, withdrawn or expired
    more than 14 days ago. Held requests still open are kept. Their summary names an email address or
    a key that may never have been applied, so they are not kept for as long as the account lives; the
    audit log keeps the history. Run by the pruner (app/core/retention.py). Returns how many were deleted."""
    now = now or utcnow()
    cutoff = now - WINDOW
    applied = (db.query(CredentialChange)
               .filter(CredentialChange.status.in_(APPLIED), CredentialChange.applied_at < cutoff)
               .delete(synchronize_session=False))
    decided = (db.query(CredentialChange)
               .filter(CredentialChange.status.in_((DENIED, WITHDRAWN, EXPIRED)),
                       CredentialChange.decided_at < cutoff)
               .delete(synchronize_session=False))
    return applied + decided


def open_requests(db, now: Optional[datetime] = None, target_ids: Optional[Iterable] = None) -> List[CredentialChange]:
    """Held requests nobody has decided yet, oldest first."""
    now = now or utcnow()
    q = db.query(CredentialChange).filter(CredentialChange.status == HELD,
                                          CredentialChange.expires_at > now)
    if target_ids is not None:
        q = q.filter(CredentialChange.target_user_id.in_(list(target_ids)))
    return q.order_by(CredentialChange.requested_at).all()


def open_count(db, now: Optional[datetime] = None) -> int:
    """How many open_requests gives."""
    return db.query(CredentialChange.id).filter(CredentialChange.status == HELD,
                                                CredentialChange.expires_at > (now or utcnow())).count()


def recent_by_account(db, target_ids: Iterable, now: Optional[datetime] = None) -> dict:
    """{account id: the newest change applied to it within the window} for the given accounts, in
    one query: what the Users page shows beside each account."""
    ids = list(target_ids)
    if not ids:
        return {}
    now = now or utcnow()
    rows = (db.query(CredentialChange)
            .filter(CredentialChange.target_user_id.in_(ids),
                    CredentialChange.status.in_(APPLIED),
                    CredentialChange.applied_at > now - WINDOW)
            .order_by(CredentialChange.applied_at.desc()).all())
    out = {}
    for r in rows:
        out.setdefault(r.target_user_id, r)
    return out
