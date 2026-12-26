"""Who is independent enough to approve what someone else asked for: one rule for every two-person approval.

The rule came with the approval of an administrator's second change to someone's sign-in details within 14
days (app/core/credential_changes.py has that flow, its records and the reasons in the module docstring). It
refuses, in this order:
  * the one who asked (ASKED);
  * the person the request is about (OWN_ACCOUNT);
  * an administrator the one who asked made one, directly or through administrators they made, and the one who
    made the one who asked (MADE_BY_REQUESTER, MADE_REQUESTER);
  * anyone who made a change to that account's sign-in details in the 14 days before the request, or since
    (CHANGED_ACCOUNT);
  * an administrator for less than 14 days when the request was made, or since it was made (NEW_ADMIN,
    BECAME_ADMIN_AFTER);
  * an administrator whose password someone else set (PASSWORD_NOT_OWN), or was one someone else set until less than
    14 days ago, or whose sign-in details someone else changed in the last 14 days (SIGN_IN_CHANGED): whoever did it
    could sign in as them, make the password "theirs", and approve their own request;
  * the same with the roles the other way round: whoever could have signed in as the one who asked, when they asked
    (CHANGED_REQUESTER; credential_changes.could_sign_in_as). It is kept with the request.
refusal_reason() is that rule, pure: the caller reads the records it needs. What it reads about the approver's own
sign-in comes from sign_in_refusals(), for every kind of approval. The last one the callers add.

A step that opens something (it gives access or a right, changes how someone signs in, makes a hold stand or lets what
it kept be deleted) asks for the whole rule. A step that only keeps, narrows, closes or turns down asks for none of it:
whoever changed a colleague's details, or made them an administrator, would otherwise keep them from it for longer than
what they would save lasts. It is refused only to an administrator whose password is still one somebody else set
(stopping_refusal). Turning down a sign-in change or an auditor's right is open to any administrator but the one who
asked. tests/test_second_person_steps.py has every step and which of the two it is.

Compliance access applies the same rule to approving an auditor grant, approving or extending a case, and
confirming or releasing a legal hold, with the auditor as the account the request is about (the subject), and
refuses besides (compliance_refusal_reason):
  * an administrator in the subject's lineage, either way, when the subject is not the one who asked (an auditor
    grant someone else proposed): an administrator the auditor made, or who made the auditor one
    (MADE_BY_SUBJECT, MADE_SUBJECT);
  * whoever created the auditor's account (CREATED_SUBJECT): they knew its first password;
  * an administrator in the lineage of whoever created the auditor's account, either way: one the creator made,
    directly or through administrators the creator made (MADE_BY_CREATOR), and one who made the creator an
    administrator (MADE_CREATOR). The creator's lineage is read from their record now and, for an auditor grant,
    from what was kept when it was proposed (demoting the creator deletes their record, and deleting the account
    clears users.created_by);
  * anyone who changed the auditor's sign-in details while the grant stood (CHANGED_SUBJECT), read from the
    grant's own list, which outlives the records of credential changes (pruned 14 days after they apply);
  * whoever could have signed in as the auditor when their right was proposed, and, for a case, as whoever proposed it
    (COULD_BE_AUDITOR), as the grant kept them: the callers add this one;
  * a person the case concerns (CONCERNED): an owner of a vault in it, a custodian, someone named;
  * whoever proposed the auditor's grant (PROPOSED), and an administrator in the proposer's lineage, either way:
    one the proposer made, directly or through administrators the proposer made (MADE_BY_PROPOSER), and one who
    made the proposer an administrator (MADE_PROPOSER). For a grant the proposer is the one who asked, whose
    lineage the rule above reads; for a case it is read from the proposer's record now and from what the grant
    kept when it was proposed (the proposer's id and lineage), as the creator's is: an auditor with no recorded
    creator (self-signup, or a creator deleted before the proposal) would otherwise let the proposer's stand-in
    approve the case.
Two paths would otherwise let one person read a vault: a stand-in administrator (A makes B an administrator,
then B approves A's grant and A's case) and a stand-in account (A creates U, someone grants U the right, and A
approves U's case). Combined, they are one path too: A creates U and makes B an administrator, and B approves U's
case; or Z makes A an administrator, A creates U, and Z approves U's case.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Iterable, Optional, Set

# How long an approver must have been an administrator before the request was made.
TENURE = timedelta(days=14)

# Why someone may not approve, in the order the rule checks. Each is said in plain words where it is shown
# (app/api/api_server.py for a credential change).
ASKED = "asked"                  # the administrator who asked
OWN_ACCOUNT = "own"              # the change is to their own account
REQUESTER_GONE = "gone"          # the administrator who asked is no longer an active one (a held change)
MADE_BY_REQUESTER = "made"       # the one who asked made them an administrator
MADE_REQUESTER = "maker"         # they made the one who asked an administrator
CHANGED_ACCOUNT = "changed"      # they made or approved a change to that account
BECAME_ADMIN_AFTER = "after"     # they became an administrator after the request was made
NEW_ADMIN = "new"                # they had been one for less than TENURE when it was made
PASSWORD_NOT_OWN = "password"    # their current password was set by someone else
CHANGED_REQUESTER = "asked_as"   # they could have signed in as the one who asked, when they asked
SIGN_IN_CHANGED = "sign_in"      # it was until less than TENURE ago, or someone else changed their sign-in since then
# That reason in words, for every place that shows one. "May have been": an update from before 0.40.0 cannot always tell.
SIGN_IN_CHANGED_TEXT = ("in the last 14 days your password was, or may have been, one you had not chosen yourself, or "
                        "someone else changed how you sign in")
# The refusals of compliance access: when each ends, and who else can. The host decides only where no administrator can.
WHO_ELSE = ("Another administrator who is independent can do this; where there is none, the person who runs the server "
            "can approve a right or a case and confirm a hold (python dockvault.py cases)")
SIGN_IN_CHANGED_SAID = f"{SIGN_IN_CHANGED_TEXT}. It ends once 14 days have passed. {WHO_ELSE}"
PASSWORD_NOT_OWN_SAID = ("your own password was set by someone else. Set one of your own: you can do this 14 days after "
                         f"that. {WHO_ELSE}")
# For a step that only stops something (stopping_refusal).
OWN_PASSWORD_FIRST = "own_password_first"
OWN_PASSWORD_FIRST_SAID = "your own password was set by someone else. Set one of your own, then you can do this"

# The refusals compliance access adds.
MADE_BY_SUBJECT = "made_by_subject"      # the auditor made them an administrator
MADE_SUBJECT = "made_subject"            # they made the auditor an administrator
CREATED_SUBJECT = "created_subject"      # they created the auditor's account
MADE_BY_CREATOR = "made_by_creator"      # whoever created the auditor's account made them an administrator
MADE_CREATOR = "made_creator"            # they made whoever created the auditor's account an administrator
CHANGED_SUBJECT = "changed_subject"      # they changed the auditor's sign-in details while the grant stood
COULD_BE_AUDITOR = "could_be_auditor"    # they could have signed in as the auditor, or the proposer, at the proposal
CONCERNED = "concerned"                  # the case concerns them
PROPOSED = "proposed"                    # they proposed the auditor's grant
MADE_BY_PROPOSER = "made_by_proposer"    # whoever proposed the auditor's grant made them an administrator
MADE_PROPOSER = "made_proposer"          # they made whoever proposed the auditor's grant an administrator


def stopping_refusal(person) -> Optional[str]:
    """Why ``person``, an administrator who can act, may not take a step that only keeps, narrows, closes or turns down
    (the module docstring), or None: whoever set the password they still use could be the one who takes it."""
    from app.core import password_origin
    return OWN_PASSWORD_FIRST if password_origin.is_set_by_other(person) else None


def sign_in_refusals(db, approvers: Iterable, now: Optional[datetime] = None) -> dict:
    """{account id: PASSWORD_NOT_OWN, SIGN_IN_CHANGED or None} for ``approvers`` (accounts), in one query for all of
    them: whether someone else could have signed in as them lately. The 14 days are counted back from ``now``, not from
    the request, so they end for every approver, also about a case that stands for years. A change by the host operator
    counts as someone else's. A person's own (their password replaced by another of their own, their own reset link)
    leaves no record and does not count."""
    from app.core import credential_changes, password_origin
    now = now or credential_changes.utcnow()
    approvers = [a for a in approvers if a is not None]
    changed = credential_changes.recent_by_account(db, [a.id for a in approvers], now)

    def reason(account):
        if password_origin.is_set_by_other(account):
            return PASSWORD_NOT_OWN
        lately = account.id in changed or password_origin.set_by_other_ended_since(account, now - TENURE)
        return SIGN_IN_CHANGED if lately else None
    return {a.id: reason(a) for a in approvers}


def refusal_reason(approver_id, *, requester_id, approver_grant, requester_grant, changed: Set,
                   requested_at: datetime, approver_sign_in: Optional[str], target_id=None) -> Optional[str]:
    """Why ``approver_id`` may not approve a change to ``target_id`` that ``requester_id`` asked for at
    ``requested_at``, or None when they may (the module docstring has the rules). ``approver_grant``
    and ``requester_grant`` are their admin_grants records (None: none); ``changed`` is
    credential_changes.changers() for the account since 14 days before the request; ``approver_sign_in`` what
    sign_in_refusals() says of the approver."""
    from app.core import admin_grants
    if approver_id == requester_id:
        return ASKED
    if target_id is not None and approver_id == target_id:
        return OWN_ACCOUNT
    if admin_grants.made_by(approver_grant, requester_id):
        return MADE_BY_REQUESTER
    if admin_grants.made_by(requester_grant, approver_id):
        return MADE_REQUESTER
    if approver_id in changed:
        return CHANGED_ACCOUNT
    if admin_grants.granted_after(approver_grant, requested_at):
        return BECAME_ADMIN_AFTER
    if admin_grants.granted_after(approver_grant, requested_at - TENURE):
        return NEW_ADMIN
    return approver_sign_in


def _as_text(value) -> Optional[str]:
    """An account id in one text form, a UUID's canonical one (lower case, with hyphens), whichever form it
    arrived in: a column's UUID, a record's or a request's text, upper case or without hyphens. A value that is
    not a UUID is kept as its text. None stays None (no one)."""
    if value is None:
        return None
    try:
        return str(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)))
    except ValueError:
        return str(value)


def changer_ids(entries: Iterable) -> Set[str]:
    """The account ids in an auditor grant's list of credential changers ({"id": ..., ...} entries, or bare
    ids), in their canonical text form. The host operator, who has no account, has no id."""
    out = set()
    for entry in entries or ():
        value = entry.get("id") if isinstance(entry, dict) else entry
        if value is not None:
            out.add(_as_text(value))
    return out


def compliance_refusal_reason(approver_id, *, requester_id, subject_id, approver_grant, requester_grant,
                              subject_grant, changed: Set, requested_at: datetime,
                              approver_sign_in: Optional[str], subject_created_by=None,
                              creator_grant=None, kept_creator=None, kept_creator_lineage: Iterable = (),
                              credential_changers: Iterable = (), concerned: Iterable = (),
                              proposer_id=None, proposer_grant=None, kept_proposer=None,
                              kept_proposer_lineage: Iterable = ()) -> Optional[str]:
    """Why ``approver_id`` may not approve a compliance step about the auditor ``subject_id`` that
    ``requester_id`` asked for at ``requested_at`` (the auditor, for a case; the proposer, for a grant), or None.
    refusal_reason() first, with the auditor as the account it is about, then the refusals compliance adds (the
    module docstring). ``subject_grant`` is the auditor's admin_grants record (None: none), ``subject_created_by``
    who created the auditor's account, ``creator_grant`` the creator's admin_grants record (None: none),
    ``kept_creator`` and ``kept_creator_lineage`` the creator and their lineage as kept earlier (an auditor
    grant's, when it was proposed), ``credential_changers`` the grant's list, ``concerned`` the persons the case
    concerns, ``proposer_id`` who proposed the grant, ``proposer_grant`` the proposer's admin_grants record (None:
    none), ``kept_proposer`` and ``kept_proposer_lineage`` the proposer and their lineage as the grant kept them
    when it was proposed."""
    from app.core import admin_grants
    # Every id in one text form before the rule compares them: the same person's id read from a column (a UUID)
    # and from a record or a request (text, in any case, with or without hyphens) must compare equal, and
    # refusal_reason compares what it is given.
    approver_id, requester_id, subject_id = _as_text(approver_id), _as_text(requester_id), _as_text(subject_id)
    changed = {_as_text(person) for person in changed or () if person is not None}
    reason = refusal_reason(approver_id, requester_id=requester_id, approver_grant=approver_grant,
                            requester_grant=requester_grant, changed=changed, requested_at=requested_at,
                            target_id=subject_id, approver_sign_in=approver_sign_in)
    creators = {_as_text(person) for person in (subject_created_by, kept_creator) if person is not None}
    if reason == CHANGED_ACCOUNT and approver_id in creators:
        return CREATED_SUBJECT      # counted as a change for its first 14 days: the reason that lasts is the one told
    if reason is not None:
        return reason
    # The auditor's lineage, either way (when the auditor asked, the rule above has read it already).
    if admin_grants.made_by(approver_grant, subject_id):
        return MADE_BY_SUBJECT
    if admin_grants.made_by(subject_grant, approver_id):
        return MADE_SUBJECT
    who = approver_id
    if who in creators:
        return CREATED_SUBJECT
    # Whoever created the auditor's account, through an administrator either way: one they made, directly or
    # through administrators they made, and one who made them an administrator.
    if any(admin_grants.made_by(approver_grant, creator) for creator in creators):
        return MADE_BY_CREATOR
    kept_lineage = {_as_text(person) for person in kept_creator_lineage or () if person is not None}
    if admin_grants.made_by(creator_grant, who) or who in kept_lineage:
        return MADE_CREATOR
    if who in changer_ids(credential_changers):
        return CHANGED_SUBJECT
    if who in {_as_text(person) for person in concerned or () if person is not None}:
        return CONCERNED
    # Whoever proposed the grant, through an administrator either way: one they made, directly or through
    # administrators they made, and one who made them an administrator.
    proposers = {_as_text(person) for person in (proposer_id, kept_proposer) if person is not None}
    if who in proposers:
        return PROPOSED
    if any(admin_grants.made_by(approver_grant, proposer) for proposer in proposers):
        return MADE_BY_PROPOSER
    kept_proposers = {_as_text(person) for person in kept_proposer_lineage or () if person is not None}
    if admin_grants.made_by(proposer_grant, who) or who in kept_proposers:
        return MADE_PROPOSER
    return None
