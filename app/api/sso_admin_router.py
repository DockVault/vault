"""Single sign-on, for administrators: the held administrator requests a provider group raises
(app/services/sso_groups.py). A sign-in never grants the administrator role; it opens a request here, and another
administrator approves or denies it under the fixed step-up every sign-in setting is written under, judged by the
approver rules of the credential changes with no requester. Also the accounts linked to a provider (its Identities
page in Settings, Sign-in), a refusal lifted from one of them, and an identity unlinked for its owner.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime
from types import SimpleNamespace
from typing import Optional

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import account_targets, fixed_step_up, run_admins
from app.core.database import get_db
from app.core.models import SsoAdminRequest, SsoProvider, User
from app.services import sso_groups

router = api_router(tags=["Single sign-on administration"])
log = logging.getLogger("dockvault.sso")

STEP_UP_ACTION = "admin.auth_policy.write"
# A temporary administrator decides no request and changes no linked account (app/core/run_admins.py).
_step_up = run_admins.refuse_temporary(fixed_step_up.guard(STEP_UP_ACTION))


def _api():
    from app.api import api_server
    return api_server


def _audit(db, action: str, *, user=None, ip, details: dict, status_: str = "success", resource_type=None,
           resource_id=None) -> None:
    try:
        from app.services.audit_logger import AuditLogger
        AuditLogger(db).log_action(action=action, status=status_, user=user, ip_address=ip, details=details,
                                   resource_type=resource_type, resource_id=resource_id)
    except Exception:      # noqa: BLE001 -- the decision stands without its row
        pass


def _request_or_404(db, request_id, *, lock: bool = False) -> SsoAdminRequest:
    try:
        rid = uuid.UUID(str(request_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="No such request.")
    query = db.query(SsoAdminRequest).filter(SsoAdminRequest.id == rid)
    if lock:
        query = query.populate_existing().with_for_update()     # one decision at a time, read as it stands
    row = query.first()
    if row is None:
        raise HTTPException(status_code=404, detail="No such request.")
    return row


def _public(db, row: SsoAdminRequest, approver, *, now: Optional[datetime] = None) -> dict:
    user = db.query(User).filter(User.id == row.user_id).first()
    provider = db.query(SsoProvider).filter(SsoProvider.id == row.provider_id).first()
    now = now or datetime.utcnow()

    def _t(value):
        return value.isoformat() + "Z" if value else None
    # A held request past its time is shown as what it is, expired at its end, before the periodic cleanup marks it.
    lapsed = row.state == sso_groups.HELD and row.expires_at <= now
    state = sso_groups.EXPIRED if lapsed else row.state
    refusal: Optional[str] = None
    if state == sso_groups.HELD:
        conflict = sso_groups.decision_refusal(db, row, approver, now=now)
        refusal = conflict.message if conflict is not None else None
    return {"id": str(row.id), "username": user.username if user is not None else None,
            "user_id": str(user.id) if user is not None else None,
            "provider_id": str(row.provider_id),
            "provider": (provider.label or provider.name) if provider is not None else "a removed provider",
            "provider_group": row.provider_group, "requested_at": _t(row.requested_at), "expires_at": _t(row.expires_at),
            "state": state, "decided_by": row.decided_by_name,
            "decided_by_id": str(row.decided_by) if row.decided_by else None,
            "decided_at": _t(row.expires_at if lapsed else row.decided_at),
            "you_may_decide": state == sso_groups.HELD and refusal is None, "refusal": refusal,
            # A request that can no longer be approved (its provider off, its group mapped to the role no more)
            # can still be denied by an administrator who may decide it.
            "you_may_deny": state == sso_groups.HELD and sso_groups.denial_refusal(db, row, approver) is None}


@router.get("/admin/sso/admin-requests")
def list_admin_requests(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """The requests waiting (with whether the caller may decide each, and why not), and the decided ones (the
    last fifty). A held request past its seven days is listed as expired; the periodic cleanup marks it so and
    records it, so reading the list changes nothing."""
    now = datetime.utcnow()
    held, decided = sso_groups.requests(db, now=now)
    return {"held": [_public(db, r, current_user, now=now) for r in held],
            "decided": [_public(db, r, current_user, now=now) for r in decided[:50]]}


def _decide(db, request_id, current_user, request: Request, *, approve: bool, remove_added: bool = True,
            choose_new_password: bool = True):
    # A temporary administrator is refused before the request is judged, with the sentence that says who can (the
    # approver rules alone would refuse it as an administrator of less than 14 days).
    run_admins.refuse_sign_in_settings(current_user)
    api = _api()
    client_ip = api.get_client_ip(request)
    row = _request_or_404(db, request_id)
    # The account's name for the records, so a search of the Activity page by it finds them; read now, as a
    # value, so no commit below makes the row read again for it. Its id as well: the account may be gone by then.
    user_id = row.user_id
    target_name = db.query(User.username).filter(User.id == user_id).scalar()
    refusal = sso_groups.decision_refusal if approve else sso_groups.denial_refusal
    conflict = refusal(db, row, current_user)
    if conflict is not None:
        _decision_audit(db, approve, user=current_user, ip=client_ip, status_="failure", row=row,
                        details={"user_id": str(row.user_id), "reason": conflict.code, "target_username": target_name})
        raise HTTPException(status_code=409, detail={"reason": conflict.code, "message": conflict.message})
    if approve:
        # A room's guest the role makes one of the vault's own takes a user place: judged before the step-up, so an
        # approval the plan has no place for spends no confirmation, and judged again under the places' turn before
        # the approval's commit (sso_groups.approve). Refused either way, the refusal is recorded.
        target = db.query(User).filter(User.id == row.user_id).first()
        if target is not None and api._guest_takes_a_place(target, "admin"):
            try:
                api._enforce_user_cap(db)
            except HTTPException as refused:
                if _for_want_of_a_place(refused):
                    _no_place(db, current_user, client_ip, row, target_name)
                raise
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    if approve:
        # The account's turn before the request's row (app/services/sign_in.py, "The order of the locks"): a deletion of
        # the account holds the turn and goes on to the request. Then the account as it stands, so that one made an
        # administrator, disabled or locked meanwhile is judged so. Deleted, its request went with it: 404 below.
        api._sessions_turn(db, user_id)
        db.query(User).populate_existing().filter(User.id == user_id).first()
    row = _request_or_404(db, request_id, lock=True)
    if refusal(db, row, current_user) is not None:
        raise HTTPException(status_code=409, detail={"reason": "changed", "message": "The request changed meanwhile; look again."})
    if approve:
        try:
            outcome = sso_groups.approve(db, row, current_user, http_request=request, remove_added=remove_added,
                                         choose_new_password=choose_new_password)
        except HTTPException as refused:
            if _for_want_of_a_place(refused):   # no user place left (the approval was rolled back)
                _no_place(db, current_user, client_ip, row, target_name)
            raise
    else:
        sso_groups.deny(db, row, current_user)
        outcome = {}
    _decision_audit(db, approve, user=current_user, ip=client_ip, status_="success", row=row,
                    details={"user_id": str(row.user_id), "provider_id": str(row.provider_id),
                             "target_username": target_name})
    return {"request": _public(db, row, current_user), **outcome}


def _for_want_of_a_place(refused) -> bool:
    """Whether an approval's refusal is the plan's user cap (app/api/api_server.py _enforce_user_cap raises it from
    host_accounts.NoPlace), and not any other refusal that happens to share its status."""
    from app.core import host_accounts
    return isinstance(refused.__cause__, host_accounts.NoPlace)


def _no_place(db, approver, ip, row, target_name) -> None:
    """The approval refused because the plan has no user place left for the account it would make one of the
    vault's own: recorded as a refused approval."""
    _decision_audit(db, True, user=approver, ip=ip, status_="failure", row=row,
                    details={"user_id": str(row.user_id), "reason": "user_cap", "target_username": target_name})


def _decision_audit(db, approve: bool, *, user, ip, status_: str, row, details: dict) -> None:
    if approve:
        _audit(db, "sso_admin_approved", user=user, ip=ip, status_=status_, resource_type="sso_admin_request",
               resource_id=str(row.id), details=details)
    else:
        _audit(db, "sso_admin_denied", user=user, ip=ip, status_=status_, resource_type="sso_admin_request",
               resource_id=str(row.id), details=details)


class ApproveAdminRequest(BaseModel):
    # Both as at PATCH /users/{user_id}: a new password, and what was added while somebody else may have known the
    # present one.
    choose_new_password: bool = True
    remove_added: bool = True


@router.post("/admin/sso/admin-requests/{request_id}/approve")
def approve_admin_request(request_id: str, request: Request, body: Optional[ApproveAdminRequest] = None,
                          current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """Grant the administrator role the request asks for, as a promotion by the approver."""
    body = body or ApproveAdminRequest()
    return _decide(db, request_id, current_user, request, approve=True, remove_added=body.remove_added,
                   choose_new_password=body.choose_new_password)


@router.post("/admin/sso/admin-requests/{request_id}/deny")
def deny_admin_request(request_id: str, request: Request, current_user: User = Depends(require_interactive_admin),
                       db: Session = Depends(get_db)):
    """Refuse the request; the account is unchanged and the person is told."""
    return _decide(db, request_id, current_user, request, approve=False)


# --------------------------------------------------------------------------- a provider's identities

IDENTITIES_PAGE = 50          # the identities listed at a time, unless the page asks for another number
IDENTITIES_PAGE_MAX = 200
LINKED, REFUSED, LAPSED = "linked", "refused", "lapsed"
_STATE_ORDER = {REFUSED: 0, LAPSED: 1, LINKED: 2}


def _provider_or_404(db, provider_id) -> SsoProvider:
    try:
        pid = uuid.UUID(str(provider_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="Unknown provider.")
    row = db.query(SsoProvider).filter(SsoProvider.id == pid).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Unknown provider.")
    return row


def _standing(identity, provider, now):
    """Where ``identity`` stands with ``provider`` now, and its deadline (or None when the provider asks nothing):
    ``refused`` while a refusal the provider recorded, or a hold the vault wrote in its place, is in force; ``lapsed``
    once the provider's days without a sign-in there have run out; else ``linked``."""
    from app.services import sso_freshness
    found = sso_freshness.deadline_of(identity, provider)
    if found is not None and found.refused:
        return REFUSED, found
    if found is not None and found.due <= now:
        return LAPSED, found
    return LINKED, found


def _state_in_sql(provider, now):
    """(the state of an identity of ``provider`` at ``now`` as a SQL expression, its rank in the page's order): the
    same rule as _standing, so the database can count, order and page the identities. Refused while a refusal is in
    force (sso_freshness.refusal_in_force); else lapsed once the provider's days without a sign-in there have run
    out (sso_freshness.deadline_of: counted from the last sign-in, else the link); else linked."""
    from datetime import timedelta
    from sqlalchemy import and_, case, false, func, or_
    from app.core import sso_policy
    from app.core.models import ExternalIdentity as I
    days = sso_policy.effective(getattr(provider, "policy", None))["sso_freshness_days"]
    refused = and_(I.refused_at.isnot(None), or_(I.last_sign_in_at.is_(None), I.refused_at >= I.last_sign_in_at))
    since = func.coalesce(I.last_sign_in_at, I.linked_at)
    lapsed = and_(since.isnot(None), since <= now - timedelta(days=days)) if days > 0 else false()
    return (case((refused, REFUSED), (lapsed, LAPSED), else_=LINKED),
            case((refused, _STATE_ORDER[REFUSED]), (lapsed, _STATE_ORDER[LAPSED]), else_=_STATE_ORDER[LINKED]))


def _identity_page_in_sql(db, provider, now, *, state=None, skip=0, limit=IDENTITIES_PAGE):
    """(the page of ``provider``'s identities as (identity, username), how many ``state`` has or all of them, the
    counts of each state), with the counts, the order and the page in the database (_state_in_sql): refused, then
    lapsed, then linked; by username whatever its case, then by account id."""
    from sqlalchemy import String, cast, func, select
    from app.core.models import ExternalIdentity
    state_of, rank_of = _state_in_sql(provider, now)
    states = select(state_of.label("state")).where(ExternalIdentity.provider_id == provider.id).subquery()
    counts = {LINKED: 0, REFUSED: 0, LAPSED: 0}
    for held, number in db.execute(select(states.c.state, func.count()).group_by(states.c.state)).all():
        counts[held] = int(number)
    total = counts[state] if state is not None else sum(counts.values())
    query = (db.query(ExternalIdentity, User.username).outerjoin(User, User.id == ExternalIdentity.user_id)
             .filter(ExternalIdentity.provider_id == provider.id))
    if state is not None:
        query = query.filter(state_of == state)
    rows = (query.order_by(rank_of, func.lower(func.coalesce(User.username, "")),
                           cast(ExternalIdentity.user_id, String))
            .offset(skip).limit(limit).all())
    return [(identity, username) for identity, username in rows], total, counts


def _identity_page_here(db, provider, now, *, state=None, skip=0, limit=IDENTITIES_PAGE):
    """_identity_page_in_sql's answer worked out here from every identity of ``provider`` (_standing for each): for
    a stand-in for a session, which cannot be asked the SQL."""
    from app.core.models import ExternalIdentity
    identities = db.query(ExternalIdentity).filter(ExternalIdentity.provider_id == provider.id).all()
    names = dict(db.query(User.id, User.username).filter(
        User.id.in_([identity.user_id for identity in identities])).all()) if identities else {}
    stood = [(identity, _standing(identity, provider, now)[0]) for identity in identities]
    counts = {LINKED: 0, REFUSED: 0, LAPSED: 0}
    for _identity, held in stood:
        counts[held] += 1
    if state is not None:
        stood = [entry for entry in stood if entry[1] == state]
    stood.sort(key=lambda entry: (_STATE_ORDER[entry[1]], (names.get(entry[0].user_id) or "").lower(),
                                  str(entry[0].user_id)))
    return [(identity, names.get(identity.user_id)) for identity, _held in stood[skip:skip + limit]], len(stood), counts


def _lifted(identity):
    """``identity`` as it is once its refusal or hold is lifted (POST /admin/sso/identities/{id}/clear-refusal
    clears the date and nothing else): the same link and the same sign-ins, with no refusal."""
    return SimpleNamespace(id=identity.id, user_id=identity.user_id, provider_id=identity.provider_id,
                           linked_at=getattr(identity, "linked_at", None),
                           last_sign_in_at=getattr(identity, "last_sign_in_at", None), refused_at=None)


@router.get("/admin/sso/providers/{provider_id}/identities")
def list_provider_identities(provider_id: str, skip: int = Query(0, ge=0, le=1_000_000),
                             limit: int = Query(IDENTITIES_PAGE, ge=1, le=IDENTITIES_PAGE_MAX),
                             state: Optional[str] = Query(None, pattern="^(linked|refused|lapsed)$"),
                             current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """The accounts linked to one provider, for its Identities page: each account's username and id, how and when it
    was linked, its last sign-in through the provider, and where it stands. ``linked``; ``refused`` while a refusal
    holds it: one the provider recorded (its verified token left the person out), or a hold the vault wrote when the
    provider was turned off, or was to be removed, after the person's days there had run out. Both are kept the same
    way, as the date on the identity (``refused_at``), and both are lifted the same way, by a sign-in the provider
    admits or by another administrator (POST /admin/sso/identities/{id}/clear-refusal). ``lapsed`` once the provider's
    days without a sign-in there have run out (``due_at``); only a sign-in through the provider ends that.
    ``holds_sign_in``: the account's password and passkeys do not sign it in because of this identity.
    ``after_lift``, for a refused or held account: where lifting it would leave the account (``state`` and
    ``holds_sign_in``), so the page says what a lift gives. The days count as they stand, so a hold the vault wrote
    after they had run out leaves the account lapsed.

    Refused first, then lapsed, then by username; ``state`` keeps one of the three. ``skip`` and ``limit`` page through
    them; ``total`` counts them all, ``counts`` each state. Never the provider's identifier for the person, the address
    or name it sent, or what a token claimed. A read, like the provider list: no step-up, nothing recorded."""
    from app.services import sso_freshness
    row = _provider_or_404(db, provider_id)
    now = datetime.utcnow()
    # The counts, the order and the page in the database, so a page reads its own rows and no more; a stand-in for
    # a session (some tests) is asked the old way, every identity read and paged here (the same answer).
    pick = _identity_page_in_sql if isinstance(db, Session) else _identity_page_here
    rows, total, counts = pick(db, row, now, state=state, skip=skip, limit=limit)
    names = {identity.user_id: username for identity, username in rows}
    page = [(identity, *_standing(identity, row, now)) for identity, _username in rows]
    users = {u.id: u for u in db.query(User).filter(User.id.in_([e[0].user_id for e in page])).all()} if page else {}
    # Whom a hold can reach (sso_freshness.may_be_held), for the page's accounts at once.
    reachable = sso_freshness.may_be_held_among(db, list(users.values()))

    def _t(value):
        return value.isoformat() + "Z" if value else None

    def holds(user, found):
        # The sign-in's own rule for who a hold reaches (sso_freshness.may_be_held): an administrator and the holder
        # of an auditor right in force keep their password; a proposal for the right, or a suspended one, does not.
        return bool(found is not None and sso_freshness.closes_now(found, now)
                    and user is not None and user.id in reachable)

    def shown(identity, held, found):
        user = users.get(identity.user_id)
        after = None
        if held == REFUSED:
            then, then_found = _standing(_lifted(identity), row, now)
            after = {"state": then, "holds_sign_in": holds(user, then_found)}
        return {
            "id": str(identity.id), "user_id": str(identity.user_id), "username": names.get(identity.user_id),
            "linked_by": identity.linked_by, "linked_at": _t(identity.linked_at),
            "last_sign_in_at": _t(getattr(identity, "last_sign_in_at", None)), "state": held,
            "refused_at": _t(getattr(identity, "refused_at", None)) if held == REFUSED else None,
            "due_at": _t(found.due) if found is not None and found.window_days > 0 else None,
            "holds_sign_in": holds(user, found), "after_lift": after,
            # An administrator's own refusal is lifted by another administrator.
            "own": str(identity.user_id) == str(current_user.id),
        }
    return {"provider_id": str(row.id), "identities": [shown(*entry) for entry in page], "total": total,
            "skip": skip, "limit": limit, "counts": counts}


# --------------------------------------------------------------------------- a provider's refusal, cleared

def _identity_or_404(db, identity_id, *, lock: bool = False):
    from app.core.models import ExternalIdentity
    try:
        iid = uuid.UUID(str(identity_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="No such identity.")
    query = db.query(ExternalIdentity).filter(ExternalIdentity.id == iid)
    if lock:
        query = query.populate_existing().with_for_update()
    identity = query.first()
    if identity is None:
        raise HTTPException(status_code=404, detail="No such identity.")
    return identity


@router.post("/admin/sso/identities/{identity_id}/clear-refusal")
def clear_identity_refusal(identity_id: str, request: Request, current_user: User = Depends(require_interactive_admin),
                           db: Session = Depends(get_db)):
    """Lift the refusal or hold on record for the identity (the provider's verified token excluded the person, or
    the vault held them when the provider was turned off or was to be removed after their days had run out; either
    paused their SSH keys, temporary credentials and devices): for a refusal that was a mistake the provider cannot
    answer, such as one recorded before the provider was disabled. Never an administrator's own: another
    administrator clears that. Under the administrators' sign-in policy step-up, recorded, and the person is told.
    The vault keeps the date, not which of the two it was, so neither notice says the provider refused the person.
    The provider's freshness window, when it asks one, still applies."""
    api = _api()
    client_ip = api.get_client_ip(request)
    identity = _identity_or_404(db, identity_id)
    from app.services import sso_freshness
    if not sso_freshness.refusal_in_force(identity):       # none, or one the person has answered since
        raise HTTPException(status_code=409, detail={"reason": "not_refused",
                                                     "message": "No refusal holds this identity."})
    if str(identity.user_id) == str(current_user.id):
        raise HTTPException(status_code=409, detail={"reason": "own_identity", "message": (
            "Another administrator must clear a refusal of your own identity.")})
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    identity = _identity_or_404(db, identity_id, lock=True)
    if not sso_freshness.refusal_in_force(identity):
        raise HTTPException(status_code=409, detail={"reason": "changed", "message": "The identity changed meanwhile."})
    user = db.query(User).filter(User.id == identity.user_id).first()
    target_name = user.username if user is not None else None       # for the record, read before the commit
    # Whether a provider held the account to its sign-in before the lift (its password and passkeys signed in to
    # nothing): what the notices say of them afterwards turns on it.
    held_before = sso_freshness.held_to_a_provider(db, user) if user is not None else None
    provider = db.query(SsoProvider).filter(SsoProvider.id == identity.provider_id).first()
    # Of the vault's own hold for days that ran out, the lift counts for a removal of the provider; of the
    # provider's own refusal it does not.
    counts_for_a_removal = sso_freshness.lift_the_hold(identity, provider)
    label = ((provider.name or provider.label) if provider is not None else None) or "an identity provider"
    # The person knows the provider by its button; the name is the administrators'.
    person_label = sso_freshness.spoken_label(provider) or "an identity provider"
    # What the lifting gives back, said as it is: the provider's days may have run out under the hold, another
    # provider of the account may hold it still, and a provider that is turned off signs nobody in.
    to_the_person = sso_freshness.after_a_hold_is_lifted(db, user, identity, provider, whose="your",
                                                         held_before=held_before)
    to_the_administrators = sso_freshness.after_a_hold_is_lifted(db, user, identity, provider, whose="its",
                                                                 held_before=held_before)
    if counts_for_a_removal:
        # Said where it is so: the sentence before it says the keys stay paused until a sign-in through the
        # provider, and a removal of the provider now ends that wait.
        to_the_administrators += (f" A removal of {label} no longer waits for this account: once {label} is "
                                  "removed, its keys wait for a sign-in there no more.")
    try:
        from app.core import owner_notices
        if user is not None:
            owner_notices.notify_in_transaction(
                db, [user.id], title="An administrator lifted a sign-in refusal or hold",
                body=(f"{current_user.username} lifted the refusal or hold {person_label} had on your account: "
                      + to_the_person),
                ntype="sso_refusal_cleared", target=account_targets.SIGN_IN)
    except Exception as exc:  # noqa: BLE001 -- the clearing stands without its notice
        log.info("sso refusal-cleared notice skipped: %s", type(exc).__name__)
    db.commit()
    _audit(db, "sso_refusal_cleared", user=current_user, ip=client_ip, resource_type="user",
           resource_id=str(identity.user_id),
           details={"user_id": str(identity.user_id), "provider_id": str(identity.provider_id),
                    "identity_id": str(identity.id), "target_username": target_name})
    # Lifting a refusal hands a person their keys back: the other administrators are told, as of every change to
    # the providers.
    try:
        from app.api import sso_providers_router
        sso_providers_router._tell_administrators(
            current_user.username, "A single sign-on refusal or hold was lifted",
            f"{current_user.username} lifted the refusal or hold {label} had on "
            f"{user.username if user is not None else 'an account'}: " + to_the_administrators)
    except Exception as exc:  # noqa: BLE001 -- the clearing stands without its notice
        log.info("sso refusal-cleared notice to administrators skipped: %s", type(exc).__name__)
    return {"cleared": True}


NO_WAY_IN_LEFT = "no_way_in_left"


def no_way_in_left(db, user, identity, settled=None) -> Optional[str]:
    """Why an administrator's unlink of ``identity`` would leave ``user`` with no way in, in words that say what
    to do first, or None. Asked after the account's flag was settled for the unlink (``settled``), in its
    transaction: no password anybody can type, and no other identity on a provider that is on and has not
    refused the person.

    Not refused where the unlink itself is what lets the account hold a password again (this identity alone held
    it to none): nothing could be done first, since no reset link is made for an account held to no password.
    The person and the administrators are told that it sets one now."""
    from app.core import sso_only
    from app.services import sign_in
    if settled == sso_only.RESTORED:
        return None
    if sign_in.has_a_password_it_can_type(user) or sso_only.another_way_in(db, user, without=identity):
        return None
    if getattr(user, "sso_only", False):
        # Another provider still holds the account to no password, and is not a way in now (off, or it refused
        # the person): a reset link would be refused for it.
        return (f"This is the only way {user.username} can sign in now: the account signs in only through its "
                "providers, and no other provider it is linked to is on. Turn that provider on, or "
                f"{sso_only.password_remedy(db, user)}, first. To take the account's access away, turn the account "
                "off or delete it.")
    return (f"This is the only way {user.username} can sign in: the account has no password anybody can type. "
            "Make a reset link for it first (Users), so that it can set a password, then unlink. To take the "
            "account's access away, turn the account off or delete it.")


@router.delete("/admin/sso/identities/{identity_id}")
def unlink_identity(identity_id: str, request: Request, current_user: User = Depends(require_interactive_admin),
                    db: Session = Depends(get_db)):
    """An administrator removes one identity from somebody's account: for a person whose provider cannot confirm
    their own unlink (it is off, or no longer signs them in), and for a link that should not be there. Never the
    administrator's own (that is unlinked under Your account). Under the administrators' sign-in policy step-up,
    recorded, and the person and the other administrators are told.

    What the owner's unlink does, it does: the account's flag follows the providers it is still linked to (one
    held to no password by this identity alone may hold a password again, and nothing is minted), and the
    sessions that came through the identity end with it. A hold the identity's provider had on the account (a
    refusal, days run out) ends with the identity: that is this administrator's decision, and is said so.

    Refused, as the owner's own unlink is, where it would leave the account with no way in: no password anybody
    can type and no other identity on a provider that is on. The sentence says what to do first. An account that
    is to have no way in is turned off or deleted, which says so; an unlink that did it said nothing."""
    api = _api()
    client_ip = api.get_client_ip(request)
    identity = _identity_or_404(db, identity_id)
    if str(identity.user_id) == str(current_user.id):
        raise HTTPException(status_code=409, detail={"reason": "own_identity", "message": (
            "Unlink your own identity under Your account.")})
    # Whose account it is, kept before the step-up: that may commit, and what was loaded is read again
    # afterwards. An identity its owner unlinked, or its provider's removal took, in that moment has no row to
    # read again; asked of the loaded one then, the answer was an error and not "no such identity".
    target_id = identity.user_id
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    from app.api import sso_router
    from app.core import sso_only
    from app.services import sso_freshness
    # The account's turn at its sessions before any of its rows (the order of the locks), then the identity as it
    # stands, locked: one unlink at a time.
    api._sessions_turn(db, target_id)
    identity = _identity_or_404(db, identity_id, lock=True)
    user = db.query(User).filter(User.id == identity.user_id).populate_existing().first()
    if user is None:
        raise HTTPException(status_code=404, detail="No such identity.")
    provider = db.query(SsoProvider).filter(SsoProvider.id == identity.provider_id).first()
    label = ((provider.label or provider.name) if provider is not None else None) or "an identity provider"
    standing = sso_freshness.deadline_of(identity, provider)
    now = datetime.utcnow()
    # What the provider had on the account, said as it was. Missed (a refusal, or days run out), its keys were
    # paused. Held to the provider's own sign-in only where the hold applied: the provider closes the other
    # ways in, was turned on when the days ran out (or refused the person), and the account is one a hold
    # reaches (sso_freshness.closes_now, may_be_held: the hold's own rules).
    missed = standing is not None and (standing.refused or standing.due <= now)
    held = bool(missed and sso_freshness.closes_now(standing, now) and sso_freshness.may_be_held(db, user))
    paused = bool(missed and not held)
    settled = sso_only.settle(db, user, without=identity)
    why_not = no_way_in_left(db, user, identity, settled)
    if why_not is not None:
        db.rollback()
        raise HTTPException(status_code=409, detail={"reason": NO_WAY_IN_LEFT, "message": why_not})
    ended = sso_router._end_what_came_through(db, user, identity)
    details = {"user_id": str(identity.user_id), "provider_id": str(identity.provider_id),
               "identity_id": str(identity.id), "linked_by": identity.linked_by, "unlinked_by": "administrator",
               "sessions": ended, "held": held, "keys_paused": paused,
               "due": standing.due.isoformat() + "Z" if standing is not None and standing.due else None,
               "restored": settled == sso_only.RESTORED, "target_username": user.username}
    refused_by_the_provider = bool(standing is not None and standing.refused)
    db.delete(identity)
    db.commit()
    _audit(db, "sso_identity_unlinked", user=current_user, ip=client_ip, resource_type="user",
           resource_id=details["user_id"], details=details)
    if refused_by_the_provider:
        # The provider's refusal ended with the identity: recorded as a refusal lifted, by way of the unlink,
        # so that whoever looks for the refusals an administrator lifted finds this one too.
        _audit(db, "sso_refusal_cleared", user=current_user, ip=client_ip, resource_type="user",
               resource_id=details["user_id"],
               details={"user_id": details["user_id"], "provider_id": details["provider_id"],
                        "identity_id": details["identity_id"], "via": "unlink",
                        "target_username": details["target_username"]})
    may_set_password = settled == sso_only.RESTORED
    try:
        from app.api import sso_providers_router
        has_address = bool((user.email or "").strip())
        sso_router._tell_owner(
            db, user, provider, "A sign-in method was removed from your account",
            f"{current_user.username} unlinked your account from {label}: it can no longer sign in through it."
            + (" " + sso_providers_router.set_a_password(db, has_address=has_address) if may_set_password else ""),
            advice=sso_router.BY_AN_ADMINISTRATOR)
        # Who can give the account a password: the person from the sign-in page where it sends them a link, and
        # always an administrator, with a reset link from the Users page.
        until = (" it sets one with \"Forgot your password?\" on the sign-in page, or you make a reset link for it "
                 "(Users)." if sso_providers_router.self_service_reset(db, has_address=has_address) else
                 " you make a reset link for it (Users, Copy reset link).")
        sso_providers_router._tell_administrators(
            current_user.username, "An identity was unlinked by an administrator",
            f"{current_user.username} unlinked {user.username} from {label}."
            + (f" {label} held that account to its own sign-in (a refusal, or days without a sign-in there): "
               "the hold ended with the identity." if held else "")
            + (f" {label} had paused that account's SSH keys, temporary credentials and devices (a refusal, or "
               "days without a sign-in there): the pause ended with the identity." if paused else "")
            + (" The account may hold a password again. It has none anybody can type until" + until
               if may_set_password else ""))
    except Exception as exc:  # noqa: BLE001 -- the unlink stands without its notices
        log.info("sso unlink notices skipped: %s", type(exc).__name__)
    answer = {"removed": True, "sessions_ended": ended, "held": held, "keys_paused": paused}
    if may_set_password:
        answer["may_set_password"] = True
    return answer
