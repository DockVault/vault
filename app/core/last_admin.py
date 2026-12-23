"""A deployment always keeps one administrator who can act.

Only an administrator can make another administrator, unlock an account or reactivate one. So a
change that removes the last administrator who can still sign in -- demoting them, deactivating,
locking or deleting them -- leaves nobody able to undo it, and recovery needs direct access to the
database. Every route that can make such a change asks :func:`removes_last_admin` first and refuses
with what :func:`why_kept` says when it answers True.

Where people sign in by email address only, an administrator without one cannot sign in either, so there the last
one who has an address stays too.

Administrators cannot do any of those things to themselves either (each route refuses a change to
your own account with its own message), so on its own this guard mostly catches two administrators
removing each other at the same moment. That is why it counts under a row lock.
"""
from app.core import one_at_a_time
from app.core.admin_power import holds_admin_role
from app.core.models import RoleEnum, User

LAST_ADMIN_DETAIL = ("This would leave no active administrator. Make another account an "
                     "administrator first.")
LAST_ADDRESS_DETAIL = ("People sign in by email address here, and this would leave no active administrator who has "
                       "one. Give another administrator an email address, or change how people sign in, first.")


def can_administer(user) -> bool:
    """An administrator who can act right now: active, not locked, and not a temporary administrator.

    A timed lock on the account row (from before automatic locks moved to their own table) counts
    until its time runs out, exactly as sign-in reads it. An automatic lock in sign_in_lockouts does
    not: it only pauses new sign-ins, and the administrator's sessions carry on.

    A temporary administrator (made for a run of the administration on demand, app/core/run_admins.py)
    ends with its run, so it is never the one that remains: taking the last standing administrator out
    is refused during a run as it is outside one, and a run's end never leaves a deployment with none."""
    from app.services.auth_service import account_locked
    return (holds_admin_role(user)
            and getattr(user, "is_active", None) is not False
            and getattr(user, "admin_run_id", None) is None
            and not account_locked(user))


def is_last_able_admin(admins, target_id) -> bool:
    """True if ``target_id`` is the only administrator in ``admins`` who can act."""
    able = [a.id for a in admins if can_administer(a)]
    return able == [target_id]


def can_sign_in_by_address(db, admin) -> bool:
    """Whether this administrator could sign in where people sign in by email address only. Judged by what the address
    leads to, not by whether there is one: a sign-in goes through find_user_by_email, which finds nobody for an
    address that two accounts hold in another case (an install from before that was refused)."""
    from app.core.email_identity import find_user_by_email
    if not (admin.email or "").strip():
        return False
    found = find_user_by_email(db, admin.email)
    return found is not None and found.id == admin.id


def is_last_by_address(db, admins, target_id) -> bool:
    """True if people sign in by email address only and ``target_id`` is the only one in ``admins`` who can act and
    can sign in so."""
    from app.core import settings_store
    from app.core.account_policy import effective_account_policy
    if effective_account_policy(settings_store.global_settings(db))["login_identifier"] != "email":
        return False
    return [a.id for a in admins if can_administer(a) and can_sign_in_by_address(db, a)] == [target_id]


def why_kept(db, target) -> str:
    """What to say when :func:`removes_last_admin` answered True for ``target``, whose rows it still holds."""
    admins = db.query(User).filter(User.role == RoleEnum.ADMIN).all()
    if not is_last_able_admin(admins, target.id) and is_last_by_address(db, admins, target.id):
        return LAST_ADDRESS_DETAIL
    return LAST_ADMIN_DETAIL


def removes_last_admin(db, target) -> bool:
    """True if taking ``target`` out of the administrators would leave none who can act, or, where people sign in by
    email address only, none of them who can sign in.

    Every administrator row is locked first, in id order. Two such changes made at the same moment
    could otherwise both pass, each counting the other as the one who remains; with the lock the
    second waits for the first to commit and then counts what it left. populate_existing() makes the
    count read the rows as they stand under the lock, not as this session first loaded them.

    Call it BEFORE changing anything on ``target``: the refresh reloads every administrator this
    session holds, and would discard an edit not yet written.

    The routes that ask go on to end ``target``'s sessions (a lock, a deactivation, a demotion), which takes the
    account's turn at its sessions: that turn comes before any account's row (app/services/sign_in.py, "The order
    of the locks"), so it is taken here first. After it the turn at the administrators' addresses, whether the change
    names one or not: the same save may take the target's address away, which asks for that turn, and another
    administrator who takes their own away holds it and goes on to a row locked here. The rows are locked with their
    keys left free, so a row that names an administrator, written meanwhile, waits for nothing."""
    target_id = getattr(target, "id", None)
    if target_id is not None:
        from app.core import sign_in_lockout
        sign_in_lockout.take_sessions_turn(db, target_id)
    one_at_a_time.take_until_the_end(db, one_at_a_time.ADMIN_ADDRESSES)
    admins = (db.query(User).filter(User.role == RoleEnum.ADMIN).order_by(User.id)
              .populate_existing().with_for_update(key_share=True).all())
    return is_last_able_admin(admins, target_id) or is_last_by_address(db, admins, target_id)
