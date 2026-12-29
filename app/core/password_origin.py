"""Whether an account's current password is its own, or one someone else set.

Someone who set another person's password knows it, and keeps knowing it after that person is made an
administrator: they could sign in as the new administrator and, after 14 days, approve their own held
changes to someone's sign-in details (app/core/credential_changes.py). So the account records when its
current password was set by someone else, and by whom:

  * ``users.password_set_by_other_at``: when, or NULL when the password is the person's own (or nothing
    says otherwise: an account from before these columns whose history the audit log does not show);
  * ``users.password_set_by``: the account that set it, NULL for the server's operator on the host or
    once that account is deleted. It stays when the person sets their own (from 0.42.0: an earlier release cleared
    it): for 14 days after that whoever set it still counts as one who could have signed in as them
    (app/core/credential_changes.py, could_sign_in_as). Only with the time beside it does it say whose the password
    is now.

Set (someone else): an administrator, a user who manages users, or the host operator setting a
password (an approved held change counts as the one who asked for it); a reset link another account made
being used (whoever uses it, its maker could have); an administrator creating an account with a password.

Cleared (the person's own): the person changing their password themselves, to a different one (the same
password again is no change of hands); a reset link the person asked for, or one the server's operator
made on the host; accepting an invitation or signing up (new accounts start clear). The administrator
account the server creates from its .env at first start starts clear too: whoever runs the server
chose it for themselves.

What follows from it: when such an account is made an administrator, the password becomes unusable, its
sessions end, and the person sets a new one through a link to their own inbox (app/api/api_server.py,
_take_back_password_at_promotion), and so too when the account held such a password within the last 14 days
(lately_set_by_other). Whoever promotes may leave the new password out for any other account, and not for these
(app/core/password_at_promotion.py). And an administrator whose current password someone else set may not approve a
held change (credential_changes.refusal_reason).

``users.password_set_by_other_ended_at`` records when a password someone else set last stopped being the
account's: the person replaced it with one of their own (whoever was signed in as them: the one who set it could
have done it), or it was taken back at a promotion (whoever made the promotion may hold the link that chooses the
next one). A secure room is not handed to the account for 14 days after it (app/core/rooms.py), so signing in as
the person and changing the password one set for them does not make it "theirs" at once. It is kept on the
account, not read from the audit log, which retention may delete sooner. At the upgrade to 0.40.0 it is filled once
for the accounts there already (fill_ended_at_upgrade), more widely, as the audit log cannot always tell whose a
password was: with the time of the person's latest change of their own password, or of a take-back, in the 14 days
before the upgrade, whatever the password was before; or with the time of the upgrade itself when rows of those days
may have been deleted.

``users.password_known_since`` records when the time began in which somebody else may have known the account's
password: when the first one was set, for as long as no 14 days of the person's own password lie between
(known_since). Whoever was signed in as the account in that time may have added to it what signs in without the
password (app/core/added_meanwhile.py) or changed its address (app/core/unproven_address.py).

This module never commits: each caller changes the account in its own transaction.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import text

# Added on an existing deployment (a fresh one gets them from the model), with the audit-log backfill in
# the same transaction: add_columns_once.
COLUMNS_DDL = ("ALTER TABLE users"
               " ADD COLUMN IF NOT EXISTS password_set_by UUID REFERENCES users(id) ON DELETE SET NULL,"
               " ADD COLUMN IF NOT EXISTS password_set_by_other_at TIMESTAMP")
# The same for users.password_set_by_other_ended_at: add_ended_column_once. Nullable, with no default, so an earlier
# release reads and writes the table without knowing it.
ENDED_DDL = "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_set_by_other_ended_at TIMESTAMP"
# And for users.password_known_since: add_known_column_once.
KNOWN_DDL = "ALTER TABLE users ADD COLUMN IF NOT EXISTS password_known_since TIMESTAMP"
# How long after it ended a password someone else set still counts (app/core/rooms.py waits the same 14 days).
ENDED_WINDOW_DAYS = 14

HOST_OPERATOR = "operator@host"

# What of the account says whose its password is: read again together (app/core/sso_only.read_again) in the account's
# turn at its sessions, which every change of a password takes, by what decides on it or writes it there.
COLUMNS = ("password_hash", "password_nobody_knows", "had_a_password_at", "password_set_by",
           "password_set_by_other_at", "password_set_by_other_ended_at", "password_known_since")


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def set_by_other(user, setter_id, now: Optional[datetime] = None, *, known: bool = True) -> None:
    """Someone other than the person (``setter_id``, None for the host operator) set ``user``'s password. ``known``:
    False for one made of random bytes, which nobody learnt (mark_nobody_knows): no time of known_since begins."""
    user.password_known_since = known_since(user, now) or ((now or _now()) if known else None)
    user.password_set_by = setter_id
    user.password_set_by_other_at = now or _now()


def set_by_self(user, now: Optional[datetime] = None) -> None:
    """The person set their own password. When the one it replaces was set by someone else, that one ended now:
    whoever set it could have signed in as the person and made this change. So ``password_set_by`` stays."""
    if is_set_by_other(user):
        user.password_set_by_other_ended_at = now or _now()
    user.password_set_by_other_at = None


def taken_back(user, now: Optional[datetime] = None, *, all_gone: bool = False) -> None:
    """``user``'s password, set by someone else, was taken back at a promotion: it ended now. The account stays
    marked as holding a password someone else set until the person sets one of their own. ``all_gone``: what was added
    to the account while somebody else may have known the password was taken away with it, so that time begins anew.
    Otherwise it goes on, and the next promotion names what is still there."""
    now = now or _now()
    if all_gone and known_since(user, now) is not None:
        user.password_known_since = now
    user.password_set_by_other_ended_at = now


def set_by_other_ended_since(user, since: datetime) -> bool:
    """Whether a password someone else set stopped being ``user``'s after ``since``
    (``users.password_set_by_other_ended_at``)."""
    when = getattr(user, "password_set_by_other_ended_at", None)
    return when is not None and when > since


def lately_set_by_other(user, now: Optional[datetime] = None) -> bool:
    """Whether ``user``'s password counts as their own, but one someone else set ended within the last
    ENDED_WINDOW_DAYS. Asked of that time and not of who set it, who may be the host operator or an account deleted
    since: neither is named."""
    return not is_set_by_other(user) and set_by_other_ended_since(
        user, (now or _now()) - timedelta(days=ENDED_WINDOW_DAYS))


def known_since(user, now: Optional[datetime] = None) -> Optional[datetime]:
    """Since when somebody else may have known a password of ``user``, or None when no such time runs: neither is the
    password one somebody else set, nor did such a one end within the last ENDED_WINDOW_DAYS. None too where the only
    password somebody else gave the account was random bytes (a provider's people). A password an earlier release set,
    run for a while after going back to it, has no entry in the column: from when it was set."""
    if not (is_set_by_other(user) or lately_set_by_other(user, now)):
        return None
    since = getattr(user, "password_known_since", None)
    if since is None and is_set_by_other(user) and getattr(user, "password_nobody_knows", None) is None:
        since = user.password_set_by_other_at
    return since


def count_as_set_by_other(user) -> None:
    """``user``'s password, their own since one someone else set ended (lately_set_by_other), counts as that one again:
    from its end on, and as set by the same account, until the person sets their next one."""
    set_by_other(user, user.password_set_by, user.password_set_by_other_ended_at, known=known_since(user) is not None)


def _digest(password_hash) -> str:
    import hashlib
    return hashlib.sha256(str(password_hash).encode("utf-8")).hexdigest()


def mark_nobody_knows(user) -> None:
    """Call it right after a hash of random bytes was written to ``user``: nobody, the person included, can type a
    password for it. The mark is a digest of that very hash. It therefore counts only while the hash is unchanged:
    a reset link, an administrator's password, the person's own, an earlier release that knows nothing of the
    column, a statement over many rows all end it by writing another hash, without having to clear it."""
    user.password_nobody_knows = _digest(user.password_hash) if getattr(user, "password_hash", None) else None


def note_it_was_known(user, now: Optional[datetime] = None) -> None:
    """Call it right before ``user``'s password is replaced by one nobody knows (a provider that stops its
    people's passwords, a password taken back at a promotion). When the password that goes is one somebody could
    type (the person's own, or one somebody set for them), the account records that it has had one
    (``users.had_a_password_at``), the first time and for good: the hash that said so is about to be gone, and
    the mark of the new one would say that the account never had a password."""
    if (getattr(user, "password_hash", None) and not nobody_knows(user)
            and getattr(user, "had_a_password_at", None) is None):
        user.had_a_password_at = now or _now()


def has_had_one(user) -> bool:
    """Whether ``user`` once held a password somebody could type that has been replaced since
    (:func:`note_it_was_known`)."""
    return getattr(user, "had_a_password_at", None) is not None


def nobody_knows(user) -> bool:
    """Whether ``user``'s password is one nobody can type (:func:`mark_nobody_knows`). Such an account is asked
    for no password where one would otherwise be owed: it could not answer, and would be shut out."""
    mark, stored = getattr(user, "password_nobody_knows", None), getattr(user, "password_hash", None)
    return isinstance(mark, str) and bool(mark) and bool(stored) and mark == _digest(stored)


def is_set_by_other(user) -> bool:
    return getattr(user, "password_set_by_other_at", None) is not None


# --------------------------------------------------------------------------- the backfill

# The audit rows that say who set an account's password, and the reset links it was set with.
_ACTIONS = ("user_created", "user_updated", "USER_UPDATED", "credential_change_approved", "self_account_update",
            "password_reset_link_minted", "password_reset_link_sent", "password_reset_completed")


def _is_host(row) -> bool:
    return row.user_id is None and row.username == HOST_OPERATOR


def _other_than(row, account: str):
    """(True, setter id or None) when the row's actor is someone other than ``account``, (False, None) when it
    is the account itself, None when the row names no actor."""
    if _is_host(row):
        return True, None
    if row.user_id is None:
        return None
    return (str(row.user_id) != account, row.user_id if str(row.user_id) != account else None)


def _link_maker(row, account: str):
    """(made by another account, its id) for a reset link the row records as made. One the host operator
    made counts as the person's own, as when it is used (api_server.do_reset); so does one whose maker the
    row does not name."""
    who = _other_than(row, account)
    if who is None or _is_host(row):
        return False, None
    return who


# What a password event of the audit log did to whose the password is: someone else set it, the person set it, or a
# password someone else set was taken back at a promotion (the account stays marked).
OTHER, OWN, TAKEN_BACK = "other", "own", "taken_back"


def _events(db, actions=_ACTIONS):
    """(account id (str), OTHER / OWN / TAKEN_BACK, setter id or None, when) for each audit row among
    ``actions`` that says whose an account's password became, oldest first. A reset link used is judged as its row says,
    or, on a row that does not say, by the newest link made for that account before it (derive_from_audit)."""
    from app.core.models import AuditLog
    names = None
    links = {}        # account -> the maker of the newest reset link for it: (made by another, maker id)
    rows = (db.query(AuditLog.action, AuditLog.user_id, AuditLog.username, AuditLog.resource_id,
                     AuditLog.details, AuditLog.timestamp)
            .filter(AuditLog.action.in_(actions), AuditLog.status == "success")
            .order_by(AuditLog.timestamp, AuditLog.id)
            .yield_per(2000))
    for row in rows:
        details = row.details if isinstance(row.details, dict) else {}
        action = row.action
        if action == "user_created":
            account = row.resource_id
            who = _other_than(row, account) if account else None
            if who is not None:
                yield (account, OTHER, who[1], row.timestamp) if who[0] else (account, OWN, None, row.timestamp)
        elif action in ("user_updated", "USER_UPDATED"):
            changes = details.get("changes")
            account = row.resource_id
            if not (account and isinstance(changes, dict) and "password" in changes):
                continue
            who = _other_than(row, account)
            if who is not None:
                yield (account, OTHER, who[1], row.timestamp) if who[0] else (account, OWN, None, row.timestamp)
        elif action == "credential_change_approved":
            account = row.resource_id
            if not account:
                continue
            if details.get("kind") == "password":
                # Set as the one who asked for it chose it.
                if names is None:
                    from app.core.models import User
                    names = {n: i for i, n in db.query(User.id, User.username).all()}
                yield account, OTHER, names.get(details.get("requested_by")), row.timestamp
            elif details.get("kind") == "reset_link":
                # Its maker is the administrator who approved it (or the host operator).
                links[account] = _link_maker(row, account)
        elif action in ("password_reset_link_minted", "password_reset_link_sent"):
            account = details.get("target_user_id")
            if account:
                links[account] = _link_maker(row, account)
        elif action == "password_reset_completed":
            if row.user_id is None:
                continue
            account = str(row.user_id)
            made_by_other, maker = links.pop(account, (False, None))
            # The release that used the link wrote whose the password became (rows since 0.34.0), knowing the link
            # itself: the newest one the rows name may not be it (a link the person asks for writes no row that
            # names them), and a maker whose account was deleted since is named by none.
            said = details.get("link_made_by_other")
            if isinstance(said, bool):
                made_by_other = said
            yield (account, OTHER, maker, row.timestamp) if made_by_other else (account, OWN, None, row.timestamp)
        elif action == "self_account_update":
            if row.user_id is not None and "password" in (details.get("fields") or []):
                yield str(row.user_id), OWN, None, row.timestamp
        elif action == "password_reset_at_promotion":
            if row.resource_id:
                yield row.resource_id, TAKEN_BACK, None, row.timestamp


def derive_from_audit(db) -> dict:
    """{account id (str): (setter id or None, when)} for every account whose current password the audit log
    says someone else set, reading the rows oldest first so the newest event decides. An account the log
    says nothing about is not in it (its password counts as its own). A reset link used is judged as its row
    says (whose the release that used it recorded), else by the newest link made for that account before it:
    made by another account, the password counts as that account's; asked for by the person, or made on the
    host, as the person's own."""
    state = {}        # account -> (setter id or None, when) when someone else set it; None when its own
    for account, kind, setter, when in _events(db):
        state[account] = (setter, when) if kind == OTHER else None
    # An account that joined by invitation or signed up chose its first password, and no row before that
    # can name it, so those rows are not read.
    return {account: value for account, value in state.items() if value is not None}


def backfill_from_audit(db) -> int:
    """Record, from the audit log, whose password each existing account holds (derive_from_audit), in the
    caller's transaction. A setter whose account is gone is recorded as NULL. Returns how many accounts
    were marked as holding a password someone else set."""
    from app.core.models import User
    found = derive_from_audit(db)
    if not found:
        return 0
    existing = {str(i): i for (i,) in db.query(User.id).all()}
    marked = 0
    for account, (setter, when) in found.items():
        user_id = existing.get(account)
        if user_id is None:
            continue
        setter_id = setter if setter is not None and str(setter) in existing else None
        db.query(User).filter(User.id == user_id).update(
            {User.password_set_by: setter_id, User.password_set_by_other_at: when}, synchronize_session=False)
        marked += 1
    return marked


def columns_exist(db) -> bool:
    return db.execute(text(
        "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name = 'users' AND column_name = 'password_set_by_other_at'")).first() is not None


def add_columns_once(db) -> Optional[int]:
    """On a deployment whose ``users`` table has no such columns yet (upgraded from an earlier release),
    add them and fill them from the audit log, in the caller's transaction, and return how many accounts
    were marked. None when they were there already: filled once, when they are added. A password set
    while an older release ran afterwards is not recorded, and counts as the person's own."""
    if columns_exist(db):
        return None
    db.execute(text("SET LOCAL lock_timeout = 0"))
    db.execute(text(COLUMNS_DDL))
    return backfill_from_audit(db)


# --------------------------------------------------------------------------- the end of a password someone else set,
# --------------------------------------------------------------------------- at the upgrade

def _ended_from_audit(db, since: datetime) -> dict:
    """{account id (str): the time of its latest row of the person setting their own password, or of one taken back at
    a promotion} where that time is after ``since``: as late as the audit rows in the table allow a password someone
    else set to have ended. Such a row counts whatever the rows before it say. They may have moved into the archive
    (app/core/audit_archive.py) or been deleted; they may name an actor whose account was deleted since, and are then
    read as naming nobody; and an earlier release wrote the person's own change when it set the same password again,
    which kept the mark. So an account waits 14 days from its latest change of its own, even where the password that
    change replaced was its own too. One older than ``since`` holds nothing and is not recorded, nor is one with no
    time (the vault writes none, but restored or hand-made rows may lack it): it says nothing of those days."""
    ended = {}
    for account, kind, _setter, when in _events(db, _ACTIONS + ("password_reset_at_promotion",)):
        if kind in (OWN, TAKEN_BACK) and when is not None and when > since:
            ended[account] = when
    return ended


# The audit pruner's job (app/core/retention.py): its retention_pruned rows name the newest row each pass deleted.
_AUDIT_JOB = "audit_logs"


def _parse_iso(value) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value[:-1] if value.endswith("Z") else value)
    except ValueError:
        return None
    return when if when.tzinfo is None else when.astimezone(timezone.utc).replace(tzinfo=None)


def rows_may_be_gone_since(db, since: datetime) -> bool:
    """Whether audit rows written after ``since`` may have been deleted, so the table may lack the row that would
    show a password someone else set coming to an end: the audit pruner says it deleted some (each of its
    ``retention_pruned`` rows names the newest row its pass deleted; they are administration rows, which the size
    cap never deletes, kept a year by default, and a pass that deletes one writes its own), or
    AUDIT_LOG_RETENTION_DAYS keeps rows for less than that (as a release before the pruner deleted them). A pruner's
    row that does not say what it deleted counts."""
    from app.core.config import settings
    from app.core.models import AuditLog
    days = getattr(settings, "audit_log_retention_days", 0)
    if isinstance(days, int) and not isinstance(days, bool) and 0 < days < ENDED_WINDOW_DAYS:
        return True
    rows = (db.query(AuditLog.details)
            .filter(AuditLog.action == "retention_pruned", AuditLog.resource_id == _AUDIT_JOB,
                    AuditLog.timestamp >= since))
    for (details,) in rows:
        newest = _parse_iso(details.get("newest")) if isinstance(details, dict) else None
        if newest is None or newest >= since:
            return True
    return False


def ended_column_exists(db) -> bool:
    return db.execute(text(
        "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name = 'users' AND column_name = 'password_set_by_other_ended_at'")).first() is not None


def fill_ended_at_upgrade(db, now: Optional[datetime] = None) -> int:
    """Fill ``users.password_set_by_other_ended_at`` for the accounts there before the column, in the caller's
    transaction; returns how many got a time. Each gets the time of its latest change of its own password, or of one
    taken back at a promotion, that the audit rows show in the 14 days before the upgrade (_ended_from_audit). An
    account they show none for may still have replaced a password someone else set with one of its own in those
    days, with nothing on the account to say so: when the rows of those days may be gone (rows_may_be_gone_since),
    every such account gets the upgrade time, and waits 14 days, unless its password is someone else's (refused as
    such until the person sets one, which writes the time) or one nobody can type. An account whose rows of those
    days are all there and show no such change is not held: its password has been its own for at least 14 days.
    The rows of the person's own change are written after it is committed, and not at all when that write fails (the
    routes that set a password go on; a take-back's row is written in the promotion's own transaction): the fallback
    covers rows deleted, not a row never written. Under the fallback, an account whose own change in those days the
    rows show keeps that time."""
    from types import SimpleNamespace
    from app.core.models import User
    now = now or _now()
    since = now - timedelta(days=ENDED_WINDOW_DAYS)
    existing = {str(i): i for (i,) in db.query(User.id).all()}
    filled = set()
    for account, when in _ended_from_audit(db, since).items():
        if account in existing:
            db.query(User).filter(User.id == existing[account]).update(
                {User.password_set_by_other_ended_at: when}, synchronize_session=False)
            filled.add(existing[account])
    if rows_may_be_gone_since(db, since):
        rows = (db.query(User.id, User.password_hash, User.password_nobody_knows)
                .filter(User.password_set_by_other_at.is_(None))
                .filter(User.password_set_by_other_ended_at.is_(None)
                        | (User.password_set_by_other_ended_at < since)).all())
        held = [i for i, stored, mark in rows
                if not nobody_knows(SimpleNamespace(password_hash=stored, password_nobody_knows=mark))]
        for start in range(0, len(held), 500):
            db.query(User).filter(User.id.in_(held[start:start + 500])).update(
                {User.password_set_by_other_ended_at: now}, synchronize_session=False)
        filled.update(held)
    return len(filled)


def add_ended_column_once(db, now: Optional[datetime] = None) -> Optional[int]:
    """On a deployment whose ``users`` table has no ``password_set_by_other_ended_at`` yet (upgraded from an earlier
    release), add it and fill it (fill_ended_at_upgrade) in the caller's transaction, and return how many accounts got
    a time. None when it was there already: filled once, when it is added. A password an earlier release sets
    afterwards is not recorded, as for the two columns above."""
    if ended_column_exists(db):
        return None
    db.execute(text("SET LOCAL lock_timeout = 0"))
    db.execute(text(ENDED_DDL))
    return fill_ended_at_upgrade(db, now)


# --------------------------------------------------------------------------- since when, at the upgrade

def _known_from_audit(db, *, first: bool = False) -> dict:
    """{account id (str): since when somebody else may have known its password}, as known_since means it, from the
    audit rows in the table: from the first password somebody else set, with no ENDED_WINDOW_DAYS of the person's own
    between it and the next one. ``first``: from the first such password of all, whatever came between."""
    since, ended = {}, {}
    for account, kind, _setter, when in _events(db, _ACTIONS + ("password_reset_at_promotion",)):
        if when is None:
            continue
        if kind != OTHER:
            ended.setdefault(account, when)
        elif account not in since or (
                not first and when - ended.get(account, when) > timedelta(days=ENDED_WINDOW_DAYS)):
            since[account] = when
        if kind == OTHER:
            ended.pop(account, None)
    return since


def fill_known_at_upgrade(db, now: Optional[datetime] = None) -> int:
    """For each account whose password somebody else set, or lately had set, before the vault kept since when: the time
    the audit rows give, else the time that password was set, else the account's beginning. In the caller's
    transaction; returns how many accounts got a time.

    And where the rows show that the account changed its own address in that time, and that nobody else gave it an
    address since (which confirms it, email_confirmation), that is noted as app/core/unproven_address.py notes it from
    now on, with the address before where the row names it. An address the account changed to when that time was over,
    or whose time is over by now, is noted as one it chose (unproven_address.chosen_by_the_account)."""
    from app.core.models import AuditLog, User
    audit, moved, last = _known_from_audit(db), {}, {}
    for account, action, details, when in (
            db.query(AuditLog.user_id, AuditLog.action, AuditLog.details, AuditLog.timestamp)
            .filter(AuditLog.action.in_(("self_account_update", "email_change_confirmed", "email_confirmed")),
                    AuditLog.status == "success", AuditLog.user_id.isnot(None), AuditLog.timestamp.isnot(None))
            .order_by(AuditLog.timestamp, AuditLog.id).yield_per(2000)):
        details = details if isinstance(details, dict) else {}
        if action == "email_change_confirmed" or "email" in (details.get("fields") or []):
            moved.setdefault(account, []).append((when, details.get("old_email")))
            last[account] = when
        elif action == "email_confirmed" and details.get("method") == "code":
            last[account] = when                            # their own word for it: it tells no more than the change
    filled = 0
    for user in db.query(User).filter(User.password_set_by_other_at.isnot(None)
                                      | User.password_set_by_other_ended_at.isnot(None)).all():
        random_only = nobody_knows(user) and user.password_set_by_other_ended_at is None
        if random_only or not (is_set_by_other(user) or lately_set_by_other(user, now)):
            continue
        shown = audit.get(str(user.id)) or user.password_set_by_other_at
        user.password_known_since = shown or user.created_at
        filled += 1
        own = [move for move in moved.get(user.id, ()) if shown is not None and move[0] >= shown]
        if own and (user.email_confirmed_at is None or user.email_confirmed_at <= last[user.id]):
            user.email_unproven_at, user.email_unproven_before = own[-1][0], own[0][1]
    first = _known_from_audit(db, first=True)
    for account, moves in moved.items():
        user, shown = db.get(User, account), first.get(str(account))
        if user is None or shown is None or not user.email or user.email_unproven_at is not None:
            continue
        own = [move for move in moves if move[0] >= shown]
        if (own and (own[0][1] or "").lower() != user.email.lower()
                and (user.email_confirmed_at is None or user.email_confirmed_at <= last[account])):
            user.email_unproven_before = own[0][1] or ""
    db.flush()
    return filled


def known_column_exists(db) -> bool:
    return db.execute(text(
        "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
        "AND table_name = 'users' AND column_name = 'password_known_since'")).first() is not None


def add_known_column_once(db, now: Optional[datetime] = None) -> Optional[int]:
    """As add_ended_column_once, for ``users.password_known_since`` (fill_known_at_upgrade), after that one, whose
    column the filling reads, and after the two columns of app/core/unproven_address.py."""
    if known_column_exists(db):
        return None
    db.execute(text("SET LOCAL lock_timeout = 0"))
    db.execute(text(KNOWN_DDL))
    return fill_known_at_upgrade(db, now)
