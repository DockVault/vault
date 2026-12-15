"""Changes to managed settings (app/core/settings_registry.py): a change that deletes data sooner waits.

A setting whose spec names a reduction direction (``reduction``) can be changed two ways:

- a change that keeps data at least as long applies at once: the value is stored, with a
  ``setting_changed`` audit row naming the values in force before and after;
- a change that deletes data sooner (a reduction) waits RETENTION_REDUCTION_DELAY_DAYS (7 by default, at
  least 1): it is recorded as a pending change in ``managed_setting_changes``, with a
  ``setting_change_requested`` row, and the pruner applies it once it is due (apply_due), writing
  ``setting_change_applied``. Any administrator may cancel it before then, the one who asked included
  (``setting_change_cancelled``).

Whether a change deletes sooner is decided against the setting in force (the administrator's value, else
the deployment's), read from the table in the request's transaction, never from a process's copy, which may
be seconds old. The setting decides, not the value it resolves to under the deployment's floor and ceiling:
lowering a setting the ceiling clamps is a reduction even where the clamp keeps today's value, because the
lower setting counts the day the deployment moves its bound. (Clamping never reverses an order, so a value
that falls always comes with a setting that falls.)

A newer change of a setting supersedes the pending one: whichever way it goes, the pending change ends as
superseded. Asking for the value already in force while a change is pending keeps that value, and cancels
the pending change.

Every change is written with its audit row in one transaction, so a change whose row cannot be written is
not made. After the commit every active administrator is told, in the app and by email: the email is a
system email, which no setting turns off. Requests, cancels and applying take a table lock on Postgres, so
two of them never decide from the same state.

The server's operator can also clear an administrator's value from the host (clear_by_host), for a setting whose
change deletes nothing sooner, whatever the deployment's lock says: the way back from a narrowing of where the
administration can be reached from that keeps every administrator out. It writes the same audit row, naming the
operator, and every administrator is told.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Callable, Optional

from app.core import settings_registry as registry

PENDING = "pending"
APPLIED = "applied"
CANCELLED = "cancelled"
SUPERSEDED = "superseded"

DELAY_KEY = "retention_reduction_delay_days"

registry.register(registry.SettingSpec(
    level=registry.ADVANCED, since="0.34.0", step_up=registry.MANAGED_STEP_UP,
    key=DELAY_KEY, kind="int", default=7, env="retention_reduction_delay_days", minimum=1, maximum=90,
    editable=registry.ENV_ONLY, group="retention", unit="days",
    label="Wait before a change that deletes records sooner",
    help="A change that makes records be deleted sooner takes effect only after this many days; any "
         "administrator can cancel it meanwhile, and every administrator is told."))

# The audit rows this module writes.
CHANGED = "setting_changed"
REQUESTED = "setting_change_requested"
SCHEDULED_ACTION = "setting_change_scheduled"
CANCELLED_ACTION = "setting_change_cancelled"
APPLIED_ACTION = "setting_change_applied"

# Checks across settings, added by the modules whose settings must agree with each other: each is given the
# spec and the value asked for (None: the deployment's value) and returns a refusal in plain words, or None.
CROSS_CHECKS: list = []

# What records a change the panel refused (PUT /settings/managed/{key}), added by the modules whose refusals are worth
# a record: each is given the session, the spec, the value asked for, the refusal and the administrator, and writes
# what it keeps of a refusal of its own settings (it commits on its own), or nothing.
REFUSAL_RECORDERS: list = []

# The in-app notice's type, and the system email every administrator is sent.
NOTICE_TYPE = "retention_change"
EMAIL_ACTION = "retention_change"
# The same for a setting on the Sign-in methods page (the passkey settings), where nothing deletes records sooner:
# its own notice type and system email, and the notice opens that page. The single sign-on providers tell the
# administrators of their changes with these too.
SIGN_IN_NOTICE_TYPE = "sign_in_policy_change"
SIGN_IN_EMAIL_ACTION = "sign_in_policy_change"
SIGN_IN_TARGET = "#settings/signin"
# The same for where the administration can be reached from (app/core/admin_access_settings.py, on the Security
# page): its own notice type and system email, and the notice opens that page.
ADMIN_ACCESS_GROUP = "admin_access"
ADMIN_ACCESS_NOTICE_TYPE = "admin_access_change"
ADMIN_ACCESS_EMAIL_ACTION = "admin_access_change"
ADMIN_ACCESS_TARGET = "#settings/security"
# The same for what each of the vault's detectors does when it fires (app/core/tripwire.py, the group tripwire on
# Settings, Activity and records): its own notice type and system email, and the notice opens the Settings page.
DETECTION_GROUP = "tripwire"
DETECTION_NOTICE_TYPE = "detection_change"
DETECTION_EMAIL_ACTION = "detection_change"
DETECTION_TARGET = "#settings"


def utcnow() -> datetime:
    """Now as the tables store it: UTC, with no time zone attached."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def delay() -> timedelta:
    return timedelta(days=registry.resolve(DELAY_KEY))


@dataclass
class Outcome:
    """What a request did: ``applied`` (stored now), ``pending`` (waits for ``change.effective_at``),
    ``kept`` (the value in force stays, and the pending change ended), or ``unchanged`` (nothing to do)."""
    status: str
    key: str
    old: object = None
    new: object = None
    setting: object = None
    change: object = None
    superseded: list = field(default_factory=list)
    # The audit row the change wrote, and the cancel rows of the pending changes it kept (for the chain).
    audit_row: object = None
    cancel_rows: list = field(default_factory=list)


def _lock(db) -> None:
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        from sqlalchemy import text
        db.execute(text("LOCK TABLE managed_setting_changes IN SHARE ROW EXCLUSIVE MODE"))


def in_force(db, spec: registry.SettingSpec):
    """(stored, setting, value) for ``spec``, read in ``db``'s transaction: the administrator's stored value
    that applies (None when there is none, or it is invalid, or the setting is locked), the setting in force
    (that, else the deployment's value), and the value it resolves to under the deployment's bounds."""
    from app.core.models import ManagedSetting
    row = db.get(ManagedSetting, spec.key)
    stored = None
    if row is not None and not registry.is_locked(spec):
        stored = registry._stored_value(spec, {spec.key: (row.value, row.version)})
    deployment, _source = registry.deployment_value(spec)
    setting = stored if stored is not None else deployment
    floor, ceiling = registry.bounds(spec)
    return stored, setting, registry.clamp(spec, setting, floor, ceiling)


def resolved(spec: registry.SettingSpec, setting):
    """The value ``setting`` (None: the deployment's value) resolves to under the deployment's bounds."""
    deployment, _source = registry.deployment_value(spec)
    floor, ceiling = registry.bounds(spec)
    return registry.clamp(spec, deployment if setting is None else setting, floor, ceiling)


def deletes_sooner(spec: registry.SettingSpec, old_setting, new_setting) -> bool:
    """Whether moving from the old setting to the new one makes data be deleted sooner."""
    return registry.is_reduction(spec, old_setting, new_setting)


def pending_for(db, key: Optional[str] = None):
    from app.core.models import ManagedSettingChange as Change
    query = db.query(Change).filter(Change.status == PENDING)
    if key is not None:
        query = query.filter(Change.key == key)
    return query.order_by(Change.requested_at).all()


def _audit(db, action, *, user=None, details, key):
    """Add the audit row of a change to ``db``'s transaction, and return it (its id goes into the change's
    seal in the audit chain)."""
    from app.services.audit_logger import AuditLogger
    row = AuditLogger(db).build_row(action=action, status="success", user=user, resource_type="setting",
                                    resource_id=key, details=details)
    db.add(row)
    return row


def _end(change, status, *, by_id, by_name, now, reason) -> None:
    change.status, change.decided_by, change.decided_by_name = status, by_id, by_name
    change.decided_at, change.reason = now, reason


def request(db, key: str, requested, *, actor, now: Optional[datetime] = None, judge=None) -> Outcome:
    """An administrator's ``requested`` value for ``key`` (None: back to the deployment's value), in ``db``'s
    transaction, with its audit row. It does not commit. The caller checks first that the panel may set
    the value (managed_settings_router.refusal). ``judge`` (app/core/audit_chain_policy_seals.Judge), for a
    setting the audit chain records, gives the value in force and the change's direction from the chain
    instead of from the stored value."""
    from app.core.models import ManagedSettingChange as Change
    spec = registry.spec_for(key)
    if spec is None:
        raise registry.SettingRefused(f"{key} is not a setting the panel manages")
    now = now or utcnow()
    _lock(db)
    db_stored = in_force(db, spec)[0]
    stored, old_setting, old_value = judge.in_force() if judge is not None else in_force(db, spec)
    new_setting = requested if requested is not None else registry.deployment_value(spec)[0]
    new_value = resolved(spec, requested)
    waiting = pending_for(db, key)
    base = dict(key=key, old=old_value, new=new_value, setting=requested)
    # With the chain's judge, the value in force is the chain's, and the database must hold it too: a value
    # the database lost, or one written into it without the chain's key, is put right by storing the request.
    if requested == stored and (judge is None or (requested == db_stored and not judge.alters_chain(requested))):
        if not waiting:
            return Outcome("unchanged", **base)
        rows = []
        for change in waiting:
            _end(change, SUPERSEDED, by_id=actor.id, by_name=actor.username, now=now,
                 reason="the value in force was kept")
            rows.append(_audit(db, CANCELLED_ACTION, user=actor, key=key, details={
                "key": key, "change_id": str(change.id), "old": change.old_value, "new": change.new_value,
                "setting": change.setting, "kept": old_value}))
        return Outcome("kept", superseded=waiting, cancel_rows=rows, **base)
    sooner = judge.deletes_sooner(requested) if judge is not None else deletes_sooner(spec, old_setting, new_setting)
    if sooner:
        # It waits at least a day, and a temporary administrator's run is at most two hours (app/core/run_admins.py):
        # refused before a change waiting already is superseded.
        from app.core import run_admins
        run_admins.refuse_sooner(actor)
    for change in waiting:
        _end(change, SUPERSEDED, by_id=actor.id, by_name=actor.username, now=now,
             reason="a newer change of the same setting")
    superseded = [str(c.id) for c in waiting]
    if not sooner:
        registry.store(db, key, requested, by_id=actor.id, by_name=actor.username, now=now)
        row = _audit(db, CHANGED, user=actor, key=key, details={**base, "superseded": superseded})
        return Outcome("applied", superseded=waiting, audit_row=row, **base)
    change = Change(key=key, setting=requested, old_value=old_value, new_value=new_value, status=PENDING,
                    requested_by=actor.id, requested_by_name=actor.username, requested_at=now,
                    effective_at=now + delay())
    db.add(change)
    db.flush()
    row = _audit(db, REQUESTED, user=actor, key=key, details={
        **base, "change_id": str(change.id), "effective_at": change.effective_at.isoformat() + "Z",
        "superseded": superseded})
    return Outcome("pending", change=change, superseded=waiting, audit_row=row, **base)


def clear_by_host(db, key: str, *, by_name: str, now: Optional[datetime] = None) -> Optional[Outcome]:
    """The server's operator clears the administrators' value of ``key`` from the host (app/core/host_operator.py),
    in ``db``'s transaction, with the same ``setting_changed`` row an administrator's change writes, naming
    ``by_name`` and no account. It does not commit. Unlike request() it goes ahead whatever the deployment's lock
    and the panel say (settings_registry.clear): a lock only sets a stored value aside, so the host must be able to
    remove one while the lock stands. ``old`` is the administrator's value it removes (the value in force but for a
    lock), or, for a stored value the setting's check no longer takes (so it was ignored), that value as it is
    stored; ``new`` is the deployment's. Returns None, writing nothing, when nothing is stored, or when what is stored
    is valid and gives the deployment's value already (an empty list where an empty list is the default): clearing
    it would change nothing. Only for a setting whose change deletes nothing sooner: one that does is recorded by
    the audit chain, which this does not seal."""
    from app.core.models import ManagedSetting
    spec = registry.spec_for(key)
    if spec is None:
        raise registry.SettingRefused(f"{key} is not a setting the panel manages")
    if spec.reduction is not None:
        raise registry.SettingRefused(f"{key} deletes records sooner one way, so it is changed in the panel only")
    now = now or utcnow()
    _lock(db)
    row = db.get(ManagedSetting, key)
    if row is None or row.value is None:
        return None
    admin = registry._stored_value(spec, {key: (row.value, row.version)})
    deployment, _source = registry.deployment_value(spec)
    floor, ceiling = registry.bounds(spec)
    new_value = registry.clamp(spec, deployment, floor, ceiling)
    old_value = registry.clamp(spec, admin, floor, ceiling) if admin is not None else row.value
    waiting = pending_for(db, key)
    if admin is not None and old_value == new_value and not waiting:
        return None
    for change in waiting:
        _end(change, SUPERSEDED, by_id=None, by_name=by_name, now=now, reason="cleared from the host")
    registry.clear(db, key, by_name=by_name, now=now)
    actor = SimpleNamespace(id=None, username=by_name)
    base = dict(key=key, old=old_value, new=new_value, setting=None)
    row = _audit(db, CHANGED, user=actor, key=key, details={**base, "superseded": [str(c.id) for c in waiting]})
    return Outcome("applied", superseded=waiting, audit_row=row, **base)


def schedule(db, key: str, setting, *, by_name: str, old_value, now: Optional[datetime] = None,
             rows: Optional[list] = None) -> dict:
    """A waiting change the server itself asks for, with no administrator behind it (the first pass after
    an upgrade, app/core/audit_retention.py): recorded like a request, in ``db``'s transaction, with its
    audit row (added to ``rows`` when given, for the change's seal). It supersedes a waiting change of the
    setting. Returns the details its notice needs."""
    from app.core.models import ManagedSettingChange as Change
    spec = registry.spec_for(key)
    now = now or utcnow()
    _lock(db)
    for change in pending_for(db, key):
        _end(change, SUPERSEDED, by_id=None, by_name=by_name, now=now, reason="a newer change of the same setting")
    change = Change(key=key, setting=setting, old_value=old_value, new_value=resolved(spec, setting),
                    status=PENDING, requested_by=None, requested_by_name=by_name, requested_at=now,
                    effective_at=now + delay())
    db.add(change)
    db.flush()
    details = {"key": key, "old": old_value, "new": change.new_value, "setting": setting,
               "change_id": str(change.id), "effective_at": change.effective_at.isoformat() + "Z",
               "requested_by": by_name}
    row = _audit(db, SCHEDULED_ACTION, key=key, details=details)
    if rows is not None:
        rows.append(row)
    return details


def cancel(db, change_id, *, actor, now: Optional[datetime] = None):
    """Cancel a pending change, by any administrator, in ``db``'s transaction, with its audit row. Raises
    LookupError for no such change and SettingRefused for one no longer pending."""
    from app.core.models import ManagedSettingChange as Change
    now = now or utcnow()
    _lock(db)
    change = db.get(Change, change_id)
    if change is None:
        raise LookupError(change_id)
    if change.status != PENDING:
        raise registry.SettingRefused(f"This change is no longer waiting: it was {change.status}.")
    _end(change, CANCELLED, by_id=actor.id, by_name=actor.username, now=now, reason="cancelled")
    change._audit_row = _audit(db, CANCELLED_ACTION, user=actor, key=change.key, details={
        "key": change.key, "change_id": str(change.id), "old": change.old_value, "new": change.new_value,
        "setting": change.setting, "requested_by": change.requested_by_name})
    return change


def cancel_held(db, change_id, held: dict, *, actor, now: Optional[datetime] = None) -> dict:
    """Cancel a change the audit log's integrity chain holds waiting, by any administrator, in ``db``'s
    transaction, with its audit row. ``held`` is the change as the chain holds it (an entry of
    app/core/audit_chain_pending.py): the audit row and the answer say what the chain sealed, and the database's
    row, when there is one, is marked cancelled whatever it said, so an edited or deleted row neither keeps the
    change from being cancelled nor changes what is recorded. Returns the entry, ended, with the audit row under
    ``_audit_row`` (for the cancel's seal)."""
    from app.core.models import ManagedSettingChange as Change
    now = now or utcnow()
    _lock(db)
    row = db.get(Change, change_id)
    if row is not None:
        _end(row, CANCELLED, by_id=actor.id, by_name=actor.username, now=now, reason="cancelled")
    out = dict(held, status=CANCELLED, decided_by=actor.username, decided_at=now.isoformat() + "Z",
               reason="cancelled")
    out["_audit_row"] = _audit(db, CANCELLED_ACTION, user=actor, key=held["key"], details={
        "key": held["key"], "change_id": str(change_id), "old": held["old"], "new": held["new"],
        "setting": held["setting"], "requested_by": held["requested_by"]})
    return out


def apply_due(session_factory: Callable, *, now: Optional[datetime] = None, limit_statements=None) -> list:
    """Apply every pending change that is due, one per transaction, each with its audit row, and tell every
    administrator. A change the deployment has meanwhile locked or taken out of the panel's hands ends as
    cancelled, with the reason. Returns what ended, as (change id, status) pairs. Run by the pruner."""
    from app.core.models import ManagedSettingChange as Change
    now = now or utcnow()
    ended = []
    while True:
        db = session_factory()
        try:
            if limit_statements is not None:
                limit_statements(db)
            _lock(db)
            change = (db.query(Change).filter(Change.status == PENDING, Change.effective_at <= now)
                      .order_by(Change.effective_at).first())
            if change is None:
                db.rollback()
                break
            spec = registry.spec_for(change.key)
            before = in_force(db, spec)[2] if spec is not None else change.old_value
            details = {"key": change.key, "change_id": str(change.id), "old": before, "new": change.new_value,
                       "setting": change.setting, "requested_by": change.requested_by_name,
                       "requested_at": change.requested_at.isoformat() + "Z"}
            try:
                registry.store(db, change.key, change.setting, by_id=change.requested_by,
                               by_name=change.requested_by_name, now=now)
            except registry.SettingRefused as why:
                details["reason"] = str(why)
                _end(change, CANCELLED, by_id=None, by_name=None, now=now, reason=str(why)[:255])
                _audit(db, CANCELLED_ACTION, key=change.key, details=details)
            else:
                details["new"] = resolved(spec, change.setting)
                _end(change, APPLIED, by_id=None, by_name=None, now=now, reason=None)
                _audit(db, APPLIED_ACTION, key=change.key, details=details)
            done = (change.id, change.status, dict(details))
            db.commit()
            ended.append(done)
        except Exception as exc:  # noqa: BLE001 -- the next pass tries again
            db.rollback()
            registry._say(f"Warning: a waiting settings change was not applied ({type(exc).__name__}); the "
                          "next pass tries again")
            break
        finally:
            db.close()
    if ended:
        registry.refresh()
        for _id, status, details in ended:
            announce(TOOK_EFFECT if status == APPLIED else ENDED_BY_DEPLOYMENT, details)
    return [(i, s) for i, s, _d in ended]


# --------------------------------------------------------------------------- telling the administrators

CHANGED_AT_ONCE = "changed"
ASKED = "asked"
SCHEDULED = "scheduled"
CANCELLED_BY_ADMIN = "cancelled"
KEPT = "kept"
TOOK_EFFECT = "took_effect"
ENDED_BY_DEPLOYMENT = "ended"


def _words(details) -> tuple:
    spec = registry.spec_for(details.get("key", ""))
    label = (spec.label or spec.key) if spec is not None else details.get("key", "a setting")
    admin_access = _kind(details) == ADMIN_ACCESS

    def show(value):
        if admin_access and isinstance(value, list):
            return ", ".join(map(str, value)) or "no narrowing"     # an empty list narrows nothing
        return registry.shown(spec, value) if spec is not None else str(value)

    return label, show(details.get("old")), show(details.get("new"))


def _date(value) -> str:
    if isinstance(value, str):
        value = datetime.fromisoformat(value.rstrip("Z"))
    return value.strftime("%d %B %Y, %H:%M UTC").lstrip("0") if value else ""


# What a change is about, which decides its notice and its email: a setting on the Sign-in methods page, one of
# where the administration can be reached from, one of what the detectors do, or (every other) one of how long
# records are kept.
SIGN_IN = "sign_in"
ADMIN_ACCESS = "admin_access"
DETECTION = "detection"
RECORDS = "records"


def _kind(details) -> str:
    """SIGN_IN, ADMIN_ACCESS, DETECTION or RECORDS for the setting the change is of: by its page for the Sign-in
    methods page, by its group for where the administration can be reached from and for what the detectors do,
    RECORDS for any other (or none)."""
    spec = registry.spec_for(details.get("key", ""))
    if spec is None:
        return RECORDS
    if spec.page == "signin":
        return SIGN_IN
    if spec.group == ADMIN_ACCESS_GROUP:
        return ADMIN_ACCESS
    if spec.group == DETECTION_GROUP:
        return DETECTION
    return RECORDS


def notice_text(event: str, details: dict, by: Optional[str] = None) -> tuple:
    """(title, body) of the notice every administrator gets for ``event``."""
    label, old, new = _words(details)
    by = by or "An administrator"
    if event == CHANGED_AT_ONCE:
        kind = _kind(details)
        if kind == SIGN_IN:
            return ("A sign-in setting was changed", f"{by} changed “{label}” from {old} to {new}.")
        if kind == ADMIN_ACCESS:
            return ("Where the administration can be reached from was changed",
                    f"{by} changed “{label}” from {old} to {new}.")
        if kind == DETECTION:
            return ("What a detector does was changed", f"{by} changed “{label}” from {old} to {new}.")
        return ("A setting for how long records are kept was changed",
                f"{by} changed “{label}” from {old} to {new}.")
    if event == ASKED:
        return ("A change that deletes records sooner is waiting",
                f"{by} asked to change “{label}” from {old} to {new}. Records would be deleted sooner, "
                f"so the change takes effect on {_date(details.get('effective_at'))} unless an administrator "
                "cancels it on the Settings page.")
    if event == SCHEDULED:
        spec = registry.spec_for(details.get("key", ""))
        where = f"{spec.env.upper()} in .env" if spec is not None and spec.env else "The deployment"
        return ("Old audit rows will be deleted after a wait",
                f"{where} sets “{label}” to {new}. Old records are now deleted on a timer, so this "
                f"change from {old} to {new} takes effect on {_date(details.get('effective_at'))} unless an "
                "administrator cancels it on the Settings page. Until then it deletes nothing.")
    if event == CANCELLED_BY_ADMIN:
        return ("A waiting change was cancelled",
                f"{by} cancelled the change of “{label}” from {old} to {new} that "
                f"{details.get('requested_by') or 'an administrator'} asked for. Nothing changes.")
    if event == KEPT:
        return ("A waiting change was cancelled",
                f"{by} kept “{label}” at {old}, which cancels the waiting change to {new}.")
    if event == TOOK_EFFECT:
        return ("A change that deletes records sooner took effect",
                f"The change of “{label}” from {old} to {new} that "
                f"{details.get('requested_by') or 'an administrator'} asked for on "
                f"{_date(details.get('requested_at'))} took effect.")
    return ("A waiting change did not take effect",
            f"The change of “{label}” to {new} did not take effect: {details.get('reason', '')}.")


def announce(event: str, details: dict, by: Optional[str] = None) -> None:
    """Tell every active administrator, in the app and by email, after the commit. Never raises: a notice
    never undoes the change. A sign-in setting is told as a change to how people sign in, with its own email; a
    setting of where the administration can be reached from as such, with its own email; a detector's mode as a
    change to what the detectors do, with its own email; every other setting as a change to how long records are
    kept."""
    try:
        title, body = notice_text(event, details, by)
        ntype, action, target = {
            SIGN_IN: (SIGN_IN_NOTICE_TYPE, SIGN_IN_EMAIL_ACTION, SIGN_IN_TARGET),
            ADMIN_ACCESS: (ADMIN_ACCESS_NOTICE_TYPE, ADMIN_ACCESS_EMAIL_ACTION, ADMIN_ACCESS_TARGET),
            DETECTION: (DETECTION_NOTICE_TYPE, DETECTION_EMAIL_ACTION, DETECTION_TARGET),
        }.get(_kind(details), (NOTICE_TYPE, EMAIL_ACTION, "#settings"))
        _tell_administrators(ntype, action, target, title, body, by)
    except Exception as exc:  # noqa: BLE001
        registry._say(f"Warning: the administrators were not told of a settings change ({type(exc).__name__})")


def _tell_administrators(ntype: str, action: str, target: str, title: str, body: str, by: Optional[str]) -> None:
    """The notice in the app and the email ``action`` to every active administrator. Raises what they raise."""
    from app.api import api_server as api
    from app.core.database import get_db_context
    from app.core.models import RoleEnum, User
    with get_db_context() as db:
        admins = db.query(User).filter(User.role == RoleEnum.ADMIN, User.is_active.is_(True)).all()
        recipients = [(a.email, a.username) for a in admins]
        api._notify_users([str(a.id) for a in admins], ntype, title=title, body=body, target=target)
        api._fire_action_email_bulk(db, action, recipients,
                                    {"change": body, "by": by or "", "when": api._change_time_text()})


def announce_detection(title: str, body: str, by: Optional[str] = None) -> None:
    """Tell every active administrator of a change to what the detectors do that is no setting (a detection marked
    expected, app/core/tripwire_expected.py) exactly as a change of a detector's mode is told: the same notice and
    the same email. After the commit; never raises."""
    try:
        _tell_administrators(DETECTION_NOTICE_TYPE, DETECTION_EMAIL_ACTION, DETECTION_TARGET, title, body, by)
    except Exception as exc:  # noqa: BLE001
        registry._say(f"Warning: the administrators were not told of a detection marked expected "
                      f"({type(exc).__name__})")


def outcome_details(outcome: Outcome) -> dict:
    details = {"key": outcome.key, "old": outcome.old, "new": outcome.new, "setting": outcome.setting}
    if outcome.change is not None:
        details["effective_at"] = outcome.change.effective_at
    return details


def announce_outcome(outcome: Outcome, by: str) -> None:
    """The notice for what request() did (nothing for ``unchanged``)."""
    if outcome.status == "unchanged":
        return
    if outcome.status == "kept":
        for change in outcome.superseded:
            announce(KEPT, {"key": outcome.key, "old": outcome.old, "new": change.new_value}, by)
        return
    event = {"applied": CHANGED_AT_ONCE, "pending": ASKED}[outcome.status]
    announce(event, outcome_details(outcome), by)
