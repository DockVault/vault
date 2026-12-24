"""The settings the panel manages through the settings registry (app/core/settings_registry.py).

    GET  /settings/managed/audit/preview               what the audit job would delete now under three
                                                       numbers of an administrator's choosing.
    GET  /settings/managed                             every managed setting (the value in force, where it
                                                       came from: the default, .env, an administrator, or
                                                       locked by the deployment; its bounds, and the .env
                                                       lines that set them), and the changes waiting.
    PUT  /settings/managed/{key}                       an administrator's value for one setting;
                                                       ``{"value": null}`` goes back to the deployment's value.
    POST /settings/managed/changes/{change_id}/cancel  cancel a waiting change, by any administrator.
    GET  /settings/managed/storage                     what the audit log and its archive take, what the size
                                                       cap counts, the free space of the files' volume, and
                                                       whether the install ran before this release
                                                       (app/core/retention_storage.py).

A change that deletes data sooner waits before it applies, and any administrator may cancel it meanwhile
(app/core/setting_changes.py); every administrator is told of every change. Changing a value asks for the fixed
step-up the setting names (SettingSpec.step_up: ``admin.retention.write`` for each setting of the Records page but
the detection modes, which name ``admin.detection.write``, and the crypto policy's, which name
``admin.crypto_policy.write``; ``admin.chat.write`` for each setting of the Chat page; ``admin.people.write`` for those
of Accounts & Access), the password every time plus any second factor the account has enrolled,
which no setting of the step-up matrix weakens. A refused change is answered 400 with the reason; a module
that keeps a record of the refusals of its own settings is handed it first
(setting_changes.REFUSAL_RECORDERS: a detection mode asked to block, app/core/tripwire.py).

Every route is a plain ``def``, so it runs on the thread pool, and every statement it sends is bounded by a
statement timeout. Only an interactive administrator reaches them (a temporary credential is refused). A
change is written with its audit row in one transaction: when the row cannot be written, the change is not
made either.

Each change and each cancel also writes its seal in the audit log's integrity chain, in the same transaction
(app/core/audit_chain_policy_seals.py): the pruner acts on those seals, never on the database's values alone.
Another writer of seals holding the chain's lock gives 409 (busy, retry). While sealing is stopped, or before
the chain's first seal, a change that deletes sooner is refused with the reason; a change that keeps data
longer, and a cancel, are saved and sealed from the database once sealing runs again. While sealing is stopped
and this process has not read the chain through, whether a change deletes sooner cannot be told: a change of a
setting the chain records is refused (409, saying the chain has not been read through and why), unless it only
turns a hold on; a cancel is refused the same way.
"""
from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import audit_chain_policy as chain_policy
from app.core import audit_chain_policy_seals as chain_seals
from app.core import audit_integrity
from app.core import fixed_step_up
from app.core import run_admins
from app.core import setting_changes
from app.core import settings_registry as registry
from app.core.database import get_db
from app.core.models import User
from app.core.response_hash_utils import handle_conditional_response
from app.core.safe_log import log_failure

router = api_router(tags=["Managed settings"])

# How long any statement of these routes may run.
STATEMENT_TIMEOUT_MS = 5000

# The fixed step-up the Records page's settings name (SettingSpec.step_up), which erasing a person asks for too
# (app/api/person_erase_router.py).
STEP_UP_ACTION = registry.MANAGED_STEP_UP
# The fixed step-ups the settings these routes write may name. A change asks for the one its own setting names
# (_step_up). A guard for each is made here, as this module is imported, so that the boot contract sees each guarded
# by a route; a setting that names any other key is never written here. A test holds this list to exactly the keys
# those settings name: the Records page's key, the detection modes' own (app/core/tripwire.py, MODE_STEP_UP),
# the crypto policy's (app/core/crypto_policy.py, STEP_UP), whose settings sit on the same page under a step-up of
# their own, the Chat page's (app/core/chat_settings.py, app/core/room_settings.py and
# app/core/calendar_settings.py, STEP_UP), and the profile photos' on Accounts & Access
# (app/core/profile_photo_settings.py, STEP_UP).
STEP_UPS = (registry.MANAGED_STEP_UP, "admin.detection.write", "admin.crypto_policy.write", "admin.chat.write",
            "admin.people.write")
_GUARDS = {key: fixed_step_up.guard(key) for key in STEP_UPS}


def limit_statements(db: Session, timeout_ms: int = STATEMENT_TIMEOUT_MS) -> None:
    """Bound every statement of the transaction ``db`` is in (Postgres; another database has no such
    setting). Call it again after anything that commits."""
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(text(f"SET LOCAL statement_timeout = {int(timeout_ms)}"))


class ManagedValue(BaseModel):
    value: Any = None


def change_dict(change) -> Optional[dict]:
    if change is None:
        return None
    spec = registry.spec_for(change.key)
    iso = (lambda v: v.isoformat() + "Z" if v else None)
    return {"id": str(change.id), "key": change.key, "label": (spec.label if spec else "") or change.key,
            "setting": change.setting, "old": change.old_value, "new": change.new_value,
            "status": change.status, "requested_by": change.requested_by_name,
            "requested_at": iso(change.requested_at), "effective_at": iso(change.effective_at),
            "decided_by": change.decided_by_name, "decided_at": iso(change.decided_at), "reason": change.reason}


@router.get("/settings/managed")
def get_managed_settings(current_user: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db), request: Request = None):
    """Every managed setting, from this process's copy, the changes waiting as the audit log's integrity chain
    holds them (app/core/audit_chain_pending.py: the database's rows neither add to that list nor hide an entry),
    and when the audit archive starts and what it holds. The chain is read first when this process has not read it
    through (audit_integrity.read_view): until it has, the rows, the list and the archive say so (``chain_read``,
    ``pending_chain.read``, ``archive.read``), and ``pending_chain.stopped`` says why when the chain does not check
    out. With an ETag: three pages of the administration ask for it, and are told 304 where nothing in it changed."""
    limit_statements(db)
    audit_integrity.read_view(db.get_bind())
    from app.core import audit_archive, audit_chain_pending
    pending, pending_chain = audit_chain_pending.listed(db)
    answer = {"settings": with_chain(listed_specs()), "locked": sorted(registry.locked_tokens()),
              "reduction_delay_days": registry.resolve(setting_changes.DELAY_KEY),
              "pending": pending, "pending_chain": pending_chain, "archive": audit_archive.summary()}
    return answer if request is None else handle_conditional_response(request, jsonable_encoder(answer))


# Pages whose settings have a route of their own, with guards these routes know nothing of: the Sign-in page's
# passkey settings (app/api/sign_in_settings_router.py, under its own fixed step-up), and the Security page's
# narrowing of where the administration can be reached from (app/api/admin_access_router.py, which refuses a save
# that would keep out the administrator saving it, under its own fixed step-up). Neither listed nor written here.
# The Security page's rate limits are listed keys another store keeps, which this list does not touch.
OWN_ROUTE_PAGES = ("signin", "security")


def _step_up(spec: registry.SettingSpec, db, user, request) -> None:
    """Ask for the fixed step-up ``spec`` names, with its guard (STEP_UPS). A setting that names a key no guard was
    made for is never written: it raises."""
    check = _GUARDS.get(spec.step_up)
    if check is None:
        raise LookupError(f"{spec.key} names the step-up {spec.step_up!r}, which no guard of these routes asks for")
    check(db, user, request)


def listed_specs() -> list:
    """The rows this panel shows: every setting but those of a page with its own route."""
    return [row for row in registry.describe() if row["page"] not in OWN_ROUTE_PAGES]


def spec_or_404(key: str) -> registry.SettingSpec:
    spec = registry.spec_for(key)
    if spec is None or spec.page in OWN_ROUTE_PAGES:
        raise HTTPException(status_code=404, detail=f"{key} is not a managed setting")
    return spec


# Where the chain's entry came from, as the panel names where a value came from.
_CHAIN_SOURCE = {"setting": registry.SOURCE_ADMIN, "clamped": registry.SOURCE_ADMIN, "held": registry.SOURCE_ADMIN,
                 "env": registry.SOURCE_ENV, "default": registry.SOURCE_DEFAULT}


# The source a row of a setting the chain records says until this process has read the chain.
SOURCE_UNREAD = "unread"


def chain_read(st=None) -> bool:
    """Whether this process has read the audit chain's retention state through (audit_integrity.ChainState.view_read:
    it reads the chain as it starts, audit_integrity.read_at_start, and again at each pass and before each change;
    this page reads it too when it has not), and the chain holds a policy seal. A view a check stopped in part way
    holds seals the head record's link has not verified: nothing of it is shown as in force."""
    st = st or audit_integrity.state()
    try:
        return st.trusted(lambda view: view.newest_policy() is not None)
    except audit_integrity.ViewUnread:
        return False


def _honoured_entries(st) -> Optional[dict]:
    """The honoured state's entries, read from a view read through, or None (not read through, or no policy seal)."""
    try:
        return st.trusted(lambda view: chain_seals.honoured_entries(st) if view.newest_policy() is not None
                          else None)
    except audit_integrity.ViewUnread:
        return None


def with_chain(rows: list) -> list:
    """Each row of a setting the audit chain records shows what the pruner acts on (the chain's honoured
    entry): its value, where it came from, the administrator's setting behind it, and the entry itself beside
    them. The database's stored value alone decides nothing, so a value written into the database without the
    chain's key is never shown as in force; it is shown apart, as ``database_stored``.

    Until this process has read the chain (chain_read), no value of such a setting is shown as in force: its row
    says ``chain_read`` false, with no value and the source ``unread``, the database's value apart as ever (a
    setting the deployment locks keeps its value, which only .env gives). Nothing acts on a value meanwhile: the
    pruner and a change both read the chain first."""
    entries = _honoured_entries(audit_integrity.state())
    if entries is None:
        keys = set(chain_policy.chain_setting_keys())
        for row in rows:
            if row["key"] not in keys or row.get("source") == registry.SOURCE_LOCKED:
                continue
            row["database_stored"] = row.get("stored")
            row.update(value=None, source=SOURCE_UNREAD, stored=None, clamped=False, chain=None, chain_read=False)
        return rows
    for row in rows:
        entry = entries.get(row["key"])
        if entry is None:
            continue
        row["database_stored"] = row.get("stored")
        row["value"] = entry.get("value")
        if row.get("source") != registry.SOURCE_LOCKED:
            row["source"] = _CHAIN_SOURCE.get(entry.get("source"), row.get("source"))
        row["stored"] = entry.get("setting") if row["source"] == registry.SOURCE_ADMIN else None
        row["clamped"] = entry.get("source") == "clamped"
        row["chain"] = {"value": entry.get("value"), "setting": entry.get("setting"), "source": entry.get("source")}
    return rows


def in_force(spec: registry.SettingSpec) -> dict:
    """The one describe() row of ``spec``."""
    return with_chain(registry.describe([spec.key]))[0]


def refusal(spec: registry.SettingSpec, value) -> Optional[str]:
    """Why the panel may not set ``spec`` to ``value``, or None. ``None`` (back to the deployment's
    value) is always allowed where the panel may set the setting at all."""
    if spec.editable != registry.ADMIN:
        return f"{spec.key} is set by the deployment, not in the panel"
    if registry.is_locked(spec):
        return f"{spec.key} is locked by the deployment (SETTINGS_LOCKED_KEYS)"
    if value is not None:
        why = registry.check_value(spec, value) or registry.check_bounds(spec, value)
        if why:
            return why
    for check in setting_changes.CROSS_CHECKS:
        why = check(spec, value)
        if why:
            return why
    return None


def record_refusal(db: Session, spec: registry.SettingSpec, value, why: str, user: User) -> None:
    """Hand a refused change to each module that records the refusals of its own settings
    (setting_changes.REFUSAL_RECORDERS). One that fails is left behind: the answer is the refusal either way."""
    for record in list(setting_changes.REFUSAL_RECORDERS):
        try:
            record(db, spec, value, why, user)
        except Exception as exc:  # noqa: BLE001 -- the refusal stands whether or not it was recorded
            try:
                db.rollback()
            except Exception:  # noqa: BLE001
                pass
            log_failure(f"a refused change of {spec.key} was not recorded", exc)


def stopped_refusal(why: str, stopped: audit_integrity.ChainStopped) -> str:
    """The 409's text for a change refused while sealing is stopped (chain_seals.while_stopped): it says the change
    deletes records sooner only when that is known; while this process has not read the chain through, it says so
    and why, as the integrity status names it."""
    if why == chain_seals.UNREAD:
        return ("The value in force is not known yet, so this change cannot be made: "
                f"{audit_integrity.unread_reason(met=stopped.kind)}. Nothing was changed; try again later.")
    return ("This change deletes records sooner, and the audit log's integrity chain is not sealing "
            f"just now ({stopped.kind}), so it cannot be recorded. Nothing was changed; try again later.")


@router.put("/settings/managed/{key}")
def put_managed_setting(key: str, body: ManagedValue, request: Request,
                        current_user: User = Depends(require_interactive_admin),
                        db: Session = Depends(get_db)):
    """Change ``key``: at once, or after the delay when it deletes data sooner, with its audit row in the
    same transaction; every administrator is told."""
    limit_statements(db)
    spec = spec_or_404(key)
    run_admins.refuse_settings(db, current_user, (key,))
    why = refusal(spec, body.value)
    if why:
        record_refusal(db, spec, body.value, why, current_user)
        raise HTTPException(status_code=400, detail=why)
    _step_up(spec, db, current_user, request)       # may commit (a receipt is used once): bound the rest again
    limit_statements(db)
    try:
        try:
            with chain_seals.change_transaction(db.get_bind()) as w:
                limit_statements(w.db)
                outcome = chain_seals.change(w, key, body.value, current_user)
                change = change_dict(outcome.change)
        except audit_integrity.ChainStopped as stopped:
            # No seal can be written: a change that deletes sooner waits for sealing; any other is saved, and
            # sealed from the database once sealing runs again. While this process has not read the chain
            # through, only turning a hold on is taken (chain_seals.while_stopped); it is judged by the one judge
            # that decided it, or from the database's value.
            why, judge = chain_seals.while_stopped(db, key, body.value)
            if why is not None:
                db.rollback()
                raise HTTPException(status_code=409, detail=stopped_refusal(why, stopped))
            outcome = setting_changes.request(db, key, body.value, actor=current_user, judge=judge)
            change = change_dict(outcome.change)
            db.commit()
    except audit_integrity.ChainBusy:
        db.rollback()
        raise HTTPException(status_code=409, detail="Busy, retry: the audit log is being sealed.")
    except HTTPException:
        raise
    except registry.SettingRefused as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 -- no change without its audit row
        db.rollback()
        # The class, the place and an id, never the message: a database error's carries the statement's values.
        error_id = log_failure(f"a change of {spec.key} was not saved", exc)
        raise HTTPException(status_code=503, detail="The change was not saved: its audit record could not be "
                                                    f"written. Nothing was changed (error {error_id}).")
    if outcome.status == "applied":
        registry.refresh()
        _after_applied(db, key)
    setting_changes.announce_outcome(outcome, current_user.username)
    return {"status": outcome.status, "setting": in_force(spec), "change": change}


def _after_applied(db, key: str) -> None:
    """What a change does at once beyond its value: notices through the push services turned off delete every
    device's permission for them (the pruner and every send do it too, on any process that has not read it yet)."""
    from app.core import push_notices
    from app.core import push_settings
    if key in push_settings.KEYS and not push_settings.enabled():
        try:
            push_notices.forget_all(db)
            db.commit()
        except Exception:  # noqa: BLE001 -- the pruner deletes them on its next pass
            db.rollback()


@router.post("/settings/managed/changes/{change_id}/cancel")
def cancel_managed_setting_change(change_id: uuid.UUID,
                                  current_user: User = Depends(require_interactive_admin),
                                  db: Session = Depends(get_db)):
    """Cancel a waiting change, with its audit row in the same transaction; every administrator is told. The
    change is one the audit log's integrity chain holds waiting, whatever the database's row says: a row the
    chain holds no request of is no change (404)."""
    limit_statements(db)
    try:
        try:
            with chain_seals.change_transaction(db.get_bind()) as w:
                limit_statements(w.db)
                out = chain_seals.cancel(w, change_id, current_user)
        except audit_integrity.ChainStopped:
            # Saved now, honoured at once (it keeps data longer), sealed from the database once sealing runs.
            out = chain_seals.cancel_while_stopped(db, change_id, current_user)
            db.commit()
    except audit_integrity.ChainBusy:
        db.rollback()
        raise HTTPException(status_code=409, detail="Busy, retry: the audit log is being sealed.")
    except LookupError:
        db.rollback()
        raise HTTPException(status_code=404, detail="No such change")
    except registry.SettingRefused as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 -- no cancel without its audit row
        db.rollback()
        error_id = log_failure("a cancel of a waiting change was not saved", exc)
        raise HTTPException(status_code=503, detail="The change was not cancelled: its audit record could not "
                                                    f"be written. It is still waiting (error {error_id}).")
    details = {"key": out["key"], "old": out["old"], "new": out["new"], "requested_by": out["requested_by"]}
    setting_changes.announce(setting_changes.CANCELLED_BY_ADMIN, details, current_user.username)
    return {"status": "cancelled", "change": out}


@router.get("/settings/managed/storage")
def managed_storage(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """The page's Storage card (app/core/retention_storage.py). On Postgres it reads the planner's estimate of the
    audit rows and counts them only on a table never analysed; the size cap's count comes from the chain's view, read
    first when this process has not read it through."""
    limit_statements(db)
    audit_integrity.read_view(db.get_bind())
    from app.core import config, retention_storage
    return retention_storage.summary(db, setting_changes.utcnow(), config.settings.file_storage_path)


# A preview counts over the whole audit table, so it may take longer than a change.
PREVIEW_STATEMENT_TIMEOUT_MS = 30000


@router.get("/settings/managed/audit/preview")
def preview_audit_retention(max_days: Optional[int] = None, min_days: Optional[int] = None,
                            admin_min_days: Optional[int] = None, max_mb: Optional[int] = None,
                            bytes_now: bool = False,
                            current_user: User = Depends(require_interactive_admin),
                            db: Session = Depends(get_db)):
    """What the audit job would delete now if the three numbers were these (each left out: the value in
    force): rows and bytes by age and by size, by the same conditions the job uses. ``bytes_now``: the size cap
    counts what the log takes now, as it will once growth has waited its delay (the Storage card's warning). The
    archived rows and the size cap's plan come from the chain's view: refused (503) while it cannot be read."""
    limit_statements(db, PREVIEW_STATEMENT_TIMEOUT_MS)
    from app.core import audit_retention as ar
    numbers = ar.current()
    asked = {}
    for key, value in ((ar.MAX_DAYS, max_days), (ar.MIN_DAYS, min_days), (ar.ADMIN_MIN_DAYS, admin_min_days),
                       (ar.MAX_MB, max_mb)):
        if value is None:
            continue
        spec = registry.spec_for(key)
        why = registry.check_value(spec, value) or registry.check_bounds(spec, value)
        if why:
            raise HTTPException(status_code=400, detail=why)
        asked[key] = value
    numbers = ar.Numbers(asked.get(ar.MAX_DAYS, numbers.max_days), asked.get(ar.MIN_DAYS, numbers.min_days),
                         asked.get(ar.ADMIN_MIN_DAYS, numbers.admin_min_days), asked.get(ar.MAX_MB, numbers.max_mb))
    from app.api.audit_integrity_router import answer_from_view
    out = answer_from_view(db, "What the audit job would delete",
                           lambda: ar.preview(db, setting_changes.utcnow(), numbers, bytes_now=bytes_now))
    out["numbers"] = {ar.MAX_DAYS: numbers.max_days, ar.MIN_DAYS: numbers.min_days,
                      ar.ADMIN_MIN_DAYS: numbers.admin_min_days, ar.MAX_MB: numbers.max_mb}
    return out
