"""Settings -> Security: where the administration can be reached from, as an administrator narrows it, under the
fixed step-up ``admin.admin_access.write`` (the password every time, plus the account's second factor when it has
one).

``GET /settings/admin-access`` lists the two settings with their values in force, the deployment's lock on each,
the .env lists they narrow, the address and host the administrator reading it is judged by (and whether they are
inside the rule in force), and what the start says about the narrowing. ``PUT /settings/admin-access/{setting}``
changes one: the registry's own checks and the guards of app/core/admin_access_settings.save_refusal (inside the .env
lists, the host in ALLOWED_HOSTS, never a list that keeps out the administrator saving it) come first, so a refused
save spends no step-up; then the step-up; then, under the changes' lock, the guard again against the other list as
the database holds it, and the change with its audit row in the same transaction; every administrator is told. A
change applies at once (none of these settings deletes records), in every process within the registry's refresh.
"""
from __future__ import annotations

from typing import Any

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.managed_settings_router import limit_statements, refusal
from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import admin_access
from app.core import admin_access_settings as aas
from app.core import fixed_step_up
from app.core import run_admins
from app.core import setting_changes
from app.core import settings_registry as registry
from app.core.database import get_db
from app.core.models import User
from app.core.safe_log import log_failure

router = api_router(tags=["Administration access"])
_step_up = fixed_step_up.guard(aas.STEP_UP_ACTION)
# The answer to a clear when the list narrowed nothing.
NOTHING_NARROWED = aas.NOTHING_NARROWED


class AdminAccessValue(BaseModel):
    value: Any = None


def _spec_or_404(key: str) -> registry.SettingSpec:
    spec = registry.spec_for(key)
    if spec is None or spec.group != aas.GROUP:
        raise HTTPException(status_code=404, detail="Unknown setting of where the administration can be reached from.")
    return spec


def _you(request: Request) -> dict:
    """The address and host the gate judges this request by, and whether the rule in force lets it in."""
    from app.core import net_utils
    address, host = admin_access.saver(request)
    parsed = net_utils._parse_ip(address) if address else None
    return {"address": str(parsed) if parsed is not None else None, "host": host or None,
            "inside": admin_access.refusal(admin_access.rule(), address, host) is None}


@router.get("/settings/admin-access")
def get_admin_access_settings(request: Request, current_user: User = Depends(require_interactive_admin)):
    """The two settings as the page shows them, each with its value in force, where it comes from and whether the
    deployment locked it; the .env lists they narrow; the address and host this request is judged by; what the
    start says about the narrowing; and the step-up a save asks for."""
    return {"settings": registry.describe(aas.KEYS), "deployment": aas.deployment_lists(), "you": _you(request),
            "warnings": aas.start_warnings(), "step_up": aas.STEP_UP_ACTION}


@router.put("/settings/admin-access/{setting}")
def put_admin_access_setting(setting: str, body: AdminAccessValue, request: Request,
                             current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """Change one of the two lists: the value is written as the page stores it (each entry in its usual spelling,
    each once, in order), then the registry's checks and the deployment's lock, then the narrowing's guards, then
    the step-up, then the guards again inside the change's transaction (the other list as the database holds it),
    then the change with its audit row. ``null`` (or ``[]``, the same value) clears the narrowing, and is never
    refused for where the administrator saving it is; clearing a list that narrows nothing writes nothing, tells
    nobody and says so.

    The path names the setting (``admin_access_networks``): a name, not a secret, so its parameter is not called a
    key (a path parameter named so is taken to hold a secret and masked in every log)."""
    key = setting
    limit_statements(db)
    spec = _spec_or_404(key)
    run_admins.refuse_settings(db, current_user, (key,))
    value = aas.canonical(key, body.value)
    address, host = admin_access.saver(request)
    why = refusal(spec, value) or aas.save_refusal(key, value, address=address, host=host)
    if why:
        raise HTTPException(status_code=400, detail=why)
    _step_up(db, current_user, request)       # may commit (a receipt is used once): bound the rest again
    limit_statements(db)
    try:
        # Judged again under the changes' lock, against the other list as the database holds it: this process's copy
        # may not hold a save of the other list made a moment ago (here or in another process), and the two saves
        # together could keep every administrator out. Refused, nothing is stored.
        setting_changes._lock(db)
        other = registry.spec_for(aas.other_key(key))
        why = aas.save_refusal(key, value, address=address, host=host,
                               other=setting_changes.in_force(db, other)[1] if other is not None else None)
        if why:
            db.rollback()
            raise HTTPException(status_code=400, detail=why)
        if value is None and not setting_changes.in_force(db, spec)[1]:
            # Clearing what narrows nothing changes nothing: no row, no notice.
            db.rollback()
            outcome = setting_changes.Outcome("unchanged", key=key, old=[], new=[], setting=None)
        else:
            outcome = setting_changes.request(db, key, value, actor=current_user)
            db.commit()
    except HTTPException:
        raise
    except registry.SettingRefused as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 -- no change without its audit row
        db.rollback()
        error_id = log_failure(f"a change of {spec.key} was not saved", exc)
        raise HTTPException(status_code=503, detail="The change was not saved: its audit record could not be "
                                                    f"written. Nothing was changed (error {error_id}).")
    if outcome.status == "applied":
        registry.refresh()
    setting_changes.announce_outcome(outcome, current_user.username)
    answer = {"status": outcome.status, "setting": registry.describe([key])[0], "you": _you(request)}
    if value is None and outcome.status == "unchanged":
        answer["message"] = NOTHING_NARROWED
    return answer
