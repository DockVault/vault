"""At the start that sees a new ADMIN_SURFACE, end every session.

A sign-in token is made for the surface that issued it (app/core/surfaces.py), so once the deployment serves its
routes another way no token still in use is taken anywhere. Their sessions would still be listed (who is online, an
account's sessions) until they ran out; this ends them in the database too, durably, at the first start that sees
the new way, and says so in Activity. The way of the last start is kept in system_settings; a deployment that never
recorded one served every route (the releases before the setting).

A once-only step of the start: run it holding the start's turn (app/core/one_at_a_time.py).
"""
from __future__ import annotations

from typing import Optional

MODE_KEY = "admin_surface_mode"     # the row of system_settings that holds the way the last start served
_BEFORE_THE_SETTING = "combined"    # what every release before ADMIN_SURFACE served


def recorded_mode(db) -> Optional[str]:
    """The way the last start served, or None when no start recorded one."""
    from app.core.models import SystemSetting
    row = db.get(SystemSetting, MODE_KEY)
    value = row.value if row is not None else None
    return value.get("mode") if isinstance(value, dict) else None


def end_sessions_on_a_new_mode(db, mode: Optional[str] = None) -> Optional[int]:
    """When ``mode`` (the deployment's ADMIN_SURFACE) is not the way the last start served: end every session that
    is not ended yet, say so in Activity, and record ``mode``. Returns how many sessions ended, or None when the way
    is the same (then only a missing record is written). Commits. A new database's first start ends nothing and
    writes no Activity row."""
    from app.core import surfaces
    from app.core.models import ActiveSession, SystemSetting

    mode = mode or surfaces.deployment_mode()
    recorded = recorded_mode(db)
    before = recorded or _BEFORE_THE_SETTING
    row = db.get(SystemSetting, MODE_KEY)
    if row is None:
        db.add(SystemSetting(key=MODE_KEY, value={"mode": mode}))
    else:
        row.value = {"mode": mode}
    if before == mode:
        db.commit()
        return None
    from app.api import api_server as api
    ending = [sid for (sid,) in db.query(ActiveSession.id).filter(ActiveSession.revoked.is_(False)).all()]
    ended = int(api._revoke_sessions(db, session_ids=ending, actor_username="system", durable=True) or 0) \
        if ending else 0
    if recorded is not None or ended:   # not a new database's first start, where nothing moved
        # In the same transaction as the end and the record: both are written, or neither.
        from app.services.audit_logger import AuditLogger
        db.add(AuditLogger(db).build_row(
            action="sessions_ended_for_surface_change", status="success", user=None,
            resource_type="deployment", details={"old": before, "new": mode, "terminated_count": ended}))
    db.commit()
    return ended
