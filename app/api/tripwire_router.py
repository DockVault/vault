"""Detections marked expected (app/core/tripwire_expected.py): the list, and adding and removing an entry; and the
decoys (app/core/tripwire_decoys.py): what each is, and rotating one.

    GET    /detection/expected               every entry, those that have not expired first
    POST   /detection/expected               mark a detection expected: a detector and a match, or a detection's alert
                                             and the fields of it to match; a reason; and how many days (90 unless
                                             fewer are given)
    DELETE /detection/expected/{entry_id}    remove an entry
    GET    /detection/alerts                 the detections' alerts not resolved, newest first, at most 20, with the
                                             fields each recorded that an entry may match, whether a match can be
                                             drawn from them (markable), and how many more
    GET    /detection/decoys                 whether the response filter runs, what its detectors do, and each decoy:
                                             its id, what it is, whether it is in place, its epoch, the epochs it is
                                             armed at and the last detection that named it; never a value
    POST   /detection/decoys/{decoy_id}/rotate
                                             start a decoy's next epoch (the database's row: the others are put in
                                             place by the host); the epoch before stays armed for the grace period
    GET    /detection/counters               what the leak detector counted since the web server started: what went
                                             wrong, and what is not read by design

The list is for an administrator or a live auditor, in their own interactive session (an auditor's read is recorded).
Adding and removing an entry is for an interactive administrator who proves a second factor for
``admin.detection.write``, the step-up that guards a change of a detector's mode; each writes its audit row in the
same transaction as the change, and an entry added is told to every administrator as a change of a mode is. The
decoys are for an interactive administrator: the page is a Settings page, and a rotation asks the same step-up and
writes its audit row (ROTATED_ACTION) in the same transaction as the new epoch.
Every route is a plain ``def`` (the thread pool) and every statement it sends is bounded by a statement timeout.
"""
from __future__ import annotations

import uuid
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.activity_viewer import require_activity_viewer
from app.api.managed_settings_router import limit_statements
from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import fixed_step_up
from app.core import run_admins
from app.core import tripwire
from app.core import tripwire_decoys as decoys
from app.core import tripwire_expected as expected
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Detection"])

_step_up = fixed_step_up.guard(tripwire.MODE_STEP_UP)


class ExpectedIn(BaseModel):
    reason: Any = None
    days: Any = None
    # Either a detector and a match ...
    detector: Any = None
    match: Any = None
    # ... or a detection's alert and the fields of it to match.
    alert_id: Optional[uuid.UUID] = None
    fields: Any = None


def _address(request: Request) -> Optional[str]:
    from app.api.api_server import get_client_ip
    try:
        return get_client_ip(request)
    except Exception:  # noqa: BLE001 - an audit row without an address rather than no change
        return None


@router.get("/detection/expected")
def list_expected(current_user: User = Depends(require_activity_viewer), db: Session = Depends(get_db)):
    limit_statements(db)
    return {"entries": expected.listing(db), "default_days": expected.DEFAULT_DAYS,
            "max_days": expected.MAX_DAYS, "fields": list(expected.MATCH_FIELDS),
            "detectors": expected.detector_choices()}


@router.get("/detection/alerts")
def list_detection_alerts(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """The detections' alerts not resolved, newest first, at most ALERTS_SHOWN, and how many more: the Decoys card's
    list, from which one is marked expected (POST /detection/expected with its id and the fields to match). For an
    interactive administrator, as GET /api/security/alerts and the adding are."""
    limit_statements(db)
    return expected.open_alerts(db)


def _precheck(body: ExpectedIn) -> None:
    """What the form alone can refuse, before the second factor is spent on it."""
    expected.check_reason(body.reason)
    expected.days_or_default(body.days)
    if body.alert_id is None:
        expected.check_detector(body.detector)
        expected.normalize_match(body.match)
    elif body.detector is not None or body.match is not None:
        raise expected.Refused("give a detector and a match, or an alert and its fields, not both")


@router.post("/detection/expected")
def add_expected(body: ExpectedIn, request: Request, current_user: User = Depends(require_interactive_admin),
                 db: Session = Depends(get_db)):
    # A temporary administrator may not mark a detection expected (it lasts past its run): refused before anything
    # is read or the second factor asked (app/core/run_admins.py). Removing one stays its to do.
    run_admins.refuse_expected(current_user)
    limit_statements(db)
    try:
        _precheck(body)
        # What the database can refuse, read before the second factor is spent on it too: the alert's fields, and
        # room for another entry. add asks the room again.
        if body.alert_id is not None:
            detector_id, match = expected.match_from_alert(db, body.alert_id, body.fields)
        else:
            detector_id, match = body.detector, body.match
        expected.check_room(db, detector_id)
    except expected.Refused as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    limit_statements(db)
    try:
        entry = expected.add(db, detector_id=detector_id, match=match, reason=body.reason, days=body.days,
                             actor=current_user, address=_address(request))
        db.commit()
    except expected.Refused as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc))
    # Told to every administrator, as a change of a detector's mode is; a removal is recorded only.
    expected.announce_added(entry, current_user.username)
    return {"status": "added", "id": str(entry.id), "detector": entry.detector, "match": entry.match,
            "expires_at": expected._iso(entry.expires_at)}


@router.delete("/detection/expected/{entry_id}")
def remove_expected(entry_id: uuid.UUID, request: Request, current_user: User = Depends(require_interactive_admin),
                    db: Session = Depends(get_db)):
    limit_statements(db)
    if not expected.exists(db, entry_id):     # before the second factor is spent on it; remove asks again
        raise HTTPException(status_code=404, detail="No entry has that id.")
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    limit_statements(db)
    if not expected.remove(db, entry_id, actor=current_user, address=_address(request)):
        db.rollback()
        raise HTTPException(status_code=404, detail="No entry has that id.")
    db.commit()
    return {"status": "removed", "id": str(entry_id)}


# --------------------------------------------------------------------------- what the detector counted

@router.get("/detection/counters")
def detection_counters(current_user: User = Depends(require_interactive_admin)):
    """What the leak detector counted in this process since it started, for the Decoys card: what went wrong (fields
    of a detection refused, outputs that failed, detections that named no detector, the response filter's faults and
    the reports it dropped, readings of the decoys' epochs that failed) and what is not read by design (responses not
    read, and read as they passed, by why). The web server is one process, so its counts are the whole web server's;
    a process that is not the web server (the administration on demand) counts only what passed through it, and
    answers ``watched`` false with no count rather than a part shown as the whole. The SFTP server keeps its own."""
    from app.core import response_tripwire, tripwire_heartbeat
    if not tripwire_heartbeat.beating():
        return {"watched": False, "went_wrong": {}, "not_read": {}}
    detections, responses = tripwire.counts(), response_tripwire.counts()
    return {"watched": True,
            "went_wrong": {"refused": detections["refused"], "failures": detections["failures"],
                           "unknown": detections["unknown"], "faults": responses["faults"],
                           "dropped": responses["dropped"], "refresh_failures": dict(decoys.REFRESH_FAILURES)},
            "not_read": {"unread": responses["unread"], "streamed": responses["streamed"]}}


# --------------------------------------------------------------------------- whether detection runs

@router.get("/detection/status")
def detection_status(current_user: User = Depends(require_interactive_admin)):
    """Whether each server process this one answers for still runs its detection (its heartbeat,
    app/core/tripwire_heartbeat.py), and since when one is missing: the reason the unauthenticated /health keeps to
    itself when it says ``degraded``. ``watched`` is false in a process that reads no heartbeat (the administration
    on demand)."""
    from app.core import tripwire_heartbeat
    from app.core.health import check_sftp_status
    return {"watched": tripwire_heartbeat.beating(),
            "heartbeats": tripwire_heartbeat.status(check_sftp_status())}


@router.get("/detection/memory")
def memory_status(current_user: User = Depends(require_interactive_admin)):
    """What the container this process runs in uses of its memory, as the dashboard's System Status card shows it:
    ``used`` of ``limit`` in bytes, the container's own limit, or the host's memory where that is less or there is no
    limit (app/core/memory_limit.py). ``known`` is false where either cannot be read."""
    from app.core import memory_limit
    used = memory_limit.vault_in_use()
    limits = [value for value in (memory_limit.container_limit(), memory_limit.host_total()) if value]
    if not used or not limits:
        return {"known": False}
    return {"known": True, "used": used, "limit": min(limits)}


# --------------------------------------------------------------------------- the decoys

# The audit action of a rotation (app/core/audit_catalog.py, "security"): the decoy's id and its new epoch.
ROTATED_ACTION = "tripwire_decoy_rotated"


@router.get("/detection/decoys")
def list_decoys(current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    limit_statements(db)
    try:
        return decoys.listing(db)
    finally:
        db.rollback()


@router.post("/detection/decoys/{decoy_id}/rotate")
def rotate_decoy(decoy_id: str, request: Request, current_user: User = Depends(require_interactive_admin),
                 db: Session = Depends(get_db)):
    from sqlalchemy.exc import IntegrityError

    from app.core import response_tripwire
    from app.services.audit_logger import AuditLogger
    limit_statements(db)
    try:
        decoys.check_rotatable(decoy_id)
    except decoys.NotRotatable as exc:
        raise HTTPException(status_code=404 if decoy_id not in {d.id for d in decoys.DECOYS} else 400,
                            detail=str(exc))
    # A rotation that would be refused is refused before the second factor is spent on it.
    try:
        decoys.precheck_rotation(db, decoy_id)
    except decoys.RotationRefused as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    db.rollback()
    _step_up(db, current_user, request)       # may commit (a receipt is used once)
    limit_statements(db)
    try:
        rotated = decoys.rotate(db, decoy_id)
        db.add(AuditLogger(db).build_row(action=ROTATED_ACTION, status="success", user_id=current_user.id,
                                         username=current_user.username, resource_type="decoy",
                                         resource_id=decoy_id, ip_address=_address(request),
                                         details={"decoy_id": decoy_id, "epoch": rotated.epoch}))
        db.commit()
    except decoys.RotationRefused as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail=str(exc))
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Another rotation was saved at the same moment; nothing changed "
                                                    "by this one.")
    # Looked for at once in this process; another reads the epochs within decoys.REFRESH_SECONDS.
    decoys.hold(rotated.epochs)
    response_tripwire.forget()
    return {"status": "rotated", "id": decoy_id, "epoch": rotated.epoch,
            "armed_epochs": list(decoys.armed_epochs(decoy_id, rotated.epochs))}
