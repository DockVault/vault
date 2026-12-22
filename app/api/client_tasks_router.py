"""The person's app and the changes it makes in their browser (app/core/client_tasks.py).

    GET  /client-tasks/mine                     the units this person's app may run, with what each needs
    POST /client-tasks/{progress_id}/lease      body {"lease": <id or null>, "generation": <n>, "key_epoch": <n>,
                                                the last two a vault's only}: take the unit's lease, or renew it;
                                                answers the lease's id
    POST /client-tasks/{progress_id}/progress   body {"lease", "state", "cursor", "items_done", "items_total",
                                                "error_code", "client_version", "generation", "key_epoch"}: what the
                                                app reports

The app calls the list on every sign-in and unlock, takes a unit's lease and resumes from its ``cursor``. What it
reports is display and resume data: the server decides whether a unit is done, from the rows it stores. A refusal
is answered with ``{"detail": ..., "code": ...}``: 409 ``lease_held`` (another app runs it), ``lease_lost`` (the
lease ran out or is not this app's), ``generation_old`` (the vault's keys changed since the step began, or the step
carried no ``key_epoch``; the answer carries the current ``generation`` and ``key_epoch``; ``generation_unknown`` for
one newer than the vault's), ``finished`` and
``unknown_task``; 400 ``generation_required``, ``lease_invalid`` and ``invalid``; 404 for a unit that is not this
person's to run (another person's, or a vault that is not theirs), the same as for one that does not exist.

A temporary credential is refused: it runs nothing in a person's name. Plain ``def`` routes with a statement
timeout; each change commits in one transaction with its audit row, and the administrators' alert of a task that
kept failing is raised after it.
"""
from __future__ import annotations

import logging
import uuid
from typing import Any, Optional

from fastapi import Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core import client_tasks as ct
from app.core.database import get_db
from app.core.models import ClientTaskProgress, User

logger = logging.getLogger(__name__)

router = api_router(tags=["Client tasks"])

STATEMENT_TIMEOUT_MS = 5000


class LeaseRequest(BaseModel):
    lease: Optional[str] = Field(None, max_length=64)
    generation: Optional[int] = None
    key_epoch: Optional[int] = None


class ProgressReport(BaseModel):
    lease: str = Field(..., min_length=1, max_length=64)
    state: str = Field(..., max_length=16)
    cursor: Optional[Any] = None
    items_done: Optional[int] = None
    items_total: Optional[int] = None
    error_code: Optional[str] = Field(None, max_length=64)
    client_version: Optional[str] = Field(None, max_length=32)
    generation: Optional[int] = None
    key_epoch: Optional[int] = None


def limit_statements(db: Session) -> None:
    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(text(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}"))


def _person(user: User) -> User:
    if getattr(user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="A temporary credential runs no changes in a person's browser.")
    return user


def _unit(db: Session, user: User, progress_id: uuid.UUID) -> ClientTaskProgress:
    row = db.query(ClientTaskProgress).filter(ClientTaskProgress.id == progress_id).first()
    if row is None or not ct.runnable_by(db, user, row):
        raise HTTPException(status_code=404, detail="No such task for you.")
    return row


def _refused(db: Session, refused: ct.Refused) -> JSONResponse:
    db.rollback()
    return JSONResponse(status_code=refused.status,
                        content={"detail": refused.detail, "code": refused.code, **refused.extra})


@router.get("/client-tasks/mine")
def my_client_tasks(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The units this person's app may run, of the tasks this server knows, with their progress."""
    user = _person(current_user)
    limit_statements(db)
    return {"tasks": ct.mine(db, user), "lease_seconds": ct.LEASE_SECONDS}


@router.post("/client-tasks/{progress_id}/lease")
def take_client_task_lease(progress_id: uuid.UUID, body: LeaseRequest,
                           current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Take the unit's lease (``lease`` null), or renew the lease this app holds (``lease`` its id)."""
    user = _person(current_user)
    limit_statements(db)
    row = _unit(db, user, progress_id)
    try:
        lease, until = ct.take_lease(db, row, lease=body.lease, generation=body.generation,
                                     key_epoch=body.key_epoch)
    except ct.Refused as refused:
        return _refused(db, refused)
    db.commit()
    return {"lease": lease, "lease_until": until.isoformat() + "Z", "lease_seconds": ct.LEASE_SECONDS}


@router.post("/client-tasks/{progress_id}/progress")
def report_client_task_progress(progress_id: uuid.UUID, body: ProgressReport,
                                current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What the app reports of the unit while it holds the lease. A "done" the stored data does not bear out is set
    aside and counts as a failure, and ``mismatch`` is true. A "waiting" with a need's code (its person cannot meet
    it here) moves a blocking task to the background for the unit, and ``cannot_meet`` is true."""
    user = _person(current_user)
    limit_statements(db)
    row = _unit(db, user, progress_id)
    try:
        answer = ct.report(db, user, row, lease=body.lease, state=body.state, cursor=body.cursor,
                           items_done=body.items_done, items_total=body.items_total, error_code=body.error_code,
                           client_version=body.client_version, generation=body.generation,
                           key_epoch=body.key_epoch)
    except ct.Refused as refused:
        return _refused(db, refused)
    db.commit()
    if answer["dropped_to_background"]:
        try:
            ct.raise_failing_alert(db, user, row)
        except Exception:
            db.rollback()
            logger.exception("The alert of a task that kept failing could not be raised")
    return answer
