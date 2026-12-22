"""The Client tasks page under Activity: what the administrators see of the changes people's apps make in their
browsers, and what they may do about them (app/core/client_task_admin.py).

    GET  /admin/client-tasks                  ?inactive_days=<n> (default 30): per task the counts by state (the
                                              server's) and the reported ones (a hint), the failures by error code,
                                              every unit with its person or vault, the counts per vault and per
                                              person, and the people who have not signed in for n days while a
                                              unit of theirs waits
    GET  /admin/client-tasks/export           the units as CSV: no cursor, lease, key material or message
    POST /admin/client-tasks/start            {"key", "version", "units": [{"user_id", "vault_id"}], "mode"}
    POST /admin/client-tasks/mode             {"key", "version", "unit_ids": [...], "mode"}
    POST /admin/client-tasks/deadline         {"key", "version", "unit_ids": [...]}: a consent task's units run at
                                              the next sign-in without asking first
    POST /admin/client-tasks/cancel           {"key", "version", "unit_ids": [...]}

Every route needs an interactive administrator and the fixed step-up ``admin.client_task.force`` (the password
every time, plus the second factor when the account has one), checked before anything is read or changed; a
temporary credential is refused. Each action commits with its audit row; the export writes one too. A refusal is
answered with ``{"detail": ..., "code": ...}``.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, List, Optional

from fastapi import Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.client_tasks_router import limit_statements
from app.api.route import api_router
from app.api.user_management_api import require_interactive_admin
from app.core import client_task_admin as cta
from app.core import fixed_step_up
from app.core.database import get_db
from app.core.models import User

router = api_router(tags=["Client tasks"])

_step_up = fixed_step_up.guard(cta.STEP_UP_ACTION)


class StartBody(BaseModel):
    key: str = Field(..., max_length=64)
    version: int
    units: List[Any] = Field(..., max_length=cta.MAX_UNITS_PER_ACTION)
    mode: Optional[str] = Field(None, max_length=16)
    inactive_days: Optional[int] = None


class UnitsBody(BaseModel):
    key: str = Field(..., max_length=64)
    version: int
    unit_ids: List[Any] = Field(..., max_length=cta.MAX_UNITS_PER_ACTION)
    inactive_days: Optional[int] = None


class ModeBody(UnitsBody):
    mode: str = Field(..., max_length=16)


def _guarded(db: Session, user: User, request: Request) -> None:
    """The step-up, then the statement limit. The receipt store commits a spent receipt on its own, so a
    refusal after this does not give the receipt back."""
    _step_up(db, user, request)
    limit_statements(db)


def _refused(db: Session, refused: cta.Refused) -> JSONResponse:
    db.rollback()
    return JSONResponse(status_code=refused.status, content={"detail": refused.detail, "code": refused.code})


@router.get("/admin/client-tasks")
def client_tasks_overview(request: Request, inactive_days: Optional[int] = Query(None),
                          current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """What the page shows."""
    _guarded(db, current_user, request)
    try:
        answer = cta.overview(db, inactive_days=inactive_days, viewer=current_user)
    except cta.Refused as refused:
        return _refused(db, refused)
    db.commit()
    return answer


@router.get("/admin/client-tasks/export")
def export_client_tasks(request: Request, current_user: User = Depends(require_interactive_admin),
                        db: Session = Depends(get_db)):
    """The units as CSV, with its audit row."""
    _guarded(db, current_user, request)
    answer = cta.overview(db, viewer=current_user)
    units = answer["units"]
    cta.export_audit(db, current_user, units=len(units), unchecked=answer["unchecked"])
    db.commit()
    name = f"client-tasks-{datetime.utcnow():%Y%m%d-%H%M%S}.csv"
    return Response(content=cta.csv_text(units), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f"attachment; filename={name}", "Cache-Control": "no-store"})


def _act(db: Session, viewer: User, do, inactive_days: Optional[int]) -> Any:
    """The action, committed with its audit row, answered with what it changed and the page as it now stands (so
    the page needs no second step-up to show it)."""
    try:
        cta.inactive_days_of(inactive_days)
        answer = do()
    except cta.Refused as refused:
        return _refused(db, refused)
    db.commit()
    limit_statements(db)        # the page read after the commit runs under the same limit
    answer["overview"] = cta.overview(db, inactive_days=inactive_days, viewer=viewer)
    return answer


@router.post("/admin/client-tasks/start")
def start_client_task(body: StartBody, request: Request, current_user: User = Depends(require_interactive_admin),
                      db: Session = Depends(get_db)):
    """Start an administrator's task for the units chosen."""
    _guarded(db, current_user, request)
    return _act(db, current_user, lambda: cta.start(db, current_user, key=body.key, version=body.version,
                                                    units=body.units, mode=body.mode), body.inactive_days)


@router.post("/admin/client-tasks/mode")
def set_client_task_mode(body: ModeBody, request: Request, current_user: User = Depends(require_interactive_admin),
                         db: Session = Depends(get_db)):
    """Make units not finished blocking or background, as the task allows."""
    _guarded(db, current_user, request)
    return _act(db, current_user, lambda: cta.set_mode(db, current_user, key=body.key, version=body.version,
                                                       unit_ids=body.unit_ids, mode=body.mode), body.inactive_days)


@router.post("/admin/client-tasks/deadline")
def set_client_task_deadline(body: UnitsBody, request: Request,
                             current_user: User = Depends(require_interactive_admin), db: Session = Depends(get_db)):
    """End the wait for the person's yes: the units run at the next sign-in."""
    _guarded(db, current_user, request)
    return _act(db, current_user, lambda: cta.end_wait(db, current_user, key=body.key, version=body.version,
                                                       unit_ids=body.unit_ids), body.inactive_days)


@router.post("/admin/client-tasks/cancel")
def cancel_client_task(body: UnitsBody, request: Request, current_user: User = Depends(require_interactive_admin),
                       db: Session = Depends(get_db)):
    """Cancel units not finished."""
    _guarded(db, current_user, request)
    return _act(db, current_user, lambda: cta.cancel(db, current_user, key=body.key, version=body.version,
                                                     unit_ids=body.unit_ids), body.inactive_days)
