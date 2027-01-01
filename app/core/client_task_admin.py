"""What an administrator sees and does of the client tasks (app/core/client_tasks.py), for the Client tasks page
under Activity (app/api/client_task_admin_router.py).

**What the page counts.** A unit's state on the page is the server's, not the app's: a unit is ``done`` when the
task's ``derive_done`` finds it done in the rows the server stores, whatever its app reported; a unit whose app
reported "done" that the stored rows do not bear out counts as ``pending``; any other unit counts in the state its
row holds. What the apps reported (the rows' ``state``) is shown beside it, as a hint only. Units of a task this
server no longer knows are counted apart (``unknown_units``) and left out of everything else.

The page shows, per task: the counts by state and the reported ones, the failures by error code, and every unit with
its person or vault; the counts per vault and per person; and the people who have not signed in for a number of days
while a unit of theirs waits (their app cannot run it until they do).

**What an administrator does**, each under the fixed step-up ``admin.client_task.force`` and each with its audit row
(names from app/core/audit_catalog.py, counts and ids only):

- start an ``admin`` task for chosen people, vaults or people in vaults, in a mode the task allows
  (``client_task_started``);
- change the mode of units not finished, within the modes the task allows (``client_task_mode_changed``);
- end the wait for a person's yes on units of a ``consent`` task (``client_task_deadline_set``): the unit runs at the
  person's next sign-in without asking first, in the mode in force. This release keeps no date of its own for a
  unit, so a deadline is "now" or none: the task's own ``deadline`` is shown, and a later date is not taken;
- cancel units not finished, whatever their state (``client_task_cancelled``): the lease is cleared, and every item
  stays in the form it has.

**The export** (CSV) holds a row per unit: the task, the person's name, the vault's name, the states, the mode,
the counts, the error code and the times. Never a cursor, a lease, key material or a message: an error code is a
code the server checked when it was reported. A value a spreadsheet would run as a formula gets a leading quote.
"""
from __future__ import annotations

import csv
import io
import logging
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional

from sqlalchemy.exc import IntegrityError

from app.core import client_tasks as ct

logger = logging.getLogger(__name__)

STEP_UP_ACTION = "admin.client_task.force"

# The states a unit counts in on the page, in the order the page shows them.
STATES = ct.STATES
# The units an administrator may change: every one not finished.
NOT_FINISHED = tuple(s for s in ct.STATES if s not in ct.FINISHED)

DEFAULT_INACTIVE_DAYS = 30
MAX_INACTIVE_DAYS = 3650
MAX_UNITS_PER_ACTION = 500
# The most units the page reads at once, each checked against the stored data: beyond it, the page and the export
# cover the first ones and say so.
MAX_OVERVIEW_UNITS = 5000
# The time the overview's done checks take in all, at most: a unit not checked by then keeps the state its app reported
# (a reported "done" counted as pending, as when a check fails), and the page says how many.
MAX_DONE_CHECK_SECONDS = 5.0

# ``checked``: whether the unit's done check was asked within that time ("yes", "no"); a unit not checked shows the
# state its app reported in ``state`` too, a reported "done" as pending.
CSV_COLUMNS = ("task", "version", "scope", "person", "vault", "state", "reported_state", "checked", "mode",
               "items_done", "items_total", "attempts", "last_error_code", "started", "updated", "finished")


class Refused(Exception):
    """An action the page asked for that is not done, with its status, a code and a sentence."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


def _models():
    from app.core import models
    return models


def _now(now=None) -> datetime:
    return now or datetime.utcnow()


def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value else None


def derived_state(db, task: ct.ClientTask, row) -> str:
    """The unit's state as the server holds it: ``done`` when the stored rows say so; a "done" they do not bear out
    counts as ``pending``; any other state as the row has it. A check that fails counts as not done. It runs in a
    savepoint, so one that fails in the database aborts only what it ran, and the checks and reads after it go on."""
    try:
        with db.begin_nested():
            done = bool(task.derive_done(db, user_id=row.user_id, vault_id=row.vault_id))
    except Exception:  # noqa: BLE001 -- a check that cannot answer never counts a unit done
        logger.exception("The done check of %s version %s failed", task.key, task.version)
        done = False
    if done:
        return "done"
    return "pending" if row.state == "done" else row.state


def _names(db, rows) -> tuple:
    m = _models()
    user_ids = {r.user_id for r in rows if r.user_id is not None}
    vault_ids = {r.vault_id for r in rows if r.vault_id is not None}
    people = {u.id: u for u in db.query(m.User).filter(m.User.id.in_(user_ids)).all()} if user_ids else {}
    vaults = {v.id: v for v in db.query(m.Vault).filter(m.Vault.id.in_(vault_ids)).all()} if vault_ids else {}
    return people, vaults


def _not_checked(row) -> str:
    """A unit's state when its done check was not asked: as its app reported it, a "done" counted as pending."""
    return "pending" if row.state == "done" else row.state


def _units(db, clock=None) -> tuple:
    """(units of known tasks as (task, row, derived state, whether its done check was asked), the number of units of
    tasks this server does not know,
    people by id, vaults by id, whether there were more than MAX_OVERVIEW_UNITS, how many units were not checked
    within MAX_DONE_CHECK_SECONDS). ``clock``: seconds that only go forward (time.monotonic)."""
    clock = clock or time.monotonic
    m = _models()
    P = m.ClientTaskProgress
    rows = (db.query(P).order_by(P.task_key, P.task_version, P.created_at, P.id).limit(MAX_OVERVIEW_UNITS + 1)
            .all())
    truncated = len(rows) > MAX_OVERVIEW_UNITS
    rows = rows[:MAX_OVERVIEW_UNITS]
    known, unknown, unchecked = [], 0, 0
    until = clock() + MAX_DONE_CHECK_SECONDS
    for row in rows:
        task = ct.task_for(row.task_key, row.task_version)
        if task is None:
            unknown += 1
            continue
        if clock() < until:
            known.append((task, row, derived_state(db, task, row), True))
        else:
            known.append((task, row, _not_checked(row), False))
            unchecked += 1
    if unchecked:
        logger.warning("The client tasks overview checked no more units after %g s: %d were not checked",
                       MAX_DONE_CHECK_SECONDS, unchecked)
    people, vaults = _names(db, [row for _t, row, _s, _c in known])
    return known, unknown, people, vaults, truncated, unchecked


def _zero() -> Dict[str, int]:
    return {state: 0 for state in STATES}


def _unit_view(task, row, state, people, vaults, checked=True) -> dict:
    person = people.get(row.user_id) if row.user_id is not None else None
    vault = vaults.get(row.vault_id) if row.vault_id is not None else None
    return {
        "id": str(row.id), "key": task.key, "version": task.version, "scope": task.scope,
        "person": {"id": str(row.user_id), "username": person.username if person else None}
        if row.user_id is not None else None,
        "vault": {"id": str(row.vault_id), "name": vault.name if vault else None} if row.vault_id is not None else None,
        "state": state, "reported_state": row.state, "checked": checked, "mode": ct.effective_mode(task, row),
        "items_done": row.items_done, "items_total": row.items_total, "attempts": row.attempts,
        "last_error_code": row.last_error_code, "consented_at": _iso(row.consented_at),
        "started": _iso(row.created_at), "updated": _iso(row.updated_at), "finished": _iso(row.completed_at),
        # An administrator's task is only ever started by one: still so once that account is deleted.
        "started_by_administrator": row.trigger_actor_id is not None or task.trigger == ct.ADMIN,
    }


def inactive_days_of(value) -> int:
    if value is None:
        return DEFAULT_INACTIVE_DAYS
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_INACTIVE_DAYS:
        raise Refused(400, "invalid", f"The number of days is a whole number from 1 to {MAX_INACTIVE_DAYS}.")
    return value


def overview(db, *, inactive_days: Optional[int] = None, now=None, clock=None, viewer=None) -> dict:
    """Everything the page shows, in one answer. ``clock`` is the done checks' time budget's (time.monotonic). To a
    ``viewer`` who is a temporary administrator on a personal deployment vaults go by their ids, never by the names
    people gave them (app/core/run_admins.py kept_from_people)."""
    from app.core import run_admins
    days = inactive_days_of(inactive_days)
    when = _now(now)
    known, unknown, people, vaults, truncated, unchecked = _units(db, clock)
    if run_admins.kept_from_people(viewer):
        vaults = {}
    tasks: Dict[tuple, dict] = {}
    for task in ct.CATALOG:
        tasks[task.ident] = {
            "key": task.key, "version": task.version, "trigger": task.trigger, "scope": task.scope,
            "mode": task.mode, "modes": list(task.allowed_modes()), "says": task.tells_admins,
            "deadline": ({"days": task.deadline.days, "then_blocking": task.deadline.then_blocking}
                         if task.deadline else None),
            "counts": _zero(), "reported": _zero(), "units": 0, "failures": Counter(), "cannot_run": 0,
        }
    by_vault: Dict[object, dict] = {}
    by_person: Dict[object, dict] = {}
    waiting_people: Counter = Counter()
    units = []
    cannot_run = []
    for task, row, state, checked in known:
        entry = tasks[task.ident]
        entry["units"] += 1
        entry["counts"][state] += 1
        if row.state in entry["reported"]:
            entry["reported"][row.state] += 1
        view = _unit_view(task, row, state, people, vaults, checked)
        code = row.last_error_code
        if code and state not in ct.FINISHED:
            if row.state == "waiting" and code in ct.cannot_meet_codes(task):
                # Not a failure: the person said they cannot meet the need here.
                entry["cannot_run"] += 1
                cannot_run.append({"id": view["id"], "key": task.key, "version": task.version,
                                   "person": view["person"], "vault": view["vault"],
                                   "need": code[len(ct.NEEDS_CODE_PREFIX):]})
            else:
                entry["failures"][code] += 1
        if row.vault_id is not None:
            v = by_vault.setdefault(row.vault_id, {"vault_id": str(row.vault_id), "name": None, "counts": _zero()})
            v["name"] = vaults[row.vault_id].name if row.vault_id in vaults else None
            v["counts"][state] += 1
        if row.user_id is not None:
            p = by_person.setdefault(row.user_id, {"user_id": str(row.user_id), "username": None, "counts": _zero()})
            p["username"] = people[row.user_id].username if row.user_id in people else None
            p["counts"][state] += 1
            if state not in ct.FINISHED:
                waiting_people[row.user_id] += 1
        units.append(view)
    cutoff = when - timedelta(days=days)
    inactive = []
    for user_id, count in waiting_people.items():
        person = people.get(user_id)
        last = getattr(person, "last_login", None) if person else None
        if last is None or last < cutoff:
            inactive.append({"user_id": str(user_id), "username": person.username if person else None,
                             "last_sign_in": _iso(last), "units_waiting": count})
    inactive.sort(key=lambda p: (p["last_sign_in"] or "", p["username"] or ""))
    out_tasks = []
    for entry in tasks.values():
        failures = entry.pop("failures")
        entry["failures"] = [{"code": code, "units": n} for code, n in sorted(failures.items(),
                                                                                key=lambda kv: (-kv[1], kv[0]))]
        out_tasks.append(entry)
    return {
        "tasks": out_tasks, "units": units, "unknown_units": unknown,
        "by_vault": sorted(by_vault.values(), key=lambda v: (v["name"] or "", v["vault_id"])),
        "by_person": sorted(by_person.values(), key=lambda p: (p["username"] or "", p["user_id"])),
        "inactive": {"days": days, "people": inactive},
        "cannot_run": cannot_run,
        "truncated": truncated, "max_units": MAX_OVERVIEW_UNITS, "unchecked": unchecked,
        "states": list(STATES),
    }


def formula_safe(value):
    """The repository's rule for a CSV value (app/services/activity_events.py): one a spreadsheet would run as a
    formula gets a leading quote."""
    from app.services.activity_events import formula_safe as safe
    return safe(value)


def csv_text(units: Iterable[dict]) -> str:
    """The export: a header and a row per unit, every value through formula_safe. A vault is named by its name, or by
    its id where the page does not show the name (overview's ``viewer``)."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for u in units:
        vault = u["vault"] or {}
        values = (u["key"], u["version"], u["scope"], (u["person"] or {}).get("username") or "",
                 vault.get("name") or vault.get("id") or "", u["state"], u["reported_state"],
                 "yes" if u.get("checked", True) else "no", u["mode"], u["items_done"],
                 "" if u["items_total"] is None else u["items_total"], u["attempts"], u["last_error_code"] or "",
                 u["started"] or "", u["updated"] or "", u["finished"] or "")
        writer.writerow([formula_safe(c if isinstance(c, str) else str(c)) for c in values])
    return out.getvalue()


# ----------------------------------------------------------------------------------------------------- the actions

def _task(key, version) -> ct.ClientTask:
    task = ct.task_for(key, version) if isinstance(key, str) and isinstance(version, int) else None
    if task is None:
        raise Refused(404, "unknown_task", "This server has no such task.")
    return task


def _mode(task, mode) -> str:
    if mode is None:
        return task.mode
    if mode not in task.allowed_modes():
        raise Refused(400, "mode_not_allowed", "This task cannot run in that mode.")
    return mode


def _audit(db, user, action: str, task: ct.ClientTask, ids: List[str], **counts) -> None:
    from app.services.audit_logger import AuditLogger
    details = {"key": task.key, "version": task.version, "count": len(ids), "unit_ids": ids[:50], **counts}
    db.add(AuditLogger(db).build_row(action=action, status="success", user=user, resource_type="client_task",
                                     details=details))


def _uuid(value, what):
    import uuid
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        raise Refused(400, "invalid", f"Not {what}.")


def _check_units_given(units) -> list:
    if not isinstance(units, list) or not 1 <= len(units) <= MAX_UNITS_PER_ACTION:
        raise Refused(400, "invalid", f"Choose from 1 to {MAX_UNITS_PER_ACTION} at a time.")
    return units


def start(db, actor, *, key, version, units, mode=None, now=None) -> dict:
    """Start an ``admin`` task for the units given (each ``{"user_id", "vault_id"}`` as its scope needs): a unit
    that has a row already keeps it as it is. Answers the units started and those already there. A person's unit
    only where ``actor`` may change that person's account (account_authority.refusal); one refused unit starts none."""
    from app.core import account_authority
    task = _task(key, version)
    if task.trigger != ct.ADMIN:
        raise Refused(409, "not_admin_task", "Only a task meant to be started by an administrator can be started here.")
    chosen = _mode(task, mode)
    m = _models()
    wanted = []
    for unit in _check_units_given(units):
        if not isinstance(unit, dict):
            raise Refused(400, "invalid", "Each unit is a person, a vault or a person in a vault.")
        user_id = _uuid(unit["user_id"], "a person") if unit.get("user_id") is not None else None
        vault_id = _uuid(unit["vault_id"], "a vault") if unit.get("vault_id") is not None else None
        need = {ct.SCOPE_USER: (True, False), ct.SCOPE_USER_IN_VAULT: (True, True), ct.SCOPE_VAULT: (False, True)}
        if need[task.scope] != (user_id is not None, vault_id is not None):
            raise Refused(400, "invalid", f"This task is for {task.scope.replace('-', ' ')}; the units do not fit.")
        if user_id is not None:
            person = db.get(m.User, user_id)
            if person is None or not person.is_active:
                raise Refused(404, "no_person", "One of the people chosen is not an active account.")
            # Whose account a caller may change (app/core/account_authority.py): an interactive administrator,
            # anyone's; should anyone else ever reach this, never an administrator nor a role above their own.
            why = account_authority.refusal(actor, person)
            if why is not None:
                raise Refused(403, "not_yours", account_authority.DETAILS[why])
        if vault_id is not None:
            vault = db.get(m.Vault, vault_id)
            if vault is None or not vault.is_active:
                raise Refused(404, "no_vault", "One of the vaults chosen does not exist.")
        if user_id is not None and vault_id is not None:
            theirs = (db.query(m.Vault.id).filter(m.Vault.id == vault_id, m.Vault.id.in_(ct._my_vault_ids(user_id)))
                      .first())
            if theirs is None:
                raise Refused(400, "not_member", "One of the people chosen is not in the vault chosen with them.")
        wanted.append((user_id, vault_id))
    started, already = [], []
    when = _now(now)
    for user_id, vault_id in dict.fromkeys(wanted):
        before = _existing(db, task, user_id, vault_id)
        if before is not None:
            already.append(str(before.id))
            continue
        try:
            row = ct.start_unit(db, task, user_id=user_id, vault_id=vault_id, actor_id=actor.id, now=when)
        except IntegrityError:
            # Started by another request between the look and the write: nothing of this one is kept.
            raise Refused(409, "started_meanwhile", "Some of these were started at the same moment: try again.")
        if chosen != task.mode:
            row.mode = chosen
        started.append(str(row.id))
    if started:
        _audit(db, actor, "client_task_started", task, started, mode=chosen, kept=len(already))
    return {"started": started, "already": already, "mode": chosen}


def _existing(db, task, user_id, vault_id):
    m = _models()
    P = m.ClientTaskProgress
    q = db.query(P).filter(P.task_key == task.key, P.task_version == task.version)
    q = q.filter(P.user_id == user_id) if user_id is not None else q.filter(P.user_id.is_(None))
    q = q.filter(P.vault_id == vault_id) if vault_id is not None else q.filter(P.vault_id.is_(None))
    return q.first()


def _chosen_rows(db, key, version, unit_ids) -> tuple:
    """(the task, its rows of the ids given): every id a unit of that task, or 404."""
    task = _task(key, version)
    ids = [_uuid(i, "a unit") for i in _check_units_given(unit_ids)]
    m = _models()
    P = m.ClientTaskProgress
    rows = (db.query(P).filter(P.id.in_(set(ids)), P.task_key == task.key, P.task_version == task.version)
            .with_for_update().all())
    if len(rows) != len(set(ids)):
        raise Refused(404, "no_unit", "One of the units chosen is not a unit of this task.")
    return task, rows


def _not_finished(rows) -> list:
    finished = [r for r in rows if r.state in ct.FINISHED]
    if finished:
        raise Refused(409, "finished", "One of the units chosen is finished: nothing is changed.")
    return rows


def set_mode(db, actor, *, key, version, unit_ids, mode, now=None) -> dict:
    """Change the mode of units not finished, within the modes the task allows."""
    task, rows = _chosen_rows(db, key, version, unit_ids)
    chosen = _mode(task, mode)
    when = _now(now)
    changed = []
    for row in _not_finished(rows):
        if ct.effective_mode(task, row) == chosen:
            continue
        row.mode = None if chosen == task.mode else chosen
        if chosen == ct.BLOCKING:
            # The administrator holds the person again: the failures in a row count again from none, or a unit that
            # dropped after three would show as holding and never hold.
            row.attempts = 0
        row.updated_at = when
        changed.append(str(row.id))
    if changed:
        _audit(db, actor, "client_task_mode_changed", task, changed, mode=chosen)
    return {"changed": changed, "mode": chosen}


def end_wait(db, actor, *, key, version, unit_ids, now=None) -> dict:
    """The deadline "now" for units of a ``consent`` task not finished: each runs at its person's next sign-in
    without asking first (``consented_at`` is set where it is empty), in the mode in force."""
    task, rows = _chosen_rows(db, key, version, unit_ids)
    if task.trigger != ct.CONSENT:
        raise Refused(409, "not_consent_task", "Only a task that waits for a person's yes has a deadline.")
    when = _now(now)
    changed = []
    for row in _not_finished(rows):
        if row.consented_at is not None:
            continue
        row.consented_at = when
        row.updated_at = when
        changed.append(str(row.id))
    if changed:
        _audit(db, actor, "client_task_deadline_set", task, changed, deadline="now")
    return {"changed": changed}


def cancel(db, actor, *, key, version, unit_ids, now=None) -> dict:
    """Cancel units not finished, whatever their state: the lease is cleared and no item is changed back or on."""
    task, rows = _chosen_rows(db, key, version, unit_ids)
    when = _now(now)
    changed = []
    for row in _not_finished(rows):
        row.state = "cancelled"
        row.lease_holder = row.lease_until = None
        row.completed_at = when
        row.updated_at = when
        changed.append(str(row.id))
    _audit(db, actor, "client_task_cancelled", task, changed)
    return {"cancelled": changed}


def export_audit(db, actor, *, units: int, unchecked: int = 0) -> None:
    """The export's audit row: how many units it held, and how many of them its done checks did not reach in time."""
    from app.services.audit_logger import AuditLogger
    db.add(AuditLogger(db).build_row(action="client_task_exported", status="success", user=actor,
                                     resource_type="client_task",
                                     details={"count": units, "unchecked": unchecked, "format": "csv"}))
