"""A run of the administration on demand: the process that serves it, its record, and the rules that hold while it runs.

Where a deployment serves the administration on demand only (ADMIN_SURFACE=on_demand), the administration is served by
a process of its own for a set time (app/api/admin_server.py; started and stopped by the vault's launcher,
app/core/admin_on_demand.py). Here:

- The process's run (``current``): its id and its end. A token minted there carries the run's id and runs out no later
  than the run's end, and a session row ends then too; that process takes only its own run's tokens (``bind``,
  ``takes``, ``cap``). The host command, which also serves the admin surface, has no run, so it takes no token.
- Who signs in there: administrators, holders of a management grant (to view or to manage users) by their standing,
  auditors whose right is in force, and the holder of a suspended right before its end who may confirm it again (the
  administration is the only place that is served), now or once they have set a password of their own. Anyone else,
  a temporary credential among them, is refused as a wrong password is (``may_sign_in``). A temporary administrator
  (app/core/run_admins.py) signs in there during the run it was made for, and nowhere else.
- A beat that finds the record closed (a backstop closed it while the process served) stops the process at once, and
  it takes no token from then on: a run never serves after its record is closed. A stop said before the record is
  opened opens nothing.
- The run's record, in system_settings (RUN_KEY): its id, its end, its port, who started it (the server's operator,
  operator@host), the launcher's start it belongs to, and a heartbeat the process writes while it serves. It is opened
  before the process binds its port, in one transaction with the "started" row of Activity and the end of every earlier
  session of the admin surface; it is closed as the process stops, in one transaction with its reason (stopped by the
  operator, its time up, or its process ended otherwise), the end of its sessions and the matching row. Should that
  never happen (the process killed, the container stopped), the record is closed by whichever comes first: the next
  run's opening, the web process's start (a record another start of the launcher left open), or the session cleanup
  (a record whose heartbeat stopped).

What is written follows the recording levels like every other row.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

RUN_KEY = "admin_surface_run"          # the row of system_settings that holds the latest run's record

STARTED = "admin_surface_started"
STOPPED = "admin_surface_stopped"
ENDED = "admin_surface_ended"

# A stop's reasons (app/core/admin_on_demand.py has the same words).
STOPPED_REASON, TIME_UP, EXITED = "stopped", "time_up", "exited"
REASONS = (STOPPED_REASON, TIME_UP, EXITED)

# How often the process writes its heartbeat into the record, and how old one may be before the session cleanup
# takes the record for left open.
BEAT_SECONDS = 30
STALE_SECONDS = 120
# How long the process waits for the schema to be marked ready for its version before it gives up.
READY_WAIT_SECONDS = 60.0
# The longest run the launcher hands over, with a margin for the clocks (ADMIN_ON_DEMAND_MAX_MINUTES is at most 120).
LONGEST_RUN = timedelta(minutes=120, seconds=60)

# The permissions a management grant is: to view or to manage users. Held by an administrator by default; a user
# holds them only when granted.
MANAGEMENT_GROUPS = ("USER_VIEW", "USER_MANAGE")

REFUSED_SIGN_IN = "Invalid username or password"
# What the audit row of such a refusal says (the answer is REFUSED_SIGN_IN, as for a wrong password).
NOT_A_MANAGER_REASON = ("Not an administrator, the holder of a management grant, an auditor whose right is in force nor "
                        "the holder of a suspended right who may confirm it again: the administration on demand takes "
                        "no other sign-in")


@dataclass(frozen=True)
class Run:
    """A run handed to the administration's process: its id, its end (UTC), the launcher's start, its directory."""
    id: str
    until: datetime
    boot: str
    run_dir: str


_current: Optional[Run] = None
_stop_reason: Optional[str] = None
# The run's record was found closed while the process served (a backstop closed it, or another run's opened): from
# then on the process takes no token and stops.
_record_closed = False


def from_environment(environ=None, *, now: datetime = None) -> Tuple[Optional[Run], Optional[str]]:
    """``(run, why not)``: the run the launcher handed this process in its environment, or None with the reason (the
    process is started by the launcher only, never by hand)."""
    from app.core import admin_on_demand as aod
    environ = os.environ if environ is None else environ
    now = now or datetime.now(timezone.utc)
    run_id = str(environ.get(aod.RUN_ID_ENV) or "")
    if not re.fullmatch(r"[0-9a-f]{32}", run_id):
        return None, ("the administration on demand is started by the vault's launcher when the server's operator asks "
                      "for it from the host (python -m app.core.host_operator admin-surface start --minutes N), never "
                      "by hand")
    try:
        until = datetime.fromtimestamp(int(str(environ.get(aod.UNTIL_ENV) or "")), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None, "the run's end could not be read"
    if until <= now or until > now + LONGEST_RUN:
        return None, "the run's end is not within the time a run may last"
    run_dir = str(environ.get(aod.RUN_DIR_ENV) or "")
    if not run_dir:
        return None, "the run's directory was not given"
    return Run(id=run_id, until=until, boot=str(environ.get(aod.BOOT_ENV) or ""), run_dir=run_dir), None


def serve(run: Optional[Run]) -> None:
    """This process serves ``run`` (the administration's own process, before it imports the web app's routes)."""
    global _current, _stop_reason, _record_closed
    _current, _stop_reason, _record_closed = run, None, False


def current() -> Optional[Run]:
    return _current


def note_stop(reason: str) -> None:
    """Why this process stops: the first reason said stands. The process stops once one is said (stop_asked)."""
    global _stop_reason
    if _stop_reason is None and reason in REASONS:
        _stop_reason = reason


def stop_asked() -> bool:
    """Whether a reason to stop was said: the launcher's word, the run's end, its input ended, its record closed."""
    return _stop_reason is not None


def record_closed() -> None:
    """The run's record is no longer open for this run: the process takes no token from now on, and stops."""
    global _record_closed
    _record_closed = True
    note_stop(EXITED)


def stop_reason(run: Run, now: datetime = None) -> str:
    """The reason the run ends with: the one said, else its time up when its end has come, else its process ended."""
    now = now or datetime.now(timezone.utc)
    if _stop_reason is not None:
        return _stop_reason
    return TIME_UP if now >= run.until else EXITED


def current_boot() -> str:
    from app.core import admin_on_demand as aod
    return str(os.environ.get(aod.BOOT_ENV) or "")


# --- tokens and sessions ----------------------------------------------------------------------------------------

def on_demand() -> bool:
    from app.core import surfaces
    return surfaces.deployment_mode() == surfaces.ON_DEMAND


def binds_tokens() -> bool:
    """Whether this process is the administration on demand's (or the host command): the admin surface of an on-demand
    deployment, where tokens belong to one run."""
    from app.core import surfaces
    return surfaces.current_surface() == surfaces.ADMIN and on_demand()


def bind(claims: dict) -> dict:
    """``claims`` of a token minted here, with the run's id and an end no later than the run's (``exp`` as a datetime
    or seconds). Unchanged on every other surface."""
    if not binds_tokens():
        return claims
    run = current()
    if run is None:
        return claims
    claims["run"] = run.id
    exp = claims.get("exp")
    if isinstance(exp, datetime):
        claims["exp"] = min(exp if exp.tzinfo else exp.replace(tzinfo=timezone.utc), run.until)
    elif isinstance(exp, (int, float)) and not isinstance(exp, bool):
        claims["exp"] = min(exp, run.until.timestamp())
    else:
        claims["exp"] = run.until
    return claims


def takes(payload: dict) -> bool:
    """Whether this process takes a token whose claims are ``payload``: on the administration on demand, only one of
    its own run while its record is open (none where no run is served, the host command's); anywhere else every token
    the audience lets in."""
    if not binds_tokens():
        return True
    run = current()
    return (run is not None and not _record_closed and isinstance(payload, dict)
            and payload.get("run") == run.id)


def cap(expires_at: Optional[datetime]) -> Optional[datetime]:
    """A session row's end, no later than the run's on the administration on demand (in the form it was given: naive
    times are UTC)."""
    run = current() if binds_tokens() else None
    if run is None:
        return expires_at
    if expires_at is None:
        return run.until
    if expires_at.tzinfo is None:
        return min(expires_at, run.until.replace(tzinfo=None))
    return min(expires_at, run.until)


def signs_in_managers_only() -> bool:
    """Whether sign-in here is for the few ``may_sign_in`` admits (administrators, holders of a management grant,
    auditors) alone: the admin surface of an on-demand deployment."""
    return binds_tokens()


def code_always_asked() -> bool:
    """On the administration on demand, every account that may sign in gives its password and then a code of the
    vault's own (an authenticator app's, or a recovery code), whatever the sign-in settings say: the login switch,
    the policy, a provider's trusted MFA. A passkey does not stand in for the code there. The rule is the code's: no
    setting turns it off (app/services/sign_in.py finish and second_factor_due)."""
    return signs_in_managers_only()


def may_sign_in(db, user) -> bool:
    """Whether ``user`` may sign in here: anywhere but the administration on demand, yes; there, an administrator, the
    holder of a management grant (to view or to manage users) by their standing, an auditor whose right is in force
    (app/core/auditor_rights.py: auditor_live, the check every compliance request makes), since the right acts only
    where the administration is served, or the holder of a suspended right who may confirm it again
    (``_confirms_it_again_here``).

    Such a holder's session reaches what the same account reaches where one address serves everything: each route
    decides for itself. The Activity log, holds, the vault picker, a new case and a case's files, search and exports
    ask whether the right is in force, and a suspended right is not; the list of the holder's own cases, a case's
    record, narrowing or withdrawing one, and closing one no hold stands on answer the case's own auditor whatever
    the right's standing, here as there.

    A temporary administrator (app/core/run_admins.py) is asked first, here and everywhere else: it signs in only at
    the administration serving the run it was made for, while that run's record is open (run_admins.may_use)."""
    from app.core import run_admins
    if run_admins.is_one(user):
        return run_admins.may_use(user)
    if not signs_in_managers_only():
        return True
    return _is_admitted(db, user)


def must_keep_its_authenticator(db, user) -> bool:
    """Whether ``user`` may not turn its authenticator app off: where the administration is served on demand, an
    account its sign-in admits. That sign-in always asks for a code (code_always_asked), and an account that holds no
    authenticator sets one up there after its password: turned off, the password alone would be enough to set up
    another and come in. Asked at either address, since the account is one."""
    from app.core import run_admins
    return on_demand() and (run_admins.is_one(user) or _is_admitted(db, user))


def _is_admitted(db, user) -> bool:
    """Whether the administration on demand's sign-in admits ``user``, by what it holds now (may_sign_in)."""
    if user is None or getattr(user, "_is_temp_session", False):
        return False
    from app.core.admin_power import holds_admin_role
    if holds_admin_role(user):
        return True
    from app.core.endpoint_permissions import holds_groups_by_standing
    if any(holds_groups_by_standing(db, user, group) for group in MANAGEMENT_GROUPS):
        return True
    from app.core import auditor_rights
    standing = auditor_rights.auditor_live(db, user)
    if standing.live:
        return True
    return _confirms_it_again_here(db, user, standing)


def _confirms_it_again_here(db, user, standing) -> bool:
    """Whether the holder of a suspended right signs in here to confirm it again: confirming it is served only by the
    administration (POST /compliance/auditor-grants/{id}/reconfirm, with their password and a code from the
    authenticator the right is bound to; GET /compliance/me says what stands in the way), and every stop of a run
    ends the sessions here, so without this a suspended right stays suspended.

    Only a right the holder may confirm again (auditor_rights.reconfirm_problem: suspended, before its end, the
    account standing as the right requires), now or once they have set a password of their own at the web address
    after an administrator set one. Not a right they can never confirm again themselves (a role that may not hold
    it, another authenticator; an inactive or locked account is refused anyway): that is an administrator's to
    decide, and the holder has nothing to do here. Like the confirmation itself, this does not ask whether
    compliance access is on."""
    from app.core import auditor_rights
    if standing.reason != auditor_rights.SUSPENDED or standing.grant is None:
        return False
    problem = auditor_rights.reconfirm_problem(db, standing.grant, user)
    return problem is None or problem == auditor_rights.PASSWORD_NOT_OWN


# --- the record -------------------------------------------------------------------------------------------------

def _iso(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _at(text) -> Optional[datetime]:
    if not isinstance(text, str):
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _held(db):
    """(row, value) of the record, the row locked where the database locks rows."""
    from app.core.models import SystemSetting
    row = db.query(SystemSetting).filter(SystemSetting.key == RUN_KEY).with_for_update().first()
    value = row.value if row is not None and isinstance(row.value, dict) else None
    return row, value


def recorded(db) -> Optional[dict]:
    """The latest run's record, or None."""
    from app.core.models import SystemSetting
    row = db.get(SystemSetting, RUN_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) else None


def is_open(value) -> bool:
    return isinstance(value, dict) and bool(value.get("run")) and not value.get("closed_at")


def _end_admin_sessions(db) -> int:
    """End every session signed in on the admin surface that is not ended yet, durably. In the caller's
    transaction."""
    from app.core import surfaces
    from app.core.models import ActiveSession
    ids = [sid for (sid,) in db.query(ActiveSession.id).filter(ActiveSession.surface == surfaces.ADMIN,
                                                                 ActiveSession.revoked.is_(False)).all()]
    if not ids:
        return 0
    from app.api import api_server as api
    return int(api._revoke_sessions(db, session_ids=ids, actor_username="system", durable=True) or 0)


def _add_row(db, action: str, details: dict, *, by_operator: bool) -> None:
    from app.core.credential_changes import HOST_OPERATOR
    from app.services.audit_logger import AuditLogger
    if by_operator:
        details = {**details, "by": "host operator"}
    db.add(AuditLogger(db).build_row(action=action, status="success", user=None,
                                     username=HOST_OPERATOR if by_operator else None,
                                     resource_type="deployment", details=details))


def _close(db, row, value: dict, reason: str, now: datetime) -> int:
    """Close the record ``value`` with ``reason``, end the admin surface's sessions and add the row. In the caller's
    transaction; returns how many sessions ended.

    The record and its row say how many temporary administrators were made for the run (``opening_accounts``), and the
    record what they changed (``changes_to_others``: other accounts, and the administration, its security and its
    compliance), both read without a lock (app/core/run_admins.py). It works on no account: each is switched off
    after the caller's commit, in a transaction of its own (run_admins.switch_off_left), so no account keeps a run's
    record open."""
    from app.core import run_admins, settings_store
    ended = _end_admin_sessions(db)
    run_id = value.get("run")
    opening = run_admins.opening_accounts(db, run_id)
    changes = run_admins.changes_to_others(db, run_id)
    settings_store.write(db, RUN_KEY, {**value, "closed_at": _iso(now), "reason": reason,
                                       "opening_accounts": opening, "changes_to_others": changes})
    details = {"run_id": run_id, "reason": reason, "terminated_count": ended, "opening_accounts": opening}
    if reason == STOPPED_REASON:
        _add_row(db, STOPPED, details, by_operator=True)       # the server's operator stopped it
    else:
        _add_row(db, ENDED, details, by_operator=False)        # it ended on its own: the system's
    return ended


def _reason_for_left_open(value: dict, now: datetime) -> str:
    until = _at(value.get("until"))
    return TIME_UP if until is not None and until <= now else EXITED


def open_run(db, run: Run, *, port: int, now: datetime = None) -> int:
    """Open ``run``'s record, before its process binds its port, in one transaction: a record an earlier run left open
    is closed (with its row), every earlier session of the admin surface ends, and the "started" row is written, as
    the server's operator's. Commits; anything that fails leaves nothing written, and the caller must not serve.
    Returns how many sessions ended."""
    from app.core import settings_store
    now = now or datetime.now(timezone.utc)
    row, value = _held(db)
    if is_open(value) and value.get("run") != run.id:
        _close(db, row, value, _reason_for_left_open(value, now), now)
    ended = _end_admin_sessions(db)
    from app.core.credential_changes import HOST_OPERATOR
    record = {"run": run.id, "until": _iso(run.until), "port": int(port), "by": HOST_OPERATOR, "boot": run.boot,
              "opened_at": _iso(now), "beat": _iso(now), "closed_at": None, "reason": None}
    settings_store.write(db, RUN_KEY, record)
    minutes = max(1, int(round((run.until - now).total_seconds() / 60.0)))
    _add_row(db, STARTED, {"run_id": run.id, "window_minutes": minutes, "ends_at": _iso(run.until), "port": int(port),
                           "terminated_count": ended}, by_operator=True)
    db.commit()
    return ended


def close_run(db, run: Run, reason: str, *, now: datetime = None) -> bool:
    """Close ``run``'s record as its process stops, in one transaction with the end of its sessions and the row
    (stopped: the server's operator's; its time up, or its process ended: the system's). Commits. False when the
    record is not open for this run (a backstop closed it), and then nothing is written."""
    now = now or datetime.now(timezone.utc)
    reason = reason if reason in REASONS else EXITED
    row, value = _held(db)
    if not (is_open(value) and value.get("run") == run.id):
        db.rollback()
        return False
    _close(db, row, value, reason, now)
    db.commit()
    return True


def beat(db, run: Run, *, now: datetime = None) -> bool:
    """Write the heartbeat into ``run``'s record while it serves. Commits. False when the record is not open for it."""
    now = now or datetime.now(timezone.utc)
    row, value = _held(db)
    if not (is_open(value) and value.get("run") == run.id):
        db.rollback()
        return False
    from app.core import settings_store
    settings_store.write(db, RUN_KEY, {**value, "beat": _iso(now)})
    db.commit()
    return True


def close_left_open(db, *, boot: str, now: datetime = None) -> Optional[str]:
    """For the web process's start: close a record left open by another start of the launcher (a run never outlives
    the start that ran it), with its row as the system's and the end of its sessions. Commits. Returns the reason it
    was closed with, or None when there was nothing to close."""
    now = now or datetime.now(timezone.utc)
    row, value = _held(db)
    if not is_open(value) or (boot and value.get("boot") == boot):
        db.rollback()
        return None
    reason = _reason_for_left_open(value, now)
    _close(db, row, value, reason, now)
    db.commit()
    return reason


def close_if_stale(db, *, now: datetime = None, stale_after: float = STALE_SECONDS) -> Optional[str]:
    """For the session cleanup: close an open record whose heartbeat stopped more than ``stale_after`` seconds ago (its
    process was killed or wedged), as close_left_open does. Commits. Returns the reason, or None."""
    now = now or datetime.now(timezone.utc)
    row, value = _held(db)
    if not is_open(value):
        db.rollback()
        return None
    beat_at = _at(value.get("beat")) or _at(value.get("opened_at"))
    if beat_at is not None and (now - beat_at).total_seconds() <= stale_after:
        db.rollback()
        return None
    reason = _reason_for_left_open(value, now)
    _close(db, row, value, reason, now)
    db.commit()
    return reason


# --- what the process does at its start and end -----------------------------------------------------------------

def start_problem(settings) -> Optional[str]:
    """Why this process must not serve the administration on demand with ``settings``, or None."""
    from app.core import admin_access, surfaces
    if str(getattr(settings, "admin_surface", "")).strip().lower() != surfaces.ON_DEMAND:
        return "ADMIN_SURFACE is not on_demand: the web address serves the administration, so nothing runs on demand"
    if not admin_access._entries(getattr(settings, "admin_allowed_networks", "")):
        return EMPTY_NETWORKS
    return None


EMPTY_NETWORKS = ("Set ADMIN_ALLOWED_NETWORKS before the administration is run on demand (for the host, through "
                  "Docker's relay: gateway): it listens on the container's network address, so it must never answer "
                  "every peer. Nothing was started.")


def open_now(run: Run, *, port: int) -> int:
    from app.core.database import get_db_context
    with get_db_context() as db:
        return open_run(db, run, port=port)


class StoppedBeforeServing(RuntimeError):
    """The launcher asked the process to stop before it served: nothing was opened, and it never binds its port."""


def open_unless_stopped(run: Run, *, port: int) -> int:
    """open_now, unless a stop was said already (the operator stopped a run that was still starting): then nothing is
    opened, no row is written, no session ends, and StoppedBeforeServing ends the start before the port is bound."""
    if stop_asked():
        raise StoppedBeforeServing("the administration was stopped before it served: nothing was opened")
    return open_now(run, port=port)


async def beat_forever(run: Run, *, beat=None, seconds: float = BEAT_SECONDS, say=None) -> None:
    """The heartbeat while the process serves, every ``seconds``. A beat that finds the record no longer open for this
    run (a backstop closed it, or another run's was opened) stops the process at once (record_closed): a run never
    serves after its record is closed. A beat that fails (the database out of reach) is no closed record: the process
    goes on and the next beat tries again."""
    import asyncio
    beat = beat or beat_now
    say = say or (lambda line: print(line, flush=True))
    while True:
        await asyncio.sleep(seconds)
        try:
            still_open = await asyncio.to_thread(beat, run)
        except Exception as e:  # noqa: BLE001 -- the next beat tries again
            say(f"⚠ The administration's heartbeat was not written ({type(e).__name__})")
            continue
        if not still_open:
            record_closed()
            say("The administration's record was closed while it served: it stops now")
            return


def close_now(run: Run) -> bool:
    from app.core.database import get_db_context
    with get_db_context() as db:
        return close_run(db, run, stop_reason(run))


def beat_now(run: Run) -> bool:
    from app.core.database import get_db_context
    with get_db_context() as db:
        return beat(db, run)
