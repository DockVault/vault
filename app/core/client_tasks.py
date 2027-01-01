"""The catalog of client tasks: changes to stored data that only a person's own browser or desktop app can make.

Some changes to what the vault stores can be made only where the keys are: a new kind of key made at unlock, a wrap
added to a vault's members, an envelope moved to a newer format. Each such change is a *client task*, defined here
once, in code, like the email actions (app/core/email_actions.py) and the step-up actions
(app/core/second_factor_actions.py). Server-side changes at the start, with their markers, stay what they are; a
client task never moves key material, a passphrase or a plaintext to the server.

A task definition (:class:`ClientTask`):

- ``key`` and ``version``: a stable id (``"key.create"``, ``"envelope.v2-upgrade"``) and a whole number; a new
  version is a new task.
- ``trigger``: ``consent`` (the person's yes, "Do it now" or "Later"), ``admin`` (an administrator starts it for
  chosen people or vaults) or ``product`` (a release, a host setting or a vault's own choice starts it).
- ``mode`` and ``modes``: ``blocking`` (the person waits on one standard view until it ends) or ``background`` (the
  person keeps working); ``mode`` is the task's own, ``modes`` every mode an administrator may choose for it.
- ``scope``: ``user``, ``vault`` or ``user-in-vault``, the unit whose progress is kept.
- ``needs``: what must be there before it runs (:data:`NEEDS`, or ``capability:<name>``, or
  ``client-version:<x.y.z>``); while one is missing the task waits and says for what.
- ``access_before_done``: how an item not yet changed opens meanwhile: ``old-way`` (as before), ``wait`` (locked,
  with a plain message) or ``read-only``.
- ``steps``: the task's steps in order (:class:`TaskStep`), each repeatable without harm, each naming the routes its
  browser handler may call.
- ``deadline``: none, or a number of days after which a consent task turns blocking for that person, when the
  definition allows it (:class:`Deadline`).
- ``audit``: the audit actions it writes (app/core/audit_catalog.py): counts and ids, never key material.
- ``step_up``: the step-up a person needs to start or force it, or None (app/core/second_factor_actions.py).
- ``derive_done``: whether a unit is done, read by the server from the rows it stores, never from what a client
  reports: ``derive_done(db, user_id=..., vault_id=...)``.
- ``keeps_old_until_done``: where an item not yet changed opens ``old-way`` or ``read-only`` (:data:`KEEPS_OLD_FORM`),
  the server's own check that an item's old form is kept until its new one is stored, ``keeps_old_until_done(db,
  unit)``. The rule "data stays readable if a task fails half way" is the server's, per task: each of the task's
  routes that drops an old form asks :func:`refuse_unless_old_form_kept` first, and a definition without the check
  fails the contract, so no such task ships without it. A task whose items ``wait`` needs none.
- ``may_run``: of a ``vault`` task, who may run its unit, ``may_run(db, user, vault_id)``, within the vault's owner
  and managers (members with the manage permission); unset, all of them. A member who may only read, write or
  delete never runs a vault's unit: it is shared, and its turn and its cursor are the next runner's.
- ``says``, ``why`` and ``meanwhile``: what the person reads on the standard view, each one plain line: what
  DockVault is doing, why, and what works meanwhile. The app says something general for one left empty.
- ``tells_admins``: the same change in one line for the administrators' page (app/core/client_task_admin.py), which is
  about other people: "you" in the three above is the person whose data it is.

**Whose vault it is.** A unit in a vault is its owner's and its direct members' (``vault_members``): access through a
group (``vault_group_access``) does not make a person a member of the vault for client tasks, whatever the group's
permission or the person's role in it. Their unit in a vault they reach only through a group is not listed, not run,
and not started for them by an administrator (:func:`_my_vault_ids`). An administrator starts a person's unit only
where they may change that person's account (app/core/account_authority.py).

Progress is kept per unit in ``client_task_progress`` (app/core/models.py, ClientTaskProgress): display and resume
data only. A client's report of "done" never decides access; ``derive_done`` does.

**Progress, leases and "done"** (the routes are app/api/client_tasks_router.py). A unit's row is made by whoever
starts the task (:func:`start_unit`). The person's app lists its units (:func:`mine`), takes the unit's lease
(:func:`take_lease`) and reports (:func:`report`):

- The lease is the unit's, not the person's: for a vault the apps of those who may run it share one. Taking it is
  one statement, a compare-and-swap on the row: it is taken only when nobody holds it, the lease held has run out,
  or the caller
  renews its own. The server makes the lease's id; it is a bearer of the turn, so no answer but the taking one gives
  it out. A lease runs ``LEASE_SECONDS`` and is renewed by taking it again with its id.
- A step on a vault carries the vault's team generation (``vaults.team_key_version``, the team keypair's epoch) and
  its key epoch (``vaults.dek_version``, the data key's, which a member's removal moves), both checked in the same
  statement: an app that started on an older generation or epoch is refused even while it holds the lease, and a
  step that carries no key epoch is refused as an old one, never taken as a match.
- A report is written only while its lease holds, in the same statement. A report of "done" is checked with
  ``derive_done``: when the stored data says otherwise the report is set aside, the audit log records
  ``client_task_progress_mismatch`` with counts only, and the unit counts a failure (code
  :data:`MISMATCH_CODE`), so a handler that keeps reporting a "done" the data does not bear out never holds the
  person for ever. A ``derive_done`` that raises (a bug, a table it reads gone) is logged with the task's key and
  sets the report aside the same way, with the code :data:`DONE_CHECK_FAILED_CODE`: never an error that rolls the
  report back, and it counts toward the failures in a row.
- A failure counts on the row; a "running" or "waiting" report that moves the items forward, or a verified "done",
  sets the count back. The items done never go down: a smaller count is kept at the larger one.
  At ``MAX_FAILURES_IN_A_ROW`` a blocking task goes on in the background for that unit (``mode``), once, with
  ``client_task_dropped_to_background`` and one alert to the administrators, so it never stops the person working.
- A person who cannot meet a need here (they cannot unlock their key) says so, and their app reports "waiting" with
  the need's code (``needs.unlocked-key``, :func:`cannot_meet_codes`): a blocking task goes on in the background for
  that unit, with ``client_task_dropped_to_background`` (its ``reason`` the code) and no alert, and the
  administrators' page lists the unit as one that cannot run there. It runs, in the background, once the need is met.

**The contract.** Every task here has a browser handler of the same key and version, which declares the routes of
the task's steps, no more and no fewer: the browser's runner lets a handler call only those. The browser's handlers
are listed in static/js/client_tasks.js between two marker lines, one entry per line in a fixed form, which
:func:`parse_browser_routes` reads: anything else between the markers is refused, so a handler commented out or
written another way is not counted. The start refuses to run while :func:`contract_problems` finds anything.

The catalog's first task encrypts the notes a person had before they chose it (app/core/note_takeover.py).
"""
from __future__ import annotations

import json
import logging
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

from app.core import note_takeover
from app.core.paths import PROJECT_ROOT

_log = logging.getLogger(__name__)

CONSENT = "consent"
ADMIN = "admin"
PRODUCT = "product"
TRIGGERS = (CONSENT, ADMIN, PRODUCT)

BLOCKING = "blocking"
BACKGROUND = "background"
MODES = (BLOCKING, BACKGROUND)

SCOPE_USER = "user"
SCOPE_VAULT = "vault"
SCOPE_USER_IN_VAULT = "user-in-vault"
SCOPES = (SCOPE_USER, SCOPE_VAULT, SCOPE_USER_IN_VAULT)

OLD_WAY = "old-way"
WAIT = "wait"
READ_ONLY = "read-only"
ACCESS_BEFORE_DONE = (OLD_WAY, WAIT, READ_ONLY)
# Where an item not yet changed still opens, so its old form must stay until its new one is stored (keeps_old_until_done).
KEEPS_OLD_FORM = (OLD_WAY, READ_ONLY)

# What a task may wait for by name. Two more forms take a value: "capability:<name>", a capability the client
# says it has, and "client-version:<x.y.z>", the least version of the app.
UNLOCKED_KEY = "unlocked-key"
ONLINE = "online"
NEEDS = (UNLOCKED_KEY, ONLINE)
_CAPABILITY = re.compile(r"^capability:[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")
_CLIENT_VERSION = re.compile(r"^client-version:\d+\.\d+\.\d+$")

# A unit's progress, as client_task_progress.state holds it.
STATES = ("pending", "waiting", "running", "done", "failed", "skipped", "cancelled")

KEY = re.compile(r"^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$")
MAX_KEY_LENGTH = 64
_STEP_NAME = re.compile(r"^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*$")
_ROUTE = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE) /[A-Za-z0-9_./{}-]*$")
# The longest line of what the person reads of a task (says, why, meanwhile), and of what administrators read.
MAX_TEXT_LENGTH = 200


@dataclass(frozen=True)
class TaskStep:
    """One step of a task: its name, and the routes ("METHOD /path") its browser handler may call in it. Each write
    it makes is a compare-and-swap on the server, so a step repeated or cut short does no harm."""
    name: str
    routes: Tuple[str, ...]


@dataclass(frozen=True)
class Deadline:
    """After ``days`` from the task's start for a person, a consent task turns blocking for them when
    ``then_blocking`` is set (which needs ``blocking`` among the task's modes)."""
    days: int
    then_blocking: bool = False


@dataclass(frozen=True)
class ClientTask:
    key: str
    version: int
    trigger: str
    mode: str
    scope: str
    needs: Tuple[str, ...]
    access_before_done: str
    steps: Tuple[TaskStep, ...]
    audit: Tuple[str, ...]
    derive_done: Callable
    step_up: Optional[str] = None
    deadline: Optional[Deadline] = None
    modes: Tuple[str, ...] = field(default=())
    says: str = ""
    why: str = ""
    meanwhile: str = ""
    tells_admins: str = ""
    may_run: Optional[Callable] = None
    keeps_old_until_done: Optional[Callable] = None

    @property
    def ident(self) -> Tuple[str, int]:
        return (self.key, self.version)

    def allowed_modes(self) -> Tuple[str, ...]:
        """The task's own mode first, then any other an administrator may choose."""
        return (self.mode,) + tuple(m for m in self.modes if m != self.mode)


NOTES_ENCRYPT = ClientTask(
    key=note_takeover.KEY, version=note_takeover.VERSION, trigger=PRODUCT, mode=BACKGROUND, scope=SCOPE_USER,
    needs=(UNLOCKED_KEY, ONLINE), access_before_done=OLD_WAY,
    steps=(TaskStep("read", ("GET /notes",)),
           TaskStep("keep-beside", ("PUT /notes/{note_id}/beside", "GET /notes/{note_id}/beside")),
           TaskStep("confirm", ("POST /notes/{note_id}/beside/confirm",))),
    audit=("note_encrypted",), derive_done=note_takeover.is_done, keeps_old_until_done=note_takeover.keeps_old,
    says="Your notes are being changed so that only you can read them.",
    why="You chose to keep your notes for yourself.",
    meanwhile="You can read and change your notes as before.",
    tells_admins="Notes are changed so that only the person they belong to can read them.")

# The tasks the server hands to clients.
CATALOG: Tuple[ClientTask, ...] = (NOTES_ENCRYPT,)


# --------------------------------------------------------------------------------------------------------- the browser

BROWSER_HANDLERS_FILE = PROJECT_ROOT / "static" / "js" / "client_tasks.js"
BEGIN_MARKER = "// @@ begin client task handlers"
END_MARKER = "// @@ end client task handlers"
# One handler per line: { key: 'a.task', version: 1, routes: ['PUT /a/{id}', 'GET /b'], run: someFunction },
_QUOTED_ROUTE = r"'(?:GET|POST|PUT|PATCH|DELETE) /[A-Za-z0-9_./{}-]*'"
_ENTRY = re.compile(r"^\s*\{ key: '([a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)', version: ([1-9][0-9]*), "
                    r"routes: \[(" + _QUOTED_ROUTE + r"(?:, " + _QUOTED_ROUTE + r")*)\], "
                    r"run: [A-Za-z_$][A-Za-z0-9_$]* \},\s*$")


class ClientTaskContractError(ValueError):
    """The browser's list of handlers cannot be read as it must be written."""


def parse_browser_handlers(text: str) -> FrozenSet[Tuple[str, int]]:
    """The (key, version) of every handler listed between the marker lines of ``text``. Refuses markers missing,
    doubled or out of order, a line between them that is not one entry in the fixed form (a comment, an entry
    split over lines, one written another way), and a key and version listed twice."""
    return frozenset(parse_browser_routes(text))


def parse_browser_routes(text: str) -> Dict[Tuple[str, int], FrozenSet[str]]:
    """The routes each handler listed between the marker lines of ``text`` declares, by (key, version); refuses
    what :func:`parse_browser_handlers` refuses."""
    lines = text.splitlines()
    begins = [i for i, line in enumerate(lines) if line.strip() == BEGIN_MARKER]
    ends = [i for i, line in enumerate(lines) if line.strip() == END_MARKER]
    if len(begins) != 1 or len(ends) != 1:
        raise ClientTaskContractError("the handler list's marker lines are not there exactly once each")
    if ends[0] < begins[0]:
        raise ClientTaskContractError("the handler list's end marker comes before its begin marker")
    found: Dict[Tuple[str, int], FrozenSet[str]] = {}
    for number, line in enumerate(lines[begins[0] + 1:ends[0]], start=begins[0] + 2):
        if not line.strip():
            continue
        match = _ENTRY.match(line)
        if not match:
            raise ClientTaskContractError(
                f"line {number} of the handler list is not one handler entry: {line.strip()!r}")
        ident = (match.group(1), int(match.group(2)))
        if ident in found:
            raise ClientTaskContractError(f"the handler for {ident[0]} version {ident[1]} is listed twice")
        found[ident] = frozenset(route.strip("'") for route in match.group(3).split(", "))
    return found


def browser_handlers() -> FrozenSet[Tuple[str, int]]:
    """The handlers the shipped browser code lists."""
    return parse_browser_handlers(BROWSER_HANDLERS_FILE.read_text(encoding="utf-8"))


def browser_routes() -> Dict[Tuple[str, int], FrozenSet[str]]:
    """The routes each handler of the shipped browser code declares."""
    return parse_browser_routes(BROWSER_HANDLERS_FILE.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------------------------------------- the contract

def _need_known(need) -> bool:
    return isinstance(need, str) and (need in NEEDS or bool(_CAPABILITY.match(need) or _CLIENT_VERSION.match(need)))


def definition_problems(task: ClientTask) -> List[str]:
    """What is wrong with one definition, each said in a sentence; empty when nothing is."""
    from app.core import audit_catalog
    from app.core.second_factor_actions import is_step_up_action

    name = f"{task.key!r} version {task.version!r}"
    problems = []
    if not isinstance(task.key, str) or not KEY.match(task.key) or len(task.key) > MAX_KEY_LENGTH:
        problems.append(f"{name}: the key is not a lower-case dotted name of at most {MAX_KEY_LENGTH} characters")
    if isinstance(task.version, bool) or not isinstance(task.version, int) or task.version < 1:
        problems.append(f"{name}: the version is not a whole number from 1")
    if task.trigger not in TRIGGERS:
        problems.append(f"{name}: unknown trigger {task.trigger!r}")
    if task.mode not in MODES:
        problems.append(f"{name}: unknown mode {task.mode!r}")
    unknown_modes = [m for m in task.modes if m not in MODES]
    if unknown_modes:
        problems.append(f"{name}: unknown modes {unknown_modes!r}")
    if task.scope not in SCOPES:
        problems.append(f"{name}: unknown scope {task.scope!r}")
    unknown_needs = [n for n in task.needs if not _need_known(n)]
    if unknown_needs:
        problems.append(f"{name}: unknown needs {unknown_needs!r}")
    if task.access_before_done not in ACCESS_BEFORE_DONE:
        problems.append(f"{name}: unknown access before done {task.access_before_done!r}")
    if not task.steps:
        problems.append(f"{name}: no steps")
    step_names = [getattr(s, "name", None) for s in task.steps]
    for step in task.steps:
        if not isinstance(step, TaskStep) or not isinstance(step.name, str) or not _STEP_NAME.match(step.name):
            problems.append(f"{name}: a step is not a named TaskStep: {step!r}")
        elif not step.routes or not all(isinstance(r, str) and _ROUTE.match(r) for r in step.routes):
            problems.append(f"{name}: step {step.name!r} names no routes, or one not as 'METHOD /path'")
    if len(set(step_names)) != len(step_names):
        problems.append(f"{name}: two steps have the same name")
    if task.deadline is not None:
        days = getattr(task.deadline, "days", None)
        if not isinstance(task.deadline, Deadline) or isinstance(days, bool) or not isinstance(days, int) \
                or days < 1:
            problems.append(f"{name}: the deadline is not a number of days from 1")
        elif task.deadline.then_blocking and BLOCKING not in task.allowed_modes():
            problems.append(f"{name}: the deadline turns it blocking, which its modes do not allow")
    uncatalogued = [a for a in task.audit if audit_catalog.lookup(a) is None]
    if uncatalogued:
        problems.append(f"{name}: audit actions not in the audit catalog: {uncatalogued!r}")
    if task.step_up is not None and not is_step_up_action(task.step_up):
        problems.append(f"{name}: unknown step-up {task.step_up!r}")
    if task.trigger == ADMIN and task.step_up is None:
        problems.append(f"{name}: an administrator starts it, so it needs a step-up")
    if not callable(task.derive_done):
        problems.append(f"{name}: derive_done is not callable")
    if task.access_before_done in KEEPS_OLD_FORM and not callable(task.keeps_old_until_done):
        problems.append(f"{name}: its items open {task.access_before_done.replace('-', ' ')} before it is done, so it "
                        "names keeps_old_until_done, the server's check that an item's old form is kept until its "
                        "new one is stored")
    for field_name in ("says", "why", "meanwhile", "tells_admins"):
        value = getattr(task, field_name)
        if not isinstance(value, str) or len(value) > MAX_TEXT_LENGTH or value != " ".join(value.split()):
            problems.append(f"{name}: {field_name} is not one line of at most {MAX_TEXT_LENGTH} characters")
    return problems


def step_routes(task: ClientTask) -> FrozenSet[str]:
    """Every route the task's steps name: what its browser handler must declare."""
    return frozenset(route for step in task.steps for route in step.routes)


def contract_problems(tasks: Optional[Iterable[ClientTask]] = None,
                      handlers: Optional[FrozenSet[Tuple[str, int]]] = None,
                      routes: Optional[Dict[Tuple[str, int], FrozenSet[str]]] = None) -> List[str]:
    """What breaks the rules that every task is well defined, listed once, and has a browser handler of the same
    key and version that declares the routes of its steps, no more and no fewer. ``tasks`` defaults to the catalog;
    ``handlers`` and ``routes`` to the shipped browser list, read only when there is a task to check it against
    (given ``handlers`` alone, the routes are not compared)."""
    tasks = tuple(CATALOG if tasks is None else tasks)
    problems: List[str] = []
    seen = set()
    for task in tasks:
        problems.extend(definition_problems(task))
        if task.ident in seen:
            problems.append(f"{task.key!r} version {task.version!r} is in the catalog twice")
        seen.add(task.ident)
    if not tasks:
        return problems
    if handlers is None and routes is None:
        try:
            routes = browser_routes()
        except (OSError, ClientTaskContractError) as exc:
            return problems + [f"the browser's handler list cannot be read: {exc}"]
    if handlers is None:
        handlers = frozenset(routes)
    missing = sorted(t.ident for t in tasks if t.ident not in handlers)
    if missing:
        problems.append("tasks with no browser handler of the same key and version: "
                        + ", ".join(f"{k} version {v}" for k, v in missing))
    for task in tasks:
        if routes is None or task.ident not in routes:
            continue
        declared, needed = routes[task.ident], step_routes(task)
        if declared != needed:
            problems.append(f"the browser handler of {task.key} version {task.version} declares routes that are not "
                            f"its steps': {sorted(declared - needed)} more, {sorted(needed - declared)} missing")
    return problems


# ------------------------------------------------------------------------------------ progress, leases and "done"

LEASE_SECONDS = 120
MAX_FAILURES_IN_A_ROW = 3
# The code an app reports with "waiting" when its person cannot meet a need here, and the needs a person may say
# that of (the others never hold anyone).
NEEDS_CODE_PREFIX = "needs."
UNMEETABLE_BY_PERSON = (UNLOCKED_KEY,)
# The failure's code when an app reports "done" and the stored data does not bear it out.
MISMATCH_CODE = "done.not-borne-out"
# The code of a "done" set aside because the task's own done check failed (raised): a failure like a mismatch.
DONE_CHECK_FAILED_CODE = "done.check-failed"
# What an app may report. "skipped" and "cancelled" are the server's and an administrator's to set.
REPORTED_STATES = ("running", "waiting", "failed", "done")
FINISHED = ("done", "skipped", "cancelled")
# A finished unit stays in the person's list for a day, then goes.
SHOWN_FINISHED_FOR = timedelta(days=1)
MAX_CURSOR_BYTES = 4096
_LEASE_ID = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_ERROR_CODE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_CLIENT_VERSION_TEXT = re.compile(r"^[0-9A-Za-z.+-]{1,32}$")


class Refused(Exception):
    """A request the server will not carry out: ``status`` for the answer, ``code`` a word the app reads, and
    ``extra`` what it may show (when a held lease runs out, the vault's current generation)."""

    def __init__(self, status: int, code: str, detail: str, **extra):
        super().__init__(detail)
        self.status, self.code, self.detail, self.extra = status, code, detail, extra


def _models():
    from app.core import models
    return models


def _now(now=None) -> datetime:
    return now or datetime.utcnow()


def _iso(value) -> Optional[str]:
    return value.isoformat() + "Z" if value is not None else None


def task_for(key: str, version: int) -> Optional[ClientTask]:
    """The catalog's task of that key and version, or None."""
    return next((t for t in CATALOG if t.key == key and t.version == version), None)


def is_vault_unit(row) -> bool:
    return row.user_id is None and row.vault_id is not None


def effective_mode(task: ClientTask, row) -> str:
    return row.mode or task.mode


def start_unit(db, task: ClientTask, *, user_id=None, vault_id=None, actor_id=None, now=None):
    """The unit's row, made pending when there is none: what starts a task for a person, a person in a vault or a
    vault. Idempotent: an existing row is returned as it is."""
    m = _models()
    want = {SCOPE_USER: (True, False), SCOPE_USER_IN_VAULT: (True, True), SCOPE_VAULT: (False, True)}[task.scope]
    if want != (user_id is not None, vault_id is not None):
        raise ValueError(f"a {task.scope} unit is not given by user {user_id!r} and vault {vault_id!r}")
    P = m.ClientTaskProgress
    q = db.query(P).filter(P.task_key == task.key, P.task_version == task.version)
    q = q.filter(P.user_id == user_id) if user_id is not None else q.filter(P.user_id.is_(None))
    q = q.filter(P.vault_id == vault_id) if vault_id is not None else q.filter(P.vault_id.is_(None))
    row = q.first()
    if row is None:
        when = _now(now)
        row = P(task_key=task.key, task_version=task.version, user_id=user_id, vault_id=vault_id, state="pending",
                trigger_actor_id=actor_id, created_at=when, updated_at=when)
        db.add(row)
        db.flush()
    return row


def refuse_unless_old_form_kept(db, task: ClientTask, unit) -> None:
    """What a task's own step route asks before it drops an item's old form, where the task's items open before it
    is done (KEEPS_OLD_FORM): the task's ``keeps_old_until_done(db, unit)``. Anything but True (False, another
    answer, a check that raises) refuses (409 ``old_form_needed``) with nothing changed, so a handler that misbehaves
    cannot leave an item readable in neither form. A task whose items wait meanwhile is not asked."""
    if task.access_before_done not in KEEPS_OLD_FORM:
        return
    try:
        kept = task.keeps_old_until_done(db, unit) is True
    except Exception:  # noqa: BLE001 -- a check that cannot answer never lets an old form go
        _log.exception("The old-form check of %s version %s failed: the step is refused", task.key, task.version)
        kept = False
    if not kept:
        raise Refused(409, "old_form_needed", "This step would drop data its newer form does not hold yet: nothing "
                                              "was changed.")


def _my_vault_ids(user_id, *, managed=False):
    """The active vaults a person owns or is a member of, as a statement; with ``managed``, only those they own or
    manage (a member with the manage permission)."""
    from sqlalchemy import select, union
    m = _models()
    members = m.vault_members.c
    member = [members.user_id == user_id, m.Vault.is_active.is_(True)]
    if managed:
        member.append(members.manage_permission.is_(True))
    return union(select(m.Vault.id).where(m.Vault.owner_id == user_id, m.Vault.is_active.is_(True)),
                 select(members.vault_id).join(m.Vault, m.Vault.id == members.vault_id).where(*member))


def _may_run_vault_unit(db, user, task: Optional[ClientTask], vault_id) -> bool:
    """Of a vault's unit: the task's own rule, when it has one, within the owner and managers."""
    if task is None or task.may_run is None:
        return True
    try:
        return task.may_run(db, user, vault_id) is True
    except Exception:
        return False


def runnable_by(db, user, row) -> bool:
    """Whether ``user``'s app may run this unit: their own, and of a unit in a vault only while the vault is theirs
    (they own it or are a member of it); of a vault's unit, only while they own or manage it, and the task's own rule
    allows it. Nobody runs a task on another person's behalf."""
    if row.user_id is not None and row.user_id != user.id:
        return False
    if row.vault_id is None:
        return row.user_id is not None
    m = _models()
    vaults = _my_vault_ids(user.id, managed=row.user_id is None)
    found = db.query(m.Vault.id).filter(m.Vault.id == row.vault_id, m.Vault.id.in_(vaults)).first()
    if found is None:
        return False
    return row.user_id is not None or _may_run_vault_unit(db, user, task_for(row.task_key, row.task_version),
                                                          row.vault_id)


def _current_fence(db, vault_id) -> Optional[Tuple[int, int]]:
    """The vault's (team generation, data-key epoch): ``vaults.team_key_version`` and ``vaults.dek_version``."""
    m = _models()
    found = db.query(m.Vault.team_key_version, m.Vault.dek_version).filter(m.Vault.id == vault_id).first()
    return ((found[0] or 1), (found[1] or 1)) if found is not None else None


def describe(task: ClientTask, row, *, generation=None, key_epoch=None, now=None) -> dict:
    """What the person's app reads of one unit. Never the lease's id."""
    when = _now(now)
    return {
        "id": str(row.id), "key": task.key, "version": task.version, "trigger": task.trigger, "scope": task.scope,
        "mode": effective_mode(task, row), "needs": list(task.needs), "access_before_done": task.access_before_done,
        "steps": [{"name": s.name, "routes": list(s.routes)} for s in task.steps],
        "text": {"says": task.says, "why": task.why, "meanwhile": task.meanwhile},
        "deadline": ({"days": task.deadline.days, "then_blocking": task.deadline.then_blocking}
                     if task.deadline else None),
        "vault_id": str(row.vault_id) if row.vault_id else None,
        "generation": generation,
        "key_epoch": key_epoch,
        "state": row.state, "cursor": row.cursor, "items_done": row.items_done, "items_total": row.items_total,
        "attempts": row.attempts, "last_error_code": row.last_error_code,
        "leased": bool(row.lease_holder and row.lease_until and row.lease_until > when),
        "lease_until": _iso(row.lease_until) if row.lease_holder else None,
        "consented_at": _iso(row.consented_at), "completed_at": _iso(row.completed_at),
        "updated_at": _iso(row.updated_at),
    }


def mine(db, user, *, now=None) -> List[dict]:
    """The units ``user``'s app may run, of the tasks this server knows: their own (of a unit in a vault, while the
    vault is theirs), and those of the vaults they own or manage that the task lets them run. A finished unit is
    listed for a day after it finished."""
    from sqlalchemy import and_, or_
    m = _models()
    P = m.ClientTaskProgress
    when = _now(now)
    rows = (db.query(P).filter(or_(
                and_(P.user_id == user.id, or_(P.vault_id.is_(None), P.vault_id.in_(_my_vault_ids(user.id)))),
                and_(P.user_id.is_(None), P.vault_id.in_(_my_vault_ids(user.id, managed=True)))))
            .order_by(P.created_at, P.id).all())
    out = []
    for row in rows:
        task = task_for(row.task_key, row.task_version)
        if task is None:
            continue
        if is_vault_unit(row) and not _may_run_vault_unit(db, user, task, row.vault_id):
            continue
        if row.state in FINISHED and (row.completed_at or row.updated_at or when) < when - SHOWN_FINISHED_FOR:
            continue
        generation, key_epoch = _current_fence(db, row.vault_id) if is_vault_unit(row) else (None, None)
        out.append(describe(task, row, generation=generation, key_epoch=key_epoch, now=when))
    return out


def _task_of(row) -> ClientTask:
    task = task_for(row.task_key, row.task_version)
    if task is None:
        raise Refused(409, "unknown_task", "This server no longer runs that task.")
    return task


def _whole_from_one(value) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value >= 1


def _fence_of(db, row, generation, key_epoch):
    """The (team generation, key epoch) a vault unit's step must carry, checked for its form; None for any other unit.
    A step with no key epoch (or one not a whole number from 1) is refused as one on an old epoch, with the vault's
    current values: it never matches."""
    if not is_vault_unit(row):
        return None
    if not _whole_from_one(generation):
        raise Refused(400, "generation_required", "A step on a vault carries the vault's team generation.")
    if not _whole_from_one(key_epoch):
        current = _current_fence(db, row.vault_id) or (None, None)
        raise Refused(409, "generation_old", "The vault's keys changed since this step began: start again from the "
                                             "list.", generation=current[0], key_epoch=current[1])
    return generation, key_epoch


def _conditions(row, fence, now, *, lease=None, renewing=None):
    """The compare-and-swap's conditions: the row, not finished, the lease (held by ``lease`` and running; still the
    one ``renewing`` names, run out or not, as nobody took it meanwhile; or else free), and for a vault the team
    generation and the key epoch the step carries (``fence``), all in the one statement."""
    from sqlalchemy import and_, or_, select
    m = _models()
    P = m.ClientTaskProgress
    conds = [P.id == row.id, P.state.notin_(FINISHED)]
    if lease is not None:
        conds.append(and_(P.lease_holder == lease, P.lease_until > now))
    elif renewing is not None:
        conds.append(P.lease_holder == renewing)
    else:
        conds.append(or_(P.lease_holder.is_(None), P.lease_until.is_(None), P.lease_until <= now))
    if fence is not None:
        team = select(m.Vault.team_key_version).where(m.Vault.id == P.vault_id).scalar_subquery()
        epoch = select(m.Vault.dek_version).where(m.Vault.id == P.vault_id).scalar_subquery()
        conds.extend([team == fence[0], epoch == fence[1]])
    return conds


def _why_not(db, row, fence, now, lost: bool):
    """Why a compare-and-swap changed nothing, read from the row as it now stands."""
    db.expire(row)
    db.refresh(row)
    if row.state in FINISHED:
        return Refused(409, "finished", "This task is finished for you.", state=row.state)
    if fence is not None:
        current = _current_fence(db, row.vault_id) or (0, 0)
        if current != tuple(fence):
            # Newer than the vault's on either axis is one this server never gave; otherwise the step is behind.
            ahead = fence[0] > current[0] or fence[1] > current[1]
            return Refused(409, "generation_unknown" if ahead else "generation_old",
                           "The vault's keys changed since this step began: start again from the list.",
                           generation=current[0] or None, key_epoch=current[1] or None)
    if lost:
        return Refused(409, "lease_lost", "This app no longer holds the task's turn: take it again.")
    return Refused(409, "lease_held", "Another app is running this task.", lease_until=_iso(row.lease_until))


def take_lease(db, row, *, lease: Optional[str] = None, generation=None, key_epoch=None, now=None):
    """Take the unit's lease, or renew ``lease``: (the lease's id, until when). Refused when another app holds it, when
    ``lease`` is not the one the unit holds (an id the server did not give it, or one another app's taking replaced),
    when the unit is finished, and for a vault when the step's generation or key epoch is not the vault's."""
    from sqlalchemy import update
    m = _models()
    _task_of(row)
    fence = _fence_of(db, row, generation, key_epoch)
    if lease is not None and not (isinstance(lease, str) and _LEASE_ID.match(lease)):
        raise Refused(400, "lease_invalid", "That is not a lease this server gave.")
    when = _now(now)
    until = when + timedelta(seconds=LEASE_SECONDS)
    new = lease or secrets.token_urlsafe(24)
    done = db.execute(update(m.ClientTaskProgress)
                      .where(*_conditions(row, fence, when, renewing=lease))
                      .values(lease_holder=new, lease_until=until, updated_at=when)
                      .execution_options(synchronize_session=False))
    if done.rowcount != 1:
        raise _why_not(db, row, fence, when, lost=lease is not None)
    db.expire(row)
    return new, until


def _audit(db, user, action: str, row, task: ClientTask, status: str = "success", **counts) -> None:
    from app.services.audit_logger import AuditLogger
    details = {"key": task.key, "version": task.version,
               "vault_id": str(row.vault_id) if row.vault_id else None, **counts}
    db.add(AuditLogger(db).build_row(action=action, status=status, user=user, resource_type="client_task",
                                     resource_id=str(row.id), details=details))


def cannot_meet_codes(task: ClientTask) -> Tuple[str, ...]:
    """The codes a "waiting" report may carry for ``task``: its needs a person may be unable to meet here."""
    return tuple(NEEDS_CODE_PREFIX + need for need in task.needs if need in UNMEETABLE_BY_PERSON)


def _whole(value, name, *, allow_none=True):
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 2 ** 31 - 1:
        raise Refused(400, "invalid", f"{name} is not a whole number from 0.")
    return value


def report(db, user, row, *, lease: str, state: str, cursor=None, items_done=None, items_total=None,
           error_code=None, client_version=None, generation=None, key_epoch=None, now=None) -> dict:
    """Write what ``user``'s app reports of the unit while its lease holds. Answers the unit as it now stands, with
    ``mismatch`` when a "done" was set aside and ``dropped_to_background`` when a blocking task went on in the
    background (the caller raises the administrators' alert once the change is committed)."""
    from sqlalchemy import case, update
    m = _models()
    P = m.ClientTaskProgress
    task = _task_of(row)
    if state not in REPORTED_STATES:
        raise Refused(400, "invalid", f"An app reports one of {', '.join(REPORTED_STATES)}.")
    fence = _fence_of(db, row, generation, key_epoch)
    if not (isinstance(lease, str) and _LEASE_ID.match(lease)):
        raise Refused(409, "lease_lost", "This app no longer holds the task's turn: take it again.")
    items_done = _whole(items_done, "items_done")
    items_total = _whole(items_total, "items_total")
    if cursor is not None and len(json.dumps(cursor, separators=(",", ":"))) > MAX_CURSOR_BYTES:
        raise Refused(400, "invalid", f"The position is longer than {MAX_CURSOR_BYTES} bytes.")
    if state == "failed" and not (isinstance(error_code, str) and _ERROR_CODE.match(error_code)):
        raise Refused(400, "invalid", "A failure carries a code: lower-case letters, digits, '.', '_' and '-'.")
    cannot_meet = state == "waiting" and error_code is not None
    if cannot_meet and error_code not in cannot_meet_codes(task):
        raise Refused(400, "invalid", "A wait carries only the code of a need of the task its person cannot meet.")
    if client_version is not None and not (isinstance(client_version, str)
                                           and _CLIENT_VERSION_TEXT.match(client_version)):
        raise Refused(400, "invalid", "The app's version is not a version.")
    when = _now(now)
    values = {"updated_at": when}
    if cursor is not None:
        values["cursor"] = cursor
    if items_done is not None:
        # The items done never go down, and only a report of work under way that moves them forward is a success
        # that sets the failures in a row back: a "done" is a success only once the stored data bears it out.
        values["items_done"] = case((P.items_done < items_done, items_done), else_=P.items_done)
        if state in ("running", "waiting"):
            values["attempts"] = case((P.items_done < items_done, 0), else_=P.attempts)
    if items_total is not None:
        values["items_total"] = items_total
    if client_version is not None:
        values["client_version"] = client_version
    if state == "failed":
        values.update(state="failed", attempts=P.attempts + 1, last_error_code=error_code, lease_holder=None,
                      lease_until=None)
    elif state in ("running", "waiting"):
        values["state"] = state
        if cannot_meet:
            values.update(last_error_code=error_code, lease_holder=None, lease_until=None)
    done = db.execute(update(P).where(*_conditions(row, fence, when, lease=lease)).values(**values)
                      .execution_options(synchronize_session=False))
    if done.rowcount != 1:
        raise _why_not(db, row, fence, when, lost=True)
    db.expire(row)
    db.refresh(row)
    answer = {"mismatch": False, "dropped_to_background": False, "cannot_meet": cannot_meet}
    if state == "done":
        try:
            # In a savepoint: a check that fails in the database (an error, the statements' time limit) aborts only
            # what it ran there, not the report written above, which is then set aside and committed.
            with db.begin_nested():
                borne_out = bool(task.derive_done(db, user_id=row.user_id, vault_id=row.vault_id))
            set_aside = MISMATCH_CODE
        except Exception:  # noqa: BLE001 -- a check that cannot answer never counts a unit done, nor answers 500
            # As the administrators' overview does (client_task_admin.derived_state).
            _log.exception("The done check of %s version %s failed: the report of done is set aside", task.key,
                           task.version)
            borne_out, set_aside = False, DONE_CHECK_FAILED_CODE
        if borne_out:
            row.state, row.completed_at, row.attempts, row.last_error_code = "done", when, 0, None
            row.lease_holder = row.lease_until = None
            _audit(db, user, "client_task_completed", row, task, count=row.items_done, total=row.items_total)
        else:
            # The stored data says the unit is not done: the report is set aside and counts as a failure, so the
            # drop to the background after three in a row applies to it as to any other.
            row.state, row.last_error_code = "failed", set_aside
            row.attempts = (row.attempts or 0) + 1
            row.lease_holder = row.lease_until = None
            _audit(db, user, "client_task_progress_mismatch", row, task, status="failure", count=row.items_done,
                   total=row.items_total)
            answer["mismatch"] = True
    if (row.state == "failed" and (state == "failed" or answer["mismatch"])
            and row.attempts >= MAX_FAILURES_IN_A_ROW and effective_mode(task, row) == BLOCKING):
        row.mode = BACKGROUND
        _audit(db, user, "client_task_dropped_to_background", row, task, status="failure", attempts=row.attempts)
        answer["dropped_to_background"] = True
    elif cannot_meet and effective_mode(task, row) == BLOCKING:
        # Not a failure, and no alert: the administrators' page lists the unit as one that cannot run there.
        row.mode = BACKGROUND
        _audit(db, user, "client_task_dropped_to_background", row, task, status="failure", attempts=row.attempts,
               reason=error_code)
    row.updated_at = when
    db.flush()
    generation_now, epoch_now = _current_fence(db, row.vault_id) if is_vault_unit(row) else (None, None)
    answer["task"] = describe(task, row, generation=generation_now, key_epoch=epoch_now, now=when)
    return answer



def raise_failing_alert(db, user, row) -> None:
    """The one alert to the administrators when a blocking task moved to the background after failing: through the
    security monitor's own alerts (app/services/security_monitor.py), after the change is committed."""
    from app.services.security_monitor import SecurityAlertLevel, SecurityEventType, SecurityMonitor
    SecurityMonitor(db)._raise_alert(
        event_type=SecurityEventType.CLIENT_TASK_FAILING, severity=SecurityAlertLevel.WARNING,
        message=(f"An update in the browser ({row.task_key} version {row.task_version}) failed "
                 f"{MAX_FAILURES_IN_A_ROW} times in a row and now runs in the background."),
        username=user.username, user_id=user.id,
        details={"key": row.task_key, "version": row.task_version, "record_id": str(row.id),
                 "vault_id": str(row.vault_id) if row.vault_id else None, "attempts": row.attempts,
                 "reason": row.last_error_code})
