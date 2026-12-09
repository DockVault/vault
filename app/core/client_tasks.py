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

Progress is kept per unit in ``client_task_progress`` (app/core/models.py, ClientTaskProgress): display and resume
data only. A client's report of "done" never decides access; ``derive_done`` does.

**The contract.** Every task here has a browser handler of the same key and version. The browser's handlers are
listed in static/js/client_tasks.js between two marker lines, one entry per line in a fixed form, which
:func:`parse_browser_handlers` reads: anything else between the markers is refused, so a handler commented out or
written another way is not counted. The start refuses to run while :func:`contract_problems` finds anything.

The catalog is empty in this release: nothing yet changes stored data in the browser.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, FrozenSet, Iterable, List, Optional, Tuple

from app.core.paths import PROJECT_ROOT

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

    @property
    def ident(self) -> Tuple[str, int]:
        return (self.key, self.version)

    def allowed_modes(self) -> Tuple[str, ...]:
        """The task's own mode first, then any other an administrator may choose."""
        return (self.mode,) + tuple(m for m in self.modes if m != self.mode)


# The tasks the server hands to clients. Empty in this release.
CATALOG: Tuple[ClientTask, ...] = ()


# --------------------------------------------------------------------------------------------------------- the browser

BROWSER_HANDLERS_FILE = PROJECT_ROOT / "static" / "js" / "client_tasks.js"
BEGIN_MARKER = "// @@ begin client task handlers"
END_MARKER = "// @@ end client task handlers"
# One handler per line: { key: 'a.task', version: 1, run: someFunction },
_ENTRY = re.compile(r"^\s*\{ key: '([a-z][a-z0-9]*(?:[.-][a-z0-9]+)*)', version: ([1-9][0-9]*), "
                    r"run: [A-Za-z_$][A-Za-z0-9_$]* \},\s*$")


class ClientTaskContractError(ValueError):
    """The browser's list of handlers cannot be read as it must be written."""


def parse_browser_handlers(text: str) -> FrozenSet[Tuple[str, int]]:
    """The (key, version) of every handler listed between the marker lines of ``text``. Refuses markers missing,
    doubled or out of order, a line between them that is not one entry in the fixed form (a comment, an entry
    split over lines, one written another way), and a key and version listed twice."""
    lines = text.splitlines()
    begins = [i for i, line in enumerate(lines) if line.strip() == BEGIN_MARKER]
    ends = [i for i, line in enumerate(lines) if line.strip() == END_MARKER]
    if len(begins) != 1 or len(ends) != 1:
        raise ClientTaskContractError("the handler list's marker lines are not there exactly once each")
    if ends[0] < begins[0]:
        raise ClientTaskContractError("the handler list's end marker comes before its begin marker")
    found = set()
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
        found.add(ident)
    return frozenset(found)


def browser_handlers() -> FrozenSet[Tuple[str, int]]:
    """The handlers the shipped browser code lists."""
    return parse_browser_handlers(BROWSER_HANDLERS_FILE.read_text(encoding="utf-8"))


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
    return problems


def contract_problems(tasks: Optional[Iterable[ClientTask]] = None,
                      handlers: Optional[FrozenSet[Tuple[str, int]]] = None) -> List[str]:
    """What breaks the rules that every task is well defined, listed once, and has a browser handler of the same
    key and version. ``tasks`` defaults to the catalog; ``handlers`` to the shipped browser list, read only when
    there is a task to check it against."""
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
    if handlers is None:
        try:
            handlers = browser_handlers()
        except (OSError, ClientTaskContractError) as exc:
            return problems + [f"the browser's handler list cannot be read: {exc}"]
    missing = sorted(t.ident for t in tasks if t.ident not in handlers)
    if missing:
        problems.append("tasks with no browser handler of the same key and version: "
                        + ", ".join(f"{k} version {v}" for k, v in missing))
    return problems
