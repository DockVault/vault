"""A client task end to end, with a task of the tests' own: the vault's real routes (the whole app, driven through
ASGI as a browser's requests are), the browser's real runner (static/js/client_tasks.js, in Node) and what the
views make of it (static/js/client_task_views.js).

The task is put in the catalog by a fixture, never by a setting or a flag, and its ``derive_done`` is the test's:
the test says whether the stored data bears a "done" out. Its handler moves four items of a store the scenario
keeps, each written, read back (through a real route) and reported. Each Node process is one sign-in: the runner
asks for the person's list and runs it, every request answered by the app through the bridge of
tests/js/client_tasks.js.

* the lease, the progress and the resume: a sign-in that ends half way leaves the cursor; the next sign-in is refused
  the turn while the first lease holds, and once it ran out resumes from the cursor;
* a "done" the stored data does not bear out is set aside, and the task stays blocking until it is done;
* three failures in a row move a blocking task to the background, with one alert, and the app goes on;
* a need this app cannot meet never holds the person, and takes no lease;
* a task this app has no handler for needs an update of the app, and is never reported;
* the negative control: a task that succeeds holds the person at every step until it is done.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi import Depends

from _async_run import run_coroutine
from test_client_tasks_api import Stored, _alerts, _audit, _row, _start, clock  # noqa: F401 (clock is a fixture)
from test_host_accounts import _person, world  # noqa: F401 (world is a fixture)
from app.api import api_server as api
from app.api import user_management_api
from app.core import client_tasks as ct
from app.core import models as m
from app.core.database import get_db

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
HARNESS = Path(__file__).parent / "js" / "client_tasks.js"
ROUTES = ["GET /client-tasks/mine"]

# The handler of the tests' tasks, and the runner the scenarios use. `global.store` is the "stored data" the
# handler changes; `global.signedOut` ends the sign-in from the next step on.
SCENARIO = """
global.store = global.store || { items: ['old', 'old', 'old', 'old'], starts: [], writes: [] };
global.signedOut = false;
async function moveDummy(ctx) {
    const from = ctx.cursor && Number.isInteger(ctx.cursor.at) ? ctx.cursor.at : 0;
    store.starts.push(from);
    for (let n = from; n < 4; n++) {
        await ctx.item({
            write: async () => { store.items[n] = 'new'; store.writes.push(n); },
            readBack: async () => (await ctx.call('GET', '/client-tasks/mine')).status === 200
                && store.items[n] === 'new',
            cursor: { at: n + 1 }, itemsDone: n + 1, itemsTotal: 4,
        });
        if (global.stopAfter === n) global.signedOut = true;
    }
}
async function failDummy(ctx) {
    ctx.fail('dummy.broken');
}
const handlers = [
    { key: 'test.dummy', version: 1, routes: %(routes)s, run: moveDummy },
    { key: 'test.dummy-two', version: 1, routes: %(routes)s, run: moveDummy },
    { key: 'test.dummy-fails', version: 1, routes: %(routes)s, run: failDummy },
    { key: 'test.dummy-cap', version: 1, routes: %(routes)s, run: moveDummy },
    { key: 'test.dummy-unlock', version: 1, routes: %(routes)s, run: moveDummy },
];
function make(ClientTasks, request, unlocked) {
    const runner = ClientTasks.createRunner({ handlers });
    const env = { request, unlocked: () => !!unlocked, live: () => !global.signedOut };
    return { runner, env };
}
function seen(ClientTaskViews, runner) {
    const state = runner.state();
    const p = ClientTaskViews.present(state);
    return {
        blocking: state.blocking,
        tasks: Array.from(state.tasks, (t) => ({ key: t.key, status: t.status, blocks: t.blocks, dropped: t.dropped,
            itemsDone: t.itemsDone, attempts: t.attempts, mode: t.mode, waitingFor: t.waitingFor })),
        view: p.view && p.view.kind,
        indicator: p.indicator,
    };
}
""" % {"routes": json.dumps(ROUTES)}


class Kept:
    """The dummy's server-side check that an item's old form is kept until its new one is stored: the test says."""

    def __init__(self):
        self.kept, self.calls = True, []

    def __call__(self, db, unit):
        self.calls.append(unit.id)
        if isinstance(self.kept, Exception):
            raise self.kept
        return self.kept


KEPT = Kept()


def _dummy(key, stored, mode=ct.BLOCKING, needs=(), kept=KEPT):
    return ct.ClientTask(key=key, version=1, trigger=ct.PRODUCT, mode=mode, scope=ct.SCOPE_USER, needs=needs,
                         access_before_done=ct.OLD_WAY, steps=(ct.TaskStep("move", tuple(ROUTES)),),
                         audit=("client_task_completed",), derive_done=stored, keeps_old_until_done=kept,
                         says="DockVault moves four test items to their newer form.")


def test_the_dummys_routes_drop_an_old_form_only_while_the_servers_check_says_it_is_kept(world, clock):
    """What a task's own step route asks before it drops an item's old form (refuse_unless_old_form_kept): the
    task's check, on the unit; anything but a yes (no, or a check that fails) refuses with nothing changed, so a
    handler that misbehaves cannot make the data unreadable. A task whose items wait is not asked."""
    kept = Kept()
    task = _dummy("test.dummy", Stored(), kept=kept)
    ada = _person(world, "ada")
    pid = _start(world, task, user_id=ada)
    with world.factory() as db:
        unit = db.get(m.ClientTaskProgress, pid)
        assert ct.refuse_unless_old_form_kept(db, task, unit) is None
        for answer in (False, None, "yes", RuntimeError("the check could not read its rows")):
            kept.kept = answer
            with pytest.raises(ct.Refused) as refused:
                ct.refuse_unless_old_form_kept(db, task, unit)
            assert (refused.value.status, refused.value.code) == (409, "old_form_needed"), answer
        assert kept.calls == [pid] * 5
        waits = ct.ClientTask(**{**task.__dict__, "access_before_done": ct.WAIT, "keeps_old_until_done": None})
        assert ct.refuse_unless_old_form_kept(db, waits, unit) is None


@pytest.fixture
def tasks(monkeypatch):
    """The tests' tasks in the catalog for the test, with the routes their handlers declare: the start's contract
    holds for them."""
    stored = Stored()
    made = {
        "dummy": _dummy("test.dummy", stored),
        "two": _dummy("test.dummy-two", lambda db, user_id=None, vault_id=None: True, mode=ct.BACKGROUND),
        "fails": _dummy("test.dummy-fails", stored),
        "cap": _dummy("test.dummy-cap", stored, needs=("capability:dummy-cap",)),
        "unlock": _dummy("test.dummy-unlock", stored, needs=(ct.UNLOCKED_KEY,)),
        "newer": _dummy("test.dummy-newer", stored),
    }
    monkeypatch.setattr(ct, "CATALOG", tuple(made.values()))
    handlers = {(made[name].key, 1): frozenset(ROUTES) for name in ("dummy", "two", "fails", "cap", "unlock")}
    known = [made[name] for name in ("dummy", "two", "fails", "cap", "unlock")]
    assert ct.contract_problems(known, handlers=frozenset(handlers), routes=handlers) == []
    return made, stored


@pytest.fixture
def vault(world, clock, monkeypatch):  # noqa: F811
    """The whole app, as the person `ada` signed in: each request goes through its middleware and routes, with the
    test's database."""
    from app.core import rate_limiter as R
    from app.core.rate_limiter import rate_limiter
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 1, 0))
    monkeypatch.setattr(R, "redis_circuit_open", lambda *a, **kw: True, raising=False)
    ada = _person(world, "ada")

    def db_dep():
        session = world.factory()
        try:
            yield session
        finally:
            session.close()

    def user_dep(db=Depends(get_db)):
        return db.get(m.User, ada)
    monkeypatch.setitem(api.app.dependency_overrides, get_db, db_dep)
    monkeypatch.setitem(api.app.dependency_overrides, user_management_api.get_current_user, user_dep)
    return world, clock, ada


def _asgi(method, path, body):
    sent = []
    payload = b"" if body is None else json.dumps(body).encode()

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https",
                 "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                             (b"content-length", str(len(payload)).encode()),
                             (b"authorization", b"Bearer t"), (b"x-requested-with", b"XMLHttpRequest")]}
        given = []

        async def receive():
            if given:
                return {"type": "http.disconnect"}
            given.append(True)
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    run_coroutine(drive(), timeout=120)
    start = next(x for x in sent if x["type"] == "http.response.start")
    raw = b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        data = None
    return start["status"], data


def _sign_in(tmp_path, body, name):
    """One sign-in: the scenario's body run in Node with the runner, each request answered by the app. Returns
    (what the scenario returned, the requests it sent)."""
    node = shutil.which("node")
    assert node, "Node is required: the runner cannot be skipped into passing"
    path = tmp_path / f"{name}.js"
    path.write_text(SCENARIO + "module.exports = async ({ ClientTasks, ClientTaskViews, request }) => {\n"
                    "    const out = {};\n" + body + "\n    out.store = global.store;\n    return out;\n};\n",
                    encoding="utf-8")
    errors = (tmp_path / f"{name}.err").open("w", encoding="utf-8")
    proc = subprocess.Popen([node, str(HARNESS), "bridge", str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=errors, text=True, encoding="utf-8", cwd=str(ROOT))
    requests = []
    try:
        for line in proc.stdout:
            message = json.loads(line)
            if "request" not in message:
                assert message["ok"], message
                assert message["console"] == []
                return message["result"], requests
            method, url, sent = message["request"]
            requests.append(f"{method} {url}")
            status, data = _asgi(method, url, sent)
            proc.stdin.write(json.dumps({"status": status, "data": data}) + "\n")
            proc.stdin.flush()
        raise AssertionError("the runner ended without a result")
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=30)
        errors.close()


def _store(state):
    return f"global.store = {json.dumps(state)};\n" if state else ""


# --------------------------------------------------------------------------------- the lease, progress, resume


def test_a_sign_in_that_ends_half_way_resumes_from_the_cursor_once_its_lease_ran_out(tmp_path, vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    pid = _start(w, made["dummy"], user_id=ada)
    stored.done = True

    first, sent = _sign_in(tmp_path, """
    global.stopAfter = 1;
    const { runner, env } = make(ClientTasks, request, true);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "first")
    assert sent[:2] == ["GET /client-tasks/mine", f"POST /client-tasks/{pid}/lease"]
    assert first["store"]["writes"] == [0, 1] and first["after"]["tasks"][0]["status"] == "stopped"
    row = _row(w, pid)
    assert row["state"] == "running" and row["items_done"] == 2 and row["items_total"] == 4
    cursor = json.loads(row["cursor"]) if isinstance(row["cursor"], str) else row["cursor"]
    assert cursor == {"at": 2}
    assert row["lease_holder"] is not None

    # The first sign-in's lease still holds: the next one is told the task runs elsewhere, and reports nothing.
    held, sent = _sign_in(tmp_path, _store(first["store"]) + """
    const { runner, env } = make(ClientTasks, request, true);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "held")
    assert held["after"]["tasks"][0]["status"] == "elsewhere" and held["after"]["view"] is None
    assert sent == ["GET /client-tasks/mine", f"POST /client-tasks/{pid}/lease"]
    assert held["store"]["writes"] == [0, 1]

    clock.now += timedelta(seconds=ct.LEASE_SECONDS + 1)
    second, sent = _sign_in(tmp_path, _store(first["store"]) + """
    const { runner, env } = make(ClientTasks, request, true);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "second")
    assert second["store"]["starts"] == [0, 2] and second["store"]["writes"] == [0, 1, 2, 3]
    assert second["store"]["items"] == ["new"] * 4
    assert second["after"]["tasks"][0]["status"] == "done" and second["after"]["blocking"] is False
    row = _row(w, pid)
    assert row["state"] == "done" and row["items_done"] == 4 and row["lease_holder"] is None
    assert len(_audit(w, "client_task_completed")) == 1
    assert stored.calls == [(ada, None)]


# --------------------------------------------------------------------------- a false done, and the control


def test_a_done_the_stored_data_does_not_bear_out_is_set_aside_as_a_failure_and_the_task_runs_again(
        tmp_path, vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    pid = _start(w, made["dummy"], user_id=ada)
    stored.done = False

    told, _ = _sign_in(tmp_path, """
    const { runner, env } = make(ClientTasks, request, true);
    out.blocks = [];
    runner.subscribe((state) => out.blocks.push(state.tasks.length ? state.tasks[0].blocks : null));
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "told")
    after = told["after"]["tasks"][0]
    # Set aside as one failure of three: the person is held, with "Try again", until it is done or drops.
    assert after["status"] == "failed" and after["blocks"] is True and told["after"]["view"] == "failed"
    assert (after["attempts"], after["mode"]) == (1, "blocking")
    assert all(b is True for b in told["blocks"]) and told["blocks"]
    row = _row(w, pid)
    assert row["state"] == "failed" and row["completed_at"] is None and row["lease_holder"] is None
    assert (row["attempts"], row["last_error_code"]) == (1, "done.not-borne-out")
    assert len(_audit(w, "client_task_progress_mismatch")) == 1 and _audit(w, "client_task_completed") == []

    stored.done = True
    done, sent = _sign_in(tmp_path, _store(told["store"]) + """
    const { runner, env } = make(ClientTasks, request, true);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "done")
    # The cursor said all four were moved: nothing is written again, and the stored data now bears the done out.
    assert done["store"]["writes"] == [0, 1, 2, 3] and done["store"]["starts"] == [0, 4]
    assert done["after"]["tasks"][0]["status"] == "done" and done["after"]["blocking"] is False
    assert _row(w, pid)["state"] == "done"


def test_negative_control_a_task_that_succeeds_holds_the_person_at_every_step_until_it_is_done(tmp_path, vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    pid = _start(w, made["dummy"], user_id=ada)
    stored.done = True
    out, _ = _sign_in(tmp_path, """
    const { runner, env } = make(ClientTasks, request, true);
    out.steps = [];
    runner.subscribe((state) => {
        const t = state.tasks[0];
        out.steps.push([t.status, t.itemsDone, t.blocks, ClientTaskViews.present(state).view !== null]);
    });
    await runner.at('sign-in', env);
""", "control")
    steps = out["steps"]
    assert steps[-1] == ["done", 4, False, False]
    before_done = [step for step in steps if step[0] != "done"]
    assert before_done and all(blocks and shown for _s, _n, blocks, shown in before_done)
    assert {step[0] for step in before_done} == {"pending", "running"}
    assert [n for status, n, _b, _v in steps if status == "running"][-1] == 4
    assert _row(w, pid)["state"] == "done"


# ---------------------------------------------------------------------------------------------------- failures


def test_three_failures_in_a_row_move_a_blocking_task_to_the_background_and_the_app_goes_on(tmp_path, vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    pid = _start(w, made["fails"], user_id=ada)
    other = _start(w, made["two"], user_id=ada)
    out, sent = _sign_in(tmp_path, """
    const { runner, env } = make(ClientTasks, request, true);
    out.runs = [];
    for (let i = 0; i < 3; i++) {
        await runner.at('sign-in', env);
        out.runs.push(seen(ClientTaskViews, runner));
    }
    out.list = (await request('GET', '/client-tasks/mine')).status;
""", "fails")
    first, second, third = out["runs"]
    for run, attempts in ((first, 1), (second, 2)):
        failing = next(t for t in run["tasks"] if t["key"] == "test.dummy-fails")
        assert failing["status"] == "failed" and failing["attempts"] == attempts and failing["blocks"] is True
        assert run["view"] == "failed"
    failing = next(t for t in third["tasks"] if t["key"] == "test.dummy-fails")
    assert failing["attempts"] == 3 and failing["mode"] == "background"
    assert failing["blocks"] is False and failing["dropped"] == "failures"
    assert third["view"] is None and third["blocking"] is False
    assert third["indicator"] == {"tone": "error", "label": "Update keeps failing", "count": 1}
    # The other task ran to its end on the first sign-in, and the app still answers.
    assert next(t for t in first["tasks"] if t["key"] == "test.dummy-two")["status"] == "done"
    assert out["list"] == 200
    row = _row(w, pid)
    assert row["state"] == "failed" and row["attempts"] == 3 and row["mode"] == ct.BACKGROUND
    assert row["last_error_code"] == "dummy.broken"
    assert len(_audit(w, "client_task_dropped_to_background")) == 1 and len(_alerts(w)) == 1
    assert _row(w, other)["state"] == "done"
    assert sent.count(f"POST /client-tasks/{pid}/progress") == 3


# ----------------------------------------------------------------------------------- needs, and an older app


def test_a_need_this_app_cannot_meet_never_holds_the_person_and_an_unlock_they_cannot_make_is_kept(tmp_path,
                                                                                                     vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    cap = _start(w, made["cap"], user_id=ada)
    unlock = _start(w, made["unlock"], user_id=ada)
    out, sent = _sign_in(tmp_path, """
    const { runner, env } = make(ClientTasks, request, false);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
    await runner.cannotMeet(runner.state().tasks.find((t) => t.key === 'test.dummy-unlock').id);
    out.cannot = seen(ClientTaskViews, runner);
""", "needs")
    by = {t["key"]: t for t in out["after"]["tasks"]}
    assert by["test.dummy-cap"] == {**by["test.dummy-cap"], "status": "waiting", "blocks": False,
                                    "waitingFor": "capability:dummy-cap", "dropped": "needs"}
    # An unlock the person can make holds them, until they say they cannot make it.
    assert by["test.dummy-unlock"]["blocks"] is True and out["after"]["view"] == "waiting"
    assert out["cannot"]["blocking"] is False and out["cannot"]["view"] is None
    # The capability takes no lease; the unlock they cannot make is told to the server, which keeps it.
    assert sent == ["GET /client-tasks/mine", f"POST /client-tasks/{unlock}/lease",
                    f"POST /client-tasks/{unlock}/progress"]
    assert _row(w, cap)["state"] == "pending" and _row(w, cap)["lease_holder"] is None
    row = _row(w, unlock)
    assert (row["state"], row["mode"], row["last_error_code"], row["lease_holder"]) == (
        "waiting", ct.BACKGROUND, "needs.unlocked-key", None)


def test_a_task_this_app_has_no_handler_for_needs_an_update_and_is_never_reported(tmp_path, vault, tasks):
    w, clock, ada = vault
    made, stored = tasks
    pid = _start(w, made["newer"], user_id=ada)
    out, sent = _sign_in(tmp_path, """
    const { runner, env } = make(ClientTasks, request, true);
    await runner.at('sign-in', env);
    out.after = seen(ClientTaskViews, runner);
""", "newer")
    task = out["after"]["tasks"][0]
    assert task["status"] == "needs-update" and task["blocks"] is False and task["dropped"] == "update"
    assert out["after"]["view"] is None and out["after"]["indicator"]["label"] == "App update needed"
    assert sent == ["GET /client-tasks/mine"]
    row = _row(w, pid)
    assert row["state"] == "pending" and row["attempts"] == 0 and row["lease_holder"] is None
