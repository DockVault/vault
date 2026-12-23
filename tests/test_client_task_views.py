"""What the person sees of the changes their browser makes to their stored data, as data: the runner's state for
the views (static/js/client_tasks.js) and what static/js/client_task_views.js makes of it (present()), in Node.

Each state a task can be in, through the runner as the page runs it: a task that asks for the person's yes, one
that waits for an unlock (and the person who says they cannot unlock), one running "n of m", one that failed, one
that failed three times in a row, one this app has no handler for, and one whose need this app cannot meet. The
standard view shows only while a task holds the person, and wherever it shows it offers the progress panel, account
recovery and sign out. The page itself, in both skins, is tests/test_ui_client_task_views.py.
"""

import json

import pytest

from test_client_tasks_runner import ROUTES, _node, _task

pytestmark = pytest.mark.unit

ESCAPES = [["panel", "Show progress"], ["recovery", "Account recovery"], ["sign-out", "Sign out"]]

# The scenario's tools: a runner with the test handler, run at a sign-in, and what the views make of its state.
TOOLS = """
function shown(ClientTaskViews, runner) {
    const p = ClientTaskViews.present(runner.state());
    return {
        view: p.view && { kind: p.view.kind, says: p.view.says, why: p.view.why, meanwhile: p.view.meanwhile,
            note: p.view.note, progress: p.view.progress, actions: Array.from(p.view.actions, (a) => a.action),
            escapes: Array.from(p.view.escapes, (e) => [e.action, e.label]) },
        indicator: p.indicator,
        rows: Array.from(p.rows, (r) => ({ status: r.status, words: r.words, dropped: r.dropped,
            actions: Array.from(r.actions, (a) => a.action) })),
        tasks: Array.from(runner.state().tasks, (t) => ({ status: t.status, blocks: t.blocks, dropped: t.dropped,
            waitingFor: t.waitingFor })),
    };
}
"""


def _run(tmp_path, body, tasks, *, run="moveItems", progress="() => null", unlocked="false"):
    out = _node(tmp_path, TOOLS + """
module.exports = async ({ ClientTasks, ClientTaskViews, server }) => {
    const s = server({ tasks: %s, progress: (id, body, n) => (%s)(id, body, n) });
    const runner = ClientTasks.createRunner({ handlers: [Object.assign({}, handler, { run: %s })] });
    const env = { request: s.request, unlocked: () => %s };
    const seen = {};
    %s
    seen.requests = Array.from(s.requests, (r) => `${r[0]} ${r[1]}`);
    return seen;
};
""" % (json.dumps(tasks), progress, run, unlocked, body))
    assert out["console"] == []
    return out["result"]


# A handler with nothing to change: it ends at once.
DONE = "async () => {}"


def _t(**changes):
    return json.loads(_task(**changes))


# ------------------------------------------------------------------------------------------------- no task at all


def test_with_no_task_nothing_is_shown(tmp_path):
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.after = shown(ClientTaskViews, runner);
    seen.empty = ClientTaskViews.present({ tasks: [] });
    seen.none = ClientTaskViews.present(null);
""", [])
    for p in (seen["empty"], seen["none"]):
        assert p == {"view": None, "indicator": None, "rows": []}
    assert seen["after"]["view"] is None and seen["after"]["indicator"] is None and seen["after"]["rows"] == []
    assert seen["requests"] == ["GET /client-tasks/mine"]


# --------------------------------------------------------------------------------------- a task that asks first


def test_a_task_that_asks_holds_the_view_until_the_answer_and_runs_only_after_a_yes(tmp_path):
    asked = _t(trigger="consent", mode="background", consented_at=None,
               text={"says": "DockVault adds a newer kind of key to your account.", "why": "Newer apps read it.",
                     "meanwhile": "Everything keeps working."})
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.asking = shown(ClientTaskViews, runner);
    seen.askingRequests = s.requests.length;
    await runner.answer('u1', 'later');
    seen.later = shown(ClientTaskViews, runner);
    seen.laterRequests = s.requests.length;
    await runner.at('unlock', env);
    seen.stillLater = shown(ClientTaskViews, runner).tasks[0].status;
    await runner.answer('u1', 'now');
    seen.now = shown(ClientTaskViews, runner);
    runner.clear();
    await runner.at('sign-in', env);
    seen.afterSignOut = shown(ClientTaskViews, runner).tasks[0].status;
""", [asked], run=DONE)
    asking = seen["asking"]
    assert asking["tasks"] == [{"status": "asking", "blocks": True, "dropped": None, "waitingFor": None}]
    assert asking["view"]["kind"] == "asking" and asking["view"]["actions"] == ["now", "later"]
    assert asking["view"]["says"] == "DockVault adds a newer kind of key to your account."
    assert asking["view"]["why"] == "Newer apps read it." and asking["view"]["meanwhile"] == "Everything keeps working."
    assert asking["view"]["escapes"] == ESCAPES
    assert asking["indicator"] == {"tone": "asking", "label": "Update offered", "count": 1}
    # Asking takes no lease and runs nothing; "Later" sends nothing either.
    assert seen["askingRequests"] == 1 and seen["laterRequests"] == 1
    assert seen["later"]["view"] is None and seen["later"]["tasks"][0]["status"] == "later"
    assert seen["later"]["rows"][0]["actions"] == ["now"]
    assert seen["stillLater"] == "later"
    assert seen["now"]["tasks"][0]["status"] == "done" and seen["now"]["view"] is None
    assert seen["now"]["indicator"] is None
    assert "POST /client-tasks/u1/lease" in seen["requests"]
    # A sign-out forgets the answer: the next sign-in asks again.
    assert seen["afterSignOut"] == "asking"


def test_a_task_put_off_keeps_its_button_while_another_starts(tmp_path):
    """It was shown as about to run for a moment, without "Do it now", and the keyboard on that button was lost."""
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    await runner.answer('u1', 'later');
    await runner.answer('u2', 'later');
    const first = [];
    runner.subscribe(() => first.push(shown(ClientTaskViews, runner).rows[0].actions.join()));
    await runner.answer('u2', 'now');
    seen.first = Array.from(new Set(first));
    seen.now = shown(ClientTaskViews, runner).tasks.map((t) => t.status);
""", [_t(id=u, trigger="consent", mode="background", consented_at=None) for u in ("u1", "u2")], run=DONE)
    assert seen["first"] == ["now"] and seen["now"] == ["later", "done"]


def test_a_task_the_person_already_said_yes_to_runs_without_asking(tmp_path):
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.after = shown(ClientTaskViews, runner);
""", [_t(trigger="consent", consented_at="2026-12-01T00:00:00")], run=DONE)
    assert seen["after"]["tasks"][0]["status"] == "done"


# -------------------------------------------------------------------------------------------- waiting for a need


def test_a_task_waiting_for_an_unlock_says_so_and_drops_when_the_person_cannot_unlock(tmp_path):
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.waiting = shown(ClientTaskViews, runner);
    await runner.cannotMeet('u1');
    seen.cannot = shown(ClientTaskViews, runner);
""", [_t(mode="blocking", needs=["unlocked-key"], access_before_done="wait")])
    waiting = seen["waiting"]
    assert waiting["tasks"] == [{"status": "waiting", "blocks": True, "dropped": None, "waitingFor": "unlocked-key"}]
    assert waiting["view"]["kind"] == "waiting" and waiting["view"]["note"] == "Unlock your encryption key to continue."
    assert waiting["view"]["actions"] == ["unlock", "cannot-meet"] and waiting["view"]["escapes"] == ESCAPES
    assert waiting["view"]["meanwhile"] == "Items not yet updated stay locked until they are; everything else works."
    cannot = seen["cannot"]
    assert cannot["view"] is None
    assert cannot["tasks"][0] == {"status": "waiting", "blocks": False, "dropped": "needs",
                                  "waitingFor": "unlocked-key"}
    assert cannot["rows"][0]["words"] == "It cannot run here. Unlock your encryption key to continue."
    assert cannot["indicator"] == {"tone": "update", "label": "Update cannot run here", "count": 1}
    # The server is told, on the unit's lease, so the next sign-in does not hold the person either.
    assert seen["requests"] == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease",
                                "POST /client-tasks/u1/progress"]


@pytest.mark.parametrize("need,words", [
    ("capability:pq-keys", "It cannot run here. This app cannot do it yet: it needs an update."),
    ("client-version:9.0.0", "It cannot run here. It needs version 9.0.0 of the app or later."),
])
def test_a_need_this_app_cannot_meet_never_holds_the_person(tmp_path, need, words):
    seen = _run(tmp_path, """
    await runner.at('sign-in', Object.assign({ clientVersion: '1.0.0' }, env));
    seen.after = shown(ClientTaskViews, runner);
""", [_t(mode="blocking", needs=[need])])
    after = seen["after"]
    assert after["view"] is None
    assert after["tasks"][0] == {"status": "waiting", "blocks": False, "dropped": "needs", "waitingFor": need}
    assert after["rows"][0]["words"] == words and after["rows"][0]["actions"] == []
    assert after["indicator"]["tone"] == "update"


# --------------------------------------------------------------------------------------------- running, n of m


def test_a_running_task_shows_n_of_m_and_that_the_tab_may_close(tmp_path):
    seen = _run(tmp_path, """
    const run = runner.at('sign-in', env);
    while (runner.state().tasks.length === 0 || runner.state().tasks[0].itemsDone < 1) {
        await new Promise((resolve) => setImmediate(resolve));
    }
    seen.running = shown(ClientTaskViews, runner);
    global.release();
    await run;
    seen.after = shown(ClientTaskViews, runner);
""", [_t(mode="blocking")], run="""(() => {
        global.gate = new Promise((resolve) => { global.release = resolve; });
        return async (ctx) => {
            await ctx.item({ write: () => ctx.call('PUT', '/test/items/0', { n: 0 }), readBack: async () => true,
                cursor: { at: 1 }, itemsDone: 1, itemsTotal: 4 });
            await global.gate;
        };
    })()""")
    running = seen["running"]
    assert running["tasks"][0]["status"] == "running" and running["tasks"][0]["blocks"] is True
    assert running["view"]["kind"] == "running"
    assert running["view"]["progress"] == {"done": 1, "total": 4, "words": "1 of 4"}
    assert running["view"]["note"] == ("Keep this tab open while it runs. You can also close it: we continue at your "
                                       "next sign-in.")
    assert running["view"]["actions"] == [] and running["view"]["escapes"] == ESCAPES
    assert running["indicator"] == {"tone": "busy", "label": "Updating", "count": 1}
    assert running["rows"][0]["words"] == "Running: 1 of 4."
    assert seen["after"]["view"] is None and seen["after"]["tasks"][0]["status"] == "done"


# ---------------------------------------------------------------------------------------------------- failures


FAILS = "async (ctx) => ctx.fail('wrap.unreadable')"


def _failing(attempts):
    return ("(id, body) => (body.state === 'failed' ? { status: 200, data: { task: { state: 'failed', attempts: %d, "
            "mode: 'blocking' } } } : null)" % attempts)


def test_a_failed_task_holds_the_view_with_try_again_while_it_has_failed_fewer_than_three_times(tmp_path):
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.failed = shown(ClientTaskViews, runner);
    await runner.retry();
    seen.retried = s.requests.filter((r) => r[1] === '/client-tasks/mine').length;
""", [_t(mode="blocking", attempts=1)], run=FAILS, progress=_failing(2))
    failed = seen["failed"]
    assert failed["tasks"][0] == {"status": "failed", "blocks": True, "dropped": None, "waitingFor": None}
    assert failed["view"]["kind"] == "failed" and failed["view"]["actions"] == ["retry"]
    assert failed["view"]["note"] == ("It did not finish this time (wrap.unreadable). Nothing was lost: your data is "
                                      "kept in its old form.")
    assert failed["view"]["escapes"] == ESCAPES
    assert failed["indicator"] == {"tone": "error", "label": "Update failed", "count": 1}
    assert seen["retried"] == 2


@pytest.mark.parametrize("listed_attempts,answered_attempts", [(2, 3), (3, 4)])
def test_after_three_failures_in_a_row_a_blocking_task_drops_to_the_background(tmp_path, listed_attempts,
                                                                              answered_attempts):
    # The server answers the task as blocking still: the app itself never holds the person after three failures.
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.after = shown(ClientTaskViews, runner);
""", [_t(mode="blocking", attempts=listed_attempts)], run=FAILS, progress=_failing(answered_attempts))
    after = seen["after"]
    assert after["view"] is None
    assert after["tasks"][0] == {"status": "failed", "blocks": False, "dropped": "failures", "waitingFor": None}
    assert after["indicator"] == {"tone": "error", "label": "Update keeps failing", "count": 1}
    assert after["rows"][0]["words"] == "This update keeps failing; your administrator has been told."
    assert after["rows"][0]["actions"] == ["retry"]


# ------------------------------------------------------------------------------------------------- an older app


def test_a_task_this_app_has_no_handler_for_needs_an_update_and_never_holds_the_person(tmp_path):
    seen = _run(tmp_path, """
    await runner.at('sign-in', env);
    seen.after = shown(ClientTaskViews, runner);
""", [_t(key="test.newer", mode="blocking", text={"says": "DockVault moves your envelope to a newer form."})])
    after = seen["after"]
    assert after["view"] is None
    assert after["tasks"][0] == {"status": "needs-update", "blocks": False, "dropped": "update", "waitingFor": None}
    assert after["indicator"] == {"tone": "update", "label": "App update needed", "count": 1}
    assert after["rows"][0]["words"] == ("This app needs an update to make this change: reload the page, or update "
                                         "the desktop app.")
    assert seen["requests"] == ["GET /client-tasks/mine"]


# ------------------------------------------------------------------------------- the escapes, in every state


def test_every_state_that_holds_the_person_offers_the_panel_recovery_and_sign_out(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTaskViews }) => {
    const statuses = ['asking', 'pending', 'running', 'waiting', 'failed'];
    const seen = {};
    for (const status of statuses) {
        const task = { id: 't', key: 'a.b', status, mode: 'blocking', blocks: true, dropped: null, attempts: 0,
            waitingFor: status === 'waiting' ? 'online' : null, itemsDone: 0, itemsTotal: null, needs: [],
            text: { says: '', why: '', meanwhile: '' }, trigger: 'product', accessBeforeDone: 'old-way' };
        const p = ClientTaskViews.present({ tasks: [task] });
        seen[status] = p.view && Array.from(p.view.escapes, (e) => e.action);
    }
    return seen;
};
""")
    assert out["result"] == {s: ["panel", "recovery", "sign-out"]
                             for s in ("asking", "pending", "running", "waiting", "failed")}


def test_a_finished_task_is_listed_without_the_indicator(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTaskViews }) => {
    const task = { id: 't', key: 'a.b', status: 'done', mode: 'blocking', blocks: false, dropped: null, attempts: 0,
        waitingFor: null, itemsDone: 4, itemsTotal: 4, needs: [], text: { says: '', why: '', meanwhile: '' },
        trigger: 'product', accessBeforeDone: 'old-way' };
    return ClientTaskViews.present({ tasks: [task] });
};
""")
    p = out["result"]
    assert p["view"] is None and p["indicator"] is None
    assert [(r["status"], r["words"], r["says"]) for r in p["rows"]] == [
        ("done", "Done.", "DockVault is updating how your data is stored.")]
