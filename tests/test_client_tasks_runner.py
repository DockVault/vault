"""The browser's runner of client tasks (static/js/client_tasks.js), driven in Node through tests/js/client_tasks.js,
and the rules on what a handler may call, read from the script itself.

Each scenario is a small module the harness runs against a stand-in server that records every request. The shipped
list of handlers is empty, so the scenarios make runners of their own handlers (ClientTasks.createRunner); the
one at sign-in and unlock is the shipped one (ClientTasks.at).
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import client_tasks as ct  # noqa: E402
import _page_files as pf

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
HARNESS = Path(__file__).parent / "js" / "client_tasks.js"
SCRIPT = ROOT / "static" / "js" / "client_tasks.js"
APP = ROOT / "static" / "js" / "app.js"
INDEX = ROOT / "static" / "index.html"
# The scripts whose run() a handler hands over to: read whole, against that handler's routes.
MODULES = {"NotesTakeOver": ROOT / "static" / "js" / "notes-takeover.js"}

# A unit as GET /client-tasks/mine lists it, and the routes of the test handler.
TASK = {"id": "u1", "key": "test.items", "version": 1, "scope": "user", "mode": "background", "needs": [],
        "state": "pending", "cursor": None, "items_done": 0, "items_total": None, "attempts": 0,
        "generation": None, "vault_id": None}
ROUTES = ["PUT /test/items/{n}", "GET /test/items/{n}", "DELETE /test/old/{n}"]

# A handler that moves items 0..3 from the cursor on: each written, read back, then its old form removed.
ITEMS = """
async function moveItems(ctx) {
    const from = ctx.cursor && Number.isInteger(ctx.cursor.at) ? ctx.cursor.at : 0;
    for (let n = from; n < 4; n++) {
        await ctx.item({
            write: () => ctx.call('PUT', `/test/items/${n}`, { form: 'new', n }),
            readBack: async () => (await ctx.call('GET', `/test/items/${n}`)).data.form === 'new',
            giveUpOld: () => ctx.call('DELETE', `/test/old/${n}`),
            cursor: { at: n + 1 }, itemsDone: n + 1, itemsTotal: 4,
        });
    }
}
const handler = { key: 'test.items', version: 1, routes: %s, run: moveItems };
""" % json.dumps(ROUTES)


def _node(tmp_path, source, name="scenario.js"):
    node = shutil.which("node")
    assert node, "Node is required: the runner cannot be skipped into passing"
    path = tmp_path / name
    path.write_text(ITEMS + "\n" + source, encoding="utf-8")
    done = subprocess.run([node, str(HARNESS), "scenario", str(path)], capture_output=True, text=True, timeout=120,
                          encoding="utf-8", cwd=str(ROOT))
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert out["ok"], out
    return out


def _task(**changes):
    return json.dumps({**TASK, **changes})


def _paths(requests):
    return [f"{method} {path}" for method, path, _ in requests]


# ---------------------------------------------------------------------------------------------- nothing to do


def test_with_no_tasks_a_sign_in_and_an_unlock_send_one_get_each_and_nothing_else(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const answers = [
        { status: 200, data: { tasks: [], lease_seconds: 120 } },
        { status: 404, data: { detail: 'Not Found' } },
        { status: 401, data: null },
        { status: 500, data: null },
        { status: 200, data: null },
        { status: 200, data: { tasks: 'none' } },
        'throws',
    ];
    const seen = [];
    for (const answer of answers) {
        const events = [];
        global.CustomEvent = class { constructor(name, init) { this.type = name; this.detail = init.detail; } };
        global.window = { dispatchEvent: (e) => events.push(e.type) };
        const s = server({ mine: () => { if (answer === 'throws') throw new Error('offline'); return answer; } });
        const runner = ClientTasks.createRunner({ handlers: [handler] });
        const told = [];
        runner.subscribe((state) => told.push(state));
        const results = [await runner.at('sign-in', { request: s.request }),
                         await runner.at('unlock', { request: s.request, unlocked: true })];
        seen.push({ requests: s.requests, told: told.length, events, results, state: runner.state() });
    }
    return seen;
};
""")
    assert out["console"] == []
    for case in out["result"]:
        assert _paths(case["requests"]) == ["GET /client-tasks/mine", "GET /client-tasks/mine"], case
        assert case["told"] == 0 and case["events"] == [] and case["results"] == [None, None], case
        assert case["state"] == {"running": False, "goesOn": False, "tasks": [], "blocking": False,
                                 "needsUpdate": False}


def test_the_shipped_runner_sends_one_get_with_the_session_and_swallows_any_failure(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks }) => {
    const seen = [];
    for (const answer of ['empty', 404, 'not json', 'throws']) {
        const calls = [];
        global.fetch = async (url, init) => {
            calls.push([url, init.method, init.headers.Authorization, init.body === undefined]);
            if (answer === 'throws') throw new TypeError('Failed to fetch');
            return { status: answer === 'empty' ? 200 : (answer === 404 ? 404 : 200),
                     json: async () => { if (answer === 'not json') throw new SyntaxError('x');
                                         return answer === 'empty' ? { tasks: [] } : { detail: 'Not Found' }; } };
        };
        await ClientTasks.at('sign-in', { base: 'https://vault.test', token: 'tok', live: () => true,
                                          unlocked: () => false });
        seen.push(calls);
    }
    let rejected = false;
    global.fetch = () => Promise.reject(new Error('down'));
    await ClientTasks.at('unlock', { base: 'https://vault.test', token: 'tok' }).catch(() => { rejected = true; });
    const before = ClientTasks.at('sign-in', {});            // no session: nothing sent
    return { seen, rejected, state: ClientTasks.state(), noSession: await before };
};
""")
    assert out["console"] == []
    for calls in out["result"]["seen"]:
        assert calls == [["https://vault.test/client-tasks/mine", "GET", "Bearer tok", True]]
    assert out["result"]["rejected"] is False and out["result"]["state"]["tasks"] == []


def test_the_shipped_runner_names_the_pages_session_and_sends_no_token_for_it(tmp_path):
    # The web app's page holds a marker of its session, never the token (that is in a cookie the page cannot read):
    # the runner sends the marker's id with the page's own header, and the cookie goes with a same-origin request.
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks }) => {
    const sent = [];
    global.fetch = async (url, init) => { sent.push([init.headers, init.credentials]);
        return { status: 200, json: async () => ({ tasks: [] }) }; };
    await ClientTasks.at('sign-in', { base: '', token: () => 'session.eyJhIjoxfQ.0123abcd', live: () => true });
    await ClientTasks.at('sign-in', { base: '', token: 'tok', live: () => true });
    return sent;
};
""")
    assert out["console"] == []
    assert out["result"] == [[{"X-DV-Client": "page", "X-DV-Session": "0123abcd"}, "same-origin"],
                             [{"Authorization": "Bearer tok"}, "same-origin"]]


def test_the_app_asks_at_each_sign_in_and_unlock_and_loads_the_script_without_inline_code():
    app = APP.read_text(encoding="utf-8")
    assert app.count("clientTasksAt('sign-in');") == 2
    assert app.count("clientTasksAt('unlock');") == 1
    unlock = app.index("try { zkAfterUnlock(); }")
    assert app.index("clientTasksAt('unlock');", unlock) - unlock < 120
    index = INDEX.read_text(encoding="utf-8")
    tags = re.findall(rf'<script src="/static/js/(client_tasks|app)\.js{pf.QUERY}" {pf.INTEGRITY}></script>', index)
    assert tags == ["client_tasks", "app"]
    assert "ClientTasks" not in "".join(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", index, re.S))


# ------------------------------------------------------------------------------------------------ running


def test_a_task_resumes_from_its_cursor_and_writes_read_back_then_gives_up_the_old_form(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const stored = {};
    const s = server({ tasks: [%s], routes: {
        'PUT /test/items/2': (b) => { stored[2] = b.form; return { status: 200, data: {} }; },
        'PUT /test/items/3': (b) => { stored[3] = b.form; return { status: 200, data: {} }; },
        'GET /test/items/2': () => ({ status: 200, data: { form: stored[2] } }),
        'GET /test/items/3': () => ({ status: 200, data: { form: stored[3] } }),
    } });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    const told = [];
    runner.subscribe((state) => told.push(Array.from(state.tasks, (t) => t.status).join()));
    await runner.at('sign-in', { request: s.request });
    return { requests: s.requests, state: runner.state(), told };
};
""" % _task(cursor={"at": 2}, items_done=2, items_total=4))
    requests = out["result"]["requests"]
    assert _paths(requests) == [
        "GET /client-tasks/mine", "POST /client-tasks/u1/lease",
        "PUT /test/items/2", "GET /test/items/2", "DELETE /test/old/2", "POST /client-tasks/u1/progress",
        "PUT /test/items/3", "GET /test/items/3", "DELETE /test/old/3", "POST /client-tasks/u1/progress",
        "POST /client-tasks/u1/progress"]
    assert requests[1][2] == {"lease": None}
    reports = [body for method, path, body in requests if path.endswith("/progress")]
    assert reports == [
        {"lease": "L1", "state": "running", "cursor": {"at": 3}, "items_done": 3, "items_total": 4},
        {"lease": "L1", "state": "running", "cursor": {"at": 4}, "items_done": 4, "items_total": 4},
        {"lease": "L1", "state": "done"}]
    [task] = out["result"]["state"]["tasks"]
    assert (task["status"], task["itemsDone"]) == ("done", 4)
    assert out["result"]["told"][0] == "pending" and out["result"]["told"][-1] == "done"
    assert out["console"] == []


def test_a_read_back_that_does_not_hold_stops_the_task_and_keeps_the_old_form(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = [];
    for (const readBack of ['other', 'throws']) {
        const s = server({ tasks: [%s], routes: {
            'GET /test/items/0': () => { if (readBack === 'throws') throw new Error('gone');
                                         return { status: 200, data: { form: 'old' } }; },
        } });
        const runner = ClientTasks.createRunner({ handlers: [handler] });
        await runner.at('sign-in', { request: s.request });
        seen.push({ requests: s.requests, state: runner.state() });
    }
    return seen;
};
""" % _task())
    # Without an answer nothing is known of what is there.
    for case, code in zip(out["result"], ["readback.failed", "network"], strict=True):
        requests = case["requests"]
        assert _paths(requests) == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease", "PUT /test/items/0",
                                    "GET /test/items/0", "POST /client-tasks/u1/progress"]
        assert requests[-1][2] == {"lease": "L1", "state": "failed", "error_code": code}
        [task] = case["state"]["tasks"]
        assert (task["status"], task["lastErrorCode"]) == ("failed", code)


@pytest.mark.parametrize("code,status", [("lease_lost", "elsewhere"), ("lease_held", "elsewhere"),
                                         ("generation_old", "generation-old")])
def test_a_lost_lease_or_an_older_generation_stops_quietly_and_the_next_sign_in_takes_it_again(tmp_path, code,
                                                                                              status):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let refuse = true;
    const s = server({ tasks: [%s],
        progress: (id, body) => (refuse ? { status: 409, data: { detail: 'no', code: '%s' } } : null),
        routes: { 'GET /test/items/0': () => ({ status: 200, data: { form: 'new' } }),
                  'GET /test/items/1': () => ({ status: 200, data: { form: 'new' } }),
                  'GET /test/items/2': () => ({ status: 200, data: { form: 'new' } }),
                  'GET /test/items/3': () => ({ status: 200, data: { form: 'new' } }) } });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    await runner.at('sign-in', { request: s.request });
    const first = { requests: s.requests.slice(), state: runner.state() };
    const taken = server({ tasks: [%s], lease: () => ({ status: 409, data: { detail: 'no', code: '%s' } }) });
    await runner.at('unlock', { request: taken.request });
    const held = { requests: taken.requests, state: runner.state() };
    refuse = false;
    await runner.at('sign-in', { request: s.request });
    return { first, held, again: s.requests.slice(first.requests.length), state: runner.state() };
};
""" % (_task(), code, _task(), code))
    first = out["result"]["first"]
    assert _paths(first["requests"]) == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease", "PUT /test/items/0",
                                         "GET /test/items/0", "DELETE /test/old/0", "POST /client-tasks/u1/progress"]
    assert first["state"]["tasks"][0]["status"] == status
    assert not [b for _, p, b in first["requests"] if p.endswith("/progress") and b.get("state") == "failed"]
    held = out["result"]["held"]
    assert _paths(held["requests"]) == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease"]
    assert held["state"]["tasks"][0]["status"] == status
    assert _paths(out["result"]["again"])[:2] == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease"]
    assert out["result"]["state"]["tasks"][0]["status"] == "done"
    assert out["console"] == []


def test_an_unknown_task_needs_an_update_of_the_app_and_is_never_reported(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const s = server({ tasks: [%s, %s, %s] });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    await runner.at('sign-in', { request: s.request });
    return { requests: s.requests, state: runner.state() };
};
""" % (_task(id="u0", key="test.newer"), _task(id="u9", version=2), _task(cursor={"at": 4})))
    requests = out["result"]["requests"]
    assert not [p for _, p, _b in requests if "/u0/" in p or "/u9/" in p]
    assert [p for _, p, _b in requests if "/client-tasks/u1/" in p][0] == "/client-tasks/u1/lease"
    state = out["result"]["state"]
    assert [(t["id"], t["status"]) for t in state["tasks"]] == [("u0", "needs-update"), ("u9", "needs-update"),
                                                                ("u1", "done")]
    assert state["needsUpdate"] is True


def test_a_task_waits_for_its_needs_and_runs_at_the_unlock(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const s = server({ tasks: [%s, %s] });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    let unlocked = false;
    await runner.at('sign-in', { request: s.request, unlocked: () => unlocked });
    const before = { requests: s.requests.slice(), state: runner.state() };
    unlocked = true;
    await runner.at('unlock', { request: s.request, unlocked: () => unlocked });
    return { before, state: runner.state() };
};
""" % (_task(needs=["unlocked-key"], cursor={"at": 4}),
       _task(id="u2", needs=["capability:wrap-v3"], cursor={"at": 4})))
    before = out["result"]["before"]
    assert _paths(before["requests"]) == ["GET /client-tasks/mine"]
    assert [(t["status"], t["waitingFor"]) for t in before["state"]["tasks"]] == [
        ("waiting", "unlocked-key"), ("waiting", "capability:wrap-v3")]
    assert [t["status"] for t in out["result"]["state"]["tasks"]] == ["done", "waiting"]


def test_the_lease_is_renewed_while_the_task_runs_and_a_vault_step_carries_its_generation_and_key_epoch(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let clock = 0;
    const s = server({ tasks: [%s], routes: {
        'GET /test/items/0': () => { clock += 61000; return { status: 200, data: { form: 'new' } }; },
        'GET /test/items/1': () => ({ status: 200, data: { form: 'new' } }),
        'GET /test/items/2': () => ({ status: 200, data: { form: 'new' } }),
        'GET /test/items/3': () => ({ status: 200, data: { form: 'new' } }) } });
    const runner = ClientTasks.createRunner({ handlers: [handler], now: () => clock });
    await runner.at('sign-in', { request: s.request });
    return s.requests;
};
""" % _task(scope="vault", generation=3, key_epoch=7, vault_id="v1"))
    requests = out["result"]
    leases = [b for _, p, b in requests if p.endswith("/lease")]
    assert leases == [{"lease": None, "generation": 3, "key_epoch": 7}, {"lease": "L1", "generation": 3, "key_epoch": 7}]
    assert _paths(requests).index("POST /client-tasks/u1/lease", 2) == 4      # renewed after the slow read-back
    progress = [b for _, p, b in requests if p.endswith("/progress")]
    assert progress and all((b.get("generation"), b.get("key_epoch")) == (3, 7) for b in progress)


def test_a_done_the_server_does_not_bear_out_shows_as_the_failure_the_server_counted(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const s = server({ tasks: [%s], progress: (id, body) => (body.state === 'done'
        ? { status: 200, data: { mismatch: true, task: { state: 'failed', items_done: 4, attempts: 3,
            last_error_code: 'done.not-borne-out', mode: 'background' } } } : null) });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    await runner.at('sign-in', { request: s.request });
    return runner.state();
};
""" % _task(cursor={"at": 4}, mode="blocking", attempts=2))
    [task] = out["result"]["tasks"]
    assert (task["status"], task["mismatch"], task["attempts"], task["lastErrorCode"]) == (
        "failed", True, 3, "done.not-borne-out")
    assert (task["mode"], task["dropped"], task["blocks"]) == ("background", "failures", False)


# ---------------------------------------------------------------------------------- what a handler may send


def test_a_handler_calls_only_its_declared_routes_and_sends_no_secret(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const tries = {
        undeclared: (ctx) => ctx.call('PUT', '/test/elsewhere/1', { form: 'new' }),
        otherMethod: (ctx) => ctx.call('POST', '/test/items/1', { form: 'new' }),
        deeper: (ctx) => ctx.call('PUT', '/test/items/1/2', { form: 'new' }),
        passphrase: (ctx) => ctx.call('PUT', '/test/items/1', { wrap: { passphrase: 'x' } }),
        privateKey: (ctx) => ctx.call('PUT', '/test/items/1', { private_key: 'x' }),
        plaintext: (ctx) => ctx.call('PUT', '/test/items/1', [{ plaintext: 'x' }]),
        pem: (ctx) => ctx.call('PUT', '/test/items/1', { wrap: '-----BEGIN PRIVATE KEY-----' }),
        bytes: (ctx) => ctx.call('PUT', '/test/items/1', { wrap: new Uint8Array([1, 2]) }),
        text: (ctx) => ctx.call('PUT', '/test/items/1', 'raw text'),
        camelCase: (ctx) => ctx.call('PUT', '/test/items/1', { seedPhrase: 'x' }),
        jwk: (ctx) => ctx.call('PUT', '/test/items/1', { key: { kty: 'EC', crv: 'P-384', x: 'a', y: 'b', d: 'c' } }),
        query: (ctx) => ctx.call('PUT', '/test/items/1?passphrase=hunter2', { form: 'new' }),
        cursor: (ctx) => ctx.progress({ cursor: { at: 1, private_key: 'x' }, itemsDone: 1 }),
        cursorPem: (ctx) => ctx.progress({ cursor: '-----BEGIN PRIVATE KEY-----', itemsDone: 1 }),
        metadata: (ctx) => ctx.call('PUT', '/test/items/1', { is_private: true, plaintext_size: 4, plaintextLength: 4,
                                                             key: { kty: 'EC', crv: 'P-384', x: 'a', y: 'b' } }),
        declared: (ctx) => ctx.call('PUT', '/test/items/1', { form: 'new', wrapped: 'b64' }),
    };
    const seen = {};
    for (const [name, run] of Object.entries(tries)) {
        const s = server({ tasks: [%s] });
        const runner = ClientTasks.createRunner({ handlers: [{ key: 'test.items', version: 1, routes: %s, run }] });
        await runner.at('sign-in', { request: s.request });
        seen[name] = { paths: Array.from(s.requests, (r) => `${r[0]} ${r[1]}`),
                       last: s.requests[s.requests.length - 1][2] };
    }
    return seen;
};
""" % (_task(), json.dumps(ROUTES)))
    seen = out["result"]
    for name in ("undeclared", "otherMethod", "deeper"):
        assert seen[name]["paths"] == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease",
                                       "POST /client-tasks/u1/progress"], name
        assert seen[name]["last"] == {"lease": "L1", "state": "failed", "error_code": "route.undeclared"}, name
    assert seen["query"]["last"]["error_code"] == "route.undeclared"
    assert len(seen["query"]["paths"]) == 3
    for name in ("passphrase", "privateKey", "plaintext", "pem", "bytes", "text", "camelCase", "jwk"):
        assert seen[name]["paths"] == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease",
                                       "POST /client-tasks/u1/progress"], name
        assert seen[name]["last"]["error_code"] == "body.refused", name
    for name in ("cursor", "cursorPem"):
        assert seen[name]["paths"] == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease",
                                       "POST /client-tasks/u1/progress"], name
        assert seen[name]["last"] == {"lease": "L1", "state": "failed", "error_code": "cursor.refused"}, name
    for name in ("metadata", "declared"):
        assert seen[name]["paths"][2] == "PUT /test/items/1", name
        assert seen[name]["last"] == {"lease": "L1", "state": "done"}, name


def _handler_functions(text):
    """{name: body} of every top-level-in-the-script function declared in ``text``, by brace matching."""
    out = {}
    for match in re.finditer(r"(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", text):
        start = text.index("{", match.end())
        depth, i, quote = 0, start, None
        while i < len(text):
            ch = text[i]
            if quote:
                if ch == "\\":
                    i += 1
                elif ch == quote:
                    quote = None
            elif ch in "'\"`":
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        out[match.group(1)] = text[start:i + 1]
    return out


NETWORK = re.compile(r"\b(fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource|importScripts|apiRequest|"
                     r"_apiRequestNow|import)\s*\(|\bnew\s+(XMLHttpRequest|WebSocket|EventSource)\b")
CALL = re.compile(r"\.call\(\s*([^,)]*)\s*,\s*([^,)]*)")


def _reached(functions, run):
    """The bodies of ``run`` and of every function of the script it calls, and those call, by name."""
    seen, todo, bodies = set(), [run], []
    while todo:
        name = todo.pop()
        if name in seen or name not in functions:
            continue
        seen.add(name)
        bodies.append(functions[name])
        todo.extend(other for other in functions
                    if other not in seen and re.search(r"(?<![\w$.])" + re.escape(other) + r"\s*\(",
                                                       functions[name]))
    return bodies


def handler_route_problems(text, modules=None):
    """What a listed handler of ``text`` does that its declared routes do not allow, read from its function: any
    other way to the network, and a ctx.call whose method or path is not a literal matching a declared route."""
    routes = ct.parse_browser_routes(text)
    modules = {name: path.read_text(encoding="utf-8") for name, path in MODULES.items()} | (modules or {})
    listed = text.split(ct.BEGIN_MARKER, 1)[1].split(ct.END_MARKER, 1)[0]
    entries = re.findall(r"key: '([^']+)', version: ([0-9]+), routes: \[[^\]]*\], run: ([A-Za-z0-9_$]+)", listed)
    runs = {(key, int(version)): run for key, version, run in entries}
    functions = _handler_functions(text)
    problems = []
    for ident, run in runs.items():
        if run not in functions:
            problems.append(f"{ident}: its function {run} is not declared in the script")
            continue
        bodies = _reached(functions, run)
        bodies += [source for name, source in modules.items() if any(f"{name}.run(" in body for body in bodies)]
        if any(NETWORK.search(body) for body in bodies):
            problems.append(f"{ident}: reaches the network other than through ctx.call")
        patterns = []
        for route in routes[ident]:
            method, path = route.split(" ", 1)
            source = re.sub(r"\\\{[A-Za-z_][A-Za-z0-9_]*\\\}", "[^/?#]+", re.escape(path))
            patterns.append((method, re.compile("^" + source + r"(\?.*)?$")))
        for method, path in (call for body in bodies for call in CALL.findall(body)):
            method_literal = re.fullmatch(r"'([A-Z]+)'", method.strip())
            path_literal = re.fullmatch(r"(['`])(/[^'`]*)\1", path.strip())
            if not method_literal or not path_literal:
                problems.append(f"{ident}: a call whose method or path is not written out: {method}, {path}")
                continue
            concrete = re.sub(r"\$\{[^}]*\}", "x", path_literal.group(2))
            if not any(m == method_literal.group(1) and p.match(concrete) for m, p in patterns):
                problems.append(f"{ident}: calls {method_literal.group(1)} {path_literal.group(2)}, not declared")
    return problems


def test_the_shipped_script_reaches_the_network_once_and_its_handlers_only_through_their_routes():
    text = SCRIPT.read_text(encoding="utf-8")
    assert handler_route_problems(text) == []
    assert [m.group(1) for m in NETWORK.finditer(text)] == ["fetch"]
    assert "const response = await fetch(`${base}${path}`, init);" in _handler_functions(text)["browserRequest"]
    assert ct.contract_problems() == []


def _with_handler(entry, function):
    text = SCRIPT.read_text(encoding="utf-8")
    text = text.replace(ct.BEGIN_MARKER + "\n", ct.BEGIN_MARKER + "\n" + entry + "\n", 1)
    return text.replace("    const HANDLERS = [", function + "\n\n    const HANDLERS = [", 1)


def test_the_static_route_check_reads_each_handlers_calls_against_its_routes():
    entry = "        { key: 'test.items', version: 1, routes: ['PUT /test/items/{n}', 'GET /test/items/{n}'], " \
            "run: moveItems },"
    good = """    async function moveItems(ctx) {
        await ctx.call('PUT', `/test/items/${ctx.task.id}`, { form: 'new' });
        await ctx.call('GET', '/test/items/7');
    }"""
    assert handler_route_problems(_with_handler(entry, good)) == []
    bad = {
        "an undeclared path": "await ctx.call('PUT', '/test/elsewhere/1', {});",
        "an undeclared method": "await ctx.call('DELETE', '/test/items/1');",
        "a path not written out": "const p = '/test/items/1'; await ctx.call('PUT', p, {});",
        "a method not written out": "const m = 'PUT'; await ctx.call(m, '/test/items/1', {});",
        "fetch": "await fetch('/test/items/1');",
        "the app's request": "await apiRequest('/test/items/1');",
        "a request object": "const x = new XMLHttpRequest();",
    }
    for case, line in bad.items():
        function = "    async function moveItems(ctx) {\n        " + line + "\n    }"
        assert handler_route_problems(_with_handler(entry, function)), case
    helpers = {
        "a helper that reaches the network":
            "    async function sendIt() {\n        await fetch('/test/items/1');\n    }\n",
        "a helper's undeclared call":
            "    async function putIt(ctx) {\n        await ctx.call('PUT', '/test/elsewhere/1', {});\n    }\n",
        "a helper's helper":
            "    async function deeper() {\n        await apiRequest('/x');\n    }\n"
            "    async function sendIt() {\n        await deeper();\n    }\n",
    }
    for case, helper in helpers.items():
        name = "putIt(ctx)" if "putIt" in helper else "sendIt()"
        function = helper + "    async function moveItems(ctx) {\n        await " + name + ";\n    }"
        assert handler_route_problems(_with_handler(entry, function)), case
    handed_over = "    async function moveItems(ctx) {\n        await Elsewhere.run(ctx);\n    }"
    assert handler_route_problems(_with_handler(entry, handed_over), {"Elsewhere": good}) == []
    for case, line in bad.items():
        assert handler_route_problems(_with_handler(entry, handed_over), {"Elsewhere": line}), case
    assert handler_route_problems(_with_handler(entry, "")) == [
        "('test.items', 1): its function moveItems is not declared in the script"]


def test_the_routes_a_handler_declares_are_the_routes_of_its_tasks_steps(monkeypatch, tmp_path):
    task = ct.ClientTask(key="test.items", version=1, trigger=ct.PRODUCT, mode=ct.BACKGROUND, scope=ct.SCOPE_USER,
                         needs=(), access_before_done=ct.OLD_WAY,
                         steps=(ct.TaskStep("write", ("PUT /test/items/{n}", "GET /test/items/{n}")),
                                ct.TaskStep("remove", ("DELETE /test/old/{n}",))),
                         audit=(), derive_done=lambda db, user_id=None, vault_id=None: False,
                         keeps_old_until_done=lambda db, unit: True)
    assert ct.step_routes(task) == frozenset(ROUTES)
    same = {("test.items", 1): frozenset(ROUTES)}
    assert ct.contract_problems([task], routes=same) == []
    fewer = {("test.items", 1): frozenset(ROUTES[:2])}
    more = {("test.items", 1): frozenset(ROUTES + ["GET /test/other"])}
    for routes, said in ((fewer, "[] more, ['DELETE /test/old/{n}'] missing"),
                         (more, "['GET /test/other'] more, [] missing")):
        assert ct.contract_problems([task], routes=routes) == [
            f"the browser handler of test.items version 1 declares routes that are not its steps': {said}"]
    script = tmp_path / "client_tasks.js"
    monkeypatch.setattr(ct, "BROWSER_HANDLERS_FILE", script)
    listed = ", ".join(f"'{r}'" for r in ROUTES)
    script.write_text(_with_handler(f"        {{ key: 'test.items', version: 1, routes: [{listed}], run: f }},", ""),
                      encoding="utf-8")
    assert ct.contract_problems([task]) == []
    script.write_text(_with_handler("        { key: 'test.items', version: 1, routes: ['GET /test/items/{n}'], "
                                    "run: f },", ""), encoding="utf-8")
    assert "declares routes that are not its steps'" in ct.contract_problems([task])[0]


def test_an_entry_without_its_routes_in_the_one_form_is_refused():
    text = SCRIPT.read_text(encoding="utf-8")
    for line in ("    { key: 'a.b', version: 1, run: f },",
                 "    { key: 'a.b', version: 1, routes: [], run: f },",
                 "    { key: 'a.b', version: 1, routes: [\"GET /a\"], run: f },",
                 "    { key: 'a.b', version: 1, routes: ['get /a'], run: f },",
                 "    { key: 'a.b', version: 1, routes: ['GET /a','GET /b'], run: f },",
                 "    { key: 'a.b', version: 1, routes: ['GET a'], run: f },"):
        with pytest.raises(ct.ClientTaskContractError):
            ct.parse_browser_routes(text.replace(ct.BEGIN_MARKER + "\n", ct.BEGIN_MARKER + "\n" + line + "\n", 1))
            pytest.fail(line)
    shipped = ct.parse_browser_routes(text)
    line = "    { key: 'a.b', version: 2, routes: ['GET /a/{id}', 'PUT /b'], run: f },"
    assert ct.parse_browser_routes(text.replace(ct.BEGIN_MARKER + "\n", ct.BEGIN_MARKER + "\n" + line + "\n", 1)) \
        == shipped | {("a.b", 2): frozenset({"GET /a/{id}", "PUT /b"})}


def test_the_runner_refuses_a_handler_without_its_routes(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks }) => {
    const refused = [];
    for (const routes of [undefined, [], ['get /a'], ['GET a'], 'GET /a']) {
        try { ClientTasks.createRunner({ handlers: [{ key: 'a.b', version: 1, routes, run: () => null }] }); }
        catch (err) { refused.push(String(routes)); }
    }
    return refused;
};
""")
    assert len(out["result"]) == 5


# ------------------------------------------------------------------------------------- the state for the views


def test_the_state_and_its_events_say_what_runs_what_blocks_and_what_needs_an_update(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const events = [];
    global.CustomEvent = class { constructor(name, init) { this.type = name; this.detail = init.detail; } };
    global.window = { dispatchEvent: (e) => events.push([e.type, e.detail.running, e.detail.blocking,
        Array.from(e.detail.tasks, (t) => t.status).join()]) };
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const slow = { key: 'test.items', version: 1, routes: %s, run: async (ctx) => { await gate; } };
    const s = server({ tasks: [%s, %s] });
    const runner = ClientTasks.createRunner({ handlers: [slow] });
    const run = runner.at('sign-in', { request: s.request });
    await new Promise((resolve) => setImmediate(resolve));
    const during = runner.state();
    release();
    await run;
    return { during, after: runner.state(), events };
};
""" % (json.dumps(ROUTES), _task(id="u0", key="test.newer"), _task(mode="blocking")))
    during, after = out["result"]["during"], out["result"]["after"]
    assert during["running"] is True and during["blocking"] is True and during["needsUpdate"] is True
    assert [t["status"] for t in during["tasks"]] == ["needs-update", "running"]
    assert set(during["tasks"][1]) == {"id", "key", "version", "scope", "mode", "vaultId", "status", "waitingFor",
                                       "itemsDone", "itemsTotal", "attempts", "lastErrorCode", "mismatch",
                                       "trigger", "needs", "accessBeforeDone", "text", "dropped", "blocks"}
    assert during["tasks"][1]["blocks"] is True and during["tasks"][0]["blocks"] is False
    assert during["tasks"][0]["dropped"] == "update" and during["tasks"][1]["dropped"] is None
    assert after["running"] is False and after["blocking"] is False
    assert [t["status"] for t in after["tasks"]] == ["needs-update", "done"]
    assert {e[0] for e in out["result"]["events"]} == {"dockvault:client-tasks"}
    assert out["result"]["events"][-1] == ["dockvault:client-tasks", False, False, "needs-update,done"]


def test_a_failure_after_the_lease_ran_out_is_reported_on_the_lease_renewed_first(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let clock = 0;
    let until = 120000;
    const s = server({ tasks: [%s],
        lease: (id, body) => { until = clock + 120000; return null; },
        progress: (id, body) => (clock >= until ? { status: 409, data: { code: 'lease_lost' } } : null) });
    const slow = async () => { clock += 130000; const e = new Error('write.timeout'); e.code = 'write.timeout';
                               throw e; };
    const runner = ClientTasks.createRunner({ handlers: [{ key: 'test.items', version: 1, routes: %s, run: slow }],
                                             now: () => clock });
    await runner.at('sign-in', { request: s.request });
    return { requests: s.requests, state: runner.state() };
};
""" % (_task(), json.dumps(ROUTES)))
    requests = out["result"]["requests"]
    assert _paths(requests) == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease", "POST /client-tasks/u1/lease",
                                "POST /client-tasks/u1/progress"]
    assert requests[2][2] == {"lease": "L1"}
    assert requests[3][2] == {"lease": "L1", "state": "failed", "error_code": "write.timeout"}
    [task] = out["result"]["state"]["tasks"]
    assert (task["status"], task["lastErrorCode"]) == ("failed", "write.timeout")


# The stand-in's answers to reads: every item reads back as written.
READS = ("Object.fromEntries([0, 1, 2, 3].map((n) => "
         "[`GET /test/items/${n}`, () => ({ status: 200, data: { form: 'new' } })]))")


def test_asked_too_often_the_same_request_goes_again_after_the_wait_the_server_names(tmp_path):
    """Nothing is counted a failure and nobody has to unlock again. A lock ends the wait at once, and the next unlock
    goes on. Mutations: the refusal handed to the handler, the wait not kept to, the wait not ended by a lock: each
    caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = {};
    for (const [name, status, retryAfter, lockAt] of [['often', 429, 7, 0], ['unnamed', 429, null, 0],
                                                      ['busy', 503, 3, 0], ['away', 502, null, 0],
                                                      ['late', 504, null, 0], ['locked', 429, 30, 2000]]) {
        let clock = 1000;
        let unlocked = true;
        let refuse = 3;
        const waited = [];
        const no = () => (refuse-- > 0 ? { status, data: null, retryAfter } : null);
        const s = server({ tasks: [%s], progress: () => no(), routes: %s });
        const runner = ClientTasks.createRunner({ handlers: [handler], now: () => clock, wait: async (ms) => {
            waited.push(ms); clock += ms; if (lockAt && clock >= 1000 + lockAt) unlocked = false; } });
        await runner.at('unlock', { request: s.request, unlocked: () => unlocked });
        seen[name] = { waited: clock - 1000, longest: Math.max(...waited), status: runner.state().tasks[0].status,
            reports: s.requests.filter(([, p]) => p.endsWith('/progress')).map(([, , b]) => b.state) };
        if (lockAt) {
            unlocked = true;
            refuse = 0;
            await runner.at('unlock', { request: s.request, unlocked: () => true });
            seen.after = { status: runner.state().tasks[0].status,
                leases: s.requests.filter(([, p]) => p.endsWith('/lease')).map(([, , b]) => b.lease) };
        }
    }
    return seen;
};
""" % (_task(needs=["unlocked-key"]), READS))
    seen = out["result"]
    went = ["running"] * 7 + ["done"]                       # three of them the first one again
    assert seen["often"] == {"waited": 21000, "longest": 1000, "status": "done", "reports": went}
    assert seen["unnamed"]["waited"] == 30000 and seen["unnamed"]["status"] == "done"
    assert seen["busy"] == {"waited": 9000, "longest": 1000, "status": "done", "reports": went}
    assert seen["away"] == seen["late"] == seen["unnamed"]
    assert seen["locked"] == {"waited": 2000, "longest": 1000, "status": "waiting", "reports": ["running"]}
    assert seen["after"] == {"status": "done", "leases": [None, "L1"]}


def test_a_write_the_server_is_too_busy_for_says_nothing_of_the_item(tmp_path):
    """Asked six times, and then no answer like any other. Mutation: the refusal handed to the handler, which takes it
    for the item's: caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let clock = 0;
    const s = server({ tasks: [%s], routes: { 'PUT /test/items/0': () => ({ status: 503, data: null }) } });
    const runner = ClientTasks.createRunner({ handlers: [handler], now: () => clock, later: () => () => {},
        wait: async (ms) => { clock += ms; } });
    await runner.at('unlock', { request: s.request });
    const state = runner.state();
    return { sent: s.requests.filter(([m]) => m === 'PUT').length, code: state.tasks[0].lastErrorCode,
        goesOn: state.goesOn };
};
""" % _task())
    assert out["result"] == {"sent": 6, "code": "network", "goesOn": True}


def test_a_server_that_is_busy_all_the_time_is_let_be(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let clock = 0;
    const s = server({ tasks: [%s], lease: () => ({ status: 503, data: null, retryAfter: 2 }) });
    const runner = ClientTasks.createRunner({ handlers: [handler], now: () => clock,
        wait: async (ms) => { clock += ms; } });
    await runner.at('unlock', { request: s.request });
    return { clock, sent: s.requests.length, status: runner.state().tasks[0].status };
};
""" % _task())
    assert out["result"] == {"clock": 10000, "sent": 7, "status": "stopped"}


def test_an_answer_that_is_lost_is_the_network_wherever_it_happens(tmp_path):
    """Once each: the list, the turn, a write, its read-back, the old form given up, a report, the last one. The unit is
    looked at again and done, and until then, also while it runs, the state says that it goes on. Mutations: a lost
    report the handler's fault, a lost read-back one that does not hold, only the next look counted: each caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = {};
    for (const [name, nth, method, end] of [['list', 0, 'GET', '/mine'], ['turn', 0, 'POST', '/lease'],
        ['write', 1, 'PUT', ''], ['read', 1, 'GET', ''], ['old', 1, 'DELETE', ''], ['report', 1, 'POST', '/progress'],
        ['last', 4, 'POST', '/progress']]) {
        const s = server({ tasks: [%s], routes: %s });
        let left = nth;
        let next = null;
        const request = async (m, path, body) => {
            const got = await s.request(m, path, body);
            if (m === method && path.endsWith(end) && (end || path.startsWith('/test/')) && left-- === 0) {
                throw new Error('Failed to fetch');
            }
            return got;
        };
        const runner = ClientTasks.createRunner({ handlers: [handler], later: (fn) => {
            next = fn; return () => { next = null; }; } });
        const said = [];
        const quiet = [];
        runner.subscribe((state) => { said.push(state.goesOn); if (state.running && !state.goesOn) quiet.push(1); });
        await runner.at('unlock', { request });
        const task = runner.state().tasks[0];
        const first = [task ? task.status : null, task ? task.lastErrorCode : null, runner.state().goesOn];
        const go = next;
        next = null;
        go();
        await runner.at('again', { request });
        seen[name] = [first, runner.state().tasks[0].status, runner.state().goesOn, said[said.length - 1],
            quiet.length];
    }
    return seen;
};
""" % (_task(), READS))
    ends = ["done", False, False, 0]
    network = ["failed", "network", True]
    assert out["result"] == {
        "list": [[None, None, True], *ends], "turn": [["stopped", None, True], *ends],
        **{name: [network, *ends] for name in ("write", "read", "old", "report", "last")}}


def test_after_three_failures_in_a_row_nothing_is_looked_at_again(tmp_path):
    """Until the person does something. Mutations: the count not looked at, one more or one less: each caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    let failed = 0;
    const s = server({ tasks: [%s], progress: (id, body) => (body.state === 'failed'
        ? { status: 200, data: { task: { state: 'failed', attempts: ++failed } } } : null),
        routes: { 'PUT /test/items/0': () => { throw new Error('Failed to fetch'); } } });
    let next = null;
    const runner = ClientTasks.createRunner({ handlers: [handler], later: (fn) => {
        next = fn; return () => { next = null; }; } });
    const seen = [];
    await runner.at('unlock', { request: s.request });
    for (let i = 0; i < 6; i++) {
        seen.push([failed, runner.state().goesOn]);
        if (!next) break;
        const go = next;
        next = null;
        go();
        await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return seen;
};
""" % _task())
    assert out["result"] == [[1, True], [2, True], [3, False]]


def test_a_run_leaves_the_person_a_part_of_what_the_account_may_ask(tmp_path):
    """Of a hundred requests a minute forty stay theirs: with fewer left, a run sends one a second. Mutations: no
    pause, a pause with enough left: each caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = [];
    for (const remaining of [90, 40, 39, 0, null]) {
        let clock = 0;
        const s = server({ tasks: [%s], routes: %s });
        const request = async (...args) => ({ ...await s.request(...args), limit: remaining === null ? null : 100,
            remaining });
        const runner = ClientTasks.createRunner({ handlers: [handler], now: () => clock,
            wait: async (ms) => { clock += ms; } });
        await runner.at('unlock', { request });
        seen.push([clock, s.requests.length, runner.state().tasks[0].status]);
    }
    return seen;
};
""" % (_task(), READS))
    # The list, the turn, four requests for each of four items, and the end.
    assert out["result"] == [[0, 19, "done"], [0, 19, "done"], [17000, 19, "done"], [17000, 19, "done"],
                             [0, 19, "done"]]


def test_a_page_that_is_loaded_again_goes_on_with_its_turn(tmp_path):
    """The turn is the server's for two minutes: without its id the person would be locked out of their own work.
    Mutations: the id not kept, kept after the end or after a sign-out: each caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const kept = new Map();
    const storage = () => ({ getItem: (k) => (kept.has(k) ? kept.get(k) : null), setItem: (k, v) => kept.set(k, v),
        removeItem: (k) => kept.delete(k) });
    let broken = true;
    let holder = null;
    const s = server({ tasks: [%s], routes: %s,
        lease: (id, body) => {
            if (holder && body.lease !== holder) return { status: 409, data: { code: 'lease_held' } };
            holder = holder || 'T1';
            return { status: 200, data: { lease: holder } };
        },
        progress: () => (broken ? { status: 500, data: null } : null) });
    const page = () => ClientTasks.createRunner({ handlers: [handler], storage });
    const first = page();
    await first.at('unlock', { request: s.request });
    const between = [...kept.values()];
    broken = false;
    const second = page();
    await second.at('unlock', { request: s.request });
    const left = kept.size;
    // Signed out in the middle, the turn is nobody's here.
    holder = null;
    broken = true;
    const third = page();
    await third.at('unlock', { request: s.request });
    const had = kept.size;
    third.clear();
    // Storage that refuses: the page's own memory does.
    const without = ClientTasks.createRunner({ handlers: [handler], storage: () => { throw new Error('refused'); } });
    holder = null;
    await without.at('unlock', { request: s.request });
    broken = false;
    await without.at('unlock', { request: s.request });
    return { first: first.state().tasks[0].status, between, second: second.state().tasks[0].status, left, had,
        cleared: kept.size, without: without.state().tasks[0].status };
};
""" % (_task(), READS))
    assert out["result"] == {"first": "stopped", "between": ['{"u1":"T1"}'], "second": "done", "left": 0, "had": 1,
                             "cleared": 0, "without": "done"}


def test_a_copy_of_the_tab_leaves_the_unit_to_the_first_one(tmp_path):
    """A copied tab has the turn's id too."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const asked = [];
    const s = server({ tasks: [%s] });
    const runner = ClientTasks.createRunner({ handlers: [handler],
        alone: async (id) => { asked.push(id); return undefined; } });
    await runner.at('unlock', { request: s.request });
    return { asked, sent: s.requests.length, status: runner.state().tasks[0].status };
};
""" % _task())
    assert out["result"] == {"asked": ["u1"], "sent": 1, "status": "elsewhere"}


def test_what_was_with_another_app_or_cut_off_is_looked_at_again(tmp_path):
    """Without the person doing anything, less and less often where it is in vain, and never after the sign-out.
    Mutations: nothing looked at again, always after the same time, the look not called off: each caught."""
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = {};
    const held = { lease: () => ({ status: 409, data: { code: 'lease_held' } }) };
    const cut = { progress: () => ({ status: 500, data: null }) };
    const lost = { routes: { 'PUT /test/items/0': () => { throw new Error('Failed to fetch'); } } };
    const refused = { progress: (id, body) => (body.state === 'failed'
        ? { status: 200, data: { task: { state: 'failed', attempts: 1 } } } : null),
        routes: { 'GET /test/items/0': () => ({ status: 200, data: { form: 'old' } }) } };
    for (const [name, options, live] of [['held', held, true], ['cut', cut, true], ['lost', lost, true],
        ['refused', refused, true], ['unlisted', { mine: { status: 503, data: null } }, true],
        ['old', { mine: { status: 404, data: null } }, true], ['gone', cut, false]]) {
        const s = server({ tasks: [%s], ...options });
        let next = null;
        const after = [];
        let signedIn = true;
        const runner = ClientTasks.createRunner({ handlers: [handler], later: (fn, ms) => {
            after.push(ms); next = fn; return () => { next = null; }; } });
        const request = async (...args) => { const got = await s.request(...args); signedIn = live; return got; };
        await runner.at('unlock', { request, live: () => signedIn });
        for (let i = 0; i < 5 && next; i++) {
            const go = next;
            next = null;
            go();
            await runner.at('again', { request, live: () => signedIn });    // the same run, waited for
        }
        seen[name] = after.map((ms) => ms / 1000);
        runner.clear();
        seen[name].push(next === null);
    }
    // What was cut off is done at the next look.
    const s = server({ tasks: [%s], routes: %s, lease: (id, body, n) => (n === 1 ? held.lease() : null) });
    let next = null;
    const runner = ClientTasks.createRunner({ handlers: [handler], later: (fn) => { next = fn; return () => {}; } });
    await runner.at('unlock', { request: s.request });
    const before = runner.state().tasks[0].status;
    const go = next;
    next = null;
    go();
    await new Promise((resolve) => setTimeout(resolve, 50));
    return { ...seen, before, then: runner.state().tasks[0].status, more: next !== null };
};
""" % (_task(), _task(), READS))
    r = out["result"]
    assert r["held"][0] == 125 and set(r["held"][:-1]) == {125}
    assert r["cut"][:4] == [125, 250, 500, 1000] and max(r["cut"][:-1]) == 1000
    assert r["lost"][0] == r["unlisted"][0] == 125
    assert r["refused"] == r["old"] == r["gone"] == [True]
    assert all(r[name][-1] is True for name in ("held", "cut", "lost", "unlisted"))
    assert (r["before"], r["then"], r["more"]) == ("elsewhere", "done", False)


def test_a_person_who_cannot_unlock_tells_the_server_and_the_next_sign_in_does_not_hold_them(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const s = server({ tasks: [%s], progress: (id, body) => (body.state === 'waiting'
        ? { status: 200, data: { cannot_meet: true, task: { state: 'waiting', mode: 'background',
                                                             last_error_code: 'needs.unlocked-key' } } } : null) });
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    await runner.at('sign-in', { request: s.request, unlocked: false });
    await runner.cannotMeet('u1');
    const told = runner.state().tasks[0];
    const sent = s.requests.slice();
    const again = server({ tasks: [%s] });
    const next = ClientTasks.createRunner({ handlers: [handler] });
    await next.at('sign-in', { request: again.request, unlocked: false });
    return { told, sent, next: next.state().tasks[0], nextSent: again.requests.length };
};
""" % (_task(mode="blocking", needs=["unlocked-key"]),
        _task(mode="background", needs=["unlocked-key"], state="waiting", last_error_code="needs.unlocked-key")))
    r = out["result"]
    assert _paths(r["sent"]) == ["GET /client-tasks/mine", "POST /client-tasks/u1/lease",
                                 "POST /client-tasks/u1/progress"]
    assert r["sent"][2][2] == {"lease": "L1", "state": "waiting", "error_code": "needs.unlocked-key"}
    assert (r["told"]["blocks"], r["told"]["dropped"], r["told"]["mode"]) == (False, "needs", "background")
    # Another page, at the next sign-in: the server's word, with nothing said on this page.
    assert (r["next"]["status"], r["next"]["blocks"], r["next"]["dropped"]) == ("waiting", False, "needs")
    assert r["nextSent"] == 1


def test_a_sign_out_forgets_that_the_person_could_not_unlock(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    await runner.at('sign-in', { request: server({ tasks: [%s] }).request, unlocked: false });
    const held = runner.state().tasks[0].blocks;
    await runner.cannotMeet('u1');
    const answered = runner.state().tasks[0].blocks;
    runner.clear();
    await runner.at('sign-in', { request: server({ tasks: [%s] }).request, unlocked: false });
    return { held, answered, again: runner.state().tasks[0] };
};
""" % (_task(mode="blocking", needs=["unlocked-key"]), _task(mode="blocking", needs=["unlocked-key"])))
    r = out["result"]
    assert (r["held"], r["answered"]) == (True, False)
    assert (r["again"]["status"], r["again"]["blocks"], r["again"]["dropped"]) == ("waiting", True, None)


def test_a_unit_finished_meanwhile_shows_as_the_server_says_it_finished(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const runner = ClientTasks.createRunner({ handlers: [handler] });
    const seen = [];
    for (const data of [{ code: 'finished', state: 'cancelled' }, { code: 'finished', state: 'skipped' },
                        { code: 'finished' }]) {
        const s = server({ tasks: [%s], lease: () => ({ status: 409, data }) });
        await runner.at('sign-in', { request: s.request });
        seen.push(runner.state().tasks[0].status);
    }
    return seen;
};
""" % _task())
    assert out["result"] == ["cancelled", "skipped", "done"]


def test_a_failure_is_reported_with_its_code_and_a_bad_code_as_the_handlers(tmp_path):
    out = _node(tmp_path, """
module.exports = async ({ ClientTasks, server }) => {
    const seen = [];
    for (const run of [(ctx) => ctx.fail('wrap.unreadable'), () => { throw new Error('Secret: x'); },
                       () => { const e = new Error('x'); e.code = 'Has Spaces'; throw e; }]) {
        const s = server({ tasks: [%s], progress: (id, body) => (body.state === 'failed'
            ? { status: 200, data: { task: { state: 'failed', attempts: 3, mode: 'background' } } } : null) });
        const runner = ClientTasks.createRunner({ handlers: [{ key: 'test.items', version: 1, routes: %s, run }] });
        await runner.at('sign-in', { request: s.request });
        seen.push({ last: s.requests[s.requests.length - 1][2], task: runner.state().tasks[0] });
    }
    return seen;
};
""" % (_task(mode="blocking"), json.dumps(ROUTES)))
    codes = [case["last"]["error_code"] for case in out["result"]]
    assert codes == ["wrap.unreadable", "handler.failed", "handler.failed"]
    for case in out["result"]:
        assert set(case["last"]) == {"lease", "state", "error_code"}
        assert (case["task"]["status"], case["task"]["attempts"], case["task"]["mode"]) == ("failed", 3, "background")


def test_a_token_renewal_keeps_a_run_going_with_the_new_token_and_a_new_session_stops_it(tmp_path):
    hook = _handler_functions(APP.read_text(encoding="utf-8"))["clientTasksAt"]
    out = _node(tmp_path, """
let authToken = 'tok';
let clientTasksSession = 0;
let isScopedTemp = false;
let sessionAccess = null;
const API_BASE = 'https://vault.test';
function zkKeyUnlocked() { return false; }
let given = [];
const ClientTasks = { at: (moment, options) => { given.push(options); } };
function clientTasksAt(moment) %s
module.exports = async (api) => {
    clientTasksAt('sign-in');
    const first = given[0];
    const seen = { start: first.live() };
    authToken = 'tok2';                                         // the session renewed its token
    seen.renewed = [first.live(), first.token()];
    clientTasksAt('unlock');
    seen.unlock = [first.live(), given[1].live()];
    clientTasksAt('sign-in');                                   // a new session
    seen.newSession = [first.live(), given[2].live()];
    authToken = null;
    seen.signedOut = given[2].live();
    const sent = [];
    global.fetch = async (url, init) => { sent.push(init.headers.Authorization);
        return { status: 200, json: async () => ({ tasks: [] }) }; };
    let token = 'a';
    await api.ClientTasks.at('sign-in', { base: '', token: () => token, live: () => true });
    token = 'b';
    await api.ClientTasks.at('unlock', { base: '', token: () => token, live: () => true });
    seen.sent = sent;
    return seen;
};
""" % hook)
    r = out["result"]
    assert r["start"] is True and r["renewed"] == [True, "tok2"] and r["unlock"] == [True, True]
    assert r["newSession"] == [False, True] and r["signedOut"] is False
    assert r["sent"] == ["Bearer a", "Bearer b"]
    logout = APP.read_text(encoding="utf-8").split("ClientTasks.clear(); } catch (_) {} }", 1)[1]
    assert logout.lstrip().startswith("clientTasksSession += 1;")


def test_the_apps_hook_sends_one_get_lets_a_404_go_unseen_and_never_holds_the_sign_in_up(tmp_path):
    # The app's own function, lifted from app.js as it is, with the page's globals it reads stood in.
    hook = _handler_functions(APP.read_text(encoding="utf-8"))["clientTasksAt"]
    out = _node(tmp_path, """
let ClientTasks;
let authToken = 'tok';
let clientTasksSession = 0;
let isScopedTemp = false;
let sessionAccess = null;
const API_BASE = 'https://vault.test';
function zkKeyUnlocked() { return false; }
function clientTasksAt(moment) %s
module.exports = async (api) => {
    ClientTasks = api.ClientTasks;
    const calls = [];
    global.fetch = async (url, init) => { calls.push([url, init.method]);
        return { status: 404, json: async () => ({ detail: 'Not Found' }) }; };
    const returned = clientTasksAt('sign-in');
    const sync = calls.length;
    await new Promise((resolve) => setTimeout(resolve, 20));
    const signIn = calls.splice(0);
    clientTasksAt('unlock');
    await new Promise((resolve) => setTimeout(resolve, 20));
    const unlock = calls.splice(0);
    isScopedTemp = true;
    clientTasksAt('sign-in');
    isScopedTemp = false;
    sessionAccess = { is_temp_session: true };
    clientTasksAt('sign-in');
    sessionAccess = null;
    authToken = null;
    clientTasksAt('sign-in');
    await new Promise((resolve) => setTimeout(resolve, 20));
    return { returned: returned === undefined, sync, signIn, unlock, temp: calls, state: ClientTasks.state() };
};
""" % hook)
    result = out["result"]
    assert result["returned"] is True and result["sync"] <= 1
    assert result["signIn"] == [["https://vault.test/client-tasks/mine", "GET"]]
    assert result["unlock"] == [["https://vault.test/client-tasks/mine", "GET"]]
    assert result["temp"] == [] and result["state"]["tasks"] == []
    assert out["console"] == []
