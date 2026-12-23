"""Preference saves reach the account in the order they were made (static/js/app.js: saveUserPreference and what
goes with it), run under Node: the shipped section lifted out verbatim, a fetch whose answers each test gives in
the order it chooses, and a stand-in for the server that keeps whichever PUT reaches it last, as the real one does.

Held here: two quick changes of a table's sort leave the later one on the account even when the server would take
the newer request first; one PUT is on its way at a time; changes made while it is wait, merged key by key (the later
value wins), and go as one PUT once it is answered or has failed; each change's promise, and its place among the
saves a sign-out waits for, last until its own PUT is answered; a page that closes sends what waits at once,
keepalive; a change waiting for one session is never sent with another's token; and a lone save is sent at once,
as before. The vault list's order (key, direction, grouping) is saved the same way, and no other code of the page
sends a PUT of the preferences. tests/test_ui_tables.py holds the sort kept across a reload in a real browser, on a
running stack, and tests/test_ui_vault_sorting.py the vault list's order kept when the first save is answered late.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")

END = "window.saveUserPreference = saveUserPreference;\n"


def _section() -> str:
    """From the comment above saveUserPreference to the line that puts it on window, verbatim."""
    start = APP.index("// Persist a UI preference change to the server")
    return APP[start:APP.index(END, start) + len(END)]


def _auth_headers() -> str:
    """The page's authHeaders, verbatim: the section sends its session with it (a Bearer header for a token, as these
    tests use; the session named for a marker, whose token is in the cookie)."""
    start = APP.index("function authHeaders(token) {")
    return APP[start:APP.index("\n}\n", start) + 3]


HARNESS = r"""
const API_BASE = '/api';
let authToken = 'token-a';
const _preferenceSaves = new Set();
const listeners = {};
const window = { addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } };
const server = {};       // what the account holds: each PUT that reaches it is merged in, the last one winning
const requests = [];     // every PUT sent, in the order it was sent
const pending = [];      // the PUTs on their way, not answered yet
const stopped = [];      // what the page stopped on its way: it does not reach the server
let mostAtOnce = 0;
const fetch = (url, init) => {
    const r = { url, method: init.method, keepalive: init.keepalive, auth: init.headers.Authorization,
                type: init.headers['Content-Type'], body: JSON.parse(init.body) };
    requests.push(r);
    return new Promise((resolve, reject) => {
        r.arrive = () => { Object.assign(server, r.body); resolve({ ok: true, status: 200 }); };
        r.fail = () => reject(new TypeError('Failed to fetch'));
        init.signal.addEventListener('abort', () => {
            pending.splice(pending.indexOf(r), 1);
            stopped.push(r.body);
            reject(new DOMException('stopped', 'AbortError'));
        });
        pending.push(r);
        mostAtOnce = Math.max(mostAtOnce, pending.length);
    });
};
const settle = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
// The server takes the newest PUT on its way first, each time: the order that lost the later sort.
async function newestFirst() {
    while (pending.length) { pending.pop().arrive(); await settle(); }
}
async function oldestFirst() {
    while (pending.length) { pending.shift().arrive(); await settle(); }
}
const pageHides = () => (listeners.pagehide || []).forEach((fn) => fn({ persisted: false }));
const ASC = JSON.stringify({ users: { col: 'user', dir: 'asc' } });
const DESC = JSON.stringify({ users: { col: 'user', dir: 'desc' } });
"""


def _run(script: str, more: str = "") -> dict:
    """``more``: further code of the page (and what it needs) put after the section, before the script."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    page = HARNESS + _auth_headers() + _section() + more
    done = subprocess.run([node, "-"], input=page + "\n(async () => {\n" + script + "\n})();\n",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


ASC = json.dumps({"users": {"col": "user", "dir": "asc"}}, separators=(",", ":"))
DESC = json.dumps({"users": {"col": "user", "dir": "desc"}}, separators=(",", ":"))


def test_two_quick_sorts_leave_the_later_one_on_the_account_whatever_order_the_server_would_take_them_in():
    out = _run("""
saveUserPreference({ tables: ASC });      // the first click on the header
saveUserPreference({ tables: DESC });     // the second, before the first is answered
await newestFirst();
console.log(JSON.stringify({ server, mostAtOnce, bodies: requests.map((r) => r.body) }));
""")
    assert out["server"] == {"tables": DESC}, "the earlier sort reached the account last"
    assert out["mostAtOnce"] == 1
    assert out["bodies"] == [{"tables": ASC}, {"tables": DESC}]


def test_changes_made_while_a_save_is_on_its_way_go_as_one_put_merged_key_by_key():
    out = _run("""
const mine = { tables: 'B' };
saveUserPreference({ tables: 'A' });                  // on its way
saveUserPreference(mine);
saveUserPreference({ density: 'compact' });
saveUserPreference({ tables: 'C', theme: 'dark' });
saveUserPreference({ theme: 'light' });
const sentAtOnce = requests.length;
await newestFirst();
console.log(JSON.stringify({ sentAtOnce, bodies: requests.map((r) => r.body), server, mine }));
""")
    assert out["sentAtOnce"] == 1
    assert out["bodies"] == [{"tables": "A"}, {"tables": "C", "density": "compact", "theme": "light"}]
    assert out["server"] == {"tables": "C", "density": "compact", "theme": "light"}
    assert out["mine"] == {"tables": "B"}, "a merge must not change the object a caller passed"


def test_a_failed_save_does_not_hold_up_the_next_one():
    out = _run("""
const first = saveUserPreference({ density: 'compact' });
saveUserPreference({ density: 'comfortable' });
let firstGave = 'nothing yet';
first.then((v) => { firstGave = v === undefined ? 'undefined' : 'a value'; });
const sentAtOnce = requests.length;
pending.shift().fail();
await settle();
const afterTheFailure = requests.length;
await newestFirst();
console.log(JSON.stringify({ sentAtOnce, afterTheFailure, firstGave, server, held: _preferenceSaves.size }));
""")
    assert out == {"sentAtOnce": 1, "afterTheFailure": 2, "firstGave": "undefined",
                   "server": {"density": "comfortable"}, "held": 0}


def test_a_waiting_change_is_answered_and_let_go_only_when_its_own_put_is():
    out = _run("""
const p1 = saveUserPreference({ ui: 'v2' });
const p2 = saveUserPreference({ theme: 'dark' });
const p3 = saveUserPreference({ accent: 'rose' });
const done = [];
p1.then(() => done.push(1)); p2.then(() => done.push(2)); p3.then(() => done.push(3));
let signOutMayGo = false;                     // what _endServerSession waits for before it signs out
Promise.allSettled(Array.from(_preferenceSaves)).then(() => { signOutMayGo = true; });
const heldAtFirst = _preferenceSaves.size;
pending.shift().arrive();
await settle();
const afterFirst = { done: done.slice(), held: _preferenceSaves.size, out: pending.length, signOutMayGo };
pending.shift().arrive();
await settle();
const afterSecond = { done: done.slice(), held: _preferenceSaves.size, out: pending.length, signOutMayGo };
console.log(JSON.stringify({ samePromise: p2 === p3, heldAtFirst, afterFirst, afterSecond }));
""")
    assert out["samePromise"] is True
    assert out["heldAtFirst"] == 2
    assert out["afterFirst"] == {"done": [1], "held": 1, "out": 1, "signOutMayGo": False}
    assert out["afterSecond"] == {"done": [1, 2, 3], "held": 0, "out": 0, "signOutMayGo": True}


def test_a_page_that_closes_sends_what_waits_at_once_and_nothing_twice():
    out = _run("""
saveUserPreference({ tables: ASC });          // on its way, not answered before the page closes
saveUserPreference({ tables: DESC });
const beforeHide = requests.length;
pageHides();
const afterHide = requests.map((r) => ({ body: r.body, keepalive: r.keepalive }));
// The page comes back (the back-and-forward cache): a change then waits for both PUTs still on their way.
saveUserPreference({ density: 'compact' });
const afterRestore = requests.length;
pending.shift().arrive(); await settle();
const oneAnswered = requests.length;
pending.shift().arrive(); await settle();
const bothAnswered = requests.map((r) => r.body);
await oldestFirst();
pageHides();
console.log(JSON.stringify({ beforeHide, afterHide, afterRestore, oneAnswered, bothAnswered,
                             total: requests.length, held: _preferenceSaves.size }));
""")
    assert out["beforeHide"] == 1
    assert out["afterHide"] == [{"body": {"tables": ASC}, "keepalive": True},
                                {"body": {"tables": DESC}, "keepalive": True}]
    assert out["afterRestore"] == 2 and out["oneAnswered"] == 2
    assert out["bothAnswered"] == [{"tables": ASC}, {"tables": DESC}, {"density": "compact"}]
    assert out["total"] == 3 and out["held"] == 0


def test_a_change_waiting_for_one_session_is_never_sent_with_another_sessions_token():
    out = _run("""
saveUserPreference({ theme: 'dark' });        // token-a, on its way
saveUserPreference({ accent: 'rose' });       // token-a, waits
authToken = 'token-b';                        // another session on this page
saveUserPreference({ accent: 'sky' });        // token-b, waits on its own
saveUserPreference({ density: 'compact' });   // merged with token-b's
authToken = null;                             // signed out: nothing is sent
let signedOut = 'pending';
saveUserPreference({ theme: 'light' }).then((v) => { signedOut = v === undefined ? 'resolved' : 'a value'; });
const sentAtOnce = requests.length;
await oldestFirst();
console.log(JSON.stringify({ sentAtOnce, signedOut,
                             sent: requests.map((r) => ({ auth: r.auth, body: r.body })), mostAtOnce }));
""")
    assert out["sentAtOnce"] == 1 and out["signedOut"] == "resolved" and out["mostAtOnce"] == 1
    assert out["sent"] == [
        {"auth": "Bearer token-a", "body": {"theme": "dark"}},
        {"auth": "Bearer token-a", "body": {"accent": "rose"}},
        {"auth": "Bearer token-b", "body": {"accent": "sky", "density": "compact"}},
    ]


def test_a_change_waiting_behind_a_save_that_hangs_goes_with_it_before_the_session_ends():
    """At a sign-out the change that waits is sent with what the hanging save holds, the later value winning, and the
    hanging one is stopped. Everything the sign-out waited for is then answered."""
    out = _run("""
saveUserPreference({ theme: 'dark', density: 'compact' });     // hangs
saveUserPreference({ theme: 'light' });                        // waits behind it
const waitedFor = Promise.allSettled(Array.from(_preferenceSaves));
_sendWaitingPreferences();
await settle();
const now = { sent: requests.map((r) => ({ body: r.body, auth: r.auth, keepalive: r.keepalive })), stopped,
              out: pending.length };
await newestFirst();
await waitedFor;
console.log(JSON.stringify({ now, server, held: _preferenceSaves.size, total: requests.length }));
""")
    assert out["now"]["sent"][1] == {"body": {"theme": "light", "density": "compact"}, "auth": "Bearer token-a",
                                     "keepalive": True}
    assert out["now"]["stopped"] == [{"theme": "dark", "density": "compact"}] and out["now"]["out"] == 1
    assert out["server"] == {"theme": "light", "density": "compact"}
    assert out["held"] == 0 and out["total"] == 2


def test_a_save_that_hangs_alone_is_not_stopped_and_not_sent_twice_at_a_sign_out():
    out = _run("""
saveUserPreference({ theme: 'dark' });
_sendWaitingPreferences();
await settle();
console.log(JSON.stringify({ total: requests.length, stopped, out: pending.length }));
""")
    assert out == {"total": 1, "stopped": [], "out": 1}


def test_another_sessions_save_on_its_way_is_neither_stopped_nor_mixed_in_at_a_sign_out():
    out = _run("""
saveUserPreference({ theme: 'dark' });        // token-a, on its way
authToken = 'token-b';
saveUserPreference({ accent: 'sky' });        // token-b, waits
_sendWaitingPreferences();
await settle();
console.log(JSON.stringify({ sent: requests.map((r) => ({ auth: r.auth, body: r.body })), stopped }));
""")
    assert out == {"stopped": [], "sent": [{"auth": "Bearer token-a", "body": {"theme": "dark"}},
                                           {"auth": "Bearer token-b", "body": {"accent": "sky"}}]}


def test_a_lone_save_is_sent_at_once_as_before():
    out = _run("""
const saving = saveUserPreference({ hide_note_text: 'on' });
const r = requests[0];
const now = { count: requests.length, url: r.url, method: r.method, keepalive: r.keepalive, auth: r.auth,
              type: r.type, body: r.body, held: _preferenceSaves.size };
pending.shift().arrive();
const answer = await saving;
console.log(JSON.stringify({ now, answer, held: _preferenceSaves.size }));
""")
    assert out["now"] == {"count": 1, "url": "/api/users/me/preferences", "method": "PUT", "keepalive": True,
                          "auth": "Bearer token-a", "type": "application/json", "body": {"hide_note_text": "on"},
                          "held": 1}
    assert out["answer"] == {"ok": True, "status": 200}
    assert out["held"] == 0


# --------------------------------------------------------------------------- the vault list's order

VAULT_ORDER_START = "// Persist to the account, and to localStorage as an immediate local fallback."
VAULT_ORDER_END = "// Reflect state into the controls and wire them exactly once."


def _vault_order_section() -> str:
    """The vault list's save of its order (persistVaultOrderPrefs and what it calls of its own), verbatim."""
    start = APP.index(VAULT_ORDER_START)
    return APP[start:APP.index(VAULT_ORDER_END, start)]


VAULT_ORDER = r"""
const state = { vaultSort: 'name', vaultSortDir: 'asc', vaultFavGroup: 'first' };
const stored = {};
const localStorage = {
    setItem(k, v) { stored[k] = String(v); },
    getItem(k) { return k in stored ? stored[k] : null; },
};
// The page's apiRequest as far as a PUT goes, so that a section sending with it runs here as well: the session's
// token and the body, sent at once.
async function apiRequest(endpoint, options) {
    return fetch(`${API_BASE}${endpoint}`, { method: options.method, body: options.body,
        headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${authToken}` } });
}
// Longer than any wait the page may put before it sends a save.
const later = () => new Promise((resolve) => setTimeout(resolve, 300));
"""


def _vault_order(script: str) -> dict:
    return _run(script, VAULT_ORDER + _vault_order_section())


def _triple(sort, direction, group):
    return {"vault_sort": sort, "vault_sort_dir": direction, "vault_fav_group": group}


def test_two_choices_of_the_vault_lists_order_a_moment_apart_leave_the_later_one_on_the_account():
    """Each choice sends the whole order (key, direction, grouping): sent side by side, the earlier could reach the
    server last and bring the earlier direction back. The two go one after the other, whatever order the server
    would take them in."""
    out = _vault_order("""
state.vaultSort = 'created';
persistVaultOrderPrefs();                 // the first choice: the key
await later();
state.vaultSortDir = 'desc';
persistVaultOrderPrefs();                 // a moment later the direction, before the first save is answered
await later();
const onTheirWay = pending.length;
await newestFirst();
console.log(JSON.stringify({ server, mostAtOnce, onTheirWay, stored,
                             sent: requests.map((r) => ({ body: r.body, auth: r.auth, url: r.url })) }));
""")
    assert out["server"] == _triple("created", "desc", "first"), "the earlier choice reached the account last"
    assert out["onTheirWay"] == 1 and out["mostAtOnce"] == 1
    assert out["sent"] == [
        {"body": _triple("created", "asc", "first"), "auth": "Bearer token-a", "url": "/api/users/me/preferences"},
        {"body": _triple("created", "desc", "first"), "auth": "Bearer token-a", "url": "/api/users/me/preferences"},
    ]
    assert out["stored"] == {"vaultSort": "created", "vaultSortDir": "desc", "vaultFavGroup": "first"}, \
        "this browser's own copy is written at once, as before"


def test_a_choice_of_the_vault_lists_order_goes_at_once_and_one_made_as_the_page_closes_is_not_lost():
    """A lone choice is sent at once, keepalive; one made while it is on its way waits, and goes at once, keepalive,
    when the page closes: nothing waits on a timer that a closing page would never run."""
    out = _vault_order("""
state.vaultFavGroup = 'last';
persistVaultOrderPrefs();
const atOnce = requests.map((r) => ({ body: r.body, keepalive: r.keepalive }));
state.vaultSort = 'size';
persistVaultOrderPrefs();
const beforeHide = requests.length;
pageHides();
console.log(JSON.stringify({ atOnce, beforeHide,
                             afterHide: requests.map((r) => ({ body: r.body, keepalive: r.keepalive })) }));
""")
    assert out["atOnce"] == [{"body": _triple("name", "asc", "last"), "keepalive": True}]
    assert out["beforeHide"] == 1
    assert out["afterHide"] == [{"body": _triple("name", "asc", "last"), "keepalive": True},
                                {"body": _triple("size", "asc", "last"), "keepalive": True}]


def test_the_only_put_of_the_preferences_in_the_page_is_the_one_saveUserPreference_sends():
    """Every save of a preference goes through saveUserPreference: a PUT sent from anywhere else would not wait for
    the one on its way and could land after a later change. Read from the code, comments gone."""
    puts = []
    for path in sorted((ROOT / "static" / "js").glob("*.js")):
        code = strip_comments(path.read_text(encoding="utf-8"))
        for found in re.finditer(r"users/me/preferences", code):
            statement = code[found.start():code.index(";", found.end())]
            if "'PUT'" not in statement and '"PUT"' not in statement:
                continue
            enclosing = re.findall(r"function\s+([A-Za-z_$][\w$]*)\s*\(", code[:found.start()])
            puts.append((path.name, enclosing[-1] if enclosing else None))
    assert puts == [("app.js", "_putPreferences")], puts
