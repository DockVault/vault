"""A sign-out the server did not answer is sent again while the page lives (static/js/app.js: _endServerSession,
_sendSignOut, _signOutAgain, _retryAfterMs and the page's "online" listener), run under Node: the shipped functions
lifted out verbatim, a fetch whose answers each test chooses, and timers on a clock the test moves.

Held here: a call that did not reach the server is sent again as soon as the browser is back online; one refused
by the sign-out's rate limit (429) or a server error is sent again after the wait the server asks for (Retry-After,
in seconds or as a date, between one second and five minutes), or else after a wait that doubles from 15 seconds
to five minutes; an answer the server gave (the session ended, or a token it will not take) ends it; nothing is sent
again once the token has run out; and the browser coming back online while a call is on its way sends no second
one. tests/test_ui_sign_out_ends_session.py holds the same in a real browser, on a running stack (back online, and
after Retry-After).
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _fn(name: str) -> str:
    """One top-level function of app.js, verbatim, up to its closing brace."""
    start = JS.index(f"\nfunction {name}(") + 1
    return JS[start:JS.index("\n}\n", start) + 3]


def _line(head: str) -> str:
    start = JS.index("\n" + head) + 1
    return JS[start:JS.index("\n", start) + 1]


def _block(head: str) -> str:
    """A top-level statement that starts with ``head``, up to its closing line."""
    start = JS.index("\n" + head) + 1
    return JS[start:JS.index("\n});\n", start) + 5]


SHIPPED = "".join(_line(f"const {name} =") for name in (
    "SIGN_OUT_WAIT_MS", "SIGN_OUT_RETRY_FIRST_MS", "SIGN_OUT_RETRY_MOST_MS", "_preferenceSaves", "_signOutsOwed",
    "_signOutsOver", "SIGN_OUT_REPLACE_CAP_MS",
)) + "".join(_fn(name) for name in (
    "_endServerSession", "_sendSignOut", "_signOutAgain", "_retryAfterMs", "_tokenClaims", "_signOutOver",
    "authHeaders",
)) + _block("window.addEventListener('online',")

HARNESS = """
let now = 1700000000000;
const realNow = Date.now;
Date.now = () => now;
let timers = [];
const setTimeout = (fn, ms) => { const t = { at: now + ms, fn }; timers.push(t); return t; };
const clearTimeout = (t) => { timers = timers.filter((x) => x !== t); };
const listeners = {};
const window = { addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } };
const API_BASE = '';
const _tellOtherTabsSignedOut = () => {};
const sent = [];
let answers = [];
const fetch = (url, init) => {
  sent.push({ at: now - START, url, auth: init.headers.Authorization, keepalive: init.keepalive,
              body: init.body ?? null, type: init.headers['Content-Type'] ?? null });
  const a = answers.length ? answers.shift() : { status: 200 };
  if (a === 'offline') return Promise.reject(new TypeError('Failed to fetch'));
  if (a === 'pending') return new Promise(() => {});
  return Promise.resolve({ status: a.status, headers: { get: (k) => (k === 'Retry-After' ? (a.retryAfter ?? null) : null) } });
};
const START = now;
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64').replace(/=+$/, '').replace(/\\+/g, '-').replace(/\\//g, '_');
const tokenFor = (claims) => b64({ alg: 'HS256' }) + '.' + b64(claims) + '.signature';
const settle = async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); };
async function advance(ms) {
  const end = now + ms;
  for (;;) {
    timers.sort((a, b) => a.at - b.at);
    const t = timers[0];
    if (!t || t.at > end) break;
    timers.shift();
    now = t.at;
    t.fn();
    await settle();
  }
  now = end;
  await settle();
}
const online = async () => { (listeners.online || []).forEach((fn) => fn()); await settle(); };
const report = () => ({ sent: sent.map((s) => s.at), owed: _signOutsOwed.size, timers: timers.length });
"""


def _run(script: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=HARNESS + SHIPPED + "\n(async () => {\n" + script + "\n})();\n",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


TOKEN = "const token = tokenFor({ sub: 'u', session_token: 's', exp: Math.floor((now + 3600000) / 1000) });\n"


def test_a_sign_out_sent_while_offline_is_sent_again_when_the_browser_is_back_online():
    out = _run(TOKEN + """
answers = ['offline', { status: 200 }];
_endServerSession(token);
await settle();
const first = report();
await advance(4000);
await online();
const after = report();
await advance(600000);
console.log(JSON.stringify({ first, after, end: report(), auth: sent.map((s) => s.auth), kept: sent.every((s) => s.keepalive) }));
""")
    # The timers: the retry, and the latest the page waits for the sign-out before it is replaced (the cap).
    assert out["first"] == {"sent": [0], "owed": 1, "timers": 2}
    assert out["after"] == {"sent": [0, 4000], "owed": 0, "timers": 1}
    assert out["end"]["sent"] == [0, 4000]
    assert out["kept"] is True and set(out["auth"]) == {out["auth"][0]} and out["auth"][0].startswith("Bearer ")


@pytest.mark.parametrize("retry_after, wait", [("2", 2000), ("0", 1000), ("99999", 300000), ("soon", 15000),
                                               (None, 15000), ("date+3", 3000)])
def test_a_refused_sign_out_is_sent_again_after_the_wait_the_server_asks_for(retry_after, wait):
    value = "new Date(now + 3000).toUTCString()" if retry_after == "date+3" else json.dumps(retry_after)
    for status in (429, 503, 502, 408):
        out = _run(TOKEN + f"""
answers = [{{ status: {status}, retryAfter: {value} }}, {{ status: 200 }}];
_endServerSession(token);
await settle();
await advance(600000);
console.log(JSON.stringify(report()));
""")
        assert out == {"sent": [0, wait], "owed": 0, "timers": 0}, (status, retry_after, out)


def test_without_a_wait_asked_for_the_wait_doubles_from_15_seconds_to_5_minutes():
    out = _run(TOKEN + """
answers = Array(9).fill('offline');
_endServerSession(token);
await settle();
await advance(2000000);
console.log(JSON.stringify(report()));
""")
    gaps = [b - a for a, b in zip(out["sent"], out["sent"][1:])]
    assert gaps[:7] == [15000, 30000, 60000, 120000, 240000, 300000, 300000], gaps


@pytest.mark.parametrize("status", [200, 401, 400, 404])
def test_an_answer_the_server_gave_is_not_sent_again(status):
    out = _run(TOKEN + f"""
answers = [{{ status: {status} }}];
_endServerSession(token);
await settle();
await online();
await advance(600000);
console.log(JSON.stringify(report()));
""")
    assert out == {"sent": [0], "owed": 0, "timers": 0}


def test_nothing_is_sent_again_once_the_token_has_run_out():
    out = _run("""
const token = tokenFor({ sub: 'u', session_token: 's', exp: Math.floor((now + 20000) / 1000) });
answers = Array(9).fill('offline');
_endServerSession(token);
await settle();
await advance(600000);
await online();
console.log(JSON.stringify(report()));
""")
    # Tried at once, again after 15 s (before it ran out), and at 45 s (after): that failure is the last.
    assert out == {"sent": [0, 15000, 45000], "owed": 0, "timers": 0}


def test_the_browser_back_online_while_a_call_is_on_its_way_sends_no_second_one():
    out = _run(TOKEN + """
answers = ['pending'];
_endServerSession(token);
await settle();
await online();
await online();
console.log(JSON.stringify(report()));
""")
    assert out["sent"] == [0]


def test_the_sign_out_is_over_once_the_server_has_answered_it_for_good_or_at_the_cap():
    """The page is replaced when the sign-out is over (static/js/app.js logout): not while it is still owed, but at the
    latest SIGN_OUT_REPLACE_CAP_MS (15 s) after it was sent; the call is still sent again after that while the page
    lives."""
    out = _run(TOKEN + """
answers = [{ status: 503, retryAfter: '5' }, { status: 200 }];
let overAt = null;
_endServerSession(token).then(() => { overAt = now - START; });
await settle();
const first = overAt;
await advance(600000);
const retried = overAt;
// Answered after the cap: over at the cap, and sent again all the same.
let lateAt = null;
const START2 = now;
answers = [{ status: 503, retryAfter: '20' }, { status: 200 }];
const late = tokenFor({ sub: 'w', session_token: 'u', exp: Math.floor((now + 3600000) / 1000) });
_endServerSession(late).then(() => { lateAt = now - START2; });
await advance(600000);
const lateSent = report().sent.length;
// A call that is never answered: over at the cap too.
answers = ['pending'];
let neverAt = null;
const START3 = now;
const other = tokenFor({ sub: 'v', session_token: 't', exp: Math.floor((now + 3600000) / 1000) });
_endServerSession(other).then(() => { neverAt = now - START3; });
await advance(600000);
console.log(JSON.stringify({ first, retried, late: lateAt, lateSent, never: neverAt }));
""")
    assert out["first"] is None
    assert out["retried"] == 5000
    assert out["late"] == 15000
    assert out["lateSent"] == 4          # 2 for the first token, 2 for the late one: the retry outlives the cap
    assert out["never"] == 15000


def test_a_sign_out_waiting_for_a_preference_save_is_owed_before_it_is_sent():
    """A sign-out put off for a preference save still on its way is owed at once, so a page that goes early (a sign-in
    on it, app.js _replaceAfterSignIn) sends it too; once sent, it is sent once."""
    out = _run(TOKEN + """
answers = [{ status: 200 }];
let release;
_preferenceSaves.add(new Promise((resolve) => { release = resolve; }));
_endServerSession(token);
await settle();
const parked = report();
// What a page that goes early does with what it owes.
_signOutsOwed.forEach((owed, t) => { if (!owed.sending) _sendSignOut(t); });
await settle();
const flushed = report();
release();
await advance(600000);
console.log(JSON.stringify({ parked, flushed, end: report() }));
""")
    assert out["parked"]["sent"] == [] and out["parked"]["owed"] == 1
    assert out["flushed"]["sent"] == [0] and out["flushed"]["owed"] == 0
    assert out["end"]["sent"] == [0]


def test_a_sign_out_waits_for_the_end_of_a_call_sent_as_the_page_signs_out():
    """logout hangs up a call (or leaves a group call) and hands its request to _endServerSession: the sign-out is
    sent once the vault has answered it, so the session still lets it in (sent first, the end would be refused 401 and
    the other side would wait for the call to go silent); an answer that never comes holds it SIGN_OUT_WAIT_MS at
    most, and a call's end that failed holds it no longer than one answered. Nothing to wait for (no call): at once."""
    out = _run(TOKEN + """
answers = [{ status: 200 }, { status: 200 }, { status: 200 }, { status: 200 }];
const after = (ms, fail) => new Promise((resolve, reject) => setTimeout(() => (fail ? reject(new Error('x')) : resolve()), ms));
const sentAt = [];
const cases = [() => [after(1200)], () => [new Promise(() => {})], () => [after(800, true), null], () => [null]];
for (const waits of cases) {
  const before = sent.length;
  const began = now;
  const t = tokenFor({ sub: 'u' + before, session_token: 's' + before, exp: Math.floor((now + 3600000) / 1000) });
  _endServerSession(t, waits());
  await advance(20000);
  sentAt.push(sent.length > before ? sent[before].at - (began - START) : null);
}
console.log(JSON.stringify(sentAt));
""")
    assert out == [1200, 3000, 800, 0]


def test_a_sign_out_nobody_asked_for_says_so_every_time_it_is_sent_and_one_the_person_asked_for_does_not():
    """The devices of a session that ran out or was refused keep getting notices, without names, until the sign-in's
    renewal limit: the page says so in the sign-out's body, also when it sends it again. The person's own sign-out
    says nothing more than its token, and the server stops them at once. logout() tells which it is."""
    out = _run(TOKEN + """
answers = ['offline', { status: 200 }, { status: 200 }];
_endServerSession(token);
await settle();
await online();
const asked = tokenFor({ sub: 'u', session_token: 't', exp: Math.floor((now + 3600000) / 1000) });
_endServerSession(asked, null, true);
await settle();
console.log(JSON.stringify(sent.map((s) => [s.url, s.body, s.type])));
""")
    keep = ["/auth/sign-out", '{"notices":"keep"}', "application/json"]
    assert out == [keep, keep, ["/auth/sign-out", None, None]]
    assert "_endServerSession(endingToken, callsEnding, asked)" in JS and "const asked = _signOutAskedFor(how);" in JS
