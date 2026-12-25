"""A sign-out the server did not answer is sent again while the page lives (static/js/app.js: _endServerSession,
_sendSignOut, _signOutAgain, _retryAfterMs and the page's "online" listener), run under Node: the shipped functions
lifted out verbatim, a fetch whose answers each test chooses, and timers on a clock the test moves.

Held here: a call that did not reach the server is sent again as soon as the browser is back online; one refused by the
sign-out's rate limit (429) or a server error is sent again after the wait the server asks for (Retry-After, in seconds
or as a date, between one second and five minutes), or else after 15 seconds, each further wait at least twice the last
and none longer than five minutes; the page stays for it, and says so; an answer the server gave (the session ended, or
a token it will not take) ends it; nothing is sent again once the token has run out; and the browser coming back online
while a call is on its way sends no second one. tests/test_ui_sign_out_ends_session.py holds the same in a real browser,
on a running stack (back online, and after Retry-After).
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _fn(name: str, before: str = "") -> str:
    """One top-level function of app.js, verbatim (without ``before``, its "async "), up to its closing brace."""
    start = JS.index(f"\n{before}function {name}(") + 1 + len(before)
    return JS[start:JS.index("\n}\n", start) + 3]


def _line(head: str) -> str:
    start = JS.index("\n" + head) + 1
    return JS[start:JS.index("\n", start) + 1]


def _block(head: str) -> str:
    """A top-level statement that starts with ``head``, up to its closing line."""
    start = JS.index("\n" + head) + 1
    return JS[start:JS.index("\n});\n", start) + 5]


SHIPPED = "".join(_line(f"const {name} =") for name in (
    "SIGN_OUT_WAIT_MS", "SIGN_OUT_PREFERENCES_MS", "SIGN_OUT_RETRY_FIRST_MS", "SIGN_OUT_RETRY_MOST_MS", "_preferenceSaves",
    "_signOutsOwed", "_signOutsOver", "SIGN_OUT_UNHEARD_MS", "SIGN_IN_WAIT_MS", "_signOutCalls",
)) + "".join(_fn(name) for name in (
    "_endServerSession", "_sendSignOut", "_signOutAgain", "_retryAfterMs", "_tokenClaims", "_signOutOver", "_sayStillOwed",
    "authHeaders", "_callSignOut",
)) + "let _signInsSending = 0;\nasync " + _fn("_signInFetch", "async ") + _block(
    "window.addEventListener('online',")

HARNESS = """
let now = 1700000000000;
const realNow = Date.now;
Date.now = () => now;
let timers = [];
const setTimeout = (fn, ms) => { const t = { at: now + ms, fn }; timers.push(t); return t; };
const clearTimeout = (t) => { timers = timers.filter((x) => x !== t); };
const listeners = {};
const window = { addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } };
const line = { hidden: true };             // the sentence on the sign-in screen
const document = { getElementById: (id) => (id === 'login-owed' ? line : null) };
const API_BASE = '';
const _tellOtherTabsSignedOut = () => {};
let waitingSentAt = [];
const _sendWaitingPreferences = () => { waitingSentAt.push(now - START); };
const sent = [];
const stopped = [];
let answers = [];
const fetch = (url, init) => {
  sent.push({ at: now - START, url, auth: (init.headers || {}).Authorization, keepalive: init.keepalive,
              body: init.body ?? null, type: (init.headers || {})['Content-Type'] ?? null });
  const a = answers.length ? answers.shift() : { status: 200 };
  if (a === 'offline') return Promise.reject(new TypeError('Failed to fetch'));
  if (a === 'pending') return new Promise((_, reject) => {
    if (init.signal) init.signal.addEventListener('abort', () => {
      stopped.push(now - START);
      reject(Object.assign(new Error('stopped'), { name: 'AbortError' }));
    });
  });
  const late = { status: a.status, headers: { get: () => null } };
  if (a.after) return new Promise((resolve) => setTimeout(() => resolve(late), a.after));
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
const said = () => !line.hidden;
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
const first = report(), told = [said()];
await advance(4000);
await online();
const after = report();
told.push(said());
await advance(600000);
console.log(JSON.stringify({ first, after, told, end: report(), auth: sent.map((s) => s.auth), kept: sent.every((s) => s.keepalive) }));
""")
    # The timers: the retry, and the one that says so of a call still without an answer.
    assert out["first"] == {"sent": [0], "owed": 1, "timers": 2}
    assert out["after"] == {"sent": [0, 4000], "owed": 0, "timers": 1}
    assert out["end"]["sent"] == [0, 4000]
    assert out["told"] == [True, False], "the sign-in screen says so until the vault has heard of it"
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


def test_a_busy_vault_is_asked_again_after_ever_longer_waits():
    """One that says "in 2 seconds" every time. Mutation: the server's wait taken as it is each time: caught."""
    out = _run(TOKEN + """
answers = Array(9).fill({ status: 503, retryAfter: '2' }).concat([{ status: 503, retryAfter: '7' }]);
_endServerSession(token);
await settle();
await advance(2000000);
console.log(JSON.stringify(report()));
""")
    gaps = [b - a for a, b in zip(out["sent"], out["sent"][1:])]
    assert gaps == [2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 300000, 300000], gaps
    assert out["owed"] == 0


def test_the_sign_out_is_over_once_the_server_has_answered_it_for_good_and_not_before():
    """The page is replaced when the sign-out is over (static/js/app.js logout), however long the vault is busy: a new
    page could not send it again, and would say nothing of it. A call without any answer is said after 15 seconds, and
    is over when the token has run out. Mutations: over 15 seconds after it was sent, as it was: caught; a call without
    an answer not said: caught."""
    out = _run(TOKEN + """
answers = [{ status: 503, retryAfter: '5' }, { status: 200 }];
let overAt = null;
_endServerSession(token).then(() => { overAt = now - START; });
await settle();
const first = overAt;
await advance(600000);
const retried = overAt;
// Answered later than that.
let lateAt = null;
const START2 = now;
answers = [{ status: 503, retryAfter: '20' }, { status: 200 }];
const late = tokenFor({ sub: 'w', session_token: 'u', exp: Math.floor((now + 3600000) / 1000) });
_endServerSession(late).then(() => { lateAt = now - START2; });
await settle();
await advance(18000);
const saidLate = said();
await advance(600000);
const lateSent = report().sent.length;
// A call without an answer.
answers = ['pending'];
let neverAt = null;
const START3 = now;
const other = tokenFor({ sub: 'v', session_token: 't', exp: Math.floor((now + 3600000) / 1000) });
_endServerSession(other).then(() => { neverAt = now - START3; });
await settle();
await advance(14000);
const saidNever = [said()];
await advance(586000);
saidNever.push(said());
console.log(JSON.stringify({ first, retried, late: lateAt, lateSent, saidLate, never: neverAt, saidNever }));
""")
    assert out["first"] is None
    assert out["retried"] == 5000
    assert (out["late"], out["saidLate"]) == (20000, True)
    assert out["lateSent"] == 4          # 2 for the first token, 2 for the late one
    assert (out["never"], out["saidNever"]) == (None, [False, True])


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


def test_a_change_waiting_behind_a_hanging_save_is_sent_a_second_into_the_sign_out_and_never_after_it():
    """What waits behind a preference save that hangs is sent while the session still lets it in; a sign-out that was
    sent before that second is over asks for nothing."""
    out = _run(TOKEN + """
answers = [{ status: 200 }, { status: 200 }];
_preferenceSaves.add(new Promise(() => {}));
_endServerSession(token);
await advance(20000);
const hung = { waiting: waitingSentAt, signOut: sent.map((s) => s.at) };
waitingSentAt = []; _preferenceSaves.clear();
const began = now;
_preferenceSaves.add(new Promise((resolve) => setTimeout(resolve, 400)));
_endServerSession(tokenFor({ sub: 'u', session_token: 'b', exp: Math.floor((now + 3600000) / 1000) }));
await advance(20000);
console.log(JSON.stringify({ hung, quick: { waiting: waitingSentAt, signOut: sent[1].at - (began - START) } }));
""")
    assert out["hung"] == {"waiting": [1000], "signOut": [3000]}
    assert out["quick"] == {"waiting": [], "signOut": 400}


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
    # And of its reason the other tabs are told only what the person did not choose.
    assert "_endServerSession(endingToken, callsEnding, asked, asked ? '' : _reasonCode(reason))" in JS
    assert "const asked = _signOutAskedFor(how);" in JS


def test_a_sign_in_waits_for_a_sign_out_on_its_way_and_never_longer_than_three_seconds():
    """A sign-out's answer removes the session cookie by its name: after a sign-in's answer it would remove the new
    session's. The sign-in is sent once the sign-out is answered; one still unanswered after three seconds is stopped
    first; and with none on its way the sign-in goes at once."""
    out = _run(TOKEN + """
const signIn = async (first) => {
  answers = first ? [first, { status: 200 }] : [{ status: 200 }];
  const before = sent.length, began = now - START, stops = stopped.length;
  const exp = Math.floor((now + 3600000) / 1000);
  if (first) _endServerSession(tokenFor({ sub: 'u', session_token: 's' + before, exp }));
  await settle();
  _signInFetch('/auth/login', { method: 'POST' });
  await advance(5000);
  const login = sent.slice(before).find((s) => s.url === '/auth/login');
  return { login: login.at - began, stopped: stopped.slice(stops).map((t) => t - began),
           left: _signOutCalls.size, sending: _signInsSending };
};
console.log(JSON.stringify([await signIn(null), await signIn({ status: 200, after: 1200 }), await signIn('pending')]));
""")
    assert out == [{"login": 0, "stopped": [], "left": 0, "sending": 0},
                   {"login": 1200, "stopped": [], "left": 0, "sending": 0},
                   {"login": 3000, "stopped": [3000], "left": 0, "sending": 0}]


def test_a_sign_out_stopped_by_a_sign_in_is_sent_again_as_soon_as_that_is_over():
    """The sign-in stopped it, not the server: it is not left for the fifteen seconds a call that did not reach the
    server waits. Until it is answered the page is still to be replaced, under the hands of the person who mistyped
    the password and is typing it again. Never beside the sign-in, which is answered here after 2.5 seconds."""
    out = _run(TOKEN + """
answers = ['pending', { status: 401, after: 2500 }, { status: 401 }];
_endServerSession(token);
await settle();
_signInFetch('/auth/login', { method: 'POST' });
await advance(14000);
console.log(JSON.stringify({ sent: sent.map((s) => [s.url, s.at]), stopped, owed: _signOutsOwed.size }));
""")
    assert out["stopped"] == [3000] and out["owed"] == 0
    assert [url for url, _ in out["sent"]] == ["/auth/sign-out", "/auth/login", "/auth/sign-out"]
    login, again = out["sent"][1][1], out["sent"][2][1]
    assert login == 3000 and login + 2500 <= again <= login + 3500, out


@pytest.mark.parametrize("waiting", [True, False], ids=["replacement put off", "replacement still to come"])
def test_the_page_after_a_failed_sign_in_says_why_it_failed(waiting):
    """Whether the sign-out was over before the sign-in failed (the replacement was put off for it) or is over only
    after (the sign-in stopped it), the new page has what the sign-in screen said."""
    out = _run("""
let _signingIn = true, _replaceWhenSignInEnds = %s, _endedReason = '', asked = 0;
let _replaceAttempt = () => { asked += 1; };
""" % json.dumps(waiting) + _fn("_signInEnded") + """
_signInEnded('Invalid username or password');
console.log(JSON.stringify({ reason: _endedReason, asked, signingIn: _signingIn }));
""")
    assert out == {"reason": "Invalid username or password", "asked": 1 if waiting else 0, "signingIn": False}


def test_a_failed_sign_in_with_no_sign_out_before_it_replaces_nothing():
    out = _run("""
let _signingIn = true, _replaceWhenSignInEnds = false, _endedReason = '', _replaceAttempt = null;
""" + _fn("_signInEnded") + """
_signInEnded('Invalid username or password');
console.log(JSON.stringify({ reason: _endedReason, signingIn: _signingIn }));
""")
    assert out == {"reason": "", "signingIn": False}


def test_no_sign_out_is_sent_while_a_sign_in_is():
    out = _run(TOKEN + """
answers = [{ status: 200, after: 2500 }, { status: 200 }];
_signInFetch('/auth/login', { method: 'POST' });
await settle();
_endServerSession(token);
await advance(6000);
console.log(JSON.stringify(sent.map((s) => [s.url, s.at])));
""")
    assert out == [["/auth/login", 0], ["/auth/sign-out", 3000]]


def test_every_way_to_sign_in_on_the_page_waits_so():
    """Every route that answers with a session, as the page calls it at a sign-in. The set-up's own sender sends the
    acknowledgement so while a sign-in is held, and as any other request from Your account. The route list is the
    server's: a new one that opens a session must be added here and sent so."""
    api = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    opens, route = [], None
    for line in api.splitlines():
        if line.startswith("@app.post("):
            route = line.split('"')[1]
        elif line.startswith("async def _redeem_a_sign_in_code("):
            route = None                    # of the two routes that call it, below
        elif route and ("session_answer(request" in line or "return _login_answer(request" in line
                        or "return await _redeem_a_sign_in_code(" in line):
            opens.append(route)
    sent_so = ["/auth/login", "/auth/passkeys/sign-in/verify", "/auth/second-factor/verify",
               "/auth/second-factor/passkey/verify", "/users/me/passkeys/register/verify"]
    others = ["/users/me/second-factor/recovery/acknowledge", "/auth/session/extend"]
    one_time_codes = ["/auth/sso/quiet/finish", "/auth/finish"]         # of a sign-in with nothing pressed, and of any other
    assert set(opens) == {*sent_so, *one_time_codes, *others}, opens
    assert JS.count(" _signInFetch(`${API_BASE}${quiet ? '%s' : '%s'}`" % tuple(one_time_codes)) == 1
    assert not any(f"{path}`" in JS for path in one_time_codes)
    for path in sent_so:
        assert JS.count(f" fetch(`${{API_BASE}}{path}`") == 0, path
        assert JS.count(f" _signInFetch(`${{API_BASE}}{path}`") == 1, path
    assert "const resp = await (preAuthToken ? _signInFetch : fetch)(url, init);" in JS


def test_the_token_an_earlier_release_stored_is_signed_out_with_its_notices_kept():
    """The first page load after the upgrade ends the session whose token the page kept in the browser's storage.
    Nobody asked for that sign-out: the devices that sign-in turned notices on for keep them, as after any other."""
    start = JS.index("authToken = storage.getItem('authToken');")
    node = shutil.which("node")
    done = subprocess.run([node, "-"], capture_output=True, text=True, encoding="utf-8", timeout=60, input="""
const kept = { authToken: 'aaa.bbb.ccc', authTokenAt: '1' };
const storage = { getItem: (k) => kept[k] ?? null, removeItem: (k) => { delete kept[k]; } };
const window = { location: { origin: 'https://vault.example' } };
const isSessionMarker = (t) => t.startsWith('session.');
const sent = [];
const fetch = (url, init) => {
  sent.push([url, init.method, init.headers.Authorization, init.body]);
  return Promise.resolve({});
};
let authToken;
""" + JS[start:JS.index("\n}\n", start) + 3] + "console.log(JSON.stringify({ sent, kept, authToken }));")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {
        "sent": [["https://vault.example/auth/sign-out", "POST", "Bearer aaa.bbb.ccc", '{"notices":"keep"}']],
        "kept": {}, "authToken": None}
