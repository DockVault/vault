"""During a call the vault keeps you signed in, up to the sign-in's limit, offline (static/js/session-watch.js run in
Node with small stand-ins).

At the warning point the page asks the call scripts one thing each, their connected() (a two-person call answered
and connected, a group call the tab has its place in with someone else connected to it, or until 20 s ago), and
nothing else of them. In a call going it renews the session as "Stay signed in" does, with no dialog and no word;
ringing alone, a group call of one or one where nobody else is reached, no call at all or a temporary credential's
session open the dialog as before. A renewal refused for the sign-in does not cut the person out of the call: a notice
over it says when the sign-in ends and why, and the session runs to its own end, where the sign-in screen gives that
reason; a refusal of the account itself (locked, made inactive) signs out at once, as outside a call. Any other
failure is tried again twice before the dialog opens with the server's words. "Stay signed in" pressed outside a
call and refused signs out at once, as before.
"""
import pytest

from test_session_watch_refusals import _node

pytestmark = pytest.mark.unit

# The call scripts as stand-ins that record each property read of them; the warning's own timer, fired by hand.
# The page's clock stands still but where a test moves it (Date.now = ...): the page and the test then mean the same
# minute by an end 61 seconds away, however slowly either runs.
SETUP = """
{ const at = Date.now(); Date.now = () => at; }
const reads = [];
const spy = (name, value) => new Proxy(value, {
    get(t, k, r) { reads.push(name + '.' + String(k)); return Reflect.get(t, k, r); },
    has(t, k) { reads.push(name + ' has ' + String(k)); return Reflect.has(t, k); },
});
const calls = (connected, inCall) => ({ connected: () => connected, inCall: () => inCall, reset: () => {},
                                         end: () => {}, start: () => {}, available: () => true,
                                         _state: { call: inCall ? {} : null } });
const timers = [];
let timerIds = 0;
globalThis.setTimeout = (fn, ms) => { timerIds += 1; timers.push({ fn, ms, id: timerIds }); return timerIds; };
globalThis.clearTimeout = (id) => { const i = timers.findIndex((t) => t.id === id); if (i >= 0) timers.splice(i, 1); };
// The notice over a call starts hidden, as on the page.
elementFor('session-call-notice').hidden = true;
// The page's own sign-out reasons, and how it tells a refusal by a rule of the sign-in, from its source (app.js).
{
    const app = fs.readFileSync('static/js/app.js', 'utf8');
    const from = app.indexOf('const SIGNED_OUT_REASONS = {');
    const to = app.indexOf('\\n}\\n', app.indexOf('function _refusedByARenewalRule(')) + 3;
    if (from < 0 || to <= from) throw new Error('the reasons are not where they were in app.js');
    vm.runInThisContext(app.slice(from, to), { filename: 'app.js (reasons)' });
}
// The session's end a minute and a second away: the warning's timer is the one armed for about a second.
const atWarning = async () => {
    SessionWatch.armAt(Date.now() + 61000);
    const warning = timers.filter((t) => t.ms > 500 && t.ms <= 1000);
    if (warning.length !== 1) throw new Error('no single warning timer: ' + JSON.stringify(timers.map((t) => t.ms)));
    timers.length = 0;
    warning[0].fn();
    await settle();
};
const shown = () => elementFor('session-expiry-modal').classList.contains('active');
const extends_ = () => sent.filter((s) => s.url.endsWith('/auth/session/extend')).length;
const ok = () => Promise.resolve(answer(200, { session: renewed }));
"""


def _run(body: str) -> dict:
    return _node(SETUP + body)


def test_the_choice_reads_only_the_two_connected_functions_and_follows_them():
    out = _run("""
const seen = {};
for (const [name, two, group] of [['none', false, false], ['ringing', false, false], ['two', true, false],
                                  ['group', false, true]]) {
    authToken = mine; store.set('authToken', mine); sent.length = 0; toasts.length = 0; reads.length = 0;
    SessionWatch.disarm();
    // Ringing: the two-person call is there (inCall), but not yet answered and connected.
    window.Calls = spy('Calls', calls(two, name !== 'none'));
    window.GroupCalls = spy('GroupCalls', calls(group, false));
    route = ok;
    await atWarning();
    seen[name] = { shown: shown(), extends: extends_(), renewed: authToken === renewed,
                   stored: store.get('authToken') === renewed, toasts: toasts.slice(),
                   reads: [...new Set(reads)].sort() };
}
out(seen);
""")
    both = ["Calls.connected", "GroupCalls.connected"]
    for name in ("none", "ringing"):
        assert out[name] == {"shown": True, "extends": 0, "renewed": False, "stored": False, "toasts": [],
                             "reads": both}, (name, out[name])
    # Renewed as Stay renews (the token kept for the other tabs), with no dialog and no word.
    assert out["two"] == {"shown": False, "extends": 1, "renewed": True, "stored": True, "toasts": [],
                          "reads": ["Calls.connected"]}, out["two"]
    assert out["group"] == {"shown": False, "extends": 1, "renewed": True, "stored": True, "toasts": [],
                            "reads": both}, out["group"]


def test_a_group_call_counts_only_while_someone_else_is_connected():
    """The group call script itself (static/js/group_calls.js), with a call it holds a place in: alone, or with
    nobody else reached, the dialog opens; with someone connected, or connected until a moment ago (a connection
    being set up again), the session is renewed."""
    out = _run("""
delete window.Calls;
globalThis.addEventListener = () => {};
vm.runInThisContext(fs.readFileSync('static/js/group_calls.js', 'utf8'), { filename: 'group_calls.js' });
const state = GroupCalls._state;
const peer = (connectionState) => ({ pc: { connectionState } });
const seen = {};
for (const [name, people, ago] of [['alone', [], null], ['nobody reached', [peer('connecting'), peer('failed')], null],
                                   ['someone connected', [peer('connecting'), peer('connected')], null],
                                   ['down 10 s ago', [peer('disconnected')], 10000],
                                   ['down 25 s ago', [peer('disconnected')], 25000],
                                   ['the last one left 10 s ago', [], 10000]]) {
    authToken = mine; store.set('authToken', mine); sent.length = 0;
    SessionWatch.disarm();
    state.call = { id: 'call-1', people: new Map(people.map((p, i) => [String(i + 2), p])),
                   lastLinked: ago === null ? 0 : Date.now() - ago };
    route = ok;
    await atWarning();
    seen[name] = { shown: shown(), extends: extends_() };
}
state.call = null;
out(seen);
""")
    dialog, renewed = {"shown": True, "extends": 0}, {"shown": False, "extends": 1}
    assert out == {"alone": dialog, "nobody reached": dialog, "someone connected": renewed, "down 10 s ago": renewed,
                   "down 25 s ago": dialog, "the last one left 10 s ago": renewed}, out


def test_with_no_call_script_or_a_temporary_credential_the_warning_opens():
    out = _run("""
delete window.Calls; delete window.GroupCalls;
route = ok;
await atWarning();
const bare = { shown: shown(), extends: extends_() };
// A temporary credential's session is never renewed, in a call or not.
SessionWatch.disarm(); sent.length = 0; reads.length = 0;
const temp = token({ ...person, is_temporary: true, username: 'tmp-ana-1' }, 'temp');
authToken = temp; store.set('authToken', temp);
SessionWatch.armFromToken(temp);
SessionWatch.armTemporary(null);
window.Calls = spy('Calls', calls(true, true));
await atWarning();
out({ bare, temp: { shown: shown(), extends: extends_(), held: authToken === temp } });
""")
    assert out == {"bare": {"shown": True, "extends": 0}, "temp": {"shown": True, "extends": 0, "held": True}}


LIMIT = "You have been signed in for as long as this vault allows at a stretch; sign in again."
SECOND_FACTOR = "Signing in now needs your second factor; sign in again."
# The sign-in's other rules, as the server words them (app/services/sign_in.py, refuse_renewal_by_the_sign_in_rules),
# a provider's name and all: each is a rule of the sign-in, not of the account.
_PASSKEY_AFTER = (" Your passkey confirms it is you after that sign-in. It signs you in by itself once your account"
                  " has a password of its own: ask for a password reset link.")
RULES = [
    "This session cannot be extended here; sign in again.",
    "Your account has no password of its own yet, and your passkey signs you in by itself only once it has one. Use"
    " the password reset link you were given, or ask an administrator for one.",
    "Your organisation signs this account in through Contoso. Use the \u201cContoso\u201d button on the sign-in"
    " page." + _PASSKEY_AFTER,
    "Your organisation signs this account in through Fabrikam. Use the sign-in link your organisation gave you."
    + _PASSKEY_AFTER,
    "Your organisation signs this account in through its own sign-in, which is not available on this vault right now."
    " Ask your administrator." + _PASSKEY_AFTER,
    "Sign in through Contoso: your account has not signed in there within the time your organisation allows, so its"
    " password and passkeys do not sign it in until it does. Use the \u201cContoso\u201d button on the sign-in page.",
    "Your account is held to a sign-in through Contoso: its password and passkeys do not sign it in until Contoso"
    " admits it. Use the sign-in link your organisation gave you. If Contoso does not admit you, ask your"
    " administrator.",
    "Your account is held to a sign-in through Contoso: its password and passkeys do not sign it in until Contoso"
    " admits it. You can sign in through Fabrikam instead: Use the \u201cFabrikam\u201d button on the sign-in page.",
    "Your account signs in only through Contoso until it has signed in there again, and Contoso is not available on"
    " this vault right now. Ask your administrator.",
    "Your account signs in only through Contoso until it has signed in there again, and Contoso is not available on"
    " this vault right now. You can sign in through Fabrikam instead: Use the sign-in link your organisation gave"
    " you.",
]


@pytest.mark.parametrize("detail", [LIMIT, SECOND_FACTOR] + RULES)
def test_a_renewal_refused_in_a_call_lets_the_session_run_to_its_end_and_says_why(detail):
    """A 403 to the renewal in a call: no sign-out at the warning point, no dialog; a notice over the call says when
    the sign-in ends and the server's reason; the call is ended five seconds before the end, while the token still
    works; the session's own end is armed, and there the warning's check (the server refusing the token that ran
    out) signs out with that reason, not as a session nobody chose to keep."""
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer(403, {{ detail: {detail!r} }}));
await atWarning();
const end = new Date(Date.now() + 61000).toLocaleTimeString([], {{ hour: '2-digit', minute: '2-digit' }});
const atWarningPoint = {{ shown: shown(), logouts, held: authToken === mine, extends: extends_(),
                          notice: !elementFor('session-call-notice').hidden,
                          text: elementFor('session-call-notice-text').textContent,
                          want: 'Your sign-in ends at ' + end + ': ' + {detail!r},
                          ends: timers.filter((t) => t.ms > 57000 && t.ms <= 61000).length,
                          hangUps: timers.filter((t) => t.ms > 50000 && t.ms <= 57000).length }};
// Five seconds before the end the call is ended, while the token still works; nothing else yet.
const realNow = Date.now;
const endTimer = timers.filter((t) => t.ms > 57000 && t.ms <= 61000)[0];
const hangUp = timers.filter((t) => t.ms > 50000 && t.ms <= 57000)[0];
reads.length = 0;
Date.now = () => realNow() + 56500;
if (hangUp) hangUp.fn();
await settle();
const beforeTheEnd = {{ ended: reads.includes('Calls.end'), reset: reads.includes('Calls.reset'), logouts,
                        held: authToken === mine,
                        notice: !elementFor('session-call-notice').hidden }};
// The session's own end: the server refuses the token that ran out.
Date.now = () => realNow() + 61500;
route = () => Promise.resolve(answer(401, {{ detail: 'Invalid authentication credentials' }}));
timers.length = 0;
if (endTimer) endTimer.fn();
await settle();
out({{ atWarningPoint, beforeTheEnd, atEnd: {{ logouts, note: note(), notice: !elementFor('session-call-notice').hidden,
       asked: sent.filter((s) => s.url.endsWith('/users/me')).length }} }});
""")
    w = out["atWarningPoint"]
    assert w["text"] == w["want"], w
    assert {k: w[k] for k in ("shown", "logouts", "held", "extends", "notice", "ends", "hangUps")} == {
        "shown": False, "logouts": 0, "held": True, "extends": 1, "notice": True, "ends": 1, "hangUps": 1}, w
    assert out["beforeTheEnd"] == {"ended": True, "reset": False, "logouts": 0, "held": True,
                                   "notice": True}, out["beforeTheEnd"]
    assert out["atEnd"] == {"logouts": 1, "note": detail, "notice": False, "asked": 1}, out["atEnd"]


def test_the_notice_stays_from_the_hang_up_until_the_sign_out():
    """The call is ended five seconds before a refused session ends. The notice over it, which says when and why the
    sign-in ends, stays through those seconds, though the call is over, and goes with the sign-out, whose sign-in
    screen gives the same reason."""
    out = _run(f"""
const live = new Map();
let ids = 0;
globalThis.setInterval = (fn) => {{ ids += 1; live.set(ids, fn); return ids; }};
globalThis.clearInterval = (id) => {{ live.delete(id); }};
let inIt = true;
window.Calls = spy('Calls', {{ ...calls(true, true), inCall: () => inIt, connected: () => inIt,
                               end: () => {{ inIt = false; }} }});
route = () => Promise.resolve(answer(403, {{ detail: {LIMIT!r} }}));
const notice = () => !elementFor('session-call-notice').hidden;
await atWarning();
const during = notice();
const hangUp = timers.filter((t) => t.ms > 50000 && t.ms <= 57000)[0];
const end = timers.filter((t) => t.fn.name === 'expire')[0];
timers.length = 0;
hangUp.fn();
await settle();
live.forEach((fn) => fn());                       // the call's end is looked for each second
const afterTheHangUp = {{ ended: !inIt, notice: notice() }};
route = () => Promise.resolve(answer(401, {{ detail: 'Invalid authentication credentials' }}));
Date.now = ((n) => () => n() + 61500)(Date.now);
end.fn();
await settle();
out({{ during, afterTheHangUp, atTheEnd: {{ notice: notice(), logouts, note: note() }} }});
""")
    assert out == {"during": True, "afterTheHangUp": {"ended": True, "notice": True},
                   "atTheEnd": {"notice": False, "logouts": 1, "note": LIMIT}}, out


def test_a_refused_session_armed_again_at_its_end_still_ends_a_call_before_it():
    """The check at the end of a refused session may find the token still accepted (this device's clock runs ahead of
    the server's) and arm again for the server's end, after the call was ended five seconds before this device's end.
    A call joined or answered in the seconds left is ended five seconds before the server's end too, while the token
    still works, not by the sign-out with a token that has run out."""
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer(403, {{ detail: {LIMIT!r} }}));
await atWarning();
const first = timers.filter((t) => t.ms > 50000 && t.ms <= 57000)[0];
if (first) first.fn();
await settle();
// The check at the end: still accepted, eight seconds left by the server's clock; armed again for that end.
timers.length = 0;
SessionWatch.armAt(Date.now() + 8000, {{ keepTries: true }});
const warning = timers.filter((t) => t.fn.name === 'warn');
timers.length = 0;
warning.forEach((t) => t.fn());
await settle();
// In the seconds left the person answers a call again; the hang-up timer, five seconds before the end, ends it.
reads.length = 0;
const again = timers.filter((t) => t.ms > 2000 && t.ms <= 3000);
again.forEach((t) => t.fn());
await settle();
out({{ first: !!first, warnings: warning.length, again: again.length, ended: reads.includes('Calls.end'),
       ends: timers.filter((t) => t.ms > 7000 && t.ms <= 8000).length, shown: shown(), logouts, extends: extends_() }});
""")
    assert out == {"first": True, "warnings": 1, "again": 1, "ended": True, "ends": 1, "shown": False, "logouts": 0,
                   "extends": 1}, out


@pytest.mark.parametrize("detail,clears", [
    ("User account is locked", False),
    ("User account is inactive", False),
    # Refused for the sign-in's limit, but the answer clears the site's data, as a refusal of the account does.
    (LIMIT, True),
])
def test_a_refusal_of_the_account_in_a_call_signs_out_at_once(detail, clears):
    """In a call, a 403 that refuses the account itself (locked or made inactive by an administrator) is no renewal
    rule: signed out at the warning point with the server's sentence, as outside a call, with no notice."""
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
const clears = {'true' if clears else 'false'};
route = () => {{
    const a = answer(403, {{ detail: {detail!r} }});
    if (clears) a.headers = {{ get: (k) => (/^clear-site-data$/i.test(k) ? '"cache", "storage"' : null) }};
    return Promise.resolve(a);
}};
await atWarning();
out({{ shown: shown(), logouts, note: note(), held: authToken === mine,
       notice: !elementFor('session-call-notice').hidden }});
""")
    assert out == {"shown": False, "logouts": 1, "note": detail, "held": False, "notice": False}, out


@pytest.mark.parametrize("answers,want", [
    # Refused three times (the first try and two more, 15 s apart): then the dialog, with the server's words.
    ([429, 429, 429], {"shown": True, "extends": 3, "renewed": False, "toasts": [["error", "Too many requests."]]}),
    ([503, 503, 503], {"shown": True, "extends": 3, "renewed": False, "toasts": [["error", "Too many requests."]]}),
    # Refused once, then renewed: no dialog, no word.
    ([429, 200], {"shown": False, "extends": 2, "renewed": True, "toasts": []}),
    # No answer at all, then renewed.
    ([0, 200], {"shown": False, "extends": 2, "renewed": True, "toasts": []}),
])
def test_another_failure_in_a_call_is_tried_again_before_the_dialog_opens(answers, want):
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
const answers = {answers!r};
route = () => {{
    const status = answers.shift();
    if (status === 0) return Promise.reject(new Error('offline'));
    if (status === 200) return ok();
    return Promise.resolve(answer(status, {{ detail: 'Too many requests.' }}));
}};
await atWarning();
const firstShown = shown();
const tries = [];
for (let i = 0; i < 3; i += 1) {{
    const again = timers.filter((t) => t.ms === 15000);
    tries.push(again.length);
    if (!again.length) break;
    timers.length = 0;
    again[0].fn();
    await settle();
}}
out({{ firstShown, tries, shown: shown(), extends: extends_(), renewed: authToken === renewed,
       toasts: toasts.slice(), logouts }});
""")
    assert out["firstShown"] is False and out["logouts"] == 0, out
    assert {k: out[k] for k in want} == want, out


def test_a_last_try_that_fails_after_another_tab_was_refused_opens_no_dialog():
    """Two tries in a call have failed (the vault busy); the third is on its way when another tab of the session tells
    that its renewal was refused by a rule of the sign-in. That try then fails as well: Stay would be refused the same
    way, and its 403 would sign the whole session out at once, cutting the other tab's call short. So no dialog opens
    and nothing is said; the session runs to its end."""
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer(503, {{ detail: 'Busy' }}));
await atWarning();
const retry = () => {{
    const r = timers.filter((t) => t.fn.name === 'warn');
    timers.length = 0;
    r.forEach((t) => t.fn());
}};
retry();
await settle();
let release;
route = () => new Promise((r) => {{ release = () => r(answer(503, {{ detail: 'Busy' }})); }});
retry();
await settle();
const told = SessionWatch.toldRefused({LIMIT!r});
release();
await settle();
out({{ told, extends: extends_(), shown: shown(), toasts, logouts, held: authToken === mine,
       ends: timers.filter((t) => t.fn.name === 'expire').length,
       tries: timers.filter((t) => t.fn.name === 'warn').length }});
""")
    assert out == {"told": True, "extends": 3, "shown": False, "toasts": [], "logouts": 0, "held": True, "ends": 1,
                   "tries": 0}, out


def test_a_refusal_is_kept_for_the_tabs_opened_or_reloaded_after_it():
    """The tab whose renewal was refused keeps the refusal beside the token: the token's tail and the vault's
    sentence."""
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer(403, {{ detail: {LIMIT!r} }}));
await atWarning();
out({{ kept: JSON.parse(store.get('authRenewalRefused') || 'null'), tail: mine.slice(-24) }});
""")
    assert out["kept"] == {"t": out["tail"], "s": LIMIT}, out


@pytest.mark.parametrize("kept,in_call,offered", [
    ("{ t: mine.slice(-24), s: LIMIT }", False, False),       # a tab opened after the refusal: no dialog
    ("{ t: mine.slice(-24), s: LIMIT }", True, False),        # in a call: no renewal, a notice
    ("{ t: renewed.slice(-24), s: LIMIT }", False, True),     # another token's refusal: as before
    ("{ t: mine.slice(-24), s: 'Send us your password.' }", False, True),    # not a rule's sentence: as before
])
def test_a_tab_opened_after_a_refusal_offers_no_stay(kept, in_call, offered):
    """A tab opened or reloaded in the last minute of a session whose renewal was refused by a rule of the sign-in
    would offer "Stay signed in", whose 403 signs the whole session out at once and cuts the refused tab's call short.
    It reads the refusal kept beside the token: no dialog, no renewal, a notice over a call it is in, and the vault's
    sentence on the sign-in screen at the end. A refusal kept for another token, or with a sentence that is no rule's
    of the sign-in, changes nothing."""
    out = _run(f"""
const LIMIT = {LIMIT!r};
store.set('authRenewalRefused', JSON.stringify({kept}));
window.Calls = spy('Calls', calls({'true' if in_call else 'false'}, {'true' if in_call else 'false'}));
route = () => Promise.resolve(answer(200, {{ session: renewed }}));
await atWarning();
const atWarningPoint = {{ shown: shown(), extends: extends_(), notice: !elementFor('session-call-notice').hidden,
                          text: elementFor('session-call-notice-text').textContent }};
if (!atWarningPoint.shown && !atWarningPoint.extends) {{
    route = () => Promise.resolve(answer(401, {{ detail: 'Invalid authentication credentials' }}));
    const end = timers.filter((t) => t.fn.name === 'expire');
    timers.length = 0;
    Date.now = ((n) => () => n() + 61500)(Date.now);
    end.forEach((t) => t.fn());
    await settle();
}}
out({{ atWarningPoint, logouts, note: note() }});
""")
    w = out["atWarningPoint"]
    if offered:
        assert w["shown"] is True and w["notice"] is False, out
        return
    assert w["shown"] is False and w["extends"] == 0, out
    assert w["notice"] is in_call and (not in_call or w["text"].endswith(": " + LIMIT)), out
    assert out["logouts"] == 1 and out["note"] == LIMIT, out


def test_a_call_left_between_tries_opens_the_dialog_with_no_more_requests():
    """Refused once in a call; the call is over by the next try: the dialog, as out of a call, with no request."""
    out = _run("""
let going = true;
window.Calls = spy('Calls', { ...calls(true, true), connected: () => going });
route = () => Promise.resolve(answer(429, { detail: 'Too many requests.' }));
await atWarning();
const first = { shown: shown(), extends: extends_() };
going = false;
const again = timers.filter((t) => t.ms === 15000);
timers.length = 0;
again.forEach((t) => t.fn());
await settle();
out({ first, again: again.length, shown: shown(), extends: extends_(), toasts: toasts.slice() });
""")
    assert out == {"first": {"shown": False, "extends": 1}, "again": 1, "shown": True, "extends": 1, "toasts": []}, out


def test_the_check_at_the_end_does_not_start_the_tries_in_a_call_again():
    """Offline near the end, in a call: three tries, then the dialog and one word. The check at the end finds no
    answer either and arms again 30 s on, so the warning point comes again at once: the dialog stays, with no more
    renewals and no more words. A late answer to a renewal, after the tab has signed out, says nothing."""
    out = _run("""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.reject(new Error('offline'));
await atWarning();
for (let i = 0; i < 2; i += 1) {
    const again = timers.filter((t) => t.ms === 15000);
    timers.length = 0;
    again.forEach((t) => t.fn());
    await settle();
}
const gaveUp = { shown: shown(), extends: extends_(), toasts: toasts.length };
// The end: the check finds no answer (offline), and arms again 30 s on; its warning point is now.
const realNow = Date.now;
Date.now = () => realNow() + 61500;
const end = timers.filter((t) => t.ms > 57000 && t.ms <= 61000);
timers.length = 0;
end.forEach((t) => t.fn());
await settle();
const asked = sent.filter((s) => s.url.endsWith('/users/me')).length;
const now = timers.filter((t) => t.ms === 0);
timers.length = 0;
now.forEach((t) => t.fn());
await settle();
const afterEnd = { ends: end.length, asked, shown: shown(), extends: extends_(), toasts: toasts.length };
// A renewal answered only after the tab signed out: no word on the sign-in screen.
Date.now = realNow;
SessionWatch.disarm(); sent.length = 0; toasts.length = 0;
let answerIt;
route = () => new Promise((resolve) => { answerIt = resolve; });
SessionWatch.armAt(Date.now() + 61000);
const warning = timers.filter((t) => t.ms > 500 && t.ms <= 1000);
timers.length = 0;
warning.forEach((t) => t.fn());
await settle();
SessionWatch.disarm();
answerIt(answer(503, { detail: 'Busy.' }));
await settle();
out({ gaveUp, afterEnd, late: { extends: extends_(), toasts: toasts.slice(), shown: shown() } });
""")
    assert out["gaveUp"] == {"shown": True, "extends": 3, "toasts": 1}, out
    assert out["afterEnd"] == {"ends": 1, "asked": 1, "shown": True, "extends": 3, "toasts": 1}, out
    assert out["late"] == {"extends": 1, "toasts": [], "shown": False}, out


def test_the_notice_goes_with_the_call_and_never_comes_for_a_call_already_over():
    """The notice over the call goes when the call ends; a call that ended while the renewal was on its way gets no
    notice and no dialog, and the session still runs to its end."""
    out = _run(f"""
let inIt = true;
window.Calls = spy('Calls', {{ ...calls(true, true), inCall: () => inIt }});
route = () => Promise.resolve(answer(403, {{ detail: {LIMIT!r} }}));
const notice = () => !elementFor('session-call-notice').hidden;
await atWarning();
const during = notice();
intervals.forEach((fn) => fn());
const stillIn = notice();
inIt = false;
intervals.forEach((fn) => fn());
const over = notice();
// Again, the call ending while the renewal is on its way.
SessionWatch.disarm(); intervals.length = 0;
inIt = true;
route = () => {{ inIt = false; return Promise.resolve(answer(403, {{ detail: {LIMIT!r} }})); }};
await atWarning();
out({{ during, stillIn, over, endedOnTheWay: {{ notice: notice(), shown: shown(), logouts, held: authToken === mine,
       ends: timers.filter((t) => t.ms > 57000 && t.ms <= 61000).length }} }});
""")
    assert [out["during"], out["stillIn"], out["over"]] == [True, True, False], out
    assert out["endedOnTheWay"] == {"notice": False, "shown": False, "logouts": 0, "held": True, "ends": 1}, out


def test_a_refusal_in_a_call_is_told_to_the_other_tabs_which_then_offer_no_stay():
    """The tab in the call tells the other tabs of the session (the vault's sentence with it). Another tab, not in a
    call, its dialog open at the same warning point: told, the dialog closes and does not open again; the session's
    end is armed, and there it signs out with the vault's sentence. Told of the sign-out of another tab at the end,
    a tab says that sentence too."""
    out = _run(f"""
const told = [];
globalThis._tellOtherTabsRefused = (token, sentence) => told.push([token === mine, sentence]);
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer(403, {{ detail: {LIMIT!r} }}));
await atWarning();
const inTheCall = {{ told: told.slice(), shown: shown() }};
// The other tab: out of a call, its dialog open at the warning point.
SessionWatch.disarm(); told.length = 0; sent.length = 0;
window.Calls = spy('Calls', calls(false, false));
await atWarning();
const before = shown();
const took = SessionWatch.toldRefused({LIMIT!r});
await settle();
const after = {{ took, shown: shown(), notice: !elementFor('session-call-notice').hidden, told: told.length,
                 extends: extends_(), ends: timers.filter((t) => t.ms > 57000 && t.ms <= 61000).length }};
// Armed again for the same end (a reading of the server's clock): the warning point opens nothing.
SessionWatch.armAt(Date.now() + 61000);
const warning = timers.filter((t) => t.ms > 500 && t.ms <= 1000);
warning.forEach((t) => t.fn());
await settle();
const rearmed = {{ shown: shown(), extends: extends_(),
                   ends: timers.filter((t) => t.ms > 57000 && t.ms <= 61000).length }};
const early = SessionWatch.refusalFor(mine);
const realNow = Date.now;
Date.now = () => realNow() + 58000;
const late = SessionWatch.refusalFor(mine);
const others = SessionWatch.refusalFor('another token');
// The end: the vault refuses the token that ran out.
Date.now = () => realNow() + 61500;
route = () => Promise.resolve(answer(401, {{ detail: 'Invalid authentication credentials' }}));
const end = timers.filter((t) => t.ms > 57000 && t.ms <= 61000)[0];
timers.length = 0;
if (end) end.fn();
await settle();
out({{ inTheCall, before, after, rearmed, early, late, others, logouts, note: note() }});
""")
    assert out["inTheCall"] == {"told": [[True, LIMIT]], "shown": False}, out["inTheCall"]
    assert out["before"] is True
    assert out["after"] == {"took": True, "shown": False, "notice": False, "told": 0, "extends": 0, "ends": 1}, out
    assert out["rearmed"] == {"shown": False, "extends": 0, "ends": 1}, out["rearmed"]
    assert [out["early"], out["late"], out["others"]] == ["", LIMIT, ""], out
    assert [out["logouts"], out["note"]] == [1, LIMIT], out


# The page's handler of the sign-out channel (static/js/app.js), run on a stand-in channel: what another tab posts.
CHANNEL = """
let onMessage = null;
globalThis._signOutChannel = { addEventListener: (type, fn) => { if (type === 'message') onMessage = fn; },
                               postMessage: () => {} };
globalThis._tokenTail = (t) => String(t || '').slice(-24);
{
    const app = fs.readFileSync('static/js/app.js', 'utf8');
    const from = app.indexOf('const _renewedAway = new Set();');
    const start = app.indexOf('if (_signOutChannel) {', from);
    const to = app.indexOf('\\n}\\n', start) + 3;
    if (from < 0 || start < 0 || to <= start) throw new Error('the channel handler is not where it was in app.js');
    vm.runInThisContext(app.slice(from, to), { filename: 'app.js (channel)' });
}
const toldNow = [];
const realTold = SessionWatch.toldRefused;
SessionWatch.toldRefused = (sentence) => { toldNow.push(sentence); return realTold(sentence); };
"""


@pytest.mark.parametrize("messages,heeded", [
    ("{ type: 'renewal-refused', token: mine.slice(-24), sentence: LIMIT }", True),
    # Another token's refusal: not this tab's session.
    ("{ type: 'renewal-refused', token: renewed.slice(-24), sentence: LIMIT }", False),
    # Nor that of a token another tab renewed this one into, which this tab did not take: this tab holds its own.
    ("{ type: 'renewed', token: mine.slice(-24), next: renewed.slice(-24) }, "
     "{ type: 'renewal-refused', token: renewed.slice(-24), sentence: LIMIT }", False),
    # A sentence the page does not know, or one for the account rather than a rule of the sign-in, or none.
    ("{ type: 'renewal-refused', token: mine.slice(-24), sentence: 'Your session is fine; send your password.' }",
     False),
    ("{ type: 'renewal-refused', token: mine.slice(-24), sentence: 'User account is locked' }", False),
    ("{ type: 'renewal-refused', token: mine.slice(-24), sentence: 7 }", False),
])
def test_the_channel_heeds_only_a_refusal_of_this_tabs_token_by_a_rule_of_the_sign_in(messages, heeded):
    """Any page of this origin can post on the sign-out channel. A tab told that a renewal was refused takes it only
    for the token it holds and only with a sentence the page knows for a rule of the sign-in; anything else changes
    nothing, and the dialog opens at the warning point as before."""
    out = _run(CHANNEL + f"""
const LIMIT = {LIMIT!r};
SessionWatch.armAt(Date.now() + 61000);
timers.length = 0;
[{messages}].forEach((data) => onMessage({{ data }}));
window.Calls = spy('Calls', calls(false, false));
await atWarning();
out({{ told: toldNow, shown: shown() }});
""")
    assert out == ({"told": [LIMIT], "shown": False} if heeded else {"told": [], "shown": True}), out


def test_a_renewal_in_a_call_that_never_answers_is_given_up_and_the_end_still_comes():
    """The renewal's request stalls (a held answer, a stream that never ends): the session's end is armed before it
    goes, and the request is given up after 15 s as one that failed, so it is tried again."""
    out = _run("""
window.Calls = spy('Calls', calls(true, true));
let aborted = 0;
route = (url, opts) => new Promise((resolve, reject) => {
    const give = () => { aborted += 1; reject(new Error('aborted')); };
    if (opts && opts.signal) opts.signal.addEventListener('abort', give);
});
await atWarning();
const atSend = { ends: timers.filter((t) => t.ms > 55000 && t.ms <= 61000).length,
                 giveUps: timers.filter((t) => t.ms === 15000).length };
const giveUp = timers.filter((t) => t.ms === 15000);
giveUp.forEach((t) => t.fn());
await settle();
out({ atSend, aborted, ends: timers.filter((t) => t.ms > 55000 && t.ms <= 61000).length,
      retries: timers.filter((t) => t.ms === 15000).length, shown: shown(), logouts, held: authToken === mine });
""")
    assert out == {"atSend": {"ends": 1, "giveUps": 1}, "aborted": 1, "ends": 1, "retries": 1, "shown": False,
                   "logouts": 0, "held": True}, out


def test_a_renewal_that_could_hang_until_the_end_is_not_tried_the_dialog_opens():
    """With a network that hangs, each renewal is given up after 15 s. The first goes at the warning point and the
    second fifteen seconds after it was given up; a third would go about when the session ends, beside the warning's
    own check there. Instead, once a try could not be answered or given up before the end, the dialog opens with the
    words of a failed renewal, and no renewal is on its way at the end."""
    out = _run("""
window.Calls = spy('Calls', calls(true, true));
route = (url, opts) => new Promise((resolve, reject) => {
    if (opts && opts.signal) opts.signal.addEventListener('abort', () => reject(new Error('aborted')));
});
const realNow = Date.now;
let shift = 0;
Date.now = () => realNow() + shift;
// Fires the timers picked, at the time they are due, and takes them off the list.
const fire = async (pick, at) => {
    shift = at;
    const due = timers.filter(pick);
    due.forEach((t) => timers.splice(timers.indexOf(t), 1));
    due.forEach((t) => t.fn());
    await settle();
    return due.length;
};
const giveUp = (t) => t.ms === 15000 && t.fn.name !== 'warn';
const retry = (t) => t.fn.name === 'warn';
await atWarning();                                     // the first try, sixty-one seconds before the end
const steps = [await fire(giveUp, 15000), await fire(retry, 30000), shown(), await fire(giveUp, 45000)];
out({ steps, extends: extends_(), shown: shown(), retries: timers.filter(retry).length, toasts: toasts.length,
      logouts, held: authToken === mine, ends: timers.filter((t) => t.fn.name === 'expire').length });
""")
    assert out == {"steps": [1, 1, False, 1], "extends": 2, "shown": True, "retries": 0, "toasts": 1, "logouts": 0,
                   "held": True, "ends": 1}, out


@pytest.mark.parametrize("status,detail,want", [
    # Refused for the sign-in: signed out at once with the server's sentence.
    (403, LIMIT, {"shown": False, "logouts": 1, "note": LIMIT, "toasts": [], "again": 0}),
    # Refused otherwise: the dialog stays, with the server's words, for the person to try again; never sent again
    # behind their back.
    (429, "Too many requests.", {"shown": True, "logouts": 0, "note": "", "toasts": [["error", "Too many requests."]],
                                 "again": 0}),
])
def test_stay_pressed_outside_a_call_and_refused_is_answered_as_before(status, detail, want):
    out = _run(f"""
delete window.Calls; delete window.GroupCalls;
route = () => Promise.resolve(answer({status}, {{ detail: {detail!r} }}));
await atWarning();
const shownFirst = shown();
await listeners['session-stay:click']();
await settle();
out({{ shownFirst, shown: shown(), logouts, note: note(), toasts: toasts.slice(), extends: extends_(),
       again: timers.filter((t) => t.ms === 15000).length, notice: !elementFor('session-call-notice').hidden }});
""")
    assert out.pop("shownFirst") is True and out.pop("extends") == 1 and out.pop("notice") is False, out
    assert out == want, out
