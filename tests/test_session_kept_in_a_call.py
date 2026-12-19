"""During a call the vault keeps you signed in, up to the sign-in's limit, offline (static/js/session-watch.js run in
Node with small stand-ins).

At the warning point the page asks the call scripts one thing each, their connected() (a two-person call answered
and connected, a group call the tab has its place in), and nothing else of them. In a call going it renews the session
as "Stay signed in" does, with no dialog and no word; ringing alone, no call at all or a temporary credential's
session open the dialog as before, and a refusal is shown as Stay's is.
"""
import pytest

from test_session_watch_refusals import _node

pytestmark = pytest.mark.unit

# The call scripts as stand-ins that record each property read of them; the warning's own timer, fired by hand.
SETUP = """
const reads = [];
const spy = (name, value) => new Proxy(value, {
    get(t, k, r) { reads.push(name + '.' + String(k)); return Reflect.get(t, k, r); },
    has(t, k) { reads.push(name + ' has ' + String(k)); return Reflect.has(t, k); },
});
const calls = (connected, inCall) => ({ connected: () => connected, inCall: () => inCall, reset: () => {},
                                         start: () => {}, available: () => true,
                                         _state: { call: inCall ? {} : null } });
const timers = [];
globalThis.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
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
const ok = () => Promise.resolve(answer(200, { access_token: renewed, token_type: 'bearer' }));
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


@pytest.mark.parametrize("status,detail,want", [
    # The sign-in's limit reached: signed out with the server's sentence, as Stay would be.
    (403, "You have been signed in for as long as this vault allows at a stretch; sign in again.", "signed out"),
    (403, "Signing in now needs your second factor; sign in again.", "signed out"),
    # Any other refusal: the dialog, with the server's words, as Stay leaves it.
    (429, "Too many requests; try again in a moment.", "dialog"),
])
def test_a_refusal_in_a_call_is_shown_as_stays_is(status, detail, want):
    out = _run(f"""
window.Calls = spy('Calls', calls(true, true));
route = () => Promise.resolve(answer({status}, {{ detail: {detail!r} }}));
await atWarning();
out({{ shown: shown(), logouts, note: note(), toasts: toasts.slice(), extends: extends_() }});
""")
    assert out["extends"] == 1, out
    if want == "signed out":
        assert out["logouts"] == 1 and out["note"] == detail and not out["shown"], out
    else:
        assert out["logouts"] == 0 and out["shown"] and out["toasts"] == [["error", detail]], out
