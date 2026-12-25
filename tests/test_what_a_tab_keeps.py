"""What a tab of the page keeps, when it is loaded again and when it was closed and is opened again.

The tab's own store (sessionStorage: a vault's unlocked password, the place in the vault, the open chat) comes back with
a tab the browser opens again, whoever is signed in by then. So it belongs to one sign-in: static/js/auth-boot.js, which
runs before any other script reads it, is run here in Node with the store such a tab would have. And a password goes
when its time is over. The same in a real browser: test_ui_what_a_tab_keeps.py.
"""
import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

STATIC = Path(__file__).resolve().parents[1] / "static"
AUTH_BOOT = STATIC / "js" / "auth-boot.js"


def _marker(**claims):
    return "session." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".0a1b"


ANNA, BEN = _marker(sub="anna", sign_in_id="s-anna", sid="1"), _marker(sub="ben", sign_in_id="s-ben", sid="2")
ANNA_RENEWED = _marker(sub="anna", sign_in_id="s-anna", sid="9")
KEPT = {"dv_remembered": '{"v":{"password":"its password"}}', "dv_nav": '{"section":"vault"}',
        "dockvault.chat.active": "c", "dockvault.chat.float": "{}", "dv_room": "{}", "dv_upload_choices": "{}",
        "something a later version keeps": "x"}
FOR_THE_SIGN_IN = {"dv_signed_out_reason": "r", "dv_signed_out_told": "1", "dv_ended_as": "{}", "dv_sso_flow": "{}",
                   "dv_sso_finishing": "{}"}

_LOAD = r"""
const fs = require('fs'), vm = require('vm');
const { local, tab, after } = JSON.parse(process.argv[2]);
const store = (o) => ({ o, get length() { return Object.keys(o).length; }, key: (i) => Object.keys(o)[i],
    getItem: (k) => (k in o ? o[k] : null), setItem: (k, v) => { o[k] = String(v); },
    removeItem: (k) => { delete o[k]; } });
const box = { sessionStorage: store(tab), location: { search: '', hash: '' },
    atob: (s) => Buffer.from(s, 'base64').toString('latin1'), JSON, Date,
    document: { addEventListener() {}, documentElement: { setAttribute() {}, hasAttribute: () => false } } };
if (local === null) Object.defineProperty(box, 'localStorage', { get() { throw new Error('blocked'); } });
else box.localStorage = store(local);
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), box);
if (after !== undefined) box.DockVaultTab.keepFor(after);
console.log(JSON.stringify(tab));
"""


def _load(local, tab, **more):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-e", _LOAD, str(AUTH_BOOT), json.dumps({"local": local, "tab": tab, **more})],
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_a_reload_finds_what_the_tab_kept():
    first = _load({"authToken": ANNA}, {}, after=ANNA)
    assert first == {"dv_kept_by": "s-anna"}
    for marker in (ANNA, ANNA_RENEWED):                 # F5, also after the session was renewed
        assert _load({"authToken": marker}, {**KEPT, **first}) == {**KEPT, **first}
    # A session that names no sign-in is not that one: nothing stays to be taken for its own.
    assert "dv_kept_by" not in _load({"authToken": ANNA}, dict(first), after="eyJ.eyJ.x")


@pytest.mark.parametrize("who, stored, then", (
    ("nobody", {}, {}),
    ("somebody else", {"authToken": BEN}, {"dv_kept_by": "s-ben"}),
    ("a token of an earlier release", {"authToken": "eyJ.eyJ.x"}, {}),
    ("the browser gives no storage", None, {})))
def test_a_tab_opened_again_under_another_sign_in_is_empty(who, stored, then):
    got = _load(stored, {**KEPT, **FOR_THE_SIGN_IN, "dv_kept_by": "s-anna"})
    assert got == {**FOR_THE_SIGN_IN, **then}, who


def test_what_nobody_put_a_name_to_goes():
    """A tab of the release before: whose password it is nobody can say, and it is asked for once."""
    assert _load({"authToken": ANNA}, dict(KEPT)) == {"dv_kept_by": "s-anna"}


def test_the_session_itself_stays_where_the_browser_gives_only_the_tabs_store():
    own = {"authToken": ANNA, "authTokenAt": "1", "currentUser": "{}", "userPermissions": "[]", "isScopedTemp": ""}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-anna"}) == {**own, **KEPT, "dv_kept_by": "s-anna"}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-ben"}) == {**own, "dv_kept_by": "s-anna"}


def test_the_store_is_looked_at_before_any_other_script_reads_it():
    index = (STATIC / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="/static/js/([\w./-]+\.js)', index)
    before = scripts[:scripts.index("auth-boot.js")]
    for name in before:
        assert "sessionStorage" not in (STATIC / "js" / name).read_text(encoding="utf-8"), name
    boot = AUTH_BOOT.read_text(encoding="utf-8")
    assert boot.index("DockVaultTab = ") < boot.index("room_invitation"), "an invitation's page returns early"


# --------------------------------------------------------------------------- a vault's unlocked password

_STATE = r"""
const assert = require('assert');
let now = 1000000, timers = [];
Date.now = () => now;
globalThis.setTimeout = (f, ms) => { timers.push({ f, at: now + ms, ms }); return timers.length; };
globalThis.clearTimeout = (n) => { if (n) timers[n - 1] = null; };
const passes = (ms) => { now += ms; for (let i = 0; i < timers.length; i++) {
    const t = timers[i]; if (t && t.at <= now) { timers[i] = null; t.f(); } } };
const kept = {};
globalThis.sessionStorage = { getItem: (k) => (k in kept ? kept[k] : null), setItem: (k, v) => { kept[k] = v; },
    removeItem: (k) => { delete kept[k]; } };
const stored = () => Object.fromEntries(Object.entries(JSON.parse(kept.dv_remembered || '{}'))
    .map(([k, r]) => [k, r.password]));
const MIN = 60000;
const fresh = () => ({ __STATE__ });
let state = fresh();
"""


def _state(body):
    src = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
    its = src[src.index("    rememberedVaults: {},"):src.index("    // Background poll that kicks the user out")]
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=_STATE.replace("__STATE__", its) + body, capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr


def test_a_password_goes_when_its_time_is_over_with_nobody_at_the_page():
    _state("""
state.rememberVaultPassword('a', 'one', 5); state.rememberVaultPassword('b', 'two', 90);
passes(5 * MIN - 1); assert.deepEqual(stored(), { a: 'one', b: 'two' });
passes(1); assert.deepEqual(stored(), { b: 'two' }); assert.deepEqual(Object.keys(state.rememberedVaults), ['b']);
passes(60 * MIN); assert.deepEqual(stored(), { b: 'two' });
passes(25 * MIN); assert.ok(!('dv_remembered' in kept));
state.rememberVaultPassword('c', 'three', 60 * 24 * 60);                     // sixty days: longer than a timer can wait
assert.ok(timers.filter(Boolean).every((t) => t.ms > 0 && t.ms <= 3600000)); assert.deepEqual(stored(), { c: 'three' });
// Read again after a reload, with less than its time left.
state.rememberVaultPassword('c', null); state.rememberVaultPassword('a', 'one', 5); passes(3 * MIN);
timers = []; state = fresh(); state._loadRemembered(); assert.deepEqual(stored(), { a: 'one' });
passes(2 * MIN); assert.ok(!('dv_remembered' in kept));
""")


def test_a_choice_not_known_yet_is_not_never():
    """The vault was busy when the page asked for the account's choices: what the tab holds stays, what is typed
    meanwhile is stored only once the choice is known."""
    _state("""
state.rememberVaultPassword('a', 'one', 15);
state.undecidedVaults = {};                                                  // as applyServerPreferences leaves it
state.rememberVaultPassword('a', 'one', 15); state.rememberVaultPassword('b', 'two', 15);
assert.deepEqual(stored(), { a: 'one' }); assert.equal(state.getRememberedVaultPassword('a'), 'one');
assert.equal(state.getRememberedVaultPassword('b'), null);
state.chooseNeverRemember(false);
assert.deepEqual(stored(), { a: 'one', b: 'two' }); assert.equal(state.undecidedVaults, null);
// One that was changed meanwhile: the old one is not offered again.
state.undecidedVaults = {}; state.rememberVaultPassword('a', 'new', 15); assert.deepEqual(stored(), { b: 'two' });
state.forgetVaultPassword('a'); state.chooseNeverRemember(false); assert.deepEqual(stored(), { b: 'two' });
// "Never" after all, by the late answer or by the vault's own rule: nothing stays.
state.undecidedVaults = {}; state.rememberVaultPassword('c', 'three', 15); state.chooseNeverRemember(true);
assert.deepEqual(state.rememberedVaults, {}); assert.ok(!('dv_remembered' in kept));
state.rememberVaultPassword('c', 'three', 15); assert.ok(!('dv_remembered' in kept));
state.undecidedVaults = {}; state.neverRememberVaultPassword = false; state.rememberVaultPassword('c', 'three', 15);
state.forceNoRememberVaultPassword = true; state.chooseNeverRemember(false);
assert.deepEqual(state.rememberedVaults, {});
""")
