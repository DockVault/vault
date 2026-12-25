"""What a tab of the page keeps, when it is loaded again and when it was closed and is opened again.

The tab's own store (sessionStorage: a vault's unlocked password, the place in the vault, the open chat) comes back with
a tab the browser opens again, whoever is signed in by then, and every page of the vault opened in that tab has it. So
it belongs to one sign-in: static/js/tab-store.js, which runs before any other script of each page, is run here in Node
with the store such a tab would have. And a password goes when its time is over, also when the computer slept or its
clock was set. The same in a real browser: test_ui_what_a_tab_keeps.py.
"""
import base64
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
TAB_STORE = STATIC / "js" / "tab-store.js"
LINK_PAGES = ("recording.html", "note-link.html", "public-link.html", "upload-link.html")


def _marker(**claims):
    return "session." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".0a1b"


ANNA, BEN = _marker(sub="anna", sign_in_id="s-anna", sid="1"), _marker(sub="ben", sign_in_id="s-ben", sid="2")
ANNA_RENEWED = _marker(sub="anna", sign_in_id="s-anna", sid="9")
STANDS = '{"v":{"password":"its password","since":1000,"expiresAt":9000000000000}}'
KEPT = {"dv_remembered": STANDS, "dv_nav": '{"section":"vault","vaultId":"v1","folderId":"f2","from":"vaults",'
        '"path":[{"id":"f1","name":"Contracts"},{"id":"f2","name":"Signed"}],"more":"x"}',
        "dockvault.chat.active": "c", "dockvault.chat.float": "{}", "dv_room": "{}", "dv_upload_choices": "{}",
        "something a later version keeps": "x"}
FOR_THE_SIGN_IN = {"dv_signed_out_reason": "r", "dv_signed_out_told": "1", "dv_ended_as": '{"who":"anna"}',
                   "dv_sso_flow": "{}",
                   "dv_sso_finishing": "{}"}
# What is carried over of all that: the place, as ids, for a sign-in of the same account.
PLACE = {"who": "anna", "name": None, "putAway": True, "place": {"hash": "", "nav": {
    "section": "vault", "vaultId": "v1", "folderId": "f2", "from": "vaults", "path": [{"id": "f1"}, {"id": "f2"}]}}}

# A page as it loads: ``app`` for the vault's main page, which has the app. ``then``: what happens on it afterwards.
_LOAD = r"""
const fs = require('fs'), vm = require('vm');
const { local, tab, after, app, now, then } = JSON.parse(process.argv[2]);
const store = (o) => ({ o, get length() { return Object.keys(o).length; }, key: (i) => Object.keys(o)[i],
    getItem: (k) => (k in o ? o[k] : null), setItem: (k, v) => { o[k] = String(v); },
    removeItem: (k) => { delete o[k]; } });
const clock = { now }, heard = {}, listen = (k, f) => { heard[k] = f; };
let timer = null;
const box = { sessionStorage: store(tab), location: { search: '', hash: '' }, clock, Date: { now: () => clock.now },
    atob: (s) => Buffer.from(s, 'base64').toString('latin1'), JSON, addEventListener: listen,
    setTimeout: (f, ms) => { timer = { f, ms }; return 1; }, clearTimeout: () => { timer = null; },
    document: { addEventListener: listen, documentElement: { hasAttribute: (k) => k === 'data-no-app' && !app } } };
box.window = box;
if (local === null) Object.defineProperty(box, 'localStorage', { get() { throw new Error('blocked'); } });
else box.localStorage = store(local);
vm.createContext(box);
vm.runInContext(fs.readFileSync(process.argv[1], 'utf8'), box);
if (after !== undefined) box.DockVaultTab.keepFor(after);
const seen = [];
for (const [what, more] of then || []) {
    if (what === 'clock') clock.now += more;
    else if (what === 'signed in') { local.authToken = more; heard.storage && heard.storage({ key: 'authToken' }); }
    else if (what === 'signed out') { delete local.authToken; heard.storage && heard.storage({ key: null }); }
    else if (what === 'timer') { const t = timer; timer = null; if (t) { seen.push(t.ms); t.f(); } }
    else if (heard[what]) heard[what]({});
    seen.push('dv_remembered' in tab);
}
console.log(JSON.stringify(then ? seen : tab));
"""


def _load(local, tab, app=True, now=1_000_000, **more):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    asked = json.dumps({"local": local, "tab": tab, "app": app, "now": now, **more})
    done = subprocess.run([node, "-e", _LOAD, str(TAB_STORE), asked], capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_a_reload_finds_what_the_tab_kept():
    first = _load({"authToken": ANNA}, {}, after=ANNA)
    assert first == {"dv_kept_by": "s-anna anna"}
    for marker in (ANNA, ANNA_RENEWED):                 # F5, also after the session was renewed
        assert _load({"authToken": marker}, {**KEPT, **first}) == {**KEPT, **first}
    # A session that names no sign-in is not that one: nothing stays to be taken for its own. Its own id is never
    # written there: with the browser's cookie it opens the session.
    for nameless in ("eyJ.eyJ.x", _marker(sub="anna", sid="1")):
        assert _load({"authToken": ANNA}, dict(first), after=nameless) == {}


@pytest.mark.parametrize("who, stored, then", (
    ("nobody", {}, {}),
    ("somebody else", {"authToken": BEN}, {"dv_kept_by": "s-ben ben"}),
    ("a token of an earlier release", {"authToken": "eyJ.eyJ.x"}, {}),
    ("the browser gives no storage", None, {})))
def test_a_tab_opened_again_under_another_sign_in_is_empty(who, stored, then):
    """But for the place, which waits for the same person."""
    got = _load(stored, {**KEPT, **FOR_THE_SIGN_IN, "dv_kept_by": "s-anna anna"})
    place = got.pop("dv_ended_as", None)
    assert (place and json.loads(place)) == (None if who == "somebody else" else PLACE)
    assert got == {**{key: v for key, v in FOR_THE_SIGN_IN.items() if key != "dv_ended_as"}, **then}, who


def test_the_place_alone_is_carried_over_and_only_for_the_same_account():
    again = _marker(sub="anna", sign_in_id="s-later", sid="3")
    kept = {**KEPT, "dv_kept_by": "s-anna anna"}
    got = _load({"authToken": again}, dict(kept))
    assert json.loads(got.pop("dv_ended_as")) == PLACE and got == {"dv_kept_by": "s-later anna"}
    # Nobody at first, and what comes then: the same person has it, anybody else's page drops it unread.
    waiting = _load({}, dict(kept))
    assert list(waiting) == ["dv_ended_as"] and _load({}, dict(waiting)) == waiting
    assert json.loads(_load({"authToken": again}, dict(waiting))["dv_ended_as"]) == PLACE
    for other in (BEN, _marker(sub="anna", sign_in_id="s-temp", sid="4", is_temporary=True)):
        for tab in (kept, waiting):
            assert "dv_ended_as" not in _load({"authToken": other}, dict(tab))
    # What a temporary credential left is nobody's, nor is what no account is known of.
    for whose in ("s-temp ", "s-anna", ""):
        assert "dv_ended_as" not in _load({"authToken": again}, {**KEPT, "dv_kept_by": whose})
    # A tab whose session ended while it was open left its own note, and has no place in its store any more.
    left = {"dv_ended_as": '{"who":"anna","name":"s-anna 1","place":{"nav":null,"hash":"#activity"}}'}
    assert _load({}, dict(left)) == left


def test_what_nobody_put_a_name_to_goes():
    """A tab of the release before: whose password it is nobody can say, and it is asked for once."""
    assert _load({"authToken": ANNA}, dict(KEPT)) == {"dv_kept_by": "s-anna anna"}


def test_the_session_itself_stays_where_the_browser_gives_only_the_tabs_store():
    own = {"authToken": ANNA, "authTokenAt": "1", "currentUser": "{}", "userPermissions": "[]", "isScopedTemp": ""}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-anna anna"}) == {**own, **KEPT, "dv_kept_by": "s-anna anna"}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-ben ben"}) == {**own, "dv_kept_by": "s-anna anna"}


def test_without_that_file_the_next_one_empties_the_store_and_stands_in_for_it(tmp_path):
    """A proxy's error or a blocked request for the one file: whose the password is nobody can say then. Where it came,
    what the tab kept of this sign-in stays. Mutations: a key left out, no stand-in, one that stands in always:
    caught."""
    next_one = STATIC / "js" / "auth-boot.js"
    both = tmp_path / "both.js"
    both.write_text(TAB_STORE.read_text(encoding="utf-8") + next_one.read_text(encoding="utf-8"), encoding="utf-8")
    ask = _LOAD.replace("documentElement: {", "documentElement: { setAttribute() {},").replace(
        "console.log(JSON.stringify(", "tab.asked = typeof box.DockVaultTab.notKept; console.log(JSON.stringify(")
    held = {**KEPT, "dv_kept_by": "s-anna anna"}
    gone = {"dv_remembered", "dv_nav", "dv_upload_choices", "dv_kept_by"}
    for file, marker, goes in ((next_one, BEN, gone), (next_one, None, gone), (both, ANNA, set())):
        done = subprocess.run([shutil.which("node"), "-e", ask, str(file), json.dumps(
            {"local": {"authToken": marker} if marker else {}, "tab": dict(held), "app": True, "now": 1_000_000})],
            capture_output=True, text=True, encoding="utf-8", timeout=60)
        assert done.returncode == 0, done.stderr
        left = json.loads(done.stdout)
        assert left.pop("asked") == "function"
        assert left == {key: value for key, value in held.items() if key not in goes}


def test_the_store_is_looked_at_first_on_every_page():
    pages = sorted(p.name for p in STATIC.glob("*.html"))
    assert pages == sorted((*LINK_PAGES, "index.html")), "a page more: it has the tab's store too"
    for name in pages:
        page = (STATIC / name).read_text(encoding="utf-8")
        scripts = re.findall(r'<script src="/static/js/([\w./-]+\.js)[^>]*>', page)
        for before in scripts[:scripts.index("tab-store.js")]:
            if before == "page-files.js":
                continue            # the one script allowed before it; its only store use is checked below
            assert "sessionStorage" not in (STATIC / "js" / before).read_text(encoding="utf-8"), (name, before)
        tag = re.search(r'<script src="/static/js/tab-store\.js[^>]*>', page).group(0)
        assert "defer" not in tag and "async" not in tag and page.index(tag) < page.index("</head>")
        assert ("data-no-app" in page[:page.index("<head>")]) is (name != "index.html"), name
    # page-files.js is the one script that may precede tab-store.js: it reaches the store only through its own
    # KEY (dockvault.page_files, a loop guard in STAYS), never a sign-in's data, so clearing cannot strand it.
    pf = (STATIC / "js" / "page-files.js").read_text(encoding="utf-8")
    assert "var KEY = 'dockvault.page_files'" in pf
    assert set(re.findall(r"(?:local|session)Storage\.\w+\(\s*(\w+)", pf)) == {"KEY"}


@pytest.mark.parametrize("app", (True, False))
def test_a_page_of_a_link_opened_by_the_person_themselves_costs_nothing(app):
    kept = {**KEPT, "dv_kept_by": "s-anna anna"}
    assert _load({"authToken": ANNA}, dict(kept), app=app) == kept
    assert _load({"authToken": BEN}, dict(kept), app=app) == {"dv_kept_by": "s-ben ben"}
    assert list(_load({}, dict(kept), app=app)) == ["dv_ended_as"]


def test_a_page_without_the_app_hears_of_a_sign_out_and_looks_at_the_clock():
    """The main page's app does it there, so that a tab that goes on with a new sign-in of the same person keeps its
    place."""
    own = {**KEPT, "dv_kept_by": "s-anna anna"}

    def then(*what, app=False, tab=own):
        return _load({"authToken": ANNA}, dict(tab), app=app, then=what)
    assert then(["signed in", ANNA_RENEWED], ["signed out", 0]) == [True, False]
    assert then(["signed in", BEN]) == [False]
    assert then(["signed out", 0], app=True) == [True]
    soon = {**own, "dv_remembered": '{"v":{"password":"p","since":1000000,"expiresAt":1900000}}'}
    for event in ("focus", "pageshow", "visibilitychange"):       # the computer slept past its time
        assert then(["clock", 900_001], [event, 0], tab=soon) == [True, False], event
    # By itself, a look a minute while there is one; and gone where the clock was set back before it was typed.
    assert then(["timer", 0], ["clock", 900_001], ["timer", 0], ["timer", 0], tab=soon) == [
        60000, True, True, 60000, False, False]
    assert then(["clock", -30_000], ["focus", 0], ["clock", -31_000], ["focus", 0], tab=soon) == [
        True, True, True, False]


def test_an_overdue_password_goes_as_the_page_loads():
    text = ('{"a":{"password":"p","since":1,"expiresAt":999999},"b":{"password":"q","since":1,"expiresAt":1000001},'
            '"c":{"password":"r","since":2000000,"expiresAt":3000000},"d":null}')
    got = _load({"authToken": ANNA}, {"dv_remembered": text, "dv_kept_by": "s-anna anna"})
    assert list(json.loads(got["dv_remembered"])) == ["b"]
    for broken in ("{", '"x"', "null"):
        got = _load({"authToken": ANNA}, {"dv_remembered": broken, "dv_kept_by": "s-anna anna"})
        assert got == {"dv_kept_by": "s-anna anna"}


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
for (let i = 0; i < 4; i++) passes(MIN);
passes(MIN - 1); assert.deepEqual(stored(), { a: 'one', b: 'two' });
passes(1); assert.deepEqual(stored(), { b: 'two' }); assert.deepEqual(Object.keys(state.rememberedVaults), ['b']);
for (let i = 0; i < 84; i++) passes(MIN);
assert.deepEqual(stored(), { b: 'two' });
passes(MIN); assert.ok(!('dv_remembered' in kept));
state.rememberVaultPassword('c', 'three', 60 * 24 * 60);                     // sixty days: longer than a timer can wait
assert.ok(timers.filter(Boolean).every((t) => t.ms > 0 && t.ms <= MIN)); assert.deepEqual(stored(), { c: 'three' });
// Read again after a reload, with less than its time left.
state.rememberVaultPassword('c', null); state.rememberVaultPassword('a', 'one', 5); passes(3 * MIN);
timers = []; state = fresh(); state._loadRemembered(); assert.deepEqual(stored(), { a: 'one' });
passes(MIN); passes(MIN); assert.ok(!('dv_remembered' in kept));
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


def test_a_clock_that_jumped_does_not_make_it_longer():
    """The computer slept, so its timers stood still, or its clock was set back."""
    _state("""
state.rememberVaultPassword('a', 'one', 15); timers = [];
now += 40 * MIN; assert.deepEqual(stored(), { a: 'one' });
state._dropOverdue(); assert.ok(!('dv_remembered' in kept)); assert.equal(state.getRememberedVaultPassword('a'), null);
// Set back while the page is open: how long it was kept already, nobody knows. A minute is a clock put right.
state.rememberVaultPassword('a', 'one', 60 * 24); passes(MIN); passes(180 * MIN); now -= MIN; state._dropOverdue();
assert.deepEqual(stored(), { a: 'one' });
now -= 60 * MIN; state._dropOverdue(); assert.ok(!('dv_remembered' in kept));
// And before the page was loaded again: then it was typed later than now.
state.rememberVaultPassword('a', 'one', 60 * 24); now -= 10 * MIN; timers = []; state = fresh(); state._loadRemembered();
assert.deepEqual(state.rememberedVaults, {}); assert.ok(!('dv_remembered' in kept));
""")
    app = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
    after = app[app.index("\nstate._loadRemembered();"):][:400]
    for event in ("window.addEventListener('focus'", "window.addEventListener('pageshow'",
                  "document.addEventListener('visibilitychange'"):
        assert f"{event}, () => state._dropOverdue());" in after, event


def test_what_waits_for_the_choice_has_its_time_too_and_hears_the_vaults_rule():
    _state("""
state.undecidedVaults = {}; state.rememberVaultPassword('a', 'one', 5);
for (let i = 0; i < 5; i++) passes(MIN);
assert.deepEqual(state.undecidedVaults, {});
state.rememberVaultPassword('b', 'two', 5); timers = []; now += 6 * MIN;     // the late answer comes after its time
const set = sessionStorage.setItem, written = []; sessionStorage.setItem = (k, v) => { written.push(v); set(k, v); };
state.chooseNeverRemember(false); assert.deepEqual(state.rememberedVaults, {}); assert.deepEqual(written, []);
state.rememberVaultPassword('c', 'three', 5); state.undecidedVaults = {}; state.rememberVaultPassword('d', 'four', 5);
state.rememberForbidden();
assert.deepEqual([state.rememberedVaults, state.undecidedVaults], [{}, {}]); assert.ok(!('dv_remembered' in kept));
state.rememberVaultPassword('d', 'four', 5); state.chooseNeverRemember(false);
assert.deepEqual(state.rememberedVaults, {});
""")


def _block(src, start, end):
    return src[src.index(start):src.index(end, src.index(start))]


def test_a_page_that_goes_on_with_a_new_sign_in_of_the_person_keeps_the_store_for_it():
    """Else the next reload finds the store of another sign-in, and asks for everything again."""
    watch = (STATIC / "js" / "session-watch.js").read_text(encoding="utf-8")
    _state("""
let authToken = 'old'; const did = [];
globalThis.window = { DockVaultTab: 1 };
const DockVaultTab = { keepFor: (m) => did.push(['kept for', m]) }, armFromToken = (m) => did.push(['armed', m]);
__ADOPT__
assert.equal(adopt('new'), true); assert.equal(authToken, 'new');
assert.deepEqual(did, [['kept for', 'new'], ['armed', 'new']]);
assert.equal(adopt(null), false); assert.equal(did.length, 2);
""".replace("__ADOPT__", _block(watch, "    function adopt(token) {", "\n    }\n") + "\n    }\n"))


def test_a_sign_out_takes_what_waited_for_the_choice_too():
    """The page is replaced after a sign-out, but not while the vault cannot be reached: until then it is there."""
    app = (STATIC / "js" / "app.js").read_text(encoding="utf-8")
    its = _block(app, "    // Drop remembered vault passwords + restored-view", "    // Clear storage with helper")
    _state("""
const UPLOAD_CHOICES_KEY = 'dv_upload_choices', keptFor = [];
globalThis.window = { DockVaultTab: 1 }; const DockVaultTab = { keepFor: (m) => keptFor.push(m) };
state.rememberVaultPassword('a', 'one', 15); state.undecidedVaults = {}; state.rememberVaultPassword('b', 'two', 15);
assert.deepEqual(Object.keys(state.undecidedVaults), ['b']); kept.dv_nav = '{}'; kept.dv_upload_choices = '{}';
""" + its + """
assert.deepEqual([state.rememberedVaults, state.undecidedVaults, kept, keptFor], [{}, null, {}, [null]]);
assert.ok(timers.every((t) => !t));
""")


# --------------------------------------------------------------------------- every key, by name

# Functions that store under the key they are given, and how the rest of their file calls them or names the keys.
_BY_ARGUMENT = {("activity.js", "key"): r"storeSet\('([^']+)'", ("live.js", "key"): r"const \w+_KEY = '([^']+)'",
                ("call_dock.js", "key"): r"const \w+_KEY = '([^']+)'",
                ("app.js", "key"): None}                                    # storage.setItem, found as any other


def _stored_keys():
    """Each key a script of the page writes to the browser's storage -> the files that do."""
    keys = {}
    for path in sorted((STATIC / "js").glob("*.js")):
        src = path.read_text(encoding="utf-8")
        for given in re.findall(r"\bsetItem\(\s*([^,]+?)\s*(?:,|\))", src):
            literal = re.fullmatch(r"""['"]([^'"]+)['"]""", given)
            named = re.match(r"([A-Z][A-Z_]*)\b", given)
            if literal:
                found = [literal.group(1)]
            elif named:
                found = re.findall(rf"\b(?:const|let|var) {named.group(1)} = '([^']+)';", src)
            else:
                assert (path.name, given) in _BY_ARGUMENT, f"{path.name}: which key is {given}?"
                calls = _BY_ARGUMENT[(path.name, given)]
                found = re.findall(calls, src) if calls else ["authToken"]
            assert found, f"{path.name}: which key is {given}?"
            for key in found:
                keys.setdefault(key, set()).add(path.name)
    return keys


def test_the_inventory_names_every_key_the_page_stores():
    """A new one fails here until docs/data-inventory.md says what it holds and when it goes. Mutations: a new key in
    either store, by its name, by a constant and through storeSet: caught."""
    keys = _stored_keys()
    assert len(keys) > 45 and {"dv_nav", "dv_room", "theme", "activity.moreCharts", "callTabPlace"} <= set(keys)
    told = (ROOT / "docs" / "data-inventory.md").read_text(encoding="utf-8")
    told = told[told.index("\n## The browser\n"):]
    assert sorted(k for k in keys if f"`{k}`" not in told) == []
    scripts = "".join(p.read_text(encoding="utf-8") for p in (STATIC / "js").glob("*.js"))
    assert not re.search(r"(?:local|session)Storage(?:\.\w+ = |\[[^\]]+\] = )", scripts), \
        "a key is stored with setItem, where this finds it"


def test_the_page_files_loop_guard_stays_when_the_store_is_emptied_for_another_sign_in():
    """Its mark that the page reloaded itself once is of the tab, not of a sign-in, so Ben signing in over Anna's tab
    empties her password but leaves it; else the clearing would send the page round again. Without it among STAYS it
    goes with the rest."""
    held = {**KEPT, "dockvault.page_files": "again", "dv_kept_by": "s-anna anna"}
    got = _load({"authToken": BEN}, dict(held))
    assert "dv_remembered" not in got                                         # another sign-in's data is cleared
    assert got.get("dockvault.page_files") == "again"                         # the loop guard stays
