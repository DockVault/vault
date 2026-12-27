"""What a tab of the page keeps, when it is loaded again and when it was closed and is opened again.

The tab's own store (sessionStorage: what a vault gave for its password, the place in the vault, the open chat) comes
back with a tab the browser opens again, whoever is signed in by then, and every page of the vault opened in that tab has it.
So it belongs to one sign-in: static/js/tab-store.js, which runs before any other script of each page, is run here in Node
with the store such a tab would have. And what a vault gave goes when its time is over, also when the computer slept or
its clock was set (the main page's part of that: test_vault_receipts_page.py). The same in a real browser:
test_ui_what_a_tab_keeps.py.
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
STANDS = '{"v":{"receipt":"its receipt","since":1000,"expiresAt":9000000000000}}'
KEPT = {"dv_vault_receipts": STANDS, "dv_nav": '{"section":"vault","vaultId":"v1","folderId":"f2","from":"vaults",'
        '"path":[{"id":"f1","name":"Contracts"},{"id":"f2","name":"Signed"}],"more":"x"}',
        "dockvault.chat.active": "c", "dockvault.chat.float": "{}", "dv_room": "{}", "dv_upload_choices": "{}",
        "something a later version keeps": "x"}
FOR_THE_SIGN_IN = {"dv_signed_out_reason": "r", "dv_signed_out_told": "1", "dv_ended_as": '{"who":"anna"}',
                   "dv_sso_flow": "{}",
                   "dv_sso_finishing": "{}", "dv_quiet_ended": "1"}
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
    seen.push('dv_vault_receipts' in tab);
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
    """A tab of an earlier release, with the passwords it kept: whose they are nobody can say, and they are asked for
    once."""
    before = {"dv_remembered": '{"v":{"password":"its password","since":1000,"expiresAt":9000000000000}}'}
    assert _load({"authToken": ANNA}, {**KEPT, **before}) == {"dv_kept_by": "s-anna anna"}


def test_the_session_itself_stays_where_the_browser_gives_only_the_tabs_store():
    own = {"authToken": ANNA, "authTokenAt": "1", "currentUser": "{}", "userPermissions": "[]", "isScopedTemp": ""}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-anna anna"}) == {**own, **KEPT, "dv_kept_by": "s-anna anna"}
    assert _load({}, {**own, **KEPT, "dv_kept_by": "s-ben ben"}) == {**own, "dv_kept_by": "s-anna anna"}


def test_without_that_file_the_next_one_empties_the_store_and_stands_in_for_it(tmp_path):
    """A proxy's error or a blocked request for the one file: whose the rest is nobody can say then. Where it came,
    what the tab kept of this sign-in stays. Mutations: a key left out, no stand-in, one that stands in always:
    caught."""
    next_one = STATIC / "js" / "auth-boot.js"
    both = tmp_path / "both.js"
    both.write_text(TAB_STORE.read_text(encoding="utf-8") + next_one.read_text(encoding="utf-8"), encoding="utf-8")
    ask = _LOAD.replace("documentElement: {", "documentElement: { setAttribute() {},").replace(
        "console.log(JSON.stringify(", "tab.asked = typeof box.DockVaultTab.notKept; console.log(JSON.stringify(")
    held = {**KEPT, "dv_remembered": STANDS, "dv_kept_by": "s-anna anna"}
    gone = {"dv_vault_receipts", "dv_remembered", "dv_nav", "dv_upload_choices", "dv_kept_by"}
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
    soon = {**own, "dv_vault_receipts": '{"v":{"receipt":"r","since":1000000,"expiresAt":1900000}}'}
    for event in ("focus", "pageshow", "visibilitychange"):       # the computer slept past its time
        assert then(["clock", 900_001], [event, 0], tab=soon) == [True, False], event
    # By itself, a look a minute while there is one; and gone where the clock was set back before it was given.
    assert then(["timer", 0], ["clock", 900_001], ["timer", 0], ["timer", 0], tab=soon) == [
        60000, True, True, 60000, False, False]
    assert then(["clock", -30_000], ["focus", 0], ["clock", -31_000], ["focus", 0], tab=soon) == [
        True, True, True, False]


def test_what_is_overdue_goes_as_the_page_loads():
    """The passwords an earlier release kept too, until the page gives them for receipts. Mutations: either of the two
    keys left out: caught."""
    text = ('{"a":{"since":1,"expiresAt":999999},"b":{"since":1,"expiresAt":1000001},'
            '"c":{"since":2000000,"expiresAt":3000000},"d":null}')
    for key in ("dv_vault_receipts", "dv_remembered"):
        got = _load({"authToken": ANNA}, {key: text, "dv_kept_by": "s-anna anna"})
        assert list(json.loads(got[key])) == ["b"]
        for broken in ("{", '"x"', "null"):
            got = _load({"authToken": ANNA}, {key: broken, "dv_kept_by": "s-anna anna"})
            assert got == {"dv_kept_by": "s-anna anna"}
    # On a page without the app one of the two is reason enough to go on looking.
    soon = '{"v":{"since":1000000,"expiresAt":1900000}}'
    for key in ("dv_vault_receipts", "dv_remembered"):
        got = _load({"authToken": ANNA}, {key: soon, "dv_kept_by": "s-anna anna"}, app=False, then=[["timer", 0]])
        assert got[0] == 60000, key


def _block(src, start, end):
    return src[src.index(start):src.index(end, src.index(start))]


def test_a_page_that_goes_on_with_a_new_sign_in_of_the_person_keeps_the_store_for_it():
    """Else the next reload finds the store of another sign-in, and asks for everything again."""
    watch = (STATIC / "js" / "session-watch.js").read_text(encoding="utf-8")
    script = """
const assert = require('assert');
let authToken = 'old'; const did = [];
globalThis.window = { DockVaultTab: 1 };
const DockVaultTab = { keepFor: (m) => did.push(['kept for', m]) }, armFromToken = (m) => did.push(['armed', m]);
__ADOPT__
assert.equal(adopt('new'), true); assert.equal(authToken, 'new');
assert.deepEqual(did, [['kept for', 'new'], ['armed', 'new']]);
assert.equal(adopt(null), false); assert.equal(did.length, 2);
""".replace("__ADOPT__", _block(watch, "    function adopt(token) {", "\n    }\n") + "\n    }\n")
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr


# --------------------------------------------------------------------------- every key, by name

# Functions that store under the key they are given, and how the rest of their file calls them or names the keys.
_BY_ARGUMENT = {("activity.js", "key"): r"storeSet\('([^']+)'", ("live.js", "key"): r"const \w+_KEY = '([^']+)'",
                ("call_dock.js", "key"): r"const \w+_KEY = '([^']+)'",
                ("tab-store.js", "name"): r"'(dv_vault_receipts|dv_remembered)'",
                ("quiet-sign-in.js", "key"): r"const \w+_KEY = '([^']+)'",
                ("notes-encrypted.js", "key"): r"const \w+_KEY = '([^']+)'",    # written again, emptied
                ("calendar.js", "place"): r"const SEEN = '([^']+)'",        # and the account's id behind it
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
    empties what she left but leaves it; else the clearing would send the page round again. Without it among STAYS it
    goes with the rest."""
    held = {**KEPT, "dockvault.page_files": "again", "dv_kept_by": "s-anna anna"}
    got = _load({"authToken": BEN}, dict(held))
    assert "dv_vault_receipts" not in got                                      # another sign-in's data is cleared
    assert got.get("dockvault.page_files") == "again"                         # the loop guard stays


# Every key the page's scripts write into the tab's store that goes with the sign-in it was kept in, and why nothing is
# lost by that. A key that is needed by a page nobody is signed in to belongs to STAYS in tab-store.js instead.
GOES = {
    "dv_vault_receipts": "opens vaults", "dv_nav": "its place alone is carried over, in dv_ended_as",
    "dv_upload_choices": "names files and vaults", "dockvault.chat.active": "a conversation",
    "dockvault.chat.float": "a conversation", "dv_room": "a room",
    # Here only where the browser gives the page no local storage: of the sign-in, or a hint for the next one.
    "authProofOwed": "of one sign-in", "passkeyUsedHere": "a hint", "passkeyLeads": "a hint", "passkeysHere": "a hint"}


def _written_into_the_tab() -> dict:
    """{key: the scripts that write it}: into sessionStorage by that name, by another name the script gives it, or by
    app.js's ``storage``, which takes it where the browser gives no local storage."""
    keys, unread = {}, []
    for script in sorted((STATIC / "js").glob("*.js")):
        if script == TAB_STORE:
            continue                                                    # its own two are checked above
        text = re.sub(r"(?m)^\s*(//|\*|/\*).*$", "", script.read_text(encoding="utf-8"))
        named = "|".join(re.findall(r"(\w+) = \(\) => sessionStorage", text)) or "sessionStorage"
        for word in re.findall(rf"(?:\bsessionStorage\.setItem|\bstorage\.setItem|(?:{named})\(\)\.setItem"
                               rf"|\bwrite\((?:{named}),)\(?\s*([^,)\s]+)", text):
            if word == "key" and script.name in ("app.js", "quiet-sign-in.js"):
                continue                                                # the helper itself: its callers are read
            literal = re.fullmatch(r"'([^']+)'", word) or re.search(rf"\b{re.escape(word)} = '([^']+)'", text)
            if literal:
                keys.setdefault(literal[1], []).append(script.name)
            else:
                unread.append((script.name, word))
        # Nobody else holds the store itself: a name given to it in another way would not be read here.
        bare = re.findall(r".{0,30}\bsessionStorage\b(?!\.)", text)
        assert all("() => sessionStorage" in one for one in bare), (script.name, bare)
    assert unread == [], unread
    return keys


def test_every_key_written_into_the_tab_stays_or_is_known_to_go_with_the_sign_in():
    """After a sign-out a page of nobody finds the first kind, and nothing else. A key somebody adds is named here or in
    STAYS: the one that said "a session ended here" was in neither, and the reload lost it. Mutation: it taken out of
    STAYS again: caught."""
    written = _written_into_the_tab()
    assert {"dv_quiet_ended", "dv_signed_out_reason", "dv_sso_flow", "dockvault.page_files"} <= set(written)
    assert set(GOES) <= set(written), "one that nobody writes any more"
    left = _load({}, dict.fromkeys(written, "x"))
    assert set(left) == set(written) - set(GOES), written
