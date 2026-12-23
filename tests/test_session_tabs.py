"""What a tab does when another tab of its browser signs in, offline (static/js/session-tabs.js run in Node with
stand-ins for the page). The browser half is tests/test_ui_tabs_sign_in_together.py.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PAGE = r"""
const vm = require('vm'), fs = require('fs');
const store = () => { const m = new Map(); return { getItem: (k) => m.has(k) ? m.get(k) : null,
    setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k), keys: () => [...m.keys()] }; };
const forms = {}, heard = {}, posted = [], channels = [];
const later = (s) => Math.floor(Date.now() / 1000) + s;
const mark = (who, sign, more) => 'session.' + Buffer.from(JSON.stringify(Object.assign({ sub: who, username: who,
    exp: later(600), sid: 's-' + sign, sign_in_id: sign }, more))).toString('base64url') + '.s-' + sign;
Object.assign(globalThis, {
    window: globalThis, localStorage: store(), sessionStorage: store(), authToken: null, _signingIn: false,
    _signInsSending: 0, _endedUnsent: false, _endedUnsaved: false, said: [],
    _withWhatWasLost: (reason, unsent, stopped, unsaved) => [reason, unsent && 'not sent', stopped && 'stopped',
        unsaved && 'maybe not saved'].filter(Boolean).join(', '),
    _hashForSignIn: '', opened: 0, took: [], nav: null,
    location: { hash: '', pathname: '/', search: '' },
    history: { replaceState: (s, t, url) => { location.hash = (/#.*/.exec(url) || [''])[0]; } },
    dvHistoryState: (s) => s, getNavState: () => nav, saveNavState: (n) => { nav = n; },
    navPathForStorage: (path, bare) => path.map((f) => (bare ? { id: f.id } : f)),
    _tokenClaims: (t) => JSON.parse(Buffer.from(t.split('.')[1], 'base64url')),
    REPLACE_RETRY_MS: 20, answers: true, asked: 0,
    _serverAnswers: async () => { asked += 1; const a = answers; return typeof a === 'function' ? a() : a; },
    _replaceAfterSignIn: () => { opened += 1; }, showToast: (text) => said.push(text),
    STILL_SIGNED_IN_ELSEWHERE: 'in another tab', dropped: [], _dropReasonNote: (text) => dropped.push(text),
    addEventListener: (type, fn) => { heard[type] = fn; },
    document: { visibilityState: 'visible', addEventListener: (type, fn) => { heard[type] = fn; },
        getElementById: (id) => forms[id] || null, removeEventListener: () => {} },
    BroadcastChannel: function () { this.addEventListener = (t, fn) => channels.push(fn);
        this.postMessage = (m) => posted.push(m.type); },
});
globalThis.storage = localStorage;
globalThis.SessionWatch = { takeToldRenewal: (t) => { took.push(t); return true; } };
const load = () => vm.runInThisContext(fs.readFileSync('static/js/session-tabs.js', 'utf8'),
    { filename: 'session-tabs.js' });
const say = (word) => channels.forEach((fn) => fn({ data: { type: word } }));
const out = (v) => console.log(JSON.stringify(v));
const soon = (ms) => new Promise((done) => setTimeout(done, ms || 5));
load();
"""


def _run(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = PAGE + "(async () => {\n" + body + "\n})();"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


ENDED = "authToken = mark('ana', 'one'); SessionTabs.sessionEnded(authToken); authToken = null;\n"
STORED = "storage.setItem('authToken', %s); heard.storage({ key: 'authToken' }); await soon(); out(opened);"


@pytest.mark.parametrize("before, stored, opens", [
    pytest.param(ENDED, "mark('ana', 'two')", 1, id="the same person"),
    pytest.param("SessionTabs.atLoad(false, false);", "mark('ana', 'two')", 1, id="nobody was signed in here"),
    pytest.param(ENDED, "mark('ben', 'two')", 0, id="another account"),
    pytest.param(ENDED, "mark('ana', 'two', { is_temporary: true })", 0, id="a temporary credential of theirs"),
    pytest.param("SessionTabs.sessionEnded(mark('ana', 'one', { is_temporary: true }));", "mark('ana', 'two')", 0,
                 id="after a temporary credential"),
    pytest.param(ENDED, "mark('ana', 'one')", 0, id="the session this tab left"),
    pytest.param(ENDED, "mark('ana', 'two', { exp: later(-5) })", 0, id="one that has run out"),
    pytest.param("SessionTabs.atLoad(true, false);", "mark('ana', 'two')", 0, id="whose session ended is not known"),
    pytest.param("", "mark('ana', 'two')", 0, id="a page that is not the sign-in screen"),
    pytest.param(ENDED + "_signingIn = true;", "mark('ana', 'two')", 0, id="a sign-in under way"),
    pytest.param(ENDED + "_signInsSending = 1;", "mark('ana', 'two')", 0, id="a sign-in on its way"),
    pytest.param(ENDED + "forms['signup-form'] = { style: {} };", "mark('ana', 'two')", 0, id="an account being made"),
    pytest.param(ENDED + "forms['forgot-form'] = { style: {} };", "mark('ana', 'two')", 0, id="a link asked for"),
    pytest.param(ENDED + "forms['forgot-form'] = { style: { display: 'none' } };", "mark('ana', 'two')", 1,
                 id="a form that is hidden"),
])
def test_which_sign_in_screen_opens(before, stored, opens):
    assert _run(before + STORED % stored) == opens


@pytest.mark.parametrize("event", ["visibilitychange", "focus", "pageshow", "online"])
def test_a_tab_that_heard_nothing_looks_when_it_is_shown(event):
    assert _run(ENDED + "storage.setItem('authToken', mark('ana', 'two'));"
                f"const before = opened; heard['{event}'](); await soon(); out([before, opened]);") == [0, 1]


def test_a_tab_replaces_itself_only_once_the_server_answers():
    """A tab that wakes before the network is back stays on the sign-in screen, not on the browser's error page."""
    got = _run(ENDED + """answers = false; storage.setItem('authToken', mark('ana', 'two')); heard.focus();
        await soon(); const seen = [opened, asked, _signingIn]; heard.online(); await soon(); seen.push(opened);
        answers = true; await soon(60); seen.push(opened, _signingIn); await soon(60); out([...seen, opened]);""")
    assert got == [0, 1, False, 0, 1, True, 1]


@pytest.mark.parametrize("meanwhile", [
    pytest.param("_signInsSending = 1;", id="a sign-in sent here"),
    pytest.param("storage.setItem('authToken', mark('ben', 'three'));", id="another account signed in"),
    pytest.param("storage.removeItem('authToken');", id="signed out again"),
])
def test_what_happened_while_the_server_was_asked_counts(meanwhile):
    assert _run(ENDED + "let say; answers = () => new Promise((done) => { say = done; });"
                "storage.setItem('authToken', mark('ana', 'two')); heard.focus(); heard.focus(); await soon();"
                + meanwhile + "say(true); await soon(); out([opened, asked]);") == [0, 1]


@pytest.mark.parametrize("asked, stored, later, opens", [
    pytest.param("true", "two", "two", 0, id="the one stored when Sign out was pressed"),
    pytest.param("true", "two", "two', { sid: 's-renewed' }, '", 0, id="and its renewal"),
    pytest.param("true", "two", "three", 1, id="one made since"),
    pytest.param("false", "two", "two", 1, id="signed out by a refusal"),
])
@pytest.mark.parametrize("page", ["this page", "the page that replaces it"])
def test_a_tab_whose_person_signed_out_opens_no_session_that_was_there_already(asked, stored, later, opens, page):
    """A tab that slept through a sign-out and a sign-in wakes on "Sign out": it stays signed out."""
    replaced = "SessionTabs.write(); load(); SessionTabs.atLoad(true, false);" if page != "this page" else ""
    assert _run("authToken = mark('ana', 'one'); storage.setItem('authToken', mark('ana', '%s'));"
                "SessionTabs.sessionEnded(authToken, %s); authToken = null; %s" % (stored, asked, replaced)
                + "storage.setItem('authToken', mark('ana', '%s')); heard.focus(); await soon(); out(opened);"
                  % later) == opens


@pytest.mark.parametrize("stored, same", [
    ("mark('ana', 'two')", True), ("mark('ben', 'two')", False), ("mark('ana', 'two', { exp: later(-5) })", False),
    ("mark('ana', 'two', { is_temporary: true })", False), ("null", False),
])
def test_whether_the_stored_session_is_the_same_person_s(stored, same):
    assert _run("out(SessionTabs.samePersonRunning(mark('ana', 'one'), %s));" % stored) is same


def test_a_signed_in_tab_hands_a_newer_marker_to_the_session_s_module():
    assert _run("authToken = mark('ana', 'one'); const two = mark('ana', 'two'); storage.setItem('authToken', two);"
                "heard.focus(); out([opened, took.length, took[0] === two]);") == [0, 1, True]


def test_the_place_is_kept_as_ids_and_given_back_to_the_same_person_alone():
    ended = """nav = { section: 'vault', vaultId: 'v1', path: [{ id: 'f1', name: 'Contracts' }] };
        location.hash = '#activity?user=someone'; authToken = mark('ana', 'one');
        SessionTabs.sessionEnded(authToken); SessionTabs.write();
        const kept = sessionStorage.getItem('dv_ended_as'); nav = null; location.hash = ''; load();
        authToken = %s; const opens = SessionTabs.atLoad(true, false);
        out({ kept, opens, nav, hash: location.hash, left: sessionStorage.keys() });"""
    same = _run(ended % "mark('ana', 'two')")
    assert "Contracts" not in same["kept"] and "someone" not in same["kept"]
    assert same["opens"] is True and same["hash"] == "#activity" and same["left"] == []
    assert same["nav"] == {"section": "vault", "vaultId": "v1", "path": [{"id": "f1"}]}
    # A page that opens with a session (one a sign-in elsewhere stored just before) gives nobody else the place.
    fresh = _run((ended % "mark('ben', 'two')").replace("atLoad(true,", "atLoad(false,"))
    assert (fresh["opens"], fresh["nav"], fresh["hash"], fresh["left"]) == (True, None, "", [])
    other = _run(ended % "mark('ben', 'two')")
    assert (other["opens"], other["nav"], other["hash"], other["left"]) == (False, None, "", [])


@pytest.mark.parametrize("first, then, follows", [
    pytest.param("mark('ana', 'one')", "", True, id="signed in over it"),
    pytest.param("mark('ana', 'one')", "storage.removeItem('authToken');", False, id="signed out in between"),
    pytest.param("mark('ana', 'one', { exp: later(-5) })", "", False, id="over one that had run out"),
    pytest.param("mark('ben', 'one')", "", False, id="over another account's"),
    pytest.param("mark('ana', 'one', { is_temporary: true })", "", False, id="over a temporary credential's"),
])
def test_a_sign_in_made_over_a_running_one_carries_it_on(first, then, follows):
    body = """const c = _tokenClaims; const one = %s, two = mark('ana', 'two'), three = mark('ana', 'three');
        SessionTabs.signedIn(one); %s SessionTabs.signedIn(two); const next = SessionTabs.follows(c(one), c(two));
        SessionTabs.signedIn(three);
        out([next, SessionTabs.follows(c(one), c(three)), SessionTabs.follows(c(two), c(three)),
             SessionTabs.follows(c(three), c(two)), SessionTabs.follows(c(two), c(mark('ben', 'three')))]);"""
    assert _run(body % (first, then)) == [follows, follows, True, False, False]


def test_what_a_sign_in_replaced_is_forgotten_at_the_next_one_that_replaced_nothing():
    assert _run("""SessionTabs.signedIn(mark('ana', 'one')); SessionTabs.signedIn(mark('ana', 'two'));
        const kept = JSON.parse(localStorage.getItem('dv_sign_in_over')); SessionTabs.signedIn(mark('ben', 'three'));
        out([kept, localStorage.getItem('dv_sign_in_over')]);""") == [{"id": "two", "over": ["one"]}, None]


def test_a_tab_waits_for_a_sign_in_another_tab_has_sent_and_not_for_long():
    assert _run("""let now = Date.now(); Date.now = () => now; const seen = [SessionTabs.underWay()];
        say('signing-in'); seen.push(SessionTabs.underWay()); now += 14000; seen.push(SessionTabs.underWay());
        now += 2000; seen.push(SessionTabs.underWay());
        say('signing-in'); say('answered'); seen.push(SessionTabs.underWay());
        now += 1100; seen.push(SessionTabs.underWay());
        say('signing-in'); say('signed-in'); seen.push(SessionTabs.underWay()); out(seen);""") == [
            False, True, True, False, True, False, False]


def test_that_the_person_is_signed_in_in_another_tab_is_said_no_longer_than_it_is_so():
    assert _run(ENDED + "storage.setItem('authToken', mark('ana', 'two')); heard.storage({ key: 'authToken' });"
                "const running = dropped.length; storage.removeItem('authToken'); heard.storage({ key: 'authToken' });"
                "out([running, dropped]);") == [0, ["in another tab"]]


def test_a_tab_says_when_it_signs_in():
    assert _run("SessionTabs.sending(true); SessionTabs.sending(false); SessionTabs.signedIn(mark('ana', 'one'));"
                "out(posted);") == ["signing-in", "answered", "signed-in"]


UNSENT = ENDED + "_endedUnsent = true; SessionTabs.write(); _endedUnsent = false;\n"
BOTH = ENDED + ("_endedUnsent = _endedUnsaved = true; SessionTabs.write(); _endedUnsent = _endedUnsaved = false;\n")


@pytest.mark.parametrize("before, who, seen, said", [
    pytest.param(UNSENT, "ana", "visible", ["not sent"], id="the tab looked at"),
    pytest.param(UNSENT, "ana", "hidden", [], id="a tab at the back waits"),
    pytest.param(BOTH, "ana", "visible", ["not sent, maybe not saved"], id="and what was being saved"),
    pytest.param(UNSENT, "ben", "visible", [], id="another account is told nothing"),
    pytest.param(ENDED + "SessionTabs.write();", "ana", "visible", [], id="nothing was being written"),
])
@pytest.mark.parametrize("by", ["as it loads", "from the sign-in screen"])
def test_a_tab_that_opens_by_itself_says_that_a_half_written_message_was_not_sent(before, who, seen, said, by):
    """The sign-in screen says it, and the tab may leave that screen before anybody has read it."""
    screen = ("SessionTabs.atLoad(true, false); storage.setItem('authToken', mark('%s', 'two')); "
              "heard.storage({ key: 'authToken' }); await soon();" % who) if by == "from the sign-in screen" else ""
    got = _run(before + screen + "document.visibilityState = '%s'; authToken = mark('%s', 'two');" % (seen, who)
               + "SessionTabs.atLoad(%s, false); const first = said.slice(); document.visibilityState = 'visible';"
                 % ("false" if screen else "true")
               + "heard.visibilitychange(); out([first, said]);")
    assert got[0] == said
    assert got[1] == (said or (["not sent"] if before == UNSENT and who == "ana" else []))
