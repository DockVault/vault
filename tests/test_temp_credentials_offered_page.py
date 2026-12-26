"""The web app reads whether temporary credentials are offered from GET /features, and hides every way in when not.

static/js/app.js tempCredsOfferedKnown asks GET /features (services.temp_credentials, the server's own decision:
tests/test_temp_credentials_offered.py); run here in Node with the request stubbed, both ways, with the field missing
(an answer that does not say: offered, as before) and with the request failing (asked again by the next caller).
Then each way in carries the check: the sidebar item, Generate, the dashboard card, the quick action, the page and
the Generate dialog. The functions that hide them, the sentence page, whether SFTP runs (GET /health) and the
dashboard's quick action are also driven here, in Node with a fake page, both ways.
tests/test_ui_temp_credentials_offered.py drives them in a browser.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

JS = Path(__file__).resolve().parents[1] / "static" / "js"
APP = (JS / "app.js").read_text(encoding="utf-8")
ACTIONS = (JS / "dashboard-actions.js").read_text(encoding="utf-8")


def _function(name, source=APP):
    start = re.search(rf"^(async )?function {name}\(", source, re.MULTILINE).start()
    return source[start:source.index("\n}\n", start) + 3]


def _ask(answers):
    """Call tempCredsOfferedKnown once per answer in ``answers`` (a JSON body, "fail", or "hang" for a request that
    never answers, or "refused" for one too many; the wait is cut to 50 ms here): what each call resolved to, what
    tempCredsOffered was after it, how many requests were sent, how many times the page was hidden, whether each hung
    request was called off, and how often it was put down to be asked again."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    code = r"""
const API_BASE = 'https://vault.example.com';
const answers = __ANSWERS__;
const TEMP_CREDS_ASK_MS = 50;
let sent = 0, applied = 0;
const hung = [];
global.fetch = async (url, options) => {
    if (url !== API_BASE + '/features') throw new Error('asked ' + url);
    const answer = answers[sent++];
    if (answer === 'fail') throw new Error('offline');
    if (answer === 'hang') { hung.push(options && options.signal); return new Promise(() => {}); }
    if (answer === 'refused') return { ok: false, status: 429, json: async () => ({}) };
    return { ok: true, status: 200, json: async () => answer };
};
const again = [];
function askAgainWhenTold(name, resp, ask) {
    if (resp.status === 429) again.push([name, ask === tempCredsOfferedKnown]);
}
function openingHeaders() { return {}; }
const stalled = setTimeout(() => { console.log(JSON.stringify({ stalled: true })); process.exit(0); }, 3000);
""".replace("__ANSWERS__", json.dumps(answers)) + r"""
let tempCredsOffered = null;
let _tempCredsOfferedAsk = null;
const navDeciding = new Map();      // nobody signs in here: no menu waits for the answer
function applyTempCredsOffered() { if (tempCredsOffered === false) applied++; }
""" + _function("tempCredsOfferedKnown") + _function("tempCredsNotOffered") + r"""
(async () => {
    const seen = [];
    for (let i = 0; i < answers.length; i++) {
        const resolved = await tempCredsOfferedKnown();
        seen.push({ resolved, offered: tempCredsOffered, not_offered: tempCredsNotOffered() });
    }
    clearTimeout(stalled);
    const called_off = hung.map((signal) => !!(signal && signal.aborted));
    console.log(JSON.stringify({ seen, sent, applied, called_off, again }));
})().catch((e) => { console.error(e); process.exit(1); });
"""
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_not_offered_is_read_once_and_hides_the_ways_in():
    got = _ask([{"services": {"temp_credentials": False}}, {"services": {"temp_credentials": True}}])
    assert got["seen"] == [{"resolved": False, "offered": False, "not_offered": True}] * 2
    assert got["sent"] == 1, "the answer is kept: one request for the page's life"
    assert got["applied"] == 1


def test_offered_is_read_once_and_hides_nothing():
    got = _ask([{"services": {"temp_credentials": True}}, {"services": {"temp_credentials": False}}])
    assert got["seen"] == [{"resolved": True, "offered": True, "not_offered": False}] * 2
    assert (got["sent"], got["applied"]) == (1, 0)


@pytest.mark.parametrize("answer", ["fail", {"services": {"sftp_enabled": False}}, {}, None])
def test_an_answer_that_does_not_say_leaves_them_offered_and_is_asked_again(answer):
    got = _ask([answer, {"services": {"temp_credentials": False}}])
    assert got["seen"][0] == {"resolved": True, "offered": None, "not_offered": False}
    assert got["seen"][1] == {"resolved": False, "offered": False, "not_offered": True}
    assert (got["sent"], got["applied"]) == (2, 1)


def test_an_answer_that_hangs_is_not_waited_for():
    """The dashboard and its quick actions wait for this answer: a /features that never answers counts, after a short
    wait, as one that did not come (offered, as on a standard deployment), is called off, and is asked again."""
    got = _ask(["hang", {"services": {"temp_credentials": False}}])
    assert "stalled" not in got, "the page waited for an answer that never came"
    assert got["seen"][0] == {"resolved": True, "offered": None, "not_offered": False}
    assert got["seen"][1] == {"resolved": False, "offered": False, "not_offered": True}
    assert (got["sent"], got["called_off"]) == (2, [True])
    wait = int(re.search(r"^const TEMP_CREDS_ASK_MS = (\d+);$", APP, re.MULTILINE).group(1))
    assert 0 < wait <= 5000, "a short wait"


def test_the_page_never_reads_sftp_enabled_for_temporary_credentials():
    """sftp_enabled follows BRAND_ENABLE_SFTP too, false on a standard deployment that still makes them."""
    assert "temp_credentials === 'boolean'" in _function("tempCredsOfferedKnown")
    assert "sftp_enabled" not in _function("tempCredsOfferedKnown")


def test_every_way_in_carries_the_check():
    hide = _function("applyTempCredsOffered")
    for selector in ("navShow('temp-creds', false)", '.stat-card[data-go="temp-creds"]', "'generate-temp-creds-btn'"):
        assert selector in hide, selector
    nav = _function("updateNavigationPermissions")
    assert "navShow('temp-creds', !tempCredsNotOffered() && (isAdmin || hasPermission('TEMP_CREDS_VIEW')));" in nav
    buttons = _function("updateActionButtonPermissions")
    assert re.search(r"'generate-temp-creds-btn'\),\s*!tempCredsNotOffered\(\) &&", buttons), buttons
    assert "if (tempCredsNotOffered()) { openTempCredsNotOffered(); return; }" in _function("showGenerateTempCreds")
    assert ("if (section === 'temp-creds' && tempCredsNotOffered()) { openTempCredsNotOffered(); return; }"
            in _function("navigateToSection"))
    assert "if (!(await tempCredsOfferedKnown())) { showTempCredsNotOffered(); return; }" in _function("loadTempCreds")
    quick = ACTIONS[ACTIONS.index("if (tempCredRights().create) {"):ACTIONS.index("label: 'New temporary credential'")]
    assert "await tempCredsOfferedKnown()" in quick and "if (offered) {" in quick
    # A sidebar item clicked while hidden (a script, a restored view) opens the sentence, not the home page (navHome).
    click = APP[APP.index("if (section !== navHome() && navItemHidden(item)) {"):][:300]
    assert "if (section === 'temp-creds' && tempCredsNotOffered()) { openTempCredsNotOffered(); return; }" in click


def test_the_page_where_they_are_not_offered_is_one_sentence():
    said = _function("showTempCredsNotOffered")
    assert "said.textContent = TEMP_CREDS_NOT_OFFERED;" in said and "innerHTML" not in said
    assert "list.replaceChildren(said);" in said
    assert "const TEMP_CREDS_NOT_OFFERED = 'Temporary credentials are not offered on this deployment.';" in APP
    assert "\ntempCredsOfferedKnown();" in APP, "asked as the page loads"


def test_the_new_credentials_sftp_lines_follow_whether_sftp_runs():
    """Driven below (_dialog); here, that the dialog asks the one question."""
    assert "_tcSftpRuns().then((runs) => {" in _function("showTempCredsModal")
    runs = _function("_tcSftpRuns")
    assert "health.sftp === 'disabled'" in runs and "/health" in runs


# ---- the page's own code driven offline, with a fake DOM ------------------------------------------------------------

def _node(code):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=code, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# A page with the temporary-credentials way in: the sidebar item, the dashboard card, Generate, the section with its
# toolbar and its list (one row in it), and the dashboard beside it, open. Only what the code under test touches.
_FAKE_PAGE = r"""
function fake(id, classes, inner) {
    const kept = new Set(classes || []);
    return {
        id: id || '', className: '', textContent: '', style: {}, children: [], tagName: 'DIV',
        classList: { add: (c) => kept.add(c), remove: (c) => kept.delete(c), contains: (c) => kept.has(c) },
        replaceChildren(...kids) { this.children = kids; },
        querySelector(sel) { return (inner && inner[sel]) || null; },
    };
}
const calls = { reconcile: 0, stopWaiting: 0, cleanup: [] };
function reconcileNavGroupLabels() { calls.reconcile++; }
function navStopWaiting() { calls.stopWaiting++; }
// static/js/side-menu.js puts it into the menu or takes it out: here at once.
function navShow(section, shown) { if (section === 'temp-creds') nav.style.display = shown ? 'flex' : 'none'; }
function cleanupPreviousView(next) { calls.cleanup.push(next); }
const dashNav = fake('', ['sidebar-item', 'active']);
const nav = fake('', ['sidebar-item']);
const card = fake('', ['stat-card']);
const generate = fake('generate-temp-creds-btn');
const toolbar = fake('', ['toolbar']);
const list = fake('active-temp-creds');
list.children = [fake('a-credential-row')];
const section = fake('temp-creds-section', ['content-section'].concat(__SECTION_OPEN__ ? ['active'] : []),
                     { '.toolbar': toolbar });
const dashSection = fake('dashboard-section', ['content-section'].concat(__SECTION_OPEN__ ? [] : ['active']));
const byId = { 'generate-temp-creds-btn': generate, 'active-temp-creds': list, 'temp-creds-section': section,
               'dashboard-section': dashSection };
global.document = {
    querySelector: (sel) => ({ '.sidebar-item[data-section="temp-creds"]': nav,
                               '.stat-card[data-go="temp-creds"]': card })[sel] || null,
    querySelectorAll: (sel) => ({ '.sidebar-item': [dashNav, nav], '.content-section': [dashSection, section] })[sel]
                               || [],
    getElementById: (id) => byId[id] || null,
    createElement: (tag) => Object.assign(fake(), { tagName: tag.toUpperCase() }),
};
const TEMP_CREDS_NOT_OFFERED = 'Temporary credentials are not offered on this deployment.';
let tempCredsOffered = __OFFERED__;
function seen() {
    return {
        nav: nav.style.display || '', card: card.style.display || '', generate: generate.style.display || '',
        toolbar: toolbar.style.display || '',
        list: list.children.map((c) => ({ tag: c.tagName || 'DIV', id: c.id, cls: c.className, text: c.textContent })),
        section_open: section.classList.contains('active'), dashboard_open: dashSection.classList.contains('active'),
        dashboard_item_active: dashNav.classList.contains('active'), calls,
    };
}
"""

_ROW = {"tag": "DIV", "id": "a-credential-row", "cls": "", "text": ""}
_SENTENCE = {"tag": "P", "id": "temp-creds-not-offered", "cls": "text-secondary",
             "text": "Temporary credentials are not offered on this deployment."}


def _page(call, *, offered, section_open=False):
    code = (_FAKE_PAGE.replace("__SECTION_OPEN__", json.dumps(section_open))
            .replace("__OFFERED__", json.dumps(offered))
            + _function("tempCredsNotOffered") + _function("applyTempCredsOffered")
            + _function("showTempCredsNotOffered") + _function("openTempCredsNotOffered")
            + call + ";\nconsole.log(JSON.stringify(seen()));\n")
    return _node(code)


@pytest.mark.parametrize("offered", [True, None])
def test_apply_hides_nothing_where_they_are_offered_or_not_yet_known(offered):
    """A standard deployment (true), and any page before the answer (null): every way in stays as it was."""
    for section_open in (False, True):
        got = _page("applyTempCredsOffered()", offered=offered, section_open=section_open)
        assert (got["nav"], got["card"], got["generate"], got["toolbar"]) == ("", "", "", ""), got
        assert got["list"] == [_ROW] and got["calls"]["reconcile"] == 0, got


def test_apply_hides_every_way_in_where_they_are_not_offered():
    got = _page("applyTempCredsOffered()", offered=False)
    assert (got["nav"], got["card"], got["generate"]) == ("none", "none", "none"), got
    assert got["calls"]["reconcile"] == 1, "the group headers are tidied after the item goes"
    assert got["list"] == [_ROW] and got["toolbar"] == "", "a page that is not open is left alone"
    open_ = _page("applyTempCredsOffered()", offered=False, section_open=True)
    assert open_["list"] == [_SENTENCE] and open_["toolbar"] == "none", "the open page becomes the sentence"


def test_the_sentence_page_has_no_list_no_toolbar_and_no_generate():
    got = _page("showTempCredsNotOffered()", offered=False, section_open=True)
    assert got["list"] == [_SENTENCE], got
    assert (got["generate"], got["toolbar"]) == ("none", "none"), got


def test_opening_the_page_where_they_are_not_offered_opens_the_sentence_alone():
    got = _page("openTempCredsNotOffered()", offered=False)
    assert got["section_open"] is True and got["dashboard_open"] is False, got
    assert got["dashboard_item_active"] is False, "no other sidebar item is left marked as the open page"
    assert got["list"] == [_SENTENCE] and (got["generate"], got["toolbar"]) == ("none", "none"), got
    assert got["calls"]["cleanup"] == ["temp-creds"] and got["calls"]["stopWaiting"] == 1, got


def _sftp_runs(answers, fresh=None):
    """Call _tcSftpRuns once per answer (a /health body, "fail" for a request that fails, or "garbled" for a body
    that is not JSON), with ``fresh[i]`` as the call's argument: what each call resolved to, and how many requests
    were sent."""
    code = r"""
const API_BASE = 'https://vault.example.com';
const answers = __ANSWERS__;
const fresh = __FRESH__;
let sent = 0;
global.fetch = async (url) => {
    if (url !== API_BASE + '/health') throw new Error('asked ' + url);
    const answer = answers[sent++];
    if (answer === 'fail') throw new Error('offline');
    const json = async () => { if (answer === 'garbled') throw new SyntaxError('not JSON'); return answer; };
    return { ok: true, json };
};
""".replace("__ANSWERS__", json.dumps(answers)).replace("__FRESH__", json.dumps(fresh or [])) \
        + _function("_tcSftpRuns").replace("function _tcSftpRuns", """
let _tcSftpAsk = null;
function _tcSftpRuns""", 1) + r"""
(async () => {
    const seen = [];
    for (let i = 0; i < answers.length; i++) seen.push(await _tcSftpRuns(fresh[i]));
    console.log(JSON.stringify({ seen, sent }));
})().catch((e) => { console.error(e); process.exit(1); });
"""
    return _node(code)


@pytest.mark.parametrize("sftp, runs", [("disabled", False), ("running", True), ("external", True), ("down", True)])
def test_sftp_runs_is_false_only_where_health_says_disabled(sftp, runs):
    assert _sftp_runs([{"sftp": sftp}]) == {"seen": [runs], "sent": 1}


@pytest.mark.parametrize("answer", ["fail", "garbled"])
def test_sftp_runs_counts_as_running_while_health_cannot_be_asked_and_asks_again(answer):
    """The dialog then shows its SFTP lines, as it always did; the next dialog asks again."""
    assert _sftp_runs([answer, {"sftp": "disabled"}]) == {"seen": [True, False], "sent": 2}


def test_sftp_runs_is_kept_for_the_dialog_and_asked_afresh_when_generate_opens():
    assert _sftp_runs([{"sftp": "running"}, {"sftp": "disabled"}]) == {"seen": [True, True], "sent": 1}
    assert _sftp_runs([{"sftp": "running"}, {"sftp": "disabled"}], fresh=[True, True]) == \
        {"seen": [True, False], "sent": 2}
    assert "_tcSftpRuns(true);" in _function("showGenerateTempCreds")
    assert "_tcSftpRuns().then((runs) => {" in _function("showTempCredsModal"), "the dialog reads that answer"


def test_refused_because_many_ask_it_is_put_down_to_be_asked_again():
    got = _ask(["refused", {"services": {"temp_credentials": False}}])
    assert got["seen"][0] == {"resolved": True, "offered": None, "not_offered": False}
    assert got["again"] == [["features", True]] and got["seen"][1]["not_offered"]


def _quick_actions(*, offered, scoped=False, told=True):
    """Draw the dashboard's quick actions (static/js/dashboard-actions.js) for a person who may make a temporary
    credential: ``offered`` is what tempCredsOfferedKnown resolves to, "absent" for a page without it, or "hang" for
    app.js's own tempCredsOfferedKnown with a GET /features that never answers. ``told`` is what GET /auth/session
    says of this session (may_make_temp_credentials), None for one that has not answered."""
    module = ACTIONS.replace("window.DashboardActions = { render,",
                             "window.DashboardActions = { renderQuickActions, render,", 1)
    assert module != ACTIONS
    code = r"""
global.window = global;
function node(tag) {
    return { tagName: tag, children: [], className: '', textContent: '', hidden: false,
             appendChild(c) { this.children.push(c); }, replaceChildren(...k) { this.children = k; },
             addEventListener() {}, contains() { return false; } };
}
const host = node('div');
global.document = {
    getElementById: (id) => (id === 'dashboard-quick-actions' ? host : null),
    createElement: (tag) => node(tag.toUpperCase()),
    createTextNode: (text) => ({ text }),
    querySelectorAll: () => [],
};
var authToken = 'token-of-the-person';
var isScopedTemp = __SCOPED__;
var sessionAccess = __TOLD__ === null ? null : { may_make_temp_credentials: __TOLD__, scope_caps: [] };
function hasPermission(group) { return group === 'TEMP_CREDS_MANAGE'; }
const OFFERED_ANSWER = __OFFERED__;
if (OFFERED_ANSWER !== 'absent' && OFFERED_ANSWER !== 'hang') {
    global.tempCredsOfferedKnown = () => Promise.resolve(OFFERED_ANSWER);
}
""".replace("__SCOPED__", json.dumps(scoped)).replace("__OFFERED__", json.dumps(offered)).replace("__TOLD__", json.dumps(told)) \
        + _function("tempCredRights") + (r"""
const API_BASE = 'https://vault.example.com';
const TEMP_CREDS_ASK_MS = 50;
let tempCredsOffered = null;
let _tempCredsOfferedAsk = null;
const navDeciding = new Map();
function applyTempCredsOffered() {}
global.fetch = () => new Promise(() => {});   // GET /features never answers
function openingHeaders() { return {}; }
""" + _function("tempCredsOfferedKnown") + "global.tempCredsOfferedKnown = tempCredsOfferedKnown;\n"
        if offered == "hang" else "") + module + r"""
window.DashboardActions.renderQuickActions({ mine: {} }).then(() => {
    console.log(JSON.stringify({ ids: host.children.map((b) => b.id), hidden: host.hidden }));
}, (e) => { console.error(e); process.exit(1); });
"""
    return _node(code)


@pytest.mark.parametrize("scoped", [False, True])
def test_the_quick_action_follows_whether_they_are_offered(scoped):
    assert _quick_actions(offered=True, scoped=scoped) == {"ids": ["qa-temp-cred"], "hidden": False}
    assert _quick_actions(offered=False, scoped=scoped) == {"ids": [], "hidden": True}
    assert _quick_actions(offered="absent", scoped=scoped) == {"ids": ["qa-temp-cred"], "hidden": False}


def test_the_quick_action_goes_by_the_servers_word_on_this_session():
    """The account's right alone is not enough: a temporary session, an account from outside and a temporary
    administrator are refused with it. Not known yet: offered to nobody; the page draws it when the answer comes."""
    assert _quick_actions(offered=True, told=False)["ids"] == []
    assert _quick_actions(offered=True, told=False, scoped=True)["ids"] == []
    assert _quick_actions(offered=True, told=None)["ids"] == []
    assert _quick_actions(offered=True, told=None, scoped=True)["ids"] == []


def test_the_quick_actions_are_drawn_when_features_never_answers():
    """Not left waiting: drawn after the short wait, the action offered as on a standard deployment."""
    assert _quick_actions(offered="hang") == {"ids": ["qa-temp-cred"], "hidden": False}


def _dialog(*, health, surface="user", source=APP):
    """Show the new credential's dialog (showTempCredsModal) with a fake page: ``health`` is GET /health's body, or
    "fail" for a request that fails; ``surface`` is the page's (GET /info). What the dialog's markup was, which of
    its fields were hidden afterwards, and what was put in front of them."""
    code = r"""
const API_BASE = 'https://vault.example.com';
global.window = { location: { origin: 'https://vault.example.com', hostname: 'vault.example.com' } };
const HEALTH = __HEALTH__;
global.fetch = async (url) => {
    if (url !== API_BASE + '/health') throw new Error('asked ' + url);
    if (HEALTH === 'fail') throw new Error('offline');
    return { ok: true, json: async () => HEALTH };
};
let pageSurface = __SURFACE__;
let _tcSftpAsk = null;
let _tcVaultObjs = {};
function iconSvg(name, cls) { return '<svg data-icon="' + name + '" class="' + (cls || '') + '"></svg>'; }
function formatServerTime(value, fallback) { return value || fallback; }
function closeTempCredsModal() {}
function showError() {}
function apiRequest() { return Promise.resolve({ available: true, fingerprint_sha256: 'SHA256:abc' }); }
const wired = [];
function part(name) {
    return { name, style: {}, put: [], addEventListener() {}, textContent: '',
             insertAdjacentHTML(where, html) { this.put.push([where, html]); },
             querySelectorAll(sel) {
                 return (name === 'web' && (sel === '.cred-copy-btn' || sel === '.cred-field-input'))
                     ? [{ addEventListener: () => wired.push(sel) }] : [];
             } };
}
const commandField = part('sftp-command'), keyField = part('sftp-host-key'), web = part('web');
let markup = null;
const modal = {
    querySelectorAll: (sel) => (sel === '.cred-code'
        ? [{ closest: (s) => (s === '.cred-field' ? commandField : null) },
           { closest: (s) => (s === '.cred-field' ? keyField : null) }] : []),
    querySelector: (sel) => (sel === '#tc-web-sign-in' ? (commandField.put.length ? web : null) : part(sel)),
};
const Dialogs = { build: ({ body }) => {
    markup = body.innerHTML;
    return { modal, buttons: [{ classList: { add() {} } }], saved() {} };
} };
global.document = {
    createElement: () => ({ innerHTML: '' }),
    getElementById: (id) => (id === 'temp-creds-modal' ? modal : null),
};
""".replace("__HEALTH__", json.dumps(health)).replace("__SURFACE__", json.dumps(surface)) \
        + _function("escapeHtml", source) + _function("_tcSftpRuns", source) \
        + _function("showTempCredsModal", source) + r"""
showTempCredsModal({ temp_username: 'temp_ab12', credential: 'pw-1', sftp_port: 2222, expires_at: 'soon',
                     validity_minutes: 60 });
setTimeout(() => {
    console.log(JSON.stringify({ markup, hidden: [commandField.style.display || '', keyField.style.display || ''],
                                 put: commandField.put.concat(keyField.put), wired }));
}, 20);
"""
    return _node(code)


@pytest.mark.parametrize("health", [{"sftp": "running"}, {"sftp": "external"}, "fail"])
@pytest.mark.parametrize("surface", ["user", "admin", "combined"])
def test_where_sftp_runs_the_dialog_is_as_it_always_was(health, surface):
    """No web address, the SFTP command and host key shown, nothing hidden or added: the standard dialog."""
    got = _dialog(health=health, surface=surface)
    assert "Web address" not in got["markup"] and "tc-web-sign-in" not in got["markup"]
    assert "tc-sftp-fields" not in got["markup"]
    assert "SFTP command" in got["markup"] and "sftp -P 2222 temp_ab12@vault.example.com" in got["markup"]
    assert "SFTP host key fingerprint" in got["markup"]
    assert got["hidden"] == ["", ""] and got["put"] == [] and got["wired"] == [], got


@pytest.mark.parametrize("surface", ["user", "combined", None])
def test_where_sftp_does_not_run_the_web_address_replaces_the_sftp_lines(surface):
    got = _dialog(health={"sftp": "disabled"}, surface=surface)
    assert got["hidden"] == ["none", "none"], got
    [(where, html)] = got["put"]
    assert where == "beforebegin" and 'id="tc-web-sign-in"' in html
    assert ">Web address<" in html and 'value="https://vault.example.com"' in html
    assert "Sign in there with this username and password." in html
    assert set(got["wired"]) == {".cred-copy-btn", ".cred-field-input"}, "its Copy works like the others"
    assert got["markup"] == _dialog(health={"sftp": "running"}, surface=surface)["markup"], \
        "the dialog is drawn the same; only the answer changes it"


def test_on_the_administrations_own_page_no_web_address_is_given():
    """No temporary credential signs in there, and a holder is not sent to it; the SFTP lines still go."""
    got = _dialog(health={"sftp": "disabled"}, surface="admin")
    assert got["hidden"] == ["none", "none"] and got["put"] == [] and got["wired"] == [], got
