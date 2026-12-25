"""A vault's password changes while a page has the vault open (static/js/app.js, run in Node with stand-ins).

Every wrong vault password counts against the person who sent it, and five in five minutes lock them out of the vault,
the right password included. The open vault asks for its files every six seconds, so a page that went on sending the
password it was opened with locked its own reader out in half a minute. A refused password is sent once: whatever kept
it lets it go, the vault is covered, and the new password is asked for in its place.

The stand-in server below counts as the real one does (app/services/vault_service.py get_vault). The same thing in a
browser, against a running vault: test_ui_a_changed_vault_password.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from test_session_told_renewal_and_retry import REQUESTS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
CHAT = (ROOT / "static" / "js" / "chat.js").read_text(encoding="utf-8")
VAULT = "11111111-2222-3333-4444-555555555555"
OTHER = "99999999-8888-7777-6666-555555555555"
BOTH, NEITHER = "true,true", "false,false"            # the cover shown, and the vault behind it hidden


def _between(js, start, end):
    at = js.index(start)
    return js[at:js.index(end, at) + len(end)]


def _function(name, js=APP):
    found = re.search(rf"\n(    )?(?:async )?function {re.escape(name)}\(", js)
    assert found, name
    return _between(js[found.start() + 1:], "", "\n" + (found.group(1) or "") + "}\n")


PAGE = _between(APP, "const state = {", "\n};\n") + REQUESTS + _between(
    APP, "const FILE_WATCH_MS = ", "const FILE_WATCH_FRESH_MS = 5000;\n") + _between(APP, "const filesKeyOf = ", ";\n") + "".join(_function(n) for n in (
    "loadVaultFiles", "_listVaultFiles", "filesTooLongHere", "filesTooLongSays", "filesStillComing", "filesPlaceSays",
    "listedHere", "backToTheListed",
    "filesSignature", "_freshFileWatch", "startVaultFileWatch", "stopVaultFileWatch", "refreshFilesIfChanged",
    "coverVault", "putVaultCover", "uncoverVault", "openCoveredVault", "vaultPasswordHeader")) + _between(
    APP, "let _leavingGone = null;", "\n// ---- An open vault whose password changed")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const print = console.log.bind(console);
console.log = () => {}; console.error = () => {}; console.warn = () => {};
const errorKind = () => '';
globalThis.CustomEvent = class { constructor(type, how) { this.type = type; this.detail = how.detail; } };
const told = [];
document.dispatchEvent = (e) => { told.push(e); return true; };
globalThis.sessionStorage = { kept: {}, setItem(k, v) { this.kept[k] = v; },
    getItem(k) { return this.kept[k] || null; }, removeItem(k) { delete this.kept[k]; } };
var API_BASE = '';
var authToken = 'the-token';
function authHeaders() { return {}; }
const said = [];
function showError(m) { said.push(m); }
function showWarning(m) { said.push(m); }
function showInfo() {} function showSuccess() {} function showPermissionDenied() {}
// The page waits before it asks a second time whether the vault is gone: here it only notes for how long.
const waited = [];
// A remembered password's own time does not pass here; the page looks at it every minute.
globalThis.setTimeout = (fn, ms) => {
    if (ms >= 60000) return 0;
    waited.push(ms); Promise.resolve().then(fn); return waited.length;
};
function isZkVault() { return false; }
function updateBreadcrumb() {}
function _retryAfterMs() { return null; }
let drawn = null;
function renderVaultFiles() { drawn = state.currentFiles.map((i) => i.name); }
const resumed = [];
const uploadManager = { refreshResumable() {}, vaultUnlocked(id) { resumed.push(id); } };
let ticks = [];
globalThis.setInterval = (fn) => { ticks.push(fn); return ticks.length; };
globalThis.clearInterval = (n) => { ticks[n - 1] = null; };
// The page's clock: it stands still but for the six seconds between two ticks, and what a test adds.
let clock = 0;
Object.defineProperty(globalThis, 'performance', { value: { now: () => clock }, configurable: true });
const tick = async () => { clock += FILE_WATCH_MS; for (const fn of ticks.slice()) if (fn) await fn(); };

const el = (tag, id, into) => { const e = document.createElement(tag); e.id = id; into.appendChild(e); return e; };
const page = el('main', 'page', document.body); page.className = 'main-content';
const view = el('div', 'vault-view-section', page); view.className = 'content-section active';
// The sentences about what is gone, in the page or in a dialog (sayWhatIsGone).
const lines = (within) => Array.from((within || document.body).querySelectorAll('.gone-line'))
    .map((line) => line.children[0].textContent);
const tab = el('div', 'vault-files-tab', view); tab.className = 'vault-tab-content active';
el('tbody', 'vault-files-table-body', tab);
const cover = el('div', 'vault-covered', view); cover.hidden = true;
for (const [tag, id] of [['h3', 'vault-covered-title'], ['p', 'vault-covered-text'], ['p', 'vault-covered-error'],
                         ['input', 'vault-covered-password'], ['button', 'vault-covered-go']]) el(tag, id, cover);

const VAULT = '%(vault)s', OTHER = '%(other)s';
// The server: one password, a count of wrong ones, and the refusals in its own words.
const server = { password: 'old', wrong: 0, sent: [], items: [{ id: 'f', type: 'file', name: 'plan.txt' }] };
const LIMIT = 5;
function answer(status, body) {
    return { status, ok: status < 400, headers: { get: (h) => (h === 'content-type' ? 'application/json' : null) },
             json: async () => body, text: async () => JSON.stringify(body), clone() { return answer(status, body); } };
}
globalThis.fetch = async (url, opts) => {
    const given = ((opts && opts.headers) || {})['X-Vault-Password'] || null;
    server.sent.push(given);
    if (server.password) {
        const no = (detail) => answer(401, { detail, vault_id: VAULT });
        if (server.wrong >= LIMIT) {
            return answer(429, { detail: 'Too many vault access attempts. Please try again later.' });
        }
        if (!given) return no('Vault password is required');
        if (given !== server.password) { server.wrong += 1; return no('Invalid vault password'); }
    }
    return answer(200, { items: server.items });
};
// The vault open on the page, as openVault leaves it.
async function open(password) {
    state.currentVault = { id: VAULT, name: 'Plans', has_password: !!password, unlock_remember_minutes: 15 };
    state.currentVaultId = VAULT;
    state.setVaultPassword(password);
    if (!(await loadVaultFiles())) throw new Error('not opened');
    if (password) state.rememberVaultPassword(VAULT, password, 15);
    state.unlockedVaultId = VAULT;
    startVaultFileWatch();
    server.sent.length = 0;
}
const covered = () => ({ shown: [!cover.hidden, view.classList.contains('vault-is-covered')].join(),
    title: document.getElementById('vault-covered-title').textContent,
    error: document.getElementById('vault-covered-error').textContent });
const out = (v) => print(JSON.stringify(v));
""" % {"vault": VAULT, "other": OTHER}


def _node(body, *more):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    failed = "})().catch((e) => { print(e.stack); process.exit(1); });"
    script = "\n".join((PRELUDE, PAGE, *more, "(async () => {", body, failed))
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_old_password_is_sent_once_and_the_new_one_opens_the_vault():
    got = _node("""
    await open('old');
    server.password = 'new';
    for (let i = 0; i < 9; i += 1) await tick();                       // 54 seconds with the page open
    const while_covered = { sent: server.sent.slice(), wrong: server.wrong, cover: covered(), drawn,
        kept: [state.vaultPassword, state.rememberedVaults[VAULT] || null, sessionStorage.getItem('dv_remembered')] };
    server.sent.length = 0;
    document.getElementById('vault-covered-password').value = 'new';
    await openCoveredVault('new');
    await tick();
    out({ while_covered, after: { sent: server.sent, wrong: server.wrong, cover: covered(), drawn, resumed,
        password: state.vaultPassword, remembered: state.getRememberedVaultPassword(VAULT),
        field: document.getElementById('vault-covered-password').value, said } });""")
    then = got["while_covered"]
    assert then["sent"] == ["old"] and then["wrong"] == 1
    assert then["cover"] == {"shown": BOTH, "title": "This vault's password was changed", "error": ""}
    assert then["drawn"] == [], "the names stay in the page behind the cover"
    assert then["kept"] == [None, None, None]
    assert got["after"] == {"sent": ["new", "new"], "wrong": 1, "cover": {**then["cover"], "shown": NEITHER},
                            "drawn": ["plan.txt"], "resumed": [VAULT], "password": "new", "remembered": "new",
                            "field": "", "said": []}


def test_a_vaults_password_is_held_for_that_vault_alone():
    """Another vault opened, or asking for its own password: the one held is not its. Nor is one typed for a vault that
    is not the open one any more. Mutation: held without its vault: caught."""
    got = _node("""
    await open('old');
    const mine = vaultPasswordHeader(state.currentVault);
    const plans = state.currentVault;
    state.currentVault = { id: OTHER, name: 'Other', has_password: true };
    state.currentVaultId = OTHER;
    const there = [state.vaultPassword, state.vaultPasswordOf(OTHER), vaultPasswordHeader(state.currentVault)];
    const of_plans = [state.vaultPasswordOf(VAULT), vaultPasswordHeader(plans)];
    state.setVaultPassword('typed late', VAULT);
    const late = [state.vaultPassword, state.vaultPasswordOf(OTHER)];
    state.setVaultPassword('its own');
    const own = [state.vaultPassword, state.vaultPasswordOf(VAULT)];
    state.currentVault = null;
    out({ mine, there, of_plans, late, own, none: state.vaultPassword });""")
    assert got["mine"] == {"X-Vault-Password": "old"}
    assert got["there"] == [None, None, {}]
    assert got["of_plans"] == ["old", {"X-Vault-Password": "old"}]
    assert got["late"] == [None, None]
    assert got["own"] == ["its own", None]
    assert got["none"] is None


def test_a_wrong_password_in_the_cover_is_sent_once_and_the_cover_stays():
    got = _node("""
    await open('old');
    server.password = 'new';
    await tick();
    server.sent.length = 0;
    await Promise.all([openCoveredVault('nwe'), openCoveredVault('nwe')]);     // a double click on Unlock
    await tick(); await loadVaultFiles();
    const first = { sent: server.sent.slice(), cover: covered(), password: state.vaultPassword };
    server.wrong = LIMIT;
    await openCoveredVault('new');
    out({ first, locked: covered(), said });""")
    assert got["first"]["sent"] == ["nwe"]
    assert got["first"]["password"] is None
    assert got["first"]["cover"]["shown"] == BOTH
    assert got["first"]["cover"]["error"] == "That is not the password of this vault."
    assert got["locked"]["shown"] == BOTH
    assert got["locked"]["error"] == "Too many vault access attempts. Please try again later."
    assert got["said"] == [], "said twice: in the cover and in a passing notice"


def test_a_vault_that_got_a_password_while_open_asks_for_it_and_one_that_lost_it_does_not():
    got = _node("""
    server.password = null;
    await open(null);
    server.password = 'new';
    await tick();
    const got = covered();
    server.password = null;
    state.currentVault.has_password = false;          // what the access check finds (startVaultAccessWatch)
    await openCoveredVault('');
    out({ got, wrong: server.wrong, has: state.allVaults || null, after: covered().shown, drawn });""")
    assert got["got"]["shown"] == BOTH and got["got"]["title"] == "This vault now has a password"
    assert got["wrong"] == 0
    assert got["after"] == NEITHER and got["drawn"] == ["plan.txt"]


def test_the_cover_starts_empty_each_time_and_its_words_fit_what_happened():
    got = _node("""
    server.password = null;
    state.allVaults = [{ id: OTHER, has_password: false }, { id: VAULT, has_password: false }];
    await open(null);
    state.selectedFileIds = new Set(['f']);
    server.password = 'one';
    await tick();
    const words = document.getElementById('vault-covered-text');
    const first = { text: words.textContent, listed: state.allVaults.map((v) => v.has_password),
                    selected: state.selectedFileIds.size };
    await openCoveredVault('wrong');
    document.getElementById('vault-covered-password').value = 'wrong';
    await openCoveredVault('one');
    await tick();
    document.getElementById('vault-covered-password').value = 'left behind';
    document.getElementById('vault-covered-error').textContent = 'left behind';
    server.password = 'two';
    await tick();
    out({ first, sent: server.sent, second: { ...covered(), text: words.textContent,
        field: document.getElementById('vault-covered-password').value } });""")
    assert got["first"] == {"text": "Enter the password to go on.", "listed": [False, True], "selected": 0}
    assert got["sent"] == [None, "wrong", "one", "one", "one"]
    assert got["second"] == {"shown": BOTH, "title": "This vault's password was changed", "error": "", "field": "",
                             "text": "Enter the new password to go on."}


def test_the_folder_and_the_tab_that_were_open_are_opened_again():
    got = _node("""
    const chosen = el('button', 'a-tab', view); chosen.className = 'active';
    chosen.setAttribute('data-vault-tab', 'members');
    const clicks = []; chosen.click = () => clicks.push(server.sent.length);
    await open('old');
    server.password = 'new';
    await tick();
    server.sent.length = 0;
    state.currentFolderId = 'gone';                                 // deleted by someone else meanwhile
    const real = globalThis.fetch;
    globalThis.fetch = async (url, opts) => (url.includes('folder_id=gone')
        ? (server.sent.push('folder'), answer(404, { detail: 'Folder not found', reason: 'folder_gone' }))
        : real(url, opts));
    await openCoveredVault('new');
    out({ sent: server.sent, cover: covered().shown, drawn, clicks, said, lines: lines() });""")
    assert got == {"sent": ["folder", "new"], "cover": NEITHER, "drawn": ["plan.txt"], "clicks": [2], "said": [],
                   "lines": ["This folder was deleted or moved, so you are back at the top of the vault."]}


def test_a_list_asked_for_too_often_is_told_in_the_servers_words_once():
    """Any limit that answers 429 was told as "Too many password attempts", in a vault without a password too."""
    got = _node("""
    const busy = 'Too many requests. Please slow down.';
    server.password = null;
    await open(null);
    const real = globalThis.fetch;
    globalThis.fetch = async () => answer(429, { detail: busy });
    const again = [await loadVaultFiles(), said.splice(0)];              // the list on screen is read again
    state.unlockedVaultId = null;                                       // and one that is only being opened
    const opened = [await loadVaultFiles(), said.splice(0)];
    globalThis.fetch = async () => answer(500, { detail: 'Too many things at once (429 of them).' });
    state.unlockedVaultId = VAULT;
    await loadVaultFiles();
    globalThis.fetch = real;
    out({ again, opened, other: said, drawn });""")
    assert got["again"] == [False, ["Too many requests. Please slow down."]]
    assert got["opened"] == [False, ["Too many requests. Please slow down."]]
    assert "password" not in " ".join(got["other"]), got
    assert got["drawn"] == ["plan.txt"]


def test_what_the_vault_does_not_ask_for_covers_nothing():
    got = _node("""
    server.password = null;
    await open(null);
    await openCoveredVault('typed');                                // not covered: nothing to open
    const sent = server.sent.length;
    // A wrong current password typed into the form that changes it: the form says so itself.
    await noteVaultRefusal(`/vaults/${VAULT}/password`, {}, { detail: 'Invalid vault password' });
    const form = covered().shown;
    uncoverVault();                                                 // the vault was closed
    await noteVaultRefusal(`/vaults/${VAULT}/files`, {}, { detail: 'Vault password is required' });
    out({ sent, form, closed: covered().shown });""")
    assert got == {"sent": 0, "form": NEITHER, "closed": NEITHER}


def test_an_answer_after_the_sign_out_writes_nothing_into_the_cover():
    got = _node("""
    await open('old');
    server.password = 'new';
    await tick();
    const real = globalThis.fetch;
    globalThis.fetch = async (...a) => {
        const r = await real(...a); uncoverVault(); state.currentVault = null; return r;
    };
    await openCoveredVault('wrong');
    out({ cover: covered(), said, password: state.vaultPassword });""")
    assert got["cover"]["shown"] == NEITHER and got["cover"]["error"] == ""
    assert got["said"] == [] and got["password"] is None


def test_a_late_answer_to_an_earlier_password_leaves_the_unlocked_vault_alone():
    got = _node("""
    server.password = 'new';
    await open('new');
    const refused = (vaultId, detail, headers) => noteVaultRefusal(`/vaults/${vaultId}/files`, headers, { detail });
    await refused(VAULT, 'Invalid vault password', { 'X-Vault-Password': 'old' });      // sent before the change
    await refused(VAULT, 'Vault password is required', {});                             // sent while it was covered
    await refused(VAULT, 'Invalid file password', { 'X-Vault-Password': 'new' });       // a file's own password
    await refused(VAULT, 'Invalid vault password', {});                                 // typed into a form
    await refused(OTHER, 'Invalid vault password', { 'X-Vault-Password': 'new' });      // another vault's
    out({ cover: covered().shown, password: state.vaultPassword, kept: state.getRememberedVaultPassword(VAULT) });""")
    assert got == {"cover": NEITHER, "password": "new", "kept": "new"}


def test_a_paste_lets_go_of_the_password_that_was_refused_and_of_no_other():
    """A copy or a move sends two vaults' passwords, and the server names the one it refused."""
    got = _node("""
    state.rememberVaultPassword(VAULT, 'here', 15);
    state.rememberVaultPassword(OTHER, 'there', 15);
    const both = () => ({ 'X-Vault-Password': 'there', 'X-Dest-Vault-Password': 'here' });
    const left = () => [state.getRememberedVaultPassword(VAULT), state.getRememberedVaultPassword(OTHER)];
    const url = `/vaults/${OTHER}/files/f/copy`;
    const dest = both();
    await noteVaultRefusal(url, dest, { detail: 'Invalid vault password', vault_id: VAULT });
    const one = { dest, left: left() };
    const source = both();
    await noteVaultRefusal(url, source, { detail: 'Invalid vault password', vault_id: OTHER });
    const is = told.map((e) => [e.detail.vaultId, e.detail.is('here'), e.detail.is('there')]);
    out({ one, source, left: left(), is });""")
    assert got["one"] == {"dest": {"X-Vault-Password": "there"}, "left": [None, "there"]}
    assert got["source"] == {"X-Dest-Vault-Password": "here"}
    assert got["left"] == [None, None]
    assert got["is"] == [[VAULT, True, False], [OTHER, False, True]]


def test_the_headers_a_loop_sends_again_lose_a_refused_password():
    """Deleting or moving several files makes every request from one headers object."""
    got = _node("""
    await open('old');
    server.password = 'new';
    const headers = { 'X-Vault-Password': 'old' };
    for (let i = 0; i < 6; i += 1) {
        await apiRequest(`/vaults/${VAULT}/files/${i}/delete`, { method: 'POST', headers }).catch(() => {});
    }
    out({ sent: server.sent, wrong: server.wrong, headers });""")
    assert got == {"sent": ["old", None, None, None, None, None], "wrong": 1, "headers": {}}


def test_an_upload_stopped_by_the_change_goes_on_once_the_new_password_is_given():
    manager = _between(APP, "    vaultUnlocked(vaultId) {", "\n    },\n")
    got = _node("""
    const rows = [['a', 'error', true, VAULT], ['b', 'error', false, VAULT], ['c', 'paused', true, VAULT],
                  ['d', 'error', true, OTHER]];
    const um = { items: new Map(rows.map(([id, status, needsPassword, vaultId]) =>
                    [id, { id, status, needsPassword, vaultId }])),
        went: [], resume(id) { this.went.push(id); },
""" + manager + """    };
    um.vaultUnlocked(VAULT);
    um.vaultUnlocked(VAULT);
    out(um.went);""")
    assert got == ["a"]
    # What marks a row: the refusal its run ended on.
    run = strip_comments(_between(APP, "    async _run(id) {", "\n    },\n"))
    assert "it.needsPassword = VAULT_PASSWORD_REFUSED.test(it.error);" in run


def test_a_message_refused_for_a_vaults_password_asks_for_it_before_it_is_sent_again():
    """A message sent again as it was would send the refused password with every press of Retry."""
    chat = _between(CHAT, "const NO_LONGER_THERE =", ";\n") + "".join(
        _function(n, CHAT) for n in ("retry", "notSent", "passwordRefused", "askPasswordsAgain"))
    got = _node("""
    const asked = []; let typed = null;
    globalThis.showPrompt = async (m) => { asked.push(m); return typed; };
    globalThis.emit = () => {}; globalThis.mergeMessages = () => {}; globalThis.didHere = () => {};
    globalThis.S = { drafts: new Map() }; globalThis.refusedElsewhere = () => {};
    const sent = [];
    globalThis.api = async (path, how) => {
        const pw = JSON.parse(how.body).vault_passwords[VAULT];
        sent.push(pw);
        if (pw !== 'new') throw new Error('The password of a vault you picked files from is wrong.');
        return { message: { seq: 1 } };
    };
    const local = { _body: { text: 'x', files: [{ vault_id: VAULT, file_id: 'f' }],
                             vault_passwords: { [VAULT]: 'old' } } };
    await retry('c', local);
    await retry('c', local);                           // the person closes the question: nothing is sent
    const closed = sent.slice();
    typed = 'new';
    await retry('c', local);
    out({ closed, sent, asked: asked.length, state: local._state });""", chat)
    assert got == {"closed": ["old"], "sent": ["old", "new"], "asked": 2, "state": "sending"}


def test_every_request_into_a_vault_goes_where_a_refused_password_is_noticed():
    """A plain fetch to a vault's own address would keep a refused password unnoticed. Each one there is, is named."""
    known = {
        "app.js": {"/download`": 3, "/vaults/${vaultId}`": 2},     # _downloadRefusal; the access check and
                                                                   # mayReplaceFilesIn (marked as one) send none
        "chat.js": {"/preview`": 1},                               # a small picture of a file, never with a password
    }
    for name, expected in known.items():
        js = strip_comments((ROOT / "static" / "js" / name).read_text(encoding="utf-8"))
        plain = re.findall(r"(?<![\w.])fetch\(\s*`\$\{API_BASE\}(/vaults/.*?`)", js, re.S)
        found = {end: sum(p.endswith(end) for p in plain) for end in expected}
        resumed = 1 if name == "app.js" else 0                     # the resumed read of an encrypted download
        found = {k: v - (resumed if k == "/download`" else 0) for k, v in found.items()}
        assert found == expected, plain
        assert len(plain) == sum(expected.values()) + resumed, plain
    downloads = strip_comments(_function("_downloadFile"))
    refusals = downloads.count("throw await _downloadRefusal(response, headers, vault)")
    assert downloads.count("await fetch(") == refusals == 3
    assert "noteVaultRefusal(" in strip_comments(_function("_downloadRefusal"))
    assert "if (next.status === 401) await noteVaultRefusal(" in strip_comments(APP)
    assert "if (resp.status === 401) await noteVaultRefusal(" in strip_comments(_function("_fetchWhenFree"))


def test_the_server_names_the_vault_that_refused_and_only_a_vault():
    import uuid

    from _async_run import run_coroutine
    from app.api import api_server
    from app.services.vault_service import InvalidPasswordError, PasswordRequiredError

    vault = uuid.uuid4()

    def told(exc):
        answer = run_coroutine(api_server._file_service_error_handler(None, exc))
        return answer.status_code, json.loads(answer.body)

    assert told(InvalidPasswordError("Invalid vault password", vault)) == (
        401, {"detail": "Invalid vault password", "vault_id": str(vault)})
    assert told(PasswordRequiredError("Vault password is required", vault)) == (
        401, {"detail": "Vault password is required", "vault_id": str(vault)})
    assert told(InvalidPasswordError("Invalid file password")) == (401, {"detail": "Invalid file password"})
    # The page knows each refusal by its words: they are the server's.
    page = re.search(r"^const VAULT_PASSWORD_REFUSED = /\^\((.*)\)/;$", APP, re.M).group(1).split("|")
    source = (ROOT / "app/services/vault_service.py").read_text(encoding="utf-8") + (
        ROOT / "app/api/api_server.py").read_text(encoding="utf-8")
    for words in page:
        assert f'"{words}' in source, words
