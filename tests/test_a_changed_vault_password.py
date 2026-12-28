"""A vault's password changes while a page has the vault open (static/js/app.js, run in Node with stand-ins).

Every wrong vault password counts against the person who sent it, and five in five minutes lock them out of the vault,
the right password included. The page gives a password once and goes on with a receipt for it, which counts nothing
when it is refused; it is sent once all the same: whatever kept it lets it go, the vault is covered, and the new
password is asked for in its place.

The stand-in server below counts as the real one does (app/services/vault_service.py get_vault). The same thing in a
browser, against a running vault: test_ui_a_changed_vault_password.py.
"""
import ast
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from _vault_receipts_page import GIVES, RECEIPTS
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


PAGE = RECEIPTS + _between(APP, "const state = {", "\n};\n") + REQUESTS + _between(
    APP, "const FILE_WATCH_MS = ", "const FILE_WATCH_FRESH_MS = 5000;\n") + _between(APP, "const filesKeyOf = ", ";\n") + "".join(_function(n) for n in (
    "loadVaultFiles", "_listVaultFiles", "filesTooLongHere", "filesTooLongSays", "filesStillComing", "filesPlaceSays",
    "listedHere", "backToTheListed",
    "filesSignature", "_freshFileWatch", "startVaultFileWatch", "stopVaultFileWatch", "refreshFilesIfChanged",
    "coverVault", "putVaultCover", "uncoverVault", "openCoveredVault", "askToStayIn", "placeStayLine", "stayInOver",
    "dialogsUnderCover", "dialogsBack", "focusInto")) + _between(
    APP, "const VAULT_COVERS = {", "\n};\n") + _between(APP, "const OVER_THE_VAULT_COVER = ", ";\n") + "let _stayLine = null;\nvar _previewOfVault = null;\n" + _between(
    APP, "let _leavingGone = null;", "\n// ---- An open vault that asks for its password again")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const print = console.log.bind(console);
console.log = () => {}; console.error = () => {}; console.warn = () => {};
const errorKind = () => '';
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
// A receipt's own time does not pass here; the page looks at it twice a minute.
globalThis.setTimeout = (fn, ms) => {
    if (ms >= 30000) return 0;
    waited.push(ms); Promise.resolve().then(fn); return waited.length;
};
function isZkVault() { return false; }
async function zkRefreshOpenVaultHeader() {}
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
// The server: one password, a count of wrong ones, and the refusals in its own words. ``sent``: what each request stood
// for: "typed ..." a password given, and else the password whose receipt came with it.
const server = { password: 'old', wrong: 0, sent: [], items: [{ id: 'f', type: 'file', name: 'plan.txt' }] };
const LIMIT = 5;
function answer(status, body) {
    return { status, ok: status < 400, headers: { get: (h) => (h === 'content-type' ? 'application/json' : null) },
             json: async () => body, text: async () => JSON.stringify(body), clone() { return answer(status, body); } };
}
globalThis.fetch = async (url, opts) => {
    const opening = url.endsWith('/receipts') ? JSON.parse(opts.body) : null;
    const headers = (opts && opts.headers) || {};
    if (headers['X-Vault-Password']) throw new Error('a password was sent with a request');
    const given = opening ? null : opensWith(headers);
    server.sent.push(opening ? (opening.password ? `typed ${opening.password}` : 'stored') : given);
    if (server.password) {
        const no = (detail, why) => answer(401, { detail, vault_id: VAULT, ...why });
        if (server.wrong >= LIMIT && (!opening || opening.password)) {
            return answer(429, { detail: 'Too many vault access attempts. Please try again later.' });
        }
        if (opening) {
            const got = openedWith(opening, server.password);
            if (got.status && opening.password) server.wrong += 1;
            return got.status ? no(got.body.detail, got.body) : answer(200, got);
        }
        if (!given) return no('Vault password is required');
        if (given !== server.password) return no('Vault password is required', { reason: 'password_changed' });
    } else if (opening) return answer(200, { open: null, stored: null });
    return answer(200, { items: server.items });
};
// The vault open on the page, as openVault leaves it.
async function open(password) {
    state.currentVault = { id: VAULT, name: 'Plans', has_password: !!password, unlock_remember_minutes: 15 };
    state.currentVaultId = VAULT;
    state.vaultKey = password ? await vaultKeyFrom(VAULT, { password }) : VaultReceipts.keyOf(VAULT);
    if (!(await loadVaultFiles())) throw new Error('not opened');
    state.unlockedVaultId = VAULT;
    startVaultFileWatch();
    server.sent.length = 0;
}
// The password whose receipt the page has for the open vault, and the one whose receipt lies in the tab's store.
const held = () => receiptIsFor('open', state.vaultKey && state.vaultKey.value);
const stored = (id = VAULT) => receiptIsFor('stored', VaultReceipts.stored(id));
const covered = () => ({ shown: [!cover.hidden, view.classList.contains('vault-is-covered')].join(),
    title: document.getElementById('vault-covered-title').textContent,
    error: document.getElementById('vault-covered-error').textContent });
const out = (v) => print(JSON.stringify(v));
""" % {"vault": VAULT, "other": OTHER}


def _node(body, *more):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    failed = "})().catch((e) => { print(e.stack); process.exit(1); });"
    script = "\n".join((PRELUDE, GIVES, PAGE, *more, "(async () => {", body, failed))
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
        kept: [held(), stored(), sessionStorage.getItem('dv_vault_receipts')] };
    server.sent.length = 0;
    document.getElementById('vault-covered-password').value = 'new';
    vaultKeyTimer = null;
    await openCoveredVault('new');
    const watched = vaultKeyTimer !== null;                            // its time is looked at again
    await tick();
    out({ while_covered, watched, after: { sent: server.sent, wrong: server.wrong, cover: covered(), drawn, resumed,
        password: held(), remembered: stored(),
        field: document.getElementById('vault-covered-password').value, said } });""")
    then = got["while_covered"]
    assert then["sent"] == ["old"] and then["wrong"] == 0 and got["watched"]
    assert then["cover"] == {"shown": BOTH, "title": "This vault's password was changed", "error": ""}
    assert then["drawn"] == [], "the names stay in the page behind the cover"
    assert then["kept"] == [None, None, None]
    assert got["after"] == {"sent": ["typed new", "new", "new"], "wrong": 0,
                            "cover": {**then["cover"], "shown": NEITHER}, "drawn": ["plan.txt"], "resumed": [VAULT],
                            "password": "new", "remembered": "new",
                            "field": "", "said": []}


def test_what_a_vault_gave_is_sent_to_that_vault_alone():
    """Another vault opened, or asking for its own password: the receipt held is not its. Mutation: the open vault's
    key whatever the vault: caught."""
    got = _node("""
    await open('old');
    const what = (vault) => opensWith(vaultPasswordHeader(vault));
    const plans = state.currentVault, mine = what(plans);
    state.currentVault = { id: OTHER, name: 'Other', has_password: true };
    state.currentVaultId = OTHER;
    const there = [state.vaultKeyOf(OTHER), Object.keys(vaultPasswordHeader(state.currentVault)), what(plans)];
    const late = await vaultKeyFrom(VAULT, { password: 'old' });       // typed, and the person went on meanwhile
    const after = [state.vaultKeyOf(OTHER), late === state.vaultKey];
    state.vaultKey = null;
    out({ mine, there, after, none: Object.keys(vaultPasswordHeader(plans)) });""")
    assert got["mine"] == "old"
    assert got["there"] == [None, [], "old"]
    assert got["after"] == [None, True] and got["none"] == []


def test_a_wrong_password_in_the_cover_is_sent_once_and_the_cover_stays():
    got = _node("""
    await open('old');
    server.password = 'new';
    await tick();
    server.sent.length = 0;
    await Promise.all([openCoveredVault('nwe'), openCoveredVault('nwe')]);     // a double click on Unlock
    await tick(); await loadVaultFiles();
    const first = { sent: server.sent.slice(), cover: covered(), password: held() };
    server.wrong = LIMIT;
    await openCoveredVault('new');
    out({ first, locked: covered(), said });""")
    assert got["first"]["sent"] == ["typed nwe"]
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
    assert got["sent"] == [None, "typed wrong", "typed one", "one", "one", "one"]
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
    assert got == {"sent": ["typed new", "folder", "new"], "cover": NEITHER, "drawn": ["plan.txt"], "clicks": [3],
                   "said": [], "lines": ["This folder was deleted or moved, so you are back at the top of the vault."]}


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
    out({ cover: covered(), said, password: held() });""")
    assert got["cover"]["shown"] == NEITHER and got["cover"]["error"] == ""
    assert got["said"] == [] and got["password"] is None


def test_a_late_answer_to_an_earlier_receipt_leaves_the_unlocked_vault_alone():
    got = _node("""
    server.password = 'new';
    await open('new');
    const refused = (vaultId, detail, headers) => noteVaultRefusal(`/vaults/${vaultId}/files`, headers, { detail });
    const mine = state.vaultKey.headers();
    await refused(VAULT, 'Vault password is required', { 'X-Vault-Receipt': 'open:0:old' });  // sent before the change
    await refused(VAULT, 'Vault password is required', {});                             // sent while it was covered
    await refused(VAULT, 'Invalid file password', { ...mine });                         // a file's own password
    await refused(VAULT, 'Invalid vault password', {});                                 // typed into a form
    await refused(OTHER, 'Vault password is required', { ...mine });                    // another vault's
    out({ cover: covered().shown, password: held(), kept: stored() });""")
    assert got == {"cover": NEITHER, "password": "new", "kept": "new"}


def test_a_paste_lets_go_of_the_receipt_that_was_refused_and_of_no_other():
    """A copy or a move sends two vaults' receipts, and the server names the vault that refused."""
    got = _node("""
    const here = await vaultKeyFrom(VAULT, { password: 'old' });
    const there = VaultReceipts.take(OTHER, receiptsFor('there'));
    const both = () => ({ ...there.headers(), ...here.headers(true) });
    const left = () => [here.value, there.value].map((v) => receiptIsFor('open', v)).concat(stored(), stored(OTHER));
    const url = `/vaults/${OTHER}/files/f/copy`;
    const why = { detail: 'Vault password is required', reason: 'password_changed' };
    const dest = both();
    await noteVaultRefusal(url, dest, { ...why, vault_id: VAULT });
    const one = { dest: Object.keys(dest), left: left() };
    const source = { ...there.headers(), 'X-Dest-Vault-Receipt': 'x' };
    await noteVaultRefusal(url, source, { ...why, vault_id: OTHER });
    out({ one, source: Object.keys(source), left: left() });""")
    assert got["one"] == {"dest": ["X-Vault-Receipt"], "left": [None, "there", None, "there"]}
    assert got["source"] == ["X-Dest-Vault-Receipt"]
    assert got["left"] == [None, None, None, None]


def test_the_headers_a_loop_sends_again_lose_a_refused_receipt():
    """Deleting or moving several files makes every request from one headers object."""
    got = _node("""
    await open('old');
    server.password = 'new';
    const headers = state.vaultKey.headers();
    for (let i = 0; i < 6; i += 1) {
        await apiRequest(`/vaults/${VAULT}/files/${i}/delete`, { method: 'POST', headers }).catch(() => {});
    }
    out({ sent: server.sent, wrong: server.wrong, headers });""")
    assert got == {"sent": ["old", None, None, None, None, None], "wrong": 0, "headers": {}}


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
    """A message sent again as it was would be refused with every press of Retry. Its receipt is asked for once more,
    and the one the vault gave last goes with it."""
    chat = _between(CHAT, "const NO_LONGER_THERE =", ";\n") + "".join(
        _function(n, CHAT) for n in ("withKeys", "retry", "notSent", "passwordRefused", "askPasswordsAgain"))
    got = _node("""
    const asked = []; let typed = null;
    globalThis.showPrompt = async (m) => { asked.push(m); return typed; };
    globalThis.emit = () => {}; globalThis.mergeMessages = () => {}; globalThis.didHere = () => {};
    globalThis.S = { drafts: new Map() }; globalThis.refusedElsewhere = () => {};
    globalThis.showToast = (m) => said.push(m);
    const sent = [];
    globalThis.api = async (path, how) => {
        const body = JSON.parse(how.body);
        const pw = receiptIsFor('open', (body.vault_receipts || {})[VAULT]);
        sent.push(pw);
        if (body.vault_passwords) throw new Error('a password was sent with a message');
        if (pw !== 'new') throw new Error('The password of a vault you picked files from is wrong.');
        return { message: { seq: 1 } };
    };
    const key = await vaultKeyFrom(VAULT, { password: 'old' }, { store: false });
    const local = { _body: { text: 'x', files: [{ vault_id: VAULT, file_id: 'f' }] }, _keys: { [VAULT]: key } };
    server.password = 'new';
    await retry('c', local);
    await retry('c', local);                           // the person closes the question: nothing is sent
    typed = 'nwe';
    await retry('c', local);                           // mistyped: said, and nothing is sent
    const before = { sent: sent.slice(), said: said.splice(0) };
    typed = 'new';
    await retry('c', local);
    out({ before, sent, asked: asked.length, state: local._state, kept: stored(),
        body: Object.keys(local._body) });""", chat)
    assert got == {"before": {"sent": ["old"], "said": ["Invalid vault password"]}, "sent": ["old", "new"], "asked": 3,
                   "state": "sending", "kept": None, "body": ["text", "files"]}


def test_every_request_into_a_vault_goes_where_a_refused_password_is_noticed():
    """A plain fetch to a vault's own address would keep a refused password unnoticed. Each one there is, is named."""
    known = {
        "app.js": {"/download`": 3, "/vaults/${vaultId}`": 1,      # _downloadRefusal; mayReplaceFilesIn (marked
                                                                   # as an access check) sends none
                   "/uploads/${it.sessionId}`": 1},                # let go as the page is left: nobody reads the answer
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
    # A file copied from another vault is read there through it, and in no other way.
    between = strip_comments((ROOT / "static" / "js" / "between-vaults.js").read_text(encoding="utf-8"))
    assert between.count("_fetchWhenFree(") == 1 and not re.search(r"(?<![\w.])fetch\(", between)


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


def test_the_page_knows_every_sentence_the_server_has_for_a_changed_password():
    """The page reads the refusal's sentence: what it does not know is no refused password to it, and an upload the
    change stopped is then told to start over in place of waiting for the new password."""
    known = re.compile(re.search(r"\nconst VAULT_PASSWORD_REFUSED = /(.+)/;\n", APP).group(1))
    server = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    said = {}
    for made in ast.walk(server):
        if isinstance(made, (ast.FunctionDef, ast.AsyncFunctionDef)) and made.name in (
                "_reauthorize_after_body", "_vault_again"):
            said[made.name] = [text.value for refusal in ast.walk(made) if isinstance(refusal, ast.Raise)
                               for text in ast.walk(refusal)
                               if isinstance(text, ast.Constant) and "password" in str(text.value)]
    assert sorted(said) == ["_reauthorize_after_body", "_vault_again"]
    for name, sentences in said.items():
        assert len(sentences) == 1 and known.search(sentences[0]), (name, sentences)
