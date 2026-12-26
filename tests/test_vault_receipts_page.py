"""What the page has in place of a vault's password (static/js/vault-receipts.js and app.js, run in Node).

A password is given once, to its vault, and the page goes on with what the vault gave for it: one receipt in the page's
memory, for the requests, and one in the tab's store, which only opens the vault again. The server's side of them:
test_vault_receipts.py. In a browser, with a running vault: test_ui_vault_receipts.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from _vault_receipts_page import GIVES, KEYS, RECEIPTS

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / "static" / "js"
APP = (JS / "app.js").read_text(encoding="utf-8")


def _between(start, end):
    at = APP.index(start)
    return APP[at:APP.index(end, at) + len(end)]


def _function(name):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", APP)
    assert found, name
    return APP[found.start() + 1:APP.index("\n}\n", found.start()) + 3]


STAGE = r"""
const assert = require('assert');
const { document } = require('./tests/js/mini_dom.js').install();
let now = 1000000000000, timers = [];
Date.now = () => now;
globalThis.setTimeout = (f, ms) => { timers.push({ f, at: now + ms, ms }); return timers.length; };
globalThis.clearTimeout = (n) => { if (n) timers[n - 1] = null; };
const settle = async () => { for (let i = 0; i < 20; i++) await null; };
// The time goes by, with the timers in their order and what they ask for answered.
const passes = async (ms) => {
    const end = now + ms;
    for (;;) {
        const next = timers.filter((t) => t && t.at <= end).sort((a, b) => a.at - b.at)[0];
        if (!next) break;
        timers[timers.indexOf(next)] = null; now = Math.max(now, next.at); next.f(); await settle();
    }
    now = end;
};
const tab = {};
globalThis.sessionStorage = { getItem: (k) => (k in tab ? tab[k] : null), setItem: (k, v) => { tab[k] = v; },
    removeItem: (k) => { delete tab[k]; } };
const heard = {};
for (const on of [globalThis.window || (globalThis.window = {}), document]) {
    on.addEventListener = (type, fn) => { (heard[type] = heard[type] || []).push(fn); };
}
const happens = (type) => (heard[type] || []).forEach((fn) => fn({}));
const MIN = 60000, HOUR = 60 * MIN;
__BEFORE__
"""

# The vaults, their passwords, and the page around the receipts.
PAGE = r"""
const A = { id: 'a', name: 'A', has_password: true }, B = { id: 'b', name: 'B', has_password: true };
const server = { a: 'of A', b: 'of B', minutes: 15, until: {}, asked: [], down: false };
async function apiRequest(path, how) {
    const id = path.split('/')[2], opening = JSON.parse(how.body);
    server.asked.push([id, opening.password ? 'typed ' + opening.password : 'stored']);
    if (server.down) throw Object.assign(new Error('The vault is busy.'), { status: 503 });
    if (server.old) throw Object.assign(new Error('Not Found'), { status: 404 });
    if (opening.password) server.until[id] = now + 12 * HOUR;
    const left = Math.round((server.until[id] - now) / 1000);
    let got = openedWith(opening, server[id], { minutes: server.minutes, seconds: left });
    if (!got.status && left <= 0) got = { status: 401, body: { detail: 'Vault password is required',
        reason: 'latest_end', hours: 12 } };
    if (got.status) throw Object.assign(new Error(got.body.detail), { status: got.status, ...got.body });
    if (server.nameless) return { open: null, stored: null };
    return got;
}
const covered = [];
let _previewOfVault = null, closed = 0;
const closeFilePreview = () => { closed += 1; _previewOfVault = null; };
const isOpenVault = (vault) => !!vault && state.currentVault === vault;
const _el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls;
    if (text) e.textContent = text; return e; };
const renderVaultFiles = () => {}, stopVaultFileWatch = () => {};
const put = (tag, id, into) => { const e = document.createElement(tag); e.id = id; into.appendChild(e); return e; };
const main = put('main', 'main', document.body); main.className = 'main-content';
const view = put('div', 'vault-view-section', main), cover = put('div', 'vault-covered', view); cover.hidden = true;
for (const id of ['title', 'text', 'error', 'password']) {
    put(id === 'password' ? 'input' : 'p', 'vault-covered-' + id, cover);
}
const says = () => (cover.hidden ? null : document.getElementById('vault-covered-title').textContent);
const line = () => document.querySelector('.stay-line');
const held = (id) => receiptIsFor('open', VaultReceipts.keyOf(id).value);
const stored = (id) => receiptIsFor('stored', VaultReceipts.stored(id));
// As openVault leaves it.
const open = async (vault, opening) => {
    state.vaultKey = await vaultKeyFrom(vault.id, opening || { password: server[vault.id] });
    state.currentVault = vault; state.unlockedVaultId = vault.id; watchVaultKey();
};
const leave = () => { uncoverVault(); state.currentVault = null; state.vaultKey = null; };
"""

LIFTED = (_between("const state = {", "\n};\n") + KEYS + _between("const VAULT_COVERS = {", "\n};\n")
          + "let _stayLine = null;\n"
          + "".join(map(_function, ("coverVault", "askToStayIn", "stayInOver", "putVaultCover", "uncoverVault",
                                    "_ownForm"))))


def _page(body, before=""):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = "\n".join((STAGE.replace("__BEFORE__", before), "var authToken = 't', _sessionsEnded = 0;", RECEIPTS,
                        GIVES,
                        LIFTED, PAGE, "(async () => {", body,
                        "})().then(() => process.exit(0), (e) => { console.error(e.stack); process.exit(1); });"))
    done = subprocess.run([node, "--expose-gc", "-"], input=script, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr


def test_a_password_is_given_once_and_nothing_keeps_it():
    """Mutations: the key keeps the password beside the receipt, the store gets the open receipt: caught."""
    _page("""
    await open(A);
    const all = () => JSON.stringify([tab, state, Object.values(state.vaultKey)]);
    assert.deepEqual(Object.keys(tab), ['dv_vault_receipts']);
    assert.deepEqual(Object.keys(JSON.parse(tab.dv_vault_receipts).a).sort(), ['expiresAt', 'receipt', 'since']);
    assert.equal(held('a'), 'of A'); assert.equal(stored('a'), 'of A');
    assert.ok(!tab.dv_vault_receipts.includes('open:'));
    assert.equal(state.vaultKey.password, null);
    assert.deepEqual(Object.keys(vaultPasswordHeader(A)), ['X-Vault-Receipt']);
    assert.deepEqual(Object.keys(state.vaultKey.headers(true)), ['X-Dest-Vault-Receipt']);
    assert.deepEqual(vaultPasswordHeader(B), {});
    // A reload: the page has the stored one alone, and gives it for both anew.
    leave(); globalThis.gc();
    await open(A, { stored: VaultReceipts.stored('a') });
    assert.deepEqual(server.asked, [['a', 'typed of A'], ['a', 'stored']]);
    assert.equal(held('a'), 'of A');""")


def test_a_sign_in_that_gets_no_receipt_goes_on_with_the_password_in_memory():
    """A session without an id of its own (a restored one of an earlier release). Nothing is stored for it."""
    _page("""
    server.nameless = true;
    await open(A);
    assert.deepEqual(vaultPasswordHeader(A), { 'X-Vault-Password': 'of A' });
    assert.deepEqual(tab, {}); assert.equal(VaultReceipts.renewIn('a'), null);
    vaultPasswordRefused('a', 'of A', {});
    assert.equal(state.vaultKey.value, null); assert.ok(says());""")


def test_whoever_works_for_a_vault_sends_what_it_gave_last():
    """An upload that waits, and a download: one key for one vault, for as long as anybody has it. Mutation: a new key
    at each opening: caught."""
    _page("""
    await open(A); const upload = VaultReceipts.keyOf('a'), first = upload.value;
    leave(); globalThis.gc(); assert.equal(upload.value, first);
    server.a = 'new'; await open(A);
    assert.ok(upload === state.vaultKey && upload.value !== first && held('a') === 'new');
    // The late refusal of the first says nothing about the one held now; that of the one held empties all of them.
    assert.equal(VaultReceipts.refused('a', first), false); assert.equal(held('a'), 'new');
    assert.equal(VaultReceipts.refused('b', upload.value), false);
    assert.equal(VaultReceipts.refused('a', upload.value), true);
    assert.deepEqual([upload.value, upload.headers(), VaultReceipts.stored('a')], [null, {}, null]);""")


def test_the_end_of_the_session_leaves_nothing_with_anybody():
    _page("""
    await open(A); const upload = VaultReceipts.keyOf('a');
    await vaultKeyFrom('b', { password: 'of B' });
    VaultReceipts.endOfSession();
    assert.deepEqual([upload.value, tab], [null, {}]);
    assert.notEqual(VaultReceipts.keyOf('a'), upload, 'the next person has the key of the one before');""")
    out = _between("    // Drop what vaults gave for their passwords", "    // Clear storage with helper")
    assert "VaultReceipts.endOfSession();" in out and "removeItem('dv_nav')" in out


def test_what_the_tab_keeps_goes_when_its_time_is_over_with_nobody_at_the_page():
    """Also when the computer slept, so its timers stood still, and when its clock was set back."""
    _page("""
    const keep = async (id, minutes) => { server.minutes = minutes; await vaultKeyFrom(id, { password: server[id] }); };
    await keep('a', 5); await keep('b', 90);
    await passes(5 * MIN - 1); assert.deepEqual([stored('a'), stored('b')], ['of A', 'of B']);
    await passes(1); assert.deepEqual(Object.keys(JSON.parse(tab.dv_vault_receipts)), ['b']);
    await passes(85 * MIN); assert.deepEqual(tab, {});
    await keep('a', 60 * 24); assert.ok(timers.filter(Boolean).every((t) => t.ms > 0 && t.ms <= MIN));
    await keep('a', 15); timers = []; now += 40 * MIN;
    assert.ok('dv_vault_receipts' in tab); happens('focus'); assert.deepEqual(tab, {});
    for (const seen of ['pageshow', 'visibilitychange']) {
        await keep('a', 15); timers = []; now += 40 * MIN; happens(seen); assert.deepEqual(tab, {}, seen);
    }
    // Asked for after its time, before anything looked: it is not given out.
    await keep('a', 15); timers = []; now += 15 * MIN; assert.equal(VaultReceipts.stored('a'), null);
    // Set back while the page is open: how long it was kept already, nobody knows. A minute is a clock put right.
    await keep('a', 60 * 24); await passes(3 * HOUR); now -= MIN; happens('focus'); assert.equal(stored('a'), 'of A');
    now -= HOUR; happens('focus'); assert.deepEqual(tab, {});""")


@pytest.mark.parametrize("kept, left", (
    ('{"a":{"receipt":"stored:1:of A","since":999999999000,"expiresAt":1000000001000}}', "of A"),
    ('{"a":{"receipt":"stored:1:of A","since":1,"expiresAt":999999999999}}', None),
    ('{"a":{"receipt":"stored:1:of A","since":1000000600000,"expiresAt":1000000900000}}', None),
    ('{"a":{"receipt":7,"since":1,"expiresAt":1000000001000}}', None), ("{", None), ("null", None), ('"x"', None)))
def test_a_page_loaded_again_takes_only_what_is_good(kept, left):
    _page(f"assert.equal(stored('a'), {json.dumps(left)}); if (!stored('a')) assert.deepEqual(tab, {{}});",
          before=f"tab.dv_vault_receipts = {json.dumps(kept)};")


def test_never_remember_stores_nothing_and_drops_what_is_there():
    """The person's own choice and the vault's rule. The open vault stays open. Mutations: either of the two left out
    where a receipt comes, or where the choice does: caught."""
    _page("""
    for (const say of ['chooseNeverRemember', 'rememberForbidden']) {
        await open(A); assert.ok(stored('a'));
        state[say](true); assert.deepEqual(tab, {}, say); assert.equal(held('a'), 'of A');
        await vaultKeyFrom('b', { password: 'of B' }); assert.deepEqual(tab, {}, say);
        state.neverRememberVaultPassword = state.forceNoRememberVaultPassword = false;
    }
    state.rememberChoiceUnknown = true; await open(A); state.chooseNeverRemember(false);
    assert.ok(stored('a')); assert.equal(state.rememberChoiceUnknown, false);
    // A vault that is opened for one file in a chat: what its own page keeps stays as it was.
    const before = tab.dv_vault_receipts; leave();
    await vaultKeyFrom('a', { password: 'of A' }, { store: false }); assert.equal(tab.dv_vault_receipts, before);
    await vaultKeyFrom('b', { password: 'of B' }, { store: false }); assert.equal(tab.dv_vault_receipts, before);""")


def test_the_passwords_an_earlier_page_kept_are_given_once_and_gone():
    """Whatever comes of it. One whose time is over is given to nobody."""
    for how in ("", "server.a = 'new';", "server.down = true;", "server.old = true;"):
        _page("""
    HOW
    assert.ok('dv_remembered' in tab);
    const all = giveEarlierPasswords(); assert.ok(!('dv_remembered' in tab), 'gone before the answer'); await all;
    assert.deepEqual(server.asked, [['a', 'typed of A']]);
    assert.equal(stored('a'), 'HOW' === '' ? 'of A' : null);
    await giveEarlierPasswords(); assert.equal(server.asked.length, 1);""".replace("'HOW'", json.dumps(how))
              .replace("HOW", how), before="""
    tab.dv_remembered = JSON.stringify({ a: { password: 'of A', since: now - MIN, expiresAt: now + MIN },
        b: { password: 'of B', since: now - MIN, expiresAt: now - 1 }, c: null });""")


def test_a_server_without_receipts_says_to_load_the_page_again():
    _page("""
    server.old = true;
    await assert.rejects(vaultKeyFrom('a', { password: 'of A' }), 
        /^Error: Reload this page, then open the vault again/);
    server.old = false; server.down = true;
    await assert.rejects(vaultKeyFrom('a', { password: 'of A' }), /^Error: The vault is busy/);""")


def test_while_a_vault_is_open_the_time_does_not_count_and_the_latest_end_does():
    """"Remember" counts from when the vault is left, so a reload in the middle of work does not ask. Twelve hours after
    the typing the vault asks, with a line for it a minute before. Mutations: no renewal, the renewal after its time,
    the line or the cover left out: caught."""
    _page("""
    await open(A);
    for (let i = 0; i < 11 * 6; i++) { await passes(10 * MIN); assert.equal(stored('a'), 'of A', i); }
    const renewals = server.asked.length - 1;
    assert.ok(renewals >= 11 * 7 && renewals <= 11 * 9, renewals);              // about every seven and a half minutes
    await passes(HOUR - 2 * MIN); assert.ok(!line() && !says());
    await passes(MIN + 1000); assert.ok(line() && !says());
    assert.equal(line().getAttribute('method') || line().method, 'post');
    await passes(MIN); assert.ok(!line());
    assert.equal(says(), "Type this vault's password again");
    assert.equal(document.getElementById('vault-covered-text').textContent,
        "It is 12 hours since you typed this vault's password. Type it again to go on.");
    assert.deepEqual([state.vaultKey.value, stored('a')], [null, null]);""")
    _page("""
    await open(A); await passes(HOUR); leave(); globalThis.gc();
    await passes(15 * MIN); assert.equal(stored('a'), null, 'counts from the last renewal');""")


def test_one_renewal_at_a_time_and_a_busy_vault_is_asked_again():
    """Mutation: each look asks, with the one before still on its way: caught."""
    _page("""
    await open(A); const real = apiRequest; let go = null, asked = 0;
    apiRequest = (...a) => { asked += 1; return new Promise((ok, no) => { go = () => real(...a).then(ok, no); }); };
    await passes(9 * MIN); happens('focus'); assert.equal(asked, 1);
    server.down = true; go(); await settle(); server.down = false; assert.equal(stored('a'), 'of A');
    await passes(MIN); assert.equal(asked, 2); go(); await settle(); await passes(6 * MIN);
    assert.equal(stored('a'), 'of A'); assert.equal(says(), null);""")


def test_a_stored_one_that_lasts_to_the_latest_end_is_not_asked_for_again():
    _page("""
    await open(A);
    VaultReceipts.take('a', { open: 'open:9:of A', open_seconds: 3600, hours: 12, stored: 'stored:9:of A',
        stored_seconds: 3600 });
    assert.equal(VaultReceipts.renewIn('a'), null);
    VaultReceipts.take('a', { open: 'open:9:of A', open_seconds: 3600, hours: 12, stored: 'stored:9:of A',
        stored_seconds: 600 });
    assert.equal(VaultReceipts.renewIn('a'), 300000);""")


def test_the_line_takes_the_password_and_the_vault_goes_on():
    """In the page, or in the dialog that is open. It takes the focus from nothing. What was begun in it is in the cover
    when the time is over. Mutation: the focus is taken: caught."""
    _page("""
    await open(A); const writing = put('input', 'writing', main); writing.focus();
    await passes(12 * HOUR - 30000);
    const its = () => [document.getElementById('stay-line-password'), document.getElementById('stay-line-says')];
    assert.equal(document.activeElement, writing); assert.equal(line().parentNode, main);
    const give = async (text) => { its()[0].value = text;
        line().dispatch('submit'); await settle(); };
    await give(''); assert.equal(its()[1].textContent, '');
    await give('typo'); assert.equal(its()[1].textContent, 'That is not the password of this vault.');
    server.down = true; await give('of A'); assert.equal(its()[1].textContent, 'The vault is busy.');
    server.down = false;
    await give('of A'); assert.ok(!line()); await passes(MIN);
    assert.equal(says(), null); assert.equal(held('a'), 'of A');
    await passes(12 * HOUR - 90000); assert.ok(line());
    its()[0].value = 'half a pa'; its()[0].focus(); await passes(MIN);
    const field = document.getElementById('vault-covered-password');
    assert.equal(field.value, 'half a pa'); assert.equal(document.activeElement, field);""")


def test_the_line_goes_with_the_vault_and_stands_in_the_dialog_that_is_open():
    _page("""
    const dialog = put('div', 'a-dialog', document.body), box = _el('div', 'modal-content');
    const head = _el('div', 'modal-header');
    dialog.appendChild(box); box.appendChild(head); window.Dialogs = { top: () => dialog };
    await open(A); await passes(12 * HOUR - 30000);
    assert.equal(line().parentNode, box); assert.equal(box.children[0], head);
    leave(); assert.ok(!line()); await passes(HOUR); assert.equal(says(), null);""")


def test_a_password_changed_elsewhere_is_told_by_the_renewal():
    """And one the vault may not remember any more is no reason to ask: what is open stays open. Nor is a vault that
    does not answer. Mutation: any refusal covers: caught."""
    _page("""
    await open(A); server.down = true; await passes(8 * MIN); assert.equal(says(), null); assert.ok(stored('a'));
    server.down = false; await passes(MIN); assert.ok(server.asked.length >= 3);
    server.a = 'new'; await passes(8 * MIN);
    assert.equal(says(), "This vault's password was changed"); assert.equal(state.vaultKey.value, null);""")
    _page("""
    await open(A); const real = apiRequest;
    globalThis.apiRequest = apiRequest = async () => { throw Object.assign(new Error('Vault password is required'),
        { status: 401, reason: 'remembered', hours: 12 }); };
    await passes(8 * MIN);
    assert.equal(says(), null); assert.equal(held('a'), 'of A'); assert.deepEqual(tab, {});""")


def test_while_its_password_is_changed_here_a_refusal_covers_nothing():
    """The page goes on with the new one in a moment. A refusal after that covers the vault. Mutation: either of the two
    places that look at it left out: caught."""
    for refusal in ("vaultPasswordRefused('a', held, { reason: 'password_changed' }); state.vaultKey.clear();",
                    "server.a = 'new'; await renewVaultKey(A);"):
        _page("""
    for (const [whose, title] of [['a', null], [null, "This vault's password was changed"]]) {
        server.a = 'of A'; await open(A); const held = state.vaultKey.value;
        changingPasswordOf = whose;
        %s
        assert.equal(says(), title); leave();
    }""" % refusal)


def test_what_is_there_already_makes_way_for_what_the_vault_answers_now():
    """No receipts any more: neither the one before nor the one kept in the tab. And one whose time is over is not worth
    sending. Mutations: the key keeps what it had; the tab does; the time not looked at: caught."""
    _page("""
    await open(A); const key = state.vaultKey; assert.ok(key.good && stored('a'));
    server.nameless = true; await vaultKeyFrom('a', { password: 'of A' });
    assert.deepEqual([key.receipt, key.password, key.good, stored('a')], [null, 'of A', true, null]);
    server.nameless = false; await vaultKeyFrom('a', { password: 'of A' }); assert.equal(key.password, null);
    now += 12 * HOUR; assert.ok(key.value && !key.good);""")


def test_covering_a_vault_closes_the_file_of_it_that_is_shown():
    """Mutation: a preview of another vault's file (one in a chat) is closed too: caught."""
    _page("""
    const preview = put('div', 'file-preview-modal', document.body);
    for (const [of, shut] of [['b', 0], [null, 0], ['a', 1]]) {
        await open(A); preview.classList.add('active'); _previewOfVault = of; closed = 0;
        coverVault('password_changed'); assert.equal(closed, shut, of);
        assert.equal(preview.classList.contains('active'), !shut); assert.equal(state.vaultKey.value, null); leave();
    }""")


def test_a_key_for_something_beside_the_open_vault():
    """A paste out of another vault, a file of it in a chat: the open vault's own key, else what the tab keeps, else the
    password asked for. Mutation: what the tab keeps is replaced by it: caught."""
    _page("""
    const questions = []; let typed = null;
    globalThis.showPrompt = async (text, title) => { questions.push(title); return typed; };
    await open(A); assert.ok(await vaultKeyFor('a') === state.vaultKey);
    assert.equal(server.asked.length, 1);                      // and nothing is asked of the vault for it
    assert.equal(await vaultKeyFor('b'), null);
    state.vaultKey.clear(); assert.equal(receiptIsFor('open', (await vaultKeyFor('a')).value), 'of A');
    assert.equal(await askVaultKey('b', 'words', 'Unlock "B"'), null); assert.deepEqual(questions, ['Unlock "B"']);
    typed = 'typo'; await assert.rejects(askVaultKey('b', 'words', 'B'), /Invalid vault password/);
    typed = 'of B'; const key = await askVaultKey('b', 'words', 'B');
    assert.equal(receiptIsFor('open', key.value), 'of B');
    assert.equal(VaultReceipts.stored('b'), null);
    server.asked = []; leave(); globalThis.gc(); const before = tab.dv_vault_receipts;
    assert.equal(receiptIsFor('open', (await vaultKeyFor('a')).value), 'of A');
    assert.deepEqual(server.asked, [['a', 'stored']]); assert.equal(tab.dv_vault_receipts, before);
    // No good any more: it goes, and the password is asked for.
    server.a = 'new'; assert.equal(await vaultKeyKept('a'), null); assert.deepEqual(tab, {});""")


def test_no_script_keeps_a_vaults_password():
    """Where one is typed it goes to vaultKeyFrom, or into the one request that asks for the password itself: deleting
    the vault, changing its password, giving a device its login. Mutation: X-Vault-Password anywhere else: caught."""
    said = {}
    for path in sorted(JS.glob("*.js")):
        src = strip_comments(path.read_text(encoding="utf-8"))
        for found in re.finditer(r"X-(?:Dest-)?Vault-Password|vault_passwords|dv_remembered", src):
            said.setdefault(path.name, []).append(found.group(0))
    assert set(said) <= {"app.js", "chat.js", "vault-receipts.js", "tab-store.js", "auth-boot.js"}, said
    assert said["chat.js"] == ["vault_passwords"]
    assert said["app.js"].count("X-Vault-Password") <= 2 and "dv_remembered" not in said["app.js"], said["app.js"]
