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
const informed = [], woken = [];
const showInfo = (text) => { informed.push(text); }, LIST_STILL_COMING = 'The list is still coming.';
const uploadManager = { vaultUnlocked(id) { woken.push(id); } };
async function apiRequest(path, how) {
    const id = path.split('/')[2], opening = JSON.parse(how.body);
    if (server.busy) how.onBusy();
    server.asked.push([id, opening.password ? 'typed ' + opening.password : 'stored']);
    if (server.down) throw Object.assign(new Error('The vault is busy.'), { status: 503 });
    if (server.old) throw Object.assign(new Error('Not Found'), { status: 404 });
    if (opening.password) server.until[id] = now + 12 * HOUR;
    const left = Math.round((server.until[id] - now) / 1000);
    let got = openedWith(opening, server[id], { minutes: server.minutes, seconds: left });
    if (!got.status && left <= 0) got = { status: 401, body: { detail: 'Vault password is required',
        reason: 'latest_end', hours: 12 } };
    if (got.status) throw Object.assign(new Error(got.body.detail), { status: got.status, ...got.body });
    if (server.nameless) return { open: null, stored: null, has_password: server[id] !== null };
    return got;
}
const covered = [];
let _previewOfVault = null, closed = 0;
const closeFilePreview = () => { closed += 1; _previewOfVault = null; };
const isOpenVault = (vault) => !!vault && !!state.currentVault && state.currentVault.id === vault.id;
const _el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls;
    if (text) e.textContent = text; return e; };
const renderVaultFiles = () => {}, stopVaultFileWatch = () => {};
const put = (tag, id, into) => { const e = document.createElement(tag); e.id = id; into.appendChild(e); return e; };
const main = put('main', 'main', document.body); main.className = 'main-content';
const view = put('div', 'vault-view-section', main); view.className = 'active';
const cover = put('div', 'vault-covered', view); cover.hidden = true;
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
          + _between("const OVER_THE_VAULT_COVER = ", ";\n") + "let _stayLine = null;\n"
          + "".join(map(_function, ("coverVault", "askToStayIn", "placeStayLine", "stayInOver", "putVaultCover",
                                    "uncoverVault", "dialogsUnderCover", "dialogsBack", "focusInto", "_ownForm"))))


def _method(name):
    found = re.search(rf"\n    (?:async )?{re.escape(name)}\(", APP)
    assert found, name
    return APP[found.start() + 1:APP.index("\n    },\n", found.start()) + 7]


def _page(body, before="", also=()):
    """``also``: more functions of the page's own; what they need beside is put into globalThis by the test."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = "\n".join((STAGE.replace("__BEFORE__", before), "var authToken = 't', _sessionsEnded = 0;", RECEIPTS,
                        GIVES,
                        LIFTED, *map(_function, also), PAGE, "(async () => {", body,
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
    const sentence = 'In a minute the vault asks for it again: it is 12 hours since you typed it.';
    assert.equal(its()[1].getAttribute('role'), 'status'); assert.equal(its()[1].textContent, sentence);
    await give(''); assert.equal(its()[1].textContent, sentence);
    await give('typo'); assert.equal(its()[1].textContent, 'That is not the password of this vault.');
    server.down = true; await give('of A'); assert.equal(its()[1].textContent, 'The vault is busy.');
    server.down = false;
    await give('of A'); assert.ok(!line()); assert.deepEqual(woken, ['a']); await passes(MIN);
    assert.equal(says(), null); assert.equal(held('a'), 'of A');
    await passes(12 * HOUR - 90000); assert.ok(line());
    its()[0].value = 'half a pa'; its()[0].focus(); await passes(MIN);
    const field = document.getElementById('vault-covered-password');
    assert.equal(field.value, 'half a pa'); assert.equal(document.activeElement, field);""")


def test_the_line_goes_with_the_vault_and_stands_in_the_dialog_that_is_open():
    _page("""
    const dialog = put('div', 'a-dialog', document.body), box = _el('div', 'modal-content');
    dialog.className = 'modal active';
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
    sending. Mutations: the key keeps what it had; the tab does; the time not looked at; the password of a vault that
    has none any more is kept: caught."""
    _page("""
    const real = apiRequest;
    await open(A); const key = state.vaultKey; assert.ok(key.good && stored('a'));
    server.nameless = true; await vaultKeyFrom('a', { password: 'of A' });
    assert.deepEqual([key.receipt, key.password, key.good, stored('a')], [null, 'of A', true, null]);
    // The password was taken off while it was being typed: there is nothing to keep.
    server.a = null; await vaultKeyFrom('a', { password: null }).catch(() => {});
    server.a = 'of A'; apiRequest = async () => ({ open: null, stored: null, has_password: false });
    await vaultKeyFrom('a', { password: 'of A' }); assert.equal(key.value, null);
    apiRequest = real;
    server.nameless = false; await vaultKeyFrom('a', { password: 'of A' }); assert.equal(key.password, null);
    now += 12 * HOUR; assert.ok(key.value && !key.good);""")


def test_a_password_that_no_header_takes_is_refused_with_what_to_do():
    """Only a sign-in without an id sends the password itself. Mutation: not looked at: caught, each request into the
    vault would fail in the browser's own words."""
    _page("""
    server.nameless = true;
    const GREEK = '\u039a\u03bb\u03b5\u03b9\u03b4\u03af';
    for (const [password, goes] of [['caf\u00e9 1', true], [GREEK, false], [' at its ends ', false]]) {
        server.a = password; const asked = vaultKeyFrom('a', { password });
        if (goes) assert.equal((await asked).value, password);
        else await assert.rejects(asked, /Sign out and in again/);
    }
    server.nameless = false;
    server.a = GREEK; assert.ok((await vaultKeyFrom('a', { password: GREEK })).receipt);""")


def test_a_late_answer_to_a_renewal_changes_nothing():
    """The password was typed meanwhile. Refused, the late answer covers nothing and empties nothing; good, it does not
    bring back the earlier end. Mutations: either not looked at: caught. Nor does it cover the vault that is open by
    then, and what it says of the vault it was asked for is kept from no later look."""
    held_up = """
    await open(A); const real = apiRequest; let go = null;
    apiRequest = (path, how) => (JSON.parse(how.body).stored
        ? new Promise((ok, no) => { go = () => real(path, how).then(ok, no); }) : real(path, how));
    await passes(8 * MIN); assert.ok(go);"""
    _page(held_up + """
    server.a = 'new'; coverVault('password_changed'); assert.ok(says());
    await vaultKeyFrom('a', { password: 'new' }); uncoverVault(); state.unlockedVaultId = 'a';
    const key = state.vaultKey.value, kept = VaultReceipts.stored('a');
    go(); await settle();
    assert.equal(says(), null); assert.equal(state.vaultKey.value, key);
    assert.equal(VaultReceipts.stored('a'), kept);""")
    _page(held_up + """
    server.until.a = now + MIN;                                 // the end the first typing set
    const early = go; await vaultKeyFrom('a', { password: 'of A' }); const ends = state.vaultKey.endsAt;
    server.until.a = now + MIN; early(); await settle();
    assert.equal(state.vaultKey.endsAt, ends); assert.equal(ends, now + 12 * HOUR);""")
    _page(held_up + """
    leave(); await open(B); server.a = 'new'; go(); await settle();
    assert.equal(says(), null); assert.equal(held('b'), 'of B'); assert.equal(VaultReceipts.stored('a'), null);""")


def test_the_line_goes_when_there_is_nothing_to_ask_for():
    """The password was changed on the page in the last minute, or taken off. Mutations: each left out: caught."""
    for done in ("server.a = 'new'; await vaultKeyFrom('a', { password: 'new' });", "state.vaultKey.clear();"):
        _page("""
    await open(A); await passes(12 * HOUR - 30000); assert.ok(line());
    %s watchVaultKey(); assert.ok(!line()); await passes(2 * MIN); assert.equal(says(), null);""" % done)


def test_the_line_stays_in_sight_when_its_dialog_is_closed():
    """With what was typed in it. Where somebody opened another one it stands there. Mutation: it stays in the closed
    one: caught."""
    _page("""
    const make = (id) => { const d = put('div', id, document.body); d.className = 'modal active';
        d.appendChild(_el('div', 'modal-content')); return d; };
    const one = make('one'); let top = one; window.Dialogs = { top: () => top };
    await open(A); await passes(12 * HOUR - 50000); assert.equal(line().closest('.modal'), one);
    document.getElementById('stay-line-password').value = 'half';
    one.classList.remove('active'); top = null; await passes(3000);
    assert.equal(line().parentNode, main); assert.equal(document.getElementById('stay-line-password').value, 'half');
    const two = make('two'); top = two; await passes(3000);
    assert.equal(line().parentNode, main, 'it stays where it is');
    two.appendChild(line()); two.classList.remove('active'); top = make('three'); await passes(3000);
    assert.equal(line().closest('.modal'), top);""")


def test_a_dialog_over_the_vault_stands_aside_for_the_question_and_comes_back():
    """With what is typed in it, and the keyboard goes to the question. A question that stands on the page, a window for
    the sign-in and a dialog over another page stay. Mutations: the dialog stays over the question; the question is put
    away; the keyboard stays in what is not shown: caught."""
    _page("""
    const make = (id) => { const d = put('div', id, document.body); d.className = 'modal active';
        put('input', id + '-field', d).value = 'half a na'; return d; };
    const edit = make('edit-vault-info-modal'), ask = make('confirm-modal'), session = make('session-expiry-modal');
    const aside = (d) => d.classList.contains('under-vault-cover');
    await open(A); document.getElementById('edit-vault-info-modal-field').focus();
    coverVault('latest_end', 12);
    assert.deepEqual([edit, ask, session].map(aside), [true, false, false]);
    assert.equal(document.activeElement.id, 'vault-covered-password');
    focusInto(dialogsBack());
    assert.ok(!aside(edit) && edit.classList.contains('active'));
    assert.equal(document.activeElement.id, 'edit-vault-info-modal-field');
    assert.equal(document.activeElement.value, 'half a na');
    uncoverVault(); await open(A); view.className = ''; coverVault('latest_end', 12); assert.ok(!aside(edit));""")


def test_the_page_says_that_the_vault_is_busy_when_somebody_waits_for_it():
    """And nothing where it asks by itself. Mutations: never said; said at a renewal: caught."""
    _page("""
    server.busy = true; await open(A); assert.deepEqual(informed, ['The vault is busy. It takes a moment.']);
    await vaultKeyKept('a'); await passes(8 * MIN); assert.equal(informed.length, 1);
    await vaultKeyKept('a', { busy: LIST_STILL_COMING }); assert.equal(informed[1], LIST_STILL_COMING);""")


def test_the_page_does_not_wait_for_the_passwords_of_before_and_the_vault_waits_for_its_own():
    """Mutations: the vault asks for the password while its own is on the way; the end of a session leaves them in the
    tab; a wait of one session goes on in the next: caught."""
    kept = """tab.dv_remembered = JSON.stringify({ a: { password: 'of A', since: now, expiresAt: now + 10 * MIN },
        b: { password: 'of B', since: now, expiresAt: now + 10 * MIN } });"""
    _page(kept + """
    const real = apiRequest, go = {};
    apiRequest = (path, how) => new Promise((ok, no) => {
        go[path.split('/')[2]] = () => real(path, how).then(ok, no); });
    assert.equal(giveEarlierPasswords(), undefined); assert.ok(!('dv_remembered' in tab));
    let opened = null; vaultKeyKept('a').then((key) => { opened = key; }); await settle(); assert.equal(opened, null);
    go.a(); await settle(); go.a(); await settle(); assert.equal(receiptIsFor('open', opened.value), 'of A');
    assert.equal(server.asked.filter(([, how]) => how.startsWith('typed')).length, 1);""")
    _page(kept + "VaultReceipts.endOfSession(); assert.deepEqual(tab, {});")
    assert "VaultReceipts.endOfSession();\n    earlierPasswords.clear();" in APP


def test_a_vault_put_back_or_unlocked_again_is_watched():
    """Mutations: either is not: caught."""
    _page("""
    for (const name of ['renderVaultHead', 'showVaultFilesTab', 'updateBreadcrumb', 'saveNavState',
        'startVaultFileWatch', 'applyVaultViewPermissions']) globalThis[name] = () => {};
    globalThis.currentUser = { id: 'me' };
    await open(A); const kept = { state: { currentVault: A, vaultKey: state.vaultKey, unlockedVaultId: 'a',
        vaultCovered: false }, selected: [] };
    clearTimeout(vaultKeyTimer); vaultKeyTimer = null; state.currentVault = B; state.vaultKey = null;
    putVaultBack(kept); assert.ok(vaultKeyTimer);
    await passes(12 * HOUR); assert.ok(says());""", also=("putVaultBack",))
    _page("""
    Object.assign(globalThis, { startVaultFileWatch() {}, zkKeyUnlocked: () => true, loadVaultFiles: async () => true,
        zkRefreshOpenVaultHeader: async () => {} });
    await open(A); putVaultCover('key', 'locked', ''); clearTimeout(vaultKeyTimer); vaultKeyTimer = null;
    await uncoverSealedVault(); assert.equal(says(), null); assert.ok(vaultKeyTimer);
    await passes(12 * HOUR); assert.ok(says());""", also=("uncoverSealedVault",))


def test_a_password_changed_here_leaves_nothing_of_the_old_one_and_its_uploads_go_on():
    """Mutations: the old stored receipt stays where the new one does not come; the uploads are not woken, after a
    change or after the password was taken off: caught."""
    before = """
    Object.assign(globalThis, { vaultFormSent: () => ({ vault: A }), copiesOfVault: (v) => [v], showSuccess() {},
        showError: (text) => { throw new Error(text); }, vaultFormSaved: async () => {}, vaultForms: {},
        errorKind: () => '' });
    const real = apiRequest;
    apiRequest = async (path, how) => { if (!path.endsWith('/password')) return real(path, how);
        server.a = JSON.parse(how.body).new_password; return {}; };
    const fields = {}; for (const id of ['current-vault-password', 'new-vault-password', 'confirm-new-vault-password'])
        fields[id] = put('input', id, main);
    const change = async (to) => { fields['new-vault-password'].value = fields['confirm-new-vault-password'].value = to;
        await handleChangeVaultPassword({ preventDefault() {} }); };
    await open(A);"""
    _page(before + """
    await change('new'); assert.deepEqual([held('a'), stored('a'), woken], ['new', 'new', ['a']]);
    await change(''); assert.equal(state.vaultKey.value, null); assert.deepEqual(tab, {});
    assert.deepEqual(woken, ['a', 'a']); assert.equal(says(), null); assert.equal(A.has_password, false);""",
          also=("handleChangeVaultPassword",))
    _page(before + """
    server.down = true; await change('new'); assert.ok(says()); assert.deepEqual(tab, {});""",
          also=("handleChangeVaultPassword",))


OPENING = r"""
for (const name of ['putVaultBack', 'renderVaultHead', 'saveNavState', 'applyVaultViewPermissions', 'filesPlaceSays',
    'startVaultAccessWatch', 'refreshZkRekeyNotice', 'refreshZkKeyChecks', 'goneLineOver', 'showVaultFilesTab',
    'setupFileDragDrop', 'offerVaultAgain', 'startVaultFileWatch', 'updateBreadcrumb', 'updateFilesBulkBar'])
    globalThis[name] = () => {};
const questions = [], told = [], answers = [], waits = {};
Object.assign(globalThis, { vaultOpenings: 0, vaultOnScreen: () => null, isZkVault: () => false, saysBusy: () => false,
    loadVaultFiles: async () => true, refreshPublicFileLinkAvailability: async () => {}, tempVaultCaps: () => null,
    vaultOriginSection: () => 'vaults', currentUser: { id: 'me' }, errorKind: () => '',
    showWarning: (text) => told.push(text), showError: (text) => told.push(text),
    showPrompt: async (text, title, how) => {
        questions.push(how.problem); return answers.shift(); } });
window.scrollTo = () => {};
const real = apiRequest;
apiRequest = async (path, how) => { const [, , id, what] = path.split('/');
    if (!what) return { a: A, b: B }[id];
    if (waits[id]) await new Promise((go) => { waits[id] = go; });
    return real(path, how); };
"""


def test_a_vault_that_opens_wakes_its_uploads_and_a_mistyped_password_is_asked_for_again():
    """The question stays and says so. Mutations: nothing is woken; the opening ends at the first typing error:
    caught."""
    _page(OPENING + """
    answers.push('typo', 'of A'); await openVault('a');
    assert.deepEqual(questions, [null, 'That is not the password of this vault.']); assert.deepEqual(told, []);
    assert.equal(state.currentVault, A); assert.equal(held('a'), 'of A'); assert.deepEqual(woken, ['a']);
    leave(); state.unlockedVaultId = null; VaultReceipts.forget('a'); globalThis.gc();
    answers.push('typo', null); await openVault('a');
    assert.equal(state.currentVault, null); assert.deepEqual(told, ['Vault unlock cancelled']);""", also=("openVault",))


def test_a_late_answer_to_a_password_opens_nothing_over_another_vault():
    """Good or not. Mutation: not looked at after the password was given: caught."""
    for typed in ("of A", "typo"):
        _page(OPENING + """
    waits.a = true; answers.push('%s'); const first = openVault('a'); await settle();
    B.has_password = false; await openVault('b'); assert.equal(state.currentVault, B);
    waits.a(); waits.a = null; await first; await settle();
    assert.equal(state.currentVault, B); assert.equal(state.unlockedVaultId, 'b');
    assert.equal(questions.length, 1); assert.deepEqual(told, []);""" % typed, also=("openVault",))


def test_a_vault_that_is_not_remembered_any_more_leaves_nothing_in_the_tab():
    """The open vault stays open. As the vault answers it: the organisation may have set it to nothing. Mutations: what
    the tab keeps stays; what was typed counts and not the answer: caught."""
    _page("""
    Object.assign(globalThis, { vaultFormSent: () => ({ vault: A }), copiesOfVault: (v) => [v], showSuccess() {},
        showError: (text) => { throw new Error(text); }, vaultFormSaved: async () => {}, errorKind: () => '' });
    for (const id of ['expire-files-value', 'expire-files-unit', 'unlock-remember-minutes']) put('input', id, main);
    const real = apiRequest; let answer = 30;
    apiRequest = async (path, how) => (path.endsWith('/settings') ? { unlock_remember_minutes: answer }
        : real(path, how));
    const save = () => handleSetExpiry({ preventDefault() {} });
    document.getElementById('unlock-remember-minutes').value = '30';
    await open(A); await save(); await settle(); assert.equal(stored('a'), 'of A');
    answer = 0; await save(); await settle();
    assert.deepEqual(tab, {}); assert.equal(held('a'), 'of A'); assert.equal(says(), null);""",
          also=("handleSetExpiry",))


def test_an_upload_of_a_vault_that_was_left():
    """It holds its vault's key itself, and is opened by what the tab keeps: that goes on counting from when the vault
    was left. Mutations: the row holds none; it is not opened by it; the tab's one is renewed: caught."""
    methods = ("const mgr = { items: new Map(), _openings: new Map(), ran: [],"
               " _run(id) { this.ran.push(this.items.get(id).key.value); },"
               + "".join(map(_method, ("_add", "run", "_openByWhatIsKept"))) + "};")
    _page(methods + """
    globalThis.transferGate = { run: (f) => f() };
    await open(A); mgr._add('one', { id: 'one', vaultId: 'a', file: {} }); const value = state.vaultKey.value;
    leave(); globalThis.gc(); await settle(); globalThis.gc();
    assert.equal(VaultReceipts.keyOf('a').value, value, 'the row holds it');
    mgr.items.get('one').key.clear(); const kept = tab.dv_vault_receipts; now += 5 * MIN;
    await mgr.run('one'); assert.equal(receiptIsFor('open', mgr.ran[0]), 'of A');
    assert.equal(tab.dv_vault_receipts, kept);""")


def test_a_refused_upload_goes_on_where_there_is_a_newer_key():
    """The refusal comes after the password was changed, given again or taken off: nothing else wakes the row. Never
    twice with the same one. Mutations: with the one it was sent with; with one whose time is over; where the vault
    still has a password: caught."""
    _page("const mgr = {" + _method("_opensByNow") + "};" + """
    await open(A); const it = { vaultId: 'a', key: state.vaultKey, _keySent: state.vaultKey.value };
    const goes = () => mgr._opensByNow(it);
    assert.equal(goes(), false);
    await vaultKeyFrom('a', { password: 'of A' }); assert.equal(goes(), true);
    const was = now; now += 12 * HOUR; assert.equal(goes(), false); now = was;
    it.key.clear(); assert.equal(goes(), false);
    A.has_password = false; assert.equal(goes(), true); it._keySent = null; assert.equal(goes(), false);
    it._keySent = 'open:1:of A'; leave(); assert.equal(goes(), false);
    state.allVaults = [{ id: 'a', has_password: false }]; assert.equal(goes(), true);""")
    run = _method("_run")
    assert "this._opensByNow(it)" in run and run.index("it._running = false;\n            if (taken)") < run.index(
        "if (again) this.resume(id);")


def test_deleting_sends_the_password_in_the_body_and_asks_where_the_vault_does():
    """Cancel ends it. A vault that got its password after the list was read is asked about when it says so. Mutations:
    Cancel goes on; the password in a header; a refusal without a question: caught."""
    before = """
    const errors = [], questions = [], sent = []; let answers = [], real = 'its own';
    Object.assign(globalThis, { showConfirm: async () => true, loadVaults() {}, showSuccess() {},
        showError: (text) => { errors.push(text); },
        showPrompt: async (text, title, how) => { questions.push(how.problem); return answers.shift(); } });
    apiRequest = async (path, how) => {
        const { password } = JSON.parse(how.body || '{}'); sent.push([password, how.headers]);
        if (password !== real) throw new Error(password ? 'Invalid vault password' : 'Vault password is required'); };
    const V = { id: 'v', name: 'V', has_password: true }; state.allVaults = [V];"""
    _page(before + """
    answers = [null]; await deleteVault('v'); assert.deepEqual([sent, errors], [[], []]);
    questions.length = 0; answers = ['', 'typo', 'its own']; await deleteVault('v');
    assert.deepEqual(sent, [['typo', undefined], ['its own', undefined]]);
    assert.deepEqual(questions, [null, "Type the vault's password.", 'That is not the password of this vault.']);
    V.has_password = false; sent.length = questions.length = 0; answers = ['its own']; await deleteVault('v');
    assert.deepEqual(sent.map(([password]) => password), [undefined, 'its own']); assert.deepEqual(questions, [null]);
    assert.deepEqual(errors, []);""", also=("deleteVault",))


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
    assert "X-Dest-Vault-Password" not in said["app.js"]
    assert said["app.js"].count("X-Vault-Password") == 2, "only whether one goes in a header: goesInAHeader"
    assert "dv_remembered" not in said["app.js"], said["app.js"]
