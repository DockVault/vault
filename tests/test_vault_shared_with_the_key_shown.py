"""An encrypted vault is shared with the key whose security code stands in the dialog, and with no other: the dialog's
own functions (static/js/app.js) against a vault that says of people's keys what a test makes it say. In a browser, with
real keys: tests/test_ui_vault_shared_with_the_key_shown.py."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
BACKGROUND = (ROOT / "static" / "js" / "zk-background.js").read_text(encoding="utf-8")
CHANGED = "Their security code changed. Compare it again before sharing."


def _function(name, source=APP):
    found = re.search(rf"\n(?:async )?function {re.escape(name)}\(", source)
    assert found, name
    start = found.start() + 1
    return source[start:source.index("\n}\n", start) + 3]


NAMES = ("renderVaultGrantList", "showGrantRecipientKey", "zkRecipientKey", "drawGrantRecipientKey", "zkKeyFingerprint",
         "updateVaultGrantCount", "grantRecipientKeys", "confirmVaultGrant", "zkShareVaultToUser")

PAGE = r"""
const { webcrypto } = require('crypto');
if (!global.crypto) global.crypto = webcrypto;
const { document } = require('./tests/js/mini_dom.js').install(global);
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; return document.body.appendChild(e); };
for (const id of ['vault-grant-list', 'vault-grant-count']) mk('div', id);
mk('button', 'vault-grant-confirm'); mk('input', 'vault-grant-level').value = 'read';
const $ = (id) => document.getElementById(id);
document.createDocumentFragment = () => document.createElement('div');
const BULK_SHARE_AT_ONCE = 4, told = [], shared = [], listed = [], invited = [], asked = [];
const vaultGrantState = { vault: { id: 'v' }, opened: {}, results: ['ann', 'ben'].map((id) => ({ id, username: id })) };
const isZkVault = () => true, mayChangeAccessOf = () => true, loadVaultPermissions = async () => {};
const People = { chip: () => document.createElement('i'), card() {} };
const parseServerTime = (t) => (t ? new Date(t) : null), serverSaid = (e, words) => e.said || words;
const showSuccess = (m) => told.push(m), showWarning = showSuccess, showError = showSuccess;
let closed = 0;
const closeAnswered = () => { closed += 1; };
// Whose key the vault says is what, now; a function answers itself.
const keys = { ann: 'key of ann', ben: 'key of ben' };
const apiRequest = async (path, options = {}) => {
    const body = options.body && JSON.parse(options.body);
    const who = (path.match(/^\/ecc\/users\/(.+)\/public-key$/) || [])[1];
    if (who) {
        asked.push(who);
        const pem = typeof keys[who] === 'function' ? await keys[who]() : keys[who];
        return { has_keypair: !!pem, public_key: pem };
    }
    if (path.endsWith('/invites')) { invited.push(body.user_id); return {}; }
    if (path.endsWith('/permissions')) { listed.push(body.user_id); return {}; }
    return { has_access: true, key_version: 1 };
};
const eccLib = () => ({ importPublicKeyPEM: async (pem) => pem });
const zkGetVaultDek = async () => 'the key of the vault';
const zkWrapDekForRecipient = async (dek, pub) => ({ wrappedDEK: `for ${pub}`, ephemeralPublicKey: 'e' });
const zkKeyProofRequest = async (vault, op, { body }) => { shared.push([body.user_id, body.wrapped_dek]); };
const rest = () => new Promise((go) => setTimeout(go, 150));      // the first hash of a process takes a while
const row = (id) => document.querySelectorAll('.pick-row').find((r) => r.querySelector('input').value === id);
const tick = (id, on = true) => {
    const box = row(id).querySelector('input');
    box.checked = on; box.listeners.change.forEach((f) => f()); updateVaultGrantCount();
};
const says = (id) => row(id).querySelector('.grant-key-info').children.map((c) => c.textContent);
const may = () => !$('vault-grant-confirm').disabled;
const codeOf = async (pem) => `Security code: ${await zkKeyFingerprint(pem)}`;
"""


def _page(steps):
    script = PAGE + _function("runAtMost", BACKGROUND) + "".join(_function(name) for name in NAMES) + (
        "\n(async () => { const out = {}; renderVaultGrantList();\n" + steps
        + "\nconsole.log(JSON.stringify({ ...out, told, shared, listed, invited, closed }));"
          "\n})().catch((e) => { console.error(e); process.exit(1); });")
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_it_is_shared_with_the_keys_whose_codes_stand_there():
    """The vault is asked once more, and once only, whether they still are theirs."""
    got = _page("""
    tick('ann'); tick('ben'); await rest();
    out.says = says('ann'); out.code = await codeOf('key of ann');
    await confirmVaultGrant(); out.asked = asked.slice().sort();
    """)
    assert got["says"][0] == got["code"]
    assert sorted(got["shared"]) == [["ann", "for key of ann"], ["ben", "for key of ben"]]
    assert sorted(got["listed"]) == ["ann", "ben"] and got["closed"] == 1
    assert got["asked"] == ["ann", "ann", "ben", "ben"]


def test_with_another_key_at_the_press_nobody_gets_the_vault_until_it_was_looked_at():
    """Two people, the key of one is another by then. The new code takes the place of the old one, and the next press
    goes on with it. Mutations: what is said at the press not compared; the others shared with all the same; the new
    key taken without a word; the old code left standing: caught."""
    got = _page("""
    tick('ann'); tick('ben'); await rest();
    keys.ben = 'another key';
    await confirmVaultGrant();
    Object.assign(out, { first: [shared.length, listed.length, closed], ann: says('ann'), ben: says('ben'),
        codes: [await codeOf('key of ann'), await codeOf('another key')], may: may(), said: told.slice() });
    await confirmVaultGrant();
    """)
    assert got["first"] == [0, 0, 0]
    assert got["ann"][0] == got["codes"][0] and got["ben"][:2] == [CHANGED, got["codes"][1]]
    assert got["may"] and got["said"] == ["Nothing was shared yet: a security code changed."]
    assert sorted(got["shared"]) == [["ann", "for key of ann"], ["ben", "for another key"]] and got["closed"] == 1


def test_a_vault_that_says_something_else_each_time_gets_nowhere():
    """The key that is used is never one that was only just named. Mutation: the key asked for at the press used:
    caught."""
    got = _page("""
    let n = 0;
    tick('ann'); await rest();
    keys.ann = () => `key ${++n}`;
    for (let i = 0; i < 3; i++) await confirmVaultGrant();
    out.says = says('ann'); out.code = await codeOf('key 3');
    """)
    assert (got["shared"], got["listed"], got["closed"]) == ([], [], 0) and got["says"][:2] == [CHANGED, got["code"]]


def test_whoever_had_no_key_when_ticked_has_a_code_to_look_at_first():
    """And whoever has one no more is not shared with by the old one. Mutation: no key taken for unchanged: caught."""
    got = _page("""
    keys.ann = null; tick('ann'); tick('ben'); await rest();
    out.none = says('ann'); keys.ann = 'a new key'; keys.ben = null;
    await confirmVaultGrant(); out.ann = says('ann'); out.ben = says('ben'); out.code = await codeOf('a new key');
    out.first = [shared.length, invited.length];
    await confirmVaultGrant();
    """)
    assert got["none"] == ["Has never opened a vault like this. Ask them to sign in once and follow the steps."]
    assert got["ann"][:2] == ["They have a security code now. Compare it before sharing.", got["code"]]
    assert got["ben"] == ["The vault has no security code for them any more.", got["none"][0]]
    assert got["first"] == [0, 0]
    assert got["shared"] == [["ann", "for a new key"]] and got["invited"] == ["ben"]


def test_sharing_waits_while_a_code_is_looked_up_and_says_so():
    """Mutations: the button left open; a press then goes through: caught."""
    got = _page("""
    let go; keys.ben = () => new Promise((done) => { go = () => done('key of ben'); });
    tick('ann'); await rest(); out.one = [may(), $('vault-grant-count').textContent];
    tick('ben'); await rest(); out.waits = [may(), $('vault-grant-count').textContent];
    await confirmVaultGrant(); out.pressed = [shared.length, told.slice()];
    go(); await rest(); out.then = [may(), $('vault-grant-count').textContent];
    tick('ben', false); keys.ben = () => new Promise(() => {}); tick('ben'); await rest(); tick('ben', false);
    out.taken_back = [may(), $('vault-grant-count').textContent];
    """)
    assert got["one"] == [True, "1 selected"] == got["taken_back"]
    assert got["waits"] == [False, "2 selected. Looking up their security codes…"]
    assert got["pressed"] == [0, ["Nothing was shared yet: look at their security codes first."]]
    assert got["then"] == [True, "2 selected"]


def test_whoever_is_unticked_while_the_vault_is_asked_shows_no_code():
    """Mutation: the new code drawn beside them all the same: caught."""
    got = _page("""
    let go; tick('ann'); await rest();
    keys.ann = () => new Promise((done) => { go = () => done('another key'); });
    const pressed = confirmVaultGrant(); await rest(); out.asking = may();
    tick('ann', false); go(); await pressed; out.says = says('ann');
    """)
    assert got["asking"] is False and got["says"] == [] and got["shared"] == []


def test_without_an_answer_about_the_key_nothing_is_shared():
    """At the tick or at the press. Mutation: an answer that did not come taken for "unchanged": caught."""
    got = _page("""
    const works = 'key of ann'; const fails = () => { throw Object.assign(new Error('x'), { said: 'Busy.' }); };
    keys.ann = fails; tick('ann'); await rest(); out.says = says('ann');
    keys.ann = works; await confirmVaultGrant(); out.looked = [says('ann')[0], await codeOf(works), shared.length];
    keys.ann = fails; await confirmVaultGrant(); out.press = [says('ann')[0], shared.length, may()];
    keys.ann = works; await confirmVaultGrant();
    """)
    assert got["says"] == ["Busy."] and got["looked"][0] == got["looked"][1] and got["looked"][2] == 0
    assert got["press"] == [got["looked"][1], 0, True]
    assert got["told"][:2] == ["Nothing was shared yet: look at their security codes first.",
                               "Nothing was shared. Busy."]
    assert got["shared"] == [["ann", "for key of ann"]]


def test_a_vault_is_shared_nowhere_without_a_key_that_was_shown():
    """One function gives somebody a vault's key, one place calls it, and it asks for no key itself."""
    pages = "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "static" / "js").glob("*.js")))
    assert pages.count("zkShareVaultToUser(") == 2 and "keys.get(uid)" in _function("confirmVaultGrant")
    assert "/public-key" not in _function("zkShareVaultToUser")
    got = _page("out.why = await zkShareVaultToUser('v', 'ann').catch((e) => e.message);")
    assert got["why"] == "Look at their security code before sharing." and got["shared"] == []
