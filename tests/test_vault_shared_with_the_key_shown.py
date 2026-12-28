"""An encrypted vault is shared with the key whose security code stands in the dialog, and with no other: the dialog's
own functions (static/js/app.js) against a vault that says of people's keys what a test makes it say. In a browser, with
real keys: tests/test_ui_vault_shared_with_the_key_shown.py."""
import hashlib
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


NAMES = ("renderVaultGrantList", "showGrantRecipientKey", "zkRecipientKey", "grantKeyNews", "drawGrantRecipientKey",
         "zkPublicKeyText", "zkKeyFingerprint", "updateVaultGrantCount", "grantRecipientKeys", "confirmVaultGrant",
         "zkShareVaultToUser", "howMany")
MORE_AGAIN = ("Nothing was shared yet. There are new security codes for {}: compare them, then press Grant access "
              "again.")
AGAIN = "Nothing was shared yet. There is a new security code for {}: compare it, then press Grant access again."


def _code(pem):
    """The code as people see it, worked out here and not by the page."""
    digits = hashlib.sha256(pem.encode()).hexdigest()[:32].upper()
    return " ".join(digits[i:i + 4] for i in range(0, 32, 4))

PAGE = r"""
const { webcrypto } = require('crypto');
if (!global.crypto) global.crypto = webcrypto;
const { document } = require('./tests/js/mini_dom.js').install(global);
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; return document.body.appendChild(e); };
for (const id of ['vault-grant-list', 'vault-grant-count']) mk('div', id);
mk('button', 'vault-grant-confirm'); mk('input', 'vault-grant-level').value = 'read';
const $ = (id) => document.getElementById(id);
document.createDocumentFragment = () => document.createElement('div');
const BULK_SHARE_AT_ONCE = 4, GRANT_LOOK_MS = 30, told = [], shared = [], listed = [], levels = [],
    invited = [], asked = [];
const vaultGrantState = { vault: { id: 'v' }, opened: {},
    results: ['ann', 'ben', 'cid', 'dot', 'eve'].map((id) => ({ id, username: id === 'dot' ? 'Dot P' : id })) };
let closedBefore = false;                       // the dialog was closed, by the person
const _linkFormStands = (id, form, now) => form === now && !closedBefore;
const seen = [];
Object.getPrototypeOf(document.body).scrollIntoView = function () { seen.push(this.querySelector('input').value); };
const isZkVault = () => true, mayChangeAccessOf = () => true, loadVaultPermissions = async () => {};
const People = { chip: () => document.createElement('i'), card() {} };
const parseServerTime = (t) => { if (t === 'fails') throw new Error(t); return t ? new Date(t) : null; };
const serverSaid = (e, words) => e.said || words;
const showSuccess = (m) => told.push(m), showWarning = showSuccess, showError = showSuccess;
let closed = 0;
const closeAnswered = () => { closed += 1; };
// Whose key the vault says is what, now; a function answers itself.
const keys = { ann: 'key of ann', ben: 'key of ben', cid: 'key of cid', dot: 'key of dot', eve: 'key of eve' };
const more = {};                                // what else the vault says of somebody's key
const apiRequest = async (path, options = {}) => {
    const body = options.body && JSON.parse(options.body);
    const who = (path.match(/^\/ecc\/users\/(.+)\/public-key$/) || [])[1];
    if (who) {
        asked.push(who);
        const pem = typeof keys[who] === 'function' ? await keys[who]() : keys[who];
        return { has_keypair: !!pem, public_key: pem, ...more[who] };
    }
    if (path.endsWith('/invites')) { invited.push(body.user_id); return {}; }
    if (path.endsWith('/permissions')) { listed.push(body.user_id); levels.push(body.level); return {}; }
    return { has_access: true, key_version: 1 };
};
// Read and written again, as the library does it: in one spelling.
const eccLib = () => ({ importPublicKeyPEM: async (pem) => pem.trim(), exportPublicKeyPEM: async (key) => key });
const zkGetVaultDek = async () => 'the key of the vault';
const zkWrapDekForRecipient = async (dek, pub) => ({ wrappedDEK: `for ${pub}`, ephemeralPublicKey: 'e' });
let giving = async () => {};
const zkKeyProofRequest = async (vault, op, { body }) => {
    await giving(); shared.push([body.user_id, body.wrapped_dek]);
};
const rest = () => new Promise((go) => setTimeout(go, 150));      // the first hash of a process takes a while
const row = (id) => document.querySelectorAll('.pick-row').find((r) => r.querySelector('input').value === id);
const tick = (id, on = true) => {
    const box = row(id).querySelector('input');
    box.checked = on; box.listeners.change.forEach((f) => f()); updateVaultGrantCount();
};
const says = (id) => row(id).querySelector('.grant-key-info').children.map((c) => c.textContent);
const may = () => !$('vault-grant-confirm').disabled;
const until = async (so) => { while (!so()) await new Promise((go) => setImmediate(go)); };
const codeOf = async (pem) => `Security code: ${await zkKeyFingerprint(pem)}`;
"""


def _page(steps):
    script = PAGE + _function("runAtMost", BACKGROUND) + "".join(_function(name) for name in NAMES) + (
        "\n(async () => { const out = {}; renderVaultGrantList();\n" + steps
        + "\nconsole.log(JSON.stringify({ ...out, told, shared, listed, invited, closed, seen }));"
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
    assert got["may"] and got["said"] == [AGAIN.format("ben")] and got["seen"] == ["ben"]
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
    assert got["ben"] == ["The vault has no security code for them any more. Ask them what happened before you give "
                          "them access."]
    assert got["first"] == [0, 0] and got["told"][0] == (AGAIN.format("ann")
                                                         + " The vault has no security code for ben any more.")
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
    assert got["one"] == got["taken_back"] == [True, "1 selected"]
    assert got["waits"] == [False, "2 selected. Looking up their security codes…"]
    assert got["pressed"] == [0, []]
    assert got["then"] == [True, "2 selected"]


ASKING = """
    let go; const slow = (pem) => () => new Promise((done) => { go = () => done(pem); });
    tick('ann'); tick('ben'); await rest();
"""


def test_the_code_is_the_one_people_know_of_that_key():
    """All of the key goes into it, and 32 digits are shown. Mutations: only the beginning of the key read; 8 digits:
    caught."""
    long = "-----BEGIN PUBLIC KEY-----\\n" + "A" * 200 + "{}\\n-----END PUBLIC KEY-----"
    got = _page(f"""
    keys.ann = "{long.format('B')}"; keys.ben = "{long.format('C')}";
    tick('ann'); tick('ben'); await rest(); out.says = [says('ann')[0], says('ben')[0]];
    """)
    assert got["says"] == ["Security code: " + _code(long.replace("\\n", "\n").format(x)) for x in "BC"]


def test_a_code_that_cannot_be_drawn_leaves_no_key():
    """What the vault says beside the key cannot keep its code off the screen; and where drawing fails all the same,
    there is no key to share with. Mutations: the key kept before the code stands; the time taken as it comes:
    caught."""
    got = _page("""
    more.ann = { registered_at: { toString: 0, valueOf: 0 } };
    tick('ann'); tick('ben'); await rest(); out.ann = says('ann');
    tick('ann', false); more.ann = { registered_at: 'fails' }; tick('ann'); await rest();
    out.failed = [says('ann'), row('ann').querySelector('.grant-key-info').recipientKey, may()];
    await confirmVaultGrant();
    """)
    assert got["ann"][0] == "Security code: " + _code("key of ann")
    assert got["failed"] == [["Their security code could not be shown."], None, True]
    assert got["shared"] == [] and got["told"] == [
        "Nothing was shared yet. The security code of ann could not be looked up: untick them, or try again."]


def test_a_double_click_is_one_press():
    """A new code is looked at first: the button stays off for a moment, after a look-up as well. Mutations: it is on
    again at once, after either: caught."""
    got = _page("""
    const press = async () => { const it = confirmVaultGrant(); const was = may(); await it; return was; };
    tick('ann'); await rest(); keys.ann = 'another key';
    const first = confirmVaultGrant(); await until(() => told.length);
    out.at_once = [says('ann')[0], may()]; await first; out.then = may();
    tick('ann', false); keys.ann = () => { throw new Error('no'); }; tick('ann'); await rest(); keys.ann = 'a third';
    const second = confirmVaultGrant(); await until(() => told.length > 1);
    out.looked_up = [says('ann')[0], may()]; await second; out.last = may();
    """)
    assert got["at_once"] == [CHANGED, False] and got["then"] is True
    assert got["looked_up"] == [CHANGED, False] and got["last"] is True
    assert got["shared"] == []


def test_a_code_that_comes_by_a_tick_is_looked_at_first():
    """Whoever presses as it comes shares nothing: the button is still off, and says nothing of a look-up any more. Also
    for somebody ticked again, whose code is said to have changed, as often as they are ticked. Mutations: on again as
    the code is drawn; the last code forgotten with the tick; said only once: caught."""
    got = _page("""
    const comes = async () => { tick('ann'); await until(() => !says('ann')[0].startsWith('Looking up'));
        const at = [says('ann'), may(), $('vault-grant-count').textContent];
        await confirmVaultGrant(); at.push(shared.length, asked.length); await rest(); at.push(may()); return at; };
    out.first = await comes(); tick('ann', false); keys.ann = 'another key'; out.again = await comes();
    tick('ann', false); out.off = says('ann'); out.third = await comes();
    out.codes = [await codeOf('key of ann'), await codeOf('another key')];
    await confirmVaultGrant();
    """)
    compare = "To be sure it is really them, compare this code with them by phone."
    assert got["first"] == [[got["codes"][0], compare], False, "1 selected", 0, 1, True]
    assert got["again"] == [[CHANGED, got["codes"][1], compare], False, "1 selected", 0, 2, True]
    assert got["off"] == [] and got["third"][0] == got["again"][0] and got["third"][3] == 0
    assert got["shared"] == [["ann", "for another key"]] and got["told"] == ["Granted access to 1 person"]


def test_the_look_is_a_second_long():
    """The page of these tests has a shorter one. In a browser: tests/test_ui_vault_shared_with_the_key_shown.py.
    Mutation: ten milliseconds: caught."""
    assert "\nconst GRANT_LOOK_MS = 1000;\n" in APP


def test_a_code_of_a_dialog_that_was_closed_is_nothing_new_in_the_next():
    """Only what stood in this one counts, and an answer on its way when it was closed did not. Mutations: remembered
    from one dialog to the next; the late answer still taken: caught."""
    got = _page("""
    tick('ann'); await rest(); let go; keys.ben = () => new Promise((done) => { go = done; }); tick('ben');
    vaultGrantState.opened = {}; go('an early key'); keys.ann = 'another key'; keys.ben = 'key of ben'; await rest();
    $('vault-grant-list').replaceChildren(); renderVaultGrantList(); tick('ann'); tick('ben'); await rest();
    out.says = [says('ann')[0], says('ben')[0]]; out.codes = [await codeOf('another key'), await codeOf('key of ben')];
    """)
    assert got["says"] == got["codes"]


def test_another_spelling_of_a_key_is_the_same_key():
    """Mutation: the code made of the text as the vault sends it: caught."""
    got = _page("""
    tick('ann'); await rest(); keys.ann = '\\n key of ann \\n'; await confirmVaultGrant();
    tick('ann', false); tick('ann'); await rest(); out.says = says('ann')[0]; out.code = await codeOf('key of ann');
    """)
    assert got["says"] == got["code"] and got["shared"] == [["ann", "for key of ann"]]


def test_a_new_code_keeps_the_warning_about_an_administrator():
    """Mutation: left out where the code changed: caught."""
    got = _page("""
    tick('ann'); await rest(); keys.ann = 'another key'; more.ann = { registered_after_admin_change: true };
    await confirmVaultGrant(); out.says = says('ann');
    """)
    assert got["says"][0] == CHANGED and len(got["says"]) == 4
    assert got["says"][3].startswith("This code was made within 14 days after an administrator changed this account's")


def test_the_button_stays_off_while_the_vault_is_being_shared():
    """Mutation: on again once the codes were checked: caught."""
    got = _page("""
    let go; giving = () => new Promise((done) => { go = done; });
    tick('ann'); await rest(); const pressed = confirmVaultGrant(); await until(() => go);
    out.meanwhile = may(); go(); await pressed;
    """)
    assert got["meanwhile"] is False and got["shared"] == [["ann", "for key of ann"]]


def test_the_level_is_the_one_that_stands_there_after_the_check():
    """Mutation: the one of the press: caught."""
    got = _page(ASKING + """
    keys.ann = slow('key of ann'); const pressed = confirmVaultGrant(); await rest();
    $('vault-grant-level').value = 'write'; go(); await pressed; out.levels = levels;
    """)
    assert got["levels"] == ["write", "write"]


def test_whoever_is_unticked_during_a_look_up_is_left_out_of_it():
    """Ann's look-up is on its way by then, Eve's has not begun: four at a time. Mutations: Eve looked up all the same;
    either of them named: caught."""
    got = _page("""
    const all = ['ann', 'ben', 'cid', 'dot', 'eve']; const held = [];
    for (const id of all) { keys[id] = () => { throw new Error('no'); }; tick(id); }
    await rest(); asked.length = 0;
    for (const id of all) keys[id] = () => new Promise((done) => held.push(() => done('key of ' + id)));
    const pressed = confirmVaultGrant(); await until(() => held.length === 4);
    tick('ann', false); tick('eve', false); held.forEach((go) => go()); await pressed;
    out.asked = asked; out.eve = says('eve'); out.ann = says('ann');
    """)
    assert got["asked"] == ["ann", "ben", "cid", "dot"] and got["ann"] == got["eve"] == [] and got["shared"] == []
    assert got["told"] == [
        "Nothing was shared yet. Look at the security code of ben, cid and Dot P, then press Grant access again."]


def test_an_answer_for_somebody_unticked_meanwhile_is_dropped():
    """Mutation: drawn beside them all the same: caught."""
    got = _page("""
    let go; keys.ann = () => new Promise((done) => { go = done; }); tick('ann'); await until(() => go);
    tick('ann', false); go('key of ann'); await rest();
    out.ann = [says('ann'), row('ann').querySelector('.grant-key-info').recipientKey];
    """)
    assert got["ann"] == [[], None]


def test_a_code_that_fails_on_its_way_to_the_screen_leaves_no_key():
    """It is a changed one still when it can be shown. Mutation: the key taken in the moment before its code is put
    there: caught."""
    got = _page("""
    const box = row('ann').querySelector('.grant-key-info'); const put = box.replaceChildren;
    const fails = function (...lines) { if (lines.length > 1) throw new Error('no'); put.apply(this, lines); };
    box.replaceChildren = put; tick('ann'); await rest(); tick('ann', false); keys.ann = 'another key';
    box.replaceChildren = fails; tick('ann'); await rest(); out.ann = [says('ann'), box.recipientKey];
    tick('ann', false); box.replaceChildren = put; tick('ann'); await rest(); out.then = says('ann')[0];
    """)
    assert got["ann"] == [["Their security code could not be shown."], None] and got["then"] == CHANGED


def test_it_says_what_it_waits_for():
    """And another press meanwhile is none. Mutation: it goes through beside the first: caught."""
    got = _page(ASKING + """
    keys.ann = slow('key of ann'); const pressed = confirmVaultGrant(); await rest();
    out.asking = [may(), $('vault-grant-count').textContent]; await confirmVaultGrant(); go(); await pressed;
    """)
    assert got["asking"] == [False, "2 selected. Checking their security codes once more…"]
    assert len(got["shared"]) == 2


@pytest.mark.parametrize("meanwhile, last", [
    ("tick('ann', false);", None),
    ("tick('cid');", None),
    ("tick('ann', false); keys.ann = 'the right key'; tick('ann');", "the right key"),
    ("$('vault-grant-list').replaceChildren();", None),
    ("closedBefore = true;", "closed"),
    ("vaultGrantState.opened = {};", "closed"),
], ids=["unticked", "one more ticked", "unticked and ticked", "searched for somebody else", "cancelled",
        "opened again"])
def test_what_changed_while_the_vault_was_asked_counts(meanwhile, last):
    """Nothing is shared with the ticks and keys of a press that the dialog does not show any more. Mutations: the
    dialog not looked at after the answers; only the ticks; the keys taken from the dialog then: caught."""
    got = _page(ASKING + f"""
    keys.ann = slow('key of ann'); const pressed = confirmVaultGrant(); await rest();
    const answer = go; {meanwhile} await rest(); answer(); await pressed;
    out.ann = row('ann') ? says('ann') : [];
    """)
    assert (got["shared"], got["listed"], got["closed"]) == ([], [], 0)
    if last == "closed":
        assert got["told"] == ["Nothing was shared: the window was closed before the security codes were checked."]
    else:
        assert got["told"] == ["Nothing was shared yet. Who is ticked changed meanwhile: press Grant access again."]
        assert last is None or got["ann"][:2] == [CHANGED, "Security code: " + _code(last)]


def test_whoever_is_unticked_while_the_vault_is_asked_shows_no_code():
    """Mutation: the new code drawn beside them all the same: caught."""
    got = _page(ASKING + """
    keys.ann = slow('another key'); const pressed = confirmVaultGrant(); await rest();
    tick('ann', false); go(); await pressed; out.says = says('ann');
    """)
    assert got["says"] == [] and got["shared"] == []


def test_the_first_changed_code_is_brought_into_sight_and_everybody_is_named():
    """The next press shares with every new code, so each is named. Mutations: not scrolled to; the third only counted:
    caught."""
    got = _page("""
    for (const id of ['ann', 'ben', 'cid', 'dot']) tick(id);
    await rest(); for (const id of ['ben', 'cid', 'dot']) keys[id] = 'another of ' + id;
    await confirmVaultGrant(); out.at = document.activeElement === row('ben').querySelector('.grant-key-info');
    keys.cid = 'a third'; keys.dot = 'a third too'; await confirmVaultGrant();
    """)
    assert got["seen"] == ["ben", "cid"] and got["at"] is True and got["shared"] == []
    assert got["told"] == [MORE_AGAIN.format("ben, cid and Dot P"), MORE_AGAIN.format("cid and Dot P")]


@pytest.mark.parametrize("where, goes", [("vault-grant-confirm", True), ("search", False), ("tick", False)])
def test_the_keyboard_goes_to_the_words_of_the_new_code_and_only_from_the_button(where, goes):
    """On the tick box a second Space would untick them, and somebody typing stays where they are. Mutations: to the
    tick box; whatever the person is at: caught."""
    got = _page(f"""
    mk('input', 'search'); tick('ann'); await rest(); keys.ann = 'another key';
    const box = row('ann').querySelector('.grant-key-info'), input = row('ann').querySelector('input');
    const at = '{where}' === 'tick' ? input : $('{where}'); at.focus(); await confirmVaultGrant();
    out.moved = document.activeElement === box && box.tabIndex === -1; out.stayed = document.activeElement === at;
    """)
    assert (got["moved"], got["stayed"]) == (goes, not goes) and got["seen"] == ["ann"]


def test_somebody_without_a_code_gets_no_key_that_came_later():
    """None when ticked, none at the press, one a moment after it: they are invited, as the dialog says. Mutation: the
    vault asked for a key once more while sharing: caught."""
    got = _page("""
    const says = [null, null, 'a key that came later']; keys.ann = () => says.shift();
    tick('ann'); await rest(); await confirmVaultGrant();
    """)
    assert got["shared"] == [] and got["invited"] == got["listed"] == ["ann"]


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
    assert got["told"][:2] == [
        "Nothing was shared yet. Look at the security code of ann, then press Grant access again.",
        "Nothing was shared yet. The security code of ann could not be looked up: untick them, or try again."]
    assert got["shared"] == [["ann", "for key of ann"]]


def test_a_vault_is_shared_nowhere_without_a_key_that_was_shown():
    """One function gives somebody a vault's key, one place calls it, and it asks for no key itself."""
    pages = "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "static" / "js").glob("*.js")))
    assert pages.count("zkShareVaultToUser(") == 2 and "keys.get(uid)" in _function("confirmVaultGrant")
    assert "/public-key" not in _function("zkShareVaultToUser")
    got = _page("out.why = await zkShareVaultToUser('v', 'ann').catch((e) => e.message);")
    assert got["why"] == "Look at their security code before sharing." and got["shared"] == []
