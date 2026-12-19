"""Move to my vault on the Upload links page (static/js/app.js): each upload link, as a drop-vault card and as a row of
the Links table, offers it while the person has a main vault (GET /vaults/default through static/js/main-vault.js
answers one available), and not otherwise. Pressed and confirmed, it asks POST /receivers/{id}/move-to-main-vault and
says what the answer says: how many files moved and where to, each file not moved with its reason, the files left for
another press, and that the link's vault went with the link when the move emptied the vault of a link that has
ended; then it offers to open the folder, to end the link while it still takes uploads (the page's own revoke, which
asks first), or to close. A refusal is said in the server's words, and the button can be pressed again.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server (the server's side: tests/test_upload_link_move_to_main_vault.py).
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from test_links_page_without_public_links import _constant, _function

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
APP_JS = ROOT / "static" / "js" / "app.js"
_FUNCTIONS = ("_el", "_pausedByPlanTip", "renderReceiverVaults", "renderMyReceivers", "_rcEl", "_mbFromBytes",
              "_mbShown", "_rcExpiryText", "_rcAskMainVault", "_rcMoveButton", "rcMoveToMainVault", "_rcFileCount",
              "_rcShowMoveResult", "serverSaid")
_CONSTANTS = ("_RC_STATUS_LABEL", "_RC_MOVE_SHOWN", "LINK_VAULT_DELETED")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; document.body.appendChild(e); return e; };
const cards = mk('div', 'receivers-vaults'); const table = mk('div', 'receivers-list');
let _rcMainVault = null;
let _accountHasKeypair = true;
const _MB = 1024 * 1024;
const rcSessionUrls = Object.create(null);
const state = {};
function _canExtendExpiry() { return true; }
function _fmtLinkExpiry() { return 'Expires soon'; }
function closeModal() {}
const did = [];
async function openVault(id, opts) { did.push('open vault ' + id + ' from ' + opts.from); state.currentVaultId = id; }
async function openFolder(id, name) { did.push('open folder ' + id + ' ' + name + ' under '
                                               + JSON.stringify(state.currentPath)); }
async function revokeReceiver(id) { did.push('revoke ' + id); }
async function loadMyReceivers() { did.push('reload'); }
function showError(m) { did.push('error: ' + m); }
let confirmAnswer = true;
const confirmed = [];
async function showConfirm(message, title, input, label) {
    confirmed.push([title, label, message]); return confirmAnswer;
}
const asked = [];
let answers = {};
global.apiRequest = async (path, options) => {
    const key = ((options || {}).method || 'GET') + ' ' + path;
    asked.push(key);
    const answer = Object.prototype.hasOwnProperty.call(answers, key) ? answers[key]
        : new Error('Not arranged: ' + key);
    if (answer instanceof Error) throw answer;
    return answer;
};
const out = (value) => console.log(JSON.stringify(value));
const texts = (host, sel) => host.querySelectorAll(sel).map((b) => b.textContent);
const LINK = { id: 'r1', label: 'Signed pages', status: 'active', paused: false, vault_id: 'drop-1', upload_count: 3,
               stored_bytes: 10, max_total_bytes: _MB, expires_at: null, secret_kind: 'none' };
const MOVED = { ok: true, id: 'r1', vault_id: 'main-1', root_folder_id: 'f-root', root_folder_name: 'Uploaded files',
                folder_id: 'f-link', folder_name: 'Signed pages (2)', left: 0, status: 'active',
                moved: [{ id: 'a', new_id: 'a2', name: 'a.pdf' }, { id: 'b', new_id: 'b2', name: 'b.pdf' }],
                not_moved: [{ id: 'c', name: 'big.iso', reason: 'This file (2 GB) is larger than your limit.' }] };
const press = async (link, answer) => {
    asked.length = 0; did.length = 0; confirmed.length = 0;
    document.querySelectorAll('.rc-move-modal').forEach((m) => m.remove());
    answers = { ['POST /receivers/' + link.id + '/move-to-main-vault']: answer };
    renderReceiverVaults([link]);
    const button = cards.querySelector('.rc-move-btn');
    await rcMoveToMainVault(link, button);
    const modal = document.querySelector('.rc-move-modal');
    return { asked: asked.slice(), did: did.slice(), disabled: !!button.disabled, confirmed: confirmed.slice(),
             said: modal ? modal.querySelector('.rc-move-said').textContent : null,
             notMoved: modal ? texts(modal, '.rc-move-not-moved li') : null,
             moved: modal ? texts(modal, '.rc-move-moved li') : null,
             left: modal && modal.querySelector('.rc-move-left')
                 ? modal.querySelector('.rc-move-left').textContent : null,
             buttons: modal ? texts(modal, '.rc-move-actions button') : null };
};
"""


def page_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = APP_JS.read_text(encoding="utf-8")
    script = (PRELUDE + "".join(_constant(js, n) for n in _CONSTANTS) + "".join(_function(js, n) for n in _FUNCTIONS)
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_button_is_on_every_link_while_there_is_a_main_vault_and_on_none_without_one():
    got = page_node(r"""
const seen = {};
const revoked = Object.assign({}, LINK, { id: 'r2', status: 'revoked' });
for (const [name, main] of [['without', null], ['with', { available: true, vault_id: 'main-1' }]]) {
    _rcMainVault = main;
    renderReceiverVaults([LINK, revoked]); renderMyReceivers([LINK, revoked]);
    seen[name] = { cards: texts(cards, '.rc-move-btn'), rows: texts(table, '.rc-move-btn'),
                   cardButtons: texts(cards.querySelectorAll('.rc-vault-card')[0], 'button') };
}
out(seen);
""")
    assert got["without"]["cards"] == got["without"]["rows"] == []
    assert sorted(got["without"]["cardButtons"]) == ["Info", "Open vault", "Replace link"], got
    assert got["with"]["cards"] == got["with"]["rows"] == ["Move to my vault", "Move to my vault"], got["with"]
    assert sorted(got["with"]["cardButtons"]) == ["Info", "Move to my vault", "Open vault", "Replace link"], got


def test_it_is_offered_only_when_the_main_vault_is_available():
    got = page_node(r"""
const seen = [];
for (const main of [undefined, { available: true, vault_id: 'main-1' }, { available: false, reason: 'vault_limit' },
                    'throws', null]) {
    if (main === undefined) delete window.MainVault;
    else window.MainVault = { main: async () => { if (main === 'throws') throw new Error('offline'); return main; } };
    seen.push(await _rcAskMainVault());
}
out(seen);
""")
    assert got == [None, {"available": True, "vault_id": "main-1"}, None, None, None]


def test_a_move_says_what_moved_and_what_did_not_and_offers_the_folder_and_the_end_of_the_link():
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
const seen = {};
seen.first = await press(LINK, MOVED);
document.querySelector('.rc-move-modal').querySelectorAll('.rc-move-actions button')[0].click();
await new Promise((r) => setTimeout(r, 0)); await new Promise((r) => setTimeout(r, 0));
seen.opened = did.slice(-2);
seen.modalGone = document.querySelector('.rc-move-modal') === null;
seen.second = await press(LINK, MOVED);
document.querySelector('.rc-move-modal').querySelectorAll('.rc-move-actions button')[1].click();
seen.ended = did.slice(-1);
out(seen);
""")
    first = got["first"]
    assert first["asked"] == ["POST /receivers/r1/move-to-main-vault"]
    assert first["confirmed"][0][:2] == ["Move to my vault", "Move"]
    assert first["said"] == ("2 files moved to Uploaded files / Signed pages (2) in your main vault. 1 file could "
                             "not be moved and stay in the link\u2019s vault.")
    assert first["notMoved"] == ["big.iso: This file (2 GB) is larger than your limit."]
    assert first["moved"] == ["a.pdf", "b.pdf"] and first["left"] is None
    assert first["buttons"] == ["Open the folder", "End the link", "Close"]
    assert first["did"] == ["reload"], "the list is read again"
    assert got["opened"] == ["open vault main-1 from uploadlinks",
                             'open folder f-link Signed pages (2) under [{"id":"f-root","name":"Uploaded files"}]']
    assert got["modalGone"] is True
    assert got["ended"] == ["revoke r1"], "ending goes through the page's own revoke, which asks first"


def test_a_file_moved_whose_original_went_meanwhile_is_listed_with_the_servers_note():
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
out(await press(LINK, Object.assign({}, MOVED, { not_moved: [], moved: [
    { id: 'a', new_id: 'a2', name: 'a.pdf' },
    { id: 'b', new_id: 'b2', name: 'b.pdf', note: 'The original went meanwhile.' }] })));
""")
    assert got["moved"] == ["a.pdf", "b.pdf: The original went meanwhile."]
    assert got["said"] == "2 files moved to Uploaded files / Signed pages (2) in your main vault."


@pytest.mark.parametrize("status", ["revoked", "expired", "exhausted"])
def test_a_link_that_has_ended_is_not_offered_an_end(status):
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
out(await press(Object.assign({}, LINK, { status: '%s' }), Object.assign({}, MOVED, { status: '%s', not_moved: [] })));
""" % (status, status))
    assert got["buttons"] == ["Open the folder", "Close"]
    assert got["said"] == "2 files moved to Uploaded files / Signed pages (2) in your main vault."


def test_a_move_that_emptied_an_ended_links_vault_says_the_vault_went_with_the_link():
    """The answer says vault_deleted when the link had ended and the move took the last of its files (the server's
    side: tests/test_emptied_upload_link_vaults.py); a live link's vault stays, and nothing is said of it."""
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
const note = () => texts(document.querySelector('.rc-move-modal'), '.rc-move-vault-deleted');
const seen = {};
seen.gone = await press(Object.assign({}, LINK, { status: 'revoked' }),
                        Object.assign({}, MOVED, { status: 'revoked', not_moved: [], vault_deleted: true }));
seen.gone.note = note();
seen.kept = await press(LINK, Object.assign({}, MOVED, { not_moved: [], vault_deleted: false }));
seen.kept.note = note();
out(seen);
""")
    assert got["gone"]["note"] == ["The upload link had ended and nothing was left in its vault, so the vault was "
                                   "deleted, and the link with it."]
    assert got["gone"]["buttons"] == ["Open the folder", "Close"] and got["gone"]["did"] == ["reload"]
    assert got["kept"]["note"] == [] and got["kept"]["buttons"] == ["Open the folder", "End the link", "Close"]


def test_files_left_for_another_press_and_a_vault_with_nothing_are_said():
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
const seen = {};
seen.left = await press(LINK, Object.assign({}, MOVED, { not_moved: [], left: 4 }));
seen.nothing = await press(LINK, Object.assign({}, MOVED, { moved: [], not_moved: [], folder_id: null,
                                                            folder_name: null, root_folder_id: null }));
seen.none = await press(LINK, Object.assign({}, MOVED, { moved: [], folder_id: null }));
out(seen);
""")
    assert got["left"]["left"] == ("4 more files wait in the link\u2019s vault. Press Move to my vault again to move "
                                   "them.")
    assert got["nothing"]["said"] == "This link\u2019s vault held nothing to move."
    assert got["nothing"]["buttons"] == ["End the link", "Close"]
    assert got["none"]["said"] == "No file was moved. The files stay in the link\u2019s vault."
    assert got["none"]["buttons"] == ["End the link", "Close"]


def test_a_refusal_is_said_in_the_servers_words_and_nothing_else_happens():
    got = page_node(r"""
_rcMainVault = { available: true, vault_id: 'main-1' };
const refused = new Error('Your main vault has a password of its own, so files are not moved into it for you.');
refused.status = 409;
const seen = {};
seen.refused = await press(LINK, refused);
confirmAnswer = false;
seen.cancelled = await press(LINK, MOVED);
out(seen);
""")
    assert got["refused"]["did"] == [
        "error: Your main vault has a password of its own, so files are not moved into it for you."]
    assert got["refused"]["said"] is None and got["refused"]["disabled"] is False, "it can be pressed again"
    assert got["cancelled"]["asked"] == [] and got["cancelled"]["said"] is None
