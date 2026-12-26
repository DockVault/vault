"""What the vault's page says when the last of an ended upload link's files leaves its vault (static/js/app.js).

The server deletes that vault, and the link with it, as soon as nothing is left in it, where what links receive is
kept after they end (app/core/emptied_link_vaults.py), and says so in the answer: ``vault_deleted`` for a file's or a
folder's delete, ``source_vault_deleted`` for a file moved to another vault. The page then says why the vault went and
leaves it (closeVault), rather than reload a vault that is gone. Every other answer is said as it always was, and the
vault's files are read again. The Upload links page's own revoke and Move to my vault: tests/
test_revoking_an_upload_link_says_when_its_files_go.py and tests/test_upload_link_move_to_main_vault_page.py.

The page's own functions run in Node on the small document of tests/js/mini_dom.js, against a stand-in for the
server (the server's side: tests/test_emptied_upload_link_vaults.py).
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
_FUNCTIONS = ("isOpenVault", "mayChangeVault", "vaultPasswordHeader", "deleteVaultItem", "bulkDeleteFiles",
              "runMoveToVault", "_pasteOne", "_linkFormStands", "closeAnswered")
_CONSTANTS = ("LINK_VAULT_DELETED", "PASTE_RETRIES")
GONE = ("The upload link had ended and nothing was left in its vault, so the vault was deleted, and the link with "
        "it.")

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
const mk = (tag, id) => { const e = document.createElement(tag); e.id = id; document.body.appendChild(e); return e; };
const dest = mk('select', 'mtv-dest'); const error = mk('p', 'mtv-error'); const moveButton = mk('button', 'mtv-move');
const state = { vaultKeyOf: () => null, currentVault: { id: 'drop-1', name: 'Drop', has_password: false },
    selectedFileIds: new Set(['a']) };
const did = [];
async function showConfirm() { if (globalThis.meanwhile) globalThis.meanwhile(); return true; }
function showInfo() {}
function showSuccess(m) { did.push('success: ' + m); }
function showError(m) { did.push('error: ' + m); }
function closeVault() { did.push('close vault'); }
const dialog = mk('div', 'move-to-vault-modal');
function clearCredentialInputsOnClose() { did.push('close dialog'); }
async function loadVaultFiles() { did.push('reload files'); }
async function vaultKeyFor() { return null; }
let selected = [];
function _selectedItems() { return selected; }
const _moveToVault = { from: state.currentVault, get targets() { return selected; } };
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
const run = async (step, arranged) => {
    asked.length = 0; did.length = 0; answers = arranged; dialog.classList.add('active'); state.selectedFileIds = new Set(['a']);
    await step();
    return { asked: asked.slice(), did: did.slice(), selected: state.selectedFileIds.size };
};
const FILES = [{ id: 'a', name: 'a.pdf', type: 'file' }, { id: 'b', name: 'b.pdf', type: 'file' }];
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


def test_a_delete_that_took_the_vault_says_why_and_leaves_it():
    got = page_node(r"""
const seen = {};
for (const [kind, path] of [['file', 'files'], ['folder', 'folders']]) {
    const key = 'POST /vaults/drop-1/' + path + '/x/delete';
    seen[kind + '_gone'] = await run(() => deleteVaultItem('x', 'x.pdf', kind),
                                     { [key]: { message: 'Deleted', vault_deleted: true } });
    seen[kind + '_kept'] = await run(() => deleteVaultItem('x', 'x.pdf', kind), { [key]: { message: 'Deleted' } });
}
out(seen);
""")
    for kind in ("file", "folder"):
        assert got[kind + "_gone"]["did"] == ["success: Deleted. " + GONE, "close vault"], got
        assert got[kind + "_kept"]["did"] == ["success: Deleted successfully", "reload files"], got


def test_a_bulk_delete_whose_last_file_took_the_vault_says_why_and_leaves_it():
    got = page_node(r"""
selected = FILES;
const seen = {};
seen.gone = await run(bulkDeleteFiles, { 'POST /vaults/drop-1/files/a/delete': { message: 'Deleted' },
                                         'POST /vaults/drop-1/files/b/delete': { message: 'Deleted',
                                                                                 vault_deleted: true } });
seen.kept = await run(bulkDeleteFiles, { 'POST /vaults/drop-1/files/a/delete': { message: 'Deleted' },
                                         'POST /vaults/drop-1/files/b/delete': { message: 'Deleted' } });
out(seen);
""")
    assert got["gone"]["did"] == ["success: Deleted. " + GONE, "close vault"] and got["gone"]["selected"] == 0
    assert got["kept"]["did"] == ["success: Deleted selected files", "reload files"]


def test_what_a_dialog_asked_about_one_vault_is_not_done_with_another_open():
    """The question, or the dialog, stood while another vault was opened."""
    got = page_node(r"""
selected = FILES;
dest.value = 'main-1';
const drop = state.currentVault;
const seen = {};
for (const [name, step] of [['delete', () => deleteVaultItem('x', 'x.pdf', 'file')], ['bulk', bulkDeleteFiles],
                            ['move', runMoveToVault]]) {
    state.currentVault = name === 'move' ? { id: 'other', name: 'Other' } : drop;
    globalThis.meanwhile = () => { state.currentVault = { id: 'other', name: 'Other' }; };
    seen[name] = await run(step, {});
}
out(seen);
""")
    said = '"Drop" is no longer the open vault, so nothing was changed. Open it again to '
    for name, todo in (("delete", "delete from it"), ("bulk", "delete from it"), ("move", "move its files")):
        assert got[name] == {"asked": [], "did": [f"error: {said}{todo}."], "selected": 1}, name


def test_a_move_whose_last_file_took_the_vault_says_why_and_leaves_it():
    got = page_node(r"""
selected = FILES;
dest.value = 'main-1';
const moved = { message: 'File moved', id: 'n' };
const seen = {};
const last = Object.assign({}, moved, { source_vault_deleted: true });
seen.gone = await run(runMoveToVault, { 'POST /vaults/drop-1/files/a/move': moved,
                                        'POST /vaults/drop-1/files/b/move': last });
seen.kept = await run(runMoveToVault, { 'POST /vaults/drop-1/files/a/move': moved,
                                        'POST /vaults/drop-1/files/b/move': moved });
seen.button = moveButton.disabled;
out(seen);
""")
    assert got["gone"]["did"] == ["close dialog", "success: Moved 2 files. " + GONE, "close vault"], got
    assert got["gone"]["selected"] == 0
    assert got["kept"]["did"] == ["close dialog", "success: Moved 2 files", "reload files"], got
    assert got["button"] is False
