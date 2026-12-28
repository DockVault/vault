"""A change for a vault goes to the vault it was chosen for, whichever is open when it is sent (static/js/app.js).

Another vault can be opened while a question stands on the page or an answer is on its way. A function that sends a
change for a vault keeps that vault from its start; it does not look up "the vault that is open" once it has waited.
In a browser: tests/test_ui_a_change_goes_to_its_own_vault.py and tests/test_ui_access_list_of_the_open_vault.py.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _js_source import strip_comments
from test_links_page_without_public_links import _function

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
PAGES = sorted((ROOT / "static" / "js").glob("*.js"))
FUNCTION = re.compile(r"^( *)(?:static )?(?:async )?(?:function\*? ?)?(\w+)\s*\([^\n]*\) *\{\n(.*?)^\1\}", re.S | re.M)
NOT_NAMES = {"if", "for", "while", "switch", "catch"}
SENDS = re.compile(r"method: *'(?:POST|PUT|PATCH|DELETE)'|method: \w+ \? *'")
# The open vault, or what it gave for its password, read; not when it is only compared ("is it still the open one?").
OPEN = re.compile(r"state\.(?:currentVault(?:Id)?|vaultKey)\b(?! = )")
COMPARED = re.compile(r"state\.currentVault\s*&&\s*String\(state\.currentVault\.id\) ===|"
                      r"state\.currentVault(?:Id|\.id)?\)? [!=]==")


def _functions(js):
    """Every function with a name, those written inside another one too."""
    for m in FUNCTION.finditer(js):
        if m[2] not in NOT_NAMES:
            yield m[2], m[3]
            yield from _functions(m[3])


def _reads_the_open_vault_late(js):
    """The functions that send a change for a vault, and of these the ones that read the open vault after a wait."""
    sends, late = set(), set()
    for name, body in _functions(strip_comments(js)):
        if "/vaults/" not in body or not SENDS.search(body):
            continue
        sends.add(name)
        waits = re.search(r"\bawait\b", body)
        if waits and OPEN.search(COMPARED.sub("", body[waits.end():])):
            late.add(name)
    return sends, late


def test_no_change_for_a_vault_looks_up_the_open_vault_after_a_wait():
    """Mutation: the id of the open vault read again in any of them once it has waited: caught."""
    sends, late = set(), set()
    for path in PAGES:
        s, bad = _reads_the_open_vault_late(path.read_text(encoding="utf-8"))
        sends |= s
        late |= {f"{path.name}: {name}" for name in bad}
    assert late == set(), "keep the vault in a variable before the first await, and use that one"
    known = {"handleEditVaultInfo", "handleChangeVaultPassword", "handleSetExpiry", "saveVaultStorage", "deleteVault",
             "changeVaultPermissionLevel", "revokeVaultPermission", "addVaultGroupAccess", "removeVaultGroupAccess",
             "confirmVaultGrant", "zkOwnerResetFromDetails", "createFolder", "renameVaultItem", "deleteVaultItem",
             "bulkDeleteFiles", "zkSealLegacyNames"}
    assert known <= sends, known - sends


@pytest.mark.parametrize("late, line", [
    (True, "await send(`/vaults/${state.currentVault.id}/x`, { method: 'PUT' });"),
    (True, "await ask(); send(`/vaults/${id}/x`, { method: 'PUT', headers: state.vaultKey.headers() });"),
    (True, "await send(`/vaults/${id}/x`, { method: 'PUT' }); state.currentVault.name = name;"),
    (False, "const id = state.currentVault.id; await send(`/vaults/${id}/x`, { method: 'PUT' });"),
    (False, "await send(`/vaults/${id}/x`, { method: 'PUT' }); state.currentVault = now;"),
    (False, "await send(`/vaults/${id}/x`, { method: 'PUT' }); if (state.currentVault.id === id) draw();"),
    (False, "await ask(); // state.currentVault\n    send(`/vaults/${id}/x`, { method: 'PUT' });"),
])
def test_the_search_for_such_a_function_finds_one(late, line):
    js = "async function change(id, name) {\n    " + line + "\n}\n"
    assert _reads_the_open_vault_late(js) == ({"change"}, {"change"} if late else set())


RESET = r"""
const out = [];
const A = { id: 'a', name: 'A', has_password: true }, B = { id: 'b', name: 'B', has_password: true };
const HELD = { a: 'of A', b: 'of B' };
const state = { currentVault: A, open(v) { this.currentVault = v; },
    vaultKeyOf(id) { return this.currentVault.id === id ? this.vaultKey : null; },
    get vaultKey() { const its = HELD[this.currentVault.id];
        return { headers: () => ({ 'X-Vault-Receipt': its }) }; } };
const currentUser = { id: 'me' };
const zkState = { keyChecks: { a: 1, b: 1 }, teamKeyMatches: { a: 1, b: 1 } };
const questions = [];
function zkIsCurrentVaultOwner() { return true; }
function zkKeyTrouble() { return true; }
async function showConfirm(text) { questions.push(text); if (questions.length === AT) state.open(B); return true; }
async function zkRekeyForRevoke(vault, who, how) { out.push(['rekey', vault, who, how]); }
async function apiRequest(path, how) {
    out.push([how.method || 'GET', path, how.headers || null]);
    return [{ user_id: 'eve', username: 'eve' }];
}
function showSuccess() {} function showError(m) { out.push(['error', m]); }
async function refreshZkKeyChecks() {} async function loadVaultPermissions() {}
"""


@pytest.mark.parametrize("opened_at", [0, 1, 2], ids=["it stays open", "at the first question", "at the second"])
def test_the_owners_key_reset_stays_with_its_vault_and_its_password(opened_at):
    """The new key, and the removal of whoever set up the old one, are for the vault the reset was asked in, with what
    that vault gave for its password. Mutation: read when it is sent: caught."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    script = (f"const AT = {opened_at};" + RESET + _function(js, "vaultPasswordHeader")
              + _function(js, "zkOwnerResetFromDetails") + """
zkOwnerResetFromDetails(A, { view: { created_by: 'eve' } })
    .then(() => console.log(JSON.stringify({ out, checks: Object.keys(zkState.keyChecks) })));
""")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    assert got["out"] == [
        ["GET", "/vaults/a/permissions", None],
        ["rekey", "a", "eve", {"ownerReset": True}],
        ["DELETE", "/vaults/a/permissions/eve", {"X-Vault-Receipt": "of A"}]]
    assert got["checks"] == ["b"]


DIALOGS = r"""
const { document } = require('./tests/js/mini_dom.js').install();
const mk = (tag, id, dialog) => { const e = document.createElement(tag); e.id = id;
    (dialog || document.body).appendChild(e); return e; };
const A = { id: 'a', name: 'A', owner_id: 'me' }, B = { id: 'b', name: 'B', owner_id: 'me' };
const dialogs = {};
for (const id of ['edit-vault-info-modal', 'vault-grant-modal', 'move-to-vault-modal', 'extend-expiry-modal',
                  'change-vault-password-modal']) (dialogs[id] = mk('div', id)).classList.add('modal');
const typed = mk('input', 'new-vault-password', dialogs['change-vault-password-modal']); typed.type = 'password';
mk('input', 'edit-vault-name').value = 'New'; mk('input', 'edit-vault-description');
mk('select', 'vault-grant-level').value = 'read';
const all = document.querySelectorAll.bind(document), person = { value: 'eve' };
document.querySelectorAll = (what) => (what === '#vault-grant-list input:checked' ? [person] : all(what));
mk('select', 'mtv-dest').value = 'c'; mk('p', 'mtv-error').hidden = true; mk('button', 'mtv-move');
mk('input', 'extend-expiry-until').value = '2030-01-01T00:00'; mk('p', 'extend-expiry-error').hidden = true;
mk('button', 'extend-expiry-save');
const state = { currentVault: A, allVaults: [] }, currentUser = { id: 'me' }, told = [];
const vaultGrantState = {}, BULK_SHARE_AT_ONCE = 3, PASTE_RETRIES = 0, _EXTEND_PATHS = { public: '/public-links/' };
let _moveToVault = null, _extendPending = null;
const isZkVault = () => false, vaultKeyFor = async () => null, vaultPasswordHeader = () => ({});
const mayChangeAccessOf = () => true;
const _fromLocalInputValue = (v) => new Date(v), formatServerTime = (t) => t;
const runAtMost = (all, n, run) => Promise.allSettled(all.map(run));
const showSuccess = (m) => told.push('done'), showWarning = () => {}, showError = (m) => told.push('error: ' + m);
const loadVaultSettings = async () => {}, loadVaultPermissions = async () => {}, loadVaultFiles = async () => {};
const extended = [];
// Each dialog: how it is opened for a vault, and what its button does.
const DIALOG = {
    name: ['edit-vault-info-modal', (v) => openVaultForm('info', v),
           () => handleEditVaultInfo({ preventDefault() {} })],
    access: ['vault-grant-modal', (v) => Object.assign(vaultGrantState, { vault: v, opened: {} }),
             () => confirmVaultGrant()],
    move: ['move-to-vault-modal', (v) => { _moveToVault = { from: v, targets: [{ id: 'f', name: 'f' }] }; },
           () => runMoveToVault()],
    extend: ['extend-expiry-modal',
             (v) => { _extendPending = { kind: 'public', id: v.id, onDone: () => extended.push(v.id) }; },
             () => saveExtendExpiry()],
};
const [dialog, open, press] = DIALOG[WHICH];
let answer; const answered = new Promise((go) => { answer = go; });
const apiRequest = async () => { await answered; if (FAILS) throw new Error('No.'); return { name: 'New' }; };
"""


@pytest.mark.parametrize("which", ["name", "access", "move", "extend"])
@pytest.mark.parametrize("meanwhile", ["it still stands", "one was opened over it", "another dialog is open",
                                       "it was opened again"])
@pytest.mark.parametrize("fails", [False, True], ids=["done", "refused"])
def test_a_late_answer_closes_only_the_dialog_it_was_asked_in(which, meanwhile, fails):
    """The person closed the dialog while the answer was on its way, opened another vault, and there another dialog, or
    the same one: it stays, with what is typed in it, and tells nothing about the first vault. Mutations: every dialog
    closed: caught; the dialog closed by its name alone: caught."""
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    script = (f"const WHICH = {json.dumps(which)}, FAILS = {json.dumps(fails)}, THEN = {json.dumps(meanwhile)};"
              + DIALOGS + "const vaultForms = {};\n" + "".join(_function(js, name) for name in (
                  "isOpenVault", "mayChangeVault", "openVaultForm", "vaultFormSent", "copiesOfVault", "vaultFormSaved",
                  "handleEditVaultInfo", "confirmVaultGrant", "runMoveToVault", "_pasteOne", "saveExtendExpiry",
                  "_linkFormStands", "openModal", "closeAnswered", "clearCredentialInputsOnClose", "howMany")) + """
(async () => {
    console.error = () => {};
    open(A); openModal(dialog);
    const sent = press();
    if (THEN === 'another dialog is open' || THEN === 'it was opened again') {
        dialogs[dialog].classList.remove('active'); state.currentVault = B;
    }
    if (THEN === 'it was opened again') { open(B); openModal(dialog); }
    else if (THEN !== 'it still stands') { openModal('change-vault-password-modal'); typed.value = 'half a pass'; }
    answer(); await sent;
    const stands = Object.keys(dialogs).filter((id) => dialogs[id].classList.contains('active'));
    const inIt = ['mtv-error', 'extend-expiry-error'].filter((id) => !document.getElementById(id).hidden);
    console.log(JSON.stringify({ stands, mine: dialog, typed: typed.value, told, inIt, extended }));
})();
""")
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    over = ["change-vault-password-modal"] if meanwhile in ("one was opened over it", "another dialog is open") else []
    assert got["typed"] == ("half a pass" if over else "")
    if meanwhile in ("it still stands", "one was opened over it"):
        assert got["stands"] == ([got["mine"]] if fails and which != "access" else []) + over, got
        assert len(got["told"]) + len(got["inIt"]) == 1, "said once, in the dialog where it is still there"
    else:
        assert got["stands"] == (over or [got["mine"]]) and got["inIt"] == [], got
        assert len(got["told"]) == 1 and got["told"][0].startswith("error" if fails else "done")
    assert got["extended"] == (["a"] if which == "extend" and not fails else [])


@pytest.mark.parametrize("listed", [True, False])
def test_an_encrypted_name_is_changed_under_its_own_key_or_not_at_all(listed):
    """Its item left the list while the new name was typed: the version of its key is not known any more. Mutation:
    version 1 taken then: caught."""
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    script = (f"const LISTED = {json.dumps(listed)};" + """
const A = { id: 'a', name: 'A', type: 'zero_knowledge' }, sent = [], keys = [], told = [];
const state = { currentVault: A, currentFiles: [{ id: 'f', type: 'folder', name_key_version: 3 }] };
const showRenameDialog = async () => { if (!LISTED) state.currentFiles = []; return 'New'; };
const isZkVault = () => true, vaultPasswordHeader = () => ({}), showInfo = () => {}, showSuccess = () => {};
const showError = (m) => told.push(m), loadVaultFiles = async () => {};
const zkGetWriteDek = async (vault, version) => { keys.push(version); return 'k' + version; };
const zkGetCurrentDekVersion = async () => 3, zkUploadNameCandidates = async () => [];
const eccLib = () => ({ encryptName: async (n, key) => key + ':' + n, nameBlindIndex: async () => 'b' });
const apiRequest = async (path, how) => { sent.push([path, JSON.parse(how.body)]); };
""" + "".join(_function(js, name) for name in ("isOpenVault", "mayChangeVault", "zkNameEpoch", "renameVaultItem"))
              + "renameVaultItem('f', 'Old', 'folder').then(() => console.log(JSON.stringify({ sent, keys, told })));")
    done = subprocess.run([shutil.which("node"), "-"], input=script, capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    got = json.loads(done.stdout)
    if listed:
        assert got["keys"] == [3] and got["told"] == []
        assert got["sent"][0][1]["enc_name"] == "k3:New" and got["sent"][0][1]["name_key_version"] == 3
    else:
        assert got["sent"] == [] and got["keys"] == []
        assert got["told"] == ['"Old" is no longer in the list, so it can\'t be renamed here. Open its folder and try '
                               'again.']


WHERE = """
const A = { id: 'a', name: 'A' }, B = { id: 'b', name: 'B' }, sent = [], told = [], shown = [];
const state = { currentVault: A, currentFolderId: 'plans', selectedFileIds: new Set(['f']) };
const isZkVault = () => false, vaultPasswordHeader = () => ({}), showSuccess = () => {};
const loadVaultFiles = async () => {};
const showError = (m) => told.push(m), folderIsBeingOpened = () => false;
const showPrompt = async () => { THEN(); return 'New'; };
const apiRequest = async (path, how) => { sent.push([path, JSON.parse(how.body)]); };
// The dialog that moves files to another vault: what it lists is asked for, and comes when THEN has happened.
const el = {}, made = () => ({ replaceChildren() { this.has = []; }, appendChild(o) { this.has.push(o); } });
const document = { getElementById: (id) => (el[id] = el[id] || made()), createElement: () => ({}) };
const currentUser = { id: 'me' }, _moveToVaultTargets = () => [{ id: 'f', name: 'f' }];
const openModal = (id) => shown.push(id);
const knownFor = async () => { await null; THEN(); return [A, B].map((v) => ({ ...v, is_owner: true })); };
let _moveToVault = null;
"""


def _in_page(then, functions, run):
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    script = (f"const THEN = () => {{ {then} }};" + WHERE + "".join(_function(js, name) for name in functions)
              + f"({run})().then(() => console.log(JSON.stringify({{ sent, told, shown, "
                "of: _moveToVault && [_moveToVault.from.id, (el['mtv-dest'].has || []).map((o) => o.value)] })));")
    done = subprocess.run([shutil.which("node"), "-"], input=script, capture_output=True, text=True, encoding="utf-8",
                          timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.parametrize("then", ["", "state.currentFolderId = 'other';", "state.currentFolderId = null;"],
                         ids=["it stays open", "another folder is opened", "the top is opened"])
def test_a_new_folder_goes_where_its_button_was_pressed(then):
    """Mutation: the folder that is open when the name was typed: caught."""
    got = _in_page(then, ("isOpenVault", "mayChangeVault", "createFolder"), "createFolder")
    assert got["sent"] == [["/vaults/a/folders", {"parent_folder_id": "plans", "name": "New"}]], got


def test_the_dialog_that_moves_files_does_not_open_over_another_vault():
    """It opens at the press, for that vault; the vaults to choose from, come late, open nothing and are A's choices.
    Mutation: opened when they have come: caught."""
    got = _in_page("shown.push('B is open'); state.currentVault = B;", ("openMoveToVaultModal", "showMoveToVaults"),
                   "openMoveToVaultModal")
    assert got["shown"] == ["move-to-vault-modal", "B is open"] and got["of"] == ["a", ["b"]]


def test_what_is_kept_of_the_vault_on_screen_can_be_put_back():
    """A name that the state only answers (a getter) cannot be written back: putVaultBack would stop there, half done.
    Mutation: a getter of the state's among them: caught."""
    js = strip_comments((ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8"))
    kept = set(re.findall(r"'(\w+)'", re.search(r"const VAULT_ON_SCREEN = \[(.*?)\];", js, re.S)[1]))
    assert {"currentVault", "vaultKey"} <= kept and "get" not in kept
    assert not kept & set(re.findall(r"^    get (\w+)\(\)", js, re.M))
