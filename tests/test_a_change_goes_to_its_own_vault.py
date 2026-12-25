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
# The open vault, or the password held for it, read; not when it is only compared ("is it still the open one?").
OPEN = re.compile(r"state\.(?:currentVault(?:Id)?|vaultPassword)\b(?! = )")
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
    (True, "await ask(); send(`/vaults/${id}/x`, { method: 'PUT', password: state.vaultPassword });"),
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
    vaultPasswordOf(id) { return this.currentVault.id === id ? HELD[id] : null; },
    get vaultPassword() { return HELD[this.currentVault.id]; } };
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
    """The new key, and the removal of whoever set up the old one, are for the vault the reset was asked in, with that
    vault's password. Mutation: the password read when it is sent: caught."""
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
        ["DELETE", "/vaults/a/permissions/eve", {"X-Vault-Password": "of A"}]]
    assert got["checks"] == ["b"]


def test_what_is_kept_of_the_vault_on_screen_can_be_put_back():
    """A name that the state only answers (a getter) cannot be written back: putVaultBack would stop there, half done.
    Mutation: 'vaultPassword' kept in place of what holds it: caught."""
    js = strip_comments((ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8"))
    kept = set(re.findall(r"'(\w+)'", re.search(r"const VAULT_ON_SCREEN = \[(.*?)\];", js, re.S)[1]))
    answered = set(re.findall(r"^    get (\w+)\(\)", js, re.M))
    assert "vaultPassword" in answered and {"currentVault", "heldVaultPassword"} <= kept
    assert not kept & answered
