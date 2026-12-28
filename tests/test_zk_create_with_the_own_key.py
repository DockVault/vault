"""An encrypted vault is made with one's own key: the key the account is registered with has to be the public half of
the one opened in this browser. The page's own functions (static/js/app.js) with real keys, against a vault that names
the key a test gives it. In a browser: tests/test_ui_zk_create_with_the_own_key.py."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
NOT_THE_ONE = ("your account is registered with another encryption key than the one you opened. No vault was made. "
               "Sign out and in again, and if this comes back, ask your administrator.")


def _function(name):
    start = re.search(rf"\nasync function {re.escape(name)}\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


PAGE = r"""
const { webcrypto } = require('crypto');
if (!global.crypto) global.crypto = webcrypto;
const curve = { name: 'ECDH', namedCurve: 'P-384' };
const pair = () => crypto.subtle.generateKey(curve, true, ['deriveBits']);
const pemOf = async (one) => Buffer.from(await crypto.subtle.exportKey('spki', one.publicKey)).toString('base64');
const lib = {
    importPublicKeyPEM: (pem) => crypto.subtle.importKey('spki', Buffer.from(pem, 'base64'), curve, true, []) };
const eccLib = () => lib;
let open = null, mine, says = {}, opens = async () => { open = mine.privateKey; return open; };
const did = [];
const apiRequest = async (path) => { did.push(path); return says; };
const zkEnsureUnlocked = async () => { if (open) return open; did.push('asked'); return opens(); };
const make = () => zkEnsurePublicKeyForCreate().then((got) => got, (e) => e.message);
"""


def _run(steps):
    script = (PAGE + _function("zkIsPublicHalfOf") + _function("zkEnsurePublicKeyForCreate")
              + "(async () => { const out = {}; mine = await pair();\n"
              "const other = await pemOf(await pair()), own = await pemOf(mine);\n"
              "const named = (pem) => { says = { has_keypair: true, public_key: pem, user_id: 'u' }; };\n" + steps
              + "\nconsole.log(JSON.stringify({ ...out, did, own }));"
                "\n})().catch((e) => { console.error(e); process.exit(1); });")
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


MORE = r"""
const zkState = { privateKey: null, vaultIndexKeys: {} }, put = [], currentUser = { id: 'u' };
Object.assign(lib, { generateVaultDEK: async () => 'K', wrapLinkTokenV2: async (token) => 'copy of ' + token,
    wrapNameIndexKeyV2: async () => ({ wrappedKey: 'w', ephemeralPublicKey: 'e' }) });
const askKnown = async () => ({ known: says });
const zkProofIdentity = async () => ({ key: mine.privateKey, pem: says.public_key, userId: 'u' });
const zkCurrentKeyMaterial = async () => ({ expect: {}, material: {} });
const zkKeyProofRequest = async (vault) => { put.push(vault); };
"""


def test_the_key_for_a_vaults_names_is_only_stored_for_ones_own_key():
    """Mutation: not compared: caught."""
    got = _run(MORE + _function("zkMintOwnIndexKey") + """
    named(other); out.other = [await zkMintOwnIndexKey('v'), put.length];
    named(own); out.right = [await zkMintOwnIndexKey('v'), put.length];
    """)
    assert got["other"] == [None, 0] and got["right"] == ["K", 1]


ROTATION = r"""
Object.assign(lib, { generateKeypair: pair, exportPublicKeyPEM: async () => 'pem', keyLineageTag: async () => 'tag',
    sealKeyProofKey: async () => ({ publicKeyPem: 'p', sealedKey: 's', dekCheck: 'c', privateKey: null }) });
const zkGetVaultDek = async () => 'K';
const wrap = async () => ({ wrappedDEK: 'w', wrappedKey: 'w', ephemeralPublicKey: 'e' });
const zkWrapDekForRecipient = wrap, zkWrapTeamDek = wrap, zkWrapTeamPrivateKey = wrap;
Object.assign(zkState, { keyProofKeys: {} });
const turn = async (rotate, people) => {
    const before = put.length;
    const said = await rotate('v', 'gone', { members: [...people, 'gone'] }, 1, false).then(() => '', (e) => e.message);
    return [said.slice(0, 75), put.length - before];
};
"""


@pytest.mark.parametrize("rotate", ["zkRotateDirectForRevoke", "zkRotateTeamForRevoke"])
def test_a_new_key_of_a_vault_goes_to_oneself_only_under_ones_own_key(rotate):
    """When somebody is removed. For the others the vault says whose key it is. Mutation: not compared: caught."""
    got = _run(MORE + ROTATION + _function("zkOwnKeyIsTheOneOpened") + _function(rotate) + f"""
    named(other); out.other = await turn({rotate}, ['U']); out.others = await turn({rotate}, ['w']);
    named(own); out.right = await turn({rotate}, ['U', 'w']);
    """)
    assert got["other"] == ["Your account is registered with another encryption key than the one you ope", 0]
    assert got["others"] == ["", 1] and got["right"] == ["", 1]


def test_the_copy_of_a_link_is_only_kept_for_ones_own_key():
    """With the key open here, and locked again until the sign-out. Nobody is asked for a passphrase: before the first
    unlock it is kept as before. Mutations: not compared; compared only while the key is open; what was opened for
    another account taken for this one's: caught."""
    notes = (ROOT / "static" / "js" / "notes-encrypted.js").read_text(encoding="utf-8")
    got = _run(MORE + notes + _function("_saveLinkReCopy") + """
    const keep = async () => ({ ...await _saveLinkReCopy('public', { id: 'l', token: 't' }), sent: did.length });
    named(other); out.before = await keep();
    zkState.privateKey = mine.privateKey; await EncryptedNotes.holdKey(own, 'u');
    named(own); out.right = await keep(); named(other); out.open = await keep();
    zkState.privateKey = null; EncryptedNotes.forget();
    out.locked = await keep(); named(own); out.lockedRight = await keep();
    named(other); currentUser.id = 'w'; out.another = await keep(); currentUser.id = 'u';
    EncryptedNotes.signedOut(); out.signedOut = await keep();
    """)
    refused = {"saved": False, "reason": "another-key"}
    assert got["before"] == {"saved": True, "sent": 1} and got["right"] == {"saved": True, "sent": 2}
    assert got["open"] == got["locked"] == {**refused, "sent": 2} and got["lockedRight"] == {"saved": True, "sent": 3}
    assert got["another"] == {"saved": True, "sent": 4} and got["signedOut"] == {"saved": True, "sent": 5}
    assert "asked" not in got["did"]


def test_a_link_to_encrypted_content_takes_an_unlock_or_is_refused():
    """So before the first unlock no link leads to anything encrypted, and there is nothing to compare its copy with. An
    upload link's vault is a standard one: tests/test_upload_link_needs_a_standard_vault.py."""
    notes = (ROOT / "static" / "js" / "notes-encrypted-page.js").read_text(encoding="utf-8")
    seal = notes[notes.index("    async function sealLink("):]
    assert seal.splitlines()[1].strip() == "const mine = await key(FOR_LINK);"
    ask = notes[notes.index("    async function key(why) {"):]
    assert ask.splitlines()[1].strip() == "const mine = await zkEnsureUnlocked(why);"
    server = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    make = server[server.index("def create_public_link("):]
    make = make[:make.index("\n@app.")]
    refused = make.index("Zero-knowledge vaults can't be exposed with a public link.")
    assert 'getattr(vault, "type", "standard") == "zero_knowledge"' in make[:refused]
    assert refused < make.index("db.add(")


def test_with_ones_own_key_the_vault_is_made():
    """Open already, nothing is asked; locked, the passphrase is asked for first. Mutation: not asked, so that nothing
    is compared: caught."""
    got = _run("named(own); out.locked = await make(); out.again = await make();")
    assert got["locked"] == got["again"] == {"pem": got["own"], "userId": "u"}
    assert got["did"] == ["/ecc/keys/public", "asked", "/ecc/keys/public"]


def test_with_any_other_key_nothing_is_made_and_the_page_says_so():
    """Mutations: not compared; compared only where the key was open already: caught."""
    got = _run("named(other); out.locked = await make(); out.open = await make();")
    assert got["locked"] == got["open"] == NOT_THE_ONE


def test_what_cannot_be_compared_is_not_taken_for_the_same():
    """Mutation: what is no key at all passes: caught."""
    got = _run("named('no key at all'); out.none = await make();")
    assert got["none"] == NOT_THE_ONE


def test_a_passphrase_that_was_not_given_makes_nothing():
    got = _run("named(own); opens = async () => { throw new Error('Unlock cancelled.'); }; out.said = await make();")
    assert got["said"] == "Unlock cancelled."


def test_whoever_has_no_key_yet_is_asked_for_no_passphrase():
    got = _run("says = { has_keypair: false }; out.said = await make();")
    assert got["said"].startswith("Set up your encryption key before") and got["did"] == ["/ecc/keys/public"]


def test_the_form_shows_what_was_said():
    """Mutation: one sentence for every reason: caught."""
    form = APP[APP.index("document.getElementById('create-vault-form').addEventListener('submit'"):]
    form = form[form.index("err.code === 'zk_no_encryption_key'"):form.index("await zkKeyProofRequest(")]
    assert ": failedTo('create vault', err));" in form
