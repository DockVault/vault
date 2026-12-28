"""Your own security code, under "Encryption key" in the account menu, is the one you read out to somebody who is about
to share with you. It is shown only when the key it is made of is the one opened in this browser: the page's own
functions (static/js/app.js) with real keys, against a vault that names the key a test gives it. In a browser:
tests/test_ui_the_own_security_code.py."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
ACTIVE = "Your encryption key is set up and active."
NOT_YOURS = ("Your security code is not shown: the key that this vault has for you is not yours. Do not share anything "
             "and do not accept anything shared with you. Tell an administrator.")


def _function(name):
    start = re.search(rf"\n(?:async )?function {re.escape(name)}\(", APP).start() + 1
    return APP[start:APP.index("\n}\n", start) + 3]


PAGE = r"""
const { webcrypto } = require('crypto');
if (!global.crypto) global.crypto = webcrypto;
const { document } = require('./tests/js/mini_dom.js').install(global);
const modal = document.createElement('div'); modal.id = 'encryption-key-modal';
const status = document.createElement('div'); status.id = 'encryption-key-status';
const foot = document.createElement('div'); foot.className = 'modal-footer';
const change = document.createElement('button'); change.id = 'encryption-key-change-passphrase-btn';
const recovery = document.createElement('div'); recovery.id = 'encryption-key-recovery';
modal.append(status, change, recovery, foot); document.body.appendChild(modal);
const curve = { name: 'ECDH', namedCurve: 'P-384' };
const pair = () => crypto.subtle.generateKey(curve, true, ['deriveBits']);
const pemOf = async (one) => Buffer.from(await crypto.subtle.exportKey('spki', one.publicKey)).toString('base64');
const eccLib = () => ({
    importPublicKeyPEM: (pem) => crypto.subtle.importKey('spki', Buffer.from(pem, 'base64'), curve, true, []),
    exportPublicKeyPEM: async (publicKey) => pemOf({ publicKey }) });
let _encryptionKeyDraws = 0, _zkSignOuts = 0, says, unlocks = async () => { zkState.privateKey = mine.privateKey; };
const zkState = { privateKey: null }, told = [], asked = [], window = global;
const zkBeside = () => ({ making: () => null, status: async () => {} });
const Dialogs = { holdTop() {} }, showError = (m) => told.push(m);
const apiRequest = async () => says();
const zkEnsureUnlocked = async (why) => { asked.push(why); return unlocks(); };
let mine;
const shows = () => status.children.map((c) => c.textContent).filter(Boolean);
const button = () => status.querySelector('button');
"""


def _run(steps):
    names = ("zkPublicKeyText", "zkKeyFingerprint", "zkIsPublicHalfOf", "refreshEncryptionKeyStatus",
             "showOwnSecurityCode")
    script = (PAGE + "".join(_function(name) for name in names)
              + "(async () => { const out = {}; mine = await pair();\n"
              "const own = await pemOf(mine), other = await pemOf(await pair());\n"
              "const named = (pem) => { says = () => ({ has_keypair: true, public_key: pem }); };\n"
              "out.code = 'Security code: ' + await zkKeyFingerprint(own);\n" + steps
              + "\nconsole.log(JSON.stringify({ ...out, told, asked }));"
                "\n})().catch((e) => { console.error(e); process.exit(1); });")
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_with_the_key_open_the_code_is_there():
    got = _run("named(own); zkState.privateKey = mine.privateKey; await refreshEncryptionKeyStatus();"
               " out.shows = shows(); out.button = !!button();")
    assert got["shows"] == [ACTIVE, got["code"]] and not got["button"] and got["asked"] == []


def test_with_the_key_locked_a_button_asks_for_the_passphrase_and_shows_it_then():
    """Mutation: the code of what the vault says shown with the key locked: caught."""
    got = _run("named(own); await refreshEncryptionKeyStatus(); out.locked = shows(); button().click();"
               " while (button() || shows().length < 2) await new Promise((go) => setTimeout(go, 5));"
               " out.then = shows();")
    assert got["locked"] == [ACTIVE, "Security code: Show"] and got["then"] == [ACTIVE, got["code"]]
    assert got["asked"] == ["Enter your encryption passphrase to see your security code."] and got["told"] == []


@pytest.mark.parametrize("named", ["other", "'no key at all'"])
def test_the_code_of_another_key_is_never_shown(named):
    """Open: at once. Locked: after the passphrase. Mutations: not compared; compared only at the unlock; the warning
    beside a code; the recovery file still offered; not said to a screen reader at once:
    caught."""
    got = _run(f"""
    named({named}); zkState.privateKey = mine.privateKey; await refreshEncryptionKeyStatus();
    out.open = [shows(), change.style.display, recovery.style.display,
        status.children[0].getAttribute('role')];
    zkState.privateKey = null; await refreshEncryptionKeyStatus(); out.locked = shows();
    await showOwnSecurityCode(button()); out.after = shows();
    """)
    assert got["open"] == [[NOT_YOURS], "none", "none", "alert"] and got["after"] == [NOT_YOURS]
    assert got["locked"] == [ACTIVE, "Security code: Show"]


@pytest.mark.parametrize("then", ["null", "() => ({ has_keypair: false })", "() => { throw new Error('busy'); }"])
def test_an_unlock_that_finds_another_key_says_the_same(then):
    """Also when the vault then names the right one, says that there is none, or does not answer. Mutations: only the
    unlock's own sentence; the vault asked first: caught."""
    got = _run(f"""
    const then = {then};
    named(own); await refreshEncryptionKeyStatus();
    unlocks = async () => {{ says = then || says; throw Object.assign(new Error('x'), {{ notItsKey: true }}); }};
    await showOwnSecurityCode(button()); out.shows = shows();
    """)
    assert got["shows"] == [NOT_YOURS] and got["told"] == []


def test_a_wrong_passphrase_is_said_and_one_not_given_is_not():
    got = _run("""
    named(own); await refreshEncryptionKeyStatus();
    unlocks = async () => { throw new Error('Incorrect passphrase.'); };
    await showOwnSecurityCode(button()); out.wrong = shows();
    unlocks = async () => { throw new Error('Unlock cancelled.'); }; await showOwnSecurityCode(button());
    """)
    assert got["wrong"] == [ACTIVE, "Security code: Show"] and got["told"] == ["Incorrect passphrase."]


def test_after_a_sign_out_nothing_is_drawn_any_more():
    """The next person at this browser sees nothing of it. Mutation: only a later look ends an earlier one: caught."""
    got = _run("""
    named(own); zkState.privateKey = mine.privateKey; const first = refreshEncryptionKeyStatus(); _zkSignOuts += 1;
    await first; out.shows = shows();
    """)
    assert got["shows"] == ["Checking your encryption key…"]


def test_without_a_key_all_is_as_it_was():
    got = _run("says = () => ({ has_keypair: false }); await refreshEncryptionKeyStatus(); out.shows = shows();"
               " out.button = !!button();")
    assert len(got["shows"]) == 1 and got["shows"][0].startswith("You don't have an encryption key yet.")
    assert not got["button"]


def test_all_of_the_key_is_compared():
    """What the two halves give is the same or it is not, to the last byte. Mutation: only the first one: caught."""
    got = _run("""
    const real = crypto.subtle.deriveBits; let n = 0;
    crypto.subtle.deriveBits = async () => Uint8Array.of(1, 2, ++n).buffer;
    out.nearly = await zkIsPublicHalfOf(mine.privateKey, own); crypto.subtle.deriveBits = real;
    out.really = await zkIsPublicHalfOf(mine.privateKey, own);
    """)
    assert (got["nearly"], got["really"]) == (False, True)


def test_the_code_does_not_hang_on_how_the_vault_spells_the_key():
    """Somebody else who looks the same key up sees the same code. Mutation: made of the text as it comes: caught."""
    got = _run("named(own.slice(0, 40) + '\\n ' + own.slice(40) + '\\n'); zkState.privateKey = mine.privateKey;"
               " await refreshEncryptionKeyStatus(); out.shows = shows();")
    assert got["shows"] == [ACTIVE, got["code"]]


def test_the_passphrase_is_asked_for_with_the_reason_given():
    """Mutation: always "to unlock zero-knowledge vaults": caught."""
    unlock = _function("_zkUnlockOnce")
    assert "why || 'Enter your encryption passphrase to unlock zero-knowledge vaults.'," in unlock
    assert unlock.count("Enter your encryption passphrase") == 1


def test_the_unlock_says_when_it_is_another_key():
    """Both ways it finds out: the newer form of the stored key, and the comparison after it. Mutation: either left
    unsaid: caught."""
    unlock = _function("_zkUnlockOnce")
    assert "{ notItsKey: !!e && e.code === 'KEY_MISMATCH' }" in unlock and "{ notItsKey: true }" in unlock


def test_it_is_shown_in_one_place():
    """A new place that shows somebody their own code compares it first, and is added here."""
    pages = {p.name: p.read_text(encoding="utf-8") for p in sorted((ROOT / "static" / "js").glob("*.js"))}
    uses = {name: text.count("zkKeyFingerprint(") for name, text in pages.items() if "zkKeyFingerprint(" in text}
    # Itself; the window; somebody else's in the share dialog, and where an encrypted note is sent to them.
    assert uses == {"app.js": 3, "notes-sent.js": 1}, uses
