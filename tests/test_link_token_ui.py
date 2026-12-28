"""Source-pinned wiring of the owner-encrypted re-copy into the SPA.

The behaviour (wrap at creation with the public key only, "Show link again" client-decrypt, the
no-keypair and post-rotation messages) is a UI/live-lane test; here we pin the wiring in app.js:
creation shows the token first then best-effort saves the blob using the PUBLIC key (no unlock), the
Shared cards offer "Show link again" only when a re-copy exists, and the confirmed UX strings are used.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from test_later_format_versions_page import _fn, _seam

pytestmark = pytest.mark.unit

APPJS = Path(__file__).resolve().parents[1] / "static" / "js" / "app.js"


def _js():
    return APPJS.read_text(encoding="utf-8")


def test_creation_wraps_with_the_public_key_only_no_unlock_prompt():
    js = _js()
    save = js[js.index("async function _saveLinkReCopy("):js.index("async function _keepLinkReCopy(")]
    assert "/ecc/keys/public" in save and "/ecc/keys/private" not in save   # public key only -> no unlock
    assert "wrapLinkTokenV2(link.token" in save
    assert "linkId: link.id" in save and "ownerId" in save                  # AAD bound to (link, owner)
    assert "/token-copy" in save and "method: 'PUT'" in save


def test_show_again_unlocks_and_decrypts_client_side_with_an_honest_rotation_message():
    js = _js()
    show = js[js.index("async function _showLinkAgain("):js.index("function copyNoteLinkUrl(")]
    assert "zkEnsureUnlocked()" in show and "unwrapLinkTokenV2(" in show     # client-side decrypt
    assert "does not open with your encryption key. Create a new link." in show   # said of no other failure (below)


def test_a_link_that_cannot_be_shown_again_says_why():
    """"Create a new link" is the answer to a copy that does not open with the key, and to nothing else: a passphrase
    dialog that was closed, a newer copy and a browser that cannot encrypt leave the saved copy as good as it was."""
    node = shutil.which("node")
    assert node, "Node is required"
    js = _js()
    script = "\n".join([_seam(js), _fn(js, "function isCodedCryptoError("), _fn(js, "async function askKnown("),
                        _fn(js, "async function _showLinkAgain("), """
const said = [], _timesCopied = 0;
const showError = text => said.push(text), showSuccess = () => said.push('copied');
const currentUser = { id: 'u' }, window = { location: { origin: 'https://vault' } }, navigator = {};
const apiRequest = async () => ({ token_enc: 'copy' });
let unlock, open;
const zkEnsureUnlocked = async () => unlock(), eccLib = () => ({ unwrapLinkTokenV2: async () => open() });
const coded = code => () => { throw Object.assign(new Error('raw text'), { isCryptoError: true, code }); };
(async () => {
    const out = {};
    const run = async (name, first, second) => {
        said.length = 0;
        unlock = first;
        open = second;
        await _showLinkAgain('note', 'n', '/l/');
        out[name] = said.join('|');
    };
    await run('closed', () => { throw new Error('Unlock cancelled.'); }, () => 'token');
    for (const code of ['WRAP_FAILED', 'WRAP_INVALID', 'WRAP_UNSUPPORTED', 'CRYPTO_UNAVAILABLE', 'CRYPTO_NOT_LOADED',
        'CRYPTO_OPERATION_FAILED']) await run(code, () => 'key', coded(code));
    await run('uncoded', () => 'key', () => { throw new Error('raw text'); });
    console.log(JSON.stringify(out));
})();
"""])
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert out.pop("closed") == "Unlock cancelled."
    new_link = "The saved copy of this link does not open with your encryption key. Create a new link."
    assert {out.pop("WRAP_FAILED"), out.pop("WRAP_INVALID")} == {new_link}
    assert out["WRAP_UNSUPPORTED"].startswith("This link was saved by a newer version of DockVault than this page.")
    assert out["CRYPTO_UNAVAILABLE"].startswith("This does not work in this browser.")
    assert out["CRYPTO_NOT_LOADED"].endswith("If that does not help, reload the page.")
    assert out["CRYPTO_OPERATION_FAILED"] == out["uncoded"] == (
        "That did not work. Try again. If it does not help, reload the page.")


def test_the_no_keypair_and_not_saved_notes_use_the_confirmed_strings():
    js = _js()
    assert "Set up your encryption key to be able to see links again." in js  # no-keypair UX
    # Not saved: said while the link is still on the screen, with a way to save it once more.
    assert "Copy it now, it could not be saved to be shown again." in js and "'Save it once more'" in js


def test_creation_shows_the_token_before_it_tries_to_save_the_recopy():
    js = _js()
    assert "_npEl('note-public-link-value').value = url;" in _fn(js, "function _showNoteLinkMade(")
    for value_set, kind in (("_showNoteLinkMade(url, !!made);", "note"),
                            ("_pflEl('pfl-link-value').value = url;", "public")):
        assert value_set in js
        after = js[js.index(value_set):]
        save_call = "'%s', link" % kind
        assert "_keepLinkReCopy(" in after[:400] and save_call in after[:400], \
            "the re-copy save must come AFTER the token is shown"


def test_both_owner_cards_offer_show_again_only_when_a_recopy_exists():
    js = _js()
    # The button shows only for an ACTIVE link that has a re-copy (no dead button on revoked/expired).
    assert js.count("if (l.status === 'active' && l.has_token_copy) {") == 2   # note card + file card
    assert "addEventListener('click', () => _showNoteLinkAgain(l))" in js
    assert "_showLinkAgain('note', l.id, '/l/', " in js
    assert "_showLinkAgain('public', l.id, '/p/')" in js
    # the broken plaintext "Copy link" (token is no longer listed) is gone from the note card
    assert "copyNoteLinkUrl(l))" not in js
