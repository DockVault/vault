"""In a real browser: a member has a zero-knowledge vault open, with the vault's name-index key, and is removed. What
they do next there ends in a sentence and stores nothing, and no script of the page fails. Added again and handed the
key again, their page uses it."""
import re

import pytest
from playwright.sync_api import expect

from _ui_encryption_key import set_up_a_key
from conftest import BASE_URL
from test_ui_e2e import _create_zk_vault_via_ui, _login
from test_ui_zk_member_checks import MEMBER_PASS, OWNER_PASS, SHARE, _psql, zk  # noqa: F401  (a fixture)
from test_ui_zk_rekey_notice import _open_vault

pytestmark = pytest.mark.ui

HAND_OUT = """async ([vaultId, userId]) => {
    const lib = eccLib(), key = await zkGetVaultIndexKey(vaultId);
    const theirs = await apiRequest(`/ecc/users/${userId}/public-key`, { silent: true });
    const w = await lib.wrapNameIndexKeyV2(key, await lib.importPublicKeyPEM(theirs.public_key),
                                           { vaultId, recipientUserId: userId });
    const current = await zkCurrentKeyMaterial(vaultId);
    await zkKeyProofRequest(vaultId, 'index_key', {
        method: 'PUT', path: `/ecc/vaults/${vaultId}/index-key`,
        body: { wraps: [{ user_id: userId, encrypted_index_key: w.wrappedKey,
                          ephemeral_public_key: w.ephemeralPublicKey }] },
        expect: current.expect, current: current.material });
    return true;
}"""
HAS_IT = "async (v) => { try { return !!(await zkGetVaultIndexKey(v)); } catch (_) { return false; } }"
SAYS = re.compile("You no longer have access|You do not have a key for this")


@pytest.mark.parametrize("act", ["upload", "new folder"])
@pytest.mark.parametrize("when", ["the key at hand", "the key not asked for yet", "as the page asks for the key"])
def test_a_member_removed_while_the_vault_is_open_reads_a_sentence(browser, zk, when, act):  # noqa: F811
    owner, co = zk()
    member, cm = zk()
    ctx_o, ctx_m = browser.new_context(base_url=BASE_URL), browser.new_context(base_url=BASE_URL)
    page_o, page = ctx_o.new_page(), ctx_m.new_page()
    vid, faults, asked = None, [], []
    # WebKit's own notice about a resize it reports a frame later, which is no script that failed.
    page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else faults.append(str(e)))

    def add():
        assert page_o.evaluate(SHARE, [vid, member["id"]]) is True
        co.post(f"/vaults/{vid}/permissions", json={"user_id": member["id"], "level": "write"}).raise_for_status()
        assert page_o.evaluate(HAND_OUT, [vid, member["id"]]) is True

    def remove():
        co.delete(f"/vaults/{vid}/permissions/{member['id']}").raise_for_status()

    def as_it_asks(route):
        if not asked:
            remove()
        asked.append(route.request.url)
        route.continue_()
    try:
        _login(page_o, owner["_username"], owner["_password"])
        vid = _create_zk_vault_via_ui(page_o, co, OWNER_PASS)
        _login(page, member["_username"], member["_password"])
        set_up_a_key(page, MEMBER_PASS)
        add()
        _open_vault(page, vid)
        page.evaluate("async (v) => { await zkGetVaultDek(v); }", vid)
        if when == "the key at hand":
            assert page.evaluate(HAS_IT, vid) is True
        if when == "as the page asks for the key":
            page.route("**/index-key", as_it_asks)
        else:
            remove()
        if act == "upload":
            page.set_input_files("#file-upload-input", files=[{
                "name": "late.txt", "mimeType": "text/plain", "buffer": b"never stored"}])
        else:
            page.evaluate("() => { createFolder(); }")
            page.fill("#confirm-modal-input", "late")
            page.click("#confirm-modal-confirm-btn")
        expect(page.get_by_text(SAYS).first).to_be_visible(timeout=20000)
        assert bool(asked) == (when == "as the page asks for the key")
        assert _psql(f"SELECT count(*) FROM files WHERE vault_id = '{vid}'") == "0"
        assert _psql(f"SELECT count(*) FROM folders WHERE vault_id = '{vid}'") == "0"
        assert faults == []

        assert cm.get(f"/ecc/vaults/{vid}/index-key").status_code == 403
        add()
        assert cm.get(f"/ecc/vaults/{vid}/index-key").json()["index_key"]
    finally:
        ctx_o.close()
        ctx_m.close()
        if vid:
            co.delete_vault(vid)
