"""UI: an encrypted vault is only made with the key opened in this browser: where the account is said to have another
one, nothing is made and the page says so. The cases one by one: tests/test_zk_create_with_the_own_key.py."""
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import expect

from conftest import BASE_URL, unique
from test_ui_e2e import _login
from _ui_encryption_key import set_up_a_key
from test_ui_zk_key_proof import PASSPHRASE, zk  # noqa: F401 (zk is a fixture)

pytestmark = pytest.mark.ui


def _another_key():
    key = ec.generate_private_key(ec.SECP384R1()).public_key()
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


@pytest.mark.parametrize("locked", [False, True], ids=["open", "locked"])
def test_with_another_key_nothing_is_made(browser, zk, locked):  # noqa: F811
    """The first answer after the press names another key, every other one the right one. Mutation: not compared: the
    vault is made: caught."""
    owner, co = zk()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    label = unique("own")
    made = []
    try:
        _login(page, owner["_username"], owner["_password"])
        set_up_a_key(page, PASSPHRASE)
        if locked:
            page.evaluate("() => zkResetKeys()")
        page.click('.sidebar-item[data-section="vaults"]')
        page.click("#create-vault-btn")
        page.fill("#vault-name", label)
        page.select_option("#vault-type", "zero_knowledge")
        page.fill("#vault-label", label)
        posted, looks, false = [], [], _another_key()
        page.on("request", lambda r: posted.append(r.url) if r.method == "POST" and r.url.endswith("/vaults") else None)

        def look(route):
            looks.append(1)
            answer = route.fetch()
            route.fulfill(response=answer, json={**answer.json(), **({"public_key": false} if len(looks) == 1 else {})})
        page.route("**/ecc/keys/public", look)

        def press():
            page.click("#create-vault-form button[type=submit]")
        press()
        if locked:
            page.fill("#confirm-modal-input", PASSPHRASE)
            page.click("#confirm-modal-confirm-btn")
        expect(page.get_by_text("another encryption key than the one you opened. No vault was made.")).to_be_visible(
            timeout=20000)
        expect(page.locator("#create-vault-modal")).to_be_visible()
        assert posted == []
        # What was entered is still there, and with one's own key it is made, with no second question.
        press()
        expect(page.locator("#create-vault-modal")).to_be_hidden(timeout=20000)
        made = [v["id"] for v in co.get("/vaults").json() if v["name"] == label]
        assert len(made) == 1 and len(posted) == 1
    finally:
        ctx.close()
        for vid in made:
            co.delete_vault(vid)
