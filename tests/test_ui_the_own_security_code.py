"""UI: "Encryption key" in the account menu shows your own security code once your passphrase opened the key, and only
that key's; for another one it says what to do. The cases one by one: tests/test_the_own_security_code.py."""
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import expect

from _account_menu import open_account_menu
from _ui_encryption_key import STATUS, set_up_a_key
from conftest import BASE_URL
from test_ui_e2e import _login
from test_ui_zk_key_proof import PASSPHRASE, zk  # noqa: F401 (zk is a fixture)

pytestmark = pytest.mark.ui

SHOW, CLOSE = "#encryption-key-show-code-btn", "#encryption-key-modal .modal-header .close-modal-btn"


def test_the_own_code_and_another_ones(browser, zk):  # noqa: F811
    """Mutation: what the vault names shown without a comparison: caught."""
    person, _client = zk()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()

    def open_window():
        open_account_menu(page)
        page.click("#encryption-key-btn")

    def show(passphrase):
        page.click(SHOW)
        expect(page.locator("#confirm-modal")).to_contain_text("to see your security code")
        page.fill("#confirm-modal-input", passphrase)
        page.click("#confirm-modal-confirm-btn")
    try:
        _login(page, person["_username"], person["_password"])
        set_up_a_key(page, PASSPHRASE)
        own = page.evaluate("async () => zkKeyFingerprint((await apiRequest('/ecc/keys/public')).public_key)")
        page.evaluate("() => zkResetKeys()")
        open_window()
        status = page.locator(STATUS)
        expect(status).to_contain_text("set up and active", timeout=15000)
        expect(status).not_to_contain_text(own)
        show("not the passphrase")
        expect(page.get_by_text("Incorrect passphrase")).to_be_visible(timeout=20000)
        show(PASSPHRASE)
        expect(status).to_contain_text(f"Security code: {own}", timeout=20000)
        expect(page.locator(SHOW)).to_have_count(0)
        page.click(CLOSE)

        key = ec.generate_private_key(ec.SECP384R1()).public_key()
        false = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

        def another(route):
            answer = route.fetch()
            route.fulfill(response=answer, json={**answer.json(), "public_key": false})
        page.route("**/ecc/keys/public", another)
        warning = status.get_by_role("alert")
        open_window()                                   # with the key open
        expect(warning).to_contain_text("the key that this vault has for you is not yours", timeout=15000)
        expect(status).not_to_contain_text("Security code:")
        page.click(CLOSE)
        page.evaluate("() => zkResetKeys()")            # and with it locked
        open_window()
        show(PASSPHRASE)
        expect(warning).to_contain_text("Do not share anything and do not accept anything", timeout=20000)
        expect(status).not_to_contain_text("Security code:")
    finally:
        ctx.close()
