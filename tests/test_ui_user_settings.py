"""Your account: the profile it shows, a new password, and what a temporary credential sees of it. Its tabs are in
test_ui_account_tabs.py."""
import pytest
from playwright.sync_api import Page, expect

from _account_window import change_password_form, open_account

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def test_account_modal_opens_and_shows_profile(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    open_account(page)
    expect(page.locator("#us-username")).to_have_text(admin_creds["username"])
    expect(page.locator("#us-tabs")).to_be_visible()
    change_password_form(page)                                  # what a real user may change
    expect(page.locator("#us-temp-note")).to_be_hidden()


def test_account_password_change_via_modal(page: Page, admin):
    u = admin.create_user(role="user")
    try:
        _login(page, u["_username"], u["_password"])
        open_account(page)
        change_password_form(page)
        page.fill("#us-cur-pw", u["_password"])
        page.fill("#us-new-pw", "NewModalPass1!")
        page.fill("#us-new-pw2", "NewModalPass1!")
        page.click("#us-password-form button[type=submit]")
        # It ends every sign-in, this one too, as the line beside Change says.
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
        expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=10000)
        # the new password now works
        fresh = admin.clone_anonymous()
        assert fresh.post("/auth/login", json={"username": u["_username"], "password": "NewModalPass1!"}).status_code == 200
    finally:
        admin.delete_user(u["id"])


@pytest.mark.parametrize("scoped", [True, False])
def test_account_modal_hides_credentials_for_temp_credential(page: Page, admin, scoped):
    scope = {"v": 1, "pages": ["dashboard", "vaults"], "caps": [],
             "vault_caps_default": ["vault.see_info"], "temp": {}}
    body = admin.post("/auth/temp-credentials", json={
        "validity_minutes": 60, "scope": scope if scoped else None, "vault_access_mode": "all",
        "selected_vaults": []}).json()
    _login(page, body["temp_username"], body["credential"])
    page.wait_for_function("() => sessionAccess && sessionAccess.is_temp_session")
    open_account(page)
    expect(page.locator("#us-temp-note")).to_be_visible()
    expect(page.locator("#us-password-form")).to_be_hidden()
    # Its own lines and this browser's preferences on one page: no tabs, and nothing to save.
    expect(page.locator("#us-tabs")).to_be_hidden()
    expect(page.locator("#us-username")).to_be_visible()
    expect(page.locator("#us-theme")).to_be_visible()
    for gone in ("#us-page-sign-in", "#us-page-sftp", "#us-full-name", "#us-email-change", "#us-details-save",
                 "#us-sftp-save"):
        expect(page.locator(gone)).to_be_hidden()
    assert page.locator("#us-page-profile").get_attribute("role") is None
