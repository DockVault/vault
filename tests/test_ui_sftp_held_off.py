"""Your account shows what an administrator turned off of the person's SFTP access: off, not to be ticked, and why
(app/core/sftp_switches.py)."""
import pytest
from playwright.sync_api import Page, expect

from test_ui_person_details import _login

pytestmark = pytest.mark.ui

ACCESS, PASSWORD, SAID = "#us-sftp-enabled", "#us-sftp-pw-auth", "#us-sftp-held"


def test_the_box_of_a_switch_an_administrator_turned_off_says_so(page: Page, admin):
    user = admin.create_user(role="user")
    try:
        assert admin.patch(f"/users/{user['id']}", json={"sftp_password_auth": False}).status_code == 200
        _login(page, user["_username"], user["_password"])
        page.evaluate("() => openUserSettingsModal('sftp')")
        expect(page.locator(PASSWORD)).to_be_disabled(timeout=10000)
        expect(page.locator(PASSWORD)).not_to_be_checked()
        expect(page.locator(SAID)).to_have_text(
            "An administrator turned off SFTP password sign-in for your account. Ask them to turn it on.")
        expect(page.locator(ACCESS)).to_be_enabled()
        # The other switch is still the person's, and its save leaves this one as it is.
        page.locator(ACCESS).uncheck()
        page.locator("#us-sftp-save").click()
        expect(page.locator(".toast", has_text="SFTP options saved").first).to_be_visible(timeout=10000)
        now = admin.get(f"/users/{user['id']}").json()
        assert (now["sftp_enabled"], now["sftp_off_by_admin"], now["sftp_password_auth"],
                now["sftp_password_off_by_admin"]) == (False, False, False, True)
        # Turned on by the administrator, both are the person's again.
        assert admin.patch(f"/users/{user['id']}", json={"sftp_password_auth": True}).status_code == 200
        page.reload()
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.evaluate("() => openUserSettingsModal('sftp')")
        expect(page.locator(PASSWORD)).to_be_checked(timeout=10000)
        expect(page.locator(PASSWORD)).to_be_enabled()
        expect(page.locator(SAID)).to_be_hidden()
        expect(page.locator(ACCESS)).to_be_enabled()
    finally:
        admin.delete_user(user["id"])
