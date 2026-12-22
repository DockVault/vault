"""Your account shows what an administrator turned off of the person's SFTP access: off, not to be ticked, and why
(app/core/sftp_switches.py)."""
import pytest
from playwright.sync_api import Page, expect

from _users_ui import search_users
from test_ui_people_chips import _skin_and_theme
from test_ui_person_details import _login, _shot

pytestmark = pytest.mark.ui

ACCESS, PASSWORD, SAID = "#us-sftp-enabled", "#us-sftp-pw-auth", "#us-sftp-held"
INTERFACES = pytest.mark.parametrize("skin,theme,width", [("v2", "light", 1280), ("v2", "dark", 375),
                                                          ("v1", "light", 375), ("v1", "dark", 1280)])


def _fits(page: Page, box: str):
    """Nothing in ``box`` is cut off at the side."""
    wider = page.locator(box).evaluate("(n) => n.scrollWidth - n.clientWidth")
    assert wider <= 1, (box, wider)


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


@INTERFACES
def test_an_administrator_reads_what_to_do_with_nobody_left_to_ask(page: Page, admin, skin, theme, width):
    """The box takes no click, so the server's sentence never came: the line under it says it."""
    user = admin.create_user(role="admin")
    try:
        page.set_viewport_size({"width": width, "height": 860})
        _skin_and_theme(page, skin, theme)
        both = {"sftp_enabled": False, "sftp_password_auth": False}
        assert admin.patch(f"/users/{user['id']}", json=both).status_code == 200
        _login(page, user["_username"], user["_password"])
        page.evaluate("() => openUserSettingsModal('sftp')")
        expect(page.locator(SAID)).to_have_text(
            "An administrator turned off SFTP access and SFTP password sign-in for your account. Ask them to turn them "
            "on. If you are the only administrator, the person who runs the server can turn them on (python "
            "dockvault.py accounts), or you can as another account that you make an administrator.", timeout=10000)
        for box in (ACCESS, PASSWORD):
            expect(page.locator(box)).to_be_disabled()
        page.locator(SAID).scroll_into_view_if_needed()
        _fits(page, "#user-settings-modal .modal-content")
        _shot(page, f"sftp-held-{skin}-{theme}-{width}")
    finally:
        admin.delete_user(user["id"])


@INTERFACES
def test_the_users_page_says_what_the_password_box_leaves_on(page: Page, admin, admin_creds, skin, theme, width):
    """A temporary credential signs in with a password of its own: the box under the person does not turn it off, and
    says so before anybody relies on it."""
    user = admin.create_user(role="user")
    try:
        page.set_viewport_size({"width": width, "height": 860})
        _skin_and_theme(page, skin, theme)
        _login(page, admin_creds["username"], admin_creds["password"])
        page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"users\"]').click()")
        search_users(page, user["_username"])
        page.locator(f'#users-list .exp-row[data-id="{user["id"]}"] .exp-toggle').click()
        said = page.get_by_text("A temporary credential has a password of its own, which this box does not turn off.")
        expect(said).to_be_visible(timeout=10000)
        said.scroll_into_view_if_needed()
        shown = said.bounding_box()
        assert shown["x"] >= 0 and shown["x"] + shown["width"] <= width, shown
        _shot(page, f"sftp-users-{skin}-{theme}-{width}")
    finally:
        admin.delete_user(user["id"])
