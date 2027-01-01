"""The question to a new administrator whose email address the vault still waits to be shown (static/js/address-
question.js): once after a sign-in, then under Your account, in the way of nothing else. And what the Users page says
of it to the others.

Who is asked, and what it does to the links, is held by test_an_administrators_address_waits.py and, with a mailbox,
by test_an_administrators_address_waits_live.py. The sending and the taking of the code are stood in for here."""
import pytest
import requests
from playwright.sync_api import Page, expect

from _account_change_helpers import mail_sink, psql, second_admin, signed_in
from _account_window import open_account, show_tab
from _users_ui import search_users
from conftest import BASE_URL, personal

pytestmark = pytest.mark.ui
PASSWORD, BANNER = "Chosen-With-A-Link-8x!", '.notice-banner[data-notice="address-question"]'


@pytest.fixture(autouse=True)
def _no_route_outlives_its_test(page: Page):
    yield
    page.unroute_all(behavior="ignoreErrors")


@pytest.fixture
def bob(admin):
    """Made an administrator after his account had changed its address, with a password chosen through the link that
    was handed over."""
    account, held = admin.create_user(role="user"), admin.get("/settings").json()
    before = held["email_change_requires_verification"]
    admin.put("/settings", json={"password_reset_enabled": True})
    try:
        account["email"] = f"moved-{account['_username']}@example.com"
        if personal():                                  # it always asks for a code from the new mailbox
            psql(f"UPDATE users SET email = '{account['email']}', email_given_for = NULL, email_confirmed_at = NULL, "
                 f"email_confirmed_for = NULL, email_by_account_at = now() WHERE id = '{account['id']}'")
        else:
            admin.put("/settings", json={"email_change_requires_verification": False})
            try:
                r = signed_in(account).patch("/users/me", json={"email": account["email"],
                                                                "current_password": account["_password"]})
            finally:
                admin.put("/settings", json={"email_change_requires_verification": before})
            assert r.status_code == 200, r.text
        r = admin.patch(f"/users/{account['id']}", json={"role": "admin"})
        assert r.status_code == 200, r.text
        token = r.json()["promotion_password_reset"]["reset_link"].split("?reset=")[1]
        r = requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": PASSWORD}, timeout=20)
        assert r.status_code == 200, r.text
        account["_password"] = PASSWORD
        yield account
    finally:
        admin.put("/settings", json={"password_reset_enabled": held["password_reset_enabled"]})
        admin.delete_user(account["id"])


def _login(page: Page, account):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", account["_username"])
    page.fill("#password", account["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _again(page: Page):
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(1500)


def test_asked_once_and_confirmed_with_a_code(page: Page, admin, bob):
    codes = []
    page.route("**/users/me/email/confirmation/request", lambda route: route.fulfill(
        status=202, json={"sent": True, "expires_in_minutes": 5}))

    def confirm(route):
        codes.append(route.request.post_data_json)
        psql(f"UPDATE users SET email_waits_from = NULL WHERE id = '{bob['id']}'")
        route.fulfill(status=200, json={"email": bob["email"], "email_confirmed": True})
    page.route("**/users/me/email/confirmation", confirm)
    with mail_sink(admin):
        _login(page, bob)
        banner = page.locator(BANNER)
        expect(banner).to_be_visible(timeout=10000)
        expect(banner).to_contain_text(f"Is {bob['email']} your email address? You changed it yourself on ")
        expect(banner).to_contain_text("Until you confirm it, the vault sends no link for a new password there.")
        banner.get_by_role("link", name="Yes, confirm it").click()
        expect(page.locator("#us-page-profile")).to_be_visible(timeout=10000)
        expect(banner).to_have_count(0)
        place = page.locator("#us-email-waits")
        expect(place).to_contain_text("Not confirmed yet. You changed it yourself on ")
        expect(place.locator("#us-email-waits-row")).to_be_hidden()
        place.get_by_role("button", name="Send me a code").click()
        place.locator("#us-email-waits-code").fill("ab12cd34ef56")
        page.keyboard.press("Enter")
        expect(place).to_be_hidden(timeout=10000)
        assert codes == [{"code": "ab12cd34ef56"}]
        _again(page)
        expect(page.locator(BANNER)).to_have_count(0)
        open_account(page, "profile")
        expect(page.locator("#us-email-display")).to_have_text(bob["email"])
        expect(page.locator("#us-email-waits")).to_be_hidden()


def test_not_now_ends_the_asking_and_your_account_keeps_it(page: Page, admin, bob):
    with mail_sink(admin):
        _login(page, bob)
        banner = page.locator(BANNER)
        expect(banner).to_be_visible(timeout=10000)
        page.evaluate("document.querySelector('.sidebar-item[data-section=\"vaults\"]').click()")
        expect(page.locator("#vaults-section")).to_be_visible(timeout=10000)     # in the way of nothing
        banner.get_by_role("button", name="Not now").click()
        expect(banner).to_have_count(0, timeout=10000)
        _again(page)
        expect(page.locator(BANNER)).to_have_count(0)
        open_account(page, "profile")
        place = page.locator("#us-email-waits")
        send = place.get_by_role("button", name="Send me a code")
        expect(send).to_be_visible(timeout=10000)
        for width in (1440, 390):                       # the line of the next row ran along the button's lower edge
            page.set_viewport_size({"width": width, "height": 844})
            button, role = send.bounding_box(), page.locator(".us-row", has=page.locator("#us-role")).bounding_box()
            assert 12 <= role["y"] - button["y"] - button["height"] <= 24, width
        show_tab(page, "sign-in")
        show_tab(page, "profile")
        expect(place.get_by_role("button", name="Send me a code")).to_have_count(1)


def test_without_email_nobody_is_asked_and_your_account_says_who_can(page: Page, admin, bob):
    if admin.get("/settings").json().get("smtp_configured"):
        pytest.skip("this stack sends email")
    _login(page, bob)
    page.wait_for_timeout(1500)
    expect(page.locator(BANNER)).to_have_count(0)
    open_account(page, "profile")
    place = page.locator("#us-email-waits")
    expect(place).to_contain_text("This vault sends no email, so it cannot send you a code. Another administrator can")
    expect(place.get_by_role("button")).to_have_count(0)


def test_somebody_who_is_no_administrator_is_not_asked(page: Page, admin, temp_user):
    psql("UPDATE users SET email_by_account_at = now() - interval '40 days', "
         f"email_waits_from = now() - interval '1 day' WHERE id = '{temp_user['id']}'")
    with mail_sink(admin):
        _login(page, temp_user)
        page.wait_for_timeout(1500)
        expect(page.locator(BANNER)).to_have_count(0)
        open_account(page, "profile")
        expect(page.locator("#us-email-waits")).to_be_hidden()


def test_the_users_page_says_so_and_asks_first(page: Page, admin, bob):
    with second_admin(admin) as (other, _client):
        _login(page, other)
        page.evaluate("document.querySelector('.sidebar-item[data-section=\"users\"]').click()")
        expect(page.locator("#users-section")).to_be_visible(timeout=10000)
        search_users(page, bob["_username"])
        row = page.locator(f'.exp-row[data-id="{bob["id"]}"]')
        expect(row).to_have_count(1, timeout=10000)
        row.click()
        note = page.locator(f'.credential-change-note[data-user-id="{bob["id"]}"]')
        expect(note).to_contain_text("so the vault sends this administrator no link for a new password there")
        page.locator(f'.confirm-email-btn[data-user-id="{bob["id"]}"]').click()
        modal = page.locator("#confirm-modal.active")
        expect(modal).to_contain_text("Ask them in person first")
        expect(modal).to_contain_text("whoever reads that mailbox can sign in as this administrator")
        page.click("#confirm-modal-cancel-btn")
