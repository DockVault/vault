"""Browser: making an account an administrator warns first when its password was set by someone else,
and, with no email to send the reset link, shows the promoting administrator the link to hand over. The question
names what was added to the account and an address changed in that time, and the link is shown again until it is used.

test_password_origin_live.py covers the API; this checks the page."""
import base64
import os
import struct

import pytest
import requests
from playwright.sync_api import Page, expect

from _users_ui import search_users
from conftest import BASE_URL, chosen_by_its_maker
from _account_change_helpers import psql, signed_in

pytestmark = pytest.mark.ui


def _login(page: Page, username, password):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _edit(page: Page, user):
    page.evaluate("document.querySelector('.sidebar-item[data-section=\"users\"]').click()")
    expect(page.locator(".exp-row").first).to_be_visible(timeout=15000)
    search_users(page, user["_username"])
    row = page.locator(f'.exp-row[data-id="{user["id"]}"]')
    expect(row).to_have_count(1, timeout=10000)
    row.scroll_into_view_if_needed()
    row.click()
    edit = page.locator(f'.edit-user-btn[data-user-id="{user["id"]}"]')
    expect(edit).to_be_visible(timeout=10000)
    edit.scroll_into_view_if_needed()
    edit.click()
    expect(page.locator("#edit-user-role")).to_be_visible(timeout=10000)


def test_promoting_warns_then_hands_over_the_link(page: Page, admin, admin_creds):
    bob = chosen_by_its_maker(admin, admin.create_user(role="user"))   # the administrator chose its password
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _edit(page, bob)
        page.select_option("#edit-user-role", "admin")
        page.locator("#edit-user-form button[type=submit]").click()
        confirm = page.locator("#confirm-modal.active")
        expect(confirm).to_be_visible(timeout=10000)
        expect(page.locator("#confirm-modal-message")).to_contain_text(
            f"{bob['_username']}'s password was set by {admin_creds['username']}")
        expect(page.locator("#confirm-modal-message")).to_contain_text("makes that password unusable")
        page.click("#confirm-modal-confirm-btn")
        overlay = page.locator(".reset-link-overlay")
        expect(overlay).to_be_visible(timeout=15000)
        expect(overlay).to_contain_text(f"Password reset link for {bob['_username']}")
        from conftest import link_base_for
        assert overlay.locator("input").input_value().startswith(link_base_for(admin, page) + "/?reset=")
        assert psql(f"SELECT role FROM users WHERE id = '{bob['id']}'").lower() == "admin"
    finally:
        admin.delete_user(bob["id"])


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_what_was_added_goes_with_the_password_and_the_link_is_shown_again(page: Page, admin, admin_creds, skin):
    bob = chosen_by_its_maker(admin, admin.create_user(role="user"))
    first, blob = bob["email"], struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + os.urandom(32)
    key = {"name": "old laptop", "public_key": "ssh-ed25519 " + base64.b64encode(blob).decode()}
    moved = f"moved-{bob['_username']}@example.com"
    keys = f"SELECT count(*) FROM user_ssh_keys WHERE user_id = '{bob['id']}'"
    try:
        assert admin.post(f"/users/{bob['id']}/ssh-keys", json=key).status_code in (200, 201) and psql(keys) == "1"
        r = signed_in(bob).patch("/users/me", json={"email": moved, "current_password": bob["_password"]})
        assert r.status_code == 200, r.text
        page.goto("/")
        page.evaluate("ui => localStorage.setItem('ui', ui)", skin)
        _login(page, admin_creds["username"], admin_creds["password"])
        _edit(page, bob)
        page.select_option("#edit-user-role", "admin")
        page.locator("#edit-user-form button[type=submit]").click()
        confirm = page.locator("#confirm-modal.active")
        expect(confirm).to_contain_text(f"was changed from {first} to {moved}", timeout=10000)
        expect(confirm).to_contain_text("You get the link to a new password here")
        expect(confirm).to_contain_text('SSH key "old laptop"')
        expect(confirm.get_by_label("Remove them too")).to_be_checked()
        page.click("#confirm-modal-confirm-btn")
        overlay = page.locator(".reset-link-overlay")
        expect(overlay).to_be_visible(timeout=15000)
        shown = overlay.locator("input").input_value()
        assert psql(keys) == "0" and psql(f"SELECT role FROM users WHERE id = '{bob['id']}'").lower() == "admin"
        overlay.get_by_role("button", name="I've saved it").click()
        expect(overlay).to_have_count(0)

        row = page.locator(f'.exp-row[data-id="{bob["id"]}"]')
        again = page.locator(f'.promotion-link-btn[data-user-id="{bob["id"]}"]')
        expect(row).to_have_count(1, timeout=10000)
        if not again.is_visible():
            row.click()
        again.click()
        expect(overlay).to_be_visible(timeout=15000)
        link = overlay.locator("input").input_value()
        overlay.get_by_role("button", name="I've saved it").click()
        # The link shown before is replaced; this one lets him choose his password.
        for one, answer in ((shown, 404), (link, 200)):
            token = one.split("?reset=")[1]
            r = requests.post(f"{BASE_URL}/reset/{token}", json={"new_password": "His-Own-Pw0rd!9x"}, timeout=20)
            assert r.status_code == answer, r.text
        page.reload()
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.wait_for_load_state("networkidle")
        _edit(page, bob)
        expect(again).to_have_count(0)
    finally:
        admin.delete_user(bob["id"])


def test_cancelling_the_warning_changes_nothing(page: Page, admin, admin_creds):
    bob = chosen_by_its_maker(admin, admin.create_user(role="user"))
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        _edit(page, bob)
        page.select_option("#edit-user-role", "admin")
        page.locator("#edit-user-form button[type=submit]").click()
        expect(page.locator("#confirm-modal.active")).to_be_visible(timeout=10000)
        page.click("#confirm-modal-cancel-btn")
        expect(page.locator("#confirm-modal.active")).to_have_count(0, timeout=10000)
        assert psql(f"SELECT role FROM users WHERE id = '{bob['id']}'").lower() == "user"
        assert psql(f"SELECT count(*) FROM audit_logs WHERE action = 'password_reset_at_promotion' "
                    f"AND resource_id = '{bob['id']}'") == "0"
    finally:
        admin.delete_user(bob["id"])
