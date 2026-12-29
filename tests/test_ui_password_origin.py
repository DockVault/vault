"""Browser: making an account an administrator asks first. The question has a tick for a new password, which stays set
where somebody else set the one the account has, and, with no email to send the reset link, the promoting administrator
is shown the link to hand over. The question names what was added to the account and an address changed in that time,
the keyboard starts on Cancel, and it fits a phone. The link is shown again until it is used.

test_password_origin_live.py covers the API; this checks the page."""
import base64
import json
import os
import struct

import pytest
import requests
from playwright.sync_api import Page, expect

from _users_ui import search_users
from conftest import BASE_URL, chosen_by_its_maker
from _account_change_helpers import own_password, psql, signed_in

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


def _ask(page: Page, user):
    """The question before ``user`` is made an administrator, asked from the form of the account."""
    _edit(page, user)
    page.select_option("#edit-user-role", "admin")
    page.locator("#edit-user-form button[type=submit]").click()
    confirm = page.locator("#confirm-modal.active")
    expect(confirm).to_be_visible(timeout=10000)
    expect(confirm.locator("#confirm-modal-title")).to_have_text(f"Make {user['_username']} an administrator?")
    return confirm


ANEW = "Ask them to choose a new password"


def test_promoting_warns_then_hands_over_the_link(page: Page, admin, admin_creds):
    bob = chosen_by_its_maker(admin, admin.create_user(role="user"))   # the administrator chose its password
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        confirm = _ask(page, bob)
        expect(confirm).to_contain_text(
            f"This is needed: {admin_creds['username']} set the present password and may still know it.")
        expect(confirm).to_contain_text(f"You get a link here to choose a new one, and give it to {bob['_username']} "
                                        "in person.")
        expect(confirm.get_by_label(ANEW)).to_be_checked()
        expect(confirm.get_by_label(ANEW)).to_be_disabled()
        page.click("#confirm-modal-confirm-btn")
        overlay = page.locator(".reset-link-overlay")
        expect(overlay).to_be_visible(timeout=15000)
        expect(overlay).to_contain_text(f"Password reset link for {bob['_username']}")
        expect(overlay).to_contain_text(f"give it to {bob['_username']} in person")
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
        confirm = _ask(page, bob)
        # A line of its own, and the first.
        expect(confirm.locator(".promotion-question > p").first).to_contain_text(
            f"changed the email address from {first} to {moved} themselves on")
        expect(confirm).to_contain_text("You get a link here to choose a new one")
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


@pytest.mark.parametrize("password", ["somebody else's", "their own"])
def test_cancelling_the_warning_changes_nothing(page: Page, admin, admin_creds, password):
    bob = admin.create_user(role="user")
    bob = own_password(bob, long_ago=True) if password == "their own" else chosen_by_its_maker(admin, bob)
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        confirm = _ask(page, bob)
        # The keyboard starts on Cancel, not on a tick that can be taken away: a press of Enter or of the space bar
        # makes nobody an administrator, and changes no answer.
        expect(confirm.get_by_label(ANEW)).to_be_enabled(enabled=password == "their own")
        expect(page.locator("#confirm-modal-cancel-btn")).to_be_focused()
        page.keyboard.press("Space")
        expect(page.locator("#confirm-modal.active")).to_have_count(0, timeout=10000)
        assert psql(f"SELECT role FROM users WHERE id = '{bob['id']}'").lower() == "user"
        assert psql(f"SELECT count(*) FROM audit_logs WHERE action = 'password_reset_at_promotion' "
                    f"AND resource_id = '{bob['id']}'") == "0"
    finally:
        admin.delete_user(bob["id"])


@pytest.mark.parametrize("tick", ["left set", "taken away"])
def test_a_password_of_their_own_may_stay_where_the_tick_is_taken_away(page: Page, admin, admin_creds, tick):
    bob = own_password(admin.create_user(role="user"), long_ago=True)
    log = f"SELECT action FROM audit_logs WHERE action LIKE 'password_%_at_promotion' AND resource_id = '{bob['id']}'"
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        confirm = _ask(page, bob)
        link = confirm.get_by_text("You get a link here to choose a new one")
        expect(link).to_be_visible()
        expect(confirm.get_by_label(ANEW)).to_be_checked()
        if tick == "taken away":
            confirm.get_by_text(ANEW).click()
            expect(link).to_be_hidden()
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#confirm-modal.active")).to_have_count(0, timeout=10000)
        overlay = page.locator(".reset-link-overlay")
        if tick == "left set":
            expect(overlay).to_be_visible(timeout=15000)
        else:
            expect(page.locator(f'.exp-row[data-id="{bob["id"]}"]')).to_contain_text("admin", timeout=15000)
            expect(overlay).to_have_count(0)
            signed_in(bob)                                       # his password goes on working
        assert psql(log) == ("password_reset_at_promotion" if tick == "left set" else "password_kept_at_promotion")
    finally:
        admin.delete_user(bob["id"])


MUCH = {
    "new_password": "needed",
    "why": "This is needed: the email address was changed from the account itself, by a.rather.long.name or by "
           "somebody else who knew the password.",
    "link": "You get a link here to choose a new one, and give it to them in person.",
    "address": "a.rather.long.name changed the email address from a.rather.long.name@first-company.example to "
               "another.rather.long.name@second-company.example themselves on December 20, 2026. No link is sent "
               "there. Ask a.rather.long.name if that was them.",
    "added": [{"kind": "ssh_key", "id": f"s-{n}",
               "says": f'SSH key "a laptop with a long name {n}" (December 2{n}, 2026)'} for n in range(4)],
    "older": [{"kind": "ssh_key", "id": f"o-{n}", "says": f'SSH key "an older laptop {n}" (June 1{n}, 2026)'}
              for n in range(9)]}


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width, height", [(390, 844), (1440, 900)])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_question_fits_and_its_buttons_are_in_reach(page: Page, admin, admin_creds, skin, width, height, theme):
    """With as much as an account may give it. What is behind "What else is on this account" opens with the keyboard."""
    bob = own_password(admin.create_user(role="user"), long_ago=True)
    try:
        page.set_viewport_size({"width": width, "height": height})
        page.goto("/")
        page.evaluate("([ui, theme]) => { localStorage.setItem('ui', ui); localStorage.setItem('theme', theme); }",
                      [skin, theme])
        _login(page, admin_creds["username"], admin_creds["password"])
        page.route("**/users/*/promotion", lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(MUCH)))
        confirm = _ask(page, bob)
        rest = confirm.locator("details.promotion-rest")
        expect(rest.locator("summary")).to_have_text("What else is on this account (9)")
        expect(rest.get_by_text("Their links, shares and rooms stay.")).to_be_hidden()

        def fits():
            return confirm.evaluate("""el => {
                const inner = el.querySelector('.modal-content'), box = inner.getBoundingClientRect();
                const b = document.getElementById('confirm-modal-confirm-btn').getBoundingClientRect();
                const wide = [...inner.querySelectorAll('*')].filter((n) => n.offsetParent
                    && n.getBoundingClientRect().right > box.right + 1).map((n) => n.className || n.tagName);
                return { wide, out: box.right > innerWidth + 1 || box.left < -1 || box.top < -1,
                         button: b.bottom <= innerHeight + 1 && b.top >= 0,
                         sideways: inner.scrollWidth > inner.clientWidth + 1 }; }""")
        assert fits() == {"wide": [], "out": False, "button": True, "sideways": False}
        rest.locator("summary").focus()
        page.keyboard.press("Enter")
        expect(rest.get_by_text("Their links, shares and rooms stay.")).to_be_visible()
        assert fits() == {"wide": [], "out": False, "button": True, "sideways": False}
        page.click("#confirm-modal-cancel-btn")
    finally:
        admin.delete_user(bob["id"])
