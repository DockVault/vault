"""UI: a person's full name and phone number where they are written, and the settings that say who sees them.

  * the person writes both in "Your account" (static/js/person-details.js); a number that is none is refused in words
    and the text stays; an emptied field is removed; nothing of it is kept in the browser's storage;
  * an administrator reads both on Users, finds a person there by the full name and not by the number, and writes them
    where an account is created or edited;
  * Settings, Accounts & Access holds What people see about each other, saved one by one with the password.

PERSON_CARD_SHOTS names a folder for screenshots of the three pages in both interfaces and both themes, on a desktop
and a phone, when set.
"""
import os

import pytest
from playwright.sync_api import Page, expect

from _account_window import change_password_form, show_tab

from _sf_helpers import confirm_with_the_password
from _users_ui import search_users
from conftest import ApiClient, BASE_URL, personal, unique
from test_ui_people_chips import _login, _skin_and_theme
from test_ui_person_card_places import set_what_people_see

pytestmark = pytest.mark.ui

SHOTS = os.environ.get("PERSON_CARD_SHOTS")
NAME, NUMBER = "Ada Lovelace", "+30 210 123 4567"
TYPED = "+30 (210) 123-4567"
PHONE_REFUSED = "A phone number has 3 to 15 digits, and can have spaces and a + in front."


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _shot(page: Page, name: str):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(500)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def _confirm_if_asked(page: Page, creds):
    """Editing an account asks for the password only where that is turned on."""
    page.wait_for_timeout(800)
    if page.locator("#stepup-modal.active").count():
        confirm_with_the_password(page, creds["username"], creds["password"])


@pytest.fixture
def person(admin):
    user = admin.create_user(username=unique("ada"), role="user")
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    yield user, client
    admin.delete_user(user["id"])


@pytest.fixture
def an_administrator(admin):
    """One of its own: an account may ask for ten confirmations in five minutes, and other tests use the suite's."""
    account = admin.create_user(role="admin")
    yield account
    admin.delete_user(account["id"])


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("pageerror", lambda e: seen.append(str(e)))
    return seen


def _mine(client):
    me = _ok(client.get("/users/me"))
    return me["full_name"], me["phone"]


def test_a_person_writes_and_removes_their_own(page: Page, person, errors):
    user, client = person
    _login(page, user["_username"], user["_password"])
    page.evaluate("() => openUserSettingsModal()")
    name, number, save = page.locator("#us-full-name"), page.locator("#us-phone"), page.locator("#us-details-save")
    expect(name).to_be_enabled(timeout=10000)
    expect(save).to_be_disabled()                                        # nothing is changed yet
    expect(name).to_have_value("")
    name.fill(NAME)
    number.fill("call me")
    save.click()
    # One plain sentence, once, under the field it is about, without the name the field has in the request.
    said = page.locator("#us-phone-error")
    expect(said).to_be_visible(timeout=10000)
    expect(number).to_have_attribute("aria-invalid", "true")
    expect(number).to_be_focused()
    expect(page.locator("#us-error")).to_be_hidden()
    expect(said).to_have_text(PHONE_REFUSED)
    expect(name).to_have_value(NAME)                                     # what was typed stays
    assert _mine(client) == (None, None)
    number.fill(NUMBER)
    save.click()
    expect(page.locator(".toast", has_text="Details saved").first).to_be_visible(timeout=10000)
    expect(save).to_be_disabled()
    assert _mine(client) == (NAME, NUMBER)
    kept = page.evaluate("() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)])")
    assert NAME not in kept and NUMBER not in kept
    # Saved is nothing left to save: a press beside the dialog closes it.
    dialog = page.locator("#user-settings-modal")
    page.mouse.click(5, 5)
    expect(dialog).to_be_hidden(timeout=5000)
    # Again after a reload, and one of them removed by emptying it.
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => openUserSettingsModal()")
    expect(number).to_have_value(NUMBER, timeout=10000)
    # What the server gave is nothing typed either; something typed keeps the dialog.
    page.mouse.click(5, 5)
    expect(dialog).to_be_hidden(timeout=5000)
    page.evaluate("() => openUserSettingsModal()")
    expect(number).to_have_value(NUMBER, timeout=10000)
    change_password_form(page)
    page.fill("#us-new-pw", "half a password")
    page.mouse.click(5, 5)
    page.wait_for_timeout(500)
    expect(dialog).to_be_visible()
    page.fill("#us-new-pw", "")
    show_tab(page, "profile")
    number.fill("")
    save.click()
    expect(page.locator(".toast", has_text="Details saved").first).to_be_visible(timeout=10000)
    assert _mine(client) == (NAME, None)
    assert errors == []


def test_an_administrator_writes_them_and_finds_by_the_name(page: Page, admin, admin_creds, person, errors):
    user, client = person
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')
    search_users(page, user["_username"])
    row = page.locator(f'#users-list .exp-row[data-id="{user["id"]}"]')
    row.locator(".exp-toggle").click()
    page.locator(f'.edit-user-btn[data-user-id="{user["id"]}"]').click()
    dialog = page.locator("#edit-user-modal")
    expect(dialog).to_be_visible()
    full = "Ada " + unique("king")
    page.fill("#edit-user-full-name", full)
    page.fill("#edit-user-phone", "ask me")
    page.click("#edit-user-form button[type=submit]")
    _confirm_if_asked(page, admin_creds)
    expect(page.locator(".toast", has_text="A phone number has").first).to_contain_text(PHONE_REFUSED)
    assert page.locator(".toast", has_text="Value error").count() == 0
    # As it stands on a business card: the marks between the digits are not refused, and are kept as spaces.
    page.fill("#edit-user-phone", TYPED)
    page.click("#edit-user-form button[type=submit]")
    _confirm_if_asked(page, admin_creds)
    expect(dialog).to_be_hidden(timeout=15000)
    assert _mine(client) == (full, NUMBER)
    search_users(page, full)                                              # by the full name
    row = page.locator(f'#users-list .exp-row[data-id="{user["id"]}"]')
    expect(row.locator(".cell-user-sub")).to_contain_text(full)
    if not page.locator(".user-phone").count():
        row.locator(".exp-toggle").click()
    expect(page.locator(".user-phone .meta-value")).to_have_text(NUMBER)
    page.fill("#users-search", NUMBER)                                    # and not by the number
    expect(page.locator("#users-list .exp-row")).to_have_count(0, timeout=10000)
    if personal():                                                        # accounts are made from the host there
        assert errors == []
        return
    # A new account, with both.
    made = unique("cleo")
    page.fill("#users-search", "")
    page.click("#create-user-btn")
    page.fill("#new-username", made)
    if page.locator("#new-email").count():
        page.fill("#new-email", f"{made}@example.com")
    page.fill("#new-full-name", "Cleo Made")
    page.fill("#new-phone", "0044 20 7946 0018")
    password = page.locator("#new-password")
    if password.count() and password.is_visible():
        password.fill("A-long-enough-pass-9!")
    page.locator("#create-user-form button[type=submit]").click()
    _confirm_if_asked(page, admin_creds)
    expect(page.locator("#create-user-form")).to_be_hidden(timeout=15000)
    found = _ok(admin.get("/users", params={"search": made}))
    found = found if isinstance(found, list) else found["users"]
    new = next(u for u in found if u["username"] == made)
    try:
        assert (new["full_name"], new["phone"]) == ("Cleo Made", "0044 20 7946 0018")
        assert errors == []
    finally:
        admin.delete_user(new["id"])


@pytest.mark.skipif(personal(), reason="the personal profile holds these settings off, listed under your provider")
def test_what_people_see_about_each_other_is_set_one_by_one(page: Page, admin, an_administrator, errors):
    who = an_administrator
    _login(page, who["_username"], who["_password"])
    page.click('.sidebar-item[data-section="settings"]')
    page.locator('#sidebar .sidebar-settings-item[data-tab="accounts"]').click()
    group = page.locator('#people-settings-groups [data-group="person_card"]')
    expect(group.locator("h4")).to_have_text("What people see about each other", timeout=10000)
    rows = {key: group.locator(f'[data-setting="{key}"]') for key in (
        "people_see_full_name", "people_see_email", "people_see_phone", "people_outside_see_details")}
    on = {key: row.locator("input[type=checkbox]").is_checked() for key, row in rows.items()}
    assert on == {"people_see_full_name": True, "people_see_email": True, "people_see_phone": False,
                  "people_outside_see_details": False}
    row = rows["people_see_phone"]
    try:
        row.locator("input[type=checkbox]").check()
        row.locator(".retention-save").click()
        confirm_with_the_password(page, who["_username"], who["_password"])
        managed = lambda: {s["key"]: s["value"] for s in _ok(admin.get("/settings/managed"))["settings"]}  # noqa: E731
        expect(page.locator("#stepup-modal.active")).to_have_count(0, timeout=15000)
        page.wait_for_timeout(1000)
        assert managed()["people_see_phone"] is True and managed()["people_outside_see_details"] is False
        assert errors == []
    finally:
        set_what_people_see(admin, people_see_phone=None)


@pytest.mark.parametrize("width,height", [(1280, 860), (375, 812)], ids=["1280", "375"])
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_the_pages_fit_in_both_interfaces_and_themes(page: Page, admin, admin_creds, person, skin, theme, width,
                                                     height):
    """Your account, Users with a person open and edited, and the settings: nothing in them is cut off at the side."""
    user, client = person
    _ok(client.patch("/users/me", json={"full_name": NAME, "phone": NUMBER}))
    page.set_viewport_size({"width": width, "height": height})
    _skin_and_theme(page, skin, theme)

    def fits(box):
        wider = page.locator(box).evaluate("(n) => n.scrollWidth - n.clientWidth")
        assert wider <= 1, (box, wider)

    tag = f"{skin}-{theme}-{width}"
    _login(page, user["_username"], user["_password"])
    page.evaluate("() => openUserSettingsModal()")
    expect(page.locator("#us-phone")).to_have_value(NUMBER, timeout=10000)
    page.locator("#us-details-form").scroll_into_view_if_needed()
    fits("#user-settings-modal .modal-content")
    _shot(page, f"account-{tag}")
    page.evaluate("() => { sessionStorage.clear(); }")
    page.context.clear_cookies()
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"users\"]').click()")
    search_users(page, user["_username"])
    page.locator(f'#users-list .exp-row[data-id="{user["id"]}"] .exp-toggle').click()
    expect(page.locator(".user-phone .meta-value")).to_have_text(NUMBER)
    _shot(page, f"users-{tag}")
    page.locator(f'.edit-user-btn[data-user-id="{user["id"]}"]').click()
    expect(page.locator("#edit-user-phone")).to_have_value(NUMBER)
    page.locator("#edit-user-phone").scroll_into_view_if_needed()
    fits("#edit-user-modal .modal-content")
    _shot(page, f"users-edit-{tag}")
    page.locator("#edit-user-modal .modal-close").first.click()
    if personal():
        return
    page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"settings\"]').click()")
    page.evaluate("() => document.querySelector('#sidebar .sidebar-settings-item[data-tab=\"accounts\"]').click()")
    group = page.locator('#people-settings-groups [data-group="person_card"]')
    expect(group).to_be_visible(timeout=10000)
    group.scroll_into_view_if_needed()
    fits('#people-settings-groups [data-group="person_card"]')
    _shot(page, f"settings-{tag}")
