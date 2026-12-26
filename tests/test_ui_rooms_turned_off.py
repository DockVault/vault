"""UI: people from outside in a vault whose secure rooms are turned off (static/js/rooms.js, static/js/app.js,
static/js/settings-retention.js).

  * who has nothing here but rooms lands on the Rooms page, which is in the menu and says that rooms are turned off
    and whom to ask; their account menu and signing out are there. The same on a personal vault, where rooms are
    always off;
  * once rooms are on again the page shows them without a new sign-in: when the person comes back to the page, when
    they press Rooms, and within a minute when they do nothing; a room's messages can be written then;
  * who may use more than rooms keeps their menu, without Rooms;
  * an administrator who turns rooms off is asked first, with the number of people who will see nothing until rooms
    are on again; nobody is asked where there are none, and Cancel changes nothing;
  * the dialogs that give a role say it of somebody made External while rooms are off, before it is saved.
"""
import json
import re
import time

import pytest
from playwright.sync_api import Page, expect

from _chat_settings_live import forget_step_ups, put_chat_setting
from conftest import personal
from test_ui_rooms import _domain, _login, _ok, errors, people  # noqa: F401 -- the two fixtures

pytestmark = pytest.mark.ui

ENABLED, ONLY_ROOMS = "rooms_enabled", "externals_only_through_rooms"
SAID = "Rooms are turned off in this vault at the moment."
ASK = "Ask the person who invited you."
NOTHING = "will see nothing in this vault until rooms are on again."
MADE_EXTERNAL = f"People from outside can only use rooms, and {NOTHING}"


def _rows(admin):
    body = _ok(admin.get("/settings/managed"))
    return {row["key"]: row for row in (body if isinstance(body, list) else body["settings"])}


def _until(client, **wanted):
    """Until ten answers in a row say it: each web process reads a changed setting within its refresh interval."""
    end, row = time.monotonic() + 30, 0
    while row < 10:
        config = _ok(client.get("/rooms/config"))
        row = row + 1 if all(config[k] == v for k, v in wanted.items()) else 0
        assert time.monotonic() < end, (wanted, config)
        time.sleep(0.1)


@pytest.fixture
def setting(admin):
    """Change a setting; put back afterwards what stood there."""
    before = {}

    def put(key, value):
        row = _rows(admin)[key]
        if row["value"] == value:
            return
        before.setdefault(key, row.get("stored"))
        forget_step_ups(admin)
        _ok(put_chat_setting(admin, key, value))

    yield put
    for key, value in before.items():
        forget_step_ups(admin)
        put_chat_setting(admin, key, value)


def _menu(page: Page):
    return page.evaluate("""() => [...document.querySelectorAll('#sidebar .sidebar-item[data-section]')]
        .filter((n) => getComputedStyle(n).display !== 'none').map((n) => n.dataset.section)""")


def _told(page: Page):
    empty = page.locator("#rooms-root .rooms-empty")
    expect(empty).to_contain_text(SAID, timeout=15000)
    assert re.sub(r"\s+", " ", empty.inner_text()).strip() == f"{SAID} {ASK}"
    expect(page.locator("#rooms-root").get_by_role("button")).to_have_count(0)


@pytest.mark.parametrize("width", [1280, 390])
def test_who_has_only_rooms_is_told_that_they_are_turned_off(page: Page, people, errors, setting, width):  # noqa: F811
    eve, eve_u = people("eve", role="external", domain=_domain())
    setting(ONLY_ROOMS, True)
    if not personal():                                    # always off there
        setting(ENABLED, False)
    _until(eve, available=False, enabled=False, guest_shell=True)
    page.set_viewport_size({"width": width, "height": 800})
    _login(page, eve_u["_username"], eve_u["_password"])
    _told(page)
    assert _menu(page) == ["rooms"]
    if width < 768:
        page.click("#mobile-nav-toggle")
    item = page.locator("#nav-rooms")
    expect(item).to_be_in_viewport()
    expect(item).to_have_class(re.compile(r"\bactive\b"))
    item.click()                                          # and pressed, the page says the same
    _told(page)
    page.reload()                                         # as after a refresh
    _told(page)
    page.click("#profile-btn")
    expect(page.locator("#settings-btn")).to_be_visible()
    page.click("#dropdown-logout-btn")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    assert errors == []


def _comes_back(page: Page):
    page.evaluate("() => window.dispatchEvent(new CustomEvent('dockvault:front'))")


def _presses_rooms(page: Page):
    page.click("#nav-rooms")


def _does_nothing(page: Page):
    pass


@pytest.mark.parametrize("look", [_comes_back, _presses_rooms, _does_nothing])
def test_rooms_turned_on_again_are_shown_without_a_new_sign_in(page: Page, people, errors, setting, look):  # noqa: F811
    ada, _ = people("ada")
    domain = _domain()
    eve, eve_u = people("eve", role="external", domain=domain)
    setting(ONLY_ROOMS, True)
    _until(eve, available=True, guest_shell=True)
    room = _ok(ada.post("/rooms", json={"name": "Supplier room"}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": domain}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "member"}))
    setting(ENABLED, False)
    _until(eve, available=False, enabled=False)
    # The page's own minute, shorter: nothing else on the page is started by this.
    page.add_init_script("""(() => { const real = window.setInterval;
        window.setInterval = (f, ms, ...more) => real(f, ms === 60000 ? 4000 : ms, ...more); })()"""
                         if look is _does_nothing else "")
    asked = []
    page.on("request", lambda r: asked.append(r.url) if r.url.endswith("/rooms/config") else None)
    _login(page, eve_u["_username"], eve_u["_password"])
    _told(page)
    # A sign-in asks, and the live connection once it stands. Only then are rooms turned on: what shows them is `look`.
    end = time.monotonic() + 20
    while len(asked) < 2:
        assert time.monotonic() < end, asked
        page.wait_for_timeout(100)
    page.evaluate("() => { window.sameLoad = true; }")
    setting(ENABLED, True)
    _until(eve, available=True, enabled=True)
    look(page)
    page.locator(".rooms-card", has_text="Supplier room").click(timeout=15000)
    composer = page.locator("#rooms-section .chat-input")
    composer.fill("here again")
    composer.press("Enter")
    expect(page.locator("#rooms-section .chat-text", has_text="here again")).to_be_visible(timeout=10000)
    assert _menu(page) == ["rooms"]
    assert page.evaluate("() => window.sameLoad") is True
    assert errors == []
    # Once they are shown it is not asked any more.
    n = len(asked)
    _comes_back(page)
    page.wait_for_timeout(4500)
    assert len(asked) == n


def test_who_may_use_more_than_rooms_keeps_their_menu_without_rooms(page: Page, people, errors, setting):  # noqa: F811
    eve, eve_u = people("eve", role="external", domain=_domain())
    setting(ONLY_ROOMS, False)
    setting(ENABLED, False)
    _until(eve, available=False, enabled=False, guest_shell=False)
    with page.expect_response(re.compile(r"/rooms/config$")):
        _login(page, eve_u["_username"], eve_u["_password"])
    page.wait_for_timeout(500)                             # what the page makes of the answer
    expect(page.locator("#dashboard-section")).to_be_visible(timeout=15000)
    expect(page.locator('#sidebar .sidebar-item[data-section="shared"]')).to_be_visible(timeout=10000)
    menu = _menu(page)
    assert "rooms" not in menu and {"dashboard", "shared"} <= set(menu), menu
    expect(page.locator("#rooms-section")).to_be_hidden()
    assert errors == []


def _the_rooms_switch(page: Page, creds):
    _login(page, creds["username"], creds["password"])
    end = time.monotonic() + 20
    while not page.locator("#settings-section").is_visible():       # a press before the sign-in has landed is lost
        assert time.monotonic() < end
        page.click('.sidebar-item[data-section="settings"]')
        page.wait_for_timeout(200)
    page.click('#sidebar .sidebar-settings-item[data-tab="chat"]')
    row = page.locator('.retention-row[data-key="rooms_enabled"]')
    expect(row).to_be_visible(timeout=10000)
    return row


def test_turning_rooms_off_says_first_how_many_people_will_see_nothing(  # noqa: F811
        page: Page, admin, admin_creds, people, errors, setting):  # noqa: F811
    people("eve", role="external", domain=_domain())
    setting(ONLY_ROOMS, True)
    end = time.monotonic() + 30
    while _ok(admin.get("/admin/rooms/from-outside"))["people"] < 1:
        assert time.monotonic() < end
        time.sleep(0.5)
    sent = []
    page.on("request", lambda r: sent.append(r.post_data) if r.method == "PUT" and "rooms_enabled" in r.url else None)
    row = _the_rooms_switch(page, admin_creds)
    dialog = page.locator("#confirm-modal")
    where = re.compile(r"/admin/rooms/from-outside$")

    def ask():
        row.locator("input").uncheck()
        row.locator(".retention-save").click()

    def answers(answer):
        return lambda route: route.fulfill(json=answer) if answer else route.abort()

    for answer, words in (({"people": 3}, f"3 people from outside can only use rooms. They {NOTHING}"),
                          ({"people": 1}, f"1 person from outside can only use rooms. They {NOTHING}"),
                          (None, f"People from outside who can only use rooms {NOTHING}")):
        page.route(where, answers(answer))
        ask()
        expect(page.locator("#confirm-modal-message")).to_have_text(words)
        dialog.get_by_role("button", name="Cancel").click()
        expect(dialog).to_be_hidden()
        expect(row.locator("input")).to_be_checked()
        page.unroute(where)
    assert sent == [] and _rows(admin)[ENABLED]["value"] is True
    errors[:] = [e for e in errors if "Failed to load resource" not in e]       # the answer that was stopped above
    # The vault's own number, and Turn off.
    n = _ok(admin.get("/admin/rooms/from-outside"))["people"]
    ask()
    expect(page.locator("#confirm-modal-message")).to_have_text(re.compile(rf"^{n} (person|people) from outside "))
    # Then the change is sent, and the vault asks for the password as for any such setting.
    dialog.get_by_role("button", name="Turn off").click()
    expect(page.get_by_role("heading", name="Confirm it's you")).to_be_visible()
    expect(dialog).to_be_hidden()
    assert [json.loads(body) for body in sent] == [{"value": False}]


def test_nobody_is_asked_about_where_no_one_has_only_rooms(page: Page, admin_creds, errors):  # noqa: F811
    page.route(re.compile(r"/admin/rooms/from-outside$"), lambda route: route.fulfill(json={"people": 0}))
    page.route(re.compile(r"/settings/managed/rooms_enabled$"),
               lambda route: route.fulfill(json={"status": "applied"}))          # nothing is turned off in earnest
    row = _the_rooms_switch(page, admin_creds)
    row.locator("input").uncheck()
    with page.expect_response(lambda r: r.request.method == "PUT" and "rooms_enabled" in r.url) as put:
        row.locator(".retention-save").click()
    assert put.value.request.post_data_json == {"value": False}
    expect(page.locator("#confirm-modal")).to_be_hidden()
    assert errors == []


def test_making_somebody_external_while_rooms_are_off_says_they_will_see_nothing(  # noqa: F811
        page: Page, admin, admin_creds, people, errors, setting):  # noqa: F811
    bob, bob_u = people("bob")
    _, eve_u = people("eve", role="external", domain=_domain())
    setting(ONLY_ROOMS, True)
    _until(bob, enabled=True)
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')

    def says(select, words):
        line = page.locator(f"{select}-rooms-off")
        with page.expect_response(re.compile(r"/admin/rooms/from-outside$")):
            page.select_option(select, "external")
        if words:
            expect(line).to_have_text(words)
            expect(line).to_be_visible()
        else:
            page.wait_for_timeout(300)
            expect(line).to_be_hidden()
        page.select_option(select, "user")               # the dialogs keep what was chosen when they are left
        expect(line).to_be_hidden()

    def dialogs(words):
        page.click("#create-user-btn")
        expect(page.locator("#create-user-modal")).to_be_visible()
        expect(page.locator("#new-role-rooms-off")).to_be_hidden()
        says("#new-role", words)
        page.locator("#create-user-modal").get_by_role("button", name="Cancel").click()
        page.click("#invite-user-btn")
        expect(page.locator("#invite-user-modal")).to_be_visible()
        expect(page.locator("#invite-role-rooms-off")).to_be_hidden()
        says("#invite-role", words)
        page.locator("#invite-user-modal").get_by_role("button", name="Cancel").click()
        page.evaluate("(id) => showEditUserModal(id)", bob_u["id"])
        expect(page.locator("#edit-user-username")).to_have_value(bob_u["_username"], timeout=10000)
        expect(page.locator("#edit-user-role-rooms-off")).to_be_hidden()
        says("#edit-user-role", words)
        page.locator("#edit-user-modal").get_by_role("button", name="Cancel").click()

    dialogs(None)                                                   # rooms are on: nothing to say
    setting(ENABLED, False)
    _until(bob, enabled=False)
    dialogs(MADE_EXTERNAL)
    # Somebody who is External already is not made so here.
    page.evaluate("(id) => showEditUserModal(id)", eve_u["id"])
    expect(page.locator("#edit-user-role")).to_have_value("external", timeout=10000)
    page.wait_for_timeout(500)
    expect(page.locator("#edit-user-role-rooms-off")).to_be_hidden()
    # The administrator's own rooms were turned off under their open page; what it still asks of them is refused.
    assert [e for e in errors if "status of 403" not in e] == []
