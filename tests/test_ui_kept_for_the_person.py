"""UI: what a person began on the page is not lost by something else they press.

  * Another look (Classic, Console) comes with a reload of the page (static/js/theme.js setUi). A message not sent and
    an upload on its way went with it, without a word. The page stays now, says why, and the look comes at its next
    load. Once nothing is left to lose, the choice pressed again loads the page.
  * What an administrator typed or ticked in Settings before the settings had come was filled over by them, without a
    word (static/js/app.js loadSettings). It is put back now, and is a change to save like any other.

A look chosen in a call: test_ui_look_in_a_call.py. The code by itself: test_look_chosen_in_a_call.py.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_appearance
from _account_window import change_password_form, open_account, show_tab
from _settings_ui import open_settings, open_settings_page
from conftest import personal
from test_ui_half_written_message import BOX, CHATS_BOX
from test_ui_room_changes import _open
from test_ui_room_own_page import _admin_of
from test_ui_rooms import _channel, _login, _signed_in_and_listening, errors, people  # noqa: F401 -- two are fixtures
from test_ui_upload_question import _pick, opened  # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

LATER = "The new look shows the next time the page is loaded."
TOAST = "#toast-container .toast"
SAVE = "#save-all-settings-btn"
SETTINGS = re.compile(r".*/settings(\?.*)?$")


def _another_look(page: Page):
    """Press the look the page does not have; answers its name."""
    other = "v1" if page.evaluate("() => window.themeManager.currentUi") == "v2" else "v2"
    open_appearance(page)
    page.locator(f'.ui-choice[data-ui-choice="{other}"]').click()
    return other


def _stays(page: Page, why):
    """The page is the same one longer than it ever waits before it loads again (theme.js), and says ``why``."""
    expect(page.locator(TOAST, has_text=f"{why} {LATER}")).to_be_visible()
    page.wait_for_timeout(2500)
    assert page.evaluate("() => window.thisPage === true"), "the page was loaded again"


def _a_conversation(page: Page, people):
    """Somebody signed in with a conversation open: a room's, or a chat where there are no rooms. Answers the field a
    message is written in."""
    if personal():
        _ada, ada_u = people("ada")
        bob, bob_u = people("bob")
        chat = bob.post("/chat/conversations", json={"people": [ada_u["id"]]}).json()["conversation"]
        _signed_in_and_listening(page, bob_u)
        page.click("#nav-chats")
        page.locator(f'.chat-item[data-conversation-id="{chat["id"]}"]').click(timeout=15000)
        return page.locator(CHATS_BOX)
    ada, bob_u, room = _admin_of(people, "Heron deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Heron deal")
    return page.locator(BOX)


# --------------------------------------------------------------------------- another look

def test_a_message_not_sent_keeps_the_page_when_another_look_is_chosen(page: Page, people, errors):  # noqa: F811
    """Mutation: the message is not asked about (goesWithThePage): caught."""
    field = _a_conversation(page, people)
    field.fill("half a sentence")
    page.evaluate("() => { window.thisPage = true; }")
    other = _another_look(page)
    _stays(page, "You have a message that is not sent yet.")
    expect(field).to_have_value("half a sentence")

    # Nothing left to lose: the look that was chosen, pressed again, comes at once.
    page.keyboard.press("Escape")
    field.fill("")
    open_appearance(page)
    page.locator(f'.ui-choice[data-ui-choice="{other}"]').click()
    page.wait_for_function("() => window.thisPage === undefined && !!window.themeManager", timeout=15000)
    assert page.evaluate("() => window.themeManager.currentUi") == other
    assert errors == []


@pytest.mark.parametrize("where", ["menu", "window"])
def test_an_upload_on_its_way_keeps_the_page_when_another_look_is_chosen(page: Page, opened, where):  # noqa: F811
    """From the menu under the person's name, and from the account's window, which asks no question then: the page
    stays, and with it what is typed there. Mutations: the uploads are not asked about, the window asks as before:
    caught."""
    opened("v2")
    page.route("**/uploads/*/chunks/*", lambda route: None)                     # on its way for as long as this takes
    page.set_input_files("#file-upload-input", files=[_pick("one.txt")])
    expect(page.locator(".up-tray-head")).to_contain_text("1 active", timeout=20000)
    page.evaluate("() => { window.thisPage = true; }")
    if where == "menu":
        _another_look(page)
    else:
        open_account(page)
        change_password_form(page)
        page.fill("#us-new-pw", "half a password")
        show_tab(page, "preferences")
        page.select_option("#us-skin", "v1")
    _stays(page, "An upload is not finished yet.")
    expect(page.locator("#confirm-modal.active")).to_have_count(0)
    expect(page.locator(".up-tray-head")).to_contain_text("1 active")
    if where == "window":
        expect(page.locator("#us-new-pw")).to_have_value("half a password")


# --------------------------------------------------------------------------- the settings

def test_what_is_typed_before_the_settings_come_is_kept(page: Page, admin, request):
    """Every kind of field: a text, a number, a tick, a choice. What was not touched shows what the server says, and
    Save sends what was changed and nothing else. Mutations: nothing put back; put back before the page keeps what the
    form held (then it is no change, and Save says that nothing was changed): caught."""
    user = admin.create_user(role="admin")
    request.addfinalizer(lambda: admin.delete_user(user["id"]))
    says = admin.get("/settings").json()
    held, sent = [], []

    def settings(route):
        if route.request.method == "GET":
            held.append(route)
        else:
            sent.append(json.loads(route.request.post_data))
            route.fulfill(status=200, json={"message": "ok"})

    _login(page, user["_username"], user["_password"])
    page.wait_for_load_state("networkidle")
    page.route(SETTINGS, settings)
    open_settings(page)
    open_settings_page(page, "general")
    expect(page.locator("#setting-app-name")).to_be_visible()
    page.fill("#setting-app-name", "Early Vault")
    open_settings_page(page, "security")
    ticked = page.locator("#setting-require-special")
    was = says.get("require_special") is True
    assert not ticked.is_checked(), "the form is blank until the settings come"
    ticked.click()
    if was:                                                    # the other of what the server says, so that it is a change
        ticked.click()
    page.fill("#setting-password-min-length", "13")
    choice = "optional" if says.get("mfa_mode") == "required" else "required"      # a card with a Save of its own
    page.select_option("#setting-mfa-mode", choice)
    expect(page.locator(SAVE)).to_be_disabled()
    assert held, "the settings are on their way"

    page.wait_for_timeout(300)
    for route in held:
        route.continue_()
    expect(page.locator(SAVE)).to_have_attribute("data-settings-ready", "true", timeout=15000)
    expect(page.locator("#setting-app-name")).to_have_value("Early Vault")
    expect(page.locator("#setting-password-min-length")).to_have_value("13")
    expect(page.locator("#setting-mfa-mode")).to_have_value(choice)
    assert ticked.is_checked() is not was
    assert page.locator("#setting-require-numbers").is_checked() is (says.get("require_numbers") is True)
    assert page.locator("#setting-app-description").input_value() == (says.get("app_description") or "")

    page.click(SAVE)
    expect(page.locator(TOAST).first).to_be_visible(timeout=10000)
    assert sent and sent[0] == {"app_name": "Early Vault", "require_special": not was, "password_min_length": 13}


def test_a_change_after_the_settings_came_is_not_put_back_at_the_next_visit(page: Page, admin, request):
    """What was typed early is put back once. Mutation: it is kept after that: caught."""
    user = admin.create_user(role="admin")
    request.addfinalizer(lambda: admin.delete_user(user["id"]))
    held = []
    _login(page, user["_username"], user["_password"])
    page.wait_for_load_state("networkidle")
    page.route(SETTINGS, lambda route: held.append(route) if route.request.method == "GET" else route.abort())
    open_settings(page)
    open_settings_page(page, "general")
    page.fill("#setting-app-name", "Early Vault")
    page.wait_for_timeout(300)
    for route in held:
        route.continue_()
    page.unroute(SETTINGS)
    expect(page.locator(SAVE)).to_have_attribute("data-settings-ready", "true", timeout=15000)
    page.fill("#setting-app-name", "Typed later")
    page.click("#sidebar-settings-back")
    expect(page.locator("#dashboard-section")).to_be_visible()
    open_settings(page)
    open_settings_page(page, "general")
    expect(page.locator(SAVE)).to_have_attribute("data-settings-ready", "true", timeout=15000)
    expect(page.locator("#setting-app-name")).to_have_value(admin.get("/settings").json().get("app_name") or "")
