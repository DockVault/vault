"""UI: what a person began on the page is not lost by something else they press.

  * Another look (Classic, Console) comes with a reload of the page (static/js/theme.js setUi). A message not sent and
    an upload on its way went with it, without a word. The page stays now, says why, and the look comes at its next
    load. Once nothing is left to lose, the choice pressed again loads the page.

A look chosen in a call: test_ui_look_in_a_call.py. The code by itself: test_look_chosen_in_a_call.py.
"""
import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_appearance
from _account_window import change_password_form, open_account, show_tab
from test_ui_half_written_message import BOX
from test_ui_room_changes import _open
from test_ui_room_own_page import _admin_of
from test_ui_rooms import _channel, _login, _signed_in_and_listening, errors, people  # noqa: F401 -- two are fixtures
from test_ui_upload_question import _pick, opened  # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

LATER = "The new look shows the next time the page is loaded."
TOAST = "#toast-container .toast"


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


# --------------------------------------------------------------------------- another look

def test_a_message_not_sent_keeps_the_page_when_another_look_is_chosen(page: Page, people, errors):  # noqa: F811
    """Mutation: the message is not asked about (goesWithThePage): caught."""
    ada, bob_u, room = _admin_of(people, "Heron deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Heron deal")
    page.locator(BOX).fill("half a sentence")
    page.evaluate("() => { window.thisPage = true; }")
    other = _another_look(page)
    _stays(page, "You have a message that is not sent yet.")
    expect(page.locator(BOX)).to_have_value("half a sentence")

    # Nothing left to lose: the look that was chosen, pressed again, comes at once.
    page.keyboard.press("Escape")
    page.locator(BOX).fill("")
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
