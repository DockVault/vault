"""UI: another look chosen in a real call, from the account menu and from the account's window: the call goes on, the
page says when the look comes, and it is there at the next load (static/js/theme.js setUi)."""
import pytest
from playwright.sync_api import expect

from _account_menu import open_appearance
from _account_window import open_account
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_calls import (_connected, _conversation, _of_the_page, _open_conversation, _page,
                           media_browser, pair)  # noqa: F401 -- fixtures

pytestmark = pytest.mark.ui

LATER = "The new look shows the next time the page is loaded."


def test_another_look_chosen_in_a_call_keeps_the_call(media_browser, pair):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a, b = _page(media_browser, ada, errors), _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    b.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    a.locator(".call-stage").get_by_role("button", name="Shrink the call", exact=True).click()
    a.evaluate("() => { window.thisPage = true; }")

    was = a.evaluate("() => window.themeManager.currentUi")
    other = "v1" if was == "v2" else "v2"
    open_appearance(a)
    a.locator(f'.ui-choice[data-ui-choice="{other}"]').click()
    expect(a.locator(".toast", has_text=LATER)).to_be_visible()
    a.wait_for_timeout(2500)                                  # longer than the page ever waits before it loads again
    assert a.evaluate("() => window.thisPage === true"), "the page was loaded again in the call"
    assert a.evaluate("() => Calls.inCall()") and b.evaluate("() => Calls.inCall()"), "the call is over"
    _connected(a)
    expect(a.locator(f'.ui-choice[data-ui-choice="{other}"]')).to_have_attribute("aria-current", "true")

    a.click("#profile-btn")                                   # the menu is still open: closed again
    expect(a.locator(".profile-menu.active")).to_have_count(0)
    # The account's window shows the look that was chosen, and takes another choice without a question: nothing of what
    # is typed there goes, for the page stays.
    open_account(a, "preferences")
    expect(a.locator("#us-skin")).to_have_value(other)
    a.select_option("#us-skin", was)
    a.select_option("#us-skin", other)
    a.wait_for_timeout(2500)
    expect(a.locator("#confirm-modal.active")).to_have_count(0)
    assert a.evaluate("() => window.thisPage === true && Calls.inCall()"), "the call is over"

    # The call over, the page loaded again: the look that was chosen.
    a.evaluate("() => Calls.end()")
    a.wait_for_function("() => !Calls.inCall()")
    a.reload(wait_until="load")
    expect(a.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert a.evaluate("() => window.themeManager.currentUi") == other
    assert _of_the_page(errors) == [], errors
