"""UI: the open account menu lies over the messages, on a phone and on a laptop, in Chromium and in Firefox.

A message may stay until it is used, and the menu must not open under one. The rule (static/css/account-window.css)
goes from the top bar to the messages beside it: put either of them somewhere else in the page and it finds nothing,
without a word.
"""
from pathlib import Path

import pytest
from playwright.sync_api import expect

from _account_menu import MENU, open_account_menu
from conftest import BASE_URL

pytestmark = pytest.mark.ui

ON_TOP, UNDER_THE_MENU = "11000", "45"
LAYER = "() => getComputedStyle(document.getElementById('toast-container')).zIndex"
# What is seen in the middle of the place that the menu and a message share.
SEEN = """(menu) => {
    const m = document.querySelector(menu);
    const [a, b] = [m, document.querySelector('#toast-container .toast')].map((e) => e.getBoundingClientRect());
    const [left, right] = [Math.max(a.left, b.left), Math.min(a.right, b.right)];
    const [top, bottom] = [Math.max(a.top, b.top), Math.min(a.bottom, b.bottom)];
    if (right - left < 4 || bottom - top < 4) return 'they share no place';
    const seen = document.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    if (m.contains(seen)) return 'the menu';
    return seen.closest('#toast-container') ? 'the message' : seen.outerHTML.slice(0, 80);
}"""


@pytest.fixture
def person(admin):
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


@pytest.mark.parametrize("size", [(360, 740), (1440, 900)], ids=["phone", "laptop"])
@pytest.mark.parametrize("engine", ["chromium", "firefox"])
def test_the_open_account_menu_lies_over_the_messages(playwright, base_url, person, engine, size):
    """(mutations: take the rule out, or put the top bar into a <div> of its own -> red in every case.)"""
    kind = getattr(playwright, engine)
    if engine != "chromium" and not Path(kind.executable_path).exists():
        pytest.skip(f"Playwright's {engine} is not installed here")
    browser = kind.launch()
    try:
        page = browser.new_context(base_url=base_url or BASE_URL, ignore_https_errors=True,
                                   viewport=dict(zip(("width", "height"), size))).new_page()
        page.goto("/")
        page.fill("#username", person["_username"])
        page.fill("#password", person["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        expect(page.locator("#contacts-btn")).to_have_js_property("hidden", False, timeout=15000)
        assert page.evaluate(LAYER) == ON_TOP

        open_account_menu(page)
        page.evaluate("showToast('A message that stays', 'info')")
        expect(page.locator("#toast-container .toast")).to_be_visible()
        assert page.evaluate(LAYER) == UNDER_THE_MENU
        assert page.evaluate(SEEN, MENU) == "the menu"

        page.keyboard.press("Escape")
        expect(page.locator(".profile-menu.active")).to_have_count(0)
        assert page.evaluate(LAYER) == ON_TOP
    finally:
        browser.close()
