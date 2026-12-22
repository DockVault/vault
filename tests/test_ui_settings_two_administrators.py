"""Two administrators in Settings at once: neither one's save takes back what the other one changed.

A save sent every field as it was when the page opened, so the later of two saves put the other's change back and
said "saved". The rules, field by field and for every card with a save of its own, are in
tests/test_settings_save_only_changes.py. Here two browsers work on the running vault, and the server's own answer
says what was kept."""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page, settings_put_back, show_advanced
from conftest import BASE_URL, personal

pytestmark = pytest.mark.ui

SAVE = "#save-all-settings-btn"
DESK, PHONE = {"width": 1440, "height": 900}, {"width": 375, "height": 812}


@pytest.fixture(autouse=True)
def _settings_as_they_were(admin):
    yield from settings_put_back(admin, app_description="", app_tagline="", require_uppercase=False,
                                 rate_limit_api_upload=0, rate_limit_api_download=0)


@pytest.fixture
def two_administrators(browser, admin):
    """Two signed-in administrators, each with Settings open in a browser of their own."""
    people, contexts = [], []

    def one(viewport=DESK, scheme="light"):
        person = admin.create_user(role="admin")
        people.append(person)
        context = browser.new_context(base_url=BASE_URL, viewport=viewport)
        contexts.append(context)
        page = context.new_page()
        page.goto("/")
        page.evaluate("(theme) => localStorage.setItem('theme', theme)", scheme)
        page.reload()
        page.fill("#username", person["_username"])
        page.fill("#password", person["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        open_settings(page)
        expect(page.locator(SAVE)).to_have_attribute("data-settings-ready", "true", timeout=15000)
        return page

    yield one
    for context in contexts:
        context.close()
    for person in people:
        admin.delete_user(person["id"])


def _saves(page: Page) -> list:
    """What each PUT /settings of ``page`` carries from now on."""
    seen = []
    page.on("request", lambda r: seen.append(r.post_data_json)
            if r.method == "PUT" and urlparse(r.url).path == "/settings" else None)
    return seen


def _toast(page: Page, words: str):
    expect(page.get_by_text(words).first).to_be_visible(timeout=10000)


def test_the_later_save_keeps_the_earlier_ones_change(two_administrators, admin):
    admin.put("/settings", json={"app_description": "Before", "app_tagline": "To be cleared",
                                 "require_uppercase": False})
    before = admin.get("/settings").json()
    first, second = two_administrators(), two_administrators()
    first_sent, second_sent = _saves(first), _saves(second)

    show_advanced(first)
    open_settings_page(first, "general")
    first.fill("#setting-app-description", "Written by the first")
    open_settings_page(first, "security")
    first.locator("#setting-require-uppercase").check()
    first.click(SAVE)
    _toast(first, "Settings saved successfully")

    # The second one's page still shows the settings as they were, and saves something else.
    assert second.input_value("#setting-app-description") == "Before"
    show_advanced(second)
    open_settings_page(second, "branding")
    second.fill("#setting-brand-tagline", "")
    second.click(SAVE)
    _toast(second, "Settings saved successfully")

    now = admin.get("/settings").json()
    assert (now["app_description"], now["require_uppercase"]) == ("Written by the first", True)
    assert not now.get("app_tagline"), "a field emptied on purpose stays empty"
    assert {k for k in before if now.get(k) != before[k]} == {"app_description", "app_tagline", "require_uppercase"}
    assert first_sent == [{"app_description": "Written by the first", "require_uppercase": True}]
    assert second_sent == [{"app_tagline": ""}]


def test_the_cards_with_a_save_of_their_own_keep_it_too(two_administrators, admin):
    ours, theirs = "rate_limit_api_upload", "rate_limit_api_download"
    admin.put("/settings", json={ours: 0, theirs: 0})
    first, second = two_administrators(), two_administrators()
    second_sent = _saves(second)

    def override(page, key, number):
        open_settings_page(page, "security")
        show_advanced(page)
        row = page.locator(f'.rl-row[data-key="{key}"]')
        row.scroll_into_view_if_needed()
        row.locator(".rl-override").check()
        row.locator(".rl-custom").fill(str(number))
        page.click("#save-rate-limits-btn")
        expect(page.locator("#rate-limit-msg")).to_have_text("Rate limits saved.", timeout=10000)

    override(first, ours, 90001)
    override(second, theirs, 90002)
    now = admin.get("/settings").json()
    assert (now[ours], now[theirs]) == (90001, 90002)
    assert second_sent == [{theirs: 90002}]


@pytest.mark.parametrize("viewport, scheme", [(DESK, "light"), (DESK, "dark"), (PHONE, "light"), (PHONE, "dark")],
                         ids=["desktop light", "desktop dark", "phone light", "phone dark"])
def test_a_save_with_nothing_changed_says_so_and_sends_nothing(two_administrators, viewport, scheme):
    page = two_administrators(viewport, scheme)
    assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == scheme
    sent = _saves(page)
    page.click(SAVE)
    said = page.get_by_text("Nothing was changed, so nothing was saved.").first
    expect(said).to_be_visible(timeout=5000)
    box = said.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= viewport["width"], box
    if personal():                              # no invitation by link there, so its lifetime is not a field to empty
        assert sent == []
        return
    show_advanced(page)
    open_settings_page(page, "accounts")
    page.fill("#setting-invite-ttl-hours", "")
    page.click(SAVE)
    expect(page.get_by_text(re.compile('"Invitation link lifetime .hours." cannot be empty')).first
           ).to_be_visible(timeout=5000)
    assert sent == []
