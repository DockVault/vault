"""What a browser puts back into the page's fields: no text half written. Which field may be remembered, and why:
test_what_the_browser_remembers.py.
"""
import pytest
from playwright.sync_api import Page, expect

from test_ui_busy_once_costs_nothing import _sign_in, wrong                              # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui


@pytest.fixture
def person(admin):
    one = admin.create_user(role="user")
    yield one
    admin.delete_user(one["id"])


TEXTS = ["#note-editor-title-input", "#note-editor-body-input", "#note-public-message", "#pfl-message", "#rc-message",
         "#rc-label", "#vault-name", "#vault-desc"]


def test_half_written_texts_do_not_come_back(page: Page, person, wrong):          # noqa: F811
    """Mutation: the word taken off a field: caught, in Chromium and in Firefox."""
    _sign_in(page, person)
    page.evaluate("""(all) => { for (const s of all) {
        const f = document.querySelector(s); f.value = 'half a sentence';
        for (const k of ['input', 'change']) f.dispatchEvent(new Event(k, { bubbles: true })); } }""", TEXTS)
    page.goto("/static/css/chat.css")
    page.go_back()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert page.evaluate("(all) => all.filter((s) => document.querySelector(s).value)", TEXTS) == []


def test_chrome_on_a_phone_keeps_its_suggestions(browser, base_url):
    """There a field's own word takes the keyboard's suggestions away: its form alone says it."""
    phone = browser.new_context(user_agent="Mozilla/5.0 (Linux; Android 16; Pixel 9) AppleWebKit/537.36 (KHTML, like "
                                           "Gecko) Chrome/143.0.0.0 Mobile Safari/537.36")
    try:
        page = phone.new_page()
        page.goto(base_url)
        said = page.evaluate("""() => [...document.querySelectorAll('textarea')]
            .map((t) => [t.id, t.getAttribute('autocomplete'), t.form && t.form.getAttribute('autocomplete')])""")
        assert len(said) >= 13
        assert [s for s in said if s[1:] != [None, "off"]] == []
    finally:
        phone.close()
