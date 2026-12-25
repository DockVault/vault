"""What a browser puts back into the page's fields, and what it writes of them to its disk: no text half written, and
nothing secret, shown or not. Which field may be remembered, and why: test_what_the_browser_remembers.py.
"""
import os

import pytest
from playwright.sync_api import Page, expect

from test_ui_busy_once_costs_nothing import _sign_in, _sign_in_here, wrong               # noqa: F401 -- a fixture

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


def _on_the_disk(profile, words):
    """Which of the words stand in a file of the browser's profile, as it writes them."""
    found = set()
    for folder, _, names in os.walk(profile):
        for name in names:
            try:
                with open(os.path.join(folder, name), "rb") as file:
                    held = file.read()
            except OSError:
                continue                                # a file the browser has just replaced
            found |= {w for w in words if w.encode() in held or w.encode("utf-16-le") in held}
    return found


def test_a_passphrase_shown_while_it_is_typed_never_reaches_the_disk(playwright, browser_name, browser_type_launch_args,
                                                                     base_url, person, tmp_path):
    """The browser writes a tab's fields to its profile every few seconds, and what stood there stays after a sign-out
    and after the browser was closed. Mutation: the field says "one-time-code" while it shows: caught, and it is this
    test's own control."""
    if browser_name != "chromium":
        pytest.skip("Firefox writes no field that was a password's; WebKit writes no fields")
    kept, control = "Never-to-be-written 41 ladders", "Written-as-a-control 42 ladders"
    profile = tmp_path / "profile"
    context = playwright.chromium.launch_persistent_context(str(profile), channel="chromium",
                                                            **browser_type_launch_args)
    try:
        page = context.new_page()
        page.goto(base_url)
        _sign_in_here(page, person)
        page.evaluate("() => { openKeySetUp(); }")
        for name in ("new", "again"):
            expect(page.locator(f"#key-window-{name}")).to_be_visible(timeout=15000)
        page.click("#key-window-show")
        for name in ("new", "again"):
            assert page.get_attribute(f"#key-window-{name}", "type") == "text"
            page.click(f"#key-window-{name}")
            page.keyboard.type(kept)
        page.keyboard.press("Tab")
        page.wait_for_timeout(8000)
        assert _on_the_disk(profile, [kept]) == set()
        page.click("#key-window-show")                                   # hidden again, with what was typed in it
        page.wait_for_timeout(4000)
        assert _on_the_disk(profile, [kept]) == set()
        page.click("#key-window-show")
        page.evaluate("() => document.querySelector('#key-window-new').setAttribute('autocomplete', 'one-time-code')")
        page.fill("#key-window-new", control)
        page.keyboard.press("Tab")
        page.wait_for_timeout(8000)
        assert _on_the_disk(profile, [kept, control]) == {control}, "the browser writes, and this reads it"
    finally:
        context.close()
