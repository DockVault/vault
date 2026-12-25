"""The page notices that one of its own files did not come (static/js/page-files.js).

A server in front of the vault leaves files out in every way a network does (tests/_a_server_that_leaves_files_out.py).
The page asks for itself once more, before the app starts, and says so in a sentence when that did not help. It never
goes round in circles, and it never loads itself again over something typed.
"""
import re

import pytest
from playwright.sync_api import expect

from _a_server_that_leaves_files_out import LeavingOut

pytestmark = [pytest.mark.ui]

SCRIPTS = ["follow.js", "dashboard-actions.js", "session-watch.js", "session-tabs.js", "settings-help.js",
           "activity.js", "audit-integrity.js", "activity-archive.js", "settings-records.js", "settings-retention.js",
           "settings-signin.js", "settings-sso.js", "settings-erase.js", "settings-removal.js", "settings-integrity.js"]
MIXED = ["chat.css", "rooms.css", "calls.css", "group_calls.css", "search.css", "key-reminder.css", "account-menu.css",
         "vault-groups.css", "whats-new.css", "mobile.css", "ui-boot.js", "auth-boot.js", "brand.js", "theme.js",
         "ui-v2.js"]
BLOCKS = {"one script": ["chat.js"], "one stylesheet": ["calls.css"], "ui-boot.js": ["ui-boot.js"],
          "app.js": ["app.js"], "15 scripts": SCRIPTS, "15 mixed": MIXED}
SENTENCE = "Part of this page did not load, so some of it may not work."
KEY = "dockvault.page_files"
#: The page's own clock, 100 times as fast for the watch alone: 45 s without a file are 0.45 s.
SOON = "(() => { const now = Date.now; Date.now = () => now() * 100; })();"

#: Every question the page's code asks, with how the page it stands on was reached.
ASKS = """(() => { const real = window.fetch; window.fetch = (...a) => {
    const all = JSON.parse(sessionStorage.getItem('asks') || '[]');
    all.push([performance.getEntriesByType('navigation')[0].type, String((a[0] && a[0].url) || a[0])]);
    sessionStorage.setItem('asks', JSON.stringify(all));
    return real(...a); }; })();"""


@pytest.fixture
def vault(base_url):
    server = LeavingOut(base_url)
    yield server
    server.close()


@pytest.fixture
def page(vault, browser):
    context = browser.new_context(base_url=vault.url, viewport={"width": 390, "height": 844})
    page = context.new_page()
    yield page
    vault.over.set()
    context.close()


def loads(vault):
    return vault.asked.count("/")


def note(page):
    return page.locator("#page-files-note")


def ready(page):
    page.wait_for_function("() => document.documentElement.hasAttribute('data-sign-in-ready')")


def once(vault, files, way):
    """The files go missing for the first load only: from the second request for the page on, everything comes."""
    vault.leave_out(lambda path: loads(vault) < 2 and path.rsplit("/", 1)[-1] in files, way)


@pytest.mark.parametrize("way", ["closed", "cut", "broken", "refused"])
@pytest.mark.parametrize("files", BLOCKS.values(), ids=list(BLOCKS))
def test_files_missing_once_heal_without_a_word(vault, page, files, way):
    once(vault, files, way)
    page.goto("/")
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    ready(page)
    page.wait_for_timeout(600)
    assert loads(vault) == 2
    expect(note(page)).to_have_count(0)
    expect(page.locator("#username")).to_be_visible()
    assert page.evaluate("(key) => sessionStorage.getItem(key)", KEY) is None    # the next time it may do so again


@pytest.mark.parametrize("files", BLOCKS.values(), ids=list(BLOCKS))
def test_files_that_never_come_are_said_and_the_page_is_loaded_twice_at_most(vault, page, files):
    vault.leave_out(files, "cut")
    page.goto("/")
    expect(note(page)).to_contain_text(SENTENCE)
    page.wait_for_timeout(1500)
    assert loads(vault) == 2
    expect(note(page)).to_have_count(1)
    note(page).get_by_role("button", name="Load again").click()
    page.wait_for_function("() => performance.now() < 3000 && document.readyState === 'complete'")
    expect(note(page)).to_contain_text(SENTENCE)
    page.wait_for_timeout(1500)
    assert loads(vault) == 3                                      # what the person asked for, and nothing on top


def test_with_a_file_blocked_for_good_the_page_works_and_the_sentence_stays_closed(vault, page, admin_creds):
    vault.leave_out(["whats-new.js"], "refused")
    page.goto("/")
    expect(note(page)).to_be_visible()
    note(page).get_by_role("button", name="Close").click()
    expect(note(page)).to_have_count(0)
    page.reload()
    ready(page)
    page.wait_for_timeout(600)
    expect(note(page)).to_have_count(0)
    page.locator("#username").fill(admin_creds["username"])
    page.locator("#password").fill(admin_creds["password"])
    page.locator("#login-submit").click()
    expect(page.locator("#login-screen")).to_be_hidden()


def test_the_sentence_covers_nothing_of_the_sign_in(vault, page):
    vault.leave_out(["whats-new.js"], "refused")
    page.goto("/")
    expect(note(page)).to_be_visible()
    for name in ("#username", "#password", "#login-submit"):
        assert page.evaluate("""(q) => { const n = document.querySelector(q); n.scrollIntoView({ block: 'center' });
            const r = n.getBoundingClientRect(), t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
            return n.contains(t); }""", name), name


def test_what_was_typed_stays(vault, page):
    """Typed while the page still loads: the page is not loaded again by itself."""
    vault.leave_out(["search.js"], "hangs")
    vault.leave_out(["chat.js"], "cut")
    page.goto("/", wait_until="commit")
    page.locator("#username").click()
    page.keyboard.type("ada")
    vault.over.set()                                              # the one that hung ends without an answer
    expect(note(page)).to_be_visible()
    page.wait_for_timeout(600)
    assert loads(vault) == 1
    expect(page.locator("#username")).to_have_value("ada")


def test_a_password_filled_in_by_the_browser_is_not_typed(vault, page):
    vault.leave_out(["search.js"], "hangs")
    vault.leave_out(lambda path: loads(vault) < 2 and path.endswith("/chat.js"), "cut")
    page.goto("/", wait_until="commit")
    page.locator("#username").wait_for()
    page.evaluate("""() => { const n = document.querySelector('#username'); n.value = 'ada';
        n.dispatchEvent(new Event('input', { bubbles: true })); }""")
    vault.ways = vault.ways[1:]
    vault.over.set()
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    ready(page)
    assert loads(vault) == 2


def test_offline_or_with_nothing_to_count_in_it_only_says_so(vault, browser):
    for script in ("Object.defineProperty(Navigator.prototype, 'onLine', { get: () => false });",
                   "Storage.prototype.setItem = () => { throw new Error('no storage'); };"):
        vault.nothing_more()
        vault.leave_out(["whats-new.js"], "cut")
        context = browser.new_context(base_url=vault.url)
        page = context.new_page()
        page.add_init_script(script)
        page.goto("/")
        expect(note(page)).to_be_visible()
        page.wait_for_timeout(600)
        assert loads(vault) == 1, script
        context.close()


def test_a_page_reached_by_back_is_not_loaded_again(vault, page):
    """The file never came, or the browser would still have it and nothing would be missing."""
    vault.leave_out(["whats-new.js"], "refused")
    page.goto("/#chat=00000000-0000-4000-8000-000000000000")
    expect(note(page)).to_be_visible()
    page.evaluate("() => sessionStorage.clear()")
    page.goto("/recording")
    page.go_back(wait_until="commit")
    kind = "() => performance.getEntriesByType('navigation')[0].type"
    page.wait_for_function("() => document.readyState === 'complete'")
    if page.evaluate(kind) != "back_forward":
        pytest.skip("this browser kept the page itself")
    expect(note(page)).to_be_visible()
    page.wait_for_timeout(600)
    assert page.evaluate(kind) == "back_forward"


@pytest.mark.parametrize("gone", [["chat.js"], ["whats-new.js", "calls.css"]], ids=["a script", "two files"])
def test_a_one_time_link_is_not_used_up_by_the_load_that_lacked_files(vault, page, gone):
    """The app does not start on a page that is about to be loaded again: the link is not looked up there."""
    once(vault, gone, "cut")
    page.add_init_script(ASKS)
    page.goto("/?invite=not-a-real-one")
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    ready_or_invite = page.locator("#invite-screen")
    expect(ready_or_invite).to_be_visible()
    page.wait_for_timeout(800)
    second = len(vault.asked) - 1 - vault.asked[::-1].index("/")
    asked = [i for i, path in enumerate(vault.asked) if re.search(r"invit", path)]
    assert asked and min(asked) > second, vault.asked
    of_page = page.evaluate("() => JSON.parse(sessionStorage.getItem('asks'))")
    assert [kind for kind, url in of_page if "not-a-real-one" in url] == ["reload"], of_page


def test_a_file_that_hangs_is_asked_for_again_once_and_then_said(vault, page):
    vault.leave_out(["chat.js"], "hangs")
    page.add_init_script(SOON)
    page.goto("/", wait_until="commit")
    expect(note(page)).to_contain_text(SENTENCE, timeout=15000)
    page.wait_for_timeout(2500)
    assert loads(vault) == 2


def test_a_slow_page_is_left_alone(vault, page):
    """Nothing is missing, and files keep coming: one load and no sentence."""
    page.goto("/")
    ready(page)
    page.wait_for_timeout(600)
    assert loads(vault) == 1
    expect(note(page)).to_have_count(0)


def test_it_stands_before_every_other_file_of_the_page(vault, page):
    page.goto("/")
    first = page.evaluate("() => document.querySelector('script[src], link[rel=stylesheet]').src")
    assert "/static/js/page-files.js" in first
