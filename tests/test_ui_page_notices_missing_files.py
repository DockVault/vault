"""The page notices that one of its own files did not come (static/js/page-files.js).

A server in front of the vault leaves files out in every way a network does (tests/_a_server_that_leaves_files_out.py).
The page asks for itself once more, before the app starts, and says so in a sentence when that did not help. It never
goes round in circles, and it never loads itself again over something typed.
"""
import re

import pytest
from playwright.sync_api import expect

from _a_server_that_leaves_files_out import LeavingOut
from test_api_note_links import _mk_note, _mk_tag, links_enabled  # noqa: F401
import _page_files as pf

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
# Kept outside the tab's own store, which the page empties of what it does not know (static/js/tab-store.js).
ASKS = """(() => { const real = window.fetch; window.fetch = (...a) => {
    const all = JSON.parse(localStorage.getItem('asks') || '[]');
    all.push([performance.getEntriesByType('navigation')[0].type, String((a[0] && a[0].url) || a[0])]);
    localStorage.setItem('asks', JSON.stringify(all));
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
    """The files go missing for the first load only: from the second request for the page on, everything comes. One that
    comes broken does so once: the page asks for it anew before it loads again."""
    vault.leave_out(lambda path: loads(vault) < 2 and path.rsplit("/", 1)[-1] in files
                    and (way != "broken" or vault.asked.count(path) < 2), way)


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


def test_with_a_file_blocked_for_good_the_page_works_and_the_sentence_stays_closed(vault, page, admin):
    vault.leave_out(["whats-new.js"], "refused")
    page.goto("/")
    expect(note(page)).to_be_visible()
    note(page).get_by_role("button", name="Close").click()
    expect(note(page)).to_have_count(0)
    page.reload()
    ready(page)
    page.wait_for_timeout(600)
    expect(note(page)).to_have_count(0)
    person = admin.create_user()
    try:
        page.locator("#username").fill(person["_username"])
        page.locator("#password").fill(person["_password"])
        page.locator("#login-submit").click()
        expect(page.locator("#login-screen")).to_be_hidden(timeout=15000)
    finally:
        admin.delete_user(person["id"])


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
    expect(ready_or_invite).to_be_visible()                       # drawn before the app begins
    for _ in range(75):
        if any(re.search(r"invit", path) for path in vault.asked):
            break
        page.wait_for_timeout(200)
    page.wait_for_timeout(800)
    second = len(vault.asked) - 1 - vault.asked[::-1].index("/")
    asked = [i for i, path in enumerate(vault.asked) if re.search(r"invit", path)]
    assert asked and min(asked) > second, vault.asked
    of_page = page.evaluate("() => JSON.parse(localStorage.getItem('asks'))")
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


def test_a_stylesheet_turned_on_by_a_script_may_take_its_time(vault, page):
    """The other interface's stylesheet is still on its way when the page starts: it is not missing. (Safari starts
    the page only when it is there.)"""
    page.add_init_script("localStorage.setItem('ui', 'v1');")
    vault.leave_out(["redesign.css"], "late")
    page.goto("/")
    ready(page)
    page.wait_for_timeout(600)
    assert loads(vault) == 1
    expect(note(page)).to_have_count(0)


@pytest.mark.parametrize("name", ["chat.js", "calls.css"])
def test_a_page_from_before_an_update_is_fetched_anew(vault, page, name):
    """The vault was updated while the page was on its way: the page names the old file, and the new one comes, which
    the browser refuses. The second load asks for the page itself again, also where something on the way had said that
    it may be kept."""
    def before(path, headers, data):
        if path != "/" or loads(vault) > 1:
            return headers, data
        named = re.escape(name.encode()) + pf.QUERY.encode()
        old = re.sub(rb'(/%s" integrity="sha384-)....' % named, rb"\1AAAA", data)
        assert old != data
        kept = [(k, v) for k, v in headers if k.lower() not in ("cache-control", "pragma", "expires", "etag")]
        return kept + [("Cache-Control", "max-age=600")], old
    vault.other = before
    page.goto("/")
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    ready(page)
    page.wait_for_timeout(600)
    assert loads(vault) == 2
    expect(note(page)).to_have_count(0)


#: The pages for people without an account, each with what shows that it started for a link nobody made.
PUBLIC = {"a file": ("/p/not-a-real-one", "public-link.js", "#notice"),
          "a note": ("/l/not-a-real-one", "note-link.js", "#notice"),
          "an upload": ("/u/not-a-real-one", "upload-link.js", "#notice"),
          "the recording notice": ("/recording", "recording.js", "#levels-section")}


@pytest.mark.parametrize("gone", ["its script", "its stylesheet", "its brand"])
@pytest.mark.parametrize("which", list(PUBLIC))
def test_a_public_page_heals_and_the_vault_was_asked_nothing_before(vault, page, which, gone):
    """What follows the # is there after it, and the load that lacked a file asked nothing about the link."""
    path, script, there = PUBLIC[which]
    name = {"its script": script, "its stylesheet": "public-page.css", "its brand": "brand.js"}[gone]
    vault.leave_out(lambda p: vault.asked.count(path) < 2 and p.endswith("/" + name), "cut")
    page.add_init_script("window.cameWith = location.hash;")
    page.goto(path + "#kept")
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    expect(page.locator(there)).to_be_visible()
    page.wait_for_timeout(600)
    assert vault.asked.count(path) == 2 and page.evaluate("window.cameWith") == "#kept"
    # A note's page reads the key there and takes it out of the address bar.
    assert page.url.endswith(path if which == "a note" else path + "#kept")
    expect(note(page)).to_have_count(0)
    if which != "the recording notice":                           # that one reads what everybody may read
        reload_at = len(vault.asked) - 1 - vault.asked[::-1].index(path)
        link = [i for i, p in enumerate(vault.asked) if "not-a-real-one" in p and p != path]
        assert link and min(link) > reload_at, vault.asked       # the link was looked up only on the reload


@pytest.mark.parametrize("which", list(PUBLIC))
def test_a_public_page_that_has_everything_is_loaded_once(vault, page, which):
    path, _script, there = PUBLIC[which]
    page.goto(path)
    expect(page.locator(there)).to_be_visible()
    page.wait_for_timeout(600)
    assert vault.asked.count(path) == 1
    expect(note(page)).to_have_count(0)


@pytest.mark.parametrize("way", ["closed", "cut", "broken", "refused"])
@pytest.mark.parametrize("path, name", [("/", "calls.css"), ("/l/not-a-real-one", "public-page.css")])
def test_a_stylesheet_the_browser_reports_too_late_is_noticed(vault, page, path, name, way):
    """Safari sends the error after the page has started, not each time. Here it never comes at all."""
    page.add_init_script("""addEventListener('error', (e) => {
        if (e.target.tagName === 'LINK') e.stopImmediatePropagation(); }, true);""")
    vault.leave_out(lambda p: vault.asked.count(path) < 2 and p.endswith("/" + name)
                    and (way != "broken" or vault.asked.count(p) < 2), way)
    page.goto(path)
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    page.wait_for_timeout(600)
    assert vault.asked.count(path) == 2
    expect(note(page)).to_have_count(0)


@pytest.mark.parametrize("which", list(PUBLIC))
def test_a_public_page_whose_file_never_comes_says_so(vault, page, which):
    path, _script, there = PUBLIC[which]
    vault.leave_out(["public-page.css"], "cut")
    page.goto(path)
    expect(note(page)).to_contain_text(SENTENCE)
    expect(page.locator(there)).to_be_visible()                   # and it works as far as it can
    page.wait_for_timeout(1500)
    assert vault.asked.count(path) == 2


def test_a_note_that_opens_once_survives_a_load_that_lacked_a_file(vault, page, admin, links_enabled):  # noqa: F811
    made = admin.post("/note-links", json={"note_id": _mk_note(admin, body="read me once"),
                                           "tag_id": _mk_tag(admin)["id"], "max_uses": 1}).json()
    path = f"/l/{made['token']}"

    def views():
        return next(k["view_count"] for k in admin.get("/note-links").json()["links"] if k["id"] == made["id"])

    vault.leave_out(lambda p: vault.asked.count(path) < 2 and p.endswith("/brand.js"), "cut")
    page.goto(path)
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'")
    expect(page.locator("#reveal-btn")).to_be_visible()
    assert views() == 0
    page.locator("#reveal-btn").click()
    expect(page.locator("#note-body")).to_have_text("read me once")
    assert views() == 1


@pytest.mark.parametrize("path", ["/"] + [path for path, _script, _there in PUBLIC.values()])
def test_it_stands_before_every_other_file_of_the_page(vault, page, path):
    page.goto(path)
    first = page.evaluate("() => document.querySelector('script[src], link[rel=stylesheet]').src")
    assert "/static/js/page-files.js" in first
