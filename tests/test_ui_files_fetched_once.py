"""The page's own files are fetched once in a release, in a real browser.

Each address carries the checksum of its file, and the vault lets the browser keep what it asked for under the right one
for a year (app/core/page_files.py, scripts/sri.py). What reached the vault is counted by the server that stands in front
of it here. What a browser keeps so long must be right: a file damaged on its way is not one of them.
"""
import base64
import hashlib
import re

import pytest
from playwright.sync_api import expect

import _page_files as pf
from test_ui_page_notices_missing_files import note, ready, vault  # noqa: F401

pytestmark = [pytest.mark.ui]

PAGES = {"the vault": ("/", "#login-form"), "the recording notice": ("/recording", "#always"),
         "a public link": ("/p/not-a-real-one", ".pp-brand")}


@pytest.fixture
def page(vault, browser_type, browser_type_launch_args, tmp_path):  # noqa: F811
    """In a browser with a profile on the disk, as people have: WebKit keeps nothing for another tab without one."""
    context = browser_type.launch_persistent_context(str(tmp_path / "profile"), base_url=vault.url,
                                                     **browser_type_launch_args)
    yield context.new_page()
    vault.over.set()
    context.close()


def _files(vault):  # noqa: F811
    return sorted(path for path in vault.asked if path.startswith("/static/"))


def _visit(page, path, there):  # noqa: F811
    page.goto(path)
    expect(page.locator(there).first).to_be_visible(timeout=20000)
    page.evaluate("() => document.fonts.ready.then(() => 1)")
    page.wait_for_timeout(1500)


@pytest.mark.parametrize("which", list(PAGES))
def test_the_second_visit_asks_for_no_file(vault, page, which, browser_name):  # noqa: F811
    """In the same tab, in another one, and when the page is loaded again, where WebKit asks whether each is still the
    same. Mutation: the address without the checksum: every script and stylesheet is asked about again."""
    path, there = PAGES[which]
    _visit(page, path, there)
    first = _files(vault)
    assert len(first) > 3 and first == sorted(set(first)), "one asked for twice: under two addresses?"
    other = page.context.new_page()
    visits = [lambda: _visit(page, path, there), lambda: _visit(other, path, there), page.reload]
    for visit in visits[:2] if browser_name == "webkit" else visits:
        vault.asked.clear()
        visit()
        page.wait_for_timeout(1000)
        assert vault.asked and _files(vault) == [], _files(vault)


def _earlier(name, change):
    """What an earlier release would have answered: another file, and a page that names it."""
    def answer(path, headers, data):
        if path.endswith("/" + name):
            return headers, change(data)
        if path != "/":
            return headers, data
        return headers, re.sub(rb"(/%s)%s" % (re.escape(name.encode()), pf.QUERY.encode()),
                               lambda m: m[1] + b"?h=" + answer.h, re.sub(
                                   rb'(/%s%s" integrity=")[^"]+' % (re.escape(name.encode()), pf.QUERY.encode()),
                                   lambda m: m[1] + answer.integrity, data))
    return answer


def test_after_an_update_only_what_changed_is_fetched(vault, page, base_url):  # noqa: F811
    """And the page that was open meanwhile still gets a file it asks for late, the new one, which it does not keep."""
    now = page.request.get(base_url + "/static/js/chat.js").body()
    before = now + b"\n// as it was\n"
    old = _earlier("chat.js", lambda _data: before)
    old.h = hashlib.sha384(before).hexdigest()[:16].encode()
    old.integrity = b"sha384-" + base64.b64encode(hashlib.sha384(before).digest())
    vault.other = old
    _visit(page, "/", "#login-form")
    named = page.evaluate("() => document.querySelector('script[src*=\"/chat.js\"]').getAttribute('src')")
    assert named.endswith("?h=" + old.h.decode()) and vault.asked.count("/") == 1
    expect(note(page)).to_have_count(0)

    vault.other = None                                                  # the update
    late = page.evaluate("""async (at) => { const r = await fetch(at, { cache: 'reload' });
        return [r.status, r.headers.get('cache-control'), (await r.text()).length]; }""", named)
    assert late[0] == 200 and late[1] == "private, no-cache, no-transform" and late[2] < len(before), late
    vault.asked.clear()
    _visit(page, "/", "#login-form")
    assert _files(vault) == ["/static/js/chat.js"]
    assert page.evaluate("() => !!window.Chat")
    expect(note(page)).to_have_count(0)
    vault.asked.clear()
    _visit(page, "/", "#login-form")
    assert _files(vault) == []


@pytest.mark.parametrize("name", ["chat.js", "components.css"])
def test_a_file_damaged_on_its_way_is_not_kept(vault, page, name):  # noqa: F811
    """It comes with the vault's word that it may be kept for a year. The page asks for it anew before it loads again, or
    the browser would take its own copy, damaged, for as long as that."""
    vault.leave_out(lambda path: vault.asked.count("/") < 2 and path.endswith("/" + name)
                    and vault.asked.count(path) < 2, "broken")
    page.goto("/")
    page.wait_for_function("() => performance.getEntriesByType('navigation')[0].type === 'reload'", timeout=20000)
    ready(page)
    page.wait_for_timeout(600)
    expect(note(page)).to_have_count(0)
    assert vault.asked.count("/") == 2
    vault.asked.clear()
    _visit(page, "/", "#login-form")
    expect(note(page)).to_have_count(0)
    assert _files(vault) == []
