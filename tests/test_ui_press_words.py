"""UI: the words of a button are not written under a press (static/js/follow.js, words), on a page of its own.

Safari gives no click where the words under the pointer were written again, the same ones too. So a button's words
are written only where they are other ones, and once the press is over. What writes by itself uses it: the line about
new messages (static/js/live.js) and the tab of a call made small, with its running time (static/js/call_dock.js)."""
import mimetypes
from pathlib import Path
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _press import press

pytestmark = pytest.mark.ui

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "http://words.example"
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>words</title>
<link rel="stylesheet" href="/static/css/calls.css">
<style>body { margin: 0; font-family: sans-serif; height: 100vh; } [hidden] { display: none !important; }
.icon { width: 1em; height: 1em; }</style></head>
<body><button type="button" id="one"><span id="what">Show</span> <span id="many">3 events</span></button>
<p id="beside">nothing pressed here</p><div id="toast-container" style="position:fixed;top:90px;left:9px"></div>
<div class="call-root"><div class="call-mini" id="mini"><button type="button">Mute</button></div></div>
<script src="/static/js/follow.js"></script><script src="/static/js/live.js"></script>
<script src="/static/js/call_dock.js"></script></body></html>"""


@pytest.fixture
def own(page: Page):
    def handle(route):
        path = urlparse(route.request.url).path
        if path == "/":
            route.fulfill(status=200, content_type="text/html", body=PAGE)
        elif path.startswith("/static/") and (ROOT / path[1:]).is_file():
            route.fulfill(status=200, content_type=mimetypes.guess_type(path)[0] or "application/octet-stream",
                          body=(ROOT / path[1:]).read_bytes())
        else:
            route.fulfill(status=404, body="")
    page.route("**/*", handle)
    wrong = []
    page.on("pageerror", lambda e: wrong.append(str(e)))
    page.goto(ORIGIN + "/")
    yield page
    assert not wrong


def _write(page: Page, **said):
    page.evaluate("(said) => Object.entries(said).forEach(([id, words]) => "
                  "Follow.words(document.getElementById(id), words))", said)


def test_words_wait_for_the_end_of_a_press_and_the_last_ones_count(own):
    """Mutations: written at once, only one part of a button kept, or the part beside the pressed one written, which
    moves it: caught."""
    page = own
    many = page.locator("#many")

    def meanwhile():
        _write(page, many="4 events", what="See")
        _write(page, many="5 events", beside="written at once")
        expect(page.locator("#beside")).to_have_text("written at once")
        expect(page.locator("#one")).to_have_text("Show 3 events")
    assert press(page, many, meanwhile)
    expect(page.locator("#one")).to_have_text("See 5 events")


def test_words_said_already_are_not_written_again(own):
    """Whoever pressed on them is not the only one: what is marked on the page stays marked. Mutation: written without
    looking: caught."""
    same = own.evaluate("""() => { const at = document.getElementById('many'), text = at.firstChild;
        Follow.words(at, '3 events'); return at.firstChild === text; }""")
    assert same
    _write(own, many="6 events")
    expect(own.locator("#many")).to_have_text("6 events")


def test_words_that_come_back_during_a_press_leave_it_as_it_was(own):
    """4, then 3 again as at the start: 4 is not what is written in the end."""
    def meanwhile():
        _write(own, many="4 events")
        _write(own, many="3 events")
    assert press(own, own.locator("#many"), meanwhile)
    own.wait_for_timeout(100)
    expect(own.locator("#many")).to_have_text("3 events")


def test_what_the_press_itself_says_is_not_overwritten(own):
    """Mutation: what waited is written although the press wrote something newer (hold): caught."""
    own.evaluate("""() => document.getElementById('one').addEventListener('click', () =>
        Follow.words(document.getElementById('many'), 'none'))""")
    assert press(own, own.locator("#what"), lambda: _write(own, many="4 events"))
    own.wait_for_timeout(100)
    expect(own.locator("#many")).to_have_text("none")


def test_the_line_about_new_messages_opens_as_another_message_comes(own):
    """Mutation: its words written without asking (static/js/live.js, write): caught."""
    say = "(n) => Live.news({ key: 'k', title: 'Ada', text: n + ' new messages', open: () => { window.opened = n; } })"
    own.evaluate(say, 1)
    line = own.locator(".toast-open .toast-message")
    expect(line).to_have_text("1 new messages")
    assert press(own, line, lambda: own.evaluate(say, 2), x=6)
    own.wait_for_function("() => window.opened === 2")


def test_the_tab_of_a_call_opens_it_as_its_time_goes_on(browser):
    """Mutation: the time written without asking (static/js/call_dock.js, drawTab): caught."""
    context = browser.new_context(viewport={"width": 390, "height": 844}, has_touch=True)
    try:
        page = context.new_page()
        page.add_init_script("window.matchMedia = ((real) => (q) => q === '(pointer: coarse)' ? "
                             "{ matches: true, addEventListener() {} } : real.call(window, q))(window.matchMedia);")
        page.route("**/*", lambda route: route.fulfill(
            status=200, content_type="text/html", body=PAGE) if urlparse(route.request.url).path == "/" else
            route.fulfill(status=200, content_type=mimetypes.guess_type(urlparse(route.request.url).path)[0],
                          body=(ROOT / urlparse(route.request.url).path[1:]).read_bytes()))
        page.goto(ORIGIN + "/")
        show = """(time) => CallDock.show('pair', document.getElementById('mini'), { name: 'Bob Stone', initials: 'BS',
            muted: false, lost: false, time, open: () => { window.opened = true; } })"""
        page.evaluate(show, "1:07")
        time = page.locator("#call-tab", has_text="1:07").get_by_text("1:07")
        expect(time).to_be_visible()
        page.wait_for_timeout(600)              # it glides to its place
        assert press(page, time, lambda: page.evaluate(show, "1:08"))
        assert page.evaluate("() => window.opened")
    finally:
        context.close()
