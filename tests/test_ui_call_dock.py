"""UI: a call made small (static/js/call_dock.js), in a real browser on a page of its own.

On a touch screen it is a tab at the edge of the screen: a tap opens the call; pressed for a second, the tab moves up
and down and to the other side, and stays where it was put, also after the page is loaded again; it covers neither the
top bar nor the main buttons nor the box a message is written in; the keyboard opens and moves it, and it says what it
is. With a mouse, the small window is dragged instead, and keeps its place too.

A call that fills the window keeps the keyboard in it, and so does the page shown on the way into a group call.
"""
import mimetypes
from pathlib import Path
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Browser, Page, expect

pytestmark = pytest.mark.ui

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "http://dock.example"
PHONE = {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True, "device_scale_factor": 2}
LAPTOP = {"viewport": {"width": 1280, "height": 800}}

# The vault's page as far as the tab looks at it: the top bar, a main button in the way on the right, the box a
# message is written in, and the small window of a call.
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>dock</title>
<link rel="stylesheet" href="/static/css/calls.css">
<style>body { margin: 0; font-family: sans-serif; height: 100vh; }
.navbar { position: fixed; top: 0; left: 0; right: 0; height: 56px; background: #ddd; }
.btn-primary { position: fixed; right: 12px; top: 300px; width: 120px; height: 44px; }
.chat-composer { position: fixed; left: 0; right: 0; bottom: 0; height: 70px; background: #eee; }
.icon { width: 1em; height: 1em; } [hidden] { display: none !important; }</style></head>
<body><div class="navbar">bar</div><button class="btn-primary" type="button">New vault</button>
<div class="call-root"><div class="call-mini" id="mini"><span>Bob</span>
<button type="button" id="mute">Mute</button></div></div>
<div class="chat-composer">write</div>
<script src="/static/js/call_dock.js"></script>
<script>
window.opened = 0;
window.info = { name: 'Bob Stone', initials: 'BS', muted: false, lost: false, time: '',
    open: () => { window.opened += 1; } };
window.small = (more) => { Object.assign(window.info, more || {});
    CallDock.show('pair', document.getElementById('mini'), window.info); };
window.small();
</script></body></html>"""


@pytest.fixture
def opened(browser: Browser):
    made = []

    def handle(route):
        path = urlparse(route.request.url).path
        if path == "/":
            route.fulfill(status=200, content_type="text/html", body=PAGE)
        elif path.startswith("/static/") and (ROOT / path[1:]).is_file():
            kind = mimetypes.guess_type(path)[0] or "application/octet-stream"
            route.fulfill(status=200, content_type=kind, body=(ROOT / path[1:]).read_bytes())
        else:
            route.fulfill(status=404, body="")

    def open_on(device):
        context = browser.new_context(base_url=ORIGIN, **device)
        made.append(context)
        context.route("**/*", handle)
        page = context.new_page()
        page.wrong = []
        page.on("pageerror", lambda e: page.wrong.append(str(e)))
        page.goto("/")
        return page

    yield open_on
    for context in made:
        context.close()


def _box(page: Page, what="#call-tab") -> dict:
    return page.locator(what).bounding_box()


def _still(page: Page, what="#call-tab") -> dict:
    """The tab's box, or the small window's, once it stands still (it glides to its place, and grows as it opens)."""
    last = None
    for _ in range(40):
        now = _box(page, what)
        if now == last:
            return now
        last = now
        page.wait_for_timeout(100)
    raise AssertionError(f"{what} never stood still")


def _drag(page: Page, to, hold=1150):
    """Press the middle of the tab for `hold` ms, move to `to`, and let go."""
    box = _still(page)
    at = (box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    if page.context.browser.browser_type.name == "firefox":
        # As a phone, the test's Firefox makes no pointer events of its mouse, as a real one does of a finger.
        page.evaluate(FINGER, [*at, *to, hold])
    else:
        page.mouse.move(*at)
        page.mouse.down()
        page.wait_for_timeout(hold)
        page.mouse.move(*to, steps=6)
        page.mouse.up()
    page.wait_for_timeout(500)


# A finger on the tab from one place to another, held first; the click that ends it goes to what was pressed.
FINGER = """async ([x, y, toX, toY, hold]) => {
    const tab = document.elementFromPoint(x, y).closest('#call-tab');
    const send = (kind, atX, atY, Kind = PointerEvent) => tab.dispatchEvent(new Kind(kind, { bubbles: true,
        cancelable: true, clientX: atX, clientY: atY, pointerId: 7, pointerType: 'touch', isPrimary: true,
        detail: kind === 'click' ? 1 : 0 }));
    send('pointerdown', x, y);
    await new Promise((r) => setTimeout(r, hold));
    for (let i = 1; i <= 6; i++) {
        send('pointermove', x + (toX - x) * i / 6, y + (toY - y) * i / 6);
        await new Promise((r) => setTimeout(r, 16));
    }
    send('pointerup', toX, toY);
    send('click', toX, toY, MouseEvent);
}"""


def _covers(page: Page) -> list:
    """What of the vault's page the tab lies over."""
    return page.evaluate("""() => { const t = document.getElementById('call-tab').getBoundingClientRect();
        return ['.navbar', '.btn-primary', '.chat-composer'].filter((s) => {
            const r = document.querySelector(s).getBoundingClientRect();
            return t.left < r.right && t.right > r.left && t.top < r.bottom && t.bottom > r.top; }); }""")


def test_on_a_phone_the_small_call_is_a_tab_at_the_edge_and_a_tap_opens_it(opened):
    page = opened(PHONE)
    tab = page.locator("#call-tab")
    expect(tab).to_be_visible()
    expect(page.locator("#mini")).to_be_hidden()
    box = _still(page)
    assert box["x"] + box["width"] == 390, "at the right edge"
    assert box["width"] >= 44 and box["height"] >= 44 and box["width"] <= 120, box
    assert "BS" in tab.inner_text()
    expect(tab.locator(".call-tab-muted")).to_be_hidden()
    tab.tap()
    assert page.evaluate("() => window.opened") == 1
    page.evaluate("() => CallDock.clear('pair')")
    expect(tab).to_have_count(0)
    expect(page.locator("#mini")).to_be_visible()
    assert page.wrong == []


def test_the_tab_says_whom_it_is_with_whether_they_are_muted_and_that_the_connection_is_lost(opened):
    page = opened(PHONE)
    tab = page.locator("#call-tab")
    expect(page.get_by_role("button", name="Open the call with Bob Stone", exact=True)).to_be_visible()
    page.evaluate("() => small({ muted: true })")
    expect(tab).to_have_attribute("aria-label", "Open the call with Bob Stone. They are muted")
    expect(tab.locator(".call-tab-muted")).to_be_visible()
    page.evaluate("() => small({ own: true, lost: true, time: '0:07' })")
    expect(tab).to_have_attribute(
        "aria-label", "Open the call with Bob Stone. Your microphone is off. Connection lost, reconnecting")
    expect(tab.locator(".call-lost-spin")).to_be_visible()
    expect(tab.locator(".call-tab-time")).to_have_text("0:07")


def test_a_long_press_moves_the_tab_and_its_place_is_kept_and_a_short_one_does_not_move_it(opened):
    page = opened(PHONE)
    start = _still(page)
    _drag(page, (60, 600), hold=100)                       # a finger that slides over it: neither moved nor opened
    assert _still(page) == start and page.evaluate("() => window.opened") == 0
    _drag(page, (60, 600))
    moved = _still(page)
    assert moved["x"] == 0, "on the other side"
    assert abs(moved["y"] + moved["height"] / 2 - 600) <= 2, moved
    assert page.evaluate("() => window.opened") == 0, "letting go of it opened the call"
    page.reload()
    assert _still(page) == moved
    page.locator("#call-tab").tap()
    assert page.evaluate("() => window.opened") == 1, "a tap after a move opens it"
    assert page.wrong == []


def test_the_tab_covers_neither_the_top_bar_nor_the_main_buttons(opened):
    page = opened(PHONE)
    for to in ((380, 5), (380, 320), (380, 840), (5, 5), (5, 840)):
        _drag(page, to)
        _still(page)
        assert _covers(page) == [], (to, _box(page))
    # A button that appears where it stands: it steps aside, and goes back when the button is gone.
    _drag(page, (380, 500))
    stood = _still(page)
    page.evaluate("() => { document.querySelector('.btn-primary').style.top = '480px'; }")
    page.wait_for_function("(y) => document.getElementById('call-tab').getBoundingClientRect().top !== y",
                           arg=stood["y"])
    _still(page)
    assert _covers(page) == []
    page.evaluate("() => { document.querySelector('.btn-primary').style.top = '300px'; }")
    page.wait_for_timeout(900)
    assert _still(page) == stood


def test_the_keyboard_opens_the_tab_and_moves_it(opened):
    page = opened(PHONE)
    before = _still(page)
    page.locator("#call-tab").focus()
    # Down past the button in the way, all the way to the box a message is written in, and up again.
    page.keyboard.press("ArrowDown")
    lower = _still(page)
    assert lower["y"] >= 344 and _covers(page) == [], lower
    for _ in range(20):
        page.keyboard.press("ArrowDown")
    assert _still(page)["y"] > 600 and _covers(page) == []
    for _ in range(20):
        page.keyboard.press("ArrowUp")
    assert _still(page)["y"] < 120 and _covers(page) == []
    page.keyboard.press("ArrowLeft")
    left = _still(page)
    assert lower["y"] > before["y"] and left["x"] == 0
    page.keyboard.press("Enter")
    assert page.evaluate("() => window.opened") == 1
    page.keyboard.press("Space")
    assert page.evaluate("() => window.opened") == 2
    page.reload()
    assert _still(page) == left


def test_a_place_kept_as_nonsense_is_the_first_place(opened):
    page = opened(PHONE)
    first = _still(page)
    for kept in ("{", '"x"', '{"side":7,"y":"low"}', "null"):
        page.evaluate("(v) => localStorage.setItem('callTabPlace', v)", kept)
        page.reload()
        assert _still(page) == first, kept
    page.evaluate("""() => localStorage.setItem('callTabPlace', '{"side":"left","y":99}')""")
    page.reload()
    assert _still(page)["x"] == 0 and _covers(page) == []


def _drag_window(page: Page, to) -> dict:
    """Take the small window by its name, clear of its round corner, move the mouse to `to`, and let go: where the
    window is once the page has the end of it (Firefox tells the page of its mouse a moment later)."""
    name = page.locator("#mini span").bounding_box()
    page.evaluate("""() => { window.ended = false;
        for (const kind of ['pointerup', 'pointercancel']) document.addEventListener(kind, () => { window.ended = true; },
            { capture: true, once: true }); }""")
    page.mouse.move(name["x"] + 14, name["y"] + 11)
    page.mouse.down()
    page.mouse.move(*to, steps=8)
    page.mouse.up()
    page.wait_for_function("() => window.ended")
    return _still(page, "#mini")


def test_on_a_laptop_the_small_window_is_dragged_and_keeps_its_place(opened):
    page = opened(LAPTOP)
    mini = page.locator("#mini")
    expect(mini).to_be_visible()
    expect(page.locator("#call-tab")).to_have_count(0)
    start = _still(page, "#mini")

    there = _drag_window(page, (300, 300))
    assert there["x"] < 320 and 200 < there["y"] < 320 and there != start
    assert page.evaluate("() => window.opened") == 0
    page.reload()
    again = _still(page, "#mini")
    assert abs(again["x"] - there["x"]) <= 1 and abs(again["y"] - there["y"]) <= 1
    # Never out of the window, nor over the top bar (the test's Firefox tells no page of a mouse let go outside it).
    corner = _drag_window(page, (2, 2))
    assert corner["x"] >= 0 and corner["y"] >= 56, corner
    corner = _drag_window(page, (1277, 797))
    assert corner["x"] + corner["width"] <= 1280 and corner["y"] + corner["height"] <= 800, corner
    # Its buttons are still buttons.
    page.evaluate("() => { document.getElementById('mute').onclick = () => { window.muted = 1; }; }")
    page.click("#mute")
    assert page.evaluate("() => window.muted") == 1 and mini.bounding_box() == corner
    assert page.wrong == []


def test_the_small_window_moves_while_its_words_are_selected(opened):
    """Everything on the page selected, or a sweep over it: Firefox dragged the words, and the window stayed.
    Mutation: the drag of the words let go on: caught in Firefox."""
    page = opened(LAPTOP)
    before = _still(page, "#mini")
    page.evaluate("() => getSelection().selectAllChildren(document.getElementById('mini'))")
    after = _drag_window(page, (300, 300))
    assert after["x"] < 320 and after["y"] < 320, (before, after)
    assert page.wrong == []


# A call that fills the window: a button that is off, one that is not shown, and a choice between them.
FULL = """() => {
    const f = document.createElement('div');
    f.id = 'full'; f.tabIndex = -1;
    for (const [tag, name, how] of [['button', 'off', 'disabled'], ['button', 'first'], ['select', 'middle'],
                                    ['button', 'last'], ['button', 'away', 'hidden']]) {
        const n = document.createElement(tag);
        n.id = name;
        if (how) n[how] = true;
        f.append(n);
    }
    document.body.append(f);
    f.addEventListener('keydown', (e) => { window.took = CallDock.goesRound(e, f); });
    f.focus();
}"""
AT = "() => document.activeElement.id || document.activeElement.className || document.activeElement.tagName"


def _goes(page, *keys):
    out = []
    for key in keys:
        page.keyboard.press(key)
        out.append(page.evaluate(AT))
    return out


def test_the_keyboard_stays_in_a_call_that_fills_the_window(opened):
    """Mutations: backwards from the window itself, or from the last button on, left to the browser: caught."""
    page = opened(LAPTOP)
    page.evaluate(FULL)
    assert _goes(page, "Shift+Tab", "Tab", "Shift+Tab", "Shift+Tab") == ["last", "first", "last", "middle"]
    assert _goes(page, "Tab", "Tab", "Tab", "Tab") == ["last", "first", "middle", "last"]
    assert page.evaluate("() => window.took")
    page.keyboard.press("a")
    assert not page.evaluate("() => window.took"), "another key is the call's own"
    # Nothing to go to: it stays on the window.
    page.evaluate("() => { document.querySelectorAll('#full > *').forEach((n) => { n.disabled = true; });"
                  " document.getElementById('full').focus(); }")
    assert _goes(page, "Tab", "Shift+Tab") == ["full", "full"]
    assert page.wrong == []


def test_the_keyboard_stays_in_the_page_on_the_way_into_a_group_call(opened):
    """Until somebody is heard, the vault behind it cannot be used. Mutation: the keys not looked at there: caught."""
    page = opened(LAPTOP)
    page.add_script_tag(url="/static/js/call_waiting.js")
    page.evaluate("""() => { const nothing = () => {};
        window.view = new CallWaiting.View({ title: 'Group call', initials: 'AL', again: nothing, goIn: nothing,
            mute: nothing, camera: nothing, leave: nothing }); }""")
    box = page.get_by_role("dialog", name="Joining the group call")
    expect(box).to_be_focused()
    expect(box).to_have_attribute("aria-modal", "true")
    inside = "() => !!document.activeElement.closest('.call-waiting')"
    # Before the microphone is given there is one button, Leave; then there are three.
    for _ in range(3):
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.activeElement.title") == "Leave"
    # The picture is not what is looked at, and Safari's engine under test ends at a stream with nothing in it.
    page.evaluate("() => { Object.defineProperty(view.video, 'srcObject', { value: null, writable: true });"
                  " view.shows({ local: {}, muted: false, camOn: false, picture: true }); }")
    seen = []
    for key in ["Tab"] * 4 + ["Shift+Tab"] * 4:
        page.keyboard.press(key)
        assert page.evaluate(inside)
        seen.append(page.evaluate("() => document.activeElement.title"))
    assert seen == ["Mute", "Turn the camera on", "Leave", "Mute", "Leave", "Turn the camera on", "Mute", "Leave"]
    assert page.wrong == []
