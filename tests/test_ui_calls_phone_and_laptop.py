"""UI: a call between a phone and a laptop, in two-person calls (static/js/calls.js) and group calls
(static/js/group_calls.js). Real browsers with a fake microphone and camera; the phone is a phone-sized page with
touch, held upright or sideways:

  * pressing the microphone or camera button leaves the call's window as it is, the same window, never faded: a
    window made anew fades in from nothing, and the chat behind showed through at each press; opened again from the
    small window, it is a new window and fades in once;
  * the call's time is the same on both sides, counted from when the vault noted the call answered (a group call:
    begun), whatever each device's own clock says and however long each took to connect or to join, also once a
    device's clock is set right between two calls;
  * a phone held upright asks for its camera by height only, in no shape (asked for a wide picture, it cuts its upright
    one to a wide one, which looks zoomed in); its upright picture is shown whole on the laptop;
  * a phone held sideways sees a screen shown from the laptop whole and large, with nothing of the call over it; a
    window too short for the call's buttons in a column scrolls them, and cuts off neither them nor what is beside them;
  * in a group call, a picture fills its tile when the two have the same orientation and is shown whole when they
    differ; a phone held upright puts the tiles one under another, so a laptop's picture fills each across the phone;
    a tap shows a picture whole;
  * each side sends its voice in a stream apart from its picture's, so a picture late on a slow upload never holds
    the voice back with it; a camera's picture is sent within limits (smaller from a phone, not from a tablet), as
    the browser's own report of what it sends says too, and a screen as it is;
  * nothing of this writes an error to the console.
"""
import time

import pytest
from playwright.sync_api import Page, expect

from conftest import BASE_URL
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls import TRACKS, _connected, _conversation, _open_conversation, media_browser, pair  # noqa: F401
from test_ui_group_calls import _open, browsers, trio  # noqa: F401
from test_ui_group_calls_setup import _connected_within, _team

pytestmark = pytest.mark.ui

LAPTOP = {"viewport": {"width": 1280, "height": 800}}
PHONE_UPRIGHT = {"viewport": {"width": 390, "height": 844}, "is_mobile": True, "has_touch": True,
                 "device_scale_factor": 2}
TABLET_UPRIGHT = {"viewport": {"width": 820, "height": 1180}, "is_mobile": True, "has_touch": True,
                  "device_scale_factor": 2}
PHONE_SIDEWAYS = {"viewport": {"width": 844, "height": 390}, "is_mobile": True, "has_touch": True,
                  "device_scale_factor": 2}
# Sideways, with less height still, as with the browser's own bar showing. A browser run with no window has no such
# bar, so this is a shorter window and no more: the call's window taking the height the bar leaves is not tried here.
PHONE_SIDEWAYS_SHORT = {"viewport": {"width": 780, "height": 330}, "is_mobile": True, "has_touch": True,
                        "device_scale_factor": 2}

# The video this page asks the browser for, each time it asks for a camera.
CAMERA_ASKED = """(() => {
    window.__cameraAsked = [];
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => {
        if (c && c.video) window.__cameraAsked.push(JSON.parse(JSON.stringify(c.video)));
        return real(c);
    };
})();"""

# A phone held upright: its camera gives an upright picture (360 by 640, moving).
UPRIGHT_PICTURE = """(() => {
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => {
        const s = await real(c);
        if (!c || !c.video) return s;
        const canvas = Object.assign(document.createElement('canvas'), { width: 360, height: 640 });
        const g = canvas.getContext('2d');
        let n = 0;
        setInterval(() => {
            n += 1;
            g.fillStyle = `hsl(${(n * 7) % 360} 60% 45%)`;
            g.fillRect(0, 0, 360, 640);
            g.fillStyle = '#fff';
            g.fillRect(40, (n * 9) % 600, 280, 40);
        }, 66);
        const picture = canvas.captureStream(15).getVideoTracks()[0];
        s.getVideoTracks().forEach((t) => { s.removeTrack(t); t.stop(); });
        s.addTrack(picture);
        return s;
    };
})();"""

# A laptop's camera that gives a picture larger than the most it is sent at: 1920 by 1080, moving, 30 frames a second.
FULL_HD_PICTURE = """(() => {
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => {
        const s = await real(c);
        if (!c || !c.video) return s;
        const canvas = Object.assign(document.createElement('canvas'), { width: 1920, height: 1080 });
        const g = canvas.getContext('2d');
        let n = 0;
        setInterval(() => {
            n += 1;
            g.fillStyle = `hsl(${(n * 7) % 360} 60% 45%)`;
            g.fillRect(0, 0, 1920, 1080);
            g.fillStyle = '#fff';
            g.fillRect((n * 23) % 1800, 200, 120, 680);
        }, 33);
        const picture = canvas.captureStream(30).getVideoTracks()[0];
        s.getVideoTracks().forEach((t) => { s.removeTrack(t); t.stop(); });
        s.addTrack(picture);
        return s;
    };
})();"""

# This device's own clock runs 2.6 s ahead.
CLOCK_AHEAD = """(() => {
    const real = Date.now.bind(Date);
    Date.now = () => real() + 2600;
})();"""

# This device's own clock, off by window.__shift ms: 3 s behind until a test sets it right.
CLOCK_SET_LATER = """(() => {
    window.__shift = -3000;
    const real = Date.now.bind(Date);
    Date.now = () => real() + window.__shift;
})();"""

# The device's clock set right (as a phone does when its network tells it the time), and how long a reading of the
# vault's clock counts on the page shortened from two minutes to two seconds, so the test need not wait as long.
SET_RIGHT = """(where) => {
    window.__shift = 0;
    (where === 'group' ? window.GroupCalls : window.Calls)._state.clockWindowMs = 2000;
}"""

# Watches the call's window from now on, frame by frame: the least opacity it shows, and whether it stays the same one.
WATCH = """(selector) => {
    const w = window.__watch = { node: document.querySelector(selector), least: 1, on: true };
    const look = () => {
        const now = document.querySelector(selector);
        if (now) w.least = Math.min(w.least, Number(getComputedStyle(now).opacity));
        if (w.on) requestAnimationFrame(look);
    };
    requestAnimationFrame(look);
}"""
WATCHED = """(selector) => {
    const w = window.__watch;
    w.on = false;
    return { same: document.querySelector(selector) === w.node, least: w.least };
}"""

# Where a picture is seen in its element (shown whole, the part of the element it fills), and what of the page is
# over it: the topmost element at 81 points across the picture (6 pixels in from its edges, inside the rounded
# corners of the picture's box), other than the picture itself and its own name.
SEEN = """(selector) => {
    const v = document.querySelector(selector);
    if (!v || !v.videoWidth) return { error: 'no picture' };
    const r = v.getBoundingClientRect();
    const k = v.videoWidth / v.videoHeight;
    const fit = getComputedStyle(v).objectFit;
    let w = r.width, h = r.height;
    if (fit === 'contain') { if (w / h > k) w = h * k; else h = w / k; }
    const x0 = r.left + (r.width - w) / 2, y0 = r.top + (r.height - h) / 2;
    const over = [];
    for (let i = 0; i <= 8; i++) for (let j = 0; j <= 8; j++) {
        const x = x0 + 6 + (w - 12) * i / 8, y = y0 + 6 + (h - 12) * j / 8;
        const top = document.elementFromPoint(x, y);
        if (top === v || (top && top.closest('.group-call-cap'))) continue;
        const name = !top ? 'off the page'
            : (typeof top.className === 'string' && top.className ? top.className : top.tagName);
        if (!over.includes(name)) over.push(name);
    }
    return { fit, picture: [v.videoWidth, v.videoHeight], box: [x0, y0, w, h].map(Math.round),
             page: [innerWidth, innerHeight], over };
}"""

# What the two-person call's picture line sends: the browser's way of giving way under strain, its encodings (the
# most bits and frames a second, and how far its size is cut), and the short side of the picture given to it.
SENT = """() => {
    const s = window.Calls._state.call.pc.getSenders().find((x) => x.track && x.track.kind === 'video');
    if (!s) return null;
    const p = s.getParameters();
    const set = s.track.getSettings();
    return { preference: p.degradationPreference || null, encoding: (p.encodings || [])[0] || {},
             short: Math.min(set.width || 0, set.height || 0), screen: s.track.contentHint === 'detail' };
}"""

# A camera's picture is being sent (not a screen), as the page set its line to send one.
CAMERA_SENT = f"() => {{ const x = ({SENT})(); return !!x && x.preference === 'balanced' && !x.screen; }}"

# What the browser reports the two-person call's picture line sends: the size of the frames it encodes, the frames a
# second, the bits a second it aims at, and how many frames it has sent.
OUT = """async () => {
    let o = null;
    (await window.Calls._state.call.pc.getStats()).forEach((r) => {
        if (r.type === 'outbound-rtp' && r.kind === 'video') o = r;
    });
    return o && { size: [o.frameWidth || 0, o.frameHeight || 0], fps: o.framesPerSecond || 0,
                  target: o.targetBitrate || 0, sent: o.framesSent || 0 };
}"""

# The stream each line of a connection sends in, as the page's own description of the connection says it: pairs of
# the line's kind (audio, video, application) and its stream's id (none for a line with no stream). A function of a
# connection, as the page names it; for each connection of the call.
STREAMS = """(where) => {
    const calls = where === 'group'
        ? Array.from(window.GroupCalls._state.call.people.values(), (p) => p.pc)
        : [window.Calls._state.call.pc];
    return calls.map((pc) => pc.localDescription.sdp.split('\\r\\nm=').slice(1)
        .map((m) => [m.split(' ')[0], (m.match(/a=msid:(\\S+)/) || [])[1] || null]));
}"""


def _page(browser, user, errors, device=LAPTOP, init=()) -> Page:
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"], **device)
    for script in (TRACKS,) + tuple(init):
        ctx.add_init_script(script)
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(f"{user['_username']}: {m.text}")
            if m.type == "error" and "Failed to load resource" not in m.text else None)
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    page.wait_for_timeout(800)
    return page


def _open_here(page: Page, conversation_id: str, title: str):
    """Opens a conversation on a phone-sized page (its menu folded away), as a link to it would."""
    page.evaluate("(id) => { window.Chat.want(id); document.getElementById('nav-chats').click(); }", conversation_id)
    expect(page.locator(".chat-head-title")).to_have_text(title, timeout=10000)


def _video_call(laptop: Page, phone: Page, phone_user):
    """The laptop rings the phone with video; the phone answers with video. Returns when the phone's answer came back
    (by this computer's clock, the vault's too)."""
    _open_conversation(laptop, phone_user["_username"])
    laptop.locator("#chat-main-head .chat-call-btn[data-call=video]").click()
    card = phone.locator(".call-incoming")
    expect(card).to_contain_text("Incoming video call", timeout=10000)
    with phone.expect_response(lambda r: r.url.endswith("/answer"), timeout=15000) as out:
        card.get_by_role("button", name="Accept with video", exact=True).click()
    assert out.value.status == 200, out.value.status
    return time.time()


def _seconds(text: str) -> int:
    total = 0
    for part in text.strip().split(":"):
        total = total * 60 + int(part)
    return total


def _same_time(shown, since, samples=20):
    """Each page shows the call's time since ``since`` (this computer's clock, the vault's too), and both show the
    same second nearly always. ``shown``: (page, selector) pairs."""
    same = 0
    for _ in range(samples):
        seen = []
        for page, selector in shown:
            at = time.time()
            text = page.locator(selector).inner_text()
            seconds = _seconds(text)
            # The page counts from the vault's moment, read a tenth of a second at most late, less how long a record
            # took to reach it; ``since`` is when this computer heard of that moment, a little after it.
            assert at - since - 1.6 <= seconds <= at - since + 0.9, (text, round(at - since, 2))
            seen.append(seconds)
        assert max(seen) - min(seen) <= 1, seen
        same += len(set(seen)) == 1
        shown[0][0].wait_for_timeout(150)
    assert same >= samples * 0.6, f"the same second on both pages in {same} of {samples} readings"


def _press_and_watch(page: Page, selector: str, button: str) -> dict:
    # The window has finished opening (it fades in as it opens): what is watched is the press alone.
    page.wait_for_function("(s) => { const n = document.querySelector(s); return !!n && !n.getAnimations().length; }",
                           arg=selector, timeout=5000)
    page.evaluate(WATCH, selector)
    page.locator(selector).get_by_role("button", name=button, exact=True).click()
    page.wait_for_timeout(450)
    return page.evaluate(WATCHED, selector)


# --------------------------------------------------------------------------------------------- two-person calls


def test_pressing_the_microphone_or_camera_leaves_the_call_window_as_it_is(media_browser, pair):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT)
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    for page in (a, b):
        for button in ("Mute", "Unmute", "Turn camera off", "Turn camera on"):
            seen = _press_and_watch(page, ".call-stage", button)
            assert seen == {"same": True, "least": 1}, (button, seen)
    # The small window too.
    a.locator(".call-stage").get_by_role("button", name="Shrink the call").click()
    expect(a.locator(".call-mini")).to_be_visible(timeout=5000)
    for button in ("Mute", "Unmute"):
        seen = _press_and_watch(a, ".call-mini", button)
        assert seen == {"same": True, "least": 1}, (button, seen)
    # Opening it again fades it in once: a new window, not the small one's, that fades in from nothing.
    a.evaluate(WATCH, ".call-stage")
    a.evaluate("() => { window.__fades = 0; document.addEventListener('animationstart', (e) => {"
               " if (e.animationName === 'call-in' && e.target.matches('.call-stage')) window.__fades += 1;"
               " }, true); }")
    a.locator(".call-mini").get_by_role("button", name="Open the call").click()
    expect(a.locator(".call-stage")).to_be_visible(timeout=5000)
    a.wait_for_function("() => { const n = document.querySelector('.call-stage');"
                        " return !!n && !n.getAnimations().length; }", timeout=5000)
    a.wait_for_timeout(300)
    seen = a.evaluate(WATCHED, ".call-stage")
    assert seen["same"] is False and seen["least"] < 0.9 and a.evaluate("() => window.__fades") == 1, seen
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def test_both_sides_show_the_same_call_time_whatever_their_clocks_and_connections(media_browser, pair):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT, (CLOCK_AHEAD,))
    # The laptop's setup messages are held 4 s after the answer: the pair connects that much later than answered.
    held, hold = [], [True]
    a.route("**/chat/calls/*/signal", lambda route: held.append(route) if hold[0] else route.continue_())
    since = _video_call(a, b, bob)
    a.wait_for_timeout(4000)
    hold[0] = False
    for route in held:
        route.continue_()
    _connected(a)
    _connected(b)
    _same_time([(a, "#call-status"), (b, "#call-status")], since)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def test_a_clock_set_right_after_a_call_shows_the_same_call_time_in_the_next(media_browser, pair):  # noqa: F811
    """bob's phone's clock runs 3 s behind in a first call, then is set right. In the next call, both sides show the
    same call time: the page keeps the vault's clock as read over its last two minutes (shortened here), so the
    readings from before the step count no more."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT, (CLOCK_SET_LATER,))
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    b.evaluate(SET_RIGHT, "two")
    b.wait_for_timeout(3000)
    since = _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    _same_time([(a, "#call-status"), (b, "#call-status")], since)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def test_a_phone_held_upright_asks_for_its_camera_in_no_shape_and_is_shown_whole(media_browser, pair):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors, LAPTOP, (CAMERA_ASKED,))
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT, (CAMERA_ASKED, UPRIGHT_PICTURE))
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    # The phone: by height only. The laptop: a wide picture, as before.
    for asked in b.evaluate("() => window.__cameraAsked"):
        assert "height" in asked and "width" not in asked and "aspectRatio" not in asked, asked
    for asked in a.evaluate("() => window.__cameraAsked"):
        assert asked["width"]["ideal"] > asked["height"]["ideal"], asked
    # The laptop shows the phone's upright picture whole, with nothing over it.
    a.wait_for_function("() => { const v = document.getElementById('call-remote-video');"
                        " return v && v.videoHeight > v.videoWidth; }", timeout=15000)
    seen = a.evaluate(SEEN, "#call-remote-video")
    assert seen["fit"] == "contain" and seen["over"] == [], seen
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


@pytest.mark.parametrize("device", [PHONE_SIDEWAYS, PHONE_SIDEWAYS_SHORT, PHONE_UPRIGHT],
                         ids=["sideways", "short sideways", "upright"])
def test_a_phone_sees_a_screen_shown_whole_and_large(media_browser, pair, device):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, device)
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    a.locator(".call-stage").get_by_role("button", name="Show your screen").click()
    b.wait_for_function("() => { const v = document.getElementById('call-remote-video');"
                        " return v && v.classList.contains('is-screen') && !v.hidden && v.videoWidth > 0; }",
                        timeout=15000)
    b.wait_for_timeout(500)
    seen = b.evaluate(SEEN, "#call-remote-video")
    assert seen["fit"] == "contain" and seen["over"] == [], seen
    x, y, w, h = seen["box"]
    page_w, page_h = seen["page"]
    assert x >= 0 and y >= 0 and x + w <= page_w and y + h <= page_h, seen
    # Large: as wide as the page, or most of its height.
    assert w >= 0.9 * page_w or h >= 0.6 * page_h, seen
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


# Each of the call's buttons, scrolled into view: where it is, and whether it is the topmost thing at its middle.
REACHED = """() => Array.from(document.querySelectorAll('.call-stage .call-controls .call-btn'))
    .filter((b) => b.offsetParent !== null).map((b) => {
        b.scrollIntoView({ block: 'nearest', inline: 'nearest' });
        const r = b.getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return { name: b.getAttribute('aria-label'), box: [r.left, r.top, r.right, r.bottom].map(Math.round),
                 hit: !!top && b.contains(top) };
    })"""

# How the call's buttons stand: the left edge of each one shown, and whether their row (a column, sideways) scrolls.
COLUMN = """() => {
    const c = document.querySelector('.call-stage .call-controls');
    const lefts = Array.from(c.querySelectorAll('.call-btn')).filter((b) => b.offsetParent !== null)
        .map((b) => Math.round(b.getBoundingClientRect().left));
    return { lefts, overflow: getComputedStyle(c).overflowY, more: c.scrollHeight - c.clientHeight };
}"""

# Where an element is, and whether it is the topmost thing at its middle and at its four corners (6 points in, past a
# rounded corner). With a text, the line said to this person says it while it is measured, and nothing again after.
WHOLE = """([selector, text]) => {
    const n = document.querySelector(selector);
    const was = n.textContent;
    if (text) n.textContent = text;
    const r = n.getBoundingClientRect();
    const at = [[r.left + r.width / 2, r.top + r.height / 2], [r.left + 6, r.top + 6], [r.right - 6, r.top + 6],
                [r.left + 6, r.bottom - 6], [r.right - 6, r.bottom - 6]];
    const hit = at.every(([x, y]) => { const top = document.elementFromPoint(x, y); return !!top && n.contains(top); });
    if (text) n.textContent = was;
    return { box: [r.left, r.top, r.right, r.bottom].map(Math.round), hit };
}"""


def _inside(seen: dict, width: int, height: int) -> None:
    left, top, right, bottom = seen["box"]
    assert seen["hit"] and 0 <= left < right <= width and 0 <= top < bottom <= height, seen


def test_a_window_too_short_for_the_call_buttons_scrolls_them_and_cuts_nothing_off(media_browser, pair):  # noqa: F811
    """A window held sideways with less height than the call's buttons take in one column (a phone's split screen,
    800 by 180 here): the buttons stay in one column, a button wide, which scrolls (not wrapped into a second column
    that takes room from the picture), and each button can be brought into the window at its full size; the line
    said to this person and the devices menu, beside the column, are shown whole."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT)
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    a.set_viewport_size({"width": 800, "height": 180})
    a.wait_for_timeout(300)
    column = a.evaluate(COLUMN)
    # One column, a button wide (the picture keeps its room), that scrolls: not wrapped into a second column.
    assert len(set(column["lefts"])) == 1 and column["overflow"] in ("auto", "scroll") and column["more"] > 0, column
    buttons = a.evaluate(REACHED)
    assert len(buttons) == 5, buttons
    for seen in buttons:
        _inside(seen, 800, 180)
        left, top, right, bottom = seen["box"]
        assert right - left >= 43 and bottom - top >= 43, seen
    _inside(a.evaluate(WHOLE, ["#call-hint", "Your connection cannot carry your picture well"]), 800, 180)
    devices = a.locator(".call-stage").get_by_role("button", name="Microphone, camera and speaker")
    devices.click()
    expect(a.locator("#call-devices")).to_be_visible(timeout=5000)
    _inside(a.evaluate(WHOLE, ["#call-devices", ""]), 800, 180)
    devices.click()
    expect(a.locator("#call-devices")).to_have_count(0, timeout=5000)
    a.set_viewport_size(LAPTOP["viewport"])
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def _voice_apart(page: Page, where: str) -> None:
    """Each connection of the page's call sends its voice and its picture, each in a stream, and not the same one."""
    for lines in page.evaluate(STREAMS, where):
        streams = dict(lines)
        assert streams.get("audio") and streams.get("video") and streams["audio"] != streams["video"], lines


def test_the_voice_goes_in_a_stream_of_its_own_so_a_late_picture_never_holds_it_back(media_browser, pair):  # noqa: F811
    """A browser keeps the sound and the picture of one stream in step. On a slow upload the picture waits to be sent,
    and the voice waited with it: measured on a 0.8 Mbit/s upload (60 ms, 2 % lost), the camera within a phone's
    limits, the voice came 0.17 s late in the middle either way, but in the picture's stream one beep in six came over
    0.25 s late (up to 0.4 s, while the picture was not yet lowered), in a stream of its own none. The picture then
    shows up to about 0.1 s after its sound (see the design notes)."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT)
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    for page in (a, b):
        _voice_apart(page, "two")
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    assert errors == [], errors


def _within(sent: dict, most_bits: int, most_frames: int, most_lines: int) -> None:
    """A camera's picture sent within its limits (a step of the quality reading may have lowered it further)."""
    enc = sent["encoding"]
    assert sent["preference"] == "balanced" and not sent["screen"], sent
    assert 0 < enc.get("maxBitrate", 0) <= most_bits and 0 < enc.get("maxFramerate", 0) <= most_frames, sent
    assert sent["short"] / enc.get("scaleResolutionDownBy", 1) <= most_lines + 0.5, sent


def _sends_within(page: Page, most_bits: int, most_frames: int, most_lines: int) -> None:
    """What the browser reports it sends, read three times a second apart once it has sent two seconds of frames: a
    picture of no more than ``most_lines`` on its short side, no more than ``most_frames`` a second (two over, as a
    second's count can run), aiming at no more than ``most_bits`` a second. The page's own settings say what it asked
    for; this says the browser does it."""
    out = None
    for _ in range(60):
        out = page.evaluate(OUT)
        if out and out["sent"] > 60 and out["size"][1] > 0:
            break
        page.wait_for_timeout(250)
    assert out and out["sent"] > 60, out
    for _ in range(3):
        out = page.evaluate(OUT)
        assert 0 < min(out["size"]) <= most_lines and out["fps"] <= most_frames + 2, out
        assert out["target"] <= most_bits * 1.05, out
        page.wait_for_timeout(1000)


def test_a_camera_is_sent_within_its_limits_and_a_screen_as_it_is(media_browser, pair):  # noqa: F811
    """A camera's picture sent at no more than 480 lines, 0.8 Mbit/s and 24 frames a second from a phone (720 lines,
    1.5 Mbit/s and 30 from a laptop) leaves a slow upload room for the voice, and the browser need not lower it on
    its own: measured on a 1.5 Mbit/s upload, the phone's picture then stayed at 480 lines and 24 frames a second
    where without limits it went up and down between 90 and 720 lines, and its voice came about 0.12 s late in place
    of 0.25 s. The laptop's camera here gives 1080 lines, so its picture is sent smaller. A screen shown is sent as
    the browser sends one (keeping its size), and the camera's limits come back when it stops."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors, LAPTOP, (FULL_HD_PICTURE,))
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT)
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    for page in (a, b):
        page.wait_for_function(CAMERA_SENT, timeout=10000)
    _within(b.evaluate(SENT), 800000, 24, 480)
    sent = a.evaluate(SENT)
    _within(sent, 1500000, 30, 720)
    assert sent["short"] == 1080 and sent["encoding"].get("scaleResolutionDownBy", 1) >= 1.5, sent
    _sends_within(b, 800000, 24, 480)
    _sends_within(a, 1500000, 30, 720)
    a.locator(".call-stage").get_by_role("button", name="Show your screen").click()
    a.wait_for_function(f"() => {{ const x = ({SENT})(); return !!x && x.screen"
                        " && x.preference === 'maintain-resolution'; }", timeout=10000)
    shown = a.evaluate(SENT)
    assert "maxBitrate" not in shown["encoding"] and shown["encoding"].get("scaleResolutionDownBy", 1) == 1, shown
    a.locator(".call-stage").get_by_role("button", name="Stop showing your screen").click()
    a.wait_for_function(CAMERA_SENT, timeout=10000)
    _within(a.evaluate(SENT), 1500000, 30, 720)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    assert errors == [], errors


def test_a_tablet_asks_for_its_camera_as_a_phone_does_and_sends_it_as_a_laptop_does(media_browser, pair):  # noqa: F811
    """A tablet has a touch screen, as a phone has: held upright its camera gives an upright picture, so it asks for it
    by height only. Its upload is not a phone's, and the phone's lower limits were measured on a phone's upload: a
    tablet sends its camera at a laptop's limits."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, TABLET_UPRIGHT, (CAMERA_ASKED,))
    _video_call(a, b, bob)
    _connected(a)
    _connected(b)
    b.wait_for_function(CAMERA_SENT, timeout=10000)
    asked = b.evaluate("() => window.__cameraAsked")
    assert asked and all("height" in x and "width" not in x for x in asked), asked
    sent = b.evaluate(SENT)
    _within(sent, 1500000, 30, 720)
    assert sent["encoding"]["maxBitrate"] > 800000 and sent["encoding"]["maxFramerate"] > 24, sent
    _sends_within(b, 1500000, 30, 720)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def _covers_a_corner(page: Page, small: str, width: int, height: int, tall: float = 0.62):
    """The call made small leaves most of the window free, and can be dragged out of the way with the mouse. ``tall``:
    the share of the window's height it may take."""
    page.set_viewport_size({"width": width, "height": height})
    frame = page.locator(small)
    page.wait_for_function("(s) => !document.querySelector(s).getAnimations().length", arg=small, timeout=5000)
    page.wait_for_timeout(300)
    box = frame.bounding_box()
    assert box["x"] >= 0 and box["y"] >= 0, (width, height, box)
    assert box["x"] + box["width"] <= width and box["y"] + box["height"] <= height, (width, height, box)
    assert box["width"] <= 361 and box["height"] <= tall * height, (width, height, box)
    shares = box["width"] * box["height"] / (width * height)
    assert shares <= 0.45, f"{width}x{height}: the call covers {shares:.0%} of the window"
    # Nothing of its own buttons is cut off. All looked at in one moment: one that is there only while the connection is
    # looked for may go between two questions.
    box, *buttons = frame.evaluate("""(f) => [f, ...f.querySelectorAll('button, [role=button]')].map((e) => {
        const { x, y, width, height } = e.getBoundingClientRect(); return { x, y, width, height }; })
        .filter((r) => r.width)""")
    assert len(buttons) >= 3, (width, height, buttons)
    for b in buttons:
        assert b["y"] >= box["y"], (width, height, b, box)
        assert b["y"] + b["height"] <= box["y"] + box["height"] + 1, (width, height, b, box)
        assert b["x"] >= box["x"] and b["x"] + b["width"] <= box["x"] + box["width"] + 1, (width, height, b, box)
    grip = page.evaluate("""(s) => { const f = document.querySelector(s), r = f.getBoundingClientRect();
        for (let y = r.top + 6; y < r.bottom - 6; y += 6) for (let x = r.left + 6; x < r.right - 6; x += 6) {
            const at = document.elementFromPoint(x, y);
            if (at && f.contains(at) && !at.closest('button, select, input, a')) return [x, y]; } }""", small)
    page.mouse.move(*grip)
    page.mouse.down()
    page.mouse.move(grip[0] - 60, grip[1] - 50, steps=5)
    page.mouse.move(2, 60, steps=5)
    page.mouse.up()
    page.wait_for_timeout(200)
    moved = frame.bounding_box()
    assert (moved["x"], moved["y"]) != (box["x"], box["y"]) and moved["x"] <= 20, (width, height, box, moved)
    page.evaluate("() => localStorage.removeItem('callWindowPlace')")


def test_a_call_made_small_covers_a_corner_of_a_narrow_or_a_zoomed_window(media_browser, pair):  # noqa: F811
    """At 640 by 400 (a laptop's window at 200 %) it took the whole window, its top off the screen, and could not be
    dragged away. It is a dialog only while it fills the window."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, PHONE_UPRIGHT)
    _video_call(a, b, bob)
    _connected(a)
    stage = a.locator(".call-stage")
    expect(stage).to_have_attribute("role", "dialog")
    expect(stage).to_have_attribute("aria-modal", "true")
    stage.get_by_role("button", name="Shrink the call").click()
    small = a.locator(".call-mini")
    expect(small).to_be_visible(timeout=5000)
    expect(small).to_have_attribute("role", "region")
    assert small.get_attribute("aria-modal") is None
    for size in ((1280, 800), (641, 400), (640, 400), (500, 700)):
        _covers_a_corner(a, ".call-mini", *size)
    a.set_viewport_size(LAPTOP["viewport"])
    small.get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


# --------------------------------------------------------------------------------------------- group calls


def _group(made, people, errors, phone_device, phone_init=(), laptop_init=(), video=True):
    """ada starts a group call on a laptop; bob is the phone, not yet joined. Returns (laptop, phone, since):
    ``since`` is when the vault noted the call begun (by this computer's clock, the vault's too)."""
    ada, bob, _ = people
    title, cid = _team(people)
    a = _page(made[0], ada, errors, LAPTOP, laptop_init)
    b = _page(made[1], bob, errors, phone_device, phone_init)
    _open(a, title)
    _open_here(b, cid, title)
    with a.expect_response(lambda r: r.url.endswith("/group-call") and r.request.method == "POST",
                           timeout=15000) as out:
        a.locator(".group-call-start-btn", has_text="With video" if video else "Start a group call").click()
    assert out.value.status in (200, 201), out.value.status
    since = time.time()
    expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
    return a, b, since


def _join(phone: Page, video=True):
    card = phone.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join with video" if video else "Join", exact=True).click()
    expect(phone.locator(".group-call-stage")).to_be_visible(timeout=15000)


def test_pressing_the_microphone_or_camera_leaves_the_group_call_window_as_it_is(browsers, trio):  # noqa: F811
    errors = []
    a, b, _ = _group(browsers, trio, errors, PHONE_UPRIGHT)
    _join(b)
    _connected_within([a, b], 30)
    for page in (a, b):
        for button in ("Mute", "Unmute", "Turn the camera off", "Turn the camera on"):
            seen = _press_and_watch(page, ".group-call-stage", button)
            assert seen == {"same": True, "least": 1}, (button, seen)
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_a_group_call_made_small_covers_a_corner_of_a_narrow_or_a_zoomed_window(browsers, trio):  # noqa: F811
    errors = []
    a, b, _ = _group(browsers, trio, errors, PHONE_UPRIGHT)
    _join(b)
    _connected_within([a, b], 30)
    a.locator(".group-call-stage").get_by_role("button", name="Make the call small").click()
    expect(a.locator(".group-call-stage.is-mini")).to_be_visible(timeout=5000)
    for size in ((1280, 800), (641, 400), (640, 400), (500, 700)):
        _covers_a_corner(a, ".group-call-stage.is-mini", *size, tall=0.66)
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_a_group_call_keeps_the_keyboard_while_it_fills_the_window(browsers, trio):  # noqa: F811
    """Tab went on into the vault behind it, which nobody sees; and its button said "Make the call small" also while it
    was small. Mutations: the keys not looked at, looked at while small too, the name kept, the focus not taken as it
    opens: caught."""
    errors = []
    a, b, _ = _group(browsers, trio, errors, PHONE_UPRIGHT)
    _join(b)
    _connected_within([a, b], 30)
    stage = a.locator(".group-call-stage")
    inside = "() => !!document.activeElement.closest('.group-call-stage')"
    expect(stage).to_have_attribute("aria-modal", "true")
    expect(stage).to_have_attribute("role", "dialog")
    expect(stage.get_by_role("button", name="Leave the call")).to_be_focused()
    seen = set()
    for key in ["Tab"] * 8 + ["Shift+Tab"] * 8:
        a.keyboard.press(key)
        assert a.evaluate(inside), f"{key} left the call"
        seen.add(a.evaluate("() => document.activeElement.getAttribute('aria-label')"))
    assert {"Make the call small", "Mute", "Leave the call"} <= seen

    # Small, it is a part of the page: the keyboard goes on to the rest of it, and the button says what it does.
    a.keyboard.press("Escape")
    small = a.locator(".group-call-stage.is-mini")
    expect(small).to_have_attribute("role", "region")
    assert small.get_attribute("aria-modal") is None
    expect(small.get_by_role("button", name="Make the call small")).to_have_count(0)
    small.get_by_role("button", name="Leave the call").focus()
    a.keyboard.press("Tab")
    assert not a.evaluate(inside)
    a.locator("#profile-btn").focus()
    a.evaluate("() => document.querySelector('.group-call-stage [aria-label=\"Open the call\"]').click()")
    expect(stage).to_be_focused()
    expect(stage.get_by_role("button", name="Make the call small")).to_be_visible()
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_everyone_in_a_group_call_sees_the_same_call_time(browsers, trio):  # noqa: F811
    errors = []
    a, b, since = _group(browsers, trio, errors, PHONE_UPRIGHT, (CLOCK_AHEAD,))
    # The phone joins 4 s after the call began.
    a.wait_for_timeout(4000)
    _join(b)
    _connected_within([a, b], 30)
    _same_time([(a, ".group-call-stage .call-top-status"), (b, ".group-call-stage .call-top-status")], since)
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_a_clock_set_right_between_two_joins_shows_the_same_group_call_time(browsers, trio):  # noqa: F811
    """As between two: bob's phone joins with its clock 3 s behind, leaves, its clock is set right, and it joins
    again; everyone shows the same call time."""
    errors = []
    a, b, since = _group(browsers, trio, errors, PHONE_UPRIGHT, (CLOCK_SET_LATER,))
    _join(b)
    _connected_within([a, b], 30)
    b.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    expect(b.locator(".group-call-stage")).to_have_count(0, timeout=10000)
    b.evaluate(SET_RIGHT, "group")
    b.wait_for_timeout(3000)
    _join(b)
    _connected_within([a, b], 30)
    _same_time([(a, ".group-call-stage .call-top-status"), (b, ".group-call-stage .call-top-status")], since)
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_a_phone_held_upright_joins_a_group_call_asking_in_no_shape_and_is_shown_whole(browsers, trio):  # noqa: F811
    ada, bob, _ = trio
    errors = []
    a, b, _ = _group(browsers, trio, errors, PHONE_UPRIGHT, (CAMERA_ASKED, UPRIGHT_PICTURE), (CAMERA_ASKED,))
    _join(b)
    _connected_within([a, b], 30)
    for asked in b.evaluate("() => window.__cameraAsked"):
        assert "height" in asked and "width" not in asked and "aspectRatio" not in asked, asked
    for asked in a.evaluate("() => window.__cameraAsked"):
        assert asked["width"]["ideal"] > asked["height"]["ideal"], asked
    tile = f".group-call-tile[data-user='{bob['id']}'] video"
    a.wait_for_function("(s) => { const v = document.querySelector(s); return v && !v.hidden"
                        " && v.videoHeight > v.videoWidth; }", arg=tile, timeout=20000)
    seen = a.evaluate(SEEN, tile)
    assert seen["fit"] == "contain" and seen["over"] == [], seen
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


# A laptop's window narrow enough that two people's tiles, side by side, stand upright.
NARROW_LAPTOP = {"viewport": {"width": 1000, "height": 900}}

# The width and height of an element on the page.
BOX = "(s) => { const r = document.querySelector(s).getBoundingClientRect(); return [r.width, r.height]; }"


@pytest.mark.parametrize("device, fit",
                         [(PHONE_UPRIGHT, "cover"), (PHONE_SIDEWAYS, "cover"), (NARROW_LAPTOP, "contain")],
                         ids=["a phone held upright", "a phone held sideways", "upright tiles on a laptop"])
def test_a_wide_picture_fills_a_wide_tile_is_whole_in_an_upright_one_and_a_tap_shows_it_whole(
        browsers, trio, device, fit):  # noqa: F811
    """A person's picture fills their tile when the two have about the same shape (the same orientation, and filling
    cuts away no more than two fifths of the picture), and is shown whole when they differ. A phone held upright puts
    the tiles one under another, so each stays wide and a laptop's wide picture fills it, across the phone (side by
    side the tiles were tall and narrow, and the picture a thin strip in each); held sideways, the tiles are wide too.
    Tapping a tile shows its picture whole; tapping it again fills the tile again. (A phone's upright picture in a tile
    about as wide as it is high is shown whole: the test after this one.)"""
    ada, bob, _ = trio
    errors = []
    a, b, _ = _group(browsers, trio, errors, device)
    _join(b)
    _connected_within([a, b], 30)
    tile = f".group-call-tile[data-user='{ada['id']}']"
    b.wait_for_function("(s) => { const v = document.querySelector(s); return v && !v.hidden"
                        " && v.videoWidth > v.videoHeight; }", arg=tile + " video", timeout=20000)
    room = b.evaluate(BOX, tile)
    seen = b.evaluate(SEEN, tile + " video")
    shapes = sorted([seen["picture"][0] / seen["picture"][1], room[0] / room[1]])
    # The case each window is here for: by the rule, its tile and the picture are of the same shape or not.
    assert ((room[0] > room[1]) and shapes[1] / shapes[0] <= 5 / 3) == (fit == "cover"), (room, seen, fit)
    fitted = "([s, f]) => getComputedStyle(document.querySelector(s)).objectFit === f"
    b.wait_for_function(fitted, arg=[tile + " video", fit], timeout=5000)
    seen = b.evaluate(SEEN, tile + " video")
    x, y, w, h = seen["box"]
    # Drawn across the whole tile's width either way: never a strip narrower than its tile.
    assert w >= room[0] - 3, (room, seen)
    if fit == "cover":
        assert h >= room[1] - 3, (room, seen)
    if device is PHONE_UPRIGHT:
        assert w >= 0.9 * seen["page"][0], seen
    b.locator(tile).click()
    b.wait_for_function(fitted, arg=[tile + " video", "contain"], timeout=5000)
    b.locator(tile).click()
    b.wait_for_function(fitted, arg=[tile + " video", fit], timeout=5000)
    # By keyboard: the tile is a button where a press changes the picture, and says whose it is and what it does.
    look = b.locator(tile + " .group-call-look")
    if fit == "contain":
        expect(look).to_be_hidden()
    else:
        whole = b.get_by_role("button", name=f"{ada['_username']}: show the whole picture", exact=True)
        for key in ("Enter", "Space"):
            whole.focus()
            b.keyboard.press("Shift+Tab")
            b.keyboard.press("Tab")
            expect(whole).to_be_focused()
            assert look.evaluate("(n) => getComputedStyle(n).outlineColor") == "rgb(94, 234, 212)"
            b.keyboard.press(key)
            b.wait_for_function(fitted, arg=[tile + " video", "contain"], timeout=5000)
            again = b.get_by_role("button", name=f"{ada['_username']}: fill the tile again", exact=True)
            expect(again).to_be_focused()
            b.keyboard.press(key)
            b.wait_for_function(fitted, arg=[tile + " video", fit], timeout=5000)
        # The picture goes while its button has the keyboard: the call keeps it.
        expect(whole).to_be_focused()
        a.locator(".group-call-stage").get_by_role("button", name="Turn the camera off").click()
        expect(look).to_be_hidden(timeout=10000)
        expect(b.locator(".group-call-stage")).to_be_focused()
        assert b.locator(tile).get_attribute("title") == "", "a tap there changes nothing"
        # And when the person goes.
        a.locator(".group-call-stage").get_by_role("button", name="Turn the camera on").click()
        whole.focus(timeout=15000)
        expect(whole).to_be_focused()
        a.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
        expect(b.locator(tile)).to_have_count(0, timeout=15000)
        expect(b.locator(".group-call-stage")).to_be_focused()
    for page in ((a, b) if fit == "contain" else (b,)):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


@pytest.mark.parametrize("device", [PHONE_SIDEWAYS, PHONE_SIDEWAYS_SHORT, PHONE_UPRIGHT],
                         ids=["sideways", "short sideways", "upright"])
def test_a_phone_sees_a_screen_shown_in_a_group_call_whole_and_large(browsers, trio, device):  # noqa: F811
    ada, bob, _ = trio
    errors = []
    a, b, _ = _group(browsers, trio, errors, device)
    _join(b)
    _connected_within([a, b], 30)
    a.locator(".group-call-stage").get_by_role("button", name="Show your screen").click()
    tile = f".group-call-tile.is-screen[data-user='{ada['id']}'] video"
    b.wait_for_function("(s) => { const v = document.querySelector(s); return v && !v.hidden && v.videoWidth > 0; }",
                        arg=tile, timeout=20000)
    b.wait_for_timeout(500)
    seen = b.evaluate(SEEN, tile)
    assert seen["fit"] == "contain" and seen["over"] == [], seen
    x, y, w, h = seen["box"]
    page_w, page_h = seen["page"]
    assert x >= 0 and y >= 0 and x + w <= page_w and y + h <= page_h, seen
    assert w >= 0.9 * page_w or h >= 0.6 * page_h, seen
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors


def test_in_a_group_call_the_voice_goes_in_a_stream_of_its_own(browsers, trio):  # noqa: F811
    """As in a two-person call: everyone's voice goes to everyone in a stream apart from their picture's."""
    errors = []
    a, b, _ = _group(browsers, trio, errors, PHONE_UPRIGHT)
    _join(b)
    _connected_within([a, b], 30)
    for page in (a, b):
        _voice_apart(page, "group")
    for page in (a, b):
        page.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    assert errors == [], errors
