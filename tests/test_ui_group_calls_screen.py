"""UI: showing a screen in a group call (static/js/group_calls.js), with Chromium's own fake screen.

Real browsers, each with a fake microphone and camera, and the browser's fake screen to show:

  * someone shows their screen: everyone else sees it, also those who joined with sound only and a phone that cannot
    show one itself (no Share button there); the screen takes the camera's place on each connection (one picture
    line, nothing negotiated again), marked as detail, at most 1280 wide and 5 frames a second, at a capped rate;
  * a second person pressing Share is told who shows theirs, and is never asked which screen; one whose page had not
    heard yet is asked, then refused by the vault with the same words, and the screen chosen is let go at once;
  * the browser's own Stop ends the share for everyone, and frees it for the next person;
  * the sharer leaving ends their share for everyone, and frees it too, and their browser stops capturing it;
  * a page the browser keeps to go back to, while its person shows a screen, stops capturing it there and then;
  * showing a screen turned off during a share stops it, the capture with it, and the button goes;
  * while a person chooses which screen, and while their begin is on its way to the vault, their tab's word that it
    is there says nothing of their screen (said "none" and noted after the begin, it would end the share the vault had
    just noted); leaving while a begin is on its way stops capturing the screen chosen there and then.
  * a call begun with video and showing a screen both off has picture lines that only receive: showing a screen
    turned on later is refused there (leave and join again), before the browser asks which screen.
"""
import json

import pytest
from playwright.sync_api import expect

from conftest import BASE_URL
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_group_calls import TRACKS, _open, _sign_in, browsers, trio  # noqa: F401
from test_ui_group_calls_setup import (_connected_within, _join_button, _set_call_video, _set_screen_share, _start, _team,
                                        _wait_until)

pytestmark = pytest.mark.ui

# Counts each time the page asks the browser for a screen, and keeps the screens it was given.
ASKED = """(() => {
    window.__asked = 0;
    window.__screens = [];
    const md = navigator.mediaDevices;
    if (!md || !md.getDisplayMedia) return;
    const real = md.getDisplayMedia.bind(md);
    md.getDisplayMedia = async (c) => {
        window.__asked += 1;
        const s = await real(c);
        s.getTracks().forEach((t) => window.__screens.push(t));
        return s;
    };
})();"""

# A phone: the browser cannot show a screen.
PHONE = """(() => {
    Object.defineProperty(MediaDevices.prototype, 'getDisplayMedia', { value: undefined, configurable: true });
})();"""

# This page sees one person's screen: their tile first and across, with a picture.
SEES_SCREEN = """(id) => {
    const t = document.querySelector(`.group-call-tile[data-user="${id}"]`);
    const v = t && t.querySelector('video');
    return !!(t && t.classList.contains('is-screen') && v && !v.hidden && v.videoWidth > 0);
}"""

NO_SCREEN = "() => !document.querySelector('.group-call-tile.is-screen')"

# What each of this page's connections sends on its picture line.
PICTURE_LINES = """() => {
    const c = window.GroupCalls._state.call;
    const screen = c.screen && c.screen.getVideoTracks()[0];
    return Array.from(c.people.values(), (peer) => {
        const lines = peer.pc.getTransceivers().filter((t) => t.receiver.track && t.receiver.track.kind === 'video');
        const s = lines[0].sender;
        const e = (s.getParameters().encodings || [])[0] || {};
        const st = s.track ? s.track.getSettings() : {};
        return { lines: lines.length, screen: !!screen && s.track === screen, hint: s.track && s.track.contentHint,
                 fps: e.maxFramerate, rate: e.maxBitrate, scale: e.scaleResolutionDownBy, width: st.width,
                 frameRate: st.frameRate, direction: lines[0].currentDirection };
    });
}"""

# Every screen this page was given, ``n`` of them, has stopped (the browser no longer captures it).
ENDED = "(n) => window.__screens.length === n && window.__screens.every((t) => t.readyState === 'ended')"

# From now on, every message the page shows is noted, even one gone again before it is looked for (a check that
# none is in view is retried until it holds, and a message goes away by itself).
TOASTS_FROM_NOW = """() => {
    window.__toasts = [];
    new MutationObserver((changes) => changes.forEach((c) => c.addedNodes.forEach((n) => {
        if (n.classList && n.classList.contains('toast')) window.__toasts.push(n.textContent.trim());
    }))).observe(document.getElementById('toast-container'), { childList: true });
}"""

# The page is kept by the browser to go back to: what it still records just after (microphone, camera, screen).
KEPT = """() => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
    return window.__tracks.filter((t) => t.readyState !== 'ended').length;
}"""

# The browser's own Stop (its bar): the track ends.
BROWSER_STOP = """() => {
    const t = window.GroupCalls._state.call.screen.getVideoTracks()[0];
    t.stop();
    t.dispatchEvent(new Event('ended'));
}"""


def _page(browser, user, errors, *scripts):
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    # A page's own scripts first: one that takes away showing a screen comes before the counting wraps it.
    for s in (TRACKS,) + scripts + (ASKED,):
        ctx.add_init_script(s)
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    page.on("console", lambda m: errors.append(f"{user['_username']}: {m.text}")
            if m.type == "error" and "Failed to load resource" not in m.text else None)
    _sign_in(page, user)
    return page


def _share_button(page):
    return page.locator(".group-call-stage").get_by_role("button", name="Show your screen")


def _sees(page, user_id, timeout=20000):
    page.wait_for_function(SEES_SCREEN, arg=user_id, timeout=timeout)


def _toast(page, text):
    expect(page.locator("#toast-container .toast", has_text=text).first).to_be_visible(timeout=10000)


def test_a_screen_shown_reaches_everyone_one_at_a_time(browsers, trio):  # noqa: F811
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    b = _page(browsers[1], bob, errors)
    d = _page(browsers[2], cyd, errors, PHONE)
    for p in (a, b, d):
        _open(p, title)
    # Everyone with sound only.
    _start(a)
    _join_button(b).click()
    _join_button(d).click()
    _connected_within([a, b, d], 30)

    # A phone watches: no Share button there.
    expect(_share_button(a)).to_be_visible()
    phone_share = d.locator(".group-call-stage .call-btn[aria-label='Show your screen']")
    expect(phone_share).to_have_count(1)
    expect(phone_share).to_be_hidden()

    _share_button(a).click()
    _sees(b, ada["id"])
    _sees(d, ada["id"])
    expect(a.locator(".group-call-stage").get_by_role("button", name="Stop showing your screen")).to_be_visible()
    lines = a.evaluate(PICTURE_LINES)
    assert len(lines) == 2, lines
    for line in lines:
        assert line["lines"] == 1 and line["screen"], line             # in the camera's place, on the one line
        assert line["hint"] == "detail" and line["fps"] == 5 and line["rate"] == 500000, line
        assert line["scale"] >= 1 and line["width"] <= 1280 and line["frameRate"] <= 5, line

    # bob would show his: told who shows one, and never asked which screen.
    _share_button(b).click()
    _toast(b, f"{ada['_username']} is showing their screen")
    assert b.evaluate("() => window.__asked") == 0
    assert b.evaluate("() => window.GroupCalls._state.call.sharing") is False
    # Had bob's page not heard yet that ada shows hers: he is asked which screen, the vault refuses with the same
    # words, and the screen he chose is let go at once.
    b.evaluate("(id) => { window.GroupCalls._state.call.people.get(id).state.screen = false; }", ada["id"])
    b.locator("#toast-container .toast").evaluate_all("(nodes) => nodes.forEach((n) => n.remove())")
    _share_button(b).click()
    _toast(b, f"{ada['_username']} is showing their screen")
    assert b.evaluate("() => window.__asked") == 1
    b.wait_for_function("() => window.__screens.length === 1 && window.__screens.every((t) => t.readyState === 'ended')",
                        timeout=10000)
    assert b.evaluate("() => window.GroupCalls._state.call.sharing") is False

    # The browser's own Stop: ended for everyone, and bob may show his now, once the vault has ada's Stop (his
    # begin could otherwise reach it first, and be refused while hers is still kept as shown).
    with a.expect_response(lambda r: r.url.endswith("/alive") and _word(r.request) == "stop", timeout=15000):
        a.evaluate(BROWSER_STOP)
    for p in (b, d):
        p.wait_for_function(NO_SCREEN, timeout=15000)
    expect(_share_button(a)).to_be_visible()
    _share_button(b).click()
    _sees(a, bob["id"])
    _sees(d, bob["id"])

    # bob leaves: his share ends with him, his browser stops capturing it, and ada may show hers again.
    b.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    for p in (a, d):
        p.wait_for_function(NO_SCREEN, timeout=15000)
    b.wait_for_function(ENDED, arg=2, timeout=5000)
    assert b.evaluate("() => window.__tracks.filter((t) => t.readyState !== 'ended').length") == 0
    _share_button(a).click()
    _sees(d, ada["id"])

    # The browser keeps ada's page to go back to while she shows her screen: it stops capturing there and then, with
    # nothing else left recording, and cyd no longer sees it.
    assert a.evaluate(KEPT) == 0
    assert a.evaluate("() => window.__screens.length > 0 && window.__screens.every((t) => t.readyState === 'ended')")
    d.wait_for_function(NO_SCREEN, timeout=15000)
    assert errors == [], errors


def test_showing_a_screen_turned_off_during_a_share_stops_it(browsers, trio, admin):  # noqa: F811
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    b = _page(browsers[1], bob, errors)
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 30)
    _share_button(a).click()
    _sees(b, ada["id"])
    _set_screen_share(admin, False)
    try:
        # The next word the tab says it is there (every 15 s) learns it.
        a.wait_for_function("() => !window.GroupCalls._state.call.sharing", timeout=25000)
        _toast(a, "Showing a screen was turned off on this vault.")
        b.wait_for_function(NO_SCREEN, timeout=15000)
        expect(a.locator(".group-call-stage .call-btn[aria-label='Show your screen']")).to_be_hidden()
        assert a.evaluate("() => window.GroupCalls._state.call.screen") is None
        a.wait_for_function(ENDED, arg=1, timeout=5000)            # the browser no longer captures it
    finally:
        _set_screen_share(admin, True)
    assert errors == [], errors


# The browser waits to be told which screen until the test says so (window.__choose(), which also lets the next ask
# through at once).
def _word(request):
    """The press a word that the tab is there carries: "begin", "stop", or None."""
    return json.loads(request.post_data or "{}").get("screen")


CHOOSING = """() => {
    const md = navigator.mediaDevices;
    const asked = md.getDisplayMedia;
    md.getDisplayMedia = (c) => new Promise((res, rej) => {
        window.__choose = () => { md.getDisplayMedia = asked; asked.call(md, c).then(res, rej); };
    });
}"""


def test_while_a_screen_is_chosen_or_begun_the_tab_does_not_say_it_shows_none(browsers, trio):  # noqa: F811
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    b = _page(browsers[1], bob, errors)
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 30)
    held, words, hold = [], [], [True]

    def begin(request):
        return _word(request) == "begin"

    # A press of Share rides in the tab's word that it is there: the begin is held, every other word goes on.
    a.route("**/chat/group-calls/*/alive",
            lambda route: held.append(route) if hold[0] and begin(route.request) else route.continue_())
    a.on("request", lambda r: words.append(json.loads(r.post_data or "{}"))
         if r.url.endswith("/alive") and "screen" not in json.loads(r.post_data or "{}") else None)

    # The browser asks which screen, and ada takes her time: the tab's next word that it is there (every 15 s) says
    # nothing of her screen.
    a.evaluate(CHOOSING)
    _share_button(a).click()
    a.wait_for_function("() => typeof window.__choose === 'function'", timeout=5000)
    said = len(words)
    _wait_until(a, lambda: len(words) > said, "the tab said nothing while the screen was chosen", timeout=25)
    assert "sharing" not in words[said], words[said]

    # She chooses: the begin is held on its way, and the next word says nothing of it either.
    a.evaluate("() => window.__choose()")
    _wait_until(a, lambda: held, "the begin was not sent")
    said = len(words)
    _wait_until(a, lambda: len(words) > said, "the tab said nothing while the begin was on its way", timeout=25)
    assert "sharing" not in words[said], words[said]
    held[0].continue_()
    _sees(b, ada["id"])
    assert a.evaluate("() => window.GroupCalls._state.call.sharing") is True

    # She stops, and begins again; she leaves while that begin is held on its way: the browser stops capturing the
    # screen she chose there and then, not once the vault answers.
    hold[0] = False
    a.locator(".group-call-stage").get_by_role("button", name="Stop showing your screen").click()
    b.wait_for_function(NO_SCREEN, timeout=15000)
    # Pressed again once the Stop is answered: the page takes one press at a time, so a press while the Stop is on
    # its way is let go.
    a.wait_for_function("() => !window.GroupCalls._state.call.screenBusy", timeout=15000)
    hold[0] = True
    _share_button(a).click()
    _wait_until(a, lambda: len(held) == 2, "the second begin was not sent")
    with a.expect_response(lambda r: r.url.endswith("/leave"), timeout=15000):
        a.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    a.wait_for_function(ENDED, arg=2, timeout=5000)
    # The held begin reaches the vault after she left: refused in its answer (she has no place, or the call ended
    # with her), which a page that left tells her nothing of, whatever its words.
    a.evaluate(TOASTS_FROM_NOW)
    with a.expect_response(lambda r: r.url.endswith("/alive") and begin(r.request), timeout=15000) as answered:
        held[1].continue_()
    assert answered.value.status == 200
    assert (answered.value.json().get("screen_refused") or {}).get("why") == "gone", answered.value.json()
    a.wait_for_timeout(1500)
    assert a.evaluate("() => window.__toasts") == []
    assert errors == [], errors


def test_showing_a_screen_turned_on_after_the_call_began_with_no_picture_is_refused_until_joined_again(
        browsers, trio, admin):  # noqa: F811
    """Video calls and showing a screen are both off as ada and bob start a call: its picture lines only receive (the
    vault refuses one that sends). Showing a screen is then turned on, and her page learns it. Her Share tells her to
    leave and join again: a screen put on those lines would reach nobody. She is not asked which screen, and the call
    shows nobody sharing. Bob, who offered the connection, is refused alike while his offer is not answered yet."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    _set_call_video(admin, False)
    _set_screen_share(admin, False)
    try:
        a = _page(browsers[0], ada, errors)
        b = _page(browsers[1], bob, errors)
        for p in (a, b):
            _open(p, title)
        _start(a)
        _join_button(b).click()
        _connected_within([a, b], 30)
        _set_screen_share(admin, True)
        a.wait_for_function("() => window.GroupCalls._state.config.screen_share === true", timeout=25000)
        expect(_share_button(a)).to_be_visible(timeout=10000)        # drawn again at the next reading of the connections
        _share_button(a).click()
        _toast(a, "Showing a screen was turned on after this call began: leave and join again to show one.")
        assert a.evaluate("() => window.__asked") == 0
        assert a.evaluate("() => window.GroupCalls._state.call.sharing") is False
        assert b.evaluate("() => window.GroupCalls._state.call.sharing") is False
        # Pressed again just as her connection with bob drops for a moment: refused alike (coming back, nothing
        # negotiates its line again either).
        a.locator("#toast-container .toast").evaluate_all("(nodes) => nodes.forEach((n) => n.remove())")
        a.evaluate("() => window.GroupCalls._state.call.people.forEach((p) => { p.connected = false; })")
        _share_button(a).click()
        _toast(a, "Showing a screen was turned on after this call began: leave and join again to show one.")
        assert a.evaluate("() => window.__asked") == 0
        assert a.evaluate("() => window.GroupCalls._state.call.sharing") is False
        # Bob joined, so he offered the connection, with a picture line that only receives; pressed as if that offer
        # were not answered yet, his Share is refused alike: the answer keeps the line as offered.
        b.wait_for_function("() => window.GroupCalls._state.config.screen_share === true", timeout=25000)
        assert b.evaluate("() => Array.from(window.GroupCalls._state.call.people.values()).every((p) => p.offerer)")
        b.evaluate("""() => window.GroupCalls._state.call.people.forEach((p) => {
            const t = p.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
            Object.defineProperty(t, 'currentDirection', { get: () => null, configurable: true });
            p.connected = false;
        })""")
        expect(_share_button(b)).to_be_visible(timeout=10000)
        _share_button(b).click()
        _toast(b, "Showing a screen was turned on after this call began: leave and join again to show one.")
        assert b.evaluate("() => window.__asked") == 0
        assert b.evaluate("() => window.GroupCalls._state.call.sharing") is False
    finally:
        _set_screen_share(admin, True)
        _set_call_video(admin, True)
    assert errors == [], errors
