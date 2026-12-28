"""UI: calls between two real browsers (static/js/calls.js, app/core/calls.py).

Two Chromium browsers, each with a fake microphone and camera, sign in as two people:

  * an audio call: rung from the conversation's header, the incoming card on the other side, answered, connected
    peer to peer with the sound arriving both ways; muting shows on the other side; the call shrinks to a small
    window that stays while its person moves to another page; hanging up ends it on both sides and leaves the
    line "Call · ..." in the conversation for both;
  * a video call accepted with video: the picture arrives both ways and is shown; turning the camera off hides it
    on the other side;
  * a declined call: the caller is told, and both read the line;
  * the keyboard: a ringing card never takes the focus from someone typing; an answered call takes it, keeps Tab
    inside, shrinks on Escape and gives the focus back where it was; a camera pressed twice at once opens one camera,
    and leaving closes every microphone and camera the page opened;
  * no connection is left open once its call no longer holds it: the call button pressed twice while the settings
    are read places one call; two rung calls answered at once, the first goes on and the other is declined; answering
    a call while in another ends that one; leaving, the other side ending, a refused session and a closing tab each
    close the call's connection;
  * nothing of this writes an error to the console.
"""
import json
import re
import time

import pytest
from playwright.sync_api import Page, expect
from playwright.sync_api import TimeoutError as PlaywrightTimeout

from conftest import ApiClient, BASE_URL, unique
from _call_keyed import V1
from _chat_settings_live import put_chat_setting
from _page_wait import wait_until_true
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import _wait_call_setting
from test_api_profile_photo import picture, send_photo

pytestmark = pytest.mark.ui

MEDIA_FLAGS = ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
               "--autoplay-policy=no-user-gesture-required"]


@pytest.fixture
def media_browser(playwright, browser_type_launch_args):
    args = dict(browser_type_launch_args)
    args["args"] = list(args.get("args") or []) + MEDIA_FLAGS
    browser = playwright.chromium.launch(**args)
    yield browser
    browser.close()


@pytest.fixture
def pair(admin):
    ada = admin.create_user(username=unique("ada"))
    bob = admin.create_user(username=unique("bob"))
    yield ada, bob
    for u in (ada, bob):
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


# Every microphone, camera and screen track the page is given, so a test can see whether any is left running.
TRACKS = """(() => {
    window.__tracks = [];
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => { const s = await real(c); s.getTracks().forEach((t) => window.__tracks.push(t)); return s; };
    // A screen shown too, wrapped where the browser keeps it, so a page's own script can still take it away.
    const shown = window.MediaDevices && MediaDevices.prototype.getDisplayMedia;
    if (shown) {
        MediaDevices.prototype.getDisplayMedia = async function (c) {
            const s = await shown.call(this, c);
            s.getTracks().forEach((t) => window.__tracks.push(t));
            return s;
        };
    }
})();"""


# Counts each time the page asks the browser for a screen.
ASKED = """(() => {
    window.__asked = 0;
    const md = navigator.mediaDevices;
    if (!md || !md.getDisplayMedia) return;
    const real = md.getDisplayMedia.bind(md);
    md.getDisplayMedia = async (c) => { window.__asked += 1; return real(c); };
})();"""


# Every connection the page makes, so a test can see whether any is left open.
CONNECTIONS = """(() => {
    window.__pcs = [];
    const Real = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends Real {
        constructor(...args) { super(...args); window.__pcs.push(this); }
    };
})();"""

# The connections the page has open.
OPEN = "() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length"

# The connections the page has open that its call does not hold (every open one while it is in no call).
STRAY = """() => {
    const c = window.Calls._state.call;
    return window.__pcs.filter((pc) => pc.signalingState !== 'closed' && !(c && c.pc === pc)).length;
}"""


def _none_stray(page: Page, timeout=10000):
    try:
        page.wait_for_function(f"() => ({STRAY})() === 0", timeout=timeout)
    except PlaywrightTimeout:
        raise AssertionError(f"{page.evaluate(STRAY)} connection(s) left open") from None


def _page(browser, user, errors, init=()):
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    ctx.add_init_script(TRACKS)
    for script in init:
        ctx.add_init_script(script)
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(f"{user['_username']}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    # As a page open a while: its live socket is up (a ring sent before that is caught up, tested apart).
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    page.wait_for_timeout(1000)
    return page


def _of_the_page(errors: list) -> list:
    """The errors that are the page's own. A setup message still on its way as a call ended (a late network address) is
    refused (409: the call is over), and the browser notes every refused request on the console: the vault doing its
    job. The page takes that answer as the call's end, and says and sends nothing more. On another network the page
    opens the app's socket anew, and Firefox notes each one that was closed before it was open."""
    refused = "Failed to load resource: the server responded with a status of 409"
    socket = re.compile(r"Firefox can.t establish a connection to the server at \S+/ws/monitor|"
                        r"The connection to \S+/ws/monitor was interrupted while the page was loading")
    return [e for e in errors if refused not in e and not socket.search(e)]


def _open_conversation(page: Page, title: str):
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    item = page.locator(".chat-item", has_text=title)
    expect(item).to_be_visible(timeout=10000)
    item.click()
    expect(page.locator(".chat-head-title")).to_have_text(title)


def _connected(page: Page, timeout=25000):
    page.wait_for_function("() => window.Calls && window.Calls._state.call && "
                           "window.Calls._state.call.pc && window.Calls._state.call.pc.connectionState === 'connected'",
                           timeout=timeout)


def _received(page: Page, kind: str) -> dict:
    """What arrived of ``kind`` (audio or video) on this side's connection: bytes, and frames decoded for video."""
    return page.evaluate("""async (kind) => {
        const pc = window.Calls._state.call.pc;
        const out = { bytes: 0, frames: 0 };
        (await pc.getStats()).forEach((s) => {
            if (s.type === 'inbound-rtp' && s.kind === kind) {
                out.bytes += s.bytesReceived || 0;
                out.frames += s.framesDecoded || 0;
            }
        });
        return out;
    }""", kind)


def _wait_flowing(page: Page, kind: str, timeout=15000):
    wait_until_true(page, """async (kind) => {
        const c = window.Calls._state.call;
        if (!c || !c.pc) return false;
        let got = 0;
        (await c.pc.getStats()).forEach((s) => {
            if (s.type === 'inbound-rtp' && s.kind === kind) got += kind === 'video' ? (s.framesDecoded || 0) : (s.bytesReceived || 0);
        });
        return got > (kind === 'video' ? 10 : 2000);
    }""", arg=kind, timeout=timeout)


def _conversation(bob, ada):
    c = ApiClient(BASE_URL)
    c.login(bob["_username"], bob["_password"])
    return c.post("/chat/conversations", json={"people": [ada["id"]]}).json()["conversation"]["id"]


def test_an_audio_call_connects_both_ways_shrinks_and_hangs_up(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    ada_c = ApiClient(BASE_URL)
    ada_c.login(ada["_username"], ada["_password"])
    assert send_photo(ada_c, picture(20, 200, 40)).status_code == 200
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])

    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(a.locator(".call-stage")).to_be_visible()
    expect(a.locator("#call-status")).to_have_text("Calling…", timeout=10000)

    # bob, on his dashboard, is rung: the card in the corner, with who calls, their photo with the name.
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    expect(card.locator(".call-avatar img.person-photo")).to_have_count(1, timeout=10000)
    expect(card).to_contain_text(ada["_username"])
    expect(card).to_contain_text("Incoming call")
    card.get_by_role("button", name="Accept", exact=True).click()
    expect(card).to_have_count(0)

    _connected(a)
    _connected(b)
    _wait_flowing(a, "audio")
    _wait_flowing(b, "audio")
    expect(a.locator("#call-status")).to_have_text(re.compile(r"^\d+:\d\d$"), timeout=5000)
    expect(b.locator(".call-top-name")).to_have_text(ada["_username"])
    expect(b.locator("#call-peer-avatar img.person-photo")).to_have_count(1, timeout=10000)
    expect(a.locator("#call-peer-avatar")).to_be_visible()
    expect(a.locator("#call-peer-avatar img.person-photo")).to_have_count(0)            # bob has none
    expect(b.locator(".call-top-secure")).to_contain_text("Encrypted")

    # Muting shows on the other side (the browsers' own channel, not the server).
    stage = a.locator(".call-stage")
    stage.get_by_role("button", name="Mute", exact=True).click()
    expect(stage.get_by_role("button", name="Unmute", exact=True)).to_have_attribute("aria-pressed", "true")
    expect(b.locator(".call-badge", has_text="Muted")).to_be_visible(timeout=5000)
    a.locator(".call-stage").get_by_role("button", name="Unmute", exact=True).click()
    expect(b.locator(".call-badge", has_text="Muted")).to_have_count(0, timeout=5000)

    # Shrunk, the call stays while ada moves to another page, and is still connected there.
    a.locator(".call-stage").get_by_role("button", name="Shrink the call", exact=True).click()
    expect(a.locator(".call-mini")).to_be_visible()
    expect(a.locator(".call-stage")).to_have_count(0)
    a.locator('[data-section="dashboard"]').first.click()
    expect(a.locator("#dashboard-section, #chats-section").first).to_be_attached()
    a.wait_for_timeout(800)
    expect(a.locator(".call-mini")).to_be_visible()
    assert a.evaluate("() => window.Calls._state.call.pc.connectionState") == "connected"
    a.locator(".call-mini").get_by_role("button", name="Open the call").click()
    expect(a.locator(".call-stage")).to_be_visible()

    # bob hangs up: both sides end, and both read the line in the conversation.
    b.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0)
    expect(a.locator(".call-stage")).to_have_count(0, timeout=10000)
    expect(a.locator(".call-ended")).to_contain_text("Call ended")
    a.wait_for_function("() => !window.Calls.inCall()")
    _open_conversation(a, bob["_username"])
    expect(a.locator(".chat-main .chat-call-line")).to_contain_text(re.compile(r"^Call · \d+ s"), timeout=10000)
    expect(a.locator(".chat-main .chat-call-again")).to_have_text("Call again")
    _open_conversation(b, ada["_username"])
    expect(b.locator(".chat-main .chat-call-line")).to_contain_text("Call · ")
    expect(b.locator(".chat-main .chat-call-again")).to_have_text("Call back")
    expect(b.locator(".chat-item.is-active .chat-item-preview")).to_have_text("Call")
    assert errors == [], errors


def test_a_video_call_shows_the_picture_both_ways_and_the_camera_turns_off(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=video]").click()
    card = b.locator(".call-incoming")
    expect(card).to_contain_text("Incoming video call", timeout=10000)
    card.get_by_role("button", name="Accept with video", exact=True).click()
    _connected(a)
    _connected(b)
    _wait_flowing(a, "video")
    _wait_flowing(b, "video")
    for page in (a, b):
        expect(page.locator("#call-remote-video")).to_be_visible(timeout=5000)
        expect(page.locator(".call-self")).to_be_visible()
        size = page.evaluate("() => [document.getElementById('call-remote-video').videoWidth, "
                             "document.getElementById('call-remote-video').videoHeight]")
        assert size[0] > 0 and size[1] > 0, size
    # bob turns his camera off: ada sees his initials again instead of a frozen picture.
    b.locator(".call-stage").get_by_role("button", name="Turn camera off", exact=True).click()
    expect(a.locator("#call-remote-video")).to_be_hidden(timeout=6000)
    expect(a.locator("#call-peer-avatar")).to_be_visible()
    b.locator(".call-stage").get_by_role("button", name="Turn camera on", exact=True).click()
    expect(a.locator("#call-remote-video")).to_be_visible(timeout=8000)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


def test_a_press_on_the_microphone_counts_as_the_other_one_mutes(media_browser, pair):
    """The window of the call is drawn anew at each change of the other person's: one that came while a button was
    down swallowed the press, and the person went on speaking. Mutation: drawn without asking (render): caught."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    b.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=10000)
    _connected(a)
    _connected(b)
    mute = a.locator(".call-stage").get_by_role("button", name="Mute", exact=True)
    a.wait_for_timeout(1500)                                # what else is drawn as the call connects
    box = mute.bounding_box()
    a.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    a.mouse.down()
    b.locator(".call-stage").get_by_role("button", name="Mute", exact=True).click()
    a.wait_for_timeout(1000)
    expect(a.locator(".call-badge", has_text="Muted")).to_have_count(0)
    a.mouse.up()
    expect(a.locator(".call-stage").get_by_role("button", name="Unmute", exact=True)).to_be_visible()
    expect(a.locator(".call-badge", has_text="Muted")).to_be_visible()
    expect(b.locator(".call-badge", has_text="Muted")).to_be_visible(timeout=5000)
    assert a.evaluate("() => window.Calls._state.call.local.getAudioTracks().every((t) => !t.enabled)")
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert _of_the_page(errors) == [], errors


def test_a_declined_call_tells_the_caller_and_both_read_the_line(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Decline", exact=True).click()
    expect(a.locator(".call-stage")).to_have_count(0, timeout=10000)
    expect(a.locator("#toast-container .toast", has_text="declined")).to_be_visible(timeout=5000)
    expect(a.locator(".chat-main .chat-call-line")).to_contain_text("Call declined", timeout=10000)
    _open_conversation(b, ada["_username"])
    expect(b.locator(".chat-main .chat-call-line")).to_contain_text("You declined a call")
    assert errors == [], errors


def test_a_ringing_call_can_be_answered_over_a_long_message(media_browser, pair):
    """Such a message has the card's place in the corner, and lies on top again once nothing rings.
    (mutation: leave the message on top -> red.)"""
    ada, bob = pair
    _conversation(bob, ada)
    a, b = _page(media_browser, ada, []), _page(media_browser, bob, [])
    _open_conversation(a, bob["_username"])
    for n in range(3):
        b.evaluate("(n) => { showToast(`${'A file could not be uploaded: the vault is full. '.repeat(4)}${n}`, "
                   "'error', 120000); }", n)
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Decline", exact=True).click(timeout=5000)
    expect(card).to_have_count(0, timeout=10000)
    for left in (2, 1, 0):
        b.get_by_role("button", name="Close this message").first.click(timeout=5000)
        expect(b.locator("#toast-container .toast-error")).to_have_count(left)


def test_a_person_who_signs_in_while_rung_sees_the_call(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(a.locator("#call-status")).to_have_text("Calling…", timeout=10000)
    b = _page(media_browser, bob, errors)
    card = b.locator(".call-incoming")
    expect(card).to_contain_text(ada["_username"], timeout=10000)
    expect(card).to_have_count(1)                     # asked twice (sign-in, socket), shown once
    card.get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert _of_the_page(errors) == [], errors


def _live(page: Page, kind: str) -> int:
    return page.evaluate("(k) => window.__tracks.filter((t) => t.kind === k && t.readyState === 'live').length", kind)


def _focus_in(page: Page, selector: str) -> bool:
    return page.evaluate("(s) => !!document.activeElement && !!document.activeElement.closest(s)", selector)


def test_the_call_keeps_the_keyboard_and_leaves_no_device_open(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    _open_conversation(b, ada["_username"])
    composer = b.locator(".chat-main textarea.chat-input")
    composer.click()
    b.keyboard.type("half a sentence")

    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    # The card rings without taking the focus: bob goes on typing where he was.
    assert _focus_in(b, "textarea.chat-input")
    b.keyboard.type(", finished")
    expect(composer).to_have_value("half a sentence, finished")

    card.get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    # The call fills bob's window and has the focus; Tab goes round its controls and never behind it.
    b.wait_for_function("() => document.activeElement && document.activeElement.closest('.call-stage')", timeout=5000)
    for _ in range(12):
        b.keyboard.press("Tab")
        assert _focus_in(b, ".call-stage")
    b.keyboard.press("Shift+Tab")
    assert _focus_in(b, ".call-stage")
    # A control keeps the focus while the call redraws (ada mutes: bob's call shows it).
    b.locator(".call-stage .call-btn[data-key=mic]").focus()
    a.locator(".call-stage .call-btn[data-key=mic]").click()
    expect(b.locator(".call-badge", has_text="Muted")).to_be_visible(timeout=8000)
    assert b.evaluate("() => document.activeElement.dataset.key") == "mic"
    # Escape shrinks it and gives the focus back to the message bob was writing.
    b.keyboard.press("Escape")
    expect(b.locator(".call-mini")).to_be_visible()
    assert _focus_in(b, "textarea.chat-input")

    # Two presses of the camera at once open one camera at most, and the button says what is on.
    a.locator(".call-stage .call-btn[data-key=cam]").dblclick()
    a.wait_for_timeout(2500)
    on = a.evaluate("() => !!window.Calls._state.call.camOn")
    assert _live(a, "video") == (1 if on else 0)
    assert a.locator(".call-stage .call-btn[data-key=cam]").get_attribute("aria-pressed") == str(not on).lower()

    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-mini")).to_have_count(0, timeout=10000)
    # Nothing the call opened keeps recording, on either side.
    for page in (a, b):
        page.wait_for_function("() => window.__tracks.length && window.__tracks.every((t) => t.readyState === 'ended')",
                               timeout=5000)
    assert errors == [], errors


# The page is hidden (its tab closed, or kept by the browser to go back to): what it still has open just after.
HIDDEN = """(persisted) => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted }));
    return { open: window.__pcs.filter((pc) => pc.signalingState !== 'closed').length,
             tracks: window.__tracks.filter((t) => t.readyState !== 'ended').length };
}"""


@pytest.mark.parametrize("kept", [False, True], ids=["closed", "kept to go back to"])
def test_closing_the_tab_closes_the_calls_connection_at_once(media_browser, pair, kept):
    """bob closes his tab during a call: his page closes its connection there and then (the relay frees what it held
    for it at once, as a group call's page does), and ada's call ends. A page the browser keeps to go back to ends the
    call on the page too: shown again, no call screen, and no microphone left on, nor the screen bob was showing."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors, init=(CONNECTIONS,))
    b = _page(media_browser, bob, errors, init=(CONNECTIONS,))
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    if kept:
        b.locator(".call-stage").get_by_role("button", name="Show your screen").click()
        b.wait_for_function("() => window.Calls._state.call.sharing && window.__tracks.some((t) =>"
                            " t.kind === 'video' && t.readyState === 'live')", timeout=10000)
    left = b.evaluate(HIDDEN, kept)
    assert left["open"] == 0
    if kept:
        assert left["tracks"] == 0
        b.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))")
        assert not b.evaluate("() => window.Calls.inCall()")
        expect(b.locator(".call-stage, .call-mini")).to_have_count(0)
    a.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
    _none_stray(a)
    assert _of_the_page(errors) == [], errors


def _set_call_setting(admin, key, field, value, what):
    r = put_chat_setting(admin, key, value)
    assert r.status_code == 200, r.text
    _wait_call_setting(admin, field, value, what)


def test_showing_a_screen_turned_on_after_a_call_began_with_no_picture_is_refused(media_browser, pair, admin):
    """Video calls and showing a screen are both off as ada calls bob: the call's picture line only receives. Showing
    a screen is turned on, and ada's page reads the settings again. Her Show your screen tells her to end the call and
    call again (a screen put on the line would reach nobody; a call between two cannot be joined again); she is not
    asked which screen."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    _set_call_setting(admin, "chat_call_video", "video", False, "video calls")
    _set_call_setting(admin, "chat_call_screen_share", "screen_share", False, "showing a screen")
    try:
        a = _page(media_browser, ada, errors, init=(ASKED,))
        b = _page(media_browser, bob, errors)
        _open_conversation(a, bob["_username"])
        a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
        card = b.locator(".call-incoming")
        expect(card).to_be_visible(timeout=10000)
        card.get_by_role("button", name="Accept", exact=True).click()
        _connected(a)
        _connected(b)
        _set_call_setting(admin, "chat_call_screen_share", "screen_share", True, "showing a screen")
        a.evaluate("() => window.Calls.loadConfig(true)")
        for name in ("Mute", "Unmute"):                      # the call drawn again, with what the settings say now
            a.locator(".call-stage").get_by_role("button", name=name, exact=True).click()
        share = a.locator(".call-stage").get_by_role("button", name="Show your screen")
        expect(share).to_be_visible(timeout=5000)
        share.click()
        expect(a.locator("#toast-container .toast-message", has_text="Showing a screen was turned on after this call")
               .first).to_have_text("Showing a screen was turned on after this call began: end the call and call again "
                                    "to show one.", timeout=10000)
        assert a.evaluate("() => window.__asked") == 0
        assert a.evaluate("() => window.Calls._state.call.sharing") is not True
    finally:
        _set_call_setting(admin, "chat_call_screen_share", "screen_share", True, "showing a screen")
        _set_call_setting(admin, "chat_call_video", "video", True, "video calls")
    assert errors == [], errors


# A phone: the browser cannot show a screen.
CANNOT_SHOW = """(() => {
    Object.defineProperty(MediaDevices.prototype, 'getDisplayMedia', { value: undefined, configurable: true });
})();"""


def test_a_phone_that_cannot_show_a_screen_is_not_offered_to(media_browser, pair):
    """bob's browser cannot show a screen, as no phone's can: his call has no Show your screen, which could only tell
    him so. ada's, on a computer, has it, and bob still has every other button."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors, init=(CANNOT_SHOW,))
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    expect(a.locator(".call-stage").get_by_role("button", name="Show your screen")).to_be_visible(timeout=5000)
    for name in ("Mute", "Turn camera on", "Microphone, camera and speaker"):
        expect(b.locator(".call-stage").get_by_role("button", name=name, exact=True)).to_be_visible(timeout=5000)
    expect(b.locator(".call-stage").get_by_role("button", name="Show your screen")).to_have_count(0)
    assert _of_the_page(errors) == [], errors


def _until(page: Page, fn, what, timeout=15):
    """Waits, in real time, until ``fn()`` holds; the page's route handlers run meanwhile."""
    end = time.monotonic() + timeout
    while not fn():
        assert time.monotonic() < end, what
        page.wait_for_timeout(100)


def test_accept_pressed_twice_during_another_call_answers_the_call(media_browser, pair, admin):
    """bob and cy both ring ada (being rung is not being in a call); she answers bob, and cy's card still rings. She
    presses Accept on cy's card twice (a double click), so the second press comes while bob's call is being hung up:
    she ends in cy's call, which is answered, never declined; bob's call ends, and nothing is left open. The answer is
    held a moment, so a decline sent meanwhile would come first."""
    ada, bob = pair
    cy = admin.create_user(username=unique("cy"))
    try:
        _conversation(bob, ada)
        caller = ApiClient(BASE_URL)
        caller.login(cy["_username"], cy["_password"])
        r = caller.post("/chat/conversations", json={"people": [ada["id"]]})
        assert r.status_code in (200, 201), r.text
        with_cy = r.json()["conversation"]["id"]
        errors = []
        a = _page(media_browser, ada, errors, init=(CONNECTIONS,))
        b = _page(media_browser, bob, errors, init=(CONNECTIONS,))
        _open_conversation(a, bob["_username"])
        _open_conversation(b, ada["_username"])
        b.wait_for_timeout(1500)
        b.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
        expect(a.locator(".call-incoming")).to_be_visible(timeout=10000)
        out = caller.post(f"/chat/conversations/{with_cy}/calls",
                          json={"kind": "audio", "device": "liveTabCCCCCCCCC", "media": V1})
        assert out.status_code in (200, 201), out.text
        assert out.json()["call"]["state"] == "ringing"
        from_cy = out.json()["call"]["id"]
        cy_card = a.locator(f".call-incoming[data-call-id='{from_cy}']")
        expect(cy_card).to_be_visible(timeout=10000)
        a.locator(f".call-incoming:not([data-call-id='{from_cy}'])").get_by_role("button", name="Accept", exact=True).click()
        _connected(a)
        _connected(b)
        expect(cy_card).to_be_visible()
        held, declined = [], []
        a.on("request", lambda r: declined.append(r.url) if r.url.endswith(f"/{from_cy}/decline") else None)
        a.route("**/chat/calls/*/answer", lambda route: held.append(route))
        a.evaluate("""(id) => {
            const button = document.querySelector(`.call-incoming[data-call-id="${id}"] .call-btn[aria-label="Accept"]`);
            button.click();
            button.click();
        }""", from_cy)
        _until(a, lambda: len(held) >= 1, "cy's call was not answered")
        a.wait_for_timeout(2000)                        # every press has gone as far as it goes
        assert declined == []
        for route in held:
            route.continue_()
        a.unroute("**/chat/calls/*/answer")
        a.wait_for_function("(id) => { const c = window.Calls._state.call; return !!(c && c.id === id && c.pc); }",
                            arg=from_cy, timeout=15000)
        b.wait_for_function("() => !window.Calls.inCall()", timeout=10000)

        def state_of_cy_call():
            live = caller.get("/chat/calls/live").json()["calls"]
            return next((c.get("state") for c in live if c.get("id") == from_cy), None)
        _until(a, lambda: state_of_cy_call() == "active", "cy's call was not answered")
        a.wait_for_timeout(2000)                        # a decline on its way would have come by now
        assert state_of_cy_call() == "active"
        assert a.evaluate("() => window.Calls._state.call && window.Calls._state.call.id") == from_cy
        assert a.evaluate(OPEN) == 1
        _none_stray(b)
    finally:
        try:
            admin.delete_user(cy["id"])
        except Exception:  # noqa: BLE001
            pass
    assert _of_the_page(errors) == [], errors


def test_no_connection_is_left_open_as_calls_are_placed_answered_and_ended(media_browser, pair, admin):
    """A connection left open keeps what the relay holds for it (refreshed every minute) for as long as the tab stays
    open, though no call uses it. Each page counts every connection it makes; after each step, a page in a call has
    open only its call's connection, and a page in none has none open."""
    ada, bob = pair
    cy = admin.create_user(username=unique("cy"))
    try:
        _conversation(bob, ada)
        caller = ApiClient(BASE_URL)
        caller.login(cy["_username"], cy["_password"])
        r = caller.post("/chat/conversations", json={"people": [ada["id"]]})
        assert r.status_code in (200, 201), r.text
        with_cy = r.json()["conversation"]["id"]

        def ring_from_cy():
            out = caller.post(f"/chat/conversations/{with_cy}/calls",
                              json={"kind": "audio", "device": "liveTabCCCCCCCCC", "media": V1})
            assert out.status_code in (200, 201), out.text
            assert out.json()["call"]["state"] == "ringing", out.text
            return out.json()["call"]["id"]

        def live_state(call_id):
            live = caller.get("/chat/calls/live").json()["calls"]
            return next((c.get("state") for c in live if c.get("id") == call_id), None)

        def outcome_of(call_id):
            messages = caller.get(f"/chat/conversations/{with_cy}/messages").json()["messages"]
            calls = [(m.get("system") or {}).get("call") or {} for m in messages if m["kind"] == "system"]
            return next((c.get("outcome") for c in calls if c.get("id") == call_id), None)

        errors = []
        a = _page(media_browser, ada, errors, init=(CONNECTIONS,))
        b = _page(media_browser, bob, errors, init=(CONNECTIONS,))
        _open_conversation(a, bob["_username"])
        _open_conversation(b, ada["_username"])
        a.wait_for_timeout(1500)        # the settings the page reads once its socket is up are read by now
        a_call = a.locator("#chat-main-head .chat-call-btn[data-call=audio]")
        b_call = b.locator("#chat-main-head .chat-call-btn[data-call=audio]")

        # ada presses the call button twice while the settings are read: one call is placed, the second press goes
        # no further. bob answers, and they talk.
        held = []
        a.route("**/chat/calls/config", lambda route: held.append(route))
        a_call.evaluate("(button) => { button.click(); button.click(); }")
        _until(a, lambda: len(held) >= 2, "the settings were not read for each press")
        held.pop(0).continue_()
        a.wait_for_function("() => !!(window.Calls._state.call && window.Calls._state.call.pc)", timeout=15000)
        for route in held:
            route.continue_()                          # the second press's settings come now
        held.clear()
        a.unroute("**/chat/calls/config")
        a.wait_for_timeout(2000)
        assert a.evaluate(OPEN) == 1                   # the count sees the connection the call holds
        _none_stray(a)
        card = b.locator(".call-incoming")
        expect(card).to_be_visible(timeout=10000)
        card.get_by_role("button", name="Accept", exact=True).click()
        _connected(a)
        _connected(b)
        _none_stray(a)
        _none_stray(b)

        # ada leaves: both connections close.
        a.locator(".call-stage").get_by_role("button", name="Leave").click()
        b.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        _none_stray(a)
        _none_stray(b)

        # bob and cy ring ada; she answers bob, then cy while in bob's call: bob's call ends, its connection closes
        # on both sides, and cy's call holds the one connection ada has open. She leaves it.
        b_call.click()
        b.wait_for_function("() => !!(window.Calls._state.call && window.Calls._state.call.id)", timeout=15000)
        from_bob = b.evaluate("() => window.Calls._state.call.id")
        from_cy = ring_from_cy()
        for call_id in (from_bob, from_cy):
            expect(a.locator(f".call-incoming[data-call-id='{call_id}']")).to_be_visible(timeout=10000)
        a.locator(f".call-incoming[data-call-id='{from_bob}']").get_by_role("button", name="Accept", exact=True).click()
        _connected(a)
        _connected(b)
        a.locator(f".call-incoming[data-call-id='{from_cy}']").get_by_role("button", name="Accept", exact=True).click()
        a.wait_for_function("(id) => { const c = window.Calls._state.call; return !!(c && c.id === id && c.pc); }",
                            arg=from_cy, timeout=15000)
        b.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        _none_stray(a)
        _none_stray(b)
        assert a.evaluate(OPEN) == 1
        a.locator(".call-stage").get_by_role("button", name="Leave").click()
        a.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        _none_stray(a)
        # Her page has left at once; the vault learns it when her end arrives. Rung before that, she would still be
        # in cy's call for the vault, and bob's call would end at once as busy (nothing on bob's page waits for her
        # end, as it does when the call left is his own).
        _until(a, lambda: live_state(from_cy) is None, "ada's end of cy's call did not reach the vault")

        # bob and cy ring ada again; she presses Accept on both while the settings are read: bob's call, answered
        # first, goes on, and cy's is declined.
        b_call.click()
        b.wait_for_function("() => !!(window.Calls._state.call && window.Calls._state.call.id)", timeout=15000)
        from_bob = b.evaluate("() => window.Calls._state.call.id")
        from_cy = ring_from_cy()
        for call_id in (from_bob, from_cy):
            expect(a.locator(f".call-incoming[data-call-id='{call_id}']")).to_be_visible(timeout=10000)
        a.route("**/chat/calls/config", lambda route: held.append(route))
        a.evaluate("""(ids) => ids.forEach((id) =>
            document.querySelector(`.call-incoming[data-call-id="${id}"] .call-btn[aria-label="Accept"]`).click())""",
                   [from_bob, from_cy])
        _until(a, lambda: len(held) >= 2, "the settings were not read for each answer")
        held.pop(0).continue_()
        a.wait_for_function("(id) => { const c = window.Calls._state.call; return !!(c && c.id === id && c.pc); }",
                            arg=from_bob, timeout=15000)
        for route in held:
            route.continue_()                          # the second answer's settings come now
        held.clear()
        a.unroute("**/chat/calls/config")
        a.wait_for_timeout(2000)
        assert a.evaluate("() => window.Calls._state.call && window.Calls._state.call.id") == from_bob
        _none_stray(a)
        _connected(a)
        _connected(b)
        _none_stray(a)
        _none_stray(b)
        _until(a, lambda: outcome_of(from_cy) == "declined", "cy's call was not declined")

        # bob leaves: ada's call ends, both connections close.
        b.locator(".call-stage").get_by_role("button", name="Leave").click()
        a.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        _none_stray(a)
        _none_stray(b)

        # bob calls ada again, and they talk.
        b_call.click()
        card = a.locator(".call-incoming")
        expect(card).to_be_visible(timeout=10000)
        card.get_by_role("button", name="Accept", exact=True).click()
        _connected(a)
        _connected(b)
        _none_stray(a)
        _none_stray(b)

        # ada's session is refused during the call: her page signs out, which ends the call and closes its
        # connection, and bob's call ends. The page is kept (the sign-in page that would replace it waits). The
        # session is ended on the vault only once it has answered the call's end, held here a moment: a sign-out
        # sent first would end the session first, and the end, refused with it, would leave bob's call to go silent.
        refused, ends, sign_outs, ended = [], [], [], []

        def session_ended(route):
            refused.append(1)
            route.fulfill(status=401, content_type="application/json",
                          body=json.dumps({"detail": "Your session has ended."}))
        a.route("**/health", lambda route: None)
        a.evaluate("() => { window.__samePage = true; }")
        a.on("request", lambda r: sign_outs.append(1) if r.url.endswith("/auth/sign-out") else None)
        a.on("response", lambda r: ended.append(r.status) if r.url.endswith("/end") else None)
        a.route("**/chat/calls/*/end", lambda route: ends.append(route))
        a.route("**/chat/calls/*/alive", session_ended)
        a.wait_for_function("() => !window.Calls.inCall()", timeout=20000)
        assert refused, "the call ended before its page said it was there"
        _until(a, lambda: ends, "the call's end was not sent as the page signed out")
        a.wait_for_timeout(1000)                       # a sign-out that does not wait for the end is sent by now
        assert sign_outs == [], "the session was ended before the call's end was answered"
        ends.pop().continue_()
        _until(a, lambda: sign_outs, "the session was not ended once the call's end was answered")
        assert ended == [200], ended
        assert a.evaluate("() => window.__samePage === true")
        assert a.evaluate(OPEN) == 0
        b.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
        assert b.evaluate(OPEN) == 0
    finally:
        try:
            admin.delete_user(cy["id"])
        except Exception:  # noqa: BLE001
            pass
    signed_out = ("Failed to load resource", "Session expired, logging out")
    assert [e for e in errors if not any(w in e for w in signed_out)] == [], errors
