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
  * nothing of this writes an error to the console.
"""
import re

import pytest
from playwright.sync_api import Page, expect
from playwright.sync_api import TimeoutError as PlaywrightTimeout

from conftest import ApiClient, BASE_URL, unique
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on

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


# Every microphone and camera track the page is given, so a test can see whether any is left running.
TRACKS = """(() => {
    window.__tracks = [];
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => { const s = await real(c); s.getTracks().forEach((t) => window.__tracks.push(t)); return s; };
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
    page.wait_for_function("""async (kind) => {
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
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])

    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(a.locator(".call-stage")).to_be_visible()
    expect(a.locator("#call-status")).to_have_text("Calling…", timeout=10000)

    # bob, on his dashboard, is rung: the card in the corner, with who calls.
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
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
    assert errors == [], errors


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


def test_closing_the_tab_closes_the_calls_connection_at_once(media_browser, pair):
    """bob closes his tab during a call: his page closes its connection there and then (the relay frees what it held
    for it at once, as a group call's page does), and ada's call ends."""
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
    b.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: false }))")
    assert b.evaluate(OPEN) == 0
    a.wait_for_function("() => !window.Calls.inCall()", timeout=10000)
    _none_stray(a)
    # A setup message still on its way as the call ended (a late network address) is refused (409: the call is over),
    # and the browser notes every refused request on the console: the vault doing its job, not an error of the page.
    refused = "Failed to load resource: the server responded with a status of 409"
    assert [e for e in errors if refused not in e] == [], errors
