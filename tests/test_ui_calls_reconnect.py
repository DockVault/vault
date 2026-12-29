"""UI: a call that loses its connection says so at once and comes back by itself (static/js/call_connection.js), and a
call made small on a phone is a tab at the edge of the screen (static/js/call_dock.js). Real browsers with a fake
microphone, a laptop and a phone-sized page with touch:

  * the device offline: the lost screen over the whole call within two seconds, read out, its sound once, while the
    other side, which still hears, is shown nothing; online again: new addresses are set up at once, only ever offered
    by the caller, the screen goes and the sound of being back plays once;
  * nothing arriving any more, though no event says so: lost within about two and a half seconds;
  * a connection that has itself ended (as Firefox ends one after a change of network) is replaced by a new one, on
    whichever side it ended: muted stays muted, the camera and the screen go on, nothing is asked again;
  * a call that does not come back ends, and leaves neither the screen nor the tab behind;
  * the tab on the phone: whom the call is with, their microphone, the lost connection; a tap opens the call; moved
    with a long press, it is in that place in the next call too;
  * a group call: this device's own network gone is shown over the whole call, one other person's on their tile;
  * the set of sounds is picked under Your account, heard there, and kept with the account.
"""
import json
import os
import re
import time
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect

from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls import _connected, _conversation, _of_the_page, _open_conversation, _wait_flowing
from test_ui_calls import media_browser, pair  # noqa: F401
from test_ui_calls_phone_and_laptop import LAPTOP, PHONE_UPRIGHT, _group, _join, _page
from test_ui_group_calls import _mesh, browsers, trio  # noqa: F401
from _chat_settings_live import put_chat_setting

pytestmark = pytest.mark.ui

# Notes each sound the page asks for, how many tones it plays, and each offer or request to connect anew it sends.
# With __deaf set, nothing more arrives on any connection, neither in the browser's counts nor over a data channel, as
# on a network that is gone without a word.
WATCHED = """(() => {
    window.__cues = [];
    let sounds;
    Object.defineProperty(window, 'Sounds', { configurable: true, get: () => sounds, set(v) {
        const cue = v.cue;
        v.cue = (name) => { window.__cues.push(name); return cue(name); };
        sounds = v;
    } });
    window.__tones = 0;
    const start = OscillatorNode.prototype.start;
    OscillatorNode.prototype.start = function (...args) { window.__tones += 1; return start.apply(this, args); };
    window.__sent = [];
    const real = window.fetch;
    window.fetch = (url, options) => {
        try {
            const body = /\\/signal$/.test(String(url)) && JSON.parse(options.body);
            const d = body && body.data;
            if (d && d.type !== 'candidate') window.__sent.push([d.type, d.try || 0]);
        } catch (_) { /* not one of these */ }
        return real(url, options);
    };
    const stats = RTCPeerConnection.prototype.getStats;
    const last = new WeakMap();
    RTCPeerConnection.prototype.getStats = async function (...args) {
        // A browser that hears nothing more still counts, and says when it did.
        if (window.__deaf && last.has(this)) {
            last.get(this).forEach((s) => { s.timestamp = Date.now(); });
            return last.get(this);
        }
        const report = await stats.apply(this, args);
        const kept = new Map();
        report.forEach((s, id) => kept.set(id, Object.assign({}, s)));
        last.set(this, kept);
        return report;
    };
    const channel = RTCDataChannel.prototype;
    const on = Object.getOwnPropertyDescriptor(channel, 'onmessage');
    Object.defineProperty(channel, 'onmessage', { configurable: true, get() { return on.get.call(this); }, set(fn) {
        on.set.call(this, (e) => { if (!window.__deaf) fn.call(this, e); });
    } });
})();"""

LOST = ".call-root .call-lost"


def _shot(page: Page, name: str):
    """A picture of the page, where CALL_SHOTS names a folder for them."""
    folder = os.environ.get("CALL_SHOTS")
    if folder:
        Path(folder).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(folder) / f"{name}.png"))


def _call(browser, people, errors, rings="laptop"):
    """A sound call between ada's laptop and bob's phone; ``rings`` is the caller's. Returns (laptop, phone)."""
    ada, bob = people
    cid = _conversation(bob, ada)
    laptop = _page(browser, ada, errors, LAPTOP, (WATCHED,))
    phone = _page(browser, bob, errors, PHONE_UPRIGHT, (WATCHED,))
    if rings == "laptop":
        _open_conversation(laptop, bob["_username"])
        laptop.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
        other = phone
    else:
        phone.evaluate("(id) => { window.Chat.want(id); document.getElementById('nav-chats').click(); }", cid)
        phone.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
        other = laptop
    other.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click(timeout=15000)
    for page in (laptop, phone):
        _connected(page)
        _wait_flowing(page, "audio")
        page.evaluate("() => { window.__cues.length = 0; window.__sent.length = 0; }")
    return laptop, phone


def _cues(page: Page) -> list:
    return page.evaluate("() => window.__cues.slice()")


def _path(page: Page) -> str:
    """The addresses' name in this side's last description: another one after the connection was set up anew."""
    sdp = page.evaluate("() => window.Calls._state.call.pc.localDescription.sdp")
    return re.search(r"a=ice-ufrag:(\S+)", sdp).group(1)


@pytest.mark.parametrize("rings", ["laptop", "phone"])
def test_a_phone_offline_says_so_at_once_and_reconnects_when_it_is_back(media_browser, pair, rings):  # noqa: F811
    errors = []
    laptop, phone = _call(media_browser, pair, errors, rings)
    before = _path(phone)
    lost = phone.locator(LOST)
    expect(lost).to_be_hidden()
    began = time.monotonic()
    phone.context.set_offline(True)
    expect(lost).to_be_visible(timeout=2000)
    assert time.monotonic() - began < 2.5
    expect(lost).to_contain_text("Connection lost.")
    expect(lost).to_contain_text("Reconnecting...")
    said = phone.locator(".call-lost-said")
    expect(said).to_have_text("Connection lost. Reconnecting...")
    assert said.get_attribute("aria-live") == "assertive" and said.get_attribute("role") == "alert"
    # Over the whole call, measured once the window has finished opening (it grows into place).
    phone.wait_for_function("() => !document.querySelector('.call-root > *').getAnimations().length", timeout=5000)
    call, over = phone.locator(".call-root > *").first.bounding_box(), lost.bounding_box()
    assert (over["width"], over["height"]) == (call["width"], call["height"]), (over, call)
    expect(phone.locator(".call-lost-time")).to_have_text("0:03", timeout=5000)
    _shot(phone, f"lost-phone-{rings}-rang")
    assert _cues(phone) == ["lost"]
    # The other side still hears this one: it is told nothing.
    assert laptop.locator(LOST).is_hidden() and _cues(laptop) == []
    # Nor does the top of the call go on saying that the connection is good.
    expect(phone.locator(".call-top .call-signal")).to_have_count(0)
    # Its buttons work meanwhile: the call can be hung up, and is not covered.
    expect(phone.get_by_role("button", name="Leave")).to_be_visible()

    phone.evaluate("() => { window.__sent.length = 0; }")
    phone.context.set_offline(False)
    phone.wait_for_function("() => window.__sent.length > 0", timeout=2000)
    expect(lost).to_be_hidden(timeout=15000)
    expect(said).to_have_text("Connected again.")
    phone.wait_for_function(
        "(old) => !window.Calls._state.call.pc.localDescription.sdp.includes('a=ice-ufrag:' + old + '\\r')",
        arg=before, timeout=10000)
    assert _cues(phone) == ["lost", "back"]
    # Only the caller offers; the person called asks for an offer and answers it.
    caller, called = (laptop, phone) if rings == "laptop" else (phone, laptop)
    kinds = {t for t, _ in caller.evaluate("() => window.__sent.slice()")}
    assert kinds == {"offer"}, kinds
    kinds = {t for t, _ in called.evaluate("() => window.__sent.slice()")}
    assert "offer" not in kinds and "answer" in kinds, kinds
    expect(phone.locator(".call-top .call-signal")).to_be_visible()
    _connected(phone)
    _wait_flowing(phone, "audio")
    _wait_flowing(laptop, "audio")
    # Every offer has its answer: the phone offers (or asks) once more when its socket is open, and the last answer can
    # still be on its way with the sound back already.
    for page in (caller, called):
        page.wait_for_function("""() => window.dockvaultSocketState === 'open' && !window.Calls._state.call.asked
            && window.Calls._state.call.pc.signalingState === 'stable'""", timeout=10000)
    # Leaving is no lost connection for the other side.
    laptop.evaluate("() => { window.__sent.length = 0; }")
    phone.get_by_role("button", name="Leave").click()
    expect(laptop.locator(".call-root > *")).to_have_count(0, timeout=10000)
    assert _cues(laptop) == [] and laptop.evaluate("() => window.__sent") == []
    assert _of_the_page(errors) == [], errors


def test_a_late_refusal_of_an_ended_call_leaves_the_next_call_alone(media_browser, pair):  # noqa: F811
    """A setup message of a call that ended can be answered (409) when the next call has begun."""
    ada, bob = pair
    errors = []
    laptop, phone = _call(media_browser, pair, errors)
    laptop.evaluate("""() => {
        const real = window.fetch;
        window.fetch = (url, options) => {
            if (window.__answer || !/\\/signal$/.test(String(url))) return real(url, options);
            return new Promise((go) => {
                window.__answer = () => go(new Response('{"detail": "over"}',
                    { status: 409, headers: { 'Content-Type': 'application/json' } }));
            });
        };
        window.dispatchEvent(new Event('online'));             // new addresses are offered: a setup message
    }""")
    laptop.wait_for_function("() => !!window.__answer", timeout=5000)
    laptop.get_by_role("button", name="Leave").click()
    expect(phone.locator(".call-root > *")).to_have_count(0, timeout=10000)
    laptop.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(phone.locator(".call-incoming")).to_be_visible(timeout=15000)
    laptop.evaluate("() => window.__answer()")
    laptop.wait_for_timeout(500)
    assert laptop.evaluate("() => window.Calls.inCall()")
    phone.locator(".call-incoming").get_by_role("button", name="Accept", exact=True).click()
    _connected(laptop)
    laptop.get_by_role("button", name="Leave").click()
    assert _of_the_page(errors) == [], errors


# The browser says from now on that this connection's own encryption has ended, and nothing arrives over it.
ENDED = """() => {
    const { pc } = window.Calls._state.call;
    window.__ended = pc;
    pc.getSenders = () => [{ transport: { state: 'failed' }, track: null }];
    Object.defineProperty(pc, 'connectionState', { configurable: true, get: () => 'failed' });
    pc.getStats = () => new Promise(() => {});
    pc.onconnectionstatechange();
}"""

# A drawn screen in the place of the browser's window that asks for one.
SCREEN = """(() => {
    window.__asked = 0;
    MediaDevices.prototype.getDisplayMedia = async () => {
        window.__asked += 1;
        const canvas = document.createElement('canvas');
        Object.assign(canvas, { width: 640, height: 360 });
        const draw = canvas.getContext('2d');
        let n = 0;
        setInterval(() => { n += 7; draw.fillStyle = `rgb(20, ${n % 200}, 90)`; draw.fillRect(0, 0, 640, 360); }, 60);
        return canvas.captureStream(15);
    };
})();"""


@pytest.mark.parametrize("ends", ["caller", "called", "both"])
def test_a_connection_that_ended_is_replaced_and_everything_in_the_call_goes_on(media_browser, pair, ends):  # noqa: F811
    ada, bob = pair
    errors = []
    _conversation(bob, ada)
    a = _page(media_browser, ada, errors, LAPTOP, (WATCHED, SCREEN))
    b = _page(media_browser, bob, errors, LAPTOP, (WATCHED, SCREEN))
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=video]").click()
    b.locator(".call-incoming").get_by_role("button", name="Accept with video").click(timeout=15000)
    for page in (a, b):
        _connected(page)
        _wait_flowing(page, "audio")
        _wait_flowing(page, "video")
    # ada is muted and shows a screen; bob's camera stays on.
    a.locator(".call-root").get_by_role("button", name="Mute").click()
    a.locator(".call-root").get_by_role("button", name="Show your screen").click()
    b.wait_for_function("() => window.Calls._state.call.peerState.screen && !window.Calls._state.call.peerState.mic",
                        timeout=10000)
    look = """() => { const c = window.Calls._state.call; return { began: c.startedAt, tracks: window.__tracks.length,
        asked: window.__asked, live: window.__tracks.filter((t) => t.readyState === 'live').length }; }"""
    before = [page.evaluate(look) for page in (a, b)]
    for page in {"caller": (a,), "called": (b,), "both": (a, b)}[ends]:
        page.evaluate(ENDED)
    for page in (a, b):
        page.wait_for_function("""() => { const c = window.Calls._state.call;
            return c && !c.reconnecting && c.pc !== window.__ended && c.pc.connectionState === 'connected'; }""",
                               timeout=15000)
        # Each side's second connection of the call, with halves of its secret of its own.
        page.wait_for_function("""() => { const { wire } = window.Calls._state.call;
            return wire.mine > 1 && wire.theirs > 1; }""", timeout=5000)
        expect(page.locator(LOST)).to_be_hidden(timeout=5000)
        _wait_flowing(page, "audio")
        _wait_flowing(page, "video")
    assert [page.evaluate(look) for page in (a, b)] == before
    sent = a.evaluate("""() => { const c = window.Calls._state.call; return c.pc.getTransceivers().map((t) => [
        t.sender.track && t.sender.track.enabled, t.sender.track === (t.receiver.track.kind === 'audio'
            ? c.local.getAudioTracks()[0] : c.screen.getVideoTracks()[0]), t.currentDirection]); }""")
    assert sent == [[False, True, "sendrecv"], [True, True, "sendrecv"]], sent
    b.wait_for_function("() => window.Calls._state.call.peerState.screen && !window.Calls._state.call.peerState.mic",
                        timeout=5000)
    # One picture and one voice of the other side, those of the connection in use, and both are played.
    for page in (a, b):
        assert page.evaluate("""() => { const c = window.Calls._state.call; return c.remote.getTracks().length === 2
            && c.pc.getReceivers().every((r) => c.remote.getTracks().includes(r.track) && r.track.readyState === 'live')
            && document.getElementById('call-remote-video').srcObject === c.remote; }""")
    b.wait_for_function("() => document.getElementById('call-remote-video').videoWidth === 640", timeout=10000)
    a.get_by_role("button", name="Leave").click()
    for page in (a, b):
        expect(page.locator(".call-root > *")).to_have_count(0, timeout=10000)
    assert a.evaluate("() => window.__tracks.every((t) => t.readyState === 'ended')")
    assert _of_the_page(errors) == [], errors


def test_silence_nobody_announces_is_a_lost_connection_within_seconds(media_browser, pair):  # noqa: F811
    errors = []
    laptop, phone = _call(media_browser, pair, errors)
    took = laptop.evaluate("""async () => {
        const from = performance.now();
        window.__deaf = true;
        while (!window.Calls._state.call.reconnecting) {
            if (performance.now() - from > 8000) return -1;
            await new Promise((go) => setTimeout(go, 20));
        }
        return performance.now() - from;
    }""")
    assert 1000 < took < 3200, took
    expect(laptop.locator(LOST)).to_be_visible()
    _shot(laptop, "lost-laptop")
    # Small, it still says so.
    laptop.get_by_role("button", name="Shrink the call").click()
    expect(laptop.locator(LOST)).to_be_visible()
    # Really there, over the page, once it has come in: nothing covers it, and it is not see-through.
    laptop.wait_for_function("""() => {
        const small = document.querySelector('.call-mini');
        const box = small && small.getBoundingClientRect();
        const top = box && document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 3);
        return !!top && small.contains(top) && getComputedStyle(small).opacity === '1';
    }""", timeout=5000)
    _shot(laptop, "lost-laptop-small")
    laptop.evaluate("() => { window.__deaf = false; }")
    expect(laptop.locator(LOST)).to_be_hidden(timeout=15000)
    assert _cues(laptop) == ["lost", "back"]
    assert phone.locator(LOST).is_hidden()
    assert _of_the_page(errors) == [], errors


def test_a_call_that_does_not_come_back_ends_and_leaves_nothing_behind(media_browser, pair):  # noqa: F811
    errors = []
    laptop, phone = _call(media_browser, pair, errors)
    phone.get_by_role("button", name="Shrink the call").click()
    expect(phone.locator("#call-tab")).to_be_visible()
    # Given up after 45 seconds: four here.
    phone.evaluate("() => { window.CallConnection.GIVE_UP_MS = 4000; window.__deaf = true; }")
    phone.context.set_offline(True)
    expect(phone.locator("#call-tab")).to_have_class("call-tab is-lost", timeout=2000)
    phone.wait_for_function("() => !window.Calls._state.call", timeout=9000)
    expect(phone.locator("#call-tab")).to_have_count(0)
    expect(phone.locator(".call-lost, .call-lost-said")).to_have_count(0)
    assert _cues(phone) == ["lost"], "it never came back"
    phone.context.set_offline(False)
    assert _of_the_page(errors) == [], errors


def test_a_call_made_small_on_a_phone_is_a_tab_that_opens_it(media_browser, pair):  # noqa: F811
    errors = []
    laptop, phone = _call(media_browser, pair, errors)
    ada = pair[0]
    phone.get_by_role("button", name="Shrink the call").click()
    tab = phone.locator("#call-tab")
    expect(tab).to_be_visible()
    expect(phone.locator(".call-mini")).to_be_hidden()
    expect(tab).to_have_attribute("aria-label", f"Open the call with {ada['_username']}")
    laptop.locator(".call-controls").get_by_role("button", name="Mute", exact=True).click()
    expect(tab).to_have_attribute("aria-label", f"Open the call with {ada['_username']}. They are muted")
    expect(tab.locator(".call-tab-muted")).to_be_visible()
    phone.wait_for_timeout(700)
    _shot(phone, "dock-phone")
    # Nothing of the page's own is under it, on any of its main pages.
    for section in ("dashboard", "vaults", "chats"):
        phone.evaluate("(s) => document.querySelector(`.sidebar-item[data-section='${s}'], #nav-${s}`).click()",
                       section)
        phone.wait_for_timeout(900)
        covered = phone.evaluate("""() => { const t = document.getElementById('call-tab').getBoundingClientRect();
            return Array.from(document.querySelectorAll('.navbar, .chat-composer, .btn-primary')).filter((n) => {
                const r = n.getBoundingClientRect();
                return r.width && r.height && t.left < r.right && t.right > r.left
                    && t.top < r.bottom && t.bottom > r.top;
            }).map((n) => n.className + ' ' + n.textContent.trim().slice(0, 30)); }""")
        assert covered == [], (section, covered)
        _shot(phone, f"dock-phone-{section}")
    # The lost connection shows on the tab too, with the time since.
    phone.context.set_offline(True)
    expect(tab).to_have_class("call-tab is-lost", timeout=2000)
    expect(tab.locator(".call-tab-time")).to_have_text("0:02", timeout=4000)
    _shot(phone, "dock-phone-lost")
    phone.context.set_offline(False)
    expect(tab).to_have_class("call-tab", timeout=15000)
    # Moved with a long press, then opened with a tap.
    box = tab.bounding_box()
    phone.mouse.move(box["x"] + 30, box["y"] + 25)
    phone.mouse.down()
    phone.wait_for_timeout(1150)
    phone.mouse.move(40, 620, steps=5)
    phone.mouse.up()
    phone.wait_for_timeout(500)
    assert tab.bounding_box()["x"] == 0
    kept = phone.evaluate("() => localStorage.getItem('callTabPlace')")
    assert json.loads(kept)["side"] == "left"
    tab.tap()
    expect(phone.get_by_role("button", name="Shrink the call")).to_be_visible()
    expect(tab).to_have_count(0)
    # Shrunk again (as in any later call), it is where it was put.
    phone.get_by_role("button", name="Shrink the call").click()
    phone.wait_for_timeout(500)
    assert phone.locator("#call-tab").bounding_box()["x"] == 0
    laptop.get_by_role("button", name="Leave").click()
    expect(phone.locator("#call-tab")).to_have_count(0, timeout=10000)
    assert _of_the_page(errors) == [], errors


def test_a_group_call_shows_its_own_network_over_the_call_and_anothers_on_their_tile(browsers, trio):  # noqa: F811
    errors = []
    laptop, phone, _ = _group(browsers, trio, errors, PHONE_UPRIGHT, (WATCHED,), (WATCHED,), video=False)
    _join(phone, video=False)
    _mesh((laptop, phone))
    for page in (laptop, phone):
        page.wait_for_timeout(1500)
        page.evaluate("() => { window.__cues.length = 0; }")
    lost = ".group-call-stage .call-lost"
    phone.context.set_offline(True)
    expect(phone.locator(lost)).to_be_visible(timeout=2000)
    _shot(phone, "lost-phone-group")
    assert _cues(phone) == ["lost"]
    expect(phone.locator(".group-call-stage .call-signal:visible")).to_have_count(0)
    assert laptop.locator(lost).is_hidden() and _cues(laptop) == []
    phone.context.set_offline(False)
    expect(phone.locator(lost)).to_be_hidden(timeout=15000)
    assert _cues(phone) == ["lost", "back"]
    # Nothing comes from the one other person, and this device's own line to the vault is up: theirs, not ours.
    bob = trio[1]["id"]
    laptop.evaluate("() => { window.__deaf = true; }")
    laptop.wait_for_function("(id) => window.GroupCalls._state.call.people.get(id).quiet", arg=bob, timeout=4000)
    expect(laptop.locator(lost)).to_be_hidden()
    assert _cues(laptop) == []
    laptop.evaluate("() => { window.__deaf = false; }")
    laptop.wait_for_function("(id) => !window.GroupCalls._state.call.people.get(id).quiet", arg=bob, timeout=15000)
    # Small on the phone: a tab with the group's initials, and this person's own microphone.
    phone.get_by_role("button", name="Make the call small").click()
    tab = phone.locator("#call-tab")
    expect(tab).to_be_visible()
    assert tab.get_attribute("aria-label").startswith("Open the call with Team")
    _shot(phone, "dock-phone-group")
    tab.tap()
    expect(tab).to_have_count(0)
    expect(phone.locator(".group-call-stage")).to_be_visible()
    assert _of_the_page(errors) == [], errors


def test_the_set_of_sounds_is_picked_heard_and_kept_with_the_account(media_browser, pair, admin):  # noqa: F811
    errors = []
    ada = pair[0]
    page = _page(media_browser, ada, errors, LAPTOP, (WATCHED,))
    page.evaluate("() => openUserSettingsModal('preferences')")
    pick = page.get_by_label("Sounds of a call")
    expect(pick).to_be_visible(timeout=10000)
    expect(pick.locator("option")).to_have_text(["The vault's default (Motif)", "Motif", "Chime", "Bells", "Piano"])
    expect(pick).to_have_value("vault")
    with page.expect_response(lambda r: r.url.endswith("/users/me/preferences") and r.request.method == "PUT") as saved:
        pick.select_option("chime")
    assert saved.value.status == 200 and saved.value.request.post_data_json == {"call_sounds": "chime"}
    for name in ("Ring", "Connection lost", "Connected again"):
        page.evaluate("() => { window.__tones = 0; }")
        page.get_by_role("button", name=f"Play: {name}", exact=True).click()
        page.wait_for_function("() => window.__tones > 0", timeout=5000)
    assert page.evaluate("() => window.Sounds.current()") == "chime"
    page.locator("#us-call-sounds").scroll_into_view_if_needed()
    _shot(page, "sounds-your-account")
    page.wait_for_function("() => !window.Sounds._state.loop", timeout=5000)      # the ring played once
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_function("() => window.Sounds.current() === 'chime'", timeout=10000)
    # Another vault default counts for whoever has not picked.
    key = "chat_call_sounds"
    assert put_chat_setting(admin, key, "piano").status_code == 200
    try:
        bob = _page(media_browser, pair[1], errors, LAPTOP, (WATCHED,))
        end = time.monotonic() + 30
        read = "async () => { await window.Calls.loadConfig(true); return window.Sounds.current(); }"
        while bob.evaluate(read) != "piano":
            assert time.monotonic() < end, "the vault's default never reached the page"
            bob.wait_for_timeout(500)
        page.evaluate("() => window.Calls.loadConfig(true)")
        assert page.evaluate("() => window.Sounds.current()") == "chime"
    finally:
        assert put_chat_setting(admin, key, "motif").status_code == 200
    assert _of_the_page(errors) == [], errors
