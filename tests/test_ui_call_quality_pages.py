"""UI: a call shows how its connection is doing, and lowers what it sends while that side struggles.

Real browsers, each with a fake microphone and camera. One side's getStats is replaced by readings the test chooses
(the numbers a struggling upload gives: slow there and back, much lost on the way, the picture held back by the
upload), then good ones again. On that side:

  * the other person's sign goes from good to poor, as bars and a word, with a plain tooltip; and back to good;
  * this person is told, once, in plain words, what will help ("turning video off"), in a region read out politely;
    and the words go when the connection is good again;
  * the camera's picture is sent smaller and slower while it struggles, and as before once it is good again;
  * nothing of it goes to the server or to the console.

In a call between two (static/js/calls.js); the readings are graded by static/js/call_quality.js, whose rules are
tested apart.
"""
import pytest
from playwright.sync_api import expect

from test_api_calls import calls_on  # noqa: F401
from test_ui_call_quality import _reading
from test_ui_calls import _connected, _conversation, _open_conversation, media_browser, pair  # noqa: F401
from test_ui_calls import _page as _call_page

pytestmark = pytest.mark.ui

# The page's own readings, replaced by the test's once it gives some (window.__stats).
STATS = """(() => {
    const real = RTCPeerConnection.prototype.getStats;
    RTCPeerConnection.prototype.getStats = function (...args) {
        const fake = window.__stats;
        if (!fake || args.length) return real.apply(this, args);
        return Promise.resolve(new Map(fake.map((s) => [s.id, s])));
    };
})();"""

POOR = _reading(rtt=0.8, out_loss=0.1, why="bandwidth")
GOOD = _reading()
STRUGGLING = "Your connection is struggling: turning video off will help."
# Words of the readings that must never leave the page.
STATS_WORDS = ("roundTripTime", "fractionLost", "qualityLimitationReason", "availableOutgoingBitrate", "jitter",
               "freezeCount", "struggling", "poor")

# Readings every 0.3 s instead of every few seconds (read when a call starts).
FAST = "(s) => { window.__stats = s; window.CallQuality.INTERVAL_MS = 300; }"

# The text the hint region has said since the observer was set (each change once).
WATCH_HINT = """(sel) => {
    window.__said = [];
    const n = document.querySelector(sel);
    new MutationObserver(() => window.__said.push(n.textContent)).observe(n, { childList: true, characterData: true, subtree: true });
}"""

PAIR_PICTURE = """() => {
    const pc = window.Calls._state.call.pc;
    const t = pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
    const e = (t.sender.getParameters().encodings || [])[0] || {};
    return { scale: e.scaleResolutionDownBy, fps: e.maxFramerate === undefined ? null : e.maxFramerate,
             rate: e.maxBitrate === undefined ? null : e.maxBitrate, sending: !!t.sender.track };
}"""


def _kept(page, sent, said):
    page.on("request", lambda r: sent.append(f"{r.url} {r.post_data or ''}"))
    page.on("console", lambda m: said.append(m.text))


def _nothing_left_the_page(sent, said):
    for words in (sent, said):
        leaked = [w for w in words if any(x.lower() in w.lower() for x in STATS_WORDS)]
        assert leaked == [], leaked


def test_a_call_between_two_shows_a_struggling_connection_and_sends_less_until_it_is_good(media_browser, pair):  # noqa: F811
    ada, bob = pair
    _conversation(bob, ada)
    errors, sent, said = [], [], []
    a = _call_page(media_browser, ada, errors, init=(STATS,))
    b = _call_page(media_browser, bob, errors)
    _kept(a, sent, said)
    _open_conversation(a, bob["_username"])
    a.evaluate(FAST, GOOD)
    a.locator("#chat-main-head .chat-call-btn[data-call=video]").click()
    card = b.locator(".call-incoming")
    expect(card).to_contain_text("Incoming video call", timeout=10000)
    card.get_by_role("button", name="Accept with video", exact=True).click()
    _connected(a)
    _connected(b)

    sign = a.locator(".call-stage .call-top .call-signal")
    hint = a.locator("#call-hint")
    expect(sign).to_be_visible(timeout=5000)
    expect(sign).to_have_attribute("data-level", "good")
    assert hint.get_attribute("aria-live") == "polite" and hint.get_attribute("role") == "status"
    expect(hint).to_have_text("")
    before = a.evaluate(PAIR_PICTURE)
    assert before["sending"] and before["scale"] in (None, 1) and before["fps"] is None, before

    a.evaluate(WATCH_HINT, "#call-hint")
    a.evaluate("(s) => { window.__stats = s; }", POOR)
    expect(sign).to_have_attribute("data-level", "poor", timeout=10000)
    expect(sign).to_contain_text("Poor")
    assert sign.get_attribute("title").startswith(f"Connection with {bob['_username']}: poor")
    expect(hint).to_have_text(STRUGGLING, timeout=10000)
    a.wait_for_function("() => window.Calls._state.call.quality.step === 2", timeout=10000)
    a.wait_for_timeout(1500)
    assert a.evaluate("() => window.__said") == [STRUGGLING]
    assert a.evaluate(PAIR_PICTURE) == {"scale": 4, "fps": 10, "rate": None, "sending": True}

    a.evaluate("(s) => { window.__stats = s; }", GOOD)
    expect(sign).to_have_attribute("data-level", "good", timeout=10000)
    expect(hint).to_have_text("", timeout=10000)
    a.wait_for_function("() => window.Calls._state.call.quality.step === 0", timeout=15000)
    assert a.evaluate(PAIR_PICTURE) == {"scale": 1, "fps": None, "rate": None, "sending": True}
    assert a.evaluate("() => window.__said") == [STRUGGLING, ""]
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    _nothing_left_the_page(sent, said)
    assert errors == [], errors
