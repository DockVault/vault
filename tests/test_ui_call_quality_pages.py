"""UI: a call shows how its connection is doing, and lowers what it sends while that side struggles.

Real browsers, each with a fake microphone and camera. One side's getStats is replaced by readings the test chooses
(the numbers a struggling upload gives: slow there and back, much lost on the way, the picture held back by the
upload), then good ones again. On that side:

  * the other person's sign goes from good to poor, as bars and a word, with a plain tooltip; and back to good;
  * this person is told, once, in plain words, what will help ("turning video off"), in a region read out politely;
    and the words go when the connection is good again;
  * the camera's picture is sent smaller and slower while it struggles, and as before once it is good again; a screen
    shown meanwhile keeps its size and is only sent slower, at each step, also as the step changes while it is shown;
  * in a group call, only the connection that struggles is lowered, and one poor connection among good ones is the
    other person's: this person is told nothing;
  * nothing of it goes to the server or to the console.

Both in a group call (static/js/group_calls.js) and in a call between two (static/js/calls.js); the readings are
graded by static/js/call_quality.js, whose rules are tested apart.
"""
import pytest
from playwright.sync_api import expect

from _sent_by_a_page import with_a_word_of, without_random
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_call_quality import _reading
from test_ui_calls import _connected, _conversation, _open_conversation, media_browser, pair  # noqa: F401
from test_ui_calls import _page as _call_page
from test_ui_group_calls import _open, browsers, trio  # noqa: F401
from test_ui_group_calls_screen import _page as _group_page
from test_ui_group_calls_setup import _connected_within, _join_button, _team

pytestmark = pytest.mark.ui

# The readings the test gives, as a report. How much this browser sent, and when it counted that, stays its own: the
# page holds it against what was sealed (static/js/call_crypto.js), and ends the call when more left than that.
REPORT = """const own = async (pc, real, fake) => {
        const sent = {};
        (await real.call(pc)).forEach((s) => { if (s.type === 'outbound-rtp') sent[s.kind] = s; });
        const its = ({ framesSent = 0, bytesSent = 0, timestamp } = {}) => ({ framesSent, bytesSent, timestamp });
        return new Map(fake.map((s) => [s.id, s.type !== 'outbound-rtp' ? s : { ...s, ...its(sent[s.kind]) }]));
    };"""

# The page's own readings, replaced by the test's once it gives some (window.__stats: readings, or a function giving
# the next readings each time, as IN_TURN makes).
STATS = """(() => {
    const real = RTCPeerConnection.prototype.getStats;
    """ + REPORT + """
    RTCPeerConnection.prototype.getStats = function (...args) {
        let fake = window.__stats;
        if (typeof fake === 'function') fake = fake();
        if (!fake || args.length) return real.apply(this, args);
        return own(this, real, fake);
    };
})();"""

# The same, but readings for the connection with one person only (window.__statsBy: their id -> readings), in a
# group call; the others' connections give window.__stats.
STATS_BY = """(() => {
    const real = RTCPeerConnection.prototype.getStats;
    """ + REPORT + """
    RTCPeerConnection.prototype.getStats = function (...args) {
        if (args.length) return real.apply(this, args);
        const by = window.__statsBy || {};
        const c = window.GroupCalls && window.GroupCalls._state.call;
        let fake = window.__stats;
        if (c) c.people.forEach((peer, id) => { if (peer.pc === this && by[id]) fake = by[id]; });
        if (typeof fake === 'function') fake = fake();
        if (!fake) return real.apply(this, args);
        return own(this, real, fake);
    };
})();"""

# A struggling upload: little room on the way out, which is what holds the picture back.
POOR = _reading(rtt=0.8, out_loss=0.1, why="bandwidth", outgoing=40_000)
GOOD = _reading()
# Some of what is sent lost on the way: fair, and it neither lowers what is sent nor counts toward raising it.
TIGHT = _reading(out_loss=0.03)
# Readings given one after another (one per reading of the connection), the last from then on; ``key``: for the
# connection with that person only (window.__statsBy), else for every connection (window.__stats).
IN_TURN = """([key, readings]) => {
    let i = 0;
    const next = () => readings[Math.min(i++, readings.length - 1)];
    if (key) window.__statsBy = { [key]: next }; else window.__stats = next;
}"""
STRUGGLING = "Your connection is struggling: turning video off will help."
STRUGGLING_SCREEN = "Your connection is struggling: stopping the screen you show will help."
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

GROUP_PICTURE = """() => Array.from(window.GroupCalls._state.call.people.values(), (p) => {
    const t = p.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
    const e = (t.sender.getParameters().encodings || [])[0] || {};
    return { scale: e.scaleResolutionDownBy, fps: e.maxFramerate, rate: e.maxBitrate, sending: !!t.sender.track };
})"""

# What each connection of a group call sends on its picture line, by whom it is with.
PICTURE_BY = """() => {
    const out = {};
    window.GroupCalls._state.call.people.forEach((p, id) => {
        const t = p.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
        const e = (t.sender.getParameters().encodings || [])[0] || {};
        out[id] = { scale: e.scaleResolutionDownBy, fps: e.maxFramerate, rate: e.maxBitrate, step: p.quality ? p.quality.step : 0 };
    });
    return out;
}"""

PAIR_PICTURE = """() => {
    const pc = window.Calls._state.call.pc;
    const t = pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
    const e = (t.sender.getParameters().encodings || [])[0] || {};
    return { scale: e.scaleResolutionDownBy, fps: e.maxFramerate === undefined ? null : e.maxFramerate,
             rate: e.maxBitrate === undefined ? null : e.maxBitrate, sending: !!t.sender.track };
}"""


def _kept(page, sent, said):
    page.on("request", lambda r: sent.append(f"{r.url} {without_random(r.post_data)}"))
    page.on("console", lambda m: said.append(m.text))


def _nothing_left_the_page(sent, said):
    for words in (sent, said):
        leaked = with_a_word_of(STATS_WORDS, words)
        assert leaked == [], leaked


def test_a_group_call_shows_a_struggling_connection_and_sends_less_until_it_is_good(browsers, trio):  # noqa: F811
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors, sent, said = [], [], []
    a, b = (_group_page(br, user, errors, STATS) for br, user in zip(browsers, (ada, bob)))
    _kept(a, sent, said)
    for p in (a, b):
        _open(p, title)
    a.evaluate(FAST, GOOD)
    a.locator(".group-call-start-btn", has_text="With video").click()
    expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
    _join_button(b).click()
    _connected_within([a, b], 30)

    tile = a.locator(f".group-call-tile[data-user='{bob['id']}']")
    sign = tile.locator(".call-signal")
    hint = a.locator(".group-call-stage .call-hint")
    expect(sign).to_be_visible(timeout=5000)
    expect(sign).to_have_attribute("data-level", "good")
    expect(sign).to_contain_text("Good")
    assert hint.get_attribute("aria-live") == "polite" and hint.get_attribute("role") == "status"
    expect(hint).to_have_text("")
    before = a.evaluate(GROUP_PICTURE)
    assert before == [{"scale": 1, "fps": 15, "rate": 250000, "sending": True}], before

    # The upload struggles: poor, told once, the camera sent smaller and slower.
    a.evaluate(WATCH_HINT, ".group-call-stage .call-hint")
    a.evaluate("(s) => { window.__stats = s; }", POOR)
    expect(sign).to_have_attribute("data-level", "poor", timeout=10000)
    expect(sign).to_contain_text("Poor")
    assert sign.get_attribute("title").startswith(f"Connection with {bob['_username']}: poor")
    expect(hint).to_have_text(STRUGGLING, timeout=10000)
    a.wait_for_function(FIRST_STEP_IS, arg=2, timeout=10000)
    a.wait_for_timeout(1500)                            # several readings more: said once, not again
    assert a.evaluate("() => window.__said") == [STRUGGLING]
    assert a.evaluate(GROUP_PICTURE) == [{"scale": 4, "fps": 5, "rate": 62500, "sending": True}]

    # Good again: the sign, the words and the picture as before.
    a.evaluate("(s) => { window.__stats = s; }", GOOD)
    expect(sign).to_have_attribute("data-level", "good", timeout=10000)
    expect(hint).to_have_text("", timeout=10000)
    a.wait_for_function(FIRST_STEP_IS, arg=0, timeout=15000)
    assert a.evaluate(GROUP_PICTURE) == before
    assert a.evaluate("() => window.__said") == [STRUGGLING, ""]
    _nothing_left_the_page(sent, said)
    assert errors == [], errors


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
    # The camera's picture within a laptop's limits (720 lines, 30 frames a second, 1.5 Mbit/s), not lowered.
    a.wait_for_function(f"() => ({PAIR_PICTURE})().rate === 1500000", timeout=5000)
    before = a.evaluate(PAIR_PICTURE)
    assert before == {"scale": 1, "fps": 30, "rate": 1500000, "sending": True}, before

    a.evaluate(WATCH_HINT, "#call-hint")
    a.evaluate("(s) => { window.__stats = s; }", POOR)
    expect(sign).to_have_attribute("data-level", "poor", timeout=10000)
    expect(sign).to_contain_text("Poor")
    assert sign.get_attribute("title").startswith(f"Connection with {bob['_username']}: poor")
    expect(hint).to_have_text(STRUGGLING, timeout=10000)
    a.wait_for_function(PAIR_STEP_IS, arg=2, timeout=10000)
    a.wait_for_timeout(1500)
    assert a.evaluate("() => window.__said") == [STRUGGLING]
    assert a.evaluate(PAIR_PICTURE) == {"scale": 4, "fps": 10, "rate": 375000, "sending": True}

    # ada shows her screen while it still struggles: the screen keeps its size, and is only sent slower; the words now
    # say what will help with a screen.
    a.locator(".call-stage").get_by_role("button", name="Show your screen").click()
    a.wait_for_function("() => window.Calls._state.call.sharing === true", timeout=10000)
    expect(hint).to_have_text(STRUGGLING_SCREEN, timeout=10000)
    a.wait_for_function("""() => { const pc = window.Calls._state.call.pc;
        const t = pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
        const e = (t.sender.getParameters().encodings || [])[0] || {};
        return e.scaleResolutionDownBy === 1 && e.maxFramerate === 4; }""", timeout=5000)
    assert a.evaluate(PAIR_PICTURE) == {"scale": 1, "fps": 4, "rate": None, "sending": True}

    # Better for four readings, raised a step while the screen is shown, and held there: about half its frames, its
    # size kept.
    a.evaluate(IN_TURN, [None, [GOOD] * 4 + [TIGHT]])
    a.wait_for_function(PAIR_STEP_IS, arg=1, timeout=10000)
    a.wait_for_function("""() => { const pc = window.Calls._state.call.pc;
        const t = pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
        return ((t.sender.getParameters().encodings || [])[0] || {}).maxFramerate === 8; }""", timeout=5000)
    a.wait_for_timeout(900)                             # several readings more: held at that step
    assert a.evaluate(PAIR_PICTURE) == {"scale": 1, "fps": 8, "rate": None, "sending": True}
    assert a.evaluate("() => window.Calls._state.call.quality.step") == 1

    a.evaluate("(s) => { window.__stats = s; }", GOOD)
    expect(sign).to_have_attribute("data-level", "good", timeout=10000)
    expect(hint).to_have_text("", timeout=10000)
    a.wait_for_function(PAIR_STEP_IS, arg=0, timeout=15000)
    assert a.evaluate(PAIR_PICTURE) == {"scale": 1, "fps": None, "rate": None, "sending": True}
    assert a.evaluate("() => window.__said") == [STRUGGLING, STRUGGLING_SCREEN, ""]
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    _nothing_left_the_page(sent, said)
    assert errors == [], errors


# The picture held back for bandwidth with less room on the way out than any step's rate; then with room for every
# step's rate while the browser still says bandwidth, as it does for a picture hard to compress (a noisy camera, much
# movement) at whatever rate it is given.
SQUEEZED = _reading(why="bandwidth", outgoing=200_000)
ROOMY = _reading(why="bandwidth", outgoing=5_000_000)


def test_a_call_between_two_comes_back_to_its_full_picture_once_the_upload_has_room(media_browser, pair):  # noqa: F811
    """The picture sent is lowered to the lowest step while the upload has too little room for it. Once the upload has
    room for the rate the page gives the picture, the picture is held back only by that rate, though the browser still
    says bandwidth: it is raised step by step to the camera's full picture, and the sign shows good again."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _call_page(media_browser, ada, errors, init=(STATS,))
    b = _call_page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.evaluate(FAST, GOOD)
    a.locator("#chat-main-head .chat-call-btn[data-call=video]").click()
    card = b.locator(".call-incoming")
    expect(card).to_contain_text("Incoming video call", timeout=10000)
    card.get_by_role("button", name="Accept with video", exact=True).click()
    _connected(a)
    _connected(b)
    a.wait_for_function(f"() => ({PAIR_PICTURE})().rate === 1500000", timeout=5000)

    a.evaluate("(s) => { window.__stats = s; }", SQUEEZED)
    a.wait_for_function(PAIR_STEP_IS, arg=2, timeout=10000)
    a.wait_for_function(f"() => ({PAIR_PICTURE})().rate === 375000", timeout=5000)
    assert a.evaluate(PAIR_PICTURE) == {"scale": 4, "fps": 10, "rate": 375000, "sending": True}

    a.evaluate("(s) => { window.__stats = s; }", ROOMY)
    a.wait_for_function(PAIR_STEP_IS, arg=0, timeout=15000)
    a.wait_for_function(f"() => ({PAIR_PICTURE})().rate === 1500000", timeout=5000)
    assert a.evaluate(PAIR_PICTURE) == {"scale": 1, "fps": 30, "rate": 1500000, "sending": True}
    expect(a.locator(".call-stage .call-top .call-signal")).to_have_attribute("data-level", "good", timeout=10000)
    a.wait_for_timeout(1500)                           # several readings more: held at the full picture
    assert a.evaluate("() => window.Calls._state.call.quality.step") == 0
    a.locator(".call-stage").get_by_role("button", name="Leave").click()
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    assert errors == [], errors


# The step a connection is lowered by, once it has been read at least once (it has none before its first reading, and
# a wait whose check throws ends at once instead of waiting): a group call's connection with one person, with the first
# person, and a call between two.
STEP_IS = """([id, step]) => {
    const q = window.GroupCalls._state.call.people.get(id).quality;
    return !!q && q.step === step;
}"""
# The frame rate a group call's connection with one person sends its picture line at.
SCREEN_FPS_IS = """([id, fps]) => {
    const p = window.GroupCalls._state.call.people.get(id);
    const t = p.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
    return ((t.sender.getParameters().encodings || [])[0] || {}).maxFramerate === fps;
}"""
FIRST_STEP_IS = """(step) => {
    const q = window.GroupCalls._state.call.people.values().next().value.quality;
    return !!q && q.step === step;
}"""
PAIR_STEP_IS = """(step) => {
    const q = window.Calls._state.call.quality;
    return !!q && q.step === step;
}"""


def test_in_a_group_call_only_the_struggling_connection_is_lowered_and_a_screen_only_slower(browsers, trio):  # noqa: F811
    """ada, bob and cyd in a video call. ada's connection with bob struggles (her upload to him holds the picture
    back, much is lost); the one with cyd is good, its picture held back only by the rate the page gives it (the
    browser says bandwidth with room on the way out for more). Only what goes to bob is lowered; one poor connection
    among good ones is bob's side, so ada is told nothing about her own. She then shows her screen: what goes to bob
    keeps the screen's size and is only sent slower, what goes to cyd is as for anyone; good again, as for anyone."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors, sent, said = [], [], []
    a = _group_page(browsers[0], ada, errors, STATS_BY)
    b = _group_page(browsers[1], bob, errors)
    d = _group_page(browsers[2], cyd, errors)
    _kept(a, sent, said)
    for p in (a, b, d):
        _open(p, title)
    a.evaluate(FAST, GOOD)
    a.locator(".group-call-start-btn", has_text="With video").click()
    expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
    _join_button(b).click()
    _join_button(d).click()
    _connected_within([a, b, d], 30)
    hint = a.locator(".group-call-stage .call-hint")
    expect(hint).to_have_text("")
    a.evaluate(WATCH_HINT, ".group-call-stage .call-hint")

    a.evaluate("([b, s, c, r]) => { window.__statsBy = { [b]: s, [c]: r }; }", [bob["id"], POOR, cyd["id"], ROOMY])
    a.wait_for_function(STEP_IS, arg=[bob["id"], 2], timeout=10000)
    a.wait_for_timeout(1500)                            # several readings more
    sent_to = a.evaluate(PICTURE_BY)
    assert sent_to[bob["id"]] == {"scale": 4, "fps": 5, "rate": 62500, "step": 2}, sent_to
    assert sent_to[cyd["id"]] == {"scale": 1, "fps": 15, "rate": 250000, "step": 0}, sent_to
    expect(a.locator(f".group-call-tile[data-user='{bob['id']}'] .call-signal")).to_have_attribute("data-level", "poor")
    expect(a.locator(f".group-call-tile[data-user='{cyd['id']}'] .call-signal")).to_have_attribute("data-level", "good")
    assert a.evaluate("() => window.__said") == []
    expect(hint).to_have_text("")

    a.locator(".group-call-stage").get_by_role("button", name="Show your screen").click()
    a.wait_for_function("() => window.GroupCalls._state.call.sharing === true", timeout=10000)
    a.wait_for_function("""([b, c]) => { const out = {};
        window.GroupCalls._state.call.people.forEach((p, id) => {
            const t = p.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
            out[id] = ((t.sender.getParameters().encodings || [])[0] || {}).maxFramerate; });
        return out[b] === 1 && out[c] === 5; }""", arg=[bob["id"], cyd["id"]], timeout=5000)
    sent_to = a.evaluate(PICTURE_BY)
    screen = sent_to[cyd["id"]]["scale"]
    assert screen >= 1 and sent_to[cyd["id"]] == {"scale": screen, "fps": 5, "rate": 500000, "step": 0}, sent_to
    assert sent_to[bob["id"]] == {"scale": screen, "fps": 1, "rate": 500000, "step": 2}, sent_to

    # Better for four readings, raised a step while the screen is shown, and held there: about half its frames, its
    # size as for anyone.
    a.evaluate(IN_TURN, [bob["id"], [GOOD] * 4 + [TIGHT]])
    a.wait_for_function(STEP_IS, arg=[bob["id"], 1], timeout=10000)
    a.wait_for_function(SCREEN_FPS_IS, arg=[bob["id"], 3], timeout=5000)
    a.wait_for_timeout(900)                             # several readings more: held at that step
    sent_to = a.evaluate(PICTURE_BY)
    assert sent_to[bob["id"]] == {"scale": screen, "fps": 3, "rate": 500000, "step": 1}, sent_to

    a.evaluate("() => { window.__statsBy = null; }")
    a.wait_for_function(STEP_IS, arg=[bob["id"], 0], timeout=15000)
    a.wait_for_timeout(600)
    sent_to = a.evaluate(PICTURE_BY)
    assert sent_to[bob["id"]] == sent_to[cyd["id"]] == {"scale": screen, "fps": 5, "rate": 500000, "step": 0}, sent_to
    assert a.evaluate("() => window.__said") == []
    _nothing_left_the_page(sent, said)
    assert errors == [], errors
