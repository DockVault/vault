# ruff: noqa: F811 -- the fixtures are those of the other call tests
"""UI: after a connection was made anew, and while a microphone comes and goes, each page shows what is really heard
(static/js/calls.js, static/js/group_calls.js, static/js/call_connection.js). Real browsers with a fake microphone:

  * a microphone that goes away does not end the call for the listener, also in a browser that counts nothing of the
    path (Firefox); the other side is shown muted, and a microphone that comes back is heard by everyone in a group,
    those who joined meanwhile too;
  * whoever is muted, or has the camera off, sends neither sound nor picture on a connection made anew, from its
    first packet, whichever side they are;
  * two offers close together, a first offer lost on the way, a pair that ended before it ever stood: heard after it;
  * a connection that is up and carries no sound is not shown as a good one;
  * a call left without a network ends for the other person as soon as the network is back, and only that call.
"""
import json

import pytest
from playwright.sync_api import Page, expect
from playwright.sync_api import TimeoutError as PlaywrightTimeout

from _page_wait import wait_until_true
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls import _connected, _conversation, _open_conversation
from test_ui_calls import media_browser, pair  # noqa: F401
from test_ui_calls_phone_and_laptop import LAPTOP, _page
from test_ui_group_calls import _mesh, _open, browsers, trio  # noqa: F401
from test_ui_group_calls_connections import PAIR_STATE, SIGNALS_IN
from test_ui_group_calls_setup import _join_button, _start, _team

pytestmark = pytest.mark.ui

# What the browser says of a connection: with __path false, nothing of its path or its channel, as Firefox; with
# __still set, sound arrives no more, though everything else does.
STATS = """(() => {
    window.__path = true;
    const stats = RTCPeerConnection.prototype.getStats;
    window.__stats = (pc) => stats.call(pc);
    const kept = new WeakMap();
    RTCPeerConnection.prototype.getStats = async function () {
        const out = new Map();
        const before = kept.get(this) || new Map();
        (await stats.call(this)).forEach((s, id) => {
            if (!window.__path && s.type !== 'inbound-rtp') return;
            const sound = s.type === 'inbound-rtp' && s.kind === 'audio';
            out.set(id, window.__still && sound && before.get(id) || Object.assign({}, s));
        });
        kept.set(this, out);
        return out;
    };
})();"""

# The microphone goes, and the browser has no other one until __mic is true again.
MIC = """(() => {
    window.__mic = true;
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = (c) => (window.__mic ? real(c)
        : Promise.reject(new DOMException('Requested device not found', 'NotFoundError')));
    window.__unplug = () => {
        window.__mic = false;
        const c = window.GroupCalls._state.call || window.Calls._state.call;
        const t = c.local.getAudioTracks()[0];
        t.stop();
        t.dispatchEvent(new Event('ended'));
    };
})();"""

# The connections of the call the page is in: with one person's id, theirs.
PC = """(id) => { const c = window.GroupCalls._state.call;
    return c ? (c.people.get(id) || {}).pc : window.Calls._state.call.pc; }"""

# The browser says from now on that this connection's own encryption has ended.
ENDED = """([id, twice]) => {
    const pc = (%s)(id);
    window.__ended = pc;
    const from = pc.getSenders.bind(pc);
    pc.getSenders = () => from().map((s) => ({ transport: { state: 'failed' }, track: s.track }));
    Object.defineProperty(pc, 'connectionState', { configurable: true, get: () => 'failed' });
    pc.getStats = () => new Promise(() => {});
    pc.onconnectionstatechange();
    const open = () => window.dispatchEvent(new CustomEvent('dockvault:socket', { detail: { state: 'open' } }));
    if (twice) { open(); setTimeout(open, 12); }
}""" % PC

# How much sound, by its energy, and how many packets of a picture came over this connection since it was made.
CAME = """async (id) => { const out = { packets: 0, energy: 0, picture: 0 };
    (await window.__stats((%s)(id))).forEach((s) => {
        if (s.type !== 'inbound-rtp') return;
        if (s.kind === 'audio') { out.packets += s.packetsReceived; out.energy += s.totalAudioEnergy; }
        else out.picture += s.framesDecoded || 0;
    });
    return out; }""" % PC

# From now on, a hundred times a second: whether this page shows the person's microphone as on.
MIC_SHOWN = """(id) => { window.__shown = [];
    setInterval(() => { const one = window.GroupCalls._state.call.people.get(id);
        if (one) window.__shown.push(one.state.mic); }, 10); }"""

HEARD = "async (id) => { const c = await (%s)(id); return c.packets > 50 && c.energy > 0.0005; }" % CAME
ANOTHER = """(id) => { const pc = (%s)(id);           // none for a moment, as the other takes its place
    return !!pc && pc !== window.__ended && pc.connectionState === 'connected'; }""" % PC
INIT = (STATS, MIC, SIGNALS_IN)


def _heard(page: Page, user=None, timeout=20000):
    wait_until_true(page, HEARD, user and user["id"], timeout)


def _made_anew(*sides, timeout=15000):
    """Each (page, the other person): their pair stands on another connection. A failure says how both sides stand."""
    try:
        for page, other in sides:
            page.wait_for_function(ANOTHER, arg=other["id"], timeout=timeout)
    except PlaywrightTimeout:
        raise AssertionError("the pair did not come back: " + json.dumps(
            [page.evaluate(PAIR_STATE, other["id"]) for page, other in sides])) from None


def _two(browser, people, errors, video=False, before=None):
    ada, bob = people
    _conversation(bob, ada)
    a, b = (_page(browser, u, errors, LAPTOP, INIT) for u in people)
    if before:
        before(a, b)
    _open_conversation(a, bob["_username"])
    _dial(a, b, video)
    return a, b


def _dial(a: Page, b: Page, video=False):
    a.locator(f"#chat-main-head .chat-call-btn[data-call={'video' if video else 'audio'}]").click()
    b.locator(".call-incoming").get_by_role("button", name="Accept with video" if video else "Accept",
                                            exact=True).click(timeout=15000)
    for page in (a, b):
        _connected(page)
        _heard(page)


def _team_call(made, people, errors, joined=3):
    title, _ = _team(people)
    pages = [_page(b, u, errors, LAPTOP, INIT) for b, u in zip(made, people)]
    for page in pages:
        _open(page, title)
    _start(pages[0])
    for page in pages[1:joined]:
        _join_button(page).click()
    _mesh(pages[:joined])
    return pages


def _left(*pages):
    for page in pages:
        expect(page.locator(".call-root > *")).to_have_count(0, timeout=6000)


def _press(page: Page, name: str):
    page.locator(".call-root, .group-call-stage").last.get_by_role("button", name=name, exact=True).click()


# ---- a microphone that goes, and comes back

def test_a_microphone_that_goes_away_does_not_end_the_call_for_the_listener(media_browser, pair):
    errors = []
    a, b = _two(media_browser, pair, errors)
    b.evaluate("() => { window.__path = false; }")
    b.wait_for_timeout(1500)
    b.evaluate("""() => { window.__lost = 0;
        setInterval(() => { if (window.Calls._state.call.reconnecting) window.__lost += 1; }, 50); }""")
    a.evaluate("() => window.__unplug()")
    b.wait_for_function("() => !window.Calls._state.call.peerState.mic", timeout=3000)
    b.wait_for_timeout(9000)
    assert b.evaluate("() => window.__lost") == 0
    # It is the answers that say so: with the channel shut nothing at all comes, and that is noticed.
    a.evaluate("() => window.Calls._state.call.dc.close()")
    b.wait_for_function("() => window.__lost > 0", timeout=6000)
    assert errors == [], errors


def test_a_microphone_plugged_in_again_is_heard_by_all_in_a_group_also_by_who_joined_since(browsers, trio):
    ada, bob, cyd = trio
    errors = []
    a, b, d = _team_call(browsers, trio, errors, joined=2)
    _heard(a, bob)
    b.evaluate("() => window.__unplug()")
    b.wait_for_function("() => window.GroupCalls._state.call.muted", timeout=5000)
    for page in (a, b):
        page.evaluate("() => { window.__path = false; }")
    _join_button(d).click()
    _mesh([a, b, d])
    quiet = """(id) => { const p = window.GroupCalls._state.call.people.get(id);
        return p.connected && !p.quiet && !p.state.mic; }"""
    for page in (a, d):
        page.wait_for_function(quiet, arg=bob["id"], timeout=10000)
    # Nobody's page takes the silence for a lost connection.
    a.wait_for_timeout(4000)
    for page in (a, d):
        assert page.evaluate(quiet, bob["id"])
    was = [page.evaluate(CAME, bob["id"])["energy"] for page in (a, d)]
    _press(b, "Unmute")
    expect(b.get_by_text("The browser finds no microphone.")).to_be_visible(timeout=5000)
    b.evaluate("() => { window.__mic = true; }")
    _press(b, "Unmute")
    for page, before in zip((a, d), was):
        wait_until_true(page, "async ([id, was]) => (await (%s)(id)).energy > was + 0.0005" % CAME,
                        [bob["id"], before], 10000)
        page.wait_for_function("(id) => window.GroupCalls._state.call.people.get(id).state.mic", arg=bob["id"],
                               timeout=5000)
    assert errors == [], errors


# ---- a connection made anew

@pytest.mark.parametrize("ends", ["caller", "called"])
@pytest.mark.parametrize("quiet", ["caller", "called"])
def test_who_is_muted_with_the_camera_off_sends_nothing_on_a_new_connection(media_browser, pair, quiet, ends):
    errors = []
    pages = dict(zip(("caller", "called"), _two(media_browser, pair, errors, video=True)))
    silent = pages[quiet]
    other = pages["called" if quiet == "caller" else "caller"]
    _press(silent, "Mute")
    _press(silent, "Turn camera off")
    other.wait_for_function("() => { const s = window.Calls._state.call.peerState; return !s.mic && !s.cam; }",
                            timeout=5000)
    # From its first packet: the counts of a connection begin with it.
    other.evaluate("() => { window.__ended = window.Calls._state.call.pc; }")
    pages[ends].evaluate(ENDED, [None, False])
    for page in (silent, other):
        page.wait_for_function(ANOTHER, timeout=15000)
    _heard(silent)
    other.wait_for_timeout(1500)
    came = other.evaluate(CAME)
    assert came["packets"] > 25 and came["energy"] < 1e-6 and came["picture"] == 0, came
    assert not other.evaluate("() => window.Calls._state.call.unheard")
    # The control: the same reading sees the voice and the picture as soon as they are there.
    _press(silent, "Unmute")
    _press(silent, "Turn camera on")
    _heard(other)
    wait_until_true(other, "async () => (await (%s)()).picture > 5" % CAME, timeout=10000)
    assert errors == [], errors


def test_two_offers_close_together_leave_the_person_called_heard(media_browser, pair):
    """The connection ends just as the app's socket opens: two offers of the new one, a few milliseconds apart."""
    errors = []
    a, b = _two(media_browser, pair, errors)
    for _ in range(3):
        b.evaluate("() => { window.__ended = window.Calls._state.call.pc; }")
        a.evaluate(ENDED, [None, True])
        for page in (a, b):
            page.wait_for_function(ANOTHER, timeout=15000)
            _heard(page)
        a.wait_for_timeout(1500)
    assert errors == [], errors


@pytest.mark.parametrize("lost", ["offer", "answer"])
def test_a_call_whose_first_offer_or_answer_is_lost_connects_all_the_same(media_browser, pair, lost):
    errors, gone = [], []

    def drop(route):
        kind = ((json.loads(route.request.post_data or "{}").get("data")) or {}).get("type")
        if kind == lost and not gone:
            gone.append(kind)
            route.fulfill(status=200, content_type="application/json", body="{}")
        else:
            route.continue_()

    def before(a, b):
        (a if lost == "offer" else b).route("**/chat/calls/*/signal", drop)

    _two(media_browser, pair, errors, before=before)
    assert gone == [lost] and errors == [], errors


@pytest.mark.parametrize("ends", ["ada", "bob"])
def test_a_pair_of_a_group_whose_connection_ended_is_heard_again_and_the_others_go_on(browsers, trio, ends):
    ada, bob, cyd = trio
    errors = []
    a, b, d = _team_call(browsers, trio, errors)
    _press(a, "Mute")
    b.wait_for_function("(id) => !window.GroupCalls._state.call.people.get(id).state.mic", arg=ada["id"], timeout=5000)
    theirs = "(id) => { window.__other = (%s)(id); }" % PC
    for page in (a, b):
        page.evaluate(theirs, cyd["id"])
    mine, other = ((a, bob), (b, ada)) if ends == "ada" else ((b, ada), (a, bob))
    other[0].evaluate("(id) => { window.__ended = (%s)(id); }" % PC, other[1]["id"])
    b.evaluate(MIC_SHOWN, ada["id"])
    mine[0].evaluate(ENDED, [mine[1]["id"], True])
    _made_anew((a, bob), (b, ada))
    # At no moment shown as speaking, though their page says so again only once the new connection is there.
    shown = b.evaluate("() => window.__shown")
    assert shown and True not in shown, f"{shown.count(True)} of {len(shown)} looks"
    _heard(a, bob)
    b.wait_for_timeout(1500)
    came = b.evaluate(CAME, ada["id"])
    assert came["packets"] > 25 and came["energy"] < 1e-6, came
    for page in (a, b):
        assert page.evaluate("(id) => (%s)(id) === window.__other" % PC, cyd["id"])
    _press(a, "Unmute")
    _heard(b, ada)
    assert errors == [], errors


def test_a_group_pair_that_ended_before_it_ever_stood_is_heard(browsers, trio):
    ada, bob, _ = trio
    errors = []
    title, _cid = _team(trio)
    a, b = (_page(browser, u, errors, LAPTOP, INIT) for browser, u in zip(browsers[:2], trio))
    for page in (a, b):
        _open(page, title)
    _start(a)
    # What ada answers is lost, so bob's connection is not up when it ends.
    a.route("**/chat/group-calls/*/signal",
            lambda route: route.fulfill(status=200, content_type="application/json", body="{}"))
    _join_button(b).click()
    b.wait_for_function("(id) => { const c = window.GroupCalls._state.call, p = c && c.people.get(id);"
                        " return p && p.pc.signalingState === 'have-local-offer'; }", arg=ada["id"], timeout=15000)
    b.wait_for_timeout(500)
    a.unroute("**/chat/group-calls/*/signal")
    b.evaluate(ENDED, [ada["id"], False])
    _made_anew((b, ada))
    _heard(a, bob)
    _heard(b, ada)
    assert errors == [], errors


# ---- up, and no sound

def test_a_call_that_is_up_and_carries_no_sound_is_not_shown_as_a_good_one(media_browser, pair):
    errors = []
    a, b = _two(media_browser, pair, errors)
    says, bars = b.locator(".call-unheard"), b.locator(".call-top .call-signal")
    expect(bars).to_be_visible()
    b.evaluate("() => { window.__still = true; }")
    expect(says).to_have_text("No sound comes", timeout=8000)
    expect(bars).to_have_count(0)
    assert not b.evaluate("() => window.Calls._state.call.reconnecting")
    # From someone who is muted none is awaited.
    _press(a, "Mute")
    expect(says).to_have_count(0, timeout=3000)
    _press(a, "Unmute")
    expect(says).to_have_count(1, timeout=8000)
    b.evaluate("() => { window.__still = false; }")
    expect(says).to_have_count(0, timeout=3000)
    expect(bars).to_be_visible()
    assert errors == [], errors


def test_a_tile_of_a_group_call_that_carries_no_sound_says_so(browsers, trio):
    _, bob, cyd = trio
    errors = []
    a, _b, d = _team_call(browsers, trio, errors)
    tile = a.locator(f'.group-call-tile[data-user="{bob["id"]}"]')
    expect(tile.locator(".call-signal")).to_be_visible(timeout=10000)
    a.evaluate("() => { window.__still = true; }")
    expect(tile.locator(".group-call-weak")).to_have_text("No sound comes", timeout=8000)
    expect(tile.locator(".group-call-weak")).to_be_visible()
    expect(tile.locator(".call-signal")).to_be_hidden()
    a.evaluate("() => { window.__still = false; }")
    expect(tile.locator(".group-call-weak")).to_be_hidden(timeout=3000)
    expect(tile.locator(".call-signal")).to_be_visible()
    assert errors == [], errors


# ---- the end, said without a network

def test_a_call_left_without_a_network_ends_for_the_other_as_soon_as_it_is_back_and_only_that_call(media_browser, pair):
    errors = []
    a, b = _two(media_browser, pair, errors)
    first = a.evaluate("() => window.Calls._state.call.id")
    a.context.set_offline(True)
    a.wait_for_timeout(300)
    _press(a, "Leave")
    _left(a)
    a.wait_for_timeout(5000)
    assert b.evaluate("() => window.Calls.inCall()")
    ends = []
    a.on("request", lambda r: ends.append(r.url.split("/")[-2]) if r.url.endswith("/end") else None)
    a.context.set_offline(False)
    _left(b)
    # The same person is called at once, and what was still to be said of the call before ends nothing of this one.
    b.wait_for_function("() => !window.Calls._state.call", timeout=10000)
    a.wait_for_timeout(500)
    _dial(a, b)
    a.wait_for_timeout(10000)
    assert a.evaluate("() => window.Calls.inCall()") and b.evaluate("() => window.Calls.inCall()")
    assert set(ends) == {first}
    assert [e for e in errors if "ERR_INTERNET_DISCONNECTED" not in e and "WebSocket" not in e] == [], errors


def test_a_group_call_left_without_a_network_is_left_as_soon_as_it_is_back(browsers, trio):
    _, bob, _ = trio
    errors = []
    a, b, d = _team_call(browsers, trio, errors)
    b.context.set_offline(True)
    b.wait_for_timeout(300)
    _press(b, "Leave the call")
    b.wait_for_timeout(5000)
    b.context.set_offline(False)
    for page in (a, d):
        page.wait_for_function("(id) => !window.GroupCalls._state.call.people.has(id)", arg=bob["id"], timeout=8000)
    # And joined again at once, the place is kept.
    _join_button(b).click()
    _mesh([a, b, d])
    a.wait_for_timeout(5000)
    _mesh([a, b, d], 1000)
