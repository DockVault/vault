"""UI: how a group call's connections are set up when things do not go one at a time (static/js/group_calls.js).

Real browsers, each with a fake microphone and camera:

  * two people pressing Join at the same moment both end up connected to everyone, with sound;
  * an offer that arrives before the join's own answer (someone joined just after) is kept and answered, not lost;
    someone who leaves while that answer is on its way gets no tile;
  * when both sides of a pair offer at once, one offer stands (the same rule on both sides) and the pair connects;
    the offer that lost, reaching the other side late, is not applied;
  * an offer that is lost is offered again, more than once, until the pair connects;
  * a pair that cannot connect says so on the tile, on both sides, and its button starts the pair over;
  * one network outage uses one try, so the pair comes back by itself when the network does;
  * a connection that drops (the network changed) is set up again within seconds;
  * a camera the browser may not use, or one another app is using: one joins with sound only;
  * a microphone unplugged during the call gives way to the browser's other one; with none left, the pair can still
    be started over;
  * closing the tab frees the place at once, also while its join is on the way, and so does Leave pressed then; a
    join waiting on the microphone can be left at once;
  * with network addresses hidden, a connection made while the settings are read again still uses the relay only,
    and so does a call begun with settings read before they were hidden, and each connection made once the vault's
    answers say they were hidden during the call;
  * with video calls turned off, a group call still connects, with sound and no camera sent (the picture line stays
    open while showing a screen is on, and is not sent at all with that off too); video and showing a screen turned
    off during a video call: the next offer sends no picture, and the pair connects;
  * group calls turned off during a call: the pages leave, and the call ends rather than staying open;
  * a call that ended before its start's answer reached the page closes as the answer comes.
"""
import json
import time

import pytest
from playwright.sync_api import expect

from _chat_settings_live import forget_step_ups, put_chat_setting
from conftest import ApiClient, BASE_URL, unique
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import _set_group_calls, group_calls_on  # noqa: F401
from test_ui_group_calls import TRACKS, _mesh, _open, _page, _sign_in, _sound_flows, browsers, trio  # noqa: F401

pytestmark = pytest.mark.ui


# The bytes of sound a page has received from one person.
INBOUND_AUDIO = """async (id) => {
    const peer = window.GroupCalls._state.call.people.get(id);
    let got = 0;
    (await peer.pc.getStats()).forEach((s) => { if (s.type === 'inbound-rtp' && s.kind === 'audio') got += s.bytesReceived || 0; });
    return got;
}"""


def _team(trio):
    ada, bob, cyd = trio
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    title = unique("Team")
    r = c.post("/chat/conversations", json={"people": [bob["id"], cyd["id"]], "title": title})
    assert r.status_code in (200, 201), r.text
    return title, r.json().get("id") or (r.json().get("conversation") or {}).get("id")


def _start(page):
    page.locator(".group-call-start-btn", has_text="Start a group call").click()
    expect(page.locator(".group-call-stage")).to_be_visible(timeout=15000)


def _join_button(page):
    card = page.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    return card.get_by_role("button", name="Join", exact=True)


def _connected_within(pages, seconds):
    _mesh(pages, timeout=int(seconds * 1000))


def _wait_until(page, fn, what, timeout=15):
    """Waits, in real time, until ``fn()`` holds; the pages' route and request handlers run meanwhile."""
    end = time.monotonic() + timeout
    while not fn():
        assert time.monotonic() < end, what
        page.wait_for_timeout(100)


# Keeps, on a page, every group-call frame it is told, whatever the page's own code does with it.
FRAMES = """() => {
    window.__frames = [];
    window.addEventListener('dockvault:group-call', (e) => window.__frames.push(e.detail || {}));
}"""


class _Held:
    """Holds a page's answers to joining a group call until released (the join itself goes through at once)."""

    def __init__(self, page):
        self.routes = []
        page.route("**/chat/group-calls/*/join", self._hold)

    def _hold(self, route):
        self.routes.append((route, route.fetch()))

    def wait(self, page, timeout=15, count=1):
        # The route's handler runs only while this thread is inside a Playwright call: wait in one.
        end = time.monotonic() + timeout
        while len(self.routes) < count:
            assert time.monotonic() < end, "the join was never sent"
            page.wait_for_timeout(100)

    def release(self, page, add=None, index=0):
        route, resp = self.routes.pop(index)
        body = resp.json()
        if add:
            body["call"]["people"].append(add)
        route.fulfill(response=resp, body=json.dumps(body))


def test_two_people_pressing_join_at_the_same_moment_both_connect(browsers, trio):
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    jb, jd = _join_button(b), _join_button(d)
    jb.click()
    jd.click()
    _connected_within([a, b, d], 30)
    for p in (a, b, d):
        _sound_flows(p)
    assert errors == [], errors


def test_an_offer_that_comes_before_the_joins_own_answer_is_kept(browsers, trio):
    """bob's answer to his join is held until cyd has joined after him and offered to him: cyd's offer reaches bob
    first, and must be kept and answered (a retry would only come after 20 s; this must connect well before)."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    held = _Held(b)
    _join_button(b).click()
    held.wait(b)
    _join_button(d).click()
    d.wait_for_function("() => { const c = window.GroupCalls._state.call; return c && c.id && c.people.size === 2; }",
                        timeout=15000)
    b.wait_for_function("() => window.GroupCalls._state.call.queue.some((ev) => ev.signal"
                        " && ev.signal.type === 'offer')",
                        timeout=15000)                # cyd's offer to bob is on bob's socket, kept for the answer
    held.release(b)
    _connected_within([a, b, d], 12)
    for p in (a, b, d):
        _sound_flows(p)
    assert errors == [], errors


def _offer_in(post_data):
    try:
        return (json.loads(post_data or "{}").get("data") or {}).get("type") == "offer"
    except ValueError:
        return False


# Notes when the page made each offer and answer, by the page's clock (the pages share the computer's clock), keyed by
# its session line ("o="), which differs for each one a connection makes. The browser automation hands the test a
# page's requests and responses only while the test waits on a page, and a page sends its setup messages to a person
# one after another: neither tells when one was made.
MADE_AT = """() => {
    window.__madeAt = {};
    const set = RTCPeerConnection.prototype.setLocalDescription;
    RTCPeerConnection.prototype.setLocalDescription = function (...args) {
        return set.apply(this, args).then((done) => {
            const o = ((this.localDescription && this.localDescription.sdp) || '').match(/^o=.*$/m);
            if (o && !(o[0] in window.__madeAt)) window.__madeAt[o[0]] = Date.now();
            return done;
        });
    };
}"""


def _session_line(sdp):
    return next((line for line in sdp.splitlines() if line.startswith("o=")), "")


def test_when_both_sides_of_a_pair_offer_one_offer_stands_and_they_connect(browsers, trio):
    """True glare between bob and cyd. bob's join answer is held until cyd has joined, then given back with cyd in
    it, so bob offers to cyd; cyd's own offer to bob is held until bob's has gone out. Each side then gets the
    other's offer while holding its own. The same rule on both sides keeps one of the two."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    held = _Held(b)
    _join_button(b).click()
    held.wait(b)
    d.evaluate(FRAMES)

    cyd_offers = []

    def hold_offer_to_bob(route):
        body = json.loads(route.request.post_data or "{}")
        if _offer_in(route.request.post_data) and body.get("to_user") == bob["id"] and not cyd_offers:
            cyd_offers.append(route)
            return
        route.continue_()
    d.route("**/chat/group-calls/*/signal", hold_offer_to_bob)
    bob_offered = []
    b.on("request", lambda r: bob_offered.append(1) if r.url.endswith("/signal") and _offer_in(r.post_data)
         and json.loads(r.post_data).get("to_user") == cyd["id"] else None)

    _join_button(d).click()
    end = time.monotonic() + 15
    while not cyd_offers:
        assert time.monotonic() < end, "cyd never offered to bob"
        d.wait_for_timeout(100)
    held.release(b, add={"user_id": cyd["id"], "device": d.evaluate("() => window.GroupCalls._device"),
                         "joined_at": None})
    end = time.monotonic() + 15
    while not bob_offered:
        assert time.monotonic() < end, "bob never offered to cyd"
        b.wait_for_timeout(100)
    b.wait_for_function("(id) => { const c = window.GroupCalls._state.call; const p = c && c.people.get(id);"
                        " return !!p; }", arg=cyd["id"], timeout=10000)
    d.wait_for_function("(id) => window.__frames.some((ev) => ev.call_event === 'signal' && ev.signal"
                        " && ev.signal.type === 'offer' && String(ev.actor_id) === id)", arg=bob["id"],
                        timeout=15000)                # bob's offer reached cyd while cyd held its own
    cyd_offers.pop().continue_()
    _connected_within([a, b, d], 12)
    for p in (a, b, d):
        _sound_flows(p)
    assert errors == [], errors


# Counts, on a page, the offers that reach it and the offers it applies to a connection.
COUNT_OFFERS = """() => {
    window.__offersSeen = 0;
    window.__offersApplied = 0;
    window.addEventListener('dockvault:group-call', (e) => {
        const ev = e.detail || {};
        if (ev.call_event === 'signal' && ev.signal && ev.signal.type === 'offer') window.__offersSeen += 1;
    });
    const proto = RTCPeerConnection.prototype;
    const real = proto.setRemoteDescription;
    proto.setRemoteDescription = function (d) {
        if (d && d.type === 'offer') window.__offersApplied += 1;
        return real.apply(this, arguments);
    };
}"""


def test_an_offer_that_lost_when_two_crossed_and_comes_late_is_not_applied(browsers, trio):
    """bob and cyd offer to each other at once. The offer of the one whose offer loses (the same rule on both sides)
    is held on its way until the pair has connected through the other offer; it then reaches the winner, from a
    connection the loser has closed. The winner must leave it, or its working connection is set up again towards a
    connection that no longer exists."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    pages = {bob["id"]: b, cyd["id"]: d}
    held = {bob["id"]: [], cyd["id"]: []}

    def hold_first_offer(me, to):
        def h(route):
            body = json.loads(route.request.post_data or "{}")
            if _offer_in(route.request.post_data) and body.get("to_user") == to and not held[me]:
                held[me].append(route)
                return
            route.continue_()
        return h
    b.route("**/chat/group-calls/*/signal", hold_first_offer(bob["id"], cyd["id"]))
    d.route("**/chat/group-calls/*/signal", hold_first_offer(cyd["id"], bob["id"]))

    joining = _Held(b)
    _join_button(b).click()
    joining.wait(b)
    _join_button(d).click()
    end = time.monotonic() + 15
    while not held[cyd["id"]]:
        assert time.monotonic() < end, "cyd never offered to bob"
        d.wait_for_timeout(100)
    joining.release(b, add={"user_id": cyd["id"], "device": d.evaluate("() => window.GroupCalls._device"),
                            "joined_at": None})
    while not held[bob["id"]]:
        assert time.monotonic() < end, "bob never offered to cyd"
        b.wait_for_timeout(100)
    # Both hold an offer of their own. The pages keep the offer from the larger id: that one goes first.
    winner, loser = sorted((bob["id"], cyd["id"]), reverse=True)
    held[winner].pop().continue_()
    _connected_within([a, b, d], 15)
    pages[winner].evaluate(COUNT_OFFERS)
    held[loser].pop().continue_()                  # the loser's first offer, from the connection it closed
    w = pages[winner]
    end = time.monotonic() + 10
    while not w.evaluate("() => window.__offersSeen"):
        assert time.monotonic() < end, "the late offer never reached the winner"
        w.wait_for_timeout(100)
    w.wait_for_timeout(3000)
    assert w.evaluate("() => window.__offersApplied") == 0
    assert w.evaluate("(id) => { const p = window.GroupCalls._state.call.people.get(id);"
                      " return p.pc.remoteDescription.type + ' ' + p.pc.connectionState; }", arg=loser) == "answer connected"
    for p in (a, b, d):
        _sound_flows(p)
    assert errors == [], errors


def test_a_full_queue_of_early_messages_keeps_the_newest_and_says_so_once(browsers, trio):
    """While bob's join is on its way, more setup messages come for him than the page keeps. The newest are kept
    (they are the ones still current), and the console says once that some were dropped, naming nobody."""
    ada, bob, _ = trio
    title, conv_id = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    warnings = []
    b.on("console", lambda m: warnings.append(m.text) if m.type == "warning" else None)
    _start(a)
    held = []
    b.route("**/chat/group-calls/*/join", lambda route: held.append(route))
    _join_button(b).click()
    end = time.monotonic() + 15
    while not held:
        assert time.monotonic() < end, "bob's join was never sent"
        b.wait_for_timeout(100)
    kept = b.evaluate("""([cid, from]) => {
        const call = window.GroupCalls._state.call;
        for (let i = 0; i < 205; i++) {
            window.dispatchEvent(new CustomEvent('dockvault:group-call', { detail: {
                call_event: 'signal', conversation_id: cid, call_id: 'x', actor_id: from, device: 'd',
                to_device: window.GroupCalls._device, signal: { type: 'candidates', candidates: [], n: i } } }));
        }
        return call.queue.map((ev) => ev.signal.n);
    }""", [str(conv_id), ada["id"]])
    assert kept == list(range(5, 205))
    noted = [t for t in warnings if "setup messages" in t]
    assert len(noted) == 1 and ada["_username"] not in noted[0] and str(conv_id) not in noted[0]
    held.pop().abort()
    assert [e for e in errors if "Failed to load resource" not in e and "group call" not in e.lower()] == [], errors


def test_a_lost_offer_is_offered_again_until_the_pair_connects(browsers, trio):
    """bob's first two offers to ada are lost on the way; the third gets through (about 40 s later)."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    lost = []

    def drop_two_offers(route):
        try:
            data = json.loads(route.request.post_data or "{}").get("data") or {}
        except ValueError:
            data = {}
        if data.get("type") == "offer" and len(lost) < 2:
            lost.append(time.monotonic())
            route.fulfill(status=200, content_type="application/json", body="{}")   # gone, as on a bad network
            return
        route.continue_()
    b.route("**/chat/group-calls/*/signal", drop_two_offers)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 70)
    assert len(lost) == 2
    _sound_flows(a)
    _sound_flows(b)
    assert errors == [], errors


def _wait_call_setting(admin, key, value, what):
    """Wait until the vault answers with ``value`` for ``key`` four times in a row (each worker of the vault reads
    settings on its own: a page loaded before every one has it may read the old one). The settings are read at most
    30 times a minute per person, refused reads counted too: one read at a time, and a refused one waits as told."""
    end = time.monotonic() + 90
    seen = 0
    while seen < 4:
        assert time.monotonic() < end, f"{what} was not turned {'on' if value else 'off'}"
        r = admin.get("/chat/calls/config")
        if r.status_code == 429:
            time.sleep(int(r.headers.get("Retry-After") or 5) + 1)
            continue
        assert r.status_code == 200, r.text
        seen = seen + 1 if r.json().get(key) is value else 0
        if not seen:
            time.sleep(0.5)


def _set_call_video(admin, value):
    """Turn video calls on or off, and wait until the vault answers with the new value."""
    r = put_chat_setting(admin, "chat_call_video", value)
    assert r.status_code == 200, r.text
    _wait_call_setting(admin, "video", value, "video calls")


def _ufrag(sdp):
    return next((line.split(":", 1)[1].strip() for line in sdp.splitlines() if line.startswith("a=ice-ufrag:")), None)


SET_STATE = """([id, state]) => {
    const pc = window.GroupCalls._state.call.people.get(id).pc;
    if (state) Object.defineProperty(pc, 'connectionState', { get: () => state, configurable: true });
    else delete pc.connectionState;                     // the real state again
    pc.dispatchEvent(new Event('connectionstatechange'));
}"""


def test_a_connection_that_drops_when_the_network_changes_is_set_up_again_within_seconds(browsers, trio):
    """ada and bob talk. Both browsers then report their connection as disconnected, as when a phone moves from Wi-Fi
    to mobile data. Within seconds (not the half minute the browser takes to call it failed) bob's page, the side that
    offered, offers again with new network addresses; ada's page answers and does not offer too; and the two go on
    talking."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    offers, ada_offers = [], []
    b.on("request", lambda r: offers.append((time.monotonic(), json.loads(r.post_data)["data"]["sdp"]))
         if r.url.endswith("/signal") and _offer_in(r.post_data) else None)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    _sound_flows(a)
    first = len(offers)
    assert first >= 1
    a.on("request", lambda r: ada_offers.append(1) if r.url.endswith("/signal") and _offer_in(r.post_data) else None)
    dropped_at = time.monotonic()
    a.evaluate(SET_STATE, [bob["id"], "disconnected"])
    b.evaluate(SET_STATE, [ada["id"], "disconnected"])
    end = time.monotonic() + 20
    while len(offers) == first:
        assert time.monotonic() < end, "bob never offered again"
        b.wait_for_timeout(100)
    assert offers[first][0] - dropped_at < 15                         # seconds, not the half minute
    assert _ufrag(offers[first][1]) != _ufrag(offers[0][1])          # new network addresses
    a.wait_for_timeout(5000)                                          # longer than ada's side would wait to offer
    assert ada_offers == []
    a.evaluate(SET_STATE, [bob["id"], None])
    b.evaluate(SET_STATE, [ada["id"], None])
    _connected_within([a, b], 20)
    before = a.evaluate(INBOUND_AUDIO, bob["id"])
    a.wait_for_timeout(3000)
    assert a.evaluate(INBOUND_AUDIO, bob["id"]) > before + 2000      # bob is heard still
    assert errors == [], errors


def test_a_camera_the_browser_may_not_use_still_lets_one_join_with_sound(browsers, trio):
    """bob presses Join with video, and the browser refuses the camera (he blocked it) but allows the microphone. He
    joins with sound only, is told why, and the pair connects."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    b.evaluate("""() => {
        const md = navigator.mediaDevices;
        const real = md.getUserMedia.bind(md);
        md.getUserMedia = (c) => (c && c.video ? Promise.reject(new DOMException('Permission denied', 'NotAllowedError'))
                                               : real(c));
    }""")
    _start(a)
    _join_button(b)
    b.locator(".group-call-card").get_by_role("button", name="Join with video").click()
    expect(b.locator(".group-call-stage")).to_be_visible(timeout=15000)
    expect(b.get_by_text("you join with sound only")).to_be_visible(timeout=5000)
    _connected_within([a, b], 20)
    _sound_flows(a)
    _sound_flows(b)
    assert b.evaluate("() => window.GroupCalls._state.call.local.getVideoTracks().length") == 0
    assert errors == [], errors


def test_a_camera_another_app_is_using_still_lets_one_join_with_sound(browsers, trio):
    """bob presses Join with video while another app holds his camera: the browser cannot open it (NotReadableError),
    though the microphone opens. He joins with sound only, is told why, and the pair connects."""
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    b.evaluate("""() => {
        const md = navigator.mediaDevices;
        const real = md.getUserMedia.bind(md);
        md.getUserMedia = (c) => (c && c.video ? Promise.reject(new DOMException('Could not start video source',
                                                                                 'NotReadableError'))
                                               : real(c));
    }""")
    _start(a)
    _join_button(b)
    b.locator(".group-call-card").get_by_role("button", name="Join with video").click()
    expect(b.locator(".group-call-stage")).to_be_visible(timeout=15000)
    expect(b.get_by_text("Your camera could not be opened")).to_be_visible(timeout=5000)
    _connected_within([a, b], 20)
    _sound_flows(a)
    _sound_flows(b)
    assert b.evaluate("() => window.GroupCalls._state.call.local.getVideoTracks().length") == 0
    assert errors == [], errors


def test_a_microphone_unplugged_during_the_call_gives_way_to_another_one(browsers, trio):
    """ada and bob talk. bob's microphone goes (a headset unplugged): his page takes the browser's other microphone
    on the connection, says so, and ada keeps hearing him."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    _sound_flows(a)
    b.evaluate("""() => {
        const t = window.GroupCalls._state.call.local.getAudioTracks()[0];
        window.__unplugged = t;
        t.stop();                                      // the device is gone: the track ends
        t.dispatchEvent(new Event('ended'));
    }""")
    expect(b.get_by_text("the call goes on with another one")).to_be_visible(timeout=10000)
    sent = b.evaluate("""(id) => {
        const s = window.GroupCalls._state.call.people.get(id).pc.getSenders().find((x) => x.track && x.track.kind === 'audio');
        return s ? [s.track.readyState, s.track === window.__unplugged] : null;
    }""", ada["id"])
    assert sent == ["live", False]
    before = a.evaluate(INBOUND_AUDIO, bob["id"])
    a.wait_for_timeout(3000)
    assert a.evaluate(INBOUND_AUDIO, bob["id"]) > before + 2000      # bob is heard still
    assert errors == [], errors


def test_with_no_microphone_left_the_try_again_button_still_connects_the_pair(browsers, trio):
    """bob's microphone goes and the browser has no other one: he stays in the call, muted, and the microphone button
    says there is none and cannot unmute. He then presses Try again on ada's tile: his page connects to her again
    (receiving only), keeps her tile, and he hears her."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    b.evaluate("""() => {
        navigator.mediaDevices.getUserMedia = () => Promise.reject(new DOMException('No device', 'NotFoundError'));
        const t = window.GroupCalls._state.call.local.getAudioTracks()[0];
        t.stop();                                      // the device is gone: the track ends
        t.dispatchEvent(new Event('ended'));
    }""")
    expect(b.get_by_text("the browser has no other one")).to_be_visible(timeout=10000)
    # Nothing to unmute: the button says so and does nothing (the others would be told he speaks, and hear nothing).
    # Pressed even so (made pressable here), it leaves him muted: the mute itself checks there is a microphone.
    mic = b.get_by_role("button", name="No microphone")
    expect(mic).to_be_disabled()
    mic.evaluate("(btn) => { btn.disabled = false; btn.click(); }")
    assert b.evaluate("() => window.GroupCalls._state.call.muted") is True
    old = b.evaluate("(id) => window.GroupCalls._state.call.people.get(id).gen", ada["id"])
    tile = b.locator(f".group-call-tile[data-user='{ada['id']}']")
    tile.locator(".group-call-unreachable button").evaluate("(btn) => btn.click()")       # Try again
    end = time.monotonic() + 15
    while (b.evaluate("(id) => (window.GroupCalls._state.call.people.get(id) || {}).gen || null", ada["id"])
           in (old, None)):
        assert time.monotonic() < end, "no new connection to ada"
        b.wait_for_timeout(200)
    _connected_within([a, b], 20)
    expect(tile).to_be_visible()
    before = b.evaluate(INBOUND_AUDIO, ada["id"])
    b.wait_for_timeout(3000)
    assert b.evaluate(INBOUND_AUDIO, ada["id"]) > before + 2000      # bob hears ada
    assert errors == [], errors

def test_closing_the_tab_frees_the_place_at_once(browsers, trio):
    """cyd closes the tab during the call. The page tells the vault as it goes, so the place frees at once (not when
    it has been silent for 45 s) and the others drop the connection to it."""
    ada, bob, cyd = trio
    title, conv_id = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    for p in (b, d):
        _join_button(p).click()
        expect(p.locator(".group-call-stage")).to_be_visible(timeout=15000)
    _connected_within([a, b, d], 30)
    d.close(run_before_unload=True)
    closed = time.monotonic()
    for p in (a, b):
        p.wait_for_function("(id) => !window.GroupCalls._state.call.people.has(id)", arg=cyd["id"], timeout=10000)
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    people = c.get(f"/chat/conversations/{conv_id}/group-call").json()["call"]["people"]
    assert {p["user_id"] for p in people} == {ada["id"], bob["id"]}
    assert time.monotonic() - closed < 15
    # A setup message still on its way to cyd's tab as it closed (a late network address) is refused (409: she is not
    # in the call any more), and the browser notes every refused request on the console. That is the vault doing its
    # job, not an error of the page.
    refused = "Failed to load resource: the server responded with a status of 409"
    assert [e for e in errors if refused not in e] == [], errors


def test_closing_the_tab_while_its_join_is_on_the_way_frees_the_place_too(browsers, trio):
    """bob presses Join and closes the tab before the answer comes (the join has reached the vault). The page says it
    leaves as it goes, for the call it was joining, so the place frees at once rather than after 45 s of silence."""
    ada, bob, _ = trio
    title, conv_id = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])

    def people():
        return {p["user_id"] for p in c.get(f"/chat/conversations/{conv_id}/group-call").json()["call"]["people"]}
    # The join's answer is held inside the page, so the join reaches the vault once. (A request route would hold the
    # page's own copy of the join, and the browser sends that copy as the tab closes: a second join after the leave.)
    b.evaluate(r"""() => {
        const real = window.fetch;
        window.fetch = function (input) {
            const sent = real.apply(this, arguments);
            const url = typeof input === 'string' ? input : input.url;
            if (!/\/chat\/group-calls\/[^/]+\/join$/.test(url)) return sent;
            sent.catch(() => {});
            return new Promise(() => {});
        };
    }""")
    _join_button(b).click()
    end = time.monotonic() + 10
    while people() != {ada["id"], bob["id"]}:              # the join took bob's place
        assert time.monotonic() < end, "bob's join did not take a place"
        a.wait_for_timeout(200)
    b.close(run_before_unload=True)                        # the answer never came
    closed = time.monotonic()
    while people() != {ada["id"]}:
        assert time.monotonic() - closed < 10, "bob's place was not freed"
        a.wait_for_timeout(200)
    assert errors == [], errors

def test_a_join_waiting_on_the_microphone_can_be_left_at_once(browsers, trio):
    """bob presses Join and his browser takes its time to open the microphone. The bar says at once that he is joining
    the call, with Leave; he presses it, and when the microphone opens at last the join goes no further: nothing is
    sent and the microphone is closed again."""
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    b.evaluate("""() => {
        const md = navigator.mediaDevices;
        const real = md.getUserMedia.bind(md);
        md.getUserMedia = (c) => new Promise((resolve, reject) => {
            window.__openMicrophone = () => real(c).then(resolve, reject);
        });
    }""")
    joins = []
    b.on("request", lambda r: joins.append(1) if r.url.endswith("/join") else None)
    _start(a)
    _join_button(b).click()
    b.wait_for_function("() => !!window.__openMicrophone", timeout=10000)
    leave = b.locator(".group-call-card").get_by_role("button", name="Leave")
    expect(leave).to_be_visible(timeout=3000)
    leave.click()
    b.wait_for_function("() => !window.GroupCalls.inCall()", timeout=5000)
    b.evaluate("() => window.__openMicrophone()")
    b.wait_for_function("() => window.__tracks && window.__tracks.length > 0 && "
                        "window.__tracks.every((t) => t.readyState === 'ended')", timeout=5000)
    b.wait_for_timeout(1000)
    assert joins == []
    expect(_join_button(b)).to_be_visible()
    assert errors == [], errors


def test_leaving_while_the_join_is_on_its_way_frees_the_place_at_once(browsers, trio):
    """bob presses Join; the join reaches the vault but its answer is slow. He presses Leave meanwhile: the page says
    it leaves the call it was joining, so the place frees at once rather than after 45 s of silence."""
    ada, bob, _ = trio
    title, conv_id = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])

    def people():
        return {p["user_id"] for p in c.get(f"/chat/conversations/{conv_id}/group-call").json()["call"]["people"]}
    b.evaluate(r"""() => {
        const real = window.fetch;
        window.fetch = function (input) {
            const sent = real.apply(this, arguments);
            const url = typeof input === 'string' ? input : input.url;
            if (!/\/chat\/group-calls\/[^/]+\/join$/.test(url)) return sent;
            sent.catch(() => {});
            return new Promise(() => {});                     // the answer never comes
        };
    }""")
    _join_button(b).click()
    end = time.monotonic() + 10
    while people() != {ada["id"], bob["id"]}:              # the join took bob's place
        assert time.monotonic() < end, "bob's join did not take a place"
        a.wait_for_timeout(200)
    b.locator(".group-call-card").get_by_role("button", name="Leave").click()
    left = time.monotonic()
    while people() != {ada["id"]}:
        assert time.monotonic() - left < 10, "bob's place was not freed"
        a.wait_for_timeout(200)
    assert not b.evaluate("() => window.GroupCalls.inCall()")
    assert errors == [], errors


def _clocked_page(browser, user, errors):
    """A page as _page makes it, whose own clock the test can move forward (time also flows as usual). The clock is a
    script the test puts in every frame of the page; the page's sandboxed frames refuse it, as they refuse any script,
    and the browser says so on the console: that line is the test's, not the page's, and is not counted."""
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    ctx.add_init_script(TRACKS)
    page = ctx.new_page()
    page.clock.install()
    clock = "Blocked script execution in 'about:blank' because the document's frame is sandboxed"
    page.on("console", lambda m: errors.append(f"{user['_username']}: {m.text}")
            if m.type == "error" and clock not in m.text else None)
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    _sign_in(page, user)
    return page


def test_a_pair_that_cannot_connect_says_so_on_the_tile_and_its_button_tries_again(browsers, trio):
    """Every answer ada sends to bob is lost on the way, so their pair never connects. bob, who offers, tries again
    three times and gives up; ada, who answers, gives up once no new offer has come for a while. Each page then
    says plainly, on the other person's tile, that it cannot reach them, with one button. The network is then fine
    again: ada's button starts the pair over, bob's page takes her new connection, and they talk."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_clocked_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    lost = []

    def drop_answers(route):
        try:
            data = json.loads(route.request.post_data or "{}").get("data") or {}
        except ValueError:
            data = {}
        if data.get("type") == "answer":
            lost.append(1)
            route.fulfill(status=200, content_type="application/json", body="{}")   # gone, as on a bad network
            return
        route.continue_()
    a.route("**/chat/group-calls/*/signal", drop_answers)
    _start(a)
    _join_button(b).click()
    expect(b.locator(".group-call-stage")).to_be_visible(timeout=15000)
    end = time.monotonic() + 15
    while not lost:
        assert time.monotonic() < end, "ada never answered"
        a.wait_for_timeout(100)

    bob_sees = b.locator(f".group-call-tile[data-user='{ada['id']}'] .group-call-unreachable")
    ada_sees = a.locator(f".group-call-tile[data-user='{bob['id']}'] .group-call-unreachable")
    expect(bob_sees).to_be_hidden()
    for _ in range(3):                               # three retries 20 s apart: each offer answered, each answer lost
        n = len(lost)
        b.clock.fast_forward(21000)
        _wait_until(a, lambda n=n: len(lost) > n, "a retry was not offered and answered")
    b.clock.fast_forward(21000)                      # the fourth period: bob gives up
    expect(bob_sees).to_be_visible(timeout=10000)
    expect(bob_sees).to_contain_text(f"Can't reach {ada['_username']}.")
    assert len(lost) >= 4                            # ada answered each offer; each answer was lost
    expect(ada_sees).to_be_hidden()
    a.clock.fast_forward(61000)                      # no new offer for a minute: ada gives up too
    expect(ada_sees).to_be_visible(timeout=10000)
    expect(ada_sees).to_contain_text(f"Can't reach {bob['_username']}.")
    assert a.locator(".group-call-unreachable button").count() == 1

    a.unroute("**/chat/group-calls/*/signal")
    ada_sees.get_by_role("button", name=f"Try again to reach {bob['_username']}").click()
    _connected_within([a, b], 30)
    expect(ada_sees).to_be_hidden()
    expect(bob_sees).to_be_hidden()
    _sound_flows(a)
    _sound_flows(b)
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


def test_one_network_outage_uses_one_try_and_the_pair_comes_back_by_itself(browsers, trio):
    """bob's connection to ada drops (reported disconnected, then failed a moment later, by the same change of
    network) and nothing bob sends gets through for about 45 s. bob's page offers again once for that drop, not once
    for each report, so it has a try left when the network is back: the pair comes back without anyone pressing
    anything, and the tile never says it cannot reach ada."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_clocked_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    offers, sent = [], []
    b.on("request", lambda r: sent.append(1) if r.url.endswith("/signal") and _offer_in(r.post_data) else None)

    def lost(route):                                 # the network is down: nothing bob sends arrives
        route.fulfill(status=200, content_type="application/json", body="{}")
    b.route("**/chat/group-calls/*/signal", lost)
    note = b.locator(f".group-call-tile[data-user='{ada['id']}'] .group-call-unreachable")
    tries = "(id) => window.GroupCalls._state.call.people.get(id).retries"
    b.evaluate(SET_STATE, [ada["id"], "disconnected"])
    b.clock.fast_forward(4100)
    _wait_until(b, lambda: len(sent) == 1, "bob did not offer again for the drop")
    b.wait_for_function("(id) => window.GroupCalls._state.call.people.get(id).pc.signalingState === 'have-local-offer'",
                        arg=ada["id"], timeout=10000)
    assert b.evaluate(tries, ada["id"]) == 1          # offered again for the drop
    b.evaluate(SET_STATE, [ada["id"], "failed"])      # the browser's own verdict on the same drop
    assert b.evaluate(tries, ada["id"]) == 1
    b.clock.fast_forward(21000)                       # that offer unanswered: one more try
    _wait_until(b, lambda: len(sent) == 2, "bob did not try again once the offer went unanswered")
    b.unroute("**/chat/group-calls/*/signal")         # the network is back
    b.on("request", lambda r: offers.append(1) if r.url.endswith("/signal") and _offer_in(r.post_data) else None)
    b.clock.fast_forward(21000)
    end = time.monotonic() + 15
    while b.evaluate("(id) => window.GroupCalls._state.call.people.get(id).pc.signalingState", ada["id"]) != "stable":
        assert time.monotonic() < end, "no offer was answered once the network was back"
        b.wait_for_timeout(200)
    assert offers
    expect(note).to_be_hidden()
    b.evaluate(SET_STATE, [ada["id"], None])
    _connected_within([a, b], 20)
    before = a.evaluate(INBOUND_AUDIO, bob["id"])
    a.wait_for_timeout(3000)
    assert a.evaluate(INBOUND_AUDIO, bob["id"]) > before + 2000      # bob is heard again
    expect(note).to_be_hidden()
    assert errors == [], errors

def test_with_network_addresses_hidden_a_connection_made_while_the_settings_are_read_again_uses_the_relay(
        browsers, trio):
    """"Hide network addresses in calls" is on for ada's page. bob's page read video calls and showing a screen as off
    (an administrator turned them off meanwhile), so he joins and offers with no picture; ada's page, which would send
    one, reads the settings again before it answers, and that read takes a long time. Meanwhile cyd joins and offers:
    the connection ada's page makes for her goes through the relay only, as every connection of the call does, never one
    that gives away ada's addresses because the settings were being read."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    started, held = [], []

    def config(route):
        resp = route.fetch()
        body = resp.json()
        body["relay_only"], body["video"] = True, True            # as the vault answers with the setting on
        if not started:
            route.fulfill(response=resp, body=json.dumps(body))
        else:
            held.append((route, resp, body))                      # a read during the call: slow, still on its way
    a.route("**/chat/calls/config", config)

    def no_video(route):
        resp = route.fetch()
        body = resp.json()
        body["video"], body["screen_share"] = False, False
        route.fulfill(response=resp, body=json.dumps(body))
    b.route("**/chat/calls/config", no_video)
    for p in (a, b):
        p.evaluate("() => { window.GroupCalls._state.config = null; }")
    _start(a)
    started.append(1)
    _join_button(b).click()
    end = time.monotonic() + 15
    while not held:
        assert time.monotonic() < end, "ada's page never read the settings again"
        a.wait_for_timeout(100)
    _join_button(d).click()
    a.wait_for_function("(id) => !!window.GroupCalls._state.call.people.get(id)", arg=cyd["id"], timeout=15000)
    policies = a.evaluate("""() => [...window.GroupCalls._state.call.people.values()]
        .map((p) => p.pc.getConfiguration().iceTransportPolicy)""")
    assert len(policies) == 2 and set(policies) == {"relay"}, policies
    for route, resp, body in held:
        route.fulfill(response=resp, body=json.dumps(body))
    a.unroute("**/chat/calls/config")
    b.unroute("**/chat/calls/config")
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


def test_with_network_addresses_hidden_just_now_a_call_begun_with_older_settings_uses_the_relay(browsers, trio):
    """ada's page read the settings a moment ago, with network addresses shown. An administrator then turns on "Hide
    network addresses in calls", and ada joins bob and cyd's call at once: her page reads the settings again as the
    call begins, so every connection it makes goes through the relay only, never one that gives away her addresses
    because the settings it held were a few minutes old."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    hidden = []

    def config(route):
        resp = route.fetch()
        body = resp.json()
        body["relay_only"] = bool(hidden)                          # as the vault answers, before and after the change
        route.fulfill(response=resp, body=json.dumps(body))
    a.route("**/chat/calls/config", config)
    a.evaluate("""() => {
        window.GroupCalls._state.config = null;
        window.dispatchEvent(new Event('dockvault:catch-up'));              // the page reads them again
    }""")
    a.wait_for_function("() => (window.GroupCalls._state.config || {}).relay_only === false", timeout=10000)
    hidden.append(1)
    _start(b)
    _join_button(d).click()
    expect(d.locator(".group-call-stage")).to_be_visible(timeout=15000)
    _join_button(a).click()
    a.wait_for_function("() => !!window.GroupCalls._state.call && window.GroupCalls._state.call.people.size === 2",
                        timeout=15000)
    policies = a.evaluate("""() => [...window.GroupCalls._state.call.people.values()]
        .map((p) => p.pc.getConfiguration().iceTransportPolicy)""")
    assert policies == ["relay", "relay"], policies
    a.unroute("**/chat/calls/config")
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


# A connection's way, on a page: only through the relay ('relay'), or any ('all').
POLICY = "(id) => window.GroupCalls._state.call.people.get(id).pc.getConfiguration().iceTransportPolicy"


def test_network_addresses_hidden_during_a_call_reach_its_pages_with_the_vaults_answers(browsers, trio):
    """ada and bob are in a call, with network addresses shown, when an administrator turns on "Hide network addresses
    in calls". The settings the pages hold, and read again, still say otherwise (read before the change); the vault's
    answers say it. cyd's page learns it from the answer to her join: each connection it makes goes through the relay
    only. ada's page learns it from the answer to its next word that it is there: the connection it then makes to cyd
    goes through the relay only too."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)

    def answered(relay_only):
        def fulfil(route):
            resp = route.fetch()
            body = resp.json()
            body["relay_only"] = relay_only
            route.fulfill(response=resp, body=json.dumps(body))
        return fulfil
    for p in (a, d):
        p.route("**/chat/calls/config", answered(False))           # the settings as read before the change
    a.route("**/chat/group-calls/*/alive", answered(True))           # as the vault answers with the setting on
    d.route("**/chat/group-calls/*/join", answered(True))
    with a.expect_response("**/chat/group-calls/*/alive"):
        a.evaluate("() => window.dispatchEvent(new Event('dockvault:catch-up'))")    # ada's page says it is there
    _join_button(d).click()
    d.wait_for_function("() => !!window.GroupCalls._state.call && window.GroupCalls._state.call.people.size === 2",
                        timeout=15000)
    assert [d.evaluate(POLICY, ada["id"]), d.evaluate(POLICY, bob["id"])] == ["relay", "relay"]
    a.wait_for_function("(id) => !!window.GroupCalls._state.call.people.get(id)", arg=cyd["id"], timeout=15000)
    assert a.evaluate(POLICY, cyd["id"]) == "relay"
    for p in (a, d):
        p.unroute("**/chat/calls/config")
    a.unroute("**/chat/group-calls/*/alive")
    d.unroute("**/chat/group-calls/*/join")
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


def test_a_session_refused_while_in_a_call_ends_the_call_on_that_page(browsers, trio):
    """bob's session is refused (it ended, or his account was suspended) during a call: his page's next word that it
    is there is answered 401. The page signs out, which ends the call there: no connection, microphone, timer or word
    that it is there is left running. The page leaves the call before it ends the session on the vault, which waits for
    the leave's answer (held here a moment: a sign-out sent first would end the session first, the leave would be
    refused with it, and the others would keep bob until his place goes silent); so the leave goes through and ada's
    page drops him at once. The page would then be replaced by the sign-in page once the vault answers; that answer is
    held, so all of this is seen on the page that was in the call."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    b = _clocked_page(browsers[1], bob, errors)
    for p in (a, b):
        _open(p, title)
    refused = []
    a.on("response", lambda r: refused.append(r.url) if r.status == 409 else None)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    held, leaves, sign_outs, left = [], [], [], []
    b.route("**/health", lambda route: held.append(route))      # the page is not replaced meanwhile
    b.evaluate("() => { window.__samePage = true; }")
    b.on("request", lambda r: sign_outs.append(1) if r.url.endswith("/auth/sign-out") else None)
    b.on("response", lambda r: left.append(r.status) if r.url.endswith("/leave") else None)
    b.route("**/chat/group-calls/*/leave", lambda route: leaves.append(route))
    b.route("**/chat/group-calls/*/alive", lambda route: route.fulfill(
        status=401, content_type="application/json", body=json.dumps({"detail": "Your session has ended."})))
    b.clock.fast_forward(16000)
    b.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
    end = time.monotonic() + 10
    while not leaves:
        assert time.monotonic() < end, "the call was not left as the page signed out"
        b.wait_for_timeout(100)
    b.wait_for_timeout(1000)                          # a sign-out that does not wait for the leave is sent by now
    assert sign_outs == [], "the session was ended before the call's leave was answered"
    leaves.pop().continue_()
    end = time.monotonic() + 10
    while not sign_outs:
        assert time.monotonic() < end, "the session was not ended once the leave was answered"
        b.wait_for_timeout(100)
    assert left == [200], left
    a.wait_for_function("(id) => !window.GroupCalls._state.call.people.has(id)", arg=bob["id"], timeout=10000)
    expect(b.locator(".group-call-stage")).to_have_count(0)
    b.wait_for_function("() => window.__tracks.length > 0 && window.__tracks.every((t) => t.readyState === 'ended')",
                        timeout=5000)
    alive = []
    b.on("request", lambda r: alive.append(1) if r.url.endswith("/alive") else None)
    b.clock.fast_forward(31000)                       # two more periods: no word that it is there
    b.wait_for_timeout(1000)
    assert alive == []
    assert b.evaluate("() => window.__samePage === true && !window.GroupCalls.inCall()")
    assert held, "the page never asked whether the vault answers"
    signed_out = ("status of 401", "Session expired, logging out")              # the page's own words as it signs out
    errors = [e for e in errors if not (e.startswith(bob["_username"] + ":") and any(w in e for w in signed_out))]
    # A setup message from ada's page still on its way to bob as he left is refused (409: he is not in the call any
    # more), and the browser notes the refused request on the console: the vault doing its job.
    assert all("/signal" in url for url in refused), refused
    assert [e for e in errors if not (e.startswith(ada["_username"] + ":") and "status of 409" in e)] == [], errors


def _set_screen_share(admin, value):
    """Turn showing a screen on or off, and wait until the vault answers with the new value."""
    r = put_chat_setting(admin, "chat_call_screen_share", value)
    assert r.status_code == 200, r.text
    _wait_call_setting(admin, "screen_share", value, "showing a screen")


# The picture each of this page's connections sends: what is on its picture line.
SENT_PICTURES = """() => Array.from(window.GroupCalls._state.call.people.values(), (peer) => {
    const t = peer.pc.getTransceivers().find((x) => x.receiver.track && x.receiver.track.kind === 'video');
    return t && t.sender.track ? t.sender.track.kind : null;
})"""


@pytest.mark.parametrize("screen", [True, False], ids=["showing a screen on", "showing a screen off"])
def test_with_video_calls_off_a_group_call_connects_with_sound(browsers, trio, admin, screen):
    _set_call_video(admin, False)
    if not screen:
        _set_screen_share(admin, False)
    try:
        title, _ = _team(trio)
        errors = []
        a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
        for p in (a, b):
            _open(p, title)
        sent = []
        b.on("request", lambda r: sent.append(r.post_data) if r.url.endswith("/signal") else None)
        _start(a)
        _join_button(b).click()
        _connected_within([a, b], 20)
        _sound_flows(a)
        _sound_flows(b)
        for p in (a, b):              # no camera goes
            assert p.evaluate(SENT_PICTURES) == [None]
            assert p.evaluate("() => window.__tracks.filter((t) => t.kind === 'video' && t.readyState !== 'ended').length") == 0
        offers = [json.loads(x)["data"]["sdp"] for x in sent if x and '"offer"' in x]
        sendrecv = [o for o in offers if "m=video" in o and "a=sendrecv" in o.split("m=video", 1)[1]]
        # Showing a screen on: the line is open both ways, so a screen shown later needs no new offer. Off too: no
        # picture line that sends at all (the server would refuse it).
        assert offers and (len(sendrecv) == len(offers) if screen else sendrecv == [])
        assert errors == [], errors
    finally:
        _set_call_video(admin, True)
        if not screen:
            _set_screen_share(admin, True)


# The time a page waits for a connection before it offers again (CONNECT_MS in static/js/group_calls.js), in seconds.
CONNECT_S = 20


def test_video_calls_turned_off_during_a_video_call_the_next_offer_has_no_picture_and_the_pair_connects(
        browsers, trio, admin):
    """A video group call. bob's offers to ada are lost on the way while an administrator turns video calls and showing
    a screen off (with either still on, a picture may go). His next offer (a retry) must not carry a picture, which the
    server would refuse, and ada's answer neither: the pair connects, with sound, and the cameras stop. Offers made
    while the switches are being made go once they are made, and the server refuses those with a picture (the page
    then offers again without one): only offers and answers made after the switches count. So the switches must be
    made before bob's page tries again, or the retry is not tested: the password confirmations counted before this
    test are forgotten (at their limit a switch waits minutes), and the test fails if the switches still took
    longer."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
        p.evaluate(MADE_AT)
    off = []
    lost = []
    answers = []

    def drop_offers_until_off(route):
        if _offer_in(route.request.post_data) and not off:
            lost.append(time.monotonic())
            route.fulfill(status=200, content_type="application/json", body="{}")   # gone, as on a bad network
            return
        route.continue_()
    b.route("**/chat/group-calls/*/signal", drop_offers_until_off)
    for p in (a, b):
        p.on("response", lambda r: answers.append((r.request.post_data, r.status)) if r.url.endswith("/signal") else None)
    try:
        a.locator(".group-call-start-btn", has_text="With video").click()
        expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
        _join_button(b)
        b.locator(".group-call-card").get_by_role("button", name="Join with video").click()
        expect(b.locator(".group-call-stage")).to_be_visible(timeout=15000)
        end = time.monotonic() + 15
        while not lost:
            assert time.monotonic() < end, "bob never offered"
            b.wait_for_timeout(100)
        forget_step_ups(admin)
        _set_call_video(admin, False)
        _set_screen_share(admin, False)
        took = time.monotonic() - lost[0]
        switched = time.time() * 1000                   # the pages' clock (the computer's), before any offer goes
        off.append(1)
        assert took < CONNECT_S - 2, f"retry not exercised: the switches were made {took:.1f} s after bob's first offer"
        _connected_within([a, b], 60)
        _sound_flows(a)
        _sound_flows(b)
        made_at = {**a.evaluate("() => window.__madeAt"), **b.evaluate("() => window.__madeAt")}
        sent = [(json.loads(body).get("data") or {}, status) for body, status in answers if body]
        after = [(d, status) for d, status in sent if d.get("type") in ("offer", "answer")
                 and made_at.get(_session_line(d.get("sdp") or ""), 0) >= switched]
        assert after and all(status == 200 for _, status in after), [status for _, status in after]
        assert not any(" sendrecv" in d["sdp"].split("m=video", 1)[-1].replace("a=", " ")
                       for d, _ in after if "m=video" in d["sdp"])
        for p in (a, b):
            assert p.evaluate("() => window.__tracks.filter((t) => t.kind === 'video' && t.readyState !== 'ended').length") == 0
    finally:
        _set_call_video(admin, True)
        _set_screen_share(admin, True)
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


def test_group_calls_turned_off_during_a_call_end_it(browsers, trio, admin):
    ada, bob, _ = trio
    title, conv_id = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    _set_group_calls(admin, False)
    try:
        for p in (a, b):
            p.wait_for_function("() => !window.GroupCalls.inCall()", timeout=25000)
    finally:
        _set_group_calls(admin, True)
    # Back on at once (well inside the 45 s a silent place still counts): the call must have ended, not wait for that.
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    end = time.monotonic() + 10
    while True:
        r = c.get(f"/chat/conversations/{conv_id}/group-call")
        assert r.status_code == 200, r.text
        if r.json().get("call") is None:
            break
        assert time.monotonic() < end, f"the call is still going on: {r.json()['call']['people']}"
        time.sleep(0.5)
    assert [e for e in errors if "Failed to load resource" not in e] == [], errors


def test_someone_leaving_and_joining_again_while_a_tab_is_joining_does_not_cut_it_off(browsers, trio):
    """bob's join is held before it reaches the vault (as when sitting on the microphone question) while cyd leaves
    and joins again from the same tab. bob's answer then lists cyd as in the call; the left and joined frames bob
    got meanwhile are older than that answer and must not close bob's new connection to cyd."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    _join_button(d).click()
    _connected_within([a, d], 20)

    held = []
    b.route("**/chat/group-calls/*/join", lambda route: held.append(route))
    _join_button(b).click()
    end = time.monotonic() + 15
    while not held:
        assert time.monotonic() < end, "bob's join was never sent"
        b.wait_for_timeout(100)

    b.evaluate(FRAMES)
    d.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    d.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
    _join_button(d).click()
    _connected_within([a, d], 20)
    b.wait_for_function("() => { const f = window.__frames; const i = f.findIndex((ev) => ev.call_event === 'left');"
                        " return i >= 0 && f.slice(i).some((ev) => ev.call_event === 'joined'); }",
                        timeout=15000)                # cyd's left and joined frames are on bob's socket
    held.pop().continue_()
    b.unroute("**/chat/group-calls/*/join")
    _connected_within([a, b, d], 12)
    for p in (a, b, d):
        _sound_flows(p)
    assert errors == [], errors


def test_a_join_given_up_whose_answer_comes_after_joining_again_does_not_end_the_new_one(browsers, trio):
    """bob presses Join, then Leave while the answer is on its way, then Join again. The second answer comes first and
    he is in the call; then the first answer comes. His page must not leave for it: the place is his tab's, and the
    second attempt holds it."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers[:2], trio[:2]))
    for p in (a, b):
        _open(p, title)
    _start(a)
    held = _Held(b)
    _join_button(b).click()
    held.wait(b)
    # The card drawn again while the join is on its way (as when the conversation is opened again) offers Leave.
    b.evaluate("() => { const [bar, cid] = [...window.GroupCalls._state.bars][0]; window.GroupCalls.attach(bar, cid); }")
    b.locator(".group-call-card").get_by_role("button", name="Leave").click()
    b.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
    leaves = []
    b.on("request", lambda r: leaves.append(r.url) if r.url.endswith("/leave") else None)
    _join_button(b).click()
    held.wait(b, count=2)
    held.release(b, index=1)                          # the second attempt's answer first
    _connected_within([a, b], 20)
    held.release(b)                                   # then the first one's, late
    b.wait_for_timeout(3000)
    assert leaves == []
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    cid = b.evaluate("() => window.GroupCalls._state.call.id")
    r = c.post(f"/chat/group-calls/{cid}/alive", json={"device": a.evaluate("() => window.GroupCalls._device")})
    assert r.status_code == 200, r.text
    assert {p["user_id"] for p in r.json()["call"]["people"]} == {ada["id"], bob["id"]}
    _connected_within([a, b], 5)
    _sound_flows(a)
    assert errors == [], errors

def test_someone_leaving_while_a_join_answer_is_on_its_way_gets_no_tile(browsers, trio):
    """cyd joins; her join has taken its place, and its answer (listing ada and bob) is still on its way when bob
    leaves. Her page is told bob left before the answer comes: it neither shows bob nor offers to him."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)
    _start(a)
    _join_button(b).click()
    _connected_within([a, b], 20)
    to_bob = []
    d.on("request", lambda r: to_bob.append(1) if r.url.endswith("/signal")
         and json.loads(r.post_data).get("to_user") == bob["id"] else None)
    held = _Held(d)
    _join_button(d).click()
    held.wait(d)
    b.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    a.wait_for_function("(id) => !window.GroupCalls._state.call.people.has(id)", arg=bob["id"], timeout=10000)
    d.wait_for_function("(id) => window.GroupCalls._state.call.moves.some((ev) => ev.call_event === 'left'"
                        " && String(ev.actor_id) === id)", arg=bob["id"], timeout=15000)   # bob's left frame is here
    held.release(d)
    _connected_within([a, d], 20)
    d.wait_for_timeout(1000)
    assert d.evaluate("(id) => window.GroupCalls._state.call.people.has(id)", bob["id"]) is False
    expect(d.locator(f".group-call-tile[data-user='{bob['id']}']")).to_have_count(0)
    assert to_bob == []
    _sound_flows(d)
    assert errors == [], errors

def test_a_window_joining_while_another_window_of_the_same_person_joins_stays_in_the_call(browsers, trio):
    """bob has two windows. Window 2's join is held before it reaches the vault while window 1 joins; then window
    2's goes through and takes bob's place. The frame telling bob that window 1 joined is older than window 2's
    answer: replayed, it would close window 2 as "moved to another window", leaving bob in no window at all."""
    ada, bob, _ = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    b1 = _page(browsers[1], bob, errors)
    b2 = _page(browsers[2], bob, errors)
    refused = []
    a.on("response", lambda r: refused.append(r.url) if r.status == 409 else None)
    for p in (a, b1, b2):
        _open(p, title)
    _start(a)

    held = []
    b2.route("**/chat/group-calls/*/join", lambda route: held.append(route))
    _join_button(b2).click()
    end = time.monotonic() + 15
    while not held:
        assert time.monotonic() < end, "window 2's join was never sent"
        b2.wait_for_timeout(100)
    b2.evaluate(FRAMES)
    _join_button(b1).click()
    _connected_within([a, b1], 20)
    b2.wait_for_function("(dev) => window.__frames.some((ev) => ev.call_event === 'joined' && ev.device === dev)",
                         arg=b1.evaluate("() => window.GroupCalls._device"),
                         timeout=15000)               # "bob joined from window 1" is on window 2's socket
    held.pop().continue_()
    b2.unroute("**/chat/group-calls/*/join")
    b1.wait_for_function("() => !window.GroupCalls.inCall()", timeout=15000)   # the place moved to window 2
    _connected_within([a, b2], 15)
    b2.wait_for_timeout(3000)
    assert b2.evaluate("() => window.GroupCalls.inCall()")
    _sound_flows(a)
    _sound_flows(b2)
    # A setup message from ada's page to window 1, sent just as bob's place moved to window 2, is refused (409: window
    # 1 is not in the call any more), and the browser notes the refused request on the console: the vault doing its
    # job, not an error of the page.
    assert all("/signal" in url for url in refused), refused
    assert [e for e in errors if not (e.startswith(ada["_username"] + ":") and "status of 409" in e)] == [], errors


def test_a_call_that_ends_before_its_starts_answer_comes_closes_at_once(browsers, trio):
    """ada starts a group call. The vault starts it, but its answer reaches her page only after the call has ended and
    the page was told so (as when a room's channel is deleted while a call is started in it, and the deletion's end
    is told first). The page closes the call as the answer comes, rather than showing it until its first alive
    request finds it gone, some 15 s later. Mutation: the end told while the answer was on its way not kept: caught."""
    ada, bob, cyd = trio
    title, _ = _team(trio)
    errors = []
    a = _page(browsers[0], ada, errors)
    _open(a, title)
    a.evaluate(FRAMES)
    held = []

    def hold_the_start(route):
        if route.request.method != "POST":
            route.continue_()
            return
        held.append((route, route.fetch()))
    a.route("**/chat/conversations/*/group-call", hold_the_start)
    a.locator(".group-call-start-btn", has_text="Start a group call").click()
    _wait_until(a, lambda: held, "the start was never sent")
    route, answer = held[0]
    call_id = answer.json()["call"]["id"]
    # Ended on the vault before the answer comes: its only person leaves (the tab the start gave the place to).
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    r = c.post(f"/chat/group-calls/{call_id}/leave", json={"device": a.evaluate("() => window.GroupCalls._device")})
    assert r.status_code in (200, 204), r.text
    a.wait_for_function("(id) => window.__frames.some((f) => f.call_event === 'ended' && f.call_id === id)",
                        arg=call_id, timeout=15000)
    route.fulfill(response=answer)
    a.wait_for_function("() => !window.GroupCalls.inCall()", timeout=5000)
    expect(a.locator(".group-call-stage")).to_have_count(0)
    assert errors == [], errors
