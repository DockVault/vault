"""UI: an encrypted group call through the media server, among real browsers, Chromium and Firefox in one call
(static/js/media_room.js, call_secret.js, group_call_crypto.js). Skipped where the vault has no media server
(deploy/docker-compose.media-server.yml).

  * everybody hears and sees each other, each page with one connection up and one down, and nothing of what leaves a
    page can be read on the way;
  * who mutes is shown as muted; the one whose page makes the secret leaves and the others go on; who comes back, or
    reloads the page, is heard again;
  * a screen takes the camera's place;
  * whoever is on another network goes on over a new line to the vault: the same connections, muted as before, their
    screen still there, and the others notice nothing;
  * without the media server the call goes on between the browsers, and nobody has to do anything;
  * a direct call moves to the media server when a seventh person joins.
"""
import base64
import os
import re
import subprocess
import time

import pytest
from playwright.sync_api import expect

from _chat_settings_live import put_chat_setting
from _group_call_browsers import crew, server  # noqa: F401
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls_encrypted import SCREEN

pytestmark = [pytest.mark.ui, pytest.mark.usefixtures("server")]

SIGN = "Encrypted between the people in this call"
WAY = "() => { const { call } = window.GroupCalls._state; return call && call.mesh ? call.mesh.way : null; }"
# The media server's container, for the tests that take it away; they are skipped without its name.
MEDIA = os.environ.get("VAULT_MEDIA_CONTAINER", "")
# The vault's own, for the test that restarts it under a call.
VAULT = os.environ.get("VAULT_API_CONTAINER", "")
MIXED = ("chromium", "firefox", "chromium")


def _through_the_server(call, *who):
    for n in who:
        call.pages[n].wait_for_function(f"() => ({WAY})() === 'on'", timeout=20000)


def _frames(page, way: str, media: str, at: str) -> list:
    """Every frame of the page's connection to the media server, one list for each stream: way 'out' or 'in', at 'in'
    or 'out' of the frame worker."""
    got = page.evaluate("""([way, media, at]) => {
        const text = (b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));
        const kinds = window.__kinds || {};
        return Object.entries(window.__taps).filter(([id]) => id.startsWith('room ') && id.includes(` ${way} `)
            && kinds[id] === media).map(([, t]) => t[at].map(text));
    }""", [way, media, at])
    return [[base64.b64decode(one) for one in stream] for stream in got]


# Which stream carries what, from what the page tells the worker; and every text the page gives a connection.
KINDS = """(() => {
    window.__kinds = {};
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (m, ...more) {
        if (m && m.op === 'stream') window.__kinds[m.stream] = m.media;
        return post.call(this, m, ...more);
    };
})();"""


def _pieces(frames, clear):
    return {f[i:i + 12] for f in frames for i in range(clear, len(f) - 11, 12) if len(set(f[i:i + 12])) > 3}


def test_everybody_is_heard_and_seen_and_nothing_can_be_read(crew):  # noqa: F811
    """Mutation: a sender without the worker -> what the microphone gave is found in what the others get."""
    call = crew(*MIXED, has={n: {"init": [KINDS]} for n in range(3)})
    everybody = (0, 1, 2)
    call.calls(*everybody, video=True)
    _through_the_server(call, *everybody)
    for one in everybody:
        expect(call.pages[one].locator("#group-call-sign")).to_have_text(SIGN)
        for other in everybody:
            if other != one:
                expect(call.tile(one, other).locator("video")).to_be_visible(timeout=15000)
    call.pages[0].wait_for_timeout(3000)
    for media, clear in (("audio", 0), ("video", 10)):          # a picture's first 10 bytes may be read
        got = {n: {(way, at): _frames(call.pages[n], way, media, at) for way in ("out", "in") for at in ("in", "out")}
               for n in everybody}
        for n in everybody:
            [plain], [left] = got[n]["out", "in"], got[n]["out", "out"]
            pieces = _pieces(plain, clear)
            assert len(plain) >= 20 and pieces, (media, n, len(plain))
            came = [f for m in everybody if m != n for stream in got[m]["in", "in"] for f in stream if f]
            for f in left + came:
                assert not any(f[i:i + 12] in pieces for i in range(clear, len(f) - 11)), (media, n)
            # The control of this look itself: in what the others opened, the pieces are found.
            for m in everybody:
                opened = [f for stream in got[m]["in", "out"] for f in stream]
                assert m == n or any(f[i:i + 12] in pieces for f in opened
                                     for i in range(clear, max(clear, len(f) - 11))), (media, n, m)
    # A connection that stands is not taken for a lost one, which the page would give up after a while.
    stands = [page.evaluate("""() => { const { call } = window.GroupCalls._state;
        return [!!call.lost, call.mesh.lost, call.mesh.whole]; }""") for page in call.pages]
    assert stands == [[False, False, None]] * 3
    # One connection up and one down for each page, however many people there are.
    assert [page.evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length")
            for page in call.pages] == [2, 2, 2]
    assert call.own_errors() == [], call.errors


def test_who_mutes_leaves_and_comes_back(crew):  # noqa: F811
    call = crew("chromium", "firefox", "chromium", "chromium")
    call.calls(0, 1, 2)
    _through_the_server(call, 0, 1, 2)
    call.joins(3)
    call.everyone(0, 1, 2, 3)
    # Muted and heard again: the others see it, and nobody's connection is made anew.
    first = call.pages[0].locator(".group-call-stage")
    first.get_by_role("button", name="Mute", exact=True).click()
    for n in (1, 2, 3):
        expect(call.tile(n, 0).locator(".group-call-mic")).to_be_visible(timeout=5000)
    first.get_by_role("button", name="Unmute", exact=True).click()
    for n in (1, 2, 3):
        expect(call.tile(n, 0).locator(".group-call-mic")).to_be_hidden(timeout=5000)
    # The keeper goes: the next in line makes the secret, and everybody goes on.
    call.leaves(0)
    for n in (1, 2, 3):
        expect(call.tile(n, 0)).to_have_count(0, timeout=5000)
    _sound_goes_on(call, 1, 2, 3)
    call.joins(0)
    call.everyone(0, 1, 2, 3)
    _sound_goes_on(call, 0, 1, 2, 3)
    call.reloads(2)
    call.joins(2)
    call.everyone(0, 1, 2, 3)
    _sound_goes_on(call, 0, 1, 2, 3)
    assert call.own_errors() == [], call.errors


HEARD = """async () => {
    const { mesh } = window.GroupCalls._state.call;
    const { streams } = await mesh.seal.frames.tell({ op: 'alive' });
    const out = {};
    for (const it of mesh.room.carried.values()) {
        const one = mesh.each.find((o) => o.name === it.name);
        if (one && it.media === 'audio') out[one.person] = (streams[it.id] || {}).opened || 0;
    }
    return out;
}"""


def _sound_goes_on(call, *who, within=15):
    """Each of these pages opens half a second's worth of new sound of each of the others."""
    first, end = {n: call.pages[n].evaluate(HEARD) for n in who}, time.monotonic() + within
    while True:
        call.pages[who[0]].wait_for_timeout(500)
        now = {n: call.pages[n].evaluate(HEARD) for n in who}
        short = [(n, m) for n in who for m in who if n != m
                 and now[n].get(call.ids[m], 0) < first[n].get(call.ids[m], 0) + 25]
        if not short:
            return
        assert time.monotonic() < end, (short, first, now, [call.pages[n].evaluate(WAY) for n in who])


# Each time a microphone or a camera is turned on, however it came about, with what the page shows just then.
TURNED_ON = """(() => {
    window.__on = [];
    const whole = Object.getOwnPropertyDescriptor(MediaStreamTrack.prototype, 'enabled');
    Object.defineProperty(MediaStreamTrack.prototype, 'enabled', { ...whole, set(value) {
        whole.set.call(this, value);
        const { call } = (window.GroupCalls || { _state: {} })._state;
        if (value && call && call.local && call.local.getTracks().includes(this)) {
            window.__on.push([this.kind, this.kind === 'audio' ? !call.muted : call.camOn]);
        }
    } });
})();"""


def _muted_there(page, value, kinds=2):
    """What the media server was told of this page's microphone and picture (``kinds`` 1: the microphone alone)."""
    page.wait_for_function("""([value, kinds]) => {
        const all = window.GroupCalls._state.call.mesh.room.live.localParticipant.getTrackPublications();
        return all.length === kinds && all.every((p) => p.isMuted === value);
    }""", arg=[value, kinds], timeout=10000)


def test_nobody_but_the_person_turns_a_microphone_or_a_camera_on(crew):  # noqa: F811
    """The media server's client writes ``enabled`` on the tracks it is given. Muted stays muted: as the page moves
    to the server, as it comes back to it, and as another microphone takes the place of one that went."""
    call = crew("chromium", "firefox", has={n: {"init": [TURNED_ON]} for n in range(2)})
    call.calls(0, 1, video=True)
    _through_the_server(call, 0, 1)
    local = """() => { const { call } = window.GroupCalls._state;
        return call.local.getTracks().map((t) => [t.kind, t.enabled]).sort(); }"""
    for n in (0, 1):
        page = call.pages[n]
        stage = page.locator(".group-call-stage")
        stage.get_by_role("button", name="Mute", exact=True).click()
        stage.get_by_role("button", name="Turn the camera off", exact=True).click()
        _muted_there(page, True)
        page.evaluate("() => { window.__on = []; }")
        # The same tracks once more to a new passage, as after a break of the network.
        page.evaluate("""async () => { const { room } = window.GroupCalls._state.call.mesh;
            room.sending.audio = null; room.sending.video = null;
            const me = room.live.localParticipant;
            for (const p of me.getTrackPublications()) await me.unpublishTrack(p.track, false);
            await room.sends(); }""")
        # Another microphone in place of the one there, muted as the call is.
        page.evaluate("""async () => { const { call } = window.GroupCalls._state;
            const [was] = call.local.getAudioTracks();
            const fresh = (await navigator.mediaDevices.getUserMedia({ audio: true })).getAudioTracks()[0];
            fresh.enabled = false;
            call.local.removeTrack(was); call.local.addTrack(fresh); was.stop();
            await call.mesh.room.sends(); }""")
        page.wait_for_timeout(1500)
        assert page.evaluate(local) == [["audio", False], ["video", False]]
        assert page.evaluate("() => window.__on") == []
        stage.get_by_role("button", name="Unmute", exact=True).click()
        stage.get_by_role("button", name="Turn the camera on", exact=True).click()
        _muted_there(page, False)
        assert page.evaluate(local) == [["audio", True], ["video", True]]
    _sound_goes_on(call, 0, 1)
    assert call.own_errors() == [], call.errors


def test_a_screen_takes_the_place_of_the_camera(crew):  # noqa: F811
    """What is shown is told by the seal of its frames: a screen is a line of its own, with keys of its own."""
    call = crew(*MIXED, has={0: {"init": [SCREEN]}})
    call.calls(0, 1, 2, video=True)
    _through_the_server(call, 0, 1, 2)
    stage = call.pages[0].locator(".group-call-stage")
    shows = """([id, what]) => window.GroupCalls._state.call.mesh.each
        .some((one) => one.person === id && one.peer && one.peer.shows.video === what)"""
    for n in (1, 2):
        call.pages[n].wait_for_function(shows, arg=[call.ids[0], "camera"], timeout=15000)
    stage.get_by_role("button", name="Show your screen", exact=True).click()
    for n in (1, 2):
        call.pages[n].wait_for_function(shows, arg=[call.ids[0], "screen"], timeout=15000)
        expect(call.tile(n, 0)).to_have_class(re.compile("is-screen"), timeout=10000)
        expect(call.tile(n, 0).locator("video")).to_be_visible()
    stage.get_by_role("button", name="Stop showing your screen", exact=True).click()
    for n in (1, 2):
        call.pages[n].wait_for_function(shows, arg=[call.ids[0], "camera"], timeout=15000)
        expect(call.tile(n, 0).locator("video")).to_be_visible(timeout=10000)
    _sound_goes_on(call, 0, 1, 2)
    assert call.own_errors() == [], call.errors


@pytest.fixture
def media_server():
    if not MEDIA:
        pytest.skip("VAULT_MEDIA_CONTAINER does not name the media server's container")

    def do(what):
        subprocess.run(["docker", what, *(["-t", "0"] if what == "stop" else []), MEDIA], check=True,
                       capture_output=True, timeout=60)
    yield do
    do("start")
    end = time.monotonic() + 60
    while subprocess.run(["docker", "inspect", MEDIA, "--format", "{{.State.Health.Status}}"], capture_output=True,
                         text=True).stdout.strip() != "healthy":
        assert time.monotonic() < end, "the media server did not come back"
        time.sleep(1)


def test_without_the_media_server_the_call_goes_on_between_the_browsers(crew, media_server):  # noqa: F811
    call = crew(*MIXED)
    call.calls(0, 1, 2, video=True)
    _through_the_server(call, 0, 1, 2)
    began = time.monotonic()
    media_server("stop")
    for n in (0, 1, 2):
        call.pages[n].wait_for_function(f"() => ({WAY})() === null && !!window.GroupCalls._state.call", timeout=15000)
    call.everyone(0, 1, 2, timeout=20000)
    print("between the browsers after", round(time.monotonic() - began, 1), "s")
    call.sound_goes_on(0, 1, 2)
    for n in (0, 1, 2):
        expect(call.pages[n].locator("#group-call-sign")).to_have_text(SIGN)
        expect(call.pages[n].locator("#group-call-trouble")).to_be_hidden()
    # The browser says of itself that the passage closed.
    closed = re.compile("websocket connection|failed to load resource|/media/rtc", re.I)
    assert [m for m in call.own_errors() if not closed.search(m)] == [], call.errors


def test_more_than_six_wait_for_the_media_server(crew, media_server):  # noqa: F811
    """Too many for direct connections: nobody is put out, and it goes on by itself when the server is back."""
    call = crew(*(["chromium"] * 7), tapped=False)
    seven = range(7)
    for n in seven:
        call.joins(n) if n else call.starts(n)
    call.everyone(*seven)
    which = "() => window.GroupCalls._state.call && window.GroupCalls._state.call.id"
    before = [page.evaluate(which) for page in call.pages]
    media_server("stop")
    for page in call.pages:
        expect(page.locator(".group-call-stage[data-lost]")).to_be_visible(timeout=20000)
    call.pages[0].wait_for_timeout(5000)
    media_server("start")
    for page in call.pages:
        expect(page.locator(".group-call-stage:not([data-lost])")).to_be_visible(timeout=30000)
    _sound_goes_on(call, *seven, within=30)
    assert [page.evaluate(which) for page in call.pages] == before
    # Whoever comes back now finds the call as the others have it.
    call.leaves(3)
    call.joins(3)
    call.everyone(*seven)


def test_a_restart_of_the_vault_is_not_heard(crew):  # noqa: F811
    """The sound goes between the pages and the media server. The vault carries only the words about the call: they
    wait until it is back, and the call is the same one then."""
    if not VAULT:
        pytest.skip("VAULT_API_CONTAINER does not name the vault's container")
    call = crew(*MIXED)
    call.calls(0, 1, 2)
    _through_the_server(call, 0, 1, 2)
    which = "() => window.GroupCalls._state.call && window.GroupCalls._state.call.id"
    before = [page.evaluate(which) for page in call.pages]
    subprocess.run(["docker", "restart", "-t", "5", VAULT], check=True, capture_output=True, timeout=60)
    _sound_goes_on(call, 0, 1, 2, within=5)
    for page in call.pages:                                     # the words' passage is open again
        page.wait_for_function("""() => { const { mesh } = window.GroupCalls._state.call;
            return mesh.room && mesh.room.state === 'on'
                && mesh.room.live.state === 'connected' && !mesh.room.lost; }""", timeout=60000)
    _sound_goes_on(call, 0, 1, 2, within=10)
    assert [page.evaluate(which) for page in call.pages] == before
    # And whoever joins now is let in, by the list the vault kept.
    call.leaves(2)
    call.joins(2)
    call.everyone(0, 1, 2)
    _sound_goes_on(call, 0, 1, 2)


@pytest.fixture
def small_calls_direct(admin, group_calls_on):  # noqa: F811
    assert put_chat_setting(admin, "chat_call_small_direct", True).status_code == 200
    yield
    put_chat_setting(admin, "chat_call_small_direct", False)


def test_a_seventh_person_moves_a_direct_call_to_the_media_server(small_calls_direct, crew):  # noqa: F811
    """Nobody is cut off: the direct connections go on until the first sound has come through the server."""
    call = crew(*(["chromium"] * 7), tapped=False)
    six = range(6)
    call.calls(*six)
    assert {call.pages[n].evaluate(WAY) for n in six} == {None}
    call.joins(6)
    for n in range(7):
        call.pages[n].wait_for_function(f"() => ({WAY})() === 'on'", timeout=30000)
        expect(call.pages[n].locator("#group-call-check")).to_be_hidden()
        expect(call.pages[n].get_by_text("This call is too large to check.")).to_be_visible(timeout=10000)
    call.everyone(*range(7), timeout=45000)
    _sound_goes_on(call, *range(7), within=30)
    assert call.own_errors() == [], call.errors


# What goes out of this page's microphone, on every connection it has: how loud it was at the loudest, looked at ten
# times a second.
LOUDEST = """(() => {
    window.__loudest = 0;
    const all = [];
    const Was = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends Was { constructor(...a) { super(...a); all.push(this); } };
    setInterval(() => all.filter((pc) => pc.signalingState !== 'closed').forEach(async (pc) => {
        (await pc.getStats()).forEach((s) => {
            if (s.type === 'media-source' && s.kind === 'audio') {
                window.__loudest = Math.max(window.__loudest, s.audioLevel || 0);
            }
        });
    }), 100);
})();"""


def test_whoever_is_muted_stays_muted(small_calls_direct, crew):  # noqa: F811
    """Muted; then another microphone, the move to the media server and a lost connection: still muted, and silent."""
    call = crew(*(["chromium"] * 7), has={0: {"init": [LOUDEST, TURNED_ON]}}, tapped=False)
    call.calls(*range(6))
    page = call.pages[0]
    stage = page.locator(".group-call-stage")

    def is_heard():
        page.evaluate("() => { window.__loudest = 0; }")
        page.wait_for_function("() => window.__loudest > 0.01", timeout=15000)

    def stays_muted_after(what):
        page.wait_for_timeout(3000)
        expect(stage.get_by_role("button", name="Unmute", exact=True)).to_be_visible()
        assert page.evaluate("() => [window.__loudest, window.__on]") == [0, []], what

    def another_microphone():
        page.evaluate("""() => { const [mic] = window.GroupCalls._state.call.local.getAudioTracks();
            window.__was = mic; mic.stop(); mic.dispatchEvent(new Event('ended')); }""")
        page.wait_for_function("""() => { const [mic] = window.GroupCalls._state.call.local.getAudioTracks();
            return !!mic && mic !== window.__was; }""", timeout=10000)

    is_heard()                                                  # so that silence means something
    stage.get_by_role("button", name="Mute", exact=True).click()
    page.wait_for_timeout(1500)                                 # the browser lets its number for the loudness fade
    page.evaluate("() => { window.__loudest = 0; window.__on = []; }")
    stays_muted_after("Mute")
    another_microphone()
    stays_muted_after("another microphone")
    call.joins(6)
    _through_the_server(call, *range(7))
    _muted_there(page, True, kinds=1)
    stays_muted_after("the move to the media server")
    another_microphone()
    stays_muted_after("another microphone at the media server")
    before = page.evaluate_handle("() => window.GroupCalls._state.call.mesh.room.live")
    page.evaluate("(live) => live.disconnect(false)", before)
    page.wait_for_function("""(before) => { const { room } = window.GroupCalls._state.call.mesh;
        return room && room.live !== before && room.state === 'on'; }""", arg=before, timeout=30000)
    _muted_there(page, True, kinds=1)
    stays_muted_after("a lost connection")
    stage.get_by_role("button", name="Unmute", exact=True).click()
    is_heard()


def test_one_page_that_is_cut_off_comes_back_and_the_others_do_not_notice(crew):  # noqa: F811
    """Its connection to the media server is gone, that server is not: the vault is asked, and the call stays there."""
    call = crew(*MIXED)
    call.calls(0, 1, 2)
    _through_the_server(call, 0, 1, 2)
    call.pages[1].evaluate("""() => { const { live } = window.GroupCalls._state.call.mesh.room;
        const { subscriber, publisher } = live.engine.pcManager; subscriber.close(); publisher.close(); }""")
    _sound_goes_on(call, 0, 2, within=3)
    call.everyone(0, 1, 2, timeout=40000)
    _sound_goes_on(call, 0, 1, 2, within=40)
    assert {page.evaluate(WAY) for page in call.pages} == {"on"}


# How many frames that came did not open.
UNOPENED = """async () => {
    const { mesh } = window.GroupCalls._state.call;
    const { streams } = await mesh.seal.frames.tell({ op: 'alive' });
    return Array.from(mesh.room.carried.values()).flatMap((it) => Object.entries((streams[it.id] || {}).dropped || {}))
        .reduce((sum, [why, n]) => sum + (why === 'empty' ? 0 : n), 0);
}"""
# From now on: what LiveKit's client says of its line and of the people, and whether it is the same with the same
# connections.
TOLD = """() => {
    const { live } = window.GroupCalls._state.call.mesh.room;
    window.__told = [];
    ['signalReconnecting', 'reconnecting', 'reconnected', 'disconnected', 'participantDisconnected', 'trackUnpublished',
        'trackMuted', 'trackUnmuted'].forEach((what) => live.on(what, () => window.__told.push(what)));
    const made = window.__pcs.length;
    window.__same = () => window.GroupCalls._state.call.mesh.room.live === live && window.__pcs.length === made;
}"""


def test_on_another_network_the_call_goes_on_over_a_new_line_and_nobody_notices(crew):  # noqa: F811
    """The browser says that the network came back. The sound of the others is said to have stopped, which it has not
    here: so it is seen that a new line takes nothing from anybody. Muted stays muted, and a screen stays."""
    call = crew(*MIXED, has={0: {"init": [SCREEN, TURNED_ON]}})
    everybody = (0, 1, 2)
    call.calls(*everybody)
    _through_the_server(call, *everybody)
    page = call.pages[0]
    stage = page.locator(".group-call-stage")
    stage.get_by_role("button", name="Show your screen", exact=True).click()
    for n in (1, 2):
        expect(call.tile(n, 0)).to_have_class(re.compile("is-screen"), timeout=15000)
    stage.get_by_role("button", name="Mute", exact=True).click()
    for n in (1, 2):
        expect(call.tile(n, 0).locator(".group-call-mic")).to_be_visible(timeout=5000)
    _sound_goes_on(call, 1, 2)
    page.wait_for_timeout(2000)         # the media server follows a mute with a second of its own silence, not sealed
    page.evaluate("() => { window.__on = []; }")
    for one in call.pages:
        one.evaluate(TOLD)
    unopened = [one.evaluate(UNOPENED) for one in call.pages]
    for n in (0, 1):                                            # Chromium, then Firefox
        call.pages[n].evaluate("""() => {
            window.GroupCalls._state.call.mesh.room.packets = async () => 1;
            window.dispatchEvent(new Event('online')); }""")
        # Without the page's help it takes more than ten seconds.
        call.pages[n].wait_for_function("() => window.__told.includes('reconnected')", timeout=5000)
        _sound_goes_on(call, 1, 2, within=3)
    call.pages[0].wait_for_timeout(3000)                        # the browser gives the first lines up
    resumed = ["signalReconnecting", "reconnected"]
    assert [one.evaluate("() => window.__told") for one in call.pages] == [resumed, resumed, []]
    assert [one.evaluate("() => window.__same()") for one in call.pages] == [True] * 3
    assert [one.evaluate(UNOPENED) for one in call.pages] == unopened
    assert page.evaluate("() => window.__on") == []
    for n in (1, 2):
        expect(call.tile(n, 0)).to_have_class(re.compile("is-screen"))
        expect(call.tile(n, 0).locator("video")).to_be_visible()
        expect(call.tile(n, 0).locator(".group-call-mic")).to_be_visible()
    stage.get_by_role("button", name="Unmute", exact=True).click()
    _sound_goes_on(call, *everybody)
    # The browser says of itself that a line closed.
    closed = re.compile("websocket|/media/rtc", re.I)
    assert [m for m in call.own_errors() if not closed.search(m)] == [], call.errors


def test_the_small_call_says_when_nobody_hears_it(crew):  # noqa: F811
    call = crew("chromium", "chromium")
    call.calls(0, 1)
    _through_the_server(call, 0, 1)
    page = call.pages[0]
    page.locator(".group-call-stage").get_by_role("button", name="Make the call small").click()
    small, told = page.locator(".group-call-stage.is-mini"), page.locator("#group-call-trouble")
    expect(small).to_be_visible()
    expect(told).to_be_hidden()
    expect(page.locator(".group-call-seal")).to_be_hidden()
    says = """(op) => { const { room } = window.GroupCalls._state.call.mesh; room.said({ op, line: room.line }); }"""
    page.evaluate(says, "paused")
    expect(told).to_have_text(re.compile("Nobody hears you"))
    expect(told).to_be_visible()
    expect(page.locator("#group-call-checked")).to_be_hidden()
    inside = page.evaluate("""() => { const [a, b] = ['.group-call-stage.is-mini', '#group-call-trouble']
        .map((s) => document.querySelector(s).getBoundingClientRect());
        return b.left >= a.left && b.right <= a.right && b.top >= a.top && b.bottom <= a.bottom; }""")
    assert inside
    page.evaluate(says, "resumed")
    expect(told).to_be_hidden()
