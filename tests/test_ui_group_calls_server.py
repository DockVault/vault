"""UI: an encrypted group call through the media server, among real browsers, Chromium and Firefox in one call
(static/js/media_room.js, call_secret.js, group_call_crypto.js). Skipped where the vault has no media server
(deploy/docker-compose.media-server.yml).

  * everybody hears and sees each other, each page with one connection up and one down, and nothing of what leaves a
    page can be read on the way;
  * who mutes is shown as muted; the one whose page makes the secret leaves and the others go on; who comes back, or
    reloads the page, is heard again;
  * a screen takes the camera's place;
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
from _group_call_browsers import crew  # noqa: F401
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls_encrypted import SCREEN

pytestmark = pytest.mark.ui

SIGN = "Encrypted between the people in this call"
WAY = "() => { const { call } = window.GroupCalls._state; return call && call.mesh ? call.mesh.way : null; }"
# The media server's container, for the tests that take it away; they are skipped without its name.
MEDIA = os.environ.get("VAULT_MEDIA_CONTAINER", "")
MIXED = ("chromium", "firefox", "chromium")


def _through_the_server(call, *who):
    for n in who:
        if call.pages[n].evaluate(WAY) is None:
            pytest.skip("this vault has no media server for group calls")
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
    # The browser and LiveKit's client each say that the passage closed.
    assert [m for m in call.own_errors() if not re.search("websocket|/media/rtc", m, re.I)] == [], call.errors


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
    call.everyone(*range(7), timeout=45000)
    _sound_goes_on(call, *range(7), within=30)
    assert call.own_errors() == [], call.errors
