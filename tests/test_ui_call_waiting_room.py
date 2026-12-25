"""UI: the waiting room of an encrypted group call among real browsers, Chromium and Firefox (static/js/call_waiting.js,
static/js/group_calls.js).

  * somebody who joins sees themselves until they hear the others, and never a call without sound; the others see a tile
    of them once they hear them, and until then that they are joining;
  * where the network does not let the call through, the page says so, nobody has them on their list, and as soon as it
    does they come in; a restart of the vault meanwhile does not put them out;
  * joining from another window leaves the one before in the call until the new one is in;
  * on a phone everything of it is in view, with nothing to scroll.

Skipped, but for the call between the browsers, where the vault has no media server
(deploy/docker-compose.media-server.yml).
"""
import os
import subprocess

import pytest
from playwright.sync_api import expect

from _group_call_browsers import EVERYONE, crew  # noqa: F401
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_group_calls_server import WAY, small_calls_direct  # noqa: F401

pytestmark = pytest.mark.ui

VAULT = os.environ.get("VAULT_API_CONTAINER", "")
PAIRS = [("chromium", "firefox"), ("firefox", "chromium")]
JOINING = "Joining. You come in as soon as you can hear the others."
SLOW = "Connecting takes longer than usual. Your network may be blocking calls."
BLOCKED = "This network does not let the call through. Try another network, or tell your administrator."

# What the page shows from the first moment, with whom it hears at that moment. ``__seen``: the waiting view's lines,
# the call when it is shown, and each tile of somebody else; ``__joining``: what is said beside the call's time.
SEEN = """(() => {
    window.__seen = []; window.__joining = [];
    const had = new Set();
    const heard = (id) => {
        const { call } = window.GroupCalls._state;
        const one = call && call.mesh && call.mesh.each.find((each) => each.person === id);
        return !!one && one.connected && !!one.peer.shows.audio;
    };
    const note = (what, id) => {
        if (had.has(what)) return;
        had.add(what);
        window.__seen.push([what, id ? heard(id) : null]);
    };
    const look = () => {
        const line = document.querySelector('.call-waiting-line');
        if (line && line.textContent) note(line.textContent);
        const root = document.getElementById('group-call-root');
        if (!root || root.hidden) return;
        if (!had.has('call')) {
            const { call } = window.GroupCalls._state;
            had.add('call');
            window.__seen.push(['call', call.mesh.each.map((one) => heard(one.person))]);
        }
        root.querySelectorAll('.group-call-tile[data-user]').forEach((t) => {
            if (t.dataset.user && !t.classList.contains('is-self')) note(`tile ${t.dataset.user}`, t.dataset.user);
        });
        const { textContent } = root.querySelector('.group-call-coming');
        if (textContent && window.__joining.at(-1) !== textContent) window.__joining.push(textContent);
    };
    new MutationObserver(look).observe(document,
        { subtree: true, childList: true, attributes: true, characterData: true });
})();"""

# A network that lets nothing of a call through while ``__blocked`` is set: only a relay may be used, and there is none.
WALL = """(() => {
    const Real = window.RTCPeerConnection;
    const cut = (config) => (window.__blocked ? { ...config, iceServers: [], iceTransportPolicy: 'relay' } : config);
    window.RTCPeerConnection = new Proxy(Real, { construct: (T, [config, ...more], N) => (
        Reflect.construct(T, [cut(config), ...more], N)) });
    const set = Real.prototype.setConfiguration;
    if (set) Real.prototype.setConfiguration = function (config) { return set.call(this, cut(config)); };
})();"""


def _has(*places, more=()):
    return {n: {"init": [SEEN, *more]} for n in places}


NONE = "this vault has no media server for group calls"
there = {}


@pytest.fixture
def media():
    """The first test here learns whether the vault has one; the others need no browsers then."""
    if there.get("none"):
        pytest.skip(NONE)


def _needs_the_server(call, n):
    if call.pages[n].evaluate(WAY) is None:
        there["none"] = True
        pytest.skip(NONE)


def _presses_join(page):
    card = page.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()


def _line(page, text, timeout):
    expect(page.locator(".call-waiting-line")).to_have_text(text, timeout=timeout)


@pytest.mark.parametrize("engines", PAIRS, ids="-".join)
def test_nobody_is_shown_a_call_without_sound_nor_somebody_they_cannot_hear(media, crew, engines):  # noqa: F811
    call = crew(*engines, has=_has(0, 1))
    call.starts(0)
    _needs_the_server(call, 0)
    call.joins(1)
    call.everyone(0, 1)
    ada, ben = call.pages
    tiles = [f"tile {call.ids[1]}", f"tile {call.ids[0]}"]
    for page, tile in ((ada, tiles[0]), (ben, tiles[1])):
        page.wait_for_function("(tile) => window.__seen.some(([what]) => what === tile)", arg=tile, timeout=10000)
    seen = [dict(page.evaluate("() => window.__seen")) for page in call.pages]
    assert seen[1]["call"] == [True], ("ben was shown the call before ada was heard", seen[1])
    assert JOINING in seen[1] and seen[0][tiles[0]] is True and seen[1][tiles[1]] is True, seen
    assert f"{call.names[1]} is joining" in ada.evaluate("() => window.__joining")
    expect(ada.locator(".group-call-coming")).to_have_text("", timeout=5000)
    assert call.own_errors() == [], call.errors


@pytest.mark.parametrize("engines", PAIRS, ids="-".join)
def test_a_network_that_lets_nothing_through_is_said_and_they_come_in_once_it_does(media, crew, engines):  # noqa: F811
    call = crew(*engines, has=_has(0, 1, more=[WALL]))
    call.starts(0)
    _needs_the_server(call, 0)
    ada, ben = call.pages
    ben.evaluate("() => { window.__blocked = true; }")
    _presses_join(ben)
    _line(ben, JOINING, 10000)
    expect(ada.locator(".group-call-coming")).to_have_text(f"{call.names[1]} is joining", timeout=10000)
    _line(ben, SLOW, 15000)
    _line(ben, BLOCKED, 20000)
    expect(ben.locator("#call-waiting-again")).to_be_visible()
    # Whoever is in the call still talks to nobody: no tile, no key for them.
    assert ada.evaluate("() => window.GroupCalls._state.call.mesh.all.length") == 1
    expect(call.tile(0, 1)).to_have_count(0)
    if VAULT:
        subprocess.run(["docker", "restart", "-t", "5", VAULT], check=True, capture_output=True, timeout=60)
    ben.evaluate("() => { window.__blocked = false; }")
    call.everyone(0, 1, timeout=60000)
    expect(ben.locator(".group-call-stage")).to_be_visible(timeout=10000)
    expect(ben.locator("#group-call-waiting")).to_have_count(0)


def test_try_again_and_leave_take_the_person_out_of_the_list_of_who_comes(media, crew):  # noqa: F811
    call = crew("chromium", "chromium", has=_has(0, 1, more=[WALL]))
    call.starts(0)
    _needs_the_server(call, 0)
    ada, ben = call.pages
    ben.evaluate("() => { window.__blocked = true; }")
    _presses_join(ben)
    view = ben.locator("#group-call-waiting")
    view.get_by_role("button", name="Mute", exact=True).click()
    again = view.get_by_role("button", name="Try again", exact=True)
    expect(again).to_be_visible(timeout=30000)
    ben.evaluate("() => { window.__blocked = false; }")
    again.click()
    ada.wait_for_function("""(id) => { const { call } = window.GroupCalls._state;
        const one = call.mesh.each.find((each) => each.person === id);
        return !!one && one.connected && !one.peer.state.mic; }""", arg=call.ids[1], timeout=30000)
    muted = ben.locator(".group-call-stage").get_by_role("button", name="Unmute", exact=True)
    expect(muted).to_be_visible(timeout=10000)
    expect(call.tile(0, 1)).to_be_visible(timeout=5000)
    call.leaves(1)
    ben.evaluate("() => { window.__blocked = true; }")
    _presses_join(ben)
    expect(ada.locator(".group-call-coming")).to_have_text(f"{call.names[1]} is joining", timeout=10000)
    view.get_by_role("button", name="Leave", exact=True).click()
    expect(ada.locator(".group-call-coming")).to_have_text("", timeout=10000)
    expect(view).to_have_count(0)
    assert ben.evaluate("() => window.GroupCalls._state.call") is None


def test_the_window_before_stays_in_the_call_until_the_new_one_is_in(media, crew):  # noqa: F811
    call = crew("chromium", "chromium", has=_has(0, 1, more=[WALL]))
    call.calls(0, 1)
    _needs_the_server(call, 0)
    before = call.pages[1]
    call.pages[1] = after = call.another_window(1)
    call.opens(1)
    after.evaluate("() => { window.__blocked = true; }")
    card = after.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()
    _line(after, SLOW, 20000)
    assert before.evaluate(EVERYONE, [call.ids[0]]) and call.pages[0].evaluate(EVERYONE, [call.ids[1]])
    after.evaluate("() => { window.__blocked = false; }")
    call.everyone(0, 1, timeout=40000)
    expect(before.locator(".group-call-stage")).to_have_count(0, timeout=20000)


@pytest.mark.parametrize("engine", ["chromium", "firefox"])
@pytest.mark.parametrize("size", [(360, 640), (320, 568), (640, 360)], ids=lambda s: f"{s[0]}x{s[1]}")
def test_on_a_phone_everything_is_in_view(media, crew, engine, size):  # noqa: F811
    width, height = size
    call = crew("chromium", engine, has=_has(0, 1, more=[WALL]))
    call.starts(0)
    _needs_the_server(call, 0)
    ben = call.pages[1]
    ben.evaluate("() => { window.__blocked = true; }")
    _presses_join(ben)
    ben.set_viewport_size({"width": width, "height": height})
    _line(ben, BLOCKED, 40000)
    got = ben.evaluate("""() => {
        const box = document.querySelector('.call-waiting');
        const parts = ['.call-waiting-title', '.call-waiting-self', '.call-waiting-line', '#call-waiting-again',
            ...box.querySelectorAll('.call-waiting-buttons .call-btn:not([hidden])')]
            .map((one) => typeof one === 'string' ? box.querySelector(one) : one).map((n) => n.getBoundingClientRect());
        const inView = parts.every((r) => r.width >= 1 && r.height >= 1 && r.left >= 0 && r.top >= 0
            && r.right <= innerWidth + .5 && r.bottom <= innerHeight + .5);
        const apart = parts.every((a, i) => parts.every((b, j) => i === j
            || a.right <= b.left + .5 || b.right <= a.left + .5 || a.bottom <= b.top + .5 || b.bottom <= a.top + .5));
        return [inView, apart, box.scrollHeight <= box.clientHeight + 1, box.scrollWidth <= box.clientWidth + 1,
            Math.round(box.querySelector('.call-waiting-self').getBoundingClientRect().height)];
    }""")
    assert got[:4] == [True] * 4 and got[4] >= 90, got


@pytest.mark.parametrize("engines", PAIRS, ids="-".join)
def test_between_the_browsers_too_the_call_comes_with_the_first_sound(small_calls_direct, crew, engines):  # noqa: F811
    call = crew(*engines, has=_has(0, 1))
    call.calls(0, 1)
    seen = [dict(page.evaluate("() => window.__seen")) for page in call.pages]
    assert seen[1]["call"] == [True] and seen[0][f"tile {call.ids[1]}"] is True, seen
    assert call.pages[1].evaluate(WAY) is None
    assert call.own_errors() == [], call.errors
