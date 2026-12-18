"""UI: no connection is left open as a group call changes and ends (static/js/group_calls.js).

A connection left open keeps what the relay holds for it (its allocations, refreshed every minute) for as long as the
tab stays open, though no call uses it. Three real browsers, each page counting every connection it makes; after each
of these, a page in the call has open only the connections its call holds (one to each other person), and a page out
of it has none open:

  * Join pressed twice while the settings are read: the first press joins, the second goes no further;
  * someone leaving, and joining again, twice (the second time an offer of theirs is lost on the way, and offered
    again);
  * someone joining from a second tab, so the first tab leaves;
  * both sides of a pair pressing Try again at the same moment (two offers cross, each from a new connection);
  * a tab closing, then that page joining again once the vault says it is out; a page the browser keeps to go back
    to ends the call on the page too, with no microphone left on;
  * a session refused while in the call, and someone taken out of the conversation, at once;
  * the call ending.
"""
import json
import time

import pytest
from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import expect

from conftest import ApiClient, BASE_URL
from test_api_calls import calls_on  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_group_calls import TRACKS, _open, _sign_in, _sign_in_here, browsers, trio  # noqa: F401
from test_ui_group_calls_setup import _connected_within, _join_button, _start, _team, _wait_until

pytestmark = pytest.mark.ui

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

# The page is hidden (its tab closed, or kept by the browser to go back to): what it still has open just after.
HIDDEN = """(persisted) => {
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted }));
    return { open: window.__pcs.filter((pc) => pc.signalingState !== 'closed').length,
             tracks: window.__tracks.filter((t) => t.readyState !== 'ended').length,
             in_call: window.GroupCalls.inCall() };
}"""

# The connections the page has open that its call does not hold (every open one while it is in no call).
STRAY = """() => {
    const c = window.GroupCalls._state.call;
    const held = new Set(c ? Array.from(c.people.values(), (peer) => peer.pc) : []);
    return window.__pcs.filter((pc) => pc.signalingState !== 'closed' && !held.has(pc)).length;
}"""

# Presses Try again on the tile of one person at a given moment of the clock (the pages share the computer's clock).
TRY_AGAIN_AT = """([id, at]) => {
    setTimeout(() => {
        document.querySelector(`.group-call-tile[data-user="${id}"] .group-call-again`).click();
        window.__pressed = true;
    }, Math.max(0, at - Date.now()));
}"""


def _counted_page(browser, user, errors):
    """A page as the other tests make one, that also counts its connections. Only the page's own errors are kept: a
    refused session and someone taken out of the conversation make the browser note refused requests."""
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    ctx.add_init_script(TRACKS)
    ctx.add_init_script(CONNECTIONS)
    page = ctx.new_page()
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    _sign_in(page, user)
    return page


def _settled(timeout=10000, **pages):
    for name, page in pages.items():
        try:
            page.wait_for_function(f"() => ({STRAY})() === 0", timeout=timeout)
        except PlaywrightTimeout:
            raise AssertionError(f"{name}: {page.evaluate(STRAY)} connection(s) left open") from None


def _gone_from(pages, user_id):
    for p in pages:
        p.wait_for_function("(id) => !window.GroupCalls._state.call.people.has(id)", arg=user_id, timeout=10000)


def test_no_connection_is_left_open_as_the_call_changes_and_ends(browsers, trio):  # noqa: F811
    ada, bob, cyd = trio
    title, conv_id = _team(trio)
    errors = []
    a, b, d = (_counted_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)

    # bob presses Join twice while the settings are read: the first press joins, the second goes no further.
    _start(a)
    held = []
    b.route("**/chat/calls/config", lambda route: held.append(route))
    _join_button(b).evaluate("(button) => { button.click(); button.click(); }")
    _wait_until(b, lambda: len(held) >= 2, "the settings were not read for each press")
    held.pop(0).continue_()
    b.wait_for_function("() => window.GroupCalls.inCall()", timeout=10000)
    _connected_within([a, b], 30)
    for route in held:
        route.continue_()                              # the second press's settings come now
    held.clear()
    b.unroute("**/chat/calls/config")
    b.wait_for_timeout(3000)
    assert b.evaluate(OPEN) == 1                       # the count sees the connection the call holds
    _settled(ada=a, bob=b, cyd=d)

    _join_button(d).click()
    _connected_within([a, b, d], 30)
    _settled(ada=a, bob=b, cyd=d)

    # bob leaves and joins again, twice; the second time his first offer is lost on the way, and offered again.
    lost = []

    def drop_first_offer(route):
        try:
            data = json.loads(route.request.post_data or "{}").get("data") or {}
        except ValueError:
            data = {}
        if data.get("type") == "offer" and not lost:
            lost.append(1)
            route.fulfill(status=200, content_type="application/json", body="{}")   # gone, as on a bad network
            return
        route.continue_()

    for lose_one in (False, True):
        b.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
        b.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
        _gone_from([a, d], bob["id"])
        _settled(ada=a, bob=b, cyd=d)
        if lose_one:
            b.route("**/chat/group-calls/*/signal", drop_first_offer)
        _join_button(b).click()
        _connected_within([a, b, d], 60)
        if lose_one:
            assert lost == [1]
            b.unroute("**/chat/group-calls/*/signal")
        _settled(ada=a, bob=b, cyd=d)

    # bob joins from a second tab: the first tab leaves the call.
    old_tab = b
    b = old_tab.context.new_page()
    b.on("pageerror", lambda e: errors.append(f"{bob['_username']} (tab 2): {e}"))
    b.goto("/")
    b.wait_for_selector("#login-screen.active, #dashboard-screen.active", timeout=15000)
    if b.locator("#login-screen.active").count():
        _sign_in_here(b, bob)
    expect(b.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    b.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    _open(b, title)
    _join_button(b).click()
    old_tab.wait_for_function("() => !window.GroupCalls.inCall()", timeout=15000)
    _connected_within([a, b, d], 30)
    _settled(ada=a, bob_first_tab=old_tab, bob=b, cyd=d)

    # ada and bob press Try again on each other's tile at the same moment: both start the pair over, the two offers
    # cross, and one stands.
    at = int(time.time() * 1000) + 1000
    a.evaluate(TRY_AGAIN_AT, [bob["id"], at])
    b.evaluate(TRY_AGAIN_AT, [ada["id"], at])
    for p in (a, b):
        p.wait_for_function("() => window.__pressed === true", timeout=10000)
    _connected_within([a, b, d], 60)
    _settled(ada=a, bob=b, cyd=d)

    # cyd's tab closes: its connections close there and then. The page stays (only the event came): once the vault
    # says she is out, it leaves the call, and she joins again.
    assert d.evaluate(HIDDEN, False)["open"] == 0
    d.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: false }))")
    _gone_from([a, b], cyd["id"])
    _settled(ada=a, bob=b, cyd=d)
    d.wait_for_function("() => !window.GroupCalls.inCall()", timeout=25000)
    _join_button(d).click()
    _connected_within([a, b, d], 30)
    _settled(ada=a, bob=b, cyd=d)

    # Again, the browser keeping her page to go back to: the call ends on the page there and then, with no microphone
    # left on, and shown again it has no call screen.
    assert d.evaluate(HIDDEN, True) == {"open": 0, "tracks": 0, "in_call": False}
    d.evaluate("() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }))")
    expect(d.locator(".group-call-stage")).to_have_count(0)
    _gone_from([a, b], cyd["id"])
    _settled(ada=a, bob=b, cyd=d)
    _join_button(d).click()
    _connected_within([a, b, d], 30)
    _settled(ada=a, bob=b, cyd=d)

    # cyd's session is refused (her page signs out, which ends the call there; the page is kept, not replaced), and
    # ada takes bob out of the conversation, at once.
    d.route("**/health", lambda route: None)           # held: the sign-in page does not replace this one
    d.evaluate("() => { window.__samePage = true; }")
    d.route("**/chat/group-calls/*/alive", lambda route: route.fulfill(
        status=401, content_type="application/json", body=json.dumps({"detail": "Your session has ended."})))
    owner = ApiClient(BASE_URL)
    owner.login(ada["_username"], ada["_password"])
    r = owner.delete(f"/chat/conversations/{conv_id}/members/{bob['id']}")
    assert r.status_code == 200, r.text
    for p in (d, b):
        p.wait_for_function("() => !window.GroupCalls.inCall()", timeout=25000)
    assert d.evaluate("() => window.__samePage === true")
    _gone_from([a], bob["id"])
    _settled(ada=a, bob=b, cyd=d)

    # The call ends: told so, ada's page leaves it.
    a.evaluate("""() => {
        const c = window.GroupCalls._state.call;
        window.dispatchEvent(new CustomEvent('dockvault:group-call',
            { detail: { call_event: 'ended', call_id: c.id, conversation_id: c.conversationId } }));
    }""")
    a.wait_for_function("() => !window.GroupCalls.inCall()", timeout=5000)
    _settled(ada=a, bob_first_tab=old_tab, bob=b, cyd=d)
    for p in (a, old_tab, b, d):
        assert p.evaluate(OPEN) == 0
        # Nothing any of the calls opened keeps recording.
        assert p.evaluate("() => window.__tracks.filter((t) => t.readyState !== 'ended').length") == 0
    assert errors == [], errors
