"""UI: during a call the vault keeps you signed in, up to the sign-in's limit (static/js/session-watch.js, with
static/js/calls.js and static/js/group_calls.js saying whether a call is going).

The session's end is brought to a minute and a half second away on the page (SessionWatch.armAt), so its warning
point comes at once; the renewal itself is the server's own.

  * in a two-person call answered and connected: no dialog and no word, the session renewed (the old token refused,
    the new one in its cookie), and the call carries on: the vault takes its end, sent for the new one; once the call is
    over the dialog opens again as before;
  * a call that only rings, on either side: the dialog opens;
  * in a group call the tab has its place in, with someone else connected to it: renewed the same way, and the tab's
    next word that it is still in the call is taken with the new token; once the others have left (and a short grace
    for a connection set up again has passed), a call of one keeps nobody signed in: the dialog opens;
  * in a call, the renewal refused for the sign-in's limit: no sign-out at the warning point and no dialog; a notice
    over the call says when the sign-in ends and why, and the call carries on; a few seconds before the session's own
    end the call is ended while the token still works (the vault takes the end, and the other side closes at once,
    though every request of the session is refused from the end on); at the end the tab is signed out with that
    reason on its sign-in screen. Another tab of the same session, out of the call, its dialog open at the same
    warning point, is told: its dialog closes and does not come back, and at the end its sign-in screen gives the
    same reason.
"""
import re
import time

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique
from _sign_out_helpers import tab_session
from _ui_hand_over import expect_reason, mark_old, still_old, tour_check_answered, wait_replaced
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides
from test_ui_calls import _connected, _conversation, _open_conversation, _page, media_browser, pair  # noqa: F401

pytestmark = pytest.mark.ui

EXTEND = "/auth/session/extend"
LIMIT = "You have been signed in for as long as this vault allows at a stretch; sign in again."

# Counts each time the session's dialog opens from now on, and each renewal the page asks for.
WATCH = """() => {
    window.__warned = 0;
    window.__extends = 0;
    const m = document.getElementById('session-expiry-modal');
    new MutationObserver(() => { if (m.classList.contains('active')) window.__warned += 1; })
        .observe(m, { attributes: true, attributeFilter: ['class'] });
    const f = window.fetch;
    window.fetch = (u, o) => { if (String(u).endsWith('/auth/session/extend')) window.__extends += 1; return f(u, o); };
}"""

# The session's end a minute and a half second away: its warning point comes at once.
WARN = "() => { Live.nobody(); SessionWatch.armAt(Date.now() + 60500); }"


def _stored(page: Page):
    return page.evaluate("() => localStorage.getItem('authToken') || sessionStorage.getItem('authToken')")


def _renewed(page: Page, old: str) -> str:
    page.wait_for_function(
        "t => (localStorage.getItem('authToken') || sessionStorage.getItem('authToken')) !== t", arg=old, timeout=10000)
    return _stored(page)


def _errors(errors: list) -> list:
    # A request of the old session already on its way when the renewal ended that session is refused (a 401 the
    # browser writes to the console); the page then carries on with the new token (refusedSession).
    return [e for e in errors if "status of 401" not in e]


def _call(media_browser, pair):
    """ada calls bob, who answers: both connected."""
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    card = b.locator(".call-incoming")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Accept", exact=True).click()
    _connected(a)
    _connected(b)
    a.wait_for_function("() => window.Calls.connected()", timeout=10000)
    return a, b, errors


def test_a_call_going_keeps_its_person_signed_in_with_no_dialog_and_carries_on(media_browser, pair):
    a, b, errors = _call(media_browser, pair)
    old = tab_session(a)                 # the session as the browser holds it now: its cookie too
    a.evaluate(WATCH)
    a.evaluate(WARN)
    assert _renewed(a, old.marker)
    # No dialog and no word, past the warning point.
    a.wait_for_timeout(1500)
    assert a.evaluate("() => [window.__warned, window.__extends]") == [0, 1]
    expect(a.locator("#session-expiry-modal.active")).to_have_count(0)
    expect(a.locator("#toast-container")).not_to_contain_text("You stay signed in")
    new = tab_session(a)
    assert old.answer() == 401 and new.answer() == 200
    # The call carries on, and its end, sent with the new token, reaches bob.
    a.wait_for_timeout(2000)
    assert a.evaluate("() => window.Calls.connected() && window.Calls._state.call.pc.connectionState") == "connected"
    assert b.evaluate("() => window.Calls._state.call.pc.connectionState") == "connected"
    with a.expect_response(lambda r: r.url.endswith("/end") and "/chat/calls/" in r.url, timeout=10000) as ended:
        a.locator(".call-stage").get_by_role("button", name="Leave").click()
    assert ended.value.status == 200 and ended.value.request.headers.get("x-dv-session") == new.sid
    expect(b.locator(".call-stage")).to_have_count(0, timeout=10000)
    a.wait_for_function("() => !window.Calls.inCall()")
    # Out of the call the warning opens as before.
    a.evaluate(WARN)
    expect(a.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
    assert a.evaluate("() => window.__extends") == 1
    assert _errors(errors) == [], errors


def test_a_call_that_only_rings_opens_the_warning_on_both_sides(media_browser, pair):
    ada, bob = pair
    _conversation(bob, ada)
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    _open_conversation(a, bob["_username"])
    a.locator("#chat-main-head .chat-call-btn[data-call=audio]").click()
    expect(a.locator("#call-status")).to_have_text("Calling…", timeout=10000)
    expect(b.locator(".call-incoming")).to_be_visible(timeout=10000)
    for p in (a, b):
        p.evaluate(WATCH)
        p.evaluate(WARN)
    for p in (a, b):
        expect(p.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
        assert p.evaluate("() => [window.Calls.connected(), window.__extends]") == [False, 0]
    assert errors == [], errors


def test_a_refusal_in_a_call_lets_the_call_carry_on_to_the_sessions_end(media_browser, pair):
    a, b, errors = _call(media_browser, pair)
    old = tab_session(a)
    # A second tab of ada's, on the same session, out of the call.
    a2 = a.context.new_page()
    with tour_check_answered(a2):
        a2.goto("/")
        expect(a2.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert _stored(a2) == old.marker
    # The vault refuses the renewal: the sign-in has gone on as long as it allows (a limit a test cannot reach).
    a.route(f"**{EXTEND}", lambda route: route.fulfill(
        status=403, content_type="application/json", body='{"detail": "' + LIMIT + '"}'))
    for p in (a, a2):
        mark_old(p)
        p.evaluate(WATCH)
    # One end for both tabs, as the same session has. The second tab's dialog opens at the warning point; then the
    # tab in the call reaches it.
    end = a.evaluate("() => { Live.nobody(); return Date.now() + 60500; }")
    a2.evaluate("t => { Live.nobody(); SessionWatch.armAt(t); }", end)
    expect(a2.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
    a.evaluate("t => { Live.nobody(); SessionWatch.armAt(t); }", end)
    # A notice over the call, not a dialog, says when the sign-in ends and why.
    notice = a.locator("#session-call-notice")
    expect(notice).to_be_visible(timeout=10000)
    expect(a.locator("#session-call-notice-text")).to_have_text(
        re.compile(r"^Your sign-in ends at \d{1,2}[:.]\d{2}[^:]*: " + re.escape(LIMIT) + "$"))
    expect(notice).to_have_attribute("role", "status")
    # Seen over the call's stage, not under it: the notice is what lies at its own centre.
    assert a.evaluate("""() => {
        const n = document.getElementById('session-call-notice');
        const r = n.getBoundingClientRect();
        const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return !!document.querySelector('.call-stage') && !!top && n.contains(top);
    }""") is True
    # The second tab is told: its dialog closes, with no renewal of its own (it would be refused the same way).
    expect(a2.locator("#session-expiry-modal.active")).to_have_count(0, timeout=10000)
    # No sign-out at the warning point: the call carries on, on both sides, with the token it had.
    a.wait_for_timeout(3000)
    assert a.evaluate("() => [window.__warned, window.__extends]") == [0, 1]
    assert a2.evaluate("() => [window.__warned, window.__extends]") == [1, 0]
    expect(a2.locator("#session-call-notice")).to_be_hidden()
    assert still_old(a2)
    expect(a.locator("#session-expiry-modal.active")).to_have_count(0)
    assert still_old(a) and _stored(a) == old.marker and old.answer() == 200
    assert a.evaluate("() => window.Calls.connected() && window.Calls._state.call.pc.connectionState") == "connected"
    assert b.evaluate("() => window.Calls._state.call.pc.connectionState") == "connected"
    # The session runs to its own end. From that moment the vault refuses every request of the session, the call's
    # end too (said here, as the token itself lasts longer than a test). Eight seconds before it the call still goes on.
    a.wait_for_function("() => SessionWatch.remaining() <= 8", timeout=70000, polling=250)
    dead_at = time.monotonic() + a.evaluate("() => (SessionWatch.remaining() || 0)")
    assert still_old(a) and a.evaluate("() => window.Calls.connected()")
    expect(notice).to_be_visible()

    def refused_from_the_end(route):
        if time.monotonic() >= dead_at - 0.5:
            route.fulfill(status=401, content_type="application/json",
                          body='{"detail": "Invalid authentication credentials"}')
        else:
            route.continue_()

    for p in (a, a2):
        p.route("**/users/me", refused_from_the_end)
    a.route("**/chat/calls/*/end", refused_from_the_end)
    # The call is ended a few seconds before the end, while the token still works: the vault takes it, and bob's side
    # closes at once rather than waiting for the call to go silent.
    with a.expect_response(lambda r: "/chat/calls/" in r.url and r.url.endswith("/end"), timeout=20000) as ended:
        pass
    assert ended.value.status == 200, ended.value.status
    assert time.monotonic() < dead_at
    expect(b.locator(".call-stage")).to_have_count(0, timeout=5000)
    # The notice stays over the page until the sign-out, which gives the same reason: the call gone, it is the one
    # word of why in those seconds.
    expect(a.locator(".call-stage")).to_have_count(0, timeout=5000)
    expect(notice).to_be_visible()
    assert still_old(a)
    # At the end, both tabs signed out with the vault's reason, not as a session nobody chose to keep, nor as one
    # signed out in another tab; the second tab never offered to stay again.
    for p in (a, a2):
        wait_replaced(p, timeout=20000)
        expect_reason(p, LIMIT)


@pytest.fixture
def trio(admin):
    made = [admin.create_user(username=unique(n)) for n in ("ada", "bob", "cyd")]
    yield made
    for u in made:
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


def test_a_group_call_keeps_its_tab_signed_in_while_someone_else_is_connected(media_browser, trio):
    ada, bob, cyd = trio
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    title = unique("Team")
    r = c.post("/chat/conversations", json={"people": [bob["id"], cyd["id"]], "title": title})
    assert r.status_code in (200, 201), r.text
    errors = []
    a = _page(media_browser, ada, errors)
    b = _page(media_browser, bob, errors)
    for p in (a, b):
        _open_conversation(p, title)
    a.locator(".group-call-start-btn", has_text="Start a group call").click()
    expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
    # Alone in it, the call keeps nobody signed in.
    a.wait_for_function("() => window.GroupCalls._state.call && window.GroupCalls._state.call.id", timeout=15000)
    assert a.evaluate("() => window.GroupCalls.connected()") is False
    card = b.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()
    a.wait_for_function("() => window.GroupCalls.connected()", timeout=30000)
    call_id = a.evaluate("() => window.GroupCalls._state.call.id")
    old = tab_session(a)
    a.evaluate(WATCH)
    a.evaluate(WARN)
    assert _renewed(a, old.marker)
    a.wait_for_timeout(1500)
    assert a.evaluate("() => [window.__warned, window.__extends]") == [0, 1]
    expect(a.locator("#session-expiry-modal.active")).to_have_count(0)
    new = tab_session(a)
    assert old.answer() == 401 and new.answer() == 200
    # The tab's next word that it is still in the call is taken with the new token, and the call goes on.
    with a.expect_response(lambda r: r.url.endswith(f"/chat/group-calls/{call_id}/alive")
                           and r.request.headers.get("x-dv-session") == new.sid, timeout=20000) as word:
        pass
    assert word.value.status == 200, word.value.status
    assert a.evaluate("() => window.GroupCalls.connected() && window.GroupCalls._state.call.id") == call_id
    # bob leaves. For a short while the call still counts (a connection may be setting itself up again); then ada,
    # alone in it, gets the dialog like anyone out of a call.
    b.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
    a.wait_for_function("() => window.GroupCalls._state.call.people.size === 0", timeout=15000)
    assert a.evaluate("() => window.GroupCalls.connected()") is True
    a.wait_for_function("() => !window.GroupCalls.connected()", timeout=30000, polling=500)
    assert a.evaluate("() => window.GroupCalls._state.call.id") == call_id
    a.evaluate(WARN)
    expect(a.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
    assert a.evaluate("() => window.__extends") == 1
    assert _errors(errors) == [], errors
