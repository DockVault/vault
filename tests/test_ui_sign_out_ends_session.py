"""Every way the web app signs out ends the session on the server, in a real browser (static/js/app.js:
logout, _endServerSession).

Every sign-out goes through logout(), which signs the page out at once and asks the server to end the session it
held (POST /auth/sign-out, which answers without Clear-Site-Data). Once that call is over, a page that showed the
app is replaced by a new one (app.js _replacePageAfterSignOut), whose sign-in screen says once why the session
ended (nothing for the Sign out button), even when another tab has signed in since and its session is stored for the
browser (that session is left in storage, for that tab, and the next load opens it); until then the page stays,
holding the sign-in screen alone. Held here, path by path, each time by reading the token back from the server
afterwards:

- the sign-out button, through the profile menu: the call carries the tab's token, and the token is refused from
  then on, while the look stored in this browser stays (the answer itself, without Clear-Site-Data, is held by
  tests/test_api_sign_out.py: the browser does not hand a kept-alive request's answer to a test);
- a refusal of the session the tab holds (a 401): the page signs out, and the session, still live on the server,
  is ended;
- a session that has run out: its expired token's refusal signs the page out, and the session's row is ended too;
- a sign-out after a two-factor sign-in;
- a sign-out in another tab: a tab holding the same token signs out at once (told by the other tab, not by a
  refusal), sends nothing of its own, asks for the sign-in screen's policy only when it is next shown (once), and
  leaves a session stored since by another tab (and the uploads saved since) without opening it, while another
  account, signed in from a browser of its own (a browser holds one session), stays signed in; the tab the
  person signs out in asks for that policy at once; a tab never told,
  whose request with the ended token is refused (without Clear-Site-Data), signs out and leaves the session stored
  since, its uploads and the look kept for the browser, and the tab signed in to it signed in;
- the sign-in check of a tab being loaded: a refusal of the session (a 401, an account's 403) ends the session and
  signs out the other tabs; a check that could not be answered (a server error, a proxy's 502 or 503 while the
  vault restarts, a proxy's own 403 page, a rate limit, no answer at all) signs out that tab alone, as it always
  did, and the session and the other tabs using it go on;
- no answer from the server (offline): the page is signed out all the same, and sends the sign-out again as soon
  as the browser is back online; a sign-out refused by its rate limit is sent again after the wait the server asks
  for (Retry-After);
- a preference saved at the sign-out is sent before the session is ended, so it is not refused; a save that does
  not come back holds the sign-out for at most three seconds, and a change that waits behind it is kept.

The idle lock of zero-knowledge keys does not sign out (it forgets the keys only), so it has no call to make.
Waits are on state, never on time, but for the bound on the held save and the moments in which something must
not happen.
"""
import json
import re
import time

import pytest
from playwright.sync_api import Page, expect

from _account_change_helpers import signed_in
from _sf_helpers import enroll_totp
from _sign_out_helpers import TabSession, expired_copy, session_cookie, session_row, tab_session
from _ui_hand_over import (expect_reason, expect_reason_once, in_the_background, mark_old, replaced,
                           sign_in_on_the_tab, sign_out, still_old, tour_check_answered, wait_new_page,
                           wait_replaced)
from conftest import BASE_URL, page_sign_in

pytestmark = pytest.mark.ui

SIGN_OUT = "/auth/sign-out"


def _is_sign_out(request):
    return request.method == "POST" and request.url.endswith(SIGN_OUT)


def _refused(session):
    """What the server answers the session (a TabSession) now: 200 signed in, 401 ended."""
    return session.answer()


def _signed_in_since(page: Page, account):
    """The person signs in again in another tab of this browser: its session is in the browser's cookie, and its
    marker is stored for the browser. Returns it (a TabSession)."""
    body = page_sign_in(page, account)
    name, value = session_cookie(page.context)
    return TabSession(body["session"], name, value), body["user"]


@pytest.fixture
def ana(admin):
    user = admin.create_user()
    yield user
    admin.delete_user(user["id"])


def _ended(session, seconds=15):
    """Wait until the server shows the session (a TabSession) ended (its row inactive and revoked)."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if session_row(session.token) == "f|t":
            return
        time.sleep(0.2)
    raise AssertionError(f"the session was not ended on the server: {session_row(session.token)}")


SESSION_ENDED = "Your session has ended. Sign in again."
TOLD = "Signed out in another tab."


def _signed_out_by(page: Page, action, token, session_of=None, reason=None):
    """Run `action` (which signs the page out); the page sends the sign-out for the session `token` (a TabSession)
    names, the server ends the session (of `session_of`, `token` by default), and the page is replaced by a new one,
    signed out, whose sign-in
    screen says `reason` (or nothing) once. What the call did is read back from the server, not from its answer: the
    request is kept alive, and the browser does not hand the answer of a kept-alive request to the test
    (tests/test_api_sign_out.py holds the answer itself)."""
    mark_old(page)
    with page.expect_request(_is_sign_out, timeout=15000) as sent:
        action()
    assert sent.value.headers.get("x-dv-session") == token.sid
    wait_replaced(page)
    assert page.evaluate("() => authToken") is None
    expect_reason(page, reason)
    _ended(session_of or token)


def test_the_sign_out_button_ends_the_session_and_keeps_the_stored_look(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    page.evaluate("() => { localStorage.setItem('theme', 'dark'); localStorage.setItem('accent', 'teal'); }")
    token = tab_session(page)
    assert _refused(token) == 200

    def button():
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")

    _signed_out_by(page, button, token)
    assert _refused(token) == 401
    assert session_row(token.token) == "f|t"
    assert page.evaluate("() => [localStorage.getItem('theme'), localStorage.getItem('accent')]") == ["dark", "teal"]
    assert page.evaluate("() => localStorage.getItem('authToken') || sessionStorage.getItem('authToken')") is None


def test_a_refusal_of_the_session_signs_out_and_ends_it_on_the_server(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    # A refusal of the tab's own session (a proxy's, say), while the session is still live on the server.
    page.route("**/sign-out-probe", lambda route: route.fulfill(
        status=401, content_type="application/json", body='{"detail": "Could not validate credentials"}'))
    _signed_out_by(page, lambda: page.evaluate("() => { apiRequest('/sign-out-probe').catch(() => {}); }"), token,
                   reason=SESSION_ENDED)
    assert _refused(token) == 401 and session_row(token.token) == "f|t"
    expect_reason_once(page, SESSION_ENDED)


def test_every_tab_says_why_the_session_ended_and_not_only_the_one_that_heard_of_it(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    second = page.context.new_page()
    second.goto("/")
    expect(second.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    for tab in (page, second):
        mark_old(tab)
    page.route("**/sign-out-probe", lambda route: route.fulfill(
        status=403, content_type="application/json", body='{"detail": "User account is locked"}'))
    page.evaluate("() => { apiRequest('/sign-out-probe').catch(() => {}); }")
    for tab in (page, second):
        wait_replaced(tab)
        expect_reason_once(tab, "User account is locked")


def test_a_session_that_has_run_out_is_ended_at_its_sign_out(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    expired = expired_copy(token.token)
    assert token.answer(expired) == 401 and session_row(token.token) == "t|f"
    # The tab's session runs out: the cookie the browser holds is the same session's token, expired.
    page.context.add_cookies([{"name": token.cookie_name, "value": expired, "url": BASE_URL, "httpOnly": True,
                               "sameSite": "Strict"}])
    _signed_out_by(page, lambda: page.evaluate("() => { apiRequest('/users/me').catch(() => {}); }"), token,
                   reason=SESSION_ENDED)
    assert session_row(token.token) == "f|t"
    assert _refused(token) == 401, "the session's unexpired token still works"


def test_a_sign_out_after_a_two_factor_sign_in_ends_that_session(page: Page, admin):
    eve = admin.create_user()
    try:
        _secret, codes = enroll_totp(eve, signed_in(eve))
        page.goto("/")
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
        page.fill("#username", eve["_username"])
        page.fill("#password", eve["_password"])
        page.click("#login-form button[type=submit]")
        card = page.locator("#login-second-factor")
        expect(card).to_be_visible(timeout=15000)
        card.get_by_role("button", name="Use a recovery code instead").click()
        page.fill("#sf-code-input", codes.pop(0))
        card.locator("button").last.click()
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        token = tab_session(page)
        assert _refused(token) == 200
        _signed_out_by(page, lambda: sign_out(page), token)
        assert _refused(token) == 401 and session_row(token.token) == "f|t"
    finally:
        admin.delete_user(eve["id"])


def test_a_sign_out_in_another_tab_signs_out_the_tabs_of_that_session_only(page: Page, admin, ana, browser):
    ben = admin.create_user()
    bens_browser = None
    try:
        sign_in_on_the_tab(page, ana)
        token = tab_session(page)
        context = page.context
        same = context.new_page()                    # opened after: it takes the stored session, ana's
        same.goto("/")
        expect(same.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        assert same.evaluate("() => authToken") == token.marker
        # ben signs in from a browser of his own. A browser holds one session, in its cookie: had he signed in on
        # a third tab of ana's browser, that sign-in would have ended her session there and then, and her tabs
        # would be signed out by it at their next request, not by the sign-out under test.
        bens_browser = browser.new_context(base_url=BASE_URL)
        other = bens_browser.new_page()
        sign_in_on_the_tab(other, ben)
        bens = tab_session(other)
        ben_token = bens.marker
        assert ben_token != token.marker
        assert _refused(token) == 200, "ben's sign-in in another browser ended ana's session"
        sent = []
        for each in (context, bens_browser):
            each.on("request", lambda r: _is_sign_out(r) and sent.append(r))
        mark_old(page)
        mark_old(same)
        mark_old(other)

        with page.expect_request(_is_sign_out, timeout=15000) as ended:
            page.evaluate("() => logout()")
        assert ended.value.headers.get("x-dv-session") == token.sid
        _ended(token)
        # The tab holding the same token signs out at once, told so by the first tab rather than by a refusal of
        # its next request. Both of ana's tabs are replaced, and their new pages show the sign-in screen once (the
        # told one saying why), with no session left stored for this browser.
        for tab, reason in ((page, None), (same, TOLD)):
            wait_replaced(tab)
            assert tab.evaluate("() => authToken") is None
            expect_reason(tab, reason)
            assert tab.evaluate("() => sessionStorage.getItem('dv_signed_out_told')") is None
            tab.wait_for_timeout(1000)                   # the moment in which a stored session would be opened
            expect(tab.locator("#dashboard-screen")).to_be_hidden()
            assert tab.evaluate("() => authToken") is None
            assert tab.evaluate("() => localStorage.getItem('authToken')") is None
        # The told tab sent no sign-out of its own: the first tab's ended the session. ben's browser sent none.
        same.wait_for_timeout(1000)
        assert len(sent) == 1, f"{len(sent)} sign-outs sent for one session"
        # ben stays signed in, on the same page (not replaced), and so does his session.
        expect(other.locator("#dashboard-screen")).to_be_visible()
        assert still_old(other), "the tab of another account was replaced"
        assert other.evaluate("() => authToken") == ben_token
        assert _refused(bens) == 200 and _refused(token) == 401
        # Shown once: a load of either of ana's tabs shows the sign-in screen again, saying nothing.
        for tab in (page, same):
            tab.reload()
            expect(tab.locator("#login-screen")).to_be_visible(timeout=15000)
            expect(tab.locator("#dashboard-screen")).to_be_hidden()
            expect(tab.locator("#login-error")).to_be_hidden()
            assert tab.evaluate("() => authToken") is None
    finally:
        if bens_browser is not None:
            bens_browser.close()
        admin.delete_user(ben["id"])


SAVED_SINCE = "() => zkUploadStore.get('saved-since').then((r) => !!r)"
# An upload saved for later, as the page keeps one it encrypts while sending: its state, and no Blob. WebKit stores no
# Blob in a private window, which is what every page of these tests is there; the page then says it cannot be resumed.
SAVE_AN_UPLOAD = ("() => zkUploadStore.put({ sessionId: 'saved-since', vaultId: 'v', createdAt: Date.now(), "
                  "schema: zkUploadStore.schemaVersion(), pipelined: true, resume: { frameMacs: [] } })")


def test_a_tab_told_late_opens_the_session_its_person_stored_since_in_another_tab(page: Page, ana):
    """A tab the browser froze in the background is told of a sign-out when it wakes, and the person may have
    signed in again in another tab since: the session then stored for this browser is that new one. The told tab
    signs out (it held the ended session) and leaves the stored one where it is, and the zero-knowledge uploads saved
    in this browser (which every tab shares), now that session's, so they can be resumed. The page that replaces the
    told tab opens that session by itself, as it is the same person's (another account's it leaves alone:
    tests/test_ui_tabs_sign_in_together.py). A full sign-out of the session stored still empties that store (the
    control)."""
    # Frozen, it hears nothing from the server either: its live socket opens and says nothing (a server that closes it
    # for the ended session would tell the tab before the message does).
    page.route_web_socket(re.compile(r"/ws/monitor$"), lambda ws: None)
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    # A read of the page's loading that met the session ended below would sign the tab out before the message does.
    page.wait_for_load_state("networkidle")
    # Nor does it send anything of its own while it is frozen (the unread count, the chats asked again): refused for
    # the ended session, it would sign the tab out as one never told (the test below). It sends again once it is told.
    page.evaluate("() => { const send = window.fetch; window.awake = false; window.fetch = (...request) => "
                  "window.awake ? send(...request) : new Promise(() => {}); }")
    sent = []
    page.context.on("request", lambda r: _is_sign_out(r) and sent.append(r))
    # Signed in again since, in another tab, which stored its session for this browser and saved an upload.
    since, me = _signed_in_since(page, ana)
    newer = since.marker
    assert newer != token.marker and _refused(since) == 200
    page.evaluate("([t, u]) => { localStorage.setItem('authToken', t); localStorage.setItem('currentUser', u); }",
                  [newer, json.dumps(me)])
    saved = page.evaluate(SAVE_AN_UPLOAD)
    assert saved == {"ok": True}, saved
    assert page.evaluate(SAVED_SINCE) is True
    # The message of the tab that ended this tab's session, delivered late: sent a moment after this call has its
    # answer, for the page it reaches is replaced at once, and the call with it.
    mark_old(page)
    page.evaluate("(tail) => { setTimeout(() => { window.awake = true; new BroadcastChannel('dockvault-sign-out')"
                  ".postMessage({ type: 'signed-out', token: tail }); }, 200); }", token.marker[-24:])
    # Replaced: the new page opens the session stored since.
    wait_new_page(page)
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert page.evaluate("() => authToken") == newer
    assert page.evaluate("() => localStorage.getItem('authToken')") == newer
    assert sent == [], "a tab told of the sign-out sent one of its own"
    assert _refused(since) == 200 and session_row(since.token) == "t|f", "the session stored since was ended"
    assert page.evaluate(SAVED_SINCE) is True, "the uploads saved by the session stored since were wiped"
    # The control: a full sign-out of the session stored (here this tab holds it) empties the store, as it always did.
    with replaced(page):
        page.evaluate("() => logout()")
    _until(page, lambda: page.evaluate(SAVED_SINCE) is False, "a full sign-out left the saved uploads")
    _ended(since)


def test_a_tab_never_told_leaves_the_session_signed_in_since_its_uploads_and_the_look(page: Page, ana):
    """A tab of a session that another tab signed out, and that was not told (its message lost), sends a request
    with the ended token once the person has signed in again in the first tab. The server refuses it without
    Clear-Site-Data (which a browser applies to the whole origin, in every tab), and the tab signs out without
    touching what is stored for the browser: the session signed in since, the uploads it saved, the look. The page
    that replaces it opens the session signed in since, the same person's, which stays signed in in the first tab."""
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    late = page.context.new_page()
    # Its live socket opens and says nothing: the server never takes its token, so the socket is never open for the
    # page, and the chat and the calls, which ask again a moment after it is (static/js/app.js appSocketSignedIn),
    # send nothing of their own: a request of theirs after the sign-out would tell the tab before the test asks.
    late.route_web_socket(re.compile(r"/ws/monitor$"), lambda ws: None)
    with tour_check_answered(late):
        late.goto("/")
        expect(late.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert late.evaluate("() => authToken") == token.marker
    # Never told: its channel is closed, and it sends nothing until the test asks: the reads of its loading are
    # answered, the welcome tour's check a moment after it among them, and whatever the page asks for on its own from
    # here on (the unread count each minute, the chats and calls asked again a moment after the live socket opens) is
    # held. One still on its way, or sent, after the sign-out would meet the ended session at once.
    late.evaluate("""() => {
        const send = window.fetch;
        window.testAsks = false;
        window.fetch = (...request) => window.testAsks ? send(...request) : new Promise(() => {});
        _signOutChannel.close();
        _signOutChannel = null;
    }""")
    late.wait_for_load_state("networkidle")
    mark_old(late)
    sign_out(page)
    _ended(token)
    expect(late.locator("#dashboard-screen")).to_be_visible()
    assert still_old(late), "the tab never told was replaced"
    # The person signs in again in the first tab, which stores its session and saves an upload, and picks a look.
    sign_in_on_the_tab(page, ana)
    since = tab_session(page)
    newer = since.marker
    assert newer != token.marker
    page.evaluate("() => { localStorage.setItem('theme', 'dark'); localStorage.setItem('accent', 'teal'); }")
    saved = page.evaluate(SAVE_AN_UPLOAD)
    assert saved == {"ok": True}, saved
    mark_old(page)

    with late.expect_response(lambda r: r.request.method == "GET" and r.url.endswith("/users/me"),
                              timeout=15000) as answered:
        late.evaluate("() => { window.testAsks = true; apiRequest('/users/me').catch(() => {}); }")
    assert answered.value.status == 401
    assert "clear-site-data" not in answered.value.all_headers(), answered.value.all_headers()
    # The tab signs out of the ended session and is replaced by a page that opens the session stored since: the
    # refusal took nothing of what is stored for the browser.
    wait_new_page(late)
    expect(late.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert late.evaluate("() => authToken") == newer
    assert page.evaluate("() => [localStorage.getItem('authToken'), localStorage.getItem('theme'), "
                         "localStorage.getItem('accent')]") == [newer, "dark", "teal"]
    assert page.evaluate(SAVED_SINCE) is True, "the uploads saved by the session signed in since were wiped"
    # The first tab stays signed in to the session signed in since, on the same page (not replaced).
    expect(page.locator("#dashboard-screen")).to_be_visible()
    assert still_old(page), "the tab signed in since was replaced"
    assert page.evaluate("() => authToken") == newer and _refused(since) == 200
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert page.evaluate("() => authToken") == newer and _refused(since) == 200


def _is_policy(request):
    return request.method == "GET" and request.url.endswith("/auth/policy")


def test_the_tab_that_signs_out_asks_for_the_sign_in_policy_at_once(page: Page, ana):
    """The tab the person signs out in is replaced by a new page whose sign-in screen is labelled by the policy of
    that moment: the new page asks for the policy as it loads, and not because it was shown or focused (only a page
    replacing a tab told of the sign-out waits for that), and the page it replaces asks for none (one request per
    sign-out, as before)."""
    # In every page of the tab, from its first script on (the new page included): each request for the policy is noted
    # in the tab's sessionStorage (which outlives the page) with the page that sent it, whether that page was still
    # being read, and the event it was sent in, if any. Events are not counted: Firefox tells every page that loads in
    # the tab in front that it has the focus, before the page's own scripts run.
    page.add_init_script("""
        (() => {
            const send = window.fetch;
            window.fetch = function (url) {
                if (String(url).includes('/auth/policy')) {
                    const asked = JSON.parse(sessionStorage.getItem('probe_policy') || '[]');
                    asked.push({ page: performance.timeOrigin, state: document.readyState,
                                 event: window.event ? window.event.type : null });
                    sessionStorage.setItem('probe_policy', JSON.stringify(asked));
                }
                return send.apply(this, arguments);
            };
        })();
    """)
    sign_in_on_the_tab(page, ana)
    old = page.evaluate("() => { sessionStorage.removeItem('probe_policy'); return performance.timeOrigin; }")
    with replaced(page):
        with page.expect_request(_is_policy, timeout=15000) as asked:
            page.evaluate("() => logout()")
    assert asked.value.headers.get("authorization") is None
    new = page.evaluate("() => performance.timeOrigin")
    assert new != old
    page.wait_for_timeout(1000)                   # a moment in which a second request would come
    noted = page.evaluate("() => JSON.parse(sessionStorage.getItem('probe_policy') || '[]')")
    assert noted == [{"page": new, "state": "loading", "event": None}], (
        f"not asked once, by the new page as it loads: {noted} (old {old})")


def test_a_tab_told_of_a_sign_out_asks_for_the_sign_in_policy_when_it_is_next_shown_once(page: Page, ana):
    """Told of a sign-out, a tab behind another does not ask for the sign-in screen's policy at once (every tab of
    the session is told at the same moment, and those requests count against the address the person signs in from
    again); it asks when it is next shown or focused, once, so the screen it shows then is labelled by the policy of
    that moment. (The tab in front and focused asks at once: test_ui_sign_out_replaces_the_page.py.)"""
    sign_in_on_the_tab(page, ana)
    same = page.context.new_page()
    same.goto("/")
    expect(same.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    in_the_background(same)
    asked = []
    same.on("request", lambda r: _is_policy(r) and asked.append(r))
    mark_old(same)
    sign_out(page)
    # The told tab is replaced; neither it nor the page in its place asks at once.
    wait_replaced(same, timeout=5000)
    expect_reason(same, TOLD)
    assert same.evaluate("() => sessionStorage.getItem('dv_signed_out_told')") is None
    same.wait_for_timeout(1000)
    assert asked == [], "the told tab asked for the policy at once"
    # Hidden first: not yet.
    same.evaluate("() => { Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true });"
                  " document.dispatchEvent(new Event('visibilitychange')); }")
    same.wait_for_timeout(500)
    assert asked == [], "asked while the tab was hidden"
    # Shown again: once.
    with same.expect_request(_is_policy, timeout=5000):
        same.evaluate("() => { Object.defineProperty(document, 'visibilityState', { value: 'visible', configurable: true });"
                      " document.dispatchEvent(new Event('visibilitychange')); }")
    same.evaluate("() => { window.dispatchEvent(new Event('focus')); }")
    same.wait_for_timeout(1000)
    assert len(asked) == 1, f"asked {len(asked)} times"


def _load_check_answered(tab: Page, answer):
    """Answer the sign-in check of `tab`'s next load (GET /users/me) with `answer`: a status and a detail, a page
    ("page", a status and its HTML: a proxy's own answer, not JSON), or "no answer" (the request fails, so the fetch
    throws)."""
    if answer == "no answer":
        tab.route("**/users/me", lambda route: route.abort("connectionrefused"))
        return
    if answer[0] == "page":
        _page, status, html = answer
        tab.route("**/users/me", lambda route: route.fulfill(status=status, content_type="text/html", body=html))
        return
    status, detail = answer
    tab.route("**/users/me", lambda route: route.fulfill(status=status, content_type="application/json",
                                                         body=json.dumps({"detail": detail})))


# A proxy's own refusal: an HTML page, not the vault's JSON. Its words are no account's state, even where they read
# like one: only the vault's own detail says that.
PROXY_403_PAGE = ("<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1>"
                  "<p>Access from your address is locked by this proxy. The account is inactive here.</p></body></html>")


@pytest.mark.parametrize("answer", [
    (503, "Service Unavailable"),
    (502, "Bad Gateway"),
    (500, "Internal Server Error"),
    (429, "Rate limit exceeded. Please try again later."),
    (403, "Forbidden"),
    ("page", 403, PROXY_403_PAGE),
    "no answer",
], ids=["503", "502", "500", "429", "403-not-the-account", "403-a-proxys-page", "no-answer"])
def test_a_sign_in_check_at_load_that_could_not_be_answered_signs_out_that_tab_alone(page: Page, ana, answer):
    """One reload while the vault restarts behind a proxy, or a network blip: that tab goes to the sign-in screen as
    it always did, but nothing refused the session, so it is not ended and the other tab using it stays signed
    in."""
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    sent = []
    page.context.on("request", lambda r: _is_sign_out(r) and sent.append(r))
    assert page.evaluate(SAVE_AN_UPLOAD) == {"ok": True}
    mark_old(page)
    second = page.context.new_page()
    _load_check_answered(second, answer)
    second.goto("/")
    expect(second.locator("#login-screen")).to_be_visible(timeout=15000)
    expect(second.locator("#login-still-text")).to_contain_text("This browser is still signed in.")
    assert second.evaluate("() => authToken") is None
    page.wait_for_timeout(1500)                   # a moment in which a call or another tab's message would come
    assert sent == [], "the session was ended on the server"
    assert page.evaluate("() => authToken") == token.marker
    expect(page.locator("#dashboard-screen")).to_be_visible()
    assert still_old(page), "the other tab of the session was replaced"
    assert _refused(token) == 200 and session_row(token.token) == "t|f"
    # What the browser keeps for the session stays with it.
    assert second.evaluate("() => localStorage.getItem('authToken')") == token.marker
    assert page.evaluate(SAVED_SINCE) is True, "the saved uploads of a session that goes on were wiped"


def test_a_tab_told_of_a_sign_out_leaves_nothing_of_the_session_in_the_browser(page: Page, ana):
    """Whatever became of the tab that signed out: closed, or stopped, before it had cleared what the browser keeps."""
    sign_in_on_the_tab(page, ana)
    assert page.evaluate(SAVE_AN_UPLOAD) == {"ok": True}
    with replaced(page):
        page.evaluate("() => logout(SIGN_OUT_TOLD)")
    assert page.evaluate("() => localStorage.getItem('authToken')") is None
    _until(page, lambda: page.evaluate(SAVED_SINCE) is False, "the saved uploads were left behind")


@pytest.mark.parametrize("refusal", [
    (401, "Could not validate credentials"),
    (403, "User account is locked"),
    (403, "User account is inactive"),
], ids=["401", "403-locked", "403-inactive"])
def test_a_refusal_of_the_sign_in_check_at_load_ends_the_session_for_every_tab(page: Page, ana, refusal):
    """The control: a refusal of the session at a tab's load (here from a proxy, while the session is still live on
    the server) ends the session there, with the tab's token, and the other tab of the session is told."""
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    mark_old(page)
    second = page.context.new_page()
    _load_check_answered(second, refusal)
    with second.expect_request(_is_sign_out, timeout=15000) as sent:
        second.goto("/")
    assert sent.value.headers.get("x-dv-session") == token.sid
    expect(second.locator("#login-screen")).to_be_visible(timeout=15000)
    # The other tab of the session is told, and replaced by a page that says why, once.
    wait_replaced(page, timeout=5000)
    assert page.evaluate("() => authToken") is None
    _ended(token)
    assert _refused(token) == 401
    expect_reason_once(page, TOLD)


def test_the_page_signs_out_even_when_the_server_cannot_be_reached(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    page.route(f"**{SIGN_OUT}", lambda route: route.abort("internetdisconnected"))
    mark_old(page)
    with page.expect_request(_is_sign_out, timeout=15000):
        page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    assert page.evaluate("() => authToken") is None
    assert page.evaluate("() => localStorage.getItem('authToken') || sessionStorage.getItem('authToken')") is None
    # The call never reached the server (the page keeps it to send again, and this route refuses each one), so the
    # session there runs on, and the page, signed out and emptied, is kept to send it again: not replaced.
    assert _refused(token) == 200
    page.wait_for_timeout(1000)
    assert still_old(page), "the page was replaced before its sign-out was over"


def test_a_sign_out_sent_while_offline_is_sent_again_once_the_browser_is_back_online(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    failed = []
    page.on("requestfailed", lambda r: _is_sign_out(r) and failed.append(r))
    page.context.set_offline(True)
    mark_old(page)
    page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    _until(page, lambda: len(failed) == 1, "the sign-out was not tried while offline")
    assert page.evaluate("() => authToken") is None
    assert _refused(token) == 200 and session_row(token.token) == "t|f", "the session ended with the browser offline"
    assert still_old(page), "the page was replaced while offline"
    started = time.monotonic()
    with page.expect_request(_is_sign_out, timeout=10000) as sent:
        page.context.set_offline(False)
    assert time.monotonic() - started < 5, "sent again by its own timer, not when the browser came back online"
    assert sent.value.headers.get("x-dv-session") == token.sid
    _ended(token)
    assert _refused(token) == 401
    wait_replaced(page)                           # the sign-out over, the page is replaced


def test_a_sign_out_refused_by_its_limit_is_sent_again_after_the_wait_the_server_asks_for(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    sent = []

    def first_refused(route):
        sent.append(time.monotonic())
        if len(sent) == 1:
            route.fulfill(status=429, content_type="application/json", headers={"Retry-After": "2"},
                          body='{"detail": "Rate limit exceeded. Please try again later."}')
        else:
            route.continue_()

    page.route(f"**{SIGN_OUT}", first_refused)
    mark_old(page)
    page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    _until(page, lambda: len(sent) == 1, "the sign-out was not sent")
    assert session_row(token.token) == "t|f"
    assert still_old(page), "the page was replaced while its sign-out was still to be sent again"
    # Waited on through the page, so that the route gets the second sign-out when it comes.
    _until(page, lambda: session_row(token.token) == "f|t", "the session was not ended on the server")
    assert len(sent) == 2, f"{len(sent)} sign-outs sent"
    waited = sent[1] - sent[0]
    assert 1.8 <= waited < 10, f"sent again {waited:.1f}s after the refusal, which asked for 2"
    assert _refused(token) == 401
    wait_replaced(page)                           # the sign-out over, the page is replaced


def _hold_preference_saves(page: Page):
    """Hold each save of a preference (PUT /users/me/preferences) until the test lets it go."""
    held = []
    page.route("**/users/me/preferences",
               lambda route: held.append(route) if route.request.method == "PUT" else route.continue_())
    return held


def _until(page: Page, condition, what):
    for _ in range(200):
        if condition():
            return
        page.wait_for_timeout(25)
    raise AssertionError(what)


def test_a_preference_saved_at_the_sign_out_is_sent_before_the_session_ends(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    held = _hold_preference_saves(page)
    sent = []
    page.on("request", lambda r: _is_sign_out(r) and sent.append(r))
    page.evaluate("() => { saveUserPreference({ activity_page_size: '25' }); logout(); }")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    _until(page, lambda: len(held) == 1, "the save was not sent")
    page.wait_for_timeout(500)                    # a moment in which an early sign-out would have been sent
    assert sent == [], "the session was ended while a save of its own was on its way"
    with page.expect_request(_is_sign_out, timeout=15000):
        with page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/users/me/preferences"),
                                  timeout=15000) as saved:
            held.pop().continue_()
    assert saved.value.status == 200, "the save was refused: the session had ended before it"
    _ended(token)
    assert _refused(token) == 401
    kept = signed_in(ana).get("/users/me/preferences")
    assert kept.status_code == 200 and kept.json().get("activity_page_size") == "25", kept.text


def test_a_change_waiting_behind_a_save_that_does_not_come_back_is_kept_at_the_sign_out(page: Page, ana):
    """The first save hangs and never reaches the server; the change made behind it goes with it before the session
    ends, so the account keeps both."""
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    held, passed = [], []

    def first_hangs(route):
        if route.request.method != "PUT":
            route.continue_()
        elif not held:
            held.append(route)
        else:
            passed.append(route.request.post_data_json)
            route.continue_()
    page.route("**/users/me/preferences", first_hangs)
    with page.expect_request(_is_sign_out, timeout=15000):
        page.evaluate("""() => { saveUserPreference({ activity_page_size: '25', density: 'compact' });
                                 saveUserPreference({ activity_page_size: '50' }); logout(); }""")
    _ended(token)
    assert passed == [{"activity_page_size": "50", "density": "compact"}]
    kept = signed_in(ana).get("/users/me/preferences").json()
    assert (kept.get("activity_page_size"), kept.get("density")) == ("50", "compact"), kept


def test_a_save_that_does_not_come_back_holds_the_sign_out_three_seconds_at_most(page: Page, ana):
    sign_in_on_the_tab(page, ana)
    token = tab_session(page)
    held = _hold_preference_saves(page)
    started = time.monotonic()
    with page.expect_request(_is_sign_out, timeout=15000):
        page.evaluate("() => { saveUserPreference({ activity_page_size: '25' }); logout(); }")
    waited = time.monotonic() - started
    assert len(held) == 1 and 2.5 <= waited < 10, waited
    _ended(token)
    assert _refused(token) == 401
    held.pop().abort()
