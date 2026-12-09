"""Signing out with many tabs of one session open leaves the sign-in that follows its rate limit, in a real browser,
at the auth requests' limit a vault ships with (static/js/app.js: logout, SIGN_OUT_TOLD; app/core/rate_limiter.py:
SIGN_OUT_BUCKET).

A sign-out in one tab tells every other tab holding the same session, and they sign out at once. The person then
signs in again, from the same address, a moment later; the sign-in is in the auth requests' class, counted by
address, ten a minute as shipped. So the told tabs send nothing of their own: no second sign-out (the first tab's
ended the session) and no request for the sign-in screen's policy (sent without a token, so counted by address),
which they ask for when they are next shown instead (but the one in front and focused, which asks at once). Held
for the sign-out button and for a session that has run out, with eleven tabs: one sign-out is sent, the session is
ended, at most two requests for the policy, and the sign-in right after is let in.

The tabs' own timers (the notifications' unread count, once a minute) are stopped while this runs: a tab whose own
request meets the ended session signs out by itself, as it should, and that is not what is counted here.
"""
import time

import pytest
from playwright.sync_api import Page, expect

from _sign_out_helpers import expired_copy, session_row, shipped_auth_limit, tab_session
from conftest import BASE_URL
from _ui_hand_over import TourCheck, in_the_background, mark_old, sign_in_on_the_tab, wait_replaced

pytestmark = pytest.mark.ui

TABS = 11


@pytest.fixture
def ana(admin):
    user = admin.create_user()
    yield user
    admin.delete_user(user["id"])


def _tabs_of_one_session(page: Page, account):
    """`page` signed in, and TABS - 1 more tabs opened after it, which take its stored session. The welcome tour's
    check a moment after each tab shows the app is answered before this returns: sent after the session has run out,
    it would sign its tab out on its own."""
    checks = [TourCheck(page)]
    sign_in_on_the_tab(page, account)
    token = tab_session(page)
    tabs = [page]
    for _ in range(TABS - 1):
        tab = page.context.new_page()
        checks.append(TourCheck(tab))
        tab.goto("/")
        expect(tab.locator("#dashboard-screen")).to_be_visible(timeout=30000)
        tabs.append(tab)
    for check in checks:
        check.wait()
    assert [t.evaluate("() => authToken") for t in tabs] == [token.marker] * TABS
    for t in tabs:
        t.evaluate("() => { clearInterval(notifPollTimer); }")
    # As in a browser in use, the other tabs are behind the first, without the focus; but the last, the one in front
    # of a second window that has the focus.
    for t in tabs[1:-1]:
        in_the_background(t)
    return tabs, token


def _auth_requests(page: Page):
    """The sign-outs and the requests for the sign-in screen's policy every tab sends from now on."""
    seen = {"sign-out": [], "policy": []}

    def note(r):
        if r.method == "POST" and r.url.endswith("/auth/sign-out"):
            seen["sign-out"].append(r)
        elif r.method == "GET" and r.url.endswith("/auth/policy"):
            seen["policy"].append(r)

    page.context.on("request", note)
    return seen


def _all_signed_out(tabs):
    """Every tab, marked by ``mark_old`` before the sign-out, has been replaced by a new page, signed out."""
    for t in tabs:
        wait_replaced(t)
    assert [t.evaluate("() => authToken") for t in tabs] == [None] * TABS


def _ended(session, seconds=15):
    """Wait until the server shows the session (a TabSession) ended."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if session_row(session.token) == "f|t":
            return
        time.sleep(0.2)
    raise AssertionError(f"the session was not ended on the server: {session_row(session.token)}")


def _sign_in_again(page: Page, account):
    """The person signs in again on the first tab at once; the sign-in's answer."""
    page.fill("#username", account["_username"])
    page.fill("#password", account["_password"])
    with page.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/auth/login"),
                              timeout=15000) as login:
        page.click("#login-form button[type=submit]")
    return login.value


def test_the_sign_out_button_with_many_tabs_open_leaves_the_sign_in_that_follows_its_budget(
        page: Page, admin, ana):
    tabs, token = _tabs_of_one_session(page, ana)
    with shipped_auth_limit(admin) as limit:
        seen = _auth_requests(page)
        for t in tabs:
            mark_old(t)
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")
        _all_signed_out(tabs)
        _ended(token)
        page.wait_for_timeout(1000)               # a moment in which a told tab's own request would come
        sign_outs, policies = list(seen["sign-out"]), list(seen["policy"])
        login = _sign_in_again(page, ana)
        assert login.headers.get("x-ratelimit-limit") == str(limit), "the shipped limit was not the one in force"
        assert login.status == 200, f"the sign-in after the sign-out was refused: {login.status} {login.text()[:160]}"
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        assert len(sign_outs) == 1, f"{len(sign_outs)} sign-outs sent for one session"
        assert sign_outs[0].headers.get("x-dv-session") == token.sid
        # The tab that signed out asks at once, and so does a told tab replaced while it is the one in front (at most
        # one tab can be): two at most, whatever the number of tabs.
        assert len(policies) <= 2, f"the sign-in screen's policy was asked for {len(policies)} times"


def test_a_session_that_runs_out_in_many_tabs_leaves_the_sign_in_that_follows_its_budget(page: Page, admin, ana):
    tabs, token = _tabs_of_one_session(page, ana)
    expired = expired_copy(token.token)
    with shipped_auth_limit(admin) as limit:
        seen = _auth_requests(page)
        # The session's token runs out, for every tab: the browser's cookie holds it, expired. What a tab asks for on
        # its own meanwhile (the chats and calls asked again a moment after its live socket opens) is held until every
        # tab is marked: refused earlier, it would sign the tabs out, some of them before their mark.
        for t in tabs:
            t.evaluate("""() => {
                window.testSend = window.fetch;
                window.fetch = () => new Promise(() => {});
            }""")
        page.context.add_cookies([{"name": token.cookie_name, "value": expired, "url": BASE_URL, "httpOnly": True,
                                   "sameSite": "Strict"}])
        for t in tabs:
            mark_old(t)
        for t in tabs:
            t.evaluate("() => { window.fetch = window.testSend; }")
        # The first tab's next request is refused: it signs out, and tells the others.
        page.evaluate("() => { apiRequest('/users/me').catch(() => {}); }")
        _all_signed_out(tabs)
        _ended(token)
        page.wait_for_timeout(1000)
        sign_outs, policies = list(seen["sign-out"]), list(seen["policy"])
        login = _sign_in_again(page, ana)
        assert login.headers.get("x-ratelimit-limit") == str(limit), "the shipped limit was not the one in force"
        assert login.status == 200, f"the sign-in after the expiry was refused: {login.status} {login.text()[:160]}"
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        assert len(sign_outs) == 1, f"{len(sign_outs)} sign-outs sent for one session"
        assert sign_outs[0].headers.get("x-dv-session") == token.sid
        # The tab that signed out asks at once, and so does a told tab replaced while it is the one in front (at most
        # one tab can be): two at most, whatever the number of tabs.
        assert len(policies) <= 2, f"the sign-in screen's policy was asked for {len(policies)} times"
