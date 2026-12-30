"""The warning's "Stay signed in" refused, or beaten to it by another tab (static/js/session-watch.js, stay).

When the server will not renew the sign-in, the session is over: the tab signs out and the sign-in screen says why,
with the server's own sentence for a refusal of the account. When another tab of the same browser renewed the
sign-in first, the token this tab sent is spent: it takes the renewed one and carries on, with no error.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _sign_out_helpers import tab_session
from _ui_hand_over import expect_reason, mark_old, tour_check_answered, wait_replaced

pytestmark = pytest.mark.ui


@pytest.fixture
def person(admin):
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


def _login(page: Page, user):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _warn(page: Page):
    page.evaluate("() => { Live.nobody(); SessionWatch.armAt(Date.now() + 61000); }")
    expect(page.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)


def _watch_toasts(page: Page) -> list:
    """Every toast the page that shows the app puts up from now on, kept outside the page: the sign-out replaces it."""
    seen = []
    page.expose_function("__toastSeen", lambda text: seen.append(text))
    page.evaluate("""() => {
        const box = document.getElementById('toast-container');
        new MutationObserver(() => { if (box.textContent) window.__toastSeen(box.textContent); })
            .observe(box, { childList: true, subtree: true, characterData: true });
    }""")
    return seen


def test_a_renewal_refused_for_the_account_signs_out_with_the_servers_sentence(page: Page, person):
    _login(page, person)
    page.wait_for_load_state("networkidle", timeout=15000)
    _warn(page)
    # The server refuses the renewal for the account, in its own words.
    page.route("**/auth/session/extend", lambda route: route.fulfill(
        status=403, content_type="application/json", body='{"detail": "User account is inactive"}'))
    toasts = _watch_toasts(page)
    mark_old(page)
    page.click("#session-stay")
    # The page is replaced, and the new one's sign-in screen says why.
    wait_replaced(page)
    expect_reason(page, "User account is inactive")
    assert not [t for t in toasts if "Could not extend" in t], toasts


def test_an_account_made_inactive_while_the_warning_is_open_signs_the_tab_out_with_a_reason(page: Page, admin, person):
    # The page learns of it at once, from whichever of its requests is refused first (an unread-count poll, within
    # a tenth of a second here, or the one it sends when the server closes its live socket): the tab signs out, and the
    # sign-in screen says why.
    _login(page, person)
    _warn(page)
    toasts = _watch_toasts(page)
    mark_old(page)
    assert admin.patch(f"/users/{person['id']}", json={"is_active": False}).status_code in (200, 204)
    page.evaluate("() => { if (typeof refreshNotifUnread === 'function') refreshNotifUnread(); }")
    wait_replaced(page, 10000)
    note = page.locator("#login-error")
    expect(note).not_to_be_empty(timeout=5000)
    said = note.inner_text().strip()
    assert said in ("Your account was turned off. Ask an administrator, or whoever runs this vault.",
                    "User account is inactive"), said
    expect_reason(page, said)
    assert not [t for t in toasts if "Could not extend" in t], toasts


@pytest.mark.parametrize("turns", [True, False], ids=["in turn", "without turns"])
def test_a_renewal_beaten_by_another_tab_takes_its_token(page: Page, person, turns):
    """In its turn (Web Locks) the second tab finds the first one's token stored, and asks the server nothing. A browser
    without them asks, and the refusal tells it."""
    _login(page, person)
    other = page.context.new_page()
    if not turns:
        other.add_init_script("Object.defineProperty(Navigator.prototype, 'locks', { get: () => undefined });")
    # Its live socket opens and says nothing: the server closes the socket of a session that has ended, within seconds,
    # and the second tab would take the renewed token before the test asks.
    other.route_web_socket(re.compile(r"/ws/monitor$"), lambda ws: None)
    # Nor does it look at what is stored for the browser by itself, from the moment the test says so (first in line,
    # before the page's own listeners).
    other.add_init_script("""for (const what of ['storage', 'focus', 'pageshow', 'visibilitychange']) {
        window.addEventListener(what, (e) => { if (window.hearsNothing) e.stopImmediatePropagation(); }, true);
    }""")
    # The welcome tour's check as the second tab opens is answered first: sent with the old token after the renewal,
    # its refusal would have the second tab take the renewed token before the test asks.
    with tour_check_answered(other):
        other.goto("/")
        expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    spent = tab_session(page)
    old = spent.marker
    assert other.evaluate("() => authToken") == old and spent.answer() == 200
    # The second tab does not hear of the first tab's renewal in time (as when both are clicked at once).
    other.evaluate("""() => {
        if (typeof _signOutChannel !== 'undefined' && _signOutChannel) _signOutChannel.close();
        window.hearsNothing = true;
    }""")
    # The first tab stays signed in: the old token is spent from then on.
    _warn(page)
    page.click("#session-stay")
    expect(page.locator("#session-expiry-modal.active")).to_be_hidden(timeout=10000)
    page.wait_for_function("t => authToken && authToken !== t", arg=old, timeout=10000)
    new = page.evaluate("() => authToken")
    assert spent.answer() == 401
    # The second tab, still on the old token, stays too: it takes the renewed token and carries on.
    assert other.evaluate("() => authToken") == old
    page.evaluate("() => Live.nobody()")                 # the press above counts for no longer: this tab says nothing
    _warn(other)
    asked = []
    other.on("response", lambda r: asked.append(r.status) if r.url.endswith("/auth/session/extend") else None)
    other.click("#session-stay")
    other.wait_for_function("t => authToken === t", arg=new, timeout=10000)
    expect(other.locator("#session-expiry-modal.active")).to_be_hidden(timeout=10000)
    expect(other.locator("#login-screen")).to_be_hidden()
    expect(other.locator("#toast-container")).not_to_contain_text("Could not extend")
    assert other.evaluate("() => SessionWatch.remaining()") > 120
    other.click('.sidebar-item[data-section="vaults"]')
    expect(other.locator("#vaults-section")).to_be_visible()
    # And the first tab was not signed out by it.
    expect(page.locator("#dashboard-screen")).to_be_visible()
    assert page.evaluate("() => authToken") == new
    assert asked == ([] if turns else [401])
    other.close()
