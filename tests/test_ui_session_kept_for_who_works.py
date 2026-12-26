"""UI: whoever works in the vault is not asked whether they are still there (static/js/session-watch.js), in a
browser against the server.

The session's end is brought to a minute and a moment away on the page (SessionWatch.armAt), so its warning point
comes at once; the renewal is the server's own.

  * a person who types is kept signed in with no dialog and no word: a new session, the old one refused, and what they
    type stands as they typed it;
  * the same page with nobody at it asks, as before;
  * a tab left open behind the one somebody works in shows no dialog either, and takes that tab's new session;
  * a tab the browser had stopped altogether (its clocks too, as a phone does) takes it when it comes back, though its own
    end has passed, and keeps what was being written in it;
  * near the sign-in's limit a line says when it ends, and at the end what was being written stands on the sign-in
    screen, can be copied, and goes when the person continues; nothing of it is left on the page that comes then.
"""
import base64
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _sign_out_helpers import tab_session
from _ui_hand_over import in_the_background, mark_old, still_old, wait_replaced
from conftest import BASE_URL
from test_ui_session_expiry_warning import _login, _new_token, _stored_token, person  # noqa: F401
from test_ui_tabs_sign_in_together import SLEEPER, WAKE, _sleep

pytestmark = pytest.mark.ui

# Its end 62 seconds away: two seconds to do something by hand before the warning point.
SOON = "() => SessionWatch.armAt(Date.now() + 62000)"
LIMIT = "You have been signed in for as long as this vault allows at a stretch; sign in again."


def _write_a_note(page: Page, text: str):
    """The form of a new vault stands for anything somebody writes in: a line and a longer text, not sent."""
    page.click('.sidebar-item[data-section="vaults"]')
    page.evaluate("() => openModal('create-vault-modal')")
    page.click("#vault-desc")
    page.keyboard.type(text)


def test_who_types_is_kept_signed_in_without_a_word(page: Page, person):  # noqa: F811
    _login(page, person)
    old, session = _stored_token(page), tab_session(page)
    asked = []
    page.on("request", lambda r: asked.append(r.url) if r.url.endswith("/auth/session/extend") else None)
    _write_a_note(page, "the first half, ")
    page.evaluate(SOON)
    page.keyboard.type("and the second")
    new = _new_token(page, old)
    assert new and new != old
    page.wait_for_timeout(1500)
    expect(page.locator("#session-expiry-modal.active")).to_be_hidden()
    expect(page.locator("#session-call-notice")).to_be_hidden()
    assert not page.locator("#toast-container .toast").count()
    expect(page.locator("#vault-desc")).to_have_value("the first half, and the second")
    assert page.evaluate("() => document.activeElement.id") == "vault-desc", "the keys stay where they were"
    assert len(asked) == 1, asked
    assert session.answer() == 401 and tab_session(page).answer() == 200
    # The same page, and nobody at it any more: asked, and nothing renewed.
    page.evaluate("() => { Live.nobody(); SessionWatch.armAt(Date.now() + 61000); }")
    expect(page.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
    assert len(asked) == 1 and _stored_token(page) == new


def test_a_tab_behind_the_one_worked_in_asks_nothing_and_follows(page: Page, person):  # noqa: F811
    _login(page, person)
    old = _stored_token(page)
    behind = page.context.new_page()
    in_the_background(behind)
    behind.goto(BASE_URL + "/")
    expect(behind.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.bring_to_front()
    dialogs = "() => document.getElementById('session-expiry-modal').classList.contains('active')"
    _write_a_note(page, "a")
    behind.evaluate("() => { Live.nobody(); SessionWatch.armAt(Date.now() + 61000); }")
    page.evaluate(SOON)
    page.keyboard.type("bc")
    new = _new_token(page, old)
    behind.wait_for_function("t => authToken === t", arg=new, timeout=10000)
    assert not behind.evaluate(dialogs) and not page.evaluate(dialogs)
    assert page.evaluate("() => authToken") == new
    assert tab_session(behind).answer() == 200


# While a tab is stopped none of its clocks runs; what came due meanwhile comes as soon as it goes on.
CLOCKS_STOP = """(() => {
    const due = [];
    const kept = (fn) => (typeof fn !== 'function' ? fn : function (...with_) {
        if (window.__asleep) { due.push(() => fn.apply(this, with_)); return; }
        fn.apply(this, with_);
    });
    for (const what of ['setTimeout', 'setInterval']) {
        const own = window[what].bind(window);
        window[what] = (fn, ...rest) => own(kept(fn), ...rest);
    }
    window.__goesOn = () => due.splice(0).forEach((fn) => fn());
})()"""
GOES_ON = WAKE.replace("window.__asleep = false;", "window.__asleep = false; window.__goesOn();")


@pytest.mark.parametrize("its_end", ["still to come", "passed"])
def test_a_tab_that_was_stopped_follows_when_it_goes_on(page: Page, person, its_end):  # noqa: F811
    _login(page, person)
    old = _stored_token(page)
    behind = page.context.new_page()
    behind.add_init_script(SLEEPER)
    behind.add_init_script(CLOCKS_STOP)
    said = []
    behind.expose_binding("__said", lambda source, what: said.append(what))
    behind.goto(BASE_URL + "/")
    expect(behind.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    behind.wait_for_timeout(1500)
    _write_a_note(behind, "half a thought")
    behind.evaluate("""(ms) => {
        const dialog = document.getElementById('session-expiry-modal');
        new MutationObserver(() => { if (dialog.classList.contains('active')) window.__said('the question'); })
            .observe(dialog, { attributes: true, attributeFilter: ['class'] });
        Live.nobody();
        SessionWatch.armAt(Date.now() + ms);
    }""", 3000 if its_end == "passed" else 63000)
    wake = _sleep(behind)
    mark_old(behind)

    page.bring_to_front()
    _write_a_note(page, "a")
    page.evaluate(SOON)
    page.keyboard.type("bc")
    new = _new_token(page, old)
    page.wait_for_timeout(4000)                             # past the stopped tab's end, or its warning point
    assert behind.evaluate("() => authToken") == old and said == [], "the control: it did nothing meanwhile"
    behind.bring_to_front()
    wake(GOES_ON)
    behind.wait_for_function("(t) => authToken === t", arg=new, timeout=15000)
    behind.wait_for_timeout(2000)
    assert still_old(behind) and said == [], said
    expect(behind.locator("#vault-desc")).to_have_value("half a thought")
    assert tab_session(behind).answer() == 200 and _stored_token(page) == new


def _with_the_limit_in(page: Page, seconds: int):
    """The page's own marker, saying that its sign-in and its token are of an hour ago, may be kept going until then and no
    longer, and end there."""
    page.evaluate("""(seconds) => {
        const [head, body, sid] = authToken.split('.');
        const claims = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
        const now = Math.floor(Date.now() / 1000);
        Object.assign(claims, { iat: now - 3600, auth_time: now - 3600, exp: now + seconds, stay_until: now + seconds });
        const text = btoa(JSON.stringify(claims)).replace(/=+$/, '').replace(/\\+/g, '-').replace(/\\//g, '_');
        authToken = [head, text, sid].join('.');
        storage.setItem('authToken', authToken);
        SessionWatch.armAt(Date.now() + seconds * 1000);
    }""", seconds)


def test_the_limit_is_said_in_time_and_what_was_written_is_not_lost(page: Page, person):  # noqa: F811
    # What is copied is kept here: only Chromium can be asked for the clipboard by a test.
    page.add_init_script("""window.__copied = []; Object.defineProperty(navigator, 'clipboard',
        { configurable: true, value: { writeText: async (text) => { window.__copied.push(text); } } });""")
    _login(page, person)
    asked = []
    page.on("request", lambda r: asked.append(r.url) if r.url.endswith("/auth/session/extend") else None)
    _write_a_note(page, "what I am in the middle of")
    page.click("#vault-password")
    page.keyboard.type("not-this-one-1!")
    notice = page.locator("#session-call-notice-text")
    _with_the_limit_in(page, 66)
    expect(notice).to_contain_text("and cannot be kept going longer. Save what you are writing before then",
                                   timeout=10000)
    expect(notice).to_have_text(re.compile(rf"^Your sign-in ends at \d\d:\d\d( [AP]M)?: {re.escape(LIMIT)}$"), timeout=15000)
    expect(page.locator("#session-expiry-modal.active")).to_be_hidden()
    page.click("#vault-desc")
    page.keyboard.press("End")
    page.keyboard.type(", still")
    # The end: the server refuses the session as it refuses any that has run out.
    page.route("**/users/me", lambda route: route.fulfill(
        status=401, content_type="application/json", body=json.dumps({"detail": "Invalid authentication credentials"})))
    mark_old(page)
    page.evaluate("() => SessionWatch.armAt(Date.now() + 1200)")
    kept = page.locator("#kept-text")
    expect(kept).to_be_visible(timeout=15000)
    page.unroute("**/users/me")
    expect(page.locator("#login-form")).to_be_hidden()
    expect(page.locator("#login-error")).to_contain_text(LIMIT)
    texts = kept.locator("textarea").evaluate_all("(all) => all.map((a) => a.value)")
    assert texts == ["what I am in the middle of, still"], "the text, and nothing of the password beside it"
    kept.locator("button").first.click()
    expect(kept.locator("button").first).to_have_text("Copied")
    assert page.evaluate("() => window.__copied") == texts[:1]
    page.wait_for_timeout(1500)
    assert still_old(page), "the page went before the text was read"
    assert asked == [], "a renewal the limit refuses was asked for"
    page.click("#kept-text-continue")
    wait_replaced(page)
    expect(page.locator("#login-form")).to_be_visible()
    assert "what I am in the middle of" not in page.content()
    everything = page.evaluate("() => JSON.stringify([window.name, { ...localStorage }, { ...sessionStorage }])")
    assert "what I am" not in everything
    assert base64.b64encode(b"what I am").decode()[:8] not in everything
