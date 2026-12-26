"""A tapped notice opens the vault on its conversation, also when the page it finds cannot run (static/js/download-sw.js
openNotice, static/js/push.js, static/js/app.js keepNoticeForSignIn), in a real browser.

The browser cannot be made to tap a notice, so the worker's own openNotice is run in the vault's worker, as its
notificationclick runs it. A page that cannot run, as one a phone has put away, is one whose every moment is taken for
eight seconds: DevTools' freeze (Page.setWebLifecycleState) does not hold a page that is shown, and in a headless
browser every page is shown, so a page "frozen" so still answers. So:

  * a page that lives answers and opens the conversation itself: it is not loaded anew, and keeps what was typed;
  * a page that cannot run does not answer, and the worker loads it anew on the conversation, open after the load;
  * a page on its sign-in screen answers and keeps the conversation for the sign-in;
  * a sign-in page that cannot run is loaded anew on the conversation, which opens after the sign-in.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique

# Only Chromium hands a test the vault's worker (the others' browser contexts list none), and the tap is made in it.
pytestmark = [pytest.mark.ui, pytest.mark.only_browser("chromium")]


@pytest.fixture
def pair(admin):
    ada = admin.create_user(username=unique("ada"))
    bob = admin.create_user(username=unique("bob"))
    yield ada, bob
    for u in (ada, bob):
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


def _conversation(pair):
    ada, bob = pair
    bob_c = ApiClient(BASE_URL)
    bob_c.login(bob["_username"], bob["_password"])
    return bob_c.post("/chat/conversations", json={"people": [ada["id"]]}).json()["conversation"]["id"]


def _sign_in(page: Page, user):
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _worker(page: Page):
    """The vault's one worker, controlling the page."""
    page.evaluate("""async () => {
        await navigator.serviceWorker.register('/download-sw.js', { scope: '/' });
        await navigator.serviceWorker.ready;
        if (!navigator.serviceWorker.controller) {
            await new Promise((r) => navigator.serviceWorker.addEventListener('controllerchange', r, { once: true }));
        }
    }""")
    found = [w for w in page.context.service_workers if w.url.endswith("/download-sw.js")]
    assert found, "the vault's worker is not running"
    return found[0]


def _tap(worker, url):
    """What the worker does for a tap on a notice of ``url`` (its notificationclick), waited for to its end."""
    worker.evaluate("(url) => openNotice(url)", url)


def _open(page: Page, cid):
    expect(page.locator("#chats-section")).to_be_visible(timeout=15000)
    expect(page.locator(f'.chat-item.is-active[data-conversation-id="{cid}"]')).to_be_visible(timeout=15000)


def _cannot_run(page: Page):
    """The page's every moment taken for eight seconds, from its next task on: it answers nothing meanwhile."""
    page.evaluate("""() => { window.__before = true;
        setTimeout(() => { const t = Date.now(); while (Date.now() - t < 8000) { /* taken */ } }, 0); }""")


def test_a_page_that_lives_opens_the_conversation_itself_and_is_not_loaded_anew(page: Page, pair):
    cid = _conversation(pair)
    page.goto("/")
    _sign_in(page, pair[0])
    worker = _worker(page)
    page.evaluate("() => { window.__before = true; }")
    _tap(worker, f"/#chat={cid}")
    _open(page, cid)
    assert page.evaluate("() => window.__before === true"), "the page was loaded anew"
    assert "notice" not in page.url


def test_a_page_that_cannot_run_is_loaded_anew_on_the_conversation(page: Page, pair):
    """The black window on a phone: the page put away answered nothing, and nothing more happened. Mutation: no
    loading anew (the page stays as it was and the conversation never opens)."""
    cid = _conversation(pair)
    page.goto("/")
    _sign_in(page, pair[0])
    worker = _worker(page)
    _cannot_run(page)
    _tap(worker, f"/#chat={cid}")
    page.wait_for_function("() => window.__before === undefined && document.readyState === 'complete'",
                           timeout=30000)
    _open(page, cid)
    assert "notice" not in page.url, "the query of the load stayed in the address"


def test_a_page_on_its_sign_in_screen_keeps_the_conversation_for_the_sign_in(page: Page, pair):
    """It was dropped there. Mutation: keepNoticeForSignIn keeps nothing."""
    cid = _conversation(pair)
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    worker = _worker(page)
    page.evaluate("() => { window.__before = true; }")
    _tap(worker, f"/#chat={cid}")
    assert page.evaluate("() => window.__before === true"), "the sign-in page was loaded anew"
    _sign_in(page, pair[0])
    _open(page, cid)


def test_a_sign_in_page_that_cannot_run_is_loaded_anew_and_opens_the_conversation_after_the_sign_in(page: Page,
                                                                                                    pair):
    cid = _conversation(pair)
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    worker = _worker(page)
    _cannot_run(page)
    _tap(worker, f"/#chat={cid}")
    page.wait_for_function("() => window.__before === undefined && document.readyState === 'complete'",
                           timeout=30000)
    assert "notice" not in page.url and "chat=" not in page.url, page.url
    _sign_in(page, pair[0])
    _open(page, cid)
