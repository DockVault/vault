"""One browser, several tabs, one session: what a sign-in in one tab does in the others (static/js/session-tabs.js).

A session that ends leaves every tab on the sign-in screen. The person signs in in one of them, and the others open by
themselves as that person, each where it was, with nothing asked. A tab that is signed in when the same person signs in
again elsewhere carries on, its upload included. Another account, or a temporary credential, opens nobody else's tab.

A page that could not ask the vault about its session as it started says so on the sign-in screen, and asks again.
"Sign out" in a tab that slept through all that ends its own session, and says that the person is still signed in.
"""
import contextlib

import pytest
from playwright.sync_api import Error, Page, expect

from _sf_helpers import enroll_totp
from _sign_out_helpers import tab_session
from conftest import page_sign_in, personal, unique
from test_ui_passkeys import NO_OFFER, _add_first_passkey, _close_account, authenticator  # noqa: F401 -- a fixture
from test_ui_second_factor import _totp_next
from test_ui_sso_sign_in import Stand, kept_in

pytestmark = pytest.mark.ui

# A tab a phone has put to sleep hears nothing of the others until it is shown again.
SLEEPER = """(() => {
    const heard = (fn) => function (e) { if (!window.__asleep) return fn.call(this, e); };
    const add = window.addEventListener.bind(window);
    window.addEventListener = (type, fn, how) => add(type, type === 'storage' ? heard(fn) : fn, how);
    const on = BroadcastChannel.prototype.addEventListener;
    BroadcastChannel.prototype.addEventListener = function (type, fn, how) {
        return on.call(this, type, heard(fn), how); };
    for (const what of ['onmessage', 'onclose', 'onerror']) {              // the server says it too
        const own = Object.getOwnPropertyDescriptor(WebSocket.prototype, what);
        Object.defineProperty(WebSocket.prototype, what,
            { configurable: true, get: own.get, set(fn) { own.set.call(this, fn && heard(fn)); } });
    }
})()"""
WAKE = """() => { window.__asleep = false; document.dispatchEvent(new Event('visibilitychange'));
    if (authToken) apiRequest('/users/me').catch(() => {}); }"""       # signed in, the next thing it asks tells it


# The person's first press in a tab that wakes, before it has heard of anything.
WAKE_ON_SIGN_OUT = """() => { window.__asleep = false; document.getElementById('dropdown-logout-btn').click(); }"""

# A tab behind another one. The test's browser calls every tab visible, so the page is told otherwise.
AT_THE_BACK = """(() => { window.__atTheBack = true;
    const seen = () => (window.__atTheBack ? 'hidden' : 'visible');
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: seen });
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => window.__atTheBack }); })()"""
SHOW_IT = "() => { window.__atTheBack = false; document.dispatchEvent(new Event('visibilitychange')); }"


def _sleep(tab: Page):
    """The tab hears nothing and asks nothing, as one a phone has put aside. Returns what wakes it."""
    held = []
    asks = "**/*"
    tab.wait_for_load_state("networkidle")
    tab.route(asks, lambda route: held.append(route))
    tab.evaluate("() => { window.__asleep = true; }")

    def wake(how=WAKE):
        assert tab.evaluate("() => window.__asleep") is True       # it is the page it was
        tab.evaluate(how)
        for route in held:
            with contextlib.suppress(Error):                        # of a page that is being replaced by now
                route.continue_()
        tab.unroute(asks)
    return wake


@pytest.fixture
def ana(admin):
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


@pytest.fixture
def errors(page: Page):
    seen = []
    page.context.on("page", lambda p: p.on("pageerror", kept_in(seen)))
    page.on("pageerror", kept_in(seen))
    return seen


def _submit(page: Page, user):
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")


def _in(page: Page, user=None):
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    expect(page.locator("#login-screen")).to_be_hidden()
    if user:
        page.wait_for_function("(who) => currentUser && currentUser.username === who", arg=user["_username"],
                               timeout=10000)


def _out(page: Page):
    expect(page.locator("#login-form")).to_be_visible(timeout=20000)


def _sign_in(page: Page, user):
    page.goto("/")
    _out(page)
    _submit(page, user)
    _in(page, user)


def _another(page: Page, *scripts) -> Page:
    """A second tab of the same browser, on the session the browser holds."""
    tab = page.context.new_page()
    for script in scripts:
        tab.add_init_script(script)
    tab.goto("/")
    return tab


def _sign_out(page: Page):
    page.click("#profile-btn")
    # By the keyboard: for a moment after a sign-in, entries still come in above it and move it away from a pointer.
    page.locator("#dropdown-logout-btn").press("Enter")


def _settled(page: Page):
    """The page that replaces a signed-out one has come, and is on the sign-in screen."""
    page.wait_for_function("() => typeof _pageEnded !== 'undefined' && !_pageEnded && !authToken "
                           "&& document.readyState === 'complete'", timeout=20000)
    _out(page)


def _marker(page: Page):
    return page.evaluate("() => authToken")


def _vault_with_a_folder(admin, user):
    client = admin.clone_anonymous()
    client.login(user["_username"], user["_password"])
    vault = client.create_vault(name=unique("tabs"))
    folder = client.post(f"/vaults/{vault['id']}/folders", json={"name": "Contracts"}).json()["folder"]
    inner = client.post(f"/vaults/{vault['id']}/folders",
                        json={"name": "Signed ones", "parent_folder_id": folder["id"]}).json()["folder"]
    return vault, folder, inner


def test_the_other_tabs_open_by_themselves_where_they_were(page: Page, admin, ana, errors):
    vault, folder, inner = _vault_with_a_folder(admin, ana)
    _sign_in(page, ana)
    deep, typed = _another(page), _another(page)
    _in(deep, ana)
    _in(typed, ana)
    deep.evaluate("(id) => openVault(id)", vault["id"])
    for one in (folder, inner):
        deep.evaluate("([id, name]) => openFolder(id, name)", [one["id"], one["name"]])
        deep.wait_for_function("(id) => String(state.currentFolderId) === id", arg=one["id"], timeout=10000)

    _sign_out(page)
    for tab in (page, deep, typed):
        _settled(tab)
    kept = deep.evaluate("() => sessionStorage.getItem('dv_ended_as')")
    assert kept is None or vault["name"] not in kept and "Contracts" not in kept
    typed.fill("#username", "somebody")
    typed.fill("#password", "half a pass")

    _submit(page, ana)
    for tab in (page, deep, typed):
        _in(tab, ana)
    assert _marker(page) == _marker(deep) == _marker(typed)
    # The place, and the names of the folders that lead to it, which were not kept.
    deep.wait_for_function("(id) => String(state.currentFolderId) === id", arg=inner["id"], timeout=10000)
    expect(deep.locator("#vault-view-section")).to_be_visible()
    expect(deep.locator("#vault-breadcrumb .breadcrumb-item")).to_have_text(["Root", "Contracts", "Signed ones"],
                                                                            timeout=10000)
    page.wait_for_timeout(2000)                              # nobody is thrown out a moment later
    for tab in (page, deep, typed):
        _in(tab, ana)
        assert tab.evaluate("async () => (await fetch('/users/me', {headers: authHeaders(authToken)})).status") == 200
    assert errors == []


STORE = "() => Object.fromEntries(Object.keys(sessionStorage).map((k) => [k, sessionStorage.getItem(k)]))"


@pytest.mark.parametrize("then, opens_at", [
    ("the next morning, looked at before the sign-in in another tab", "its folder"),
    ("the next morning, looked at after the sign-in in another tab", "its folder"),
    ("signed out and in again in another tab", "its folder"),
    ("signed in again in another tab over the running session", "its folder"),
    ("signed in in this tab, with a second factor", "its folder"),
    ("signed in in this tab, with the password alone", "the dashboard"),
    ("somebody else signs in in another tab", "the dashboard"),
    ("somebody else signs in in this tab", "the dashboard")])
def test_a_tab_the_browser_had_put_away_finds_its_place(page: Page, admin, ana, errors, then, opens_at):
    """A browser puts tabs away, over night or to save memory, and gives each its store back. The place is the only
    thing the page takes from it, and only for the same person. Mutation: the place not carried over: caught."""
    vault, _, inner = _vault_with_a_folder(admin, ana)
    other = admin.create_user(role="user") if "somebody else" in then else ana

    page.goto("/")
    _out(page)
    late = _another(page, SLEEPER)
    _out(late)
    late.evaluate("() => { window.__asleep = true; }")         # stays on the sign-in screen
    _submit(page, ana)
    _in(page, ana)
    deep = _another(page)
    _in(deep, ana)
    deep.evaluate("(id) => openVault(id)", vault["id"])
    deep.evaluate("([id, name]) => openFolder(id, name)", [inner["id"], inner["name"]])
    deep.wait_for_function("(id) => String(state.currentFolderId) === id", arg=inner["id"], timeout=10000)
    held = deep.evaluate(STORE)
    assert inner["id"] in held["dv_nav"]
    deep.close()

    again = page.context.new_page()
    again.goto("/static/css/chat.css")                         # the vault's address, and none of its pages: once only
    again.evaluate("(all) => { for (const [k, v] of Object.entries(all)) sessionStorage.setItem(k, v); }", held)
    if "over the running" in then:
        before = _marker(page)
        _submit(late, ana)
        _in(late, ana)
        assert _marker(late) != before
        again.goto("/")
    else:
        if "next morning" in then:
            page.evaluate("() => { logout(); }")
        else:
            _sign_out(page)
        _settled(page)
        if "before" in then or "this tab" in then:
            again.goto("/")
            _out(again)
            assert set(again.evaluate(STORE)) == {"dv_ended_as"}
            again.reload()                                     # put away once more on that screen
            _out(again)
        here = again if "this tab" in then else page
        if "second factor" in then:
            client = admin.clone_anonymous()
            client.login(ana["_username"], ana["_password"])
            secret, _ = enroll_totp(ana, client)
            _submit(here, ana)
            here.fill("#sf-code-input", _totp_next(secret))
            here.click("#login-second-factor button")
        else:
            _submit(here, other)
        _in(here, other)
        if "before" not in then and "this tab" not in then:
            again.goto("/")
    late.close()
    _in(again, other)
    if opens_at == "its folder":
        again.wait_for_function("(id) => String(state.currentFolderId) === id", arg=inner["id"], timeout=10000)
        expect(again.locator("#vault-view-section")).to_be_visible()
    else:
        again.wait_for_timeout(1500)
        for _ in range(2):
            assert not again.evaluate("() => state.currentVaultId")
            expect(again.locator("#vault-view-section")).to_be_hidden()
            left = again.evaluate("() => JSON.stringify({ ...sessionStorage })")
            assert vault["id"] not in left and inner["id"] not in left
            again.reload()                                     # nor does a reload open what waited there
            _in(again, other)
            again.wait_for_timeout(500)
    assert not again.evaluate("() => sessionStorage.getItem('dv_ended_as')")
    assert errors == []
    if other is not ana:
        admin.delete_user(other["id"])


@pytest.mark.parametrize("slept", ["on the sign-in screen", "signed in"])
def test_a_tab_that_slept_opens_when_it_wakes(page: Page, ana, errors, slept):
    _sign_in(page, ana)
    tab = _another(page, SLEEPER)
    _in(tab, ana)
    if slept == "signed in":
        wake = _sleep(tab)
    _sign_out(page)
    _settled(page)
    if slept == "on the sign-in screen":
        _settled(tab)
        wake = _sleep(tab)
    _submit(page, ana)
    _in(page, ana)
    page.wait_for_timeout(1000)
    if slept == "on the sign-in screen":
        _out(tab)
    wake()
    tab.wait_for_function("(mine) => typeof authToken !== 'undefined' && authToken === mine", arg=_marker(page),
                          timeout=20000)
    _in(tab, ana)
    _in(page, ana)
    assert errors == []


def _slow_upload(tab: Page, vault, mib=30):
    """An upload under way in ``tab``: every part takes a moment to be sent."""
    def part(route):
        tab.wait_for_timeout(500)
        route.continue_()
    tab.route("**/uploads/*/chunks/*", part)
    tab.evaluate("(id) => openVault(id)", vault["id"])
    tab.wait_for_function("(id) => state.currentVault && state.currentVault.id === id", arg=vault["id"], timeout=10000)
    tab.evaluate("""(mib) => {
        const file = new File([new Uint8Array(mib * 1024 * 1024)], 'film.bin');
        uploadManager.enqueueNamed([{ file, name: file.name }]);
    }""", mib)
    tab.wait_for_function("() => [...uploadManager.items.values()].some((it) => it.received && it.received.size >= 1)",
                          timeout=20000)


def test_a_tab_at_the_back_opens_when_somebody_looks_at_it(page: Page, ana, errors):
    """Every open tab loaded its page at the moment of the sign-in, and the tab in front waited behind them all."""
    _sign_in(page, ana)
    tabs = [_another(page, AT_THE_BACK) for _ in range(2)]
    for tab in tabs:
        _in(tab, ana)
    # And one that is still opening when the session ends: it keeps the page it has, the others get a new one.
    late, held = page.context.new_page(), []
    late.add_init_script(AT_THE_BACK)
    late.route("**/permissions/users/*", lambda route: held.append(route))
    with late.expect_request("**/permissions/users/*"):
        late.goto("/")
    _sign_out(page)
    for tab in tabs:
        _settled(tab)
    _out(late)
    late.unroute("**/permissions/users/*")
    tabs.append(late)
    pages_asked = []
    for tab in tabs:
        tab.on("request", lambda request: pages_asked.append(request.url) if request.is_navigation_request() else None)
    _out(page)
    _submit(page, ana)
    _in(page, ana)
    page.wait_for_timeout(2000)
    assert pages_asked == [], "a tab nobody looks at loaded its page"
    for number, tab in enumerate(tabs, 1):
        _out(tab)
        tab.evaluate(SHOW_IT)
        _in(tab, ana)
        assert len(pages_asked) == number, pages_asked
    assert errors == []


def test_the_same_person_s_second_sign_in_takes_no_tab_and_no_upload_away(page: Page, admin, ana, errors):
    """The second step of a sign-in begun in one tab is finished after another tab has signed in."""
    client = admin.clone_anonymous()
    client.login(ana["_username"], ana["_password"])
    vault = client.create_vault(name=unique("upload"))
    secret, codes = enroll_totp(ana, client)
    page.goto("/")
    _out(page)
    late = _another(page)
    _out(late)
    _submit(late, ana)
    expect(late.locator("#sf-code-input")).to_be_visible(timeout=10000)
    _submit(page, ana)
    page.fill("#sf-code-input", _totp_next(secret))
    page.click("#login-second-factor button")
    _in(page, ana)
    expect(late.locator("#sf-code-input")).to_be_visible()     # what is under way there is left alone
    _slow_upload(page, vault)
    before = _marker(page)

    late.get_by_role("button", name="Use a recovery code instead").click()
    late.fill("#sf-code-input", codes[0])
    late.click("#login-second-factor button")
    _in(late, ana)
    page.wait_for_function("(old) => authToken && authToken !== old", arg=before, timeout=15000)
    assert _marker(page) == _marker(late)
    page.wait_for_function("() => { const all = [...uploadManager.items.values()]; "
                           "return !all.length || all.every((it) => it.status === 'done'); }", timeout=60000)
    names = page.evaluate("async (id) => { const l = await apiRequest(`/vaults/${id}/files`); "
                          "return (Array.isArray(l) ? l : l.items || l.files).map((f) => f.name || f.filename); }",
                          vault["id"])
    assert "film.bin" in names
    _in(page, ana)
    _in(late, ana)
    # What the first tab keeps is the new sign-in's now: a reload finds its place, and what vaults gave.
    # Mutation: it stays the old one's (session-watch.js, keepFor): caught.
    page.evaluate("""() => { VaultReceipts.take('some-vault', { open: 'o', open_seconds: 3600, hours: 12,
        stored: 'given before', stored_seconds: 3600 }); }""")
    page.reload()
    _in(page, ana)
    page.wait_for_function("(id) => state.currentVault && state.currentVault.id === id", arg=vault["id"],
                           timeout=15000)
    assert page.evaluate("() => VaultReceipts.stored('some-vault')") == "given before"
    assert errors == []


ASKS_THE_SESSION = "**/users/me"
STILL = "This browser is still signed in."


def _load_unanswered(tab: Page, status=502, headers=None):
    """What the page asks of its session gets no answer of the vault until the route is taken away."""
    tab.route(ASKS_THE_SESSION, lambda route: route.abort("connectionreset") if status is None else route.fulfill(
        status=status, headers={"Content-Type": "text/html", **(headers or {})}, body="Bad gateway"))
    tab.goto("/")
    _out(tab)


# A browser may show a tab what another has stored a moment after it has brought it the other's message: Firefox does,
# by up to 0.3 seconds on a busy computer. Here every browser does, and by half a second.
SHOWN_LATE = """(() => {
    const own = Storage.prototype.getItem;
    let old = null;                                              // what this tab is still shown
    const behind = [];
    Storage.prototype.getItem = function (key) {
        return old && this === window.localStorage && old.has(key) ? old.get(key) : own.call(this, key); };
    window.addEventListener('storage', (e) => { if (old) { e.stopImmediatePropagation(); behind.push(e); } }, true);
    const shown = () => {
        old = null;
        behind.splice(0).forEach(({ key, oldValue, newValue }) => window.dispatchEvent(new StorageEvent('storage',
            { key, oldValue, newValue, storageArea: window.localStorage })));
    };
    window.__channels = ['dockvault-sign-in', 'dockvault-sign-out'].map((name) => new BroadcastChannel(name));
    window.__channels.forEach((channel) => { channel.onmessage = (e) => {
        if (old && ['signed-in', 'renewed'].includes(e.data && e.data.type)) setTimeout(shown, 500); }; });
    window.__fromNowOn = () => {                                 // and what the tab asks meanwhile is refused
        old = new Map(['authToken', 'dv_sign_in_over'].map((key) => [key, own.call(window.localStorage, key)]));
        setInterval(() => { if (authToken) apiRequest('/users/me', { silent: true }).catch(() => {}); }, 50);
    };
})()"""


# Not the one it had: the next one, or none.
ANOTHER_MARKER = "(old) => typeof authToken !== 'undefined' && authToken !== old"


@pytest.mark.parametrize("how", ["signs in again", "stays signed in"])
def test_a_tab_carries_on_though_it_is_shown_late_what_another_has_stored(page: Page, ana, errors, how):
    """The session the tab holds has ended on the server, what it asks meanwhile is refused, and the marker of the new
    one cannot be read yet: it waits for it, and nobody is told that their session has ended."""
    page.add_init_script(SHOWN_LATE)
    _sign_in(page, ana)
    before = _marker(page)
    if how == "signs in again":
        other = page.context.new_page()
        _load_unanswered(other)
        other.unroute(ASKS_THE_SESSION)
        page.evaluate("() => window.__fromNowOn()")
        _submit(other, ana)
        _in(other, ana)
    else:
        other = _another(page)
        _in(other, ana)
        page.evaluate("() => Live.nobody()")         # whoever works in either tab is not asked
        other.evaluate("() => { Live.nobody(); SessionWatch.armAt(Date.now() + 60500); }")
        expect(other.locator("#session-stay")).to_be_visible(timeout=5000)
        page.evaluate("() => window.__fromNowOn()")
        other.click("#session-stay")
    other.wait_for_function(ANOTHER_MARKER, arg=before, timeout=15000)
    page.wait_for_function(ANOTHER_MARKER, arg=before, timeout=15000)
    page.wait_for_timeout(1500)                                  # a tab that signs out is replaced by now
    _in(page, ana)
    assert _marker(page) == _marker(other)
    _in(other, ana)
    assert errors == []


def test_a_tab_that_could_not_check_its_sign_in_takes_nothing_from_the_others(page: Page, admin, ana, errors):
    """Opened while the vault restarts, a tab shows the sign-in screen. Signing in there carries the session on, as it
    does on any tab beside a signed-in one: the other tab stays the page it was, its upload included."""
    client = admin.clone_anonymous()
    client.login(ana["_username"], ana["_password"])
    vault = client.create_vault(name=unique("upload"))
    _sign_in(page, ana)
    _slow_upload(page, vault)
    before = _marker(page)
    page.evaluate("() => { window.__same = true; }")
    tab = page.context.new_page()
    _load_unanswered(tab, headers={"Retry-After": "120"})
    assert tab.evaluate("() => localStorage.getItem('authToken')") == before
    tab.unroute(ASKS_THE_SESSION)
    _submit(tab, ana)
    _in(tab, ana)
    page.wait_for_function("(old) => authToken && authToken !== old", arg=before, timeout=15000)
    page.wait_for_function("() => { const all = [...uploadManager.items.values()]; "
                           "return !all.length || all.every((it) => it.status === 'done'); }", timeout=60000)
    assert page.evaluate("() => window.__same") is True, "the other tab was replaced"
    _in(page, ana)
    assert _marker(page) == _marker(tab)
    assert errors == []


@pytest.mark.parametrize("status", [429, 500, 502, 503, None],
                         ids=["429", "500", "502", "a-proxys-503", "no-connection"])
def test_a_tab_that_could_not_check_its_sign_in_says_so_and_opens_once_the_vault_answers(page: Page, ana, errors,
                                                                                          status):
    """Nobody has signed out, and a sign-in screen without a word would look as if somebody had."""
    _sign_in(page, ana)
    tab = page.context.new_page()
    _load_unanswered(tab, status)
    expect(tab.locator("#login-still-text")).to_have_text("The vault did not answer. " + STILL)
    expect(tab.get_by_role("button", name="Try again")).to_be_visible()
    expect(tab.locator("#login-form").get_by_role("button", name="Sign out")).to_be_visible()
    tab.wait_for_timeout(4000)                                 # it has asked again by now, and got no answer
    expect(tab.locator("#login-still-text")).to_have_text("The vault did not answer. " + STILL)
    _out(tab)
    tab.unroute(ASKS_THE_SESSION)
    _in(tab, ana)                                              # by itself
    _in(page, ana)
    assert errors == []


def test_try_again_on_that_screen_asks_at_once_and_says_what_came_of_it(page: Page, ana, errors):
    _sign_in(page, ana)
    tab = page.context.new_page()
    _load_unanswered(tab, headers={"Retry-After": "120"})      # so it asks nothing by itself for now
    tab.click("#login-still-again")
    expect(tab.locator("#login-still-text")).to_have_text("The vault still does not answer. " + STILL)
    tab.unroute(ASKS_THE_SESSION)
    tab.click("#login-still-again")
    _in(tab, ana)
    assert errors == []


def _until_ended(tab: Page, session):
    for _ in range(50):
        if session.answer() == 401:
            return
        tab.wait_for_timeout(200)
    raise AssertionError("the session was not ended on the server")


def test_sign_out_on_that_screen_ends_the_session_in_every_tab(page: Page, ana, errors):
    _sign_in(page, ana)
    held = tab_session(page)
    assert held.answer() == 200
    tab = page.context.new_page()
    _load_unanswered(tab, headers={"Retry-After": "120"})
    tab.click("#login-still-out")
    expect(tab.locator("#login-still")).to_be_hidden()
    _settled(page)                                             # the other tab is told
    _until_ended(tab, held)
    _settled(tab)
    assert tab.evaluate("() => localStorage.getItem('authToken')") is None
    tab.reload()
    _out(tab)
    expect(tab.locator("#login-still")).to_be_hidden()
    assert errors == []


@pytest.mark.parametrize("whose", ["their own", "another person's"])
def test_sign_out_in_a_tab_that_slept_says_who_is_still_signed_in(page: Page, admin, ana, errors, whose):
    """The tab missed a sign-out and a sign-in in another tab, and "Sign out" in it leaves the newer session: the
    sign-in screen says so to the same person, or a reload would open the vault against what they think. Nothing is
    said of another person's, and nothing once it has ended. The notices turned on here go with a session that goes on
    as the same person's, and are turned off at another's."""
    then = ana if whose == "their own" else admin.create_user(role="user")
    try:
        _sign_in(page, ana)
        tab = _another(page, SLEEPER)
        _in(tab, ana)
        wake = _sleep(tab)
        _sign_out(page)
        _settled(page)
        _submit(page, then)
        _in(page, then)
        newer = tab_session(page)
        page.evaluate("(id) => localStorage.setItem('dockvault.push.owner', id)", ana["id"])     # turned on by then
        wake(WAKE_ON_SIGN_OUT)
        _settled(tab)
        kept = ana["id"] if then is ana else None
        assert tab.evaluate("() => localStorage.getItem('dockvault.push.owner')") == kept
        said = tab.locator("#login-error")
        if then is ana:
            expect(said).to_have_text("You are still signed in in another tab.")
            expect(said).to_be_visible()
        tab.wait_for_timeout(1500)                             # in which a call would come, or a message
        _in(page, then)
        assert newer.answer() == 200
        assert tab.evaluate("() => localStorage.getItem('authToken')") == newer.marker
        _out(tab)
        if then is ana:
            expect(said).to_be_visible()
            _sign_out(page)
        expect(said).to_be_hidden()
        assert errors == []
    finally:
        if then is not ana:
            admin.delete_user(then["id"])


def test_a_tab_that_wakes_before_the_network_is_back_waits_for_it(page: Page, ana, errors):
    _sign_in(page, ana)
    tab = _another(page)
    _in(tab, ana)
    _sign_out(page)
    _settled(page)
    _settled(tab)
    tab.route("**/*", lambda route: route.abort("internetdisconnected"))      # this tab's own way out
    tab.evaluate("() => { window.__same = true; }")
    _submit(page, ana)
    _in(page, ana)
    tab.wait_for_timeout(4000)                                 # longer than it waits before it asks again
    assert tab.evaluate("() => window.__same") is True, "the tab left the sign-in screen without the network"
    _out(tab)
    tab.unroute("**/*")
    _in(tab, ana)
    assert errors == []


def test_a_provider_s_sign_in_opens_the_other_tabs_too(page: Page, base_url, ana, errors):
    _sign_in(page, ana)
    tab = _another(page)
    _in(tab, ana)
    _sign_out(page)
    _settled(page)
    _settled(tab)
    stand = Stand(page, base_url)
    stand.finish_answer = lambda: (200, page_sign_in(page, ana))
    page.goto("/")
    page.locator("#sso-sign-in .sso-sign-in-btn").first.click()
    _in(page, ana)
    _in(tab, ana)
    assert _marker(page) == _marker(tab)
    assert errors == []


@pytest.mark.only_browser("chromium")
def test_a_passkey_opens_the_other_tabs_too(page: Page, ana, authenticator, errors):  # noqa: F811
    page.add_init_script(NO_OFFER)
    _sign_in(page, ana)
    _add_first_passkey(page, ana["_password"], "This computer")
    _close_account(page)
    tab = _another(page, NO_OFFER)
    _in(tab, ana)
    _sign_out(page)
    _settled(page)
    _settled(tab)
    page.click("#passkey-sign-in-btn")
    _in(page, ana)
    _in(tab, ana)
    assert _marker(page) == _marker(tab)
    assert errors == []


def test_another_account_opens_nobody_else_s_tab(page: Page, admin, ana, errors):
    ben = admin.create_user(role="user")
    try:
        _sign_in(page, ana)
        tab = _another(page)
        _in(tab, ana)
        _sign_out(page)
        _settled(page)
        _settled(tab)
        _submit(page, ben)
        _in(page, ben)
        tab.wait_for_timeout(2500)
        _out(tab)
        assert _marker(tab) is None
        # Ana signs in there: Ben's tab is signed out, and says why, and does not open as Ana by itself.
        _submit(tab, ana)
        _in(tab, ana)
        page.evaluate("() => { if (authToken) apiRequest('/users/me').catch(() => {}); }")
        _settled(page)
        page.wait_for_timeout(2500)
        _out(page)
        _in(tab, ana)
    finally:
        admin.delete_user(ben["id"])
    assert errors == []


def test_a_temporary_credential_is_another_person(page: Page, admin, ana, errors):
    if personal():
        pytest.skip("a personal deployment gives out no temporary credentials")
    client = admin.clone_anonymous()
    client.login(ana["_username"], ana["_password"])
    made = client.post("/auth/temp-credentials", json={"note": unique("tabs")})
    assert made.status_code == 200, made.text
    guest = {"_username": made.json()["temp_username"], "_password": made.json()["credential"]}
    _sign_in(page, ana)
    tab = _another(page)
    _in(tab, ana)
    _sign_out(page)
    _settled(page)
    _settled(tab)
    _submit(page, guest)
    _in(page)
    tab.wait_for_timeout(2500)
    _out(tab)
    _submit(tab, ana)                                          # and the other way round
    _in(tab, ana)
    page.evaluate("() => { if (authToken) apiRequest('/users/me').catch(() => {}); }")
    _settled(page)
    page.wait_for_timeout(2500)
    _out(page)
    assert errors == []
