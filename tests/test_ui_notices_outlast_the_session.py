"""Notices go on after a sign-in has ended by itself, in a real browser (app/core/security.py only_ran_out,
static/js/app.js logout, static/js/push.js).

A person turns notices on, and their session runs out: with the page open to the end, or with no page of the vault
open, the refusal then met at the next visit. The browser keeps the vault's service worker and its push address, whose
notices name nobody by then (app/core/push_notices.py), the look, and the scripts it holds. It keeps nothing else of
the person: what a sign-out by the button leaves, and the id the address was given for.

  * the same person signs in again: the switch stands as they left it, and the server has the same address again;
  * another person signs in: the address of the first is given up;
  * somebody signs in with a temporary credential of the first person, which carries that person's id: the same, with
    the notices shown, and the server deletes the device; so do the notices go where the browser gave the address up.

The push service is not reached (tests/test_ui_push.py's stand-in answers for it); the worker's registration is the
browser's own, which is what the header Clear-Site-Data would end.
"""
import time
from pathlib import Path

import pytest
from playwright.sync_api import expect

from _sf_helpers import put_settings_allowing_longer_sessions
from _ui_hand_over import expect_reason_once, mark_old, sign_in_on_the_tab, wait_replaced
from conftest import ApiClient, BASE_URL, unique
from test_ui_push import FAKE_PUSH, _endpoints, _fake, _sign_out_through_the_menu, _turn_on, _until

pytestmark = pytest.mark.ui

RAN_OUT = "Your session ended because nobody chose to stay signed in. Sign in again."
OWNER = "dockvault.push.owner"
# What of the person is put in the browser before the end, beside what the page itself keeps.
SECRET = "lantern-of-the-first-person"

PLANT = """async (secret) => {
  localStorage.setItem('theme', 'dark');
  VaultReceipts.take('11111111-1111-4111-8111-111111111111',
      { open: secret, open_seconds: 900, hours: 12, stored: secret, stored_seconds: 900 });
  sessionStorage.setItem('dv_nav', JSON.stringify({ section: 'vaults', vault: secret }));
  await zkUploadStore.put({ sessionId: 'left', vaultId: 'v', fileName: secret, blob: new Blob(['x']),
                            createdAt: Date.now() });
  const uploads = (await zkUploadStore.allForVault('v')).length;
  return { uploads, remembered: sessionStorage.getItem('dv_vault_receipts') };
}"""

HELD = """async () => ({
  local: Object.fromEntries(Object.entries(localStorage)),
  session: Object.fromEntries(Object.entries(sessionStorage)),
  uploads: (await zkUploadStore.allForVault('v')).length,
  caches: await caches.keys(),
  name: window.name,
  workers: (await navigator.serviceWorker.getRegistrations())
      .map((r) => (r.active || r.waiting || r.installing).scriptURL),
})"""


@pytest.fixture(params=["chromium", "firefox"])
def browser_that_shows_notices(request, playwright, browser_type_launch_args):
    kind = getattr(playwright, request.param)
    if request.param == "chromium":
        # Its own build: the headless shell denies notices whatever the context allows (tests/test_ui_push.py).
        args = {"channel": "chromium", **browser_type_launch_args}
    elif Path(kind.executable_path).exists():
        args = {}
    else:
        pytest.skip(f"Playwright's {request.param} is not installed here")
    browser = kind.launch(**args)
    browser.engine = request.param
    yield browser
    browser.close()


@pytest.fixture
def people(admin):
    made = {who: admin.create_user(username=unique("po")) for who in ("open", "closed", "next")}
    yield made
    for person in made.values():
        try:
            admin.delete_user(person["id"])
        except Exception:  # noqa: BLE001
            pass


def _nothing_of_the_person(held, person, cookies):
    """What the browser holds after the end: the look and the push address's owner, and nothing the person had."""
    assert held["workers"] == [BASE_URL + "/download-sw.js"], held["workers"]
    assert held["local"].get(OWNER) == str(person["id"]) and held["local"].get("theme") == "dark", held["local"]
    assert held["uploads"] == 0 and held["caches"] == [] and held["name"] == "", held
    for kept in ("authToken", "authTokenAt", "authRenewalRefused", "authProofOwed", "currentUser", "userPermissions",
                 "isScopedTemp", "dv_vault_receipts", "dv_nav"):
        assert kept not in held["local"] and kept not in held["session"], kept
    everything = repr(held)
    assert SECRET not in everything and person["_username"] not in everything, everything
    assert [c["name"] for c in cookies if "dv_session" in c["name"]] == [], "the session's cookie is left"


def _loaded_whole(page):
    """How many of the page's scripts and styles came whole, not as "the same as before" (Chromium tells)."""
    return page.evaluate("""() => performance.getEntriesByType('resource')
        .filter((e) => /\\/static\\/(js|css)\\//.test(e.name) && e.transferSize > 1000).map((e) => e.name)""")


def test_notices_and_the_kept_scripts_outlast_a_session_that_ran_out(browser_that_shows_notices, people, admin,
                                                                     admin_creds):
    browser = browser_that_shows_notices
    before = admin.get("/settings").json().get("session_timeout") or 0
    tabs, addresses = {}, {}
    # Two minutes: the question whether to stay comes a minute before the end, and would cover what is pressed here.
    assert admin.put("/settings", json={"session_timeout": 2}).status_code in (200, 204)
    try:
        for how in ("open", "closed"):
            context = browser.new_context(base_url=BASE_URL, permissions=["notifications"])
            # A browser with a route keeps no scripts. The suite's own finishes the sign-in of accounts that hold an
            # authenticator, on a personal deployment; these hold none.
            context.unroute_all(behavior="wait")
            context.add_init_script(FAKE_PUSH)
            page = tabs[how] = context.new_page()
            sign_in_on_the_tab(page, people[how])
            signed_in_at = time.monotonic()
            _turn_on(page)
            page.locator("#push-notices-modal .modal-close").click()
            planted = page.evaluate(PLANT, SECRET)
            assert planted["uploads"] == 1 and SECRET in planted["remembered"], planted
            addresses[how] = _fake(page)["sub"]["endpoint"]
            _until(lambda: _endpoints(people[how]["id"]) == [addresses[how]], "the server keeps the address")
            mark_old(page)
    finally:
        restored = put_settings_allowing_longer_sessions(admin, admin_creds["password"], {"session_timeout": before})
        assert restored.status_code in (200, 204), restored.text
    context = tabs["closed"].context
    tabs["closed"].close()

    # With the page open to the end: nobody answers the question whether to stay.
    page = tabs["open"]
    wait_replaced(page, timeout=150000)
    expect_reason_once(page, RAN_OUT)
    _nothing_of_the_person(page.evaluate(HELD), people["open"], page.context.cookies())
    assert _endpoints(people["open"]["id"]) == [addresses["open"]], "the server gave the address up"
    # Another person signs in there: the first one's address is given up before anything else.
    sign_in_on_the_tab(page, people["next"])
    after = _until(lambda: (lambda f: f if f.get("unsubscribed") else None)(_fake(page)),
                   "the first person's address was kept for the next")
    assert after["sub"] is None and page.evaluate("(k) => localStorage.getItem(k)", OWNER) is None
    assert _endpoints(people["next"]["id"]) == []

    # With no page open: the refusal is met at the next visit, once the second session has run out as well.
    left = signed_in_at + 125 - time.monotonic()
    if left > 0:
        time.sleep(left)
    page = context.new_page()
    refused = []
    page.on("response", lambda r: refused.append(r) if r.status == 401 else None)
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    _until(lambda: page.evaluate("() => localStorage.getItem('authToken')") is None, "the page did not sign out",
           page=page)
    asked = [r for r in refused if r.url.endswith("/users/me")]
    assert asked and "clear-site-data" not in asked[0].all_headers(), [r.url for r in refused]
    _until(lambda: not [c for c in context.cookies() if "dv_session" in c["name"]], "the session's cookie is left",
           page=page)
    held = page.evaluate(HELD)
    _nothing_of_the_person(held, people["closed"], context.cookies())
    page.reload(wait_until="load")
    if browser.engine == "chromium":          # Playwright's Firefox loads every script whole, whatever it holds
        assert _loaded_whole(page) == [], "the scripts the browser held were lost"

    # The same person again: the switch as they left it, and the same address given to the server for this sign-in.
    # Also when they look at once, with the address still on its way: the dialog waits for it.
    on_its_way = []
    page.route("**/push/subscriptions", lambda route: on_its_way.append(route))
    sign_in_on_the_tab(page, people["closed"])
    page.click("#profile-btn")
    page.click("#push-notices-btn")
    dialog = page.locator("#push-notices-modal")
    _until(lambda: on_its_way, "the address was not given again", page=page)
    expect(dialog).to_contain_text("Reading")
    page.wait_for_timeout(500)
    expect(dialog).to_contain_text("Reading")
    on_its_way.pop().continue_()
    device = dialog.get_by_role("checkbox", name="Notices on this device")
    expect(device).to_be_enabled(timeout=15000)
    expect(device).to_be_checked()
    assert _fake(page)["subscribed"] == 1 and _endpoints(people["closed"]["id"]) == [addresses["closed"]]

    # The control: a sign-out by the button leaves the same, but for the address and its owner.
    _sign_out_through_the_menu(page)
    pressed = page.evaluate(HELD)
    assert set(held["local"]) - set(pressed["local"]) == {OWNER}, (sorted(held["local"]), sorted(pressed["local"]))
    assert set(held["session"]) <= set(pressed["session"]), (sorted(held["session"]), sorted(pressed["session"]))


# One that stays until somebody closes it: Chromium puts any other away by itself after half a minute where the system
# has no list of notices. Playwright's Firefox, without a screen, can show none.
SHOW = """async (body) => {
  const reg = await navigator.serviceWorker.ready;
  await reg.showNotification('ada', { body, tag: 'chat-1', requireInteraction: true, data: { url: '/', ring: false } });
}"""
SHOWN = """async () => {
  const reg = await navigator.serviceWorker.getRegistration('/');
  return reg ? (await reg.getNotifications()).map((n) => n.title + ': ' + n.body) : null;
}"""


def _temporary_credential_of(person):
    owner = ApiClient(BASE_URL)
    owner.login(person["_username"], person["_password"])
    made = owner.post("/auth/temp-credentials", json={"validity_minutes": 30})
    assert made.status_code == 200, made.text
    return {"_username": made.json()["temp_username"], "_password": made.json()["credential"]}


def _shows_nothing_of_the_last_person(page):
    _until(lambda: page.evaluate(SHOWN) == [], "a notice of the last person is still on the screen")
    _until(lambda: _fake(page)["sub"] is None, "the last person's push address is still held")
    _until(lambda: page.evaluate("(k) => localStorage.getItem(k)", OWNER) is None, "the last person's id is still kept")


def test_somebody_else_sees_none_of_the_notices_a_session_that_ran_out_left(browser_that_shows_notices, people, admin,
                                                                            admin_creds):
    """The person who signs in next: with a temporary credential of the first person, or with an account of their own in
    a browser that gave the first one's address up by itself."""
    first, other = people["open"], people["closed"]
    left = ["ada: New message"] if browser_that_shows_notices.engine == "chromium" else []
    handed_on = [_temporary_credential_of(first), _temporary_credential_of(first)]
    before = admin.get("/settings").json().get("session_timeout") or 0
    tabs, errors = [], []
    assert admin.put("/settings", json={"session_timeout": 2}).status_code in (200, 204)
    try:
        for person in (first, other):
            context = browser_that_shows_notices.new_context(base_url=BASE_URL, permissions=["notifications"])
            context.add_init_script(FAKE_PUSH)
            page = context.new_page()
            page.on("pageerror", lambda e: errors.append(str(e)))
            sign_in_on_the_tab(page, person)
            _turn_on(page)
            page.locator("#push-notices-modal .modal-close").click()
            if left:
                page.evaluate(SHOW, "New message")
            assert page.evaluate(SHOWN) == left
            mark_old(page)
            tabs.append(page)
    finally:
        restored = put_settings_allowing_longer_sessions(admin, admin_creds["password"], {"session_timeout": before})
        assert restored.status_code in (200, 204), restored.text
    for page, person in zip(tabs, (first, other)):
        wait_replaced(page, timeout=150000)
        assert page.evaluate(SHOWN) == left, "the run-out took the notice from the person's own screen"
        assert page.evaluate("(k) => localStorage.getItem(k)", OWNER) == str(person["id"])
        assert len(_endpoints(person["id"])) == 1

    # Their own temporary credential, twice, each time somebody they gave it to.
    page = tabs[0]
    for credential in handed_on:
        sign_in_on_the_tab(page, credential)
        _shows_nothing_of_the_last_person(page)
        _until(lambda: _endpoints(first["id"]) == [], "the server kept the device of the first person")
        page.click("#profile-btn")
        page.click("#push-notices-btn")
        dialog = page.locator("#push-notices-modal")
        expect(dialog).to_contain_text("A temporary credential cannot turn on notices.")
        expect(dialog.get_by_role("checkbox", name="Notices on this device")).to_have_count(0)
        refused = page.evaluate("() => Push.turnOn().then(() => 'turned on', (e) => e.message)")
        assert refused == "Notices cannot be turned on here."
        assert _fake(page)["subscribed"] == 1 and _endpoints(first["id"]) == []
        _sign_out_through_the_menu(page)

    # The first person again: off, as nobody turned them on for this sign-in, and turned on again as at first.
    sign_in_on_the_tab(page, first)
    page.click("#profile-btn")
    page.click("#push-notices-btn")
    device = page.locator("#push-notices-modal").get_by_role("checkbox", name="Notices on this device")
    expect(device).to_be_enabled(timeout=15000)
    expect(device).not_to_be_checked()
    page.locator("#push-notices-modal .modal-close").click()
    _turn_on(page)
    _until(lambda: _endpoints(first["id"]) == [_fake(page)["sub"]["endpoint"]], "notices did not come on again")

    # The browser gave the other person's address up by itself, and somebody else signs in.
    page = tabs[1]
    page.evaluate("""() => { const fake = JSON.parse(localStorage.getItem('__fake_push'));
                             fake.sub = null; localStorage.setItem('__fake_push', JSON.stringify(fake)); }""")
    sign_in_on_the_tab(page, people["next"])
    _shows_nothing_of_the_last_person(page)
    assert errors == [], errors
