"""Notices on this device, in a real browser (static/js/push.js, static/js/download-sw.js).

The browser's push service is not reached: PushManager's subscribe and getSubscription are replaced on the page (by
an init script) with stand-ins that hand the page a push address of a real push service's form and keys of a real
P-256 point, and keep what they gave in localStorage, so a page put in place of another sees the same subscription.
The service worker is the vault's own, registered by the page; the permission to show notices is the browser's own,
given to the test's context.

  * turning notices on from the account menu: the page asks with the vault's public key, through the one worker of
    the origin (/download-sw.js, scope "/"), and the server keeps that address for this person;
  * the sign-out: the page turns the subscription off in the browser, and the server deletes it with the session;
  * a shared computer: a browser whose subscription was given for another account turns it off at the next sign-in,
    and sends nothing to the server for it;
  * a push delivered to the vault's worker (as DevTools delivers one) is shown as the notice the server sent.
"""
import base64
import json
import os
import time
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from playwright.sync_api import expect

from _account_change_helpers import psql
from _call_keyed import V1
from _ui_hand_over import replaced, sign_in_on_the_tab, sign_out
from conftest import ApiClient, BASE_URL, unique
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on

# In a Chromium started here (see notices_browser), whichever browser the run is for: another's run leaves them out.
pytestmark = [pytest.mark.ui, pytest.mark.only_browser("chromium")]


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


P256 = _b64(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
    serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
AUTH = _b64(os.urandom(16))

FAKE_PUSH = r"""(() => {
  const KEY = '__fake_push';
  const read = () => { try { return JSON.parse(localStorage.getItem(KEY) || '{}'); } catch (e) { return {}; } };
  const write = (s) => localStorage.setItem(KEY, JSON.stringify(s));
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_')
      .replace(/=+$/, '');
  const unb64 = (t) => { const s = t.replace(/-/g, '+').replace(/_/g, '/');
      const r = atob(s + '='.repeat((4 - s.length % 4) % 4)); return Uint8Array.from(r, (c) => c.charCodeAt(0)).buffer; };
  const made = (s) => s.sub ? {
    endpoint: s.sub.endpoint,
    options: { userVisibleOnly: true, applicationServerKey: unb64(s.sub.key) },
    toJSON() { return { endpoint: s.sub.endpoint, keys: { p256dh: '__P256__', auth: '__AUTH__' } }; },
    async unsubscribe() {
      // A push service slow to answer (Firefox waits for its reply): '__fake_push_slow' milliseconds.
      const slow = Number(localStorage.getItem('__fake_push_slow') || 0);
      if (slow) await new Promise((r) => setTimeout(r, slow));
      const now = read(); now.sub = null; now.unsubscribed = (now.unsubscribed || 0) + 1; write(now); return true; },
  } : null;
  PushManager.prototype.getSubscription = async function () { return made(read()); };
  PushManager.prototype.subscribe = async function (options) {
    const s = read();
    s.sub = { endpoint: 'https://fcm.googleapis.com/fcm/send/' + crypto.randomUUID(),
              key: b64(options.applicationServerKey) };
    s.subscribed = (s.subscribed || 0) + 1;
    s.visible = options.userVisibleOnly === true;
    write(s);
    return made(s);
  };
})();""".replace("__P256__", P256).replace("__AUTH__", AUTH)


@pytest.fixture
def person(admin):
    made = admin.create_user(username=unique("pu"))
    yield made
    try:
        admin.delete_user(made["id"])
    except Exception:  # noqa: BLE001
        pass


@pytest.fixture
def notices_browser(playwright, browser_type_launch_args):
    """Chromium's own build: the headless shell that runs the other browser tests answers every page that notices are
    denied, whatever the context allows, and shows none."""
    args = dict(browser_type_launch_args)
    args.setdefault("channel", "chromium")
    browser = playwright.chromium.launch(**args)
    yield browser
    browser.close()


@pytest.fixture
def tab(notices_browser):
    context = notices_browser.new_context(base_url=BASE_URL, permissions=["notifications"])
    context.add_init_script(FAKE_PUSH)
    errors = []
    page = context.new_page()
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.errors = errors
    yield page
    context.close()


def _fake(page):
    return page.evaluate("() => JSON.parse(localStorage.getItem('__fake_push') || '{}')")


def _endpoints(user_id):
    out = psql(f"SELECT endpoint FROM push_subscriptions WHERE user_id = '{uuid.UUID(str(user_id))}' ORDER BY 1")
    return [line for line in out.splitlines() if line]


def _ended_unasked(user_id):
    """Each device of ``user_id`` with whether a sign-out nobody asked for ended its sign-in: [(endpoint, bool)]."""
    out = psql("SELECT endpoint || ' ' || ended_unasked::text FROM push_subscriptions "
               f"WHERE user_id = '{uuid.UUID(str(user_id))}' ORDER BY 1")
    return [(line.split(" ")[0], line.split(" ")[1] == "true") for line in out.splitlines() if line]


def _worker_registered(page):
    """The vault's one worker, registered as the page registers it (the browser keeps it from an earlier visit)."""
    page.evaluate("""async () => { await navigator.serviceWorker.register('/download-sw.js', { scope: '/' });
                                   await navigator.serviceWorker.ready; }""")


def _until(check, what, seconds=15, page=None):
    """Waits for ``check``. What it reads from Python alone (requests a listener collected) needs a ``page`` to wait
    on: the browser's events reach the test only while it waits for the browser."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = check()
        if got:
            return got
        if page is None:
            time.sleep(0.2)
        else:
            page.wait_for_timeout(200)
    raise AssertionError(what)


def _turn_on(page):
    page.click("#profile-btn")
    item = page.locator("#push-notices-btn")
    expect(item).to_be_visible(timeout=15000)
    item.click()
    dialog = page.locator("#push-notices-modal")
    expect(dialog).to_be_visible()
    device = dialog.get_by_role("checkbox", name="Notices on this device")
    expect(device).to_be_enabled(timeout=15000)
    # Hiding names is the person's choice, open before any device has notices on.
    expect(dialog.get_by_role("checkbox", name="Hide names in notices")).to_be_enabled()
    expect(dialog).to_contain_text("Notices reach this device for up to 24 hours after you sign in on it")
    expect(dialog).to_contain_text("without names once your sign-in has ended. Signing out stops them at once.")
    device.check()
    # The switch is held while the browser is asked, the worker made ready and the server told; the dialog is then
    # drawn again, the switch enabled and on. (The names switch is enabled throughout: it says nothing of this.)
    expect(device).to_be_enabled(timeout=15000)
    expect(device).to_be_checked()
    expect(dialog.get_by_role("checkbox", name="Hide names in notices")).to_be_enabled()


def _sign_out_through_the_menu(page):
    """The person's own sign-out: the dialog closed, then Sign out in the profile menu."""
    page.locator("#push-notices-modal .modal-close").click()
    expect(page.locator("#push-notices-modal")).to_be_hidden()
    with replaced(page):
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")


def test_turning_notices_on_subscribes_through_the_one_worker_and_a_sign_out_turns_them_off(tab, person):
    page = tab
    sign_in_on_the_tab(page, person)
    _turn_on(page)
    fake = _fake(page)
    assert fake["subscribed"] == 1 and fake["visible"] is True
    config = ApiClient(BASE_URL)
    config.login(person["_username"], person["_password"])
    assert fake["sub"]["key"] == config.get("/push/config").json()["key"], "asked with the vault's public key"
    assert _until(lambda: _endpoints(person["id"]) == [fake["sub"]["endpoint"]], "the server keeps the address")
    workers = page.evaluate("""async () => (await navigator.serviceWorker.getRegistrations())
        .map((r) => [r.scope, (r.active || r.waiting || r.installing).scriptURL])""")
    assert workers == [[BASE_URL + "/", BASE_URL + "/download-sw.js"]], workers
    assert page.evaluate("() => localStorage.getItem('dockvault.push.owner')") == str(person["id"])

    _sign_out_through_the_menu(page)
    after = _until(lambda: (lambda f: f if f.get("unsubscribed") else None)(_fake(page)),
                   "the sign-out did not turn the subscription off in the browser")
    assert after["sub"] is None and after["unsubscribed"] == 1
    assert page.evaluate("() => localStorage.getItem('dockvault.push.owner')") is None
    assert _until(lambda: _endpoints(person["id"]) == [], "the server kept the device after the sign-out")
    assert page.errors == []


def test_the_keyboard_stays_on_the_switch_it_pressed(tab, person):
    """The dialog opened with the keyboard on the page behind it: the sound's switch was taken out and put in again as
    the server answered. And a switch that is held while its change is on its way let the keyboard go."""
    page = tab
    sign_in_on_the_tab(page, person)
    page.focus("#profile-btn")
    page.keyboard.press("Enter")
    page.focus("#push-notices-btn")
    page.keyboard.press("Enter")
    dialog = page.locator("#push-notices-modal")
    device = dialog.get_by_role("checkbox", name="Notices on this device")
    expect(device).to_be_enabled(timeout=15000)
    assert page.evaluate("() => document.activeElement === document.querySelector('#push-notices-modal input')"), (
        "the keyboard is not on the first switch of the dialog")
    names = dialog.get_by_role("checkbox", name="Hide names in notices")
    names.focus()
    page.keyboard.press("Space")
    expect(names).to_be_checked()
    expect(names).to_be_enabled(timeout=15000)
    expect(names).to_be_focused()
    device.focus()
    page.keyboard.press("Space")
    _until(lambda: _endpoints(person["id"]), "the device was not kept")
    expect(device).to_be_enabled(timeout=15000)
    expect(device).to_be_checked()
    expect(device).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.locator("#profile-btn")).to_be_focused()
    assert page.errors == []


def test_a_sign_out_nobody_asked_for_keeps_the_subscription_and_the_next_sign_in_gives_it_again(tab, person):
    """A session that ended without the person asking (a refused request, a session that ran out) ends on the server,
    which keeps the device, its notices naming nobody, until the sign-in's renewal limit; the browser keeps its push
    address and its owner: the same person's next sign-in on it gives the address again, with names, without asking
    the browser again."""
    page = tab
    sign_in_on_the_tab(page, person)
    _turn_on(page)
    endpoint = _fake(page)["sub"]["endpoint"]
    assert _until(lambda: _ended_unasked(person["id"]) == [(endpoint, False)], "the server keeps the address")

    sign_out(page)                                   # logout() with no reason: not a sign-out the person asked for
    assert _until(lambda: _ended_unasked(person["id"]) == [(endpoint, True)],
                  "the server did not keep the device, without names, after its session ended")
    kept = _fake(page)
    assert (kept.get("sub") or {}).get("endpoint") == endpoint and "unsubscribed" not in kept, kept
    assert page.evaluate("() => localStorage.getItem('dockvault.push.owner')") == str(person["id"])

    sign_in_on_the_tab(page, person)
    assert _until(lambda: _ended_unasked(person["id"]) == [(endpoint, False)],
                  "the next sign-in did not give the address again")
    again = _fake(page)
    assert again["subscribed"] == 1 and "unsubscribed" not in again, again          # the browser was not asked again
    assert page.errors == []


def test_a_subscription_given_for_another_account_is_turned_off_at_the_next_sign_in(tab, person):
    page = tab
    page.goto("/")
    _worker_registered(page)                       # the last person turned notices on in this browser
    page.evaluate("""() => {
        localStorage.setItem('__fake_push', JSON.stringify({ sub: { endpoint:
            'https://fcm.googleapis.com/fcm/send/the-last-person', key: 'AAAA' } }));
        localStorage.setItem('dockvault.push.owner', 'someone-else');
    }""")
    sign_in_on_the_tab(page, person)
    after = _until(lambda: (lambda f: f if f.get("unsubscribed") else None)(_fake(page)),
                   "the last person's subscription was kept")
    assert after["sub"] is None
    assert page.evaluate("() => localStorage.getItem('dockvault.push.owner')") is None
    assert _endpoints(person["id"]) == []


def test_a_push_to_the_vaults_worker_shows_the_notice_the_server_sent(tab, person):
    page = tab
    # DevTools lists a worker's registration as it is made (not one made before it was asked to list them).
    cdp = page.context.new_cdp_session(page)
    found = []
    cdp.on("ServiceWorker.workerRegistrationUpdated",
           lambda e: found.extend(r for r in e["registrations"] if not r.get("isDeleted")))
    cdp.send("ServiceWorker.enable")
    sign_in_on_the_tab(page, person)
    _worker_registered(page)
    _until(lambda: found, "the worker's registration was not listed")
    (reg,) = {r["registrationId"]: r for r in found if r["scopeURL"] == BASE_URL + "/"}.values()
    cid = str(uuid.uuid4())
    sent = {"v": 1, "kind": "missed", "title": "ada", "body": "Missed call", "tag": f"call-{cid}",
            "url": f"/#chat={cid}", "ring": False, "at": 1790000000000}
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": json.dumps(sent)})
    shown = _until(lambda: _notices(page, "({ title: n.title, body: n.body, tag: n.tag, data: n.data })"),
                   "the worker showed no notice")
    assert shown == [{"title": "ada", "body": "Missed call", "tag": f"call-{cid}",
                      "data": {"url": f"/#chat={cid}", "ring": False, "two": False, "at": 1790000000000,
                               "seq": None, "missed": True}}]
    # A ring answered on another device: the notice under the call's tag is replaced, without a sound.
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": json.dumps(dict(sent, kind="answered",
                                                                           body="Answered on another device"))})
    _until(lambda: _notices(page, "[n.tag, n.body, n.silent]") == [[f"call-{cid}", "Answered on another device", True]],
           "the answer elsewhere did not replace the call's notice quietly")
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": "not json"})
    _until(lambda: len(_notices(page, "n.tag")) == 2, "a push it could not read showed nothing")
    assert ["notice", "New notice", "Open the vault to see it."] in _notices(page, "[n.tag, n.title, n.body]")


def test_a_ring_becomes_a_missed_call_that_alerts_once_and_a_late_ring_does_not_ring(tab, person):
    page = tab
    cdp = page.context.new_cdp_session(page)
    found = []
    cdp.on("ServiceWorker.workerRegistrationUpdated",
           lambda e: found.extend(r for r in e["registrations"] if not r.get("isDeleted")))
    cdp.send("ServiceWorker.enable")
    sign_in_on_the_tab(page, person)
    _worker_registered(page)
    _until(lambda: found, "the worker's registration was not listed")
    (reg,) = {r["registrationId"]: r for r in found if r["scopeURL"] == BASE_URL + "/"}.values()
    how = "[n.tag, n.body, n.renotify, n.requireInteraction, n.silent === true]"

    def sent(call, kind, body):
        cdp.send("ServiceWorker.deliverPushMessage", {
            "origin": BASE_URL, "registrationId": reg["registrationId"],
            "data": json.dumps({"v": 1, "kind": kind, "title": "ada", "body": body, "tag": f"call-{call}",
                                "url": f"/#chat={call}", "ring": kind == "ring", "at": 1790000000000})})
    first, late = str(uuid.uuid4()), str(uuid.uuid4())
    sent(first, "ring", "Incoming call")
    _until(lambda: _notices(page, how) == [[f"call-{first}", "Incoming call", True, True, False]], "it did not ring")
    sent(first, "missed", "Missed call")
    _until(lambda: _notices(page, how) == [[f"call-{first}", "Missed call", True, False, False]],
           "the ring did not become a missed call that alerts")
    # The phone was out of reach: the end of the other call comes before its ring.
    sent(late, "missed", "Missed call")
    _until(lambda: len(_notices(page, "n.tag")) == 2, "the second missed call was not shown")
    sent(late, "ring", "Incoming call")
    _until(lambda: [f"call-{late}", "Missed call", False, False, True] in _notices(page, how),
           "a ring that came after the end was not shown as the end, quietly")
    assert not [n for n in _notices(page, how) if n[1] == "Incoming call"]


def _listed_worker(page, cdp_found):
    _until(lambda: cdp_found, "the worker's registration was not listed")
    (reg,) = {r["registrationId"]: r for r in cdp_found if r["scopeURL"] == BASE_URL + "/"}.values()
    return reg["registrationId"]


def _notices(page, each):
    """``each`` (JavaScript, of a notice ``n``) of every notice the browser shows. Asked for in the turn the vault's
    worker and pages take: a browser asked while it puts one up forgets that one (tests/test_push_one_at_a_time.py)."""
    return page.evaluate("""async () => (await navigator.locks.request('dockvault.notices',
        async () => (await navigator.serviceWorker.ready).getNotifications())).map((n) => %s)""" % each)


def _shown(page):
    return _notices(page, "[n.tag, n.body]")


def test_a_sign_out_the_person_asked_for_leaves_no_notice_shown_even_while_the_push_service_is_slow(tab, person):
    """The notices the browser shows are closed before the page is replaced, also when the push service takes long to
    answer the turning off: the page waits a short while at most, and the next person sees none of them."""
    page = tab
    cdp = page.context.new_cdp_session(page)
    found = []
    cdp.on("ServiceWorker.workerRegistrationUpdated",
           lambda e: found.extend(r for r in e["registrations"] if not r.get("isDeleted")))
    cdp.send("ServiceWorker.enable")
    sign_in_on_the_tab(page, person)
    _turn_on(page)
    registration = _listed_worker(page, found)
    cid = str(uuid.uuid4())
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": registration,
                                                   "data": json.dumps({"v": 1, "kind": "message", "title": "ada",
                                                                       "body": "New message", "tag": f"chat-{cid}",
                                                                       "url": f"/#chat={cid}", "ring": False})})
    _until(lambda: _shown(page) == [[f"chat-{cid}", "New message"]], "the worker showed no notice")
    page.evaluate("() => localStorage.setItem('__fake_push_slow', '8000')")
    started = time.monotonic()
    _sign_out_through_the_menu(page)
    assert time.monotonic() - started < 6, "the page waited on the push service"
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    assert _shown(page) == [], "a notice of the person who signed out is still shown"
    assert page.errors == []


def test_a_ring_the_page_declines_or_learns_has_ended_leaves_no_ringing_notice(tab, person, admin, calls_on):
    """A phone that showed the ring as a notice, and whose person then takes the call in the page (declines it here,
    or the page learns it stopped ringing): the ringing notice of that call is closed, and no other (a missed call's
    notice shown before it stays)."""
    page = tab
    ada = admin.create_user(username=unique("ada"))
    try:
        caller = ApiClient(BASE_URL)
        caller.login(ada["_username"], ada["_password"])
        cid = caller.post("/chat/conversations", json={"people": [person["id"]]}).json()["conversation"]["id"]
        cdp = page.context.new_cdp_session(page)
        found = []
        cdp.on("ServiceWorker.workerRegistrationUpdated",
               lambda e: found.extend(r for r in e["registrations"] if not r.get("isDeleted")))
        cdp.send("ServiceWorker.enable")
        sign_in_on_the_tab(page, person)
        page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
        _worker_registered(page)
        registration = _listed_worker(page, found)

        def ring(kind="ring", body="Incoming call"):
            r = caller.post(f"/chat/conversations/{cid}/calls",
                            json={"kind": "audio", "device": "uiPushTabAAAAAAA", "media": V1})
            assert r.status_code == 200, r.text
            call = r.json()["call"]["id"]
            expect(page.locator(".call-incoming")).to_have_count(1, timeout=10000)
            cdp.send("ServiceWorker.deliverPushMessage", {
                "origin": BASE_URL, "registrationId": registration,
                "data": json.dumps({"v": 1, "kind": kind, "title": ada["_username"], "body": body,
                                    "tag": f"call-{call}", "url": f"/#chat={cid}", "ring": True})})
            _until(lambda: [f"call-{call}", body] in _shown(page), "the worker showed no ring")
            return call

        # The caller ends it first (a decline makes them wait a moment before calling again).
        first = ring()
        assert caller.post(f"/chat/calls/{first}/end", json={"device": "uiPushTabAAAAAAA"}).status_code == 200
        expect(page.locator(".call-incoming")).to_have_count(0, timeout=10000)
        _until(lambda: _shown(page) == [], "the ring that stopped is still shown")
        cdp.send("ServiceWorker.deliverPushMessage", {
            "origin": BASE_URL, "registrationId": registration,
            "data": json.dumps({"v": 1, "kind": "missed", "title": ada["_username"], "body": "Missed call",
                                "tag": f"call-{first}", "url": f"/#chat={cid}", "ring": False})})
        missed = [[f"call-{first}", "Missed call"]]
        _until(lambda: _shown(page) == missed, "the missed call was not shown")

        second = ring()
        page.locator(".call-incoming").get_by_role("button", name="Decline").click()
        _until(lambda: _shown(page) == missed, "the ring the page declined is still shown")
        page.wait_for_timeout(1500)
        assert _shown(page) == missed and first != second
        assert page.errors == []
    finally:
        try:
            admin.delete_user(ada["id"])
        except Exception:  # noqa: BLE001
            pass
