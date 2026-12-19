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
from _ui_hand_over import sign_in_on_the_tab, sign_out
from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.ui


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
    async unsubscribe() { const now = read(); now.sub = null; now.unsubscribed = (now.unsubscribed || 0) + 1;
                          write(now); return true; },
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


def _worker_registered(page):
    """The vault's one worker, registered as the page registers it (the browser keeps it from an earlier visit)."""
    page.evaluate("""async () => { await navigator.serviceWorker.register('/download-sw.js', { scope: '/' });
                                   await navigator.serviceWorker.ready; }""")


def _until(check, what, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        got = check()
        if got:
            return got
        time.sleep(0.2)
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
    expect(dialog).to_contain_text("Notices reach this device while you stay signed in on it")
    device.check()
    # The switch is held while the browser is asked, the worker made ready and the server told; the dialog is then
    # drawn again, the switch enabled and on. (The names switch is enabled throughout: it says nothing of this.)
    expect(device).to_be_enabled(timeout=15000)
    expect(device).to_be_checked()
    expect(dialog.get_by_role("checkbox", name="Hide names in notices")).to_be_enabled()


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

    sign_out(page)
    after = _until(lambda: (lambda f: f if f.get("unsubscribed") else None)(_fake(page)),
                   "the sign-out did not turn the subscription off in the browser")
    assert after["sub"] is None and after["unsubscribed"] == 1
    assert page.evaluate("() => localStorage.getItem('dockvault.push.owner')") is None
    assert _until(lambda: _endpoints(person["id"]) == [], "the server kept the device after the sign-out")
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
            "url": f"/#chat={cid}", "ring": False}
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": json.dumps(sent)})
    shown = _until(lambda: page.evaluate("""async () => (await (await navigator.serviceWorker.ready).getNotifications())
        .map((n) => ({ title: n.title, body: n.body, tag: n.tag, data: n.data }))"""),
        "the worker showed no notice")
    assert shown == [{"title": "ada", "body": "Missed call", "tag": f"call-{cid}", "data": {"url": f"/#chat={cid}"}}]
    # A ring answered on another device: the notice under the call's tag is replaced, without a sound.
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": json.dumps(dict(sent, kind="answered",
                                                                           body="Answered on another device"))})
    _until(lambda: page.evaluate("""async () => (await (await navigator.serviceWorker.ready).getNotifications())
        .map((n) => [n.tag, n.body, n.silent])""") == [[f"call-{cid}", "Answered on another device", True]],
           "the answer elsewhere did not replace the call's notice quietly")
    cdp.send("ServiceWorker.deliverPushMessage", {"origin": BASE_URL, "registrationId": reg["registrationId"],
                                                   "data": "not json"})
    _until(lambda: len(page.evaluate("async () => (await (await navigator.serviceWorker.ready).getNotifications())"
                                     ".map((n) => n.tag)")) == 2, "a push it could not read showed nothing")
    tags = page.evaluate("async () => (await (await navigator.serviceWorker.ready).getNotifications()).map((n) => "
                         "[n.tag, n.title, n.body])")
    assert ["notice", "New notice", "Open the vault to see it."] in tags
