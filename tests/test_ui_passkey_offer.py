"""The offer of a passkey after a sign-in (static/js/passkey-offer.js) in a browser, against a running vault, with
Chromium's virtual authenticator as the device's own fingerprint reader: the card is taken with one press, and the
password alone goes on signing in on a browser that has no passkey; who and what gets no card; what the card waits
for; "Not now" and "Don't ask again" on a second device; and the switch beside the key under Your account.

Needs the vault at a localhost address that is its configured address, as tests/test_ui_passkeys.py does.
PASSKEY_OFFER_SHOTS names a folder for pictures of the card, when set."""
import json
import os
import re

import pytest
from playwright.sync_api import Page, expect

from _account_window import show_tab
from conftest import ApiClient, BASE_URL, as_one_that_never_set_one_up
from test_ui_accessibility import _findings, _said
from test_ui_e2e import _gen_ssh_pubkey
from test_ui_passkeys import (NO_OFFER, _a_stack_where_a_passkey_can_be_made,          # noqa: F401 -- fixtures
                              _add_first_passkey, _answer_prompt, _close_account, _open_account, _sign_out,
                              authenticator, no_offer)

pytestmark = pytest.mark.ui

CARD = "#passkey-offer"
SHOTS = os.environ.get("PASSKEY_OFFER_SHOTS")
LATER = 4000            # longer than the card takes to come


def _set_offer(admin, value):
    """The setting, changed by an administrator of its own (one account may ask for ten step-ups in five minutes)."""
    account = admin.create_user(role="admin")
    try:
        client = ApiClient(BASE_URL)
        client.login(account["_username"], account["_password"])
        step = client.post("/auth/second-factor/step-up", json={
            "action": "admin.webauthn.write", "method": "password", "code": account["_password"]})
        assert step.status_code == 200, step.text
        put = client.put("/settings/sign-in/passkey_offer", json={"value": value},
                         headers={"X-Second-Factor": step.json()["receipt"]})
        assert put.status_code == 200, put.text
    finally:
        admin.delete_user(account["id"])


@pytest.fixture(scope="module", autouse=True)
def _offered(admin):
    """Passkeys are offered while this file runs, whatever the vault said before (a new one offers them)."""
    rows = {row["key"]: row for row in admin.get("/settings/sign-in").json()["settings"]}
    before = rows["passkey_offer"]["value"]
    if before is not True:
        _set_offer(admin, True)
    yield
    if before is not True:
        _set_offer(admin, before)


@pytest.fixture
def person(admin):
    made = []

    def make(role="user"):
        made.append(admin.create_user(role=role))
        if role == "admin":
            as_one_that_never_set_one_up(made[-1]["_username"])
        return made[-1]
    yield make
    for p in made:
        admin.delete_user(p["id"])


def _sign_in(page: Page, user, *, line=True):
    """Sign in with the password. The encryption key's line, which the card waits for, is put away (``line``: leave
    it to the test)."""
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    if line:
        _put_the_line_away(page)


def _put_the_line_away(page: Page):
    page.wait_for_timeout(700)
    if page.locator("#key-line-not-now").is_visible():
        page.click("#key-line-not-now")


def _take(page: Page):
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    page.click("#passkey-offer-set-up")
    expect(page.locator(CARD)).to_be_hidden(timeout=10000)


def _another_browser(browser, **more):
    """A second device: a browser that shares nothing with the first, and has no fingerprint reader."""
    context = browser.new_context(base_url=BASE_URL, ignore_https_errors=True, **more)
    context.add_init_script(NO_OFFER)
    return context


def _shot(page: Page, name: str):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(400)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def test_one_press_sets_it_up_and_the_password_alone_still_signs_in_elsewhere(
        page: Page, browser, no_offer, authenticator, person):
    user, sent = person(), []
    page.on("request", lambda r: sent.append(json.loads(r.post_data or "null"))
            if r.url.endswith("/passkeys/register/options") else None)
    _sign_in(page, user)
    card = page.get_by_role("region", name="Sign in with one touch next time")
    expect(card).to_be_visible(timeout=10000)
    expect(card).to_contain_text("Your password still works.")
    page.click("#passkey-offer-set-up")
    expect(page.locator(CARD)).to_be_hidden(timeout=10000)
    expect(page.locator("body")).to_contain_text('press "Sign in with a passkey" on the sign-in page')
    # Neither the password nor a name was asked for: the ticket went in their place.
    assert len(sent) == 1 and set(sent[0]) == {"offer_ticket"} and page.locator("#confirm-modal.active").count() == 0
    # Your account: it is there, it is not asked for, and it is no second factor.
    _open_account(page)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1)
    expect(row.locator(".passkey-asked input")).not_to_be_checked()
    expect(page.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is off.")
    _sign_out(page)
    # Next time: one touch, with no name and no password, and that button stands first.
    first = page.locator(".login-actions .btn").first
    expect(first).to_have_id("passkey-sign-in-btn")
    expect(first).to_have_class(re.compile(r"\bbtn-primary\b"))
    expect(page.locator("#login-submit")).to_have_class(re.compile(r"\bbtn-secondary\b"))
    _shot(page, "sign-in-page-after")
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    # On a device without it: the password, and nothing after it. No card there either: it could make none.
    other = _another_browser(browser)
    try:
        second = other.new_page()
        _sign_in(second, user)
        expect(second.locator("#login-second-factor")).to_be_hidden()
        second.wait_for_timeout(LATER)
        expect(second.locator(CARD)).to_be_hidden()
    finally:
        other.close()


def _add_an_ssh_key(page: Page, name: str):
    page.click("#profile-btn")
    page.click("#settings-btn")
    show_tab(page, "sftp")
    page.fill("#us-ssh-name", name)
    page.fill("#us-ssh-public", _gen_ssh_pubkey())
    page.click("#us-ssh-add")
    window = page.locator("#stepup-modal.active")
    expect(window).to_be_visible(timeout=10000)
    return window


def test_a_touch_is_enough_for_what_the_person_does_for_their_own_account(page: Page, browser, no_offer, authenticator,
                                                                         person, admin):
    user = person()
    _sign_in(page, user)
    _take(page)
    window = _add_an_ssh_key(page, "laptop")
    expect(window).to_contain_text("Or with your password:")
    page.click("#stepup-passkey-alone")
    expect(window).to_have_count(0, timeout=10000)
    expect(page.locator("#user-settings-modal .ssh-key-item")).to_have_count(1, timeout=10000)
    # On a device without the passkey: the cursor in the password, as it always was. Typed, Enter, done.
    other = _another_browser(browser)
    try:
        second = other.new_page()
        _sign_in(second, user)
        window = _add_an_ssh_key(second, "phone")
        expect(second.locator("#stepup-password-input")).to_be_focused(timeout=5000)
        expect(window).to_contain_text("Or with a passkey alone:")
        _shot(second, "step-up-on-another-device")
        second.keyboard.type(user["_password"])
        second.keyboard.press("Enter")
        expect(window).to_have_count(0, timeout=10000)
        expect(second.locator("#user-settings-modal .ssh-key-item")).to_have_count(2, timeout=10000)
    finally:
        other.close()
    assert sorted(k["name"] for k in admin.get(f"/users/{user['id']}/ssh-keys").json()) == ["laptop", "phone"]


def test_no_card_for_an_administrator(page: Page, no_offer, authenticator, person):
    _sign_in(page, person("admin"))
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()


@pytest.mark.parametrize("reader", ["none", "a key on a cable"])
def test_no_card_on_a_device_that_does_not_check_its_owner_itself(page: Page, no_offer, person, reader):
    asked = []
    page.on("request", lambda r: asked.append(r.method) if r.url.endswith("/passkeys/offer") else None)
    if reader == "a key on a cable":
        cdp = page.context.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "usb", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True}})
    _sign_in(page, person())
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()
    assert asked == []


def test_dont_ask_again_holds_on_another_device(page: Page, browser, no_offer, authenticator, person):
    user = person()
    _sign_in(page, user)
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    with page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/passkeys/offer")) as answered:
        page.click("#passkey-offer-never")
    assert answered.value.json() == {"kept": "never"}
    expect(page.locator(CARD)).to_be_hidden()
    other = _another_browser(browser)
    try:
        second = other.new_page()
        cdp = other.new_cdp_session(second)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True}})
        with second.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/passkeys/offer")) as said:
            _sign_in(second, user)
        assert said.value.json() == {"offer": False}
        second.wait_for_timeout(LATER)
        expect(second.locator(CARD)).to_be_hidden()
    finally:
        other.close()


def test_not_now_puts_it_away_for_this_sign_in_and_the_next(page: Page, no_offer, authenticator, person):
    user = person()
    _sign_in(page, user)
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    page.focus("#passkey-offer-not-now")
    page.keyboard.press("Enter")
    expect(page.locator(CARD)).to_be_hidden()
    assert page.evaluate("document.activeElement.id") == "profile-btn"
    _sign_out(page)
    _sign_in(page, user)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()


def test_it_waits_for_the_line_a_dialog_a_call_and_the_tour_and_a_reload_does_not_bring_it(
        page: Page, no_offer, authenticator, person):
    user = person()
    _sign_in(page, user, line=False)
    if page.locator("#key-line").is_visible():
        page.wait_for_timeout(LATER)
        expect(page.locator(CARD)).to_be_hidden()
    # A call (its window, small or large, is one element of the page) that rings and goes on.
    page.evaluate("""() => { const call = document.createElement('div'); call.id = 'a-call';
        call.className = 'call-root is-mini'; document.body.append(call); }""")
    _put_the_line_away(page)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()
    _open_account(page)
    page.evaluate("document.getElementById('a-call').remove()")
    page.wait_for_timeout(2500)
    expect(page.locator(CARD)).to_be_hidden()
    _close_account(page)
    page.evaluate("WelcomeTour.open({ features: {}, first: false })")
    page.wait_for_timeout(2500)
    if page.evaluate("WelcomeTour.isOpen()"):
        expect(page.locator(CARD)).to_be_hidden()
        page.evaluate("WelcomeTour.close()")
    expect(page.locator(CARD)).to_be_visible(timeout=5000)
    # Loaded again, the page asks for nothing it was given already.
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()


def test_the_switch_beside_the_key(page: Page, browser, no_offer, authenticator, person):
    """A key from the offer cannot be asked for while it is all there is: a lost device would lock the person out. With
    a key that is asked for, turning it off takes a touch, and from then on the password signs in alone."""
    user = person()
    _sign_in(page, user)
    _take(page)
    _open_account(page)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row.locator(".passkey-asked input")).to_be_disabled()
    expect(row.locator(".passkey-asked-stays")).to_contain_text("second passkey first")
    # A person whose key was added under Your account, as every key was before.
    page.evaluate("localStorage.clear()")
    _sign_out(page)
    older = person()
    _sign_in(page, older)
    if page.locator(CARD).is_visible():
        page.click("#passkey-offer-not-now")
    _add_first_passkey(page, older["_password"], "Laptop")
    box = page.locator("#us-passkeys-body .passkey-asked input")
    expect(box).to_be_checked()
    expect(page.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is on (passkey).")
    box.click()
    expect(page.locator("#stepup-modal.active")).to_be_visible(timeout=10000)
    page.click("#stepup-passkey-btn")
    expect(page.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is off.", timeout=10000)
    expect(page.locator("#us-passkeys-body .passkey-asked input")).not_to_be_checked()
    other = _another_browser(browser)
    try:
        second = other.new_page()
        _sign_in(second, older)
    finally:
        other.close()


@pytest.mark.parametrize("skin", ["v2", "v1"])
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_the_card_reads_well_and_covers_nothing(page: Page, no_offer, authenticator, person, skin, theme):
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
    page.set_viewport_size({"width": 1280, "height": 800})
    _sign_in(page, person())
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    assert page.evaluate("document.activeElement.closest('#passkey-offer')") is None      # it takes no focus
    problems = _findings(page, "passkey offer", CARD)
    assert not problems, _said(problems)
    for width, height in ((1280, 800), (390, 844)):
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(300)
        at = page.evaluate("""() => { const box = (s) => { const r = document.querySelector(s).getBoundingClientRect();
            return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, height: r.height }; };
            return { card: box('#passkey-offer'), bar: box('.navbar'), page: box('.app-layout'),
                     wide: document.documentElement.scrollWidth, window: innerWidth,
                     told: getComputedStyle(document.documentElement).getPropertyValue('--key-line-height').trim(),
                     buttons: [...document.querySelectorAll('#passkey-offer button')].map((b) => {
                         const r = b.getBoundingClientRect(); return [r.left, r.right, r.height]; }) }; }""")
        assert at["bar"]["bottom"] <= at["card"]["top"] + 1 and at["card"]["bottom"] <= at["page"]["top"] + 1, at
        assert at["wide"] <= at["window"], at
        assert abs(float(at["told"][:-2]) - at["card"]["height"]) <= 1, at
        assert all(0 <= left and right <= width and tall >= (38 if width == 390 else 24)
                   for left, right, tall in at["buttons"]), at
        _shot(page, f"card-{skin}-{theme}-{width}")
    if SHOTS and skin == "v2":
        page.set_viewport_size({"width": 1280, "height": 900})
        _take(page)
        _shot(page, f"after-{theme}-1280")
        _open_account(page)
        page.locator("#us-passkeys-section").scroll_into_view_if_needed()
        _shot(page, f"account-{theme}-1280")
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator("#us-passkeys-section").scroll_into_view_if_needed()
        _shot(page, f"account-{theme}-390")
