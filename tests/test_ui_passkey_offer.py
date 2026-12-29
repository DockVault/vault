"""The offer of a passkey after a sign-in (static/js/passkey-offer.js) in a browser, against a running vault, with
Chromium's virtual authenticator as the device's own fingerprint reader, and a software one in the other browsers
(tests/_webauthn_page_reader.py): the card is taken with one press, and the password alone goes on signing in on a
browser that has no passkey; who and what gets no card; what the card waits for, and that it does not come under a hand
that is on its way; "Not now" and "Don't ask again" on a second device; and under Your account the same with one press,
the choice when a passkey is added by hand, and the switch beside each.

Needs the vault at a localhost address that is its configured address, as tests/test_ui_passkeys.py does.
PASSKEY_OFFER_SHOTS names a folder for pictures of the card, when set."""
import json
import os
import re

import pytest
from playwright.sync_api import Page, expect

from _account_window import show_tab
from _sf_helpers import enrolled_admin, step_up_receipt
from _ui_hand_over import mark_old, wait_new_page
from _webauthn_page_reader import knows_passkeys, session
from conftest import ADMIN_SURFACE_URL, ApiClient, BASE_URL, as_one_that_never_set_one_up, personal
from test_ui_accessibility import _findings, _said
from test_ui_e2e import _gen_ssh_pubkey
from test_ui_passkeys import (NO_OFFER, _a_stack_where_a_passkey_can_be_made,          # noqa: F401 -- fixtures
                              _add_first_passkey, _answer_prompt, _open_account, _sign_out, authenticator,
                              no_offer)
from test_ui_password_rule_on_admin_forms import _login, _open_users
from _users_ui import search_users

pytestmark = pytest.mark.ui

CARD = "#passkey-offer"
SHOTS = os.environ.get("PASSKEY_OFFER_SHOTS")
LATER = 4000            # longer than the card takes to come
SETTLED = 800           # it takes no press in its first moment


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


def _sign_in(page: Page, user):
    """Sign in with the password, and press nothing after it: the card would wait for the next sign-in."""
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _comes(page: Page):
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    page.wait_for_timeout(SETTLED)


def _take(page: Page):
    _comes(page)
    page.click("#passkey-offer-set-up")
    expect(page.locator(CARD)).to_be_hidden(timeout=10000)


def _another_browser(browser, **more):
    """A second device: a browser that shares nothing with the first, and has no fingerprint reader."""
    context = browser.new_context(**{"base_url": BASE_URL, "ignore_https_errors": True, **more})
    knows_passkeys(context)
    context.add_init_script(NO_OFFER)
    return context


def _an_administrators_browser(browser):
    """The same, at the address where the administration's pages are."""
    return _another_browser(browser, base_url=ADMIN_SURFACE_URL if personal() else BASE_URL)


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
    page.wait_for_timeout(SETTLED)
    page.focus("#passkey-offer-set-up")
    page.keyboard.press("Enter")
    expect(page.locator(CARD)).to_be_hidden(timeout=10000)
    expect(page.locator(".toast-container")).to_contain_text('Next time press "Sign in with a passkey".')
    assert page.evaluate("document.activeElement.id") == "profile-btn"            # the button that was pressed is gone
    # Neither the password nor a name was asked for: the ticket went in their place.
    assert len(sent) == 1 and set(sent[0]) == {"offer_ticket"} and page.locator("#confirm-modal.active").count() == 0
    # Your account: it is there, it is not asked for, and it is no second factor.
    _open_account(page)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1)
    expect(row.locator(".passkey-asked input")).not_to_be_checked()
    expect(row).to_contain_text(re.compile("computer|Mac"))           # by the system the browser says it runs on
    expect(row.locator(".passkey-this-device")).to_have_text("This device")
    expect(page.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is off.")
    _sign_out(page)
    # Next time: one touch, with no name and no password. From then on that button stands first here.
    expect(page.locator("#passkey-sign-in-btn")).to_be_visible(timeout=8000)
    _shot(page, "sign-in-page-with-one-made")
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _sign_out(page)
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


def _remove_the_passkey(page: Page):
    """What a person confirms for their own account also where there is no SFTP, and so no SSH key to add."""
    _open_account(page)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1, timeout=10000)
    row.get_by_role("button", name="Remove").click()
    page.click("#confirm-modal-confirm-btn")
    window = page.locator("#stepup-modal.active")
    expect(window).to_be_visible(timeout=10000)
    return window


def _a_touch_is_enough_without_ssh_keys(page: Page, browser, user):
    """The same as with an SSH key, at each side: the passkey removed with a touch where it is, and with the password
    where it is not."""
    _sign_in(page, user)
    _take(page)
    window = _remove_the_passkey(page)
    expect(window).to_contain_text("Or with your password:")
    page.click("#stepup-passkey-alone")
    expect(window).to_have_count(0, timeout=10000)
    expect(page.locator("#us-passkeys-body .passkey-row")).to_have_count(0, timeout=10000)
    page.keyboard.press("Escape")
    _sign_out(page)
    _sign_in(page, user)
    _take(page)
    other = _another_browser(browser)
    try:
        second = other.new_page()
        _sign_in(second, user)
        window = _remove_the_passkey(second)
        expect(second.locator("#stepup-password-input")).to_be_focused(timeout=5000)
        expect(window).to_contain_text("Or with a passkey alone:")
        second.keyboard.type(user["_password"])
        second.keyboard.press("Enter")
        expect(window).to_have_count(0, timeout=10000)
        expect(second.locator("#us-passkeys-body .passkey-row")).to_have_count(0, timeout=10000)
    finally:
        other.close()


def test_a_touch_is_enough_for_what_the_person_does_for_their_own_account(page: Page, browser, no_offer, authenticator,
                                                                         person, admin):
    user = person()
    if personal():
        _a_touch_is_enough_without_ssh_keys(page, browser, user)
        return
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
        cdp = session(page)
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
    _comes(page)
    with page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/passkeys/offer")) as answered:
        page.click("#passkey-offer-never")
    assert answered.value.json() == {"kept": "never"}
    expect(page.locator(CARD)).to_be_hidden()
    expect(page.locator(".toast-container")).to_contain_text("You can set one up any time under Your account, Passkeys.")
    other = _another_browser(browser)
    try:
        second = other.new_page()
        cdp = session(second)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True}})
        with second.expect_response(lambda r: r.request.method == "POST" and r.url.endswith("/passkeys/offer")) as said:
            _sign_in(second, user)
        assert said.value.json() == {"offer": False}
        second.wait_for_timeout(LATER)
        expect(second.locator(CARD)).to_be_hidden()
        # It is there, as it said, with one press and the password.
        _open_account(second)
        _shot(second, "account-set-up-this-device")
        second.click("#us-passkey-here")
        _answer_prompt(second, user["_password"])
        row = second.locator("#us-passkeys-body .passkey-row")
        expect(row).to_have_count(1, timeout=10000)
        expect(row.locator(".passkey-asked input")).not_to_be_checked()
        expect(row.locator(".passkey-this-device")).to_have_count(1)
        expect(second.locator("#us-passkey-here")).to_have_count(0)                      # this device has one now
        expect(second.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is off.")
    finally:
        other.close()


def _one_touch_leads(page):
    """Out, in with one touch, and out again: the button is the first one here from then on."""
    _sign_out(page)
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _sign_out(page)
    expect(page.locator(".login-actions .btn").first).to_have_id("passkey-sign-in-btn")


def test_the_next_person_in_the_same_browser_is_offered_one_too(page: Page, no_offer, authenticator, person):
    _sign_in(page, person())
    _take(page)
    _one_touch_leads(page)
    _sign_in(page, person())
    expect(page.locator(CARD)).to_be_visible(timeout=10000)
    _sign_out(page)
    # The first person's passkey is still there, but it was not them who signed in last.
    first = page.locator(".login-actions .btn").first
    expect(page.locator("#passkey-sign-in-btn")).to_be_visible(timeout=8000)
    expect(first).to_have_id("login-submit")
    expect(first).to_have_class(re.compile(r"\bbtn-primary\b"))


def test_a_passkey_removed_on_another_device_no_longer_leads_and_another_is_offered(
        page: Page, browser, no_offer, authenticator, person):
    """The mislaid laptop, found again: its button was refused at every press and stood first for good, and the card stayed
    away because this browser was believed to hold a passkey."""
    user = person()
    _sign_in(page, user)
    _take(page)
    _one_touch_leads(page)
    other = _another_browser(browser)
    try:
        second = other.new_page()
        _sign_in(second, user)
        _open_account(second)
        second.locator("#us-passkeys-body .passkey-row").get_by_role("button", name="Remove").click()
        expect(second.locator("#confirm-modal.active")).to_be_visible(timeout=8000)
        second.click("#confirm-modal-confirm-btn")
        second.fill("#stepup-password-input", user["_password"])
        second.keyboard.press("Enter")
        expect(second.locator("#us-passkeys-body .passkey-row")).to_have_count(0, timeout=10000)
    finally:
        other.close()
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#login-error")).to_contain_text("That passkey was not accepted.", timeout=10000)
    first = page.locator(".login-actions .btn").first
    expect(first).to_have_id("login-submit")
    expect(first).to_have_class(re.compile(r"\bbtn-primary\b"))
    assert page.evaluate("document.activeElement.id") == "passkey-sign-in-btn"     # it moved past the one that was pressed
    _sign_in(page, user)
    expect(page.locator(CARD)).to_be_visible(timeout=10000)


def test_not_now_puts_it_away_for_this_sign_in_and_the_next(page: Page, no_offer, authenticator, person):
    user = person()
    _sign_in(page, user)
    _comes(page)
    page.focus("#passkey-offer-not-now")
    page.keyboard.press("Enter")
    expect(page.locator(CARD)).to_be_hidden()
    assert page.evaluate("document.activeElement.id") == "profile-btn"
    # No other ask takes its place, also not after the page is loaded again.
    expect(page.locator("#key-line")).to_be_hidden()
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(LATER)
    expect(page.locator("#key-line")).to_be_hidden()
    expect(page.locator(CARD)).to_be_hidden()
    _sign_out(page)
    _sign_in(page, user)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()


def test_whoever_is_at_work_already_is_asked_at_the_next_sign_in(page: Page, no_offer, authenticator, person):
    """The card moves the page down, and on a phone its buttons would stand where a thumb was about to press."""
    user, told = person(), []
    page.on("request", lambda r: told.append(r.method) if r.url.endswith("/passkeys/offer") else None)
    _sign_in(page, user)
    page.mouse.click(5, 300)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()
    assert "PUT" not in told                                # it was not shown, and does not count as shown
    _sign_out(page)
    _sign_in(page, user)
    expect(page.locator(CARD)).to_be_visible(timeout=10000)


def test_it_waits_for_a_call_a_dialog_and_the_tour_and_a_reload_does_not_bring_it(
        page: Page, no_offer, authenticator, person):
    user = person()
    # A call (its window, small or large, is one element of the page) that rings and goes on.
    page.add_init_script("""addEventListener('DOMContentLoaded', () => { if (window.name === 'over') return;
        const call = document.createElement('div'); call.id = 'a-call'; call.className = 'call-root is-mini';
        document.body.append(call); });""")
    _sign_in(page, user)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()
    page.evaluate("""() => { window.name = 'over'; document.getElementById('confirm-modal').classList.add('active');
        document.getElementById('a-call').remove(); }""")
    page.wait_for_timeout(2500)
    expect(page.locator(CARD)).to_be_hidden()
    page.evaluate("""() => { WelcomeTour.open({ features: {}, first: false });
        document.getElementById('confirm-modal').classList.remove('active'); }""")
    page.wait_for_timeout(2500)
    if page.evaluate("WelcomeTour.isOpen()"):
        expect(page.locator(CARD)).to_be_hidden()
        page.evaluate("WelcomeTour.close()")
    expect(page.locator(CARD)).to_be_visible(timeout=5000)
    expect(page.locator("#key-line")).to_be_hidden()                         # one ask at a time
    # Loaded again, the page asks for nothing it was given already.
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()


def test_it_does_not_come_over_an_open_conversation(page: Page, no_offer, authenticator, person):
    """Somebody opens a link to a chat on a phone and signs in: the card pushed the message field, with the cursor in it,
    off the screen. It waits until the conversation is left. And once it is there, a conversation opened then has its
    message field in view."""
    user, other, told = person(), person(), []
    page.on("request", lambda r: told.append(r.method) if r.url.endswith("/passkeys/offer") else None)
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    chat = client.post("/chat/conversations", json={"people": [other["id"]]}).json()["conversation"]["id"]
    field = "#chats-section .chat-composer textarea"
    in_view = f"() => {{ const r = document.querySelector('{field}').getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }}"
    page.set_viewport_size({"width": 360, "height": 640})
    page.goto("/#chat=" + chat)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator(field)).to_be_visible(timeout=15000)
    page.wait_for_timeout(LATER)
    expect(page.locator(CARD)).to_be_hidden()
    assert page.evaluate(in_view)
    page.evaluate("document.activeElement.blur()")                           # the cursor left it, the conversation is open
    page.wait_for_timeout(2500)
    expect(page.locator(CARD)).to_be_hidden()
    assert told == ["POST"]
    page.evaluate("navigateToSection('dashboard')")
    expect(page.locator(CARD)).to_be_visible(timeout=5000)
    page.evaluate("navigateToSection('chats')")
    expect(page.locator(field)).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    _shot(page, "chat-with-the-card-360")
    assert page.evaluate(in_view)


def test_a_card_above_what_is_in_view_does_not_count_yet(page: Page, no_offer, authenticator, person):
    """On a small or enlarged screen the page may stand lower than its top. Unseen, the card is not "Not now"."""
    user, told = person(), []
    page.on("request", lambda r: told.append(r.method) if r.url.endswith("/passkeys/offer") else None)
    page.set_viewport_size({"width": 320, "height": 256})
    _sign_in(page, user)
    page.evaluate("scrollTo(0, 400)")
    expect(page.locator("#passkey-offer-came")).to_have_text("New at the top of the page: sign in with one touch next time.",
                                                             timeout=10000)
    page.wait_for_timeout(1500)
    assert page.locator(CARD).bounding_box()["y"] < -100 and told == ["POST"]
    with page.expect_request(lambda r: r.method == "PUT" and r.url.endswith("/passkeys/offer")):
        page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(SETTLED)
    page.click("#passkey-offer-not-now")
    expect(page.locator(CARD)).to_be_hidden()
    expect(page.locator("#passkey-offer-came")).to_have_text("")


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


def test_a_passkey_added_by_hand_is_asked_for_only_if_the_person_says_so(page: Page, browser, no_offer, authenticator,
                                                                        person):
    """Beside the password stands whether the next sign-in with it asks for the passkey. Left out, the password alone
    goes on signing in on a device that has none."""
    user = person()
    _sign_in(page, user)
    _open_account(page)
    page.click("#us-passkey-add")
    box = page.locator("#confirm-modal #passkey-ask-input")
    expect(box).to_be_checked(timeout=8000)
    expect(page.locator("#confirm-modal")).to_contain_text("on every device")
    _shot(page, "add-a-passkey")
    problems = _findings(page, "add a passkey", "#confirm-modal .modal-content")
    assert not problems, _said(problems)
    box.uncheck()
    _answer_prompt(page, user["_password"])
    expect(page.locator("#passkey-ask-input")).to_have_count(0)               # not in the window that asks for a name
    _answer_prompt(page, "Laptop")
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1, timeout=10000)
    expect(row.locator(".passkey-asked input")).not_to_be_checked()
    expect(page.locator("#us-passkeys-body .passkey-lost")).to_contain_text("Your password goes on working.")
    other = _another_browser(browser)
    try:
        _sign_in(other.new_page(), user)
    finally:
        other.close()


def _offered_passkey(page: Page, user, label: str):
    """The passkey the card makes for ``user``, named under Your account; its person stays signed in."""
    _sign_in(page, user)
    _take(page)
    _open_account(page)
    row = page.locator("#us-passkeys-body .passkey-row")
    expect(row).to_have_count(1, timeout=10000)
    row.get_by_role("button", name="Rename").click()
    _answer_prompt(page, label)
    expect(row).to_contain_text(label, timeout=10000)


def test_a_new_password_says_which_passkeys_go_on_signing_in(page: Page, browser, no_offer, authenticator, person, admin):
    """Somebody else may have made a passkey with the old password, and a new one does not touch it. Whoever sets a new
    password reads which passkeys go on signing in, by name and day, where they stand: the person on the sign-in screen
    they come to, whoever uses a reset link at its end, and an administrator who sets one."""
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    page.click("#us-password-change")
    for field, text in (("#us-cur-pw", user["_password"]), ("#us-new-pw", "Another-Pass-9x!"),
                        ("#us-new-pw2", "Another-Pass-9x!")):
        page.fill(field, text)
    page.click("#us-password-save")
    note = page.locator("#login-error")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    expect(note).to_contain_text("Your password was changed. Sign in again.", timeout=10000)
    expect(note).to_contain_text(re.compile(r"Your account keeps 1 passkey: .Front desk Mac. \(added on .* 20\d\d\)\. It "
                                            r"still signs you in without the password\. If you do not know it, sign in "
                                            r"and remove it under Your account\."))
    _shot(page, "after-a-new-password")
    # A reset link: the end names it too, and waits for the person.
    link = admin.post(f"/users/{user['id']}/reset-link").json()["reset_link"]
    other = _another_browser(browser)
    try:
        theirs = other.new_page()
        theirs.goto(link)
        theirs.fill("#reset-card-body input[type=password]", "A-Third-Pass-9x!")
        theirs.click("#reset-card-body button[type=submit]")
        expect(theirs.locator("#reset-card-body")).to_contain_text("Front desk Mac", timeout=10000)
        theirs.wait_for_timeout(3500)                                        # it does not leave by itself
        expect(theirs.locator("#reset-card-body")).to_contain_text("It still signs you in without the password.")
        _shot(theirs, "after-a-reset-link")
    finally:
        other.close()


def test_an_administrator_who_sets_a_password_reads_it_too(page: Page, browser, no_offer, authenticator, person,
                                                          admin_creds):
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    other = _an_administrators_browser(browser)
    try:
        theirs = other.new_page()
        _login(theirs, admin_creds)
        _open_users(theirs)
        search_users(theirs, user["_username"])
        theirs.click(f'#users-list .exp-row[data-id="{user["id"]}"] .exp-toggle')
        theirs.click(f'.change-password-btn[data-user-id="{user["id"]}"]')
        for field in ("#change-password-new", "#change-password-confirm"):
            theirs.fill(field, "Another-Pass-9x!")
        theirs.click("#change-password-form button[type=submit]")
        said = theirs.locator(".toast-warning", has_text="Front desk Mac")
        expect(said).to_contain_text("s account keeps 1 passkey:", timeout=15000)
        expect(said).to_contain_text("It signs in without the password.")
        _shot(theirs, "an-administrator-sets-a-password")
    finally:
        other.close()


def _change_password_window(page: Page, user):
    """The administrator's window for a new password of ``user``."""
    _open_users(page)
    search_users(page, user["_username"])
    page.click(f'#users-list .exp-row[data-id="{user["id"]}"] .exp-toggle')
    page.click(f'.change-password-btn[data-user-id="{user["id"]}"]')
    return page.locator("#change-password-modal")


def test_a_new_password_and_the_passkeys_gone_in_one_change(page: Page, browser, no_offer, authenticator, person,
                                                          admin_creds):
    """The password was stolen, and the passkey is a stranger's. An administrator sets a password and removes the
    passkeys in the same window: the stranger's page goes to the sign-in screen, and neither the passkey nor the old
    password opens the account. The window names the passkey, and ticks nothing by itself."""
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    other = _an_administrators_browser(browser)
    try:
        theirs = other.new_page()
        _login(theirs, admin_creds)
        window = _change_password_window(theirs, user)
        asks = window.locator("#change-password-factors")
        expect(asks).to_contain_text("“Front desk Mac” was added in the last 30 days.", timeout=10000)
        expect(asks).to_contain_text("lock the account first. That throws them out at once.")
        box = window.get_by_label("Also remove their passkeys and other second factors")
        expect(box).not_to_be_checked()
        box.check()
        _shot(theirs, "an-administrator-also-removes-the-passkeys")
        for field in ("#change-password-new", "#change-password-confirm"):
            theirs.fill(field, "Another-Pass-9x!")
        theirs.click("#change-password-form button[type=submit]")
        said = theirs.locator(".toast-success", has_text="Password changed.")
        expect(said).to_contain_text("are removed, and every sign-in has ended.", timeout=15000)
        _shot(theirs, "an-administrator-also-removed-the-passkeys")
    finally:
        other.close()
    expect(page.locator("#login-screen")).to_be_visible(timeout=20000)
    page.wait_for_timeout(1500)
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#login-error")).to_contain_text("That passkey was not accepted.", timeout=10000)
    for password, comes_in in ((user["_password"], False), ("Another-Pass-9x!", True)):
        client = ApiClient(BASE_URL)
        answer = client.post("/auth/login", json={"username": user["_username"], "password": password})
        assert (answer.status_code == 200) is comes_in


def test_on_a_phone_the_message_after_a_removal_is_whole_while_its_notice_comes(page: Page, browser, no_offer,
                                                                               authenticator, person):
    """A newer message leaves one line of the one before it on a phone, and the last sentence of this one says what to do
    now. The notice of the removal is in the bell's number and in its list, and does not pop up over it."""
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    other = _another_browser(browser, viewport={"width": 360, "height": 640}, has_touch=True, is_mobile=True)
    try:
        theirs = other.new_page()
        _sign_in(theirs, user)
        _open_account(theirs)
        before = int(theirs.locator("#notif-badge").text_content() or 0)
        theirs.locator("#us-passkeys-body .passkey-row").get_by_role("button", name="Remove").click()
        theirs.click("#confirm-modal-confirm-btn")
        step = theirs.locator("#stepup-modal-body input[type=password]")
        expect(step).to_be_visible(timeout=10000)
        step.fill(user["_password"])
        theirs.locator("#stepup-modal-body .btn-primary").first.click()
        said = theirs.locator(".toast-success .toast-message", has_text="Passkey removed.")
        expect(said).to_contain_text("If somebody else added it, change your password too.", timeout=10000)
        theirs.evaluate("() => loadNotifications()")         # as when the live connection says that one came
        expect(theirs.locator("#notif-badge")).to_have_text(str(before + 1), timeout=10000)
        theirs.wait_for_timeout(500)
        whole = said.evaluate("(m) => { const r = m.getBoundingClientRect(); return m.clientHeight > 20 "
                              "&& m.scrollHeight <= m.clientHeight && r.top >= 0 && r.bottom <= innerHeight; }")
        _shot(theirs, "a-removed-passkey-on-a-phone")
        assert whole, "the message is cut"
        expect(theirs.locator("#toast-container .toast-news")).to_have_count(0)
    finally:
        other.close()
    client = ApiClient(BASE_URL)
    client.login(user["_username"], user["_password"])
    listed = client.get("/notifications?limit=20").json()["notifications"]
    assert "A passkey was removed from your account" in [n["title"] for n in listed]


def test_a_removed_passkey_ends_the_sign_ins_it_made(page: Page, browser, no_offer, authenticator, person):
    """The owner removes a stranger's passkey under Your account. The stranger, signed in with it, is on the sign-in
    screen a moment later; the owner stays where they are. The question says so before, and the message after."""
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    _sign_out(page)
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    other = _another_browser(browser)
    try:
        theirs = other.new_page()
        _sign_in(theirs, user)
        _open_account(theirs)
        row = theirs.locator("#us-passkeys-body .passkey-row")
        expect(row).to_contain_text("Front desk Mac", timeout=10000)
        row.get_by_role("button", name="Remove").click()
        expect(theirs.locator("#confirm-modal")).to_contain_text("Whoever signed in with it is signed out. You stay "
                                                                 "signed in here.")
        _shot(theirs, "removing-a-passkey-ends-its-sign-ins")
        theirs.click("#confirm-modal-confirm-btn")
        step = theirs.locator("#stepup-modal-body input[type=password]")
        expect(step).to_be_visible(timeout=10000)
        step.fill(user["_password"])
        theirs.locator("#stepup-modal-body .btn-primary").first.click()
        expect(theirs.locator(".toast-success", has_text="Whoever was signed in with it is signed out. If somebody "
                                                         "else added it, change your password too.")
               ).to_be_visible(timeout=10000)
        _shot(theirs, "a-removed-passkey-ended-its-sign-ins")
        expect(page.locator("#login-screen")).to_be_visible(timeout=20000)
        theirs.reload()
        expect(theirs.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    finally:
        other.close()


def test_whoever_is_asked_for_a_strangers_passkey_reads_whom_to_tell(page: Page, browser, no_offer, authenticator,
                                                                    person, admin):
    """A second factor is asked for, and the stranger's passkey became it. The owner still has one page open. Before a
    new password there it says that the next sign-in asks for the passkey, and whom to tell; so does the sign-in screen
    after it, and the step that asks for a passkey says who can help whoever has none."""
    user = person()
    _offered_passkey(page, user, "Front desk Mac")
    other = _another_browser(browser)
    boss, client, _secret, codes = enrolled_admin(admin)        # a change of this rule asks for a second factor
    before = list(admin.get("/settings").json().get("mfa_required_user_ids") or [])

    def rule(ids):
        client.put("/settings", json={"mfa_required_user_ids": ids}, headers={"X-Second-Factor": step_up_receipt(
            client, action="account.second_factor", recovery_codes=codes)}).raise_for_status()
    try:
        theirs = other.new_page()
        _sign_in(theirs, user)
        rule([*before, user["id"]])
        _sign_out(page)
        page.click("#passkey-sign-in-btn")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        theirs.reload()
        expect(theirs.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        _open_account(theirs)
        theirs.click("#us-password-change")
        line = theirs.locator("#us-password-passkeys")
        expect(line).to_contain_text("A new password signs you out, and the next sign-in asks for it. If it is not "
                                     "yours, tell an administrator at once, before you change the password.",
                                     timeout=10000)
        _shot(theirs, "before-a-new-password-that-stops-at-a-passkey")
        for field, text in (("#us-cur-pw", user["_password"]), ("#us-new-pw", "Another-Pass-9x!"),
                            ("#us-new-pw2", "Another-Pass-9x!")):
            theirs.fill(field, text)
        mark_old(theirs)
        theirs.click("#us-password-save")
        wait_new_page(theirs)                                   # what is typed on the page that ends goes with it
        note = theirs.locator("#login-error")
        expect(note).to_contain_text("The next sign-in asks for it. If it is not yours, tell an administrator at once.",
                                     timeout=15000)
        _shot(theirs, "after-a-new-password-that-stops-at-a-passkey")
        theirs.fill("#username", user["_username"])
        theirs.fill("#password", "Another-Pass-9x!")
        theirs.click("#login-form button[type=submit]")
        expect(theirs.locator("#sf-passkey-lost")).to_contain_text(
            "Ask an administrator, or whoever runs this vault, to reset your second factor. Never added one? Then "
            "somebody else may know your password: ask for a new password too.", timeout=15000)
        _shot(theirs, "the-sign-in-that-stops-at-a-passkey")
    finally:
        rule(before)
        admin.delete_user(boss["id"])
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
