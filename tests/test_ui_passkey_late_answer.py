"""A vault that takes long to answer, and a browser that opens its passkey window only just after a press.

Safari is such a browser. By the time the vault's answer is there, the press is over, and it refuses at once, in the
words it has for a person who cancelled. The page then said nothing at all, however often its button was pressed. Now
it asks for another press, and what the vault answered waits for it: the vault is not asked again, which would take as
long again, and nobody types their password twice (static/js/passkeys.js).

Here every place a passkey is asked for, with a browser that is made to be that strict and a vault that is made slow.
After how long Safari refuses is for a real iPhone and a real Mac to say."""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_passkey_offer import CARD, _comes, _offered, _sign_in, person              # noqa: F401 -- fixtures
from test_ui_passkeys import (_a_stack_where_a_passkey_can_be_made, _add_first_passkey,  # noqa: F401
                              _answer_prompt, _held, _login, _no_stand_in_outlives_its_test, _open_account, _sign_out,
                              _type_the_password, authenticator, fresh_admin, fresh_user, HeldSignIn, no_offer)

pytestmark = pytest.mark.ui

USE = "Press again to use your passkey."
MAKE = "Press again to make your passkey."
ASKED = re.compile(r"/passkeys?/[a-z/-]*options$")

# From here on, on this page: 1.3 seconds until the vault is asked for its options, and no passkey window for a press
# that is more than a second old.
SLOW_AND_STRICT = """() => {
    let pressed = -Infinity;
    for (const kind of ['pointerup', 'click', 'keydown']) {
        window.addEventListener(kind, (e) => { if (e.isTrusted) pressed = performance.now(); }, true);
    }
    const browser = navigator.credentials;
    for (const kind of ['create', 'get']) {
        const opens = browser[kind].bind(browser);
        browser[kind] = async (request) => {
            if (performance.now() - pressed > 1000) {
                throw new DOMException('The operation is not allowed at this time.', 'NotAllowedError');
            }
            return opens(request);
        };
    }
    const send = window.fetch;
    window.fetch = async (where, ...more) => {
        if (/\\/passkeys?\\/[a-z/-]*options$/.test(String(where))) await new Promise((r) => setTimeout(r, 1300));
        return send(where, ...more);
    };
}"""


@pytest.fixture
def asked(page: Page):
    """How often the vault was asked for a passkey's options, from the moment the page is made slow."""
    seen = []
    page.on("request", lambda r: seen.append(r.url) if ASKED.search(r.url) else None)

    def slow():
        page.evaluate(SLOW_AND_STRICT)
        seen.clear()
        return seen
    return slow


def _has_one_and_is_signed_out(page: Page, user):
    _login(page, user["_username"], user["_password"])
    _add_first_passkey(page, user["_password"], "Laptop")
    _sign_out(page)
    expect(page.locator("#passkey-sign-in-btn")).to_be_visible(timeout=8000)


def test_the_sign_in_with_a_passkey(page: Page, no_offer, authenticator, fresh_user, asked):
    _has_one_and_is_signed_out(page, fresh_user)
    times = asked()
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#login-error")).to_have_text(USE, timeout=8000)
    page.click("#passkey-sign-in-btn")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert len(times) == 1, times


def test_the_passkey_after_the_password(page: Page, no_offer, authenticator, fresh_admin, asked):
    _has_one_and_is_signed_out(page, fresh_admin)
    page.fill("#username", fresh_admin["_username"])
    page.fill("#password", fresh_admin["_password"])
    page.click("#login-form button[type=submit]")
    card = page.locator("#login-second-factor")
    button = card.get_by_role("button", name="Use a passkey")
    expect(button).to_be_visible(timeout=10000)
    times = asked()
    button.click()
    expect(card.get_by_role("alert")).to_have_text(USE, timeout=8000)
    button.click()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert len(times) == 1, times


def test_a_passkey_the_role_must_hold(page: Page, no_offer, authenticator, fresh_user, asked):
    held = HeldSignIn(page, fresh_user, first=_held("held-1", enrollment_required=True, enrollment_methods=["passkey"]))
    _type_the_password(page, fresh_user)
    expect(page.locator("#sf-passkey-enroll")).to_be_visible(timeout=8000)
    asked()
    page.click("#sf-passkey-enroll")
    expect(page.locator("#login-second-factor").get_by_role("alert")).to_have_text(MAKE, timeout=8000)
    page.click("#sf-passkey-enroll")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert held.seen == [("login", ""), ("options", "held-1"), ("verify", "held-1")], held.seen


def test_a_passkey_that_confirms_it_is_you(page: Page, no_offer, authenticator, fresh_user, asked):
    _login(page, fresh_user["_username"], fresh_user["_password"])
    _add_first_passkey(page, fresh_user["_password"], "Laptop")
    page.locator("#us-passkeys-body .passkey-row").first.get_by_role("button", name="Remove").click()
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator("#stepup-passkey-btn")).to_be_visible(timeout=8000)
    times = asked()
    page.click("#stepup-passkey-btn")
    expect(page.locator("#stepup-modal").get_by_role("alert")).to_have_text(USE, timeout=8000)
    page.click("#stepup-passkey-btn")
    expect(page.locator("#us-passkeys-body .passkey-row")).to_have_count(0, timeout=10000)
    assert len(times) == 1, times


def test_a_passkey_added_under_your_account(page: Page, no_offer, authenticator, fresh_user, asked):
    _login(page, fresh_user["_username"], fresh_user["_password"])
    _open_account(page)
    times = asked()
    page.click("#us-passkey-add")
    _answer_prompt(page, fresh_user["_password"])
    expect(page.locator(".toast-container")).to_contain_text(MAKE, timeout=8000)
    before = len(times)                     # with the password, and before it to learn that one is needed
    page.click("#us-passkey-add")
    expect(page.locator("#confirm-modal-message")).to_contain_text("A name for this passkey", timeout=8000)
    _answer_prompt(page, "Laptop")
    expect(page.locator("#us-passkeys-body .passkey-row")).to_have_count(1, timeout=10000)
    assert len(times) == before, times


def test_the_card_after_a_sign_in(page: Page, no_offer, authenticator, person, asked):
    _sign_in(page, person())
    _comes(page)
    times = asked()
    page.click("#passkey-offer-set-up")
    expect(page.locator("#passkey-offer-said")).to_have_text(MAKE, timeout=8000)
    page.click("#passkey-offer-set-up")
    expect(page.locator(CARD)).to_be_hidden(timeout=10000)
    expect(page.locator(".toast-container")).to_contain_text('Next time press "Sign in with a passkey".')
    assert len(times) == 1, times


def test_a_passkey_for_this_device_under_your_account(page: Page, no_offer, authenticator, person, asked):
    user = person()
    _sign_in(page, user)
    _comes(page)
    page.click("#passkey-offer-not-now")
    _open_account(page)
    times = asked()
    page.click("#us-passkey-here")
    _answer_prompt(page, user["_password"])
    expect(page.locator(".toast-container")).to_contain_text(MAKE, timeout=8000)
    page.click("#us-passkey-here")
    expect(page.locator("#us-passkeys-body .passkey-row")).to_have_count(1, timeout=10000)
    expect(page.locator("#confirm-modal-input")).to_be_hidden()
    assert len(times) == 1, times
