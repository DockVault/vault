"""Very many people open the vault from one network at once, and the server refuses some of what their pages ask.

The sign-in form is there all the same, and the buttons for a passkey and for the organisation's sign-in come by
themselves, without a reload and without a word that was typed being lost. An invitation says why it waits. The refusals
are stood in for; what is counted, and how, is tests/test_an_office_signs_in.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui

POLICY = {"login_identifier": "username", "signup_enabled": False, "password_reset_enabled": False,
          "methods": {"passkeys": True, "origin": None, "providers": [
              {"id": "11111111-1111-4111-8111-111111111111", "label": "Contoso", "kind": "oidc", "icon": "generic",
               "order": 1}]}}
REFUSED = {"detail": "Rate limit exceeded. Please try again later.", "retry_after": 1}


def _refuse_first(page: Page, pattern, answers, asked, **then):
    def answer(route):
        asked.append(route.request.url)
        if len(asked) <= answers:
            route.fulfill(status=429, headers={"Retry-After": "1"}, json=REFUSED)
        elif then:
            route.fulfill(status=200, **then)
        else:
            route.continue_()
    page.route(pattern, answer)


@pytest.mark.parametrize("password", ["shown", "link"])
def test_the_buttons_come_by_themselves_and_what_was_typed_stays(page: Page, password):
    page.add_init_script("Math.random = () => 0;")      # no spread over the seconds
    asked = {name: [] for name in ("auth/policy", "features", "info", "branding")}
    policy = {**POLICY, "methods": {**POLICY["methods"], "password": password}}
    _refuse_first(page, "**/auth/policy", 2, asked["auth/policy"], json=policy)
    for name in ("features", "info", "branding"):
        _refuse_first(page, re.compile(rf"^https?://[^/]+/{name}$"), 1, asked[name])
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => { window.__thisPage = true; }")
    expect(page.locator("#passkey-sign-in-btn")).to_be_hidden()
    page.locator("#username").press_sequentially("ada")
    page.locator("#password").press_sequentially("half a pass")
    expect(page.get_by_role("button", name="Contoso")).to_be_visible(timeout=10000)
    # WebKit built for Linux has no passkeys, and then the page rightly offers none.
    passkeys = page.evaluate("() => !!(window.PublicKeyCredential && navigator.credentials)")
    expect(page.locator("#passkey-sign-in-btn")).to_be_visible(visible=passkeys)
    assert page.evaluate("() => window.__thisPage") is True, "the page was loaded again"
    # Where the organisation keeps the password behind a link, the form stays under the person who is typing in it.
    expect(page.locator("#password")).to_be_visible()
    expect(page.locator("#password")).to_be_focused()
    assert page.input_value("#username") == "ada" and page.input_value("#password") == "half a pass"
    page.wait_for_timeout(1500)
    assert {name: len(urls) for name, urls in asked.items()} == {
        "auth/policy": 3, "features": 2, "info": 2, "branding": 2}


def test_an_invitation_that_was_not_looked_at_is_not_called_invalid(page: Page):
    asked = []
    page.add_init_script("Math.random = () => 0;")
    _refuse_first(page, "**/invites/a-token", 1, asked, json={
        "username": "ada", "email": None, "email_required": False, "password_policy": {}, "providers": []})
    page.goto("/?invite=a-token")
    card = page.locator("#invite-card-body")
    expect(card).to_contain_text("Many people are opening invitations from your network right now. "
                                 "This page tries again by itself in about 1 second.")
    expect(card).not_to_contain_text("invalid or has expired")
    expect(card.get_by_role("button", name="Create account")).to_be_visible(timeout=10000)
    assert len(asked) == 2
