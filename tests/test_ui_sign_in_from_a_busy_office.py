"""The sign-in form when the limit on an address's sign-ins is reached, in a real browser: it says that it waits, and
signs in by itself with what was typed. A passkey pressed meanwhile takes the sign-in over."""
import json

import pytest
from playwright.sync_api import Page, expect

from test_ui_an_office_opens_the_page import POLICY

pytestmark = pytest.mark.ui


def test_the_form_waits_and_signs_in_by_itself(page: Page, admin, admin_creds):
    page.add_init_script("Math.random = () => 0.1;")            # the page's own spread: two seconds of its twenty
    sent = []

    def busy_once(route):
        sent.append(route.request.post_data_json["username"])
        if len(sent) > 1:
            # To the suite's own route on a personal vault: it answers with a code of the authenticator that ``admin``,
            # signed in before, has set up there.
            return route.fallback()
        return route.fulfill(status=429, headers={"Retry-After": "1"}, content_type="application/json", body=json.dumps(
            {"detail": "Many sign-ins are coming from your network at the moment.", "retry_after": 1}))

    page.route("**/auth/login", busy_once)
    page.goto("/")
    page.fill("#username", admin_creds["username"])
    page.fill("#password", admin_creds["password"])
    page.click("#login-form button[type=submit]")
    said = page.locator("#login-error")
    expect(said).to_contain_text("This page tries again by itself in about 3 seconds.")
    expect(said).to_have_class("alert alert-info mt-md")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=20000)
    assert sent == [admin_creds["username"]] * 2


def test_a_passkey_pressed_while_the_form_waits_takes_the_sign_in_over(page: Page):
    page.add_init_script("Math.random = () => 0;")
    sent = {"password": 0, "passkey": 0}

    def busy(route):
        sent["password"] += 1
        route.fulfill(status=503, headers={"Retry-After": "3"}, json={"detail": "Busy.", "reason": "busy"})

    def no_passkey(route):
        sent["passkey"] += 1
        route.fulfill(status=403, json={"detail": "No passkey sign-in at the moment."})

    page.route("**/auth/policy", lambda route: route.fulfill(json=POLICY))
    page.route("**/auth/login", busy)
    page.route("**/auth/passkeys/sign-in/options", no_passkey)
    page.goto("/")
    if not page.evaluate("() => !!(window.PublicKeyCredential && navigator.credentials)"):
        pytest.skip("this browser has no passkeys")
    said, button = page.locator("#login-error"), page.locator("#passkey-sign-in-btn")
    page.fill("#username", "ada")
    page.fill("#password", "a password")
    page.click("#login-form button[type=submit]")
    expect(said).to_contain_text("This page tries again by itself in about 3 seconds.")
    button.click()
    expect(said).to_have_text("No passkey sign-in at the moment.")
    expect(said).to_have_class("alert alert-error mt-md")
    page.wait_for_timeout(4000)
    assert sent == {"password": 1, "passkey": 1}, "the password was sent again, though a passkey was chosen"
    expect(said).to_have_text("No passkey sign-in at the moment.")
    page.click("#login-form button[type=submit]")                   # and the form works as before
    expect(said).to_contain_text("This page tries again by itself in about 3 seconds.")
    assert sent == {"password": 2, "passkey": 1}
