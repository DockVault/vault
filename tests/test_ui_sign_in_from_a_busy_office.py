"""The sign-in form when the limit on an address's sign-ins is reached, in a real browser: it says that it waits, and
signs in by itself with what was typed."""
import json

import pytest
from playwright.sync_api import Page, expect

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
