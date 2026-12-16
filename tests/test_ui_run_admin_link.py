"""Live, in a browser against a running vault: the reset link read from a fragment as the page loads, a fragment link
that reaches a page already loaded, a lost answer to setting the password, and the last screen of a temporary
administrator's reset. The same page code runs offline under Node in tests/test_run_admin_link.py.

A temporary administrator's link works only at the administration during its run, so the done screen that names one
is driven here by answering the page's two requests in the browser with a name of the drawn form; every other test
uses a person's real link."""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _ui_hand_over import sign_in_on_the_tab
from test_ui_sign_in_after_invite_or_reset import _sign_in

pytestmark = pytest.mark.ui

NEW_PW = "RunAdminLink-Passw0rd!42"
DRAWN_NAME = "run-admin-0123456789abcdef0123"
LOST = ("The vault did not answer. Your password may be set already: try signing in with it before you use this link "
        "again.")
GENERIC = "This reset link is invalid or has expired."
NEW_TAB = "Open the link in a new tab."


def _a_link(admin):
    """(a person's account, a reset link's token the server's administrator made for it)."""
    u = admin.create_user(role="user", email=None)
    r = admin.post(f"/users/{u['id']}/reset-link")
    assert r.status_code == 200, r.text
    return u, r.json()["reset_link"].split("?reset=", 1)[1]


def _requests(page: Page):
    """Every request the page makes from now on: (method, url, body)."""
    seen = []
    page.on("request", lambda req: seen.append((req.method, req.url, req.post_data or "")))
    return seen


def test_the_page_reads_the_link_from_a_fragment_at_load(page: Page, admin):
    u, token = _a_link(admin)
    try:
        seen = _requests(page)
        page.goto(f"/#reset={token}")
        expect(page.locator("#reset-screen")).to_be_visible(timeout=10000)
        expect(page.locator("#reset-card-body")).to_contain_text(u["_username"], timeout=10000)
        assert token not in page.url and "#" not in page.url, page.url
        page.fill("#reset-card-body input[type=password]", NEW_PW)
        page.click("#reset-card-body button[type=submit]")
        expect(page.locator("#reset-card-body")).to_contain_text("Password updated", timeout=10000)
        posted = {(m, re.sub(r"^https?://[^/]+", "", url)): body for m, url, body in seen if "/reset/" in url}
        assert json.loads(posted[("POST", "/reset/check")]) == {"token": token}
        assert json.loads(posted[("POST", "/reset/use")]) == {"token": token, "new_password": NEW_PW}
        assert all(token not in url for _m, url, _b in seen), [url for _m, url, _b in seen if token in url]
        assert admin.post("/auth/login", json={"username": u["_username"], "password": NEW_PW}).status_code == 200
    finally:
        admin.delete_user(u["id"])


@pytest.mark.parametrize("signed_in", [False, True], ids=["sign-in screen", "in the app"])
def test_a_link_arriving_by_a_change_of_fragment_is_not_used(page: Page, admin, signed_in):
    u, token = _a_link(admin)
    other = admin.create_user(role="user") if signed_in else None
    try:
        page.goto("/")
        if signed_in:
            sign_in_on_the_tab(page, other)
        else:
            expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
            page.wait_for_load_state("load")
        seen = _requests(page)
        page.evaluate("(t) => { location.href = '/#reset=' + t; }", token)
        if signed_in:
            expect(page.locator("#toast-container")).to_contain_text(NEW_TAB, timeout=5000)
            expect(page.locator("#dashboard-screen")).to_be_visible()
        else:
            expect(page.locator("#login-error")).to_have_text(NEW_TAB, timeout=5000)
            expect(page.locator("#login-screen")).to_be_visible()
        assert "#" not in page.url, page.url
        expect(page.locator("#reset-screen")).to_be_hidden()
        assert not [url for _m, url, _b in seen if "/reset/" in url]
        # Not used, so not spent: the link still opens, in a new tab.
        fresh = page.context.new_page()
        try:
            fresh.goto(f"/#reset={token}")
            expect(fresh.locator("#reset-card-body")).to_contain_text(u["_username"], timeout=10000)
        finally:
            fresh.close()
    finally:
        admin.delete_user(u["id"])
        if other:
            admin.delete_user(other["id"])


@pytest.mark.parametrize("answer,said", [("lost", LOST), ("refused", GENERIC)], ids=["no answer", "refused"])
def test_a_lost_answer_says_the_password_may_be_set(page: Page, admin, answer, said):
    u, token = _a_link(admin)
    try:
        def use(route):
            if answer == "lost":
                route.abort()
            else:
                route.fulfill(status=404, content_type="application/json", body=json.dumps({"detail": GENERIC}))
        page.route("**/reset/use", use)
        page.goto(f"/#reset={token}")
        expect(page.locator("#reset-card-body")).to_contain_text(u["_username"], timeout=10000)
        page.fill("#reset-card-body input[type=password]", NEW_PW)
        page.click("#reset-card-body button[type=submit]")
        expect(page.locator("#reset-card-body .alert-error")).to_have_text(said, timeout=10000)
        expect(page.locator("#reset-card-body button[type=submit]")).to_be_enabled()
    finally:
        admin.delete_user(u["id"])


def test_the_done_screen_names_a_temporary_administrator(page: Page):
    page.route("**/reset/check", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps({"username": DRAWN_NAME})))
    page.route("**/reset/use", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps({"ok": True})))
    page.goto("/#reset=" + "x" * 43)
    expect(page.locator("#reset-card-body")).to_contain_text(DRAWN_NAME, timeout=10000)
    page.fill("#reset-card-body input[type=password]", NEW_PW)
    page.click("#reset-card-body button[type=submit]")
    card = page.locator("#reset-card-body")
    expect(card).to_contain_text("Password set", timeout=10000)
    expect(card).to_contain_text(f"Sign in as {DRAWN_NAME}, with this password, then a code.")
    page.wait_for_timeout(4000)                     # longer than a person's screen stays
    expect(page.locator("#reset-screen")).to_be_visible()
    page.locator("#reset-card-body button", has_text="Go to sign in").click()
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)


def test_the_done_screen_of_a_persons_account_leaves_by_itself(page: Page, admin):
    u, token = _a_link(admin)
    try:
        page.goto(f"/?reset={token}")
        expect(page.locator("#reset-card-body")).to_contain_text(u["_username"], timeout=10000)
        page.fill("#reset-card-body input[type=password]", NEW_PW)
        page.click("#reset-card-body button[type=submit]")
        expect(page.locator("#reset-card-body")).to_contain_text("Password updated", timeout=10000)
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
        _sign_in(page, u["_username"], NEW_PW)
    finally:
        admin.delete_user(u["id"])
