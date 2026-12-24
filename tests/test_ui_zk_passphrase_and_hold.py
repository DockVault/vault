"""In real browsers: the rule for a new passphrase, the nudge for an old one, and the envelope hold.

* Setting up a key with a passphrase shorter than 12 characters, or a common one, is refused with the reason, in the
  window itself, which comes back until one will do or the person cancels; a passphrase set before the rule still
  unlocks, and the person is told once to change it.
* After an administrator set the person's password, unlocking the key asks to send a code by email, takes the
  code, and then unlocks as before.
"""

from __future__ import annotations

import re

import pytest
from playwright.sync_api import Page, expect

from conftest import BASE_URL, ApiClient
from test_ui_e2e import _login
from test_ui_accessibility import _findings, _said
from _account_menu import open_account_menu
from _account_change_helpers import MAILPIT_URL, mail_sink, mail_to
from _ui_encryption_key import without_a_post_quantum_key

pytestmark = pytest.mark.ui

PROBLEM = "#confirm-modal-problem"

needs_mailpit = pytest.mark.skipif(not MAILPIT_URL, reason="no mail sink (VAULT_MAILPIT_URL) for this run")


@pytest.fixture
def account(admin):
    made = []

    def make():
        p = admin.create_user(role="user")
        made.append(p)
        return p

    yield make
    for p in made:
        admin.delete_user(p["id"])


def _open_key_setup(page: Page):
    page.click("#profile-btn")
    page.click("#encryption-key-btn")
    expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
    page.click("#encryption-key-setup-btn")
    expect(page.locator("#confirm-modal")).to_be_visible(timeout=5000)
    page.click("#confirm-modal-confirm-btn")


def _type(page: Page, text: str):
    expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
    page.fill("#confirm-modal-input", text)
    page.click("#confirm-modal-confirm-btn")


def _asked_again(page: Page, reason: str):
    """The same window, with the reason in it and nothing in its field."""
    expect(page.locator(PROBLEM)).to_contain_text(reason, timeout=5000)
    expect(page.locator(PROBLEM)).to_be_visible()
    expect(page.locator("#confirm-modal-title")).to_have_text("Set up encryption key")
    field = page.locator("#confirm-modal-input")
    expect(field).to_have_value("")
    expect(field).to_be_focused(timeout=5000)
    expect(field).to_have_accessible_description(re.compile(re.escape(reason)))


def _set_up(page: Page, passphrase: str):
    _open_key_setup(page)
    _type(page, passphrase)
    _type(page, passphrase)
    without_a_post_quantum_key(page)
    expect(page.locator("#encryption-key-status")).to_contain_text("set up and active", timeout=15000)
    page.locator("#encryption-key-modal .close-modal-btn").first.click()
    expect(page.locator("#encryption-key-modal")).to_be_hidden(timeout=5000)


@pytest.mark.parametrize("passphrase,reason", [
    ("short-pass1", "at least 12 characters"),
    ("Password1234!", "a common one"),
    ("abcabcabcabc", "repeats itself"),
])
def test_a_weak_new_passphrase_is_refused_with_the_reason(browser, account, passphrase, reason):
    person = account()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    try:
        _login(page, person["_username"], person["_password"])
        _open_key_setup(page)
        _type(page, passphrase)
        _asked_again(page, reason)
        page.click("#confirm-modal-cancel-btn")
        expect(page.locator("#confirm-modal")).to_be_hidden(timeout=5000)
        expect(page.locator(PROBLEM)).to_have_text("")
        expect(page.locator("#encryption-key-setup-btn")).to_be_enabled(timeout=5000)
        assert page.locator(".toast-error").count() == 0
        c = ApiClient()
        c.login(person["_username"], person["_password"])
        assert c.get("/ecc/keys/public").json()["has_keypair"] is False
    finally:
        ctx.close()


@pytest.mark.parametrize("skin, theme, size", [
    ("v1", "light", (360, 640)), ("v1", "dark", (1280, 800)), ("v2", "dark", (360, 640)), ("v2", "light", (1280, 800)),
])
def test_two_entries_that_differ_are_asked_for_again_and_the_key_is_made(browser, account, skin, theme, size):
    """(mutation: end the set-up at two entries that differ -> red.)"""
    person = account()
    ctx = browser.new_context(base_url=BASE_URL, viewport={"width": size[0], "height": size[1]})
    page = ctx.new_page()
    page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
    try:
        _login(page, person["_username"], person["_password"])
        open_account_menu(page)
        page.click("#encryption-key-btn")
        page.click("#encryption-key-setup-btn")
        page.click("#confirm-modal-confirm-btn")
        _type(page, "orchid-lantern-72")
        expect(page.locator("#confirm-modal-title")).to_have_text("Confirm passphrase")
        expect(page.locator(PROBLEM)).to_be_hidden()
        _type(page, "orchid-lantern-27")
        _asked_again(page, "The two entries do not match. Enter the passphrase again.")
        for part in (PROBLEM, "#confirm-modal-input", "#confirm-modal-confirm-btn"):
            expect(page.locator(part)).to_be_in_viewport(ratio=1)
        found = _findings(page, "the passphrase asked for again", "#confirm-modal")
        assert found == [], _said(found)
        _type(page, "orchid-lantern-72")
        expect(page.locator("#confirm-modal-title")).to_have_text("Confirm passphrase")
        expect(page.locator(PROBLEM)).to_be_hidden()
        _type(page, "orchid-lantern-72")
        without_a_post_quantum_key(page)
        expect(page.locator("#encryption-key-status")).to_contain_text("set up and active", timeout=15000)
    finally:
        ctx.close()


def test_a_sign_out_while_the_passphrase_is_asked_for_again_leaves_nothing_of_it(browser, account):
    person = account()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    try:
        _login(page, person["_username"], person["_password"])
        _open_key_setup(page)
        _type(page, "short-pass1")
        _asked_again(page, "at least 12 characters")
        page.fill("#confirm-modal-input", "orchid-lantern-72")
        page.evaluate("() => { logout(SIGN_OUT_ASKED); }")
        expect(page.locator("#login-form")).to_be_visible(timeout=15000)
        page.wait_for_load_state("networkidle")         # the page is loaded anew at a sign-out
        expect(page.locator("#confirm-modal")).to_be_hidden()
        expect(page.locator(PROBLEM)).to_have_text("")
        expect(page.locator("#confirm-modal-input")).to_have_value("")
        expect(page.locator("#toast-container .toast-error, #toast-container .toast-warning")).to_have_count(0)
    finally:
        ctx.close()


def test_an_old_weak_passphrase_still_unlocks_and_the_person_is_told_once(browser, account):
    person = account()
    ctx = browser.new_context(base_url=BASE_URL)
    page = ctx.new_page()
    try:
        _login(page, person["_username"], person["_password"])
        # A key set up before the rule, with a passphrase it would refuse now.
        page.evaluate("() => { window.__rule = ZkPassphrase.problem; ZkPassphrase.problem = () => null; }")
        _set_up(page, "hunter22")
        page.evaluate("() => { ZkPassphrase.problem = window.__rule; zkLockAllVaults(); }")
        page.evaluate("() => { window.__unlock = zkUnlockAllVaults(); }")
        _type(page, "hunter22")
        page.evaluate("() => window.__unlock")
        assert page.evaluate("() => zkKeyUnlocked()") is True
        expect(page.locator(".toast-warning")).to_contain_text("weaker than new ones may be", timeout=10000)
        # Once a session.
        page.evaluate("() => { zkLockAllVaults(); window.__unlock = zkUnlockAllVaults(); }")
        _type(page, "hunter22")
        page.evaluate("() => window.__unlock")
        assert page.locator(".toast-warning", has_text="weaker than new ones may be").count() <= 1
    finally:
        ctx.close()


@needs_mailpit
def test_after_an_administrator_set_the_password_unlocking_takes_the_emailed_code(browser, account, admin):
    person = account()
    with mail_sink(admin):
        ctx = browser.new_context(base_url=BASE_URL)
        page = ctx.new_page()
        try:
            _login(page, person["_username"], person["_password"])
            _set_up(page, "orchid-lantern-72")
            new_password = "Admin-Set-Pass-9x!"
            assert admin.patch(f"/users/{person['id']}", json={"password": new_password}).status_code == 200
            ctx.close()
            ctx = browser.new_context(base_url=BASE_URL)
            page = ctx.new_page()
            _login(page, person["_username"], new_password)
            page.evaluate("() => { window.__unlock = zkUnlockAllVaults(); }")
            expect(page.locator("#confirm-modal-message")).to_contain_text("code sent to your email", timeout=10000)
            page.click("#confirm-modal-confirm-btn")
            expect(page.locator("#confirm-modal-message")).to_contain_text("Enter the code sent to", timeout=15000)
            message = mail_to(f"{person['_username']}@example.com",
                              subject_contains="Your code to open your encryption key")
            assert message, "no code arrived"
            code = re.search(r"\b[0-9a-f]{12}\b", message["text"]).group(0)
            _type(page, code)
            # Then the passphrase, as always.
            expect(page.locator("#confirm-modal-message")).to_contain_text("encryption passphrase", timeout=15000)
            _type(page, "orchid-lantern-72")
            page.evaluate("() => window.__unlock")
            assert page.evaluate("() => zkKeyUnlocked()") is True
        finally:
            ctx.close()
